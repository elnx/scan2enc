# ScanToEnc

鸿蒙 2in1（PC）上的后台文件扫描与就地加密 demo。应用常驻后台，持续监控/扫描新落盘文件；文件名（basename，忽略大小写）包含 `scan.to.enc` 时，用 XOR 对文件内容**就地加密**，文件长度不变。包含 `scan.to.encchild` 时，改为把读/写 fd 通过 `SCM_RIGHTS` 交给 fork 出来的子进程，由子进程完成整文件 XOR。

- Bundle：`com.example.scantoenc`
- 测试设备：`192.168.8.144:12345`（华为擎云 HM740，2in1，HarmonyOS 7.0.0.120，API 26）；早期测试机 `192.168.3.104:44335`（HAD-W24）
- 参考：
  - Enterprise Data Guard Kit《启动文件扫描任务》`fileGuard.startFileScanTask`
  - Enterprise Threat Protection Kit《启动应用目录文件扫描任务》`virusRemediation.scanBundleFiles`

## 1. 功能与数据流

```mermaid
flowchart LR
  A[新文件落盘] --> B[fs watcher / 3s 轮询]
  B --> C[fileGuard.startFileScanTask<br/>沙箱监控目录]
  A --> D[virusRemediation.scanBundleFiles<br/>SANDBOX 扫描]
  C --> E[候选路径集合]
  D --> E
  E --> M{basename 含 scan.to.encchild?}
  M -- 是 --> N[取读/写 fd<br/>本应用: fileIo<br/>其他应用: Threat openFile + Data Guard openFileWrite]
  N --> O[runFdChildEncrypt<br/>socketpair + SCM_RIGHTS]
  O --> P[子进程 dlopen libfdchild.so<br/>关闭继承 fd，收 fd，整文件 XOR]
  M -- 否 --> F{basename 含 scan.to.enc?}
  F -- 否 --> G[忽略]
  F -- 是 --> H{沙箱内可 stat?}
  H -- 是 --> I[virusRemediation.openFile 扫描<br/>fileIo READ_WRITE 就地 XOR]
  H -- 否, 公共目录 --> K[Threat Kit openFile 读<br/>+ Data Guard openFileWrite 写<br/>双 fd 分块 XOR]
  I --> J[记录 path+size+mtime 到状态文件]
  K --> J
  P --> J
```

- 后台保活：长时任务 `TASK_KEEPING`（`module.json5` 声明 `backgroundModes: ["taskKeeping"]`）。设备解绑/应用被杀后任务停止。
- 新文件发现：`fs.createWatcher`（IN_CREATE/IN_MOVED_TO/IN_CLOSE_WRITE）+ 3 秒轮询 + 三方应用沙箱扫描（默认 30s，可调）+ 公共目录扫描（默认 60s，可调）。
- 幂等：`<filesDir>/scan_state.json` 记录已加密文件的 `path/size/mtime`，重启后不会重复加密。
- 稳定性：文件 `mtime` 距今不足 1.5 秒时跳过，等下一轮再处理，避免加密半写文件。
- `scan.to.encchild`：命中后取读/写 fd，通过 `socketpair + SCM_RIGHTS` 交给 fork 出来的子进程；子进程 `dlopen libfdchild.so` 后做整文件 XOR。其他应用沙箱的 fd 来自 Threat `openFile` + Data Guard `openFileWrite`。

## 2. 使用的两个 Kit 能力

核心能力来自两个企业 Kit：Data Guard 负责“扫公共目录 + 提供写 fd”，Threat Protection 负责“扫应用沙箱 + 提供读 fd”。

### Enterprise Data Guard Kit（文件分级管控）

| API / 类型 | 具体用途 | 代码位置 |
|---|---|---|
| `new fileGuard.FileGuard()` | 创建 FileGuard 实例 | `initFileGuard` |
| `isFileGuardSupported()` | 判断设备是否支持文件分级管控 | `initFileGuard` |
| `startFileScanTask(path, cb, batchNum)` | 扫描指定目录（本项目传物理监控目录，每 3s） | `fileGuardScan` / `collectFileGuardSpecified` |
| `startFileScanTask(CommonDirScanType.MEDIA_ONLY, cb, batchNum)` | 扫描公共媒体目录，默认 60s 可调 | `fileGuardScan` / `scanPublic` |
| `openFileWrite(path)` | 获取**只写 fd**，写公共目录/第三方应用沙箱文件 | `maybeEncryptViaKits` |
| `ScanFileCallback` / `CommonDirScanType` | 文件列表、扫描完成回调；公共目录范围枚举 | `fileGuardScan` |

未使用：KIA 文件清单/密级标识（`setKiaFilelist`、`setFileTag`、`updatePolicy` 等）。本 demo 只做“扫描发现 + XOR 加密”，不做分级管控策略。

### Enterprise Threat Protection Kit（病毒检测与处置）

| API / 类型 | 具体用途 | 代码位置 |
|---|---|---|
| `scanBundleFiles(ScanTargetType.SANDBOX, cb, undefined, 200)` | 全量扫描所有允许应用 el2 沙箱（不填 `bundleName`） | `threatScan` / `runThreatScan` |
| `openFile(path)` | 获取**只读 fd**：读取文件内容做扫描；同时作为公共目录/第三方沙箱加密的读 fd | `scanFileContent` / `maybeEncryptViaKits` |
| `ScanCallback` / `ScanTargetType` | `onReceive`/`onComplete`/`onError` 回调；沙箱/安装包枚举 | `threatScan` |

未使用：`BUNDLE` 安装包扫描、`isolateThreatFile`、`restoreIsolatedFile`、`removeIsolatedFile`、`queryIsolatedFiles` 以及进程终止。需要隔离/恢复/删除时可在此基础上补。

### 两个 Kit 的组合方式

| 文件位置 | 读取 | 写入 / 加密 |
|---|---|---|
| 本应用沙箱 | `virusRemediation.openFile`（失败回退 `fileIo`） | `fileIo.openSync(READ_WRITE)` 就地 XOR |
| 公共目录 / 第三方应用沙箱 | `virusRemediation.openFile` | `fileGuard.openFileWrite`，双 fd 分块 XOR |

- Threat Protection 的 `openFile` 只提供读；Data Guard 的 `openFileWrite` 只提供写，两者组合才能完成“读-改-写”。
- 写第三方应用沙箱需要 `FILE_GUARD_FILE_WRITE`（API 26.0.1），见权限章节。
- 两个 Kit 均仅支持 PC/2in1，需企业/调试类型应用及 ACL 授权。

### `scan.to.encchild`：fd 交给 fork 子进程

`scan.to.encchild` 命中时，ArkTS 只负责取 fd 和校验结果，实际加密在子进程完成：

- 取 fd：
  - 本应用沙箱（`/data/storage/el2/base/...` 可 stat）：`fileIo.openSync(READ_ONLY)` + `fileIo.openSync(WRITE_ONLY)`。
  - 其他应用沙箱/公共目录（物理路径）：`virusRemediation.openFile`（读）+ `fileGuard.openFileWrite`（写）。
- 传 fd：`libfdtest.so` 的 `runFdChildEncrypt` 创建 `socketpair(AF_UNIX, SOCK_SEQPACKET)`，`fork()`；父进程用 `sendmsg(SCM_RIGHTS)` 把两个 fd 发给子进程。
- 子进程：`dlopen("libfdchild.so")`，`recvmsg` 收到 fd；先关闭 fork 继承的读/写 fd，再只使用收到的 fd 做整文件 XOR。
- 算法：与 `XorCipher` 相同的 key `OhosScanToEnc-2026`，256 KiB 分块 `pread -> XOR -> pwrite`，`fsync`，文件长度不变。
- 结果：子进程通过 pipe 回传 `stage/dlopenErrno/pathOpenErrno/inheritedClosed/recvCount/recvReadFd/recvWriteFd/read/write/fstatSize/exit`；ArkTS 校验 `stage=5`、`exit=0`、`read=write=size` 后写 `scan_state.json`。
- 日志关键字：`子进程 XOR 加密`、`fdchild parent:`。其他应用沙箱通常 `pathOpenErrno=2`（应用 mount namespace 看不到物理路径），但 fd 读写正常。

### 重叠与边界

有局部重叠，但定位不同，不能互相替代：

| 维度 | Data Guard（fileGuard） | Threat Protection（virusRemediation） |
|---|---|---|
| 定位 | 数据分级/外发管控（KIA） | 病毒扫描与处置 |
| 枚举范围 | 公共媒体目录、用户个人数据、指定物理目录；可选 `MEDIA_AND_SANDBOX` | 应用安装包目录、所有或指定应用的 el2 沙箱；不直接扫公共媒体目录 |
| 文件访问 | `openFile`、`openFileWrite`（后者明确只写；三方沙箱写需 `FILE_GUARD_FILE_WRITE`） | `openFile`（读取，用于扫描） |
| 处置手段 | 打密级/标签、策略拦截、写回文件 | 隔离/恢复/删除隔离文件、终止进程 |
| 权限 | `FILE_GUARD_MANAGER`、`FILE_GUARD_FILE_WRITE`、`SET_FILE_GUARD_POLICY` | `SCAN_REMEDIATE_VIRUS` |
| 典型调用方 | MDM/企业数据保护 | 杀软/EDR |

重叠点：

1. 两者都能枚举应用 el2 沙箱文件：Data Guard 的 `startFileScanTask(MEDIA_AND_SANDBOX)` 与 Threat 的 `scanBundleFiles(SANDBOX)`。
2. 两者都提供打开文件的 fd：Data Guard 的 `openFile/openFileWrite` 与 Threat 的 `openFile`，但读写语义、权限和允许路径不同。
3. 本应用自己的沙箱被三条链路覆盖（fs watcher、Data Guard 指定目录、Threat SANDBOX），结果用 `Set` 去重 + 状态文件幂等；生产环境可去掉 Data Guard 指定目录，只保留 fs watcher + Threat 全量扫描。

实测覆盖关系（同一台设备、同一时刻）：

| 扫描方式 | 返回路径数 | 说明 |
|---|---:|---|
| `startFileScanTask(MEDIA_AND_SANDBOX)` | 2701 | 媒体库 + 沙箱 + 缩略图/数据库等公共文件 |
| `scanBundleFiles(SANDBOX)` | 35 | 仅应用 el2 沙箱文件 |
| 交集 | 35 | `threatOnly=0`，`guardOnly=2666` |

结论：

- `MEDIA_AND_SANDBOX` **不会比 Threat 扫得少**；本次实测它是 Threat SANDBOX 的超集，35 个沙箱文件全部包含，且包含备忘录。
- 但它返回的是“媒体库 + 沙箱”的大集合，包含大量公共目录、缩略图数据库、缓存等无关文件；没有 `bundleName` 选择器，不能按应用过滤。
- 因此本项目仍用 Threat 的 `SANDBOX` 做三方应用沙箱主链路：结果更聚焦（35 个）、支持按 `bundleName` 过滤、每轮开销小。Data Guard 只负责公共目录枚举和写 fd。
- Data Guard 的“指定物理目录”模式扫描自己的沙箱时曾出现 `Acquire access fail, scan results may be incomplete!`；这是 path 模式，不代表 `MEDIA_AND_SANDBOX` 类型模式的覆盖结果，二者需分开看。

不重叠的能力：

- 隔离、恢复、删除隔离文件、终止进程：只有 Threat Protection 提供。
- 密级/标签、管控策略下发、外发拦截、公共目录扫描：只有 Data Guard 提供。

本项目的取舍：

- 公共目录：Data Guard 枚举，`openFileWrite` 写回。
- 第三方应用沙箱：Threat 枚举，`openFile` 读。
- 应用自身沙箱：fs watcher/轮询发现，`fileIo` 直接读写。
- 读 + 写跨应用时组合两个 Kit 的 fd：Threat 读、Data Guard 写。

## 3. 能扫描哪些目录

| 通道 | API | 扫描范围 | 周期 | 说明 |
|---|---|---|---|---|
| 目录监控 | `fs.createWatcher` + `fs.listFileSync` | 应用沙箱 `<filesDir>/monitor` | 实时 + 3s | 应用自身的 el2 沙箱；物理路径 `/data/app/el2/<user>/base/<bundle>/haps/entry/files/monitor` |
| Data Guard 指定目录 | `fileGuard.startFileScanTask(path, cb)` | 上述监控目录 | 3s | `path` 传**物理路径**；传沙箱路径 `/data/storage/...` 会被 file_guard 服务以 `errno=13` 拒绝 |
| Data Guard 公共目录 | `fileGuard.startFileScanTask(CommonDirScanType.MEDIA_ONLY, cb)` | 媒体库公共目录（图片/视频/音频/文档等媒体库可见文件） | 启动 3s 后一次 + 默认 60s（可调） | 返回用户公共目录物理路径；本机常见返回 10~11 个文件。加密走 `virusRemediation.openFile` + `fileGuard.openFileWrite` 双 fd |
| Threat Protection 沙箱 | `virusRemediation.scanBundleFiles(SANDBOX, cb)` | 所有允许扫描的应用 el2 加密数据目录 | 默认 30s（可调） | 不填 `bundleName`，本机返回 33 个文件，包含备忘录 `com.huawei.hmos.notepad` 的沙箱 |
| Threat Protection 安装包 | `scanBundleFiles(BUNDLE, ...)` | 应用安装包目录 | 未启用 | APK/HAP 目录只读，本 demo 不加密安装包 |

公共目录说明：

- Data Guard 的“指定目录”要求路径属于默认路径范围（`/data/service/el2/`、`/data/app/el2/`、`/mnt/hmdfs/` 等），且是**物理路径**。应用沙箱内看到的 `/data/storage/el2/base/...` 不是服务侧可解析的路径。
- 公共目录与第三方应用沙箱返回的都是**物理路径**（如 `/data/service/el2/100/hmdfs/account/files/Docs/...`、`/data/app/el2/100/base/com.huawei.hmos.notepad/files/...`）。应用自身无法 `stat` 这些路径，因此加密使用企业通道：`virusRemediation.openFile`（读）+ `fileGuard.openFileWrite`（只写）+ 双 fd 分块 XOR。本机实测公共 Docs 与备忘录沙箱文件均加密成功。
- 修改第三方应用 el2 沙箱文件需要 API 26.0.1 的 `ohos.permission.FILE_GUARD_FILE_WRITE`，本 demo 已申请并通过 ACL 签名授予。公共目录写回仍仅支持默认路径范围内的用户个人数据目录；外部存储目录不支持处置。
- 默认目录范围、文件处置限制见《Enterprise Data Guard Kit 简介》和《Enterprise Threat Protection Kit 简介》。Threat Kit 明确说明：外部存储目录不支持处置，安装包目录不支持处置。

### 开始 / 暂停

- 应用启动后默认运行；界面提供“开始”“暂停”按钮。
- “暂停”：停止 fs watcher、3s 轮询、三方沙箱定时器、公共目录定时器，并停止长时任务 `TASK_KEEPING`；正在写的当前文件会完成。
- “开始”：重建 watcher、重启长时任务，立即补一轮扫描，并按当前间隔恢复三方沙箱/公共目录定时器。
- 暂停状态只在内存中，重启应用后自动运行。
- 暂停时“立即扫描”“扫描公共目录”置灰；“开始”可用，“暂停”置灰。

### 扫描间隔调节

界面提供两个输入框（数字键盘，1–3600 秒）+ “应用”按钮：

| 输入框 | 默认值 | 作用 |
|---|---|---|
| 三方沙箱间隔 | 30s | 重新调度 `scanBundleFiles(SANDBOX)` 全量扫描；改完立即按新间隔重新计时 |
| 公共目录间隔 | 60s | 重新调度 `fileGuard MEDIA_ONLY` 扫描；改完立即按新间隔重新计时 |

- 间隔保存在内存中，应用重启后恢复默认 30s / 60s。
- “立即扫描”“扫描公共目录”按钮只触发一次手动扫描，不改变自动扫描间隔。
- 调节结果会写入日志，例如 `三方沙箱扫描间隔调整为 5s`、`公共目录扫描间隔调整为 10s`。

## 4. 加密规格

- 匹配规则：文件 basename 转小写后**先检查** `scan.to.encchild`，命中走子进程 fd 链路；否则检查 `scan.to.enc`，走本地链路。
- 算法：固定 key `OhosScanToEnc-2026` 的字节循环异或。
- 就地：按 256 KiB 分块 `read -> XOR -> write`，`fsync`；文件长度不变。
  - 沙箱路径：`fileIo.openSync(READ_WRITE)`。
  - 公共目录物理路径：`virusRemediation.openFile`（读）+ `fileGuard.openFileWrite`（只写）两个 fd 协同。
- `scan.to.encchild`：ArkTS 取读/写 fd，`runFdChildEncrypt` 通过 `socketpair` + `SCM_RIGHTS` 交给 fork 出来的子进程；子进程 `libfdchild.so` 用同一 key 按 256 KiB 分块 `pread -> XOR -> pwrite`，`fsync`。本应用沙箱用 fileIo 双 fd；其他应用沙箱/公共目录用 Threat 读 fd + Data Guard 写 fd。
- 加密前扫描（仅 `scan.to.enc`）：优先调用 `virusRemediation.openFile(physicalPath)` 读取内容（证明 Threat Kit 的打开能力），失败再回退 `fileIo`（沙箱路径）。
- 记录：成功后写入 `scan_state.json`；同一路径 + 同 size + 同 mtime 不会再次加密。
- 解密：用同一 key 再 XOR 一次即可。示例：

```bash
python3 - <<'PY'
key = b'OhosScanToEnc-2026'
p = 'scan.to.enc.bin'
data = open(p, 'rb').read()
open(p + '.dec', 'wb').write(bytes(b ^ key[i % len(key)] for i, b in enumerate(data)))
PY
```

> 注意：状态文件丢失后重新扫描会把已加密文件再 XOR 一次（等于解密）。生产环境应使用 KMS/DPAPI 类密钥保护并持久化加密清单；XOR 仅用于 PoC。

## 5. 权限

`entry/src/main/module.json5` 声明：

| 权限 | 级别/授权 | 用途 |
|---|---|---|
| `ohos.permission.FILE_GUARD_MANAGER` | system_basic / system_grant（企业应用，AGC 审核） | Data Guard 公共目录/指定目录扫描、`openFileWrite` |
| `ohos.permission.SCAN_REMEDIATE_VIRUS` | system_basic / system_grant（仅杀毒软件，AGC 审核） | Threat Protection 应用目录扫描、`openFile` |
| `ohos.permission.FILE_GUARD_FILE_WRITE` | system_basic / system_grant（API 20+，AGC 审核） | 写第三方应用 el2 沙箱文件（`openFileWrite`） |
| `ohos.permission.KEEP_BACKGROUND_RUNNING` | normal / system_grant | 长时任务 `TASK_KEEPING` |

- 企业 Kit 仅支持 PC/2in1、中国大陆、相应擎云机型；应用需为调试类型或企业应用。
- 正式发布需企业发布证书/Profile 手动签名；本仓库测试用 `ohosign auto` 自动提取 `requestPermissions`，自动把 ACL 写入 profile（`FILE_GUARD_MANAGER`、`SCAN_REMEDIATE_VIRUS` 均依赖 ACL 授权）。
- 设备未解锁时企业 Kit 可能返回 `1023801001`；路径不在允许范围返回 `1023802002`。

## 6. 构建、签名、部署

工具链见 `Makefile` 顶部，默认目标 `192.168.8.144:12345`。

```bash
make deploy    # build -> ohosign auto -> hdc install -r -> aa force-stop/start
make logs      # hilog -x | grep ScanToEnc
make install   # 只安装
make start     # 重启应用
```

产物：

- 未签名：`entry/build/default/outputs/default/entry-default-unsigned.hap`
- 已签名：`entry/build/default/outputs/default/entry-default-signed.hap`

原生模块：

- `entry/src/main/cpp/CMakeLists.txt` 构建 `libfdtest.so`（NAPI 桥）和 `libfdchild.so`（子进程 `dlopen` 入口）。
- `entry/build-profile.json5` 的 `buildOption.externalNativeOptions` 指向该 CMake，`abiFilters` 为 `arm64-v8a`。
- `entry/oh-package.json5` 的 `devDependencies` 引用 `libfdtest.so` 的类型声明。
- HAP 的 `libs/arm64-v8a/` 内会同时打包 `libfdtest.so`、`libfdchild.so` 和 `libc++_shared.so`。

## 7. 设备端测试（已执行）

早期测试机：`192.168.3.104:44335`，HAD-W24 / HarmonyOS 7.0.0.120 / API 26。`fileGuard.isFileGuardSupported()` 返回 `true`，三项权限安装后已授予，长时任务 `TASK_KEEPING` 启动成功。

推送测试文件到应用沙箱（hdc 使用物理路径，属主改成应用 uid）：

```bash
T=192.168.3.104:44335
B=com.example.scantoenc
UID=20020163            # bm dump / ls -n 查询，安装后为应用 uid
DIR=/data/app/el2/100/base/$B/haps/entry/files/monitor

hdc -t $T shell "printf 'HELLO-SCAN-TO-ENC-0123456789\n' > $DIR/scan.to.enc.test.txt"
hdc -t $T shell "chown $UID:$UID $DIR/scan.to.enc.test.txt; chmod 660 $DIR/scan.to.enc.test.txt"
sleep 6
hdc -t $T shell "od -An -tx1 $DIR/scan.to.enc.test.txt"
```

期望密文（key `OhosScanToEnc-2026`）：

```text
07 2d 23 3f 1c 4e 32 2d 15 21 68 3a 2c 00 77 7e
71 1b 7f 59 5d 40 67 56 57 59 6c 56 4f
```

实际结果：

- 截至本轮测试，状态文件共 12 条记录：应用沙箱 7 个、公共 Docs/Videos 2 个、备忘录沙箱 3 个；抽查密文逐字节与 Python 计算一致。
- 加密由 watcher 触发，约 1.5~5 秒完成；应用退到后台（设置应用在前台）时继续加密，进程与长时任务存活。
- 公共 Docs 文件 `/data/service/el2/100/hmdfs/account/files/Docs/scan.to.enc.pub.txt` 在启动后首次公共扫描（3 秒）被加密，日志：`via=openFile+openFileWrite`。
- 备忘录沙箱文件 `/data/app/el2/100/base/com.huawei.hmos.notepad/files/scan.to.enc.123*.txt`：0 字节时跳过；写入 32 字节内容后由全量 SANDBOX 扫描命中并加密，日志：`size=32 written=32 via=openFile+openFileWrite`。
- 开始/暂停：18:34:00 点击“暂停”，长时任务停止；暂停期间在监控目录新建 `scan.to.enc.paused.txt`（23 字节）保持明文；18:34:27 点击“开始”，长时任务重启并立即扫描，该文件被 XOR 加密，密文与 Python 计算一致。
- 界面把三方沙箱间隔改为 5s 后，扫描周期从 30s 变为约 5s（日志 #5 18:29:38、#6 18:29:44）；把公共目录间隔改为 10s 后，公共扫描在 18:31:07、18:31:17 各执行一次。
- Data Guard：`startFileScanTask(物理监控目录)` 返回成功（count=5/6）；`MEDIA_ONLY` 返回公共目录文件（count=10）。
- Threat Kit：`scanBundleFiles(SANDBOX, ..., "com.example.scantoenc")` 成功；`openFile(物理路径)` 读取成功（`scan=29/27/33/28/30` 字节）。
- 应用重启后加载已有状态记录，未重复加密；0 字节文件不写入状态。

### fd 子进程加密实测（2026-12-02，`192.168.8.144:12345`）

设备：华为擎云 HM740 / 2in1 / HarmonyOS 7.0.0.120 / API 26。

本应用沙箱文件（91 B，`watcher/poll` 命中）：

```text
/data/app/el2/100/base/com.example.scantoenc/haps/entry/files/monitor/scan.to.encchild.own.002.txt
```

日志：

```text
fdchild parent: pid=5559 stage=5 dlopenErrno=0 pathOpenErrno=0
  inheritedClosed=1 recvCount=2 recvReadFd=9 recvWriteFd=22 recvErrno=0 sendErrno=0
  read=91 write=91 fstatSize=91
  before=46444348494c442d454e432d4f574e2d
  after=092c2c3b1a2f2543112106432c7a7c1d
  exit=0 signal=0 timeout=0
子进程 XOR 加密(poll) .../scan.to.encchild.own.002.txt size=91
```

备忘录沙箱文件（92 B，Threat `SANDBOX` 命中）：

```text
/data/app/el2/100/base/com.huawei.hmos.notepad/files/scan.to.encchild.note.001.txt
```

日志：

```text
fdchild parent: pid=5878 stage=5 dlopenErrno=0 pathOpenErrno=2
  inheritedClosed=1 recvCount=2 recvReadFd=9 recvWriteFd=22 recvErrno=0 sendErrno=0
  read=92 write=92 fstatSize=92
  before=46444348494c442d454e432d4e4f5445
  after=092c2c3b1a2f2543112106432d626675
  exit=0 signal=0 timeout=0
子进程 XOR 加密(threat) .../com.huawei.hmos.notepad/files/scan.to.encchild.note.001.txt size=92
```

设备端 `od` 复核：

```text
09 2c 2c 3b 1a 2f 25 43 11 21 06 43 2d 62 66 75
```

结论：

- 子进程关闭了 fork 继承的读/写 fd（`inheritedClosed=1`），实际 I/O 使用 `SCM_RIGHTS` 收到的新 fd（`recvReadFd=9`、`recvWriteFd=22`，父进程为 63/64）。
- 本应用沙箱 `pathOpenErrno=0`；其他应用沙箱 `pathOpenErrno=2`（ENOENT，应用 mount namespace 看不到物理路径），但 fd 读写正常。
- `read=write=size`、`exit=0`、密文与 `OhosScanToEnc-2026` XOR 结果逐字节一致。

手工验证：文管 → 系统 → el2 → base → `<bundle>` → `files`，新建 `scan.to.encchild.*.txt`；本应用 `files/monitor` 走 watcher，其他应用走 Threat `SANDBOX`（间隔可调至 5s，或重启应用触发首次扫描）。

## 8. 代码结构

```text
entry/src/main/ets/
├── entryability/EntryAbility.ets   # onCreate 初始化引擎，onDestroy 停止
├── pages/Index.ets                 # 状态、日志、立即扫描/公共扫描/生成测试文件
└── util/
    ├── ScanEngine.ets              # 后台任务、watcher、扫描链、scan.to.enc / scan.to.encchild 分支、状态机
    └── XorCipher.ets               # 分块 XOR 就地加密（scan.to.enc 本地链路）

entry/src/main/cpp/
├── CMakeLists.txt                  # 构建 libfdtest.so + libfdchild.so
├── fdtest.cpp                      # NAPI runFdChildEncrypt：fork + socketpair + SCM_RIGHTS
├── fdchild.cpp                     # dlopen 子进程入口：收 fd、关闭继承副本、整文件 XOR
├── fdchild.h                       # 父子共享结果结构
└── types/libfdtest/
    ├── index.d.ts                  # runFdChildEncrypt 类型声明
    └── oh-package.json5            # 本地 NAPI 依赖
```

- `libfdtest.so` 负责 NAPI 桥接、fork、`socketpair`、`SCM_RIGHTS` 发送 fd、结果回传。
- `libfdchild.so` 由子进程在 fork 后 `dlopen`，接收 fd 并用 `OhosScanToEnc-2026` 做整文件 XOR；它不依赖 ArkTS 运行时。
- HAP 的 `libs/arm64-v8a/` 必须同时包含两个 `.so`；`dlopen` 路径由 `dladdr(libfdtest.so)` 推导。

## 9. 限制

- 仅适用于 PC/2in1 + API 26（Kit 起始 6.1.1/24；`isFileGuardSupported` API 26）。
- 扫描间隔为运行时设置，不持久化；重启应用恢复 30s / 60s。
- 不处理“加密过程中文件被追加/截断”的竞争；测试文件应在落盘完成后再触发。
- 公共目录仅覆盖用户个人数据目录；外部存储（U 盘等）与安装包目录不支持处置。
- 全量 `SANDBOX` 扫描会枚举其他应用（如备忘录）的沙箱文件；仅应授权给企业安全/杀软类应用。
- `scan_state.json` 位于应用沙箱，卸载应用即丢失；重新安装后已加密文件会被再次 XOR。
- 未做密钥派生/保护，未实现隔离、恢复、删除等 Threat Kit 处置能力。
- 公共目录写回失败（如外部存储或权限不足的路径）仅记录日志，不影响沙箱与个人数据目录的加密链路。
- `scan.to.encchild` 的 native 加密在 ArkTS 主线程同步等待子进程；大文件会阻塞 UI/扫描线程，生产环境应改为 Worker/异步。
- 当前 fork 子进程与父进程同 UID、共享 fd 表；如果改用 appspawn/`OH_Ability_StartNativeChildProcess`（不共享 fd 表），需要在启动时用 `fdList`/`fds` 传 socketpair，或运行时用 `OH_IPCParcel_WriteFileDescriptor`/`SCM_RIGHTS`；**fd 数字本身不能跨进程传递**。
- 本应用沙箱的 `scan.to.encchild` 由 `fileIo` 取 fd；如果文管以不同属主创建文件导致 `fileIo` 打开失败，使用其他应用沙箱（Kit fd）或先 `chown` 到应用 uid。
- 其他应用沙箱的 `pathOpenErrno` 通常为 2（ENOENT，应用 mount namespace 看不到物理路径），这不影响 fd 读写。
- `scan.to.encchild` 包含 `scan.to.enc` 子串；`ScanEngine` 先判断 child 标记，避免误走本地链路。
