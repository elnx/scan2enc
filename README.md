# ScanToEnc

面向 HarmonyOS 2in1（PC）的后台文件扫描与就地加密示例应用。

应用在后台常驻，持续发现新写入的文件；当文件名（basename，忽略大小写）包含 `scan.to.enc` 时，对文件内容执行就地 XOR，文件长度保持不变。

项目同时演示 Enterprise Data Guard Kit 与 Enterprise Threat Protection Kit 的组合：前者负责公共目录枚举与写 fd，后者负责应用沙箱枚举与读 fd。

> **免责声明**：本项目仅用于技术验证。XOR 不是安全的加密算法，密钥硬编码在源码中；生产环境应使用 KMS 等密钥管理方案，并持久化加密清单。

## 特性

- 后台常驻：长时任务 `TASK_KEEPING`，界面可随时开始或暂停
- 多种发现机制：文件系统 watcher、3 秒轮询、应用沙箱全量扫描、公共目录扫描
- 跨范围处理：应用自身沙箱、公共媒体目录、其他应用 el2 沙箱
- 幂等：状态文件记录 `path/size/mtime`，避免重复加密
- 稳定性保护：文件最后修改时间不足 1.5 秒时跳过，等待下一轮
- 运行时可调：两类自动扫描间隔可在界面设置（1–3600 秒）

## 工作流程

```mermaid
flowchart LR
  A[新文件落盘] --> B[fs watcher / 3s 轮询]
  B --> C[fileGuard.startFileScanTask<br/>监控目录]
  A --> D[virusRemediation.scanBundleFiles<br/>SANDBOX 扫描]
  C --> E[候选路径集合]
  D --> E
  E --> F{basename 含 scan.to.enc?}
  F -- 否 --> G[忽略]
  F -- 是 --> H{沙箱内可直接访问?}
  H -- 是 --> I[fileIo READ_WRITE<br/>就地 XOR]
  H -- 否 --> K[Threat Kit openFile 读<br/>+ Data Guard openFileWrite 写<br/>双 fd 分块 XOR]
  I --> J[记录 path+size+mtime]
  K --> J
```

## 使用的系统能力

### Enterprise Data Guard Kit

| API / 类型 | 用途 |
|---|---|
| `new fileGuard.FileGuard()` | 创建 FileGuard 实例 |
| `isFileGuardSupported()` | 判断设备是否支持文件分级管控 |
| `startFileScanTask(path, cb, batchNum)` | 扫描指定物理目录 |
| `startFileScanTask(CommonDirScanType.MEDIA_ONLY, cb, batchNum)` | 扫描公共媒体目录 |
| `openFileWrite(path)` | 获取只写 fd，用于写公共目录或第三方应用沙箱 |
| `ScanFileCallback` / `CommonDirScanType` | 文件列表与完成回调；公共目录范围枚举 |

本示例未使用密级标识/策略下发（`setKiaFilelist`、`setFileTag`、`updatePolicy` 等），只做“扫描发现 + 就地加密”。

### Enterprise Threat Protection Kit

| API / 类型 | 用途 |
|---|---|
| `scanBundleFiles(ScanTargetType.SANDBOX, cb, undefined, 200)` | 全量扫描允许应用 el2 沙箱；不填 `bundleName` 时扫描全部 |
| `openFile(path)` | 获取只读 fd，用于读取文件内容 |
| `ScanCallback` / `ScanTargetType` | `onReceive` / `onComplete` / `onError` 回调；目标类型枚举 |

本示例未使用安装包扫描、文件隔离/恢复/删除及进程终止能力。

### 组合方式

| 文件位置 | 读取 | 写入 / 加密 |
|---|---|---|
| 本应用沙箱 | `virusRemediation.openFile`（失败回退 `fileIo`） | `fileIo.openSync(READ_WRITE)` 就地 XOR |
| 公共目录 / 第三方应用沙箱 | `virusRemediation.openFile` | `fileGuard.openFileWrite`，双 fd 分块 XOR |

- Threat Protection 的 `openFile` 只提供读，Data Guard 的 `openFileWrite` 只提供写，两者组合才能完成“读—改—写”。
- 写第三方应用沙箱需要 `ohos.permission.FILE_GUARD_FILE_WRITE`。
- 两个 Kit 均仅支持 PC/2in1，并要求企业或调试类型应用及 ACL 授权。

### 能力边界

| 维度 | Data Guard（fileGuard） | Threat Protection（virusRemediation） |
|---|---|---|
| 定位 | 数据分级与外发管控 | 病毒扫描与处置 |
| 枚举范围 | 公共媒体目录、用户个人数据、指定物理目录；可选媒体与沙箱 | 应用安装包目录、全部或指定应用的 el2 沙箱 |
| 文件访问 | `openFile`、`openFileWrite`（后者只写） | `openFile`（只读，用于扫描） |
| 处置手段 | 密级/标签、策略拦截、写回文件 | 隔离、恢复、删除隔离文件、终止进程 |
| 权限 | `FILE_GUARD_MANAGER`、`FILE_GUARD_FILE_WRITE`、`SET_FILE_GUARD_POLICY` | `SCAN_REMEDIATE_VIRUS` |
| 典型调用方 | MDM / 企业数据保护 | 杀毒软件 / EDR |

两者存在局部重叠，但定位不同，不能互相替代：

- 枚举范围：两者都能枚举应用 el2 沙箱。Data Guard 的 `MEDIA_AND_SANDBOX` 返回媒体库与沙箱的并集，但不支持按 `bundleName` 过滤；Threat Protection 的 `SANDBOX` 更聚焦，并可按应用过滤。
- 文件访问：两者都提供文件 fd，但读写语义、权限和允许路径不同。
- 处置能力：隔离、恢复、删除隔离文件、终止进程仅 Threat Protection 提供；密级标签、策略下发、外发拦截、公共目录扫描仅 Data Guard 提供。

本项目的取舍：

- 公共目录：Data Guard 枚举，`openFileWrite` 写回。
- 第三方应用沙箱：Threat Protection 枚举，`openFile` 读取。
- 应用自身沙箱：fs watcher/轮询发现，`fileIo` 直接读写。
- 需要跨应用读写的文件：组合两个 Kit 的 fd，Threat Protection 读、Data Guard 写。

多条链路可能命中同一文件，因此使用 `Set` 去重，并用状态文件保证幂等。

## 扫描范围

| 通道 | API | 范围 | 周期 | 说明 |
|---|---|---|---|---|
| 目录监控 | `fs.createWatcher` + `fs.listFileSync` | 应用沙箱 `<filesDir>/monitor` | 实时 + 3 秒 | 应用自身的 el2 沙箱 |
| Data Guard 指定目录 | `fileGuard.startFileScanTask(path, cb)` | 上述监控目录 | 3 秒 | `path` 必须传物理路径 |
| Data Guard 公共目录 | `fileGuard.startFileScanTask(CommonDirScanType.MEDIA_ONLY, cb)` | 媒体库可见的公共文件 | 启动后一次 + 默认 60 秒 | 返回公共目录物理路径 |
| Threat Protection 沙箱 | `virusRemediation.scanBundleFiles(SANDBOX, cb)` | 允许扫描的应用 el2 数据目录 | 默认 30 秒 | 不填 `bundleName` 时扫描全部 |
| Threat Protection 安装包 | `scanBundleFiles(BUNDLE, ...)` | 应用安装包目录 | 未启用 | 安装包目录只读，不加密 |

公共目录与跨应用说明：

- Data Guard 的“指定目录”模式要求路径属于服务允许的默认路径范围（如 `/data/service/el2/`、`/data/app/el2/`、`/mnt/hmdfs/`），且必须是物理路径。应用沙箱内看到的 `/data/storage/el2/...` 不是服务侧可解析的路径。
- 公共目录与第三方应用沙箱返回的也是物理路径。应用自身无法直接 `stat` 这些路径，因此通过企业通道完成加密：`virusRemediation.openFile`（读）+ `fileGuard.openFileWrite`（写）+ 双 fd 分块 XOR。
- 修改第三方应用 el2 沙箱文件需要 `ohos.permission.FILE_GUARD_FILE_WRITE`（API 26.0.1 起支持该场景），并需通过 ACL 签名授予。
- 公共目录写回仅覆盖默认路径范围内的用户个人数据目录；外部存储（U 盘等）与安装包目录不支持处置。

### 开始与暂停

- 应用启动后默认运行，界面提供“开始”“暂停”按钮。
- 暂停：停止 fs watcher、轮询、第三方沙箱定时器、公共目录定时器，并停止长时任务；正在写入的当前文件会完成。
- 开始：重建 watcher、重启长时任务，立即补一轮扫描，并按当前间隔恢复定时器。
- 暂停状态只保存在内存中，重启应用后自动运行。

### 扫描间隔

界面提供两个输入框（1–3600 秒）和“应用”按钮：

| 输入框 | 默认值 | 作用 |
|---|---:|---|
| 三方沙箱间隔 | 30 秒 | 重新调度全量 `SANDBOX` 扫描 |
| 公共目录间隔 | 60 秒 | 重新调度 `MEDIA_ONLY` 扫描 |

间隔保存在内存中，应用重启后恢复默认值。“立即扫描”“扫描公共目录”只触发一次手动扫描，不改变自动扫描间隔。

## 加密规格

- 匹配规则：文件 basename 转小写后包含 `scan.to.enc`。
- 算法：固定 key `OhosScanToEnc-2026` 的字节循环异或。
- 就地：按 256 KiB 分块执行 `read → XOR → write`，并 `fsync`；文件长度不变。
  - 沙箱路径：`fileIo.openSync(READ_WRITE)`。
  - 公共目录/第三方沙箱物理路径：`virusRemediation.openFile`（读）+ `fileGuard.openFileWrite`（写）两个 fd 协同。
- 记录：成功后写入 `<filesDir>/scan_state.json`；同一路径、同 size、同 mtime 不会再次加密。
- 解密：使用同一 key 再 XOR 一次即可：

```bash
python3 - <<'PY'
key = b'OhosScanToEnc-2026'
p = 'scan.to.enc.bin'
data = open(p, 'rb').read()
open(p + '.dec', 'wb').write(bytes(b ^ key[i % len(key)] for i, b in enumerate(data)))
PY
```

> 状态文件丢失后重新扫描会对已加密文件再 XOR 一次（等于解密）。生产环境应使用密钥管理系统并持久化加密清单。

## 权限

`entry/src/main/module.json5` 声明：

| 权限 | 级别 / 授权 | 用途 |
|---|---|---|
| `ohos.permission.FILE_GUARD_MANAGER` | system_basic / system_grant（企业应用，需审核） | Data Guard 目录扫描、`openFileWrite` |
| `ohos.permission.SCAN_REMEDIATE_VIRUS` | system_basic / system_grant（安全类应用，需审核） | Threat Protection 沙箱扫描、`openFile` |
| `ohos.permission.FILE_GUARD_FILE_WRITE` | system_basic / system_grant（需审核） | 写第三方应用 el2 沙箱文件 |
| `ohos.permission.KEEP_BACKGROUND_RUNNING` | normal / system_grant | 长时任务 `TASK_KEEPING` |

- 企业 Kit 仅支持 PC/2in1，应用需为调试类型或企业应用。
- `FILE_GUARD_MANAGER`、`SCAN_REMEDIATE_VIRUS`、`FILE_GUARD_FILE_WRITE` 依赖 ACL 授权，需在签名 Profile 中声明。
- 设备未解锁时企业 Kit 可能返回 `1023801001`；路径不在允许范围时返回 `1023802002`。

## 构建与运行

### 环境

- DevEco Studio：支持 HarmonyOS SDK API 26 与 2in1 设备类型
- 目标设备：HarmonyOS 2in1 PC，API 26
- 企业 Kit 需要企业或调试类型应用，并通过 ACL 授予相应权限

### 构建

使用 DevEco Studio 直接构建，或使用命令行：

```bash
hvigorw --no-daemon assembleHap
```

产物：`entry/build/default/outputs/default/entry-default-unsigned.hap`

### 签名

- 可使用 DevEco Studio 自动签名，或使用企业 Profile 手动签名。
- Profile 的 ACL 需包含 `FILE_GUARD_MANAGER`、`SCAN_REMEDIATE_VIRUS`；如需写第三方沙箱，还需 `FILE_GUARD_FILE_WRITE`。
- 正式分发需要企业发布证书。

### 安装与启动

```bash
hdc install -r entry-default-signed.hap
hdc shell aa start -a EntryAbility -b com.example.scantoenc
```

### 验证

在应用沙箱的 `files/monitor` 目录放入文件名包含 `scan.to.enc` 的测试文件，等待 watcher 或定时扫描触发，确认：

- 加密前后文件长度一致；
- 文件内容发生变化；
- 再次 XOR 后内容恢复。

## 代码结构

```text
entry/src/main/ets/
├── entryability/EntryAbility.ets   # 生命周期，创建/销毁扫描引擎
├── pages/Index.ets                 # 状态、日志、开始/暂停、间隔设置、测试文件
└── util/
    ├── ScanEngine.ets              # 后台任务、watcher、扫描链路、状态机
    └── XorCipher.ets               # 分块 XOR 就地加密
```

## 限制与注意事项

- 仅适用于 PC/2in1 + API 26；企业 Kit 需企业或调试类型应用及 ACL 授权。
- 扫描间隔为运行时设置，不持久化；重启应用后恢复 30 秒 / 60 秒。
- 不处理“加密过程中文件被追加或截断”的竞争条件，测试文件应在落盘完成后再触发。
- 公共目录仅覆盖默认路径范围内的用户个人数据目录；外部存储与安装包目录不支持处置。
- 全量 `SANDBOX` 扫描会枚举其他应用的沙箱文件，仅应授权给企业安全或杀毒类应用。
- `scan_state.json` 位于应用沙箱，卸载应用即丢失；重新安装后已加密文件会被再次 XOR。
- 未实现密钥派生与密钥保护，也未实现隔离、恢复、删除等 Threat Protection 处置能力。
- 公共目录写回失败（如外部存储或权限不足）仅记录日志，不影响沙箱加密链路。
