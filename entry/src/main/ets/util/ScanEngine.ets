import { common, wantAgent, WantAgent } from '@kit.AbilityKit';
import { backgroundTaskManager } from '@kit.BackgroundTasksKit';
import { BusinessError, osAccount } from '@kit.BasicServicesKit';
import { fileIo, Watcher, WatchEvent } from '@kit.CoreFileKit';
import { fileGuard } from '@kit.EnterpriseDataGuardKit';
import { virusRemediation } from '@kit.EnterpriseThreatProtectionKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { runFdChildEncrypt } from 'libfdtest.so';
import { xorFileInPlace, xorBetweenFds } from './XorCipher';

const DOMAIN: number = 0xF001;
const TAG: string = 'ScanToEnc';

/** Files whose lower-cased basename contains this marker are encrypted. */
export const FILE_MARKER: string = 'scan.to.enc';
/** Files matching this marker are encrypted by the forked child via IPC-passed fds. */
export const CHILD_MARKER: string = 'scan.to.encchild';
/** Do not touch a file until it has not been modified for this long (ms). */
const STABLE_MS: number = 1500;
const POLL_MS: number = 3000;
const FILE_GUARD_TIMEOUT_MS: number = 8000;
const THREAT_SCAN_TIMEOUT_MS: number = 20000;
const THREAT_OPEN_TIMEOUT_MS: number = 3000;
/** IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE */
const WATCH_EVENTS: number = 0x8 | 0x80 | 0x100;

interface EncryptedRecord {
  path: string;
  size: number;
  mtime: number;
  encryptedAt: number;
}

interface PersistedState {
  version: number;
  records: EncryptedRecord[];
}

export interface EngineSnapshot {
  monitorDir: string;
  running: boolean;
  paused: boolean;
  background: string;
  fileGuardState: string;
  threatState: string;
  cycles: number;
  lastFound: number;
  encryptedTotal: number;
  lastScan: string;
  threatIntervalSec: number;
  threatScans: number;
  threatLastFound: number;
  publicIntervalSec: number;
  publicScans: number;
  publicLastFound: number;
}

/**
 * Background scan engine.
 *
 * Discovery channels:
 *  - direct sandbox listing + inotify watcher on <filesDir>/monitor
 *  - fileGuard.startFileScanTask(path) on the same directory   (Enterprise Data Guard Kit)
 *  - fileGuard.startFileScanTask(CommonDirScanType.MEDIA_ONLY) (public media directories)
 *  - virusRemediation.scanBundleFiles(SANDBOX, ..., bundleName) (Enterprise Threat Protection Kit)
 *
 * Encrypted files are XORed in place with a fixed key. A state file records path/size/mtime so
 * that a file is encrypted exactly once.
 */
export class ScanEngine {
  private static readonly instance: ScanEngine = new ScanEngine();

  static getInstance(): ScanEngine {
    return ScanEngine.instance;
  }

  private context: common.UIAbilityContext | null = null;
  private bundleName: string = '';
  private filesDir: string = '';
  private monitorDir: string = '';
  private physicalMonitorDir: string = '';
  private userId: number = -1;
  private statePath: string = '';
  private running: boolean = false;
  private paused: boolean = false;
  private scanning: boolean = false;
  private pending: boolean = false;
  private publicScanning: boolean = false;
  private backgroundRunning: boolean = false;
  private backgroundState: string = '未启动';
  private fileGuardState: string = '未调用';
  private threatState: string = '未调用';
  private fileGuardOk: boolean = false;
  private fileGuardSupport: boolean = false;
  private threatScanOk: boolean = true;
  private threatOpenOk: boolean = true;
  private threatOpenErrorLogged: boolean = false;
  private cycles: number = 0;
  private lastFound: number = 0;
  private encryptedTotal: number = 0;
  private lastScan: string = '从未';
  private threatIntervalSec: number = 30;
  private threatTimer: number = -1;
  private threatScanning: boolean = false;
  private threatScans: number = 0;
  private threatLastFound: number = 0;
  private publicIntervalSec: number = 60;
  private publicScans: number = 0;
  private publicLastFound: number = 0;
  private guard: fileGuard.FileGuard | null = null;
  private watcher: Watcher | null = null;
  private pollTimer: number = -1;
  private publicTimer: number = -1;
  private debounceTimer: number = -1;
  private retryTimer: number = -1;
  private processing: Set<string> = new Set<string>();
  private records: Map<string, EncryptedRecord> = new Map<string, EncryptedRecord>();
  private logs: string[] = [];

  init(context: common.UIAbilityContext): void {
    if (this.running) {
      return;
    }
    this.context = context;
    this.bundleName = context.abilityInfo.bundleName;
    this.filesDir = context.filesDir;
    this.monitorDir = `${this.filesDir}/monitor`;
    this.statePath = `${this.filesDir}/scan_state.json`;
    try {
      if (!fileIo.accessSync(this.monitorDir)) {
        fileIo.mkdirSync(this.monitorDir, true);
      }
    } catch (e) {
      this.log(`创建监控目录失败: ${this.errMsg(e)}`);
    }
    this.loadState();
    this.running = true;
    this.paused = false;
    this.log(`引擎启动 bundle=${this.bundleName}`);
    this.log(`监控目录: ${this.monitorDir}`);
    this.initFileGuard();
    this.resolvePhysicalDir();
    this.startWatcher();
    this.startBackgroundTask();
    this.pollTimer = setInterval(() => {
      this.scheduleScan('poll', 0);
    }, POLL_MS);
    this.scheduleScan('initial', 800);
    this.scheduleThreatScan(1000);
    this.schedulePublicScan(3000);
  }

  stop(): void {
    if (!this.running) {
      return;
    }
    this.running = false;
    if (this.pollTimer >= 0) {
      clearInterval(this.pollTimer);
      this.pollTimer = -1;
    }
    if (this.publicTimer >= 0) {
      clearTimeout(this.publicTimer);
      this.publicTimer = -1;
    }
    if (this.threatTimer >= 0) {
      clearTimeout(this.threatTimer);
      this.threatTimer = -1;
    }
    this.clearDebounce();
    if (this.watcher !== null) {
      try {
        this.watcher.stop();
      } catch (e) {
        this.log(`停止 watcher 失败: ${this.errMsg(e)}`);
      }
      this.watcher = null;
    }
    const ctx = this.context;
    if (ctx !== null && this.backgroundRunning) {
      backgroundTaskManager.stopBackgroundRunning(ctx).catch((e: BusinessError) => {
        this.log(`停止长时任务失败: ${this.errMsg(e)}`);
      });
      this.backgroundRunning = false;
    }
    this.log('引擎已停止');
  }

  isActive(): boolean {
    return this.running && !this.paused;
  }

  pause(): void {
    if (!this.running || this.paused) {
      return;
    }
    this.paused = true;
    this.clearDebounce();
    if (this.pollTimer >= 0) {
      clearInterval(this.pollTimer);
      this.pollTimer = -1;
    }
    if (this.publicTimer >= 0) {
      clearTimeout(this.publicTimer);
      this.publicTimer = -1;
    }
    if (this.threatTimer >= 0) {
      clearTimeout(this.threatTimer);
      this.threatTimer = -1;
    }
    if (this.watcher !== null) {
      try {
        this.watcher.stop();
      } catch (e) {
        this.log(`暂停时停止 watcher 失败: ${this.errMsg(e)}`);
      }
      this.watcher = null;
    }
    const ctx = this.context;
    if (ctx !== null && this.backgroundRunning) {
      backgroundTaskManager.stopBackgroundRunning(ctx).catch((e: BusinessError) => {
        this.log(`暂停时长时任务停止失败: ${this.errMsg(e)}`);
      });
      this.backgroundRunning = false;
    }
    this.backgroundState = '已暂停';
    this.log('引擎已暂停');
  }

  resume(): void {
    if (!this.running || !this.paused) {
      return;
    }
    this.paused = false;
    this.log('引擎已恢复');
    this.startWatcher();
    this.startBackgroundTask();
    this.pollTimer = setInterval(() => {
      this.scheduleScan('poll', 0);
    }, POLL_MS);
    this.scheduleScan('resume', 300);
    this.scheduleThreatScan(1000);
    this.schedulePublicScan(3000);
  }

  requestScan(reason: string): void {
    if (this.paused) {
      return;
    }
    this.scheduleScan(reason, 0);
  }

  requestPublicScan(): void {
    if (this.paused) {
      return;
    }
    this.scanPublic().catch((e: Object) => {
      this.log(`公共目录扫描异常: ${this.errMsg(e)}`);
    });
  }

  getThreatScanInterval(): number {
    return this.threatIntervalSec;
  }

  getPublicScanInterval(): number {
    return this.publicIntervalSec;
  }

  /** Sets the public-directory scan interval, in seconds. Range [1, 3600]. */
  setPublicScanInterval(seconds: number): number {
    let value: number = Math.floor(seconds);
    if (!(value >= 1)) {
      value = 1;
    }
    if (value > 3600) {
      value = 3600;
    }
    this.publicIntervalSec = value;
    this.log(`公共目录扫描间隔调整为 ${value}s`);
    if (this.running) {
      this.schedulePublicScan(value * 1000);
    }
    return value;
  }

  /** Sets the full third-party sandbox scan interval, in seconds. Range [1, 3600]. */
  setThreatScanInterval(seconds: number): number {
    let value: number = Math.floor(seconds);
    if (!(value >= 1)) {
      value = 1;
    }
    if (value > 3600) {
      value = 3600;
    }
    this.threatIntervalSec = value;
    this.log(`三方沙箱扫描间隔调整为 ${value}s`);
    if (this.running) {
      this.scheduleThreatScan(value * 1000);
    }
    return value;
  }

  getSnapshot(): EngineSnapshot {
    const snapshot: EngineSnapshot = {
      monitorDir: this.monitorDir,
      running: this.running,
      paused: this.paused,
      background: this.backgroundState,
      fileGuardState: this.fileGuardState,
      threatState: this.threatState,
      cycles: this.cycles,
      lastFound: this.lastFound,
      encryptedTotal: this.encryptedTotal,
      lastScan: this.lastScan,
      threatIntervalSec: this.threatIntervalSec,
      threatScans: this.threatScans,
      threatLastFound: this.threatLastFound,
      publicIntervalSec: this.publicIntervalSec,
      publicScans: this.publicScans,
      publicLastFound: this.publicLastFound
    };
    return snapshot;
  }

  getLogText(): string {
    return this.logs.join('\n');
  }

  getEncryptedRecords(): EncryptedRecord[] {
    const result: EncryptedRecord[] = [];
    this.records.forEach((record: EncryptedRecord) => {
      result.push(record);
    });
    return result;
  }

  /** Creates a demo file whose name matches the marker. */
  createDemoFile(): string {
    const path = `${this.monitorDir}/demo-${Date.now()}-scan.to.enc.txt`;
    try {
      const file = fileIo.openSync(path,
        fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
      try {
        fileIo.writeSync(file.fd, `ScanToEnc demo file\nmarker=scan.to.enc\ntime=${new Date().toString()}\n`);
      } finally {
        fileIo.closeSync(file.fd);
      }
      this.log(`已生成待加密文件: ${path}`);
    } catch (e) {
      this.log(`生成测试文件失败: ${this.errMsg(e)}`);
    }
    this.scheduleScan('demo', 300);
    return path;
  }

  private initFileGuard(): void {
    try {
      this.guard = new fileGuard.FileGuard();
      this.fileGuardSupport = this.guard.isFileGuardSupported();
      this.fileGuardOk = this.fileGuardSupport;
      this.fileGuardState = this.fileGuardSupport ? '支持，待扫描' : '设备不支持';
      this.log(`FileGuard 支持: ${this.fileGuardSupport}`);
    } catch (e) {
      this.guard = null;
      this.fileGuardOk = false;
      this.fileGuardState = `初始化失败: ${this.errMsg(e)}`;
      this.log(`FileGuard 初始化失败: ${this.errMsg(e)}`);
    }
  }

  private resolvePhysicalDir(): void {
    osAccount.getAccountManager().getOsAccountLocalId().then((id: number) => {
      this.userId = id;
      const prefix = '/data/storage/el2/base';
      if (this.monitorDir.startsWith(prefix)) {
        const rel = this.monitorDir.substring(prefix.length);
        this.physicalMonitorDir = `/data/app/el2/${id}/base/${this.bundleName}${rel}`;
        this.log(`物理监控目录(user=${id}): ${this.physicalMonitorDir}`);
        this.fileGuardOk = this.fileGuardSupport;
      }
    }).catch((e: BusinessError) => {
      this.log(`获取用户ID失败，FileGuard 指定目录扫描不可用: ${this.errMsg(e)}`);
    });
  }

  /** Maps a sandbox path of this app to the physical el2 path (needed by enterprise services). */
  private toPhysicalPath(path: string): string {
    const prefix = '/data/storage/el2/base';
    if (path.startsWith(prefix) && this.userId >= 0) {
      return `/data/app/el2/${this.userId}/base/${this.bundleName}${path.substring(prefix.length)}`;
    }
    return path;
  }

  /** Maps a physical el2 path of this app back to the path visible inside the sandbox. */
  private normalizePath(path: string): string {
    const token = `/base/${this.bundleName}/`;
    const index = path.indexOf(token);
    if (index >= 0) {
      return `/data/storage/el2/base/${path.substring(index + token.length)}`;
    }
    return path;
  }

  private startWatcher(): void {
    if (this.watcher !== null) {
      return;
    }
    try {
      this.watcher = fileIo.createWatcher(this.monitorDir, WATCH_EVENTS, (event: WatchEvent) => {
        this.log(`watcher event=0x${event.event.toString(16)} file=${event.fileName}`);
        this.scheduleScan('watcher', 600);
      });
      this.watcher.start();
      this.log('目录 watcher 已启动');
    } catch (e) {
      this.watcher = null;
      this.log(`watcher 启动失败，仅依赖轮询: ${this.errMsg(e)}`);
    }
  }

  private startBackgroundTask(): void {
    const ctx = this.context;
    if (ctx === null || this.backgroundRunning) {
      return;
    }
    const info: wantAgent.WantAgentInfo = {
      wants: [
        {
          bundleName: this.bundleName,
          abilityName: 'EntryAbility'
        }
      ],
      actionType: wantAgent.OperationType.START_ABILITY,
      requestCode: 1,
      actionFlags: [wantAgent.WantAgentFlags.UPDATE_PRESENT_FLAG]
    };
    wantAgent.getWantAgent(info).then((agent: WantAgent) => {
      if (ctx === null) {
        return;
      }
      backgroundTaskManager.startBackgroundRunning(ctx,
        backgroundTaskManager.BackgroundMode.TASK_KEEPING, agent).then(() => {
        this.backgroundRunning = true;
        this.backgroundState = 'TASK_KEEPING 已启动';
        this.log('长时任务已启动 (TASK_KEEPING)');
      }).catch((e: BusinessError) => {
        this.backgroundState = `启动失败: ${this.errMsg(e)}`;
        this.log(`长时任务启动失败: ${this.errMsg(e)}`);
      });
    }).catch((e: BusinessError) => {
      this.backgroundState = `WantAgent 失败: ${this.errMsg(e)}`;
      this.log(`获取 WantAgent 失败: ${this.errMsg(e)}`);
    });
  }

  private scheduleScan(reason: string, delayMs: number): void {
    if (!this.running || this.paused) {
      return;
    }
    this.clearDebounce();
    this.debounceTimer = setTimeout(() => {
      this.debounceTimer = -1;
      this.scanAll(reason).catch((e: Object) => {
        this.log(`扫描异常(${reason}): ${this.errMsg(e)}`);
      });
    }, delayMs);
  }

  private clearDebounce(): void {
    if (this.debounceTimer >= 0) {
      clearTimeout(this.debounceTimer);
      this.debounceTimer = -1;
    }
  }

  private async scanAll(reason: string): Promise<void> {
    if (!this.running || this.paused) {
      return;
    }
    if (this.scanning) {
      this.pending = true;
      return;
    }
    this.scanning = true;
    const found: Set<string> = new Set<string>();
    try {
      this.collectMonitorDir(found);
      await this.collectFileGuardSpecified(found);
      this.lastFound = found.size;
      if (found.size > 0) {
        this.log(`扫描(${reason}) 发现 ${found.size} 个文件`);
      }
      await this.processFound(found, reason);
      this.cycles++;
      this.lastScan = this.nowTime();
    } catch (e) {
      this.log(`扫描失败(${reason}): ${this.errMsg(e)}`);
    } finally {
      this.scanning = false;
      if (this.pending) {
        this.pending = false;
        this.scheduleScan('pending', 200);
      }
    }
  }

  private collectMonitorDir(found: Set<string>): void {
    try {
      const entries: string[] = fileIo.listFileSync(this.monitorDir, { recursion: true });
      for (let i = 0; i < entries.length; i++) {
        const rel = entries[i];
        if (rel.startsWith('/')) {
          found.add(this.monitorDir + rel);
        } else {
          found.add(`${this.monitorDir}/${rel}`);
        }
      }
    } catch (e) {
      this.log(`列举监控目录失败: ${this.errMsg(e)}`);
    }
  }

  private async collectFileGuardSpecified(found: Set<string>): Promise<void> {
    if (!this.fileGuardOk || this.guard === null) {
      return;
    }
    try {
      const count = await this.fileGuardScan(found, false);
      this.fileGuardState = `指定目录扫描成功(${count})`;
    } catch (e) {
      this.fileGuardState = `指定目录失败: ${this.errMsg(e)}`;
      this.log(`fileGuard 指定目录扫描失败: ${this.errMsg(e)}`);
      this.fileGuardOk = false;
      this.scheduleFileGuardRetry();
    }
  }

  private scheduleThreatScan(delayMs: number): void {
    if (this.threatTimer >= 0) {
      clearTimeout(this.threatTimer);
      this.threatTimer = -1;
    }
    if (!this.running || this.paused || !this.threatScanOk) {
      return;
    }
    this.threatTimer = setTimeout(() => {
      this.threatTimer = -1;
      this.runThreatScan().catch((e: Object) => {
        this.log(`三方沙箱扫描异常: ${this.errMsg(e)}`);
        if (this.running) {
          this.scheduleThreatScan(this.threatIntervalSec * 1000);
        }
      });
    }, delayMs);
  }

  private async runThreatScan(): Promise<void> {
    if (!this.running || this.paused || !this.threatScanOk || this.threatScanning) {
      return;
    }
    this.threatScanning = true;
    const found: Set<string> = new Set<string>();
    try {
      await this.collectThreatSandbox(found);
      this.threatScans++;
      this.threatLastFound = found.size;
      if (found.size > 0) {
        this.log(`三方沙箱扫描 #${this.threatScans} 发现 ${found.size} 个文件`);
      }
      await this.processFound(found, 'threat');
      this.lastScan = this.nowTime();
    } catch (e) {
      this.log(`三方沙箱扫描失败: ${this.errMsg(e)}`);
    } finally {
      this.threatScanning = false;
      if (this.running && !this.paused && this.threatScanOk) {
        this.scheduleThreatScan(this.threatIntervalSec * 1000);
      }
    }
  }

  private async collectThreatSandbox(found: Set<string>): Promise<void> {
    if (!this.threatScanOk) {
      return;
    }
    try {
      await this.threatScan(found);
      this.threatState = 'SANDBOX 全量扫描成功';
    } catch (e) {
      this.threatState = `SANDBOX 失败: ${this.errMsg(e)}`;
      this.log(`scanBundleFiles 失败: ${this.errMsg(e)}`);
      const be = e as BusinessError;
      if (be !== undefined && be.code === 201) {
        this.threatScanOk = false;
      }
    }
  }

  private fileGuardScan(found: Set<string>, publicScan: boolean): Promise<number> {
    return new Promise<number>((resolve, reject) => {
      const guard = this.guard;
      if (guard === null) {
        reject(new Error('FileGuard 不可用'));
        return;
      }
      let finished: boolean = false;
      const timer = setTimeout(() => {
        if (!finished) {
          finished = true;
          reject(new Error('startFileScanTask 超时'));
        }
      }, FILE_GUARD_TIMEOUT_MS);
      const callback: fileGuard.ScanFileCallback = {
        onReceiveFileList: (files: string[]): void => {
          for (let i = 0; i < files.length; i++) {
            found.add(this.normalizePath(files[i]));
          }
        },
        onTaskCompleted: (count: number): void => {
          if (finished) {
            return;
          }
          finished = true;
          clearTimeout(timer);
          resolve(count);
        }
      };
      try {
        if (publicScan) {
          guard.startFileScanTask(fileGuard.CommonDirScanType.MEDIA_ONLY, callback, 100);
        } else if (this.physicalMonitorDir !== '') {
          guard.startFileScanTask(this.physicalMonitorDir, callback, 100);
        } else {
          guard.startFileScanTask(this.monitorDir, callback, 100);
        }
      } catch (e) {
        if (!finished) {
          finished = true;
          clearTimeout(timer);
          reject(e);
        }
      }
    });
  }

  private scheduleFileGuardRetry(): void {
    if (this.retryTimer >= 0) {
      return;
    }
    this.retryTimer = setTimeout(() => {
      this.retryTimer = -1;
      this.fileGuardOk = this.fileGuardSupport;
    }, 60000);
  }

  private threatScan(found: Set<string>): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      let finished: boolean = false;
      const timer = setTimeout(() => {
        if (!finished) {
          finished = true;
          reject(new Error('scanBundleFiles 超时'));
        }
      }, THREAT_SCAN_TIMEOUT_MS);
      const callback: virusRemediation.ScanCallback = {
        onReceive: (paths: string[]): void => {
          for (let i = 0; i < paths.length; i++) {
            found.add(this.normalizePath(paths[i]));
          }
        },
        onComplete: (): void => {
          if (finished) {
            return;
          }
          finished = true;
          clearTimeout(timer);
          resolve();
        },
        onError: (code: number, message: string): void => {
          if (finished) {
            return;
          }
          finished = true;
          clearTimeout(timer);
          reject(new Error(`code=${code} message=${message}`));
        }
      };
      try {
        virusRemediation.scanBundleFiles(virusRemediation.ScanTargetType.SANDBOX,
          callback, undefined, 200);
      } catch (e) {
        if (!finished) {
          finished = true;
          clearTimeout(timer);
          reject(e);
        }
      }
    });
  }

  private schedulePublicScan(delayMs: number): void {
    if (this.publicTimer >= 0) {
      clearTimeout(this.publicTimer);
      this.publicTimer = -1;
    }
    if (!this.running || this.paused) {
      return;
    }
    this.publicTimer = setTimeout(() => {
      this.publicTimer = -1;
      this.runPublicCycle().catch((e: Object) => {
        this.log(`公共目录扫描异常: ${this.errMsg(e)}`);
        if (this.running) {
          this.schedulePublicScan(this.publicIntervalSec * 1000);
        }
      });
    }, delayMs);
  }

  private async runPublicCycle(): Promise<void> {
    try {
      await this.scanPublic();
    } catch (e) {
      this.log(`公共目录扫描失败: ${this.errMsg(e)}`);
    } finally {
      if (this.running && !this.paused) {
        this.schedulePublicScan(this.publicIntervalSec * 1000);
      }
    }
  }

  private async scanPublic(): Promise<void> {
    if (!this.running || this.paused || !this.fileGuardOk || this.guard === null) {
      return;
    }
    if (this.publicScanning) {
      return;
    }
    this.publicScanning = true;
    const found: Set<string> = new Set<string>();
    try {
      const count = await this.fileGuardScan(found, true);
      this.publicScans++;
      this.publicLastFound = found.size;
      this.fileGuardState = `公共目录扫描成功(${count})`;
      this.log(`公共目录扫描完成，返回 ${count} 个文件`);
      await this.processFound(found, 'public');
      this.lastScan = this.nowTime();
    } catch (e) {
      this.fileGuardState = `公共目录失败: ${this.errMsg(e)}`;
      this.log(`公共目录扫描失败: ${this.errMsg(e)}`);
    } finally {
      this.publicScanning = false;
    }
  }

  private async processFound(found: Set<string>, reason: string): Promise<void> {
    if (this.paused) {
      return;
    }
    const paths: string[] = [];
    found.forEach((path: string) => {
      if (this.nameMatches(path)) {
        paths.push(path);
      }
    });
    for (let i = 0; i < paths.length; i++) {
      if (this.paused) {
        return;
      }
      await this.maybeEncrypt(paths[i], reason);
    }
  }

  private nameMatches(path: string): boolean {
    const base = path.substring(path.lastIndexOf('/') + 1);
    return base.toLowerCase().includes(FILE_MARKER);
  }

  private childMatches(path: string): boolean {
    const base = path.substring(path.lastIndexOf('/') + 1);
    return base.toLowerCase().includes(CHILD_MARKER);
  }

  private async maybeEncrypt(path: string, reason: string): Promise<void> {
    if (this.paused || !this.nameMatches(path) || this.processing.has(path)) {
      return;
    }
    if (this.childMatches(path)) {
      await this.maybeEncryptViaChild(path, reason);
      return;
    }
    let stat: fileIo.Stat;
    try {
      stat = fileIo.statSync(path);
    } catch (e) {
      // Public-directory paths returned by fileGuard are physical paths outside this app's namespace.
      // Fall back to the enterprise read/write fd pair (Threat Kit + Data Guard).
      await this.maybeEncryptViaKits(path, reason);
      return;
    }
    if (!stat.isFile()) {
      return;
    }
    if (stat.size === 0) {
      this.log(`空文件跳过 ${path}`);
      return;
    }
    const record = this.records.get(path);
    if (record !== undefined && record.size === stat.size && record.mtime === stat.mtime) {
      return;
    }
    const ageMs = Date.now() - stat.mtime * 1000;
    if (ageMs < STABLE_MS) {
      this.log(`等待文件稳定 ${path} (age=${ageMs}ms)`);
      return;
    }
    this.processing.add(path);
    try {
      const scanned = await this.scanFileContent(path, stat.size);
      const newMtime = xorFileInPlace(path, stat.size);
      const newStat = fileIo.statSync(path);
      const newRecord: EncryptedRecord = {
        path: path,
        size: newStat.size,
        mtime: newStat.mtime,
        encryptedAt: Date.now()
      };
      this.records.set(path, newRecord);
      this.saveState();
      this.encryptedTotal++;
      this.log(`已 XOR 加密(${reason}) ${path} size=${stat.size} scan=${scanned} mtime=${newMtime}`);
    } catch (e) {
      this.log(`加密失败 ${path}: ${this.errMsg(e)}`);
    } finally {
      this.processing.delete(path);
    }
  }

  /**
   * `scan.to.encchild` path: open read/write fds, pass them to the forked child over
   * SCM_RIGHTS, and let the child perform the full-file XOR. Own-sandbox paths use
   * fileIo fds; physical paths of other apps use Threat read fd + Data Guard write fd.
   */
  private async maybeEncryptViaChild(path: string, reason: string): Promise<void> {
    if (this.paused || !this.childMatches(path) || this.processing.has(path)) {
      return;
    }
    this.processing.add(path);
    let readFd: number = -1;
    let writeFd: number = -1;
    try {
      let size: number = -1;
      let mtime: number = 0;
      let kitRoute: boolean = false;
      let statFailed: boolean = false;
      try {
        const stat = fileIo.statSync(path);
        if (!stat.isFile()) {
          return;
        }
        size = stat.size;
        mtime = stat.mtime;
      } catch (e) {
        statFailed = true;
      }

      if (statFailed) {
        const guard = this.guard;
        if (guard === null) {
          this.log(`无法访问文件且 FileGuard 不可用: ${path}`);
          return;
        }
        kitRoute = true;
        const physical = this.toPhysicalPath(path);
        readFd = await this.withTimeout(virusRemediation.openFile(physical),
          THREAT_OPEN_TIMEOUT_MS, 'openFile');
        const fdStat = fileIo.statSync(readFd);
        if (!fdStat.isFile()) {
          return;
        }
        size = fdStat.size;
        mtime = fdStat.mtime;
      }

      if (size <= 0) {
        this.log(`空文件跳过(子进程) ${path}`);
        return;
      }
      const record = this.records.get(path);
      if (record !== undefined && record.size === size && record.mtime === mtime) {
        return;
      }
      const ageMs = Date.now() - mtime * 1000;
      if (ageMs < STABLE_MS) {
        this.log(`等待文件稳定(子进程) ${path} (age=${ageMs}ms)`);
        return;
      }

      if (kitRoute) {
        const guard = this.guard;
        if (guard === null) {
          return;
        }
        writeFd = await this.withTimeout(guard.openFileWrite(this.toPhysicalPath(path)),
          THREAT_OPEN_TIMEOUT_MS, 'openFileWrite');
      } else {
        readFd = fileIo.openSync(path, fileIo.OpenMode.READ_ONLY).fd;
        writeFd = fileIo.openSync(path, fileIo.OpenMode.WRITE_ONLY).fd;
      }

      const result: string = runFdChildEncrypt(readFd, writeFd, size, path);
      const ok: boolean = result.includes('stage=5') && result.includes('exit=0') &&
        !result.includes('timeout=1') &&
        result.includes(`read=${size} `) && result.includes(`write=${size} `);
      if (!ok) {
        this.log(`子进程加密未完成(${reason}) ${path}: ${result}`);
        return;
      }
      const newStat = fileIo.statSync(writeFd);
      const newRecord: EncryptedRecord = {
        path: path,
        size: newStat.size,
        mtime: newStat.mtime,
        encryptedAt: Date.now()
      };
      this.records.set(path, newRecord);
      this.saveState();
      this.encryptedTotal++;
      this.log(`子进程 XOR 加密(${reason}) ${path} size=${size} result=${result}`);
    } catch (e) {
      this.log(`子进程加密失败 ${path}: ${this.errMsg(e)}`);
    } finally {
      if (readFd >= 0) {
        try {
          fileIo.closeSync(readFd);
        } catch (e) {
          this.log(`关闭子进程读 fd 失败: ${this.errMsg(e)}`);
        }
      }
      if (writeFd >= 0) {
        try {
          fileIo.closeSync(writeFd);
        } catch (e) {
          this.log(`关闭子进程写 fd 失败: ${this.errMsg(e)}`);
        }
      }
      this.processing.delete(path);
    }
  }

  private async maybeEncryptViaKits(path: string, reason: string): Promise<void> {
    const guard = this.guard;
    if (guard === null) {
      this.log(`无法访问文件且 FileGuard 不可用: ${path}`);
      return;
    }
    this.processing.add(path);
    let readFd: number = -1;
    let writeFd: number = -1;
    try {
      readFd = await this.withTimeout(virusRemediation.openFile(this.toPhysicalPath(path)),
        THREAT_OPEN_TIMEOUT_MS, 'openFile');
      const stat = fileIo.statSync(readFd);
      if (!stat.isFile()) {
        return;
      }
      if (stat.size === 0) {
        this.log(`空文件跳过(企业通道) ${path}`);
        return;
      }
      const record = this.records.get(path);
      if (record !== undefined && record.size === stat.size && record.mtime === stat.mtime) {
        return;
      }
      const ageMs = Date.now() - stat.mtime * 1000;
      if (ageMs < STABLE_MS) {
        this.log(`等待文件稳定 ${path} (age=${ageMs}ms)`);
        return;
      }
      writeFd = await this.withTimeout(guard.openFileWrite(this.toPhysicalPath(path)),
        THREAT_OPEN_TIMEOUT_MS, 'openFileWrite');
      const written = xorBetweenFds(readFd, writeFd, stat.size);
      const newStat = fileIo.statSync(writeFd);
      const newRecord: EncryptedRecord = {
        path: path,
        size: newStat.size,
        mtime: newStat.mtime,
        encryptedAt: Date.now()
      };
      this.records.set(path, newRecord);
      this.saveState();
      this.encryptedTotal++;
      this.log(`已 XOR 加密(${reason}) ${path} size=${stat.size} written=${written} via=openFile+openFileWrite`);
    } catch (e) {
      this.log(`加密失败(企业通道) ${path}: ${this.errMsg(e)}`);
    } finally {
      if (readFd >= 0) {
        try {
          fileIo.closeSync(readFd);
        } catch (e) {
          this.log(`关闭读 fd 失败: ${this.errMsg(e)}`);
        }
      }
      if (writeFd >= 0) {
        try {
          fileIo.closeSync(writeFd);
        } catch (e) {
          this.log(`关闭写 fd 失败: ${this.errMsg(e)}`);
        }
      }
      this.processing.delete(path);
    }
  }

  /** Reads the file through virusRemediation.openFile (threat kit) first, falling back to fileIo. */
  private async scanFileContent(path: string, size: number): Promise<number> {
    let fd: number = -1;
    if (this.threatOpenOk) {
      try {
        fd = await this.withTimeout(virusRemediation.openFile(this.toPhysicalPath(path)), THREAT_OPEN_TIMEOUT_MS, 'openFile');
        this.threatState = 'openFile 成功';
      } catch (e) {
        fd = -1;
        const be = e as BusinessError;
        if (be !== undefined && be.code === 201) {
          this.threatOpenOk = false;
          this.threatState = 'openFile 权限不足';
          this.log(`virusRemediation.openFile 权限不足，改用 fileIo: ${this.errMsg(e)}`);
        } else if (!this.threatOpenErrorLogged) {
          this.threatOpenErrorLogged = true;
          this.threatState = `openFile 失败: ${this.errMsg(e)}`;
          this.log(`virusRemediation.openFile 调用失败，改用 fileIo: ${this.errMsg(e)}`);
        }
      }
    }
    let fallback: boolean = false;
    if (fd < 0) {
      try {
        fd = fileIo.openSync(path, fileIo.OpenMode.READ_ONLY).fd;
        fallback = true;
      } catch (e) {
        throw new Error(`无法打开文件读取: ${this.errMsg(e)}`);
      }
    }
    try {
      const buffer: ArrayBuffer = new ArrayBuffer(64 * 1024);
      let total: number = 0;
      while (total < size) {
        const want: number = Math.min(buffer.byteLength, size - total);
        const read: number = fileIo.readSync(fd, buffer, { offset: total, length: want });
        if (read <= 0) {
          break;
        }
        total += read;
      }
      if (!fallback) {
        this.log(`扫描内容 ${path} bytes=${total} via=virusRemediation.openFile`);
      }
      return total;
    } finally {
      fileIo.closeSync(fd);
    }
  }

  private withTimeout<T>(promise: Promise<T>, ms: number, what: string): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      let finished: boolean = false;
      const timer = setTimeout(() => {
        if (!finished) {
          finished = true;
          reject(new Error(`${what} 超时`));
        }
      }, ms);
      promise.then((value: T) => {
        if (!finished) {
          finished = true;
          clearTimeout(timer);
          resolve(value);
        }
      }).catch((e: Object) => {
        if (!finished) {
          finished = true;
          clearTimeout(timer);
          reject(e);
        }
      });
    });
  }

  private loadState(): void {
    try {
      if (!fileIo.accessSync(this.statePath)) {
        return;
      }
      const text = fileIo.readTextSync(this.statePath);
      const parsed = JSON.parse(text) as PersistedState;
      const list = parsed.records;
      if (Array.isArray(list)) {
        for (let i = 0; i < list.length; i++) {
          const record = list[i];
          this.records.set(record.path, record);
        }
      }
      this.log(`已加载加密状态 ${this.records.size} 条`);
    } catch (e) {
      this.log(`加载状态失败: ${this.errMsg(e)}`);
    }
  }

  private saveState(): void {
    try {
      const list: EncryptedRecord[] = [];
      this.records.forEach((record: EncryptedRecord) => {
        list.push(record);
      });
      const state: PersistedState = {
        version: 1,
        records: list
      };
      const file = fileIo.openSync(this.statePath,
        fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
      try {
        fileIo.writeSync(file.fd, JSON.stringify(state));
        fileIo.fsyncSync(file.fd);
      } finally {
        fileIo.closeSync(file.fd);
      }
    } catch (e) {
      this.log(`保存状态失败: ${this.errMsg(e)}`);
    }
  }

  private log(message: string): void {
    const line = `${this.nowTime()} ${message}`;
    this.logs.push(line);
    if (this.logs.length > 120) {
      this.logs.shift();
    }
    hilog.info(DOMAIN, TAG, '%{public}s', line);
  }

  private nowTime(): string {
    return new Date().toTimeString().substring(0, 8);
  }

  private errMsg(error: Object): string {
    const be = error as BusinessError;
    if (be !== undefined && be.code !== undefined) {
      return `code=${be.code} message=${be.message}`;
    }
    return `${error}`;
  }
}


export const scanEngine: ScanEngine = ScanEngine.getInstance();
