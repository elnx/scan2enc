import { scanEngine, FILE_MARKER, CHILD_MARKER } from '../util/ScanEngine';

const REFRESH_MS: number = 1000;

@Entry
@ComponentV2
struct Index {
  @Local monitorDir: string = '';
  @Local runningText: string = '未启动';
  @Local paused: boolean = false;
  @Local running: boolean = false;
  @Local backgroundText: string = '-';
  @Local fileGuardText: string = '-';
  @Local threatText: string = '-';
  @Local cyclesText: string = '0';
  @Local foundText: string = '0';
  @Local encryptedText: string = '0';
  @Local lastScanText: string = '-';
  @Local recordsText: string = '无';
  @Local logText: string = '';
  @Local threatIntervalLabel: string = '30';
  @Local publicIntervalLabel: string = '60';
  @Local threatScansText: string = '0';
  @Local threatFoundText: string = '0';
  @Local publicScansText: string = '0';
  @Local publicFoundText: string = '0';
  @Local threatIntervalInput: string = '30';
  @Local publicIntervalInput: string = '60';
  private timerId: number = -1;

  aboutToAppear(): void {
    const snapshot = scanEngine.getSnapshot();
    this.threatIntervalInput = `${snapshot.threatIntervalSec}`;
    this.publicIntervalInput = `${snapshot.publicIntervalSec}`;
    this.refresh();
    this.timerId = setInterval(() => {
      this.refresh();
    }, REFRESH_MS);
  }

  aboutToDisappear(): void {
    if (this.timerId >= 0) {
      clearInterval(this.timerId);
      this.timerId = -1;
    }
  }

  private refresh(): void {
    const snapshot = scanEngine.getSnapshot();
    this.monitorDir = snapshot.monitorDir;
    this.running = snapshot.running;
    this.paused = snapshot.paused;
    this.runningText = !snapshot.running ? '未启动' : (snapshot.paused ? '已暂停' : '运行中');
    this.backgroundText = snapshot.background;
    this.fileGuardText = snapshot.fileGuardState;
    this.threatText = snapshot.threatState;
    this.cyclesText = `${snapshot.cycles}`;
    this.foundText = `${snapshot.lastFound}`;
    this.encryptedText = `${snapshot.encryptedTotal}`;
    this.lastScanText = snapshot.lastScan;
    this.threatIntervalLabel = `${snapshot.threatIntervalSec}`;
    this.publicIntervalLabel = `${snapshot.publicIntervalSec}`;
    this.threatScansText = `${snapshot.threatScans}`;
    this.threatFoundText = `${snapshot.threatLastFound}`;
    this.publicScansText = `${snapshot.publicScans}`;
    this.publicFoundText = `${snapshot.publicLastFound}`;
    this.logText = scanEngine.getLogText();
    const records = scanEngine.getEncryptedRecords();
    if (records.length === 0) {
      this.recordsText = '无';
    } else {
      const lines: string[] = [];
      const start = Math.max(0, records.length - 5);
      for (let i = records.length - 1; i >= start; i--) {
        const record = records[i];
        lines.push(`${new Date(record.encryptedAt).toTimeString().substring(0, 8)}  ${record.path}  (${record.size}B)`);
      }
      this.recordsText = lines.join('\n');
    }
  }

  private applyThreatInterval(): void {
    const text = this.threatIntervalInput.trim();
    if (!/^\d+$/.test(text)) {
      this.threatIntervalInput = this.threatIntervalLabel;
      return;
    }
    const applied = scanEngine.setThreatScanInterval(parseInt(text, 10));
    this.threatIntervalInput = `${applied}`;
    this.refresh();
  }

  private applyPublicInterval(): void {
    const text = this.publicIntervalInput.trim();
    if (!/^\d+$/.test(text)) {
      this.publicIntervalInput = this.publicIntervalLabel;
      return;
    }
    const applied = scanEngine.setPublicScanInterval(parseInt(text, 10));
    this.publicIntervalInput = `${applied}`;
    this.refresh();
  }

  build() {
    Column() {
      Text('ScanToEnc')
        .fontSize(26)
        .fontWeight(FontWeight.Bold)
        .fontFamily('HarmonyHeiTi')
        .width('100%')

      Text(`后台监控 + 扫描新落盘文件；文件名包含 "${CHILD_MARKER}" 时由子进程通过 fd 加密，包含 "${FILE_MARKER}" 时本地加密`)
        .fontSize(13)
        .fontColor('#666666')
        .fontFamily('HarmonyHeiTi')
        .width('100%')
        .margin({ top: 4, bottom: 10 })

      Column() {
        Row() {
          Text('引擎').fontSize(13).width(96).fontColor('#666666')
          Text(this.runningText).fontSize(13)
        }.width('100%')
        Row() {
          Text('长时任务').fontSize(13).width(96).fontColor('#666666')
          Text(this.backgroundText).fontSize(13).layoutWeight(1)
        }.width('100%').margin({ top: 4 })
        Row() {
          Text('Data Guard').fontSize(13).width(96).fontColor('#666666')
          Text(this.fileGuardText).fontSize(13).layoutWeight(1)
        }.width('100%').margin({ top: 4 })
        Row() {
          Text('Threat Kit').fontSize(13).width(96).fontColor('#666666')
          Text(this.threatText).fontSize(13).layoutWeight(1)
        }.width('100%').margin({ top: 4 })
        Row() {
          Text('沙箱扫描').fontSize(13).width(96).fontColor('#666666')
          Text(`每 ${this.threatIntervalLabel}s · ${this.threatScansText} 轮 · 上轮 ${this.threatFoundText} 个`).fontSize(13)
        }.width('100%').margin({ top: 4 })
        Row() {
          Text('公共扫描').fontSize(13).width(96).fontColor('#666666')
          Text(`每 ${this.publicIntervalLabel}s · ${this.publicScansText} 轮 · 上轮 ${this.publicFoundText} 个`).fontSize(13)
        }.width('100%').margin({ top: 4 })
        Row() {
          Text('监控/发现').fontSize(13).width(96).fontColor('#666666')
          Text(`${this.cyclesText} 轮 / 上轮 ${this.foundText} 个文件`).fontSize(13)
        }.width('100%').margin({ top: 4 })
        Row() {
          Text('本次加密').fontSize(13).width(96).fontColor('#666666')
          Text(`${this.encryptedText} 个文件`).fontSize(13)
        }.width('100%').margin({ top: 4 })
        Row() {
          Text('上次扫描').fontSize(13).width(96).fontColor('#666666')
          Text(this.lastScanText).fontSize(13)
        }.width('100%').margin({ top: 4 })
      }
      .width('100%')
      .padding(12)
      .backgroundColor('#F2F2F2')
      .borderRadius(8)

      Text('监控目录')
        .fontSize(13)
        .fontColor('#666666')
        .fontFamily('HarmonyHeiTi')
        .width('100%')
        .margin({ top: 12, bottom: 4 })
      Text(this.monitorDir)
        .fontSize(12)
        .fontFamily('HarmonyHeiTi')
        .width('100%')
        .copyOption(CopyOptions.LocalDevice)

      Row({ space: 8 }) {
        Button('开始')
          .fontSize(14)
          .layoutWeight(1)
          .enabled(this.paused)
          .onClick(() => {
            scanEngine.resume();
            this.refresh();
          })
        Button('暂停')
          .fontSize(14)
          .layoutWeight(1)
          .enabled(this.running && !this.paused)
          .onClick(() => {
            scanEngine.pause();
            this.refresh();
          })
        Button('立即扫描')
          .fontSize(14)
          .layoutWeight(1)
          .enabled(!this.paused)
          .onClick(() => {
            scanEngine.requestScan('manual');
            this.refresh();
          })
      }
      .width('100%')
      .margin({ top: 10 })

      Row({ space: 8 }) {
        Button('扫描公共目录')
          .fontSize(14)
          .layoutWeight(1)
          .enabled(!this.paused)
          .onClick(() => {
            scanEngine.requestPublicScan();
          })
        Button('生成测试文件')
          .fontSize(14)
          .layoutWeight(1)
          .onClick(() => {
            scanEngine.createDemoFile();
            this.refresh();
          })
      }
      .width('100%')
      .margin({ top: 8 })

      Column({ space: 8 }) {
        Row({ space: 8 }) {
          Text('三方沙箱间隔').fontSize(13).fontColor('#666666').width(110)
          TextInput({ text: this.threatIntervalInput, placeholder: '30' })
            .type(InputType.Number)
            .maxLength(4)
            .width(64)
            .height(32)
            .fontSize(13)
            .onChange((value: string) => {
              this.threatIntervalInput = value;
            })
          Text('秒').fontSize(13)
          Button('应用')
            .fontSize(13)
            .height(32)
            .onClick(() => {
              this.applyThreatInterval();
            })
          Text(`当前 ${this.threatIntervalLabel}s`).fontSize(12).fontColor('#666666')
        }.width('100%')
        Row({ space: 8 }) {
          Text('公共目录间隔').fontSize(13).fontColor('#666666').width(110)
          TextInput({ text: this.publicIntervalInput, placeholder: '60' })
            .type(InputType.Number)
            .maxLength(4)
            .width(64)
            .height(32)
            .fontSize(13)
            .onChange((value: string) => {
              this.publicIntervalInput = value;
            })
          Text('秒').fontSize(13)
          Button('应用')
            .fontSize(13)
            .height(32)
            .onClick(() => {
              this.applyPublicInterval();
            })
          Text(`当前 ${this.publicIntervalLabel}s`).fontSize(12).fontColor('#666666')
        }.width('100%')
      }
      .width('100%')
      .margin({ top: 10 })

      Text('最近加密记录')
        .fontSize(13)
        .fontColor('#666666')
        .fontFamily('HarmonyHeiTi')
        .width('100%')
        .margin({ top: 12, bottom: 4 })
      Text(this.recordsText)
        .fontSize(12)
        .fontFamily('HarmonyHeiTi')
        .width('100%')
        .copyOption(CopyOptions.LocalDevice)

      Text('运行日志')
        .fontSize(13)
        .fontColor('#666666')
        .fontFamily('HarmonyHeiTi')
        .width('100%')
        .margin({ top: 12, bottom: 4 })
      TextArea({ text: this.logText, placeholder: '等待日志...' })
        .width('100%')
        .layoutWeight(1)
        .fontSize(11)
        .fontFamily('HarmonyHeiTi')
        .backgroundColor('#F7F7F7')
        .borderRadius(8)
        .textAlign(TextAlign.Start)
    }
    .width('100%')
    .height('100%')
    .padding({ left: 16, right: 16, top: 16, bottom: 16 })
  }
}
