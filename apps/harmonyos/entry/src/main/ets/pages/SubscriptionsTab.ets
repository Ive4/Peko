import { LengthMetrics } from '@kit.ArkUI';
import {
  ActionStatusResult,
  ProfileListResult,
  ProfileSummary,
  ProfileUsage,
  deleteProfile,
  importProfileUrl,
  importProfileYaml,
  listProfiles,
  readProfileYaml,
  refreshProfile,
  renameProfile,
  saveProfileYaml,
  selectProfile,
} from '../model/AppActionClient';
import { PekoPalette, buildPalette, formatBytes } from '../model/Theme';

type ImportFormMode = 'url' | 'yaml';

@Component
export struct SubscriptionsTab {
  @Prop @Watch('onFilesDirChange') filesDir: string = '';
  @Prop palette: PekoPalette = buildPalette(false, 0);
  @Prop busy: boolean = false;
  @Prop boundPluginName: string = '';
  @Prop pluginMissing: boolean = false;
  onImportLocalFile: () => Promise<void> = async (): Promise<void> => {};
  onOpenPlugins: (editMode: boolean) => void = (): void => {};
  onActiveProfileChanged: (needsReconnect: boolean) => void = (): void => {};
  @Prop @Watch('onRefreshToken') refreshToken: number = 0;

  @State private loading: boolean = false;
  @State private actionBusy: boolean = false;
  @State private profiles: ProfileSummary[] = [];
  @State private activeId: string | null = null;
  @State private needsReconnect: boolean = false;
  @State private error: string = '';
  @State private notice: string = '';

  @State private importFormOpen: boolean = false;
  @State private importFormMode: ImportFormMode = 'url';
  @State private urlInput: string = '';
  @State private nameInput: string = '';
  @State private ageKeyInput: string = '';
  @State private pasteYamlInput: string = '';
  @State private importFormError: string = '';
  @State private importingForm: boolean = false;

  @State private refreshingId: string = '';
  @State private renamingId: string = '';
  @State private renameDraft: string = '';
  @State private renameError: string = '';
  @State private confirmDeleteId: string = '';

  @State private editingYamlId: string = '';
  @State private editingYamlName: string = '';
  @State private yamlDraft: string = '';
  @State private yamlLoading: boolean = false;
  @State private yamlSaving: boolean = false;
  @State private yamlError: string = '';

  private loadRevision: number = 0;
  private disposed: boolean = false;

  aboutToAppear(): void {
    this.disposed = false;
    this.loadProfiles();
  }

  aboutToDisappear(): void {
    this.disposed = true;
    ++this.loadRevision;
  }

  onFilesDirChange(): void {
    if (this.filesDir.length > 0) {
      this.loadProfiles();
    }
  }

  onRefreshToken(): void {
    this.loadProfiles();
  }

  private isInteractionLocked(): boolean {
    return this.busy || this.actionBusy || this.importingForm || this.yamlSaving;
  }

  private async loadProfiles(): Promise<void> {
    if (this.filesDir.length === 0) {
      return;
    }
    const rev = ++this.loadRevision;
    this.loading = true;
    try {
      const res: ProfileListResult = await listProfiles(this.filesDir);
      if (this.disposed || rev !== this.loadRevision) {
        return;
      }
      if (!res.ok) {
        this.error = res.error ?? '无法读取订阅列表';
        return;
      }
      this.profiles = res.profiles;
      this.activeId = res.activeId;
      this.error = '';
    } finally {
      if (!this.disposed && rev === this.loadRevision) {
        this.loading = false;
      }
    }
  }

  private sourceTypeLabel(sourceType: string): string {
    switch (sourceType.toLowerCase()) {
      case 'url':
        return 'URL';
      case 'plugin':
        return '插件';
      default:
        return '本地';
    }
  }

  private formatTimestamp(ts: number): string {
    if (!Number.isFinite(ts) || ts <= 0) {
      return '未知时间';
    }
    const millis = ts > 100000000000 ? ts : ts * 1000;
    const d = new Date(millis);
    const yyyy = d.getFullYear().toString();
    const mm = (d.getMonth() + 1).toString().padStart(2, '0');
    const dd = d.getDate().toString().padStart(2, '0');
    const hh = d.getHours().toString().padStart(2, '0');
    const mi = d.getMinutes().toString().padStart(2, '0');
    return `${yyyy}-${mm}-${dd} ${hh}:${mi}`;
  }

  private formatExpireDate(expire: number): string {
    if (!Number.isFinite(expire) || expire <= 0) {
      return '长期有效';
    }
    const millis = expire > 100000000000 ? expire : expire * 1000;
    const d = new Date(millis);
    const yyyy = d.getFullYear().toString();
    const mm = (d.getMonth() + 1).toString().padStart(2, '0');
    const dd = d.getDate().toString().padStart(2, '0');
    return `到期 ${yyyy}-${mm}-${dd}`;
  }

  private usageUsedBytes(usage: ProfileUsage): number {
    const u = Number.isFinite(usage.upload) && usage.upload > 0 ? usage.upload : 0;
    const d = Number.isFinite(usage.download) && usage.download > 0 ? usage.download : 0;
    return u + d;
  }

  private usageRatio(usage: ProfileUsage): number {
    if (!Number.isFinite(usage.total) || usage.total <= 0) {
      return 0;
    }
    const used = this.usageUsedBytes(usage);
    return Math.max(0, Math.min(1, used / usage.total));
  }

  private usagePercentWidth(usage: ProfileUsage): string {
    const pct = Math.round(this.usageRatio(usage) * 100);
    return `${pct}%`;
  }

  private usageBarColor(usage: ProfileUsage): string {
    const ratio = this.usageRatio(usage);
    if (ratio >= 0.9) {
      return this.palette.danger;
    }
    if (ratio >= 0.75) {
      return this.palette.warning;
    }
    return this.palette.accent;
  }

  private async handleImportLocalFile(): Promise<void> {
    if (this.isInteractionLocked()) {
      return;
    }
    this.error = '';
    this.notice = '';
    try {
      await this.onImportLocalFile();
      if (!this.disposed) {
        await this.loadProfiles();
      }
    } catch {
      if (!this.disposed) {
        this.error = '导入本地文件失败';
      }
    }
  }

  private async handleSubmitImportForm(): Promise<void> {
    if (this.isInteractionLocked() || this.filesDir.length === 0) {
      return;
    }
    this.importFormError = '';
    this.error = '';
    this.notice = '';

    if (this.importFormMode === 'url') {
      const trimmedUrl = this.urlInput.trim();
      if (trimmedUrl.length === 0) {
        this.importFormError = '请输入订阅链接';
        return;
      }
      this.importingForm = true;
      try {
        const res: ActionStatusResult = await importProfileUrl(
          this.filesDir,
          trimmedUrl,
          this.nameInput.trim(),
          this.ageKeyInput.trim(),
        );
        if (this.disposed) {
          return;
        }
        if (!res.ok) {
          this.importFormError = res.error ?? '下载或解析订阅失败';
          return;
        }
        this.urlInput = '';
        this.nameInput = '';
        this.ageKeyInput = '';
        this.importFormOpen = false;
        this.notice = `已导入订阅${res.name !== undefined && res.name.length > 0 ? '「' + res.name + '」' : ''}`;
        if (res.needsReconnect === true) {
          this.needsReconnect = true;
        }
        await this.loadProfiles();
        this.onActiveProfileChanged(res.needsReconnect === true);
      } finally {
        if (!this.disposed) {
          this.importingForm = false;
        }
      }
    } else {
      const yaml = this.pasteYamlInput.trim();
      if (yaml.length === 0) {
        this.importFormError = '请粘贴有效 Clash YAML 内容';
        return;
      }
      const name = this.nameInput.trim().length > 0 ? this.nameInput.trim() : '本地配置';
      this.importingForm = true;
      try {
        const res: ActionStatusResult = await importProfileYaml(this.filesDir, name, yaml);
        if (this.disposed) {
          return;
        }
        if (!res.ok) {
          this.importFormError = res.error ?? 'YAML 校验失败';
          return;
        }
        this.pasteYamlInput = '';
        this.nameInput = '';
        this.importFormOpen = false;
        this.notice = `已导入「${res.name ?? name}」`;
        if (res.needsReconnect === true) {
          this.needsReconnect = true;
        }
        await this.loadProfiles();
        this.onActiveProfileChanged(res.needsReconnect === true);
      } finally {
        if (!this.disposed) {
          this.importingForm = false;
        }
      }
    }
  }

  private async handleSelectProfile(item: ProfileSummary): Promise<void> {
    if (this.isInteractionLocked() || item.id === this.activeId || this.filesDir.length === 0) {
      return;
    }
    this.actionBusy = true;
    this.error = '';
    this.notice = '';
    try {
      const res: ActionStatusResult = await selectProfile(this.filesDir, item.id);
      if (this.disposed) {
        return;
      }
      if (!res.ok) {
        this.error = res.error ?? `无法切换到「${item.name}」`;
        return;
      }
      this.activeId = res.activeId ?? item.id;
      const reconnect = res.needsReconnect === true;
      if (reconnect) {
        this.needsReconnect = true;
      }
      this.notice = `已启用「${item.name}」`;
      this.onActiveProfileChanged(reconnect);
    } finally {
      if (!this.disposed) {
        this.actionBusy = false;
      }
    }
  }

  private async handleRefreshProfile(item: ProfileSummary): Promise<void> {
    if (this.isInteractionLocked() || this.refreshingId.length > 0 || this.filesDir.length === 0) {
      return;
    }
    this.refreshingId = item.id;
    this.error = '';
    this.notice = '';
    try {
      const res: ActionStatusResult = await refreshProfile(this.filesDir, item.id);
      if (this.disposed) {
        return;
      }
      if (!res.ok) {
        this.error = res.error ?? `更新「${item.name}」失败，已保留原配置`;
        return;
      }
      const reconnect = res.needsReconnect === true;
      if (reconnect) {
        this.needsReconnect = true;
      }
      this.notice = `已更新「${item.name}」`;
      await this.loadProfiles();
      if (item.id === this.activeId || reconnect) {
        this.onActiveProfileChanged(reconnect);
      }
    } finally {
      if (!this.disposed) {
        this.refreshingId = '';
      }
    }
  }

  private startRename(item: ProfileSummary): void {
    this.confirmDeleteId = '';
    this.renamingId = item.id;
    this.renameDraft = item.name;
    this.renameError = '';
  }

  private async handleSaveRename(item: ProfileSummary): Promise<void> {
    if (this.isInteractionLocked() || this.filesDir.length === 0) {
      return;
    }
    const nextName = this.renameDraft.trim();
    if (nextName.length === 0) {
      this.renameError = '名称不能为空';
      return;
    }
    this.actionBusy = true;
    this.renameError = '';
    this.error = '';
    try {
      const res: ActionStatusResult = await renameProfile(this.filesDir, item.id, nextName);
      if (this.disposed) {
        return;
      }
      if (!res.ok) {
        this.renameError = res.error ?? '重命名失败';
        return;
      }
      this.renamingId = '';
      this.renameDraft = '';
      this.notice = `已重命名为「${nextName}」`;
      await this.loadProfiles();
      if (item.id === this.activeId) {
        this.onActiveProfileChanged(false);
      }
    } finally {
      if (!this.disposed) {
        this.actionBusy = false;
      }
    }
  }

  private async handleDeleteProfile(item: ProfileSummary): Promise<void> {
    if (this.isInteractionLocked() || this.filesDir.length === 0) {
      return;
    }
    this.actionBusy = true;
    this.error = '';
    this.notice = '';
    const wasActive = item.id === this.activeId;
    try {
      const res: ActionStatusResult = await deleteProfile(this.filesDir, item.id);
      if (this.disposed) {
        return;
      }
      if (!res.ok) {
        this.error = res.error ?? `删除「${item.name}」失败`;
        return;
      }
      this.confirmDeleteId = '';
      if (this.editingYamlId === item.id) {
        this.editingYamlId = '';
        this.yamlDraft = '';
      }
      const reconnect = res.needsReconnect === true;
      if (reconnect) {
        this.needsReconnect = true;
      }
      this.notice = `已删除「${item.name}」`;
      await this.loadProfiles();
      if (wasActive || reconnect) {
        this.onActiveProfileChanged(reconnect);
      }
    } finally {
      if (!this.disposed) {
        this.actionBusy = false;
      }
    }
  }

  private async openYamlEditor(item: ProfileSummary): Promise<void> {
    if (this.isInteractionLocked() || this.filesDir.length === 0) {
      return;
    }
    this.importFormOpen = false;
    this.renamingId = '';
    this.confirmDeleteId = '';
    this.editingYamlId = item.id;
    this.editingYamlName = item.name;
    this.yamlDraft = '';
    this.yamlError = '';
    this.yamlLoading = true;
    try {
      const res: ActionStatusResult = await readProfileYaml(this.filesDir, item.id);
      if (this.disposed || this.editingYamlId !== item.id) {
        return;
      }
      if (!res.ok) {
        this.yamlError = res.error ?? '读取 YAML 内容失败';
        return;
      }
      this.yamlDraft = res.yaml ?? '';
    } finally {
      if (!this.disposed) {
        this.yamlLoading = false;
      }
    }
  }

  private async handleSaveYaml(): Promise<void> {
    if (this.yamlSaving || this.editingYamlId.length === 0 || this.filesDir.length === 0) {
      return;
    }
    if (this.yamlDraft.trim().length === 0) {
      this.yamlError = 'YAML 内容不能为空';
      return;
    }
    this.yamlSaving = true;
    this.yamlError = '';
    const targetId = this.editingYamlId;
    const targetName = this.editingYamlName;
    try {
      const res: ActionStatusResult = await saveProfileYaml(this.filesDir, targetId, this.yamlDraft);
      if (this.disposed) {
        return;
      }
      if (!res.ok) {
        this.yamlError = res.error ?? 'YAML 校验或保存失败';
        return;
      }
      this.editingYamlId = '';
      this.editingYamlName = '';
      this.yamlDraft = '';
      const reconnect = res.needsReconnect === true;
      if (reconnect) {
        this.needsReconnect = true;
      }
      this.notice = `已保存「${targetName}」的 YAML 配置`;
      await this.loadProfiles();
      if (targetId === this.activeId || reconnect) {
        this.onActiveProfileChanged(reconnect);
      }
    } finally {
      if (!this.disposed) {
        this.yamlSaving = false;
      }
    }
  }

  private themeKey(): string {
    return `${this.palette.isDark ? 'd' : 'l'}:${this.palette.accent}`;
  }

  private profileCardKey(item: ProfileSummary): string {
    const active = item.id === this.activeId ? '1' : '0';
    const refreshing = this.refreshingId === item.id ? '1' : '0';
    const renaming = this.renamingId === item.id ? '1' : '0';
    const deleting = this.confirmDeleteId === item.id ? '1' : '0';
    const locked = this.isInteractionLocked() ? '1' : '0';
    const usageKey = item.usage !== null
      ? `${item.usage.upload}:${item.usage.download}:${item.usage.total}:${item.usage.expire}`
      : 'nu';
    return `${item.id}|${item.name}|${item.updatedAt}|${item.byteSize}|${item.nodeCount}|${active}|${refreshing}|${renaming}|${deleting}|${locked}|${usageKey}|${this.themeKey()}`;
  }

  @Builder
  private inlineImportCard() {
    Column({ space: 12 }) {
      Row({ space: 8 }) {
        Text(this.importFormMode === 'url' ? '导入 URL 订阅' : '粘贴 YAML 导入')
          .fontSize(17)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.palette.ink)
          .layoutWeight(1)

        Button('收起', { type: ButtonType.Normal })
          .height(48)
          .fontSize(13)
          .fontColor(this.palette.secondary)
          .backgroundColor(this.palette.inset)
          .borderRadius(9)
          .enabled(!this.importingForm)
          .onClick(() => {
            this.importFormOpen = false;
            this.importFormError = '';
          })
      }
      .width('100%')

      Row({ space: 4 }) {
        Button('URL 链接', { type: ButtonType.Normal })
          .layoutWeight(1)
          .height(48)
          .fontSize(14)
          .fontColor(this.importFormMode === 'url' ? this.palette.accent : this.palette.secondary)
          .backgroundColor(this.importFormMode === 'url' ? this.palette.surface : Color.Transparent)
          .borderRadius(7)
          .border({
            width: this.importFormMode === 'url' ? 1 : 0,
            color: this.importFormMode === 'url' ? this.palette.line : Color.Transparent,
          })
          .enabled(!this.importingForm)
          .onClick(() => {
            this.importFormMode = 'url';
            this.importFormError = '';
          })

        Button('粘贴 YAML', { type: ButtonType.Normal })
          .layoutWeight(1)
          .height(48)
          .fontSize(14)
          .fontColor(this.importFormMode === 'yaml' ? this.palette.accent : this.palette.secondary)
          .backgroundColor(this.importFormMode === 'yaml' ? this.palette.surface : Color.Transparent)
          .borderRadius(7)
          .border({
            width: this.importFormMode === 'yaml' ? 1 : 0,
            color: this.importFormMode === 'yaml' ? this.palette.line : Color.Transparent,
          })
          .enabled(!this.importingForm)
          .onClick(() => {
            this.importFormMode = 'yaml';
            this.importFormError = '';
          })
      }
      .width('100%')
      .padding(3)
      .backgroundColor(this.palette.inset)
      .borderRadius(9)

      if (this.importFormMode === 'url') {
        Column({ space: 6 }) {
          Text('订阅链接 *')
            .fontSize(13)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.palette.secondary)
          TextInput({ text: this.urlInput, placeholder: 'https://example.com/subscribe' })
            .height(48)
            .fontSize(15)
            .fontColor(this.palette.ink)
            .placeholderColor(this.palette.muted)
            .caretColor(this.palette.accent)
            .backgroundColor(this.palette.inset)
            .borderRadius(9)
            .border({ width: 1, color: this.palette.line })
            .padding({ left: 12, right: 12 })
            .enabled(!this.importingForm)
            .onChange((value: string) => {
              this.urlInput = value;
            })
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)

        Column({ space: 6 }) {
          Text('名称（可选）')
            .fontSize(13)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.palette.secondary)
          TextInput({ text: this.nameInput, placeholder: '留空自动从订阅响应或链接命名' })
            .height(48)
            .fontSize(15)
            .fontColor(this.palette.ink)
            .placeholderColor(this.palette.muted)
            .caretColor(this.palette.accent)
            .backgroundColor(this.palette.inset)
            .borderRadius(9)
            .border({ width: 1, color: this.palette.line })
            .padding({ left: 12, right: 12 })
            .enabled(!this.importingForm)
            .onChange((value: string) => {
              this.nameInput = value;
            })
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)

        Column({ space: 6 }) {
          Text('age 解密密钥（可选）')
            .fontSize(13)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.palette.secondary)
          TextInput({ text: this.ageKeyInput, placeholder: 'AGE-SECRET-KEY-1...（未加密订阅请留空）' })
            .type(InputType.Password)
            .height(48)
            .fontSize(15)
            .fontColor(this.palette.ink)
            .placeholderColor(this.palette.muted)
            .caretColor(this.palette.accent)
            .backgroundColor(this.palette.inset)
            .borderRadius(9)
            .border({ width: 1, color: this.palette.line })
            .padding({ left: 12, right: 12 })
            .enabled(!this.importingForm)
            .onChange((value: string) => {
              this.ageKeyInput = value;
            })
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
      } else {
        Column({ space: 6 }) {
          Text('配置名称（可选）')
            .fontSize(13)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.palette.secondary)
          TextInput({ text: this.nameInput, placeholder: '例如：自建节点' })
            .height(48)
            .fontSize(15)
            .fontColor(this.palette.ink)
            .placeholderColor(this.palette.muted)
            .caretColor(this.palette.accent)
            .backgroundColor(this.palette.inset)
            .borderRadius(9)
            .border({ width: 1, color: this.palette.line })
            .padding({ left: 12, right: 12 })
            .enabled(!this.importingForm)
            .onChange((value: string) => {
              this.nameInput = value;
            })
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)

        Column({ space: 6 }) {
          Text('YAML 内容 *')
            .fontSize(13)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.palette.secondary)
          TextArea({ text: this.pasteYamlInput, placeholder: 'proxies:\n  - name: ...' })
            .width('100%')
            .height(180)
            .fontSize(13)
            .fontColor(this.palette.ink)
            .placeholderColor(this.palette.muted)
            .caretColor(this.palette.accent)
            .backgroundColor(this.palette.inset)
            .borderRadius(9)
            .border({ width: 1, color: this.palette.line })
            .padding(12)
            .enabled(!this.importingForm)
            .onChange((value: string) => {
              this.pasteYamlInput = value;
            })
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
      }

      if (this.importFormError.length > 0) {
        Text(this.importFormError)
          .fontSize(13)
          .fontColor(this.palette.danger)
          .width('100%')
          .padding(10)
          .backgroundColor(this.palette.dangerWash)
          .borderRadius(9)
      }

      Row({ space: 8 }) {
        Button('取消', { type: ButtonType.Normal })
          .layoutWeight(1)
          .height(48)
          .fontSize(15)
          .fontColor(this.palette.ink)
          .backgroundColor(this.palette.inset)
          .borderRadius(9)
          .border({ width: 1, color: this.palette.line })
          .enabled(!this.importingForm)
          .onClick(() => {
            this.importFormOpen = false;
            this.importFormError = '';
          })

        Button({ type: ButtonType.Normal }) {
          Row({ space: 6 }) {
            if (this.importingForm) {
              LoadingProgress()
                .width(18)
                .height(18)
                .color('#FFFFFF')
            }
            Text(this.importingForm ? '导入中…' : '导入并启用')
              .fontSize(15)
              .fontWeight(FontWeight.Medium)
              .fontColor('#FFFFFF')
          }
        }
        .layoutWeight(1)
        .height(48)
        .backgroundColor(this.palette.primary)
        .borderRadius(9)
        .enabled(
          !this.isInteractionLocked() &&
            (this.importFormMode === 'url'
              ? this.urlInput.trim().length > 0
              : this.pasteYamlInput.trim().length > 0),
        )
        .onClick(() => {
          this.handleSubmitImportForm();
        })
      }
      .width('100%')
    }
    .width('100%')
    .padding(16)
    .backgroundColor(this.palette.surface)
    .borderRadius(18)
    .border({ width: 1, color: this.palette.line })
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  private yamlEditorCard() {
    Column({ space: 12 }) {
      Row({ space: 8 }) {
        Text(`编辑 YAML · ${this.editingYamlName}`)
          .fontSize(17)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.palette.ink)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .layoutWeight(1)
        Button('关闭', { type: ButtonType.Normal })
          .height(48)
          .fontSize(13)
          .fontColor(this.palette.secondary)
          .backgroundColor(this.palette.inset)
          .borderRadius(9)
          .enabled(!this.yamlSaving)
          .onClick(() => {
            this.editingYamlId = '';
            this.editingYamlName = '';
            this.yamlDraft = '';
            this.yamlError = '';
          })
      }
      .width('100%')

      if (this.yamlLoading) {
        Row({ space: 8 }) {
          LoadingProgress()
            .width(20)
            .height(20)
            .color(this.palette.accent)
          Text('正在读取配置源码…')
            .fontSize(14)
            .fontColor(this.palette.secondary)
        }
        .padding({ top: 16, bottom: 16 })
      } else {
        TextArea({ text: this.yamlDraft, placeholder: 'proxies:\n  ...' })
          .width('100%')
          .height(300)
          .fontSize(13)
          .fontColor(this.palette.ink)
          .placeholderColor(this.palette.muted)
          .caretColor(this.palette.accent)
          .backgroundColor(this.palette.inset)
          .borderRadius(9)
          .border({ width: 1, color: this.palette.line })
          .padding(12)
          .enabled(!this.yamlSaving)
          .onChange((value: string) => {
            this.yamlDraft = value;
          })
      }

      if (this.yamlError.length > 0) {
        Text(this.yamlError)
          .fontSize(13)
          .fontColor(this.palette.danger)
          .width('100%')
          .padding(10)
          .backgroundColor(this.palette.dangerWash)
          .borderRadius(9)
          .border({ width: 1, color: this.palette.danger })
      }

      Row({ space: 8 }) {
        Button('取消', { type: ButtonType.Normal })
          .layoutWeight(1)
          .height(48)
          .fontSize(15)
          .fontColor(this.palette.ink)
          .backgroundColor(this.palette.inset)
          .borderRadius(9)
          .border({ width: 1, color: this.palette.line })
          .enabled(!this.yamlSaving)
          .onClick(() => {
            this.editingYamlId = '';
            this.editingYamlName = '';
            this.yamlDraft = '';
            this.yamlError = '';
          })

        Button({ type: ButtonType.Normal }) {
          Row({ space: 6 }) {
            if (this.yamlSaving) {
              LoadingProgress()
                .width(18)
                .height(18)
                .color('#FFFFFF')
            }
            Text(this.yamlSaving ? '校验保存中…' : '校验并保存')
              .fontSize(15)
              .fontWeight(FontWeight.Medium)
              .fontColor('#FFFFFF')
          }
        }
        .layoutWeight(1)
        .height(48)
        .backgroundColor(this.palette.primary)
        .borderRadius(9)
        .enabled(!this.yamlLoading && !this.yamlSaving && this.yamlDraft.trim().length > 0)
        .onClick(() => {
          this.handleSaveYaml();
        })
      }
      .width('100%')
    }
    .width('100%')
    .padding(16)
    .backgroundColor(this.palette.surface)
    .borderRadius(18)
    .border({ width: 1, color: this.palette.accent })
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  private usageBlock(usage: ProfileUsage) {
    Column({ space: 6 }) {
      if (usage.total > 0) {
        Stack({ alignContent: Alignment.Start }) {
          Row()
            .width('100%')
            .height(6)
            .borderRadius(3)
            .backgroundColor(this.palette.inset)
          Row()
            .width(this.usagePercentWidth(usage))
            .height(6)
            .borderRadius(3)
            .backgroundColor(this.usageBarColor(usage))
        }
        .width('100%')
        .height(6)
      }

      Row({ space: 8 }) {
        Text(
          usage.total > 0
            ? `已用 ${formatBytes(this.usageUsedBytes(usage))} / ${formatBytes(usage.total)}`
            : `已用 ${formatBytes(this.usageUsedBytes(usage))}`,
        )
          .fontSize(12)
          .fontColor(this.palette.secondary)
          .layoutWeight(1)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        Text(this.formatExpireDate(usage.expire))
          .fontSize(12)
          .fontColor(this.palette.muted)
          .maxLines(1)
      }
      .width('100%')
    }
    .width('100%')
    .padding({ top: 4 })
  }

  @Builder
  private profileCard(item: ProfileSummary) {
    Column({ space: 10 }) {
      Column({ space: 6 }) {
        Row({ space: 8 }) {
          if (item.id === this.activeId) {
            Text('使用中')
              .fontSize(11)
              .fontWeight(FontWeight.Medium)
              .fontColor('#FFFFFF')
              .backgroundColor(this.palette.accent)
              .borderRadius(999)
              .padding({ left: 8, right: 8, top: 3, bottom: 3 })
          }
          Text(item.name)
            .fontSize(16)
            .fontWeight(FontWeight.Medium)
            .fontColor(item.id === this.activeId ? this.palette.accent : this.palette.ink)
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
            .layoutWeight(1)
          Text(this.sourceTypeLabel(item.sourceType))
            .fontSize(11)
            .fontColor(this.palette.secondary)
            .backgroundColor(this.palette.inset)
            .borderRadius(999)
            .padding({ left: 8, right: 8, top: 3, bottom: 3 })
        }
        .width('100%')
        .alignItems(VerticalAlign.Center)

        Text(
          `${item.nodeCount} 节点 · ${item.groupCount} 策略组 · ${item.ruleCount} 规则 · ${formatBytes(item.byteSize)}`,
        )
          .fontSize(13)
          .fontColor(this.palette.secondary)
          .maxLines(2)

        Row({ space: 8 }) {
          Text(`更新于 ${this.formatTimestamp(item.updatedAt)}`)
            .fontSize(12)
            .fontColor(this.palette.muted)
          if (item.sourceType === 'url' && item.url.length > 0) {
            Text(item.url)
              .fontSize(12)
              .fontColor(this.palette.muted)
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
              .layoutWeight(1)
          }
        }
        .width('100%')

        if (item.usage !== null) {
          this.usageBlock(item.usage)
        }
      }
      .width('100%')
      .alignItems(HorizontalAlign.Start)
      .onClick(() => {
        if (item.id !== this.activeId) {
          this.handleSelectProfile(item);
        }
      })

      if (this.renamingId === item.id) {
        Divider().strokeWidth(1).color(this.palette.subtleLine)
        Column({ space: 8 }) {
          TextInput({ text: this.renameDraft, placeholder: '输入新订阅名称' })
            .height(48)
            .fontSize(15)
            .fontColor(this.palette.ink)
            .placeholderColor(this.palette.muted)
            .caretColor(this.palette.accent)
            .backgroundColor(this.palette.inset)
            .borderRadius(9)
            .border({ width: 1, color: this.palette.line })
            .padding({ left: 12, right: 12 })
            .enabled(!this.isInteractionLocked())
            .onChange((value: string) => {
              this.renameDraft = value;
            })
          if (this.renameError.length > 0) {
            Text(this.renameError)
              .fontSize(12)
              .fontColor(this.palette.danger)
          }
          Row({ space: 8 }) {
            Button('取消', { type: ButtonType.Normal })
              .layoutWeight(1)
              .height(48)
              .fontSize(14)
              .fontColor(this.palette.ink)
              .backgroundColor(this.palette.inset)
              .borderRadius(9)
              .onClick(() => {
                this.renamingId = '';
                this.renameError = '';
              })
            Button('保存名称', { type: ButtonType.Normal })
              .layoutWeight(1)
              .height(48)
              .fontSize(14)
              .fontWeight(FontWeight.Medium)
              .fontColor('#FFFFFF')
              .backgroundColor(this.palette.primary)
              .borderRadius(9)
              .enabled(!this.isInteractionLocked() && this.renameDraft.trim().length > 0)
              .onClick(() => {
                this.handleSaveRename(item);
              })
          }
          .width('100%')
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
      }

      if (this.confirmDeleteId === item.id) {
        Column({ space: 8 }) {
          Text(`确认删除「${item.name}」？删除后配置将无法恢复。`)
            .fontSize(13)
            .fontColor(this.palette.danger)
          Row({ space: 8 }) {
            Button('取消', { type: ButtonType.Normal })
              .layoutWeight(1)
              .height(48)
              .fontSize(14)
              .fontColor(this.palette.ink)
              .backgroundColor(this.palette.surface)
              .borderRadius(9)
              .border({ width: 1, color: this.palette.line })
              .enabled(!this.isInteractionLocked())
              .onClick(() => {
                this.confirmDeleteId = '';
              })
            Button('确认删除', { type: ButtonType.Normal })
              .layoutWeight(1)
              .height(48)
              .fontSize(14)
              .fontWeight(FontWeight.Medium)
              .fontColor('#FFFFFF')
              .backgroundColor(this.palette.danger)
              .borderRadius(9)
              .enabled(!this.isInteractionLocked())
              .onClick(() => {
                this.handleDeleteProfile(item);
              })
          }
          .width('100%')
        }
        .width('100%')
        .padding(12)
        .backgroundColor(this.palette.dangerWash)
        .borderRadius(12)
        .border({ width: 1, color: this.palette.danger })
        .alignItems(HorizontalAlign.Start)
      }

      Divider().strokeWidth(1).color(this.palette.subtleLine)

      Flex({
        wrap: FlexWrap.Wrap,
        space: { main: LengthMetrics.vp(8), cross: LengthMetrics.vp(8) },
      }) {
        if (item.id !== this.activeId) {
          Button('启用', { type: ButtonType.Normal })
            .height(48)
            .padding({ left: 14, right: 14 })
            .fontSize(14)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.palette.accent)
            .backgroundColor(this.palette.wash)
            .borderRadius(9)
            .border({ width: 1, color: this.palette.accent })
            .enabled(!this.isInteractionLocked())
            .onClick(() => {
              this.handleSelectProfile(item);
            })
        }

        if (item.sourceType === 'url') {
          Button({ type: ButtonType.Normal }) {
            Row({ space: 6 }) {
              if (this.refreshingId === item.id) {
                LoadingProgress()
                  .width(16)
                  .height(16)
                  .color(this.palette.accent)
              }
              Text(this.refreshingId === item.id ? '更新中' : '刷新')
                .fontSize(14)
                .fontColor(this.palette.ink)
            }
            .padding({ left: 12, right: 12 })
          }
          .height(48)
          .backgroundColor(this.palette.inset)
          .borderRadius(9)
          .border({ width: 1, color: this.palette.line })
          .enabled(!this.isInteractionLocked() && this.refreshingId.length === 0)
          .onClick(() => {
            this.handleRefreshProfile(item);
          })
        }

        Button('编辑 YAML', { type: ButtonType.Normal })
          .height(48)
          .padding({ left: 12, right: 12 })
          .fontSize(14)
          .fontColor(this.palette.ink)
          .backgroundColor(this.palette.inset)
          .borderRadius(9)
          .border({ width: 1, color: this.palette.line })
          .enabled(!this.isInteractionLocked())
          .onClick(() => {
            this.openYamlEditor(item);
          })

        Button('重命名', { type: ButtonType.Normal })
          .height(48)
          .padding({ left: 12, right: 12 })
          .fontSize(14)
          .fontColor(this.palette.ink)
          .backgroundColor(this.palette.inset)
          .borderRadius(9)
          .border({ width: 1, color: this.palette.line })
          .enabled(!this.isInteractionLocked())
          .onClick(() => {
            this.startRename(item);
          })

        Button('删除', { type: ButtonType.Normal })
          .height(48)
          .padding({ left: 12, right: 12 })
          .fontSize(14)
          .fontColor(this.palette.danger)
          .backgroundColor(this.palette.dangerWash)
          .borderRadius(9)
          .border({ width: 1, color: this.palette.line })
          .enabled(!this.isInteractionLocked())
          .onClick(() => {
            this.renamingId = '';
            this.confirmDeleteId = this.confirmDeleteId === item.id ? '' : item.id;
          })
      }
      .width('100%')
    }
    .width('100%')
    .padding(16)
    .backgroundColor(item.id === this.activeId ? this.palette.wash : this.palette.surface)
    .borderRadius(18)
    .border({
      width: 1,
      color: item.id === this.activeId ? this.palette.accent : this.palette.line,
    })
    .alignItems(HorizontalAlign.Start)
  }

  build() {
    Column() {
      Scroll() {
        Column({ space: 12 }) {
          Row({ space: 8 }) {
            Text('订阅')
              .fontSize(22)
              .fontWeight(FontWeight.Bold)
              .fontColor(this.palette.ink)
              .layoutWeight(1)

            Text(`${this.profiles.length} 份`)
              .fontSize(13)
              .fontColor(this.palette.secondary)
              .padding({ left: 10, right: 10, top: 4, bottom: 4 })
              .backgroundColor(this.palette.inset)
              .borderRadius(999)

            Button({ type: ButtonType.Normal }) {
              if (this.loading) {
                LoadingProgress()
                  .width(18)
                  .height(18)
                  .color(this.palette.accent)
              } else {
                Text('刷新')
                  .fontSize(14)
                  .fontColor(this.palette.ink)
              }
            }
            .height(48)
            .constraintSize({ minWidth: 60 })
            .padding({ left: 12, right: 12 })
            .backgroundColor(this.palette.surface)
            .borderRadius(9)
            .border({ width: 1, color: this.palette.line })
            .enabled(!this.loading)
            .onClick(() => {
              this.loadProfiles();
            })
          }
          .width('100%')
          .alignItems(VerticalAlign.Center)

          Flex({
            wrap: FlexWrap.Wrap,
            space: { main: LengthMetrics.vp(8), cross: LengthMetrics.vp(8) },
          }) {
            Button('+ URL 订阅', { type: ButtonType.Normal })
              .height(48)
              .padding({ left: 16, right: 16 })
              .fontSize(15)
              .fontWeight(FontWeight.Medium)
              .fontColor('#FFFFFF')
              .backgroundColor(this.palette.primary)
              .borderRadius(9)
              .enabled(!this.isInteractionLocked())
              .onClick(() => {
                this.editingYamlId = '';
                this.importFormMode = 'url';
                this.importFormOpen = !this.importFormOpen;
                this.importFormError = '';
              })

            Button('导入本地 YAML', { type: ButtonType.Normal })
              .height(48)
              .padding({ left: 14, right: 14 })
              .fontSize(15)
              .fontColor(this.palette.ink)
              .backgroundColor(this.palette.surface)
              .borderRadius(9)
              .border({ width: 1, color: this.palette.line })
              .enabled(!this.isInteractionLocked())
              .onClick(() => {
                this.handleImportLocalFile();
              })

            Button('导入插件', { type: ButtonType.Normal })
              .height(48)
              .padding({ left: 14, right: 14 })
              .fontSize(15)
              .fontColor(this.palette.ink)
              .backgroundColor(this.palette.surface)
              .borderRadius(9)
              .border({ width: 1, color: this.palette.line })
              .enabled(!this.isInteractionLocked())
              .onClick(() => {
                this.onOpenPlugins(false);
              })
          }
          .width('100%')

          if (this.boundPluginName.length > 0) {
            Row({ space: 10 }) {
              Column({ space: 4 }) {
                Text(`插件绑定 · ${this.boundPluginName}`)
                  .fontSize(15)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.pluginMissing ? this.palette.warning : this.palette.ink)
                Text(
                  this.pluginMissing
                    ? '关联插件未安装或已停用，请打开插件管理修复。'
                    : '当前配置由导入插件维护，可编辑凭据参数或刷新。',
                )
                  .fontSize(13)
                  .fontColor(this.pluginMissing ? this.palette.warning : this.palette.secondary)
              }
              .layoutWeight(1)
              .alignItems(HorizontalAlign.Start)

              Button(this.pluginMissing ? '管理插件' : '编辑插件', { type: ButtonType.Normal })
                .height(48)
                .padding({ left: 14, right: 14 })
                .fontSize(14)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.palette.accent)
                .backgroundColor(this.palette.wash)
                .borderRadius(9)
                .border({ width: 1, color: this.palette.accent })
                .enabled(!this.isInteractionLocked())
                .onClick(() => {
                  this.onOpenPlugins(!this.pluginMissing);
                })
            }
            .width('100%')
            .padding(14)
            .backgroundColor(this.pluginMissing ? this.palette.warningWash : this.palette.surface)
            .borderRadius(18)
            .border({
              width: 1,
              color: this.pluginMissing ? this.palette.warning : this.palette.line,
            })
            .alignItems(VerticalAlign.Center)
          }

          if (this.needsReconnect) {
            Row({ space: 8 }) {
              Text('活动订阅已变更，重新连接 VPN 后新配置将生效。')
                .fontSize(13)
                .fontColor(this.palette.warning)
                .layoutWeight(1)
              Button('知道了', { type: ButtonType.Normal })
                .height(48)
                .padding({ left: 10, right: 10 })
                .fontSize(13)
                .fontColor(this.palette.warning)
                .backgroundColor(Color.Transparent)
                .borderRadius(9)
                .onClick(() => {
                  this.needsReconnect = false;
                })
            }
            .width('100%')
            .padding({ left: 14, right: 8, top: 6, bottom: 6 })
            .backgroundColor(this.palette.warningWash)
            .borderRadius(12)
            .border({ width: 1, color: this.palette.warning })
            .alignItems(VerticalAlign.Center)
          }

          if (this.error.length > 0) {
            Row({ space: 8 }) {
              Text(this.error)
                .fontSize(13)
                .fontColor(this.palette.danger)
                .layoutWeight(1)
              Button('关闭', { type: ButtonType.Normal })
                .height(48)
                .fontSize(13)
                .fontColor(this.palette.danger)
                .backgroundColor(Color.Transparent)
                .borderRadius(9)
                .onClick(() => {
                  this.error = '';
                })
            }
            .width('100%')
            .padding({ left: 14, right: 8, top: 6, bottom: 6 })
            .backgroundColor(this.palette.dangerWash)
            .borderRadius(12)
            .border({ width: 1, color: this.palette.danger })
            .alignItems(VerticalAlign.Center)
          }

          if (this.notice.length > 0) {
            Row({ space: 8 }) {
              Text(this.notice)
                .fontSize(13)
                .fontColor(this.palette.success)
                .layoutWeight(1)
              Button('关闭', { type: ButtonType.Normal })
                .height(48)
                .fontSize(13)
                .fontColor(this.palette.success)
                .backgroundColor(Color.Transparent)
                .borderRadius(9)
                .onClick(() => {
                  this.notice = '';
                })
            }
            .width('100%')
            .padding({ left: 14, right: 8, top: 6, bottom: 6 })
            .backgroundColor(this.palette.successWash)
            .borderRadius(12)
            .border({ width: 1, color: this.palette.line })
            .alignItems(VerticalAlign.Center)
          }

          if (this.importFormOpen) {
            this.inlineImportCard()
          }

          if (this.editingYamlId.length > 0) {
            this.yamlEditorCard()
          }

          if (this.profiles.length === 0) {
            Column({ space: 10 }) {
              if (this.loading) {
                LoadingProgress()
                  .width(28)
                  .height(28)
                  .color(this.palette.accent)
                Text('正在加载订阅…')
                  .fontSize(15)
                  .fontColor(this.palette.secondary)
              } else {
                Text('尚未添加任何订阅')
                  .fontSize(17)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.palette.ink)
                Text('点击上方「+ URL 订阅」输入链接，或导入本地 Clash YAML 文件与插件配置。')
                  .fontSize(14)
                  .fontColor(this.palette.secondary)
                  .textAlign(TextAlign.Center)
              }
            }
            .width('100%')
            .padding(24)
            .backgroundColor(this.palette.surface)
            .borderRadius(18)
            .border({ width: 1, color: this.palette.line })
            .alignItems(HorizontalAlign.Center)
          } else {
            ForEach(
              this.profiles,
              (item: ProfileSummary) => {
                this.profileCard(item)
              },
              (item: ProfileSummary): string => this.profileCardKey(item),
            )
          }
        }
        .width('100%')
        .padding({ left: 16, right: 16, top: 12, bottom: 24 })
        .alignItems(HorizontalAlign.Start)
      }
      .width('100%')
      .layoutWeight(1)
      .align(Alignment.Top)
      .scrollBar(BarState.Auto)
      .edgeEffect(EdgeEffect.Spring)
    }
    .width('100%')
    .height('100%')
    .backgroundColor(this.palette.canvas)
  }
}
