import {
  Configuration,
  ConfigurationConstant,
  EnvironmentCallback,
  bundleManager,
  common,
} from '@kit.AbilityKit';
import { systemDateTime } from '@kit.BasicServicesKit';
import { fileIo, picker } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import profile from 'libpeko_harmony.so';
import {
  AppSettings,
  AppSettingsPatch,
  ProxyMode,
  RuntimeSnapshot,
  defaultAppSettings,
  getRuntimeSnapshot,
  getSettings,
  updateSettings,
} from '../model/AppActionClient';
import { PekoPalette, buildPalette } from '../model/Theme';
import { SystemApplicationDirectory } from '../vpn/ApplicationDirectory';
import { Scope, ScopeMode, sameScope, sourceScope } from '../vpn/ApplicationScope';
import { ScopeDraft, ScopeIssue, ScopeReservation, checkApplicationScope } from '../vpn/ScopeStore';
import {
  StopAction,
  VpnAvailability,
  VpnPhase,
  VpnReceipt,
  createVpnGeneration,
  readVpnReceipt,
  requestVpnStart,
  requestVpnStop,
  vpnAvailability,
} from '../vpn/VpnRequest';
import { ActivityTab } from './ActivityTab';
import { HomeTab, emptyRuntimeSnapshot } from './HomeTab';
import { ImportPluginsPanel, PluginActionResponse } from './ImportPluginsPanel';
import { ProxiesTab } from './ProxiesTab';
import { SettingsTab } from './SettingsTab';
import { SubscriptionsTab } from './SubscriptionsTab';

const FIRST_RECEIPT_TIMEOUT_MS = 15000;
const VPN_POLL_INTERVAL_MS = 500;
const SNAPSHOT_POLL_INTERVAL_MS = 1500;

interface PluginSimpleAction {
  action: string;
}

function uptimeMs(): number {
  return systemDateTime.getUptime(systemDateTime.TimeType.STARTUP);
}

@Entry
@Component
struct Index {
  @State private filesDir: string = '';
  @State private activeTab: number = 0;
  @State private refreshToken: number = 0;
  @State private systemDark: boolean = false;
  @State private settings: AppSettings = defaultAppSettings();
  @State private palette: PekoPalette = buildPalette(false, 0);
  @State private settingsBusy: boolean = false;
  @State private settingsSaved: boolean = false;
  @State private settingsError: string = '';
  @State private settingsNeedsReconnect: boolean = false;
  @State private settingsSubPage: string = 'root';
  @State private modeUpdating: boolean = false;
  @State private snapshot: RuntimeSnapshot = emptyRuntimeSnapshot();
  @State private appVersion: string = '1.0.0';
  @State private needsReconnect: boolean = false;

  @State private importError: boolean = false;
  @State private busy: boolean = true;
  @State private saved: boolean = false;
  @State private availability: VpnAvailability = VpnAvailability.CoreUnavailable;
  @State private pluginsOpen: boolean = false;
  @State private pluginEditMode: boolean = false;
  @State private pluginReauthMode: boolean = false;
  @State private pluginReauthMessage: string = '';
  @State private pluginRetryVpn: boolean = false;
  @State private boundPluginName: string = '';
  @State private pluginMissing: boolean = false;
  @State private vpnPhase: VpnPhase = VpnPhase.Stopped;
  @State private vpnStatusKnown: boolean = false;
  @State private vpnReadError: boolean = false;
  @State private vpnStopError: boolean = false;
  @State private vpnActionPending: boolean = false;
  @State private savedDraft: ScopeDraft = { revision: '0', scope: { mode: ScopeMode.All, app_ids: [] } };
  @State private appliedReceipt: VpnReceipt | undefined = undefined;
  @State private scopeLoaded: boolean = false;
  @State private scopeReadError: boolean = false;
  @State private scopeSaveError: boolean = false;
  @State private scopeConnectChanged: boolean = false;
  @State private scopeSaving: boolean = false;
  @State private scopeIssue: ScopeIssue = ScopeIssue.None;

  private readonly directory: SystemApplicationDirectory = new SystemApplicationDirectory();
  private generation: string | undefined;
  private firstReceiptDeadline: number | undefined;
  private failedGeneration: string | undefined;
  private pollPending: boolean = false;
  private pollTimer: number = -1;
  private pollRevision: number = 0;
  private snapshotTimer: number = -1;
  private snapshotPending: boolean = false;
  private envCallbackId: number = -1;
  @State private pageVisible: boolean = true;
  private pendingReconnect: boolean = false;

  aboutToAppear(): void {
    try {
      const ctx = this.getContext();
      this.filesDir = ctx.filesDir;
      this.initColorModeObserver(ctx);
      this.loadAppVersion();
    } catch {
      this.filesDir = '';
    }
    this.loadSettings();
    this.loadProfile();
    this.refreshRuntimeSnapshot();
  }

  aboutToDisappear(): void {
    this.stopTimers();
    if (this.envCallbackId >= 0) {
      try {
        this.getContext().getApplicationContext().off('environment', this.envCallbackId);
      } catch {
        // Context may already be torn down.
      }
      this.envCallbackId = -1;
    }
  }

  onPageShow(): void {
    this.pageVisible = true;
    this.loadScope();
    this.availability = vpnAvailability();
    if (this.availability === VpnAvailability.Available && this.pollTimer < 0) {
      this.vpnStatusKnown = false;
      this.pollTimer = setInterval(() => { this.refreshVpn(); }, VPN_POLL_INTERVAL_MS);
      this.refreshVpn();
    }
    if (this.snapshotTimer < 0) {
      this.snapshotTimer = setInterval(() => {
        if (this.pageVisible && this.activeTab === 0 && !this.pluginsOpen) {
          this.refreshRuntimeSnapshot();
        }
      }, SNAPSHOT_POLL_INTERVAL_MS);
    }
    this.refreshRuntimeSnapshot();
  }

  onPageHide(): void {
    this.pageVisible = false;
    this.stopTimers();
  }

  private stopTimers(): void {
    ++this.pollRevision;
    if (this.pollTimer >= 0) {
      clearInterval(this.pollTimer);
      this.pollTimer = -1;
    }
    if (this.snapshotTimer >= 0) {
      clearInterval(this.snapshotTimer);
      this.snapshotTimer = -1;
    }
  }

  private getContext(): common.Context {
    const context = this.getUIContext().getHostContext();
    if (!context) {
      throw new Error('The application context is unavailable');
    }
    return context;
  }

  private loadAppVersion(): void {
    try {
      const info = bundleManager.getBundleInfoForSelfSync(bundleManager.BundleFlag.GET_BUNDLE_INFO_DEFAULT);
      if (info.versionName.length > 0) {
        this.appVersion = info.versionName;
      }
    } catch {
      this.appVersion = '1.0.0';
    }
  }

  private initColorModeObserver(ctx: common.Context): void {
    try {
      const uiCtx = ctx as common.UIAbilityContext;
      const mode = uiCtx.config?.colorMode;
      this.systemDark = mode === ConfigurationConstant.ColorMode.COLOR_MODE_DARK;
      this.rebuildPalette();
      const callback: EnvironmentCallback = {
        onConfigurationUpdated: (config: Configuration): void => {
          if (config.colorMode === ConfigurationConstant.ColorMode.COLOR_MODE_DARK) {
            this.systemDark = true;
            this.rebuildPalette();
          } else if (config.colorMode === ConfigurationConstant.ColorMode.COLOR_MODE_LIGHT) {
            this.systemDark = false;
            this.rebuildPalette();
          }
        },
        onMemoryLevel: (): void => {},
      };
      this.envCallbackId = ctx.getApplicationContext().on('environment', callback);
    } catch {
      this.systemDark = false;
      this.rebuildPalette();
    }
  }

  private applySystemColorMode(themeMode: string): void {
    try {
      const ctx = this.getContext();
      const appCtx = ctx.getApplicationContext();
      if (themeMode === 'dark') {
        appCtx.setColorMode(ConfigurationConstant.ColorMode.COLOR_MODE_DARK);
      } else if (themeMode === 'light') {
        appCtx.setColorMode(ConfigurationConstant.ColorMode.COLOR_MODE_LIGHT);
      } else {
        appCtx.setColorMode(ConfigurationConstant.ColorMode.COLOR_MODE_NOT_SET);
        const uiCtx = ctx as common.UIAbilityContext;
        const currentMode = uiCtx.config?.colorMode;
        if (currentMode === ConfigurationConstant.ColorMode.COLOR_MODE_DARK) {
          this.systemDark = true;
        } else if (currentMode === ConfigurationConstant.ColorMode.COLOR_MODE_LIGHT) {
          this.systemDark = false;
        }
      }
    } catch {
      // Ignore if application context colorMode cannot be adjusted.
    }
  }

  private rebuildPalette(): void {
    const isDark = this.settings.themeMode === 'dark'
      ? true
      : (this.settings.themeMode === 'light' ? false : this.systemDark);
    this.palette = buildPalette(isDark, this.settings.accentIndex);
  }

  private async loadSettings(): Promise<void> {
    if (this.filesDir.length === 0) {
      return;
    }
    const res = await getSettings(this.filesDir);
    if (res.ok && res.settings !== undefined) {
      this.settings = res.settings;
      this.applySystemColorMode(this.settings.themeMode);
      this.rebuildPalette();
    }
  }

  private async handleUpdateSettings(patch: AppSettingsPatch): Promise<void> {
    if (this.filesDir.length === 0 || this.settingsBusy) {
      return;
    }
    this.settingsBusy = true;
    this.settingsError = '';
    this.settingsSaved = false;
    try {
      const res = await updateSettings(this.filesDir, patch);
      if (!res.ok) {
        this.settingsError = res.error ?? 'Failed to update settings';
        return;
      }
      if (res.settings !== undefined) {
        this.settings = res.settings;
        if (patch.themeMode !== undefined) {
          this.applySystemColorMode(this.settings.themeMode);
        }
        this.rebuildPalette();
      }
      if (res.needsReconnect === true && this.vpnPhase === VpnPhase.Ready) {
        this.needsReconnect = true;
        this.settingsNeedsReconnect = true;
        this.settingsSaved = false;
      } else {
        this.settingsNeedsReconnect = false;
        this.settingsSaved = patch.delayTestUrl !== undefined ||
          patch.ipv6 !== undefined ||
          patch.logLevel !== undefined;
      }
      ++this.refreshToken;
      this.refreshRuntimeSnapshot();
    } finally {
      this.settingsBusy = false;
    }
  }

  private async changeMode(mode: ProxyMode): Promise<void> {
    if (this.filesDir.length === 0 || this.modeUpdating || this.settings.mode === mode) {
      return;
    }
    this.modeUpdating = true;
    try {
      const patch: AppSettingsPatch = { mode: mode };
      const res = await updateSettings(this.filesDir, patch);
      if (res.ok && res.settings !== undefined) {
        this.settings = res.settings;
        if (res.needsReconnect === true && this.vpnPhase === VpnPhase.Ready) {
          this.needsReconnect = true;
        }
        ++this.refreshToken;
        await this.refreshRuntimeSnapshot();
      }
    } finally {
      this.modeUpdating = false;
    }
  }

  private async refreshRuntimeSnapshot(): Promise<void> {
    if (this.filesDir.length === 0 || this.snapshotPending) {
      return;
    }
    this.snapshotPending = true;
    try {
      const snap = await getRuntimeSnapshot(this.filesDir);
      if (snap.ok) {
        this.snapshot = snap;
        if (snap.activeProfileName.length > 0 && !this.saved) {
          this.saved = true;
        }
      }
    } finally {
      this.snapshotPending = false;
    }
  }

  private async loadProfile(): Promise<void> {
    try {
      const filesDir = this.filesDir.length > 0 ? this.filesDir : this.getContext().filesDir;
      this.filesDir = filesDir;
      this.saved = await profile.savedProfile(filesDir);
      await this.loadPluginBinding(filesDir);
      await this.refreshRuntimeSnapshot();
      ++this.refreshToken;
    } catch {
      this.saved = false;
    } finally {
      this.busy = false;
    }
  }

  private async loadPluginBinding(filesDir: string): Promise<void> {
    try {
      const req: PluginSimpleAction = { action: 'binding' };
      const raw = await profile.pluginAction(filesDir, JSON.stringify(req));
      const res = JSON.parse(raw) as PluginActionResponse;
      if (res.ok && res.binding !== null && res.binding !== undefined) {
        this.boundPluginName = res.plugin?.name ?? res.binding.plugin_id;
        this.pluginMissing = res.plugin_missing ?? false;
      } else {
        this.boundPluginName = '';
        this.pluginMissing = false;
      }
    } catch {
      this.boundPluginName = '';
      this.pluginMissing = false;
    }
  }

  private async loadScope(): Promise<void> {
    try {
      const filesDir = this.filesDir.length > 0 ? this.filesDir : this.getContext().filesDir;
      const saved: ScopeDraft = JSON.parse(await profile.scopeRead(filesDir));
      this.observeDraft(saved);
    } catch {
      this.scopeReadError = true;
    }
  }

  private observeDraft(draft: ScopeDraft): void {
    const previous = this.savedDraft.revision;
    const latest = draft.revision;
    if (!this.scopeLoaded || latest.length > previous.length ||
      (latest.length === previous.length && latest >= previous)) {
      if (latest !== previous) {
        this.scopeIssue = ScopeIssue.None;
      }
      this.savedDraft = draft;
    }
    this.scopeLoaded = true;
    this.scopeReadError = false;
  }

  private async saveScope(scope: Scope, revision: string): Promise<boolean> {
    if (this.scopeSaving || this.vpnActionPending) {
      return false;
    }
    this.scopeSaving = true;
    this.scopeSaveError = false;
    let control: object | null = null;
    try {
      const checked = await checkApplicationScope(scope, this.directory);
      control = await profile.vpnControl(this.getContext().filesDir);
      if (control === null) {
        this.scopeSaveError = true;
        return false;
      }
      const edit: ScopeDraft = { revision: revision, scope: scope };
      const saved: ScopeDraft | null = JSON.parse(await profile.scopeSave(control, JSON.stringify(edit)));
      if (saved === null) {
        await this.loadScope();
        return false;
      }
      this.observeDraft(saved);
      this.scopeIssue = checked.issue;
      this.scopeConnectChanged = false;
      return true;
    } catch {
      this.scopeSaveError = true;
      return false;
    } finally {
      if (control !== null) {
        profile.vpnReleaseControl(control);
      }
      this.scopeSaving = false;
    }
  }

  private scopePending(): boolean {
    if (this.appliedReceipt === undefined) {
      return false;
    }
    const source = sourceScope(this.appliedReceipt);
    return this.savedDraft.scope.mode === ScopeMode.All
      ? source.mode !== ScopeMode.All
      : !sameScope(this.savedDraft.scope, source);
  }

  private async importProfile(): Promise<void> {
    if (this.busy) {
      return;
    }
    this.busy = true;
    this.importError = false;
    try {
      const context = this.getContext();
      const options = new picker.DocumentSelectOptions();
      options.maxSelectNumber = 1;
      options.fileSuffixFilters = [
        await context.resourceManager.getStringValue($r('app.string.yaml_file_filter').id),
      ];
      const selection = await new picker.DocumentViewPicker(context).select(options);
      if (selection.length === 0) {
        return;
      }
      const file = await fileIo.open(selection[0], fileIo.OpenMode.READ_ONLY);
      try {
        await profile.importProfile(context.filesDir, file.fd);
      } finally {
        try {
          await fileIo.close(file);
        } catch {
          hilog.warn(0x434F, 'Peko', 'Could not close the selected file');
        }
      }
      this.saved = true;
      this.boundPluginName = '';
      this.pluginMissing = false;
      this.pluginReauthMessage = '';
      this.pluginRetryVpn = false;
      if (this.vpnPhase === VpnPhase.Ready) {
        this.needsReconnect = true;
      }
      await this.refreshRuntimeSnapshot();
      ++this.refreshToken;
    } catch {
      this.importError = true;
    } finally {
      this.busy = false;
    }
  }

  private handleActiveProfileChanged(needsReconnect: boolean): void {
    if (needsReconnect && this.vpnPhase === VpnPhase.Ready) {
      this.needsReconnect = true;
    }
    this.loadProfile();
  }

  private openPlugins(editMode: boolean, reauthMode: boolean): void {
    this.pluginEditMode = editMode;
    this.pluginReauthMode = reauthMode;
    this.pluginsOpen = true;
  }

  private async stopGeneration(generation: string, failedOnly: boolean): Promise<void> {
    let control: object | null = null;
    this.vpnActionPending = true;
    try {
      control = await profile.vpnControl(this.getContext().filesDir);
      if (control === null) {
        return;
      }
      this.vpnStopError = false;
      await requestVpnStop(control, generation, failedOnly);
    } catch {
      this.vpnStopError = true;
    } finally {
      if (control !== null) {
        profile.vpnReleaseControl(control);
      }
      this.vpnActionPending = false;
    }
  }

  private async refreshVpn(): Promise<void> {
    if (this.pollTimer < 0 || this.pollPending || this.vpnActionPending) {
      return;
    }
    this.pollPending = true;
    const revision = this.pollRevision;
    const previousPhase = this.vpnPhase;
    try {
      const receipt = await readVpnReceipt(this.getContext().filesDir);
      if (revision !== this.pollRevision) {
        return;
      }
      this.vpnStatusKnown = true;
      this.vpnReadError = false;
      if (this.generation !== receipt?.generation) {
        this.generation = receipt?.generation;
        this.firstReceiptDeadline = undefined;
        this.vpnStopError = false;
      }
      if (receipt === undefined) {
        this.appliedReceipt = undefined;
        this.vpnPhase = VpnPhase.Stopped;
      } else {
        this.vpnPhase = receipt.phase === VpnPhase.Stopped && this.failedGeneration === receipt.generation
          ? VpnPhase.Failed
          : receipt.phase;
        if (receipt.phase !== VpnPhase.Ready) {
          this.appliedReceipt = undefined;
        } else if (this.appliedReceipt?.generation !== receipt.generation) {
          this.appliedReceipt = receipt;
          this.needsReconnect = false;
          this.settingsNeedsReconnect = false;
        }
        if (receipt.phase === VpnPhase.Requested) {
          this.vpnPhase = VpnPhase.Starting;
          this.firstReceiptDeadline ??= uptimeMs() + FIRST_RECEIPT_TIMEOUT_MS;
          if (uptimeMs() >= this.firstReceiptDeadline) {
            await this.stopGeneration(receipt.generation, true);
          }
        } else {
          this.firstReceiptDeadline = undefined;
          if (receipt.phase === VpnPhase.Failed && !this.vpnStopError) {
            this.failedGeneration = receipt.generation;
            await this.stopGeneration(receipt.generation, true);
          }
        }
      }
      if (previousPhase !== this.vpnPhase) {
        ++this.refreshToken;
        this.refreshRuntimeSnapshot();
      }
      if (this.pendingReconnect &&
        (this.vpnPhase === VpnPhase.Stopped || this.vpnPhase === VpnPhase.Failed) &&
        !this.vpnActionPending) {
        this.pendingReconnect = false;
        this.connectVpn();
      }
    } catch {
      if (revision === this.pollRevision) {
        this.vpnReadError = true;
      }
    } finally {
      this.pollPending = false;
    }
  }

  private async connectVpn(): Promise<void> {
    if (this.vpnActionPending || (this.vpnPhase !== VpnPhase.Stopped && this.vpnPhase !== VpnPhase.Failed) ||
      !this.saved || this.busy || !this.vpnStatusKnown || this.vpnReadError || this.scopeSaving) {
      return;
    }
    ++this.pollRevision;
    this.vpnActionPending = true;
    this.scopeConnectChanged = false;
    let control: object | null = null;
    try {
      const filesDir = this.getContext().filesDir;
      const precheckReq: PluginSimpleAction = { action: 'before_activate' };
      const precheckRaw = await profile.pluginAction(filesDir, JSON.stringify(precheckReq));
      const precheck = JSON.parse(precheckRaw) as PluginActionResponse;
      if (!precheck.ok) {
        this.pluginReauthMessage = precheck.error ?? '';
        this.pluginReauthMode = precheck.reauth_required ?? false;
        this.pluginRetryVpn = precheck.reauth_required ?? false;
        this.vpnPhase = VpnPhase.Failed;
        return;
      }
      this.pluginReauthMessage = '';
      this.pluginReauthMode = false;
      const draft: ScopeDraft = JSON.parse(await profile.scopeRead(filesDir));
      this.observeDraft(draft);
      const checked = await checkApplicationScope(draft.scope, this.directory);
      this.scopeIssue = checked.issue;
      if (checked.candidate === undefined) {
        return;
      }
      control = await profile.vpnControl(filesDir);
      if (control === null) {
        return;
      }
      const previous = this.generation;
      if (previous !== undefined && this.vpnPhase === VpnPhase.Failed) {
        if (await requestVpnStop(control, previous, true) !== StopAction.Stopped) {
          return;
        }
      }
      const generation = createVpnGeneration();
      const reservation: ScopeReservation = { revision: draft.revision, candidate: checked.candidate };
      if (!await profile.vpnReserve(control, generation, JSON.stringify(reservation))) {
        this.scopeConnectChanged = true;
        await this.loadScope();
        return;
      }
      this.generation = generation;
      this.vpnPhase = VpnPhase.Starting;
      this.failedGeneration = undefined;
      this.vpnStopError = false;
      try {
        await requestVpnStart(generation);
        this.firstReceiptDeadline = uptimeMs() + FIRST_RECEIPT_TIMEOUT_MS;
      } catch {
        this.failedGeneration = generation;
        this.vpnPhase = VpnPhase.Failed;
        try {
          await requestVpnStop(control, generation, false);
        } catch {
          this.vpnStopError = true;
        }
      }
    } catch {
      this.vpnPhase = VpnPhase.Failed;
    } finally {
      if (control !== null) {
        profile.vpnReleaseControl(control);
      }
      this.vpnActionPending = false;
      this.refreshVpn();
    }
  }

  private async disconnectVpn(): Promise<void> {
    this.pendingReconnect = false;
    const generation = this.generation;
    if (this.vpnActionPending || generation === undefined || this.vpnPhase === VpnPhase.Stopping ||
      this.vpnPhase === VpnPhase.Stopped || this.vpnPhase === VpnPhase.Failed) {
      return;
    }
    ++this.pollRevision;
    await this.stopGeneration(generation, false);
    this.refreshVpn();
  }

  private async reconnectVpn(): Promise<void> {
    if (this.vpnActionPending) {
      return;
    }
    if (this.vpnPhase === VpnPhase.Stopped || this.vpnPhase === VpnPhase.Failed) {
      await this.connectVpn();
      return;
    }
    const generation = this.generation;
    if (generation === undefined) {
      return;
    }
    this.pendingReconnect = true;
    ++this.pollRevision;
    await this.stopGeneration(generation, false);
    this.refreshVpn();
  }

  private switchTab(index: number): void {
    if (index < 0 || index > 4) {
      return;
    }
    this.activeTab = index;
    if (index !== 4) {
      this.settingsSaved = false;
      this.settingsError = '';
    }
    if (index === 0) {
      this.refreshRuntimeSnapshot();
    } else if (index === 4) {
      this.loadScope();
    }
  }

  private openScopeSettings(): void {
    this.activeTab = 4;
    this.settingsSubPage = 'scope';
    this.scopeSaveError = false;
    this.loadScope();
  }

  onBackPress(): boolean {
    if (this.pluginsOpen) {
      this.pluginsOpen = false;
      this.pluginEditMode = false;
      this.pluginReauthMode = false;
      return true;
    }
    if (this.activeTab === 4 && this.settingsSubPage !== 'root') {
      if (this.scopeSaving) {
        return true;
      }
      this.settingsSubPage = 'root';
      return true;
    }
    return false;
  }

  @Builder
  private tabBarItem(index: number, label: Resource, icon: Resource, activeIcon: Resource) {
    Button({ type: ButtonType.Normal }) {
      Column({ space: 3 }) {
        Row() {
          SymbolGlyph(this.activeTab === index ? activeIcon : icon)
            .fontSize(20)
            .fontColor([this.activeTab === index ? this.palette.accent : this.palette.secondary])
        }
        .padding({ left: 14, right: 14, top: 4, bottom: 4 })
        .borderRadius(14)
        .backgroundColor(this.activeTab === index ? this.palette.wash : Color.Transparent)

        Text(label)
          .fontSize(11)
          .fontWeight(this.activeTab === index ? FontWeight.Medium : FontWeight.Normal)
          .fontColor(this.activeTab === index ? this.palette.accent : this.palette.secondary)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
      }
      .width('100%')
      .justifyContent(FlexAlign.Center)
      .alignItems(HorizontalAlign.Center)
    }
    .layoutWeight(1)
    .constraintSize({ minHeight: 56 })
    .padding({ top: 6, bottom: 6 })
    .backgroundColor(Color.Transparent)
    .onClick(() => { this.switchTab(index); })
  }

  build() {
    Column() {
      if (this.pluginsOpen) {
        Scroll() {
          Column() {
            ImportPluginsPanel({
              filesDir: this.filesDir,
              initialEditMode: this.pluginEditMode,
              initialReauthMode: this.pluginReauthMode,
              initialReauthMessage: this.pluginReauthMessage,
              onClose: () => {
                this.pluginsOpen = false;
                this.pluginEditMode = false;
                this.pluginReauthMode = false;
              },
              onProfileUpdated: (reauthenticated: boolean) => {
                const retryVpn = reauthenticated && this.pluginRetryVpn;
                this.pluginsOpen = false;
                this.pluginEditMode = false;
                this.pluginReauthMode = false;
                this.pluginReauthMessage = '';
                this.pluginRetryVpn = false;
                if (this.vpnPhase === VpnPhase.Ready) {
                  this.needsReconnect = true;
                }
                this.loadProfile().then(() => {
                  if (retryVpn) {
                    this.connectVpn();
                  }
                });
              },
            })
          }
          .width('100%')
          .padding({ left: 16, right: 16, top: 14, bottom: 24 })
          .alignItems(HorizontalAlign.Start)
        }
        .width('100%')
        .layoutWeight(1)
        .align(Alignment.Top)
      } else {
        // Active tab viewport
        Column() {
          if (this.activeTab === 0) {
            HomeTab({
              filesDir: this.filesDir,
              palette: this.palette,
              saved: this.saved,
              busy: this.busy,
              availability: this.availability,
              vpnPhase: this.vpnPhase,
              vpnStatusKnown: this.vpnStatusKnown,
              vpnReadError: this.vpnReadError,
              vpnStopError: this.vpnStopError,
              vpnActionPending: this.vpnActionPending,
              scopeLoaded: this.scopeLoaded,
              scopeReadError: this.scopeReadError,
              scopeConnectChanged: this.scopeConnectChanged,
              scopeSaving: this.scopeSaving,
              scopeIssue: this.scopeIssue,
              savedScope: this.savedDraft.scope,
              appliedReceipt: this.appliedReceipt,
              scopePending: this.scopePending(),
              currentMode: this.settings.mode,
              modeUpdating: this.modeUpdating,
              snapshot: this.snapshot,
              needsReconnect: this.needsReconnect,
              boundPluginName: this.boundPluginName,
              pluginReauthMessage: this.pluginReauthMessage,
              importError: this.importError,
              onConnect: (): Promise<void> => this.connectVpn(),
              onDisconnect: (): Promise<void> => this.disconnectVpn(),
              onReconnect: (): Promise<void> => this.reconnectVpn(),
              onModeChange: (mode: ProxyMode): Promise<void> => this.changeMode(mode),
              onRetryScope: (): Promise<void> => this.loadScope(),
              onOpenReauth: (): void => this.openPlugins(true, true),
              onOpenScopeSettings: (): void => this.openScopeSettings(),
              onSwitchTab: (tabIndex: number): void => this.switchTab(tabIndex),
            })
          } else if (this.activeTab === 1) {
            ProxiesTab({
              filesDir: this.filesDir,
              palette: this.palette,
              vpnConnected: this.vpnPhase === VpnPhase.Ready,
              currentMode: this.settings.mode,
              onModeChange: (mode: ProxyMode): Promise<void> => this.changeMode(mode),
              refreshToken: this.refreshToken,
            })
          } else if (this.activeTab === 2) {
            SubscriptionsTab({
              filesDir: this.filesDir,
              palette: this.palette,
              busy: this.busy,
              boundPluginName: this.boundPluginName,
              pluginMissing: this.pluginMissing,
              onImportLocalFile: (): Promise<void> => this.importProfile(),
              onOpenPlugins: (editMode: boolean): void => this.openPlugins(editMode, false),
              onActiveProfileChanged: (needsReconnect: boolean): void => this.handleActiveProfileChanged(needsReconnect),
              refreshToken: this.refreshToken,
            })
          } else if (this.activeTab === 3) {
            if (this.pageVisible) {
              ActivityTab({
                filesDir: this.filesDir,
                palette: this.palette,
                vpnConnected: this.vpnPhase === VpnPhase.Ready,
                refreshToken: this.refreshToken,
              })
            }
          } else {
            SettingsTab({
              filesDir: this.filesDir,
              palette: this.palette,
              settings: this.settings,
              settingsBusy: this.settingsBusy,
              settingsSaved: this.settingsSaved,
              settingsError: this.settingsError,
              settingsNeedsReconnect: this.settingsNeedsReconnect,
              subPage: this.settingsSubPage,
              saved: this.saved,
              availability: this.availability,
              vpnActionPending: this.vpnActionPending,
              savedDraft: this.savedDraft,
              appliedReceipt: this.appliedReceipt,
              scopeLoaded: this.scopeLoaded,
              scopeReadError: this.scopeReadError,
              scopeSaveError: this.scopeSaveError,
              scopeSaving: this.scopeSaving,
              scopeIssue: this.scopeIssue,
              boundPluginName: this.boundPluginName,
              coreVersion: this.snapshot.coreVersion,
              appVersion: this.appVersion,
              onUpdateSettings: (patch: AppSettingsPatch): Promise<void> => this.handleUpdateSettings(patch),
              onSelectSubPage: (sub: string): void => {
                this.settingsSubPage = sub;
                if (sub === 'scope') {
                  this.scopeSaveError = false;
                  this.loadScope();
                }
              },
              onSaveScope: (scope: Scope, revision: string): Promise<boolean> => this.saveScope(scope, revision),
              onRetryScope: (): Promise<void> => this.loadScope(),
              onOpenPlugins: (): void => this.openPlugins(false, false),
            })
          }
        }
        .width('100%')
        .layoutWeight(1)

        // Bottom 5-tab navigation bar
        Row() {
          this.tabBarItem(0, $r('app.string.tab_home'), $r('sys.symbol.house'), $r('sys.symbol.house_fill'))
          this.tabBarItem(1, $r('app.string.tab_proxies'), $r('sys.symbol.paperplane'), $r('sys.symbol.paperplane_fill'))
          this.tabBarItem(2, $r('app.string.tab_subscriptions'), $r('sys.symbol.doc_text'), $r('sys.symbol.doc_text_fill'))
          this.tabBarItem(3, $r('app.string.tab_activity'), $r('sys.symbol.waveform'), $r('sys.symbol.waveform_circle'))
          this.tabBarItem(4, $r('app.string.tab_settings'), $r('sys.symbol.gearshape'), $r('sys.symbol.gearshape_fill'))
        }
        .width('100%')
        .padding({ left: 4, right: 4, top: 2, bottom: 2 })
        .backgroundColor(this.palette.chrome)
        .border({ width: { top: 1 }, color: this.palette.line })
        .expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.BOTTOM])
      }
    }
    .width('100%')
    .height('100%')
    .backgroundColor(this.palette.canvas)
    .expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.TOP, SafeAreaEdge.BOTTOM])
  }
}
