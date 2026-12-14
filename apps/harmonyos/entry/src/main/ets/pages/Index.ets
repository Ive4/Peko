import { common } from '@kit.AbilityKit';
import { systemDateTime } from '@kit.BasicServicesKit';
import { fileIo, picker } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import profile from 'libpeko_harmony.so';
import { SystemApplicationDirectory } from '../vpn/ApplicationDirectory';
import { Scope, ScopeMode, sameScope, sourceScope } from '../vpn/ApplicationScope';
import { ScopeDraft, ScopeIssue, ScopeReservation, checkApplicationScope } from '../vpn/ScopeStore';
import { StopAction, VpnAvailability, VpnPhase, VpnReceipt, createVpnGeneration, readVpnReceipt, requestVpnStart,
  requestVpnStop, vpnAvailability } from '../vpn/VpnRequest';
import { ApplicationScopeEditor, scopeModeLabel } from './ApplicationScopeEditor';
import { ApplicationRuleEditor } from './ApplicationRuleEditor';
import { ImportPluginsPanel, PluginActionResponse } from './ImportPluginsPanel';

const FIRST_RECEIPT_TIMEOUT_MS = 15000;

function uptimeMs(): number {
  return systemDateTime.getUptime(systemDateTime.TimeType.STARTUP);
}

@Entry
@Component
struct Index {
  @State private status: Resource = $r('app.string.profile_checking');
  @State private importError: boolean = false;
  @State private busy: boolean = true;
  @State private importing: boolean = false;
  @State private saved: boolean = false;
  @State private availability: VpnAvailability = VpnAvailability.CoreUnavailable;
  @State private settingsOpen: boolean = false;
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

  aboutToAppear(): void {
    this.loadProfile();
  }

  onPageShow(): void {
    this.loadScope();
    this.availability = vpnAvailability();
    if (this.availability === VpnAvailability.Available && this.pollTimer < 0) {
      this.vpnStatusKnown = false;
      this.pollTimer = setInterval(() => { this.refreshVpn(); }, 500);
      this.refreshVpn();
    }
  }

  onPageHide(): void {
    ++this.pollRevision;
    if (this.pollTimer >= 0) {
      clearInterval(this.pollTimer);
      this.pollTimer = -1;
    }
  }

  private getContext(): common.Context {
    const context = this.getUIContext().getHostContext();
    if (!context) {
      throw new Error('The application context is unavailable');
    }
    return context;
  }

  private async loadProfile(): Promise<void> {
    try {
      const filesDir = this.getContext().filesDir;
      this.saved = await profile.savedProfile(filesDir);
      this.status = this.saved ? $r('app.string.profile_saved') : $r('app.string.profile_empty');
      await this.loadPluginBinding(filesDir);
    } catch {
      this.status = $r('app.string.profile_read_error');
    } finally {
      this.busy = false;
    }
  }

  private async loadPluginBinding(filesDir: string): Promise<void> {
    try {
      const raw = await profile.pluginAction(filesDir, JSON.stringify({ action: 'binding' }));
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
      const saved: ScopeDraft = JSON.parse(await profile.scopeRead(this.getContext().filesDir));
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

  private emptyOnly(): boolean {
    return this.savedDraft.scope.mode === ScopeMode.Only && this.savedDraft.scope.app_ids.length === 0;
  }

  private scopeProblem(): Resource {
    if (this.emptyOnly() || this.scopeIssue === ScopeIssue.NeedApplication) {
      return $r('app.string.scope_need_app');
    }
    if (this.scopeIssue === ScopeIssue.IdentityUnknown) {
      return $r('app.string.scope_identity_unknown');
    }
    return $r('app.string.scope_invalid');
  }

  private scopePending(applied: VpnReceipt): boolean {
    const source = sourceScope(applied);
    return this.savedDraft.scope.mode === ScopeMode.All ? source.mode !== ScopeMode.All :
      !sameScope(this.savedDraft.scope, source);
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
        await context.resourceManager.getStringValue($r('app.string.yaml_file_filter').id)
      ];
      const selection = await new picker.DocumentViewPicker(context).select(options);
      if (selection.length === 0) {
        return;
      }
      this.importing = true;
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
      this.status = $r('app.string.profile_saved');
      this.boundPluginName = '';
      this.pluginMissing = false;
      this.pluginReauthMessage = '';
      this.pluginRetryVpn = false;
    } catch {
      this.importError = true;
    } finally {
      this.busy = false;
      this.importing = false;
    }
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
        return;
      }
      this.vpnPhase = receipt.phase === VpnPhase.Stopped && this.failedGeneration === receipt.generation ?
        VpnPhase.Failed : receipt.phase;
      if (receipt.phase !== VpnPhase.Ready) {
        this.appliedReceipt = undefined;
      } else if (this.appliedReceipt?.generation !== receipt.generation) {
        this.appliedReceipt = receipt;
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
      const precheckRaw = await profile.pluginAction(filesDir, JSON.stringify({ action: 'before_activate' }));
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
    const generation = this.generation;
    if (this.vpnActionPending || generation === undefined || this.vpnPhase === VpnPhase.Stopping ||
      this.vpnPhase === VpnPhase.Stopped || this.vpnPhase === VpnPhase.Failed) {
      return;
    }
    ++this.pollRevision;
    await this.stopGeneration(generation, false);
    this.refreshVpn();
  }

  private availabilityMessage(): Resource {
    return this.availability === VpnAvailability.RequiresApi22 ?
      $r('app.string.vpn_requires_api') : $r('app.string.vpn_core_unavailable');
  }

  private vpnStatus(): Resource {
    if (this.vpnReadError) {
      return $r('app.string.vpn_read_error');
    }
    if (!this.vpnStatusKnown) {
      return $r('app.string.vpn_checking');
    }
    switch (this.vpnPhase) {
      case VpnPhase.Starting: return $r('app.string.vpn_starting');
      case VpnPhase.Ready: return $r('app.string.vpn_connected');
      case VpnPhase.Stopping: return $r('app.string.vpn_stopping');
      case VpnPhase.Failed: return $r('app.string.vpn_failed');
      default: return $r('app.string.vpn_stopped');
    }
  }

  onBackPress(): boolean {
    if (!this.settingsOpen || this.scopeSaving) {
      return this.settingsOpen;
    }
    this.settingsOpen = false;
    return true;
  }

  @Builder
  private settings() {
    Button($r('app.string.settings_back'))
      .buttonStyle(ButtonStyleMode.NORMAL)
      .enabled(!this.scopeSaving)
      .onClick(() => { this.settingsOpen = false; })
    Text($r('app.string.settings_heading')).fontSize(32).fontWeight(FontWeight.Bold)
    if (this.scopeLoaded) {
      ApplicationScopeEditor({
        savedScope: this.savedDraft.scope, savedRevision: this.savedDraft.revision,
        saving: this.scopeSaving || this.vpnActionPending,
        onSave: (scope: Scope, revision: string): Promise<boolean> => this.saveScope(scope, revision)
      })
    } else if (this.scopeReadError) {
      Text($r('app.string.scope_read_error')).fontSize(14)
      Button($r('app.string.scope_retry')).onClick(() => { this.loadScope(); })
    }
    if (this.scopeSaveError) {
      Text($r('app.string.scope_save_error')).fontSize(14)
    }
    if (this.emptyOnly() || this.scopeIssue !== ScopeIssue.None) {
      Text(this.scopeProblem()).fontSize(14)
    }
    if (this.availability !== VpnAvailability.Available) {
      Text(this.availabilityMessage()).fontSize(14)
    }
    if (this.saved) {
      ApplicationRuleEditor({ filesDir: this.getContext().filesDir,
        applied: this.appliedReceipt?.appliedApplicationRules })
    }
  }

  build() {
    Scroll() {
      Column({ space: 18 }) {
        if (this.settingsOpen) {
          this.settings()
        } else if (this.pluginsOpen) {
          ImportPluginsPanel({
            filesDir: this.getContext().filesDir,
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
              this.loadProfile().then(() => {
                if (retryVpn) {
                  this.connectVpn();
                }
              });
            },
          })
        } else {
          Text($r('app.string.app_name'))
            .fontSize(32)
            .fontWeight(FontWeight.Bold)
            .accessibilityGroup(true)
          Button($r('app.string.settings_heading'))
            .buttonStyle(ButtonStyleMode.NORMAL)
            .onClick(() => {
              this.scopeSaveError = false;
              this.settingsOpen = true;
              this.loadScope();
            })
          Column({ space: 12 }) {
            Text($r('app.string.profile_heading')).fontSize(22).fontWeight(FontWeight.Medium)
            Text(this.status).fontSize(16)
            if (this.boundPluginName.length > 0) {
              Text(this.boundPluginName).fontSize(14).opacity(0.8)
            }
            if (this.pluginReauthMessage.length > 0) {
              Text(this.pluginReauthMessage).fontSize(14).fontColor('#DC2626')
              Button($r('app.string.plugin_reauth_action'))
                .enabled(!this.busy)
                .onClick(() => {
                  this.pluginEditMode = true;
                  this.pluginReauthMode = true;
                  this.pluginsOpen = true;
                })
            }
            Row({ space: 8 }) {
              Button(this.importing ? $r('app.string.profile_importing') : $r('app.string.profile_import'))
                .enabled(!this.busy)
                .onClick(() => { this.importProfile(); })
              Button($r('app.string.plugins_open'))
                .buttonStyle(ButtonStyleMode.NORMAL)
                .enabled(!this.busy)
                .onClick(() => {
                  this.pluginEditMode = false;
                  this.pluginReauthMode = false;
                  this.pluginsOpen = true;
                })
            }
            if (this.boundPluginName.length > 0 && !this.pluginMissing) {
              Button($r('app.string.plugin_edit'))
                .buttonStyle(ButtonStyleMode.NORMAL)
                .enabled(!this.busy)
                .onClick(() => {
                  this.pluginEditMode = true;
                  this.pluginReauthMode = false;
                  this.pluginsOpen = true;
                })
            }
            if (this.importError) {
              Text($r('app.string.profile_import_error')).fontSize(16)
            }
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)
          if (this.availability === VpnAvailability.Available) {
            Column({ space: 12 }) {
              Text($r('app.string.vpn_heading')).fontSize(22).fontWeight(FontWeight.Medium)
              Text(this.vpnStatus()).fontSize(16)
              if (this.vpnPhase === VpnPhase.Stopped || this.vpnPhase === VpnPhase.Failed) {
                Button($r('app.string.vpn_connect'))
                  .enabled(this.saved && !this.busy && this.vpnStatusKnown && !this.vpnReadError &&
                    !this.vpnActionPending && this.scopeLoaded && !this.scopeSaving && !this.emptyOnly())
                  .onClick(() => { this.connectVpn(); })
              } else {
                Button($r('app.string.vpn_disconnect'))
                  .enabled(this.vpnPhase !== VpnPhase.Stopping && !this.vpnActionPending)
                  .onClick(() => { this.disconnectVpn(); })
              }
              if (this.vpnStopError) {
                Text($r('app.string.vpn_stop_error')).fontSize(16)
              }
              if (this.vpnStatusKnown && !this.vpnReadError && this.vpnPhase === VpnPhase.Ready &&
                this.appliedReceipt !== undefined) {
                Text($r('app.string.scope_applied')).fontSize(14)
                Text(scopeModeLabel(this.appliedReceipt.scope.app_ids.length === 0 ?
                  ScopeMode.All : this.appliedReceipt.scope.mode)).fontSize(16)
                if (this.appliedReceipt.scope.app_ids.length > 0) {
                  Text(this.appliedReceipt.scope.app_ids.join('\n')).fontSize(14).wordBreak(WordBreak.BREAK_ALL)
                }
                if (this.scopeLoaded && this.scopePending(this.appliedReceipt)) {
                  Text($r('app.string.scope_pending')).fontSize(14)
                }
              }
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)
            if (this.scopeReadError) {
              Text($r('app.string.scope_read_error')).fontSize(14)
              Button($r('app.string.scope_retry')).onClick(() => { this.loadScope(); })
            }
            if (this.scopeConnectChanged) {
              Text($r('app.string.scope_connect_changed')).fontSize(14)
            }
            if (this.emptyOnly() || this.scopeIssue !== ScopeIssue.None) {
              Text(this.scopeProblem()).fontSize(14)
            }
          } else {
            Text(this.availabilityMessage()).fontSize(16)
          }
        }
      }
      .alignItems(HorizontalAlign.Start)
      .width('100%')
      .constraintSize({ maxWidth: 480 })
      .padding({ top: 40, bottom: 24, left: 22, right: 22 })
    }
    .width('100%')
    .height('100%')
    .align(Alignment.Top)
  }
}
