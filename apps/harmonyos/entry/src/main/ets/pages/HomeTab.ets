import {
  NetworkCheckResult,
  ProxyMode,
  RuntimeSnapshot,
  runNetworkCheck,
} from '../model/AppActionClient';
import {
  PekoPalette,
  buildPalette,
  delayColor,
  formatBytes,
  formatSpeed,
} from '../model/Theme';
import { Scope, ScopeMode } from '../vpn/ApplicationScope';
import { ScopeIssue } from '../vpn/ScopeStore';
import { VpnAvailability, VpnPhase, VpnReceipt } from '../vpn/VpnRequest';
import { scopeModeLabel } from './ApplicationScopeEditor';

export function emptyRuntimeSnapshot(): RuntimeSnapshot {
  return {
    ok: true,
    live: false,
    mode: 'rule',
    coreVersion: '',
    upSpeed: 0,
    downSpeed: 0,
    uploadTotal: 0,
    downloadTotal: 0,
    activeConnections: 0,
    activeProfileName: '',
    selectedSummary: '',
  };
}

@Component
export struct HomeTab {
  @Prop filesDir: string = '';
  @Prop palette: PekoPalette = buildPalette(false, 0);
  @Prop saved: boolean = false;
  @Prop busy: boolean = false;
  @Prop availability: VpnAvailability = VpnAvailability.CoreUnavailable;
  @Prop vpnPhase: VpnPhase = VpnPhase.Stopped;
  @Prop vpnStatusKnown: boolean = false;
  @Prop vpnReadError: boolean = false;
  @Prop vpnStopError: boolean = false;
  @Prop vpnActionPending: boolean = false;
  @Prop scopeLoaded: boolean = false;
  @Prop scopeReadError: boolean = false;
  @Prop scopeConnectChanged: boolean = false;
  @Prop scopeSaving: boolean = false;
  @Prop scopeIssue: ScopeIssue = ScopeIssue.None;
  @Prop savedScope: Scope = { mode: ScopeMode.All, app_ids: [] };
  @Prop appliedReceipt: VpnReceipt | undefined = undefined;
  @Prop scopePending: boolean = false;
  @Prop currentMode: ProxyMode = 'rule';
  @Prop modeUpdating: boolean = false;
  @Prop snapshot: RuntimeSnapshot = emptyRuntimeSnapshot();
  @Prop needsReconnect: boolean = false;
  @Prop boundPluginName: string = '';
  @Prop pluginReauthMessage: string = '';
  @Prop importError: boolean = false;

  onConnect: () => Promise<void> = async (): Promise<void> => {};
  onDisconnect: () => Promise<void> = async (): Promise<void> => {};
  onReconnect: () => Promise<void> = async (): Promise<void> => {};
  onModeChange: (mode: ProxyMode) => Promise<void> = async (): Promise<void> => {};
  onRetryScope: () => Promise<void> = async (): Promise<void> => {};
  onOpenReauth: () => void = (): void => {};
  onOpenScopeSettings: () => void = (): void => {};
  onSwitchTab: (tabIndex: number) => void = (): void => {};

  @State private checkingNetwork: boolean = false;
  @State private networkResult: NetworkCheckResult | undefined = undefined;
  private checkRevision: number = 0;

  aboutToDisappear(): void {
    ++this.checkRevision;
  }

  private isConnected(): boolean {
    return this.vpnStatusKnown && !this.vpnReadError && this.vpnPhase === VpnPhase.Ready;
  }

  private isDisconnected(): boolean {
    return this.vpnPhase === VpnPhase.Stopped || this.vpnPhase === VpnPhase.Failed;
  }

  private emptyOnly(): boolean {
    return this.savedScope.mode === ScopeMode.Only && this.savedScope.app_ids.length === 0;
  }

  private canConnect(): boolean {
    return this.saved &&
      !this.busy &&
      this.vpnStatusKnown &&
      !this.vpnReadError &&
      !this.vpnActionPending &&
      this.scopeLoaded &&
      !this.scopeSaving &&
      !this.emptyOnly();
  }

  private tileFill(): string {
    return this.palette.isDark ? this.palette.card : this.palette.canvas;
  }

  private statusLabel(): Resource {
    if (this.vpnReadError) {
      return $r('app.string.vpn_read_error');
    }
    if (this.availability !== VpnAvailability.Available) {
      return $r('app.string.vpn_stopped');
    }
    if (!this.vpnStatusKnown) {
      return $r('app.string.vpn_checking');
    }
    switch (this.vpnPhase) {
      case VpnPhase.Starting:
        return $r('app.string.vpn_starting');
      case VpnPhase.Ready:
        return $r('app.string.vpn_connected');
      case VpnPhase.Stopping:
        return $r('app.string.vpn_stopping');
      case VpnPhase.Failed:
        return $r('app.string.vpn_failed');
      default:
        return $r('app.string.vpn_stopped');
    }
  }

  private statusFgColor(): string {
    if (this.vpnReadError || this.vpnPhase === VpnPhase.Failed) {
      return this.palette.danger;
    }
    if (!this.vpnStatusKnown) {
      return this.palette.secondary;
    }
    if (this.vpnPhase === VpnPhase.Ready) {
      return this.palette.success;
    }
    if (this.vpnPhase === VpnPhase.Starting || this.vpnPhase === VpnPhase.Stopping) {
      return this.palette.warning;
    }
    return this.palette.secondary;
  }

  private statusBgColor(): string {
    if (this.vpnReadError || this.vpnPhase === VpnPhase.Failed) {
      return this.palette.dangerWash;
    }
    if (this.vpnPhase === VpnPhase.Ready) {
      return this.palette.successWash;
    }
    if (this.vpnPhase === VpnPhase.Starting || this.vpnPhase === VpnPhase.Stopping) {
      return this.palette.warningWash;
    }
    return this.palette.inset;
  }

  private statusDotSolid(): boolean {
    return this.vpnReadError || this.vpnPhase === VpnPhase.Ready || this.vpnPhase === VpnPhase.Failed;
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

  private availabilityMessage(): Resource {
    return this.availability === VpnAvailability.RequiresApi22
      ? $r('app.string.vpn_requires_api')
      : $r('app.string.vpn_core_unavailable');
  }

  private modeLabel(mode: ProxyMode): Resource {
    switch (mode) {
      case 'global':
        return $r('app.string.mode_global');
      case 'direct':
        return $r('app.string.mode_direct');
      default:
        return $r('app.string.mode_rule');
    }
  }

  private activeScopeMode(): ScopeMode {
    if (this.isConnected() && this.appliedReceipt !== undefined) {
      return this.appliedReceipt.scope.app_ids.length === 0
        ? ScopeMode.All
        : this.appliedReceipt.scope.mode;
    }
    return this.savedScope.mode;
  }

  private activeScopeCount(): number {
    if (this.isConnected() && this.appliedReceipt !== undefined) {
      return this.appliedReceipt.scope.app_ids.length;
    }
    return this.savedScope.app_ids.length;
  }

  private profileDisplayText(): ResourceStr {
    if (this.snapshot.activeProfileName.length > 0) {
      return this.snapshot.activeProfileName;
    }
    if (this.boundPluginName.length > 0) {
      return this.boundPluginName;
    }
    if (this.saved) {
      return $r('app.string.profile_saved');
    }
    return $r('app.string.home_no_profile');
  }

  private async triggerNetworkCheck(): Promise<void> {
    if (this.checkingNetwork || this.filesDir.length === 0) {
      return;
    }
    const rev = ++this.checkRevision;
    this.checkingNetwork = true;
    try {
      const result = await runNetworkCheck(this.filesDir);
      if (rev === this.checkRevision) {
        this.networkResult = result;
      }
    } finally {
      if (rev === this.checkRevision) {
        this.checkingNetwork = false;
      }
    }
  }

  @Builder
  private statusIndicatorDot() {
    Row()
      .width(9)
      .height(9)
      .borderRadius(5)
      .backgroundColor(this.statusDotSolid() ? this.statusFgColor() : Color.Transparent)
      .border({
        width: this.statusDotSolid() ? 0 : 2,
        color: this.statusDotSolid() ? Color.Transparent : this.statusFgColor(),
      })
  }

  @Builder
  private modeSegment(mode: ProxyMode) {
    Button({ type: ButtonType.Normal }) {
      Text(this.modeLabel(mode))
        .fontSize(14)
        .fontWeight(this.currentMode === mode ? FontWeight.Medium : FontWeight.Normal)
        .fontColor(this.currentMode === mode ? this.palette.accent : this.palette.secondary)
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
    }
    .layoutWeight(1)
    .height(44)
    .borderRadius(9)
    .backgroundColor(this.currentMode === mode ? this.palette.surface : Color.Transparent)
    .border({
      width: this.currentMode === mode ? 1 : 0,
      color: this.currentMode === mode ? this.palette.line : Color.Transparent,
    })
    .enabled(!this.modeUpdating)
    .onClick(() => {
      if (this.currentMode !== mode) {
        this.onModeChange(mode);
      }
    })
  }

  @Builder
  private egressInfoRow(label: Resource, value: string, valueColor: string) {
    Row({ space: 12 }) {
      Text(label)
        .fontSize(13)
        .fontColor(this.palette.secondary)
      Text(value)
        .fontSize(14)
        .fontWeight(FontWeight.Medium)
        .fontColor(valueColor)
        .layoutWeight(1)
        .textAlign(TextAlign.End)
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
    }
    .width('100%')
    .constraintSize({ minHeight: 34 })
    .alignItems(VerticalAlign.Center)
  }

  build() {
    Scroll() {
      Column({ space: 12 }) {
        // Header row
        Row({ space: 10 }) {
          Text($r('app.string.app_name'))
            .fontSize(24)
            .fontWeight(FontWeight.Bold)
            .fontColor(this.palette.ink)
          Row({ space: 6 }) {
            this.statusIndicatorDot()
            Text(this.statusLabel())
              .fontSize(13)
              .fontWeight(FontWeight.Medium)
              .fontColor(this.statusFgColor())
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
          }
          .padding({ left: 10, right: 10, top: 6, bottom: 6 })
          .borderRadius(999)
          .backgroundColor(this.statusBgColor())
          .constraintSize({ maxWidth: '65%' })
        }
        .width('100%')
        .constraintSize({ minHeight: 48 })
        .justifyContent(FlexAlign.SpaceBetween)
        .alignItems(VerticalAlign.Center)

        // Reconnect banner if active profile / core settings changed while connected
        if (this.needsReconnect && this.isConnected()) {
          Row({ space: 10 }) {
            Text($r('app.string.home_reconnect_needed'))
              .fontSize(13)
              .fontColor(this.palette.warning)
              .layoutWeight(1)
            Button({ type: ButtonType.Normal }) {
              Text($r('app.string.home_reconnect_action'))
                .fontSize(13)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.palette.warning)
            }
            .constraintSize({ minHeight: 40 })
            .padding({ left: 12, right: 12 })
            .borderRadius(9)
            .backgroundColor(this.palette.surface)
            .border({ width: 1, color: this.palette.warning })
            .enabled(!this.vpnActionPending)
            .onClick(() => { this.onReconnect(); })
          }
          .width('100%')
          .padding(12)
          .borderRadius(14)
          .backgroundColor(this.palette.warningWash)
          .border({ width: 1, color: this.palette.warning })
          .alignItems(VerticalAlign.Center)
        }

        // Hero VPN Connection Card
        Column({ space: 12 }) {
          // Active profile row
          Button({ type: ButtonType.Normal }) {
            Row({ space: 10 }) {
              Column({ space: 3 }) {
                Text($r('app.string.home_active_profile'))
                  .fontSize(12)
                  .fontColor(this.palette.muted)
                Text(this.profileDisplayText())
                  .fontSize(16)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.saved ? this.palette.ink : this.palette.secondary)
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
              }
              .layoutWeight(1)
              .alignItems(HorizontalAlign.Start)

              SymbolGlyph($r('sys.symbol.chevron_right'))
                .fontSize(16)
                .fontColor([this.palette.muted])
            }
            .width('100%')
            .alignItems(VerticalAlign.Center)
          }
          .width('100%')
          .constraintSize({ minHeight: 52 })
          .padding({ left: 12, right: 12, top: 8, bottom: 8 })
          .borderRadius(12)
          .backgroundColor(this.tileFill())
          .border({ width: 1, color: this.palette.subtleLine })
          .onClick(() => { this.onSwitchTab(2); })

          // Selected route + Scope summary row
          Row({ space: 8 }) {
            Button({ type: ButtonType.Normal }) {
              Row({ space: 6 }) {
                Column({ space: 3 }) {
                  Text($r('app.string.home_current_node'))
                    .fontSize(12)
                    .fontColor(this.palette.muted)
                  Text(this.snapshot.selectedSummary.length > 0
                    ? this.snapshot.selectedSummary
                    : $r('app.string.home_node_unselected'))
                    .fontSize(14)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette.ink)
                    .maxLines(1)
                    .textOverflow({ overflow: TextOverflow.Ellipsis })
                }
                .layoutWeight(1)
                .alignItems(HorizontalAlign.Start)

                SymbolGlyph($r('sys.symbol.chevron_right'))
                  .fontSize(14)
                  .fontColor([this.palette.muted])
              }
              .width('100%')
              .alignItems(VerticalAlign.Center)
            }
            .layoutWeight(1)
            .constraintSize({ minHeight: 52 })
            .padding({ left: 12, right: 10, top: 8, bottom: 8 })
            .borderRadius(12)
            .backgroundColor(this.tileFill())
            .border({ width: 1, color: this.palette.subtleLine })
            .onClick(() => { this.onSwitchTab(1); })

            Button({ type: ButtonType.Normal }) {
              Column({ space: 3 }) {
                Text($r('app.string.scope_applied'))
                  .fontSize(12)
                  .fontColor(this.palette.muted)
                Row({ space: 4 }) {
                  Text(scopeModeLabel(this.activeScopeMode()))
                    .fontSize(14)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette.ink)
                    .maxLines(1)
                    .textOverflow({ overflow: TextOverflow.Ellipsis })
                  if (this.activeScopeCount() > 0) {
                    Text(`(${this.activeScopeCount()})`)
                      .fontSize(13)
                      .fontColor(this.palette.secondary)
                  }
                }
              }
              .width('100%')
              .alignItems(HorizontalAlign.Start)
            }
            .layoutWeight(1)
            .constraintSize({ minHeight: 52 })
            .padding({ left: 12, right: 10, top: 8, bottom: 8 })
            .borderRadius(12)
            .backgroundColor(this.tileFill())
            .border({ width: 1, color: this.palette.subtleLine })
            .onClick(() => { this.onOpenScopeSettings(); })
          }
          .width('100%')

          if (this.isConnected() && this.scopeLoaded && this.scopePending) {
            Text($r('app.string.scope_pending'))
              .fontSize(13)
              .fontColor(this.palette.warning)
              .width('100%')
          }

          // Primary Connect / Disconnect action
          if (this.availability !== VpnAvailability.Available) {
            Text(this.availabilityMessage())
              .fontSize(14)
              .fontColor(this.palette.warning)
              .width('100%')
              .padding(12)
              .borderRadius(10)
              .backgroundColor(this.palette.warningWash)
          } else if (!this.saved) {
            Button({ type: ButtonType.Normal }) {
              Text($r('app.string.home_go_import'))
                .fontSize(16)
                .fontWeight(FontWeight.Medium)
                .fontColor('#FFFFFF')
            }
            .width('100%')
            .height(50)
            .borderRadius(9)
            .backgroundColor(this.palette.primary)
            .onClick(() => { this.onSwitchTab(2); })
          } else if (this.isDisconnected()) {
            Button({ type: ButtonType.Normal }) {
              Row({ space: 8 }) {
                SymbolGlyph($r('sys.symbol.power'))
                  .fontSize(18)
                  .fontColor(['#FFFFFF'])
                Text($r('app.string.vpn_connect'))
                  .fontSize(16)
                  .fontWeight(FontWeight.Medium)
                  .fontColor('#FFFFFF')
              }
            }
            .width('100%')
            .height(50)
            .borderRadius(9)
            .backgroundColor(this.canConnect() ? this.palette.primary : this.palette.muted)
            .opacity(this.canConnect() ? 1 : 0.55)
            .enabled(this.canConnect())
            .onClick(() => { this.onConnect(); })
          } else {
            Button({ type: ButtonType.Normal }) {
              Row({ space: 8 }) {
                SymbolGlyph($r('sys.symbol.power'))
                  .fontSize(18)
                  .fontColor([this.palette.danger])
                Text(this.vpnPhase === VpnPhase.Stopping
                  ? $r('app.string.vpn_stopping')
                  : $r('app.string.vpn_disconnect'))
                  .fontSize(16)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.palette.danger)
              }
            }
            .width('100%')
            .height(50)
            .borderRadius(9)
            .backgroundColor(this.palette.dangerWash)
            .border({ width: 1, color: this.palette.danger })
            .enabled(this.vpnPhase !== VpnPhase.Stopping && !this.vpnActionPending)
            .onClick(() => { this.onDisconnect(); })
          }

          // Diagnostic / Reauth / Error banners preserved from original Index.ets
          if (this.pluginReauthMessage.length > 0) {
            Column({ space: 8 }) {
              Text(this.pluginReauthMessage)
                .fontSize(13)
                .fontColor(this.palette.danger)
              Button({ type: ButtonType.Normal }) {
                Text($r('app.string.plugin_reauth_action'))
                  .fontSize(14)
                  .fontWeight(FontWeight.Medium)
                  .fontColor('#FFFFFF')
              }
              .constraintSize({ minHeight: 44 })
              .padding({ left: 14, right: 14 })
              .borderRadius(9)
              .backgroundColor(this.palette.danger)
              .enabled(!this.busy)
              .onClick(() => { this.onOpenReauth(); })
            }
            .width('100%')
            .padding(12)
            .borderRadius(12)
            .backgroundColor(this.palette.dangerWash)
            .alignItems(HorizontalAlign.Start)
          }

          if (this.vpnStopError) {
            Text($r('app.string.vpn_stop_error'))
              .fontSize(13)
              .fontColor(this.palette.danger)
              .width('100%')
          }

          if (this.importError) {
            Text($r('app.string.profile_import_error'))
              .fontSize(13)
              .fontColor(this.palette.danger)
              .width('100%')
          }

          if (this.scopeReadError) {
            Row({ space: 10 }) {
              Text($r('app.string.scope_read_error'))
                .fontSize(13)
                .fontColor(this.palette.danger)
                .layoutWeight(1)
              Button({ type: ButtonType.Normal }) {
                Text($r('app.string.scope_retry'))
                  .fontSize(13)
                  .fontColor(this.palette.accent)
              }
              .constraintSize({ minHeight: 40 })
              .padding({ left: 10, right: 10 })
              .borderRadius(9)
              .backgroundColor(this.palette.wash)
              .onClick(() => { this.onRetryScope(); })
            }
            .width('100%')
            .alignItems(VerticalAlign.Center)
          }

          if (this.scopeConnectChanged) {
            Text($r('app.string.scope_connect_changed'))
              .fontSize(13)
              .fontColor(this.palette.warning)
              .width('100%')
          }

          if (this.emptyOnly() || this.scopeIssue !== ScopeIssue.None) {
            Text(this.scopeProblem())
              .fontSize(13)
              .fontColor(this.palette.warning)
              .width('100%')
          }
        }
        .width('100%')
        .padding(16)
        .borderRadius(18)
        .backgroundColor(this.palette.surface)
        .border({ width: 1, color: this.palette.line })
        .alignItems(HorizontalAlign.Start)

        // Routing Mode Segmented Control Card
        Column({ space: 10 }) {
          Text($r('app.string.home_mode_heading'))
            .fontSize(13)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.palette.secondary)
          Row({ space: 4 }) {
            this.modeSegment('rule')
            this.modeSegment('global')
            this.modeSegment('direct')
          }
          .width('100%')
          .padding(4)
          .borderRadius(12)
          .backgroundColor(this.palette.inset)
          .border({ width: 1, color: this.palette.subtleLine })
        }
        .width('100%')
        .padding(16)
        .borderRadius(18)
        .backgroundColor(this.palette.surface)
        .border({ width: 1, color: this.palette.line })
        .alignItems(HorizontalAlign.Start)

        // 2x2 Real-Time Metrics Card
        Column({ space: 10 }) {
          Text($r('app.string.home_metrics_heading'))
            .fontSize(13)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.palette.secondary)

          Row({ space: 10 }) {
            // Upload speed
            Column({ space: 6 }) {
              Row({ space: 6 }) {
                SymbolGlyph($r('sys.symbol.arrow_up'))
                  .fontSize(14)
                  .fontColor([this.palette.accent])
                Text($r('app.string.metric_up_speed'))
                  .fontSize(13)
                  .fontColor(this.palette.secondary)
              }
              Text(formatSpeed(this.isConnected() ? this.snapshot.upSpeed : 0))
                .fontSize(18)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.palette.ink)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
            }
            .layoutWeight(1)
            .padding(12)
            .borderRadius(12)
            .backgroundColor(this.tileFill())
            .border({ width: 1, color: this.palette.subtleLine })
            .alignItems(HorizontalAlign.Start)

            // Download speed
            Column({ space: 6 }) {
              Row({ space: 6 }) {
                SymbolGlyph($r('sys.symbol.arrow_down'))
                  .fontSize(14)
                  .fontColor([this.palette.success])
                Text($r('app.string.metric_down_speed'))
                  .fontSize(13)
                  .fontColor(this.palette.secondary)
              }
              Text(formatSpeed(this.isConnected() ? this.snapshot.downSpeed : 0))
                .fontSize(18)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.palette.ink)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
            }
            .layoutWeight(1)
            .padding(12)
            .borderRadius(12)
            .backgroundColor(this.tileFill())
            .border({ width: 1, color: this.palette.subtleLine })
            .alignItems(HorizontalAlign.Start)
          }
          .width('100%')

          Row({ space: 10 }) {
            // Session total traffic
            Column({ space: 6 }) {
              Text($r('app.string.metric_total_traffic'))
                .fontSize(13)
                .fontColor(this.palette.secondary)
              Text(formatBytes(this.isConnected()
                ? (this.snapshot.uploadTotal + this.snapshot.downloadTotal)
                : 0))
                .fontSize(18)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.palette.ink)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
              if (this.isConnected() && (this.snapshot.uploadTotal > 0 || this.snapshot.downloadTotal > 0)) {
                Text(`↑ ${formatBytes(this.snapshot.uploadTotal)} · ↓ ${formatBytes(this.snapshot.downloadTotal)}`)
                  .fontSize(11)
                  .fontColor(this.palette.muted)
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
              }
            }
            .layoutWeight(1)
            .constraintSize({ minHeight: 74 })
            .padding(12)
            .borderRadius(12)
            .backgroundColor(this.tileFill())
            .border({ width: 1, color: this.palette.subtleLine })
            .alignItems(HorizontalAlign.Start)

            // Active connections (tappable -> Activity tab)
            Button({ type: ButtonType.Normal }) {
              Column({ space: 6 }) {
                Row() {
                  Text($r('app.string.metric_connections'))
                    .fontSize(13)
                    .fontColor(this.palette.secondary)
                    .layoutWeight(1)
                  SymbolGlyph($r('sys.symbol.chevron_right'))
                    .fontSize(13)
                    .fontColor([this.palette.muted])
                }
                .width('100%')
                Text(`${this.isConnected() ? this.snapshot.activeConnections : 0}`)
                  .fontSize(18)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.palette.ink)
              }
              .width('100%')
              .alignItems(HorizontalAlign.Start)
            }
            .layoutWeight(1)
            .constraintSize({ minHeight: 74 })
            .padding(12)
            .borderRadius(12)
            .backgroundColor(this.tileFill())
            .border({ width: 1, color: this.palette.subtleLine })
            .onClick(() => { this.onSwitchTab(3); })
          }
          .width('100%')
        }
        .width('100%')
        .padding(16)
        .borderRadius(18)
        .backgroundColor(this.palette.surface)
        .border({ width: 1, color: this.palette.line })
        .alignItems(HorizontalAlign.Start)

        // Egress IP & Connectivity Check Card
        Column({ space: 12 }) {
          Row({ space: 10 }) {
            Text($r('app.string.home_egress_heading'))
              .fontSize(15)
              .fontWeight(FontWeight.Medium)
              .fontColor(this.palette.ink)
              .layoutWeight(1)
            Button({ type: ButtonType.Normal }) {
              Text(this.checkingNetwork ? $r('app.string.home_checking_ip') : $r('app.string.home_check_ip'))
                .fontSize(13)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.palette.accent)
            }
            .constraintSize({ minHeight: 48 })
            .padding({ left: 14, right: 14 })
            .borderRadius(9)
            .backgroundColor(this.palette.wash)
            .border({ width: 1, color: this.palette.line })
            .enabled(!this.checkingNetwork && this.filesDir.length > 0)
            .onClick(() => { this.triggerNetworkCheck(); })
          }
          .width('100%')
          .alignItems(VerticalAlign.Center)

          if (this.networkResult === undefined) {
            Text($r('app.string.home_egress_hint'))
              .fontSize(13)
              .fontColor(this.palette.muted)
              .width('100%')
          } else if (!this.networkResult.ok) {
            Text(this.networkResult.error !== undefined && this.networkResult.error.length > 0
              ? this.networkResult.error
              : $r('app.string.home_egress_failed'))
              .fontSize(13)
              .fontColor(this.palette.danger)
              .width('100%')
              .padding(12)
              .borderRadius(12)
              .backgroundColor(this.palette.dangerWash)
          } else {
            Column({ space: 4 }) {
              this.egressInfoRow(
                $r('app.string.home_egress_ip'),
                this.networkResult.ip ?? '—',
                this.palette.ink,
              )
              if (this.networkResult.country !== undefined && this.networkResult.country.length > 0) {
                Row().width('100%').height(1).backgroundColor(this.palette.subtleLine)
                this.egressInfoRow(
                  $r('app.string.home_egress_region'),
                  this.networkResult.country,
                  this.palette.ink,
                )
              }
              if (this.networkResult.isp !== undefined && this.networkResult.isp.length > 0) {
                Row().width('100%').height(1).backgroundColor(this.palette.subtleLine)
                this.egressInfoRow(
                  $r('app.string.home_egress_isp'),
                  this.networkResult.isp,
                  this.palette.secondary,
                )
              }
              if (this.networkResult.latencyMs !== undefined) {
                Row().width('100%').height(1).backgroundColor(this.palette.subtleLine)
                this.egressInfoRow(
                  $r('app.string.home_egress_latency'),
                  `${this.networkResult.latencyMs} ms`,
                  delayColor(this.networkResult.latencyMs, this.palette),
                )
              }
              if (this.networkResult.checkedAt !== undefined && this.networkResult.checkedAt.length > 0) {
                Text(this.networkResult.checkedAt)
                  .fontSize(11)
                  .fontColor(this.palette.muted)
                  .width('100%')
                  .textAlign(TextAlign.End)
                  .margin({ top: 4 })
              }
            }
            .width('100%')
            .padding({ left: 12, right: 12, top: 8, bottom: 8 })
            .borderRadius(12)
            .backgroundColor(this.tileFill())
            .border({ width: 1, color: this.palette.subtleLine })
          }
        }
        .width('100%')
        .padding(16)
        .borderRadius(18)
        .backgroundColor(this.palette.surface)
        .border({ width: 1, color: this.palette.line })
        .alignItems(HorizontalAlign.Start)
      }
      .width('100%')
      .padding({ left: 16, right: 16, top: 12, bottom: 20 })
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
    .height('100%')
    .align(Alignment.Top)
    .edgeEffect(EdgeEffect.Spring)
  }
}
