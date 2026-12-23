import {
  AppSettings,
  AppSettingsPatch,
  ThemeMode,
  defaultAppSettings,
} from '../model/AppActionClient';
import {
  ACCENT_PRESETS,
  PekoPalette,
  buildPalette,
} from '../model/Theme';
import { Scope, ScopeMode } from '../vpn/ApplicationScope';
import { ScopeDraft, ScopeIssue } from '../vpn/ScopeStore';
import { VpnAvailability, VpnReceipt } from '../vpn/VpnRequest';
import { ApplicationRuleEditor } from './ApplicationRuleEditor';
import { ApplicationScopeEditor, scopeModeLabel } from './ApplicationScopeEditor';

const LOG_LEVELS: string[] = ['error', 'warning', 'info', 'debug'];

@Component
export struct SettingsTab {
  @Prop filesDir: string = '';
  @Prop palette: PekoPalette = buildPalette(false, 0);
  @Prop @Watch('onSettingsSync') settings: AppSettings = defaultAppSettings();
  @Prop settingsBusy: boolean = false;
  @Prop settingsSaved: boolean = false;
  @Prop settingsError: string = '';
  @Prop settingsNeedsReconnect: boolean = false;
  @Prop subPage: string = 'root';
  @Prop saved: boolean = false;
  @Prop availability: VpnAvailability = VpnAvailability.CoreUnavailable;
  @Prop vpnActionPending: boolean = false;
  @Prop savedDraft: ScopeDraft = { revision: '0', scope: { mode: ScopeMode.All, app_ids: [] } };
  @Prop appliedReceipt: VpnReceipt | undefined = undefined;
  @Prop scopeLoaded: boolean = false;
  @Prop scopeReadError: boolean = false;
  @Prop scopeSaveError: boolean = false;
  @Prop scopeSaving: boolean = false;
  @Prop scopeIssue: ScopeIssue = ScopeIssue.None;
  @Prop boundPluginName: string = '';
  @Prop coreVersion: string = '';
  @Prop appVersion: string = '1.0.0';

  onUpdateSettings: (patch: AppSettingsPatch) => Promise<void> = async (): Promise<void> => {};
  onSelectSubPage: (sub: string) => void = (): void => {};
  onSaveScope: (scope: Scope, revision: string) => Promise<boolean> = async (): Promise<boolean> => false;
  onRetryScope: () => Promise<void> = async (): Promise<void> => {};
  onOpenPlugins: () => void = (): void => {};

  @State private delayUrlDraft: string = 'https://www.gstatic.com/generate_204';
  private lastSyncedDelayUrl: string = 'https://www.gstatic.com/generate_204';

  aboutToAppear(): void {
    this.delayUrlDraft = this.settings.delayTestUrl;
    this.lastSyncedDelayUrl = this.settings.delayTestUrl;
  }

  private onSettingsSync(): void {
    if (this.settings.delayTestUrl !== this.lastSyncedDelayUrl) {
      this.delayUrlDraft = this.settings.delayTestUrl;
      this.lastSyncedDelayUrl = this.settings.delayTestUrl;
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

  private availabilityMessage(): Resource {
    return this.availability === VpnAvailability.RequiresApi22
      ? $r('app.string.vpn_requires_api')
      : $r('app.string.vpn_core_unavailable');
  }

  private themeModeLabel(mode: ThemeMode): Resource {
    switch (mode) {
      case 'light':
        return $r('app.string.theme_light');
      case 'dark':
        return $r('app.string.theme_dark');
      default:
        return $r('app.string.theme_system');
    }
  }

  private canSaveDelayUrl(): boolean {
    const trimmed = this.delayUrlDraft.trim();
    return !this.settingsBusy && trimmed.length > 0 && trimmed !== this.settings.delayTestUrl;
  }

  @Builder
  private themeSegment(mode: ThemeMode) {
    Button({ type: ButtonType.Normal }) {
      Text(this.themeModeLabel(mode))
        .fontSize(14)
        .fontWeight(this.settings.themeMode === mode ? FontWeight.Medium : FontWeight.Normal)
        .fontColor(this.settings.themeMode === mode ? this.palette.accent : this.palette.secondary)
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
    }
    .layoutWeight(1)
    .height(44)
    .borderRadius(9)
    .backgroundColor(this.settings.themeMode === mode ? this.palette.surface : Color.Transparent)
    .border({
      width: this.settings.themeMode === mode ? 1 : 0,
      color: this.settings.themeMode === mode ? this.palette.line : Color.Transparent,
    })
    .enabled(!this.settingsBusy)
    .onClick(() => {
      if (this.settings.themeMode !== mode) {
        const patch: AppSettingsPatch = { themeMode: mode };
        this.onUpdateSettings(patch);
      }
    })
  }

  @Builder
  private accentSwatch(presetIndex: number) {
    Button({ type: ButtonType.Normal }) {
      Row({ space: 8 }) {
        Row()
          .width(16)
          .height(16)
          .borderRadius(8)
          .backgroundColor(this.palette.isDark
            ? ACCENT_PRESETS[presetIndex].darkPrimary
            : ACCENT_PRESETS[presetIndex].lightPrimary)
          .border({ width: 1, color: this.palette.line })
        Text(ACCENT_PRESETS[presetIndex].nameZh)
          .fontSize(13)
          .fontWeight(this.settings.accentIndex === presetIndex ? FontWeight.Medium : FontWeight.Normal)
          .fontColor(this.settings.accentIndex === presetIndex ? this.palette.accent : this.palette.ink)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
      }
      .justifyContent(FlexAlign.Center)
      .alignItems(VerticalAlign.Center)
      .width('100%')
    }
    .layoutWeight(1)
    .constraintSize({ minHeight: 48 })
    .padding({ left: 8, right: 8 })
    .borderRadius(10)
    .backgroundColor(this.settings.accentIndex === presetIndex
      ? this.palette.wash
      : (this.palette.isDark ? this.palette.card : this.palette.canvas))
    .border({
      width: this.settings.accentIndex === presetIndex ? 1.5 : 1,
      color: this.settings.accentIndex === presetIndex ? this.palette.accent : this.palette.subtleLine,
    })
    .accessibilityText(`${ACCENT_PRESETS[presetIndex].nameZh} ${ACCENT_PRESETS[presetIndex].nameEn}`)
    .enabled(!this.settingsBusy)
    .onClick(() => {
      if (this.settings.accentIndex !== presetIndex) {
        const patch: AppSettingsPatch = { accentIndex: presetIndex };
        this.onUpdateSettings(patch);
      }
    })
  }

  @Builder
  private logLevelButton(level: string) {
    Button({ type: ButtonType.Normal }) {
      Text(level.toUpperCase())
        .fontSize(12)
        .fontWeight(this.settings.logLevel === level ? FontWeight.Medium : FontWeight.Normal)
        .fontColor(this.settings.logLevel === level ? this.palette.accent : this.palette.secondary)
        .maxLines(1)
    }
    .layoutWeight(1)
    .height(44)
    .borderRadius(9)
    .backgroundColor(this.settings.logLevel === level ? this.palette.surface : Color.Transparent)
    .border({
      width: this.settings.logLevel === level ? 1 : 0,
      color: this.settings.logLevel === level ? this.palette.line : Color.Transparent,
    })
    .enabled(!this.settingsBusy)
    .onClick(() => {
      if (this.settings.logLevel !== level) {
        const patch: AppSettingsPatch = { logLevel: level };
        this.onUpdateSettings(patch);
      }
    })
  }

  @Builder
  private subPageHeader(title: Resource, backEnabled: boolean) {
    Row({ space: 10 }) {
      Button({ type: ButtonType.Normal }) {
        Row({ space: 4 }) {
          SymbolGlyph($r('sys.symbol.chevron_left'))
            .fontSize(16)
            .fontColor([this.palette.accent])
          Text($r('app.string.settings_back_to_settings'))
            .fontSize(14)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.palette.accent)
        }
      }
      .constraintSize({ minHeight: 48 })
      .padding({ left: 10, right: 12 })
      .borderRadius(9)
      .backgroundColor(this.palette.surface)
      .border({ width: 1, color: this.palette.line })
      .enabled(backEnabled)
      .onClick(() => { this.onSelectSubPage('root'); })

      Text(title)
        .fontSize(20)
        .fontWeight(FontWeight.Bold)
        .fontColor(this.palette.ink)
        .layoutWeight(1)
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
    }
    .width('100%')
    .alignItems(VerticalAlign.Center)
  }

  @Builder
  private scopeSubView() {
    Column({ space: 12 }) {
      this.subPageHeader($r('app.string.scope_heading'), !this.scopeSaving)

      Column({ space: 12 }) {
        if (this.scopeLoaded) {
          ApplicationScopeEditor({
            savedScope: this.savedDraft.scope,
            savedRevision: this.savedDraft.revision,
            saving: this.scopeSaving || this.vpnActionPending,
            onSave: (scope: Scope, revision: string): Promise<boolean> => this.onSaveScope(scope, revision),
          })
        } else if (this.scopeReadError) {
          Text($r('app.string.scope_read_error'))
            .fontSize(14)
            .fontColor(this.palette.danger)
          Button({ type: ButtonType.Normal }) {
            Text($r('app.string.scope_retry'))
              .fontSize(14)
              .fontColor('#FFFFFF')
          }
          .constraintSize({ minHeight: 48 })
          .padding({ left: 16, right: 16 })
          .borderRadius(9)
          .backgroundColor(this.palette.primary)
          .onClick(() => { this.onRetryScope(); })
        }

        if (this.scopeSaveError) {
          Text($r('app.string.scope_save_error'))
            .fontSize(14)
            .fontColor(this.palette.danger)
        }

        if (this.emptyOnly() || this.scopeIssue !== ScopeIssue.None) {
          Text(this.scopeProblem())
            .fontSize(14)
            .fontColor(this.palette.warning)
        }

        if (this.availability !== VpnAvailability.Available) {
          Text(this.availabilityMessage())
            .fontSize(14)
            .fontColor(this.palette.warning)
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
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  private rulesSubView() {
    Column({ space: 12 }) {
      this.subPageHeader($r('app.string.application_rules_heading'), true)

      Column({ space: 12 }) {
        if (this.saved) {
          ApplicationRuleEditor({
            filesDir: this.filesDir,
            applied: this.appliedReceipt?.appliedApplicationRules,
          })
        } else {
          Text($r('app.string.settings_app_rules_need_profile'))
            .fontSize(14)
            .fontColor(this.palette.secondary)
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
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  private navRow(title: Resource, subtitle: Resource, badge: ResourceStr, actionKey: string) {
    Button({ type: ButtonType.Normal }) {
      Row({ space: 10 }) {
        Column({ space: 3 }) {
          Row({ space: 8 }) {
            Text(title)
              .fontSize(16)
              .fontWeight(FontWeight.Medium)
              .fontColor(this.palette.ink)
            if (typeof badge !== 'string' || badge.length > 0) {
              Text(badge)
                .fontSize(12)
                .fontColor(this.palette.accent)
                .padding({ left: 8, right: 8, top: 2, bottom: 2 })
                .borderRadius(999)
                .backgroundColor(this.palette.wash)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
            }
          }
          Text(subtitle)
            .fontSize(13)
            .fontColor(this.palette.secondary)
            .maxLines(2)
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
    .constraintSize({ minHeight: 60 })
    .padding({ left: 16, right: 16, top: 12, bottom: 12 })
    .backgroundColor(Color.Transparent)
    .onClick(() => {
      if (actionKey === 'plugins') {
        this.onOpenPlugins();
      } else {
        this.onSelectSubPage(actionKey);
      }
    })
  }

  @Builder
  private rootView() {
    Column({ space: 12 }) {
      // Page heading
      Row() {
        Text($r('app.string.settings_heading'))
          .fontSize(24)
          .fontWeight(FontWeight.Bold)
          .fontColor(this.palette.ink)
      }
      .width('100%')
      .constraintSize({ minHeight: 44 })
      .alignItems(VerticalAlign.Center)

      if (this.settingsError.length > 0) {
        Text(this.settingsError)
          .fontSize(13)
          .fontColor(this.palette.danger)
          .width('100%')
          .padding(12)
          .borderRadius(12)
          .backgroundColor(this.palette.dangerWash)
      } else if (this.settingsNeedsReconnect) {
        Text($r('app.string.home_reconnect_needed'))
          .fontSize(13)
          .fontColor(this.palette.warning)
          .width('100%')
          .padding(12)
          .borderRadius(12)
          .backgroundColor(this.palette.warningWash)
      } else if (this.settingsSaved) {
        Text($r('app.string.settings_saved'))
          .fontSize(13)
          .fontColor(this.palette.success)
          .width('100%')
          .padding(12)
          .borderRadius(12)
          .backgroundColor(this.palette.successWash)
      }

      // Appearance Card
      Column({ space: 12 }) {
        Text($r('app.string.settings_appearance'))
          .fontSize(15)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.palette.ink)

        Column({ space: 8 }) {
          Text($r('app.string.settings_theme_mode'))
            .fontSize(13)
            .fontColor(this.palette.secondary)
          Row({ space: 4 }) {
            this.themeSegment('system')
            this.themeSegment('light')
            this.themeSegment('dark')
          }
          .width('100%')
          .padding(4)
          .borderRadius(12)
          .backgroundColor(this.palette.inset)
          .border({ width: 1, color: this.palette.subtleLine })
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)

        Column({ space: 8 }) {
          Text($r('app.string.settings_accent'))
            .fontSize(13)
            .fontColor(this.palette.secondary)
          Row({ space: 8 }) {
            this.accentSwatch(0)
            this.accentSwatch(1)
            this.accentSwatch(2)
          }
          .width('100%')
          Row({ space: 8 }) {
            this.accentSwatch(3)
            this.accentSwatch(4)
            this.accentSwatch(5)
          }
          .width('100%')
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
      }
      .width('100%')
      .padding(16)
      .borderRadius(18)
      .backgroundColor(this.palette.surface)
      .border({ width: 1, color: this.palette.line })
      .alignItems(HorizontalAlign.Start)

      // Network & Core Card
      Column({ space: 14 }) {
        Text($r('app.string.settings_network_core'))
          .fontSize(15)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.palette.ink)

        // IPv6 Toggle
        Row({ space: 12 }) {
          Column({ space: 3 }) {
            Text($r('app.string.settings_ipv6'))
              .fontSize(15)
              .fontWeight(FontWeight.Medium)
              .fontColor(this.palette.ink)
            Text($r('app.string.settings_ipv6_desc'))
              .fontSize(13)
              .fontColor(this.palette.secondary)
          }
          .layoutWeight(1)
          .alignItems(HorizontalAlign.Start)

          Toggle({ type: ToggleType.Switch, isOn: this.settings.ipv6 })
            .selectedColor(this.palette.primary)
            .enabled(!this.settingsBusy)
            .onChange((isOn: boolean) => {
              if (isOn !== this.settings.ipv6) {
                const patch: AppSettingsPatch = { ipv6: isOn };
                this.onUpdateSettings(patch);
              }
            })
        }
        .width('100%')
        .constraintSize({ minHeight: 52 })
        .alignItems(VerticalAlign.Center)

        Row().width('100%').height(1).backgroundColor(this.palette.subtleLine)

        // Log Level Selector
        Column({ space: 8 }) {
          Text($r('app.string.settings_log_level'))
            .fontSize(13)
            .fontColor(this.palette.secondary)
          Row({ space: 4 }) {
            ForEach(LOG_LEVELS, (level: string) => {
              this.logLevelButton(level)
            }, (level: string): string => level)
          }
          .width('100%')
          .padding(4)
          .borderRadius(12)
          .backgroundColor(this.palette.inset)
          .border({ width: 1, color: this.palette.subtleLine })
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)

        Row().width('100%').height(1).backgroundColor(this.palette.subtleLine)

        // Delay Test URL
        Column({ space: 8 }) {
          Text($r('app.string.settings_delay_url'))
            .fontSize(13)
            .fontColor(this.palette.secondary)
          TextInput({
            text: this.delayUrlDraft,
            placeholder: $r('app.string.settings_delay_url_placeholder'),
          })
            .height(48)
            .fontSize(14)
            .fontColor(this.palette.ink)
            .placeholderColor(this.palette.muted)
            .backgroundColor(this.palette.inset)
            .border({ width: 1, color: this.palette.line })
            .borderRadius(9)
            .enabled(!this.settingsBusy)
            .onChange((value: string) => {
              this.delayUrlDraft = value;
            })
          Button({ type: ButtonType.Normal }) {
            Text($r('app.string.settings_delay_url_save'))
              .fontSize(14)
              .fontWeight(FontWeight.Medium)
              .fontColor(this.canSaveDelayUrl() ? '#FFFFFF' : this.palette.muted)
          }
          .width('100%')
          .height(48)
          .borderRadius(9)
          .backgroundColor(this.canSaveDelayUrl() ? this.palette.primary : this.palette.inset)
          .border({
            width: this.canSaveDelayUrl() ? 0 : 1,
            color: this.canSaveDelayUrl() ? Color.Transparent : this.palette.subtleLine,
          })
          .enabled(this.canSaveDelayUrl())
          .onClick(() => {
            const trimmed = this.delayUrlDraft.trim();
            if (trimmed.length > 0) {
              const patch: AppSettingsPatch = { delayTestUrl: trimmed };
              this.onUpdateSettings(patch);
            }
          })
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
      }
      .width('100%')
      .padding(16)
      .borderRadius(18)
      .backgroundColor(this.palette.surface)
      .border({ width: 1, color: this.palette.line })
      .alignItems(HorizontalAlign.Start)

      // Routing & Plugins Navigation Card
      Column() {
        Text($r('app.string.settings_routing_section'))
          .fontSize(13)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.palette.secondary)
          .width('100%')
          .padding({ left: 16, right: 16, top: 14, bottom: 6 })

        this.navRow(
          $r('app.string.scope_heading'),
          $r('app.string.settings_app_scope_desc'),
          scopeModeLabel(this.savedDraft.scope.mode),
          'scope',
        )
        Row().width('100%').height(1).backgroundColor(this.palette.subtleLine)
        this.navRow(
          $r('app.string.application_rules_heading'),
          $r('app.string.settings_app_rules_desc'),
          '',
          'rules',
        )
        Row().width('100%').height(1).backgroundColor(this.palette.subtleLine)
        this.navRow(
          $r('app.string.plugins_open'),
          $r('app.string.settings_plugins_desc'),
          this.boundPluginName,
          'plugins',
        )
      }
      .width('100%')
      .borderRadius(18)
      .backgroundColor(this.palette.surface)
      .border({ width: 1, color: this.palette.line })
      .clip(true)
      .alignItems(HorizontalAlign.Start)

      // About & Core Version Card
      Column({ space: 10 }) {
        Text($r('app.string.settings_about'))
          .fontSize(15)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.palette.ink)

        Row() {
          Text($r('app.string.settings_app_version'))
            .fontSize(14)
            .fontColor(this.palette.secondary)
          Text(`Peko ${this.appVersion}`)
            .fontSize(14)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.palette.ink)
        }
        .width('100%')
        .justifyContent(FlexAlign.SpaceBetween)
        .constraintSize({ minHeight: 36 })

        Row().width('100%').height(1).backgroundColor(this.palette.subtleLine)

        Row() {
          Text($r('app.string.settings_core_version'))
            .fontSize(14)
            .fontColor(this.palette.secondary)
          Text(this.coreVersion.length > 0
            ? this.coreVersion
            : (this.availability === VpnAvailability.Available
              ? $r('app.string.settings_core_stopped')
              : $r('app.string.settings_core_unavailable')))
            .fontSize(14)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.palette.ink)
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        .width('100%')
        .justifyContent(FlexAlign.SpaceBetween)
        .constraintSize({ minHeight: 36 })

        if (this.availability !== VpnAvailability.Available) {
          Text(this.availabilityMessage())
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
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  build() {
    Scroll() {
      Column() {
        if (this.subPage === 'scope') {
          this.scopeSubView()
        } else if (this.subPage === 'rules') {
          this.rulesSubView()
        } else {
          this.rootView()
        }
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
