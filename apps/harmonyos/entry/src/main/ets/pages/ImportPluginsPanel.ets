import profile from 'libpeko_harmony.so';

export interface PluginMatcherSpec {
  schemes?: string[];
  url_prefixes?: string[];
}

export interface PluginFieldOption {
  value: string;
  label: string;
}

export interface PluginFieldCondition {
  field: string;
  equals?: string;
  in?: string[];
}

export interface PluginRawInputSpec {
  enabled: boolean;
  label: string;
  placeholder: string;
  description: string;
  required: boolean;
  visible_when?: PluginFieldCondition;
}

export interface PluginFieldSpec {
  key: string;
  label: string;
  type: 'text' | 'secret' | 'checkbox' | 'select';
  required: boolean;
  placeholder: string;
  description: string;
  default?: string;
  options: PluginFieldOption[];
  advanced: boolean;
  visible_when?: PluginFieldCondition;
}

export interface PluginView {
  id: string;
  name: string;
  version: string;
  description: string;
  enabled: boolean;
  approved: boolean;
  before_activate: boolean;
  match: PluginMatcherSpec;
  input?: PluginRawInputSpec;
  fields: PluginFieldSpec[];
  error: string;
}

export interface ProfilePluginBindingView {
  plugin_id: string;
  raw_input?: string;
  public_fields: Record<string, string>;
  saved_secret_keys: string[];
  has_session: boolean;
}

export interface PluginActionResponse {
  ok: boolean;
  reauth_required?: boolean;
  error?: string;
  plugins?: PluginView[];
  plugin?: PluginView | null;
  binding?: ProfilePluginBindingView | null;
  plugin_missing?: boolean;
  plugin_name?: string;
  ran?: boolean;
  refreshed?: boolean;
}

function matchesCondition(
  condition: PluginFieldCondition | undefined,
  values: Map<string, string>,
): boolean {
  if (condition === undefined) {
    return true;
  }
  const current = values.get(condition.field) ?? '';
  if (condition.equals !== undefined && current !== condition.equals) {
    return false;
  }
  if (condition.in !== undefined && condition.in.length > 0 && !condition.in.includes(current)) {
    return false;
  }
  return condition.equals !== undefined || (condition.in !== undefined && condition.in.length > 0);
}

function defaultFieldValues(plugin: PluginView): Map<string, string> {
  const values = new Map<string, string>();
  for (const field of plugin.fields) {
    if (field.type === 'checkbox') {
      values.set(field.key, field.default === 'true' ? 'true' : 'false');
    } else if (field.type === 'select') {
      const fallback = field.default ?? (field.options.length > 0 ? field.options[0].value : '');
      values.set(field.key, fallback);
    }
  }
  return values;
}

function rawInputVisible(plugin: PluginView, values: Map<string, string>): boolean {
  if (plugin.input !== undefined) {
    if (!plugin.input.enabled) {
      return false;
    }
    return matchesCondition(plugin.input.visible_when, values);
  }
  return (plugin.match.schemes?.length ?? 0) > 0 || (plugin.match.url_prefixes?.length ?? 0) > 0;
}

function rawInputRequired(plugin: PluginView, values: Map<string, string>): boolean {
  return plugin.input !== undefined && rawInputVisible(plugin, values) && plugin.input.required;
}

function hasVisibleAdvancedFields(plugin: PluginView, values: Map<string, string>): boolean {
  return plugin.fields.some((f) => f.advanced && matchesCondition(f.visible_when, values));
}

function shouldAutoExpandAdvanced(plugin: PluginView, values: Map<string, string>): boolean {
  const visible = plugin.fields.filter((f) => matchesCondition(f.visible_when, values));
  return visible.some((f) => f.advanced && f.required) ||
    (visible.length > 0 && visible.every((f) => f.advanced));
}

function canSubmitPluginForm(
  plugin: PluginView,
  rawInput: string,
  values: Map<string, string>,
  savedSecrets: Set<string>,
  clearedSecrets: Set<string>,
  editMode: boolean,
): boolean {
  if (!plugin.enabled || !plugin.approved) {
    return false;
  }
  if (rawInputRequired(plugin, values) && rawInput.trim().length === 0) {
    return false;
  }
  for (const field of plugin.fields) {
    if (!matchesCondition(field.visible_when, values) || !field.required) {
      continue;
    }
    const live = values.get(field.key) ?? '';
    if (field.type === 'secret') {
      const kept = editMode && savedSecrets.has(field.key) && !clearedSecrets.has(field.key);
      if (!kept && live.length === 0) {
        return false;
      }
    } else if (field.type === 'checkbox') {
      if (live !== 'true') {
        return false;
      }
    } else if (live.trim().length === 0) {
      return false;
    }
  }
  return true;
}

@Component
export struct ImportPluginsPanel {
  @Prop filesDir: string = '';
  @Prop initialEditMode: boolean = false;
  @Prop initialReauthMode: boolean = false;
  @Prop initialReauthMessage: string = '';
  onClose: () => void = () => {};
  onProfileUpdated: (reauthenticated: boolean) => void = () => {};

  @State private busy: boolean = false;
  @State private error: string = '';
  @State private notice: string = '';
  @State private plugins: PluginView[] = [];
  @State private installSource: string = '';
  @State private boundBinding: ProfilePluginBindingView | null = null;
  @State private boundPlugin: PluginView | null = null;
  @State private boundPluginMissing: boolean = false;

  @State private activePlugin: PluginView | null = null;
  @State private editMode: boolean = false;
  @State private reauthMode: boolean = false;
  @State private reauthMessage: string = '';
  @State private rawInput: string = '';
  @State private formInstanceId: number = 0;
  @State private visibilityRevision: number = 0;
  @State private canSubmit: boolean = false;
  @State private showAdvanced: boolean = false;
  private fieldValues: Map<string, string> = new Map<string, string>();
  private savedSecrets: Set<string> = new Set<string>();
  private clearedSecrets: Set<string> = new Set<string>();

  aboutToAppear(): void {
    this.loadAll(this.initialEditMode || this.initialReauthMode, this.initialReauthMode, this.initialReauthMessage);
  }

  private async runAction(payload: string): Promise<PluginActionResponse> {
    const raw = await profile.pluginAction(this.filesDir, payload);
    return JSON.parse(raw) as PluginActionResponse;
  }

  private async loadAll(openEditor: boolean, openReauth: boolean, reauthMsg: string): Promise<void> {
    this.busy = true;
    this.error = '';
    try {
      const listRes = await this.runAction(JSON.stringify({ action: 'list' }));
      if (!listRes.ok) {
        this.error = listRes.error ?? '';
        return;
      }
      this.plugins = listRes.plugins ?? [];
      const bindRes = await this.runAction(JSON.stringify({ action: 'binding' }));
      if (bindRes.ok) {
        this.boundBinding = bindRes.binding ?? null;
        this.boundPlugin = bindRes.plugin ?? null;
        this.boundPluginMissing = bindRes.plugin_missing ?? false;
      }
      if (openEditor && this.boundBinding !== null && this.boundPlugin !== null) {
        this.openForm(this.boundPlugin, true, openReauth, reauthMsg);
      }
    } catch {
      this.error = 'Failed to load plugins';
    } finally {
      this.busy = false;
    }
  }

  private openForm(plugin: PluginView, edit: boolean, reauth: boolean, message: string): void {
    this.activePlugin = plugin;
    this.editMode = edit;
    this.reauthMode = reauth;
    this.reauthMessage = message;
    this.error = '';
    this.notice = '';
    const values = defaultFieldValues(plugin);
    this.savedSecrets = new Set<string>();
    this.clearedSecrets = new Set<string>();
    if (edit && this.boundBinding !== null) {
      this.rawInput = this.boundBinding.raw_input ?? '';
      const entries = Object.entries(this.boundBinding.public_fields);
      for (const entry of entries) {
        values.set(entry[0], entry[1]);
      }
      for (const key of this.boundBinding.saved_secret_keys) {
        this.savedSecrets.add(key);
      }
    } else {
      this.rawInput = '';
    }
    this.fieldValues = values;
    this.showAdvanced = shouldAutoExpandAdvanced(plugin, values);
    ++this.formInstanceId;
    ++this.visibilityRevision;
    this.refreshCanSubmit(plugin);
  }

  private refreshCanSubmit(plugin: PluginView): void {
    this.canSubmit = canSubmitPluginForm(
      plugin,
      this.rawInput,
      this.fieldValues,
      this.savedSecrets,
      this.clearedSecrets,
      this.editMode,
    );
  }

  private visibilitySignature(plugin: PluginView): string {
    const visibleKeys = plugin.fields
      .filter((f) => matchesCondition(f.visible_when, this.fieldValues))
      .map((f) => `${f.key}:${f.advanced ? '1' : '0'}:${f.required ? '1' : '0'}`)
      .join(',');
    return `${rawInputVisible(plugin, this.fieldValues) ? '1' : '0'}:${rawInputRequired(plugin, this.fieldValues) ? '1' : '0'}|${visibleKeys}`;
  }

  private selectOptions(field: PluginFieldSpec): SelectOption[] {
    return field.options.map((opt): SelectOption => {
      return { value: opt.label };
    });
  }

  private selectedOptionIndex(field: PluginFieldSpec): number {
    const current = this.fieldValues.get(field.key) ?? field.default ?? '';
    return Math.max(0, field.options.findIndex((opt) => opt.value === current));
  }

  private selectedOptionLabel(field: PluginFieldSpec): string {
    const current = this.fieldValues.get(field.key) ?? field.default ?? '';
    const found = field.options.find((opt) => opt.value === current);
    return found !== undefined ? found.label : current;
  }

  private setFieldValue(plugin: PluginView, field: PluginFieldSpec, value: string): void {
    const beforeVis = this.visibilitySignature(plugin);
    if (field.type === 'secret' && value.length > 0) {
      this.clearedSecrets.delete(field.key);
    }
    this.fieldValues.set(field.key, value);
    const afterVis = this.visibilitySignature(plugin);
    if (field.type === 'select' || field.type === 'checkbox') {
      if (shouldAutoExpandAdvanced(plugin, this.fieldValues)) {
        this.showAdvanced = true;
      }
      ++this.visibilityRevision;
    } else if (beforeVis !== afterVis) {
      ++this.visibilityRevision;
    }
    this.refreshCanSubmit(plugin);
  }

  private toggleClearSecret(key: string): void {
    if (this.clearedSecrets.has(key)) {
      this.clearedSecrets.delete(key);
    } else {
      this.clearedSecrets.add(key);
      this.fieldValues.delete(key);
    }
    ++this.formInstanceId;
    if (this.activePlugin !== null) {
      this.refreshCanSubmit(this.activePlugin);
    }
  }

  private async installPlugin(): Promise<void> {
    const source = this.installSource.trim();
    if (this.busy || source.length === 0) {
      return;
    }
    this.busy = true;
    this.error = '';
    this.notice = '';
    try {
      const res = await this.runAction(JSON.stringify({ action: 'install', source: source }));
      if (!res.ok) {
        this.error = res.error ?? '';
        return;
      }
      this.installSource = '';
      this.notice = res.plugin?.name ?? '';
      await this.loadAll(false, false, '');
    } finally {
      this.busy = false;
    }
  }

  private async togglePlugin(plugin: PluginView): Promise<void> {
    if (this.busy) {
      return;
    }
    this.busy = true;
    this.error = '';
    try {
      const res = await this.runAction(JSON.stringify({
        action: 'toggle',
        id: plugin.id,
        enabled: !plugin.enabled,
      }));
      if (!res.ok) {
        this.error = res.error ?? '';
        return;
      }
      await this.loadAll(false, false, '');
    } finally {
      this.busy = false;
    }
  }

  private async removePlugin(plugin: PluginView): Promise<void> {
    if (this.busy) {
      return;
    }
    this.busy = true;
    this.error = '';
    try {
      const res = await this.runAction(JSON.stringify({ action: 'remove', id: plugin.id }));
      if (!res.ok) {
        this.error = res.error ?? '';
        return;
      }
      await this.loadAll(false, false, '');
    } finally {
      this.busy = false;
    }
  }

  private async submitImport(): Promise<void> {
    if (this.busy || this.activePlugin === null) {
      return;
    }
    const plugin = this.activePlugin;
    this.busy = true;
    this.error = '';
    try {
      const fieldsObj: Record<string, string> = {};
      for (const field of plugin.fields) {
        if (!matchesCondition(field.visible_when, this.fieldValues)) {
          continue;
        }
        const value = this.fieldValues.get(field.key);
        if (value !== undefined && (field.type !== 'secret' || value.length > 0)) {
          fieldsObj[field.key] = value;
        }
      }
      const res = await this.runAction(JSON.stringify({
        action: 'import',
        plugin_id: plugin.id,
        raw_input: rawInputVisible(plugin, this.fieldValues) ? this.rawInput : undefined,
        fields: fieldsObj,
      }));
      if (!res.ok) {
        this.error = res.error ?? '';
        return;
      }
      this.activePlugin = null;
      await this.loadAll(false, false, '');
      this.onProfileUpdated(false);
    } finally {
      this.busy = false;
    }
  }

  private async submitEditReauth(refresh: boolean, reauth: boolean): Promise<void> {
    if (this.busy || this.activePlugin === null) {
      return;
    }
    const plugin = this.activePlugin;
    this.busy = true;
    this.error = '';
    try {
      const publicObj: Record<string, string> = {};
      const secretObj: Record<string, string> = {};
      for (const field of plugin.fields) {
        if (!matchesCondition(field.visible_when, this.fieldValues)) {
          continue;
        }
        const value = this.fieldValues.get(field.key);
        if (value === undefined) {
          continue;
        }
        if (field.type === 'secret') {
          if (value.length > 0) {
            secretObj[field.key] = value;
          }
        } else {
          publicObj[field.key] = value;
        }
      }
      const res = await this.runAction(JSON.stringify({
        action: 'edit_reauth',
        raw_input: rawInputVisible(plugin, this.fieldValues) ? this.rawInput : undefined,
        public_fields: publicObj,
        secret_updates: secretObj,
        clear_secrets: Array.from(this.clearedSecrets),
        refresh: refresh,
        reauth: reauth,
      }));
      if (!res.ok) {
        this.error = res.error ?? '';
        if (res.reauth_required) {
          this.reauthMode = true;
          this.reauthMessage = this.error;
        }
        return;
      }
      this.activePlugin = null;
      await this.loadAll(false, false, '');
      this.onProfileUpdated(reauth || refresh);
    } finally {
      this.busy = false;
    }
  }

  @Builder
  private fieldControl(plugin: PluginView, field: PluginFieldSpec) {
    Column({ space: 6 }) {
      Text(field.required ? `${field.label} *` : field.label)
        .fontSize(15)
        .fontWeight(FontWeight.Medium)
      if (field.type === 'select') {
        Select(this.selectOptions(field))
          .selected(this.selectedOptionIndex(field))
          .value(this.selectedOptionLabel(field))
          .enabled(!this.busy && this.visibilityRevision >= 0)
          .onSelect((index: number) => {
            if (index >= 0 && index < field.options.length) {
              this.setFieldValue(plugin, field, field.options[index].value);
            }
          })
      } else if (field.type === 'checkbox') {
        Toggle({
          type: ToggleType.Switch,
          isOn: (this.fieldValues.get(field.key) ?? 'false') === 'true',
        })
          .enabled(!this.busy && this.visibilityRevision >= 0)
          .onChange((checked: boolean) => {
            this.setFieldValue(plugin, field, checked ? 'true' : 'false');
          })
      } else {
        Row({ space: 8 }) {
          TextInput({
            text: this.fieldValues.get(field.key) ?? '',
            placeholder: field.type === 'secret' && this.editMode && this.savedSecrets.has(field.key)
              ? (this.clearedSecrets.has(field.key) ? '' : $r('app.string.plugin_secret_keep_placeholder'))
              : field.placeholder,
          })
            .type(field.type === 'secret' ? InputType.Password : InputType.Normal)
            .enabled(!this.busy && !(field.type === 'secret' && this.clearedSecrets.has(field.key)))
            .layoutWeight(1)
            .onChange((value: string) => {
              this.setFieldValue(plugin, field, value);
            })
          if (this.editMode && field.type === 'secret' && this.savedSecrets.has(field.key)) {
            Button(this.clearedSecrets.has(field.key) ? $r('app.string.plugin_undo_clear') : $r('app.string.plugin_clear_secret'))
              .buttonStyle(this.clearedSecrets.has(field.key) ? ButtonStyleMode.EMPHASIZED : ButtonStyleMode.NORMAL)
              .enabled(!this.busy)
              .onClick(() => { this.toggleClearSecret(field.key); })
          }
        }
      }
      if (field.description.length > 0) {
        Text(field.description).fontSize(13).opacity(0.75)
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  private formView(plugin: PluginView) {
    Column({ space: 14 }) {
      Row({ space: 8 }) {
        Button($r('app.string.settings_back'))
          .buttonStyle(ButtonStyleMode.NORMAL)
          .enabled(!this.busy)
          .onClick(() => {
            this.activePlugin = null;
            this.error = '';
          })
        Text(`${plugin.name} (${plugin.id})`).fontSize(18).fontWeight(FontWeight.Medium).layoutWeight(1)
      }
      .width('100%')

      if (this.reauthMessage.length > 0) {
        Text(this.reauthMessage).fontSize(14).fontColor('#D97706')
      }
      if (plugin.description.length > 0) {
        Text(plugin.description).fontSize(14).opacity(0.8)
      }

      if (this.visibilityRevision >= 0 && rawInputVisible(plugin, this.fieldValues)) {
        Column({ space: 6 }) {
          Text((plugin.input?.label ?? 'URL / Code') + (rawInputRequired(plugin, this.fieldValues) ? ' *' : ''))
            .fontSize(15)
            .fontWeight(FontWeight.Medium)
          TextInput({
            text: this.rawInput,
            placeholder: plugin.input?.placeholder ?? '',
          })
            .enabled(!this.busy)
            .onChange((value: string) => {
              this.rawInput = value;
              this.refreshCanSubmit(plugin);
            })
          if ((plugin.input?.description ?? '').length > 0) {
            Text(plugin.input?.description ?? '').fontSize(13).opacity(0.75)
          }
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
      }

      if (this.visibilityRevision >= 0) {
        ForEach(
          plugin.fields.filter((f) => !f.advanced && matchesCondition(f.visible_when, this.fieldValues)),
          (field: PluginFieldSpec) => {
            this.fieldControl(plugin, field)
          },
          (field: PluginFieldSpec) => `${this.formInstanceId}-${field.key}`,
        )
        if (hasVisibleAdvancedFields(plugin, this.fieldValues)) {
          Button(this.showAdvanced ? $r('app.string.plugin_hide_advanced') : $r('app.string.plugin_show_advanced'))
            .buttonStyle(ButtonStyleMode.NORMAL)
            .onClick(() => { this.showAdvanced = !this.showAdvanced; })
          if (this.showAdvanced) {
            ForEach(
              plugin.fields.filter((f) => f.advanced && matchesCondition(f.visible_when, this.fieldValues)),
              (field: PluginFieldSpec) => {
                this.fieldControl(plugin, field)
              },
              (field: PluginFieldSpec) => `adv-${this.formInstanceId}-${field.key}`,
            )
          }
        }
      }

      if (this.error.length > 0) {
        Text(this.error).fontSize(14).fontColor('#DC2626')
      }

      if (!this.editMode) {
        Button($r('app.string.plugin_submit_import'))
          .enabled(!this.busy && this.canSubmit)
          .onClick(() => { this.submitImport(); })
      } else {
        Row({ space: 8 }) {
          Button(this.reauthMode ? $r('app.string.plugin_save_only') : $r('app.string.scope_save'))
            .buttonStyle(ButtonStyleMode.NORMAL)
            .enabled(!this.busy && this.canSubmit)
            .onClick(() => { this.submitEditReauth(false, false); })
          Button(this.reauthMode ? $r('app.string.plugin_save_reauth') : $r('app.string.plugin_save_refresh'))
            .enabled(!this.busy && this.canSubmit)
            .onClick(() => { this.submitEditReauth(true, this.reauthMode); })
        }
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  build() {
    Column({ space: 16 }) {
      Row({ space: 8 }) {
        Button($r('app.string.settings_back'))
          .buttonStyle(ButtonStyleMode.NORMAL)
          .enabled(!this.busy)
          .onClick(() => { this.onClose(); })
        Text($r('app.string.plugins_heading')).fontSize(22).fontWeight(FontWeight.Medium).layoutWeight(1)
      }
      .width('100%')

      if (this.activePlugin !== null) {
        this.formView(this.activePlugin)
      } else {
        if (this.boundBinding !== null) {
          Column({ space: 8 }) {
            Text($r('app.string.plugin_bound_title')).fontSize(16).fontWeight(FontWeight.Medium)
            Text(this.boundPlugin?.name ?? this.boundBinding.plugin_id).fontSize(14)
            if (this.boundPlugin !== null && !this.boundPluginMissing) {
              Button($r('app.string.plugin_edit'))
                .enabled(!this.busy)
                .onClick(() => {
                  if (this.boundPlugin !== null) {
                    this.openForm(this.boundPlugin, true, false, '');
                  }
                })
            } else {
              Text($r('app.string.plugin_missing_notice')).fontSize(14).fontColor('#D97706')
            }
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)
        }

        Column({ space: 8 }) {
          Text($r('app.string.plugin_install_title')).fontSize(16).fontWeight(FontWeight.Medium)
          TextInput({ text: this.installSource, placeholder: 'ive4/Clash-Plugins/nextin' })
            .enabled(!this.busy)
            .onChange((value: string) => { this.installSource = value; })
          Button($r('app.string.plugin_install_action'))
            .enabled(!this.busy && this.installSource.trim().length > 0)
            .onClick(() => { this.installPlugin(); })
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)

        if (this.error.length > 0) {
          Text(this.error).fontSize(14).fontColor('#DC2626')
        }
        if (this.plugins.length === 0) {
          Text($r('app.string.plugin_empty')).fontSize(14).opacity(0.75)
        } else {
          ForEach(this.plugins, (item: PluginView) => {
            Column({ space: 8 }) {
              Text(`${item.name} · v${item.version}`).fontSize(16).fontWeight(FontWeight.Medium)
              if (item.description.length > 0) {
                Text(item.description).fontSize(14).opacity(0.8)
              }
              if (item.error.length > 0) {
                Text(item.error).fontSize(13).fontColor('#DC2626')
              }
              Row({ space: 8 }) {
                if (item.enabled && item.approved) {
                  Button($r('app.string.plugin_use'))
                    .enabled(!this.busy)
                    .onClick(() => { this.openForm(item, false, false, ''); })
                }
                if (item.approved) {
                  Button(item.enabled ? $r('app.string.plugin_disable') : $r('app.string.plugin_enable'))
                    .buttonStyle(ButtonStyleMode.NORMAL)
                    .enabled(!this.busy)
                    .onClick(() => { this.togglePlugin(item); })
                }
                Button($r('app.string.plugin_remove'))
                  .buttonStyle(ButtonStyleMode.NORMAL)
                  .enabled(!this.busy)
                  .onClick(() => { this.removePlugin(item); })
              }
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)
            .padding(12)
          }, (item: PluginView) => `${item.id}-${item.enabled}-${item.approved}`)
        }
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }
}
