import { deviceInfo } from '@kit.BasicServicesKit';
import native from 'libpeko_harmony.so';
import { ApplicationRule, RuleEdit, RuleTarget, RulesSnapshot, RulesVersion, sameRulesVersion,
  sameTarget } from '../vpn/RuleSettings';

const PACKAGE_NAME = /^[a-zA-Z0-9_]+(\.[a-zA-Z0-9_]+)*$/;

@Component
export struct ApplicationRuleEditor {
  @Prop filesDir: string;
  @Prop applied: RulesVersion | undefined = undefined;
  @State private snapshot: RulesSnapshot | undefined = undefined;
  @State private formOpen: boolean = false;
  @State private busy: boolean = false;
  @State private message: Resource | undefined = undefined;
  @State private packageName: string = '';
  @State private draftTargets: RuleTarget[] = [];
  @State private selectedTarget: number = 0;
  @State private rejectMissing: boolean = true;
  private editingPackage: string | undefined;

  aboutToAppear(): void {
    this.load();
  }

  private async load(): Promise<void> {
    if (this.busy) {
      return;
    }
    this.busy = true;
    try {
      this.snapshot = JSON.parse(await native.applicationRules(this.filesDir));
      this.message = undefined;
    } catch {
      this.message = $r('app.string.application_rules_read_error');
    } finally {
      this.busy = false;
    }
  }

  private label(target: RuleTarget): ResourceStr {
    switch (target.kind) {
      case 'follow': return $r('app.string.application_rules_follow');
      case 'direct': return $r('app.string.application_rules_direct');
      case 'reject': return $r('app.string.application_rules_reject');
      default: return target.name;
    }
  }

  private options(): SelectOption[] {
    return this.draftTargets.map((target: RuleTarget): SelectOption => ({ value: this.label(target) }));
  }

  private open(rule?: ApplicationRule): void {
    const snapshot = this.snapshot;
    if (snapshot === undefined || snapshot.readOnly || this.busy) {
      return;
    }
    this.message = undefined;
    this.draftTargets = snapshot.targets.slice();
    this.packageName = rule?.package ?? '';
    this.editingPackage = rule?.package;
    this.rejectMissing = rule?.reject_missing ?? true;
    if (rule !== undefined) {
      let index = this.draftTargets.findIndex((target: RuleTarget): boolean => sameTarget(target, rule.target));
      if (index < 0) {
        this.draftTargets = this.draftTargets.concat([rule.target]);
        index = this.draftTargets.length - 1;
      }
      this.selectedTarget = index;
    } else {
      this.selectedTarget = 0;
    }
    this.formOpen = true;
  }

  private async save(remove: boolean): Promise<void> {
    const snapshot = this.snapshot;
    if (this.busy || snapshot === undefined || snapshot.readOnly) {
      return;
    }
    const name = this.packageName.trim();
    const target = this.draftTargets[this.selectedTarget];
    if (!remove && (target === undefined || !PACKAGE_NAME.test(name) || name.length > 255 ||
      (name !== this.editingPackage && snapshot.rules.some((rule: ApplicationRule): boolean => rule.package === name)))) {
      this.message = $r('app.string.application_rules_invalid_package');
      return;
    }
    const rules = snapshot.rules.filter((rule: ApplicationRule): boolean => rule.package !== this.editingPackage);
    if (!remove) {
      rules.push({ package: name, target: target, reject_missing: this.rejectMissing });
    }
    const edit: RuleEdit = {
      profileId: snapshot.profileId, expectedSourceDigest: snapshot.sourceDigest,
      expectedRulesRevision: snapshot.rulesRevision, rules: rules
    };
    this.busy = true;
    try {
      const saved: RulesVersion | null = JSON.parse(await native.saveApplicationRules(this.filesDir, JSON.stringify(edit)));
      if (saved === null) {
        this.message = $r('app.string.application_rules_conflict');
        return;
      }
      this.snapshot = { profileId: saved.profileId, sourceDigest: saved.sourceDigest,
        rulesRevision: saved.rulesRevision, readOnly: false, rules: rules, targets: snapshot.targets };
      this.formOpen = false;
      this.message = $r('app.string.application_rules_saved');
    } catch {
      this.message = $r('app.string.application_rules_save_error');
    } finally {
      this.busy = false;
    }
  }

  @Builder
  private form() {
    TextInput({ text: this.packageName, placeholder: $r('app.string.application_rules_package') })
      .maxLength(255)
      .enabled(!this.busy)
      .onChange((value: string) => { this.packageName = value; })
    Select(this.options())
      .selected(this.selectedTarget)
      .value(this.label(this.draftTargets[this.selectedTarget]))
      .enabled(!this.busy)
      .onSelect((index: number) => { this.selectedTarget = index; })
    if (this.draftTargets[this.selectedTarget]?.kind === 'node' ||
      this.draftTargets[this.selectedTarget]?.kind === 'group') {
      Row({ space: 12 }) {
        Text($r('app.string.application_rules_reject_missing')).layoutWeight(1)
        Toggle({ type: ToggleType.Switch, isOn: this.rejectMissing })
          .enabled(!this.busy)
          .onChange((value: boolean) => { this.rejectMissing = value; })
      }
    }
    Row({ space: 8 }) {
      Button($r('app.string.scope_save')).enabled(!this.busy).onClick(() => { this.save(false); })
      Button($r('app.string.scope_undo')).enabled(!this.busy).onClick(() => {
        this.formOpen = false;
        this.load();
      })
      if (this.editingPackage !== undefined) {
        Button($r('app.string.application_rules_remove')).enabled(!this.busy).onClick(() => { this.save(true); })
      }
    }
  }

  build() {
    Column({ space: 12 }) {
      Text($r('app.string.application_rules_heading')).fontSize(22).fontWeight(FontWeight.Medium)
      if (this.applied === undefined) {
        Text(deviceInfo.sdkApiVersion < 23 ? $r('app.string.application_rules_api') :
          $r('app.string.application_rules_limited')).fontSize(14)
      } else {
        Text($r('app.string.application_rules_tcp_only')).fontSize(14)
        if (this.snapshot !== undefined && !sameRulesVersion(this.snapshot, this.applied)) {
          Text($r('app.string.application_rules_pending')).fontSize(14)
        }
      }
      if (this.snapshot !== undefined) {
        if (this.snapshot.readOnly) {
          Text($r('app.string.application_rules_read_only')).fontSize(14)
        } else if (this.formOpen) {
          this.form()
        } else {
          ForEach(this.snapshot.rules, (rule: ApplicationRule) => {
            Button({ type: ButtonType.Normal }) {
              Column({ space: 4 }) {
                Text(rule.package).fontSize(15).wordBreak(WordBreak.BREAK_ALL)
                Text(this.label(rule.target)).fontSize(14)
              }.alignItems(HorizontalAlign.Start).padding(8)
            }.enabled(!this.busy).onClick(() => { this.open(rule); })
          }, (rule: ApplicationRule): string => `${this.snapshot?.rulesRevision}:${rule.package}`)
          Button($r('app.string.application_rules_add'))
            .enabled(!this.busy && this.snapshot.rules.length < 256)
            .onClick(() => { this.open(); })
        }
      } else if (!this.busy) {
        Button($r('app.string.scope_retry')).onClick(() => { this.load(); })
      }
      if (this.message !== undefined) {
        Text(this.message).fontSize(14)
      }
    }.width('100%').alignItems(HorizontalAlign.Start)
  }
}
