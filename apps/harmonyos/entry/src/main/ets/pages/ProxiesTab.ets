import {
  ActionStatusResult,
  ProxiesListResult,
  ProxyGroupInfo,
  ProxyMode,
  ProxyNodeInfo,
  listProxies,
  selectProxy,
  testGroupDelay,
  testProxyDelay,
} from '../model/AppActionClient';
import { PekoPalette, buildPalette, delayColor } from '../model/Theme';

interface ModeOption {
  mode: ProxyMode;
  label: string;
}

interface NodePair {
  key: string;
  left: ProxyNodeInfo;
  right: ProxyNodeInfo | null;
}

const MODE_OPTIONS: ModeOption[] = [
  { mode: 'rule', label: '规则' },
  { mode: 'global', label: '全局' },
  { mode: 'direct', label: '直连' },
];

type NodeSortMode = 'default' | 'delay';

@Component
export struct ProxiesTab {
  @Prop @Watch('onFilesDirChange') filesDir: string = '';
  @Prop palette: PekoPalette = buildPalette(false, 0);
  @Prop @Watch('onVpnStateChange') vpnConnected: boolean = false;
  @Prop currentMode: ProxyMode = 'rule';
  onModeChange: (mode: ProxyMode) => Promise<void> = async (): Promise<void> => {};
  @Prop @Watch('onRefreshToken') refreshToken: number = 0;

  @State private loading: boolean = false;
  @State private modeSwitching: boolean = false;
  @State private selectingProxy: boolean = false;
  @State private groupTesting: boolean = false;
  @State private liveData: boolean = false;
  @State private groups: ProxyGroupInfo[] = [];
  @State private selectedGroupName: string = '';
  @State private gridLayout: boolean = true;
  @State private sortMode: NodeSortMode = 'default';
  @State private error: string = '';
  @State private delayRevision: number = 0;

  private delayOverrides: Map<string, number | null> = new Map<string, number | null>();
  private testedNodes: Set<string> = new Set<string>();
  private testingNodes: Set<string> = new Set<string>();
  private loadRevision: number = 0;
  private disposed: boolean = false;

  aboutToAppear(): void {
    this.disposed = false;
    this.loadData();
  }

  aboutToDisappear(): void {
    this.disposed = true;
    ++this.loadRevision;
  }

  onFilesDirChange(): void {
    if (this.filesDir.length > 0) {
      this.loadData();
    }
  }

  onVpnStateChange(): void {
    this.loadData();
  }

  onRefreshToken(): void {
    this.delayOverrides.clear();
    this.testedNodes.clear();
    ++this.delayRevision;
    this.loadData();
  }

  private async loadData(): Promise<void> {
    if (this.filesDir.length === 0) {
      return;
    }
    const rev = ++this.loadRevision;
    this.loading = true;
    try {
      const res: ProxiesListResult = await listProxies(this.filesDir);
      if (this.disposed || rev !== this.loadRevision) {
        return;
      }
      if (!res.ok) {
        this.error = res.error ?? '无法加载策略组列表';
        return;
      }
      this.error = '';
      this.liveData = res.live;
      this.groups = res.groups;
      this.syncDelayCacheFromGroups(res.groups);
      this.pickValidGroup(res.groups);
    } finally {
      if (!this.disposed && rev === this.loadRevision) {
        this.loading = false;
      }
    }
  }

  private syncDelayCacheFromGroups(groups: ProxyGroupInfo[]): void {
    let changed = false;
    for (const group of groups) {
      for (const node of group.all) {
        if (node.delayMs !== null && node.delayMs > 0) {
          if (this.delayOverrides.get(node.name) !== node.delayMs) {
            this.delayOverrides.set(node.name, node.delayMs);
            changed = true;
          }
          this.testedNodes.add(node.name);
        }
      }
    }
    if (changed) {
      ++this.delayRevision;
    }
  }

  private pickValidGroup(groups: ProxyGroupInfo[]): void {
    if (groups.length === 0) {
      this.selectedGroupName = '';
      return;
    }
    if (this.selectedGroupName.length > 0) {
      const stillExists = groups.some((g: ProxyGroupInfo): boolean => g.name === this.selectedGroupName);
      if (stillExists) {
        return;
      }
    }
    if (this.currentMode === 'global') {
      const globalGroup = groups.find((g: ProxyGroupInfo): boolean => g.name.toUpperCase() === 'GLOBAL');
      if (globalGroup !== undefined) {
        this.selectedGroupName = globalGroup.name;
        return;
      }
    } else {
      const nonGlobal = groups.find((g: ProxyGroupInfo): boolean => g.name.toUpperCase() !== 'GLOBAL');
      if (nonGlobal !== undefined) {
        this.selectedGroupName = nonGlobal.name;
        return;
      }
    }
    this.selectedGroupName = groups[0].name;
  }

  private activeGroup(): ProxyGroupInfo | null {
    if (this.groups.length === 0) {
      return null;
    }
    for (const group of this.groups) {
      if (group.name === this.selectedGroupName) {
        return group;
      }
    }
    return this.groups[0];
  }

  private effectiveDelay(node: ProxyNodeInfo): number | null {
    if (this.delayOverrides.has(node.name)) {
      return this.delayOverrides.get(node.name) ?? null;
    }
    return node.delayMs;
  }

  private isNodeTesting(name: string): boolean {
    return this.delayRevision >= 0 && this.testingNodes.has(name);
  }

  private isNodeTested(node: ProxyNodeInfo): boolean {
    return this.testedNodes.has(node.name) || node.delayMs !== null;
  }

  private isNonDialableNode(node: ProxyNodeInfo): boolean {
    const upperName = node.name.toUpperCase();
    if (upperName === 'REJECT' || upperName === 'REJECT-DROP' ||
      upperName === 'PASS' || upperName === 'PASS-RULE' || upperName === 'COMPATIBLE') {
      return true;
    }
    const lowerType = node.type.toLowerCase();
    return lowerType === 'reject' || lowerType === 'rejectdrop' ||
      lowerType === 'pass' || lowerType === 'compatible' || lowerType === 'dns';
  }

  private delayLabel(node: ProxyNodeInfo): string {
    if (this.isNonDialableNode(node)) {
      return '—';
    }
    const delay = this.effectiveDelay(node);
    if (delay !== null && delay > 0) {
      return `${Math.round(delay)} ms`;
    }
    if (this.isNodeTested(node)) {
      return '超时';
    }
    return '—';
  }

  private delayTextColor(node: ProxyNodeInfo): string {
    if (this.isNonDialableNode(node)) {
      return this.palette.muted;
    }
    const delay = this.effectiveDelay(node);
    if (delay !== null && delay > 0) {
      return delayColor(delay, this.palette);
    }
    if (this.isNodeTested(node)) {
      return this.palette.danger;
    }
    return this.palette.muted;
  }

  private sortedNodes(group: ProxyGroupInfo): ProxyNodeInfo[] {
    const list: ProxyNodeInfo[] = group.all.slice();
    if (this.sortMode !== 'delay') {
      return list;
    }
    list.sort((a: ProxyNodeInfo, b: ProxyNodeInfo): number => {
      const da = this.effectiveDelay(a);
      const db = this.effectiveDelay(b);
      const aValid = da !== null && da > 0;
      const bValid = db !== null && db > 0;
      if (aValid && bValid) {
        return (da as number) - (db as number);
      }
      if (aValid) {
        return -1;
      }
      if (bValid) {
        return 1;
      }
      const aTested = this.isNodeTested(a);
      const bTested = this.isNodeTested(b);
      if (aTested !== bTested) {
        return aTested ? 1 : -1;
      }
      return 0;
    });
    return list;
  }

  private nodePairs(group: ProxyGroupInfo): NodePair[] {
    const sorted = this.sortedNodes(group);
    const pairs: NodePair[] = [];
    for (let i = 0; i < sorted.length; i += 2) {
      const left = sorted[i];
      const right = i + 1 < sorted.length ? sorted[i + 1] : null;
      const rightKey = right !== null ? this.nodeStateKey(group, right) : 'empty';
      pairs.push({
        key: `${this.nodeStateKey(group, left)}|${rightKey}`,
        left: left,
        right: right,
      });
    }
    return pairs;
  }

  private themeKey(): string {
    return `${this.palette.isDark ? 'd' : 'l'}:${this.palette.accent}`;
  }

  private nodeStateKey(group: ProxyGroupInfo, node: ProxyNodeInfo): string {
    const selected = group.now === node.name ? '1' : '0';
    const testing = this.testingNodes.has(node.name) ? '1' : '0';
    const connected = this.vpnConnected ? '1' : '0';
    const delay = this.effectiveDelay(node);
    const delayKey = delay !== null ? `${delay}` : (this.isNodeTested(node) ? 'to' : 'na');
    return `${group.name}:${node.name}:${selected}:${testing}:${connected}:${delayKey}:${this.delayRevision}:${this.themeKey()}`;
  }

  private async handleModeChange(mode: ProxyMode): Promise<void> {
    if (this.modeSwitching || mode === this.currentMode) {
      return;
    }
    this.modeSwitching = true;
    this.error = '';
    try {
      await this.onModeChange(mode);
      if (this.disposed) {
        return;
      }
      if (mode === 'global') {
        const globalGroup = this.groups.find((g: ProxyGroupInfo): boolean => g.name.toUpperCase() === 'GLOBAL');
        if (globalGroup !== undefined) {
          this.selectedGroupName = globalGroup.name;
        }
      }
      await this.loadData();
    } catch {
      if (!this.disposed) {
        this.error = '切换代理模式失败';
      }
    } finally {
      if (!this.disposed) {
        this.modeSwitching = false;
      }
    }
  }

  private async handleSelectNode(groupName: string, nodeName: string): Promise<void> {
    if (this.selectingProxy || this.filesDir.length === 0) {
      return;
    }
    this.selectingProxy = true;
    this.error = '';
    try {
      const res: ActionStatusResult = await selectProxy(this.filesDir, groupName, nodeName);
      if (this.disposed) {
        return;
      }
      if (!res.ok) {
        this.error = res.error ?? `无法切换到「${nodeName}」`;
        return;
      }
      const updated: ProxyGroupInfo[] = [];
      for (const g of this.groups) {
        if (g.name === groupName) {
          updated.push({
            name: g.name,
            type: g.type,
            now: nodeName,
            all: g.all,
          });
        } else {
          updated.push(g);
        }
      }
      this.groups = updated;
    } finally {
      if (!this.disposed) {
        this.selectingProxy = false;
      }
    }
  }

  private async handleTestNodeDelay(nodeName: string): Promise<void> {
    if (!this.vpnConnected || this.filesDir.length === 0 || this.testingNodes.has(nodeName)) {
      return;
    }
    this.testingNodes.add(nodeName);
    ++this.delayRevision;
    try {
      const res: ActionStatusResult = await testProxyDelay(this.filesDir, nodeName);
      if (this.disposed) {
        return;
      }
      this.testedNodes.add(nodeName);
      if (res.ok) {
        const measured = res.delayMs !== undefined && res.delayMs !== null && res.delayMs > 0
          ? res.delayMs
          : null;
        this.delayOverrides.set(nodeName, measured);
      } else {
        this.delayOverrides.set(nodeName, null);
        if (res.error !== undefined && res.error.length > 0) {
          this.error = res.error;
        }
      }
    } finally {
      this.testingNodes.delete(nodeName);
      if (!this.disposed) {
        ++this.delayRevision;
      }
    }
  }

  private async handleTestGroupDelay(group: ProxyGroupInfo): Promise<void> {
    if (!this.vpnConnected || this.groupTesting || this.filesDir.length === 0 || group.all.length === 0) {
      return;
    }
    this.groupTesting = true;
    this.error = '';
    for (const node of group.all) {
      this.testingNodes.add(node.name);
    }
    ++this.delayRevision;
    try {
      const res: ActionStatusResult = await testGroupDelay(this.filesDir, group.name);
      if (this.disposed) {
        return;
      }
      if (!res.ok) {
        this.error = res.error ?? `策略组「${group.name}」测速失败`;
        return;
      }
      if (res.results !== undefined) {
        const entries = Object.entries(res.results);
        for (const entry of entries) {
          const name = entry[0];
          const val = entry[1];
          this.testedNodes.add(name);
          this.delayOverrides.set(name, val !== null && val > 0 ? val : null);
        }
      }
    } finally {
      for (const node of group.all) {
        this.testingNodes.delete(node.name);
      }
      if (!this.disposed) {
        this.groupTesting = false;
        ++this.delayRevision;
      }
    }
  }

  @Builder
  private modeSegmentBar() {
    Row({ space: 4 }) {
      ForEach(MODE_OPTIONS, (opt: ModeOption) => {
        Button(opt.label, { type: ButtonType.Normal })
          .layoutWeight(1)
          .height(48)
          .fontSize(15)
          .fontWeight(this.currentMode === opt.mode ? FontWeight.Medium : FontWeight.Normal)
          .fontColor(this.currentMode === opt.mode ? this.palette.accent : this.palette.secondary)
          .backgroundColor(this.currentMode === opt.mode ? this.palette.surface : Color.Transparent)
          .borderRadius(7)
          .border({
            width: this.currentMode === opt.mode ? 1 : 0,
            color: this.currentMode === opt.mode ? this.palette.line : Color.Transparent,
          })
          .enabled(!this.modeSwitching)
          .onClick(() => {
            this.handleModeChange(opt.mode);
          })
      }, (opt: ModeOption): string => `${opt.mode}:${this.currentMode === opt.mode ? '1' : '0'}:${this.themeKey()}`)
    }
    .width('100%')
    .padding(3)
    .backgroundColor(this.palette.inset)
    .borderRadius(9)
    .border({ width: 1, color: this.palette.subtleLine })
  }

  @Builder
  private groupSelectorPills() {
    Scroll() {
      Row({ space: 8 }) {
        ForEach(this.groups, (group: ProxyGroupInfo) => {
          Button({ type: ButtonType.Normal }) {
            Row({ space: 6 }) {
              Text(group.name)
                .fontSize(14)
                .fontWeight(group.name === this.selectedGroupName ? FontWeight.Medium : FontWeight.Normal)
                .fontColor(group.name === this.selectedGroupName ? this.palette.accent : this.palette.ink)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
                .constraintSize({ maxWidth: 160 })
              Text(`${group.all.length}`)
                .fontSize(12)
                .fontColor(group.name === this.selectedGroupName ? this.palette.accent : this.palette.muted)
            }
            .padding({ left: 14, right: 14 })
          }
          .height(48)
          .borderRadius(999)
          .backgroundColor(group.name === this.selectedGroupName ? this.palette.wash : this.palette.surface)
          .border({
            width: 1,
            color: group.name === this.selectedGroupName ? this.palette.accent : this.palette.line,
          })
          .onClick(() => {
            this.selectedGroupName = group.name;
          })
        }, (group: ProxyGroupInfo): string => `${group.name}:${group.all.length}:${group.name === this.selectedGroupName ? '1' : '0'}:${this.themeKey()}`)
      }
      .padding({ left: 16, right: 16 })
    }
    .width('100%')
    .scrollable(ScrollDirection.Horizontal)
    .scrollBar(BarState.Off)
    .edgeEffect(EdgeEffect.Spring)
  }

  @Builder
  private activeGroupHeader(group: ProxyGroupInfo) {
    Column({ space: 10 }) {
      Row({ space: 10 }) {
        Column({ space: 6 }) {
          Row({ space: 8 }) {
            Text(group.name)
              .fontSize(17)
              .fontWeight(FontWeight.Medium)
              .fontColor(this.palette.ink)
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
              .constraintSize({ maxWidth: '65%' })
            Text(group.type)
              .fontSize(12)
              .fontColor(this.palette.secondary)
              .backgroundColor(this.palette.inset)
              .borderRadius(999)
              .padding({ left: 8, right: 8, top: 3, bottom: 3 })
              .maxLines(1)
          }
          .alignItems(VerticalAlign.Center)

          Text(`当前：${group.now.length > 0 ? group.now : '未选择'} · ${group.all.length} 项`)
            .fontSize(13)
            .fontColor(this.palette.secondary)
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        .layoutWeight(1)
        .alignItems(HorizontalAlign.Start)

        Button({ type: ButtonType.Normal }) {
          Row({ space: 6 }) {
            if (this.groupTesting) {
              LoadingProgress()
                .width(16)
                .height(16)
                .color('#FFFFFF')
            }
            Text(this.groupTesting ? '测速中' : '测速')
              .fontSize(14)
              .fontWeight(FontWeight.Medium)
              .fontColor(this.vpnConnected ? '#FFFFFF' : this.palette.muted)
          }
          .padding({ left: 14, right: 14 })
        }
        .height(48)
        .borderRadius(9)
        .backgroundColor(this.vpnConnected ? this.palette.primary : this.palette.inset)
        .border({
          width: this.vpnConnected ? 0 : 1,
          color: this.palette.line,
        })
        .enabled(this.vpnConnected && !this.groupTesting && group.all.length > 0)
        .onClick(() => {
          this.handleTestGroupDelay(group);
        })
      }
      .width('100%')
      .alignItems(VerticalAlign.Center)

      Row({ space: 8 }) {
        Text('排序')
          .fontSize(12)
          .fontColor(this.palette.muted)
        Button('默认', { type: ButtonType.Normal })
          .height(48)
          .constraintSize({ minWidth: 56 })
          .fontSize(13)
          .fontColor(this.sortMode === 'default' ? this.palette.accent : this.palette.secondary)
          .backgroundColor(this.sortMode === 'default' ? this.palette.wash : this.palette.inset)
          .borderRadius(9)
          .border({
            width: 1,
            color: this.sortMode === 'default' ? this.palette.accent : Color.Transparent,
          })
          .onClick(() => {
            this.sortMode = 'default';
          })
        Button('按延迟', { type: ButtonType.Normal })
          .height(48)
          .constraintSize({ minWidth: 64 })
          .fontSize(13)
          .fontColor(this.sortMode === 'delay' ? this.palette.accent : this.palette.secondary)
          .backgroundColor(this.sortMode === 'delay' ? this.palette.wash : this.palette.inset)
          .borderRadius(9)
          .border({
            width: 1,
            color: this.sortMode === 'delay' ? this.palette.accent : Color.Transparent,
          })
          .onClick(() => {
            this.sortMode = 'delay';
          })
        Blank()
        Text(this.liveData ? '实时内核' : '配置预览')
          .fontSize(12)
          .fontColor(this.liveData ? this.palette.success : this.palette.muted)
      }
      .width('100%')
      .alignItems(VerticalAlign.Center)
    }
    .width('100%')
    .padding(14)
    .backgroundColor(this.palette.surface)
    .borderRadius(18)
    .border({ width: 1, color: this.palette.line })
  }

  @Builder
  private nodeGridCard(group: ProxyGroupInfo, node: ProxyNodeInfo) {
    Column({ space: 6 }) {
      Row({ space: 6 }) {
        if (group.now === node.name) {
          Column()
            .width(7)
            .height(7)
            .borderRadius(4)
            .backgroundColor(this.palette.accent)
        }
        Text(node.name)
          .fontSize(15)
          .fontWeight(group.now === node.name ? FontWeight.Medium : FontWeight.Normal)
          .fontColor(group.now === node.name ? this.palette.accent : this.palette.ink)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .layoutWeight(1)
      }
      .width('100%')
      .alignItems(VerticalAlign.Center)

      Row({ space: 4 }) {
        Text(node.type)
          .fontSize(11)
          .fontColor(this.palette.secondary)
          .backgroundColor(this.palette.inset)
          .borderRadius(6)
          .padding({ left: 6, right: 6, top: 2, bottom: 2 })
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .constraintSize({ maxWidth: '52%' })
        Blank()
        Button({ type: ButtonType.Normal }) {
          if (this.isNodeTesting(node.name)) {
            LoadingProgress()
              .width(16)
              .height(16)
              .color(this.palette.accent)
          } else {
            Text(this.delayLabel(node))
              .fontSize(12)
              .fontWeight(FontWeight.Medium)
              .fontColor(this.delayTextColor(node))
              .maxLines(1)
          }
        }
        .height(48)
        .constraintSize({ minWidth: 48 })
        .padding({ left: 6, right: 6 })
        .backgroundColor(Color.Transparent)
        .borderRadius(9)
        .enabled(this.vpnConnected && !this.isNonDialableNode(node) && !this.isNodeTesting(node.name))
        .onClick(() => {
          this.handleTestNodeDelay(node.name);
        })
      }
      .width('100%')
      .alignItems(VerticalAlign.Center)
    }
    .layoutWeight(1)
    .constraintSize({ minHeight: 84 })
    .padding({ left: 12, right: 6, top: 10, bottom: 4 })
    .alignItems(HorizontalAlign.Start)
    .backgroundColor(group.now === node.name ? this.palette.wash : this.palette.card)
    .borderRadius(18)
    .border({
      width: 1,
      color: group.now === node.name ? this.palette.accent : this.palette.line,
    })
    .onClick(() => {
      this.handleSelectNode(group.name, node.name);
    })
  }

  @Builder
  private nodeListRow(group: ProxyGroupInfo, node: ProxyNodeInfo) {
    Row({ space: 10 }) {
      if (group.now === node.name) {
        Column()
          .width(8)
          .height(8)
          .borderRadius(4)
          .backgroundColor(this.palette.accent)
      }
      Column({ space: 3 }) {
        Text(node.name)
          .fontSize(15)
          .fontWeight(group.now === node.name ? FontWeight.Medium : FontWeight.Normal)
          .fontColor(group.now === node.name ? this.palette.accent : this.palette.ink)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        Text(node.type)
          .fontSize(12)
          .fontColor(this.palette.muted)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)

      Button({ type: ButtonType.Normal }) {
        if (this.isNodeTesting(node.name)) {
          LoadingProgress()
            .width(16)
            .height(16)
            .color(this.palette.accent)
        } else {
          Text(this.delayLabel(node))
            .fontSize(13)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.delayTextColor(node))
            .maxLines(1)
        }
      }
      .height(48)
      .constraintSize({ minWidth: 64 })
      .padding({ left: 10, right: 10 })
      .backgroundColor(this.palette.inset)
      .borderRadius(9)
      .enabled(this.vpnConnected && !this.isNonDialableNode(node) && !this.isNodeTesting(node.name))
      .onClick(() => {
        this.handleTestNodeDelay(node.name);
      })
    }
    .width('100%')
    .constraintSize({ minHeight: 60 })
    .padding({ left: 14, right: 8, top: 6, bottom: 6 })
    .alignItems(VerticalAlign.Center)
    .backgroundColor(group.now === node.name ? this.palette.wash : this.palette.card)
    .borderRadius(18)
    .border({
      width: 1,
      color: group.now === node.name ? this.palette.accent : this.palette.line,
    })
    .onClick(() => {
      this.handleSelectNode(group.name, node.name);
    })
  }

  @Builder
  private activeGroupContent(group: ProxyGroupInfo) {
    Column({ space: 10 }) {
      Column() {
        this.activeGroupHeader(group)
      }
      .width('100%')
      .padding({ left: 16, right: 16 })

      List({ space: 8 }) {
        if (this.gridLayout) {
          ForEach(
            this.nodePairs(group),
            (pair: NodePair) => {
              ListItem() {
                Row({ space: 8 }) {
                  this.nodeGridCard(group, pair.left)
                  if (pair.right !== null) {
                    this.nodeGridCard(group, pair.right)
                  } else {
                    Column().layoutWeight(1)
                  }
                }
                .width('100%')
              }
            },
            (pair: NodePair): string => pair.key,
          )
        } else {
          ForEach(
            this.sortedNodes(group),
            (node: ProxyNodeInfo) => {
              ListItem() {
                this.nodeListRow(group, node)
              }
            },
            (node: ProxyNodeInfo): string => this.nodeStateKey(group, node),
          )
        }
      }
      .width('100%')
      .layoutWeight(1)
      .padding({ left: 16, right: 16, top: 2, bottom: 20 })
      .scrollBar(BarState.Auto)
      .edgeEffect(EdgeEffect.Spring)
    }
    .width('100%')
    .layoutWeight(1)
  }

  build() {
    Column({ space: 10 }) {
      Column({ space: 10 }) {
        Row({ space: 8 }) {
          Text('代理')
            .fontSize(22)
            .fontWeight(FontWeight.Bold)
            .fontColor(this.palette.ink)
            .layoutWeight(1)

          Button(this.gridLayout ? '列表' : '宫格', { type: ButtonType.Normal })
            .height(48)
            .constraintSize({ minWidth: 60 })
            .fontSize(14)
            .fontColor(this.palette.secondary)
            .backgroundColor(this.palette.surface)
            .borderRadius(9)
            .border({ width: 1, color: this.palette.line })
            .onClick(() => {
              this.gridLayout = !this.gridLayout;
            })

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
            this.loadData();
          })
        }
        .width('100%')
        .alignItems(VerticalAlign.Center)

        this.modeSegmentBar()

        if (!this.vpnConnected) {
          Row({ space: 8 }) {
            Column()
              .width(8)
              .height(8)
              .borderRadius(4)
              .backgroundColor(this.palette.warning)
            Text('未连接 VPN · 当前展示活动配置的节点预览，所选节点将在连接后自动生效。')
              .fontSize(13)
              .fontColor(this.palette.warning)
              .layoutWeight(1)
          }
          .width('100%')
          .padding(12)
          .backgroundColor(this.palette.warningWash)
          .borderRadius(12)
          .border({ width: 1, color: this.palette.line })
        }

        if (this.currentMode === 'direct') {
          Row({ space: 8 }) {
            Text('当前为直连模式，所有连接将绕过代理节点直接发出。')
              .fontSize(13)
              .fontColor(this.palette.secondary)
              .layoutWeight(1)
          }
          .width('100%')
          .padding(12)
          .backgroundColor(this.palette.surface)
          .borderRadius(12)
          .border({ width: 1, color: this.palette.line })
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
          .padding({ left: 12, right: 8, top: 6, bottom: 6 })
          .backgroundColor(this.palette.dangerWash)
          .borderRadius(12)
          .border({ width: 1, color: this.palette.danger })
        }
      }
      .width('100%')
      .padding({ left: 16, right: 16, top: 12 })

      if (this.groups.length === 0) {
        Column() {
          Column({ space: 12 }) {
            if (this.loading) {
              LoadingProgress()
                .width(28)
                .height(28)
                .color(this.palette.accent)
              Text('正在加载策略组…')
                .fontSize(15)
                .fontColor(this.palette.secondary)
            } else {
              Text('暂无可用策略组')
                .fontSize(17)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.palette.ink)
              Text('请先在「订阅」页导入并启用 Clash 订阅配置，即可在此切换节点与测试延迟。')
                .fontSize(14)
                .fontColor(this.palette.secondary)
                .textAlign(TextAlign.Center)
              Button('重新加载', { type: ButtonType.Normal })
                .height(48)
                .padding({ left: 20, right: 20 })
                .fontSize(15)
                .fontWeight(FontWeight.Medium)
                .fontColor('#FFFFFF')
                .backgroundColor(this.palette.primary)
                .borderRadius(9)
                .onClick(() => {
                  this.loadData();
                })
            }
          }
          .width('100%')
          .padding(24)
          .backgroundColor(this.palette.surface)
          .borderRadius(18)
          .border({ width: 1, color: this.palette.line })
          .alignItems(HorizontalAlign.Center)
        }
        .width('100%')
        .padding({ left: 16, right: 16, top: 8 })
      } else {
        this.groupSelectorPills()

        if (this.activeGroup() !== null) {
          this.activeGroupContent(this.activeGroup() as ProxyGroupInfo)
        }
      }
    }
    .width('100%')
    .height('100%')
    .backgroundColor(this.palette.canvas)
    .alignItems(HorizontalAlign.Start)
  }
}
