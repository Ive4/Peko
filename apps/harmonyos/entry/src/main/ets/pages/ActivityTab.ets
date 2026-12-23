import {
  ActionStatusResult,
  ConnectionEntry,
  ConnectionsListResult,
  LogEntry,
  LogsReadResult,
  RuleEntry,
  RulesListResult,
  closeAllConnections,
  closeConnection,
  listConnections,
  listRules,
  readLogs,
} from '../model/AppActionClient';
import { PekoPalette, buildPalette, formatBytes } from '../model/Theme';

type ActivitySubTab = 'connections' | 'rules' | 'logs';
type LogLevelFilter = 'all' | 'error' | 'warning' | 'info' | 'debug';

interface SubTabItem {
  id: ActivitySubTab;
  label: string;
}

interface LogLevelItem {
  id: LogLevelFilter;
  label: string;
}

const SUB_TABS: SubTabItem[] = [
  { id: 'connections', label: '连接' },
  { id: 'rules', label: '规则' },
  { id: 'logs', label: '日志' },
];

const LOG_LEVELS: LogLevelItem[] = [
  { id: 'all', label: '全部' },
  { id: 'error', label: 'Error' },
  { id: 'warning', label: 'Warn' },
  { id: 'info', label: 'Info' },
  { id: 'debug', label: 'Debug' },
];

const CONNECTIONS_POLL_MS = 2000;
const LOGS_POLL_MS = 3000;
const RULES_LIMIT = 300;
const LOGS_LIMIT = 200;

@Component
export struct ActivityTab {
  @Prop @Watch('onFilesDirChange') filesDir: string = '';
  @Prop palette: PekoPalette = buildPalette(false, 0);
  @Prop @Watch('onVpnStateChange') vpnConnected: boolean = false;
  @Prop @Watch('onRefreshToken') refreshToken: number = 0;

  @State private activeSubTab: ActivitySubTab = 'connections';

  // Connections state
  @State private connSearch: string = '';
  @State private connLoading: boolean = false;
  @State private connError: string = '';
  @State private connUploadTotal: number = 0;
  @State private connDownloadTotal: number = 0;
  @State private connections: ConnectionEntry[] = [];
  @State private expandedConnId: string = '';
  @State private closingConnId: string = '';
  @State private closingAll: boolean = false;

  // Rules state
  @State private ruleSearch: string = '';
  @State private rulesLoading: boolean = false;
  @State private rulesError: string = '';
  @State private rulesLive: boolean = false;
  @State private rulesTotal: number = 0;
  @State private rules: RuleEntry[] = [];

  // Logs state
  @State private logLevel: LogLevelFilter = 'all';
  @State private logsPaused: boolean = false;
  @State private logsLoading: boolean = false;
  @State private logsError: string = '';
  @State private logsLive: boolean = false;
  @State private logs: LogEntry[] = [];

  private connTimer: number = -1;
  private logTimer: number = -1;
  private searchDebounceTimer: number = -1;
  private connInFlight: boolean = false;
  private logInFlight: boolean = false;
  private connRevision: number = 0;
  private rulesRevision: number = 0;
  private logsRevision: number = 0;
  private disposed: boolean = false;

  aboutToAppear(): void {
    this.disposed = false;
    this.refreshActiveTab();
    this.syncTimers();
  }

  aboutToDisappear(): void {
    this.disposed = true;
    this.clearAllTimers();
    ++this.connRevision;
    ++this.rulesRevision;
    ++this.logsRevision;
  }

  onFilesDirChange(): void {
    if (this.filesDir.length > 0) {
      this.refreshActiveTab();
    }
  }

  onVpnStateChange(): void {
    if (!this.vpnConnected) {
      this.connections = [];
      this.connUploadTotal = 0;
      this.connDownloadTotal = 0;
      this.expandedConnId = '';
      this.connError = '';
    }
    this.syncTimers();
    this.refreshActiveTab();
  }

  onRefreshToken(): void {
    this.refreshActiveTab();
  }

  private clearAllTimers(): void {
    if (this.connTimer >= 0) {
      clearInterval(this.connTimer);
      this.connTimer = -1;
    }
    if (this.logTimer >= 0) {
      clearInterval(this.logTimer);
      this.logTimer = -1;
    }
    if (this.searchDebounceTimer >= 0) {
      clearTimeout(this.searchDebounceTimer);
      this.searchDebounceTimer = -1;
    }
  }

  private syncTimers(): void {
    if (this.disposed) {
      this.clearAllTimers();
      return;
    }
    const needConnPoll = this.activeSubTab === 'connections' && this.vpnConnected;
    if (needConnPoll && this.connTimer < 0) {
      this.connTimer = setInterval(() => {
        this.loadConnections(false);
      }, CONNECTIONS_POLL_MS);
    } else if (!needConnPoll && this.connTimer >= 0) {
      clearInterval(this.connTimer);
      this.connTimer = -1;
    }

    const needLogPoll = this.activeSubTab === 'logs' && this.vpnConnected && !this.logsPaused;
    if (needLogPoll && this.logTimer < 0) {
      this.logTimer = setInterval(() => {
        this.loadLogs(false);
      }, LOGS_POLL_MS);
    } else if (!needLogPoll && this.logTimer >= 0) {
      clearInterval(this.logTimer);
      this.logTimer = -1;
    }
  }

  private switchSubTab(tab: ActivitySubTab): void {
    if (this.activeSubTab === tab) {
      return;
    }
    this.activeSubTab = tab;
    this.syncTimers();
    this.refreshActiveTab();
  }

  private refreshActiveTab(): void {
    if (this.filesDir.length === 0) {
      return;
    }
    if (this.activeSubTab === 'connections') {
      if (this.vpnConnected) {
        this.loadConnections(true);
      }
    } else if (this.activeSubTab === 'rules') {
      this.loadRules();
    } else {
      this.loadLogs(true);
    }
  }

  private scheduleSearchReload(target: ActivitySubTab): void {
    if (this.searchDebounceTimer >= 0) {
      clearTimeout(this.searchDebounceTimer);
      this.searchDebounceTimer = -1;
    }
    this.searchDebounceTimer = setTimeout(() => {
      this.searchDebounceTimer = -1;
      if (this.disposed) {
        return;
      }
      if (target === 'connections' && this.vpnConnected) {
        this.loadConnections(false);
      } else if (target === 'rules') {
        this.loadRules();
      }
    }, 220);
  }

  private async loadConnections(showSpinner: boolean): Promise<void> {
    if (!this.vpnConnected || this.filesDir.length === 0 || this.connInFlight) {
      return;
    }
    this.connInFlight = true;
    const rev = ++this.connRevision;
    if (showSpinner) {
      this.connLoading = true;
    }
    try {
      const term = this.connSearch.trim();
      const res: ConnectionsListResult = await listConnections(
        this.filesDir,
        term.length > 0 ? term : undefined,
      );
      if (this.disposed || rev !== this.connRevision) {
        return;
      }
      if (!res.ok) {
        this.connError = res.error ?? '读取实时连接失败';
        return;
      }
      this.connError = '';
      this.connUploadTotal = res.uploadTotal;
      this.connDownloadTotal = res.downloadTotal;
      this.connections = res.connections;
    } finally {
      this.connInFlight = false;
      if (!this.disposed && rev === this.connRevision) {
        this.connLoading = false;
      }
    }
  }

  private async handleCloseConnection(id: string): Promise<void> {
    if (this.filesDir.length === 0 || this.closingConnId.length > 0 || this.closingAll) {
      return;
    }
    this.closingConnId = id;
    this.connError = '';
    try {
      const res: ActionStatusResult = await closeConnection(this.filesDir, id);
      if (this.disposed) {
        return;
      }
      if (!res.ok) {
        this.connError = res.error ?? '断开连接失败';
        return;
      }
      this.connections = this.connections.filter((item: ConnectionEntry): boolean => item.id !== id);
      if (this.expandedConnId === id) {
        this.expandedConnId = '';
      }
    } finally {
      if (!this.disposed) {
        this.closingConnId = '';
      }
    }
  }

  private async handleCloseAllConnections(): Promise<void> {
    if (this.filesDir.length === 0 || this.closingAll || this.connections.length === 0) {
      return;
    }
    this.closingAll = true;
    this.connError = '';
    try {
      const res: ActionStatusResult = await closeAllConnections(this.filesDir);
      if (this.disposed) {
        return;
      }
      if (!res.ok) {
        this.connError = res.error ?? '全部断开失败';
        return;
      }
      this.connections = [];
      this.expandedConnId = '';
    } finally {
      if (!this.disposed) {
        this.closingAll = false;
      }
    }
  }

  private filteredConnections(): ConnectionEntry[] {
    const q = this.connSearch.trim().toLowerCase();
    if (q.length === 0) {
      return this.connections;
    }
    return this.connections.filter((item: ConnectionEntry): boolean => {
      return item.host.toLowerCase().includes(q) ||
        item.dstIp.toLowerCase().includes(q) ||
        item.dstPort.toLowerCase().includes(q) ||
        item.network.toLowerCase().includes(q) ||
        item.rule.toLowerCase().includes(q) ||
        item.rulePayload.toLowerCase().includes(q) ||
        item.chains.join(' ').toLowerCase().includes(q);
    });
  }

  private connectionTitle(conn: ConnectionEntry): string {
    if (conn.host.length > 0) {
      return conn.dstPort.length > 0 ? `${conn.host}:${conn.dstPort}` : conn.host;
    }
    if (conn.dstIp.length > 0) {
      return conn.dstPort.length > 0 ? `${conn.dstIp}:${conn.dstPort}` : conn.dstIp;
    }
    return conn.id;
  }

  private connectionRuleText(conn: ConnectionEntry): string {
    if (conn.rule.length === 0) {
      return '—';
    }
    if (conn.rulePayload.length > 0) {
      return `${conn.rule}(${conn.rulePayload})`;
    }
    return conn.rule;
  }

  private connectionChainText(conn: ConnectionEntry): string {
    if (conn.chains.length === 0) {
      return '—';
    }
    return conn.chains.join(' → ');
  }

  private themeKey(): string {
    return `${this.palette.isDark ? 'd' : 'l'}:${this.palette.accent}`;
  }

  private connectionKey(conn: ConnectionEntry): string {
    const expanded = this.expandedConnId === conn.id ? '1' : '0';
    const closing = this.closingConnId === conn.id ? '1' : '0';
    return `${conn.id}:${conn.upload}:${conn.download}:${expanded}:${closing}:${this.themeKey()}`;
  }

  private async loadRules(): Promise<void> {
    if (this.filesDir.length === 0) {
      return;
    }
    const rev = ++this.rulesRevision;
    this.rulesLoading = true;
    try {
      const term = this.ruleSearch.trim();
      const res: RulesListResult = await listRules(
        this.filesDir,
        term.length > 0 ? term : undefined,
        RULES_LIMIT,
      );
      if (this.disposed || rev !== this.rulesRevision) {
        return;
      }
      if (!res.ok) {
        this.rulesError = res.error ?? '读取分流规则失败';
        return;
      }
      this.rulesError = '';
      this.rulesLive = res.live;
      this.rulesTotal = res.total;
      this.rules = res.rules;
    } finally {
      if (!this.disposed && rev === this.rulesRevision) {
        this.rulesLoading = false;
      }
    }
  }

  private ruleTargetTextColor(proxy: string): string {
    const upper = proxy.toUpperCase();
    if (upper === 'DIRECT') {
      return this.palette.success;
    }
    if (upper === 'REJECT' || upper === 'REJECT-DROP') {
      return this.palette.danger;
    }
    return this.palette.accent;
  }

  private ruleTargetBgColor(proxy: string): string {
    const upper = proxy.toUpperCase();
    if (upper === 'DIRECT') {
      return this.palette.successWash;
    }
    if (upper === 'REJECT' || upper === 'REJECT-DROP') {
      return this.palette.dangerWash;
    }
    return this.palette.wash;
  }

  private async loadLogs(showSpinner: boolean): Promise<void> {
    if (this.filesDir.length === 0 || this.logInFlight) {
      return;
    }
    this.logInFlight = true;
    const rev = ++this.logsRevision;
    if (showSpinner) {
      this.logsLoading = true;
    }
    try {
      const queryLevel = this.logLevel === 'all' ? 'debug' : this.logLevel;
      const res: LogsReadResult = await readLogs(this.filesDir, queryLevel, LOGS_LIMIT);
      if (this.disposed || rev !== this.logsRevision) {
        return;
      }
      if (!res.ok) {
        this.logsError = res.error ?? '读取日志失败';
        return;
      }
      this.logsError = '';
      this.logsLive = res.live;
      this.logs = res.logs;
    } finally {
      this.logInFlight = false;
      if (!this.disposed && rev === this.logsRevision) {
        this.logsLoading = false;
      }
    }
  }

  private normalizedLogLevel(level: string): LogLevelFilter {
    const lower = level.trim().toLowerCase();
    if (lower === 'error' || lower === 'err' || lower === 'fatal') {
      return 'error';
    }
    if (lower === 'warning' || lower === 'warn') {
      return 'warning';
    }
    if (lower === 'debug' || lower === 'trace') {
      return 'debug';
    }
    return 'info';
  }

  private filteredLogs(): LogEntry[] {
    const matched = this.logLevel === 'all'
      ? this.logs.slice()
      : this.logs.filter((entry: LogEntry): boolean => this.normalizedLogLevel(entry.level) === this.logLevel);
    matched.reverse();
    return matched;
  }

  private logBadgeLabel(level: string): string {
    switch (this.normalizedLogLevel(level)) {
      case 'error':
        return 'ERROR';
      case 'warning':
        return 'WARN';
      case 'debug':
        return 'DEBUG';
      default:
        return 'INFO';
    }
  }

  private logTextColor(level: string): string {
    switch (this.normalizedLogLevel(level)) {
      case 'error':
        return this.palette.danger;
      case 'warning':
        return this.palette.warning;
      case 'debug':
        return this.palette.muted;
      default:
        return this.palette.secondary;
    }
  }

  private logBadgeBgColor(level: string): string {
    switch (this.normalizedLogLevel(level)) {
      case 'error':
        return this.palette.dangerWash;
      case 'warning':
        return this.palette.warningWash;
      default:
        return this.palette.inset;
    }
  }

  private toggleLogsPaused(): void {
    this.logsPaused = !this.logsPaused;
    this.syncTimers();
    if (!this.logsPaused) {
      this.loadLogs(false);
    }
  }

  @Builder
  private subTabBar() {
    Row({ space: 4 }) {
      ForEach(SUB_TABS, (tab: SubTabItem) => {
        Button(tab.label, { type: ButtonType.Normal })
          .layoutWeight(1)
          .height(48)
          .fontSize(15)
          .fontWeight(this.activeSubTab === tab.id ? FontWeight.Medium : FontWeight.Normal)
          .fontColor(this.activeSubTab === tab.id ? this.palette.accent : this.palette.secondary)
          .backgroundColor(this.activeSubTab === tab.id ? this.palette.surface : Color.Transparent)
          .borderRadius(7)
          .border({
            width: this.activeSubTab === tab.id ? 1 : 0,
            color: this.activeSubTab === tab.id ? this.palette.line : Color.Transparent,
          })
          .onClick(() => {
            this.switchSubTab(tab.id);
          })
      }, (tab: SubTabItem): string => `${tab.id}:${this.activeSubTab === tab.id ? '1' : '0'}:${this.themeKey()}`)
    }
    .width('100%')
    .padding(3)
    .backgroundColor(this.palette.inset)
    .borderRadius(9)
    .border({ width: 1, color: this.palette.subtleLine })
  }

  @Builder
  private detailField(label: string, value: string) {
    Row({ space: 8 }) {
      Text(label)
        .fontSize(12)
        .fontColor(this.palette.muted)
        .width(72)
      Text(value)
        .fontSize(12)
        .fontColor(this.palette.ink)
        .wordBreak(WordBreak.BREAK_ALL)
        .layoutWeight(1)
    }
    .width('100%')
    .alignItems(VerticalAlign.Top)
  }

  @Builder
  private connectionCard(conn: ConnectionEntry) {
    Column({ space: 8 }) {
      Row({ space: 8 }) {
        Column({ space: 4 }) {
          Row({ space: 6 }) {
            Text(this.connectionTitle(conn))
              .fontSize(15)
              .fontWeight(FontWeight.Medium)
              .fontColor(this.palette.ink)
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
              .layoutWeight(1)

            Text(conn.network.toUpperCase())
              .fontSize(11)
              .fontWeight(FontWeight.Medium)
              .fontColor(this.palette.accent)
              .backgroundColor(this.palette.wash)
              .borderRadius(6)
              .padding({ left: 6, right: 6, top: 2, bottom: 2 })
          }
          .width('100%')
          .alignItems(VerticalAlign.Center)

          Text(`规则：${this.connectionRuleText(conn)}`)
            .fontSize(12)
            .fontColor(this.palette.secondary)
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })

          Text(this.connectionChainText(conn))
            .fontSize(12)
            .fontColor(this.palette.accent)
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })

          Text(`↑ ${formatBytes(conn.upload)}   ↓ ${formatBytes(conn.download)}`)
            .fontSize(12)
            .fontColor(this.palette.muted)
        }
        .layoutWeight(1)
        .alignItems(HorizontalAlign.Start)

        Button(this.closingConnId === conn.id ? '…' : '断开', { type: ButtonType.Normal })
          .height(48)
          .constraintSize({ minWidth: 56 })
          .padding({ left: 10, right: 10 })
          .fontSize(13)
          .fontColor(this.palette.danger)
          .backgroundColor(this.palette.dangerWash)
          .borderRadius(9)
          .border({ width: 1, color: this.palette.line })
          .enabled(this.closingConnId.length === 0 && !this.closingAll)
          .onClick(() => {
            this.handleCloseConnection(conn.id);
          })
      }
      .width('100%')
      .alignItems(VerticalAlign.Center)
      .onClick(() => {
        this.expandedConnId = this.expandedConnId === conn.id ? '' : conn.id;
      })

      if (this.expandedConnId === conn.id) {
        Divider().strokeWidth(1).color(this.palette.subtleLine)
        Column({ space: 6 }) {
          this.detailField('主机', conn.host.length > 0 ? conn.host : '—')
          this.detailField('目标地址', conn.dstIp.length > 0 ? `${conn.dstIp}:${conn.dstPort}` : '—')
          this.detailField('网络协议', conn.network.toUpperCase())
          this.detailField('匹配规则', this.connectionRuleText(conn))
          this.detailField('代理链路', this.connectionChainText(conn))
          this.detailField('累计流量', `上传 ${formatBytes(conn.upload)} · 下载 ${formatBytes(conn.download)}`)
          this.detailField('建立时间', conn.start.length > 0 ? conn.start : '—')
          this.detailField('连接 ID', conn.id)
        }
        .width('100%')
        .padding({ top: 2 })
        .alignItems(HorizontalAlign.Start)
      }
    }
    .width('100%')
    .padding(14)
    .backgroundColor(this.palette.surface)
    .borderRadius(18)
    .border({
      width: 1,
      color: this.expandedConnId === conn.id ? this.palette.accent : this.palette.line,
    })
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  private connectionsPane() {
    Column({ space: 10 }) {
      if (!this.vpnConnected) {
        Column() {
          Column({ space: 10 }) {
            Row({ space: 8 }) {
              Column()
                .width(10)
                .height(10)
                .borderRadius(5)
                .border({ width: 2, color: this.palette.muted })
              Text('VPN 未连接')
                .fontSize(17)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.palette.ink)
            }
            Text('连接 VPN 后，此处将每 2 秒自动刷新活跃连接、匹配规则、代理链路与流量明细。')
              .fontSize(14)
              .fontColor(this.palette.secondary)
              .textAlign(TextAlign.Center)
          }
          .width('100%')
          .padding(24)
          .backgroundColor(this.palette.surface)
          .borderRadius(18)
          .border({ width: 1, color: this.palette.line })
          .alignItems(HorizontalAlign.Center)
        }
        .width('100%')
        .padding({ left: 16, right: 16, top: 4 })
      } else {
        Column({ space: 10 }) {
          Row({ space: 10 }) {
            Column({ space: 4 }) {
              Text(`活跃连接 · ${this.filteredConnections().length}`)
                .fontSize(16)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.palette.ink)
              Text(`总上传 ${formatBytes(this.connUploadTotal)} · 总下载 ${formatBytes(this.connDownloadTotal)}`)
                .fontSize(13)
                .fontColor(this.palette.secondary)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
            }
            .layoutWeight(1)
            .alignItems(HorizontalAlign.Start)

            Button(this.closingAll ? '断开中…' : '全部断开', { type: ButtonType.Normal })
              .height(48)
              .padding({ left: 14, right: 14 })
              .fontSize(14)
              .fontWeight(FontWeight.Medium)
              .fontColor(this.palette.danger)
              .backgroundColor(this.palette.dangerWash)
              .borderRadius(9)
              .border({ width: 1, color: this.palette.danger })
              .enabled(!this.closingAll && this.connections.length > 0)
              .onClick(() => {
                this.handleCloseAllConnections();
              })
          }
          .width('100%')
          .padding(14)
          .backgroundColor(this.palette.surface)
          .borderRadius(18)
          .border({ width: 1, color: this.palette.line })
          .alignItems(VerticalAlign.Center)

          Row({ space: 8 }) {
            TextInput({ text: this.connSearch, placeholder: '搜索主机、IP、规则或代理链…' })
              .layoutWeight(1)
              .height(48)
              .fontSize(15)
              .fontColor(this.palette.ink)
              .placeholderColor(this.palette.muted)
              .caretColor(this.palette.accent)
              .backgroundColor(this.palette.surface)
              .borderRadius(9)
              .border({ width: 1, color: this.palette.line })
              .padding({ left: 12, right: 12 })
              .onChange((value: string) => {
                this.connSearch = value;
                this.scheduleSearchReload('connections');
              })

            if (this.connSearch.length > 0) {
              Button('清除', { type: ButtonType.Normal })
                .height(48)
                .fontSize(14)
                .fontColor(this.palette.secondary)
                .backgroundColor(this.palette.surface)
                .borderRadius(9)
                .border({ width: 1, color: this.palette.line })
                .onClick(() => {
                  this.connSearch = '';
                  this.loadConnections(false);
                })
            }
          }
          .width('100%')

          if (this.connError.length > 0) {
            Text(this.connError)
              .fontSize(13)
              .fontColor(this.palette.danger)
              .width('100%')
              .padding(10)
              .backgroundColor(this.palette.dangerWash)
              .borderRadius(12)
              .border({ width: 1, color: this.palette.danger })
          }
        }
        .width('100%')
        .padding({ left: 16, right: 16 })

        if (this.filteredConnections().length === 0) {
          Column() {
            Column({ space: 8 }) {
              if (this.connLoading) {
                LoadingProgress()
                  .width(24)
                  .height(24)
                  .color(this.palette.accent)
                Text('正在获取活跃连接…')
                  .fontSize(14)
                  .fontColor(this.palette.secondary)
              } else {
                Text(this.connSearch.trim().length > 0 ? '没有匹配的连接' : '当前暂无活跃连接')
                  .fontSize(15)
                  .fontColor(this.palette.secondary)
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
          .padding({ left: 16, right: 16 })
        } else {
          List({ space: 8 }) {
            ForEach(
              this.filteredConnections(),
              (conn: ConnectionEntry) => {
                ListItem() {
                  this.connectionCard(conn)
                }
              },
              (conn: ConnectionEntry): string => this.connectionKey(conn),
            )
          }
          .width('100%')
          .layoutWeight(1)
          .padding({ left: 16, right: 16, top: 2, bottom: 20 })
          .scrollBar(BarState.Auto)
          .edgeEffect(EdgeEffect.Spring)
        }
      }
    }
    .width('100%')
    .layoutWeight(1)
  }

  @Builder
  private rulesPane() {
    Column({ space: 10 }) {
      Column({ space: 10 }) {
        Row({ space: 8 }) {
          TextInput({ text: this.ruleSearch, placeholder: '搜索规则类型、域名/网段或目标策略…' })
            .layoutWeight(1)
            .height(48)
            .fontSize(15)
            .fontColor(this.palette.ink)
            .placeholderColor(this.palette.muted)
            .caretColor(this.palette.accent)
            .backgroundColor(this.palette.surface)
            .borderRadius(9)
            .border({ width: 1, color: this.palette.line })
            .padding({ left: 12, right: 12 })
            .onChange((value: string) => {
              this.ruleSearch = value;
              this.scheduleSearchReload('rules');
            })

          Button({ type: ButtonType.Normal }) {
            if (this.rulesLoading) {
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
          .enabled(!this.rulesLoading)
          .onClick(() => {
            this.loadRules();
          })
        }
        .width('100%')

        Row({ space: 8 }) {
          Text(
            this.rules.length < this.rulesTotal
              ? `显示 ${this.rules.length} / 共 ${this.rulesTotal} 条规则`
              : `共 ${this.rulesTotal} 条规则`,
          )
            .fontSize(13)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.palette.secondary)
            .padding({ left: 10, right: 10, top: 4, bottom: 4 })
            .backgroundColor(this.palette.inset)
            .borderRadius(999)

          Blank()

          Text(this.rulesLive ? '实时规则' : '订阅预览')
            .fontSize(12)
            .fontColor(this.rulesLive ? this.palette.success : this.palette.secondary)
            .padding({ left: 8, right: 8, top: 4, bottom: 4 })
            .backgroundColor(this.rulesLive ? this.palette.successWash : this.palette.inset)
            .borderRadius(999)
        }
        .width('100%')
        .alignItems(VerticalAlign.Center)

        if (this.rulesError.length > 0) {
          Text(this.rulesError)
            .fontSize(13)
            .fontColor(this.palette.danger)
            .width('100%')
            .padding(10)
            .backgroundColor(this.palette.dangerWash)
            .borderRadius(12)
            .border({ width: 1, color: this.palette.danger })
        }
      }
      .width('100%')
      .padding({ left: 16, right: 16 })

      if (this.rules.length === 0) {
        Column() {
          Column({ space: 8 }) {
            if (this.rulesLoading) {
              LoadingProgress()
                .width(24)
                .height(24)
                .color(this.palette.accent)
              Text('正在加载分流规则…')
                .fontSize(14)
                .fontColor(this.palette.secondary)
            } else {
              Text(this.ruleSearch.trim().length > 0 ? '未找到匹配规则' : '当前配置暂无分流规则')
                .fontSize(15)
                .fontColor(this.palette.secondary)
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
        .padding({ left: 16, right: 16 })
      } else {
        List({ space: 8 }) {
          ForEach(
            this.rules,
            (rule: RuleEntry) => {
              ListItem() {
                Column({ space: 6 }) {
                  Row({ space: 8 }) {
                    Text(rule.type)
                      .fontSize(11)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.palette.secondary)
                      .backgroundColor(this.palette.inset)
                      .borderRadius(6)
                      .padding({ left: 8, right: 8, top: 3, bottom: 3 })
                      .maxLines(1)

                    Blank()

                    Text(rule.proxy)
                      .fontSize(12)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.ruleTargetTextColor(rule.proxy))
                      .backgroundColor(this.ruleTargetBgColor(rule.proxy))
                      .borderRadius(999)
                      .padding({ left: 10, right: 10, top: 3, bottom: 3 })
                      .maxLines(1)
                      .textOverflow({ overflow: TextOverflow.Ellipsis })
                      .constraintSize({ maxWidth: '55%' })
                  }
                  .width('100%')
                  .alignItems(VerticalAlign.Center)

                  Text(rule.payload.length > 0 ? rule.payload : '（匹配其余所有流量）')
                    .fontSize(14)
                    .fontColor(rule.payload.length > 0 ? this.palette.ink : this.palette.muted)
                    .wordBreak(WordBreak.BREAK_ALL)
                }
                .width('100%')
                .constraintSize({ minHeight: 56 })
                .padding(12)
                .backgroundColor(this.palette.surface)
                .borderRadius(18)
                .border({ width: 1, color: this.palette.line })
                .alignItems(HorizontalAlign.Start)
              }
            },
            (rule: RuleEntry, index: number): string => `${index}:${rule.type}:${rule.payload}:${rule.proxy}:${this.themeKey()}`,
          )
        }
        .width('100%')
        .layoutWeight(1)
        .padding({ left: 16, right: 16, top: 2, bottom: 20 })
        .scrollBar(BarState.Auto)
        .edgeEffect(EdgeEffect.Spring)
      }
    }
    .width('100%')
    .layoutWeight(1)
  }

  @Builder
  private logsPane() {
    Column({ space: 10 }) {
      Scroll() {
        Row({ space: 6 }) {
          ForEach(LOG_LEVELS, (lvl: LogLevelItem) => {
            Button(lvl.label, { type: ButtonType.Normal })
              .height(48)
              .constraintSize({ minWidth: 64 })
              .padding({ left: 14, right: 14 })
              .fontSize(14)
              .fontWeight(this.logLevel === lvl.id ? FontWeight.Medium : FontWeight.Normal)
              .fontColor(this.logLevel === lvl.id ? this.palette.accent : this.palette.secondary)
              .backgroundColor(this.logLevel === lvl.id ? this.palette.wash : this.palette.surface)
              .borderRadius(999)
              .border({
                width: 1,
                color: this.logLevel === lvl.id ? this.palette.accent : this.palette.line,
              })
              .onClick(() => {
                this.logLevel = lvl.id;
                this.loadLogs(false);
              })
          }, (lvl: LogLevelItem): string => `${lvl.id}:${this.logLevel === lvl.id ? '1' : '0'}:${this.themeKey()}`)
        }
        .padding({ left: 16, right: 16 })
      }
      .width('100%')
      .scrollable(ScrollDirection.Horizontal)
      .scrollBar(BarState.Off)
      .edgeEffect(EdgeEffect.Spring)

      Row({ space: 8 }) {
        Text(
          this.logsPaused
            ? `已暂停 · ${this.filteredLogs().length} 条`
            : `日志 · ${this.filteredLogs().length} 条`,
        )
          .fontSize(13)
          .fontColor(this.logsPaused ? this.palette.warning : this.palette.secondary)
          .layoutWeight(1)

        Button(this.logsPaused ? '恢复' : '暂停', { type: ButtonType.Normal })
          .height(48)
          .constraintSize({ minWidth: 64 })
          .padding({ left: 12, right: 12 })
          .fontSize(14)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.logsPaused ? this.palette.accent : this.palette.ink)
          .backgroundColor(this.logsPaused ? this.palette.wash : this.palette.surface)
          .borderRadius(9)
          .border({
            width: 1,
            color: this.logsPaused ? this.palette.accent : this.palette.line,
          })
          .onClick(() => {
            this.toggleLogsPaused();
          })

        Button({ type: ButtonType.Normal }) {
          if (this.logsLoading) {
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
        .constraintSize({ minWidth: 64 })
        .padding({ left: 12, right: 12 })
        .backgroundColor(this.palette.surface)
        .borderRadius(9)
        .border({ width: 1, color: this.palette.line })
        .enabled(!this.logsLoading)
        .onClick(() => {
          this.loadLogs(true);
        })
      }
      .width('100%')
      .padding({ left: 16, right: 16 })
      .alignItems(VerticalAlign.Center)

      if (this.logsError.length > 0) {
        Column() {
          Text(this.logsError)
            .fontSize(13)
            .fontColor(this.palette.danger)
            .width('100%')
            .padding(10)
            .backgroundColor(this.palette.dangerWash)
            .borderRadius(12)
            .border({ width: 1, color: this.palette.danger })
        }
        .width('100%')
        .padding({ left: 16, right: 16 })
      }

      if (this.filteredLogs().length === 0) {
        Column() {
          Column({ space: 8 }) {
            if (this.logsLoading) {
              LoadingProgress()
                .width(24)
                .height(24)
                .color(this.palette.accent)
              Text('正在读取日志…')
                .fontSize(14)
                .fontColor(this.palette.secondary)
            } else {
              Text(this.vpnConnected || this.logsLive ? '当前筛选条件下暂无日志' : '连接 VPN 后将在此展示内核实时日志')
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
        }
        .width('100%')
        .padding({ left: 16, right: 16 })
      } else {
        List({ space: 6 }) {
          ForEach(
            this.filteredLogs(),
            (entry: LogEntry) => {
              ListItem() {
                Column({ space: 4 }) {
                  Row({ space: 8 }) {
                    Text(this.logBadgeLabel(entry.level))
                      .fontSize(11)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.logTextColor(entry.level))
                      .backgroundColor(this.logBadgeBgColor(entry.level))
                      .borderRadius(6)
                      .padding({ left: 6, right: 6, top: 2, bottom: 2 })
                    Blank()
                    if (entry.time.length > 0) {
                      Text(entry.time)
                        .fontSize(11)
                        .fontColor(this.palette.muted)
                    }
                  }
                  .width('100%')
                  .alignItems(VerticalAlign.Center)

                  Text(entry.message)
                    .fontSize(13)
                    .fontColor(this.logTextColor(entry.level))
                    .wordBreak(WordBreak.BREAK_ALL)
                }
                .width('100%')
                .padding(12)
                .backgroundColor(this.palette.surface)
                .borderRadius(14)
                .border({ width: 1, color: this.palette.subtleLine })
                .alignItems(HorizontalAlign.Start)
              }
            },
            (entry: LogEntry, index: number): string => `${index}:${entry.time}:${entry.level}:${entry.message.slice(0, 24)}:${this.themeKey()}`,
          )
        }
        .width('100%')
        .layoutWeight(1)
        .padding({ left: 16, right: 16, top: 2, bottom: 20 })
        .scrollBar(BarState.Auto)
        .edgeEffect(EdgeEffect.Spring)
      }
    }
    .width('100%')
    .layoutWeight(1)
  }

  build() {
    Column({ space: 10 }) {
      Column({ space: 10 }) {
        Text('动态')
          .fontSize(22)
          .fontWeight(FontWeight.Bold)
          .fontColor(this.palette.ink)
          .width('100%')
        this.subTabBar()
      }
      .width('100%')
      .padding({ left: 16, right: 16, top: 12 })

      if (this.activeSubTab === 'connections') {
        this.connectionsPane()
      } else if (this.activeSubTab === 'rules') {
        this.rulesPane()
      } else {
        this.logsPane()
      }
    }
    .width('100%')
    .height('100%')
    .backgroundColor(this.palette.canvas)
    .alignItems(HorizontalAlign.Start)
  }
}
