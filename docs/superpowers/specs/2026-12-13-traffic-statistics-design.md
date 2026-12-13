# 流量统计增强与独立统计页面设计规范

**日期**：2026-12-13
**状态**：实施中（阶段 1 + 阶段 2：内核账本 + 共享核心 + 运行时 + 桌面端表格 UI）
**适用范围**：`Ive4/meow-rs`、`crates/client-core`、`crates/client-runtime`、`crates/client-ui`、`crates/desktop-protocol`、`apps/desktop`、`apps/desktop-ui`

---

## 1. 目标与核心决策

增强流量统计能力并新增独立的「流量统计」页面，围绕**应用策略分析**为核心目标，以**纯表格**形式展示并支持按**应用**、**分组（策略组）**、**节点**、**订阅**、**网站（域名/IP）**的任意单维或多维灵活组合聚合与交叉下钻分析。

### 已确认设计约束

1. **内核协同方案（Schema v4）**：同步升级底层 `meow-rs` 的 `traffic-ledger`（SQLite WAL 账本，62 天自动滚动保留），增加订阅来源 `source`、中转订阅来源 `via_source` 与策略分组 `policy_group` 字段、桌面本地时区、多维度逗号拼接聚合（如 `by=app,group,policy`）、按分组/订阅筛选、代理/直连流量范围筛选、Top-N 截断汇总与数据库体积回报，并在 `/version` 声明 `"traffic-ledger-v2"` 能力位。
2. **默认关闭与页面聚合开关**：
   - `traffic_stats_enabled` 默认 **`false`**（保护隐私，首次开启后写入运行配置并立即热重载内核）。
   - 主开关与独立子开关（`traffic_stats_record_hosts`、`traffic_stats_record_apps`，开启主开关时默认记录域名和应用）以及本地数据占用与清空操作全部聚合在「流量统计」页面内：未开启时直接展示简洁的引导开启面板；开启后可通过页头「采集设置」按钮随时展开/收起。
3. **纯粹表格展示与任意组合聚合**：不绘制折线图或柱状图，专注高密度动态数据表。用户可自由多选组合维度开关（默认勾选「应用 + 分组 + 节点」），一键判断每个应用走对了哪个分组、实际落到了哪个节点，亦可通过预设一键切换或点击任意行打开右侧详情抽屉查看其余关联维度。
4. **本期交付范围**：先交付阶段 1（`meow-rs` + `client-core` + `client-runtime`）与阶段 2（桌面端协议、Slint 表格页面与详情抽屉、多语言翻译、外观预览及自动化测试）；阶段 3（Android 端）与阶段 4（CLI/TUI）保留兼容接口，后续跟进。

---

## 2. 订阅、节点、网站与应用归属规则

| 流量类型 | 记录的 `source`（订阅 ID） | 记录的 `policy`（节点名） | 说明 |
| --- | --- | --- | --- |
| 主订阅普通节点 | `traffic-ledger.default-source`（当前启用订阅的 UUID） | 叶子节点原文名称 | 不同订阅即使存在同名节点，因 `source` 不同互不混算 |
| 跨订阅应用分流副订阅节点 | 副订阅 UUID（合成配置时写入节点 `source-id`） | 剥离 `cor-sub-<hash>-` 前缀后的原始节点名 | 展示层不暴露内部命名空间前缀 |
| 跨订阅负载均衡节点 | 节点自身 `app_route_node.source_id` | 叶子节点原文名称 | 复用已有 `scoped: true` 与 `source-id` 元数据 |
| `DIRECT` / `REJECT` / `REJECT-DROP` / `PASS` / `COMPATIBLE` / `DNS` | `""`（固定为空） | 内置策略名称 | 单独聚合为「直连与内置」，不计入任何订阅代理消耗 |
| `dialer-proxy` 链式前置节点 | 前置节点的真实 `source`（写入 `via_source`） | 节点名写入 `via` | 仅在「节点」维度统计为含中转流量；顶部总流量与「订阅」「网站」「应用」维度只计一次，绝不重复相加 |

### 订阅改名与删除回退

- 账本以稳定订阅 UUID（`Profile.id`）归账。
- 客户端维护 `<data_dir>/traffic-profile-labels.json`（`id -> 最近已知名称`），随订阅加载、导入、改名同步更新；订阅被删除后仍能显示原名称并标记「已删除」。

### 网站与进程采集边界

- **网站（Host）**：由内核根据 DNS 域名或 SNI/HTTP/QUIC 嗅探域名，通过公共后缀表（PSL）聚合为可注册主域名；裸 IP 保持标准形式，单日裸 IP 超过 8192 个后自动折叠到 `*`（界面显示为「其他 IP 地址」）。关闭「记录网站域名」时写入空字符串并归为「未记录域名」。
- **应用（App）**：仅当 `traffic_stats_enabled && traffic_stats_record_apps` 同时为真时，客户端运行配置启用 `find-process-mode: strict` 与 `traffic-ledger.apps: true`，由内核独立后台查询线程异步关联进程名（macOS 归并为 `.app` 包名，Windows/Linux 记录进程名），不阻塞路由热路径；无法识别或关闭应用记录时归为「未知应用 / 系统」。

---

## 3. 内核协议扩展（`traffic-ledger-v2`）

### 3.1 SQLite 表结构（`SCHEMA_VERSION = 4`）

```sql
CREATE TABLE IF NOT EXISTS traffic (
    day          INTEGER NOT NULL,
    host         TEXT NOT NULL,
    app          TEXT NOT NULL,
    source       TEXT NOT NULL,
    policy_group TEXT NOT NULL,
    policy       TEXT NOT NULL,
    via_source   TEXT NOT NULL,
    via          TEXT NOT NULL,
    interface    TEXT NOT NULL,
    upload       INTEGER NOT NULL,
    download     INTEGER NOT NULL,
    requests     INTEGER NOT NULL,
    PRIMARY KEY (day, host, app, source, policy_group, policy, via_source, via, interface)
) WITHOUT ROWID;
```

- 打开旧版（Schema 2 / Schema 3）数据库时自动在事务内原地迁移并补空 `source` / `via_source` / `policy_group`；只读接口同步兼容 Schema 2/3。
- `meow-app` 启动时自动探测操作系统本地时区并写入 `traffic_ledger::set_time_zone`，并支持通过 `traffic-ledger.tz-offset`（秒）显式覆盖，保证桌面客户端按本地自然日切日。

### 3.2 查询参数与返回扩展

- `GET /traffic/ledger?from=&to=&by=&source=&group=&policy=&host=&app=&interface=&traffic_scope=&limit=`
  - `by` 支持单维度或逗号分隔的多维度组合（如 `app,group,policy`，允许 `app` / `group` / `policy` / `source` / `host` / `interface` / `day`）；
  - 新增 `group` 筛选参数与 `source` 筛选参数；
  - `traffic_scope` 支持 `all`（默认）、`proxy`（仅代理节点）、`direct`（仅内置直连/拒绝策略）；
  - `limit`（`1..=2000`）仅保留前 N 条，超出部分折算进 `others: { count, upload, download, requests }`（`totals` 始终保持完整汇总）；
  - 返回补充 `group_by`、`proxy_upload`、`proxy_download`、`direct_upload`、`direct_download`、`db_size_bytes` 与每行各维度独立字段（`source`、`group`、`policy`、`app`、`host`）。

---

## 4. 桌面端页面、交互与隐私约束

1. **视觉与布局**：遵循 [DESIGN.md](../../../DESIGN.md) 平面层级、浅深色语义色板与六组强调色，下载量/速率统一使用 `Theme.accent`，上传量/速率统一使用 `Theme.success`；默认 `950×700`、兼容最小 `800×450` 及 `80%–150%` 缩放。
2. **导航入口**：
   - 侧栏在「连接」下方新增「流量统计」（Page ID `12`，图标 `chart-no-axes-combined.svg`）。
   - 首页连接统计卡中的「下载速率」「上传速率」支持点击直达流量统计页。
3. **页面分区**：
   - **采集与清理面板**：默认关闭时直接展开，提供总开关、应用流量开关、网站域名开关、本地数据占用与带二次确认的「清空流量记录」；开启后可通过页头「采集设置」按钮收起或再次展开。
   - **单行紧凑汇总条**：直接展示总流量、代理流量、直连流量、请求/连接数以及当前实时下载/上传速率，不占额外图表空间。
   - **多维聚合控制与动态表格**：支持独立开关自由组合「应用 / 分组 / 节点 / 订阅 / 网站」（默认组合为「应用 + 分组 + 节点」以方便核查应用分流策略）及快捷预设、时间区间、范围筛选、搜索、多列排序与分页；点击任意表格行滑出右侧详情抽屉（`modal == 24`），展示关联未选维度的交叉统计并支持单维度一键加入筛选。
4. **隐私、保护与内存释放**：
   - `backup` 仅备份开关设置，绝不备份或导出 `traffic.db`；
   - 诊断导出不包含域名、应用或流量明细；
   - Claude 保护开启期间，统计页保持只读可看，锁定开关切换与清空操作；
   - 新增 `Scope::Traffic`，离开统计页即释放表格与详情模型，不保留后台轮询。
