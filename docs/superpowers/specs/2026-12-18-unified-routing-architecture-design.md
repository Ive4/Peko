# Peko 统一路由架构设计（路线 C：统一本地受信入站平面 + 有序规则块管线）

> **导航**：[文档中心](../../README.md) · [跨平台应用分流与统一架构设计](2026-12-07-cross-platform-application-routing-design.md) · [网络路径与代理入口](../../network-paths.md) · [内核替代评估与锁定协议](../../core-alternatives.md) · [订阅、覆写与备份](../../subscriptions.md) · [流量统计与持久化设计](2026-12-13-traffic-statistics-design.md)

## 元信息与适用范围

| 属性 | 说明 |
| --- | --- |
| 日期 | 2026-12-18 |
| 状态 | 架构已定稿（路线 C），分三阶段演进交付 |
| 锁定内核基线 | `Ive4/meow-rs` `v0.32.0-f0`（`rev: d99da7a84e3ad91196c09a53c44b4aaf531ff2fa`） |
| 实测内核能力 | `["lb-random","lb-health-policy","lb-dial-failover","scoped-provider","group-member-health","traffic-ledger-v2","local-app-loopback-ingress"]`（执行 `meow --capabilities` 实测） |
| 桌面端适用范围 | 全功能双平面支持：统一本地受信入站平面（TUN + D2 受控捕获 + 受信回环 HTTP/HTTPS/SOCKS5）+ 五块有序策略管线 + 浏览器扩展协同 + 热重载精准断连 |
| 移动端适用范围 | 在 `crates/client-core/src/rules/mod.rs` 共享 `PolicyBlock`、`RoutingPipelineOrder` 与 `SiteRuleScope` 模型及编译/校验/便携备份兼容；移动端继续使用现有移动 VPN 与应用规则机制，不混入桌面 `local-application-rules` 专属约束 |

> [!NOTE]
> 本文严格区分**当前基线事实**（截至 `v0.32.0-f0` 源码与实测结果）与**目标架构设计**（Phase 1 至 Phase 3 待实现或分阶段演进契约）。各阶段实施前后的测试与集成状态以对应仓库验证为准。

---

## 1. 背景与问题根因

Peko 当前已在桌面端实现了订阅分流、跨订阅负载均衡、全局 YAML 覆写、规则集库、浏览器网站规则与桌面应用分流，但在用户同时使用**系统代理（System Proxy）/ PAC**、**TUN**、**应用分流（`local-application-rules`）** 与 **Chrome 扩展（`Peko-Chrome-Plugin`）** 时，存在四类结构性根因导致行为与直觉背离。

### 1.1 入站分裂（Inbound Split）

1. **客户端入站侧**：系统代理与 PAC 将浏览器等桌面应用流量送往本机 `127.0.0.1:mixed_port`（默认 `7890`，见 [network-paths.md](../../network-paths.md)），在内核中以 `ConnType::Http`、`ConnType::Https`（HTTP `CONNECT`）或 `ConnType::Socks5` 入站，默认只走普通 `rules:`。
2. **应用分流编译侧**：[desktop_application_rules.rs](../../../crates/client-core/src/desktop_application_rules.rs) 的 `compile_condition` 在无 D2 受控捕获时固定生成 `IN-TYPE,TUN` 与 `PROCESS-PATH-REGEX`，`default_outbound` 同样绑定 `IN-TYPE,TUN`。
3. **运行时开关耦合**：[desktop_application.rs](../../../crates/client-runtime/src/engine/desktop_application.rs) 中 `ProfilePayload::applies(mode, tun)` 当前仅在 `mode.eq_ignore_ascii_case("rule") && (tun != receipt.capture_generation.is_some())` 时启用 `rule_tun`；不开 TUN 且无受控捕获世代时，`local-application-rules` 甚至不会加载。
4. **内核侧缺口（`meow-rs` `aaa93f7`）**：
   - `capture_tun_tcp_owner` 与 `match_local_application_rule`（`crates/meow-tunnel/src/tunnel.rs`）仅检查 `ConnType::Tun`（对应 `ManagedOwner::Tun`）与 `ConnType::ManagedApplication`（对应 `ManagedOwner::Application`）；
   - `Metadata`（`crates/meow-common/src/metadata.rs`）尚未记录 accepted listener 的本地 IP（`in_ip`）；
   - `http_proxy::handle_http_inner`（`crates/meow-listener/src/http_proxy.rs`）中仅 `CONNECT`（`ConnType::Https`）调用 `route_inbound_tcp_owned`，而**明文 HTTP 代理分支（`ConnType::Http`）直接调用 `inner.routing_view()` 与 `inner.resolve_proxy_lazy_on`**，完全绕过了入站归属捕获流程。
   - 因此当前在 [application_outbound.rs](../../../apps/desktop/tests/support/application_outbound.rs) 的 `application_outbound_uses_exact_image_path` 测试中，走 HTTP / SOCKS5 入站的流量会绕过 `local-application-rules` 并命中 `"fallback"`。

### 1.2 规则层倒挂与作用边界失控（Layer Inversion）

1. **`FollowRules` 无差别重写整个 `base_rules`**：[config/mod.rs](../../../crates/client-core/src/config/mod.rs) 的 `runtime_config_mapping_with_secondary` 依次执行 `rule_manager::apply_for`/`apply_rules_for`、`GlobalOverride::apply`（`prepend_rules` 与 `append_rules`）、`inject_load_balance_groups_with_policy`、`rule_sets::inject_rule_sets` 与 `apply_browser_site_rules_with_context`，把所有规则混合在单一 `rules:` 数组中。随后 `desktop_application_rules::runtime_for_ingress_with_context` 读入该 `ordinary` 配置，对**全量 `base_rules`** 调用 `build_follow_rules_block`，把 `browser_site_rules` 与 `GlobalOverride.prepend_rules` 中的代理出口一并重写为该应用的 `FollowRules` 节点/订阅，造成网站例外规则和全局覆写反被应用层吞没。
2. **浏览器扩展缺乏进程作用域**：`Peko-Chrome-Plugin` 通过 Native Messaging（`org.peko.browser`，见 [browser_host.rs](../../../apps/cli/src/browser_host.rs) 与 [browser.rs](../../../crates/client-runtime/src/control/browser.rs)）下发 `BrowserSiteRule` 时，既不识别调用方浏览器进程，也未区分 `Pinned` / `Global` / `App` 作用域，导致一条 Chrome 站点规则意外作用于终端、Electron 或其他浏览器。
3. **窄规则与宽规则叠层歧义**：同一应用既有窄路径规则（`ExactPath` / `DirectoryImage`）又有宽规则（`ProcessName`）或 `TargetKind::Follow` 时，若缺乏显式的块边界和承载合并策略，容易出现局部遮蔽或重复维护。

### 1.3 64 条规则上限、缺失 `RULE-SET` 与跨入口作用域缺失

1. **容量不对称**：`desktop_application_rules.rs` 中 `APP_CUSTOM_RULE_LIMIT` 当前仅为 `64`，而全局自定义规则 `CUSTOM_RULE_LIMIT`（`crates/client-core/src/rules/mod.rs`）为 `1000`。
2. **规则类型缺口**：`APP_CUSTOM_RULE_KINDS` 当前仅支持 9 种类型（`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`IP-CIDR`、`IP-CIDR6`、`GEOSITE`、`GEOIP`、`DST-PORT`），缺少与全局 `FORM_TYPES`（18 种）及 `rule_sets.rs` 联动的 `RULE-SET`。
3. **缺乏统一跨入口作用域**：没有原生表达“紧急置顶强控（`Pinned`）”、“跨应用通用网站策略（`Global`）”和“仅限单个应用内生效的网站策略（`App`）”的模型。

### 1.4 热重载滞后与流量账本历史误导排障

1. **热重载留存长连接**：`controller::reload_with_timeout`（[controller/mod.rs](../../../crates/client-core/src/controller/mod.rs)）发送 `PUT /configs?force=false`，内核会保留存量 TCP / TLS / HTTP/2 长连接。修改应用分流或网站规则后，浏览器继续复用原有连接，表现如同“规则未生效”。
2. **精准按进程断连能力缺失**：当前 `controller::Metadata` 尚未包含 `process_path` 字段（内核侧在 JSON 中返回 `processPath`），导致桌面/CLI 控制面无法在重载后按受影响进程精准调用 `DELETE /connections/{id}`，要么完全不断连，要么只能粗暴清空全部连接。
3. **7 天统计口径误导排障**：`traffic-ledger-v2` 在 SQLite 保留 `LEDGER_RETENTION_DAYS = 62` 天历史（[traffic.rs](../../../apps/desktop/src/application/traffic.rs)），且界面 `State::default` 默认查询 `TrafficDateRange::Last7Days`。用户修改分流规则并刷新网页后，若在流量界面看到过去 7 天的旧代理累计流量，极易误判新规则未生效。

---

## 2. 目标、非目标与反目标

### 2.1 核心目标

1. **统一本地受信入站平面**：只要流量从本机通过可信入站进入 Peko（`TUN`、D2 `MANAGED-APPLICATION`、以及 `127.0.0.1` 回环 `HTTP` / `HTTPS` / `SOCKS5`），无论走 System Proxy、PAC 还是 TUN，都统一完成进程归属识别并进入相同的策略求值路径。
2. **五块有序策略管线**：以明确的 `PolicyBlock` 分块边界取代全量 `base_rules` 重写，支持有限且无死规则的 `RoutingPipelineOrder` 调整，彻底消除规则层倒挂。
3. **规则表达力对齐与跨入口协同**：应用自定义规则上限提升至 `1000` 并接入 `RULE-SET`；支持 `SiteRuleScope`（`Pinned` / `Global` / `App`），多订阅 `peko-sub-<hash8>` 与应用 `FollowRules` 共享复用。
4. **即时可观测与精准连接清理**：规则变更默认精准断开受影响进程或目标域名的存量连接，并提供命中层级与生效顺序可视化诊断。
5. **三阶段平滑交付**：Phase 1 在 Peko 单仓内立即可用，Phase 2 完成 `meow-rs` 联动与降级解除，Phase 3 完成浏览器扩展交互升级。

### 2.2 非目标

1. **不开放局域网应用分流**：桌面端继续强制 `allow-lan: false`、`bind-address: 127.0.0.1`，不尝试对来自局域网其他设备的代理请求执行跨机进程识别。
2. **不把分流调度权交给浏览器扩展 PAC**：PAC 只决定“流量是否进入 Peko 本地端口”，具体节点/直连/拦截决策统一留在 Peko 策略管线。
3. **不伪造 HTTP 代理泛 UDP 承载**：HTTP / HTTPS CONNECT 代理协议本身不承载泛 UDP，SOCKS5 UDP Associate 仅限支持该协议的客户端；全协议 UDP / QUIC 应用分流继续明确依赖 TUN 或受控捕获。
4. **不跨设备同步本机路径应用规则**：`desktop_application_rules` 强绑定本机可执行文件路径，不纳入 `PortableSettings` 跨端同步（仅同步 `routing_pipeline_order` 与 `browser_site_rules`）。

### 2.3 明确反目标（Anti-Goals）

- **禁止退回 Surge/Clash 扁平单表拼装**：不为每个应用在主规则表展开整份订阅或跨多个 `peko-sub-*` 副本，避免规则数量爆炸与 UI 不可解释。
- **禁止 `FollowRules` 修改非订阅块**：`Pinned`、`AppSite`、`GlobalSite` 块内的出站决策不得被下层应用的 `FollowRules` 覆盖。
- **禁止粗暴全量断连**：除非全局策略改变且无法按进程或目标过滤，否则热重载不得无差别关闭无关下载/长连接。
- **禁止在旧内核下静默假装生效**：当 `--capabilities` 未声明 `"local-app-loopback-ingress"` 时，必须降级为 `Ingress::Tun` 并在 UI 显式提示。

---

## 3. 架构选型对比

在定稿前评估了四条技术路线：

| 维度 | 路线 A（固定 4 层不可调栈） | 路线 B（纯 Surge 扁平单表） | 纯插件 PAC 分流（SwitchyOmega / ZeroOmega） | **路线 C（选定：双平面 + 五块有序管线）** |
| --- | --- | --- | --- | --- |
| **入站一致性** | 仅解决策略顺序，未强制入站归一 | 依赖用户手工拼 `IN-TYPE` 与 `PROCESS-PATH` | 仅限浏览器 HTTP/SOCKS，与 TUN/原生应用完全割裂 | **统一入站平面**：TUN + 回环 HTTP/HTTPS/SOCKS5 + D2 捕获共享身份与管线 |
| **应用规则 vs 全局网站规则顺序** | 写死不可调，无法兼顾“应用优先”与“全局网站优先” | 理论上全自由，但需手调行序，易与订阅更新冲突 | 扩展规则覆盖或绕过桌面配置，两套系统互相打架 | **3 种合法 `RoutingPipelineOrder`**：受控切换，兼顾双诉求且保证零死规则 |
| **`FollowRules` 与网站规则隔离** | 硬编码跳过部分规则，边界随新入口扩张易失控 | 需为每个应用复制整表或维护复杂 `SUB-RULE` | 无法感知桌面多订阅与 `FollowRules` | **精确切片边界**：`Pinned` / `GlobalSite` / `Subscription` 长度明晰，`FollowRules` 仅重写 `Subscription` |
| **多订阅 `peko-sub-<hash8>` 复用** | 可复用，但难以表达 `AppSite` 与跨层注入 | 需为每个应用重复交叉展开多订阅规则 | 不支持 | **直接复用**：复用 `runtime_config_with_secondary_segments` 生成的 `peko-sub-<hash8>` 命名空间 |
| **产品心智与 UI 映射** | 简单但僵化 | 高级用户可控但普通用户极易误配死规则 | 割裂且无全局视角 | **可解释可视化**：桌面「路由生效顺序」直接映射 5 个规则块与截断线 |

### 选定原因总结

1. 相比 **路线 A**，路线 C 用 3 种经过不变式校验的 `RoutingPipelineOrder` 解决了真实存在的两难场景：既允许“全局网站规则优先覆盖某应用的默认代理”（`Default`），也允许“某指定应用通过 `ForceOutbound` 独占出口并压过普通全局网站规则”（`AppDefaultBeforeGlobalSite`），同时保证 `Pinned` 恒置顶、`AppSite` 不变成死规则。
2. 相比 **路线 B**，路线 C 把复杂度隔离在编译器的显式分段切分中，既保留了应用内 `1000` 条规则与 `RULE-SET` 的精确控制，又让订阅底层保持不可展开的 `Subscription` 块，避免规则爆炸。
3. 相比 **纯插件 PAC**，路线 C 让浏览器插件成为 Peko 策略管线的前端入口之一，而不是平行分流器。

---

## 4. 核心架构设计（双平面架构）

路线 C 将路由拆分为正交的两个平面：**平面 1（统一本地受信入站平面）** 负责解决“流量从哪里来、属于哪个本机进程”，**平面 2（五块有序策略管线）** 负责解决“在当前顺序与作用域下命中哪条决策”。

```mermaid
flowchart TD
    App["本机应用流量 (浏览器 / CLI / 原生桌面应用)"] --> TunPath["TUN 入站 (ConnType::Tun)"]
    App --> CapturePath["D2 受控捕获 (ConnType::ManagedApplication)"]
    App --> LoopPath["System Proxy 或 PAC → 127.0.0.1:mixed_port (HTTP / CONNECT / SOCKS5)"]

    subgraph P1["平面 1：统一本地受信入站平面 (Ingress Plane)"]
        TunPath --> IdentityCheck["校验受信本地边界 (allow-lan=false, loopback 4元组 / TUN 表 / CWP1)"]
        CapturePath --> IdentityCheck
        LoopPath --> IdentityCheck
        IdentityCheck --> CapCheck{"内核支持 local-app-loopback-ingress?"}
        CapCheck -- "是 (Phase 2)" --> UnifiedIngress["Ingress::TunAndLoopback (统一注入 process_path 与 IN-TYPE)"]
        CapCheck -- "否 (v0.32.0-f0 基线)" --> FallbackIngress["降级为 Ingress::Tun (回环流量走 ordinary rules 并在 UI 提示)"]
    end

    UnifiedIngress --> P2
    FallbackIngress --> Ordinary["ordinary rules 路径 (TUN 关闭时不走 local-application-rules)"]

    subgraph P2["平面 2：五块有序策略管线 (Five-Block Ordered Policy Pipeline)"]
        B1["1. Pinned (置顶覆写块 - 恒置顶)"] --> OrderSwitch{"RoutingPipelineOrder"}
        OrderSwitch -- "Default" --> D2["2. AppSite → 3. GlobalSite → 4. AppDefault"]
        OrderSwitch -- "AppDefaultBeforeGlobalSite" --> D3["2. AppSite → 3. AppDefault (ForceOutbound 截断下方 GlobalSite) → 4. GlobalSite"]
        OrderSwitch -- "GlobalSiteBeforeAppSite" --> D4["2. GlobalSite → 3. AppSite → 4. AppDefault"]
        D2 --> B5["5. Subscription (规则集 + 订阅规则 + append-rules + MATCH)"]
        D3 --> B5
        D4 --> B5
    end
```

---

### 4.1 平面 1：统一本地受信入站平面（Ingress Plane）

#### 4.1.1 本地安全前提与 `Ingress` 模型

桌面运行时已经在 [config/mod.rs](../../../crates/client-core/src/config/mod.rs) 与 [config/ingress.rs](../../../crates/client-core/src/config/ingress.rs) 中强制锁定安全监听器边界：

- `allow-lan: false`
- `bind-address: "127.0.0.1"`
- `safe_listener`（校验仅监听回环地址）

这意味着桌面混合端口（`mixed_port`）只接收来自同一台主机的回环流量，操作系统内核套接字表中的本机 4 元组归属查询具备受信前提，不会出现局域网外部伪造源端口造成的归属污染。

在 [desktop_application_rules.rs](../../../crates/client-core/src/desktop_application_rules.rs) 中扩展 `Ingress` 枚举，引入 **`Ingress::TunAndLoopback`**：

| `Ingress` 变体 | `compile_condition` 编译格式 | `default_outbound` 匹配器（`format_default_ingress_rule` 前缀） | 适用阶段与场景 |
| --- | --- | --- | --- |
| `Ingress::Unavailable` | 不编译 `local-application-rules` | 不生成 | 能力或平台不可用 |
| `Ingress::Tun` | `(IN-TYPE,TUN),(PROCESS-PATH-REGEX,<escaped>)` | `IN-TYPE,TUN` | 当前基线及不支持回环能力内核时的安全降级 |
| `Ingress::ManagedApplication` | `(IN-TYPE,MANAGED-APPLICATION),(PROCESS-PATH-REGEX,<escaped>)` | `IN-TYPE,MANAGED-APPLICATION` | D2 受控捕获（通过 `capture_wire` `CWP1`/`ACT1`/`MAF1` 独立保留，不与回环混合） |
| **`Ingress::TunAndLoopback`** | **`(OR,((IN-TYPE,TUN),(IN-TYPE,HTTP),(IN-TYPE,SOCKS5))),(PROCESS-PATH-REGEX,<escaped>)`** | **`OR,((IN-TYPE,TUN),(IN-TYPE,HTTP),(IN-TYPE,SOCKS5))`**（完整输出为 `OR,((IN-TYPE,TUN),(IN-TYPE,HTTP),(IN-TYPE,SOCKS5)),<dest>`，不含外层括号） | **Phase 2 统一桌面入站平面：TUN 与本机回环 HTTP/HTTPS/SOCKS5 一视同仁** |

#### 4.1.2 `IN-TYPE` 协议覆盖精确说明

对照 pinned `meow-rs`（`aaa93f7`）中 `crates/meow-rules/src/in_type.rs` 的实现逻辑：

- `IN-TYPE,HTTP` 在内核规则引擎中**同时匹配 `ConnType::Http`（明文 HTTP 代理）与 `ConnType::Https`（HTTP `CONNECT` 隧道）**，因此条件中写 `(IN-TYPE,HTTP)` 即可覆盖浏览器常用的明文 HTTP 与 HTTPS `CONNECT`，无需冗余拼接 `IN-TYPE,HTTPS`。
- `IN-TYPE,SOCKS5` 匹配 `ConnType::Socks5`。
- `ConnType::Socks4` 在 `crates/meow-rules/src/in_type.rs` 中**不存在对应的 `IN-TYPE` 枚举值**，因此旧式 SOCKS4 入站刻意不接入桌面应用分流平面（System Proxy 与 PAC 均使用 HTTP / SOCKS5）。
- D2 阶段的 `IN-TYPE,MANAGED-APPLICATION` 继续保留为独立通道，确保带有明确受控捕获代次（`capture_generation`）的流量沿既有受控路径走查。

#### 4.1.3 Phase 2 `meow-rs` 联动契约

对照 pinned `meow-rs`（`aaa93f7`）实测源码，Phase 2 需在内核侧落实以下 5 项契约：

1. **记录 accepted listener 本地 IP（`Metadata.in_ip`）**：
   - 在 `crates/meow-common/src/metadata.rs` 的 `Metadata` 结构中新增 accepted listener 本地 IP 字段 `in_ip`（从监听器 `stream.local_addr()` 填充）。
   - 若本机以双栈套接字接受 IPv4 回环连接导致地址形如 `::ffff:127.0.0.1`（IPv4-mapped IPv6），必须统一规范化为标准 IPv4 `127.0.0.1`（与 `src_ip` 保持同一规范化逻辑），确保 `is_loopback()` 判定与系统套接字表 4 元组查找键严格一致。
2. **补齐混合监听与明文 HTTP 入站路径**：
   - 确保 `MixedListener`（`crates/meow-listener/src/mixed.rs`）、`http_proxy::handle_http`（`crates/meow-listener/src/http_proxy.rs`）与 `socks5::handle_socks5`（`crates/meow-listener/src/socks5.rs`）均准确采集 `in_ip` 与 `in_port`。
   - **关键修复**：修复 `http_proxy::handle_http_inner` 的明文 HTTP（非 `CONNECT`）分支——该分支当前直接调用 `inner.routing_view()` 与 `inner.resolve_proxy_lazy_on`，跳过了 `route_inbound_tcp_owned`；Phase 2 必须使 **HTTP `CONNECT`、明文 HTTP 与 SOCKS5 `CONNECT`** 在进入策略求值前统一执行受信本地归属捕获。
3. **回环精确 4 元组进程查表**：
   - 当且仅当配置允许（`local_application_lookup_enabled` 且入站为受信本机回环：`src_ip.is_loopback() && in_ip.is_loopback()`）时，使用精确 4 元组 `(src_ip, src_port) <-> (in_ip, in_port)` 调用 `find_managed_process`（`crates/meow-common/src/process_lookup.rs`，覆盖 Linux `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd`、macOS `libproc` `live_socket` + `resolve_pid_path`、Windows `GetExtendedTcpTable`/`GetExtendedUdpTable` + `QueryFullProcessImageNameW`）。
   - 保持 `process_lookup.rs` 中 `unique_owner` 必须满足至少一条 `exact_address == true` 匹配的安全约束，不采纳纯通配模糊碰撞结果。
4. **`capture_tun_tcp_owner` 与 `match_local_application_rule` 扩展**：
   - 在 `crates/meow-tunnel/src/tunnel.rs` 中，扩展 `capture_tun_tcp_owner`（`crates/meow-tunnel/src/tcp.rs` 中的 `route_inbound_tcp_owned` / `route_inbound_tcp_scoped` 调用点）及 `match_local_application_rule`，使其不仅处理 `(ConnType::Tun, ManagedOwner::Tun)` 与 `(ConnType::ManagedApplication, ManagedOwner::Application)`，同时覆盖受信回环入站（`ConnType::{Http, Https, Socks5}` 且归属合法）。
   - 查询得到的 `process` 与 `process_path` 同步写入 `Metadata`，使规则匹配、`/connections` 控制器与 `traffic-ledger-v2` 看到完全一致的应用路径（不再在 `find-process-mode: off` 时丢失应用规则需要的身份，也不受异步回填延迟影响）。
5. **暴露内核能力标识**：
   - 在 `crates/meow-common/src/lib.rs` 的 `KERNEL_CAPABILITIES` 数组中新增 `"local-app-loopback-ingress"`，通过 `meow --capabilities` JSON 稳定输出。

#### 4.1.4 能力协商、`ProfilePayload` 统一与 UDP / System Proxy 边界

1. **能力探测与自适应降级**：
   - `client-runtime` 读取内核 `VersionCapabilities`（当前实测 `v0.32.0-f0` 仅包含 6 项，不含 `"local-app-loopback-ingress"`）。
   - 若内核声明 `"local-app-loopback-ingress"`：生成 `Ingress::TunAndLoopback`（D2 受控捕获保留独立通道）；且 `ProfilePayload::applies(mode, tun)`（[desktop_application.rs](../../../crates/client-runtime/src/engine/desktop_application.rs)）改为**只要 `mode.eq_ignore_ascii_case("rule")` 无论 `tun` 开或关均生效**。
   - 若内核未声明 `"local-app-loopback-ingress"`：安全退回 `Ingress::Tun` 与现有 `tun != receipt.capture_generation.is_some()` 门控；桌面端应用分流编辑器（`Editor` / `Issue`）展示明确提示：“当前内核版本不支持系统代理/PAC 回环应用分流，规则仅在开启 TUN（或受控捕获）后生效”，严禁静默装作生效。
2. **UDP 与 System Proxy 协议边界说明**：
   - HTTP 代理与 HTTP `CONNECT` 仅支持 TCP 字节流，无法代理泛 UDP 数据报；
   - SOCKS5 虽定义 UDP Associate（`crates/meow-listener/src/socks5_udp.rs`），但系统代理模式下绝大多数桌面应用与浏览器默认只把 HTTP/HTTPS TCP 流量送往系统代理，QUIC（HTTP/3）、游戏、DNS-over-UDP 与原生 UDP 应用仍会直接走物理网卡或旁路；
   - 若在 loopback SOCKS5 UDP Associate 中开启同机回环归属识别，也仅能覆盖显式通过本地 SOCKS5 UDP Associate 发送的数据报。因此文档与 UI 均明确告知用户：**需要完整 UDP（含 QUIC）与零配置应用拦截时，仍建议开启 TUN**。

---

### 4.2 平面 2：五块有序策略管线（Five-Block Ordered Policy Pipeline）

#### 4.2.1 `PolicyBlock` 与三种合法 `RoutingPipelineOrder`

在共享层 [rules/mod.rs](../../../crates/client-core/src/rules/mod.rs) 定义五个标准策略块 **`PolicyBlock`**：

| 序号 / 枚举 | 块名称 | 内容来源与职责 | 位置约束 |
| --- | --- | --- | --- |
| `PolicyBlock::Pinned` | 置顶覆写块 | `SiteRuleScope::Pinned` 浏览器/网站规则，应急阻断、直连或强制节点 | **恒置顶**，不可下移 |
| `PolicyBlock::AppSite` | 应用内网站块 | 应用自定义子规则 `Rule.custom_rules`（上限 `1000`，含 `RULE-SET`）与 `SiteRuleScope::App { app }` 网站规则，仅针对归属进程生效 | **恒先于 `AppDefault`** |
| `PolicyBlock::GlobalSite` | 全局网站与覆写块 | `SiteRuleScope::Global` 网站规则 + `GlobalOverride.prepend-rules` | 可与 `(AppSite -> AppDefault)` 交换相对次序 |
| `PolicyBlock::AppDefault` | 应用分流块 | 应用默认目标 `Rule.target` + `RouteMode::{FollowRules, ForceOutbound}` + `desktop_application_default_outbound` | 恒位于 `AppSite` 之后、`Subscription` 之前 |
| `PolicyBlock::Subscription` | 订阅规则块 | `peko-set-<UUID>` 规则集、主/多订阅规则、`GlobalOverride.append-rules`、最终 `MATCH` | **恒置底**，不可展开的兜底基线 |

为了同时满足不同心智偏好又防止规则之间产生逻辑死锁，定义枚举 **`RoutingPipelineOrder`**：

1. **`RoutingPipelineOrder::Default`（默认）**：
   `Pinned -> AppSite -> GlobalSite -> AppDefault -> Subscription`
   *语义*：先按置顶和当前应用的 `AppSite`（`Rule.custom_rules` 与 `SiteRuleScope::App { app }`）处理，再套用全局网站规则/全局覆写，未命中时再落入该应用的默认目标 `AppDefault`，最后由订阅兜底。
2. **`RoutingPipelineOrder::AppDefaultBeforeGlobalSite`（应用分流优先于全局网站）**：
   `Pinned -> AppSite -> AppDefault -> GlobalSite -> Subscription`
   *语义*：某应用若配置了应用默认目标 `Rule.target` 或 `ForceOutbound`（例如让某个下载器或开发工具整进程强制直连或走固定节点），除 `Pinned` 与该应用的 `AppSite`（含 `Rule.custom_rules` 与 `SiteRuleScope::App`）外，优先按 `AppDefault` 截断执行，不被通用全局网站规则劫持。
3. **`RoutingPipelineOrder::GlobalSiteBeforeAppSite`（全局网站优先于应用内网站）**：
   `Pinned -> GlobalSite -> AppSite -> AppDefault -> Subscription`
   *语义*：全局网站规则与 `GlobalOverride.prepend-rules` 高于具体应用内的站点规则与默认出站，适用于强全局统一出口策略。

> [!IMPORTANT]
> **为什么只开放这 3 种顺序，而禁止任意拖放 5 个块？**
> 1. **`Pinned` 恒置顶**：确保用户标记的紧急置顶规则拥有绝对最高裁决权，不会被应用 `ForceOutbound` 或订阅规则架空；
> 2. **`Subscription` 恒置底**：订阅规则末尾必定包含无条件终结符 `MATCH,...`，任何位于 `Subscription` 之后的规则永远不会执行；
> 3. **`AppSite` 恒先于 `AppDefault`**：`AppDefault` 要么通过 `ForceOutbound` 截断该应用全部剩余请求，要么通过 `FollowRules` 重进入订阅体系；若 `AppDefault` 排在 `AppSite` 前面，`AppSite` 将沦为永不命中的**死规则**。排除这两项违反语义约束的组合后，所有合法且有意义的块序恰好严格收敛为上述 3 种。

```mermaid
flowchart TD
    Root["五块有序策略管线编译视角"] --> P["Pinned 块 (base_rules 前 pinned_len 条)"]
    P --> Switch{"RoutingPipelineOrder"}

    Switch -- "Default" --> A1["AppSite → GlobalSite → AppDefault"]
    Switch -- "AppDefaultBeforeGlobalSite" --> A2["AppSite → AppDefault (ForceOutbound 截断下方 GlobalSite) → GlobalSite"]
    Switch -- "GlobalSiteBeforeAppSite" --> A3["GlobalSite → AppSite → AppDefault"]

    A1 --> Sub["Subscription 块 (base_rules 剩余部分: peko-set + 订阅 + append-rules + MATCH)"]
    A2 --> Sub
    A3 --> Sub
    Sub --> FollowNote["FollowRules 仅重写 Subscription 块内代理出站，绝不改写 Pinned / AppSite / GlobalSite"]
```

#### 4.2.2 显式切片边界与编译矩阵

为彻底根除“读取普通 `rules:` 后盲目全量重写”的缺陷，配置编译器从输出单一 `Mapping` 升级为带精确边界长度的结构化输出：

1. **分段统计契约**：
   - [overrides.rs](../../../crates/client-core/src/config/overrides.rs)：`GlobalOverride::apply` 演进提供 `apply_with_counts`，显式返回插入的 `prepend_rules` 条数与 `append_rules` 条数。
   - [rules/mod.rs](../../../crates/client-core/src/rules/mod.rs)：新增 `AppliedSiteRuleCounts { pinned: usize, global: usize }` 与 `apply_browser_site_rules_segmented`，把 `SiteRuleScope::Pinned` 写入 `rules:` 最顶部（计数 `pinned`），把 `SiteRuleScope::Global` 写入紧随其后并与 `prepend-rules` 构成 `GlobalSite` 段（`global_site_len = global + prepend_len`）。
   - [rule_sets.rs](../../../crates/client-core/src/config/rule_sets.rs)：`inject_rule_sets` 保持在首个 `MATCH` 之前插入 `RULE-SET,peko-set-<UUID>,<target>`，由于其语义属于订阅通用分流规则集的补充扩展，因此**归入 `Subscription` 块**，不计入 `global_site_len`。
   - [config/mod.rs](../../../crates/client-core/src/config/mod.rs)：提供 `runtime_config_with_secondary_segments`，返回：
     `CompiledRuntimeConfig { mapping, pinned_len, global_site_len }`

2. **`base_rules` 三段零重叠切分**：
   - **`[0 .. pinned_len]`** -> **`Pinned` 块**（`SiteRuleScope::Pinned` 规则）
   - **`[pinned_len .. pinned_len + global_site_len]`** -> **`GlobalSite` 块**（`SiteRuleScope::Global` 规则 + `GlobalOverride.prepend-rules`）
   - **`[pinned_len + global_site_len ..]`** -> **`Subscription` 块**（`peko-set-<UUID>` + 订阅/多订阅规则 + `GlobalOverride.append-rules` + `MATCH`）

3. **各块序下的执行与编译矩阵**：

| `RoutingPipelineOrder` | `Pinned` 行为 | `GlobalSite` 行为 | `AppSite` 行为 | `AppDefault` (`ForceOutbound`) 行为 | `AppDefault` (`FollowRules`) 行为 |
| --- | --- | --- | --- | --- | --- |
| `Default` | 最先求值；`FollowRules` 与 `ForceOutbound` 均不得越权 | 位于 `AppSite` 之后、`AppDefault` 之前；不被 `FollowRules` 重写，不被 `ForceOutbound` 截断 | 注入在对应应用最前；保留各自显式出站 | 在 `GlobalSite` 之后兜底截断该应用进入 `Subscription` 的流量 | **仅对 `Subscription` 切片**调用 `build_follow_rules_block` 重写代理目标；前置段原样求值 |
| `AppDefaultBeforeGlobalSite` | 最先求值；不被 `ForceOutbound` 截断 | 位于 `AppDefault` 之后；**命中该应用 `ForceOutbound` 时被截断**，未配置/未命中应用直连截断时照常生效 | 在 `AppDefault` 之前注入，避免成为死规则 | **截断其下方所有块**（`GlobalSite` 与 `Subscription`），但**绝不截断上方的 `Pinned` 与 `AppSite`** | 对不匹配的流量落入应用分流或保留显式 `GlobalSite`（先/后位由切片控制），仅 `Subscription` 被重写为 Follow 目标 |
| `GlobalSiteBeforeAppSite` | 最先求值 | 紧跟 `Pinned` 在应用前求值；不被应用规则或 `FollowRules` 改写 | 位于 `GlobalSite` 之后、`AppDefault` 之前 | 在 `GlobalSite` 与 `AppSite` 之后截断进入 `Subscription` | 仅重写 `Subscription` 切片；`Pinned`、`GlobalSite`、`AppSite` 各自保留原定目标 |

4. **`main_entry`、`rematch`、快路径门控与窄/宽规则叠层处理**：
   - `desktop_application_rules.rs` 中的 `ensure_main_entry` 与 `ensure_app_rematch` 仅针对进入多订阅重入或应用重写后的代理动作按需生成入口（`peko-app-*` 排除过滤继续保持一致）；仅当排在 `AppDefault` 之前的块均为空（`preceding_blocks_empty`）且 `AppDefault` 直接终止时才走直连快路径，否则通过 `build_pipeline_block_lines` 按 `RoutingPipelineOrder` 生成受控 `sub-rule`，避免绕过上方的 `Pinned`、`AppSite` 或前置 `GlobalSite`；
   - 当 `AppSite` 内的 `SiteRuleScope::App` 规则配置为 `TargetKind::Follow` 时，由 `follow_tail_rules`（在 `Default` / `AppDefaultBeforeGlobalSite` 下保留 `GlobalSite + Subscription`，在 `GlobalSiteBeforeAppSite` 下为 `Subscription`）经 `ensure_main_entry` 重入求值；而进入 `AppDefault` 的 `FollowRules` 时严格只重写 `[pinned_len + global_site_len ..]` 的 `Subscription` 切片，避免 `GlobalSite` 被 `FollowRules` 改写。
   - 同一应用的窄规则（`ExactPath` / `DirectoryImage`）与宽规则（`ProcessName`）共存时，保持既有基于路径/边界的顺序整理与 `rule_overlaps_broader` 重叠检测，确保窄规则不会因盲目合并丢失专属规则或造成宽规则提前短路。

#### 4.2.3 多订阅 `peko-sub-<hash8>` 复用与 `AppSite` 合并规则

1. **多订阅 `peko-sub-<hash8>` 命名空间共享复用**：
   - 在 [multi_subscription.rs](../../../crates/client-core/src/config/multi_subscription.rs) 中，辅助订阅统一采用稳定短前缀 `peko-sub-<sha256(id)[..8]>`（即 `peko-sub-<hash8>`），合成其 `proxies`、`proxy-providers`、`proxy-groups`、`rule-providers`、`sub-rules` 与 `peko-sub-<hash8>-entry` 重进入口（注：早期草稿 [2026-12-07 设计](2026-12-07-cross-platform-application-routing-design.md) 曾提及 `cor-sub-`，现行代码已统一为 `peko-sub-`，仅 `browser.rs` 在展示剥离时保留旧前缀兼容）。
   - `runtime_config_with_secondary_segments` 完成多订阅合成后，`Subscription` 切片已经直接绑定各自所属的 `peko-sub-<hash8>` 命名空间（含 `target-sub-rule` / `entry_proxy`）。应用层的 `FollowRules` 在编译 `Subscription` 切片时**直接复用既有 `peko-sub-<hash8>` 命名空间与入口**，不重复克隆第二套多订阅群组。

2. **`App`-scoped `BrowserSiteRule` 合成与合并规则**：
   - 当配置了 `SiteRuleScope::App { app }` 时，编译器按以下确定规则合并到 `local-application-rules`：
     - **情形 A（已存在匹配的桌面应用承载规则）**：通过 `rule_matches_browser_scope` 找到规范化应用名或路径匹配 `app` 的应用规则（`ExactPath` / `DirectoryImage` / `ProcessName`），将该 `app` 下全部已启用的 `SiteRuleScope::App` 规则注入该承载规则的 **`PolicyBlock::AppSite`** 编译段（与该规则自身的 `Rule.custom_rules` 一同组成 `AppSite`，严格位于其 `PolicyBlock::AppDefault` 之前）。若存在多个匹配同一 `app` 的窄/宽叠层规则（例如同浏览器多个二进制变体或路径规则），每条承载规则均完整注入该 `SiteRuleScope::App` 集合，防止因先命中窄规则而漏掉 `AppSite`。
     - **情形 B（桌面端尚未对该 `app` 建过 `ProcessName` 承载规则）**：自动合成一条虚拟 `ProcessName` 承载规则（`Target::default()` / `RouteMode::default()` 继承全局默认订阅策略），将 `SiteRuleScope::App` 规则纳入其 `PolicyBlock::AppSite` 编译段，使插件下发的“仅当前浏览器生效”无需用户预先去桌面端手动添加一条应用规则即可直接工作，且不波及任何其他进程。
     - **排序与隔离不变式**：无论情形 A 还是情形 B，`PolicyBlock::AppSite`（`Rule.custom_rules` 与 `SiteRuleScope::App` 规则）恒在所属应用的 `PolicyBlock::AppDefault` 之前；且只有匹配 `app` 进程的流量才会进入该 `AppSite` 段。

---

## 5. 数据模型、跨仓协议、连接清理与桌面 UI

### 5.1 共享数据模型与向后兼容

在 [rules/mod.rs](../../../crates/client-core/src/rules/mod.rs)、[rules/site.rs](../../../crates/client-core/src/rules/site.rs) 与 [config/mod.rs](../../../crates/client-core/src/config/mod.rs) 新增以下语义与存储兼容设计（移动端与桌面端共用）：

```rust
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SiteRuleScope {
    Pinned,
    #[default]
    Global,
    App {
        app: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyBlock {
    Pinned,
    AppSite,
    GlobalSite,
    AppDefault,
    Subscription,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingPipelineOrder {
    #[default]
    Default,
    AppDefaultBeforeGlobalSite,
    GlobalSiteBeforeAppSite,
}
```

- `BrowserSiteRule` 新增 `#[serde(default, skip_serializing_if = "SiteRuleScope::is_global")] pub scope: SiteRuleScope`：旧版无 `scope` 字段的存储文件反序列化时自动默认为 `SiteRuleScope::Global`，实现零迁移升级，同时在序列化默认 `Global` 规则时保持既有 JSON 简洁。
- **`rules/site.rs` 静态评估与写入隔离**：
  - `evaluate_site_rules` 仅评估 `SiteRuleScope::Pinned`（先）与 `SiteRuleScope::Global`（后）规则，过滤掉 `SiteRuleScope::App { .. }`，避免把单个应用的专属网站规则误算进跨应用静态站点判决；
  - `upsert_browser_site_rule` 去重匹配增加 `item.scope` 一致性条件（默认写入路径匹配 `SiteRuleScope::Global`），防止全局写入误覆盖同条件的 `Pinned` 或 `App` 规则。
- `Settings` 新增 `#[serde(default)] pub routing_pipeline_order: RoutingPipelineOrder`：默认 `RoutingPipelineOrder::Default`，保持既有配置行为平滑过渡。

### 5.2 `APP_CUSTOM_RULE_LIMIT` 扩容与 `"RULE-SET"` 安全接入

在 [desktop_application_rules.rs](../../../crates/client-core/src/desktop_application_rules.rs)：

1. **`APP_CUSTOM_RULE_LIMIT`**：由 `64` 提升至 **`1000`**（与全局 `CUSTOM_RULE_LIMIT = 1000` 一致）。
2. **`APP_CUSTOM_RULE_KINDS`**：新增 **`"RULE-SET"`**，共 10 种（`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`IP-CIDR`、`IP-CIDR6`、`GEOSITE`、`GEOIP`、`DST-PORT`、`RULE-SET`）。
3. **缺失 `rule-providers` 安全跳过规则**：
   - 当应用自定义子规则使用 `RULE-SET,<provider_name>` 时，编译器必须核对最终运行时映射（合并主订阅、`peko-sub-*` 多订阅与 `GlobalOverride.rule_providers` 后的 `rule-providers` 键集合）。
   - 若目标 `provider_name` 在当前活跃订阅切换或配置裁剪后**不存在**，编译器必须**安全跳过该条子规则**（并在校验/诊断结果中记录可观测告警 Issue），**严禁把悬空 `RULE-SET` 写入 `local-application-rules`**，防止内核解析整份配置失败而导致代理断网。

### 5.3 热重载自动精准断连与 `Metadata.process_path`

1. **变更控制字段**：在 [control/mod.rs](../../../crates/client-runtime/src/control/mod.rs) 的 `DesktopApplicationRulesChange` 中新增：
   ```rust
   #[serde(default = "default_true")]
   pub close_connections: bool,
   ```
   默认为 `true`（兼容旧 IPC 请求缺省该字段时默认执行断连）。
2. **控制器元数据补齐**：在 [controller/mod.rs](../../../crates/client-core/src/controller/mod.rs) 的 `Metadata` 结构补充：
   ```rust
   #[serde(default, alias = "processPath")]
   pub process_path: String,
   ```
   以完整解析内核 `/connections` JSON 返回的 `processPath`。
3. **精准断连策略**：
   - 在通过 `PUT /configs?force=false` 完成低打扰配置热重载后，若 `close_connections == true`：
     - 修改特定应用的规则时，枚举当前活动连接（`GET /connections`），仅筛选 `metadata.process_path`（Windows/macOS 做平台一致的路径大小写规范化对比）或 `metadata.process` 命中变更应用范围的连接 ID，逐条调用 `close_connection`（`DELETE /connections/{id}`）。
     - 修改 `SiteRuleScope::App { app }` 网站规则时，结合 `rule_matches_connection_host` 与 `metadata.process_path` / `metadata.process`（当精确归属可用时）精准断连。
     - 仅当修改影响全局默认出口且需要生效至未归属连接时，按需清理对应范围连接，不无故打断无关应用的下载或长连接。

### 5.4 `peko-cli browser host` 安全父进程检测与扩展协议

1. **纯安全父进程检测（`caller_app`）**（[apps/cli/src/browser_host.rs](../../../apps/cli/src/browser_host.rs) 与 [platform/browser_host.rs](../../../crates/client-runtime/src/platform/browser_host.rs)）：
   - Native Messaging 宿主 `peko-cli browser host`（`NATIVE_HOST_NAME = "org.peko.browser"`）由浏览器拉起；检测逻辑**只使用系统只读 API 沿父进程链追溯浏览器宿主进程可执行文件/应用包名**，跳过中间沙箱或辅助子进程（如 Crashpad/Helper），绝不依赖扩展前端传参伪造自身身份，也不申请提权或注入外部进程。
   - 若因沙箱隔离或平台权限无法安全确认父进程，则诚实返回 `caller_app: None`，并将请求中的 `App` 作用域降级或拒绝伪造应用绑定（返回明确错误）。
2. **向后兼容协议扩展**（`crates/client-runtime/src/control/browser.rs` 与 `apps/cli/src/browser_host.rs`）：
   - **请求负载扩展**：`InspectPayload` 与 `SetSiteRulePayload` 新增 `#[serde(default)] caller_app: Option<String>`，且仅 `SetSiteRulePayload` 新增 `#[serde(default)] scope: Option<SiteRuleScope>`（`RemoveSiteRulePayload` 与 `ToggleSiteRulePayload` 按 `rule_id` 操作，保持既有结构不变）；CLI 宿主优先透传只读解析出的 `caller_app`，旧版扩展不发送 `scope` 时服务端默认按 `SiteRuleScope::Global` 处理。
   - **响应负载扩展**：`BrowserCustomRule` 新增 `scope: SiteRuleScope` 与 `rule_layer: Option<PolicyBlock>`；`BrowserSiteReport` 新增 `caller_app: Option<String>`、`matched_scope: Option<SiteRuleScope>` 与 `rule_layer: Option<PolicyBlock>`；`BrowserInspectReply` 新增 `caller_app: Option<String>` 与 `routing_pipeline_order: RoutingPipelineOrder`（`BrowserConnection` 保持既有结构不变）。旧版扩展可直接忽略新增 JSON 字段，保持零破坏兼容。

### 5.5 便携备份与桌面「路由生效顺序」UI 原则

1. **便携备份边界（`crates/client-core/src/config/backup.rs`）**：
   - `PortableSettings` 新增 `routing_pipeline_order: RoutingPipelineOrder`，与 `browser_site_rules`、`udp`、`ipv6` 等一起参与便携备份与跨设备恢复（`RestorePlan` 同步校验变更影响）。
   - `desktop_application_rules` 与 `desktop_application_default_outbound` 继续保持仅本地存储，绝不进入便携快照。
2. **桌面 UI 设计原则**：
   - **「路由生效顺序」可视化面板**：用 5 个色块卡片按从上到下顺序直观展示当前 `RoutingPipelineOrder`（`Pinned`、`AppSite`、`GlobalSite`、`AppDefault`、`Subscription`），提供「应用内网站优先（默认）/ 应用独占优先于全局网站 / 全局网站优先于应用内网站」三选一切换；
   - 在 `AppDefault` 卡片标注“若设为固定节点将截断下方规则”的动态截断线，在 `Subscription` 卡片标注“遵循订阅规则时仅重写此块内代理目标”；
   - 当内核未具备 `"local-app-loopback-ingress"` 能力时，在应用分流页顶部显式提示仅 TUN 下生效；
   - 在规则验证与排障提示中主动说明流量统计面板默认显示 `Last7Days`（62 天留存），建议用户切换至「今天」或结合当前活动连接核对命中 `rule_layer` / `matched_scope`，消除旧统计误导。

---

## 6. 三阶段交付路径与验证矩阵

### 6.1 三阶段路线图

| 阶段 | 涉及仓库 | 核心交付物 | 依赖与兼容状态 |
| --- | --- | --- | --- |
| **Phase 1（单仓立即可交付）** | `Ive4/Peko` | `PolicyBlock`、`RoutingPipelineOrder`、`SiteRuleScope`、`CompiledRuntimeConfig` 三段切分、`apply_browser_site_rules_segmented`、`GlobalOverride::apply_with_counts`、`FollowRules` 仅重写 `Subscription`、`APP_CUSTOM_RULE_LIMIT = 1000` + `RULE-SET` 安全跳过、`DesktopApplicationRulesChange.close_connections`、`controller::Metadata.process_path`、按进程精准断连、`PortableSettings.routing_pipeline_order`、`peko-cli browser host` `caller_app` 与兼容协议、桌面「路由生效顺序」UI 及降级提示 | **无需改 `meow-rs` 即可合入主线**；基于 `v0.32.0-f0` 自动以 `Ingress::Tun` 运行 |
| **Phase 2（内核统一入站与升版）** | `Ive4/meow-rs` -> `Ive4/Peko` | `meow-rs` 实现 `Metadata.in_ip`（规范化 `::ffff:127.0.0.1`）、补齐 HTTP `CONNECT` / 明文 HTTP / SOCKS5 入站归属、回环 4 元组调 `find_managed_process`、扩展 `capture_tun_tcp_owner` 与 `match_local_application_rule`、暴露 `"local-app-loopback-ingress"`；Peko 锁定新内核并启用 `Ingress::TunAndLoopback` 与 `ProfilePayload::applies` 在 `mode == "rule"` 下全路径生效 | **依赖 `meow-rs` 发版并执行四处固定版本更新协议** |
| **Phase 3（浏览器扩展体验闭环）** | `Ive4/Peko-Chrome-Plugin` | 接入 Native Messaging 新字段（`caller_app`、`scope`、`matched_scope`、`rule_layer`）；规则操作 UI 提供「仅当前浏览器 / 全局生效 / 置顶」三态选择器，弹窗与站点视图展示实时命中的规则层级徽标 | 依赖 Phase 1 CLI/Control 协议先落地；建议在 Phase 2 之后获得完整开箱体验 |

### 6.2 Phase 2 `meow-rs` 升版四处固定更新协议

按 [docs/core-alternatives.md](../../core-alternatives.md) 中「Meow-rs 更新固定清单」规定，当 `Ive4/meow-rs` 发布包含 `"local-app-loopback-ingress"` 的新版本并更新到 Peko 时，必须在同一固定提交中同步更新以下四处，确保 `--locked` 构建与离线基线完全一致：

1. **`.github/build-versions.json`**：更新 `upstream.meow.revision`、`upstream.meow.tree`（通过 `git rev-parse <rev>^{tree}` 获取）与 `upstream.meow.version` 字段；
2. **`crates/client-core/Cargo.toml` 与 `apps/android/native/Cargo.toml`**：将所有 `meow-*` / `flclash-profile-codec` 依赖的 `rev` 更新为同一个已推送提交哈希；
3. **根目录 `Cargo.lock`（及 `docs/core-alternatives.md` 清单所列的 `apps/android/native/Cargo.lock`）**：重新生成锁定文件，保证 `--locked` 构建无需网络改写锁定版本（注：当前本地工作区仅存在根目录 `Cargo.lock`，`apps/android/native/` 下当前无独立 `Cargo.lock`）；
4. **`docs/core-alternatives.md` 顶部版本链接与独立 Meow 内核包的 `core.json` SHA-256 核验基线**：同步更新当前锁定版本记录与安装包校验摘要。

### 6.3 关键验证矩阵

| 阶段 | 验证范围与目标 | 核心测试用例 / 验收条件 |
| --- | --- | --- |
| **Phase 1** | 策略分段切分、块序不变式、`FollowRules` 隔离与上限扩容 | 单元测试验证 `Pinned` / `GlobalSite` / `Subscription` 边界长度精准、`peko-set-*` 留在 `Subscription`、`FollowRules` 不修改 `Pinned`/`GlobalSite`/`AppSite`；验证 3 种 `RoutingPipelineOrder` 下 `ForceOutbound` 截断范围正确且永不截断 `Pinned` 与 `AppSite`；验证 `APP_CUSTOM_RULE_LIMIT = 1000`、缺失 `rule-providers` 时安全跳过 `RULE-SET`、多订阅 `peko-sub-<hash8>` 复用、`close_connections` 按 `process_path` 精准断连、`SiteRuleScope` 与 `PortableSettings` 向后兼容反序列化；按 [development.md](../../development.md) 本地通过 `cargo +ohm test` 执行 |
| **Phase 2** | 统一本地受信入站平面端到端打通 | 1. `meow-rs` 单测覆盖 `Metadata.in_ip`（含 `::ffff:127.0.0.1` 规范化）、明文 HTTP 与 `CONNECT` 及 SOCKS5 的回环 4 元组归属查询、受控回环 `match_local_application_rule` 与 `--capabilities` 输出 `"local-app-loopback-ingress"`；2. Peko 集成测试 [application_outbound.rs](../../../apps/desktop/tests/support/application_outbound.rs) 的 `application_outbound_uses_exact_image_path` 扩展验证：**关闭 TUN 仅通过本地 HTTP / CONNECT / SOCKS5 入站**时，精确路径规则命中的应用必须走其指定出口（不再掉入 `"fallback"`），同时验证 `Pinned` / `GlobalSite` / `AppSite` 不被 `FollowRules` 覆写 |
| **Phase 3** | Chrome 扩展与 Native Messaging 联动 | 验证旧版扩展调用新版 `peko-cli browser host` 保持默认 `Global` 兼容；新版扩展创建 `App` 规则自动绑定 `caller_app`（不越权影响其他浏览器/原生应用），页面状态准确渲染 `rule_layer` 与 `matched_scope` 徽标 |
