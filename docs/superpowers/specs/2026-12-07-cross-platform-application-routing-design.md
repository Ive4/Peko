# 跨平台应用代理需求与设计

[文档导航](../../README.md) · [桌面应用出口计划](../plans/2026-12-07-desktop-application-outbound.md) · [桌面应用接管计划](../plans/2026-12-07-desktop-application-capture.md) · [原生鸿蒙应用分流计划](../plans/2026-12-07-harmonyos-application-routing.md)

## 使用场景与交付顺序

Windows、macOS、Linux 和原生鸿蒙要支持两种操作。用户可以让浏览器进入代理接管、让视频会议继续使用系统网络。用户也可以让进入接管的浏览器和编辑器分别使用不同节点，其他应用继续使用订阅规则。

| 阶段 | 可独立验收的交付 |
| --- | --- |
| D1 桌面应用出口 | 三个桌面系统在现有 TUN 下按可执行文件绑定直连、拦截、节点或策略组。复用已锁定的 Meow 进程查找。 |
| H1 原生鸿蒙应用范围 | 新增原生 VPN 宿主，支持全部、仅选中和排除选中。首个目标为 ARM64，系统版本以普通签名包的真机验证为准。 |
| D2 桌面应用范围 | 分平台添加原生应用接管，让排除应用的连接和 DNS 继续走系统网络。已验证的平台可独立启用。 |
| H2 原生鸿蒙应用出口 | 在 H1 上接入 VPN 连接归属查询，支持 API 23 及以上且具备应用身份权限的设备按应用选路。 |

D1 与 H1 为首期，分别验收。D2 与 H2 完成对应能力后再公布覆盖范围。沿用现有桌面平台与架构范围，其中 macOS 最低 14。Android 作为行为和回归基线。以[Android 应用分流](../../android-application-routing.md)和[项目平台说明](../../../README.md)为准。

## 用户行为

在「设置 → 应用分流」管理接管范围和应用规则。应用选择支持搜索和稳定标识，桌面 D1 可从文件选择器添加可执行文件，列表显示名称与可辨识路径。原生鸿蒙使用系统可见的应用目录并显示包名。同名应用可区分。能力缺失时显示系统版本、权限或内核原因，编辑和应用按钮按能力启用。

### 应用范围

| 模式 | 系统接管行为 |
| --- | --- |
| 全部应用 | 采用该平台的默认接管范围。 |
| 仅选中 | 只接管选中应用。其他应用沿用系统网络，包括后续安装的应用。 |
| 排除选中 | 选中应用沿用系统网络。其余受支持的应用进入接管。空清单等价于全部。 |

范围随本机用户保存，跨订阅生效。「仅选中」至少有一个身份可核实且当前可接管的应用。新候选可以滤除已确认卸载的应用，权限不足或目录漏报导致身份未知时拒绝应用候选，以免扩大接管范围。应用目录不完整时可处理已核实的项目，依赖完整目录的模式转换和反选操作停用。已保存的失效条目仍可移除。共享系统身份的应用按系统支持的粒度选择。

桌面 D1 只展示应用规则可用。D2 使用独立的「应用接管」方式，由后台独占管理。切换时事务化替换本实例的全局 TUN 或系统代理。鸿蒙由系统 VPN 应用名单控制范围，系统级 VPN 限制仍按设备策略执行。

### 按应用指定出口

每个订阅下，一个应用最多绑定一个出口。支持直连、拦截、静态节点、订阅策略组、当前订阅的自定义跨订阅负载均衡组（`load_balance_group`），以及指向其他已保存订阅的完整规则（`profile`）或其命名空间内的策略组/静态节点。已有策略组可以包含动态节点。直接绑定单个 provider 节点沿用现有 Android 的身份与失效语义，在桌面和鸿蒙通过同一固定内核的刷新回归后再开放。

桌面应用规则和默认出口指向静态节点、策略组或负载均衡组时，支持 `RouteMode`（`follow_rules` 默认 / `force_outbound`）：
- `follow_rules`（遵循规则，默认）：保留主订阅/覆写规则链（含已展开 `SUB-RULE` 块）中的内建目标（`DIRECT`/`REJECT`/`REJECT-DROP`/`COMPATIBLE`/`PASS`/`PASS-RULE`），仅将非内建代理目标改写为所绑定的出口，通过合成确定性命名的隐藏 `peko-app-*` `sub-rules` 与 `type: rematch`（`reject-missing: true`）入口代理编译，并在非 `relay` 的 `include-all` / `include-all-proxies` 策略组中注入 `^peko-app-` 的 `exclude-filter`。
- `force_outbound`（强制出口）：绕过常规规则链，将命中流量的全部连接（在遵循 UDP 开关的前提下）直接发往所选出口。

桌面每条应用规则还支持最多 64 条「应用专属规则」（`custom_rules`，支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`IP-CIDR`、`IP-CIDR6`、`GEOSITE`、`GEOIP`、`DST-PORT`），编译进同一个 `peko-app-*` `rematch` 块的前段，先于该应用的兜底出口/改写规则匹配；当专属规则指向当前订阅时，惰性合成 `peko-app-main-entry` / `peko-app-main-rules` 回落主规则链。

桌面还支持「未指定应用的默认出口」（`desktop_application_default_outbound`），默认为跟随当前订阅。当默认出口为非「跟随订阅」目标时，在 `local-application-rules` 末尾追加按受信入站限定的兜底规则（`IN-TYPE,<kind>,<target>`），同样支持 `route_mode` 并遵循 UDP 开关与失效拦截策略；此时显式配置为「跟随订阅」且无专属规则的单应用规则会编译为 `PASS`，跳过默认出口并回落到普通订阅规则。

#### 多订阅命名空间合成

当应用规则或默认出口未引用任何其他订阅时，运行时配置编译保持零额外开销。引用了其他已保存订阅 `S` 时，由 `crates/client-core/src/config/multi_subscription.rs` 将 `S` 合成为带确定性前缀 `cor-sub-<sha256(id)[..8]>`（冲突时递增后缀）的独立命名空间：

- 重写 `S` 的 `proxies`（含 `dialer-proxy`）、`proxy-groups`（含 `proxies`、`use`、`dialer-proxy`，并对未显式声明 `lazy` 的 `url-test`/`load-balance`/`fallback` 默认补齐 `lazy: true`）、`proxy-providers`、`rule-providers` 与既有 `sub-rules`。
- 将 `S` 的 `rules` 重写进 `sub-rules` 块 `cor-sub-<hash8>-rules`，保留内建目标（`DIRECT`/`REJECT`/`REJECT-DROP`/`COMPATIBLE`/`PASS`/`PASS-RULE`），同时重写 `RULE-SET` 与 `SUB-RULE` 引用。
- 生成隐藏的 `type: rematch` 入口代理 `cor-sub-<hash8>-entry`（`target-sub-rule: cor-sub-<hash8>-rules`），使 `TargetKind::Profile` 可直接作为 `local-application-rules` 出口重入目标订阅的完整规则链。
- 合并 `S` 中不冲突的 `dns.nameserver-policy` 条目，冲突键由主订阅优先生效。
- 若被引用的次级订阅缺失、损坏或节点指纹变更，按 `reject_missing` 严格失效拦截（`REJECT`）或跳过，不破坏主订阅编译。

桌面 D1 的单位是完整可执行文件路径（并支持目录内同名与仅按进程名）。应用独立的网络辅助进程可以逐个添加并指向同一出口。界面在文件选择旁说明生效范围，以不同可执行文件发起的连接分别验证。

仅当应用进入支持的接管入口且运行于规则模式时，应用规则优先于普通订阅规则。未设置、身份识别失败或规则暂停时沿用当前运行模式和订阅。全局或直连模式暂停应用规则。Claude 保护暂停应用规则并锁定修改，已接入范围控制的宿主临时采用全部应用，退出保护后恢复已保存设置。沿用[保护操作权限](../../claude-protection.md#操作权限)。

复用已有目标身份校验。相同名称的静态节点若服务端配置已改变，原绑定失效。目标失效默认拦截，用户可选跟随订阅。短时拨号失败仍按指定出口处理。UDP 同时遵循客户端偏好和目标能力，拒绝被禁止的 UDP 连接并保留 TCP 路径。包归属查询失败与目标失效分别计数。应用规则控制可归属的 TCP/UDP 连接。接管内 DNS 沿用已配置的解析路径，系统共享解析器的归属按平台实测记录。

### 保存与生效

编辑先进入草稿。保存核验订阅 ID、源文件摘要和应用规则代次，防止另一窗口或订阅刷新覆盖更新。范围另核对已应用代次和当前应用身份。未连接时保存后在下次接管生效。已连接时应用候选配置，核对运行代次与网络就绪后更新生效状态。校验或应用失败时保留草稿与最后一次有效状态。平台无法原位恢复时明确显示接管已停止、关闭候选资源并提供重试入口。

空记录和旧设置等价于未配置应用规则，保留已有模式。订阅切换、删除和恢复按现有事务处理应用规则。应用清单、原始连接元组和本机完整路径只供本机必要处理。日常日志与导出诊断保存计数、失败类型和接管代次。

## 仓库分工与取舍

| 位置 | 责任 |
| --- | --- |
| Clash of Rust | 提供应用选择、默认出口、订阅和范围设置、多订阅命名空间合成、自定义负载均衡组目标绑定、能力状态、事务及回执。维护桌面特权入口、原生鸿蒙宿主、打包和授权。由本机系统提供应用目录及需由宿主调用的连接归属。 |
| Meow-rs | 负责连接元数据、进程识别、`local-application-rules` 与 `sub-rules` 匹配、`type: rematch` 代理重入子规则以及真正的出站。通用的进程识别缺陷、受信入站元数据和可复用路由逻辑在内核侧修复。 |

继续在现有 TUN 中编译应用规则，能较快验证桌面按应用选出口。内核的 DIRECT 仍通过内核发起连接。也可以优先实现原生接管再交付桌面功能，届时应用范围完整，但三个桌面平台都要先解决各自的捕获和安装条件。采用两阶段交付，先复用已具备的路由，再增加原生接管。原生鸿蒙已有系统 VPN 名单，先交付范围。

Android 已用系统 VPN 名单决定范围、由宿主查连接归属、由 Meow 执行规则。桌面使用锁定的 Meow `0.30.0-f3` 建立能力基线，Clash of Rust 普通订阅规则沿用 `find-process-mode: off`。全局启用 `strict` 会改变原有订阅进程规则的匹配结果。D1 在受管应用规则内按需查询身份，应用规则未命中时恢复原有元数据并走订阅规则。新能力以制品验证为准。 [内核基线](../../core-alternatives.md) · [运行配置](../../../crates/client-core/src/config/mod.rs)

~~~mermaid
flowchart LR
    UI[应用分流设置] --> Rules[Clash of Rust 保存与校验]
    Rules --> Scope[平台接管范围]
    Rules --> Policy[运行规则]
    OS[系统应用连接] --> Scope
    Scope -->|排除| System[系统网络]
    Scope -->|接管| Identity[已核实的应用身份]
    Identity --> Meow[Meow-rs 规则与出站]
    Policy --> Meow
~~~

## 平台实现

### 桌面出口 D1

沿用桌面后台、原生授权和 TUN。规则所用身份为平台进程查找返回的完整映像路径。应用选择器须转换为同一格式。Linux 和 macOS 区分大小写，Windows 先核对系统映像路径返回值与选择器规范化结果。身份无法对应时记录识别缺失，避免降级到文件名或目录猜测。

Meow 的 `PROCESS-PATH` 支持目录前缀和文件名模式。D1 优先复用 `PROCESS-PATH-REGEX` 生成对规范化路径的全文精确匹配，关闭默认不区分大小写行为，转义正则及规则分隔符，并限定为本机 TUN 入站。必须验证同名不同目录、目录子路径、包含空格和逗号的路径、IPv4/IPv6 及 TCP/UDP。若当前制品无法精确表达或取得可靠身份，先补内核回归及最小修复，通过该平台回归后启用。 [锁定版本的路径匹配实现](https://github.com/Ive4/meow-rs/blob/898daaf6126e31b19cfba7e63245291870e5c2b3/crates/meow-rules/src/process_path.rs) · [连接归属查找](https://github.com/Ive4/meow-rs/blob/898daaf6126e31b19cfba7e63245291870e5c2b3/crates/meow-common/src/process_lookup.rs)

桌面后台将应用规则编译为独立的受管规则表，在普通规则前匹配。Meow 可复用现有进程查询、规则编译和出站。进程查询结果只用于应用规则，避免使订阅进程规则、子规则或 provider 规则获得新归属信息。复用订阅、全局覆写、保护与重载事务。界面经现有进程协议提交小范围变更。CLI、TUI 和 GUI 继续共用运行状态，D1 的应用规则编辑入口设在 GUI。

### 桌面原生接管 D2

| 平台 | 候选机制与完成条件 |
| --- | --- |
| Windows | 评估 WFP ALE 的应用身份与连接重定向，用安装制品的授权入口管理规则和所需签名组件。证明普通桌面应用、同名程序及 IPv4/IPv6 TCP/UDP 的范围正确。 |
| macOS | 评估签名的 Network Extension 透明代理，按来源应用决定接管或系统放行。证明直接分发安装方式、可获得的身份和 DNS 路径。 |
| Linux | 评估 cgroup v2 配合 nftables 和策略路由，证明已启动应用及子进程的身份映射。按支持的桌面、内核和打包方式开放。 |

D2 的平台适配器交给 Meow 可信的流来源和应用身份。应用规则只匹配受管入站，普通 SOCKS/HTTP 连接无法自行声明应用身份。在「仅选中」和「排除选中」下，系统确认不属于接管范围的连接正常放行。如果某条连接已经进入受管分类且归属查询报错，阻止该连接，按原因计数并显示诊断。只有能区分归属错误和正常未命中的平台才开放对应范围模式。授权或后端整体失效时中止候选，恢复最后有效接管，无法恢复时显示已停止。「全部应用」的归属失败继续遵循普通规则。

D2 和 H1 均验证排除应用的物理出口和系统解析路径。可归属到选中应用的 DNS 流量按接管配置验收，系统共享解析器的请求保留系统语义并记录归属限制。需要全局改写 DNS 才能工作的后端须先证明排除应用的 DNS 路径仍保持系统行为。停止、拒绝授权、崩溃和卸载时回收本实例的配置及资源。 [Microsoft WFP](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-) · [Apple 透明代理](https://developer.apple.com/documentation/networkextension/handling-flow-copying) · [Apple 扩展分发](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment) · [Linux cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)

### 原生鸿蒙 H1 和 H2

在 `apps/harmonyos` 增加 ArkTS 应用、VPN Extension 和 Meow 原生桥接。优先复用共享 Rust 配置及订阅逻辑，ArkTS 负责平台界面、权限和生命周期。沿用锁定 Meow 的鸿蒙 C ABI，明确 VPN 接口与复制描述符的所有权，并在内核启动前保护宿主出站。H1 的验收端点是可在目标 ARM64 真机安装的普通开发签名 HAP。用户可通过文件选择器导入自己的兼容 YAML、启停 VPN、编辑应用范围，重新打开时恢复已保存配置和实际连接状态。公开分发走项目发布流程。系统范围使用 `trustedApplications` 或 `blockedApplications`，全部模式省略两个名单。

H2 通过 `connection.getConnectOwnerUid` 查询原始 TCP/UDP 连接归属。包名来自获得授权的系统映射，通过 Meow 的归属回调进入同一规则引擎。先用普通开发签名的真机验证应用目录、联网权限与 UID 映射。缺少映射能力时仍可使用已验证的 H1 范围，H2 显示具体限制。移动构建单独隔离。需要签名材料时走官方网页获取。 [华为 VPN Extension](https://developer.huawei.com/consumer/en/doc/harmonyos-guides/net-vpnextension/) · [华为连接归属 API](https://developer.huawei.com/consumer/cn/doc/harmonyos-references/js-apis-net-connection/) · [华为包名映射](https://developer.huawei.com/consumer/cn/doc/harmonyos-references/js-apis-bundlemanager/) · [Meow 鸿蒙 C ABI](https://github.com/Ive4/meow-rs/blob/898daaf6126e31b19cfba7e63245291870e5c2b3/docs/flclash-core.md#harmonyos-c-abi)

## 验收证据

- 在可丢弃的原生系统中，让两个受控应用访问同一目的地址。D1/H2 分别观察正确的出站与未绑定的订阅路径。D2/H1 同时观察被排除应用的真实系统连接与 DNS。记录系统版本、架构、应用身份、内核制品、提交和入站方式。
- 覆盖规则模式切换、订阅刷新或删除、目标失效和 UDP 受限、窗口并发提交、重启恢复。新增能力通过同提交源码回归与可用的安装制品复验，按平台列出仍未验证的范围。
- 操作前后核对系统代理、路由、DNS、现有 VPN 和授权状态。以[平台编译边界](../../development.md#平台编译边界)、[特权维护](../../development.md#ffi-与特权边界维护)和[循环审查](../../loop-workflow.md)为执行约定。
