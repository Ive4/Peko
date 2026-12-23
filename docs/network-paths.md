# 更新、测速与跨用户 TUN 链路

[文档索引](README.md) · [内部诊断字段](diagnostics.md) · [下载回退与安装恢复](agent-failures/downloads.md)

## 各平台入口

| 操作 | Windows / macOS / Linux | Android |
| --- | --- | --- |
| 软件更新检查 | [运行时发现](../crates/client-runtime/src/update/discovery.rs)查询 GitHub API；正式版还可核对网页重定向 | [共享核心](../crates/client-core/src/update.rs)查询 GitHub API，不读取桌面代理设置 |
| 安装包下载 | [桌面下载器](../crates/client-runtime/src/update/mod.rs)，SHA256/长度校验后交平台安装器 | 共享核心下载器，校验后交系统安装页面 |
| Geo 更新 | [运行时入口](../crates/client-runtime/src/engine/assets.rs)读取桌面备用代理，调用共享核心 | 调用同一 [Geo 下载器](../crates/client-core/src/geodata/mod.rs) |
| 节点测速 | 本机 [控制 API](../crates/client-core/src/controller/mod.rs)让 Meow 经指定节点探测 | 同一控制 API，内核出站经 [Android 套接字保护器](../apps/android/native/src/mobile_core.rs) |

软件与 Geo 下载都使用[相同 HTTP/TLS 构建器及显式路线](../crates/client-core/src/subscription/routes.rs)、随包公共根证书、256 KiB 缓冲写盘和共享低速看门狗。未发现 Windows 专属限速；桌面安装包连接超时为 10 秒，Android 软件更新为 5 秒，Geo 各端为 10 秒。更新检查的请求预算和回退发现方式也不同，但 Windows/macOS/Linux 的安装包传输参数一致，不能用 Android 的超时差别解释桌面速度差异。

路线依次为内核代理、不同的系统代理、独立内核 DIRECT、系统网络，相同代理去重。桌面备用代理分别读取 Windows 当前用户 Internet Settings、macOS SystemConfiguration、Linux GNOME/KDE；不把环境代理隐式叠加进已经选择的路线。受管 mixed 入口都是本机 HTTP 代理，HTTPS 经 CONNECT；DIRECT 入口使用 `socks5h` 传递原域名，由内核解析并直连。没有应用层代理不代表绕过系统 TUN。

Geo 原先没有读取桌面备用系统代理，元数据及每个文件也各自创建客户端；现已补齐备用路线并复用同批连接池。缓冲写盘减少小网络块触发的磁盘任务。相关源码回归和桌面基础代理/TUN 已通过，证据见[最近复盘](agent-failures/reviews.md)；没有真实跨平台同时间下载对照，不能据此宣称已解决 Windows 慢速。

Android VPN 由系统建立接口和应用范围，内核新 socket 通过 `protect(fd)` 绕过自身 VPN。普通 Rust 请求与内核出站不是同一个 socket；仅应用分流、系统 DNS 和 VPN 状态也可能改变前者的系统网络路线。保护器失败计数保留在[诊断](diagnostics.md#android-现场)，不以 VPN 图标或内核运行为成功依据。

## 桌面代理模式

Windows、macOS、GNOME 和 KDE 可在首页、托盘、TUI 或通过 `peko-cli proxy pac` 启用 PAC。桌面首页与托盘支持独立开关系统代理、TUN 与 PAC 模式：TUN 可与系统代理或 PAC 模式同时生效，三种方式均可单独开启与关闭；受操作系统系统代理状态约束，系统代理与 PAC 模式互相排斥，切换二者时保持 TUN 状态不变。遵循系统代理设置的应用从本机回环地址获取自动配置脚本。PAC 返回代理时，请求进入 Meow 的混合端口，实际出站由当前内核模式与规则决定。

### PAC 规则订阅

桌面「网络 → PAC 规则」可保存内置 PAC 或 HTTPS 订阅。首次选择「订阅规则」时默认推荐覆盖更广的 [Loyalsoldier 代理域名](https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/proxy.txt)，也可下拉切换到 [官方 GFWList](https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt) 或自定义地址。升级后已保存的来源、自动更新设置和内置 PAC 模式保持不变。选择预设仅编辑草稿，点击「保存 PAC 来源」才会下载并应用。编辑期间若检测到其他入口更改来源，保留草稿，点击「读取 PAC 状态」后可继续保存。

内置 PAC 对回环地址及不带域后缀的主机名直连，其他请求走混合端口。订阅也保留本机直连规则，只有命中代理规则才交给内核。GFWList 与兼容的 AutoProxy（明文或 Base64）订阅先应用 `@@` 直连例外。Loyalsoldier 使用 Clash 的 YAML 域名列表，支持 `payload` 中的精确域名和 `+.域名`（含根域名及各级子域名），不接受其他通配符、经典规则列表或完整 Clash 配置。这份名单不会复用 GFWList 的 `@@` 例外。

订阅默认每六小时检查一次，可关闭自动更新或手动刷新。下载校验规则格式，原文、解码后的输入和新生成的 PAC 脚本均不得超过 1 MiB。本机已启用 PAC 时，新脚本通过回环读取检查并完成原生切换后才替代旧脚本。下载、解析、脚本体积校验或切换失败时保留上次成功规则，显示最近成功时间和失败原因。Claude 保护开启时可查看状态和预览，来源保存及刷新锁定。系统仅部分生效或状态未知时，界面隐藏版本及规则计数，预览会提示先检查系统代理。

预览按当前系统正在使用的版本计算，PAC 未启用时使用本机缓存。只输入域名时按 HTTPS 根路径测试，输入 HTTP(S) URL 时按提供的完整地址匹配路径。某些浏览器调用 HTTPS PAC 时会省略路径，此时路径规则只看到浏览器交给脚本的地址。两种受支持的 GFWList 正则形状按真实 HTTP(S) 主机名判断，Google 形状保留仅匹配结尾在主机名处的条件。预览不发起网络探测。

切换模式、退出客户端或恢复异常退出时，客户端按[系统代理恢复规则](agent-failures/desktop.md#系统代理状态与安全恢复)回收自身设置，保留用户后来修改的配置。下次启动恢复上次选中的模式。macOS 使用现有网络助手授权，Android 通过系统 VPN 接管流量。

### 桌面仅端口代理与 VPN 总开关

桌面全新安装默认混合端口为 `7890`（已存在的旧配置保留原端口）。「系统代理」、「TUN」与「PAC」仅控制系统流量接管方式，与 VPN 内核运行状态解耦：关闭全部三项接管开关不会关闭 VPN 内核，Meow 继续在配置的混合端口上提供 HTTP 和 SOCKS5 代理服务，使用该端口的应用继续走当前规则；托盘与终端分别显示或执行仅本地端口接管。首页电源按钮与托盘「开启 VPN / 关闭 VPN」控制 VPN 内核启停：关闭 VPN 会释放系统代理与 TUN 接管但保留用户上次的接管偏好（首页置灰并保留灰态指示圆点），下次开启 VPN 时按保存的偏好自动恢复。终端可使用 `peko-cli proxy off` 解除系统接管，`peko-cli stop` 用于停止内核。

### 桌面应用接管事务

应用接管由桌面后台独占管理。控制协议 3 的状态增加已保存范围、实际范围、代次和平台可用性。旧客户端仍可读取原有的系统代理与 TUN 字段。接管适配器须通过原生授权、流量与 DNS 验收后才开放。

应用范围修改携带后台编辑代次。每次准备原生候选均使用新的运行代次，回执须与候选范围和运行代次一致。后台在同一配置事务提交接管偏好与传统代理模式，启动时先恢复中断的提交。暂时无法核验的身份会拒绝候选。已确认卸载的条目可以保留在保存范围内，实际接管范围只采用已核验条目。切换或保存失败时尝试以新运行代次恢复原入口，恢复失败则报告接管停止。

切换到「仅端口」、系统代理或 TUN 会停用应用接管并保留范围供下次选择。停止内核会释放本实例接管，保留启动偏好。Claude 保护暂停应用接管，启用保护的 TUN。保护切换一旦撤下接管，窗口就须刷新编辑代次，即使后续恢复失败。关闭保护后重新核验原范围，恢复失败时保留保存范围和停止状态。

显式应用范围时可请求系统授权。启动、重启和保护结束后的自动恢复使用现有授权。可选的接管偏好损坏或无法读取时，后台保留原文件，本次运行报告应用接管不可用，普通内核和代理恢复沿用原流程。

#### 受信流量入口

原生适配器先在私有传输上核验对端进程，再交付运行代次、协议、原始本地和目的地址，以及经系统核验的完整应用映像路径。每个内核实例只接纳一个运行代次。停用、授权传输失效、停止或更换内核时撤销入口，候选重试使用新代次。限制范围的接管要求有身份；全部应用接管可将身份未知的流量交给普通规则。

取得该内核入口的候选可以编译 `IN-TYPE,MANAGED-APPLICATION` 应用规则。Meow 在处理 Fake-IP 前接收原始四元组，核验后的映像路径只供受管表使用。混合 HTTP/SOCKS 端口沿用订阅规则，订阅进程查询模式沿用原配置。D1 的 TUN 路径使用 `IN-TYPE,TUN`，与受管入口共享桌面应用规则的三种匹配策略：默认精确路径、目录内同名（适配版本子目录）与仅按进程名（按精确路径 → 更深目录 → 进程名优先级编译）。桌面共享通道契约集中在 `clash_client_core::capture_wire`（`CWP1` / `ACT1` / `MAF1`；Windows 命名管道使用 `MEOW_CLASH_CAPTURE_INSTANCE`，Unix `AF_UNIX` 套接字使用 `MEOW_CLASH_CAPTURE_SOCKET` 与 `MEOW_CLASH_CAPTURE_PEER_PID`）；Linux 已补充 `SO_PEERCRED`、macOS 已补充 `LOCAL_PEERPID` 的传输前置校验封装，各平台能力门禁仍保持关闭直至原生隔离验收通过。此处的源码接口经回环夹具验证，原生捕获适配器与发行内核须经各平台验收。

## 应用升级后的 Geo 数据

桌面后台和 Android 内核下次冷启动时，比较随安装包提供的 Geo 数据和本机数据。设置里的“数据版本”显示上游标签和发布时间。比较以清单中的上游发布时间为准，只有随包数据的发布时间严格较晚且四个数据库的大小和 SHA256 均通过校验时，才连同清单作为一组切换。时间相同、缺失或无法解析时保留通过校验的本机数据。

启动先恢复中断事务。随包数据损坏或切换失败时保留可验证的本机数据；本机数据缺失或损坏时，用通过校验的随包数据修复。Claude 保护开启或 Android 保护恢复尚未完成时，冷启动保留有效的本机数据，只修复不可用的数据。“本机上次更新”仍记录成功完成的手动 Geo 更新。

Linux 手动更新 Geo 时，后台等待托管内核退出后再替换或恢复数据文件。已回收的异常退出写入诊断日志，更新继续重启内核或回滚数据，并按恢复结果处理系统代理。等待超时会保留子进程和当前文件，已开始的事务仍保留恢复记录。手动停止内核仍报告异常退出。

### 多源 Geo 数据与 Fake-IP 过滤预设

设置中的 `geo_source` 默认保持随包提供的 `metacubex`，可在设置页或 `peko-cli geo update --source` 显式切换为 `dustinwin-all` 或 `dustinwin-lite`（来自 `DustinWin/ruleset_geodata` 的 `mihomo-geodata` 发布）。无论选择哪个数据源，`ASN.mmdb` 仍固定使用 MetaCubeX 的 `GeoLite2-ASN.mmdb`。客户端在 `geodata.json` 中记录 `source` 与上游资产 `updated_at` 语义版本；冷启动比对随包升级包时只会在 `source` 同样为 `metacubex` 时执行覆盖更新，避免用户切换为 DustinWin 数据源后被冷启动还原。切换或更新 Geo 数据源时沿用暂存验证、持久化设置与原子回滚事务，仅通过专用操作入口切换，不可通过通用配置键值直接改写。

开启「DNS 覆盖」后，可在桌面「Fake-IP 排除项」、Android DNS/Fake-IP 编辑器或 `peko-cli fake-ip preset` 中选用 `DustinWin/ruleset_geodata` 提供的可选 Fake-IP 过滤预设（`none`、`dustinwin`、`dustinwin-lite`）。启用预设时客户端从官方 GitHub Release 下载经 SHA256 校验与 Meow 校验的 `.mrs` 快照保存至运行目录 `fakeip-presets/` 及配套 `.sha256` 校验文件，生成运行配置时通过 `rule-providers` 与 `dns.response-rules`（`!rule-set` 映射 `real-ip`）注入，并与客户端内置 `DEFAULT_FAKE_IP_EXCLUSIONS` 及用户自定义 `fake_ip_exclusions` 叠加生效。预设选项保存在设置及可移植备份的只读配置项中，通过专用预设入口切换并在保存前校验与按事务回滚。

开启「DNS 覆盖」后，设置与 TUI 通过 `dns_mode`（DNS 解析模式）将 `fake_ip`、`dns_anti_pollution`、`fake_ip_exclude_cn` 与 `fake_ip_exclude_private` 统一为三档（切换时保留自定义排除项、禁用内置项及过滤预设）：

- `smart-real-ip`（**新装与 `{}` 配置默认**）：`dns_override: true`、`fake_ip: false`、`dns_anti_pollution: true`。所有域名返回真实公网 IP，国内直连国内 DoH、海外经代理走加密 DoH，避免 `198.18.x.x` SSRF 拒连与 DNS 污染。
- `hybrid-fake-ip`：`fake_ip: true`、`fake_ip_exclude_cn: true`、`fake_ip_exclude_private: true`、`dns_anti_pollution: false`。`geosite:cn` 与 `geosite:private` 返回真实 IP，仅海外域名使用 Fake-IP。
- `global-fake-ip`：`fake_ip: true`、`fake_ip_exclude_cn: false`、`fake_ip_exclude_private: false`、`dns_anti_pollution: false`。除内置、预设与自定义排除项外全部使用 Fake-IP，海外首包更快但可能触发部分客户端公网 IP 校验。

升级旧版 `settings.json` 时，若缺少 `dns_mode` 与 `dns_anti_pollution` 且显式设置 `"fake_ip": true`，客户端会强制 `dns_anti_pollution = false`，避免原有 Fake-IP 用户的订阅 DNS 被意外覆盖；若同时缺少 `dns_mode` 与 `fake_ip`（如 `{}`），则默认使用 `smart-real-ip`。CLI 仍保留底层开关的 `config set` 入口，归一化时会根据 `fake_ip`、`fake_ip_exclude_cn` 与 `fake_ip_exclude_private` 推导有效 `dns_mode`。

`fake_ip_exclude_cn`（`geosite:cn`）与 `fake_ip_exclude_private`（`geosite:private`）在 `blacklist`、`whitelist` 与 `rule` 模式下均会在 Fake-IP 兜底前编译为 `forward`（真实 IP）响应规则，解决国内站点与镜像 CDN（如 ModelScope）因 Fake-IP `198.18.0.0/15` 触发客户端公网 IP 校验失败的问题。「防污染分流 DNS」（`dns_anti_pollution`）在非内置订阅且存在可用代理出站时，将默认 `nameserver` 设为经主代理组（优先取 `MATCH` 目标，其次首个有效 `select` 组、其他有效策略组或首个非直连节点）转发的海外 DoH（`https://1.1.1.1/dns-query`、`https://8.8.8.8/dns-query`），将 `geosite:cn` 指向直连国内 DoH（`doh.pub` / `dns.alidns.com`），保留或补齐 `geosite:private: system` 与直连 `proxy-server-nameserver` / `direct-nameserver`，清除 `fallback` / `fallback-filter` 并设置 `respect-rules: false`；搭配 `fake_ip: false`（即 `smart-real-ip`）可同时覆盖国内外 CDN（如 Hugging Face、Cloudflare R2）且避免 DNS 污染。全局 YAML 覆写在内置防污染分流之后合并，Claude 保护开启时仍由保护策略接管；`dns_mode` 作为可选字段与上述开关一并随可移植备份导出和恢复（旧版归档缺失 `dns_mode` 时按恢复后的开关推导有效模式，缺失的快捷开关默认关闭）。

## 测速与下载为何不能直接比较

单节点测速通常访问 `https://www.gstatic.com/generate_204`，自动策略组可能采用订阅自定义目标；测速请求的控制客户端超时 10 秒、传给内核的探测超时 5 秒，各类测速共用 10 个并发名额。内核经节点向测速目标探测，测速结果包含本机、节点出口到测速目标往返耗时。客户端默认每项探测向内核发 1 次请求，遇到偶发内核超时（HTTP 504）时静默重试 1 次（批量测速延后到本轮末尾，不占用正常节点的主队列），全部节点失联的双目标复测不再额外重试超时。这个值不是本机到节点的网络延迟：服务器探针测的是监控点到节点的 ping 或 TCP 时延，不含节点到测速目标一段；中转节点的出口在落地机，落地机到测速目标更近时可能比单测入口节点更低。`unified-delay` 的复用连接测量与新连接、安装包下载速率也是不同指标。控制请求不读取系统代理，测试由内核指定的节点执行，不能拿下载器的 DIRECT 回退解释一次节点延迟。

手动测速一个含有普通节点和子策略组的组时，普通节点与子组的探测可以并行，普通节点的超时及重试不会挡住无依赖的子组回显。依赖自动组当前选中节点的探测，须等待自动组选优。自动组、普通节点及其重试共用同一个并发上限。

同一节点名称不足以证明实际出站一致。软件更新进度只有匹配到自身 TCP 地址、源端口和目标对应的控制器记录后才显示出站；匹配失败保持未知，不使用当前选中节点代替。下载以 20 秒窗口检查速度，排除写盘、哈希及进度回调等响应块处理时间：低于 32 KiB/s，或曾在 5 秒样本中达到至少 256 KiB/s、此后降至 128 KiB/s 以下且不足峰值四分之一时，先在同一路线重连一次，再尝试后续路线。最后一路重连后允许慢网继续；一次慢速尝试与后续成功可能用了不同路线。

安装包、Geo 与订阅下载遇到持续低速、超时、连接重置或响应体中断时，每条路线最多重建一次连接，再沿上述顺序回退；Geo 重连使用新连接池，新连接交给自动策略组重新选择实际节点，不把下载绑定到最初选择的节点。安装包与 Geo 等待响应头最多 30 秒；订阅与规则集单条路线连接上限 15 秒、读取上限 30 秒、总超时 45 秒，订阅超过 1.5 秒未收到响应头即错峰尝试后续路线。重试从头下载，丢弃本次部分文件；完整请求拒绝 HTTP 206 部分响应，安装包和 Geo 重新校验长度与 SHA256。摘要错误、磁盘权限或无效元数据不在同一路线重试。所有路线均失败时结束并保留错误，取消仍可立即终止；这些边界不能证明公网自动节点切换必然恢复。

APT 等外部程序经 Meow 代理转发。连接页可以关闭选中的单条连接。支持重试的外部程序会决定是否重新建立连接。普通 TCP 连接可能正在上传或处于空闲状态，观察时需要结合实际吞吐和应用日志。

TLS 握手提前关闭的 `UnexpectedEof` 也属于上述有界重连。[当前 hyper-rustls 连接器](https://github.com/rustls/hyper-rustls/blob/v/0.27.10/src/connector.rs)会再包一层 `io::ErrorKind::Other`，因此分类同时检查具体 I/O 错误内部的包装，不能只遍历通用错误来源或按错误文字匹配。证书校验、权限及数据完整性错误不会因此变为同路线重试；这修复恢复路径遗漏，不解释首次 TLS 断开的原因。

比较需固定版本、内核、目标文件与节点，记录代理模式、下载路线/实际出站、DNS 地址族、重定向目标、首字节、总耗时和落盘耗时，再分别比较 mixed HTTP、SOCKS 与系统网络；不关闭证书校验。GitHub CDN、运营商、IPv6、MTU、安全软件及已建立连接仍是候选，未经同时间证据不归因为某个操作系统。

现有[桌面 CI 回环测速](workflows/ci.md#桌面代理回环测速)可区分 HTTP、CONNECT/TLS、SOCKS 和落盘代价，并对复用客户端的连续下载重复十轮；结果限于 runner 本机，不经过用户节点或公网 CDN，不能代替 Windows/macOS 实机复现。共享源码回归另注入 TLS 握手 EOF、等待响应头超时、持续零碎低速数据及 Geo 响应体截断，核对错误原因保留、低速期限不被零碎数据重置、有界重连、旧文件与暂存清理；可控故障验证不等于已经复现用户的首次触发条件。

## 路由排除与直连

[全局覆写](subscriptions.md#全局-yaml-覆写)的 `tun.route-exclude-address` 按目标 IP 排除 TUN 自动路由。Windows、macOS 和 Linux 交给 Meow，Android 由 VpnService 根据纯 Rust `peko-client-core::config::tun::vpn_route_plan` 计算的剩余网段安装路由。客户端默认不会在非 Windows 平台排除 Tailscale 地址或 UDP 端口。

Windows 端在具备 `tun-global-route-exclude` 能力的 `Ive4/meow-rs` 内核下支持全局 `tun.route-exclude-address`。Peko 现已迁移离去 `flclash-profile-codec` / `flclash-core` 并固定至已推送提交 `f3abb7a3a3fb030fca86111325c476ea063825b2`（`v0.32.0-f0`，树对象 `dea0edc5a4d6837425c06694b0e770cc30f263dc`），已包含 `tun-global-route-exclude`、Windows 默认网卡筛选与智能 `IP_UNICAST_IF` 绑定以及 metric 1 双栈 TUN DNS；运行期会自动检测活动的 Tailscale 网卡并应用共存配置：

- 仅当内核声明 `tun-global-route-exclude` 时自动合并 `100.64.0.0/10`、`fd7a:115c:a1e0::/48` 与 Tailscale 子网路由网段至 `tun.route-exclude-address`（自动跳过 `0.0.0.0/0`、`::/0`、非法 CIDR、回环/链路本地/组播/广播及与当前 Fake-IP 地址池或 TUN 网段重叠的前缀）；缺少该能力的旧内核不会在 Windows 全局 TUN 中自动注入 `route-exclude-address`。
- 自动合并 MagicDNS 与 Tailscale NRPT 分域解析至 `dns.nameserver-policy`，通过隐藏的 `direct` 适配器（`PEKO-Tailscale-DNS-N`）绑定到实际 Tailscale 接口别名（支持含空格的 Windows 别名，不削弱 macOS `valid_dns_interface`），同时保留用户显式 `nameserver-policy` 条目，并在 Claude 保护期间跳过 `protected_dns_split` 域名。未处于保护冲突的非保护分域域名会加入 Fake-IP 例外以取得真实地址。
- 全局 YAML 覆写提供 `tun.auto-route: fake-ip` 与 `tun.outbound-interface` 作为排障回退入口，以及可选的 `tun.endpoint-independent-nat` 布尔开关。
- 当内核声明 `tun-endpoint-independent-nat` 能力且配置未显式指定布尔值 `tun.endpoint-independent-nat` 时，Windows Tailscale 共存会自动设为 `true`（仅作用于普通 `DIRECT` UDP 的 Endpoint-Independent Mapping / Full-Cone NAT）；当前固定提交 `f3abb7a3` 尚未包含该能力（待 Round 2 `meow-rs` 变更推送并更新锁定），缺少该能力时不会自动注入该字段。
- 以上逻辑已在 macOS ARM64 完成单元测试验证；真实 Windows + Tailscale / Wintun 的端到端运行验收（含双栈 metric 1 DNS 恢复、Exit Node、全局 NRPT 告警及新旧内核能力握手）仍待在 Windows 实机执行。

规则页的 `GEOIP,Private,DIRECT,no-resolve` 只对已进入内核并命中地址库的流量选择直连。排查 Tailscale 时先看连接的实际目标和最终代理链。访问虚拟地址时，目标可能落在 [Private 地址表](https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/private.list)包含的 `100.64.0.0/10` 内。建立隧道的外层 UDP 可能发往公网对端或 STUN 服务器，排除虚拟网段不会匹配这些目标。

## 跨用户路由检查

同一网络命名空间中，TUN 覆盖取决于路由、UID、mark 与接口条件。核对其他用户的 TUN 时，以当前用户与当前目的地址的路由结果为准。[Meow TUN 设置](https://github.com/Ive4/meow-rs/blob/898daaf6126e31b19cfba7e63245291870e5c2b3/docs/tun.md)

[主机观察器](../crates/client-runtime/src/platform/host_network.rs)同时保留普通 IPv4/IPv6 查询和当前有效 UID 的 TCP/443 查询，后者用于普通覆盖检查。导出诊断另补 root 或 `SUDO_UID` 的对照及策略规则，不以另一用户身份发送请求。查询只读取路由，不修改 DNS、Tailscale、防火墙或任何用户的 TUN。

只用同 UID、TCP、443 的有效样本判断该样本；无法查询、元数据不匹配或权限不足保持未知，不借用 root 或普通样本冒充当前用户结论。旧报告没有 UID 样本时仍可读取普通路由。普通查询进 TUN、当前 UID 的 TCP 查询走物理网卡时记录 `tun_current_uid_route_bypass`，提示核对策略；不自动清除 UID 限制或重启外部实例。

启用 `auto-redirect` 时 TCP 可能经包过滤器标记/重定向，`ip route get` 看不到完整转发链；启动门禁保留原普通路由检查，不仅凭 UID TCP 样本回滚。`tun_configuration.auto_redirect` 用于辨别这类报告。任何路由样本都不等于真实 HTTPS 成功，不覆盖所有目标、源端口、带 mark/绑定网卡的 socket、旧连接或历史状态。长期 TLS 故障仍须结合同时段应用错误、DNS、控制响应与内核日志核对，见[网络恢复](agent-failures/network-recovery.md#长时间运行后的服务不可达)。
