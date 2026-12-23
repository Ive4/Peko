# 订阅与自动更新

## 客户端兼容与格式

桌面 GUI、`peko-cli` 与 Android 共用订阅下载器。请求的 User-Agent 为 `clash.meta mihomo ClashMeta clash-verge ClashVerge ClashMetaForAndroid peko`，本客户端标识不携带版本号；同时接受 YAML 响应。标识只参与服务端格式识别，不转换节点协议。

每条可用路线使用同一 User-Agent 请求，单条路线连接最多等待 15 秒、读取最多等待 30 秒、总计最多等待 45 秒，且当前路线 1.5 秒未返回响应头时会错峰探测后续路线；响应不兼容、HTTP 错误或网络故障可尝试其他可用代理及[内核直连入口](agent-failures/downloads.md#tun-下的更新直连)，不重复发送相同的客户端标识。直连回退不要求切换节点、规则模式或订阅；最后的系统网络仍可能受其他 VPN/TUN 影响。仅含复制同一 SS 配置的“不支持本机场协议”提示节点时拒绝更新；提示旁仍有真实节点或非空 provider 时保留配置，避免误拒可用订阅。

订阅 URL 和显式格式参数保持原样。请求供应商提供 Meow 支持的 Clash Meta 风格 YAML。配置校验或重载失败会保留已有订阅和运行状态。

遇到节点链接、Base64、sing-box/Xray 等其他内核配置，或 `proxies` / `proxy-providers` 结构错误时，桌面与 Android 顶部通知会明确提示“订阅格式不兼容，请选择 Mihomo/Clash Meta YAML 订阅”；`peko-cli` 返回相同原因及失败退出码。不转换订阅，也不显示响应原文、节点凭据或订阅令牌。其他路线获取有效 YAML 时不报错，HTTP 拒绝和网络故障不冒充格式问题。定时更新的格式错误同样通知并记日志，桌面按事件去重，刷新不重复弹出；订阅已改变或关闭定时更新时，丢弃迟到的格式通知。

实现参考 Clash Verge Rev 的[默认 UA 与自定义入口](https://github.com/clash-verge-rev/clash-verge-rev/blob/4337bd85758d54d7b9044b2da3c9ac1176eae1f3/src-tauri/src/utils/network.rs#L244)。服务端实际匹配规则及用户订阅仍需现场验证，不能仅凭截图认定故意封禁。

应用管理控制器、代理入口和 TUN，保留原始订阅供查看或再次配置。运行配置会移除订阅中的入站监听器、内核订阅刷新、外部控制器变体、面板、DoH 服务和 `iptables`，并关闭 `ntp.write-to-system`。DNS 监听地址由宿主决定。特权内核的[入口校验](../crates/client-core/src/config/ingress.rs)限定本机控制器、本机 DNS 及受限下载入口。

Meow f3 的运行配置默认沿用旧订阅的规则校验方式。未设置 `strict` 时，内核会跳过无法匹配的旧规则并记录原因。显式设置 `strict: true` 时，同类规则仍会触发配置错误。应用保留订阅原文。

迁移旧 Fake-IP 规则时，运行配置用 Meow 的有序 DNS 响应规则保留匹配顺序和真实 IP 例外。超出转换范围的规则条件会在配置生成时报告错误。已保存的策略组选择可随首次启动导入。

DNS 覆盖开启时，订阅的 `dns.enable: true` 会保留其主解析器、节点与直连解析器和各自策略；订阅缺少 DNS 块或未启用 DNS 时，客户端补入默认主上游，不注入独立的直连解析器，未单独配置时由内核使用主解析器。客户端现通过 `dns_mode` 将 `fake_ip`、`dns_anti_pollution`、`fake_ip_exclude_cn` 与 `fake_ip_exclude_private` 统一为两档解析模式（`smart-real-ip` 默认与 `fake-ip`，兼容旧值 `hybrid-fake-ip` / `global-fake-ip`）：新装与空配置 `{}` 默认 `smart-real-ip`（`dns_override: true`、`fake_ip: false`、`dns_anti_pollution: true`），因此在非内置订阅且存在可用代理出站时会默认应用防污染分流 DNS 并使用 `redir-host` 返回真实公网 IP；切换为 `fake-ip`（兼容旧值 `hybrid-fake-ip` / `global-fake-ip`）会关闭 `dns_anti_pollution` 并保留已保存的国内/私有排除项开关与订阅 DNS；关闭 `dns_override` 或显式关闭 `dns_anti_pollution` 同理。升级旧版 `settings.json` 时，若缺少 `dns_mode` 与 `dns_anti_pollution` 且显式为 `"fake_ip": true`，会强制 `dns_anti_pollution = false` 以避免意外覆盖现有 Fake-IP 用户的订阅 DNS。Fake-IP、排除项、防污染分流与 IPv6 仍按客户端设置生成，细则见[DNS 解析模式](network-paths.md#多源-geo-数据与-fake-ip-过滤预设)。补齐条件参考 [FlClash v0.9.5 的配置合成](https://github.com/concord-net/FlClash/blob/v0.9.5/lib/common/task.dart#L344-L358)。

Meow 的 TUN 使用 `any:53` 等通配项同时接管 TCP 和 UDP 53，空列表关闭接管。仅指定单个目标 IP 或仅指定 TCP 的旧条目保留在订阅中，内核会记录兼容性提示。macOS 普通 TUN 拦截经虚拟网卡的 DNS，Claude 保护另有可恢复的系统 DNS 租约。

旧配置中附在加密 DNS 后的已知节点或策略组会转成 Meow 的 `?proxy=` 参数。桌面从物理默认路由读取系统解析器，Android 从 VPN 底层网络读取；缺少可用地址时，显式的 `system` 上游会返回拒绝。源订阅保持原文。

## 订阅操作

新增远程订阅可以留空名称。客户端优先采用手填名称。留空时依次读取 YAML 顶层 `profile-title`、正文前 10 行的 `# profile-title:` 注释和顶层 `name`。正文没有可用名称时读取响应头 `Profile-Title`，其次是 `Content-Disposition`（优先 `filename*`，其次 `filename`）。`profile-title` 支持 Base64 编码，文件名末尾的 `.yaml` 或 `.yml` 会去掉。仍无可用名称时显示“未命名订阅”。Android 自动取得的名称若与已有订阅重名，会附加数字。手动和定时更新沿用已保存的名称。名称格式见 [Hiddify](https://github.com/hiddify/hiddify-app/wiki/URL-Scheme/a64f1ea602af0234a246ba05019bdff97742ff2c) 和 [Clash Verge Rev](https://clashvergerev.com/en/guide/url_schemes#content-disposition)。

桌面和 Android 订阅页支持按名称或来源搜索，宫格和列表默认显示全部订阅，也可切换为分页显示。已保存的分页偏好会在重开后恢复。

桌面宫格、列表保留“使用／使用中”“更新”“编辑”和“详情”入口，详情内保留“删除”。移动端宫格、列表常显“使用／使用中”和“详情”，展开详情后统一显示“更新”“编辑”“删除”，减少卡片占用。远程来源统一标为“订阅”，文件路径或空来源标为“本地”，不按来源是否为空区分。本地导入的订阅可以编辑、删除，“更新”置灰；改名读取已保存的 YAML，不要求原始导入文件仍存在。内置默认直连的“更新”“编辑”“删除”均置灰，后端仍拒绝编辑和删除默认直连。各端同一区域内的不可用操作不隐藏，避免不同类型订阅的按钮位置跳动。

当前订阅用强调色显示“使用中”，不能重复点击；其他不可用按钮置灰。Claude 保护及切换期间继续禁止修改，详情仍可查看。本地导入配置改名保留已有 YAML；编辑来源不等于已经成功更新配置，仍按各端既有校验和保存流程处理。

内置默认配置使用持久化的 `builtin` 身份，不再依赖显示名称。首次读取旧索引时按原名称与本地 `default.yaml` 来源迁移；旧 Android 空来源记录还须与随包默认 YAML 内容一致。迁移保留 ID、活动配置与原文件，之后改名或资源路径变化不改变身份；普通配置即使使用相同名称也不会被重新识别为默认直连。

已有活动订阅时，索引丢失、为空、损坏或缺少活动项会报告错误并保留原设置和订阅文件，不会改用默认直连。修复索引后可重新附着已有内核。

## age 加密订阅

桌面和 Android 的「导入」与「编辑」支持填写服务商对应的 age 私钥。每条 HTTP(S) 订阅使用自己的私钥。编辑时留空会沿用已有私钥，填入新值会替换，打开「移除已保存的 age 私钥」即可清除。编辑保存后可以点「更新」立即检查。终端使用密钥文件即可导入和编辑。 [终端订阅命令](cli/profiles-and-rules.md#订阅)

下载器在内存中解密 age 正文，支持 ASCII armor 和二进制封装，以及标准 X25519 和 Mihomo 的 ML-KEM-768/X25519 混合密钥。首次导入、手动更新和定时更新均按正常订阅流程校验解密后的 Clash YAML。下载正文上限为 10 MiB。缺少密钥或解密失败会给出提示，已有缓存和运行状态会保留。普通 YAML 可照常更新。服务商要求登记公钥时，按服务商流程提供公钥。 [Mihomo 的 age 格式说明](https://wiki.metacubex.one/en/config/proxy-providers/#age-secret-key)

私钥保存在本机数据目录的订阅索引 `profiles.json` 中，新增和编辑表单遮盖输入。订阅请求、源码、YAML 导出和诊断输出均不携带该私钥。解密后的订阅按现有方式保存为本地 YAML 缓存。

## 订阅扩展

展开桌面或 Android 订阅的「详情」，选择「订阅扩展」。「标准」模式支持按名称正则筛选节点、精确改名及编辑策略组类型和成员。在桌面可直接使用表单或编辑 YAML，Android 使用「扩展 YAML」中的 `standard` 设置。「脚本」模式由已批准的 JavaScript 修改节点、策略组或规则。「组合」模式先执行脚本，再应用标准变换。各模式都沿用单订阅规则、全局覆写和宿主配置的合成顺序。原始订阅可继续从「订阅源码」查看和导出。

多个已有订阅快照和 HTTPS 来源可通过 `custom.providers` 组合。桌面的「节点来源」可添加来源并将其加入选择组，Android 可从编辑器复制本地订阅编号填入配置。加密来源可以先导入为 age 订阅，再引用该订阅的本地快照。每个来源保存独立 UUID。在 YAML 或 JSON 的 `custom` 中用 `groups` 和 `dialers` 调整策略组或前置代理。`groups[].providers` 引用整个来源，`groups[].proxies` 可指定具体节点。第一组负责兜底。`standard.rename` 以旧节点名称为键、新名称为值，`standard.groups` 可定义或替换已有策略组。

「脚本」支持从 HTTPS 下载或粘贴草稿。入口 `main(config)` 接收配置对象并返回修改后的对象。返回 `null` 或 `undefined` 时沿用输入配置。脚本在独立 QuickJS 环境执行，可修改 `proxies`、`proxy-groups` 和 `rules`。源码上限 1 MiB，执行时间上限 100 ms。先查阅草稿源码和 SHA-256，再明确批准该摘要。下载新内容后须批准新摘要。批准后点击「预览」可试运行脚本并查看脱敏差异，点击「应用」才提交该版本。

预览会校验名称引用和运行配置。期间修改选项、来源、审批内容或保护状态时，需重新预览。下载、试运行、校验或应用失败时，保留最近一次成功使用的运行配置。终端可使用[订阅扩展命令](cli/profiles-and-rules.md#订阅扩展)。

## 本地备份

桌面「设置 → 本地备份」可以将订阅、单订阅规则、全局覆写和可移植设置导出到 ZIP 文件。导出时选择新文件，已有文件受保护。原始订阅或订阅地址中可能含有节点密码、令牌等凭据，请将文件保存在私有位置。

Android 的「设置 → 备份与恢复」通过系统文件选择器导出和打开本地 ZIP。age 订阅私钥只保存在本机。恢复同一 ID、同一更新地址的订阅会沿用本机已经保存的私钥。换设备或换地址后，请在刷新前填入相应私钥。

导入时选择「仅订阅」或「订阅与可移植设置」，再打开备份。预览展示新增、更新和同名冲突。已有相同 ID 的订阅更新到备份中的内容，不同 ID 的同名订阅会加上数字后另存。确认后才应用，预览过期时需重新打开备份。

可移植设置包括语言、外观、DNS 覆盖与解析模式（`dns_mode`，可选字段；旧版归档缺失时按恢复的 Fake-IP 开关推导有效模式，旧值 `hybrid-fake-ip` / `global-fake-ip` 自动映射为 `fake-ip`）、桌面应用代理模式（`desktop_application_proxy_mode`，可选字段）、Fake-IP 排除项与防污染分流、IPv6、UDP 和订阅刷新间隔。已有全局覆写开关由接收端设置决定。当前活动订阅、代理状态、系统权限、控制器凭据及本机路径由接收设备管理。本地提供者文件和订阅扩展独立保管。归档上限为 64 MiB，解压后合计不超过 128 MiB，最多 2,048 个条目。终端可使用[备份命令](cli/maintenance.md#本地备份)。

## 远端备份

在桌面「设置 → 备份」的远端备份区选择 WebDAV、GitHub Gist 或 Gitee。「上传备份」生成并上传当前数据的备份。密码、令牌和备份口令在每次提交时输入，表单会清除这些输入。

WebDAV 文件地址默认指向坚果云 `https://dav.jianguoyun.com/dav/peko/backup.zip`，支持自定义 HTTPS 文件地址并持久保存（不含用户名和密码，也可一键恢复坚果云默认）。上传会尝试创建新文件，已存在时请选择新地址。服务器上保存的 ZIP 可能包含节点凭据，选择仅自己可以访问的位置。

GitHub Gist 和 Gitee 使用服务令牌创建和读取备份片段，上传前用独立的备份口令执行 age 加密。保存备份编号和口令，恢复时仍需同一口令。片段内容在加密和编码后最多 10 MB，因此可上传的 ZIP 会更小。较大的备份可以使用 WebDAV，适用本地 ZIP 的容量限制。

恢复时选择相同服务，输入 WebDAV 文件地址或片段编号，再选择恢复范围并点「下载并预览」。如果本次会话最后一次上传创建了片段，可直接使用或复制回执中的编号。下载、解密和校验通过后才显示预览，点击「确认恢复」应用。配置在下载期间变更或预览过期时，重新下载并预览。开启 Claude 保护或停止内核会取消进行中的传输。

## 全局 YAML 覆写

桌面和 Android 的订阅页提供「全局覆写」，编辑数据目录内的 `merge.yaml`。覆写默认停用，停用后保留文件。应用时校验 YAML 和活动订阅引用，再沿用配置事务一并保存开关、覆写及所需的运行配置。运行中重载失败会恢复旧文件和运行配置，编辑器继续保留草稿。后续订阅切换和更新按相同生成链校验。内置默认直连始终使用自身规则，Claude 保护及切换期间覆写只读。

覆写通过 `deny_unknown_fields` 白名单支持以下字段：

- `hosts`：自定义静态域名解析（键为合法域名/通配/`geosite:`/`rule-set:`，值为单个合法 IP 或非空 IP 列表），与订阅原有 `hosts` 按键合并（覆写优先）并开启 `use-hosts: true`。
- `dns`（安全子项）：支持 `nameserver-policy`（合并并覆盖同名键）、`fake-ip-filter`（追加去重，兼容 `blacklist` / `whitelist` / `rule` 模式并与设置页排除项共存），以及非空覆盖的 `nameserver`、`default-nameserver`、`direct-nameserver`；拒绝 `dns.listen`、`dns.enable`、`dns.ipv6`、`dns.enhanced-mode` 等客户端托管字段。
- `proxy-providers`、`prepend-proxies`、`append-proxies`、`prepend-proxy-groups`、`append-proxy-groups`：支持补充自建节点、代理集合与策略组。校验类型合法、无 YAML 合并键 `<<`、不与订阅或保留策略同名，且策略组引用的节点/组/代理集合存在；代理集合显式 `path` 须位于运行目录子目录。运行 YAML 源码遮盖与故障诊断导出会自动脱敏 `merge.yaml` 中的节点凭据、URL 及请求头。
- `sniffer`（安全子项）：支持 `skip-domain`、`force-domain`（合并去重，不破坏 Claude 保护嗅探）。
- `tun`（排障子项）：支持 `route-exclude-address`（按网络前缀去重追加）、`mtu`（`1280..=65535`，符合 Meow-rs 用户态栈下限）、`stack`（仅 `lwip` / `system` / `gvisor` / `mixed`）、`auto-route`（仅 `global` / `fake-ip`）、`outbound-interface`（非空且不超过 128 个字符，不含控制字符、`\0`、`#` 或 `&`）和 `endpoint-independent-nat`（布尔值）。
- `rule-providers`、`prepend-rules`、`append-rules`：先应用单订阅规则，再将前置规则放在最前，将追加规则放在第一条无条件 `MATCH` 之前（无 `MATCH` 时放在末尾）。新增规则集名称须与订阅中的名称不同，显式路径须位于运行目录内的子目录，规则可引用同份覆写新增的自建节点与策略组。最终 `rules` 中若包含 `PROCESS-NAME`、`PROCESS-NAME-REGEX`、`PROCESS-NAME-WILDCARD`、`PROCESS-PATH`、`PROCESS-PATH-REGEX` 或 `PROCESS-PATH-WILDCARD`（不区分大小写，含嵌套在 `AND`/`OR`/`NOT` 逻辑规则内的条件），运行配置会自动开启 `find-process-mode: strict`；否则沿用应用流量统计设置或保持 `off`。

安全底线：全局覆写拒绝开放 `listeners`、`tunnels`、`external-controller*`、`secret`、`mixed-port`、`allow-lan`、`iptables`、`ntp.write-to-system`、任意绝对路径 `file` provider 及脚本钩子。内置默认直连始终跳过覆写；Claude 保护及切换期间覆写只读，且运行生成阶段保护会覆盖 `hosts`（关闭 `use-hosts`）、`dns`、`sniffer` 与 `tun.route-exclude-address`。

规则页保留单订阅草稿和排序。全局覆写启用后，规则页可从页头进入覆写编辑器，合并结果可在订阅的运行 YAML 中查看。桌面与 Android 内置编辑器工具栏提供「模板」入口，可一键插入排除网段、规则集、Hosts、DNS 分流、自建节点与 TUN / 嗅探示例片段。

需要让指定目标网段绕过 TUN 时，在「全局覆写」里填写实际使用的 IPv4 或 IPv6 CIDR，启用并应用。例如只排除一个 IPv4 地址和一个 IPv6 网段，可用以下格式，示例使用文档保留地址。

```yaml
tun:
  route-exclude-address:
    - 192.0.2.10/32
    - 2001:db8:1::/64
```

默认不增加任何排除项。Windows、macOS、Linux 保留订阅原有排除项，按网络前缀去重后追加覆写（Peko 已固定至 `Ive4/meow-rs` `f3abb7a3a3fb030fca86111325c476ea063825b2`，包含 `tun-global-route-exclude`、Windows 接口筛选/智能绑定与 metric 1 双栈 TUN DNS；`tun-endpoint-independent-nat` 仍受能力门禁控制，待包含 Round 2 改动的 `meow-rs` 提交推送后再固定；未指定 `tun.stack` 时沿用默认 `lwip` 栈，未指定 `tun.auto-route` 时沿用 `true`）。停用覆写或清空列表会恢复订阅原值。Android 只采用本机覆写的排除项，改变接管范围前先断开 VPN，保存后重连。内置默认直连和 Claude 保护不应用这些排除项。排除后由系统选择出口，详见[路由排除与直连](network-paths.md#路由排除与直连)。

也可以只在全局覆写中定义规则集，再到规则页新建 `RULE-SET,规则集名称,策略`，放在兜底规则之前。点击「应用修改」后，该自定义规则按订阅保存，订阅更新后重新合并。HTTP 规则集的下载也会受分流影响。若兜底规则会拦截下载地址，可给该规则集指定 `proxy: DIRECT` 或可用策略。此选项控制下载路径，匹配流量仍按引用规则的策略分流。

桌面工具栏的外部打开图标用系统为 `.yaml` 关联的默认应用打开当前草稿，Linux 也可回退到纯文本默认应用。客户端约每 1.5 秒同步一次系统临时目录内 `peko-override-*/merge.yaml` 的已保存修改，可以重新打开同一副本。外部编辑期间，内置编辑区可查看、复制和查找。保存并关闭外部应用后，选「切回内置编辑」继续写，或选「应用并关闭」直接应用。切回会读入最后保存的内容并结束同步，应用成功或确认弃稿会清理副本。校验、读取或保存失败会保留草稿；应用期间有新保存时，外部编辑会话会保持打开。Android 使用内置编辑器，终端入口见[全局覆写操作](cli/tui.md#设置与管理表单)。

桌面内置编辑区拖动选择时可用滚轮滚动，选区随指针延伸；指针拖出文本区后按越界距离限速滚动，不会一次跳过整段内容。

主动离开时，如有未应用的修改或正在外部编辑，客户端会打开弃稿确认弹窗。选择继续编辑会保留草稿，确认放弃会退出并清理编辑会话。校验及应用成功沿用普通状态栏提示。

```yaml
rule-providers:
  examples:
    type: inline
    behavior: domain
    payload: ['+.example.invalid']
prepend-rules:
  - RULE-SET,examples,DIRECT
append-rules:
  - DOMAIN,other.example.invalid,REJECT
```

## 规则集库

桌面和 Android「规则」页的「规则集库」支持从 HTTPS 地址、内置 [DustinWin/ruleset_geodata](https://github.com/DustinWin/ruleset_geodata)（`ruleset-mihomo`）预设或本地文件导入、刷新、预览和移除快照。先在规则页选择订阅，再选择规则集和目标策略进行绑定。引用列表包含未激活订阅。要移除仍被引用的规则集，先逐一解除绑定。终端可使用[规则集命令](cli/profiles-and-rules.md#规则集库)。

内置预设包含 31 个可直接参与规则集分流的 DustinWin `.mrs` / `.list`（`text`）规则集（不含仅用于 Fake-IP 排除的 `fakeip-filter*` 及通用进程列表 `applications.list`），并提供 5 套一键分流方案：`dustinwin-full`、`dustinwin-full-noads`、`dustinwin-lite`、`dustinwin-blacklist` 与 `dustinwin-light`。导入预设或应用方案时通过 GitHub Release API 核对资产 SHA256 摘要，本地快照摘要一致时直接复用，不重复下载。点击「全部刷新」会按同样机制刷新所有远端规则集及当前启用的 Fake-IP 过滤预设。规则页的第 1 项「拦截广告」快捷规则会随当前 [Geo 数据源](network-paths.md#多源-geo-数据与-fake-ip-过滤预设) 切换为 `GEOSITE,category-ads-all,REJECT`（`metacubex`）或 `GEOSITE,ads,REJECT`（`dustinwin-all` / `dustinwin-lite`）。

支持 YAML、文本和 MRS，每份快照最多 8 MiB。导入时显式选择 `domain`、`ipcidr` 或 `classical` 行为，MRS 仅支持前两种。文本预览显示前 2048 个字符，MRS 显示字节数，正在运行的内核可提供匹配的规则数时一并显示。

导入的快照由客户端管理，移动或删除本地原文件后仍可应用。Android 通过系统文档选择器授权读取文件，将原始字节保存为应用私有快照。刷新本地快照需重新指定文件，HTTPS 快照使用已保存的地址。下载、校验或应用失败时，界面显示错误和最近一次成功时间。Android 的活动订阅重新加载失败时恢复上次成功的运行配置。对未激活订阅的绑定会在保存时校验，并在切换到该订阅时生效。受保护的配置不可修改。桌面使用私有内核快照时，界面将需要重启才生效的变更显示为「待重启生效」。

一份快照可被多个订阅引用。生成运行 YAML 时，每个绑定生成独立的 `peko-set-<UUID>` provider 和相应的 `RULE-SET` 规则。绑定按保存顺序插入第一条无条件 `MATCH` 之前，没有兜底规则时追加在末尾。原始订阅 YAML 保持不变。

## 查看订阅源码

在订阅详情选择「订阅源码」可查看原始 YAML 和运行 YAML。原始视图保留已保存订阅的注释和顺序。运行视图标明内容来自活动内核已应用的文件，还是按已保存设置生成的预览，并将与父级键对齐的列表向内缩进一个 Tab 的宽度（四个空格）。两种视图默认显示源码凭据；截图或分享前可点击眼睛图标，隐藏识别到的节点、订阅和 provider 凭据，再点可恢复。隐藏状态在本次应用会话内随两种视图共享，不改写文件。客户端生成的控制密钥始终遮盖。查看无须启动或重载内核，也不会下载规则集。

点击编辑区右上角的放大镜，或在桌面按 `Ctrl+F`（macOS 也可用 `⌘F`），即可展开浮动查找栏，编辑区大小保持不变。查找按字面区分大小写，显示当前位置与匹配总数，`Enter` / `Shift+Enter` 前往下一处 / 上一处，`Esc` 收起查找。覆写草稿输入时即查找。只读源码确认搜索词后才发起整份文档的后台查找，匹配可以跨段定位。

覆写编辑和源码查看都为可见范围内常见的 YAML 键和短注释着色，正在输入的行保留原生光标与输入法显示。源码视图按段浏览。选中文本后可点击复制图标，也可用 `Ctrl+C`（macOS 为 `⌘C`）。覆写编辑上限 128 KiB，按一次 `Tab` 插入四个空格，支持 `Ctrl+Z`（macOS 为 `⌘Z`）撤销。「校验」检查当前草稿，「应用」才会写入。关闭页面、切换页面、退到托盘或将 Android 应用转入后台会释放文本、编辑历史和查找状态。各项提示按[错误分级](error-feedback.md#业务系统与检测)呈现。

终端的[源码命令](cli/profiles-and-rules.md#订阅)和[覆写查询](cli/maintenance.md#配置诊断与检测)沿用同一预览和配置事务，查询默认遮盖凭据。[TUI](cli/tui.md#设置与管理表单)可在订阅页新增、编辑、更新和删除订阅，或查看源码；订阅页与规则页都可进入多行覆写编辑器。CLI 可用 `peko-cli config override edit` 打开同一个编辑器，也可校验或应用文件和标准输入。

## 桌面应用分流后台

在 Windows、macOS 或 Linux 的「设置 → 网络 → 应用分流」打开订阅的应用规则。选择可执行文件后，列表显示文件名和完整路径，按名称和路径均可搜索。同名的不同路径可以分别设置。独立建立连接的辅助程序需要单独添加。每条规则可跟随订阅、直连、拦截或选择有效的静态节点／策略组／负载均衡组／跨订阅出口。当应用或未指定应用的默认出口指向节点、策略组或负载均衡组时，「分流方式」默认采用「遵循规则（推荐）」：保留当前订阅及覆写中的内建 `DIRECT` / `REJECT` 规则，通过合成隐藏 `sub-rules` 与 `type: rematch` 入口把非内建代理目标改写为所选出口；也可切换为「强制出口」以绕过订阅规则并将全部流量直接送往所选出口。每条应用规则另支持最多 64 条「应用专属规则」（支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`IP-CIDR`、`IP-CIDR6`、`GEOSITE`、`GEOIP`、`DST-PORT`），会在该应用兜底出口或规则改写之前优先匹配；在流量详情弹窗中也可直接为域名或 IP 一键添加直连或拦截专属规则。目录刷新时，已打开的出口菜单会关闭。指定出口失效时默认拦截，可将其改为跟随订阅。

「保存」提交当前草稿。取消文件选择、校验失败、重载失败或保存冲突时保留草稿。收到冲突或无法确认保存的提示时，可先刷新，再撤销草稿修改以采用后台读到的新版本。关闭编辑器、切换订阅或离开页面前会确认是否放弃未保存的修改。

应用规则按订阅保存。桌面后台读取规则时返回订阅摘要、规则版本、可选出口和生效状态。保存时核对两个版本，再验证新选应用的完整可执行文件路径。更新活动订阅的运行配置和保存规则使用同一事务，校验或重载失败时恢复原配置。保存非活动订阅的规则只写入该订阅的设置，待激活后按实际代理和运行模式应用。删除订阅时一并清理它的规则。普通设置保存沿用后台已保存的应用规则。

应用规则只匹配已归属的 TUN TCP 和 UDP 连接。通过平台原生验收的客户端和内核组合可在 TUN 和规则模式下应用规则。系统代理、仅端口、全局及直连模式沿用常规路由，Claude 保护期间应用规则暂停并只读。当前发布的 Meow f3 保持应用规则只读。旧后台缺少应用规则文档能力时，入口显示升级提示。

保存回执携带后台确认的路径、订阅摘要与规则代次。界面只有在后续后台文档确认同一组规则正在运行时才显示「已生效代次」。暂时无法读取内核运行状态时会撤下该标识，读取恢复后重新核对后台规则。其他客户端更新规则后，界面按最新后台状态确认生效。受管规则的匹配路径供本机识别使用。候选内核的连接诊断保留匹配类型和结果。

关闭 TUN 或离开 Rule 模式时，后台直接切换运行状态，规则表随之停止匹配。恢复时沿用已加载的相同规则表，需要更换规则表时才重载，并恢复仍可用的策略组选择。切换代理方式或保存设置失败时，后台按切换前已确认的运行配置恢复接管状态，即使此时订阅文件无法读取。回滚失败后，运行 YAML 以保存设置的预览显示。后台重新确认运行配置后，才将其标记为已应用。

## 自动更新

桌面 GUI、`peko-cli` 后台与 Android 共用 `subscription_update_interval_minutes`，默认 360 分钟，范围 0–10080；0 关闭。桌面和 Android 设置页可修改，CLI 使用 `peko-cli config set subscription_update_interval_minutes 360`。该间隔与节点定时测速独立。

更新订阅时若新订阅中的策略组与本地跨订阅负载均衡组或标准订阅扩展策略组同名，手动更新会弹出冲突解决弹窗列出冲突策略组，让用户直接选择「以本地为主」「覆盖（以更新为主）」或「取消」完成更新；定时自动更新与终端沿用可移植设置 `subscription_group_conflict_policy`，默认 `prefer-local`（以本地为主），可切换为 `prefer-updated`（覆盖，以更新为主）。选择「以本地为主」时，冲突的同名策略组保留本地定义，非冲突部分沿用更新后的订阅；选择「覆盖（以更新为主）」时，冲突的同名策略组按更新后的订阅生效，跳过冲突的本地策略组并保留未冲突的本地策略组。弹窗中作出的选择会同步保存为当前策略，桌面与 Android 设置页及 `peko-cli config set subscription_group_conflict_policy prefer-local|prefer-updated` 均可调整，切换后即时重新生成活动订阅的运行配置。

桌面调度由当前数据目录的后台所有者执行，GUI 重开或 CLI 附加不会启动第二份任务。Android 调度属于 Activity 创建的移动会话：界面隐藏而会话仍在时可继续检查，Activity 销毁时取消会话并等待其运行时与写入任务退出，再允许新 Activity 打开同一配置。VPN 由独立服务维持，不随界面会话停止；重新打开界面后恢复定时检查，不提供无 Activity 时的独立订阅调度。

每 30 秒检查一次，只选择 HTTP(S) 来源且已超过间隔的订阅；本地 YAML 和默认直连跳过。Claude 保护及切换期间锁定网络修改，所有订阅的定时和手动更新暂停，恢复后重新等待间隔；外观和只读操作见[操作权限](claude-protection.md#操作权限)。桌面定时和手动下载共用门禁，忙时跳过本轮检查而不消耗重试间隔，停止内核或关闭后台会取消下载。Android 同一会话处理手动订阅操作前取消定时任务，并丢弃已排队的旧结果；界面退出路径即使遇到错误，也通过会话所有权回收后台任务。

下载沿用订阅现有代理/直连、慢速与断流回退。定时下载成功后先校验 YAML，再核对当前所有者已载入的订阅、来源、开关和保护状态，以及文件是否被编辑；任一变化即丢弃结果。成功才更新内容、用量和更新时间，刷新界面并清理旧测速与检测结果；保留未应用的规则草稿。失败记录原因及“保留原配置与运行状态”，格式错误另按上文通知；不改内容、设置、草稿或检测结果。下次重试从本次尝试开始计时，不会持续请求。跨 Activity 取消回归与真实设备验证分别记录于[Android 生命周期复盘](agent-failures/android.md)，实现接入不代表已经完成设备验收。

所有订阅内容在写入前完成 YAML 与规则结构校验，未选中的订阅也不能用错误规则覆盖有效缓存。配置事务恢复记录未清除时，移动会话拒绝设置、订阅和规则写盘并要求重启；启动时若 `profiles/` 已有 YAML 而 `settings.json`、`profiles.json` 缺失或索引为空，也拒绝创建新默认订阅，保留原文件供恢复。

权威实现见[共享调度](../crates/client-core/src/subscription/schedule.rs)、[桌面/CLI 后台](../crates/client-runtime/src/control/subscriptions.rs)与[Android 宿主](../apps/android/native/src/android.rs)。
