# 订阅、节点与规则

[CLI 入口](../cli.md)。下表命令省略 `peko-cli` 前缀，通用参数和退出码见入口文档。

## 订阅

| 命令 | 作用 |
| --- | --- |
| `profile list [--filter TEXT --all-users]` | 当前用户列表；Linux root 可只读查看[跨用户总览](linux-users.md#root-只读总览) |
| `profile add [NAME] URL_OR_FILE [--age-key-file FILE]` | 下载或导入 YAML 并校验。远程订阅省略名称时按[响应信息命名](../subscriptions.md#订阅操作) |
| `profile import FILE --name NAME` | 文件导入；`FILE` 可为 `-`，从 stdin 读取 |
| `profile update [PROFILE] [--all]` | 更新当前/指定/全部非内置订阅 |
| `profile use PROFILE` | 切换当前订阅 |
| `profile edit PROFILE [--name NAME] [--source SOURCE] [--age-key-file FILE \| --clear-age-key]` | 修改订阅元数据或私钥，执行 update 下载最新内容 |
| `profile remove PROFILE --yes` | 删除；当前订阅会切回默认直连 |
| `profile export PROFILE [-o FILE]` | 输出缓存 YAML，包含凭据的完整导出须加 `--show-secrets` |
| `profile source [PROFILE] [--view original\|runtime]` | 分页查看原始或运行 YAML，默认为当前订阅的原始内容 |
| `profile directory` | 输出订阅缓存目录 |

```sh
cat subscription.yaml | peko-cli profile import - --name 本地订阅
# 从标准输入导入 YAML，并命名为“本地订阅”。

peko-cli profile export 本地订阅 --show-secrets -o backup.yaml
# 导出完整订阅到 backup.yaml，包含节点凭据，请妥善保存。
```

stdin 导入保存在数据目录 `imports/`，作为可再次导入的本机来源；删除订阅不会删除用户原文件。端口、密钥和运行目录仍由客户端覆盖，不直接信任 YAML 的控制接口设置。

对 [age 加密的远程订阅](../subscriptions.md#age-加密订阅)，使用 `--age-key-file` 读取最多 4 KiB 的本地文本密钥文件。导入和编辑保存的私钥会用于之后的更新。单独运行 `peko-cli profile edit PROFILE --clear-age-key` 可清除私钥。TUI 的订阅新增和编辑表单提供同样的选项。

```sh
peko-cli profile add 'https://example.invalid/subscription' --age-key-file subscription.key
peko-cli profile edit 订阅名称 --age-key-file replacement.key
peko-cli profile update 订阅名称
```

`profile source` 保留原始 YAML 的注释和顺序。运行视图区分内核已应用的文件和按已保存设置生成的预览，查看时不启动内核。源码默认隐藏凭据，`--show-secrets` 可显示订阅凭据，控制密钥始终遮盖。下一段传入上一页提示中的 `--offset` 和 `--revision`。JSON 输出使用 `end`、`total` 和 `revision` 分页，以 `applied` 区分已应用版本与预览。

订阅更新的下载或校验失败时[保留原订阅和运行状态](../development.md#修改前后都要检查)。`profile update --all` 继续更新其余订阅，逐项输出结果；有失败项则返回非零退出码，成功项正常保存。

## 订阅扩展

| 命令 | 作用 |
| --- | --- |
| `profile extension show PROFILE` | 查看已保存的扩展配置。人类输出可直接保存为扩展配置文件 |
| `profile extension preview PROFILE FILE` | 使用当前订阅版本预检 YAML 或 JSON 文件，显示脱敏差异 |
| `profile extension apply PROFILE FILE [--yes]` | 重新预览同一份文件，确认后应用该预览。自动化调用用 `--yes` 明确同意 |

`PROFILE` 可用订阅名称或 ID。文件是完整的扩展配置，省略的设置按默认值处理。如需修改已有配置，先导出当前配置再编辑。`show` 默认遮盖来源和测速 URL，显式添加 `--show-secrets` 可保留其完整值。开启 `--json` 时，扩展配置位于 `data.draft`。应用时如果来源、审批内容或配置版本发生变化，需重新确认新的预览。[订阅扩展模式与脚本授权](../subscriptions.md#订阅扩展)

```yaml
mode: standard
standard:
  include: '^(Tokyo|Seoul)'
  rename:
    Tokyo 01: Tokyo
```

```sh
peko-cli profile extension preview my-subscription extension.yaml
peko-cli profile extension apply my-subscription extension.yaml
```

## 节点与规则

| 命令 | 作用 |
| --- | --- |
| `node list [GROUP] [--filter TEXT --sort name\|latency\|original --reverse]` | 列出节点/策略组；默认自然名称排序，`original` 保留配置中的成员顺序 |
| `node select [GROUP [NODE]]` | 终端可省略参数，搜索并编号选择；脚本提供两个参数，保护期间禁止切换 |
| `node test NODE` | 测试单个节点/策略组 |
| `node test --group GROUP` | 单策略组测速 |
| `node test --all` | 全量测速，自动策略组按共享逻辑重新选优 |
| `rule list [--profile PROFILE --filter TEXT]` | 规则文本、来源、启用状态和序号；JSON 包含稳定 ID |
| `rule add RAW [--position N --disabled]` | 添加自定义规则，默认第一条 |
| `rule edit RULE RAW` | 修改自定义规则 |
| `rule remove RULE --yes` | 删除自定义规则 |
| `rule move RULE POSITION` | 调整顺序，位置从 1 开始 |
| `rule enable RULE on\|off` | 自定义规则开关 |
| `rule shortcut [NAME] [on\|off]` | 查看或开关快捷规则 |

规则命令均支持 `--profile`，默认操作当前订阅。`RULE` 可用稳定 ID 或当下列表序号；脚本建议用稳定 ID。订阅原规则只读，可调整顺序；快捷规则使用专用开关。新增、编辑或启用时，不能产生与现有启用规则重复的已启用自定义规则；禁用的副本可保留。原始 YAML 不会被重写，保存时先用 Meow 校验，再通过事务提交。并发 CLI 修改在后台锁内基于最新状态执行。

快捷规则名称依次为 `ads`、`private-domain`、`private-ip`、`cn-domain`、`cn-ip`，对应现有五项规则，仅补充缺少的规则，不重复添加，默认全关闭；其中 `ads` 会随当前 `geo_source` 使用 `GEOSITE,category-ads-all,REJECT`（`metacubex`）或 `GEOSITE,ads,REJECT`（`dustinwin-all` / `dustinwin-lite`）。

```sh
peko-cli rule add 'DOMAIN-SUFFIX,example.com,DIRECT' --position 1
# 在当前订阅的第 1 条添加规则，让 example.com 及其子域名直连。

peko-cli rule shortcut ads on
# 开启广告拦截快捷规则，仅补充订阅中缺少的规则。

peko-cli rule list --json
# 以 JSON 查看完整规则和稳定 ID，适合脚本或精确定位规则。

peko-cli rule move c:完整UUID 1
# 将指定自定义规则移动到第 1 条；用上一命令返回的实际 ID 替换占位内容。
```

节点、连接和规则列表支持 `--limit`（默认 100，最大 10000）、`--offset`，先筛选和排序再分页。

`node list` 只读：内核运行时显示实时目录，停止时读取已保存的当前订阅，不创建数据目录、后台或内核。离线 JSON 标记 `offline=true`、`source=saved_profile`，不提供当前选择或测速；仅展开配置中的节点、显式组成员和内联提供者，不读取远程提供者或执行动态筛选。后台存活但不可达、保存内容无效时保留具体错误，不冒充空列表。

交互 `node select` 要求已有运行中的内核；完整传入 `GROUP NODE` 时兼容原有脚本，可按已保存偏好启动内核。省略组名时先选组，再选成员；输入文字筛选、编号确认，`/` 清除筛选，`q` 或输入结束取消，取消不切换节点。列表最多显示 50 项，可继续筛选；名称中的 emoji、空格和标点保持原样。JSON、文件输出和无终端调用必须明确传入 `GROUP NODE`；提示写到 stderr，结果保持原结构。实际提交仍由后台校验成员和保护状态，避免等待输入期间状态变化绕过保护。

## 规则集库

| 命令 | 作用 |
| --- | --- |
| `rule-set list` | 列出规则集 UUID、格式、来源类型、引用订阅和更新状态 |
| `rule-set presets` | 列出内置 DustinWin 预设规则集及 5 套一键分流方案（支持 `--json`） |
| `rule-set import SOURCE --name NAME --format FORMAT --behavior BEHAVIOR` | 从 HTTPS 地址或本地文件导入快照 |
| `rule-set import --preset KEY[,KEY...] [--format mrs\|text]` | 按官方 Release SHA256 校验导入一个或多个内置 DustinWin 预设规则集 |
| `rule-set apply-scheme SCHEME --proxy TARGET [--profile PROFILE] [--direct TARGET] [--reject TARGET] [--format mrs\|text]` | 将指定 DustinWin 一键分流方案的预设规则集批量导入并按顺序绑定到订阅 |
| `rule-set refresh ID [FILE]` | 重新下载 HTTPS 来源，或指定新的本地文件替换本地快照 |
| `rule-set refresh --all` | 按 SHA256 去重刷新所有远端规则集及当前启用的 Fake-IP 过滤预设 |
| `rule-set preview ID` | 查看快照大小、文本片段或可用的 MRS 规则数 |
| `rule-set bind ID --profile PROFILE (--target TARGET \| --unbind)` | 为指定订阅绑定策略或解除绑定，包括未激活的订阅 |
| `rule-set remove ID --yes` | 移除无引用的规则集 |

`FORMAT` 为 `yaml`、`text` 或 `mrs`，`BEHAVIOR` 为 `domain`、`ipcidr` 或 `classical`。MRS 只支持前两种行为；使用 `--preset` 或 `apply-scheme` 时默认导入 `mrs`（可选 `text`），且 `--preset` 不可与 `--name` 同时传入。使用 `rule-set list --json` 获取完整 ID 和引用订阅 ID。绑定接受订阅的 ID 或名称，目标策略必须存在于该订阅。绑定更新保留该规则集原有的顺序。删除前需解除所有订阅的绑定。

导入和刷新先校验再选择新快照；预设批量导入和 `rule-set refresh --all` 会先检查官方 Release 资产 SHA256 摘要并跳过未变更快照。刷新失败可在列表查看上次成功的时间与最近错误。后台返回 `pending_activation: true` 时，变更已保存，重启内核后生效。缓存及规则插入位置见[规则集库与运行配置](../subscriptions.md#规则集库)。
