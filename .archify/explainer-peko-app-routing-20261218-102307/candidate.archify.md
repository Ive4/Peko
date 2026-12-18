# 为什么 agy 选了美国却实际走香港？ {#peko-app-routing}

Peko 桌面端应用分流只匹配 `TUN` 入站连接。截图里同时开着「系统代理/PAC」与「TUN」，`agy` 先把流量发给本机代理端口，从而跳过应用规则，改走订阅里的 `Proxy · 【香港】01`。

- 应用规则在内核里写死前缀条件 `(IN-TYPE,TUN)`，HTTP 或 SOCKS 混合端口流量不会触发它。[](source:src-cond)
- 客户端开启「流量统计记录应用」后启用 `find-process-mode: strict`，混合端口连接也会反查并记为 `agy`。[](source:src-proc)
- 热重载参数 `force=false` 不会切断既有长连接，`googleapis.com` 旧隧道会继续走香港节点。[](source:src-reload)
- 流量统计默认显示最近 7 天账本，旧流量留在 `Proxy · 【香港】01`，新直选节点流量会单列在「直选节点」。[](source:src-range)

@answer scope="Peko 桌面端 · TUN 与系统代理并行"
@meta locale=zh-CN repo_url=https://github.com/Ive4/Peko.git repo_revision=f9a2a42e552d5752a352b251084be98d1af7a3fc
@source src-cond title="应用规则 IN-TYPE,TUN 与匹配正则编译" path=crates/client-core/src/desktop_application_rules.rs lines=1610:1647
@source src-gate title="应用规则运行模式与保护门禁" path=crates/client-core/src/desktop_application_rules.rs lines=726:753
@source src-scope title="全局与当前订阅规则合并" path=crates/client-core/src/desktop_application_rules.rs lines=171:218
@source src-order title="精确路径、目录内同名与进程名排序" path=crates/client-core/src/desktop_application_rules.rs lines=815:825
@source src-compile title="专属例外与分流方式编译" path=crates/client-core/src/desktop_application_rules.rs lines=906:1067
@source src-default title="未指定应用默认出口编译" path=crates/client-core/src/desktop_application_rules.rs lines=1069:1119
@source src-follow title="遵循规则块改写与内建目标保留" path=crates/client-core/src/desktop_application_rules.rs lines=1424:1604
@source src-fp title="静态节点 SHA-256 指纹校验" path=crates/client-core/src/desktop_application_rules.rs lines=631:663
@source src-engine title="运行配置变体选择条件" path=crates/client-runtime/src/engine/desktop_application.rs lines=127:148
@source src-status title="应用分流生效状态判定" path=crates/client-runtime/src/engine/desktop_application.rs lines=647:683
@source src-banner title="系统代理/PAC 与 TUN 并存提示条件" path=apps/desktop/src/application/traffic.rs lines=2603:2622
@source src-range title="流量统计默认 7 天窗口" path=apps/desktop/src/application/traffic.rs lines=128:155
@source src-proc title="统计记录应用触发 strict 进程反查" path=crates/client-core/src/config/mod.rs lines=1603:1608
@source src-rules title="普通规则六层合成顺序" path=crates/client-core/src/config/mod.rs lines=1511:1554
@source src-reload title="控制器热重载保留既有连接" path=crates/client-core/src/controller/mod.rs lines=1322:1345

## 为什么 agy 选了美国却实际走香港？ {#panel-bypass}

截图里的橙色提示说明 `agy` 的应用规则状态本身已就绪。[](source:src-status)真正使美国节点未生效的原因，是请求经本机代理端口入站，在内核入口就被应用规则门禁排除了。[](source:src-banner)

@workflow id=bypass-flow title="agy 流量入站与绕过路径"
| role frontend | 应用与入站入口 |
| role security | 分流门禁与判定 |
| role backend | 内核路由与改写 |
| role external | 代理出口节点 |
| role database | 流量统计账本 |
| lane ingress | 流量入口 |
| lane core | 内核匹配 |
| lane ledger | 账本统计 |
| agy_app | agy 发起连接 | frontend | ingress | source:src-banner |
| mixed_in | 本机混合端口 | frontend | ingress | source:src-banner |
| tun_gate | 入站为 TUN? | security | core | source:src-cond |
| app_table | 走美国节点规则 | backend | core | source:src-compile |
| sub_rules | 走订阅去香港 | external | core | source:src-rules |
| proc_stat | 记账仍归为 agy | database | ledger | source:src-proc |
| agy_app > mixed_in | 遵循代理或 PAC | emphasis |
| agy_app > tun_gate | 未设代理走 TUN | dashed |
| mixed_in > tun_gate | 入口为 HTTP/SOCKS | |
| tun_gate > sub_rules | 否 | emphasis |
| tun_gate > app_table | 是 | |
| sub_rules > proc_stat | 记账反查 | dashed |

@steps id=bypass-steps
| bp-step-1 | agy 发起连接 | `agy` 访问 `googleapis.com` 前，先读取系统代理、PAC 和代理环境变量。 | bypass-flow | agy_app |
| bp-step-2 | 本机混合端口 | 请求发往 `127.0.0.1` 的 `mixed-port`，回环流量绕开了 TUN 虚拟网卡。 | bypass-flow | mixed_in |
| bp-step-3 | 入站为 TUN? | 桌面应用规则编译为 `AND,((IN-TYPE,TUN),...)`。HTTP 或 SOCKS 入站不匹配此条件。 | bypass-flow | tun_gate |
| bp-step-4 | 走订阅去香港 | 跳过应用分流后，连接落入普通 `rules:`，命中订阅默认 `Proxy` 组里的 `【香港】01`。 | bypass-flow | sub_rules |
| bp-step-5 | 记账仍归为 agy | 打开统计记录应用时，`find-process-mode` 设为 `strict`。混合端口连接也会反查进程名并归到 `agy`。 | bypass-flow | proc_stat |
| bp-step-6 | 走美国节点规则 | 关闭系统代理和 PAC 并清掉环境变量后，连接进 TUN。此时命中 `agy` 规则，代理目标改写为 `【美国】01`。 | bypass-flow | app_table |

@callout level=warning title="改完设置后仍看到香港的两个叠加因素"
热重载调用 `PUT /configs?force=false`，不会断开既有长连接。`daily-cloudcode-pa.googleapis.com` 等 HTTP/2 连接会沿用旧香港隧道，直到断开重连。[](source:src-reload)
流量明细默认统计最近 7 天，旧香港流量会留在原 `Proxy` 行中。新流量走单节点 `【美国】01` 后，分组列会显示「直选节点」，不会并入 `Proxy`。[](source:src-range)

## 桌面端规则的完整编译与匹配顺序 {#panel-pipeline}

Peko 桌面端把配置拆成受管应用规则表 `local-application-rules` 与普通规则表 `rules:` 两层。仅当运行于 `rule` 模式、未开 Claude 保护且入站为 `TUN` 时，受管应用规则表才会随配置生效。[](source:src-engine)

@workflow id=rule-pipeline title="桌面规则编译与匹配总览"
| role security | 门禁与条件判断 |
| role backend | 规则编译与重入 |
| role external | 应用指定出口 |
| role cloud | 订阅规则栈 |
| lane gate | 启用门禁 |
| lane app | 应用规则层 |
| lane base | 普通规则层 |
| mode_check | Rule 与 TUN? | security | gate | source:src-gate |
| scope_merge | 全局合并订阅 | backend | app | source:src-scope |
| app_match | 三档匹配排序 | backend | app | source:src-order |
| route_compile | 编译例外与改写 | backend | app | source:src-compile |
| app_fallback | 命中应用规则? | security | app | source:src-follow |
| app_exit | 按应用出口转发 | external | app | source:src-default |
| base_stack | 普通规则六层栈 | cloud | base | source:src-rules |
| mode_check > scope_merge | 是 | emphasis |
| mode_check > base_stack | 否 | dashed |
| scope_merge > app_match | 去重合并 | |
| app_match > route_compile | 排序编译 | |
| route_compile > app_fallback | 注入规则表 | |
| app_fallback > app_exit | 是 | emphasis |
| app_fallback > base_stack | 否 | dashed |

@steps id=pipeline-steps
| pl-step-1 | Rule 与 TUN? | 只有 `rule` 模式、非 Claude 保护且 TUN 启用时，内核才载入受管规则变体 `rule_tun`。 | rule-pipeline | mode_check |
| pl-step-2 | 全局合并订阅 | 优先读取全局 `__global__` 规则与默认出口，再合并当前订阅。路径或匹配键冲突时保留全局。 | rule-pipeline | scope_merge |
| pl-step-3 | 三档匹配排序 | 编译器按「精确路径、更深目录内同名、仅按进程名」排序，末尾再附非跟随的默认出口。 | rule-pipeline | app_match |
| pl-step-4 | 编译例外与改写 | 每条规则先编译最多 64 条专属例外，再按「遵循规则」或「强制出口」生成 `rematch` 入口或直发条目。 | rule-pipeline | route_compile |
| pl-step-5 | 命中应用规则? | TUN 连接先查 `local-application-rules`。命中即进入对应应用块或出口；设为 `PASS` 或未命中则向下交回。 | rule-pipeline | app_fallback |
| pl-step-6 | 按应用出口转发 | 静态节点会校验 SHA-256 指纹。节点丢失或校验失败时，若 `reject_missing` 为真则落入 `REJECT`。 | rule-pipeline | app_exit |
| pl-step-7 | 普通规则六层栈 | 未命中应用规则或走混合端口的流量，按六层优先级匹配普通 `rules:`。 | rule-pipeline | base_stack |

## 匹配层级、分流方式与普通规则栈 {#panel-tables}

应用规则内部按作用域和匹配粒度排序，单条规则再按目标与分流方式决定是否沿用订阅规则。[](source:src-order)

| 顺序 | 应用规则层级 | 匹配与生效细节 |
| --- | --- | --- |
| 1 | 全局作用域 `__global__` | 优先于订阅规则；路径或匹配键相同时跳过订阅规则 |
| 2 | 精确路径 `ExactPath` | 用 `(?-i:\A...\z)` 匹配完整可执行文件路径 |
| 3 | 目录内同名 `DirectoryImage` | 匹配目录及版本子目录；目录路径越深优先级越高 |
| 4 | 仅按进程名 `ProcessName` | 忽略路径与大小写；macOS 覆盖 `.app/Contents/.+` 辅助进程 |
| 5 | 应用专属规则 `custom_rules` | 最多 64 条，前置在同一 `peko-app-*` 子规则最前端 |
| 6 | 默认出口 `default_outbound` | 末尾兜底；显式设为跟随的规则编译为 `PASS` 跳过它 |

指向节点、策略组或负载均衡组时，「遵循规则」与「强制出口」的编译结果有明显差异。[](source:src-follow)

| 对比维度 | 遵循规则（默认） | 强制出口 |
| --- | --- | --- |
| 内建规则处理 | 保留 `DIRECT`/`REJECT` 等内建规则 {good:保留直连与拦截} | 绕过订阅规则，全部流量发往指定出口 {caution:易误代理内网} |
| 代理目标改写 | 合成 `peko-app-*` 子规则与 `rematch` 代理 | 直接生成 `AND,(条件),目标` 规则 |
| 策略组排除 | 在 `include-all*` 组注入 `exclude-filter` 排除 `^peko-app-` | 不生成 `rematch` 代理 |
| UDP 控制 | 在重写的代理规则前按条件插 `REJECT` | 直接前置 `(NETWORK,UDP)` `REJECT` |

当连接跳过应用分流或返回 `PASS` 时，核心按这六层顺序匹配普通 `rules:`。[](source:src-rules)

| 顺序 | 规则来源 | 注入位置 |
| --- | --- | --- |
| 1 | 浏览器站点规则 | 置顶插入 `rules:` 索引 0 |
| 2 | 全局覆写前置规则 | 读取 `merge.yaml` 的 `prepend-rules` 放最前 |
| 3 | 单订阅或原始规则 | 保留单订阅排序调整后的规则列表 |
| 4 | 全局覆写追加规则 | 插入第一条 `MATCH` 之前 |
| 5 | 受管规则集库 | 把 `RULE-SET,peko-set-*` 插入第一条 `MATCH` 之前 |
| 6 | 默认兜底规则 | 首条无条件 `MATCH` 兜底 |

## 哪些边界会让应用分流跳过或拦截？ {#panel-caveats}

@facts
| 生效前提 | `rule` 模式、TUN 已开启、未启用 Claude 保护且内核确认 `Applied` |
| 失效策略 | `reject_missing` 默认为真；目标丢失时追加 `REJECT` 防漏 |
| 多订阅出口 | 引用次级订阅时自动合成 `peko-sub-*` 隔离命名空间 |

即使界面已保存应用规则，下列条件仍会让流量绕过、停用或拦截。[](source:src-fp)

| 边界条件 | 触发机制 | 实际结果 |
| --- | --- | --- |
| 同时开系统代理或 PAC | 应用请求先走 `127.0.0.1` 混合端口 | 入站非 `TUN`，直接跳过应用分流 {bad:走订阅规则} |
| 进程继承代理环境变量 | 终端或客户端带有 `HTTP_PROXY`/`ALL_PROXY` | 直连混合端口，同样跳过应用规则 {bad:走订阅规则} |
| 非 Rule、关 TUN 或保护中 | 运行状态处于 `RuleModeRequired`/`TunRequired`/`Protected` | 整张受管规则表不生效 {caution:按当前模式路由} |
| 静态节点配置改动 | 节点除 `udp` 外的字段变化导致指纹不匹配 | 默认 `reject_missing=true` 触发 `REJECT` {caution:节点失效拦截} |
| 辅助进程文件名不同 | `ExactPath`/`DirectoryImage` 仅匹配原文件名 | 需改用 `ProcessName` 或单独加规则 {caution:辅助进程漏匹配} |

## 立即排查与验证清单 {#panel-checklist}

- [ ] 在 Peko 首页或托盘关闭「系统代理」与「PAC」，只保留「TUN」开启。
- [ ] 检查启动 `agy` 的终端与系统环境，清除 `HTTP_PROXY`、`HTTPS_PROXY` 和 `ALL_PROXY` 后重启 `agy`。
- [ ] 打开 Peko「连接」页，断开 `agy` 残留的 `daily-cloudcode-pa.googleapis.com` 等旧长连接。
- [ ] 新建请求后核对连接链路，确认已变为直选节点 `【美国】01`，不再经过 `Proxy` 分组。
- [ ] 将流量统计日期切换为「今日」查看新流量；若仍有旁路连接，检查 `agy` 是否另有独立子进程。
