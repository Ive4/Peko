# HarmonyOS 本地构建与应用路由

这个宿主目前提供本地 Clash YAML 导入。文件选择器打开用户授权的文件，Rust 在后台校验 UTF-8、10 MiB 上限和配置内容，再原子替换应用私有目录中的 `profiles/imported.yaml`。应用再次启动时从该目录读取并校验原文。导入失败会保留上次保存的文件。

导入支持 HTTP(S) 代理及规则集合和内联规则集合。HTTP(S) 集合的缓存位于应用私有的 `providers/` 目录。省略路径时由应用生成文件名，冲突路径会在导入时被拒绝。依赖本地文件的集合、HTTP 动作与 Geo 文件路径会被拒绝。移动 VPN 负责系统路由，准备后的 YAML 使用回环 DNS 并关闭内核 TUN。

## 构建未签名 ARM64 HAP

安装 HarmonyOS SDK 26.0.0 命令行工具和 Rust `aarch64-unknown-linux-ohos` target。交叉编译时使用 SDK 的 Clang、sysroot 和 CMake toolchain。Android、桌面与 HarmonyOS 分别使用自己的 Cargo 目标目录。项目使用 API 26 编译，手机 HAP 的清单最低要求为 HarmonyOS 6.0.2（API 22）。最低已验真机系统和 API 版本待签名验收。 [华为命令行构建](https://developer.huawei.com/consumer/cn/doc/HarmonyOS-Guides/ide-command-line-building-app/)

从仓库根目录构建原生静态库，其中 `CARGO_TARGET_DIR` 是 HarmonyOS 专用的绝对路径。

```sh
cargo build --release --locked --manifest-path apps/harmonyos/native/Cargo.toml \
  --target aarch64-unknown-linux-ohos --target-dir "$CARGO_TARGET_DIR"
```

把 `PEKO_HARMONY_NATIVE_ARCHIVE` 设为该目录下 `aarch64-unknown-linux-ohos/release/libpeko_harmonyos_native.a` 的绝对路径，再从 `apps/harmonyos` 运行 Hvigor。

```sh
ohpm install --all
hvigorw assembleHap --mode module -p product=default -p module=entry@default \
  -p buildMode=debug --type-check --no-daemon
```

默认产物为 `entry/build/default/outputs/default/entry-default-unsigned.hap`。应用图标沿用仓库的 [Peko 图标](../../resources/icons/app.png)。

## H1 VPN 候选

VPN Extension 要求 API 22 的 `VpnConnection.protectProcessNet()`。它取得出站保护后在同一进程启动内核，从 `profiles/imported.yaml` 准备私有 `runtime/profile-prepared.yaml`，通过认证回环连接校验文件并启用完整配置。配置和所需资源准备完成后，Extension 才请求系统创建 VPN。内核的配置和 `providers/` 缓存位于应用私有 `runtime/` 中。VPN Extension 管理系统接口和原始描述符，Meow 管理用于读写的副本。停止时先停读写并释放描述符，再销毁系统 VPN 并等待内核退出。

H1 准备配置时省略共享运行时生成的 `dns.ipv6-timeout` 默认值。订阅显式提供的值交给 Meow 校验，已保存的 YAML 原文保留。

构建本地 H1 候选包时，将已核对来源和 SHA-256 的 ARM64 `libflclash_rust.so` 放入独立构建项目的 `entry/libs/arm64-v8a/`，再执行上面的 Hvigor 命令。内核须同时导出 `FlClashRunH1`、`FlClashStartTunH1` 和 `FlClashTunActiveH1`。省略该库可以构建普通导入包。H1 会话跳过内核连接归属查询，由系统 VPN 名单决定哪些应用进入 VPN。

Hvigor 会剥离 ARM64 动态库。用同一 SDK 的 `llvm-strip --keep-section=.permission -o libflclash_rust.stripped.so libflclash_rust.so` 单独处理原始库，将结果与 HAP 内 `libs/arm64-v8a/libflclash_rust.so` 逐字节比较。用 SDK 的 `llvm-nm --dynamic --defined-only --format=posix` 核对原始库和 HAP 内库的 `FlClash*` 动态导出。两种库的独立摘要见[候选证据](#h1-验收证据)。

在可用的 H1 候选包中导入配置后，可从首页连接和断开 VPN。进入「设置 → 应用分流」可选择全部应用、仅选中或排除选中。API 版本或内核不满足 VPN 要求时，设置仍可编辑草稿。应用范围独立于 YAML 保存在应用私有目录中的 `application-scope.json`。未保存的编辑可以撤销。若另一窗口已保存更新，编辑器保留当前编辑，确认后才能基于新的保存版本提交。编辑器支持按本地化应用名和包名搜索已知条目，也可查找完整包名。无法读取应用标签时显示包名。 [华为 ApplicationInfo](https://developer.huawei.com/consumer/en/doc/harmonyos-references/js-apis-bundlemanager-applicationinfo/)

普通手机构建默认目录只读取自身，可按已知的完整包名查询其他应用。其他应用的身份核验取决于系统授予的可见权限。目录不完整时可编辑或移除已有条目，反选和依赖完整目录的转换不可用。权限不足或查询缺失时标为身份未核实，保存草稿后仍须核实才能连接。授权查询确认卸载的条目保留在草稿，连接时从候选中滤除。「仅选中」至少须有一个可用应用。API 22 名单至多 64 个包名，API 23 起至多 256 个。「仅选中」只传入允许名单，「排除选中」只传入非空的排除名单。全部应用和空排除名单均省略两种名单。 [华为 Bundle Manager](https://developer.huawei.com/consumer/cn/doc/harmonyos-references/js-apis-bundlemanager/) · [华为 Launcher Bundle Manager](https://developer.huawei.com/consumer/en/doc/harmonyos-references/js-apis-launcherbundlemanager/)

连接期间可保存新范围，当前代次继续使用其生效范围。用户断开后，新范围在下次连接时重新核验。首页按已保存的范围版本绑定候选和启动代次，其他窗口在核验期间保存时须重新核对后连接。Extension 在创建系统接口前再次核验，包括先前已确认卸载的条目。系统启动请求确认后，首页等待最多 15 秒取得 Extension 回执。只有持有运行锁的 `ready` 代次可以显示已连接和生效范围，重开应用时从回执恢复。授权拒绝、创建失败或进程退出后保留草稿。各窗口共用启动和停止权限，发起系统停止后须等系统确认及原生会话释放，才能再次连接。

## 应用出口规则候选

导入 YAML 后，在「设置 → 应用出口规则」输入完整应用包名，选择跟随订阅、直连、拦截、静态节点或订阅策略组。每个应用可保存一条规则。绑定静态节点或策略组时，默认在目标失效后拦截，也可关闭拦截以跟随订阅。静态节点同名但连接配置发生变化时视为失效。策略组可继续使用订阅自带的 provider。单个 provider 节点的直接绑定待刷新验证。

保存同时核对订阅、原始 YAML 摘要和规则版本。发现其他窗口或重新导入已更新数据时，保留当前草稿，取消后可按最新版本重新编辑。规则保存于应用私有目录，只在规则模式和可核实应用归属的 VPN 会话中参与选路。Claude 保护期间暂停应用规则，规则编辑为只读。已连接时可保存修改，当前会话继续使用生效版本。已授权且通过能力验证的连接在下次重连时应用新规则。首页的连接回执只记录已经生效的版本。

普通手机构建可以保存规则草稿，VPN 仍按订阅选路。应用归属候选要求 API 23 或更高版本、运行进程获授网络查询及特权包名查询权限，并能证明当前 VPN 代次内 UID 对应的完整应用集合及安装代次。系统反向查询返回的单个名称只能用于交叉核对。共享 UID 还要求全部关联应用命中同一规则。查询失败、权限不足、超时、已停止的连接和无法验证的身份走原订阅。UDP 查询可能按本地端口回退，候选只处理有完整归属证据的 TCP。 [华为 Network Kit](https://developer.huawei.com/consumer/cn/doc/harmonyos-references/js-apis-net-connection/) · [华为 Bundle Manager](https://developer.huawei.com/consumer/cn/doc/harmonyos-references/js-apis-bundlemanager/)

本地 H2 验证库另须导出 `FlClashStartTunH2`、`FlClashTakeOwnersH2` 和 `FlClashResolveOwnerH2`。这些入口只用于明确启用的连接代次。正式启用须用具备授权和完整 UID 关系证明的隔离真机，覆盖两个应用、IPv4/IPv6、原始 Fake-IP 地址、共享 UID、卸载后 UID 复用、拒权、目标回退和重连，并记录实际安装权限及 API 版本。普通签名、清单和固定 Meow 版本沿用 H1。

## H1 验收证据

SDK 26.0.0 的未签名 ARM64 HAP 来自 Clash `913e685aa38aeb94d710ddc3631185bbf4b26884` 和 Meow `90ae91df249fb9c89d479eaad41496bccca98ef2`。Hvigor 类型检查和打包成功。包内 11 项 ZIP 校验通过，含三个 AArch64 动态库。静态检查确认手机清单的最低 API 22、非导出的 VPN Extension，以及 `INTERNET` 权限声明。生产构建使用现有 Meow 0.30.0-f3 固定版本。

| 文件 | SHA-256 |
| --- | --- |
| `entry-default-unsigned.hap` | `15fd1d9b5578cce23634b31270e82566c0ed0494ece9e4bbee4476ee5d533358` |
| `libpeko_harmonyos_native.a` | `5c18fe6d20d5dbe8e9bc9f768d15b1ab435704568bff0b7db9efe6cd79b8ddc5` |
| Meow 原始 `libflclash_rust.so` | `9d3d45a39548dc1ea3df892e477feb4303cabfe1b1321a46d4093adc80800e4c` |
| HAP 内 `libflclash_rust.so` | `bf80a10c0bd00d257164bf0b09ca0e3b93c9cde4f514232a39e9315ff9f0531d` |

本地 HarmonyOS Rust 回归 26 项通过，覆盖配置校验与保存、范围核验和生命周期。使用相同 ArkTS 与测试输入的 Hypium 测试 3 项通过。从 `apps/harmonyos` 执行 `ohpm install --all` 后，可用 `hvigorw test -p module=entry -p coverage=false` 重跑 Hypium。使用真实原生锁和模拟系统回执的宿主夹具覆盖多窗口及应用重开后的停止恢复。共享核心的应用范围、应用策略及共享移动运行层的策略测试在 Windows 宿主通过。Android APK 和设备回归待同提交 [CI](../../docs/workflows/ci.md#ci)。

签名安装及手机联网验收待具备普通开发签名授权的隔离设备。验收时记录 HAP 摘要、系统与 API 版本、VPN 授权及实际可见应用，并核对 SDK 对应用查询和随机数 API 设备能力的警告。导入本地 YAML，验证损坏配置和系统拒绝启动后的保留状态，检查重开、系统停止和显式重连时的保存与生效范围。记录已有测试 VPN 活跃时系统如何处理新的 VPN 请求。用两个普通测试应用访问同一受控地址，测量三种范围的 IPv4 TCP/UDP，并在支持时测量 IPv6，记录各自走系统出口还是 VPN。确认系统 DNS、可归属 DNS 以及共享解析器下的系统路径，比较排除应用与接管前的 DNS 基线。实际停止和卸载后需确认测试 VPN 接口及连接释放，设备恢复测试前的网络状态。 [华为 hdc 安装命令](https://developer.huawei.com/consumer/cn/doc/HarmonyOS-Guides/hdc/)
