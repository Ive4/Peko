# 本地构建与预览

[工作流索引](../workflows.md)。按需读取本页，不必加载全部工作流文档。

## 本地 Rust 构建与磁盘管理

本地构建使用持久安装的 Rust 工具链。验证范围及同提交 CI 要求见[按改动选择验证](../development.md#按改动选择验证)。

- **本地开发工具链（Ohm）**：在 Apple Silicon macOS（`aarch64-apple-darwin`）和 x86_64 Linux（`x86_64-unknown-linux-gnu`）上，日常本地 `check` / `test` / `clippy` / `fmt` 推荐使用实验性 Rust 工具链 [Ohm](https://github.com/astral-experiments/ohm) 以加快编译并降低磁盘占用：

  ```sh
  curl --proto '=https' --tlsv1.2 -LsSf https://labs.astral.sh/ohm/install.sh | sh
  rustup default ohm
  ```

  也可以保留官方工具链为默认，按需通过 `cargo +ohm <子命令>` 或 `RUSTUP_TOOLCHAIN=ohm` 调用；需要临时关闭 Ohm 的实验性默认优化时传入 `-Zohm-defaults=no`。在多 worktree 场景下，可将 `CARGO_BUILD_BUILD_DIR` 指向独立的共享目录（与各端/各 worktree 的 `CARGO_TARGET_DIR` 如 `target/desktop`、`target/mobile` 分开，清理单个工作区时不删除共享构建目录），并定期执行 `cargo +ohm gc` 回收闲置产物。注意 `cargo +ohm gc` 只回收 Ohm 管理的共享构建缓存，不清理独立的 `CARGO_TARGET_DIR`（如 `target/desktop`、`target/mobile`）；闲置的独立目标目录仍需用 `cargo clean` 或按目录清理。Ohm 仅用于本地开发，CI、正式发布、Windows GNU、Linux ARM64 及移动端交叉编译仍使用 [build-versions.json](../../.github/build-versions.json) 固定的官方 Rust 工具链。

- 仓库默认配置关闭了 `[profile.release]` 增量编译（`incremental = false`），并在 `[profile.dev]` 中为第三方依赖及 Slint 生成的界面包（`peko-client-ui`、`peko-android`）关闭调试符号（`debug = 0`），避免多 GB 增量缓存与调试信息长期堆积。桌面端在工作区依赖中统一启用 `renderer-femtovg`，使 `peko-client-ui` 测试与 `peko-desktop-ui` 复用同一份编译缓存哈希（Android 仍独立声明，不受影响）。

- 首次构建、切换 Rust 版本或目标架构、连续多轮测试前后，检查产物体积和剩余空间。从 `cargo metadata --no-deps --format-version 1` 读取实际的 `target_directory`，兼顾 `CARGO_TARGET_DIR` 等设置。用 `du -sh`、`du -h --max-depth=2` 和 `df -h` 定位增长，并在任务收尾复查。
- 优先用 `cargo check -p <包名> --locked` 验证类型与依赖，按需要运行该包的测试或编译实际二进制。复用当前活跃配置的增量产物，避免无故重复构建多个架构或 profile。
- 构建产物持续增长或开始挤占后续构建空间时，停止追加构建，先确认哪些历史 profile、测试产物或独立 `CARGO_TARGET_DIR` 已经用完。确认没有并行任务使用它们并保留所需的验收产物，再按范围处理。可先用 `cargo clean --profile <名称> --dry-run` 核对范围。整目录清理和共享缓存维护遵循[占用锁协议](../development.md#仓库占用锁)。
- `target` 产物、Cargo 的依赖下载缓存与 Rust 工具链有独立的生命周期。对构建产物的清理只处理已确认的生成目录，保留工具链和仍有复用价值的下载缓存。
- 每项待办收尾时用 `df -h` 记录相关文件系统的占用和剩余空间，用 `du` 盘点实际构建目录（含独立的 `CARGO_TARGET_DIR`）及本轮临时目录。停止本次创建的模拟器或虚拟机，确认没有其他会话使用后，清理闲置的设备数据、镜像、临时文件和构建产物。保留仍需验收的证据、产物和可复用的工具链及依赖缓存。清理后用 `df -h` 和 `du` 复查，收尾汇报写明清理范围、清理前后占用及实际释放量。

## 本地打包

桌面打包须在与目标系统、架构一致的机器上进行。除 README 中的原生编译依赖外，Linux 打包需 `dpkg-dev`，macOS 需系统 `hdiutil`、`codesign`，Windows 的 NSIS 由脚本下载并校验。Android 所需的 NDK 和 SDK 另见[Android 构建说明](../../apps/android/README.md#本地构建)。

`prepare-resources.py` 从工具基线固定的 Meow-rs 源码构建内核。本机可设置 `MEOW_SOURCE_DIR` 指向 Meow-rs Git 仓库。脚本从该仓库取同一固定提交，将桌面补丁应用到独立目录。Linux 需要 CMake 3.22+、Clang、libclang 和 Ninja，脚本校验及安装规定的 Zig，并从 Cargo 锁文件构建 cargo-zigbuild。Windows 使用 GNU Rust、LLVM-MinGW、CMake 和 Ninja。BoringSSL 在 GNU x64 上使用可移植实现，ARM64 由 LLVM 汇编。macOS 使用 Xcode 工具链和 CMake。桌面内核编译对象写入 `target/meow-desktop/`，已核验的 Meow 成品同时缓存于 `target/meow-core/<system>-<arch>/`（可用 `PEKO_MEOW_CACHE_DIR` 覆盖）。后续运行 `meow_build.py stage`、`meow_build.py build` 或 `prepare-resources.py` 时，只要 Meow 提交、源码树、补丁、工具链与 SHA256 完全一致，都会直接复用既有成品而不重新编译（仅 `meow_build.py build --force` / `stage --force` 强制重编）。

桌面与移动端构建、测试均须遵守[平台编译边界](../development.md#平台编译边界)。涉及代理或 TUN 的测试在可丢弃的隔离环境中执行。

### Agent 打包与 Meow-rs 复用规范

执行本地或 CI 打包时，按“先准备/复用 `meow-rs`，再打包客户端”的顺序处理：

1. **先 Meow-rs、后客户端（未更新直接复用）**
   - 需要单独构建或预热 Meow 内核时，先调用独立入口（未更新时会直接复用已校验成品）：
     - macOS：`./scripts/build-mac.sh --only-meow`
     - Windows：`.\scripts\build-win.ps1 -OnlyMeow`
     - 通用脚本：`python3 scripts/meow_build.py stage --system <windows|linux|macos> --arch <x64|arm64>`（或 `python3 scripts/prepare-resources.py --only-meow`）
     - GitHub Actions：手动触发 `CI` 并设 `meow_only=true`（可搭配 `platforms=mac-win`）
   - 复用判定依据：按 [build-versions.json](../../.github/build-versions.json) 中的 Meow `repository`、`revision`、`tree`、`version`、`resources/meow-desktop.patch` SHA256、固定 Rust 版本及平台工具基线生成精确指纹；检查顺序为目标 `resources/` → `bundle/<platform>/resources/` → `target/meow-core/<system>-<arch>/`（可用 `PEKO_MEOW_CACHE_DIR` 覆盖）。
   - 命中且通过 `core.json`、`validate_core_resources` 与二进制架构校验时直接复用并恢复可执行权限（`0o755`），跳过源码编译与 macOS `cmake` 检查。`meow-rs` 未更新时**不要**传 `--force`，也不要为打包删除已校验的 `bundle/` 与 `target/meow-core/`。

2. **目录隔离与防膨胀规则**
   - 工作区已固定 `[profile.release].incremental = false`、`[profile.dev.package."*"]` / `peko-client-ui` / `peko-android` 的 `debug = 0`，并统一桌面 `slint` 的 `renderer-femtovg`；打包脚本与 CI 统一注入 `CARGO_INCREMENTAL=0`。
   - macOS 使用默认固定官方 Rust 打包时自动隔离到 `target/desktop-package`（不与日常 `ohm` 的 `target/desktop` 混写）；本地用 `ohm` 打测试包传 `--toolchain ohm`；安装包生成后自动清理构建目录传 `--clean-target`（Windows 为 `-CleanTarget`；仅允许清理 `target/` 内子目录，不可与 `--skip-installer` 或 `--only-meow` 同用）。
   - 清理磁盘释放空间时，优先只删 `target/desktop`、`target/desktop-package`、`target/mobile`，保留 `bundle/` 与 `target/meow-core/`（每平台约 15 MB）即可免重编 Meow。`target/meow-desktop/` 会在新内核构建成功后自动回收同平台同架构的过期哈希目录。

| 场景 | 命令 / 入口 | 预期行为 |
| --- | --- | --- |
| 单独打包/预热 Meow（macOS） | `./scripts/build-mac.sh --only-meow` | 校验并复用 `bundle/macos-<arch>/resources/meow` 及 `target/meow-core/`；仅变更或缺失时编译 |
| 单独打包/预热 Meow（Windows） | `.\scripts\build-win.ps1 -OnlyMeow` | 校验并复用 `bundle/resources/meow.exe` 及 `target/meow-core/`；命中时跳过 LLVM-MinGW 初始化 |
| 本地打正式 DMG（自动回收产物） | `./scripts/build-mac.sh --clean-target` | Meow 未更新直接复用；客户端隔离在 `target/desktop-package`，DMG 生成后删除该目录 |
| 本地打测试 DMG（复用 `ohm`） | `./scripts/build-mac.sh --toolchain ohm --skip-resources` | 复用 `target/desktop` 与已有 `bundle/macos-<arch>`，避免双工具链重复缓存 |
| 本地打 Windows EXE（自动回收产物） | `.\scripts\build-win.ps1 -CleanTarget` | Meow 未更新直接复用；`CARGO_INCREMENTAL=0`，安装包生成后删除打包目录 |
| 独立 Meow ZIP | `python3 scripts/meow_build.py build <out.zip>` | 默认复用已校验成品；仅需强制重编时加 `--force` |
| CI 仅预热/更新 Meow | `CI` 手动触发 `meow_only=true`（可选 `platforms=mac-win`） | 仅运行 `meow_core` 矩阵并按精确键 `meow-core-v1-*` 缓存/导出；不能作 `Publish Release` 的 `ci_run_id` |
| 清理编译缓存且保留 Meow | `rm -rf target/desktop target/desktop-package target/mobile` | 释放数十 GB Rust 编译产物，保留 `bundle/` 与 `target/meow-core/` 免重编内核 |

### Windows GNU

Windows x64 和 ARM64 分别使用 `x86_64-pc-windows-gnullvm` 和 `aarch64-pc-windows-gnullvm`。可直接使用仓库提供的 PowerShell 一键快捷脚本完成固定工具链检查、内核与 Geo 资源准备、Release 编译（默认隔离到 `target/desktop`，显式设置 `CARGO_INCREMENTAL=0`）及 NSIS 安装包打包：

```powershell
.\scripts\build-win.ps1
# 常用参数：
#   -DryRun                         仅预览计划执行的步骤与产物目录，不改磁盘
#   -TargetDir target\win-package   覆盖 Cargo 编译输出目录（默认 target/desktop）
#   -CleanTarget                    安装包生成成功后删除本次打包目录（须位于 target/ 内）
#   -OnlyMeow                       仅构建或复用已校验的 Meow 内核到 bundle/resources
#   -SkipResources                  跳过 Meow 内核与 Geo 资源准备（复用已有 bundle）
#   -SkipInstaller                  仅编译 release 二进制，不生成安装包
#   -Proxy http://127.0.0.1:7897    下载工具链或 Geo 资源时使用的代理
#   -MeowSourceDir D:\Projects\meow-rs  从本地 Meow-rs 仓库读取固定提交
```

如需分步手动执行，在本机架构的 PowerShell 中安装对应的 Rust，再由 `windows_gnu.py` 准备 LLVM-MinGW 并运行构建命令：

```powershell
$rustArch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') { 'aarch64' } else { 'x86_64' }
rustup toolchain install "1.100.1-$rustArch-pc-windows-gnullvm" --profile minimal --component clippy --component rustfmt
python scripts/windows_gnu.py run -- python scripts/prepare-resources.py
python scripts/windows_gnu.py run -- cargo build --target-dir target/desktop -p peko -p peko-desktop-ui -p peko-cli -p peko-tun-launcher --bins --locked
```

GNU 脚本也可运行以下打包步骤中的 Cargo 命令。编译机需能在 `PATH` 找到 CMake 和 Ninja。Meow 的 bindgen 从本机 LLVM 查找 `libclang.dll`，也可用 `LIBCLANG_PATH` 指向 Clang 安装的 `bin` 目录，解析由工具链选定的 MinGW 头文件。

### macOS

macOS（Apple Silicon `arm64` / Intel `x64`）可直接运行仓库提供的 Shell 一键快捷脚本完成固定工具链检查、内核与 Geo 资源准备、Release 编译（显式设置 `CARGO_INCREMENTAL=0`；默认固定官方 Rust 隔离到 `target/desktop-package`，避免与日常 `ohm` 的 `target/desktop` 混写；传入 `--toolchain ohm` 时复用 `target/desktop`）及 `.app` / `.dmg` 打包（需要 Xcode Command Line Tools、`cmake` 与 Python 3.11+）：

```sh
./scripts/build-mac.sh
# 常用参数：
#   --dry-run                         仅预览计划执行的步骤与产物目录，不改磁盘
#   --arch arm64|x64                  目标架构（默认跟随当前 Mac 宿主架构，Apple Silicon 为 arm64）
#   --toolchain ohm                   仅在本地开发阶段改用 Ohm 工具链编译客户端并复用 target/desktop（内核仍用固定 Rust）
#   --target-dir <dir>                覆盖 Cargo 编译输出目录（默认 target/desktop-package，ohm 为 target/desktop）
#   --clean-target                    DMG 生成成功后删除本次打包目录（须位于 target/ 内）
#   --only-meow                       仅构建或复用已校验的 Meow 内核到 bundle/macos-<arch>/resources
#   --skip-resources                  跳过 Meow 内核与 Geo 资源准备（复用已有 bundle/macos-<arch>）
#   --skip-installer                  仅编译 release 二进制，不生成 DMG
#   --proxy http://127.0.0.1:7897     下载 Geo 资源时使用的代理
#   --meow-source-dir ~/Projects/meow-rs  从本地 Meow-rs 仓库读取固定提交
#   --signing-identity "-"            指定 codesign 签名身份（默认 ad-hoc '-'）
```

在仓库根目录执行以下命令。`resolve` 只冻结当前提交的锁文件、Android 声明与已确认工具基线，不查询或应用升级，也不修改源码依赖文件；这些文件须与当前提交一致。依赖升级与工具更新按[依赖维护](../development.md#依赖维护)执行，不能用旧快照覆盖当前声明。

```sh
python3 scripts/build_inputs.py resolve
cargo build -p peko -p peko-desktop-ui -p peko-cli -p peko-tun-launcher --release --locked --bins
python3 scripts/prepare-resources.py
```

再导出带校验清单的本地程序与测试程序，并打包。以下命令可用于 Bash 或 PowerShell；Windows 可用 `python` 替代 `python3`：

```sh
python3 -X utf8 -c "
import sys
from pathlib import Path
sys.path.insert(0, 'scripts')
from build_support import host_system, host_arch, cargo_messages
from workflow_artifacts import test_binaries, export_build, extract_build
messages = cargo_messages(['cargo', 'test', '-p', 'peko', '--test', 'core_integration', '--release', '--locked', '--no-run', '--message-format=json'])
tests = test_binaries(messages)
archive = export_build(host_system(), host_arch(), tests, Path('dist/local-export'))
extract_build(archive, Path('dist/local-build'))
"
python3 scripts/build-installer.py --prebuilt dist/local-build
```

安装包与 SHA256 输出到 `dist/`，重复打包时为导出与暂存指定新目录。`--no-run` 仅编译集成测试程序，不执行代理/TUN 系统测试；本地产物清单不代表已经通过 CI，也不会创建 Release。`build-installer.py --prebuilt` 需要上述完整产物目录，不能直接传入 `target/release/`。`run-ci.py` 包含专用系统集成测试，不作为普通本地构建入口。

## 独立 Meow 内核包

桌面内核使用自己的版本和源码清单。可先用 `stage` 单独准备或复用 `bundle/` 中的最新成品，再用 `build` 产出受管 Meow ZIP 与 SHA256（未更新且已存在同指纹成品时直接复用，传入 `--force` 强制重编）；构建过程只需要固定的 Meow 源码、桌面补丁和 Windows 的 Wintun 驱动。

```sh
python scripts/meow_build.py stage --system macos --arch arm64
python scripts/meow_build.py build dist/Meow-0.30.0-f3-windows-x64.zip
```

兼容的 Windows 和 Linux 安装可离线应用内核包。退出客户端及其后台后，把可信来源提供的 ZIP 摘要和安装资源目录传入安装命令。

```sh
python scripts/meow_build.py install <ZIP> --sha256 <SHA256> --resources <安装目录下的-resources>
```

更新校验整个 ZIP、内核、平台和架构，并在 Windows 上同时核对 Wintun。独立更新只替换内核、清单和配套许可证。Windows 已授权过的 TUN 助手会在下次启用 TUN 时核对新资源，并在需要时请求系统授权更新。缺少现代 Meow 清单或 Wintun 的旧 Windows 安装需先使用完整安装包修复。macOS 签名应用通过完整应用包更新，Android 的 Meow 随 APK 内嵌更新。

强制中断后如果资源目录保留 `.meow-update`，先退出客户端和后台，再通过完整安装包修复或从 `.meow-update/previous` 恢复成组资源，校验后移走事务目录。

## UI 预览与静态资源

持久安装官方 Slint Viewer 后运行：

```text
python3 scripts/preview-slint.py --dialogs --pairs
```

脚本直接加载正式 `.slint` 组件和演示数据。`--check` 检查语法，`--page` 和 `--theme` 可只预览选定页面和主题。默认输出目录为 `dist/slint-preview`，审阅时用 `--output` 把产物放到工作区外。

```sh
python3 scripts/preview-slint.py --check
python3 scripts/preview-slint.py --page settings --theme light --output /tmp/clash-slint-preview
```

`--protection-state off|active|checking|error` 可预览全局保护徽标与异常原因，桌面和 `--mobile --platform android` 共用；仅注入演示状态，不连接内核或改变网络。

`--notice "订阅更新失败：连接超时" --notice-error` 预览错误通知及诊断按钮，不设置 `--notice-error` 则为正常通知。正式诊断采集与原生文件保存仍需在各端验证；iOS 预览没有可用原生导出宿主。

整体界面的三种架构、几何字标、浅深主题及警告样式见[界面设计与审阅](../ui-design.md)。`--pages-only` 跳过自动附加的移动情境矩阵，适合只预览本次选定的页面。

使用仓库期间遵循[占用锁协议](../development.md#仓库占用锁)。静态检查与预览不等于编译、测试或真实交互验证。

图标、字体、国家名称及许可证属于必要资源；日常构建使用仓库成品。仅在维护资源时使用 `scripts/prepare-assets.py icons` / `countries`，不再生成国旗图集。图标源图保留于 `resources/icon-concepts`，Android 自适应图标使用生成后的 432px 前景图，第三方来源见各资源目录的说明。平台检测直接维护 Rust，必要的公开检测数据与 AGPL 来源说明统一位于 `resources/ip-check`，不再保留旧平台检测 `vendor` 或 Shell 生成工具。

## Markdown 与网页截图

`scripts/preview-page.py` 用无头 Chromium 把一个 Markdown 文档、本地 HTML 或指定网页导出为 PNG。首次在用户目录安装 Playwright、markdown-it-py 和浏览器，后续直接复用。Linux 主机还需 Chromium 系统库及能覆盖正文的字体，例如 Ubuntu 的 `fonts-noto-cjk`。

```sh
python3 -m venv ~/.local/share/peko/preview
~/.local/share/peko/preview/bin/python -m pip install 'playwright==1.65.0' 'markdown-it-py==4.3.0'
~/.local/share/peko/preview/bin/python -m playwright install chromium --only-shell
```

从仓库根目录运行。网页示例使用现有网站构建入口生成的 `website/dist/`。

```sh
~/.local/share/peko/preview/bin/python scripts/preview-page.py \
  docs/workflows/local-development.md --root . --full-page --output /tmp/peko-doc.png
python3 -B website/build.py --file-links
~/.local/share/peko/preview/bin/python scripts/preview-page.py \
  website/dist/index.html --width 1280 --height 900 --output /tmp/peko-home.png
```

网页默认截取整页长图，`--viewport-only` 只截首屏。Markdown 默认截首屏，使用 `--full-page` 可生成长图。`--theme dark` 设置浏览器深色偏好。Markdown 支持表格、代码块和本地图片。预览本地文件时，只加载 `--root` 范围内的文件，默认范围是输入文件所在目录。打开 `https://` 或 `http://` 网页时按正常网页方式加载资源。截图输出为新文件，可直接发送给维护者审阅。
