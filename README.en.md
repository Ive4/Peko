<p align="center">
  <img src="resources/icons/app.png" width="80" height="80" alt="Peko icon">
</p>
<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="resources/icons/wordmark-dark.svg">
    <img src="resources/icons/wordmark-light.svg" width="160" alt="Peko">
  </picture>
</h1>

<p align="center">
  <a href="README.md" lang="zh-CN">简体中文</a>
</p>
<p align="center">Native UI · Command line · Per-app routing · Network diagnostics</p>
<p align="center">
  <a href="https://github.com/Ive4/Peko/releases/latest"><img src="https://img.shields.io/github/v/release/Ive4/Peko?label=stable&amp;color=2b9b78" alt="Latest stable release"></a>
  <a href="https://github.com/Ive4/Peko/releases"><img src="https://img.shields.io/github/v/release/Ive4/Peko?include_prereleases&amp;sort=date&amp;label=latest&amp;color=c77d45" alt="Latest release, including pre-releases"></a>
  <a href="https://github.com/Ive4/Peko/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Ive4/Peko/ci.yml?branch=main&amp;label=CI" alt="CI status for the main branch"></a>
  <a href="https://github.com/Ive4/Peko/releases"><img src="https://img.shields.io/github/downloads/Ive4/Peko/total?label=downloads&amp;color=577cad" alt="Total downloads across all releases"></a>
</p>
<p align="center">
  <a href="https://ive4.github.io/Peko/en/"><img src="resources/icons/website-button-en.svg" width="176" height="44" alt="Project website — features and downloads"></a>
  <a href="https://ive4.github.io/Peko/en/download"><img src="resources/icons/download-button-en.svg" width="136" height="44" alt="Download the installer for your platform and architecture"></a>
</p>

Peko (formerly Clash of Rust) is a native proxy client built with **Rust, Slint, and Meow-rs**. The desktop GUI, TUI, and `peko-cli` command line share a backend. Android uses the same Meow source through its system VPN.

The table lists supported installs and tested environments for **stable release 0.7.5**.

| Platform | Supported installs | Tested environments |
| --- | --- | --- |
| Windows | x64 / ARM64 | Windows Server 2025 (x64), Windows 11 (x64 / ARM64) |
| Linux | DEB and RPM (x64 / ARM64), native Arch (x64) | Ubuntu 20.04+, Debian, Linux Mint, Pop!_OS, Zorin OS, Fedora, openSUSE, Arch Linux |
| macOS | 14+, Intel / Apple Silicon | macOS 15.7.9 (Intel), 26.7.2 (Apple Silicon) |
| Android | 8.0+, ARM64 / ARMv7 / x86_64 | Android 8.0 through 16 (11 x86_64 emulator versions) |

The [local HarmonyOS H1 candidate](apps/harmonyos/README.md) imports local Clash YAML and can route all apps, only selected apps, or all except selected apps through the system VPN. The unsigned ARM64 build with SDK 26 has been verified. Standard developer-signed installation, application visibility, and traffic on a phone are pending.

## Features

| Feature | What you can do |
| --- | --- |
| 🖥️ Native interface | English and Simplified Chinese, light and dark themes, accent colors, grid and list views, and layouts for phones and tablets. |
| ⌨️ Terminal and command line | Run headless on Windows, Linux and macOS, including over SSH. The TUI supports keyboard navigation, clicks and scrolling. |
| 📱 Per-app routing | Include or exclude Android apps. Android 10+ can assign an app to a direct connection, policy group, or node. |
| 🌐 Network diagnostics | Check exit IPs and connectivity to GitHub, AI services, and streaming platforms. Filter, rerun, and export reports. |
| 🛡️ Claude protection | Check region, DNS, WebRTC, and project configuration. Protection locks node and network changes, enables TUN and encrypted DNS, and blocks anomalous connections. Disabling it restores settings. |
| 📦 Bundled resources and updates | Builds from this source tree include Meow-rs and Geo data. Update checks default to stable releases and can include prereleases. Downloads show progress and can be canceled. The client verifies installer SHA256, and Android prompts for installation approval. |
| ⚙️ Everyday use | Switch nodes and view speeds in the tray. Supports autostart, a single instance, and window position recall. Closing the window ends the UI process. DNS overrides let you manage Fake-IP and exclusions. |
| 📝 Profile source and overrides | View original or runtime profile YAML. A global override shares rule providers and prepend or append rules across profiles, editable on desktop, Android, TUI, and CLI. |

## Interface Preview

Desktop component previews and an actual terminal frame from an isolated test of the 0.7.5 stable release.

| Home screen, light theme | Home screen, dark theme |
| --- | --- |
| [![Home screen, light theme](website/src/assets/app-home-en.png)](website/src/assets/app-home-en.png) | [![Home screen, dark theme](website/src/assets/app-home-en-dark.png)](website/src/assets/app-home-en-dark.png) |

| TUI home screen |
| :---: |
| [![TUI home screen](docs/images/tui-en-0.7.5.png)](docs/images/tui-en-0.7.5.png) |

## Installation and Usage

The table links to stable version 0.7.5. Find `.sha256` files and other versions on the [download page](https://ive4.github.io/Peko/en/download) and in [GitHub Releases](https://github.com/Ive4/Peko/releases).

| Platform | Installers and download counts |
| --- | --- |
| Windows | [![Windows Setup x64](docs/releases/badges/windows-x64.svg)][windows-x64] [![Windows x64 downloads](https://img.shields.io/github/downloads/Ive4/Peko/v0.7.5/Clash-of-Rust-0.7.5-windows-x64-setup.exe?label=downloads&displayAssetName=false)][windows-x64]<br>[![Windows Setup ARM64](docs/releases/badges/windows-arm64.svg)][windows-arm64] [![Windows ARM64 downloads](https://img.shields.io/github/downloads/Ive4/Peko/v0.7.5/Clash-of-Rust-0.7.5-windows-arm64-setup.exe?label=downloads&displayAssetName=false)][windows-arm64] |
| Linux | [![Linux DEB x64](docs/releases/badges/linux-x64.svg)][linux-deb-x64] [![Linux DEB x64 downloads](https://img.shields.io/github/downloads/Ive4/Peko/v0.7.5/Clash-of-Rust-0.7.5-linux-amd64.deb?label=downloads&displayAssetName=false)][linux-deb-x64]<br>[![Linux DEB ARM64](docs/releases/badges/linux-arm64.svg)][linux-deb-arm64] [![Linux DEB ARM64 downloads](https://img.shields.io/github/downloads/Ive4/Peko/v0.7.5/Clash-of-Rust-0.7.5-linux-arm64.deb?label=downloads&displayAssetName=false)][linux-deb-arm64]<br>[![Linux RPM x64](docs/releases/badges/linux-rpm-x64.svg)][linux-rpm-x64] [![Linux RPM x64 downloads](https://img.shields.io/github/downloads/Ive4/Peko/v0.7.5/Clash-of-Rust-0.7.5-linux-x86_64.rpm?label=downloads&displayAssetName=false)][linux-rpm-x64]<br>[![Linux RPM ARM64](docs/releases/badges/linux-rpm-arm64.svg)][linux-rpm-arm64] [![Linux RPM ARM64 downloads](https://img.shields.io/github/downloads/Ive4/Peko/v0.7.5/Clash-of-Rust-0.7.5-linux-aarch64.rpm?label=downloads&displayAssetName=false)][linux-rpm-arm64]<br>[![Linux Arch pkg x64](docs/releases/badges/linux-arch-x64.svg)][linux-arch-x64] [![Linux Arch x64 downloads](https://img.shields.io/github/downloads/Ive4/Peko/v0.7.5/Clash-of-Rust-0.7.5-linux-x86_64.pkg.tar.zst?label=downloads&displayAssetName=false)][linux-arch-x64] |
| macOS | [![macOS DMG Apple Silicon](docs/releases/badges/macos-arm64.svg)][macos-arm64] [![macOS Apple Silicon downloads](https://img.shields.io/github/downloads/Ive4/Peko/v0.7.5/Clash-of-Rust-0.7.5-macos-arm64.dmg?label=downloads&displayAssetName=false)][macos-arm64]<br>[![macOS DMG Intel x64](docs/releases/badges/macos-x64.svg)][macos-x64] [![macOS Intel x64 downloads](https://img.shields.io/github/downloads/Ive4/Peko/v0.7.5/Clash-of-Rust-0.7.5-macos-x64.dmg?label=downloads&displayAssetName=false)][macos-x64] |
| Android | [![Android APK ARM64](docs/releases/badges/android-arm64.svg)][android-arm64] [![Android ARM64 downloads](https://img.shields.io/github/downloads/Ive4/Peko/v0.7.5/Clash-of-Rust-0.7.5-android-arm64.apk?label=downloads&displayAssetName=false)][android-arm64] (most phones and tablets)<br>[![Android APK ARMv7](docs/releases/badges/android-armv7.svg)][android-armv7] [![Android ARMv7 downloads](https://img.shields.io/github/downloads/Ive4/Peko/v0.7.5/Clash-of-Rust-0.7.5-android-armv7.apk?label=downloads&displayAssetName=false)][android-armv7]<br>[![Android APK x64](docs/releases/badges/android-x64.svg)][android-x64] [![Android x64 downloads](https://img.shields.io/github/downloads/Ive4/Peko/v0.7.5/Clash-of-Rust-0.7.5-android-x64.apk?label=downloads&displayAssetName=false)][android-x64] |

[windows-x64]: https://github.com/Ive4/Peko/releases/download/v0.7.5/Clash-of-Rust-0.7.5-windows-x64-setup.exe
[windows-arm64]: https://github.com/Ive4/Peko/releases/download/v0.7.5/Clash-of-Rust-0.7.5-windows-arm64-setup.exe
[linux-deb-x64]: https://github.com/Ive4/Peko/releases/download/v0.7.5/Clash-of-Rust-0.7.5-linux-amd64.deb
[linux-deb-arm64]: https://github.com/Ive4/Peko/releases/download/v0.7.5/Clash-of-Rust-0.7.5-linux-arm64.deb
[linux-rpm-x64]: https://github.com/Ive4/Peko/releases/download/v0.7.5/Clash-of-Rust-0.7.5-linux-x86_64.rpm
[linux-rpm-arm64]: https://github.com/Ive4/Peko/releases/download/v0.7.5/Clash-of-Rust-0.7.5-linux-aarch64.rpm
[linux-arch-x64]: https://github.com/Ive4/Peko/releases/download/v0.7.5/Clash-of-Rust-0.7.5-linux-x86_64.pkg.tar.zst
[macos-arm64]: https://github.com/Ive4/Peko/releases/download/v0.7.5/Clash-of-Rust-0.7.5-macos-arm64.dmg
[macos-x64]: https://github.com/Ive4/Peko/releases/download/v0.7.5/Clash-of-Rust-0.7.5-macos-x64.dmg
[android-arm64]: https://github.com/Ive4/Peko/releases/download/v0.7.5/Clash-of-Rust-0.7.5-android-arm64.apk
[android-armv7]: https://github.com/Ive4/Peko/releases/download/v0.7.5/Clash-of-Rust-0.7.5-android-armv7.apk
[android-x64]: https://github.com/Ive4/Peko/releases/download/v0.7.5/Clash-of-Rust-0.7.5-android-x64.apk

On Windows, run the installer. On Linux, choose a DEB, RPM or native Arch package for your distribution and follow the [installation steps](https://ive4.github.io/Peko/en/download#linux). On macOS, drag the app from the DMG to Applications. On Android, install the APK and approve the first VPN connection. You can add a toggle to Quick Settings.

Open the app, import a subscription on the Subscriptions page, and select a node on the Proxies page. From Home, enable System Proxy or TUN. On Android, connect to the VPN from Home.

Upgrades preserve subscriptions and settings. The Windows uninstaller keeps data by default and offers an option to delete it. If Defender raises an alert, use PowerShell's `Get-FileHash` to compare the installer with the published SHA256. Pause installation if the hash differs or the alert remains unresolved.

## Command Line

Desktop installers include `peko-cli`. Run `peko-cli` in an interactive terminal to open the terminal interface, `peko-cli start` to start the backend, and `peko-cli help` for available commands. On servers, run `peko-cli proxy tun` to enable TUN. The first use may require system authorization.

When working with an AI agent, ask it to run `peko-cli agent guide` first. The Windows installer adds `peko-cli` to PATH by default. On macOS, launch the app once from Applications to configure PATH for your user. Open a new login shell to run `peko-cli`.

## Memory Usage

Measured on **0.7.5** using a release build on Ubuntu 22.04 x64 with Xvfb/X11. The profile had 100 nodes, 5 policy groups and 1,000 rules. Proxying and scheduled latency checks were off, and there was no application traffic. Values in MiB are observed 10-second peaks while the interface is open and resident readings about 60 seconds into each background scenario.

| Scenario | Client RSS | Client PSS | Combined client and core PSS |
| --- | ---: | ---: | ---: |
| GUI home screen | 58.26 | 48.70 | 97.00 |
| GUI closed, tray still running | 24.29 | 19.21 | 67.35 |
| GUI closed after 20 reopen cycles | 25.55 | 20.47 | 72.76 |
| First open of the TUI home screen | 30.64 | 15.72 | 59.08 |
| TUI exited after browsing pages | 17.39 | 13.73 | 60.32 |
| TUI exited after 20 reopen cycles | 17.10 | 13.43 | 63.36 |
| Headless CLI backend running | 16.69 | 13.02 | 56.35 |

Client columns include the backend and any open GUI or TUI. The combined column adds the core. Closing the GUI or exiting the TUI ends the interface process. The backend and core keep running, and their combined PSS stays above the headless CLI baseline.

Other pages and quick-rule scenarios follow.

| Scenario | Client RSS | Client PSS | Combined client and core PSS |
| --- | ---: | ---: | ---: |
| Proxy groups collapsed | 58.88 | 49.32 | 101.53 |
| Node search | 65.53 | 55.96 | 108.89 |
| Back to the home screen after searching | 61.02 | 51.46 | 104.39 |
| Home screen with all five quick rules enabled | 58.32 | 48.69 | 115.86 |

RSS counts shared pages in full. PSS counts a proportional share. These are short Linux measurements. Actual usage varies with device, configuration and traffic. [Raw 0.7.5 benchmark results](https://github.com/Ive4/Peko/actions/runs/47666287682).

## Building and Packaging

### Local Build

Install Rust 1.100.1, Python 3.11+, and your platform's native tools. For Windows, follow the [GNU toolchain instructions](docs/workflows/local-development.md#windows-gnu). Linux needs C/C++ tools, pkg-config, and development libraries for GLib, Fontconfig/FreeType, XKB, and Wayland/X11. macOS uses the Xcode Command Line Tools. On macOS and Linux, run these commands from the repository root.

```sh
python3 scripts/prepare-resources.py
cargo build --target-dir target/desktop -p peko -p peko-desktop-ui -p peko-cli -p peko-tun-launcher --bins --locked
```

Desktop binaries go into `target/desktop/debug/`. Core and Geo resources go into `bundle/`. Keep the desktop host and UI executable in the same directory.

See the [HarmonyOS H1 build and verification guide](apps/harmonyos/README.md#构建未签名-arm64-hap) for the toolchain and candidate core.

### GitHub Actions

[CI](https://github.com/Ive4/Peko/actions/workflows/ci.yml) builds and verifies six desktop targets and three Android ABIs. Open **Artifacts** on the successful run and download the `package-*` archive for your platform. It contains the installer and `.sha256` file. **Publish Release** can reuse those artifacts to verify the installers in `check_only` mode.

## Contributing

Use the [issue forms](https://github.com/Ive4/Peko/issues/new/choose) to report problems or suggest improvements. To report a failure, export diagnostics from the error notification or Logs page, or run `peko-cli diagnose --output peko-diagnose.json`. Review the JSON before attaching it to the form. AI-assisted PRs are welcome. Run the applicable local checks before submitting.

Find detailed usage and development material in the [documentation index](docs/README.md).

## Acknowledgements

Special thanks to the original author [@Fu021](https://github.com/Fu021) for creating and open-sourcing [Fu021/Clash-of-Rust](https://github.com/Fu021/Clash-of-Rust) (GPL-3.0). This project builds upon the upstream repository's architecture, client UI, background runtime, and cross-platform packaging infrastructure.

## License

Original code uses [GPL-3.0-only](LICENSE). IP checks reused or derived from RegionRestrictionCheck retain [AGPL-3.0-only](resources/ip-check/SOURCE.md). The combined distribution follows section 13 of GPLv3 and AGPLv3, including offering complete corresponding source to remote network users where applicable. Meow-rs uses the MIT license. The FlClash bridge used on Android and Slint use GPL-3.0. See the [third-party notices](resources/THIRD-PARTY-NOTICES.txt) for source details.
