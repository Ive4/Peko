# Product

<!-- impeccable:product-schema 1 -->

## Platform

adaptive

## Users

- Primary users: technical and everyday proxy users who want a fast, low-memory native proxy client on desktop (Windows, macOS, Linux) and mobile (Android), plus engineers operating headless or SSH environments via TUI/CLI.
- Core jobs: import and maintain subscriptions, select and test proxy nodes, control routing and proxy takeover modes (System Proxy, TUN, PAC, per-app routing), diagnose connectivity and exit-region issues, and lock down network state safely when needed.

## Product Purpose

Peko (maintained in this repository as the Ive4 / Meow-rs `0.7.6-f*` maintenance fork of `Fu021/Clash-of-Rust`) provides a native, cross-platform proxy client built on Rust, Slint, and Meow-rs. Success means users can immediately see real runtime and proxy state, switch routes or takeover methods with low friction, troubleshoot traffic and DNS/region issues with trustworthy evidence, and keep memory and idle overhead low across GUI, TUI, CLI, and mobile.

## Positioning

- Native Rust + Slint + Meow-rs architecture rather than Electron/WebView desktop wrappers: closing the GUI releases the renderer process while the shared daemon and core continue running in the tray/background.
- One shared desktop daemon serving native GUI, mouse/keyboard TUI, and `peko-cli` CLI (including headless/SSH servers and `peko-cli agent guide` for AI-assisted operations), paired with an Android native VPN client sharing core business logic and Meow-rs.
- Integrated operational diagnostics and safety controls: built-in IP/service/AI region checks, Claude Protection lockdown (pinned node, TUN, proxy DNS, rule enforcement, anomaly interception, clean restore on disable), independent System Proxy / TUN / PAC controls, per-app routing, `age`-encrypted subscriptions, and structured diagnostic export.

## Operating Context

- Desktop hosts: Windows (x64, ARM64), Linux (DEB/RPM x64/ARM64, Arch x64), and macOS 14+ (Intel, Apple Silicon). Desktop GUI and renderer run as separate processes over a versioned local protocol (`crates/desktop-protocol`); the local controller binds only to localhost with a random secret.
- Mobile and companion surfaces: Android 8.0+ (ARM64, ARMv7, x86_64) via native VPN service + Slint UI; iOS Slint UI prototype (native host placeholder); HarmonyOS H1 local candidate (unsigned ARM64 build verified, device/traffic acceptance pending); independent bilingual static product website in `website/` (`https://ive4.github.io/Peko/`, built with Python stdlib and deployed via GitHub Pages).
- Daily workflows: tray node switching and live speed display, background autostart, single-instance handoff, subscription import/update/source/global-override editing, rule drag-reordering and draft apply/discard, scheduled updates (subscriptions, Geo data, PAC, app updates), and local/remote backup.

## Capabilities and Constraints

- Strict platform compilation boundaries: desktop builds/tests must never compile mobile hosts/UI, and mobile builds/tests must never compile desktop hosts/UI; shared models and reusable UI components communicate through host-agnostic properties/callbacks.
- Bilingual zh-CN and English support across GUI, TUI, CLI, Android, Windows installer, and `website/`; translate display text only — never translate protocol keys, settings identifiers, subscription/node/group raw names, or raw external error details.
- Transactional data safety: failed subscription, Geo, PAC, or app updates must preserve existing data, latency results, and running state; drafts and confirmation dialogs protect unsaved edits and destructive actions; real proxy/TUN tests run only in disposable environments.
- No fabricated telemetry or claims: never show stale rates as live speed when the core is stopped, never invent region flags/names for nodes, never synthesize usage bars when structured quota metadata is absent, and never present static preview fixtures as real network measurements.
- Licensing and provenance: original code is `GPL-3.0-only`; RegionRestrictionCheck-derived IP check code retains `AGPL-3.0-only` (`resources/ip-check/SOURCE.md`); `Meow-rs` is `MIT`; FlClash Android bridge and Slint are used under `GPL-3.0`; third-party notices live in `resources/THIRD-PARTY-NOTICES.txt`.
- Explicitly undecided / open product areas:
  - iOS native runtime host remains a placeholder (UI prototype only).
  - HarmonyOS H1 signed installation, app visibility, and on-device traffic acceptance remain pending.
  - Fork release cadence and upstream sync boundaries between `Ive4/Peko` (`0.7.6-f*`) and `Fu021/Clash-of-Rust` are maintained per release decision.

## Brand Commitments

- Name: **Peko** (`peko-cli` CLI binary; fork versioning `<base>-f<rev>`, e.g., `0.7.6-f0`).
- Voice and copy: concise, factual, task-oriented bilingual (zh-CN / English) copy; surface prerequisites, risks, and recovery paths directly in UI notices, keeping tutorials and reference examples in the documentation site (`https://ive4.github.io/Peko/guide`).
- Binding brand assets: geometric wordmark paths (`crates/client-ui/ui/components/brand.slint`, `resources/icons/wordmark-light.svg`, `resources/icons/wordmark-dark.svg`), app icon (`resources/icons/app.png`), bundled fonts and Noto Color Emoji (`resources/fonts/SOURCE.md`), optional seasonal appearance assets (`resources/appearance/README.md`), and website blue-cat / rural-railway illustrations (`website/src/art/README.md`).

## Evidence on Hand

- Measured memory benchmarks (`v0.7.5`, Ubuntu 22.04 x64 Release, 100 nodes / 5 groups / 1,000 rules, idle): GUI home 58.26 MiB RSS (48.70 MiB client PSS, 97.00 MiB total PSS with core); tray-only after closing GUI 24.29 MiB RSS (19.21 MiB client PSS, 67.35 MiB total PSS); pure CLI daemon 16.69 MiB RSS (13.02 MiB client PSS, 56.35 MiB total PSS) — recorded in `README.md` and `website/src/content/memory.json` (GitHub Actions run `47666287682`).
- Verified release/platform coverage tables (`README.md`, `website/src/content/releases.json`), real Slint component previews and PTY terminal captures (`website/src/content/screenshots.json`, `website/src/content/terminal.json`), and authoritative behavior docs under `docs/`.
- Absences future work must not fabricate: no user testimonials, no unmeasured cross-platform memory/throughput claims, no paid pricing/SaaS claims, and no live network proof from offline preview fixtures.

## Product Principles

1. **Truthful state over decoration**: show real runtime, takeover, error, and diagnostic state honestly, with explicit recovery paths and zero fake metrics.
2. **Low-friction daily operation**: keep core actions (connect, switch node, import subscription, inspect traffic) immediately reachable without redundant chrome or unnecessary modal detours.
3. **One core, native everywhere**: share business logic and daemon state cleanly while respecting each platform's native windowing, touch, keyboard, and permission expectations.
4. **Safe, reversible changes**: preserve drafts, guard destructive/network-locking operations behind clear states, and roll back cleanly on failure.
5. **Evidence-backed craft**: validate changes on real components, representative sizes, and isolated builds before claiming readiness.

## Accessibility & Inclusion

- Contrast: WCAG 2.2 AA minimum `4.5:1` for normal text (including compact button labels); semantic states pair color with non-color cues (labels, icons, or shape differences).
- Scaling and layout: desktop supports `80%–150%` text scaling down to `800×450` minimum window size; Android follows system SP accessibility font scaling; mobile interactive targets maintain at least `48px` touch height without shrinking targets to preserve column count.
- Input and motion: full keyboard navigation, visible focus rings, `Escape` / Android Back dismissal hierarchy, proper IME preedit handling, screen-reader `accessible-role`/`accessible-label` coverage on icon-only and status controls, and respect for system reduced-motion preferences.
