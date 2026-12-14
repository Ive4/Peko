---
version: 1
slug: "crates-client-ui-ui-pages-traffic-slint"
primary_target: "crates/client-ui/ui/pages/traffic.slint"
related_targets: ["crates/client-ui/ui/dialogs/app-dialog.slint","crates/client-ui/ui/models.slint","crates/client-ui/ui/state.slint","apps/desktop/src/application/traffic.rs"]
---

# Surface Brief: Desktop Traffic Statistics Page

- **Scope:** `crates/client-ui/ui/pages/traffic.slint` (with supporting detail drawer in `crates/client-ui/ui/dialogs/app-dialog.slint`, state/model properties in `crates/client-ui/ui/state.slint` and `crates/client-ui/ui/models.slint`, and presentation in `apps/desktop/src/application/traffic.rs`)
- **Visitor mode:** Operate
- **Audience & job:** Desktop proxy users auditing per-app, per-group, per-node, per-subscription, and per-host traffic consumption, verifying routing rules, and drilling down into individual traffic entries.
- **Constraints:** Inherit Clash of Rust's Linear-inspired `Theme` system (`palette.slint`), light/dark/seasonal theme packs, `Theme.text-scale` (80%-150%), `800x450` minimum to `950x700` default viewports, Claude protection read-only locks, truthful telemetry (no fabricated bars when totals/splits are absent), and existing `UiData` / `Intent` behavioral compatibility.

## Direction contract

THESIS: Collapse the four-row 21-button filter wall and flat metrics strip into a sharp, two-tier analytical workspace: a unified KPI & honest proxy/direct ratio header above a two-row segmented control bar and a scannable table with vector sort arrows and inline share bars, keeping the right-side drill-down drawer intact.

OWN-WORLD: Clash of Rust's Linear-inspired flat neutral surface hierarchy (`Theme.canvas`, `Theme.panel-fill`, `Theme.inset`, `Theme.subtle-line`), Azure default accent (`Theme.accent`, `Theme.accent-wash`, `Theme.primary`) paired with semantic `Theme.success` for upload/direct cues, `ListPanel` + `FormRow` grouped settings, `ChoiceBar` segmented controls, and Lucide 14-16px stroke icons.

STORY: Users immediately read total/proxied/direct volume, live speed, and real traffic split on landing; switch time range, scope, presets, and dimensions cleanly without horizontal overflow; scan dominant rows via real share bars; and click any row to inspect metrics and Top-N breakdowns in the upgraded right-side drawer.

FIRST VIEWPORT: When enabled, the viewport opens with the compact KPI summary card (5 live metrics + proxy/direct composition bar that stays complete on narrow screens), a streamlined 2-row filter/dimension bar (`ChoiceBar` for range and scope, compact preset `Select`, search field, sort `Select`, and 5 dimension toggles), and the rounded `Panel` data table immediately visible above the fold.

FORM: Streamlined KPI + 2-row segmented toolbar + full-width share-bar table with upgraded right-side drill-down drawer, pinned directly by user answers (A1+A2+A3) referencing `seed:777f1c1ccf973d51`.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance.
