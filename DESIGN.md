# Peko 设计基线

[界面设计与审阅](docs/ui-design.md) · [Slint 组件](crates/client-ui/README.md) · [官网设计与维护](website/README.md#内容与设计)

## Overview

Peko 的核心任务是连接、选线、导入订阅和排查流量去向。界面优先让用户看到当前状态、找到可用操作，并在需要时展开完整信息。

- **主参考**：采用 Linear 的层级和对齐方法作为主参考，固定于 VoltAgent `awesome-design-md` 的 Linear 分析修订 `e06a96660396d741d0c106c8972172254dafbdc2`（[参考文件](https://github.com/VoltAgent/awesome-design-md/blob/e06a96660396d741d0c106c8972172254dafbdc2/design-md/linear.app/DESIGN.md)、[Linear 应用设计说明](https://linear.app/now/how-we-redesigned-the-linear-ui)）。
- **多端分工**：桌面与 Android 共用 [Slint 色板](crates/client-ui/ui/theme/palette.slint)与语义组件；官网独立采用蓝猫、像素铁路、本项目字标与 [CSS 变量](website/src/site.css)，首页保留内存区底部与终端区上下缘的像素抖动过渡（见[官网设计与维护](website/README.md#内容与设计)）；终端界面（TUI）以清晰的选中行、上下文操作提示和键盘路径表达同样的交互层级。

## Colors

日常外观由 [crates/client-ui/ui/theme/palette.slint](crates/client-ui/ui/theme/palette.slint) 集中管理，浅色、深色与内置/导入外观共用同一套语义变量。

### Neutral Surfaces & Ink

| 角色 | 浅色（Light） | 深色（Dark） | 用途 |
| --- | --- | --- | --- |
| `canvas` / `content-fill` | `#f5f5f7` | `#000000` | 主画布底色；Android 启动画布与首帧保持同色 |
| `sidebar` / `chrome-fill` | `#efeff2` | `#000000` | 侧栏与导航栏底色 |
| `surface` / `panel-fill` | `#ffffff` | `#0e0e10` | 主卡片与分组容器 |
| `glass-card` / `glass-card-hover` | `#ffffff` / `#f5f5f7` | `#141417` / `#1d1d21` | 普通按钮与交互卡片表面 |
| `inset` / `raised` | `#eaeaef` / `#ffffff` | `#070708` / `#18181b` | 分段槽、内嵌底色与次级抬升表面 |
| `chrome-active` / `chrome-hover` | `#ffffff` / `#e5e5ea` | `#161619` / `#101012` | 导航选中与悬停态 |
| `line` / `subtle-line` | `#dddde2` / `#ebebf0` | `#232327` / `#17171a` | 主边框与内部分隔线 |
| `ink` / `secondary` / `muted` | `#1d1d1f` / `#515156` / `#6e6e73` | `#f5f5f7` / `#a1a1a6` / `#7e7e85` | 主文字、辅助说明与占位/弱化文字 |

### Accents (6 Presets, Preserving Saved Index 0–5)

文本/图标强调色（`accent`）与主按钮实心填充（`primary`）分离，确保浅深色下小号文字与白字主按钮均满足 [WCAG 2.2 AA 4.5:1](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html)：

| 索引 | 名称 | 浅色 `accent` / `primary` / `wash` | 深色 `accent` / `primary` / `wash` |
| --- | --- | --- | --- |
| `0`（默认） | 晴蓝（Azure） | `#0062c4` / `#0066cc` / `#ebf4ff` | `#54a6ff` / `#096ee5` / `#0d2038` |
| `1` | 靛蓝（Indigo） | `#3b4cd4` / `#3f51dc` / `#eef0ff` | `#8e9aff` / `#515fd4` / `#161a36` |
| `2` | 紫色（Purple） | `#743ae6` / `#743ae6` / `#f3ecff` | `#c4b0ff` / `#7c4dff` / `#201736` |
| `3` | 玫红（Rose） | `#be185d` / `#be185d` / `#fdf0f6` | `#f992c7` / `#c9246c` / `#2e1222` |
| `4` | 琥珀（Amber） | `#a64d08` / `#a64d08` / `#fef4e6` | `#f5be4f` / `#b5560a` / `#291c0b` |
| `5` | 石墨（Graphite） | `#48484f` / `#3a3a40` / `#efeff2` | `#d1d1d6` / `#52525b` / `#1e1e22` |

### Semantic Status

状态色独立于强调色，不被用户强调色覆盖，并搭配文字、图标或形状差异（如运行实心点 / 停止空心环）：

- `success` / `success-wash`：浅色 `#167940` / `#e8f7ee`，深色 `#3dd67a` / `#0b2316`
- `warning` / `warning-wash`：浅色 `#9e4f06` / `#fef5e6`，深色 `#f5ba45` / `#241b0a`
- `danger` / `danger-wash`：浅色 `#c82626` / `#fdecec`，深色 `#ff6961` / `#2b1214`

**The Flat Surface Rule.** 日常浅深色外观使用纯平实色表面（`content-fill = canvas`、`chrome-fill = sidebar`、`panel-fill = surface`、`primary-fill = primary`、`glass-highlight = transparent`），不叠加背景渐变或顶边玻璃高光；仅节日外观与[主题包](docs/ui-theme-extensions.md#主题包)允许使用主题包定义的渐变与插画。

## Typography

- **随包字体**：正文使用 `Source Han Sans CN`，搭配 `Noto Color Emoji` 彩色字形回退（桌面软件渲染器与 Android Skia 均保持节点/订阅原文不改写）。
- **桌面字阶**（支持 `80%–150%` `text-scale`）：标题 `16px`（`font-weight: 600`）、正文与按钮 `15px`、辅助信息与紧凑标签 `13px`。
- **移动字阶**：正文 `16sp`、辅助信息 `13sp`，按 Android 系统 SP 换算处理无障碍缩放；大字号下优先换行或降列，不截断关键操作。

## Layout

- **对齐与间距**：各页沿同一对齐线组织侧栏、页头、工具栏、内容和详情。间距集中在 `Theme`：`card-padding 16px`、`home-card-padding 12px`、`page-gap 12px`、`content-gap 8px`、`section-gap 20px`、`dialog-padding 24px`、`dialog-gap 16px`。
- **响应式与稳定性**：桌面默认 `950×700`、最小 `800×450`，无独立顶部标题栏，侧栏宽 `216px`（手动收起或 `< 880px` 为 `60px`）。视口与字号决定网格断点，等宽列填满可用区域，末行保持列宽；节点名称、协议徽章和主题装饰不参与列宽计算。
- **移动与平板安全区**：移动端常规触控区至少 `48px`；平板框架背景与分隔线延伸至系统安全区，内容按安全区避让。桌面和 Android 独立主题页以等宽卡片展示首页缩略图（跟随系统左浅右深，宽屏单卡上限 `208px`，大字号可提升至单列所需宽度，手机单列铺满）。

## Elevation & Depth

- **浅色层级**：纯白卡片（`#ffffff`）置于 `#f5f5f7` 画布之上，搭配 `1px` 细边框（`#dddde2`）与极轻中性黑投影（`#0000000b`–`#00000018`）；弹窗与浮层使用柔和深影（`#00000022`）及 `#00000040` 遮罩。
- **深色层级**：画布与侧栏采用纯黑 `#000000`，通过阶梯表面明度（`#0e0e10 → #141417 → #18181b`）与清晰细边框（`#232327` / `#17171a`）建立层次。常规卡片、选中导航与切换条在深色模式下**不使用投影**（`transparent`），仅弹出菜单、对话框与浮层保留深色投影（`#00000080`–`#00000090`）与 `#000000a6` 遮罩。

## Shapes

- **圆角阶梯**：模态弹窗与严重通知 `20px`、普通 `Panel` 卡片 `18px`、下拉弹层 `12px`、导航项 `10px`、按钮与输入框 `9px`、紧凑窗口/侧栏图标按钮 `8px`、徽章与开关胶囊取 `height / 2`。
- **装饰裁切**：内置外观与主题包装饰保持原始比例并在组件既有区域内等比裁切（如桌面首页节日插画始终在连接卡原有背景内裁切），避开文字、焦点与触控区域。

## Components

- **Buttons & Controls**：桌面常规控件高度 `>= 36px`（`max(36px, body-size * 1.5 + 10px)`）。关键操作使用 `primary` 主按钮（白字配 `primary` 实色底），同类/次要操作使用较低强调的普通或 `quiet` 按钮；当前选择、键盘焦点、悬停、禁用、处理中与错误均在组件内显式表达。
- **Headers & Status**：桌面页头至少 `54px`，可收起内核状态文字仅保留几何状态灯与完整无障碍名称，关闭按钮位于状态灯右侧；移动端页头保留标题与内核状态同行，大字号允许标题换行但保持状态与返回可见。
- **Lists, Toolbars & Feedback**：代理与订阅共用工具栏对齐和按钮层级；连接、规则与日志保持可纵向扫读的列表，详细字段进入右侧抽屉或详情页。处理进度、校验结果和错误使用已有状态栏、固定页脚或浮层，不改变工具栏与视口尺寸，长消息单行省略并通过无障碍文本与错误详情提供完整内容。

## Do's and Don'ts

### Do
- **Do** 通过 [palette.slint](crates/client-ui/ui/theme/palette.slint) 语义变量取色，确保浅深色、6 组强调色与主题包同步生效。
- **Do** 在相同窗口尺寸、字号与数据下使用真实 Slint 组件或浏览器渲染审查改动，覆盖桌面浅深色、窄屏大字号、平板安全区及官网双语布局。

### Don't
- **Don't** 在日常浅深色界面重新引入背景渐变、顶边玻璃高光（`glass-highlight`）或深色模式常规卡片投影。
- **Don't** 用强调色覆盖成功/警告/错误状态色，或在窄屏/大字号下缩小移动端 `48px` 触控区换取列数。

详细尺寸、交互与检阅方法见[界面设计与审阅](docs/ui-design.md)。
