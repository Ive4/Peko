# 导入插件规范（Import Plugin Protocol v2）

本文档定义 `Peko` 的导入插件接口契约（`api_version: 2`）、隔离会话模型与全端接入行为。外部项目按本规范提供 `manifest.json` 与 `entry.js`，即可将自定义订阅协议、面板账号登录态、站点识别码或非标准配置格式转换为标准 Clash Meta YAML，并交由 `Peko` 全面接管后续管理。

> 本协议从 v1 直接升级至 `api_version: 2`（`SUPPORTED_API_VERSION = 2`），不兼容旧 `api_version: 1` 清单。

## 设计边界

1. **插件只做导入与按需拉取，管理权 100% 归 Peko**：插件产出标准 Clash Meta YAML（或标准远程订阅 URL）后即退出。订阅切换、源码查看、订阅扩展、自定义规则、规则集库、全局覆写、备份恢复与 Meow 内核运行均由各端宿主原生管理。
2. **启用前强制获取新配置（可选生命周期）**：声明 `lifecycle.before_activate = true` 的插件订阅，每次激活配置或建立代理/VPN 连接前都会触发插件的 `before_activate` 事件拉取最新 YAML，不默认沿用旧缓存；拉取失败或登录态失效时中止激活，避免携带过期凭据触发服务端风控。
3. **隔离会话与凭据保护**：插件的 `secret` 输入字段与 `session` 会话态按订阅单独隔离存储，不写入 YAML、不回显到 UI 表单或配置列表，也不进入订阅源码或诊断导出。编辑与诊断仅使用脱敏视图 `ProfilePluginBindingView`（公开字段、已保存凭据键名集合、是否存在缓存会话）。
4. **受控网络与审批机制**：插件运行在独立 QuickJS 沙箱中，无法直接访问文件系统或发起裸网络请求；所有 HTTP 请求由宿主校验 `allowed_hosts` 与 `https_only` 后代发，并复用多路线下载器。安装或文件摘要变更后须经用户批准/启用方可运行。

---

## 插件目录结构

一个插件包是一个包含 `manifest.json` 与入口脚本的目录：

```text
my-importer/
├── manifest.json   # 清单（api_version: 2）、匹配规则、动态表单与网络权限
└── entry.js        # QuickJS 入口脚本，导出同步 resolve(ctx)
```

资源上限：
- `manifest.json` + `entry.js` 合计不超过 **1 MiB**。
- 单次 `resolve(ctx)` 调用：堆上限 **32 MiB**、栈上限 **512 KiB**、单步 CPU 超时 **150 ms**。
- 单次宿主代发 HTTP 响应正文上限 **10 MiB**。

---

## 清单契约：`manifest.json`（Protocol v2）

```json
{
  "api_version": 2,
  "id": "example.panel-importer",
  "name": "示例面板导入",
  "version": "0.2.0",
  "description": "按导入模式分层填写面板账号、登录态、一键链接或直连 YAML",
  "entry": "entry.js",
  "match": {
    "schemes": ["example"],
    "url_prefixes": ["https://install.example.invalid/clash?"]
  },
  "lifecycle": {
    "before_activate": true
  },
  "input": {
    "enabled": true,
    "label": "一键导入链接",
    "placeholder": "https://install.example.invalid/clash?...",
    "description": "粘贴服务商提供的一键导入链接",
    "required": true,
    "visible_when": { "field": "import_mode", "equals": "link" }
  },
  "fields": [
    {
      "key": "import_mode",
      "label": "导入方式",
      "type": "select",
      "required": true,
      "default": "panel_login",
      "options": [
        { "value": "panel_login", "label": "面板账号密码登录" },
        { "value": "link", "label": "一键导入链接" }
      ]
    },
    {
      "key": "panel_url",
      "label": "面板 API 地址",
      "type": "text",
      "required": true,
      "placeholder": "https://panel.example.invalid",
      "visible_when": { "field": "import_mode", "in": ["panel_login"] }
    },
    {
      "key": "password",
      "label": "账号密码",
      "type": "secret",
      "required": true,
      "visible_when": { "field": "import_mode", "equals": "panel_login" }
    },
    {
      "key": "override_url",
      "label": "覆盖下载地址（可选）",
      "type": "secret",
      "advanced": true,
      "visible_when": { "field": "import_mode", "equals": "panel_login" }
    }
  ],
  "permissions": {
    "network": {
      "allowed_hosts": ["*input-host*", "api.example.invalid"],
      "https_only": true,
      "max_requests": 4
    }
  }
}
```

### 顶层字段

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `api_version` | `number` | 是 | 固定为 `2`。 |
| `id` | `string` | 是 | 插件唯一标识，仅允许 ASCII 字母、数字、`.`、`-`、`_`，长度 1～64，不得包含路径分隔符或 `..`。 |
| `name` | `string` | 是 | 显示名称（非空，≤ 128 字节）。 |
| `version` | `string` | 是 | 版本字符串（非空，≤ 64 字节）。 |
| `description` | `string` | 否 | 插件用途简述（≤ 512 字节）。 |
| `entry` | `string` | 否 | 入口脚本文件名，默认 `"entry.js"`，必须是同目录纯文件名。 |
| `match.schemes` | `string[]` | 否 | 自动匹配的 URL scheme 列表（小写，不含 `://`）。 |
| `match.url_prefixes` | `string[]` | 否 | 自动匹配的 URL 前缀列表（包括 `https://` 前缀；粘贴标准导入地址时优先于通用 HTTP 订阅下载匹配）。 |
| `lifecycle.before_activate` | `boolean` | 否 | 默认 `false`。设为 `true` 时，激活或建立 VPN/代理前会触发 `before_activate` 拉取最新 YAML，失败即中止启用。 |
| `input` | `RawInputSpec` | 否 | 控制表单中 `raw_input` 原始输入框的显隐、文案、必填性与条件联动。 |
| `fields` | `FieldSpec[]` | 否 | 声明式表单字段，供桌面端、移动端、HarmonyOS、CLI 与 TUI 统一校验并渲染。 |
| `permissions.network.allowed_hosts` | `string[]` | 否 | 白名单域名，支持精确域名、`*.example.invalid`、`*input-host*`（自动允许 `raw_input` 及字段中 HTTPS URL 的主机名）或 `*`。 |
| `permissions.network.https_only` | `boolean` | 否 | 默认 `true`。 |
| `permissions.network.max_requests` | `number` | 否 | 单次事件允许发起的 HTTP 请求次数上限，默认 `1`，最大 `8`。 |

### `RawInputSpec` 字段（`input`）

| 属性 | 类型 | 说明 |
| --- | --- | --- |
| `enabled` | `boolean` | 是否允许输入 `raw_input`，默认 `true`。未声明 `input` 时按旧逻辑在声明了 `match` 规则时显示。 |
| `label` | `string` | 原始输入标签。 |
| `placeholder` | `string` | 占位提示。 |
| `description` | `string` | 补充说明（≤ 512 字节）。 |
| `required` | `boolean` | 当 `raw_input` 可见时是否必填，默认 `false`。 |
| `visible_when` | `FieldCondition` | 按其他表单字段值动态控制显示与校验。 |

### `FieldSpec` 字段（`fields[]`）

| 属性 | 类型 | 说明 |
| --- | --- | --- |
| `key` | `string` | 字段键名（非空，唯一，字母/数字/`_`/`-`）。 |
| `label` | `string` | 展示标签（非空）。 |
| `type` | `"text" \| "secret" \| "checkbox" \| "select"` | 字段控件与存储类型；`secret` 自动隔离保存、界面不回显，编辑时留空沿用旧值或显式清除。 |
| `required` | `boolean` | 在当前可见条件下是否必填，默认 `false`。 |
| `placeholder` | `string` | 可选占位提示。 |
| `description` | `string` | 字段下方说明文本（≤ 512 字节）。 |
| `default` | `string` | 默认值；对 `select` 默认选中（要求存在于 `options`），对 `checkbox` 为 `"true"` / `"false"`。 |
| `options` | `{ value: string, label: string }[]` | 仅当 `type === "select"` 时提供，至少包含 1 个不重复选项。 |
| `advanced` | `boolean` | 设为 `true` 时折叠归入「高级选项」分组（若当前可见必填项全在高级项中或全为高级项则自动展开）。 |
| `visible_when` | `FieldCondition` | 条件表达式 `{ field, equals?, in? }`。 |

### `FieldCondition` 联动规则（`visible_when`）

- `{ "field": "import_mode", "equals": "panel_login" }`：仅当 `import_mode === "panel_login"` 时显示并校验。
- `{ "field": "import_mode", "in": ["panel_login", "panel_token"] }`：当 `import_mode` 属于所列取值之一时显示并校验。
- `visible_when` 引用的目标 `field` 必须已声明在 `fields` 中；被条件隐藏的字段不参与必填校验，且表单提交时不会携带（以减少无关敏感凭据暴露）。

---

## 运行时契约：`entry.js`

入口脚本定义同步函数 `resolve(ctx)`，宿主按状态机驱动执行：

```ts
interface ResolveContext {
  event: "import" | "refresh" | "before_activate" | "reauth";
  phase: "init" | "after_http";
  raw_input: string | null;
  fields: Record<string, string>;      // 公开字段与本机隔离 secret 字段
  session: Record<string, any> | null; // 持久化的隔离会话态
  state: any;                          // 同一次事件 fetch 透传的临时状态
  step: number;                        // 已完成的 HTTP 请求次数（初始为 0）
  now_unix: number;                    // 当前 UTC 秒级时间戳
  response: null | {
    status: number;
    url: string;
    headers: Record<string, string>;
    body_text: string | null;
    body_base64: string;
  };
  http_error: string | null;
}
```

### 事件约定

| `ctx.event` | 触发时机 | 插件行为要求 |
| --- | --- | --- |
| `"import"` | 初次导入订阅 | 可返回 YAML 或 `subscription_url`（返回 URL 时转为普通订阅解耦）。 |
| `"refresh"` | 用户手动或定时更新订阅 | 必须返回标准 YAML，失败返回 `error` 或 `reauth_required`。 |
| `"before_activate"` | 切换激活订阅、连接 VPN/启动内核前 | 必须返回标准 YAML；若会话/凭据失效需返回 `reauth_required` 中止启用。 |
| `"reauth"` | 用户在「重新认证」界面保存更新凭据后 | **不得优先复用已失效的旧 `session`**；应使用当前更新的凭据或新 Token 重新建立会话并拉取最新 YAML。 |

### 返回动作 `Action`

- `fetch`：`{ action: "fetch", request: { method, url, headers, body }, state }`
- `result`：`{ action: "result", yaml, name?, usage?, warnings?, session? }` 或（仅 `import`）`{ action: "result", subscription_url, name? }`
  - `session` 省略保留原会话，设为对象替换会话，设为 `null` 清空会话。
- `reauth_required`：`{ action: "reauth_required", message, clear_session }`
  - `clear_session: true` 会清空已保存的 `session`；宿主将在错误提示条渲染「重新认证」快捷按钮，点击后直接进入对应订阅的重新认证流程，认证成功后自动重试先前失败的激活/连接操作。
- `error`：`{ action: "error", message }`

---

## 全端能力与 CLI 联调

1. **桌面端**：
   - **新增订阅**：支持在「链接 / 文件」与「使用插件」间切换；选择插件后自动渲染 `input`、`select`、`text`、`secret`、`checkbox`、条件联动及可折叠「高级选项」；支持拖拽或输入 `schemes` / `https://` `url_prefixes` 自动识别匹配的已启用插件。
   - **插件管理**：列出插件元信息、校验状态与 `before_activate` 标识，支持从本地目录或 GitHub 安装、启停、删除，及一键「导入订阅」预选跳转至新增弹窗。
   - **编辑与重新认证**：在「编辑订阅」或错误提示条点击「重新认证」时回显脱敏公开字段（敏感字段留空保留旧值或点击「清除凭据」），支持「仅保存」「保存并刷新」或「保存并重新认证」。
2. **移动端（Android / iOS Slint UI）与 HarmonyOS**：
   - 提供与桌面一致的插件管理页、新增订阅插件模式、动态表单与 `reauth_required` 重新认证闭环，并在激活订阅或发起 VPN/内核连接前自动执行 `before_activate` 检查。
   - HarmonyOS 通过原生 FFI（`pluginAction`）统一管理本地插件目录，在单槽位 `imported` 上执行导入、编辑、重新认证与 VPN 连接前 `before_activate`，当用户改用本地 YAML 导入时自动清理旧插件绑定。
3. **CLI 与 TUI**：
   - CLI：`peko-cli plugin install|list|enable|disable|remove|test|import`、`peko-cli profile add <SOURCE>`（含 `https://` `url_prefixes` 自动匹配）、`peko-cli profile edit-plugin <ID> [--name ...] [--input ...] [--clear-input] [--fields-json ...] [--clear-secret KEY ...] [--refresh] [--reauth]`。
   - TUI：内置插件目录页、动态导入表单与重新认证操作视图。

---

## 存储路径

- 统一 Git 插件版本注册表：`<data_dir>/plugins/registry.json`（见[统一插件与 Git 版本管理](plugins.md)）。
- 插件包与审批记录：`<data_dir>/import-plugins/installed/<plugin_id>/`（`manifest.json`、`entry.js`、`approval.json`）。
- 订阅插件绑定与隔离会话：`<data_dir>/import-plugins/bindings/<profile_id>.json`（`plugin_id`、`raw_input`、`public_fields`、隔离 `secret_fields` 与 `session`；删除订阅或覆盖为普通本地配置时自动清理）。
