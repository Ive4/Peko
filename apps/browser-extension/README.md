# Peko Companion 浏览器扩展

面向 Chrome、Edge 等 Chromium 内核浏览器的 Peko 配套扩展（Manifest V3）。不接管浏览器 `chrome.proxy` 设置，通过 Native Messaging（`org.peko.browser`）直接与本机 Peko 后台通信，用于在浏览器内查看当前网页的真实代理去向，并动态调整单站点或子资源的分流规则。

## 功能概览

- **当前网站代理诊断**：展示当前标签页域名与主域名、实时连接/历史记录/规则匹配判定（代理 / 直连 / 拦截）、逐跳策略链路与实际出口节点、命中规则及是否命中自定义覆写、PAC 直连绕过提示。
- **动态调整单站点规则**：按主域名（`DOMAIN-SUFFIX`）、精确主机（`DOMAIN`）或 `IP-CIDR` 一键设为默认、直连、拦截或任意 Peko 策略组/节点，自动写入当前活跃订阅的自定义规则并热重载内核，同时清理旧连接与可选自动刷新标签页。
- **本页子域名与连接明细**：观测当前标签页加载的第三方/子资源域名及其请求异常标记，支持针对子域名单独分流与逐条断开活跃连接。
- **策略组与规则管理**：在弹窗内切换全局模式（规则 / 全局 / 直连）、展开选择节点、触发策略组测速，以及管理当前订阅的自定义网站规则。
- **Claude 保护与外观同步**：开启 Claude 保护时保持只读并锁定修改操作；浅深色、6 组强调色与中英文界面自动同步 Peko 设置。

## 本地安装与启用

### 方式一：Peko 桌面端一键引导（推荐）

1. 打开 Peko 桌面客户端，进入 **设置 → 常规 → 浏览器扩展**。
2. 点击 **安装浏览器扩展**：
   - Peko 会自动释放随附的扩展文件到本机数据目录、注册 Chrome / Edge Native Messaging 桥接（`org.peko.browser`）、复制插件目录路径到剪贴板，并在你的浏览器中自动打开扩展管理页（`chrome://extensions/` 或 `edge://extensions/`）。
3. 在刚打开的浏览器扩展页面中按页面提示操作：
   - 打开右上角 **开发者模式**
   - 点击左上角 **加载已解压的扩展程序**
   - 在弹出的文件夹选择框地址栏直接粘贴已复制的插件目录路径并选择文件夹即可（界面内也提供「复制目录路径」与「打开插件目录」按钮随时再次获取）。

### 方式二：命令行手动注册

1. 编译或使用带有浏览器桥接支持的 `peko-cli`，在终端注册 Native Messaging Host：

```sh
peko-cli browser install
```

2. 打开 Chrome `chrome://extensions/`（或 Edge `edge://extensions/`），开启右上角「开发者模式」。
3. 点击「加载已解压的扩展程序」，选择仓库中的 `apps/browser-extension` 目录。
   - 本扩展在 [manifest.json](manifest.json) 中固定了公钥，正常加载后的扩展 ID 为 `jgonhmgkjekheeflnnfdkajkahhilfbl`，与 `peko-cli browser install` 默认允许的来源一致。
   - 若因自定义修改导致扩展 ID 发生变化，可执行 `peko-cli browser install --extension-id <你的32位扩展ID>`。

常用管理命令：

```sh
peko-cli browser status     # 查看 Native Host 清单与浏览器注册状态
peko-cli browser uninstall  # 清理已注册的清单与注册表项
```

## 权限与边界

- 扩展声明 `tabs`、`nativeMessaging`、`webRequest`、`storage` 与 `<all_urls>`（仅只读观察标签页请求域名及失败状态），**不声明也不修改 `proxy` 权限**，避免与 Peko 的系统代理、TUN 或 PAC 冲突。
- Peko 内核与宿主通信仍严格遵循本机认证控制端点的安全边界，不额外开启公网或本地 HTTP 接口。

## 验证

```sh
node --test apps/browser-extension/tests/extension.test.mjs
```
