# 统一插件与 Git 版本管理

Peko 提供统一的插件管理功能（桌面端左侧栏 **插件** 页面与 `peko-cli plugin` 命令），同时管理以下三类插件：

1. **浏览器扩展**（`browser_extension`，含 `manifest_version: 2|3`）：内置 [Peko-Chrome-Plugin](https://github.com/Ive4/Peko-Chrome-Plugin)（ID：`peko.chrome-extension`，别名 `chrome`）目录项，也支持任意自定义 Chrome / Edge 扩展仓库。
2. **订阅导入插件**（`import_plugin`，声明 `api_version: 2`）：详见[导入插件规范](import-plugins.md)，保留 SHA-256 审批机制与隔离凭据绑定。
3. **通用 Git 插件**（`generic`）：任意通过 Git 分发的辅助插件或工具目录（支持可选 `peko-plugin.json` 元数据）。

## 无 `.git` 快照存储机制

为避免在本地长期累积完整的 `.git` 对象历史与松散文件，Peko 采用 **仅保留当前版本快照 + 轻量 JSON 元数据** 的存储方式：

1. **版本发现（Git Smart HTTP）**：通过仓库的 `/info/refs?service=git-upload-pack` 接口探测远端默认分支、所有分支与标签（含附注标签解引用 `^{}`），并按优先级解析追踪目标：
   - **`latest`**（默认）：优先选择最新的稳定 SemVer 标签（跳过预发布标签）；若仓库没有标签，则追踪默认分支 `HEAD`。
   - **`branch` / `tag` / `commit`**：固定追踪指定分支、标签或提交哈希。
2. **只下载目标快照**：按目标提交或引用拉取平台压缩包（GitHub `codeload`、GitLab Archive、Gitea/Codeberg/Gitee Archive；桌面端通用 Git 仓库必要时经临时目录浅克隆后立即清理），安全校验路径、拒绝符号链接、显式剔除所有 `.git` 目录，并原子替换到固定本地目录。
3. **原地更新路径稳定**：浏览器扩展保存在 `<data_dir>/plugins/browser-extensions/<plugin_id>/`，更新或切换分支/标签后目录路径保持不变；Chrome / Edge 仅需在 `chrome://extensions/` 点击一次「重新加载」即可生效。

## 本地存储路径

| 用途 | 路径 |
| --- | --- |
| 版本追踪元数据（来源、追踪策略、当前与最新 commit SHA、可用分支/标签缓存） | `<data_dir>/plugins/registry.json` |
| 浏览器扩展当前快照（无 `.git`） | `<data_dir>/plugins/browser-extensions/<plugin_id>/` |
| 导入插件当前快照与审批记录（无 `.git`） | `<data_dir>/import-plugins/installed/<plugin_id>/` |
| 通用 Git 插件当前快照（无 `.git`） | `<data_dir>/plugins/packages/<plugin_id>/` |

## 常用 CLI 命令

```sh
# 安装内置 Chrome 伴侣扩展（仅保留当前最新版本文件）
peko-cli plugin install chrome

# 从 GitHub / GitLab / Codeberg / Gitee 或子目录安装并指定分支或标签
peko-cli plugin install Ive4/Peko-Chrome-Plugin --track latest
peko-cli plugin install https://github.com/owner/repo/tree/main/subdir --enable

# 查看已安装插件及当前版本状态
peko-cli plugin list [--kind all|import|browser|generic]

# 检查更新并原地更新到最新快照
peko-cli plugin check [PLUGIN_ID]
peko-cli plugin update [PLUGIN_ID] [--all] [--force] [--enable]

# 查看远端可用分支与标签，并切换版本（本地仍仅保留目标版本文件）
peko-cli plugin refs peko.chrome-extension
peko-cli plugin switch peko.chrome-extension v1.1.0 --track tag
peko-cli plugin switch peko.chrome-extension main --track branch
peko-cli plugin switch peko.chrome-extension --track latest

# 移除插件
peko-cli plugin remove peko.chrome-extension
```
