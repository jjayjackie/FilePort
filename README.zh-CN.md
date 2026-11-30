<div align="center">

<img src="./assets/icon.png" alt="FilePort 图标" width="96" height="96" />

# FilePort

**面向 [Paseo](https://paseo.sh) 的类 VS Code 文件资源管理器：免配对右键浮层菜单、返回上级目录、Paseo 原生多标签文件打开、SSH 拖拽上传，以及毫秒级一键在资源管理器/访达与终端中打开。**

[English](./README.md) · 简体中文

[![CI](https://github.com/jjayjackie/FilePort/actions/workflows/ci.yml/badge.svg)](https://github.com/jjayjackie/FilePort/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jjayjackie/FilePort)](https://github.com/jjayjackie/FilePort/releases)
[![Paseo](https://img.shields.io/badge/Paseo-%E2%89%A50.18.1-6e7bff)](https://paseo.sh)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](./LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/screenshots/explorer-zh-dark.png">
  <img alt="FilePort 类 VS Code 侧栏文件树、鼠标位置右键浮层菜单、上级目录面包屑与侧边直开编辑器" src="./assets/screenshots/explorer-zh-light.png" width="100%">
</picture>

<sub>界面预览使用合成示例数据。</sub>

</div>

## 核心功能

- 🖱️ **类 VS Code 右键浮层菜单（零弹窗、零配对）**：右键任意文件、文件夹或空白区，直接在鼠标位置弹出紧凑浮层菜单并附带右对齐快捷键提示（`Ctrl+Enter`、`Shift+Alt+R`、`Ctrl+X/C/V`、`Shift+Alt+C`、`F2`、`Del`、`Shift+Del`）——包含 **在侧边打开**、**打开方式…**、**在文件资源管理器/访达中显示**、**在集成终端中打开**、**在外部终端中打开**、**选择以进行比较 / 与已选文件比较**、**剪切 / 复制 / 粘贴**、**下载…**、**复制路径 / 相对路径**、**重命名…**、**移入回收站** 与 **永久删除**。
- ⚡ **免配对、免本机插件的一键桌面与 SSH 挂载直连**：本机工作区与已挂载的 SSH 工作区均开箱即用；与 VS Code Remote-SSH 一致，**连接远端 SSH 主机时只需在远端主机安装 FilePort，无需在本机再装一次插件，也无需任何配对码**！FilePort 会在后台预热本机桌面 Paseo 守护进程的挂载表（**SSHFS / macFUSE / FUSE-T / WinFsp / GVFS SFTP / SMB / NFS**）与 `~/.ssh/config` 别名，右键点击 **在文件资源管理器/访达中显示**、**打开方式…** 或 **在外部终端中打开** 时毫秒级（`<10ms`）丝滑直达，无卡顿、无弹窗、无页面跳转。如遇特殊挂载盘符，可在当前面板内原地快速绑定一次。
- 📝 **Paseo 原生多标签文件打开与文件对比**：双击任意文件（或按 `Enter` / `Ctrl+Enter`）直接调用 **Paseo 原生文件标签页**打开，支持同时打开多个文件而不互相覆盖（同时支持工作区上级目录中的文件），无多余自定义编辑器标签干扰；按需内置 **选择以进行比较** 统一差异视图。
- ⬆️ **可展开文件树与返回上级目录**：支持文件夹行内展开/折叠、行内重命名与新建文件/文件夹（无需输入弹窗），并通过向上按钮、`..` 行、逐段可点击路径面包屑与前进/后退历史自由突破工作区根目录。
- 📥 **桌面直接拖拽上传至 SSH 主机与打包下载**：直接拖入文件或嵌套文件夹（完整保留空目录及超过 100 项的大目录，精准投递到悬停文件夹或当前目录）或粘贴文件，经由 Paseo 插件 RPC 以 256 KiB 二进制分片（自动回退 192 KiB Base64）流式传输，附带增量 SHA-256 校验、原子防覆盖暂存与冲突解决；支持单文件下载与 POSIX `.tar` 目录打包下载。
- 🐚 **在集成终端与外部终端中精确打开**：一键在选中文件夹（或文件所在父目录）启动并聚焦 Paseo 集成终端，或打开本机外部终端 / SSH 终端。
- 🌐 **中英双语与原生主题**：完整支持简体中文与英文，严格使用 Paseo 原生浅色/深色主题令牌。

## 工作架构

```mermaid
flowchart LR
  UI["FilePort 文件树与侧边编辑器<br/>（右键浮层菜单 · 展开树 · 差异对比）"] -- "二进制 / Base64 RPC<br/>（256 KiB / 192 KiB 分片）" --> R["当前 Paseo 主机（本机或 SSH）<br/>授权根 · 文件 · 编辑 · 传输 · 回收站"]
  UI -- "免配对同窗口直连桥<br/>（desktop.info · desktop.execute）" --> L["本机桌面主机（自动检测）<br/>~/.ssh/config · 实时挂载 · 映射"]
  L -- "纯 argv execFile / 独立进程<br/>（实时挂载与路径边界复核）" --> OS["访达 / 文件资源管理器 / 默认应用<br/>外部终端与 SSH 终端"]
```

## 平台能力矩阵

| 能力 | 桌面端 / Web（本机主机） | 桌面端 / Web（远端 SSH 主机） | 移动端（iOS / Android） |
| --- | --- | --- | --- |
| 可展开文件树、返回上级目录与行内重命名/新建 | 完整支持 | 完整支持 | 完整支持 |
| Paseo 原生多标签文件打开与差异对比 | 完整支持 | 完整支持 | 完整支持 |
| 在集成终端中打开指定目录 | 完整支持 | 完整支持 | 完整支持 |
| 桌面拖拽 / 选择器上传与 `.tar` 下载 | 完整支持 | 完整支持 | 仅支持浏览与服务端管理 |
| 在访达 / 文件资源管理器中显示与打开方式 | 一键直达（免配对） | 一键自动匹配本机挂载（免配对） | — |
| 在外部终端中打开 | 一键打开本机终端 | 一键打开挂载目录或本机 `ssh -t` | — |

## 安装与使用

需要 Paseo **0.18.1+**，并在 **设置 → 插件 → 启用插件** 中开启插件支持。在需要浏览的目标主机上安装即可（浏览远端 SSH 主机时，仅在远端 SSH 主机安装 FilePort 即可直接右键打开本机文件资源管理器/访达与外部终端，无需在本机额外安装插件）：

```bash
paseo plugin add git:jjayjackie/FilePort
paseo --host <远端主机地址> plugin add git:jjayjackie/FilePort
```

在资源管理器侧栏点击 **`+`** 选择 **FilePort**，或按 <kbd>⌘K</kbd> / <kbd>Ctrl+K</kbd> 执行 **在资源管理器侧栏打开 FilePort**。常规本机工作区与已挂载的 SSHFS / macFUSE / FUSE-T / WinFsp / GVFS 工作区开箱即用，无需配对；如需自定义特殊挂载路径，可在 **设置 → FilePort** 中按需配置。

<details>
<summary>通过 Release 归档包离线安装</summary>

```bash
VERSION="0.1.0"
ARCHIVE="file-port-${VERSION}.tar.gz"
BASE_URL="https://github.com/jjayjackie/FilePort/releases/download/v${VERSION}"

curl -fsSLO "${BASE_URL}/SHA256SUMS.txt" &&
  curl -fsSLO "${BASE_URL}/${ARCHIVE}" &&
  grep "  ${ARCHIVE}\$" SHA256SUMS.txt | shasum -a 256 -c - &&
  mkdir -p ~/paseo-plugins &&
  tar -xzf "${ARCHIVE}" -C ~/paseo-plugins &&
  paseo plugin install ~/paseo-plugins/file-port &&
  paseo plugin ls
```

</details>

## 开发与 CI/CD

所有依赖安装、边界安全审计、资产与多语言校验、客户端/服务端 TypeScript 类型检查、ESLint、跨平台（Ubuntu Node 22/24、macOS、Windows）单元测试与双主机集成测试、Paseo 兼容 CJS 打包与真实运行时求值校验、阻断式依赖安全审计、CodeQL 扫描与发布归档均统一在 [GitHub Actions](./.github/workflows/ci.yml) 云端执行。

## 开源许可

[MIT](./LICENSE)。© 2026 jjayjackie.
