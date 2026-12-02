<p align="center">
  <img src="./assets/icon.png" alt="Folder" width="112" height="112" />
</p>

<h1 align="center">Folder</h1>

<p align="center">
  面向 <strong>Paseo</strong> 的类 VS Code 文件资源管理器 — 原生多标签打开、并排对比、跨主机传输、全系统剪切板直贴（<code>Win+V</code> / macOS / Linux）、默认终端与 <code>pwsh 7</code> 外部/SSH 终端及免配对本机挂载。
</p>

<p align="center">
  <a href="./README.md">English</a> · <strong>简体中文</strong> · <a href="./docs/USER_GUIDE.zh-CN.md">使用指南</a> · <a href="./RELEASE_NOTES.md">版本说明</a>
</p>

<p align="center">
  <a href="https://github.com/jjayjackie/Folder/actions/workflows/ci.yml"><img src="https://github.com/jjayjackie/Folder/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Paseo-%3E%3D0.18.1-0ea5e9" alt="Paseo >= 0.18.1" />
  <img src="https://img.shields.io/badge/Plugin_ID-folder-0284c7" alt="Plugin ID: folder" />
  <img src="https://img.shields.io/badge/License-MIT-10b981" alt="License: MIT" />
</p>

---

**Folder** 是面向 **Paseo**（`>= 0.18.1`）打造的类 VS Code 文件资源管理器插件。将原生多标签文件打开、全工作区并排对比、返回上级目录、跨工作区/跨主机文件传输、树内与桌面拖拽、全系统剪切板直贴（`Win+V` / macOS / Linux）、多平台集成/外部/SSH 终端以及免配对本机挂载直达整合进 Paseo 资源管理器侧栏。

## 界面预览

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/screenshots/explorer-zh-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/screenshots/explorer-zh-light.png" />
    <img src="./assets/screenshots/explorer-zh-dark.png" alt="Folder 文件资源管理器界面预览" width="100%" />
  </picture>
</p>

## 核心亮点

| 能力模块 | 体验说明 |
| --- | --- |
| **多色图标、树引导线与智能路径栏** | 按文件后缀与目录语义区分的彩色矢量图标、垂直目录树缩进引导线、超长路径自动 `…` 中间折叠下拉与点击编辑路径跳转、`..` 上级目录行、前进/后退历史、当前目录即时过滤与递归搜索。 |
| **原生多标签、自动跟随与全屏对比** | 双击文件或「在侧边打开」直接调用 Paseo 原生多标签编辑器；开启「自动跟随当前打开文件」开关自动定位当前标签页；右键「选择以进行比较」→「与所选文件进行比较」在独立工作区标签页中并排/统一对比，内置字符级差异高亮与差异块跳转。 |
| **集成终端、外部终端与 SSH 终端** | 「在集成终端中打开」完整保留 macOS `zsh`（`ZDOTDIR`）集成、原生支持 Windows UNC 路径、兼容嵌套/工作区外目录并通过服务端私有状态通道校验启动（不受 `clear`/`cls` 影响）。「在外部终端中打开」与「打开 SSH 终端」均遵循本机默认终端与默认 Shell — Windows 自动解析 Windows Terminal `settings.json` 启动 **`pwsh 7.x`**（回退 PowerShell），macOS 支持 Terminal/iTerm2/Ghostty/WezTerm，Linux 自动适配系统终端。 |
| **免配对自动挂载与精简右键菜单** | 自动发现 SMB、SSHFS、macFUSE、FUSE-T、WinFsp、GVFS 挂载（含 Windows 11 非管理员实时挂载验证），即使本机未安装 Folder 也能直达。右键菜单去重为单一「在文件资源管理器/访达中显示」（`Shift+Alt+R`），且在主机已有挂载映射后自动隐藏「配置本机挂载路径…」（随时可在设置中修改）。 |
| **跨工作区 / 跨主机传输** | 同主机不同工作区走极速服务端复制/移动；跨不同 Paseo 主机自动走 SHA-256 分块流式传输，并提供覆盖 / 保留两者 / 跳过冲突策略。 |
| **全场景拖拽操作** | 树内条目可拖拽到任意文件夹、`..` 上级行或另一个工作区/主机面板（悬停折叠目录 550 ms 自动展开），亦支持桌面直接拖入文件或文件夹上传。 |
| **全系统剪切板直接粘贴** | 按 `Ctrl+V` / `Cmd+V` 或右键「粘贴」，直接接收 **Windows Win+V 剪切板历史**、资源管理器、macOS 访达、微信、飞书、预览、CleanShot 及 Linux Wayland/X11 剪切板中的文件、文件夹、截图与文本。 |
| **安全隔离、回收站与自动迁移** | 显式只读/读写根目录授权、防符号链接越界校验、原子落盘、仅属主可访问的私有存储、插件独立回收站，并自动无缝迁移旧版 `file-port` / `vela` 数据。 |

## 系统架构

```mermaid
flowchart LR
  subgraph UI["Paseo 桌面 / Web 客户端 (index.client.tsx)"]
    Tree["Folder 资源管理器面板\n目录树 · 拖拽 · 浮层右键 · Win+V/系统剪切板"]
    NativeTabs["Paseo 原生多标签编辑器\n与全工作区文件对比"]
    LocalFallback["本机免装插件回退通道\n(local-desktop.ts)"]
  end

  subgraph DesktopDaemon["本机桌面宿主（可选安装 Folder）"]
    MountDisc["自动挂载发现\nSMB · SSHFS · WinFsp · macFUSE · GVFS"]
    DesktopExec["访达 / 资源管理器 · 默认外部/SSH 终端\n(Windows Terminal / pwsh 7) · 剪切板暂存"]
  end

  subgraph RemoteDaemon["工作区 / SSH 远端宿主 (index.server.ts)"]
    Roots["RootManager\n只读/读写授权与私有目录排除"]
    FS["FsOps & TrashManager\n原子操作 · 跨工作区读写"]
    Transfers["TransferManager 与终端状态通道\n分块上传 · Tar 打包下载 · 启动状态校验"]
  end

  Tree -->|双击 / 侧边打开| NativeTabs
  Tree -->|类型安全 Paseo RPC| Roots
  Roots --> FS
  Roots --> Transfers
  Tree -->|本机已装插件时直连 RPC| DesktopExec
  Tree -->|本机未装插件时自动回退| LocalFallback
  DesktopExec --> MountDisc
```

## 快速开始

从 GitHub 一键安装到 Paseo：

```bash
paseo plugin add git:jjayjackie/Folder
```

或下载 GitHub Release 发布的安装包（`.tar.gz` / `.zip`）离线安装：

```bash
paseo plugin add /path/to/folder-0.1.0.tar.gz
```

启用后：
1. 在任意本机或 SSH 工作区的左侧资源管理器中点击 **Folder** 图标（或通过命令中心执行 **在资源管理器侧栏打开 Folder**）。
2. 双击文件即可在 Paseo 原生编辑器中多标签打开，也可开启工具栏的 **自动跟随当前打开文件** 开关。
3. 右键任意文件/目录即可使用 **在文件资源管理器/访达中显示**、**在集成终端中打开**、**在外部终端中打开 / 打开 SSH 终端**、**文件对比**、**粘贴**、**剪切/复制** 或 **下载**（未映射远端主机时同时显示 **配置本机挂载路径…**）。

> 从早期 `file-port` 或 `vela` 版本升级？Folder 首次启动会自动检测并无损迁移 `$PASEO_HOME/plugin-data/vela` 或 `$PASEO_HOME/plugin-data/file-port` 下的授权记录、挂载映射、主机标识与回收站数据。

## 平台兼容性

| 操作系统 | 浏览与集成终端 | 桌面显示、外部终端与 SSH 终端 | 自动挂载发现 | 系统剪切板粘贴 |
| --- | --- | --- | --- | --- |
| **macOS** | 完整支持（兼容 `zsh` `ZDOTDIR`） | Finder + Terminal / iTerm2 / Ghostty / WezTerm | macFUSE、FUSE-T、SMB、NFS | 访达、预览、微信、飞书、CleanShot、浏览器 |
| **Windows** | 完整支持（原生支持 UNC 路径） | 文件资源管理器 + **Windows Terminal（`pwsh 7.x` / PowerShell）** / Git Bash | WinFsp / SSHFS-Win、非管理员 SMB（`Z:\`、UNC） | **Win+V 历史记录**、资源管理器、截图工具、浏览器 |
| **Linux** | 完整支持（兼容 POSIX Shell） | `xdg-open` / 系统文件管理器 + 桌面终端 | SSHFS、GVFS、SMB、NFS | Wayland（`wl-paste`）与 X11（`xclip`） |

## 文档导航

- [使用与配置指南（简体中文）](./docs/USER_GUIDE.zh-CN.md) — 快捷键一览、集成/外部/SSH 终端（`pwsh 7`）、免配对自动挂载、跨工作区/跨主机传输、拖拽交互、Win+V / macOS 剪切板粘贴、根目录授权与回收站策略。
- [User & Operator Guide (English)](./docs/USER_GUIDE.md)
- [插件市场简介（中文）](./OVERVIEW.zh-CN.md) / [Paseo Registry Overview](./OVERVIEW.md)
- [版本发布说明](./RELEASE_NOTES.md)

## 开源协议

MIT © [jjayjackie](https://github.com/jjayjackie/Folder)
