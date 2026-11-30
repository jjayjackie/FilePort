<p align="center">
  <img src="./assets/icon.png" alt="Folder" width="112" height="112" />
</p>

<h1 align="center">Folder</h1>

<p align="center">
  面向 <strong>Paseo</strong> 的类 VS Code 文件资源管理器 — 原生多标签打开、跨主机传输、全场景拖拽、全系统剪切板直贴（<code>Win+V</code> / macOS / Linux）与免配对本机挂载。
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

**Folder** 是面向 **Paseo**（`>= 0.18.1`）打造的类 VS Code 文件资源管理器插件。将原生多标签文件打开、返回上级目录、跨工作区/跨主机文件传输、树内与桌面拖拽、全系统剪切板直贴（`Win+V` / macOS / Linux），以及免配对本机挂载直达整合进 Paseo 资源管理器侧栏。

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
| **多色图标、树引导线与智能路径栏** | 按文件后缀与目录语义区分的彩色矢量图标、垂直目录树缩进引导线、超长路径自动 `…` 中间折叠下拉与点击直接编辑路径跳转、`..` 上级目录行、前进/后退历史与递归搜索。 |
| **原生多标签与自动跟随聚焦** | 双击文件或「在侧边打开」直接调用 Paseo 原生多标签编辑器；工具栏与设置页内置「自动跟随当前打开文件」开关，切换右侧标签页时左侧目录树自动定位并高亮对应文件。 |
| **全工作区并排文件对比** | 右键「选择以进行比较」→「与所选文件进行比较」在 Paseo 主工作区打开独立全尺寸对比标签页，支持并排/统一视图切换、行内字符级高亮、折叠未变更代码、差异块跳转与左右交换。 |
| **跨工作区 / 跨主机传输** | 同主机不同工作区走极速服务端复制/移动；跨不同 Paseo 主机自动走 SHA-256 分块流式传输并支持冲突策略。 |
| **全场景拖拽操作** | 树内条目可拖拽到任意文件夹、`..` 上级行或另一个工作区/主机面板（悬停折叠目录 550 ms 自动展开），亦支持桌面直接拖入上传。 |
| **全系统剪切板直接粘贴** | 按 `Ctrl+V` / `Cmd+V` 或右键「粘贴」，直接接收 **Windows Win+V 剪切板历史**、资源管理器、macOS 访达、微信、飞书、预览、CleanShot 及 Linux Wayland/X11 剪切板中的文件、文件夹、截图与文本。 |
| **免配对自动挂载映射** | 自动发现并固化 SMB、SSHFS、macFUSE、FUSE-T、WinFsp、GVFS 挂载映射；右键「在访达/文件资源管理器中显示」与「在外部终端中打开」零配对直达，即使本机未安装 Folder 插件也可直接使用。 |
| **安全隔离与可靠恢复** | 显式只读/读写根目录授权、防符号链接越界校验、原子落盘、幂等操作回执、插件独立回收站，并自动无缝迁移旧版 `file-port` / `vela` 私有数据。 |

## 系统架构

```mermaid
flowchart LR
  subgraph UI["Paseo 桌面 / Web 客户端 (index.client.tsx)"]
    Tree["Folder 资源管理器面板\n目录树 · 拖拽 · 浮层右键 · Win+V/系统剪切板"]
    NativeTabs["Paseo 原生多标签编辑器"]
    LocalFallback["本机免装插件回退通道\n(local-desktop.ts)"]
  end

  subgraph DesktopDaemon["本机桌面宿主（可选安装 Folder）"]
    MountDisc["自动挂载发现\nSMB · SSHFS · WinFsp · macFUSE · GVFS"]
    DesktopExec["访达 / 资源管理器 / 外部终端\n+ 系统剪切板暂存"]
  end

  subgraph RemoteDaemon["工作区 / SSH 远端宿主 (index.server.ts)"]
    Roots["RootManager\n只读/读写授权与私有目录排除"]
    FS["FsOps & TrashManager\n原子操作 · 跨工作区读写"]
    Transfers["TransferManager\n分块上传 · Tar 打包下载 · 剪切板直贴"]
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
2. 双击文件即可在 Paseo 原生编辑器中多标签打开。
3. 右键任意文件/目录即可使用 **在文件资源管理器/访达中显示**、**在外部终端中打开**、**粘贴**、**剪切/复制**、**下载** 及 **配置本机挂载路径…**。

> 从早期 `file-port` 或 `vela` 版本升级？Folder 首次启动会自动检测并无损迁移 `$PASEO_HOME/plugin-data/vela` 或 `$PASEO_HOME/plugin-data/file-port` 下的授权记录、挂载映射、主机标识与回收站数据。

## 平台兼容性

| 操作系统 | 浏览与传输 | 桌面显示与外部终端 | 自动挂载发现 | 系统剪切板粘贴 |
| --- | --- | --- | --- | --- |
| **macOS** | 完整支持 | Finder + Terminal / iTerm2 / Ghostty / WezTerm | macFUSE、FUSE-T、SMB、NFS | 访达、预览、微信、飞书、CleanShot、浏览器 |
| **Windows** | 完整支持 | 文件资源管理器 + Windows Terminal / PowerShell / Git Bash | WinFsp / SSHFS-Win、SMB（`Z:\`、UNC） | **Win+V 历史记录**、资源管理器、截图工具、浏览器 |
| **Linux** | 完整支持 | `xdg-open` / 系统文件管理器 + 终端 | SSHFS、GVFS、SMB、NFS | Wayland（`wl-paste`）与 X11（`xclip`） |

## 文档导航

- [使用与配置指南（简体中文）](./docs/USER_GUIDE.zh-CN.md) — 快捷键一览、免配对自动挂载、跨工作区/跨主机传输、拖拽交互、Win+V / macOS 剪切板粘贴、根目录授权与回收站策略。
- [User & Operator Guide (English)](./docs/USER_GUIDE.md)
- [插件市场简介（中文）](./OVERVIEW.zh-CN.md) / [Paseo Registry Overview](./OVERVIEW.md)
- [版本发布说明](./RELEASE_NOTES.md)

## 开源协议

MIT © [jjayjackie](https://github.com/jjayjackie/Folder)
