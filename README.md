<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/banner-en-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/banner-en-light.png" />
    <img src="./assets/banner-en-dark.png" alt="Vela — VS Code-grade File Explorer for Paseo" width="100%" />
  </picture>
</p>

<p align="center">
  <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a> · <a href="./docs/USER_GUIDE.md">User Guide</a> · <a href="./RELEASE_NOTES.md">Release Notes</a>
</p>

<p align="center">
  <a href="https://github.com/jjayjackie/FilePort/actions/workflows/ci.yml"><img src="https://github.com/jjayjackie/FilePort/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Paseo-%3E%3D0.18.1-0ea5e9" alt="Paseo >= 0.18.1" />
  <img src="https://img.shields.io/badge/Plugin_ID-vela-6366f1" alt="Plugin ID: vela" />
  <img src="https://img.shields.io/badge/License-MIT-10b981" alt="License: MIT" />
</p>

---

**Vela** is a VS Code-style File Explorer plugin for **Paseo** (`>= 0.18.1`). It brings native multi-tab file opening, parent directory traversal, cross-workspace & cross-host file transfer, drag-and-drop, universal OS clipboard paste (`Win+V`, macOS, Linux), and zero-touch local mount Reveal & Terminal integration directly into Paseo's Explorer sidebar.

## Preview

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/screenshots/explorer-en-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/screenshots/explorer-en-light.png" />
    <img src="./assets/screenshots/explorer-en-dark.png" alt="Vela Explorer UI Preview" width="100%" />
  </picture>
</p>

## Highlights

| Capability | What You Get |
| --- | --- |
| **Explorer & Parent Navigation** | Clickable breadcrumbs, `..` parent row, Back/Forward history, recent directories, hidden dotfile preference sync, instant filter, and recursive search. |
| **Native Multi-Tab Opening** | Double-click or right-click **Open to the Side** opens files directly in Paseo's native multi-tab editor—multiple files stay open side by side. |
| **Cross-Workspace & Cross-Host Transfer** | Cut, copy, and paste files or folders across workspaces on the same host (fast server-side op) or across separate Paseo hosts (chunked SHA-256 streaming). |
| **Full Drag-and-Drop** | Drag tree rows onto folders, `..`, or across workspace/host panels with 550 ms hover auto-expand, plus external desktop file/folder drop uploads. |
| **Universal OS Clipboard Paste** | Press `Ctrl+V` / `Cmd+V` or right-click **Paste** from **Windows Win+V Clipboard History**, Explorer, macOS Finder, WeChat, Feishu, Preview, CleanShot, or Linux Wayland/X11. |
| **Zero-Touch Local Mounts** | Automatically discovers and saves SMB, SSHFS, macFUSE, FUSE-T, WinFsp, and GVFS mount mappings—Reveal in Finder/Explorer and Open External Terminal work with zero pairing codes, even when Vela is only installed on the remote SSH host. |
| **Safety & Resilience** | Explicit Read-Only / Read-Write root grants, symlink escape guards, atomic writes, idempotent op receipts, plugin-managed Trash, and automatic migration from legacy `file-port` data directories. |

## Architecture

```mermaid
flowchart LR
  subgraph UI["Paseo Desktop / Web Client (index.client.tsx)"]
    Tree["Vela Explorer Panel\nTree · DnD · Floating Menu · Win+V / OS Clipboard"]
    NativeTabs["Paseo Native Multi-Tab Editor"]
    LocalFallback["Zero-Local-Plugin Desktop Bridge\n(local-desktop.ts)"]
  end

  subgraph DesktopDaemon["Local Desktop Host (Optional Vela)"]
    MountDisc["Auto Mount Discovery\nSMB · SSHFS · WinFsp · macFUSE · GVFS"]
    DesktopExec["Reveal & External Terminal\n+ OS Clipboard Stager"]
  end

  subgraph RemoteDaemon["Workspace / SSH Host (index.server.ts)"]
    Roots["RootManager\nRO/RW Grants & Exclusions"]
    FS["FsOps & TrashManager\nAtomic Ops · Cross-Workspace"]
    Transfers["TransferManager\nChunked Uploads · Tar Downloads · Clipboard Paste"]
  end

  Tree -->|Double-click / Open to Side| NativeTabs
  Tree -->|Typed Paseo RPCs| Roots
  Roots --> FS
  Roots --> Transfers
  Tree -->|Direct RPC if local Vela installed| DesktopExec
  Tree -->|Auto fallback if local Vela absent| LocalFallback
  DesktopExec --> MountDisc
```

## Quick Start

Install Vela directly into Paseo from GitHub:

```bash
paseo plugin add git:jjayjackie/FilePort
```

Or install from a release archive (`.tar.gz` / `.zip` attached to GitHub Releases):

```bash
paseo plugin add /path/to/vela-0.1.0.tar.gz
```

Once enabled:
1. Open any local or SSH workspace in Paseo and click the **Vela** icon in the Explorer sidebar (or press Command Center → **Open Vela in Explorer**).
2. Double-click files to open them natively in multiple Paseo tabs.
3. Right-click any item for instant **Reveal in Finder / File Explorer**, **Open in External Terminal**, **Paste**, **Copy/Cut**, **Download**, or **Configure Local Mount…**.

> Upgrading from an earlier `file-port` install? Vela automatically preserves and migrates existing grants, mount mappings, host identity, and Trash from `$PASEO_HOME/plugin-data/file-port` on first launch.

## Platform Support

| Host / Desktop OS | Explorer & Transfers | Reveal & External Terminal | Auto Mount Discovery | OS Clipboard Paste |
| --- | --- | --- | --- | --- |
| **macOS** | Full | Finder + Terminal / iTerm2 / Ghostty / WezTerm | macFUSE, FUSE-T, SMB, NFS | Finder, Preview, WeChat, CleanShot, browsers |
| **Windows** | Full | File Explorer + Windows Terminal / PowerShell / Git Bash | WinFsp / SSHFS-Win, SMB (`Z:\`, UNC) | **Win+V History**, Explorer, Snipping Tool, browsers |
| **Linux** | Full | `xdg-open` / file manager + system terminal | SSHFS, GVFS, SMB, NFS | Wayland (`wl-paste`) & X11 (`xclip`) |

## Documentation

- [User & Operator Guide (English)](./docs/USER_GUIDE.md) — Keyboard shortcuts, zero-touch mounts, cross-workspace transfer, drag-and-drop, universal clipboard paste, and root grant policies.
- [使用与配置指南（简体中文）](./docs/USER_GUIDE.zh-CN.md)
- [Paseo Registry Overview](./OVERVIEW.md) / [插件市场简介](./OVERVIEW.zh-CN.md)
- [Release Notes](./RELEASE_NOTES.md)

## License

MIT © [jjayjackie](https://github.com/jjayjackie/FilePort)
