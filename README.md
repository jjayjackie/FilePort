<p align="center">
  <img src="./assets/icon.png" alt="Folder" width="112" height="112" />
</p>

<h1 align="center">Folder</h1>

<p align="center">
  VS Code-grade File Explorer for <strong>Paseo</strong> — native multi-tab opening, side-by-side compare, cross-host transfers, universal OS clipboard paste (<code>Win+V</code> / macOS / Linux), default-shell External &amp; SSH Terminals (<code>pwsh 7</code>), and zero-touch local mounts.
</p>

<p align="center">
  <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a> · <a href="./docs/USER_GUIDE.md">User Guide</a> · <a href="./RELEASE_NOTES.md">Release Notes</a>
</p>

<p align="center">
  <a href="https://github.com/jjayjackie/Folder/actions/workflows/ci.yml"><img src="https://github.com/jjayjackie/Folder/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Paseo-%3E%3D0.18.1-0ea5e9" alt="Paseo >= 0.18.1" />
  <img src="https://img.shields.io/badge/Plugin_ID-folder-0284c7" alt="Plugin ID: folder" />
  <img src="https://img.shields.io/badge/License-MIT-10b981" alt="License: MIT" />
</p>

---

**Folder** is a VS Code-style File Explorer plugin for **Paseo** (`>= 0.18.1`). It brings native multi-tab file opening, full-tab side-by-side file compare, parent directory traversal, cross-workspace & cross-host file transfer, full drag-and-drop, universal OS clipboard paste (`Win+V`, macOS, Linux), shell-aware Integrated / External / SSH terminals, and zero-touch local mount integration directly into Paseo's Explorer sidebar.

## Preview

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/screenshots/explorer-en-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/screenshots/explorer-en-light.png" />
    <img src="./assets/screenshots/explorer-en-dark.png" alt="Folder Explorer UI Preview" width="100%" />
  </picture>
</p>

## Highlights

| Capability | What You Get |
| --- | --- |
| **Explorer, Icons & Smart Path Bar** | Distinct extension-colored SVG icons & role-tinted folders, vertical tree indentation guides, smart `…` middle-truncating breadcrumbs with click-to-edit Go-to-Path input, `..` parent row, Back/Forward history, instant filter, and recursive search. |
| **Native Multi-Tab, Follow Active File & Compare** | Double-click or **Open to the Side** opens files directly in Paseo's native multi-tab editor; toggle **Follow Active File** to auto-reveal active tabs; right-click **Select for Compare** → **Compare with “…”** opens a full-size Side-by-Side / Unified diff tab with inline character highlights and hunk jumps. |
| **Integrated, External & SSH Terminals** | **Open in Integrated Terminal** preserves macOS `zsh` (`ZDOTDIR`) integration, supports Windows UNC paths, handles nested/external roots safely, and verifies startup via a private owner-only status channel (immune to `clear`/`cls`). **Open in External Terminal** and **Open SSH Terminal** both honor your OS default terminal and default shell — including **Windows Terminal** with **`pwsh 7.x`** (parsed from `settings.json`), macOS Terminal/iTerm2/Ghostty/WezTerm, and Linux terminals. |
| **Zero-Touch Local Mounts & Clean Context Menu** | Automatically discovers SMB, SSHFS, macFUSE, FUSE-T, WinFsp, and GVFS mounts (with non-admin Windows 11 live mount verification) and works even when Folder is only installed on the remote SSH host. Deduplicated menu provides a single **Reveal in File Explorer / Finder / Files** (`Shift+Alt+R`) and automatically hides **Configure Local Mount…** once a mapping is active (always editable in Settings). |
| **Cross-Workspace & Cross-Host Transfer** | Cut, copy, and paste files or folders across workspaces on the same host (fast server-side op) or across separate Paseo hosts (chunked SHA-256 streaming with Overwrite / Keep Both / Skip conflict handling). |
| **Full Drag-and-Drop** | Drag tree rows onto folders, `..`, or across workspace/host panels with 550 ms hover auto-expand, plus external desktop file/folder drop uploads. |
| **Universal OS Clipboard Paste** | Press `Ctrl+V` / `Cmd+V` or right-click **Paste** from **Windows Win+V Clipboard History**, Explorer, macOS Finder, WeChat, Feishu, Preview, CleanShot, or Linux Wayland/X11. |
| **Safety, Isolation & Migration** | Explicit Read-Only / Read-Write root grants, symlink escape guards, atomic writes, owner-only private data storage, plugin-managed Trash, and automatic migration from legacy `file-port` / `vela` data directories. |

## Architecture

```mermaid
flowchart LR
  subgraph UI["Paseo Desktop / Web Client (index.client.tsx)"]
    Tree["Folder Explorer Panel\nTree · DnD · Floating Menu · Win+V / OS Clipboard"]
    NativeTabs["Paseo Native Multi-Tab Editor\n& Full-Tab File Compare"]
    LocalFallback["Zero-Local-Plugin Desktop Bridge\n(local-desktop.ts)"]
  end

  subgraph DesktopDaemon["Local Desktop Host (Optional Folder)"]
    MountDisc["Auto Mount Discovery\nSMB · SSHFS · WinFsp · macFUSE · GVFS"]
    DesktopExec["Reveal · Default External & SSH Terminal\n(Windows Terminal / pwsh 7) · Clipboard Stager"]
  end

  subgraph RemoteDaemon["Workspace / SSH Host (index.server.ts)"]
    Roots["RootManager\nRO/RW Grants & Private Exclusions"]
    FS["FsOps & TrashManager\nAtomic Ops · Cross-Workspace"]
    Transfers["TransferManager & Terminal Status\nChunked Uploads · Tar Downloads · Startup Verify"]
  end

  Tree -->|Double-click / Open to Side| NativeTabs
  Tree -->|Typed Paseo RPCs| Roots
  Roots --> FS
  Roots --> Transfers
  Tree -->|Direct RPC if local Folder installed| DesktopExec
  Tree -->|Auto fallback if local Folder absent| LocalFallback
  DesktopExec --> MountDisc
```

## Quick Start

Install Folder directly into Paseo from GitHub:

```bash
paseo plugin add git:jjayjackie/Folder
```

Or install from a release archive (`.tar.gz` / `.zip` attached to GitHub Releases):

```bash
paseo plugin add /path/to/folder-0.1.0.tar.gz
```

Once enabled:
1. Open any local or SSH workspace in Paseo and click the **Folder** icon in the Explorer sidebar (or open Command Center → **Open Folder in Explorer**).
2. Double-click files to open them natively in multiple Paseo tabs, or enable **Follow Active File** in the toolbar.
3. Right-click any item for instant **Reveal in Finder / File Explorer**, **Open in Integrated Terminal**, **Open in External Terminal** / **Open SSH Terminal**, **Compare**, **Paste**, **Copy / Cut**, or **Download** (plus **Configure Local Mount…** on unmapped remote hosts).

> Upgrading from an earlier `file-port` or `vela` install? Folder automatically preserves and migrates existing grants, mount mappings, host identity, and Trash from `$PASEO_HOME/plugin-data/vela` or `$PASEO_HOME/plugin-data/file-port` on first launch.

## Platform Support

| Host / Desktop OS | Explorer & Integrated Terminal | Reveal, External & SSH Terminal | Auto Mount Discovery | OS Clipboard Paste |
| --- | --- | --- | --- | --- |
| **macOS** | Full (`zsh` `ZDOTDIR`-safe) | Finder + Terminal / iTerm2 / Ghostty / WezTerm | macFUSE, FUSE-T, SMB, NFS | Finder, Preview, WeChat, Feishu, CleanShot, browsers |
| **Windows** | Full (UNC-safe PowerShell) | File Explorer + **Windows Terminal (`pwsh 7.x` / PowerShell)** / Git Bash | WinFsp / SSHFS-Win, non-admin SMB (`Z:\`, UNC) | **Win+V History**, Explorer, Snipping Tool, browsers |
| **Linux** | Full (POSIX shell-safe) | `xdg-open` / file manager + system terminal | SSHFS, GVFS, SMB, NFS | Wayland (`wl-paste`) & X11 (`xclip`) |

## Documentation

- [User & Operator Guide (English)](./docs/USER_GUIDE.md) — Keyboard shortcuts, Integrated / External / SSH terminals (`pwsh 7`), zero-touch mounts, cross-workspace transfer, drag-and-drop, universal clipboard paste, and root grant policies.
- [使用与配置指南（简体中文）](./docs/USER_GUIDE.zh-CN.md)
- [Paseo Registry Overview](./OVERVIEW.md) / [插件市场简介](./OVERVIEW.zh-CN.md)
- [Release Notes](./RELEASE_NOTES.md)

## License

MIT © [jjayjackie](https://github.com/jjayjackie/Folder)
