<div align="center">

<img src="./assets/icon.png" alt="FilePort icon" width="96" height="96" />

# FilePort

**Browse workspace and parent directories, drag-and-drop files to SSH/remote hosts, and reveal mapped paths on your desktop from [Paseo](https://paseo.sh).**

English · [简体中文](./README.zh-CN.md)

[![CI](https://github.com/jjayjackie/FilePort/actions/workflows/ci.yml/badge.svg)](https://github.com/jjayjackie/FilePort/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jjayjackie/FilePort)](https://github.com/jjayjackie/FilePort/releases)
[![Paseo](https://img.shields.io/badge/Paseo-%E2%89%A50.18.1-6e7bff)](https://paseo.sh)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](./LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/screenshots/explorer-en-dark.png">
  <img alt="FilePort Explorer sidebar and wide inspector showing parent directory breadcrumbs, SSH mount context menu, and chunked upload transfer bar" src="./assets/screenshots/explorer-en-light.png" width="100%">
</picture>

<sub>Preview with synthetic sample data.</sub>

</div>

## Features

- ⬆️ **Parent directory & multi-root navigation**: step above the workspace root with **Up**, `..`, clickable breadcrumbs, Back/Forward history, and Workspace / Home / Authorized Roots quick jumps — backed by explicit read-only or read/write root grants and instant revocation.
- 📥 **Desktop-to-SSH drag-and-drop uploads**: drop files or nested folders (including empty directories and folders with >100 items) or paste files directly into a remote Paseo host over Paseo's existing plugin RPC connection — no SSHFS mount or second SSH login required. Uses 256 KiB binary `Uint8Array` frames with automatic 192 KiB canonical base64 fallback, SHA-256 verification, atomic staging, and interactive `Skip` / `Keep both` / `Replace` conflict resolution.
- 📤 **File & folder downloads**: download files directly (streaming via File System Access API when available, or bounded 32 MiB Blob fallback) and download entire folders as verified POSIX `ustar` `.tar` archives.
- 🖥️ **SSH mount detection & desktop integration**: pair your local desktop Paseo daemon, discover active **SSHFS / macFUSE / Fuse-T / GVFS SFTP / SMB / NFS / SSHFS-Win** mounts, save persistent remote-to-local prefix mappings, and trigger **Show in Finder / File Explorer / Files**, **Open in Native Terminal**, or **Open SSH Terminal** directly from right-click menus — with live mount revalidation so an offline mount never opens an empty local directory underneath.
- 🐚 **Paseo integrated terminal at exact directory**: right-click any directory or file to open and focus a Paseo terminal at that directory (or file's parent) on the active host.
- 🗂️ **Complete industrial file workbench**: inline `/` filter, bounded cancellable recursive filename search, bounded text/hex preview + Paseo workspace `<Markdown>` file links, create/rename/duplicate/cut/copy/paste, per-host recoverable trash with two-step permanent purge, full keyboard navigation, and responsive layouts from narrow 240 pt Explorer docks to wide desktop panes.
- 🌐 **Bilingual & theme-native**: English and Simplified Chinese (`en` / `zh-CN`) following Paseo's app locale, built strictly with Paseo light/dark theme tokens.

## Architecture

```mermaid
flowchart LR
  UI["FilePort Panel<br/>(Explorer / Workspace)"] -- "Binary / Base64 RPC<br/>(256 KiB / 192 KiB chunks)" --> R["Remote Paseo Host (R)<br/>grants · fs · transfers · trash"]
  UI -- "Paired same-window handoff<br/>or Connections screen" --> L["Local Desktop Host (L)<br/>pairing · mount table · mappings"]
  L -- "argv-only execFile<br/>(single-use token)" --> OS["Finder / Explorer / Files<br/>Native & SSH Terminals"]
```

## Platform & capability matrix

| Capability | Desktop / Web (Local Host) | Desktop / Web (Remote SSH Host) | Mobile (iOS / Android) |
| --- | --- | --- | --- |
| Parent navigation & explicit root grants | Full | Full | Full |
| Create / rename / copy / move / trash / search | Full | Full | Full |
| Open in Paseo Terminal at directory | Full | Full | Full |
| Drag-and-drop & picker upload / download | Full | Full | View & manage server files only |
| Show in Finder / File Explorer / Files | Direct (paired desktop daemon) | Via local mount mapping + paired desktop host | Manual locator handoff |
| Open in Native / SSH Terminal | Direct (paired desktop daemon) | Mapped local dir or `ssh -t` via paired desktop host | Manual locator handoff |

## Install

Requires Paseo **0.18.1+**, with **Settings → Plugins → Enable plugins** turned on. Install on each remote host you browse, and also on your local desktop host if you want Finder/Explorer reveal and native terminal integration:

```bash
paseo plugin add git:jjayjackie/FilePort
paseo --host <remote-url> plugin add git:jjayjackie/FilePort
```

Open **FilePort** from the Explorer sidebar **`+`** launcher, or run **Open FilePort in Explorer** from the Command Center (<kbd>⌘K</kbd> / <kbd>Ctrl+K</kbd>).

To bind mounted SSH folders for **Show in Finder / File Explorer** and **Open in Native Terminal**, open **FilePort** in the sidebar (Connections), pair your local desktop daemon with the one-time 6-character code, and click **Bind** on any detected SSHFS/SMB/NFS mount or add a mapping manually (for example, remote `/srv/projects` → local `/Volumes/build-projects`).

<details>
<summary>Install from a release archive instead</summary>

```bash
curl -LO https://github.com/jjayjackie/FilePort/releases/latest/download/SHA256SUMS.txt
curl -LO https://github.com/jjayjackie/FilePort/releases/download/v0.1.0/file-port-0.1.0.tar.gz
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
mkdir -p ~/paseo-plugins && tar -xzf file-port-0.1.0.tar.gz -C ~/paseo-plugins
paseo plugin install ~/paseo-plugins/file-port
paseo plugin ls
```

</details>

## Development & CI/CD

All dependency installation, runtime-boundary and registry audits, asset/i18n parity checks, TypeScript checks (client & server), ESLint, unit and multi-host integration tests (Ubuntu Node 22/24, macOS, Windows), Paseo-compatible CJS esbuild bundle verification, CodeQL analysis, archive staging, and releases run exclusively on GitHub-hosted runners in [GitHub Actions](./.github/workflows/ci.yml).

## License

[MIT](./LICENSE). © 2026 jjayjackie.
