<div align="center">

<img src="./assets/icon.png" alt="FilePort icon" width="96" height="96" />

# FilePort

**VS Code-style File Explorer for [Paseo](https://paseo.sh): zero-pairing right-click menu, parent directory navigation, native Paseo multi-tab file opening, drag-and-drop SSH uploads, and instant 1-click Reveal in File Explorer / Finder & Terminal.**

English · [简体中文](./README.zh-CN.md)

[![CI](https://github.com/jjayjackie/FilePort/actions/workflows/ci.yml/badge.svg)](https://github.com/jjayjackie/FilePort/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jjayjackie/FilePort)](https://github.com/jjayjackie/FilePort/releases)
[![Paseo](https://img.shields.io/badge/Paseo-%E2%89%A50.18.1-6e7bff)](https://paseo.sh)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](./LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/screenshots/explorer-en-dark.png">
  <img alt="FilePort VS Code-style Explorer sidebar with floating right-click context menu, parent breadcrumbs, and direct side editor tab" src="./assets/screenshots/explorer-en-light.png" width="100%">
</picture>

<sub>Preview with synthetic sample data.</sub>

</div>

## Features

- 🖱️ **VS Code-style floating right-click menu (zero modals, zero pairing)**: right-click any file, folder, or empty space to open a crisp anchored popover menu right at the pointer with right-aligned keyboard shortcuts (`Ctrl+Enter`, `Shift+Alt+R`, `Ctrl+X/C/V`, `Shift+Alt+C`, `F2`, `Del`, `Shift+Del`) — **Open to the Side**, **Open With…**, **Reveal in File Explorer / Finder**, **Open in Integrated Terminal**, **Open in External Terminal**, **Select for Compare / Compare with Selected**, **Cut / Copy / Paste**, **Download…**, **Copy Path / Relative Path**, **Rename…**, **Move to Trash**, and **Delete Permanently**.
- ⚡ **Zero-pairing, zero-local-plugin 1-click desktop & SSH mount integration**: works immediately out of the box on local workspaces AND mounted SSH workspaces — just like VS Code Remote-SSH, **you only need FilePort installed on the remote SSH host** (no second local plugin install and no pairing codes required!). FilePort pre-warms your local desktop Paseo daemon's mount table (**SSHFS / macFUSE / FUSE-T / WinFsp / GVFS SFTP / SMB / NFS**) and `~/.ssh/config` aliases in the background so right-clicking **Reveal in File Explorer / Finder**, **Open With…**, or **Open in External Terminal** responds instantaneously (`<10ms`) without blocking or switching screens. If a custom drive mount isn't auto-matched yet, an inline quick-bind dialog lets you bind it once right inside the Explorer.
- 📝 **Native Paseo multi-tab file opening & compare**: double-clicking any file (or pressing `Enter` / `Ctrl+Enter`) opens it directly in **Paseo's own native file editor tab** so you can open as many files simultaneously as you like without overwriting open tabs (including parent-directory files above the workspace root!). On-demand **Select for Compare** unified diff is also built in.
- ⬆️ **Expandable file tree & parent directory navigation**: expand/collapse folders inline, rename or create files/folders inline without modal dialogs, and step above the workspace root via **Up**, `..`, clickable breadcrumb segments, Back/Forward history, and authorized roots.
- 📥 **Desktop-to-SSH drag-and-drop uploads & downloads**: drag files or nested folders (preserving empty directories and >100-item folders, targeting hovered folders or the current directory) or paste directly to remote SSH hosts over Paseo RPC using 256 KiB binary chunks (192 KiB base64 fallback), SHA-256 verification, atomic staging, and non-blocking conflict resolution. Download individual files or POSIX `.tar` folder archives via cancellable background jobs.
- 🐚 **Integrated & external terminals at exact directory**: open and focus Paseo's integrated terminal or your native OS / SSH terminal directly at any selected folder (or file's parent directory).
- 🌐 **Bilingual & theme-native**: English and Simplified Chinese (`en` / `zh-CN`) following Paseo's locale, styled strictly with Paseo light/dark theme tokens.

## Architecture

```mermaid
flowchart LR
  UI["FilePort Explorer & Side Editor<br/>(Floating Context Menu · Tree · Diff)"] -- "Binary / Base64 RPC<br/>(256 KiB / 192 KiB chunks)" --> R["Active Paseo Host (Local or SSH)<br/>grants · fs · editor · transfers · trash"]
  UI -- "Zero-pairing in-window bridge<br/>(desktop.info · desktop.execute)" --> L["Local Desktop Host (Auto-detected)<br/>~/.ssh/config · live mounts · mappings"]
  L -- "argv-only execFile / detached spawn<br/>(live mount & canonical containment check)" --> OS["Finder / File Explorer / Default App<br/>External & SSH Terminals"]
```

## Platform & capability matrix

| Capability | Desktop / Web (Local Host) | Desktop / Web (Remote SSH Host) | Mobile (iOS / Android) |
| --- | --- | --- | --- |
| Expandable tree, parent navigation & inline rename/create | Full | Full | Full |
| Native multi-tab file opening & diff compare | Full | Full | Full |
| Open in Integrated Terminal at directory | Full | Full | Full |
| Drag-and-drop & picker upload / `.tar` download | Full | Full | View & manage server files |
| Reveal in Finder / File Explorer & Open With… | 1-click direct (zero pairing) | 1-click auto-matched local mount (zero pairing) | — |
| Open in External Terminal | 1-click native terminal | 1-click mounted dir or native `ssh -t` | — |

## Install

Requires Paseo **0.18.1+**, with **Settings → Plugins → Enable plugins** turned on. Install on whichever host you want to browse (for remote SSH workspaces, installing FilePort on the remote SSH host alone is enough — local Finder / File Explorer / External Terminal works automatically without installing FilePort locally!):

```bash
paseo plugin add git:jjayjackie/FilePort
paseo --host <remote-url> plugin add git:jjayjackie/FilePort
```

Open **FilePort** from the Explorer sidebar **`+`** launcher, or run **Open FilePort in Explorer** from the Command Center (<kbd>⌘K</kbd> / <kbd>Ctrl+K</kbd>). Standard local workspaces and mounted SSHFS/macFUSE/FUSE-T/WinFsp/GVFS workspaces work immediately with zero setup. Optional custom mount overrides live under **Settings → FilePort**.

<details>
<summary>Install from a release archive instead</summary>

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

## Development & CI/CD

All dependency installation, boundary audits, asset/i18n parity checks, TypeScript checks (client & server), ESLint, unit & multi-host integration tests (Ubuntu Node 22/24, macOS, Windows), Paseo-compatible CJS esbuild compilation and live runtime evaluation, blocking dependency audits, CodeQL analysis, and releases run exclusively on GitHub-hosted runners in [GitHub Actions](./.github/workflows/ci.yml).

## License

[MIT](./LICENSE). © 2026 jjayjackie.
