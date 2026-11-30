<div align="center">

<img src="./assets/icon.png" alt="FilePort icon" width="96" height="96" />

# FilePort

**Browse workspace and parent directories, drag-and-drop files to SSH/remote hosts, and confirm mapped desktop file-manager & terminal actions from [Paseo](https://paseo.sh).**

English · [简体中文](./README.zh-CN.md)

[![CI](https://github.com/jjayjackie/FilePort/actions/workflows/ci.yml/badge.svg)](https://github.com/jjayjackie/FilePort/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jjayjackie/FilePort)](https://github.com/jjayjackie/FilePort/releases)
[![Paseo](https://img.shields.io/badge/Paseo-%E2%89%A50.18.1-6e7bff)](https://paseo.sh)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](./LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/screenshots/explorer-en-dark.png">
  <img alt="FilePort Explorer sidebar and wide inspector showing clickable parent breadcrumbs, action menu modal, inspector preview, and chunked upload transfer bar" src="./assets/screenshots/explorer-en-light.png" width="100%">
</picture>

<sub>Preview with synthetic sample data.</sub>

</div>

## Features

- ⬆️ **Parent directory & multi-root navigation**: step above the workspace root with **Up**, `..`, individual clickable breadcrumb segments, Back/Forward history, and Workspace / Home / Authorized Roots / consent-aware Recent Directories quick jumps — backed by explicit session-scoped or revocable read-only / read-write root grants.
- 📥 **Desktop-to-SSH drag-and-drop uploads**: drop files or nested folders (including empty directories and folders with >100 items, targeting the hovered folder or current directory) or paste files directly into a remote Paseo host over Paseo's existing plugin RPC connection — no SSHFS mount or second SSH login required. Uses 256 KiB binary `Uint8Array` frames with automatic 192 KiB canonical base64 fallback, incremental SHA-256 verification, atomic no-replace staging, mode-preserving replacement, and non-blocking `Skip` / `Keep both` / `Replace` conflict resolution.
- 📤 **Asynchronous file & folder downloads**: prepare file downloads and POSIX `ustar` `.tar` folder archives in cancellable background jobs (`download.prepare`), acquiring the browser File System Access save handle on the click gesture (with bounded 32 MiB Blob fallback).
- 🖥️ **SSH mount detection & confirmed desktop actions**: pair your local desktop Paseo daemon using an isolated owner-only local verification file (`pairing-code-<id>.txt`, keeping the client HMAC secret strictly in memory for the window session), discover active **SSHFS / macFUSE / Fuse-T / GVFS SFTP / SMB / NFS / SSHFS-Win** mounts, manage persistent remote-to-local prefix mappings (with in-place editing and desktop-controlled remote SSH shell flavor defaulting to plain `ssh -t` until explicitly marked POSIX), and trigger **Show in Finder / File Explorer / Files**, **Open in Native Terminal**, or **Open SSH Terminal** — always requiring local confirmation on the desktop host and revalidating the covering live mount on the final target path (including Linux `/proc/self/mountinfo` kernel mount IDs and live mount-table + target filesystem device identity on macOS/Windows), mapping revision, and canonical mapped-prefix containment immediately before launch.
- 🐚 **Paseo integrated terminal at exact directory**: open and focus a Paseo terminal at the selected directory (or file's parent, including recursive search hits) on the active host.
- 🗂️ **Complete industrial file workbench**: inline `/` filter, bounded cancellable paginated recursive filename search, bounded text/hex preview + safely escaped Paseo workspace `<Markdown>` file links, create/rename/duplicate/cut/copy/paste, workspace-isolated per-host recoverable trash with alternate restore targets and two-step permanent purge, full keyboard navigation, and responsive layouts from narrow 240 pt Explorer docks to wide desktop panes.
- 🌐 **Bilingual & theme-native**: English and Simplified Chinese (`en` / `zh-CN`) following Paseo's app locale, built strictly with Paseo light/dark theme tokens.

## Architecture

```mermaid
flowchart LR
  UI["FilePort Panel<br/>(Explorer / Workspace)"] -- "Binary / Base64 RPC<br/>(256 KiB / 192 KiB chunks)" --> R["Remote Paseo Host (R)<br/>grants · fs · transfers · trash"]
  UI -- "Prompt-only handoff<br/>or locator to Connections" --> L["Local Desktop Host (L)<br/>local file pairing · mounts · mappings"]
  L -- "argv-only execFile / detached spawn<br/>(confirmed single-use token)" --> OS["Finder / Explorer / Files<br/>Native & SSH Terminals"]
```

## Platform & capability matrix

| Capability | Desktop / Web (Local Host) | Desktop / Web (Remote SSH Host) | Mobile (iOS / Android) |
| --- | --- | --- | --- |
| Parent navigation & explicit root grants | Full | Full | Full |
| Create / rename / copy / move / trash / search | Full | Full | Full |
| Open in Paseo Terminal at directory | Full | Full | Full |
| Drag-and-drop & picker upload / download | Full | Full | View & manage server files only |
| Show in Finder / File Explorer / Files | Direct (paired desktop daemon) | Prompt-confirmed handoff to paired desktop host L | Manual locator handoff |
| Open in Native / SSH Terminal | Direct (paired desktop daemon) | Prompt-confirmed mapped dir or `ssh -t` on desktop host L | Manual locator handoff |

## Install

Requires Paseo **0.18.1+**, with **Settings → Plugins → Enable plugins** turned on. Install on each remote host you browse, and also on your local desktop host if you want Finder/Explorer reveal and native terminal integration:

```bash
paseo plugin add git:jjayjackie/FilePort
paseo --host <remote-url> plugin add git:jjayjackie/FilePort
```

Open **FilePort** from the Explorer sidebar **`+`** launcher, or run **Open FilePort in Explorer** from the Command Center (<kbd>⌘K</kbd> / <kbd>Ctrl+K</kbd>).

To bind mounted SSH folders for **Show in Finder / File Explorer** and **Open in Native Terminal**:

1. Open **FilePort** in the sidebar (Connections) while connected to your local desktop host and start local pairing.
2. Read the one-time 6-character code from the owner-only local file shown in the UI (`pairing-code-<id>.txt` on your desktop machine) and enter it to complete pairing (device secrets remain strictly in memory for the current window session).
3. Click **Bind** on any discovered SSHFS/SMB/NFS mount (or add a mapping manually, such as remote `/srv/projects` → local `/Volumes/build-projects`) and select the target remote Paseo host.
4. Set your **Paired desktop host ID** in **Settings → FilePort** (auto-populated when first paired). Remote desktop actions route to your desktop Connections confirmation card so you can review and confirm the mapped destination before launching.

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

All dependency installation, runtime-boundary and registry audits, asset/i18n parity checks, TypeScript checks (client & server), ESLint, unit and multi-host integration tests (Ubuntu Node 22/24, macOS, Windows), Paseo-compatible CJS esbuild compilation and live runtime evaluation (including both `.tar.gz` and `.zip` release archives), blocking dependency audits, CodeQL analysis, and releases run exclusively on GitHub-hosted runners in [GitHub Actions](./.github/workflows/ci.yml).

## License

[MIT](./LICENSE). © 2026 jjayjackie.
