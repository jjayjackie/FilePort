# Folder 0.1.0 Release Notes

**Folder** is the official `0.1.0` release (evolving from early `FilePort` / `Vela` previews) of the VS Code-grade File Explorer plugin for **Paseo (`>= 0.18.1`)**, hosted at `https://github.com/jjayjackie/Folder`.

## Highlights

- **Brand Identity & Studio Visuals** — Launched under the **Folder** brand (`id: "folder"`) with a translucent cobalt macOS squircle app icon (`assets/icon.png`), clean icon-centered bilingual READMEs, updated bilingual dark/light Explorer screenshots (`assets/screenshots/explorer-{en,zh}-{dark,light}.png`), and synchronized English / Simplified Chinese guides.
- **Rich Extension Icons, Tree Guides & Smart Path Bar** — Distinct theme-calibrated SVG icons and colors for 30+ file extensions and semantic folder roles, vertical tree indentation guide lines, smart middle-truncating `…` breadcrumbs with parent dropdown, inline Go-to-Path editing, `..` parent row, Back/Forward history, instant filter, and recursive search.
- **Native Multi-Tab Opening, Follow Active File & Full-Tab Compare** — Double-clicking files opens them directly inside Paseo's native multi-tab editor; toggle **Follow Active File** to auto-locate active editor tabs; right-click **Select for Compare** → **Compare with “…”** opens a full-size **Folder Compare** workspace tab with Side-by-Side / Unified toggle, inline character diff highlighting, collapsible unchanged regions, hunk navigation, and swap sides.
- **Shell-Aware Integrated Terminal** — **Open in Integrated Terminal** preserves macOS `zsh` (`ZDOTDIR`) shell integration, supports Windows UNC paths via PowerShell, safely handles nested and outside-workspace directories (including leading/trailing spaces), verifies startup through a private owner-only server status channel (immune to `clear`/`cls`), and avoids stealing focus if you switch tabs while launching.
- **Default-Shell External & SSH Terminals (`pwsh 7.x`)** — **Open in External Terminal** and **Open SSH Terminal** both honor your local OS default terminal and default shell. On Windows, Folder parses Windows Terminal `settings.json` (JSONC, UTF-8 BOM, and built-in profiles) to launch **`pwsh 7.x`** (PowerShell 7) in **Windows Terminal** when configured as default (falling back cleanly to Windows PowerShell / OpenSSH), backed by a monotonic `READY → GO` named-pipe handshake and shared hardware QPC deadline guards.
- **Zero-Touch Local Mounts & Clean Context Menu** — Automatic discovery and persistence of SMB, SSHFS, macFUSE, FUSE-T, WinFsp, and GVFS mounts (`/srv/workspace → Z:\`) with non-admin Windows 11 live mount verification, zero pairing codes, and automatic zero-local-plugin Desktop Bridge fallback. Deduplicated context menu keeps a single **Reveal in File Explorer / Finder / Files** (`Shift+Alt+R`) and automatically hides **Configure Local Mount…** once a host mapping is active (still editable anytime in Settings).
- **Cross-Workspace & Cross-Host Transfer** — Fast server-side copy/move across workspaces on the same host and SHA-256-verified chunked streaming across distinct connected Paseo hosts with Overwrite / Keep Both / Skip conflict handling.
- **Full Drag-and-Drop & Universal OS Clipboard Paste** — Internal tree drag onto folders (550 ms hover auto-expand), `..`, and across workspace/host panels; external desktop drag-and-drop uploads; and direct `Ctrl+V` / `Cmd+V`, **Windows `Win+V` Clipboard History**, and Right-click **Paste** across Windows, macOS, and Linux for files, folders, screenshots, HTML inline images, and text.
- **Security, Trash & Legacy Migration** — Explicit Read-Only / Read-Write root grants, symlink escape guards, atomic writes, owner-only private data storage, plugin-managed Trash, and automatic migration from `$PASEO_HOME/plugin-data/vela` and `$PASEO_HOME/plugin-data/file-port` while preserving legacy backups untouched.

## Install

```bash
paseo plugin add git:jjayjackie/Folder
```

Or download `folder-0.1.0.tar.gz` / `folder-0.1.0.zip` attached to this release (verified against `SHA256SUMS.txt`):

```bash
paseo plugin add /path/to/folder-0.1.0.tar.gz
```

## Verification

All static boundary & registry audits, asset & i18n parity checks, TypeScript checks, ESLint checks, unit & integration tests, Paseo CJS bundle evaluations, CodeQL security scans, and `.tar.gz` / `.zip` archive inventory & checksum checks are verified in GitHub Actions CI across Ubuntu (Node 22 & 24), macOS, and Windows.
