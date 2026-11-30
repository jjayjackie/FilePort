# Vela 0.1.0 Release Notes

**Vela** is the official brand release (evolving from early `FilePort` previews) of the VS Code-grade File Explorer plugin for **Paseo (`>= 0.18.1`)**.

## Highlights

- **Brand Identity & Visual Overhaul** — Renamed plugin ID and brand to **Vela** (`id: "vela"`), featuring a new obsidian-indigo sail-folder app icon (`assets/icon.png`), cohesive light/dark hero banners, accurate multi-tab Explorer UI screenshots, and reorganized bilingual documentation (`README.md`, `README.zh-CN.md`, `OVERVIEW.md`, `OVERVIEW.zh-CN.md`, `docs/USER_GUIDE.md`, `docs/USER_GUIDE.zh-CN.md`).
- **Native Multi-Tab File Opening** — Removed the redundant single-file custom editor; double-clicking any file opens it directly inside Paseo's native multi-tab editor/viewer so multiple files stay open simultaneously.
- **VS Code-Style Floating Context Menu** — Instant floating right-click menu with smooth right-click row switching and zero modal interruptions.
- **Zero-Touch Local Mount Auto-Discovery & Desktop Integration** — Automatic inference and persistence of SMB, SSHFS, macFUSE, FUSE-T, WinFsp, and GVFS local mounts (`/Users/alice → Z:\`) with bidirectional sync between sidebar and settings, zero pairing codes, and automatic zero-local-plugin desktop fallback.
- **Cross-Workspace & Cross-Host Copy / Cut / Paste** — Server-side copy/move across workspaces on the same host and SHA-256-verified chunked streaming across distinct Paseo hosts.
- **Full Drag-and-Drop** — Internal tree drag onto folders, `..`, and across workspace/host panels (with 550 ms hover auto-expand on collapsed folders), plus external OS file/folder drop uploads.
- **Universal OS Clipboard Paste** — Direct `Ctrl+V` / `Cmd+V`, **Windows `Win+V` Clipboard History**, and Right-click **Paste** support across Windows, macOS, and Linux for files, folders, screenshots/images, HTML inline images, and text snippets.
- **Automatic Legacy Migration** — Existing `$PASEO_HOME/plugin-data/file-port` stores migrate cleanly into `$PASEO_HOME/plugin-data/vela` on first launch while preserving the legacy store untouched.

## Verification

All builds, static boundary audits, asset & i18n parity checks, TypeScript checks, ESLint checks, unit & integration tests, Paseo CJS bundle evaluations, CodeQL scans, and `.tar.gz` / `.zip` archive parity checks run in GitHub Actions CI across Ubuntu (Node 22 & 24), macOS, and Windows.
