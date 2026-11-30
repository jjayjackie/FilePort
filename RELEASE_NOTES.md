# Folder 0.1.0 Release Notes

**Folder** is the official brand release (evolving from early `FilePort` / `Vela` previews) of the VS Code-grade File Explorer plugin for **Paseo (`>= 0.18.1`)**, hosted at `https://github.com/jjayjackie/Folder`.

## Highlights

- **Brand Identity & Visual Overhaul** — Renamed repository, plugin ID, and brand to **Folder** (`id: "folder"`), featuring a new translucent cobalt macOS squircle folder app icon (`assets/icon.png`), clean icon-centered README headers, accurate multi-tab Explorer UI screenshots (`assets/screenshots/explorer-{en,zh}-{dark,light}.png`), and reorganized bilingual documentation (`README.md`, `README.zh-CN.md`, `OVERVIEW.md`, `OVERVIEW.zh-CN.md`, `docs/USER_GUIDE.md`, `docs/USER_GUIDE.zh-CN.md`).
- **Rich Extension Icons, Tree Guides & Smart Path Bar** — Distinct theme-calibrated SVG icons and colors for 30+ file extensions and semantic folder roles, vertical tree indentation guide lines, smart middle-truncating `…` breadcrumbs with dropdown parent jump, and inline Go-to-Path editing.
- **Full-Tab Side-by-Side File Compare** — Replaced the cramped compare modal with a full-size **Folder Compare** workspace tab featuring Side-by-Side / Unified toggle, inline character diff highlighting, collapsible unchanged context blocks, hunk navigation, swap sides, and cross-workspace comparison.
- **Follow Active Editor File Toggle** — Added a 1-click toolbar toggle and persistent device setting to automatically reveal, expand, highlight, and scroll to whichever file tab is active in Paseo.
- **Native Multi-Tab File Opening** — Removed the redundant single-file custom editor; double-clicking any file opens it directly inside Paseo's native multi-tab editor/viewer so multiple files stay open simultaneously.
- **VS Code-Style Floating Context Menu** — Instant floating right-click menu with smooth right-click row switching and zero modal interruptions.
- **Zero-Touch Local Mount Auto-Discovery & Desktop Integration** — Automatic inference and persistence of SMB, SSHFS, macFUSE, FUSE-T, WinFsp, and GVFS local mounts (`/Users/alice → Z:\`) with bidirectional sync between sidebar and settings, zero pairing codes, and automatic zero-local-plugin desktop fallback.
- **Cross-Workspace & Cross-Host Copy / Cut / Paste** — Server-side copy/move across workspaces on the same host and SHA-256-verified chunked streaming across distinct Paseo hosts.
- **Full Drag-and-Drop** — Internal tree drag onto folders, `..`, and across workspace/host panels (with 550 ms hover auto-expand on collapsed folders), plus external OS file/folder drop uploads.
- **Universal OS Clipboard Paste** — Direct `Ctrl+V` / `Cmd+V`, **Windows `Win+V` Clipboard History**, and Right-click **Paste** support across Windows, macOS, and Linux for files, folders, screenshots/images, HTML inline images, and text snippets.
- **Automatic Legacy Migration** — Existing `$PASEO_HOME/plugin-data/vela` and `$PASEO_HOME/plugin-data/file-port` stores migrate cleanly into `$PASEO_HOME/plugin-data/folder` on first launch while preserving legacy stores untouched.

## Verification

All builds, static boundary audits, asset & i18n parity checks, TypeScript checks, ESLint checks, unit & integration tests, Paseo CJS bundle evaluations, CodeQL scans, and `.tar.gz` / `.zip` archive parity checks run in GitHub Actions CI across Ubuntu (Node 22 & 24), macOS, and Windows.
