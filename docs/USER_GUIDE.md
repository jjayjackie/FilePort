# Folder User & Operator Guide

This guide covers every workflow in **Folder**, from day-to-day file management and keyboard shortcuts to cross-host transfers, universal OS clipboard paste, and zero-touch local mount resolution.

---

## 1. Navigation, Smart Path Bar & Root Grants

- **Smart Collapsing Breadcrumbs & Path Input** — When deep paths exceed sidebar width, Folder automatically collapses middle ancestors into an interactive `…` dropdown while keeping the current folder and `RW`/`RO` badge visible. Click the current folder name (or pencil icon) to edit or copy the full path and press `Enter` to jump anywhere.
- **Extension Icons & Tree Guides** — 30+ file extensions (`TS`, `TSX`, `JS`, `JSON`, `Markdown`, `YAML`, `Shell`, `Python`, `Rust`, `Go`, images, archives, configs) and semantic folders (`client`, `server`, `shared`, `tests`, `docs`, `scripts`, `assets`) display distinct theme-calibrated vector icons alongside vertical indentation guide lines.
- **Explicit Root Grants** — When stepping outside an already-authorized boundary, Folder prompts you to grant either **Read-Only (`RO`)** or **Read & Write (`RW`)** access for that ancestor directory. Grants persist per host and can be reviewed or revoked anytime from the **Authorized Roots** modal or Folder Settings.
- **Hidden Files & Preferences** — Toggle hidden dotfiles from the toolbar `⋯` menu or enable **Show hidden files by default** in Folder Settings; preference changes apply automatically when reopening panels.
- **Instant Filter & Recursive Search** — Press `/` to filter the active folder in real time, or click the search icon to search recursively by filename. Closing or clearing search restores the full directory tree cleanly.

---

## 2. Native Multi-Tab Opening, Follow Active File & Full-Tab Compare

- **Double-click** any file in Folder (or right-click → **Open to the Side** / `Ctrl+Enter`) to open it directly in Paseo's native multi-tab file editor and viewer. Multiple files stay open concurrently as independent Paseo tabs.
- **Follow Active File (`LocateFixed` Toggle)** — Enable the crosshair button in the Folder toolbar (or **Follow active editor file automatically** in Folder Settings) so switching between open Paseo editor tabs automatically reveals, expands, highlights, and scrolls to that file in Folder.
- **Full-Tab Side-by-Side File Compare** — Right-click → **Select for Compare** followed by **Compare with “…”** on a second file (even in another folder or workspace) opens a full-size **Folder Compare** workspace tab with Side-by-Side / Unified views, inline character diff highlighting, collapsible unchanged regions, prev/next change jumps, and swap sides.

---

## 3. Cross-Workspace & Cross-Host Copy / Cut / Paste

Folder maintains a shared clipboard state across all open Folder panels in your Paseo window:

- **Same Workspace or Different Workspaces on the Same Host** — Uses fast server-side copy/move with `sourceSession` authorization checks and automatic conflict prompts (**Overwrite**, **Keep Both**, **Skip**).
- **Across Different Connected Hosts (e.g., Local ↔ SSH Box, or SSH A ↔ SSH B)** — Automatically streams files and nested folder trees via chunked, SHA-256-verified transfers (`downloadPrepare` → `uploadChunk` → `commit`), and moves source items to Trash after verified transfer on **Cut**.

---

## 4. Full Drag-and-Drop

- **Internal Tree Drag** — Drag any file or folder row onto:
  - Another folder row (hovering over a collapsed folder for **550 ms** automatically expands it),
  - The `.. (Parent directory)` row to move/copy up one level,
  - Empty space in the current panel (moves/copies into the current directory), or
  - Another open Folder workspace/host panel (cross-workspace or cross-host move/copy).
- **Copy vs. Move Modifier** — Dragging defaults to **Move**; hold `Alt` / `Option` (macOS) or `Ctrl` (Windows/Linux) while dropping to **Copy**.
- **External Desktop Drop** — Drag files or entire folders from Finder, Windows File Explorer, or Linux file managers directly into the Folder file tree to upload them into the hovered folder or current directory.

---

## 5. Universal OS Clipboard Paste (`Win+V`, macOS, Linux)

Folder supports pasting directly from your operating system clipboard into any local or SSH workspace via **`Ctrl+V` / `Cmd+V`**, **Windows `Win+V` Clipboard History**, or **Right-click → Paste**:

| Source | Supported Content |
| --- | --- |
| **Windows (`Win+V` History, Explorer, Snipping Tool, browsers, chat apps)** | Files & folders (`CF_HDROP`), screenshots & copied images (`PNG`/`BMP`/`JPEG`/`WebP`), HTML inline images (`data:image/*`), plain text & JSON snippets |
| **macOS (Finder, Preview, WeChat, Feishu, CleanShot, browsers)** | Files & folders (`public.file-url`), copied images (`PNG`/`TIFF`/`JPEG`), HTML inline images, plain text |
| **Linux (Wayland `wl-paste` / X11 `xclip`)** | File URI lists (`text/uri-list`), copied PNG/JPEG images, plain text |

### Priority Order

1. **Active Internal Folder Clipboard** — If you copied/cut items inside Folder (and haven't copied newer OS content), pasting transfers those Folder entries.
2. **Browser / WebView `paste` Event Payload** — Direct `DataTransfer` files, images, HTML inline `data:image/*` blobs, or text (works immediately with `Ctrl+V` / `Cmd+V` and **Windows `Win+V`**!).
3. **Host OS Clipboard Staging** — When right-clicking **Paste** (or when WebView hides `CF_HDROP` / Finder file URLs), Folder invokes the local desktop clipboard stager—or falls back automatically via `local-desktop.ts` when Folder is only installed on the remote SSH host—to read and upload files, directories, images, or text seamlessly.

---

## 6. Zero-Touch Local Mounts, Reveal & External Terminal

When browsing a **remote SSH workspace**, you can right-click any file or folder and immediately run:
- **Reveal in Finder / Reveal in File Explorer** (`Shift+Alt+R`)
- **Open in External Terminal**
- **Open in Integrated Terminal**

### How Auto-Discovery Works

1. Folder automatically scans local **SMB**, **SSHFS**, **macFUSE**, **FUSE-T**, **WinFsp / SSHFS-Win**, and **GVFS** mounts on your desktop host.
2. When an unambiguous mount matches the remote host (for example `SMB · 192.168.137.12:/victel` mounted at `Z:\`), Folder automatically infers and materializes the saved mapping (`/Users/victel → Z:\`) with **zero manual entry** and **zero pairing codes**.
3. Need to adjust or add a custom mapping? Click right-click → **Configure Local Mount…** or open **Folder Settings → Custom SSH / Network Mount Mappings**; both views stay synchronized in real time.
4. **No Local Plugin Required** — Even if Folder is installed *only* on your remote SSH host and *not* on your local laptop/desktop, Folder automatically falls back to Paseo's local host shell channel to detect mounts, open Finder/File Explorer, launch external terminals, and paste OS clipboard files.

---

## 7. Trash, Security & Data Migration

- **Plugin Trash** — **Move to Trash** (`Del`) stores items inside Folder's owner-only private data directory (`$PASEO_HOME/plugin-data/folder/trash`) with one-click restore or permanent purge.
- **Private Data Exclusion** — Folder strictly forbids browsing, reading, writing, or granting access to `$PASEO_HOME/plugin-data/folder` (and legacy `vela` / `file-port` directories).
- **Automatic Legacy Migration** — On first startup with an empty `folder` data directory, Folder automatically imports owner-verified grants, mount mappings, host identity, and recoverable Trash from `$PASEO_HOME/plugin-data/vela` or `$PASEO_HOME/plugin-data/file-port` (including hashed variants) while preserving legacy backups untouched.

---

## 8. Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Double-click` / `Enter` | Open file in native Paseo tab / enter folder |
| `Ctrl+Enter` / `Cmd+Enter` | Open file to the side |
| `Backspace` | Navigate to parent directory (`..`) |
| `Alt+←` / `Alt+→` | Back / Forward in directory history |
| `/` | Focus current-folder quick filter |
| `F2` | Rename selected item |
| `Ctrl+C` / `Cmd+C` | Copy selected item(s) |
| `Ctrl+X` / `Cmd+X` | Cut selected item(s) |
| `Ctrl+V` / `Cmd+V` / `Win+V` | Paste from Folder clipboard or OS clipboard |
| `Shift+Alt+R` | Reveal in Finder / File Explorer |
| `Shift+Alt+C` | Copy full path |
| `Delete` | Move to Trash |
| `Shift+Delete` | Delete permanently |
| `Esc` | Close floating menu / clear filter or search |
