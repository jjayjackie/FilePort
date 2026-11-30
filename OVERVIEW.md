# Folder

**Folder** is a VS Code-grade File Explorer plugin for Paseo that turns every local and SSH-connected host into a fast, seamless, multi-tab workspace.

## What Folder Does

- **Extension-Colored Icons, Tree Guides & Smart Path Bar** — Distinct theme-aware SVG icons and colors for 30+ file extensions and folder roles, crisp vertical tree indentation guides, smart `…` middle-truncating breadcrumbs with click-to-edit Go-to-Path input, `..` parent row, Back/Forward history, recursive search, and explicit Read-Only / Read-Write root grants.
- **Native Multi-Tab Opening & Follow Active File** — Double-click any file or choose **Open to the Side** to open it directly inside Paseo's native multi-tab editor and viewer, and toggle **Follow Active File** in the Explorer toolbar or Settings to automatically locate and focus whichever editor tab you switch to.
- **Full-Tab Side-by-Side File Compare** — Compare any two files (even across folders or workspaces) in a full-size Paseo workspace tab with Side-by-Side / Unified views, inline character diff highlighting, collapsible unchanged regions, hunk navigation, and swap sides.
- **Floating VS Code-Style Context Menu** — Instant right-click menu on any file, folder, or empty space with zero modal interruptions and smooth right-click switching across rows.
- **Cross-Workspace & Cross-Host File Transfer** — Cut, copy, and paste files or folders across different workspaces and even across different connected Paseo hosts with conflict handling and resumable chunked streaming.
- **Full Drag-and-Drop** — Drag rows onto folders, the `..` parent row, or another workspace/host panel, with 550 ms hover auto-expand on collapsed directories and external OS file/folder drop uploads.
- **Universal OS Clipboard Paste (`Ctrl+V` / `Cmd+V`)** — Paste directly from Windows **Win+V Clipboard History**, Windows Explorer, macOS Finder, WeChat, Feishu, Preview, CleanShot, or Linux Wayland/X11 clipboards—supporting files, folders, screenshots/images, HTML inline images, and text snippets.
- **Zero-Touch Local Mount & Desktop Integration** — Reveal remote SSH files in local Finder / File Explorer or open them in an external terminal with zero pairing codes. Folder automatically discovers and materializes SMB, SSHFS, macFUSE, FUSE-T, WinFsp, and GVFS mounts, and even works when Folder is only installed on the remote SSH host.
- **Safe Recovery & Strict Isolation** — Plugin-managed Trash with restore/purge, owner-verified private storage with automatic legacy `file-port` / `vela` migration, atomic writes, and symlink escape protection.

## Data and access

When you open the Explorer on a remote host, Folder creates or reuses a background workspace named "FilePort Desktop Bridge" on your local connected Paseo host (even when Folder is not installed locally) and runs read-only shell or PowerShell probes (cached with a 20–45 s refresh window) to list active mounts and read `Host`, `HostName`, `User`, and `Port` from `~/.ssh/config` (never private keys, `known_hosts`, SSH agent sockets, or keychains). When you paste (`Ctrl+V` / `Cmd+V`), Folder reads files or images from your OS clipboard (capped at 150 entries, 8 MB per file, and 24 MB total) and uploads them to the target directory. On the plugin host, Folder also reads `~/.ssh/config` host aliases, lists mounts read-only, and starts your file manager, external terminal, default app, or `ssh -t` only when you choose those actions. Extra folders you grant, including your home folder, become readable or writable according to the mode you select; turn off **Allow Wider Root Grants** in settings to restrict access to workspace and preconfigured roots.
