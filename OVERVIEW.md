# Vela

**Vela** is a VS Code-grade File Explorer plugin for Paseo that turns every local and SSH-connected host into a fast, seamless, multi-tab workspace.

## What Vela Does

- **Full-Tree & Parent Directory Navigation** — Step cleanly above the workspace root with clickable breadcrumbs, `..` parent row, Back/Forward history, recent directory jumps, recursive filename search, and explicit Read-Only / Read-Write root grants.
- **Native Multi-Tab File Opening** — Double-click any file or choose **Open to the Side** to open it directly inside Paseo's native multi-tab editor and viewer, keeping multiple files open simultaneously with zero custom-editor clutter.
- **Floating VS Code-Style Context Menu** — Instant right-click menu on any file, folder, or empty space with zero modal interruptions and smooth right-click switching across rows.
- **Cross-Workspace & Cross-Host File Transfer** — Cut, copy, and paste files or folders across different workspaces and even across different connected Paseo hosts with conflict handling and resumable chunked streaming.
- **Full Drag-and-Drop** — Drag rows onto folders, the `..` parent row, or another workspace/host panel, with 550 ms hover auto-expand on collapsed directories and external OS file/folder drop uploads.
- **Universal OS Clipboard Paste (`Ctrl+V` / `Cmd+V`)** — Paste directly from Windows **Win+V Clipboard History**, Windows Explorer, macOS Finder, WeChat, Feishu, Preview, CleanShot, or Linux Wayland/X11 clipboards—supporting files, folders, screenshots/images, HTML inline images, and text snippets.
- **Zero-Touch Local Mount & Desktop Integration** — Reveal remote SSH files in local Finder / File Explorer or open them in an external terminal with zero pairing codes. Vela automatically discovers and materializes SMB, SSHFS, macFUSE, FUSE-T, WinFsp, and GVFS mounts, and even works when Vela is only installed on the remote SSH host.
- **Safe Recovery & Strict Isolation** — Plugin-managed Trash with restore/purge, owner-verified private storage with automatic legacy `file-port` migration, atomic writes, and symlink escape protection.
