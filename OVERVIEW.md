FilePort is a VS Code-style File Explorer for Paseo featuring parent directory navigation, an anchored floating right-click context menu, native Paseo multi-tab file opening, drag-and-drop SSH file uploads, cancellable downloads, integrated terminal launching, and zero-pairing desktop Reveal & External Terminal actions.

## What it does

- Opens as an expandable file tree inside Paseo's Explorer sidebar or workspace pane starting at the active workspace directory, with inline folder expand/collapse, inline rename and file/folder creation, and parent navigation above the workspace root via Up, `..`, clickable breadcrumbs, and authorized root grants.
- Provides a VS Code-style floating right-click context menu anchored directly at the pointer (never a centered modal dialog) with keyboard shortcuts: Open to the Side, Open With, Reveal in Finder or File Explorer, Open in Integrated Terminal, Open in External Terminal, Select for Compare, Cut/Copy/Paste, Download, Copy Path/Relative Path, Rename, Move to Trash, and Delete Permanently.
- Opens files directly into Paseo's native multi-tab file viewer/editor on double-click or keyboard shortcut so you can keep multiple files open side-by-side without overwriting tabs (including parent-directory files above the workspace root), plus on-demand two-file unified diff comparison.
- Accepts desktop drag-and-drop files and nested folders (preserving empty directories and >100-item folders), clipboard file paste, and native pickers over Paseo plugin RPC using 256 KiB binary frames (192 KiB base64 fallback), SHA-256 verification, atomic staging, and per-file conflict resolution.
- Automatically detects your local desktop Paseo daemon without pairing codes, screen switches, or requiring a second local FilePort installation over SSH, pre-warming active SSHFS, macFUSE, FUSE-T, WinFsp, GVFS SFTP, SMB, and NFS mounts (including `~/.ssh/config` host aliases) so Reveal in File Explorer / Finder, Open With, and External Terminal launch instantaneously in 1 click.

## Data access, storage, and security

- Filesystem operations run on the active Paseo host's daemon and are confined to explicitly granted root directories with root identity checks, ancestor symlink/junction confinement, `O_NOFOLLOW` descriptor verification, and automatic exclusion of FilePort's private data directory. Symbolic links are never followed during recursive search, copy, archive downloads, or permanent deletion.
- Uploaded bytes stream directly between the Paseo client and the destination Paseo host daemon, staging in owner-only temporary files (`0600` on POSIX, verified owner-SID ACL on Windows) with atomic exclusive publication or write-ahead verified displacement, preserving existing file modes on replacement. FilePort opens no additional network ports and sends no data to external services.
- Each host stores its authorized root grants, write-ahead operation journal, staging manifests, recoverable workspace-scoped trash, and optional custom mount mappings privately (`0700`/`0600` on POSIX, owner-only ACLs on Windows) under `$PASEO_HOME/plugin-data/file-port/`.
- Native file manager, default-app, and terminal launchers invoke allowlisted absolute-path OS binaries with argument arrays only (never concatenating untrusted paths into shells) and revalidate live mount presence and canonical prefix containment immediately before launch.

## Requirements and limitations

- Requires Paseo 0.18.1 or later on the host you browse. Over SSH, local Reveal in Finder/File Explorer, Open With, and External Terminal work automatically via your local Paseo Desktop daemon with zero pairing and no local plugin installation required.
- Drag-and-drop uploads and local save pickers are supported on desktop and web clients; iOS and Android clients support browsing, side editing, and server-side file operations.
- Supports English and Simplified Chinese following the Paseo app language.
