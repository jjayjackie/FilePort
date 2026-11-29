FilePort is an Explorer and workspace file workbench for Paseo that supports parent directory navigation, chunked desktop-to-host file and folder uploads, archive downloads, Paseo terminal launching, and local OS file-manager and terminal actions for mounted remote directories.

## What it does

- Opens as a tab inside Paseo's Explorer sidebar or main workspace pane starting at the active workspace directory.
- Navigates above the workspace root using an Up button, selectable parent row, clickable breadcrumbs, history controls, and quick jumps to Workspace Root, Home, and authorized roots. Stepping outside the current scope prompts for explicit read-only or read/write root authorization, which can be revoked at any time.
- Accepts desktop drag-and-drop files and nested folders (preserving empty directories and directories with over 100 items), clipboard file paste, and file/folder pickers on desktop and web clients. Bytes stream directly from the Paseo client to the selected host over Paseo plugin RPC using 256 KiB binary frames (with 192 KiB canonical base64 fallback), SHA-256 verification, atomic same-filesystem staging, and per-file conflict resolution.
- Downloads individual files or streams whole directories as POSIX ustar `.tar` archives.
- Launches and focuses Paseo integrated terminals at the selected directory (or a file's parent) on the active host.
- Pairs with a local desktop Paseo daemon using a one-time confirmation code to discover SSHFS, macFUSE, Fuse-T, GVFS SFTP, SMB, NFS, and SSHFS-Win mounts, store persistent remote-to-local prefix mappings, and reveal mapped paths in Finder, Windows File Explorer, or Linux Files or open native and SSH terminals.

## Data access, storage, and security

- Filesystem operations run on the selected Paseo host's daemon and are confined to explicitly granted root directories. Symbolic links are never followed during recursive search, copy, or archive downloads.
- Uploaded bytes travel directly between the Paseo client and the destination Paseo host daemon; FilePort opens no additional network ports and sends no data to external services.
- Each host stores its own authorized root grants, operation journal, temporary transfer staging files, and recoverable trash privately (0600/0700 permissions on POSIX) under `$PASEO_HOME/plugin-data/file-port/`.
- Local desktop pairing records and remote-to-local mount mappings are stored exclusively on the local desktop host under `$PASEO_HOME/plugin-data/file-port/`. Mount discovery strips raw mount options so credentials are never surfaced to the UI.
- Native file manager and terminal launchers execute allowlisted binaries with explicit argument arrays (never a shell string), revalidate live mounts before opening, and require single-use expiring action tokens paired with HMAC-SHA256 device proofs.

## Requirements and limitations

- Requires Paseo 0.18.1 or later on each host you browse. Local Finder/Explorer reveal and native terminal integration additionally require FilePort installed and paired on the local desktop host.
- Drag-and-drop uploads and local file/save pickers are supported on desktop and web clients; iOS and Android clients support browsing and server-side file operations.
- Opening a file directly into Paseo's built-in side pane is not exposed by Paseo 0.18.1's public plugin SDK; FilePort provides a clickable workspace link for Paseo's preferred opener alongside a built-in bounded text and hex preview.
- Supports English and Simplified Chinese following the Paseo app language. See the repository README for setup and development details.
