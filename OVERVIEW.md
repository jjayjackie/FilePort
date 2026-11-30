FilePort is an Explorer and workspace file workbench for Paseo that supports parent directory navigation, chunked desktop-to-host file and folder uploads, cancellable archive downloads, Paseo terminal launching, and locally confirmed desktop file-manager and terminal actions for mounted remote directories.

## What it does

- Opens as a tab inside Paseo's Explorer sidebar or main workspace pane starting at the active workspace directory.
- Navigates above the workspace root using an Up button, selectable parent row, individual clickable breadcrumb segments, history controls, and quick jumps to Workspace Root, Home, authorized roots, and consent-aware recent directories. Stepping outside the current scope prompts for explicit read-only or read/write root authorization, which can be revoked at any time.
- Accepts desktop drag-and-drop files and nested folders (preserving empty directories and directories with over 100 items), clipboard file paste, and file/folder pickers on desktop and web clients. Bytes stream directly from the Paseo client to the selected host over Paseo plugin RPC using 256 KiB binary frames (with 192 KiB canonical base64 fallback), incremental SHA-256 verification, atomic no-replace staging, and per-file conflict resolution.
- Prepares individual file downloads and POSIX ustar `.tar` folder archives via cancellable background jobs (`download.prepare`) and streams them into the browser save target acquired on the initiating click gesture.
- Launches and focuses Paseo integrated terminals at the selected directory (or a file's parent, including recursive search hits) on the active host.
- Pairs with a local desktop Paseo daemon using an isolated owner-only local verification file (`pairing-code-<id>.txt`, with client pairing secrets kept strictly in memory for the active window session) to discover SSHFS, macFUSE, Fuse-T, GVFS SFTP, SMB, NFS, and SSHFS-Win mounts, store and edit persistent remote-to-local prefix mappings, and confirm revealing mapped paths in Finder, Windows File Explorer, or Linux Files or opening native and SSH terminals.

## Data access, storage, and security

- Filesystem operations run on the selected Paseo host's daemon and are confined to explicitly granted root directories with root identity checks, ancestor symlink/junction confinement, `O_NOFOLLOW` descriptor verification, and automatic exclusion of FilePort's own private data directory. Symbolic links are never followed during recursive search, copy, or archive downloads.
- Uploaded bytes travel directly between the Paseo client and the destination Paseo host daemon, staging exclusively inside the host's private staging directory before atomic no-replace or mode-preserving publication; FilePort opens no additional network ports and sends no data to external services.
- Each host stores its own authorized root grants, write-ahead operation journal, temporary transfer staging manifests, and workspace-scoped recoverable trash privately (POSIX 0700/0600 and Windows owner-only ACLs) under `$PASEO_HOME/plugin-data/<plugin-id-or-install-hash>/` (or `PASEO_PLUGIN_DATA_DIR`).
- Local desktop pairing records and remote-to-local mount mappings are stored exclusively on the local desktop host. Pairing challenges are written only to isolated owner-only local files (`pairing-code-<id>.txt`) and never returned over RPC; headless hosts disable pairing automatically. Mount discovery strips raw mount options and URI credentials before returning results.
- Native file manager and terminal launchers execute allowlisted binaries resolved to trusted absolute paths independently of untrusted working directories (never concatenating paths into shell or PowerShell commands, and gating automatic POSIX `cd` on POSIX remote shells), require local confirmation on the desktop host for remote handoffs, and revalidate live mount identity, ephemeral mount instance ID, mapping revision, and canonical mapped-prefix containment immediately before launch using single-use expiring tokens and request-bound HMAC-SHA256 proofs.

## Requirements and limitations

- Requires Paseo 0.18.1 or later on each host you browse. Local Finder/Explorer reveal and native terminal integration additionally require FilePort installed and paired on the local desktop host.
- Drag-and-drop uploads and local file/save pickers are supported on desktop and web clients; iOS and Android clients support browsing and server-side file operations.
- Opening a file directly into Paseo's built-in side pane is not exposed by Paseo 0.18.1's public plugin SDK; FilePort provides a safely escaped clickable workspace link for Paseo's preferred opener alongside a built-in bounded text and hex preview.
- Supports English and Simplified Chinese following the Paseo app language. See the repository README for setup and development details.
