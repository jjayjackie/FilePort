FilePort 0.1.0 for Paseo: Explorer sidebar & workspace file workbench.

- **Parent directory & multi-root navigation**: step above workspace root with Up, `..`, clickable breadcrumbs, Back/Forward history, and explicit revocable read/read-write root grants.
- **Desktop-to-SSH drag-and-drop uploads**: drop files, empty folders, and >100-item directories or paste files directly into remote Paseo hosts over 256 KiB binary RPC frames (with 192 KiB canonical base64 fallback), SHA-256 verification, atomic staging, and `Skip` / `Keep both` / `Replace` conflict resolution.
- **File & folder `.tar` downloads**: streaming File System Access API writes (with bounded 32 MiB Blob fallback) and zero-dependency POSIX ustar folder archives.
- **SSH mount discovery & desktop OS integration**: one-time desktop pairing, Linux `/proc/self/mountinfo` + GIO SFTP, macOS macFUSE/SMB/NFS/Fuse-T, and Windows SMB/SSHFS-Win discovery, revision-checked persistent mappings, live mount revalidation, Finder/File Explorer/Files reveal, native terminal launch, and safe OpenSSH terminal launch.
- **Paseo integrated terminal**: open and focus a Paseo terminal at the exact selected directory (or file's parent) on the active host.
- **Industrial UI & bilingual support**: narrow 240–360 pt Explorer dock, wide 600/840 pt inspector & preview pane, compact touch mode, English & Simplified Chinese (`en` / `zh-CN`), and full cloud CI/CD verification across Linux, macOS, and Windows.
