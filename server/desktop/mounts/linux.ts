import { execFile } from "node:child_process";
import { access, constants, readFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import type { DiscoveredMount, MountProtocol } from "../../../shared/schemas";
import { sha256Hex } from "../../storage";

const execFileAsync = promisify(execFile);

/** Decodes octal escape sequences used in `/proc/self/mountinfo` (e.g. `\040` -> space). */
export function unescapeMountInfoField(value: string): string {
  return value.replace(/\\([0-7]{3})/g, (_, oct: string) => String.fromCharCode(Number.parseInt(oct, 8)));
}

function safeDecodeUriComponent(value: string): string | null {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

function parseSshfsSource(source: string): {
  user: string | null;
  host: string | null;
  port: number | null;
  remotePrefix: string | null;
  isHomeRelative: boolean;
} {
  const cleaned = source.trim();
  if (cleaned.startsWith("ssh://") || cleaned.startsWith("sftp://")) {
    try {
      const parsed = new URL(cleaned);
      const user = parsed.username ? safeDecodeUriComponent(parsed.username) : null;
      const hasExplicitPath = parsed.pathname.length > 0;
      const remotePrefix = hasExplicitPath ? safeDecodeUriComponent(parsed.pathname) : null;
      if (parsed.username && user === null) {
        return { user: null, host: null, port: null, remotePrefix: null, isHomeRelative: true };
      }
      if (hasExplicitPath && remotePrefix === null) {
        return { user: null, host: null, port: null, remotePrefix: null, isHomeRelative: true };
      }
      return {
        user,
        host: parsed.hostname ? parsed.hostname.replace(/^\[|\]$/g, "") : null,
        port: parsed.port ? Number.parseInt(parsed.port, 10) : null,
        remotePrefix,
        isHomeRelative: !remotePrefix || !remotePrefix.startsWith("/"),
      };
    } catch {
      return { user: null, host: null, port: null, remotePrefix: null, isHomeRelative: true };
    }
  }
  const bracketMatch = /^(?:([^@:/]+)@)?\[([^\]]+)\]:(.*)$/.exec(cleaned);
  if (bracketMatch) {
    const rawPath = bracketMatch[3] ?? "";
    const isAbsoluteRemote = rawPath.startsWith("/");
    return {
      user: bracketMatch[1] ?? null,
      host: bracketMatch[2] ?? null,
      port: null,
      remotePrefix: isAbsoluteRemote ? rawPath : null,
      isHomeRelative: !isAbsoluteRemote,
    };
  }
  const simpleMatch = /^(?:([^@:/]+)@)?([^:/]+):(.*)$/.exec(cleaned);
  if (simpleMatch) {
    const rawPath = simpleMatch[3] ?? "";
    const isAbsoluteRemote = rawPath.startsWith("/");
    return {
      user: simpleMatch[1] ?? null,
      host: simpleMatch[2] ?? null,
      port: null,
      remotePrefix: isAbsoluteRemote ? rawPath : null,
      isHomeRelative: !isAbsoluteRemote,
    };
  }
  return { user: null, host: null, port: null, remotePrefix: null, isHomeRelative: true };
}

function parseSmbSource(source: string): { host: string | null; remotePrefix: string | null } {
  const match = /^\/\/([^/]+)(\/.*)?$/.exec(source.trim());
  if (!match) return { host: null, remotePrefix: null };
  return { host: match[1] ?? null, remotePrefix: match[2] || "/" };
}

function classifyLinuxFsType(fsType: string): MountProtocol | null {
  const lower = fsType.toLowerCase();
  if (lower === "fuse.sshfs" || lower === "sshfs") return "sshfs";
  if (lower === "cifs" || lower === "smb3" || lower === "smbfs") return "smb";
  if (lower === "nfs" || lower === "nfs4") return "nfs";
  if (lower === "fuse.gvfsd-fuse") return "sftp";
  return null;
}

/** Extracts `fuse.gvfsd-fuse` mountpoint roots (e.g. `/run/user/1000/gvfs`) from `/proc/self/mountinfo`. */
export function extractLinuxGvfsFuseRoots(content: string): string[] {
  const roots: string[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const tokens = line.split(" ");
    const sepIdx = tokens.indexOf("-");
    if (sepIdx < 6 || sepIdx + 1 >= tokens.length) continue;
    const fsType = unescapeMountInfoField(tokens[sepIdx + 1] ?? "").toLowerCase();
    if (fsType === "fuse.gvfsd-fuse") {
      const mountpoint = unescapeMountInfoField(tokens[4] ?? "");
      if (mountpoint && mountpoint.startsWith("/")) {
        roots.push(mountpoint);
      }
    }
  }
  return roots;
}

/**
 * Pure parser for Linux `/proc/self/mountinfo`.
 * - Respects field [3] (mount root) so subdirectory bind mounts never resolve to the wrong prefix.
 * - Captures kernel mount ID (`tokens[0]`) in `liveInstanceId` so unmount/remount swaps are detected.
 * - Strips all mount options so credentials never escape.
 */
export function parseLinuxMountInfo(content: string): DiscoveredMount[] {
  const mounts: DiscoveredMount[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const tokens = line.split(" ");
    const sepIdx = tokens.indexOf("-");
    if (sepIdx < 6 || sepIdx + 2 >= tokens.length) continue;

    const kernelMountId = tokens[0] ?? "";
    const mountRoot = unescapeMountInfoField(tokens[3] ?? "/");
    const mountpoint = unescapeMountInfoField(tokens[4] ?? "");
    const fsType = unescapeMountInfoField(tokens[sepIdx + 1] ?? "");
    const source = unescapeMountInfoField(tokens[sepIdx + 2] ?? "");
    const protocol = classifyLinuxFsType(fsType);
    if (!protocol || !mountpoint) continue;

    let remoteHost: string | null = null;
    let remoteUser: string | null = null;
    let remotePort: number | null = null;
    let remotePrefix: string | null = null;
    let requiresExplicitMapping = false;
    let note: string | null = null;

    if (protocol === "sshfs") {
      const parsed = parseSshfsSource(source);
      remoteHost = parsed.host;
      remoteUser = parsed.user;
      remotePort = parsed.port;
      remotePrefix = parsed.remotePrefix;
      if (parsed.isHomeRelative || !remotePrefix) {
        requiresExplicitMapping = true;
        note = "Home-relative SSHFS mount requires confirming the absolute remote prefix";
      }
    } else if (protocol === "smb") {
      const parsed = parseSmbSource(source);
      remoteHost = parsed.host;
      remotePrefix = parsed.remotePrefix;
      requiresExplicitMapping = true;
      note = "SMB share requires confirming the corresponding remote filesystem path";
    } else if (protocol === "nfs") {
      const parsed = parseSshfsSource(source);
      remoteHost = parsed.host;
      remotePrefix = parsed.remotePrefix;
      requiresExplicitMapping = true;
      note = "NFS export requires confirming the corresponding remote filesystem path";
    } else if (protocol === "sftp") {
      continue;
    }

    if (mountRoot && mountRoot !== "/") {
      const cleanRoot = mountRoot.startsWith("/") ? mountRoot : `/${mountRoot}`;
      if (remotePrefix) {
        remotePrefix =
          remotePrefix === "/"
            ? cleanRoot
            : `${remotePrefix.replace(/\/+$/, "")}${cleanRoot}`;
      }
      requiresExplicitMapping = true;
      note = `Subdirectory bind mount (root ${mountRoot}) requires confirming the effective remote prefix`;
    }

    if (remoteHost && /^(localhost|127\.0\.0\.1|::1)$/i.test(remoteHost)) {
      requiresExplicitMapping = true;
      note = "Loopback mount endpoint cannot uniquely identify a remote SSH host";
    }

    const identityMaterial = `linux|${fsType}|${mountRoot}|${mountpoint}|${remoteUser ?? ""}|${remoteHost ?? ""}|${remotePort ?? ""}|${remotePrefix ?? ""}`;
    mounts.push({
      mountId: sha256Hex(identityMaterial).slice(0, 32),
      liveInstanceId: kernelMountId ? `linux-mnt-${kernelMountId}` : undefined,
      protocol,
      localMountpoint: mountpoint,
      remoteUri: null,
      remoteHost,
      remoteUser,
      remotePort,
      remotePrefix,
      mountRoot,
      fsType,
      requiresExplicitMapping,
      supportsPosixCwd: true,
      note,
    });
  }
  return mounts;
}

/** Sanitizes an `sftp://` URI by stripping credentials, query strings, and fragments. */
export function sanitizeSftpUri(rawUri: string): string | null {
  try {
    const parsed = new URL(rawUri);
    if (parsed.protocol !== "sftp:") return null;
    const host = parsed.hostname;
    if (!host) return null;
    const port = parsed.port ? `:${parsed.port}` : "";
    let user = "";
    if (parsed.username) {
      const decodedUser = safeDecodeUriComponent(parsed.username);
      if (decodedUser === null) return null;
      user = `${encodeURIComponent(decodedUser)}@`;
    }
    const cleanPath = parsed.pathname || "/";
    return `sftp://${user}${host}${port}${cleanPath}`;
  } catch {
    return null;
  }
}

export interface GioSftpMountHints {
  host: string;
  user: string | null;
  port: number | null;
  remotePrefix: string;
}

/**
 * Pure parser for real `gio mount -li` output identifying GVFS `sftp://` mounts.
 * - Handles indented `Mount(N):` blocks, `Mount root:`, `default_location=`, `activation_root=`, and `-> sftp://...`.
 * - Isolates malformed `%` escapes per mount block so one bad entry NEVER aborts discovery!
 */
export function parseGioMountList(
  output: string,
  resolveFusePath?: (hints: GioSftpMountHints) => string | null,
): DiscoveredMount[] {
  const mounts: DiscoveredMount[] = [];
  const blocks = output.split(/\r?\n(?=\s*Mount\(\d+\):)/);
  for (const block of blocks) {
    try {
      const uriMatch =
        /default_location=(sftp:\/\/[^\s]+)/i.exec(block) ??
        /activation_root=(sftp:\/\/[^\s]+)/i.exec(block) ??
        /Mount\s+root:\s*(sftp:\/\/[^\s]+)/i.exec(block) ??
        /Mount\(\d+\):[^\r\n]*->\s*(sftp:\/\/[^\s]+)/i.exec(block);
      if (!uriMatch) continue;

      const parsed = new URL(uriMatch[1]);
      const sanitizedUri = sanitizeSftpUri(uriMatch[1]);
      if (!sanitizedUri) continue;

      const host = parsed.hostname.replace(/^\[|\]$/g, "") || null;
      const port = parsed.port ? Number.parseInt(parsed.port, 10) : null;
      const user = parsed.username ? safeDecodeUriComponent(parsed.username) : null;
      const remotePrefix = safeDecodeUriComponent(parsed.pathname || "/");
      if ((parsed.username && user === null) || remotePrefix === null) continue;

      const localMatch =
        /local_path=(\/[^\r\n]+)/i.exec(block) ??
        /Mount\(\d+\):[^\r\n]*->\s*(\/run\/user\/[^\r\n]+)/i.exec(block);
      let localMountpoint = localMatch ? localMatch[1].trim() : null;
      if (!localMountpoint && host && resolveFusePath) {
        localMountpoint = resolveFusePath({ host, user, port, remotePrefix });
      }

      const supportsPosixCwd = Boolean(localMountpoint);
      const identityMaterial = `gvfs|${localMountpoint ?? ""}|${sanitizedUri}|${user ?? ""}|${host ?? ""}|${port ?? ""}|${remotePrefix}`;
      mounts.push({
        mountId: sha256Hex(identityMaterial).slice(0, 32),
        liveInstanceId: undefined,
        protocol: "sftp",
        localMountpoint,
        remoteUri: sanitizedUri,
        remoteHost: host,
        remoteUser: user,
        remotePort: port,
        remotePrefix,
        mountRoot: "/",
        fsType: "gvfs-sftp",
        requiresExplicitMapping: !host || /^(localhost|127\.0\.0\.1|::1)$/i.test(host),
        supportsPosixCwd,
        note: supportsPosixCwd ? null : "GVFS URI supports file-manager reveal but not POSIX terminal working directory",
      });
    } catch {
      // Isolate malformed URIs or percent-encoding errors per mount block.
      continue;
    }
  }
  return mounts;
}

export interface LinuxTopologyEntry {
  mountpoint: string;
  fsType: string;
  liveInstanceId?: string;
}

/**
 * Parses ALL Linux `/proc/self/mountinfo` entries (including local/bind/tmpfs mounts!) without
 * filtering by network protocol or truncating to UI limits, so authorization always detects
 * nested local/bind mounts shadowing an SSHFS/SMB/NFS mount.
 */
export function parseAllLinuxMountpoints(content: string): LinuxTopologyEntry[] {
  const out: LinuxTopologyEntry[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const tokens = line.split(" ");
    const sepIdx = tokens.indexOf("-");
    if (sepIdx < 6 || sepIdx + 1 >= tokens.length) continue;
    const kernelMountId = tokens[0] ?? "";
    const mountpoint = unescapeMountInfoField(tokens[4] ?? "");
    const fsType = unescapeMountInfoField(tokens[sepIdx + 1] ?? "");
    if (!mountpoint || !mountpoint.startsWith("/")) continue;
    out.push({
      mountpoint,
      fsType,
      ...(kernelMountId ? { liveInstanceId: `linux-mnt-${kernelMountId}` } : {}),
    });
  }
  return out;
}

export async function discoverAllLinuxMountpoints(): Promise<LinuxTopologyEntry[]> {
  const mountInfo = await readFile("/proc/self/mountinfo", "utf8");
  return parseAllLinuxMountpoints(mountInfo);
}

export async function discoverLinuxMounts(): Promise<DiscoveredMount[]> {
  const mounts: DiscoveredMount[] = [];
  const mountInfo = await readFile("/proc/self/mountinfo", "utf8").catch(() => "");
  const gvfsFuseRoots = mountInfo ? extractLinuxGvfsFuseRoots(mountInfo) : [];
  if (mountInfo) {
    mounts.push(...parseLinuxMountInfo(mountInfo));
  }
  const gioOut = await execFileAsync("gio", ["mount", "-li"], {
    timeout: 2500,
    maxBuffer: 256 * 1024,
  })
    .then((res) => res.stdout)
    .catch(() => "");
  if (gioOut) {
    const gioMounts = parseGioMountList(gioOut);
    // Attach verified GVFS FUSE mount paths from `/run/user/<uid>/gvfs/sftp:host=...` when accessible!
    for (const mount of gioMounts) {
      if (!mount.localMountpoint && mount.remoteHost && gvfsFuseRoots.length > 0) {
        const attrs = [`host=${mount.remoteHost}`];
        if (mount.remotePort) attrs.push(`port=${mount.remotePort}`);
        if (mount.remoteUser) attrs.push(`user=${mount.remoteUser}`);
        const folderName = `sftp:${attrs.join(",")}`;
        for (const fuseRoot of gvfsFuseRoots) {
          const candidate = join(fuseRoot, folderName);
          const ok = await access(candidate, constants.R_OK)
            .then(() => true)
            .catch(() => false);
          if (ok) {
            mount.localMountpoint = candidate;
            mount.supportsPosixCwd = true;
            mount.note = null;
            break;
          }
        }
      }
      mounts.push(mount);
    }
  }
  return mounts;
}
