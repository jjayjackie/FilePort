import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { promisify } from "node:util";
import type { DiscoveredMount, MountProtocol } from "../../../shared/schemas";
import { sha256Hex } from "../../storage";

const execFileAsync = promisify(execFile);

/** Decodes octal escape sequences used in `/proc/self/mountinfo` (e.g. `\040` -> space). */
export function unescapeMountInfoField(value: string): string {
  return value.replace(/\\([0-7]{3})/g, (_, oct: string) => String.fromCharCode(Number.parseInt(oct, 8)));
}

function parseSshfsSource(source: string): {
  user: string | null;
  host: string | null;
  port: number | null;
  remotePrefix: string | null;
} {
  const cleaned = source.trim();
  if (cleaned.startsWith("ssh://") || cleaned.startsWith("sftp://")) {
    try {
      const parsed = new URL(cleaned);
      return {
        user: parsed.username ? decodeURIComponent(parsed.username) : null,
        host: parsed.hostname ? parsed.hostname.replace(/^\[|\]$/g, "") : null,
        port: parsed.port ? Number.parseInt(parsed.port, 10) : null,
        remotePrefix: decodeURIComponent(parsed.pathname || "/"),
      };
    } catch {
      return { user: null, host: null, port: null, remotePrefix: null };
    }
  }
  const bracketMatch = /^(?:([^@:/]+)@)?\[([^\]]+)\]:(.*)$/.exec(cleaned);
  if (bracketMatch) {
    return {
      user: bracketMatch[1] ?? null,
      host: bracketMatch[2] ?? null,
      port: null,
      remotePrefix: bracketMatch[3] || "/",
    };
  }
  const simpleMatch = /^(?:([^@:/]+)@)?([^:/]+):(.*)$/.exec(cleaned);
  if (simpleMatch) {
    return {
      user: simpleMatch[1] ?? null,
      host: simpleMatch[2] ?? null,
      port: null,
      remotePrefix: simpleMatch[3] || "/",
    };
  }
  return { user: null, host: null, port: null, remotePrefix: null };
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

/**
 * Pure parser for Linux `/proc/self/mountinfo`.
 * - Respects field [3] (mount root) so subdirectory bind mounts never resolve to the wrong prefix.
 * - Strips all mount options so credentials never escape.
 * - Includes full endpoint metadata in `mountId`.
 */
export function parseLinuxMountInfo(content: string): DiscoveredMount[] {
  const mounts: DiscoveredMount[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const tokens = line.split(" ");
    const sepIdx = tokens.indexOf("-");
    if (sepIdx < 6 || sepIdx + 2 >= tokens.length) continue;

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
    const user = parsed.username ? `${encodeURIComponent(decodeURIComponent(parsed.username))}@` : "";
    const cleanPath = parsed.pathname || "/";
    return `sftp://${user}${host}${port}${cleanPath}`;
  } catch {
    return null;
  }
}

/**
 * Pure parser for `gio mount -li` output identifying GVFS `sftp://` mounts.
 * Keeps `localMountpoint` strictly for POSIX FUSE paths and stores sanitized `remoteUri` separately.
 */
export function parseGioMountList(output: string): DiscoveredMount[] {
  const mounts: DiscoveredMount[] = [];
  const blocks = output.split(/\n(?=Mount\(\d+\):)/);
  for (const block of blocks) {
    const uriMatch =
      /default_location=(sftp:\/\/[^\s]+)/i.exec(block) ?? /activation_root=(sftp:\/\/[^\s]+)/i.exec(block);
    if (!uriMatch) continue;
    let parsed: URL;
    try {
      parsed = new URL(uriMatch[1]);
    } catch {
      continue;
    }
    const sanitizedUri = sanitizeSftpUri(uriMatch[1]);
    if (!sanitizedUri) continue;

    const localMatch =
      /local_path=(\/[^\r\n]+)/i.exec(block) ?? /Mount\([^)]+\):.*->\s*(\/run\/user\/[^\r\n]+)/i.exec(block);
    const localMountpoint = localMatch ? localMatch[1].trim() : null;
    const supportsPosixCwd = Boolean(localMountpoint);
    const host = parsed.hostname.replace(/^\[|\]$/g, "") || null;
    const port = parsed.port ? Number.parseInt(parsed.port, 10) : null;
    const user = parsed.username ? decodeURIComponent(parsed.username) : null;
    const remotePrefix = decodeURIComponent(parsed.pathname || "/");

    const identityMaterial = `gvfs|${localMountpoint ?? ""}|${sanitizedUri}|${user ?? ""}|${host ?? ""}|${port ?? ""}|${remotePrefix}`;
    mounts.push({
      mountId: sha256Hex(identityMaterial).slice(0, 32),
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
  }
  return mounts;
}

export async function discoverLinuxMounts(): Promise<DiscoveredMount[]> {
  const mounts: DiscoveredMount[] = [];
  const mountInfo = await readFile("/proc/self/mountinfo", "utf8").catch(() => "");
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
    mounts.push(...parseGioMountList(gioOut));
  }
  return mounts;
}
