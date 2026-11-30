import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { DiscoveredMount, MountProtocol } from "../../../shared/schemas";
import { sha256Hex } from "../../storage";

const execFileAsync = promisify(execFile);

function safeDecode(value: string): string | null {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

/**
 * Pure parser for macOS `/sbin/mount` lines:
 *   `<source> on <mountpoint> (<fstype>, opt1, opt2, ...)`
 * Drops all mount options, strips SMB credentials, flags Fuse-T/loopback mounts for explicit
 * mapping, hashes the full endpoint tuple into `mountId`, and records `liveInstanceId`.
 */
export function parseDarwinMountOutput(output: string): DiscoveredMount[] {
  const mounts: DiscoveredMount[] = [];
  const lineRe = /^(.+?)\s+on\s+(\/.+?)\s+\(([^,)]+)/;

  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = lineRe.exec(line);
    if (!match) continue;
    const source = match[1].trim();
    const mountpoint = match[2].trim();
    const fsType = match[3].trim().toLowerCase();

    let protocol: MountProtocol | null = null;
    let remoteHost: string | null = null;
    let remoteUser: string | null = null;
    let remotePort: number | null = null;
    let remotePrefix: string | null = null;
    let requiresExplicitMapping = false;
    let note: string | null = null;

    if (
      fsType.includes("fuse-t") ||
      source.toLowerCase().includes("fuse-t") ||
      (fsType === "nfs" && /^localhost:|^127\.0\.0\.1:|^\[?::1\]?:/i.test(source))
    ) {
      protocol = "fuse-t";
      requiresExplicitMapping = true;
      note = "Fuse-T / loopback export cannot uniquely identify the original SSH host; bind an explicit mapping";
    } else if (fsType.includes("macfuse") || fsType.includes("osxfuse") || fsType.includes("sshfs")) {
      protocol = "sshfs";
      const parsed = parseMacSshfsSource(source);
      remoteHost = parsed.host;
      remoteUser = parsed.user;
      remotePort = parsed.port;
      remotePrefix = parsed.remotePrefix;
      if (!remoteHost || /^(localhost|127\.0\.0\.1|::1)$/i.test(remoteHost)) {
        requiresExplicitMapping = true;
        note = "SSHFS endpoint uses a loopback or unrecognized source; bind an explicit mapping";
      } else if (parsed.isHomeRelative || !remotePrefix) {
        requiresExplicitMapping = true;
        note = "Home-relative SSHFS mount requires confirming the absolute remote prefix";
      }
    } else if (fsType === "smbfs") {
      protocol = "smb";
      const parsed = parseMacSmbSource(source);
      remoteHost = parsed.host;
      remoteUser = parsed.user;
      remotePrefix = parsed.remotePrefix;
      requiresExplicitMapping = true;
      note = "SMB share requires confirming the remote filesystem prefix";
    } else if (fsType === "nfs") {
      protocol = "nfs";
      const parsed = parseMacSshfsSource(source);
      remoteHost = parsed.host;
      remotePrefix = parsed.remotePrefix;
      requiresExplicitMapping = true;
      note = "NFS export requires confirming the remote filesystem prefix";
    } else {
      continue;
    }

    const identityMaterial = `darwin|${fsType}|${mountpoint}|${remoteUser ?? ""}|${remoteHost ?? ""}|${remotePort ?? ""}|${remotePrefix ?? ""}`;
    mounts.push({
      mountId: sha256Hex(identityMaterial).slice(0, 32),
      liveInstanceId: undefined,
      protocol,
      localMountpoint: mountpoint,
      remoteUri: null,
      remoteHost,
      remoteUser,
      remotePort,
      remotePrefix,
      mountRoot: "/",
      fsType,
      requiresExplicitMapping,
      supportsPosixCwd: true,
      note,
    });
  }
  return mounts;
}

function parseMacSshfsSource(source: string): {
  user: string | null;
  host: string | null;
  port: number | null;
  remotePrefix: string | null;
  isHomeRelative: boolean;
} {
  const bracket = /^(?:([^@:/]+)@)?\[([^\]]+)\]:(.*)$/.exec(source);
  if (bracket) {
    const rawPath = bracket[3] ?? "";
    const isAbsoluteRemote = rawPath.startsWith("/");
    return {
      user: bracket[1] ?? null,
      host: bracket[2] ?? null,
      port: null,
      remotePrefix: isAbsoluteRemote ? rawPath : null,
      isHomeRelative: !isAbsoluteRemote,
    };
  }
  const simple = /^(?:([^@:/]+)@)?([^:/]+):(.*)$/.exec(source);
  if (simple) {
    const rawPath = simple[3] ?? "";
    const isAbsoluteRemote = rawPath.startsWith("/");
    return {
      user: simple[1] ?? null,
      host: simple[2] ?? null,
      port: null,
      remotePrefix: isAbsoluteRemote ? rawPath : null,
      isHomeRelative: !isAbsoluteRemote,
    };
  }
  return { user: null, host: null, port: null, remotePrefix: null, isHomeRelative: true };
}

function parseMacSmbSource(source: string): {
  user: string | null;
  host: string | null;
  remotePrefix: string | null;
} {
  // Always strip any password component from `//user:pass@host/share`.
  const cleaned = source.replace(/^\/\//, "");
  const slashIdx = cleaned.indexOf("/");
  const authority = slashIdx >= 0 ? cleaned.slice(0, slashIdx) : cleaned;
  const sharePath = slashIdx >= 0 ? cleaned.slice(slashIdx) : "/";
  const atIdx = authority.lastIndexOf("@");
  const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
  const userPart = atIdx >= 0 ? authority.slice(0, atIdx).split(":")[0] : null;
  const host = hostPort.replace(/:\d+$/, "").replace(/^\[|\]$/g, "") || null;
  return {
    user: userPart ? safeDecode(userPart) : null,
    host,
    remotePrefix: safeDecode(sharePath || "/") ?? "/",
  };
}

export interface DarwinTopologyEntry {
  mountpoint: string;
  fsType: string;
  sourceSpec?: string;
}

/**
 * Parses ALL macOS `/sbin/mount` entries (including local APFS/devfs/nullfs/nested mounts and
 * same-path overmounts) without filtering by network protocol so mount authorization detects both
 * local volumes mounted beneath a share AND second mounts stacked at the exact same mountpoint.
 */
export function parseAllDarwinMountpoints(output: string): DarwinTopologyEntry[] {
  const out: DarwinTopologyEntry[] = [];
  const lineRe = /^(.+?)\s+on\s+(\/.+?)\s+\(([^,)]+)/;
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = lineRe.exec(line);
    if (!match) continue;
    const sourceSpec = match[1].trim();
    const mountpoint = match[2].trim();
    const fsType = match[3].trim().toLowerCase();
    if (!mountpoint.startsWith("/")) continue;
    out.push({ mountpoint, fsType, sourceSpec });
  }
  return out;
}

export async function discoverAllDarwinMountpoints(): Promise<DarwinTopologyEntry[]> {
  const stdout = await execFileAsync("/sbin/mount", [], {
    timeout: 2500,
    maxBuffer: 1024 * 1024,
  }).then((res) => res.stdout);
  return parseAllDarwinMountpoints(stdout);
}

export async function discoverDarwinMounts(): Promise<DiscoveredMount[]> {
  const stdout = await execFileAsync("/sbin/mount", [], {
    timeout: 2500,
    maxBuffer: 256 * 1024,
  })
    .then((res) => res.stdout)
    .catch(() => "");
  return stdout ? parseDarwinMountOutput(stdout) : [];
}
