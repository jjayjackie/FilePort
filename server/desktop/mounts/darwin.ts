import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { DiscoveredMount, MountProtocol } from "../../../shared/schemas";
import { sha256Hex } from "../../storage";

const execFileAsync = promisify(execFile);

/**
 * Pure parser for macOS `/sbin/mount` lines:
 *   `<source> on <mountpoint> (<fstype>, opt1, opt2, ...)`
 * Deliberately drops mount options (only reads the filesystem type token) and flags
 * Fuse-T / loopback mounts as requiring explicit user mapping.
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

    if (fsType.includes("fuse-t") || source.toLowerCase().includes("fuse-t") || (fsType === "nfs" && /^localhost:|^127\.0\.0\.1:|^\[?::1\]?:/i.test(source))) {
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

    mounts.push({
      mountId: sha256Hex(`darwin:${fsType}:${mountpoint}:${remoteHost ?? ""}:${remotePrefix ?? ""}`).slice(0, 24),
      protocol,
      localMountpoint: mountpoint,
      remoteHost,
      remoteUser,
      remotePort,
      remotePrefix,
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
} {
  const bracket = /^(?:([^@:/]+)@)?\[([^\]]+)\]:(.*)$/.exec(source);
  if (bracket) {
    return { user: bracket[1] ?? null, host: bracket[2] ?? null, port: null, remotePrefix: bracket[3] || "/" };
  }
  const simple = /^(?:([^@:/]+)@)?([^:/]+):(.*)$/.exec(source);
  if (simple) {
    return { user: simple[1] ?? null, host: simple[2] ?? null, port: null, remotePrefix: simple[3] || "/" };
  }
  return { user: null, host: null, port: null, remotePrefix: null };
}

function parseMacSmbSource(source: string): {
  user: string | null;
  host: string | null;
  remotePrefix: string | null;
} {
  // Strip any password portion if present in `//user:pass@host/share` before storing!
  const cleaned = source.replace(/^\/\//, "");
  const slashIdx = cleaned.indexOf("/");
  const authority = slashIdx >= 0 ? cleaned.slice(0, slashIdx) : cleaned;
  const sharePath = slashIdx >= 0 ? cleaned.slice(slashIdx) : "/";
  const atIdx = authority.lastIndexOf("@");
  const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
  const userPart = atIdx >= 0 ? authority.slice(0, atIdx).split(":")[0] : null;
  const host = hostPort.replace(/:\d+$/, "").replace(/^\[|\]$/g, "") || null;
  return {
    user: userPart ? decodeURIComponent(userPart) : null,
    host,
    remotePrefix: decodeURIComponent(sharePath || "/"),
  };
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
