import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { DiscoveredMount, MountProtocol } from "../../../shared/schemas";
import { sha256Hex } from "../../storage";

const execFileAsync = promisify(execFile);

interface SmbMappingRecord {
  LocalPath?: string | null;
  RemotePath?: string | null;
  Status?: string | null;
}

/**
 * Parses SSHFS-Win / WinFsp UNC syntax accurately per WinFsp documentation:
 * - `\\sshfs.r\user@host!port\srv\projects` and `\\sshfs.kr\...` are ROOT-RELATIVE (`remotePrefix = "/srv/projects"`).
 * - `\\sshfs\user@host!port\sub` and `\\sshfs.k\...` are HOME-RELATIVE (`remotePrefix = null`, requires explicit mapping because remote `$HOME` is unknown to the Windows mount table).
 */
export function parseSshfsWinUnc(remotePath: string): {
  protocol: MountProtocol;
  remoteHost: string | null;
  remoteUser: string | null;
  remotePort: number | null;
  remotePrefix: string | null;
  requiresExplicitMapping: boolean;
  note: string | null;
} {
  const sshfsMatch = /^\\\\(sshfs(?:\.[a-z0-9]+)?)\\([^\\]+)(?:\\(.*))?$/i.exec(remotePath.trim());
  if (sshfsMatch) {
    const provider = sshfsMatch[1].toLowerCase();
    const isRootRelative = provider === "sshfs.r" || provider === "sshfs.kr";
    const authority = sshfsMatch[2];
    const tail = sshfsMatch[3] ? `/${sshfsMatch[3].replaceAll("\\", "/")}` : "/";
    const portSplit = authority.split("!");
    const userHost = portSplit[0] ?? "";
    const port = portSplit[1] && /^\d+$/.test(portSplit[1]) ? Number.parseInt(portSplit[1], 10) : null;
    const atIdx = userHost.lastIndexOf("@");
    const user = atIdx >= 0 ? userHost.slice(0, atIdx) : null;
    const host = (atIdx >= 0 ? userHost.slice(atIdx + 1) : userHost).replace(/^\[|\]$/g, "") || null;
    const isLoopback = Boolean(host && /^(localhost|127\.0\.0\.1|::1)$/i.test(host));

    if (!isRootRelative) {
      return {
        protocol: "sshfs",
        remoteHost: host,
        remoteUser: user,
        remotePort: port,
        remotePrefix: null,
        requiresExplicitMapping: true,
        note: `Home-relative SSHFS-Win share (${provider}) requires confirming the absolute remote prefix`,
      };
    }

    return {
      protocol: "sshfs",
      remoteHost: host,
      remoteUser: user,
      remotePort: port,
      remotePrefix: tail,
      requiresExplicitMapping: isLoopback || !host,
      note: isLoopback ? "Loopback SSHFS-Win mount requires explicit mapping" : null,
    };
  }

  const uncMatch = /^\\\\([^\\]+)\\([^\\]+)(?:\\(.*))?$/.exec(remotePath.trim());
  if (uncMatch) {
    const host = uncMatch[1];
    const share = uncMatch[2];
    const rest = uncMatch[3] ? `/${uncMatch[3].replaceAll("\\", "/")}` : "";
    return {
      protocol: "smb",
      remoteHost: host,
      remoteUser: null,
      remotePort: null,
      remotePrefix: `/${share}${rest}`,
      requiresExplicitMapping: true,
      note: "Windows SMB share requires confirming the remote filesystem prefix",
    };
  }

  return {
    protocol: "unknown",
    remoteHost: null,
    remoteUser: null,
    remotePort: null,
    remotePrefix: null,
    requiresExplicitMapping: true,
    note: "Unrecognized Windows network provider; bind as manual mapping",
  };
}

/** Pure parser for PowerShell `Get-SmbMapping | Select-Object LocalPath,RemotePath,Status | ConvertTo-Json`. */
export function parseWindowsSmbMappingsJson(jsonText: string): DiscoveredMount[] {
  const trimmed = jsonText.trim();
  if (!trimmed) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return [];
  }
  const items: SmbMappingRecord[] = Array.isArray(parsed)
    ? (parsed as SmbMappingRecord[])
    : parsed && typeof parsed === "object"
      ? [parsed as SmbMappingRecord]
      : [];

  const mounts: DiscoveredMount[] = [];
  for (const item of items) {
    const remotePath = typeof item.RemotePath === "string" ? item.RemotePath.trim() : "";
    const localPath = typeof item.LocalPath === "string" && item.LocalPath.trim() ? item.LocalPath.trim() : remotePath;
    if (!remotePath || !localPath) continue;
    const status = typeof item.Status === "string" ? item.Status.toLowerCase() : "ok";
    if (status === "unavailable" || status === "disconnected") continue;

    const info = parseSshfsWinUnc(remotePath);
    const localMountpoint = /^[a-zA-Z]:$/.test(localPath) ? `${localPath}\\` : localPath;
    const identityMaterial = `win32|${localMountpoint.toLowerCase()}|${remotePath.toLowerCase()}|${info.remoteUser ?? ""}|${info.remoteHost ?? ""}|${info.remotePort ?? ""}`;
    mounts.push({
      mountId: sha256Hex(identityMaterial).slice(0, 32),
      protocol: info.protocol,
      localMountpoint,
      remoteUri: null,
      remoteHost: info.remoteHost,
      remoteUser: info.remoteUser,
      remotePort: info.remotePort,
      remotePrefix: info.remotePrefix,
      mountRoot: null,
      fsType: info.protocol === "sshfs" ? "sshfs-win" : "smb",
      requiresExplicitMapping: info.requiresExplicitMapping,
      supportsPosixCwd: true,
      note: info.note,
    });
  }
  return mounts;
}

/** Pure fallback parser for `net use` output (supports SSHFS-Win & mapped drives). */
export function parseWindowsNetUseOutput(output: string): DiscoveredMount[] {
  const mounts: DiscoveredMount[] = [];
  const rowRe = /^(OK|Disconnected|Unavailable)\s+([A-Z]:)?\s*(\\\\[^\s]+)/i;
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    const match = rowRe.exec(line);
    if (!match) continue;
    if (match[1].toLowerCase() !== "ok") continue;
    const drive = match[2] ? `${match[2]}\\` : null;
    const remotePath = match[3];
    const localMountpoint = drive ?? remotePath;
    const info = parseSshfsWinUnc(remotePath);
    const identityMaterial = `win32-netuse|${localMountpoint.toLowerCase()}|${remotePath.toLowerCase()}|${info.remoteUser ?? ""}|${info.remoteHost ?? ""}|${info.remotePort ?? ""}`;
    mounts.push({
      mountId: sha256Hex(identityMaterial).slice(0, 32),
      protocol: info.protocol,
      localMountpoint,
      remoteUri: null,
      remoteHost: info.remoteHost,
      remoteUser: info.remoteUser,
      remotePort: info.remotePort,
      remotePrefix: info.remotePrefix,
      mountRoot: null,
      fsType: info.protocol === "sshfs" ? "sshfs-win" : "smb",
      requiresExplicitMapping: info.requiresExplicitMapping,
      supportsPosixCwd: true,
      note: info.note,
    });
  }
  return mounts;
}

export async function discoverWindowsMounts(): Promise<DiscoveredMount[]> {
  const psScript = "Get-SmbMapping | Select-Object LocalPath,RemotePath,Status | ConvertTo-Json -Compress";
  const psOut = await execFileAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", psScript], {
    timeout: 2500,
    maxBuffer: 256 * 1024,
  })
    .then((res) => res.stdout)
    .catch(() => "");

  const discovered = new Map<string, DiscoveredMount>();
  for (const mount of parseWindowsSmbMappingsJson(psOut)) {
    if (mount.localMountpoint) discovered.set(mount.localMountpoint.toLowerCase(), mount);
  }

  const netOut = await execFileAsync("net.exe", ["use"], {
    timeout: 2500,
    maxBuffer: 256 * 1024,
  })
    .then((res) => res.stdout)
    .catch(() => "");
  for (const mount of parseWindowsNetUseOutput(netOut)) {
    if (!mount.localMountpoint) continue;
    const key = mount.localMountpoint.toLowerCase();
    if (!discovered.has(key)) {
      discovered.set(key, mount);
    }
  }
  return [...discovered.values()];
}
