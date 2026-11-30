import { execFile } from "node:child_process";
import { join } from "node:path";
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
 * - `\\sshfs\user@host!port\sub` and `\\sshfs.k\...` are HOME-RELATIVE (`remotePrefix = null`, requires explicit mapping).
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
      liveInstanceId: undefined,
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

/**
 * Pure fallback parser for `net use` output (supports SSHFS-Win & mapped drives, including UNC
 * shares containing single spaces like `\\server\My Share`). Splits table columns on 2+ spaces
 * and rejects ambiguous rows instead of truncating share names at the first space!
 */
export function parseWindowsNetUseOutput(output: string): DiscoveredMount[] {
  const mounts: DiscoveredMount[] = [];
  for (const rawLine of output.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const cols = trimmed.split(/\s{2,}/);
    if (cols.length < 2) continue;

    // Columns are either:
    //   ["OK", "Z:", "\\\\server\\My Share", "Microsoft Windows Network"]
    //   ["OK", "\\\\server\\My Share", "Microsoft Windows Network"]
    //   ["OK Z:", "\\\\server\\My Share", "Microsoft Windows Network"] (when single space separates status & drive)
    let status = cols[0];
    let drive: string | null = null;
    let remoteCandidate: string | null = null;

    const statusDrive = /^(OK|Disconnected|Unavailable)\s+([A-Z]:)$/i.exec(status);
    if (statusDrive) {
      status = statusDrive[1];
      drive = `${statusDrive[2]}\\`;
      remoteCandidate = cols[1] ?? null;
    } else if (/^(OK|Disconnected|Unavailable)$/i.test(status)) {
      if (cols[1] && /^[A-Z]:$/i.test(cols[1])) {
        drive = `${cols[1]}\\`;
        remoteCandidate = cols[2] ?? null;
      } else {
        remoteCandidate = cols[1] ?? null;
      }
    } else {
      continue;
    }

    if (status.toLowerCase() !== "ok") continue;
    if (!remoteCandidate || !remoteCandidate.startsWith("\\\\")) continue;

    // Reject ambiguous rows where provider text merged into remoteCandidate without a multi-space column gap.
    if (/\s+(Microsoft Windows Network|WinFsp\.Np|Web Client Network)$/i.test(remoteCandidate)) {
      continue;
    }

    const remotePath = remoteCandidate.trimEnd();
    if (!/^\\\\[^\\]+\\[^\\]+/.test(remotePath)) continue;

    const localMountpoint = drive ?? remotePath;
    const info = parseSshfsWinUnc(remotePath);
    const identityMaterial = `win32-netuse|${localMountpoint.toLowerCase()}|${remotePath.toLowerCase()}|${info.remoteUser ?? ""}|${info.remoteHost ?? ""}|${info.remotePort ?? ""}`;
    mounts.push({
      mountId: sha256Hex(identityMaterial).slice(0, 32),
      liveInstanceId: undefined,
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
  const sysRoot = process.env.SystemRoot?.trim() || "C:\\Windows";
  const psExe = join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const netExe = join(sysRoot, "System32", "net.exe");

  const psScript = "Get-SmbMapping | Select-Object LocalPath,RemotePath,Status | ConvertTo-Json -Compress";
  const psOut = await execFileAsync(psExe, ["-NoProfile", "-NonInteractive", "-Command", psScript], {
    cwd: sysRoot,
    timeout: 2500,
    maxBuffer: 256 * 1024,
    windowsHide: true,
  })
    .then((res) => res.stdout)
    .catch(() => "");

  const discovered = new Map<string, DiscoveredMount>();
  for (const mount of parseWindowsSmbMappingsJson(psOut)) {
    if (mount.localMountpoint) discovered.set(mount.localMountpoint.toLowerCase(), mount);
  }

  const netOut = await execFileAsync(netExe, ["use"], {
    cwd: sysRoot,
    timeout: 2500,
    maxBuffer: 256 * 1024,
    windowsHide: true,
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
