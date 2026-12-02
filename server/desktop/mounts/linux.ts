import { execFile } from "node:child_process";
import { access, constants, readFile, realpath } from "node:fs/promises";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import {
  extractLinuxGvfsFuseRoots,
  parseAllLinuxMountpoints,
  parseGioMountList,
  parseLinuxMountInfo,
  sanitizeSftpUri,
  unescapeMountInfoField,
  type GioSftpMountHints,
  type LinuxTopologyEntry,
} from "../../../shared/mount-parsers";
import type { DiscoveredMount, EntryKind } from "../../../shared/schemas";
import { isPathWithin } from "../../roots";

export {
  extractLinuxGvfsFuseRoots,
  parseAllLinuxMountpoints,
  parseGioMountList,
  parseLinuxMountInfo,
  sanitizeSftpUri,
  unescapeMountInfoField,
  type GioSftpMountHints,
  type LinuxTopologyEntry,
};

const execFileAsync = promisify(execFile);

export async function discoverAllLinuxMountpoints(): Promise<LinuxTopologyEntry[]> {
  const mountInfo = await readFile("/proc/self/mountinfo", "utf8");
  return parseAllLinuxMountpoints(mountInfo);
}

async function parseLinuxMountsFromRaw(mountInfo: string, gioOut: string): Promise<DiscoveredMount[]> {
  const mounts: DiscoveredMount[] = [];
  const gvfsFuseRoots = mountInfo ? extractLinuxGvfsFuseRoots(mountInfo) : [];
  if (mountInfo) {
    mounts.push(...parseLinuxMountInfo(mountInfo));
  }
  if (gioOut) {
    const gioMounts = parseGioMountList(gioOut);
    // Attach verified GVFS FUSE mount paths from `/run/user/<uid>/gvfs/sftp:host=...` when accessible!
    for (const mount of gioMounts) {
      if (!mount.localMountpoint && mount.remoteHost && gvfsFuseRoots.length > 0) {
        const attrs = [`host=${mount.remoteHost}`];
        if (mount.remotePort) attrs.push(`port=${mount.remotePort}`);
        if (mount.remoteUser) attrs.push(`user=${mount.remoteUser}`);
        const folderName = `sftp:${attrs.join(",")}`;
        const cleanPrefix =
          mount.remotePrefix && mount.remotePrefix !== "/" ? mount.remotePrefix.replace(/^\/+|\/+$/g, "") : "";
        for (const fuseRoot of gvfsFuseRoots) {
          const candidate = cleanPrefix ? join(fuseRoot, folderName, cleanPrefix) : join(fuseRoot, folderName);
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

export async function discoverLinuxMounts(): Promise<DiscoveredMount[]> {
  const [mountInfo, gioOut] = await Promise.all([
    readFile("/proc/self/mountinfo", "utf8").catch(() => ""),
    execFileAsync("gio", ["mount", "-li"], {
      timeout: 2500,
      maxBuffer: 256 * 1024,
      env: { ...process.env, LC_ALL: "C", LANG: "C" },
    })
      .then((res) => res.stdout)
      .catch(() => ""),
  ]);
  return parseLinuxMountsFromRaw(mountInfo, gioOut);
}

/** Single-pass Linux mount + full topology discovery reading `/proc/self/mountinfo` ONCE (alongside `gio mount -li` in parallel). */
export async function discoverLinuxMountsAndTopology(): Promise<{
  mounts: DiscoveredMount[];
  topology: { status: "ok"; entries: LinuxTopologyEntry[] } | { status: "failed"; error: string };
}> {
  const [mountInfoRes, gioOut] = await Promise.all([
    readFile("/proc/self/mountinfo", "utf8").then(
      (content) => ({ ok: true as const, content }),
      (error: unknown) => ({ ok: false as const, error: error instanceof Error ? error.message : String(error) }),
    ),
    execFileAsync("gio", ["mount", "-li"], {
      timeout: 2500,
      maxBuffer: 256 * 1024,
      env: { ...process.env, LC_ALL: "C", LANG: "C" },
    })
      .then((res) => res.stdout)
      .catch(() => ""),
  ]);
  if (!mountInfoRes.ok) {
    return {
      mounts: await parseLinuxMountsFromRaw("", gioOut),
      topology: { status: "failed", error: mountInfoRes.error },
    };
  }
  return {
    mounts: await parseLinuxMountsFromRaw(mountInfoRes.content, gioOut),
    topology: { status: "ok", entries: parseAllLinuxMountpoints(mountInfoRes.content) },
  };
}

export type LinuxMountExecRunner = (
  file: string,
  args: string[],
  options: { timeout: number; maxBuffer: number; env: NodeJS.ProcessEnv },
) => Promise<{ stdout: string }>;

function parseGioStandardType(stdout: string): "directory" | "regular" | "symlink" | "other" | null {
  const m = /^\s*standard::type:\s*([^\r\n]+)/im.exec(stdout);
  if (!m) return null;
  const raw = m[1].trim().toLowerCase();
  if (raw === "2" || raw.startsWith("directory")) return "directory";
  if (raw === "1" || raw.startsWith("regular")) return "regular";
  if (raw === "4" || raw.startsWith("symlink")) return "symlink";
  return "other";
}

function isSftpUriInsideRoot(candidateUri: string, rootUri: string): boolean {
  try {
    const c = new URL(candidateUri);
    const r = new URL(rootUri);
    if (c.protocol !== "sftp:" || r.protocol !== "sftp:") return false;
    if (c.hostname.toLowerCase() !== r.hostname.toLowerCase()) return false;
    if ((c.username ? decodeURIComponent(c.username) : "") !== (r.username ? decodeURIComponent(r.username) : "")) {
      return false;
    }
    if ((c.port || "22") !== (r.port || "22")) return false;
    const norm = (p: string) => decodeURIComponent(p || "/").replace(/\/+/g, "/").replace(/\/+$/, "") || "/";
    const cp = norm(c.pathname);
    const rp = norm(r.pathname);
    return cp === rp || (rp === "/" ? cp.startsWith("/") : cp.startsWith(`${rp}/`));
  } catch {
    return false;
  }
}

/**
 * Lightweight targeted live check for ONE selected Linux mount or GVFS URI (+ optional final target path / target URI)
 * at launch time (~1ms `/proc/self/mountinfo` read for FUSE/NFS/SMB mounts; targeted `gio info --nofollow-symlinks`
 * + `gio mount -li` for `gvfs-sftp` / GVFS URIs).
 */
export async function verifySingleLinuxMountLive(
  mount: DiscoveredMount,
  expectedMountId: string,
  expectedLiveInstanceId?: string | null,
  localTargetPath?: string,
  uriTargetCheck?: { uri: string; requiredKind?: EntryKind | null },
  execRunner: LinuxMountExecRunner = execFileAsync,
): Promise<{ live: boolean; reason: string | null }> {
  const fsLower = mount.fsType.toLowerCase();
  const isGvfs =
    fsLower === "gvfs-sftp" ||
    fsLower === "fuse.gvfsd-fuse" ||
    (!mount.localMountpoint && Boolean(mount.remoteUri));
  if (isGvfs) {
    const uri = mount.remoteUri ? sanitizeSftpUri(mount.remoteUri) : null;
    if (!uri) {
      return { live: false, reason: "GVFS mount URI is invalid or missing" };
    }
    const targetUri = uriTargetCheck?.uri ? sanitizeSftpUri(uriTargetCheck.uri) : null;
    if (uriTargetCheck?.uri && (!targetUri || !isSftpUriInsideRoot(targetUri, uri))) {
      return { live: false, reason: "Target GVFS SFTP URI is invalid or escapes the mount export root" };
    }
    const probeUri = targetUri ?? uri;
    const gioEnv = { ...process.env, LC_ALL: "C", LANG: "C" };
    const [gioInfoOut, gioListOut] = await Promise.all([
      execRunner("gio", ["info", "--nofollow-symlinks", "-a", "standard::type", probeUri], {
        timeout: 2000,
        maxBuffer: 64 * 1024,
        env: gioEnv,
      })
        .then((res) => res.stdout)
        .catch(() => null),
      execRunner("gio", ["mount", "-li"], {
        timeout: 2000,
        maxBuffer: 256 * 1024,
        env: gioEnv,
      })
        .then((res) => res.stdout)
        .catch(() => null),
    ]);
    if (gioInfoOut === null) {
      return { live: false, reason: "GVFS target or mount is no longer active or reachable" };
    }
    const reportedType = parseGioStandardType(gioInfoOut);
    if (!reportedType || reportedType === "symlink") {
      return { live: false, reason: "GVFS target is a symlink or has an unverified file type" };
    }
    if (uriTargetCheck?.requiredKind === "directory" && reportedType !== "directory") {
      return { live: false, reason: "GVFS target is no longer a directory" };
    }
    if (uriTargetCheck?.requiredKind === "file" && reportedType !== "regular") {
      return { live: false, reason: "GVFS target is no longer a regular file" };
    }
    if (gioListOut === null) {
      return { live: false, reason: "Failed verifying live GVFS mount identity via gio mount -li" };
    }
    const liveGioMatches = parseGioMountList(gioListOut).filter((m) => m.mountId === expectedMountId);
    if (liveGioMatches.length === 0) {
      return { live: false, reason: "GVFS SFTP mount identity changed or was unmounted before launch" };
    }
    if (!mount.localMountpoint) {
      return { live: true, reason: null };
    }
  }

  if (!mount.localMountpoint) {
    return { live: false, reason: "Linux mount is missing a local mountpoint" };
  }
  const mountInfo = await readFile("/proc/self/mountinfo", "utf8").catch(() => null);
  if (!mountInfo) {
    return { live: false, reason: "Failed reading /proc/self/mountinfo for live mount verification" };
  }
  const allEntries = parseAllLinuxMountpoints(mountInfo);
  const checkFinalPathCoveringMount = async (expectedKernelMountpoint: string): Promise<{ ok: boolean; reason: string | null }> => {
    if (!localTargetPath) return { ok: true, reason: null };
    const normTarget = resolve(localTargetPath);
    const canonTarget = await realpath(normTarget).catch(() => normTarget);
    if (!isPathWithin(mount.localMountpoint!, normTarget) && !isPathWithin(mount.localMountpoint!, canonTarget)) {
      return { ok: false, reason: "Target path escaped expected Linux mountpoint" };
    }
    let bestCover: LinuxTopologyEntry | null = null;
    for (const entry of allEntries) {
      if (isPathWithin(entry.mountpoint, canonTarget) || isPathWithin(entry.mountpoint, normTarget)) {
        if (!bestCover || entry.mountpoint.length >= bestCover.mountpoint.length) {
          bestCover = entry;
        }
      }
    }
    if (!bestCover || bestCover.mountpoint !== expectedKernelMountpoint) {
      return {
        ok: false,
        reason: `Target path is covered by a nested or different live Linux mount (${bestCover?.mountpoint ?? "none"})`,
      };
    }
    return { ok: true, reason: null };
  };

  if (isGvfs) {
    const gvfsRoots = extractLinuxGvfsFuseRoots(mountInfo);
    const coveringRoot = gvfsRoots.find(
      (r) => mount.localMountpoint === r || mount.localMountpoint!.startsWith(`${r}/`),
    );
    if (!coveringRoot) {
      return { live: false, reason: "Enclosing GVFS FUSE mount is no longer active" };
    }
    const matching = allEntries.filter((e) => e.mountpoint === coveringRoot);
    if (matching.length !== 1) {
      return { live: false, reason: "Enclosing GVFS FUSE mountpoint was overmounted or removed" };
    }
    if (expectedLiveInstanceId && matching[0].liveInstanceId !== expectedLiveInstanceId) {
      return { live: false, reason: "GVFS FUSE mount instance changed before launch" };
    }
    const coverCheck = await checkFinalPathCoveringMount(coveringRoot);
    return coverCheck.ok ? { live: true, reason: null } : { live: false, reason: coverCheck.reason };
  }

  const parsed = parseLinuxMountInfo(mountInfo);
  const exact = parsed.filter((m) => m.localMountpoint === mount.localMountpoint);
  const topoExact = allEntries.filter((e) => e.mountpoint === mount.localMountpoint);
  if (exact.length !== 1 || topoExact.length !== 1) {
    return { live: false, reason: "Linux mountpoint is offline or overmounted" };
  }
  if (exact[0].mountId !== expectedMountId) {
    return { live: false, reason: "Linux mount identity changed before launch" };
  }
  if (expectedLiveInstanceId && exact[0].liveInstanceId !== expectedLiveInstanceId) {
    return { live: false, reason: "Linux mount was remounted before launch" };
  }
  const coverCheck = await checkFinalPathCoveringMount(mount.localMountpoint);
  return coverCheck.ok ? { live: true, reason: null } : { live: false, reason: coverCheck.reason };
}
