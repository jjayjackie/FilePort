import { execFile } from "node:child_process";
import { realpath } from "node:fs/promises";
import { resolve } from "node:path";
import { promisify } from "node:util";
import {
  parseAllDarwinMountpoints,
  parseDarwinMountOutput,
  type DarwinTopologyEntry,
} from "../../../shared/mount-parsers";
import type { DiscoveredMount } from "../../../shared/schemas";
import { isPathWithin } from "../../roots";

export { parseAllDarwinMountpoints, parseDarwinMountOutput, type DarwinTopologyEntry };

const execFileAsync = promisify(execFile);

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

/** Single-pass macOS mount + full topology discovery using ONE `/sbin/mount` invocation. */
export async function discoverDarwinMountsAndTopology(): Promise<{
  mounts: DiscoveredMount[];
  topology: { status: "ok"; entries: DarwinTopologyEntry[] } | { status: "failed"; error: string };
}> {
  try {
    const stdout = await execFileAsync("/sbin/mount", [], {
      timeout: 2500,
      maxBuffer: 1024 * 1024,
    }).then((res) => res.stdout);
    return {
      mounts: stdout ? parseDarwinMountOutput(stdout) : [],
      topology: { status: "ok", entries: parseAllDarwinMountpoints(stdout) },
    };
  } catch (error) {
    return {
      mounts: [],
      topology: { status: "failed", error: error instanceof Error ? error.message : String(error) },
    };
  }
}

/** Lightweight targeted live check for ONE selected macOS mountpoint (+ optional final target path) via `/sbin/mount` (~4ms). */
export async function verifySingleDarwinMountLive(
  mount: DiscoveredMount,
  expectedMountId: string,
  localTargetPath?: string,
): Promise<{ live: boolean; reason: string | null }> {
  if (!mount.localMountpoint) {
    return { live: false, reason: "macOS mount is missing a local mountpoint" };
  }
  const stdout = await execFileAsync("/sbin/mount", [], {
    timeout: 2000,
    maxBuffer: 1024 * 1024,
  })
    .then((res) => res.stdout)
    .catch(() => null);
  if (!stdout) {
    return { live: false, reason: "Failed executing /sbin/mount for live mount verification" };
  }
  const allDiscovered = parseDarwinMountOutput(stdout);
  const topoAll = parseAllDarwinMountpoints(stdout);
  const exact = allDiscovered.filter((m) => m.localMountpoint === mount.localMountpoint);
  const topoExact = topoAll.filter((e) => e.mountpoint === mount.localMountpoint);
  if (exact.length !== 1 || topoExact.length !== 1) {
    return { live: false, reason: "macOS mountpoint is offline or overmounted" };
  }
  if (exact[0].mountId !== expectedMountId) {
    return { live: false, reason: "macOS mount identity changed before launch" };
  }
  if (localTargetPath) {
    const normTarget = resolve(localTargetPath);
    const canonTarget = await realpath(normTarget).catch(() => normTarget);
    const canonRoot = await realpath(resolve(mount.localMountpoint)).catch(() => resolve(mount.localMountpoint));
    if (!isPathWithin(canonRoot, canonTarget) && !isPathWithin(mount.localMountpoint, normTarget)) {
      return { live: false, reason: "Target path escaped expected macOS mountpoint" };
    }
    for (const entry of topoAll) {
      if (entry.mountpoint === mount.localMountpoint) continue;
      const covers = isPathWithin(entry.mountpoint, normTarget) || isPathWithin(entry.mountpoint, canonTarget);
      if (covers && entry.mountpoint.length > mount.localMountpoint.length) {
        return { live: false, reason: `Target path is shadowed by nested macOS mount (${entry.fsType})` };
      }
      if (!covers && (entry.mountpoint.startsWith("/var/") || entry.mountpoint.startsWith("/tmp/") || entry.mountpoint.startsWith("/etc/"))) {
        const canonEntry = await realpath(entry.mountpoint).catch(() => null);
        if (canonEntry && isPathWithin(canonEntry, canonTarget) && canonEntry.length > canonRoot.length) {
          return { live: false, reason: `Target path is shadowed by nested macOS mount (${entry.fsType})` };
        }
      }
    }
  }
  return { live: true, reason: null };
}
