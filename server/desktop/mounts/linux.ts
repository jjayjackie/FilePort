import { execFile } from "node:child_process";
import { access, constants, readFile } from "node:fs/promises";
import { join } from "node:path";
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
import type { DiscoveredMount } from "../../../shared/schemas";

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
