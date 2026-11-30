import { access, constants, lstat, realpath, stat } from "node:fs/promises";
import { resolve } from "node:path";
import type { DiscoveredMount } from "../../../shared/schemas";
import { isPathWithin } from "../../roots";
import { discoverDarwinMounts } from "./darwin";
import { discoverLinuxMounts } from "./linux";
import { discoverWindowsMounts } from "./win32";

export type MountDiscoveryFn = () => Promise<DiscoveredMount[]>;

const CACHE_TTL_MS = 15_000;

export class MountDiscoveryService {
  private cached: { mounts: DiscoveredMount[]; scannedAtMs: number } | null = null;

  constructor(private readonly customDiscover?: MountDiscoveryFn) {}

  async discover(forceRefresh = false): Promise<{ mounts: DiscoveredMount[]; scannedAt: string }> {
    const now = Date.now();
    if (!forceRefresh && this.cached && now - this.cached.scannedAtMs < CACHE_TTL_MS) {
      return {
        mounts: this.cached.mounts,
        scannedAt: new Date(this.cached.scannedAtMs).toISOString(),
      };
    }

    let mounts: DiscoveredMount[];
    if (this.customDiscover) {
      mounts = await this.customDiscover();
    } else if (process.platform === "linux") {
      mounts = await discoverLinuxMounts();
    } else if (process.platform === "darwin") {
      mounts = await discoverDarwinMounts();
    } else if (process.platform === "win32") {
      mounts = await discoverWindowsMounts();
    } else {
      mounts = [];
    }

    const bounded = mounts.slice(0, 128);
    this.cached = { mounts: bounded, scannedAtMs: now };
    return {
      mounts: bounded,
      scannedAt: new Date(now).toISOString(),
    };
  }

  /**
   * Resolves the most specific (longest-mountpoint) live OS mount covering `localTargetPath`
   * directly from a fresh OS scan, then strictly verifies BOTH persistent `expectedMountIdentity`
   * AND ephemeral `expectedLiveInstanceId` (requiring exact equality when captured — never passing
   * if `liveInstanceId` is missing, and rejecting nested mounts that shadow the expected mount!).
   */
  async verifyLiveMount(
    localTargetPath: string,
    expectedMountIdentity?: string | null,
    expectedLiveInstanceId?: string | null,
  ): Promise<{
    live: boolean;
    mount: DiscoveredMount | null;
    reason: string | null;
  }> {
    const { mounts } = await this.discover(true);
    const normalizedLocal = resolve(localTargetPath);
    const canonicalLocal = await realpath(normalizedLocal).catch(() => normalizedLocal);

    const covering: Array<{ mount: DiscoveredMount; specificity: number }> = [];
    for (const mount of mounts) {
      if (!mount.localMountpoint) continue;
      if (!mount.localMountpoint.startsWith("/") && !/^[a-zA-Z]:\\|^\\\\/.test(mount.localMountpoint)) {
        continue;
      }
      // Never treat a symlink at the mountpoint leaf as a live mount, while normalizing
      // OS ancestor symlinks (macOS `/var` -> `/private/var`, Windows 8.3 short paths) into
      // a single canonical coordinate space for accurate nested-mount specificity ordering.
      const mountLstat = await lstat(mount.localMountpoint).catch(() => null);
      if (mountLstat?.isSymbolicLink()) {
        continue;
      }
      const canonicalMountpoint = mountLstat
        ? await realpath(mount.localMountpoint).catch(() => resolve(mount.localMountpoint))
        : resolve(mount.localMountpoint);
      const lexicalMatch = isPathWithin(mount.localMountpoint, normalizedLocal);
      const canonicalMatch = isPathWithin(canonicalMountpoint, canonicalLocal);
      if (lexicalMatch || canonicalMatch) {
        covering.push({
          mount,
          specificity: canonicalMountpoint.length,
        });
      }
    }

    // Select the most specific (longest) effective mount covering the FINAL target path FIRST!
    covering.sort((a, b) => b.specificity - a.specificity);
    const best = covering[0]?.mount;
    if (!best) {
      return {
        live: false,
        mount: null,
        reason:
          expectedMountIdentity || expectedLiveInstanceId
            ? "Expected mount instance is offline or was unmounted"
            : "Mapped filesystem mount is not currently mounted on this desktop host",
      };
    }

    if (expectedMountIdentity && best.mountId !== expectedMountIdentity) {
      return {
        live: false,
        mount: best,
        reason: "Target path is covered by a different or nested filesystem mount than expected",
      };
    }
    if (expectedLiveInstanceId && best.liveInstanceId !== expectedLiveInstanceId) {
      return {
        live: false,
        mount: best,
        reason: "Expected mount instance was remounted or its OS instance identity could not be verified",
      };
    }

    const exists = await stat(normalizedLocal)
      .then(() => access(normalizedLocal, constants.R_OK).then(() => true, () => false))
      .catch(() => false);
    if (!exists) {
      return { live: false, mount: best, reason: "Mounted path is currently unreachable or unreadable" };
    }
    return { live: true, mount: best, reason: null };
  }
}
