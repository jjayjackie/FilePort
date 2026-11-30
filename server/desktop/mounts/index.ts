import { access, constants, lstat, realpath, stat } from "node:fs/promises";
import { resolve } from "node:path";
import type { DiscoveredMount } from "../../../shared/schemas";
import { isPathWithin } from "../../roots";
import { discoverAllDarwinMountpoints, discoverDarwinMounts } from "./darwin";
import { discoverAllLinuxMountpoints, discoverLinuxMounts } from "./linux";
import { discoverWindowsMounts } from "./win32";

export type MountDiscoveryFn = () => Promise<DiscoveredMount[]>;

export interface OsMountTopologyEntry {
  mountpoint: string;
  fsType: string;
  liveInstanceId?: string;
}

export type OsTopologyFn = () => Promise<OsMountTopologyEntry[]>;

const CACHE_TTL_MS = 15_000;

export class MountDiscoveryService {
  private cached: { mounts: DiscoveredMount[]; scannedAtMs: number } | null = null;

  constructor(
    private readonly customDiscover?: MountDiscoveryFn,
    private readonly customTopology?: OsTopologyFn,
  ) {}

  private async discoverUnbounded(): Promise<DiscoveredMount[]> {
    if (this.customDiscover) {
      return this.customDiscover();
    }
    if (process.platform === "linux") {
      return discoverLinuxMounts();
    }
    if (process.platform === "darwin") {
      return discoverDarwinMounts();
    }
    if (process.platform === "win32") {
      return discoverWindowsMounts();
    }
    return [];
  }

  private async discoverFullTopology(): Promise<OsMountTopologyEntry[] | null> {
    if (this.customTopology) {
      return this.customTopology();
    }
    if (this.customDiscover) {
      // Custom mock discovery (e.g. unit/integration tests) does not mix real host mounts unless customTopology is provided.
      return null;
    }
    if (process.platform === "linux") {
      return discoverAllLinuxMountpoints();
    }
    if (process.platform === "darwin") {
      return discoverAllDarwinMountpoints();
    }
    return null;
  }

  async discover(forceRefresh = false): Promise<{ mounts: DiscoveredMount[]; scannedAt: string }> {
    const now = Date.now();
    if (!forceRefresh && this.cached && now - this.cached.scannedAtMs < CACHE_TTL_MS) {
      return {
        mounts: this.cached.mounts,
        scannedAt: new Date(this.cached.scannedAtMs).toISOString(),
      };
    }

    const mounts = await this.discoverUnbounded();
    // Cap ONLY the UI-facing RPC list to 128; authorization (`verifyLiveMount`) inspects ALL mounts + full OS topology!
    const bounded = mounts.slice(0, 128);
    this.cached = { mounts: bounded, scannedAtMs: now };
    return {
      mounts: bounded,
      scannedAt: new Date(now).toISOString(),
    };
  }

  /**
   * Resolves the most specific (longest-mountpoint) live OS mount covering `localTargetPath`
   * directly from an UNBOUNDED OS scan + full OS mount topology (including local/bind/tmpfs mounts!),
   * then strictly verifies persistent `expectedMountIdentity` and ephemeral `expectedLiveInstanceId`.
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
    const mounts = await this.discoverUnbounded();
    const normalizedLocal = resolve(localTargetPath);
    const canonicalLocal = await realpath(normalizedLocal).catch(() => normalizedLocal);

    const resolveValidMountpoint = async (mountpoint: string): Promise<string | null> => {
      if (!mountpoint.startsWith("/") && !/^[a-zA-Z]:\\|^\\\\/.test(mountpoint)) {
        return null;
      }
      // Never treat a symlink at the mountpoint leaf as a live mount, while normalizing
      // OS ancestor symlinks (macOS `/var` -> `/private/var`, Windows 8.3 short paths) into
      // a single canonical coordinate space for accurate nested-mount specificity ordering.
      const mountLstat = await lstat(mountpoint).catch(() => null);
      if (mountLstat?.isSymbolicLink()) {
        return null;
      }
      return mountLstat ? await realpath(mountpoint).catch(() => resolve(mountpoint)) : resolve(mountpoint);
    };

    const covering: Array<{ mount: DiscoveredMount; specificity: number; canonicalMountpoint: string }> = [];
    for (const mount of mounts) {
      const mountpoint = mount.localMountpoint;
      if (!mountpoint) continue;
      const canonicalMountpoint = await resolveValidMountpoint(mountpoint);
      if (!canonicalMountpoint) continue;
      const lexicalMatch = isPathWithin(mountpoint, normalizedLocal);
      const canonicalMatch = isPathWithin(canonicalMountpoint, canonicalLocal);
      if (lexicalMatch || canonicalMatch) {
        covering.push({
          mount,
          specificity: canonicalMountpoint.length,
          canonicalMountpoint,
        });
      }
    }

    // Select the most specific (longest) effective mount covering the FINAL target path FIRST!
    covering.sort((a, b) => b.specificity - a.specificity);
    const winner = covering[0];
    const best = winner?.mount;
    if (!best || !winner) {
      return {
        live: false,
        mount: null,
        reason:
          expectedMountIdentity || expectedLiveInstanceId
            ? "Expected mount instance is offline or was unmounted"
            : "Mapped filesystem mount is not currently mounted on this desktop host",
      };
    }

    // Fail closed if multiple discovered mounts occupy the exact same winning mountpoint (same-path overmount)!
    const tiedWinners = covering.filter((c) => c.canonicalMountpoint === winner.canonicalMountpoint);
    if (tiedWinners.length > 1) {
      return {
        live: false,
        mount: best,
        reason: "Multiple mounts occupy the same mountpoint; ambiguous overmount rejected",
      };
    }

    // Check the FULL unfiltered OS mount topology (including local/bind/tmpfs/mount #129+) to detect
    // any nested local mount OR same-mountpoint overmount (even on Darwin where liveInstanceId is absent)!
    const fullTopology = await this.discoverFullTopology();
    if (fullTopology) {
      let samePathTopologyCount = 0;
      for (const entry of fullTopology) {
        const topoCanonical = await resolveValidMountpoint(entry.mountpoint);
        if (!topoCanonical) continue;
        const coversTarget =
          isPathWithin(entry.mountpoint, normalizedLocal) || isPathWithin(topoCanonical, canonicalLocal);
        if (!coversTarget) continue;
        if (topoCanonical.length > winner.specificity) {
          return {
            live: false,
            mount: best,
            reason: `Target path is shadowed by a nested OS mountpoint (${entry.fsType}) beneath the expected share`,
          };
        }
        if (topoCanonical === winner.canonicalMountpoint) {
          samePathTopologyCount += 1;
          if (samePathTopologyCount > 1) {
            return {
              live: false,
              mount: best,
              reason: "Expected mountpoint is overmounted by another OS filesystem at the exact same path",
            };
          }
          if (
            best.liveInstanceId &&
            entry.liveInstanceId &&
            entry.liveInstanceId !== best.liveInstanceId
          ) {
            return {
              live: false,
              mount: best,
              reason: "Expected mountpoint is overmounted by another OS filesystem instance",
            };
          }
          if (entry.fsType && best.fsType && entry.fsType.toLowerCase() !== best.fsType.toLowerCase()) {
            return {
              live: false,
              mount: best,
              reason: `Expected mountpoint filesystem type changed (${entry.fsType} !== ${best.fsType})`,
            };
          }
        }
      }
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
