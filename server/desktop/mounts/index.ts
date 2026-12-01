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

export type OsTopologyScanResult =
  | { status: "ok"; entries: OsMountTopologyEntry[] }
  | { status: "unsupported" }
  | { status: "failed"; error: string };

export interface FreshMountTopologySnapshot {
  mounts: DiscoveredMount[];
  topology: OsTopologyScanResult;
}

const CACHE_TTL_MS = 30_000;
const STALE_REFRESH_MS = 15_000;

interface CachedMountSnapshot {
  unboundedMounts: DiscoveredMount[];
  boundedMounts: DiscoveredMount[];
  topology: OsTopologyScanResult | undefined;
  scannedAtMs: number;
}

export class MountDiscoveryService {
  private cached: CachedMountSnapshot | null = null;
  private bgRefreshInFlight: Promise<void> | null = null;
  private readonly mountpointRealpathCache = new Map<string, { canonical: string | null; atMs: number }>();

  constructor(
    private readonly customDiscover?: MountDiscoveryFn,
    private readonly customTopology?: OsTopologyFn,
  ) {}

  hasCustomDiscover(): boolean {
    return Boolean(this.customDiscover || this.customTopology);
  }

  lastScanAgeMs(): number | null {
    return this.cached ? Date.now() - this.cached.scannedAtMs : null;
  }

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

  private async scanFullTopology(): Promise<OsTopologyScanResult> {
    try {
      if (this.customTopology) {
        return { status: "ok", entries: await this.customTopology() };
      }
      if (this.customDiscover) {
        // Custom mock discovery (e.g. unit/integration tests) does not mix real host mounts unless customTopology is provided.
        return { status: "unsupported" };
      }
      if (process.platform === "linux") {
        return { status: "ok", entries: await discoverAllLinuxMountpoints() };
      }
      if (process.platform === "darwin") {
        return { status: "ok", entries: await discoverAllDarwinMountpoints() };
      }
      return { status: "unsupported" };
    } catch (error) {
      return {
        status: "failed",
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }

  private triggerBackgroundRefresh(): void {
    if (this.hasCustomDiscover() || this.bgRefreshInFlight) return;
    this.bgRefreshInFlight = (async () => {
      try {
        const [unboundedMounts, topology] = await Promise.all([
          this.discoverUnbounded(),
          this.scanFullTopology(),
        ]);
        const now = Date.now();
        this.cached = {
          unboundedMounts,
          boundedMounts: unboundedMounts.slice(0, 128),
          topology,
          scannedAtMs: now,
        };
      } finally {
        this.bgRefreshInFlight = null;
      }
    })().catch(() => {
      this.bgRefreshInFlight = null;
    });
  }

  async discover(forceRefresh = false): Promise<{ mounts: DiscoveredMount[]; scannedAt: string }> {
    const now = Date.now();
    if (!forceRefresh && !this.hasCustomDiscover() && this.cached && now - this.cached.scannedAtMs < CACHE_TTL_MS) {
      if (now - this.cached.scannedAtMs >= STALE_REFRESH_MS) {
        this.triggerBackgroundRefresh();
      }
      return {
        mounts: this.cached.boundedMounts,
        scannedAt: new Date(this.cached.scannedAtMs).toISOString(),
      };
    }

    const [mounts, topology] = this.hasCustomDiscover()
      ? [await this.discoverUnbounded(), undefined]
      : await Promise.all([this.discoverUnbounded(), this.scanFullTopology()]);
    // Cap ONLY the UI-facing RPC list to 128; authorization (`verifyLiveMount`) inspects ALL mounts + full OS topology!
    const bounded = mounts.slice(0, 128);
    if (!this.hasCustomDiscover()) {
      this.cached = {
        unboundedMounts: mounts,
        boundedMounts: bounded,
        topology,
        scannedAtMs: Date.now(),
      };
    }
    return {
      mounts: bounded,
      scannedAt: new Date(now).toISOString(),
    };
  }

  /** Captures a single fresh, unbounded mount + OS topology snapshot reusable across one resolution pass. */
  async captureFreshSnapshot(): Promise<FreshMountTopologySnapshot> {
    const [mounts, topology] = await Promise.all([
      this.discoverUnbounded(),
      this.scanFullTopology(),
    ]);
    if (!this.hasCustomDiscover()) {
      this.cached = {
        unboundedMounts: mounts,
        boundedMounts: mounts.slice(0, 128),
        topology,
        scannedAtMs: Date.now(),
      };
    }
    return { mounts, topology };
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
    options?: { allowCached?: boolean; snapshot?: FreshMountTopologySnapshot },
  ): Promise<{
    live: boolean;
    mount: DiscoveredMount | null;
    reason: string | null;
  }> {
    const now = Date.now();
    const useSnapshot = Boolean(options?.snapshot);
    const useCache =
      !useSnapshot &&
      Boolean(options?.allowCached) &&
      !this.hasCustomDiscover() &&
      this.cached !== null &&
      this.cached.topology?.status !== "failed" &&
      now - this.cached.scannedAtMs < CACHE_TTL_MS;

    let mounts: DiscoveredMount[];
    let cachedTopology: OsTopologyScanResult | undefined;
    if (options?.snapshot) {
      mounts = options.snapshot.mounts;
      cachedTopology = options.snapshot.topology;
    } else if (useCache && this.cached) {
      mounts = this.cached.unboundedMounts;
      cachedTopology = this.cached.topology;
      if (now - this.cached.scannedAtMs >= STALE_REFRESH_MS) {
        this.triggerBackgroundRefresh();
      }
    } else {
      mounts = await this.discoverUnbounded();
      cachedTopology = undefined;
    }

    const normalizedLocal = resolve(localTargetPath);
    const canonicalLocal = await realpath(normalizedLocal).catch(() => normalizedLocal);

    const resolveValidMountpoint = async (mountpoint: string): Promise<string | null> => {
      if (!mountpoint.startsWith("/") && !/^[a-zA-Z]:\\|^\\\\/.test(mountpoint)) {
        return null;
      }
      if (useCache) {
        const hit = this.mountpointRealpathCache.get(mountpoint);
        if (hit && now - hit.atMs < CACHE_TTL_MS) {
          return hit.canonical;
        }
      }
      // Never treat a symlink at the mountpoint leaf as a live mount, while normalizing
      // OS ancestor symlinks (macOS `/var` -> `/private/var`, Windows 8.3 short paths) into
      // a single canonical coordinate space for accurate nested-mount specificity ordering.
      const mountLstat = await lstat(mountpoint).catch(() => null);
      if (mountLstat?.isSymbolicLink()) {
        if (useCache) this.mountpointRealpathCache.set(mountpoint, { canonical: null, atMs: now });
        return null;
      }
      const canonical = mountLstat ? await realpath(mountpoint).catch(() => resolve(mountpoint)) : resolve(mountpoint);
      if (useCache) {
        this.mountpointRealpathCache.set(mountpoint, { canonical, atMs: now });
      }
      return canonical;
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
    // Fail CLOSED if a supported OS topology scan failed (never confuse a failed scan with unsupported!).
    const topology = cachedTopology !== undefined ? cachedTopology : await this.scanFullTopology();
    if (!useSnapshot && !useCache && !this.hasCustomDiscover()) {
      this.cached = {
        unboundedMounts: mounts,
        boundedMounts: mounts.slice(0, 128),
        topology,
        scannedAtMs: Date.now(),
      };
    } else if (!useSnapshot && useCache && this.cached && cachedTopology === undefined) {
      this.cached.topology = topology;
    }

    if (topology.status === "failed") {
      return {
        live: false,
        mount: best,
        reason: `OS mount topology verification failed (${topology.error}); refusing mount-backed launch`,
      };
    }

    if (topology.status === "ok") {
      let samePathTopologyCount = 0;
      for (const entry of topology.entries) {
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
