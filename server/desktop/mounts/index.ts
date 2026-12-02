import { access, constants, lstat, realpath, stat } from "node:fs/promises";
import { resolve } from "node:path";
import { doesDiscoveredMountMatchIdentity } from "../../../shared/mount-parsers";
import type { DiscoveredMount, EntryKind } from "../../../shared/schemas";
import { isPathWithin } from "../../roots";
import {
  discoverAllDarwinMountpoints,
  discoverDarwinMounts,
  discoverDarwinMountsAndTopology,
  verifySingleDarwinMountLive,
} from "./darwin";
import {
  discoverAllLinuxMountpoints,
  discoverLinuxMounts,
  discoverLinuxMountsAndTopology,
  verifySingleLinuxMountLive,
} from "./linux";
import { discoverWindowsMounts, verifySingleWindowsMountLive } from "./win32";

export type MountDiscoveryFn = () => Promise<DiscoveredMount[]>;

export type TargetedMountVerifyFn = (
  mount: DiscoveredMount,
  expectedMountId: string,
  expectedLiveInstanceId?: string | null,
  localTargetPath?: string,
  originalDrivePath?: string,
  uriTargetCheck?: { uri: string; requiredKind?: EntryKind | null },
) => Promise<{ live: boolean; reason: string | null }>;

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
  capturedAtMs: number;
  /** Per-snapshot memoization of `lstat`+`realpath` canonical mountpoints (avoids repeated serial FS calls across verification passes). */
  canonicalMountpointCache: Map<string, string | null>;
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
    private readonly customTargetedVerify?: TargetedMountVerifyFn,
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

  /** Captures mounts + full OS topology in ONE single OS read on Linux/macOS (avoiding double `/proc/self/mountinfo` or `/sbin/mount`). */
  private async discoverMountsAndTopology(): Promise<{
    mounts: DiscoveredMount[];
    topology: OsTopologyScanResult;
  }> {
    if (!this.hasCustomDiscover()) {
      if (process.platform === "linux") {
        return discoverLinuxMountsAndTopology();
      }
      if (process.platform === "darwin") {
        return discoverDarwinMountsAndTopology();
      }
    }
    const [mounts, topology] = await Promise.all([
      this.discoverUnbounded(),
      this.scanFullTopology(),
    ]);
    return { mounts, topology };
  }

  private triggerBackgroundRefresh(): void {
    if (this.hasCustomDiscover() || this.bgRefreshInFlight) return;
    this.bgRefreshInFlight = (async () => {
      try {
        const { mounts: unboundedMounts, topology } = await this.discoverMountsAndTopology();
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

    const { mounts, topology } = this.hasCustomDiscover()
      ? { mounts: await this.discoverUnbounded(), topology: undefined }
      : await this.discoverMountsAndTopology();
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
    const { mounts, topology } = await this.discoverMountsAndTopology();
    const capturedAtMs = Date.now();
    if (!this.hasCustomDiscover()) {
      this.cached = {
        unboundedMounts: mounts,
        boundedMounts: mounts.slice(0, 128),
        topology,
        scannedAtMs: capturedAtMs,
      };
    }
    return { mounts, topology, capturedAtMs, canonicalMountpointCache: new Map<string, string | null>() };
  }

  /**
   * Lightweight targeted live check of ONLY the selected mount or GVFS URI (+ optional final target path) right before dispatch,
   * avoiding a full OS mount table scan while still catching same-path remounts, nested bind mounts, or disconnected GVFS shares.
   */
  async verifySelectedMountLive(
    mount: DiscoveredMount,
    expectedMountId: string,
    expectedLiveInstanceId?: string | null,
    localTargetPath?: string,
    originalDrivePath?: string,
    uriTargetCheck?: { uri: string; requiredKind?: EntryKind | null },
  ): Promise<{ live: boolean; reason: string | null }> {
    if (this.customTargetedVerify) {
      return this.customTargetedVerify(
        mount,
        expectedMountId,
        expectedLiveInstanceId,
        localTargetPath,
        originalDrivePath,
        uriTargetCheck,
      );
    }
    if (this.hasCustomDiscover()) {
      // Custom unit/integration mock discovery without real host mounts: verify identity directly on the snapshot mount.
      if (!doesDiscoveredMountMatchIdentity(mount, expectedMountId)) {
        return { live: false, reason: "Expected mount identity does not match selected mount" };
      }
      if (expectedLiveInstanceId && mount.liveInstanceId !== expectedLiveInstanceId) {
        return { live: false, reason: "Expected mount instance changed before launch" };
      }
      return { live: true, reason: null };
    }
    if (process.platform === "win32") {
      return verifySingleWindowsMountLive(mount, expectedMountId, undefined, localTargetPath, originalDrivePath);
    }
    if (process.platform === "linux") {
      return verifySingleLinuxMountLive(
        mount,
        expectedMountId,
        expectedLiveInstanceId,
        localTargetPath,
        uriTargetCheck,
      );
    }
    if (process.platform === "darwin") {
      return verifySingleDarwinMountLive(mount, expectedMountId, localTargetPath);
    }
    return { live: true, reason: null };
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

    const snapCache = options?.snapshot?.canonicalMountpointCache;
    const resolveValidMountpoint = async (mountpoint: string): Promise<string | null> => {
      if (!mountpoint.startsWith("/") && !/^[a-zA-Z]:\\|^\\\\/.test(mountpoint)) {
        return null;
      }
      if (snapCache && snapCache.has(mountpoint)) {
        return snapCache.get(mountpoint) ?? null;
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
        if (snapCache) snapCache.set(mountpoint, null);
        if (useCache) this.mountpointRealpathCache.set(mountpoint, { canonical: null, atMs: now });
        return null;
      }
      const canonical = mountLstat ? await realpath(mountpoint).catch(() => resolve(mountpoint)) : resolve(mountpoint);
      if (snapCache) snapCache.set(mountpoint, canonical);
      if (useCache) {
        this.mountpointRealpathCache.set(mountpoint, { canonical, atMs: now });
      }
      return canonical;
    };

    const mountTopSegCache = new Map<string, string>();
    const resolveMountTopSeg = async (mp: string): Promise<string | null> => {
      if (!mp.startsWith("/") || mp === "/") return null;
      const slash2 = mp.indexOf("/", 1);
      const top = slash2 > 0 ? mp.slice(0, slash2) : mp;
      const hit = mountTopSegCache.get(top);
      if (hit !== undefined) return hit;
      const resolvedTop = await realpath(top).catch(() => top);
      mountTopSegCache.set(top, resolvedTop);
      return resolvedTop;
    };

    // Fast lexical & known-alias pre-filter BEFORE any filesystem `lstat`/`realpath` I/O on discovered mounts (#19),
    // so an unrelated slow/stalled SMB/SSHFS share NEVER stalls launch while preserving OS ancestor symlinks & UNC aliases!
    const candidateMounts: DiscoveredMount[] = [];
    for (const mount of mounts) {
      const mountpoint = mount.localMountpoint;
      if (!mountpoint) continue;
      const uncSource = mount.windowsUncSource?.trim() ?? "";
      if (
        isPathWithin(mountpoint, normalizedLocal) ||
        isPathWithin(mountpoint, canonicalLocal) ||
        (uncSource && (isPathWithin(uncSource, normalizedLocal) || isPathWithin(uncSource, canonicalLocal)))
      ) {
        candidateMounts.push(mount);
        continue;
      }
      if (mountpoint.startsWith("/")) {
        const resolvedTop = await resolveMountTopSeg(mountpoint);
        if (resolvedTop) {
          const slash2 = mountpoint.indexOf("/", 1);
          const aliasedMp = slash2 > 0 ? `${resolvedTop}${mountpoint.slice(slash2)}` : resolvedTop;
          if (isPathWithin(aliasedMp, normalizedLocal) || isPathWithin(aliasedMp, canonicalLocal)) {
            candidateMounts.push(mount);
          }
        }
      } else if (/^[a-zA-Z]:\\/.test(mountpoint)) {
        // On Windows, a mountpoint on drive `X:` can only cover a path on the SAME drive letter
        // (short-path 8.3 aliases stay on the same drive letter; UNC aliases are handled above!).
        const drivePrefix = mountpoint.slice(0, 2).toLowerCase();
        if (
          normalizedLocal.slice(0, 2).toLowerCase() === drivePrefix ||
          canonicalLocal.slice(0, 2).toLowerCase() === drivePrefix
        ) {
          candidateMounts.push(mount);
        }
      }
    }

    const normalizeOrigMountpoint = (mp: string): string => {
      if (process.platform === "win32" || /^[a-zA-Z]:/.test(mp) || mp.startsWith("\\\\")) {
        const cleaned = mp.replaceAll("/", "\\").replace(/\\+$/, "").toLowerCase();
        return /^[a-z]:$/.test(cleaned) ? `${cleaned}\\` : cleaned;
      }
      const norm = resolve(mp);
      return norm.length > 1 ? norm.replace(/\/+$/, "") : norm;
    };

    const covering: Array<{
      mount: DiscoveredMount;
      specificity: number;
      canonicalMountpoint: string;
      originalMountpoint: string;
    }> = [];
    const resolvedCandidates = await Promise.all(
      candidateMounts.map(async (mount) => {
        const mountpoint = mount.localMountpoint!;
        const canonicalMountpoint = await resolveValidMountpoint(mountpoint);
        return { mount, mountpoint, canonicalMountpoint };
      }),
    );
    for (const { mount, mountpoint, canonicalMountpoint } of resolvedCandidates) {
      if (!canonicalMountpoint) continue;
      const uncSource = mount.windowsUncSource?.trim() ?? "";
      const lexicalMatch = isPathWithin(mountpoint, normalizedLocal);
      const canonicalMatch = isPathWithin(canonicalMountpoint, canonicalLocal);
      const uncAliasMatch = Boolean(
        uncSource && (isPathWithin(uncSource, canonicalLocal) || isPathWithin(uncSource, normalizedLocal)),
      );
      if (lexicalMatch || canonicalMatch || uncAliasMatch) {
        covering.push({
          mount,
          specificity:
            uncAliasMatch && !lexicalMatch && !canonicalMatch
              ? Math.max(canonicalMountpoint.length, uncSource.length)
              : canonicalMountpoint.length,
          canonicalMountpoint,
          originalMountpoint: normalizeOrigMountpoint(mountpoint),
        });
      }
    }

    // Select the most specific (longest) effective mount covering the FINAL target path FIRST!
    // When multiple distinct drive aliases share equal specificity (e.g. Y:\ and Z:\ both mapping to \\server\share,
    // even when both canonicalize to the same SMB UNC path), prefer the alias matching `expectedMountIdentity`
    // while strictly preserving same-mountpoint overmount rejection below (#2).
    covering.sort((a, b) => {
      const diff = b.specificity - a.specificity;
      if (diff !== 0) return diff;
      if (expectedMountIdentity && a.originalMountpoint !== b.originalMountpoint) {
        const aMatch = doesDiscoveredMountMatchIdentity(a.mount, expectedMountIdentity) ? 1 : 0;
        const bMatch = doesDiscoveredMountMatchIdentity(b.mount, expectedMountIdentity) ? 1 : 0;
        if (bMatch !== aMatch) return bMatch - aMatch;
      }
      return 0;
    });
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

    // Fail closed if multiple discovered mounts occupy the exact same mountpoint (same-path overmount),
    // while allowing distinct Windows drive-letter aliases (e.g. Y:\ and Z:\) that canonicalize to the same SMB UNC (#2)!
    const tiedWinners = covering.filter(
      (c) =>
        c.canonicalMountpoint === winner.canonicalMountpoint &&
        (c.originalMountpoint === winner.originalMountpoint ||
          (!c.mount.windowsUncSource && !winner.mount.windowsUncSource)),
    );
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
      const topSegCache = new Map<string, string>();
      const resolveTopSeg = async (mp: string): Promise<string | null> => {
        if (!mp.startsWith("/") || mp === "/") return null;
        const slash2 = mp.indexOf("/", 1);
        const top = slash2 > 0 ? mp.slice(0, slash2) : mp;
        const hit = topSegCache.get(top);
        if (hit !== undefined) return hit;
        const resolvedTop = await realpath(top).catch(() => top);
        topSegCache.set(top, resolvedTop);
        return resolvedTop;
      };
      for (const entry of topology.entries) {
        // Fast lexical pre-filter: skip unrelated OS mountpoints (e.g. /proc, /sys, /dev, /snap/*)
        // whose top-level directory is not a symlink and cannot cover normalizedLocal or canonicalLocal!
        const lexicalHit =
          isPathWithin(entry.mountpoint, normalizedLocal) || isPathWithin(entry.mountpoint, canonicalLocal);
        if (!lexicalHit && entry.mountpoint.startsWith("/") && entry.mountpoint !== "/") {
          const slash2 = entry.mountpoint.indexOf("/", 1);
          const top = slash2 > 0 ? entry.mountpoint.slice(0, slash2) : entry.mountpoint;
          const canonTop = await resolveTopSeg(entry.mountpoint);
          if (
            canonTop &&
            canonTop === top &&
            !isPathWithin(top, canonicalLocal) &&
            !isPathWithin(top, normalizedLocal)
          ) {
            continue;
          }
        }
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

    if (expectedMountIdentity && !doesDiscoveredMountMatchIdentity(best, expectedMountIdentity)) {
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
