/**
 * Zero-Local-Plugin SSH Desktop Bridge:
 * When FilePort is installed ONLY on a remote SSH host `R` (with NO FilePort plugin installed
 * on the user's local PC/Mac `L` and zero pairing), this module uses Paseo's public SDK
 * (`getPaseoClient(localServerId)`) to:
 * 1. Auto-detect the local desktop Paseo daemon `L` connected to `R` (and read its SSH target hint).
 * 2. Run ONE fast background read-only mount + `~/.ssh/config` probe on `L` when the explorer mounts
 *    (so right-clicking a file resolves in `0ms` in memory without probing on click!).
 * 3. Launch local Finder / File Explorer / Files / Default App / External Terminal / SSH Terminal
 *    on `L` in 1 single localhost WebSocket call using pure argv / Base64-encoded parameters
 *    (zero shell string interpolation of paths or hostnames!).
 */
import { getPaseoClient, type PluginHostSummary } from "@getpaseo/plugin/client";
import {
  areRemotePrefixesEqual,
  decodeBase64,
  dirnameForFlavor,
  encodeBase64,
  isAbsolutePathForFlavor,
  isSafeSshHost,
  isSafeSshUser,
  isUnsafeWindowsNamespace,
  matchRemotePrefix,
  quotePosixSingleArg,
} from "../shared/frames";
import {
  doesDiscoveredMountMatchIdentity,
  expandCandidateSshHosts,
  extractWindowsShareTargets,
  inferMountRemotePrefixes,
  isAutoMappingExportCompatible,
  isSshMountPortCompatible,
  isSshMountProtocol,
  joinPathForFlavor,
  parseAllDarwinMountpoints,
  parseAllLinuxMountpoints,
  parseDarwinMountOutput,
  parseGioMountList,
  parseLinuxMountInfo,
  parseSshConfigAliases,
  parseSshTargetHint,
  parseWindowsNetUseOutput,
  parseWindowsSmbMappingsJson,
  resolveEffectiveSshPortForHost,
  resolveFallbackSshEndpoint,
  sanitizeSftpUri,
  sha256HexPure,
  type SshConfigAliasEntry,
} from "../shared/mount-parsers";
import type {
  DesktopActionKind,
  DesktopCandidate,
  DesktopExecuteResult,
  DiscoveredMount,
  HostCapabilities,
  HostOs,
  MountMapping,
  PlatformFlavor,
  RemoteShellFlavor,
} from "../shared/schemas";
import {
  clearClientMappingsStore,
  clearSuppressedAutoMountsForHost,
  detectClientOs,
  detectClientWindowsLike,
  hasPaseoDaemonRegistry,
  isAutoMountSuppressed,
  listDesktopHostBridges,
  listPendingClientDeletesForDesktop,
  listUnsyncedClientMappingOpsForDesktop,
  readClientMappingsForDesktop,
  readClientMappingsStore,
  readHostCapabilitiesMeta,
  readManagedDesktopDaemonServerId,
  readPaseoHostEndpoints,
  rememberHostCapabilitiesMeta,
  removeClientMappingLocal,
  saveClientMappingLocal,
  type BrowserFileLike,
  type DesktopExecuteRequest,
  type DesktopInfoSnapshot,
  type DroppedUploadItem,
  type PaseoHostEndpointMeta,
  type RegisteredDesktopHostBridge,
} from "./web";

const PROBE_TTL_MS = 45_000;
const PROBE_STALE_REFRESH_MS = 20_000;
const EXECUTE_PROBE_FRESH_MS = 15_000;
const POLL_BACKOFF_MS = [25, 40, 75, 125, 200] as const;
const PROBE_TIMEOUT_POSIX_MS = 3_000;
const PROBE_TIMEOUT_WIN_MS = 6_000;
const PROBE_KILL_TIMEOUT_MS = 150;
const PREFIX_PROBE_TIMEOUT_MS = 2_500;
const VERIFIED_LAUNCH_TIMEOUT_MS = 10_000;
const WIN_SSH_MIN_HANDOFF_BUDGET_MS = 1_500;
const WIN_SSH_MAX_HANDOFF_BUDGET_MS = 5_500;
const WIN_SSH_STDIN_POST_GO_RESERVE_MS = 1_500;
const WIN_SSH_DYNAMIC_DL_MARKER = "DL=__DYNAMIC_DL__";
const MAX_SAFE_TIMER_MS = 2_147_483_647;

/** Monotonic clock in milliseconds (immune to browser wall-clock jumps / NTP steps). */
function monotonicNowMs(): number {
  const perf = (globalThis as { performance?: { now?: () => number } }).performance;
  if (perf && typeof perf.now === "function") {
    return perf.now();
  }
  return Date.now();
}
const HOST_CACHE_TTL_MS = 30_000;
const ENDPOINT_FALLBACK_TTL_MS = 60_000;
const BRIDGE_WORKSPACE_TITLE = "FilePort Desktop Bridge";
const BRIDGE_WORKSPACE_IDEMPOTENCY_KEY = "file-port-desktop-bridge-v1";

type LocalTopologyScanStatus = "ok" | "failed";

interface LocalOsTopologyEntry {
  mountpoint: string;
  fsType: string;
  liveInstanceId?: string;
  sourceSpec?: string;
}

interface ZeroInstallLocalState {
  localServerId: string;
  label: string;
  workspaceId: string;
  cwd: string;
  os: HostOs;
  pathFlavor: PlatformFlavor;
  homePath: string | null;
  supportsNativeDesktopOpen: boolean;
  revoked: boolean;
  connectedHosts: DesktopInfoSnapshot["connectedHosts"];
  mounts: DiscoveredMount[];
  allMountTopology: LocalOsTopologyEntry[];
  windowsShareTargets: Map<string, string>;
  topologyScanStatus: LocalTopologyScanStatus;
  sshAliases: SshConfigAliasEntry[];
  scannedAtMs: number;
  probeSeq: number;
  /** Immutable bridge view permanently bound to local-transport authorization (Auto resolution). */
  autoBridge: RegisteredDesktopHostBridge;
  /** Immutable bridge view permanently bound to explicit user preference resolution. */
  explicitBridge: RegisteredDesktopHostBridge;
}

interface ListedWorkspaceEntry {
  id: string;
  name?: string;
  title?: string | null;
  workspaceDirectory?: string;
  projectRootPath?: string;
}

interface CachedHostInspect {
  connectedHosts: DesktopInfoSnapshot["connectedHosts"];
  hostsListOk: boolean;
  knownOs?: HostOs | null;
  hasGuiSession?: boolean;
  failedRequiredOs?: Set<HostOs>;
  peersAtMs?: number;
  probeAtMs?: number;
}

let cacheEpoch = 0;
let probeCommitSeq = 0;
let lastVerifiedManagedLocalServerId: string | null = null;
const stateByLocalServerId = new Map<string, ZeroInstallLocalState>();
const zeroInstallBridgeAuthMode = new WeakMap<RegisteredDesktopHostBridge, boolean>();
const inFlightByRemoteHost = new Map<string, Promise<RegisteredDesktopHostBridge | null>>();
const daemonProbeGen = new Map<string, number>();
const lastCommittedProbeGen = new Map<string, number>();
const daemonProbeTail = new Map<string, Promise<void>>();
const activeNormalProbeByDaemon = new Map<
  string,
  { requiredOs: HostOs | null; requireLocalTransport: boolean; promise: Promise<ZeroInstallLocalState | null> }
>();
const peerReadSeq = new Map<string, number>();
const registeredBridgeRefreshedAt = new Map<RegisteredDesktopHostBridge, number>();
const registeredBridgeRefreshSeq = new Map<RegisteredDesktopHostBridge, number>();
const registeredBridgeInvalidated = new Set<RegisteredDesktopHostBridge>();
const registeredBridgeInvalidatedAt = new Map<RegisteredDesktopHostBridge, number>();
const hostInspectCache = new Map<string, CachedHostInspect>();

function isRegisteredBridgeCurrentlyFresh(bridge: RegisteredDesktopHostBridge): boolean {
  if (bridge.key.startsWith("zero-install:")) {
    const bid = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? null;
    if (!bid) return false;
    const peerInfo = hostInspectCache.get(bid);
    return Boolean(
      peerInfo?.hostsListOk &&
        peerInfo.peersAtMs !== undefined &&
        Date.now() - peerInfo.peersAtMs < HOST_CACHE_TTL_MS,
    );
  }
  if (!bridge.cachedInfo) return false;
  if (bridge.cachedInfoRefreshedAt === 0) return false;
  const ownAt = bridge.cachedInfoRefreshedAt ?? 0;
  const trackedAt = registeredBridgeRefreshedAt.get(bridge) ?? 0;
  const invalidatedAt = registeredBridgeInvalidatedAt.get(bridge) ?? 0;
  if (typeof bridge.refreshInfoWithStatus === "function") {
    if (ownAt <= 0 || Date.now() - ownAt >= HOST_CACHE_TTL_MS) return false;
    if (registeredBridgeInvalidated.has(bridge) && ownAt <= invalidatedAt) return false;
    return true;
  }
  if (registeredBridgeInvalidated.has(bridge)) {
    return ownAt > invalidatedAt && Date.now() - ownAt < HOST_CACHE_TTL_MS;
  }
  const effectiveAt = Math.max(ownAt, trackedAt);
  return effectiveAt > 0 && Date.now() - effectiveAt < HOST_CACHE_TTL_MS;
}
const rememberedHostEndpoints = new Map<string, { meta: PaseoHostEndpointMeta; updatedAtMs: number }>();

function syncZeroInstallBridgeSnapshots(state: ZeroInstallLocalState, refreshedAt?: number): void {
  const snap: DesktopInfoSnapshot = {
    capabilities: buildCapabilitiesFromState(state),
    selfServerId: state.localServerId,
    connectedHosts: state.connectedHosts,
  };
  state.autoBridge.label = state.label;
  state.explicitBridge.label = state.label;
  state.autoBridge.cachedInfo = snap;
  state.explicitBridge.cachedInfo = snap;
  if (refreshedAt !== undefined) {
    state.autoBridge.cachedInfoRefreshedAt = refreshedAt;
    state.explicitBridge.cachedInfoRefreshedAt = refreshedAt;
  }
}

function revokeZeroInstallState(state: ZeroInstallLocalState | undefined): void {
  if (!state) return;
  state.revoked = true;
  state.supportsNativeDesktopOpen = false;
  syncZeroInstallBridgeSnapshots(state, 0);
  if (stateByLocalServerId.get(state.localServerId) === state) {
    stateByLocalServerId.delete(state.localServerId);
  }
}

export function clearZeroInstallDesktopCache(): void {
  cacheEpoch += 1;
  lastVerifiedManagedLocalServerId = null;
  for (const state of stateByLocalServerId.values()) {
    state.revoked = true;
    state.supportsNativeDesktopOpen = false;
  }
  stateByLocalServerId.clear();
  inFlightByRemoteHost.clear();
  daemonProbeGen.clear();
  lastCommittedProbeGen.clear();
  daemonProbeTail.clear();
  activeNormalProbeByDaemon.clear();
  peerReadSeq.clear();
  registeredBridgeRefreshedAt.clear();
  registeredBridgeRefreshSeq.clear();
  registeredBridgeInvalidated.clear();
  registeredBridgeInvalidatedAt.clear();
  hostInspectCache.clear();
  rememberedHostEndpoints.clear();
  clearClientMappingsStore();
}

function withTimeout<T, F = T>(promise: Promise<T>, timeoutMs: number, fallback: F): Promise<T | F> {
  if (timeoutMs <= 0) return Promise.resolve(fallback);
  const safeTimeoutMs = Math.min(Math.floor(timeoutMs), MAX_SAFE_TIMER_MS);
  let timer: ReturnType<typeof setTimeout> | null = null;
  const timeoutPromise = new Promise<F>((resolve) => {
    timer = setTimeout(() => resolve(fallback), safeTimeoutMs);
  });
  return Promise.race([promise, timeoutPromise]).finally(() => {
    if (timer !== null) clearTimeout(timer);
  });
}

/**
 * Creates a Paseo terminal bounded by `timeoutMs`. If `terminals.create()` resolves AFTER the
 * timeout fires, the late handle is immediately killed so orphaned processes never leak or overlap.
 */
async function createBoundedTerminal(
  api: ReturnType<typeof getPaseoClient>,
  opts: Parameters<ReturnType<typeof getPaseoClient>["terminals"]["create"]>[0],
  timeoutMs: number,
): Promise<Awaited<ReturnType<typeof api.terminals.create>> | null> {
  if (timeoutMs <= 0) return null;
  return new Promise((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      resolve(null);
    }, timeoutMs);
    api.terminals.create(opts).then(
      (handle) => {
        clearTimeout(timer);
        if (settled) {
          if (handle) void handle.kill().catch(() => {});
          return;
        }
        settled = true;
        resolve(handle);
      },
      () => {
        clearTimeout(timer);
        if (settled) return;
        settled = true;
        resolve(null);
      },
    );
  });
}

function pickValidSshTargetHint(...candidates: Array<string | null | undefined>): string | undefined {
  for (const candidate of candidates) {
    if (candidate && parseSshTargetHint(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

function enqueueDaemonProbe<T>(
  serverId: string,
  fn: (gen: number, epoch: number) => Promise<T>,
): Promise<T> {
  const epoch = cacheEpoch;
  const gen = (daemonProbeGen.get(serverId) ?? 0) + 1;
  daemonProbeGen.set(serverId, gen);
  const prevTail = daemonProbeTail.get(serverId) ?? Promise.resolve();
  const resultPromise = prevTail.catch(() => undefined).then(() => fn(gen, epoch));
  const nextTail = resultPromise.then(
    () => undefined,
    () => undefined,
  );
  daemonProbeTail.set(serverId, nextTail);
  void nextTail.finally(() => {
    if (daemonProbeTail.get(serverId) === nextTail) {
      daemonProbeTail.delete(serverId);
    }
  });
  return resultPromise;
}

function syncRememberedEndpointsAuthoritative(
  liveMap: Map<string, PaseoHostEndpointMeta>,
  activeHostIds: ReadonlySet<string>,
  registryPresent: boolean,
): void {
  const now = Date.now();
  // Replace every authoritative entry outright (never accumulate stale addresses/hints across updates!).
  for (const [sid, meta] of liveMap.entries()) {
    rememberedHostEndpoints.set(sid, { meta, updatedAtMs: now });
  }
  // Invalidate entries for removed hosts, entries dropped from an authoritative registry, or expired fallbacks.
  for (const [sid, entry] of [...rememberedHostEndpoints.entries()]) {
    if (
      !activeHostIds.has(sid) ||
      (registryPresent && !liveMap.has(sid)) ||
      now - entry.updatedAtMs >= ENDPOINT_FALLBACK_TTL_MS
    ) {
      rememberedHostEndpoints.delete(sid);
    }
  }
}

function getEffectiveHostEndpointMeta(serverId: string): PaseoHostEndpointMeta | null {
  const registryPresent = hasPaseoDaemonRegistry();
  const live = readPaseoHostEndpoints().get(serverId) ?? null;
  if (live) {
    rememberedHostEndpoints.set(serverId, { meta: live, updatedAtMs: Date.now() });
    return live;
  }
  if (registryPresent) {
    // Authoritative registry no longer contains this host -> invalidate any stale remembered metadata immediately!
    rememberedHostEndpoints.delete(serverId);
    return null;
  }
  const remembered = rememberedHostEndpoints.get(serverId);
  if (!remembered) return null;
  if (Date.now() - remembered.updatedAtMs >= ENDPOINT_FALLBACK_TTL_MS) {
    rememberedHostEndpoints.delete(serverId);
    return null;
  }
  return remembered.meta;
}

async function readManagedLocalServerIdTracked(): Promise<string | null> {
  const liveManaged = await readManagedDesktopDaemonServerId();
  lastVerifiedManagedLocalServerId = liveManaged;
  return liveManaged;
}

/**
 * Synchronous positive locality check used by UI guards alongside async pre-dispatch revalidation.
 * Strictly requires a live readable `@paseo:daemon-registry` loopback entry (or managed Electron daemon);
 * NEVER falls back to remembered loopback records when the registry disappears or becomes unreadable!
 */
export function hasPositiveDesktopLocalitySync(
  serverId: string,
  hosts?: ReadonlyArray<{ serverId: string }>,
): boolean {
  const sid = serverId.trim();
  if (!sid) return false;
  const hostBridge = (globalThis as { paseoDesktop?: { invoke?: unknown } }).paseoDesktop;
  if (lastVerifiedManagedLocalServerId === sid && typeof hostBridge?.invoke === "function") {
    return true;
  }
  if (!hasPaseoDaemonRegistry()) return false;
  const liveMap = readPaseoHostEndpoints(hosts);
  return liveMap.get(sid)?.isLoopback === true;
}

/**
 * Live async positive locality revalidation immediately before dispatching desktop/mapping operations.
 * Strictly requires a fresh managed Electron desktop daemon match OR a readable live loopback registry entry!
 */
export async function isDesktopTargetLocallyAuthorizedLive(
  serverId: string,
  hosts?: ReadonlyArray<{ serverId: string }>,
): Promise<boolean> {
  const sid = serverId.trim();
  if (!sid) return false;
  if (hasPaseoDaemonRegistry()) {
    const liveMap = readPaseoHostEndpoints(hosts);
    if (liveMap.get(sid)?.isLoopback === true) {
      return true;
    }
  }
  const liveManaged = await readManagedLocalServerIdTracked();
  return Boolean(liveManaged && sid === liveManaged);
}

async function isDaemonStillLocalLive(serverId: string): Promise<boolean> {
  return isDesktopTargetLocallyAuthorizedLive(serverId);
}

/** Encodes a PowerShell script as UTF-16LE Base64 for `-EncodedCommand` (zero quoting hazards). */
export function encodePowerShellEncodedCommand(script: string): string {
  const bytes = new Uint8Array(script.length * 2);
  for (let i = 0; i < script.length; i += 1) {
    const code = script.charCodeAt(i);
    bytes[i * 2] = code & 0xff;
    bytes[i * 2 + 1] = (code >>> 8) & 0xff;
  }
  return encodeBase64(bytes);
}

function encodeUtf8Bytes(value: string): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < value.length; i += 1) {
    let code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < value.length) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        i += 1;
      }
    }
    if (code <= 0x7f) {
      bytes.push(code);
    } else if (code <= 0x7ff) {
      bytes.push(0xc0 | (code >>> 6), 0x80 | (code & 0x3f));
    } else if (code <= 0xffff) {
      bytes.push(0xe0 | (code >>> 12), 0x80 | ((code >>> 6) & 0x3f), 0x80 | (code & 0x3f));
    } else {
      bytes.push(
        0xf0 | (code >>> 18),
        0x80 | ((code >>> 12) & 0x3f),
        0x80 | ((code >>> 6) & 0x3f),
        0x80 | (code & 0x3f),
      );
    }
  }
  return new Uint8Array(bytes);
}

function encodeUtf8Base64(value: string): string {
  return encodeBase64(encodeUtf8Bytes(value));
}

const BMP14_BASE = 0x4e00;

/**
 * Packs arbitrary bytes at 14 bits per UTF-16 code unit into `U+4E00..U+8DFF` (16,384 consecutive
 * assigned CJK Unified Ideograph letters — zero quotes, curly quotes, whitespace, newlines, or
 * surrogates). Makes UTF-16LE `-EncodedCommand` payloads ~2.33x denser than ASCII Base64!
 */
function encodeBmp14(bytes: Uint8Array): string {
  const chars: string[] = [];
  let bitBuf = 0;
  let bitCnt = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    bitBuf |= bytes[i] << bitCnt;
    bitCnt += 8;
    while (bitCnt >= 14) {
      chars.push(String.fromCharCode(BMP14_BASE + (bitBuf & 0x3fff)));
      bitBuf >>>= 14;
      bitCnt -= 14;
    }
  }
  if (bitCnt > 0) {
    chars.push(String.fromCharCode(BMP14_BASE + (bitBuf & 0x3fff)));
  }
  return chars.join("");
}

const DEFLATE_LEN_BASE = [
  3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const DEFLATE_LEN_EXTRA = [
  0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DEFLATE_DIST_BASE = [
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
  8193, 12289, 16385, 24577,
];
const DEFLATE_DIST_EXTRA = [
  0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];

/**
 * Pure-TS RFC 1951 raw DEFLATE (fixed-Huffman + LZ77, zero Node built-ins) compatible with
 * .NET `System.IO.Compression.DeflateStream` so Windows fast launchers stay zero-stdin (<20K chars).
 */
function deflateRawFixedHuffman(data: Uint8Array): Uint8Array {
  const out: number[] = [];
  let bitBuf = 0;
  let bitCnt = 0;
  const putBits = (val: number, n: number): void => {
    bitBuf |= val << bitCnt;
    bitCnt += n;
    while (bitCnt >= 8) {
      out.push(bitBuf & 0xff);
      bitBuf >>>= 8;
      bitCnt -= 8;
    }
  };
  const putRev = (code: number, n: number): void => {
    let rev = 0;
    let c = code;
    for (let k = 0; k < n; k += 1) {
      rev = (rev << 1) | (c & 1);
      c >>>= 1;
    }
    putBits(rev, n);
  };
  const putLitLen = (sym: number): void => {
    if (sym <= 143) putRev(0x30 + sym, 8);
    else if (sym <= 255) putRev(0x190 + (sym - 144), 9);
    else if (sym <= 279) putRev(sym - 256, 7);
    else putRev(0xc0 + (sym - 280), 8);
  };

  putBits(3, 3); // BFINAL=1, BTYPE=01 (fixed Huffman)

  const n = data.length;
  const head = new Map<number, number>();
  const prev = new Int32Array(n).fill(-1);
  const findMatch = (idx: number): { len: number; dist: number } => {
    let bestLen = 0;
    let bestDist = 0;
    if (idx + 3 <= n) {
      const h = (data[idx] << 16) | (data[idx + 1] << 8) | data[idx + 2];
      let pos = head.get(h) ?? -1;
      prev[idx] = pos;
      head.set(h, idx);
      let steps = 0;
      while (pos >= 0 && idx - pos <= 32768 && steps < 128) {
        const maxL = Math.min(258, n - idx);
        if (data[pos] === data[idx] && data[pos + 1] === data[idx + 1] && data[pos + 2] === data[idx + 2]) {
          let l = 3;
          while (l < maxL && data[pos + l] === data[idx + l]) l += 1;
          if (l > bestLen) {
            bestLen = l;
            bestDist = idx - pos;
            if (l === 258) break;
          }
        }
        pos = prev[pos];
        steps += 1;
      }
    }
    return { len: bestLen, dist: bestDist };
  };

  let i = 0;
  let pending: { len: number; dist: number } | null = null;
  while (i < n) {
    let cur = pending ?? findMatch(i);
    pending = null;
    if (cur.len >= 3 && cur.len < 258 && i + 1 < n) {
      const next = findMatch(i + 1);
      if (next.len > cur.len + 1) {
        putLitLen(data[i]);
        i += 1;
        cur = next;
      } else {
        // i+1 was already inserted into hash chain; advance carefully after emitting cur
        pending = null;
      }
    }
    if (cur.len >= 3) {
      let li = 28;
      for (let k = 0; k < 28; k += 1) {
        if (cur.len < DEFLATE_LEN_BASE[k + 1]) {
          li = k;
          break;
        }
      }
      putLitLen(257 + li);
      if (DEFLATE_LEN_EXTRA[li] > 0) putBits(cur.len - DEFLATE_LEN_BASE[li], DEFLATE_LEN_EXTRA[li]);
      let di = 29;
      for (let k = 0; k < 29; k += 1) {
        if (cur.dist < DEFLATE_DIST_BASE[k + 1]) {
          di = k;
          break;
        }
      }
      putRev(di, 5);
      if (DEFLATE_DIST_EXTRA[di] > 0) putBits(cur.dist - DEFLATE_DIST_BASE[di], DEFLATE_DIST_EXTRA[di]);
      for (let j = 1; j < cur.len; j += 1) {
        const idx = i + j;
        if (idx + 3 <= n && prev[idx] === -1 && head.get((data[idx] << 16) | (data[idx + 1] << 8) | data[idx + 2]) !== idx) {
          const h2 = (data[idx] << 16) | (data[idx + 1] << 8) | data[idx + 2];
          prev[idx] = head.get(h2) ?? -1;
          head.set(h2, idx);
        }
      }
      i += cur.len;
    } else {
      putLitLen(data[i]);
      i += 1;
    }
  }
  putLitLen(256);
  if (bitCnt > 0) out.push(bitBuf & 0xff);
  return new Uint8Array(out);
}

function decodeUtf8Bytes(bytes: Uint8Array): string {
  const TD = (globalThis as unknown as { TextDecoder?: new (label?: string) => { decode(input: Uint8Array): string } })
    .TextDecoder;
  if (typeof TD === "function") {
    return new TD("utf-8").decode(bytes);
  }
  let out = "";
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i++];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
    } else if ((b0 & 0xe0) === 0xc0 && i < bytes.length) {
      const b1 = bytes[i++];
      out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
    } else if ((b0 & 0xf0) === 0xe0 && i + 1 < bytes.length) {
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      out += String.fromCharCode(((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f));
    } else if ((b0 & 0xf8) === 0xf0 && i + 2 < bytes.length) {
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      const b3 = bytes[i++];
      const cp = (((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f)) - 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    } else {
      out += "\ufffd";
    }
  }
  return out;
}

function delayMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

function isWindowsPathString(candidate?: string | null): boolean {
  if (!candidate) return false;
  return /^[a-zA-Z]:[\\/]|^\\\\/.test(candidate.trim());
}

async function listWorkspacesReadOnly(api: ReturnType<typeof getPaseoClient>): Promise<ListedWorkspaceEntry[]> {
  try {
    const listed = await api.workspaces.list({ includeBackground: true, page: { limit: 50 } });
    return listed.entries ?? [];
  } catch {
    try {
      const listed = await api.workspaces.list({ page: { limit: 50 } });
      return listed.entries ?? [];
    } catch {
      return [];
    }
  }
}

function getZeroInstallSupportedDesktopActions(
  state: Pick<ZeroInstallLocalState, "os" | "supportsNativeDesktopOpen" | "mounts">,
): DesktopActionKind[] {
  if (!state.supportsNativeDesktopOpen) {
    return [];
  }
  if (state.os === "darwin" || state.os === "win32" || state.os === "linux") {
    return ["reveal", "open-default", "open-containing-folder", "open-native-terminal", "open-ssh-terminal"];
  }
  return [];
}

function buildCapabilitiesFromState(
  state: Omit<ZeroInstallLocalState, "autoBridge" | "explicitBridge">,
): HostCapabilities {
  const fileManagerLabel: HostCapabilities["fileManagerLabel"] =
    state.os === "darwin"
      ? "finder"
      : state.os === "win32"
        ? "explorer"
        : state.os === "linux"
          ? "files"
          : "folder";
  const availableTerminals =
    state.os === "darwin"
      ? ["Terminal", "iTerm"]
      : state.os === "win32"
        ? ["wt", "powershell"]
        : state.os === "linux"
          ? [
              "gnome-terminal",
              "konsole",
              "kitty",
              "alacritty",
              "wezterm",
              "foot",
              "xterm",
              "uxterm",
              "urxvt",
              "rxvt",
              "st",
              "x-terminal-emulator",
            ]
          : [];
  return {
    hostInstanceId: `zero-install-${state.localServerId}`,
    os: state.os,
    pathFlavor: state.pathFlavor,
    hostname: state.label || state.localServerId,
    homePath: state.homePath,
    allowWiderRootGrants: true,
    supportsNativeDesktopOpen: state.supportsNativeDesktopOpen,
    desktopOpenUnavailableReason: state.supportsNativeDesktopOpen
      ? null
      : "No interactive desktop GUI session detected",
    availableTerminals,
    fileManagerLabel,
    supportedDesktopActions: getZeroInstallSupportedDesktopActions(state),
  };
}

function buildSshArgvClient(input: {
  host: string;
  user?: string | null;
  port?: number | null;
  remoteDir: string;
  remoteFlavor?: PlatformFlavor;
  remoteShellFlavor?: RemoteShellFlavor;
  sshBin?: string;
}): { argv: string[]; displayPreview: string } {
  if (!isSafeSshHost(input.host)) {
    throw new Error("Invalid SSH host for remote terminal launch");
  }
  if (input.user && !isSafeSshUser(input.user)) {
    throw new Error("Invalid SSH username for remote terminal launch");
  }
  const dest = input.user ? `${input.user}@${input.host}` : input.host;
  const argv = [input.sshBin ?? "ssh", "-t"];
  if (
    input.port !== undefined &&
    input.port !== null &&
    Number.isInteger(input.port) &&
    input.port >= 1 &&
    input.port <= 65535
  ) {
    argv.push("-p", String(input.port));
  }
  argv.push(dest);
  const flavor = input.remoteFlavor ?? "posix";
  const shellFlavor = input.remoteShellFlavor ?? (flavor === "posix" ? "posix" : "unknown");
  if (flavor === "posix" && shellFlavor === "posix") {
    argv.push(`cd ${quotePosixSingleArg(input.remoteDir)} && exec "$SHELL" -l`);
  }
  return { argv, displayPreview: argv.join(" ") };
}

async function resolveSilentWorkspace(
  api: ReturnType<typeof getPaseoClient>,
  options?: {
    requiredOs?: HostOs | null;
    prefetchedEntries?: ListedWorkspaceEntry[];
    verifyStillAllowed?: () => Promise<boolean>;
  },
): Promise<{ workspaceId: string; cwd: string; isWinHost: boolean } | null> {
  const entries = options?.prefetchedEntries ?? (await listWorkspacesReadOnly(api));

  const requiredOs = options?.requiredOs ?? null;
  const pathAllowedForRequiredOs = (p: string): boolean => {
    if (!requiredOs) return true;
    const win = isWindowsPathString(p);
    if (requiredOs === "win32") return win;
    if (requiredOs === "darwin" || requiredOs === "linux") return !win;
    return true;
  };

  const existingBridge = entries.find((w) => {
    const dir = w.workspaceDirectory || w.projectRootPath;
    return Boolean((w.name === BRIDGE_WORKSPACE_TITLE || w.title === BRIDGE_WORKSPACE_TITLE) && dir && pathAllowedForRequiredOs(dir));
  });
  if (existingBridge) {
    const cwd = existingBridge.workspaceDirectory ?? existingBridge.projectRootPath ?? "/tmp";
    return { workspaceId: existingBridge.id, cwd, isWinHost: isWindowsPathString(cwd) };
  }

  const sampleDir = entries.find((w) => w.workspaceDirectory || w.projectRootPath);
  const samplePath = sampleDir?.workspaceDirectory ?? sampleDir?.projectRootPath ?? null;
  if (samplePath && !pathAllowedForRequiredOs(samplePath)) {
    return null;
  }
  const guessedWin = samplePath
    ? isWindowsPathString(samplePath)
    : requiredOs
      ? requiredOs === "win32"
      : detectClientWindowsLike();

  const tryPaths =
    requiredOs === "win32"
      ? ["C:\\Windows"]
      : requiredOs === "darwin" || requiredOs === "linux"
        ? ["/tmp"]
        : guessedWin
          ? ["C:\\Windows", "/tmp"]
          : ["/tmp", "C:\\Windows"];
  for (const dirPath of tryPaths) {
    if (options?.verifyStillAllowed && !(await options.verifyStillAllowed())) {
      return null;
    }
    try {
      const created = await api.workspaces.create({
        background: true,
        title: BRIDGE_WORKSPACE_TITLE,
        idempotencyKey: BRIDGE_WORKSPACE_IDEMPOTENCY_KEY,
        source: { kind: "directory", path: dirPath },
      });
      const resolvedCwd = created.directory ?? dirPath;
      if (!pathAllowedForRequiredOs(resolvedCwd)) {
        continue;
      }
      return { workspaceId: created.id, cwd: resolvedCwd, isWinHost: isWindowsPathString(resolvedCwd) };
    } catch {
      // Try fallback path or existing workspace below.
    }
  }

  if (options?.verifyStillAllowed && !(await options.verifyStillAllowed())) {
    return null;
  }
  if (sampleDir && samplePath && pathAllowedForRequiredOs(samplePath)) {
    return { workspaceId: sampleDir.id, cwd: samplePath, isWinHost: isWindowsPathString(samplePath) };
  }
  return null;
}

function extractSection(text: string, marker: string, nextMarkers: string[]): string {
  const startIdx = text.indexOf(marker);
  if (startIdx < 0) return "";
  const bodyStart = startIdx + marker.length;
  let bodyEnd = text.length;
  for (const next of nextMarkers) {
    const idx = text.indexOf(next, bodyStart);
    if (idx >= 0 && idx < bodyEnd) bodyEnd = idx;
  }
  return text.slice(bodyStart, bodyEnd).trim();
}

interface LocalHostProbeResult {
  os: HostOs;
  pathFlavor: PlatformFlavor;
  homePath: string | null;
  hasGuiSession: boolean;
  mounts: DiscoveredMount[];
  allMountTopology: LocalOsTopologyEntry[];
  windowsShareTargets: Map<string, string>;
  topologyScanStatus: LocalTopologyScanStatus;
  sshAliases: SshConfigAliasEntry[];
}

function parseWindowsMountVolOutput(raw: string): LocalOsTopologyEntry[] {
  const out: LocalOsTopologyEntry[] = [];
  if (!raw) return out;
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("\\\\?\\")) continue;
    if (/^[a-zA-Z]:\\/.test(trimmed)) {
      out.push({ mountpoint: trimmed, fsType: "win32-volume" });
    }
  }
  return out;
}

async function runLocalHostProbe(
  api: ReturnType<typeof getPaseoClient>,
  workspaceId: string,
  cwd: string,
  isWinHost: boolean,
  options?: { verifyStillAllowed?: () => Promise<boolean> },
): Promise<LocalHostProbeResult | null> {
  if (options?.verifyStillAllowed && !(await options.verifyStillAllowed())) {
    return null;
  }
  const posixProbe =
    '_os=$(uname -s); printf "%s\\nHOME=%s\\n" "$_os" "$HOME"; ' +
    'if [ "$_os" = "Darwin" ]; then ' +
    '_mgr=$(launchctl managername 2>/dev/null || true); ' +
    'if [ "$_mgr" = "Aqua" ]; then echo "GUI=1"; ' +
    'elif [ -z "$_mgr" ] && [ -z "$SSH_CONNECTION" ] && [ -n "${TERM_PROGRAM}${Apple_PubSub_Socket_Render}${SECURITYSESSIONID}" ]; then echo "GUI=1"; ' +
    'else echo "GUI=0"; fi; ' +
    'elif [ -n "$DISPLAY" ] || [ -n "$WAYLAND_DISPLAY" ]; then echo "GUI=1"; ' +
    'else echo "GUI=0"; fi; ' +
    'if [ "$_os" = "Linux" ]; then ' +
    'if [ -r /proc/self/mountinfo ] && _mo=$(cat /proc/self/mountinfo 2>/dev/null); then printf "===FP_MNT_OK=1===\\n===FP_MNT===\\n%s\\n" "$_mo"; else printf "===FP_MNT_OK=0===\\n===FP_MNT===\\n"; fi; ' +
    'else ' +
    'if _mo=$(/sbin/mount 2>/dev/null || mount 2>/dev/null); then printf "===FP_MNT_OK=1===\\n===FP_MNT===\\n%s\\n" "$_mo"; else printf "===FP_MNT_OK=0===\\n===FP_MNT===\\n"; fi; ' +
    'fi; ' +
    'echo "===FP_GIO==="; if command -v gio >/dev/null 2>&1; then LC_ALL=C LANG=C gio mount -li 2>/dev/null; fi; ' +
    'echo "===FP_GVFS==="; for d in /run/user/*/gvfs/sftp:* "$HOME/.gvfs"/sftp:*; do [ -d "$d" ] && printf "%s\\n" "$d"; done 2>/dev/null; ' +
    'echo "===FP_SSH==="; cat "$HOME/.ssh/config" 2>/dev/null; echo "===FP_END==="; sleep 0.3 2>/dev/null || sleep 1';

  const winProbe =
    '[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; ' +
    'Write-Output "WIN32"; Write-Output ("HOME=" + $HOME); ' +
    "$sn = ([string]$env:SESSIONNAME).Trim().ToLower(); " +
    "$sid = try { [System.Diagnostics.Process]::GetCurrentProcess().SessionId } catch { 0 }; " +
    "$ui = try { [Environment]::UserInteractive } catch { $false }; " +
    "$gui = if ($sn -eq 'services') { 0 } elseif ($sn -eq 'console' -or $sn.StartsWith('rdp-tcp#')) { 1 } elseif (-not $sn -and $sid -gt 0 -and $ui) { 1 } else { 0 }; " +
    'Write-Output ("GUI=" + $gui); ' +
    "$items = @(); " +
    "try { $items += @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue | Where-Object { $_.DisplayRoot } | Select-Object @{N='LocalPath';E={$_.Name + ':'}},@{N='RemotePath';E={$_.DisplayRoot}},@{N='Status';E={'OK'}}) } catch {}; " +
    '$netOut = try { (& "$env:SystemRoot\\System32\\net.exe" use 2>$null) -join "`n" } catch { "" }; ' +
    "$covered = @{}; foreach ($it in $items) { $covered[$it.LocalPath.ToUpper()] = $true }; " +
    "$netOk = 0; $uncoveredSmb = $false; " +
    "$provRe = '^(.*?)\\s{2,}(Microsoft Windows Network|Web Client Network|WinFsp(?:\\.Np)?|Dokan\\S*|SSHFS-Win[^\\r\\n]*|VirtualBox Shared Folders|VMware Shared Folders|Plan 9 Network Provider)$'; " +
    "foreach ($nl in ($netOut -split \"`r?`n\")) { " +
    "$t = $nl.Trim(); if (-not $t) { continue }; " +
    "$parsedOk = $false; $dl = ''; $rem = ''; " +
    "if ($t -match '^(?:OK|确定)\\s+(?:([A-Za-z]:)\\s+)?(\\\\\\\\.*)$') { $dl = if ($Matches[1]) { $Matches[1].ToUpper() } else { '' }; $rem = $Matches[2] } " +
    "elseif ($t -match '^(?:([A-Za-z]:)\\s+)?(\\\\\\\\.*)$') { $dl = if ($Matches[1]) { $Matches[1].ToUpper() } else { '' }; $rem = $Matches[2] }; " +
    "if ($rem) { " +
    "$cand = if ($rem -match $provRe) { $Matches[1] } elseif (($rem -split '\\s{2,}').Count -eq 1 -and $rem -notmatch '\\s+(Microsoft Windows Network|WinFsp(?:\\.Np)?|Web Client Network)$') { $rem } else { '' }; " +
    "if ($cand -match '^\\\\\\\\[^\\\\]+\\\\[^\\\\]+') { $parsedOk = $true } " +
    "}; " +
    "if ($parsedOk) { $netOk++; if ($dl) { $covered[$dl] = $true } } " +
    "elseif ($t -match '(?:^|\\s)([A-Za-z]:)\\s+(\\\\\\\\[^\\s]+)') { " +
    "$udl = $Matches[1].ToUpper(); $urp = $Matches[2]; " +
    "if (-not $covered.ContainsKey($udl) -and $urp -notmatch '^\\\\\\\\sshfs(?:\\.[a-z0-9]+)?\\\\') { $uncoveredSmb = $true } " +
    "} }; " +
    "if (($items.Count -eq 0 -and $netOk -eq 0) -or $uncoveredSmb) { try { $items += @(Get-SmbMapping -ErrorAction SilentlyContinue | Select-Object LocalPath,RemotePath,Status) } catch {} }; " +
    'Write-Output "===FP_SMB==="; if ($items.Count -gt 0) { $items | ConvertTo-Json -Compress }; ' +
    'Write-Output "===FP_NET==="; if ($netOut) { Write-Output $netOut }; ' +
    "$mvOk = 0; $mvOut = ''; " +
    "try { $global:LASTEXITCODE = 0; $mvLines = & \"$env:SystemRoot\\System32\\mountvol.exe\" 2>$null; if ($? -and $LASTEXITCODE -eq 0) { $mvOk = 1; $mvOut = ($mvLines -join \"`n\") } } catch { $mvOk = 0 }; " +
    "if (-not $mvOk) { try { $ld = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -ne [IO.DriveType]::Network } | ForEach-Object { $_.Name }); $mvOk = 1; $mvOut = ($ld -join \"`n\") } catch { $mvOk = 0 } }; " +
    'Write-Output ("===FP_VOL_OK=" + $mvOk + "==="); Write-Output "===FP_VOL==="; if ($mvOut) { Write-Output $mvOut }; ' +
    'Write-Output "===FP_SSH==="; $p = Join-Path $HOME ".ssh\\config"; if (Test-Path -LiteralPath $p) { Get-Content -LiteralPath $p -Raw }; ' +
    'Write-Output "===FP_END==="; Start-Sleep -Milliseconds 300';

  const deadline = monotonicNowMs() + (isWinHost ? PROBE_TIMEOUT_WIN_MS : PROBE_TIMEOUT_POSIX_MS);
  const handle = await createBoundedTerminal(
    api,
    {
      workspaceId,
      cwd,
      name: "FilePort Probe",
      command: isWinHost ? "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" : "/bin/sh",
      args: isWinHost ? ["-NoProfile", "-NonInteractive", "-Command", winProbe] : ["-c", posixProbe],
      size: { rows: 80, cols: 1000 },
    },
    Math.max(50, deadline - monotonicNowMs()),
  );
  if (!handle) {
    return null;
  }

  let capturedText = "";
  let lastSig = "";
  let unchangedPolls = 0;
  try {
    while (true) {
      const remaining = deadline - monotonicNowMs();
      if (remaining <= 0) break;
      const cap = await withTimeout(
        handle.capture({ stripAnsi: true }).catch(() => null),
        remaining,
        null,
      );
      if (cap && Array.isArray(cap.lines) && cap.lines.length > 0) {
        capturedText = cap.lines.join("\n");
        if (capturedText.includes("===FP_END===")) {
          break;
        }
        const sig = `${capturedText.length}:${capturedText.slice(-128)}`;
        if (sig !== lastSig) {
          lastSig = sig;
          unchangedPolls = 0;
        } else {
          unchangedPolls += 1;
        }
      } else {
        unchangedPolls += 1;
      }
      const afterWait = deadline - monotonicNowMs();
      if (afterWait <= 0) break;
      const stepDelay = POLL_BACKOFF_MS[Math.min(unchangedPolls, POLL_BACKOFF_MS.length - 1)];
      await delayMs(Math.min(stepDelay, afterWait));
    }
  } finally {
    await withTimeout(handle.kill().catch(() => undefined), PROBE_KILL_TIMEOUT_MS, undefined);
  }

  const normalized = capturedText.replace(/\r\n/g, "\n");
  if (!normalized.includes("===FP_END===")) {
    return null;
  }

  const homeMatch = /^HOME=(.+)$/m.exec(normalized);
  const homePath = homeMatch ? homeMatch[1].trim() || null : null;
  const guiMatch = /^GUI=([01])$/m.exec(normalized);
  const hasGuiSession = guiMatch?.[1] === "1";

  if (/^\s*WIN32\b/m.test(normalized)) {
    if (!normalized.includes("===FP_SMB===")) {
      return null;
    }
    const smbJson = extractSection(normalized, "===FP_SMB===", [
      "===FP_NET===",
      "===FP_VOL_OK=",
      "===FP_VOL===",
      "===FP_SSH===",
      "===FP_END===",
    ]);
    const netUse = extractSection(normalized, "===FP_NET===", [
      "===FP_VOL_OK=",
      "===FP_VOL===",
      "===FP_SSH===",
      "===FP_END===",
    ]);
    const volRaw = extractSection(normalized, "===FP_VOL===", ["===FP_SSH===", "===FP_END==="]);
    const sshRaw = extractSection(normalized, "===FP_SSH===", ["===FP_END==="]);
    const volOkMatch = /===FP_VOL_OK=([01])===/.exec(normalized);
    const topologyScanStatus: LocalTopologyScanStatus = volOkMatch?.[1] === "1" ? "ok" : "failed";

    const merged = new Map<string, DiscoveredMount>();
    for (const m of parseWindowsSmbMappingsJson(smbJson)) {
      if (m.localMountpoint) merged.set(m.localMountpoint.toLowerCase(), m);
    }
    for (const m of parseWindowsNetUseOutput(netUse)) {
      if (m.localMountpoint && !merged.has(m.localMountpoint.toLowerCase())) {
        merged.set(m.localMountpoint.toLowerCase(), m);
      }
    }
    return {
      os: "win32",
      pathFlavor: "win32",
      homePath,
      hasGuiSession,
      mounts: [...merged.values()],
      allMountTopology: topologyScanStatus === "ok" ? parseWindowsMountVolOutput(volRaw) : [],
      windowsShareTargets: extractWindowsShareTargets(smbJson, netUse),
      topologyScanStatus,
      sshAliases: parseSshConfigAliases(sshRaw),
    };
  }

  const mntIdx = normalized.indexOf("===FP_MNT===");
  if (mntIdx < 0) {
    return null;
  }
  const head = normalized.slice(0, mntIdx);
  const os: HostOs | null = /^\s*darwin\b/im.test(head)
    ? "darwin"
    : /^\s*linux\b/im.test(head)
      ? "linux"
      : null;
  if (!os) {
    return null;
  }

  const mntOkMatch = /===FP_MNT_OK=([01])===/.exec(head);
  const topologyScanStatus: LocalTopologyScanStatus = mntOkMatch?.[1] === "1" ? "ok" : "failed";
  const mntRaw = extractSection(normalized, "===FP_MNT===", ["===FP_GIO===", "===FP_GVFS===", "===FP_SSH===", "===FP_END==="]);
  const gioRaw = extractSection(normalized, "===FP_GIO===", ["===FP_GVFS===", "===FP_SSH===", "===FP_END==="]);
  const gvfsRaw = extractSection(normalized, "===FP_GVFS===", ["===FP_SSH===", "===FP_END==="]);
  const sshRaw = extractSection(normalized, "===FP_SSH===", ["===FP_END==="]);

  const mounts: DiscoveredMount[] = [];
  let allMountTopology: LocalOsTopologyEntry[] = [];
  if (os === "darwin") {
    if (topologyScanStatus === "ok") {
      mounts.push(...parseDarwinMountOutput(mntRaw));
      allMountTopology = parseAllDarwinMountpoints(mntRaw);
    }
  } else if (os === "linux") {
    if (topologyScanStatus === "ok") {
      mounts.push(...parseLinuxMountInfo(mntRaw));
      allMountTopology = parseAllLinuxMountpoints(mntRaw);
    }
    const gvfsDirs = gvfsRaw
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l.startsWith("/"));
    if (gioRaw) {
      mounts.push(
        ...parseGioMountList(gioRaw, (hints) => {
          const attrs = [`host=${hints.host}`];
          if (hints.port) attrs.push(`port=${hints.port}`);
          if (hints.user) attrs.push(`user=${hints.user}`);
          const suffix = `/sftp:${attrs.join(",")}`;
          const fuseBase = gvfsDirs.find((dir) => dir.endsWith(suffix)) ?? null;
          if (!fuseBase) return null;
          const cleanPrefix = hints.remotePrefix.replace(/\/+$/, "");
          return cleanPrefix && cleanPrefix !== "/" ? `${fuseBase}${cleanPrefix}` : fuseBase;
        }),
      );
    }
  }

  return {
    os,
    pathFlavor: "posix",
    homePath,
    hasGuiSession,
    mounts,
    allMountTopology,
    windowsShareTargets: new Map<string, string>(),
    topologyScanStatus,
    sshAliases: parseSshConfigAliases(sshRaw),
  };
}

export const MAX_WIN_VERIFY_CMDLINE_CHARS = 24_000;
const WIN_PS_EXE = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const WIN_PS_CMD_OVERHEAD = WIN_PS_EXE.length + " -NoProfile -NonInteractive -EncodedCommand ".length;

const POSIX_RP_HELPER_LINES = [
  "cd / || exit 1",
  "_nl='",
  "'",
  "_find_sys_bin() {",
  "  for _d in /usr/bin /bin /usr/sbin /sbin /usr/local/bin; do",
  '    if [ -f "$_d/$1" ] && [ -x "$_d/$1" ]; then printf \'%s\' "$_d/$1"; return 0; fi',
  "  done",
  '  _rem="${PATH:-}:"',
  '  while [ -n "$_rem" ]; do',
  '    _d=${_rem%%:*}',
  '    _rem=${_rem#*:}',
  '    case "$_d" in',
  '      /*) if [ -f "$_d/$1" ] && [ -x "$_d/$1" ]; then printf \'%s\' "$_d/$1"; return 0; fi ;;',
  "    esac",
  "  done",
  "  return 1",
  "}",
  '_rl_bin=$(_find_sys_bin readlink) || _rl_bin=""',
  '_b64_bin=$(_find_sys_bin base64) || _b64_bin=""',
  '_tr_bin=$(_find_sys_bin tr) || _tr_bin=""',
  '_sl_bin=$(_find_sys_bin sleep) || _sl_bin=""',
  '_sleep1() { [ -n "$_sl_bin" ] && { "$_sl_bin" 0.3 2>/dev/null || "$_sl_bin" 1 2>/dev/null || true; }; }',
  "_dn_x() {",
  '  _s="$1"',
  '  while [ "$_s" != "/" ]; do',
  '    case "$_s" in',
  '      */) _s=${_s%/} ;;',
  "      *) break ;;",
  "    esac",
  "  done",
  '  case "$_s" in',
  '    "") printf \'.x\' ;;',
  '    /) printf \'/x\' ;;',
  "    */*)",
  '      _s=${_s%/*}',
  '      while [ "$_s" != "/" ]; do',
  '        case "$_s" in',
  '          */) _s=${_s%/} ;;',
  "          *) break ;;",
  "        esac",
  "      done",
  '      [ -n "$_s" ] || _s="/"',
  '      printf \'%sx\' "$_s"',
  "      ;;",
  '    *) printf \'.x\' ;;',
  "  esac",
  "}",
  "_bn_x() {",
  '  _s="$1"',
  '  while [ "$_s" != "/" ]; do',
  '    case "$_s" in',
  '      */) _s=${_s%/} ;;',
  "      *) break ;;",
  "    esac",
  "  done",
  '  case "$_s" in',
  '    "") printf \'x\' ;;',
  '    /) printf \'/x\' ;;',
  '    *) printf \'%sx\' "${_s##*/}" ;;',
  "  esac",
  "}",
  "_rp_x() {",
  '  _p="$1"; [ -n "$_p" ] && [ -e "$_p" ] || return 1',
  '  if [ -d "$_p" ]; then',
  '    if _cd=$(cd -P -- "$_p" 2>/dev/null && pwd -P && printf x); then',
  '      _cd=${_cd%"${_nl}x"}; printf \'%sx\' "$_cd"; return 0',
  "    fi",
  "  fi",
  '  _cur="$_p"; _n=0',
  '  while [ -L "$_cur" ] && [ "$_n" -lt 40 ]; do',
  '    [ -n "$_rl_bin" ] || return 1',
  '    _lk=$("$_rl_bin" -- "$_cur" 2>/dev/null && printf x) || return 1',
  '    _lk=${_lk%"${_nl}x"}',
  '    case "$_lk" in',
  '      /*) _cur="$_lk" ;;',
  '      *) _d=$(_dn_x "$_cur"); _d=${_d%x}; if [ "$_d" = "/" ]; then _cur="/$_lk"; else _cur="$_d/$_lk"; fi ;;',
  "    esac",
  '    _n=$((_n + 1))',
  "  done",
  '  [ -L "$_cur" ] && return 1',
  '  [ -e "$_cur" ] || return 1',
  '  if [ -d "$_cur" ]; then',
  '    if _cd=$(cd -P -- "$_cur" 2>/dev/null && pwd -P && printf x); then',
  '      _cd=${_cd%"${_nl}x"}; printf \'%sx\' "$_cd"; return 0',
  "    fi",
  "  fi",
  '  _d=$(_dn_x "$_cur"); _d=${_d%x}',
  '  _b=$(_bn_x "$_cur"); _b=${_b%x}',
  '  _cd=$(cd -P -- "$_d" 2>/dev/null && pwd -P && printf x) || return 1',
  '  _cd=${_cd%"${_nl}x"}',
  '  if [ "$_cd" = "/" ]; then printf \'/%sx\' "$_b"; else printf \'%s/%sx\' "$_cd" "$_b"; fi',
  "}",
  "_anc_x() {",
  '  _a="$1"',
  '  while [ -n "$_a" ] && [ "$_a" != "/" ]; do',
  '    _a=$(_dn_x "$_a"); _a=${_a%x}',
  '    if _ra=$(_rp_x "$_a"); then printf \'%s\' "$_ra"; return 0; fi',
  "  done",
  "  printf '/x'",
  "}",
  '_b64() { [ -n "$_b64_bin" ] && [ -n "$_tr_bin" ] && printf "%s" "$1" | "$_b64_bin" | "$_tr_bin" -d "\\r\\n"; }',
];

export const POSIX_CANONICAL_VERIFY_SCRIPT = [
  ...POSIX_RP_HELPER_LINES,
  '_uname_bin=$(_find_sys_bin uname) || _uname_bin=""',
  '_stat_bin=$(_find_sys_bin stat) || _stat_bin=""',
  '_cat_bin=$(_find_sys_bin cat) || _cat_bin=""',
  '_gio_bin=$(_find_sys_bin gio) || _gio_bin=""',
  '_t="$1"; _p="$2"; _m="$3"; shift 3',
  'if [ -n "$_m" ] && [ -L "$_m" ]; then echo "===FP_MOUNT_SYMLINK==="; _sleep1; exit 0; fi',
  '_rt=$(_rp_x "$_t") || { echo "===FP_PATH_MISSING==="; _sleep1; exit 0; }',
  '_rt=${_rt%x}',
  '_rpv=$(_rp_x "$_p") || { echo "===FP_PATH_MISSING==="; _sleep1; exit 0; }',
  '_rpv=${_rpv%x}',
  '_rm=""',
  'if [ -n "$_m" ]; then _rm=$(_rp_x "$_m") || { echo "===FP_PATH_MISSING==="; _sleep1; exit 0; }; _rm=${_rm%x}; fi',
  'printf "===FP_VERIFY_OK===T=%s|P=%s|M=%s" "$(_b64 "$_rt")" "$(_b64 "$_rpv")" "$(_b64 "$_rm")"',
  '_os=$([ -n "$_uname_bin" ] && "$_uname_bin" -s 2>/dev/null || true)',
  'if [ "$_os" = "Linux" ]; then',
  '  _td=$([ -n "$_stat_bin" ] && "$_stat_bin" -c "%d" -- "$_rt" 2>/dev/null || true)',
  '  if [ -n "$_td" ]; then printf "|TD=%s" "$_td"; fi',
  '  if [ -r /proc/self/mountinfo ] && [ -n "$_cat_bin" ] && _mt=$("$_cat_bin" /proc/self/mountinfo 2>/dev/null); then',
  '    printf "|MO=linux|MTOK=1|MT=%s" "$(_b64 "$_mt")"',
  "  else",
  '    printf "|MO=linux|MTOK=0|MT="',
  "  fi",
  '  if [ -n "$_gio_bin" ] && [ -n "$_b64_bin" ] && [ -n "$_tr_bin" ]; then printf "|MG=%s" "$(LC_ALL=C LANG=C "$_gio_bin" mount -li 2>/dev/null | "$_b64_bin" | "$_tr_bin" -d "\\r\\n")"; fi',
  '  if [ -n "$_b64_bin" ] && [ -n "$_tr_bin" ]; then printf "|MV=%s" "$({ for _gd in /run/user/*/gvfs/sftp:* "$HOME/.gvfs"/sftp:*; do [ -d "$_gd" ] && printf "%s\\n" "$_gd"; done; } 2>/dev/null | "$_b64_bin" | "$_tr_bin" -d "\\r\\n")"; fi',
  "else",
  '  _td=$([ -n "$_stat_bin" ] && "$_stat_bin" -f "%d" -- "$_rt" 2>/dev/null || true)',
  '  if [ -n "$_td" ]; then printf "|TD=%s" "$_td"; fi',
  '  _mnt_bin=/sbin/mount; [ -x "$_mnt_bin" ] || _mnt_bin=$(_find_sys_bin mount) || _mnt_bin=""',
  '  if [ -n "$_mnt_bin" ] && _mt=$("$_mnt_bin" 2>/dev/null); then',
  '    printf "|MO=darwin|MTOK=1|MT=%s" "$(_b64 "$_mt")"',
  "  else",
  '    printf "|MO=darwin|MTOK=0|MT="',
  "  fi",
  "fi",
  'for _mp in "$@"; do',
  '  if [ -L "$_mp" ]; then printf "|X=%s" "$(_b64 "$_mp")"',
  '  elif _rmp=$(_rp_x "$_mp"); then _rmp=${_rmp%x}; printf "|E=%s:%s" "$(_b64 "$_mp")" "$(_b64 "$_rmp")"',
  '  else _anc=$(_anc_x "$_mp"); _anc=${_anc%x}; printf "|U=%s:%s" "$(_b64 "$_mp")" "$(_b64 "$_anc")"; fi',
  "done",
  'printf "===FP_VERIFY_END===\\n"; _sleep1',
].join("\n");

export const POSIX_CANONICAL_VERIFY_BATCH_SCRIPT = [
  ...POSIX_RP_HELPER_LINES,
  'printf "===FP_VERIFY_BATCH_OK==="',
  'for _mp in "$@"; do',
  '  if [ -L "$_mp" ]; then printf "|X=%s" "$(_b64 "$_mp")"',
  '  elif _rmp=$(_rp_x "$_mp"); then _rmp=${_rmp%x}; printf "|E=%s:%s" "$(_b64 "$_mp")" "$(_b64 "$_rmp")"',
  '  else _anc=$(_anc_x "$_mp"); _anc=${_anc%x}; printf "|U=%s:%s" "$(_b64 "$_mp")" "$(_b64 "$_anc")"; fi',
  "done",
  'printf "===FP_VERIFY_BATCH_END===\\n"; _sleep1',
].join("\n");

/**
 * Single-pass daemon-side verified POSIX launch script (macOS + Linux):
 * - Revalidates lexical/canonical target, prefix, mountpoint, symlink containment, and live OS mount
 *   identity (device, instance ID, source spec, fsType, GVFS share identity, no overmount/nested mount)
 *   directly against an `O_NOFOLLOW | O_NONBLOCK`-opened kernel object in ONE round-trip!
 * - macOS: pins `/.vol/<st_dev>/<st_ino>` `NSURL.fileReferenceURL` and dispatches Finder (`reveal` /
 *   `open-containing-folder`), Default App (`open-default`), or Terminal/iTerm (`open-native-terminal`)
 *   via `NSWorkspace`.
 * - Linux: verifies open `fd` via `/proc/self/fd` + `/proc/self/fdinfo` (`mnt_id`) + `/proc/self/mountinfo`
 *   (+ live `gio mount -li` for GVFS shares) and dispatches ALL 4 local actions:
 *   - `reveal`: trusted absolute `gdbus` `org.freedesktop.FileManager1.ShowItems`, falling back to `xdg-open`/`gio open` on verified containing directory.
 *   - `open-containing-folder`: trusted absolute `xdg-open` (fallback `gio open`) on verified directory/parent.
 *   - `open-default`: trusted absolute `xdg-open` (fallback `gio open`) on verified target.
 *   - `open-native-terminal`: trusted absolute Linux terminals (`gnome-terminal`, `konsole`, `kitty`,
 *     `alacritty`, `wezterm`, `foot`, `xterm`, `uxterm`, `urxvt`, `rxvt`, `st`, `x-terminal-emulator`)
 *     resolved from absolute-only `PATH` with `fchdir(fd)` + verified child `.` identity handshake.
 * - Emits `===FP_LAUNCH_OK===` ONLY after the platform launcher explicitly accepts the request.
 */
export const POSIX_VERIFIED_LAUNCH_SCRIPT = [
  ...POSIX_RP_HELPER_LINES,
  '_os_kind="$1"; _act="$2"; _is_dir="$3"; _term="$4"',
  '_lt="$5"; _et="$6"; _lp="$7"; _ep="$8"; _lm="$9"; shift 9',
  '_em="$1"; _m_inst="$2"; _m_src="$3"; _m_fs="$4"; _m_dev="$5"; _km="${6:-}"; _gvfs_uri="${7:-}"',
  "_in_root() {",
  '  _r="$1"; _c="$2"',
  '  if [ "$_r" = "/" ]; then case "$_c" in /*) return 0 ;; *) return 1 ;; esac; fi',
  '  [ "$_c" = "$_r" ] && return 0',
  '  case "$_c" in "$_r"/*) return 0 ;; *) return 1 ;; esac',
  "}",
  "_strip_sl_x() {",
  '  _s="$1"',
  '  while [ "$_s" != "/" ]; do',
  '    case "$_s" in */) _s=${_s%/} ;; *) break ;; esac',
  "  done",
  '  printf \'%sx\' "$_s"',
  "}",
  '_fail() { printf "===FP_LAUNCH_BLOCKED=%s===\\n" "$1"; _sleep1; exit 0; }',
  'if [ -n "$_lm" ] && [ -L "$_lm" ]; then _fail "MOUNT_SYMLINK"; fi',
  '_lt_n=$(_strip_sl_x "$_lt"); _lt_n=${_lt_n%x}',
  '_lp_n=$(_strip_sl_x "$_lp"); _lp_n=${_lp_n%x}',
  'if [ -z "$_lt_n" ] || [ -z "$_lp_n" ] || ! _in_root "$_lp_n" "$_lt_n"; then _fail "TARGET_SYMLINK_OR_ESCAPE"; fi',
  '_chk="$_lt_n"',
  "while :; do",
  '  if [ -L "$_chk" ]; then _fail "TARGET_SYMLINK_OR_ESCAPE"; fi',
  '  [ "$_chk" = "$_lp_n" ] && break',
  '  _par=$(_dn_x "$_chk"); _par=${_par%x}',
  '  if [ -z "$_par" ] || [ "$_par" = "$_chk" ]; then break; fi',
  '  _chk="$_par"',
  "done",
  '_rt=$(_rp_x "$_lt") || _fail "TARGET_MISSING"; _rt=${_rt%x}',
  '_rpv=$(_rp_x "$_lp") || _fail "PREFIX_MISSING"; _rpv=${_rpv%x}',
  'if [ -n "$_et" ] && [ "$_rt" != "$_et" ]; then _fail "TARGET_CHANGED"; fi',
  'if [ -n "$_ep" ] && [ "$_rpv" != "$_ep" ]; then _fail "TARGET_CHANGED"; fi',
  '_et="$_rt"; _ep="$_rpv"',
  'if [ -n "$_lm" ]; then _rm=$(_rp_x "$_lm") || _fail "MOUNT_MISSING"; _rm=${_rm%x}; if [ -n "$_em" ] && [ "$_rm" != "$_em" ]; then _fail "MOUNT_CHANGED"; fi; _em="$_rm"; fi',
  'if [ -n "$_km" ]; then _rkm=$(_rp_x "$_km" 2>/dev/null) && _km=${_rkm%x} || true; fi',
  'if [ -L "$_et" ] || ! _in_root "$_ep" "$_et"; then _fail "TARGET_SYMLINK_OR_ESCAPE"; fi',
  'if [ -n "$_em" ] && ! _in_root "$_em" "$_et"; then _fail "MOUNT_ESCAPE"; fi',
  'if [ "$_act" = "open-native-terminal" ]; then',
  '  if [ "$_is_dir" = "1" ]; then _obj="$_et"; else _obj=$(_dn_x "$_et"); _obj=${_obj%x}; fi',
  '  _obj_dir="1"',
  '  if [ ! -d "$_obj" ] || [ -L "$_obj" ] || ! _in_root "$_ep" "$_obj"; then _fail "DIR_INVALID"; fi',
  '  if [ -n "$_em" ] && ! _in_root "$_em" "$_obj"; then _fail "DIR_MOUNT_ESCAPE"; fi',
  "else",
  '  _obj="$_et"; _obj_dir="$_is_dir"',
  "fi",
  'export FP_ACT="$_act" FP_OBJ="$_obj" FP_IS_DIR="$_obj_dir" FP_TERM="$_term" FP_EP="$_ep" FP_EM="$_em" FP_KM="$_km" FP_GVFS_URI="$_gvfs_uri" FP_MINST="$_m_inst" FP_MSRC="$_m_src" FP_MFS="$_m_fs" FP_MDEV="$_m_dev"',
  'if [ "$_os_kind" = "darwin" ]; then',
  '  if [ ! -x /usr/bin/osascript ]; then _fail "NO_OBJECT_HANDOFF"; fi',
  "  /usr/bin/osascript -l JavaScript <<'__FP_JXA__' 2>&1 || _fail \"SPAWN_FAIL\"",
  'ObjC.import("Foundation"); ObjC.import("AppKit"); ObjC.import("stdlib");',
  'ObjC.bindFunction("open", ["int", ["string", "int"]]);',
  'ObjC.bindFunction("openat", ["int", ["int", "string", "int"]]);',
  'ObjC.bindFunction("close", ["int", ["int"]]);',
  "var env = $.NSProcessInfo.processInfo.environment; var fd = -1, pfd = -1;",
  'function gv(k){ var v = env.objectForKey(k); return v ? ObjC.unwrap(v) : ""; }',
  'function blk(c){ if (pfd >= 0) { $.close(pfd); pfd = -1; } if (fd >= 0) { $.close(fd); fd = -1; } console.log("===FP_LAUNCH_BLOCKED=" + c + "==="); $.exit(0); }',
  "function runTask(bin, args, stdinFd){",
  "  var t = $.NSTask.alloc.init; t.launchPath = bin; t.arguments = $(args);",
  "  if (stdinFd >= 0) t.standardInput = $.NSFileHandle.alloc.initWithFileDescriptorCloseOnDealloc(stdinFd, false);",
  "  var p = $.NSPipe.pipe; t.standardOutput = p; t.standardError = $.NSPipe.pipe;",
  "  t.launch; var d = p.fileHandleForReading.readDataToEndOfFile; t.waitUntilExit;",
  '  var s = d ? ObjC.unwrap($.NSString.alloc.initWithDataEncoding(d, $.NSUTF8StringEncoding)) : "";',
  '  return { st: Number(t.terminationStatus), out: s || "" };',
  "}",
  'function inRoot(r, c){ if (r === "/") return c.indexOf("/") === 0; return c === r || c.indexOf(r + "/") === 0; }',
  "function canonMp(p){ try { var u = $.NSURL.fileURLWithPath(p).URLByResolvingSymlinksInPath; if (u && u.path) return ObjC.unwrap(u.path); } catch (e) {} return p; }",
  "var O_RDONLY = 0, O_NONBLOCK = 0x4, O_NOFOLLOW = 0x100, O_DIRECTORY = 0x100000;",
  "function openNoFollow(full, wantDir){",
  '  var segs = full.split("/").filter(function(s){ return s.length > 0; });',
  '  var dfd = $.open("/", O_RDONLY | O_DIRECTORY | O_NONBLOCK); if (dfd < 0) return -1;',
  "  if (segs.length === 0) { if (wantDir) return dfd; $.close(dfd); return -1; }",
  "  for (var i = 0; i < segs.length; i++){",
  "    var last = i === segs.length - 1;",
  "    var fl = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | ((!last || wantDir) ? O_DIRECTORY : 0);",
  "    var nfd = $.openat(dfd, segs[i], fl); $.close(dfd);",
  "    if (nfd < 0) return -1; dfd = nfd;",
  "  }",
  "  return dfd;",
  "}",
  'var act = gv("FP_ACT"), obj = gv("FP_OBJ"), wantDir = gv("FP_IS_DIR") === "1", term = gv("FP_TERM");',
  'var ep = gv("FP_EP"), em = gv("FP_EM"), msrc = gv("FP_MSRC"), mfs = gv("FP_MFS"), mdev = gv("FP_MDEV");',
  'function parentDir(p){ if (!p || p === "/") return "/"; var t = p.replace(/\\/+$/, ""); var i = t.lastIndexOf("/"); return i <= 0 ? "/" : t.slice(0, i); }',
  "fd = openNoFollow(obj, wantDir);",
  'if (fd < 0) blk("TARGET_CHANGED");',
  "try {",
  '  var st1 = runTask("/usr/bin/stat", ["-f", "%d:%i:%HT"], fd);',
  '  if (st1.st !== 0) blk("STAT_FAIL");',
  '  var p1 = st1.out.trim().split(":");',
  '  if (p1.length < 3) blk("STAT_FAIL");',
  '  var fdDev = p1[0], fdIno = p1[1], fdType = p1.slice(2).join(":");',
  '  var wantType = wantDir ? "Directory" : "Regular File";',
  '  if (fdType !== wantType) blk("TARGET_SYMLINK_OR_TYPE");',
  '  if (mdev && fdDev !== mdev) blk("MOUNT_DEV_MISMATCH");',
  '  var volRefPath = "/.vol/" + fdDev + "/" + fdIno;',
  "  var refUrl = $.NSURL.fileURLWithPath(volRefPath).fileReferenceURL;",
  '  var refAbs = refUrl ? ObjC.unwrap(refUrl.absoluteString) : "";',
  '  if (!refUrl || refAbs.indexOf("file:///.file/id=") !== 0) blk("NO_OBJECT_HANDOFF");',
  "  var refAttr = $.NSFileManager.defaultManager.attributesOfItemAtPathError(volRefPath, null);",
  '  if (!refAttr || String(ObjC.unwrap(refAttr.objectForKey($.NSFileSystemNumber))) !== fdDev || String(ObjC.unwrap(refAttr.objectForKey($.NSFileSystemFileNumber))) !== fdIno) blk("TARGET_CHANGED");',
  "  var keys = $([$.NSURLCanonicalPathKey, $.NSURLIsSymbolicLinkKey, $.NSURLIsDirectoryKey, $.NSURLVolumeURLKey]);",
  "  var vals = refUrl.resourceValuesForKeysError(keys, null);",
  '  if (!vals) blk("TARGET_CHANGED");',
  "  var canon = vals.objectForKey($.NSURLCanonicalPathKey);",
  "  var isSym = vals.objectForKey($.NSURLIsSymbolicLinkKey);",
  "  var isDirV = vals.objectForKey($.NSURLIsDirectoryKey);",
  "  var volUrl = vals.objectForKey($.NSURLVolumeURLKey);",
  '  if (!canon || ObjC.unwrap(canon) !== obj) blk("TARGET_CHANGED");',
  '  if (ObjC.unwrap(isSym) !== false || Boolean(ObjC.unwrap(isDirV)) !== wantDir) blk("TARGET_SYMLINK_OR_TYPE");',
  '  var volPath = volUrl ? ObjC.unwrap(volUrl.path) : "";',
  '  if (em && volPath !== em) blk("MOUNT_CHANGED");',
  '  var refIno = refAbs.replace(/\\/+$/, "").split(".").pop();',
  '  if (refIno !== fdIno) blk("TARGET_CHANGED");',
  '  var refPath = ObjC.unwrap(refUrl.path);',
  '  if (refPath !== obj) blk("TARGET_CHANGED");',
  '  var mntRes = runTask("/sbin/mount", [], -1);',
  '  if (mntRes.st !== 0) blk("MOUNT_SCAN_FAIL");',
  '  var lines = mntRes.out.split(/\\r?\\n/);',
  "  var re = /^(.+?)\\s+on\\s+(\\/.*?)\\s+\\(([^,)]+)/;",
  "  var exactMatches = [];",
  "  for (var j = 0; j < lines.length; j++){",
  "    var mm = re.exec(lines[j].trim()); if (!mm) continue;",
  "    var src = mm[1].trim(), mp = mm[2].trim(), fst = mm[3].trim().toLowerCase();",
  "    var cmp = canonMp(mp);",
  "    if (em) {",
  "      if (mp === em || cmp === em) exactMatches.push({ src: src, fst: fst });",
  '      else if ((inRoot(mp, obj) && mp.length > em.length) || (inRoot(cmp, obj) && cmp.length > em.length)) blk("NESTED_MOUNT");',
  "    }",
  "  }",
  "  if (em) {",
  '    if (exactMatches.length !== 1) blk("MOUNT_CHANGED");',
  '    if (msrc && exactMatches[0].src !== msrc) blk("MOUNT_SOURCE_MISMATCH");',
  '    if (mfs && exactMatches[0].fst !== mfs.toLowerCase()) blk("MOUNT_FS_MISMATCH");',
  "  }",
  "  var v2 = refUrl.resourceValuesForKeysError($([$.NSURLCanonicalPathKey, $.NSURLIsSymbolicLinkKey]), null);",
  '  if (!v2 || ObjC.unwrap(v2.objectForKey($.NSURLCanonicalPathKey)) !== obj || ObjC.unwrap(v2.objectForKey($.NSURLIsSymbolicLinkKey)) !== false) blk("TARGET_CHANGED");',
  "  var ws = $.NSWorkspace.sharedWorkspace;",
  "  var parentObj = parentDir(obj);",
  "  var parentInScope = parentObj !== obj && (!ep || inRoot(ep, parentObj)) && (!em || inRoot(em, parentObj));",
  '  if (act === "open-native-terminal") {',
  '    var bid = term === "iTerm" ? "com.googlecode.iterm2" : "com.apple.Terminal";',
  '    if (!ws.openURLsWithAppBundleIdentifierOptionsAdditionalEventParamDescriptorLaunchIdentifiers($([refUrl]), bid, 0, null, null)) blk("SPAWN_FAIL");',
  '  } else if (act === "open-default") {',
  '    if (!ws.openURL(refUrl)) blk("SPAWN_FAIL");',
  '  } else if (act === "open-containing-folder") {',
  "    var openDirUrl = refUrl;",
  "    if (!wantDir) {",
  '      if (!parentInScope) blk("DIR_MOUNT_ESCAPE");',
  "      pfd = openNoFollow(parentObj, true);",
  '      if (pfd < 0) blk("DIR_INVALID");',
  '      var pst = runTask("/usr/bin/stat", ["-f", "%d:%i:%HT"], pfd);',
  '      if (pst.st !== 0) blk("STAT_FAIL");',
  '      var pp = pst.out.trim().split(":");',
  '      if (pp.length < 3 || pp.slice(2).join(":") !== "Directory") blk("DIR_INVALID");',
  '      if (pp[0] !== fdDev) blk("MOUNT_CHANGED");',
  '      var pVolRef = "/.vol/" + pp[0] + "/" + pp[1];',
  "      var pRefUrl = $.NSURL.fileURLWithPath(pVolRef).fileReferenceURL;",
  '      var pRefAbs = pRefUrl ? ObjC.unwrap(pRefUrl.absoluteString) : "";',
  '      if (!pRefUrl || pRefAbs.indexOf("file:///.file/id=") !== 0) blk("NO_OBJECT_HANDOFF");',
  "      var pAttr = $.NSFileManager.defaultManager.attributesOfItemAtPathError(pVolRef, null);",
  '      if (!pAttr || String(ObjC.unwrap(pAttr.objectForKey($.NSFileSystemNumber))) !== pp[0] || String(ObjC.unwrap(pAttr.objectForKey($.NSFileSystemFileNumber))) !== pp[1]) blk("TARGET_CHANGED");',
  "      var pVals = pRefUrl.resourceValuesForKeysError(keys, null);",
  '      if (!pVals) blk("TARGET_CHANGED");',
  "      var pCanon = pVals.objectForKey($.NSURLCanonicalPathKey);",
  "      var pSym = pVals.objectForKey($.NSURLIsSymbolicLinkKey);",
  "      var pIsDir = pVals.objectForKey($.NSURLIsDirectoryKey);",
  "      var pVolUrl = pVals.objectForKey($.NSURLVolumeURLKey);",
  '      if (!pCanon || ObjC.unwrap(pCanon) !== parentObj) blk("TARGET_CHANGED");',
  '      if (ObjC.unwrap(pSym) !== false || Boolean(ObjC.unwrap(pIsDir)) !== true) blk("DIR_INVALID");',
  '      if (em && (pVolUrl ? ObjC.unwrap(pVolUrl.path) : "") !== em) blk("MOUNT_CHANGED");',
  '      if (pRefAbs.replace(/\\/+$/, "").split(".").pop() !== pp[1] || ObjC.unwrap(pRefUrl.path) !== parentObj) blk("TARGET_CHANGED");',
  "      openDirUrl = pRefUrl;",
  "    }",
  '    if (!ws.openURLsWithAppBundleIdentifierOptionsAdditionalEventParamDescriptorLaunchIdentifiers($([openDirUrl]), "com.apple.finder", 0, null, null)) blk("SPAWN_FAIL");',
  "  } else {",
  "    if (!parentInScope) {",
  '      if (!wantDir) blk("DIR_MOUNT_ESCAPE");',
  '      if (!ws.openURLsWithAppBundleIdentifierOptionsAdditionalEventParamDescriptorLaunchIdentifiers($([refUrl]), "com.apple.finder", 0, null, null)) blk("SPAWN_FAIL");',
  "    } else {",
  '      if (!ws.URLForApplicationWithBundleIdentifier("com.apple.finder")) blk("NO_FILE_MANAGER");',
  "      ws.activateFileViewerSelectingURLs($([refUrl]));",
  "    }",
  "  }",
  '  console.log("===FP_LAUNCH_OK===");',
  "} catch (e) {",
  '  console.log("===FP_LAUNCH_BLOCKED=SPAWN_FAIL===");',
  "} finally { if (pfd >= 0) $.close(pfd); if (fd >= 0) $.close(fd); }",
  "__FP_JXA__",
  "  _sleep1; exit 0",
  "fi",
  '_py=""',
  '_rem="${PATH:-}:"',
  'while [ -n "$_rem" ]; do',
  '  _d=${_rem%%:*}',
  '  _rem=${_rem#*:}',
  '  case "$_d" in',
  "    /*)",
  '      if [ -f "$_d/python3" ] && [ -x "$_d/python3" ]; then',
  '        _py_real=$(_rp_x "$_d/python3" 2>/dev/null) && _py_real=${_py_real%x} || _py_real="$_d/python3"',
  '        if [ -f "$_py_real" ] && [ -x "$_py_real" ]; then',
  '          if { [ -z "$_em" ] || [ "$_em" = "/" ] || ! _in_root "$_em" "$_py_real"; } && { [ -z "$_km" ] || [ "$_km" = "/" ] || ! _in_root "$_km" "$_py_real"; }; then',
  '            _py="$_py_real"; break',
  "          fi",
  "        fi",
  "      fi",
  "      ;;",
  "  esac",
  "done",
  'if [ -z "$_py" ]; then',
  "  for _cand in /usr/bin/python3 /usr/local/bin/python3 /bin/python3; do",
  '    if [ -f "$_cand" ] && [ -x "$_cand" ]; then _py="$_cand"; break; fi',
  "  done",
  "fi",
  'if [ -z "$_py" ]; then _fail "NO_OBJECT_HANDOFF"; fi',
  'export FP_PY_BIN="$_py"',
  '( cd / && "$_py" -I - ) <<\'__FP_PY__\' 2>&1 || _fail "SPAWN_FAIL"',
  "import base64, json, os, posixpath, re, select, shutil, signal, socket, stat, subprocess, sys, time, urllib.parse",
  "def blk(code):",
  '    print(f"===FP_LAUNCH_BLOCKED={code}===")',
  "    sys.exit(0)",
  'def unesc(v): return re.sub(r"\\\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), v)',
  'def in_root(r, c): return c.startswith("/") if r == "/" else (c == r or c.startswith(r + "/"))',
  "def norm_uri_path(raw_p):",
  '    p = urllib.parse.unquote(raw_p or "/")',
  '    if not p.startswith("/"): p = "/" + p',
  '    p = re.sub(r"/+", "/", posixpath.normpath(re.sub(r"/+", "/", p))).rstrip("/")',
  '    return p or "/"',
  'act = os.environ.get("FP_ACT", "")',
  'obj = os.environ.get("FP_OBJ", "")',
  'want_dir = os.environ.get("FP_IS_DIR", "0") == "1"',
  'term = os.environ.get("FP_TERM", "")',
  'ep = os.environ.get("FP_EP", "")',
  'em = os.environ.get("FP_EM", "")',
  'km = os.environ.get("FP_KM", "") or em',
  'gvfs_uri = os.environ.get("FP_GVFS_URI", "")',
  'minst = os.environ.get("FP_MINST", "")',
  'msrc = os.environ.get("FP_MSRC", "")',
  'mfs = os.environ.get("FP_MFS", "")',
  'mdev = os.environ.get("FP_MDEV", "")',
  'safe_path = ":".join(d for d in os.environ.get("PATH", "").split(":") if d and d.startswith("/"))',
  "def find_abs_bin(name):",
  "    p = shutil.which(name, path=safe_path) if safe_path else None",
  "    if not p or not os.path.isabs(p): return None",
  "    rp = os.path.realpath(p)",
  "    if not os.path.isabs(rp) or not os.path.isfile(rp) or not os.access(rp, os.X_OK): return None",
  '    if km and km != "/" and in_root(km, rp): return None',
  '    if em and em != "/" and in_root(em, rp): return None',
  "    return rp",
  "def resolve_safe_abs_exe(cand):",
  "    if not cand or not os.path.isabs(cand): return None",
  "    rp = os.path.realpath(cand)",
  "    if not os.path.isabs(rp) or not os.path.isfile(rp) or not os.access(rp, os.X_OK): return None",
  '    if km and km != "/" and in_root(km, rp): return None',
  '    if em and em != "/" and in_root(em, rp): return None',
  "    return rp",
  "def open_nofollow(path, need_dir):",
  '    parts = [s for s in path.split("/") if s]',
  "    try:",
  '        dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NONBLOCK)',
  "    except OSError:",
  "        return -1",
  "    if not parts:",
  "        if need_dir: return dfd",
  "        os.close(dfd); return -1",
  "    for i, seg in enumerate(parts):",
  "        last = i == len(parts) - 1",
  "        fl = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | (os.O_DIRECTORY if (not last or need_dir) else 0)",
  "        try:",
  "            nfd = os.open(seg, fl, dir_fd=dfd)",
  "        except OSError:",
  "            os.close(dfd); return -1",
  "        os.close(dfd); dfd = nfd",
  "    return dfd",
  "def read_mnt_id(target_fd):",
  '    with open(f"/proc/self/fdinfo/{target_fd}", "r", encoding="utf-8") as fdi:',
  "        for ln in fdi:",
  '            if ln.startswith("mnt_id:"): return ln.split(":", 1)[1].strip()',
  "    return None",
  "def gio_uri_to_local_path(gio_bin, uri, gio_env, exp_host, exp_user, exp_port, exp_path):",
  "    try:",
  "        import gi",
  '        gi.require_version("Gio", "2.0")',
  "        from gi.repository import Gio",
  "        gp = Gio.File.new_for_uri(uri).get_path()",
  "        if gp and os.path.isabs(gp):",
  "            return os.path.normpath(gp)",
  "    except Exception:",
  "        pass",
  "    try:",
  '        ip = subprocess.run([gio_bin, "info", "-a", "standard::type", uri], capture_output=True, text=True, timeout=4, env=gio_env)',
  "        if ip.returncode == 0:",
  '            ium = re.search(r"(?m)^\\s*uri:\\s*(sftp://[^\\s\\r\\n]+)", ip.stdout, re.I)',
  "            if ium:",
  "                iu = urllib.parse.urlparse(ium.group(1).strip())",
  '                if iu.scheme != "sftp" or not iu.hostname or iu.hostname.lower() != exp_host:',
  "                    return None",
  "                if (urllib.parse.unquote(iu.username) if iu.username else None) != exp_user or iu.port != exp_port:",
  "                    return None",
  "                if exp_path is not None and norm_uri_path(iu.path) != exp_path:",
  "                    return None",
  '            ilm = re.search(r"(?m)^\\s*local\\s+path:\\s*(/[^\\r\\n]+)", ip.stdout, re.I)',
  "            if ilm:",
  "                return os.path.normpath(ilm.group(1).strip())",
  "    except Exception:",
  "        pass",
  "    return None",
  "def verify_gvfs_live(share_dir, exp_uri):",
  '    gio_bin = find_abs_bin("gio")',
  '    if not gio_bin: blk("GVFS_VERIFY_FAIL")',
  '    gio_env = dict(os.environ); gio_env["LC_ALL"] = "C"; gio_env["LANG"] = "C"',
  "    try:",
  '        pr = subprocess.run([gio_bin, "mount", "-li"], capture_output=True, text=True, timeout=4, env=gio_env)',
  "    except Exception:",
  '        blk("GVFS_VERIFY_FAIL")',
  '    if pr.returncode != 0: blk("GVFS_VERIFY_FAIL")',
  "    exp_host = exp_user = exp_path = None; exp_port = None",
  "    if exp_uri:",
  "        u = urllib.parse.urlparse(exp_uri)",
  '        if u.scheme != "sftp" or not u.hostname: blk("GVFS_SHARE_OFFLINE")',
  "        exp_host = u.hostname.lower()",
  "        exp_user = urllib.parse.unquote(u.username) if u.username else None",
  "        exp_port = u.port",
  "        exp_path = norm_uri_path(u.path)",
  "    else:",
  '        rel_share = share_dir[len(km):].lstrip("/") if (km and in_root(km, share_dir)) else os.path.basename(share_dir)',
  '        top_seg = rel_share.split("/", 1)[0] if rel_share else ""',
  '        if not top_seg.startswith("sftp:"): blk("GVFS_SHARE_OFFLINE")',
  '        kv = dict(p.split("=", 1) for p in top_seg[5:].split(",") if "=" in p)',
  '        exp_host = (kv.get("host") or "").lower() or None',
  '        exp_user = kv.get("user") or None',
  '        exp_port = int(kv["port"]) if (kv.get("port") or "").isdigit() else None',
  '        if not exp_host: blk("GVFS_SHARE_OFFLINE")',
  "    norm_share = os.path.normpath(share_dir)",
  '    for block in re.split(r"(?m)^\\s*Mount\\(\\d+\\):", pr.stdout)[1:]:',
  '        head_ln = block.splitlines()[0] if block.splitlines() else ""',
  '        rm = re.search(r"->\\s*(sftp://[^\\s\\r\\n]+)", head_ln, re.I) or re.search(r"Mount\\s+root:\\s*(sftp://[^\\s\\r\\n]+)", block, re.I) or re.search(r"activation_root=(sftp://[^\\s\\r\\n]+)", block, re.I) or re.search(r"default_location=(sftp://[^\\s\\r\\n]+)", block, re.I)',
  "        if not rm: continue",
  "        ru = urllib.parse.urlparse(rm.group(1).strip())",
  '        if ru.scheme != "sftp" or not ru.hostname: continue',
  "        if ru.hostname.lower() != exp_host: continue",
  "        if (urllib.parse.unquote(ru.username) if ru.username else None) != exp_user: continue",
  "        if ru.port != exp_port: continue",
  "        root_path = norm_uri_path(ru.path)",
  "        if exp_path is not None and root_path != exp_path: continue",
  '        lm = re.search(r"(?:local_path=|->\\s*)(/[^\\r\\n]+)", block, re.I)',
  "        if lm:",
  "            if os.path.normpath(lm.group(1).strip()) == norm_share: return True",
  "            continue",
  "        root_uri = rm.group(1).strip()",
  "        resolved_local = gio_uri_to_local_path(gio_bin, root_uri, gio_env, exp_host, exp_user, exp_port, root_path)",
  "        if not resolved_local: continue",
  "        if resolved_local == norm_share: return True",
  '    blk("GVFS_SHARE_OFFLINE")',
  "def resolve_linux_terminal(pref, target_dir, child_argv):",
  '    allowed = {"gnome-terminal", "gnome-terminal.real", "gnome-terminal.wrapper", "konsole", "kitty", "alacritty", "wezterm", "wezterm-gui", "foot", "xterm", "uxterm", "urxvt", "rxvt", "rxvt-unicode", "st"}',
  '    order = ["gnome-terminal", "konsole", "kitty", "alacritty", "wezterm", "foot", "xterm", "uxterm", "urxvt", "rxvt", "rxvt-unicode", "st", "x-terminal-emulator"]',
  "    if pref in order: order = [pref] + [x for x in order if x != pref]",
  "    for cand in order:",
  "        rp = find_abs_bin(cand)",
  "        if not rp: continue",
  "        bn = os.path.basename(rp)",
  "        if bn not in allowed: continue",
  '        if bn in ("gnome-terminal", "gnome-terminal.real", "gnome-terminal.wrapper"): return [rp, f"--working-directory={target_dir}", "--"] + child_argv',
  '        if bn == "konsole": return [rp, "--workdir", target_dir, "-e"] + child_argv',
  '        if bn == "kitty": return [rp, "--directory", target_dir] + child_argv',
  '        if bn in ("wezterm", "wezterm-gui"): return [rp, "start", "--cwd", target_dir, "--"] + child_argv',
  '        if bn == "foot": return [rp] + child_argv',
  '        return [rp, "-e"] + child_argv',
  "    return None",
  "def resolve_user_shell():",
  '    for sh_cand in (os.environ.get("SHELL", ""), "/bin/bash", "/bin/sh"):',
  "        rp = resolve_safe_abs_exe(sh_cand)",
  "        if rp: return rp",
  "    return None",
  "def safe_gui_env():",
  "    env = dict(os.environ)",
  '    abs_p = []',
  '    for d in env.get("PATH", "").split(":"):',
  '        if not d or not d.startswith("/"): continue',
  '        rd = os.path.realpath(d) if os.path.exists(d) else d',
  '        if km and km != "/" and (in_root(km, d) or in_root(km, rd)): continue',
  '        if em and em != "/" and (in_root(em, d) or in_root(em, rd)): continue',
  "        if d not in abs_p: abs_p.append(d)",
  '    for std in ("/usr/local/bin", "/usr/bin", "/bin"):',
  "        if std not in abs_p: abs_p.append(std)",
  '    env["PATH"] = ":".join(abs_p)',
  "    return env",
  "PORTAL_DETACHED_HELPER = (",
  '    "import os,sys,time\\n"',
  '    "tfd=[int(sys.argv[1])];odm=sys.argv[2]==\'1\';stw=int(sys.argv[3]);fw=max(200,int(sys.argv[4]))\\n"',
  '    "sent=[False]\\n"',
  '    "def rep(tag):\\n"',
  '    " if sent[0]: return\\n"',
  '    " sent[0]=True\\n"',
  '    " try: os.write(stw,(tag+\'\\\\n\').encode(\'ascii\'))\\n"',
  '    " except OSError: pass\\n"',
  '    " try: os.close(stw)\\n"',
  '    " except OSError: pass\\n"',
  '    "def cl_tfd():\\n"',
  '    " if tfd[0]>=0:\\n"',
  '    "  try: os.close(tfd[0])\\n"',
  '    "  except OSError: pass\\n"',
  '    "  tfd[0]=-1\\n"',
  '    "def main():\\n"',
  '    " try:\\n"',
  '    "  import gi\\n"',
  '    "  gi.require_version(\'Gio\',\'2.0\');gi.require_version(\'GLib\',\'2.0\')\\n"',
  '    "  from gi.repository import Gio,GLib\\n"',
  '    " except Exception:\\n"',
  '    "  cl_tfd();rep(\'UNAVAIL\');return\\n"',
  '    " try:\\n"',
  '    "  bus=Gio.bus_get_sync(Gio.BusType.SESSION,None)\\n"',
  '    "  if not bus: cl_tfd();rep(\'UNAVAIL\');return\\n"',
  '    "  tok=f\'fp_{os.urandom(8).hex()}\'\\n"',
  '    "  snd=(bus.get_unique_name() or \'\').lstrip(\':\').replace(\'.\',\'_\')\\n"',
  '    "  if not snd: cl_tfd();rep(\'UNAVAIL\');return\\n"',
  '    "  rp=f\'/org/freedesktop/portal/desktop/request/{snd}/{tok}\'\\n"',
  '    "  st={\'done\':False,\'code\':-1}\\n"',
  '    "  def on_r(_c,_s,_p,_i,_g,pr):\\n"',
  '    "   try: st[\'code\']=int(pr.unpack()[0])\\n"',
  '    "   except Exception: st[\'code\']=2\\n"',
  '    "   st[\'done\']=True\\n"',
  '    "  sids=[bus.signal_subscribe(\'org.freedesktop.portal.Desktop\',\'org.freedesktop.portal.Request\',\'Response\',rp,None,Gio.DBusSignalFlags.NONE,on_r)]\\n"',
  '    "  try:\\n"',
  '    "   fdl=Gio.UnixFDList.new();fi=fdl.append(tfd[0]);cl_tfd()\\n"',
  '    "   mtd=\'OpenDirectory\' if odm else \'OpenFile\'\\n"',
  '    "   prm=GLib.Variant(\'(sha{sv})\',(\'\',fi,{\'handle_token\':GLib.Variant(\'s\',tok)}))\\n"',
  '    "   try:\\n"',
  '    "    cret=bus.call_with_unix_fd_list_sync(\'org.freedesktop.portal.Desktop\',\'/org/freedesktop/portal/desktop\',\'org.freedesktop.portal.OpenURI\',mtd,prm,None,Gio.DBusCallFlags.NONE,min(2000,fw),fdl,None)\\n"',
  '    "   except GLib.Error as ge:\\n"',
  '    "    re_err=\'\'\\n"',
  '    "    try: re_err=Gio.DBusError.get_remote_error(ge) or \'\'\\n"',
  '    "    except Exception: pass\\n"',
  '    "    et=f\'{re_err} {ge}\'\\n"',
  '    "    definite_unavail=any(k in et for k in (\'ServiceUnknown\',\'NameHasNoOwner\',\'UnknownMethod\',\'UnknownObject\',\'UnknownInterface\',\'NotSupported\',\'Spawn.ChildExited\',\'Spawn.ExecFailed\',\'NoServer\'))\\n"',
  '    "    if definite_unavail:\\n"',
  '    "     rep(\'UNAVAIL\');return\\n"',
  '    "    rep(\'PENDING\')\\n"',
  '    "    ctx=GLib.MainContext.default();kend=time.monotonic()+120.0\\n"',
  '    "    while not st[\'done\'] and time.monotonic()<kend:\\n"',
  '    "     ctx.iteration(False)\\n"',
  '    "     if not st[\'done\']: time.sleep(0.05)\\n"',
  '    "    return\\n"',
  '    "   except Exception:\\n"',
  '    "    rep(\'PENDING\');return\\n"',
  '    "   try:\\n"',
  '    "    rv=cret[0] if isinstance(cret,tuple) else cret\\n"',
  '    "    up=rv.unpack() if rv is not None else ()\\n"',
  '    "    if up and isinstance(up[0],str) and up[0].startswith(\'/\') and up[0]!=rp:\\n"',
  '    "     sids.append(bus.signal_subscribe(\'org.freedesktop.portal.Desktop\',\'org.freedesktop.portal.Request\',\'Response\',up[0],None,Gio.DBusSignalFlags.NONE,on_r))\\n"',
  '    "   except Exception: pass\\n"',
  '    "   ctx=GLib.MainContext.default();fend=time.monotonic()+(fw/1000.0)\\n"',
  '    "   while not st[\'done\'] and time.monotonic()<fend:\\n"',
  '    "    ctx.iteration(False)\\n"',
  '    "    if not st[\'done\']: time.sleep(min(0.02,max(0.0,fend-time.monotonic())))\\n"',
  '    "   if st[\'done\']:\\n"',
  '    "    rep(\'OK\' if st[\'code\']==0 else \'FAIL\');return\\n"',
  '    "   rep(\'PENDING\')\\n"',
  '    "   kend=time.monotonic()+120.0\\n"',
  '    "   while not st[\'done\'] and time.monotonic()<kend:\\n"',
  '    "    ctx.iteration(False)\\n"',
  '    "    if not st[\'done\']: time.sleep(0.05)\\n"',
  '    "  finally:\\n"',
  '    "   for sid in sids:\\n"',
  '    "    try: bus.signal_unsubscribe(sid)\\n"',
  '    "    except Exception: pass\\n"',
  '    " except Exception:\\n"',
  '    "  cl_tfd();rep(\'UNAVAIL\')\\n"',
  '    "main()\\n"',
  ")",
  "FALLBACK_PREEXEC_HELPER = (",
  '    "import base64,json,os,re,stat,sys\\n"',
  '    "cfg=json.loads(base64.b64decode(sys.argv[1]).decode(\'utf-8\'));argv=sys.argv[2:]\\n"',
  '    "def unesc(v): return re.sub(r\'\\\\\\\\([0-7]{3})\',lambda m:chr(int(m.group(1),8)),v)\\n"',
  '    "def in_r(r,c): return c.startswith(\'/\') if r==\'/\' else (c==r or c.startswith(r+\'/\'))\\n"',
  '    "def rmid(d):\\n"',
  '    " with open(f\'/proc/self/fdinfo/{d}\',\'r\',encoding=\'utf-8\') as f:\\n"',
  '    "  for ln in f:\\n"',
  '    "   if ln.startswith(\'mnt_id:\'): return ln.split(\':\',1)[1].strip()\\n"',
  '    " return None\\n"',
  '    "def vfd(d,p,ev,ei,em,nd):\\n"',
  '    " if os.readlink(f\'/proc/self/fd/{d}\')!=p: sys.exit(77)\\n"',
  '    " s=os.fstat(d)\\n"',
  '    " if (not stat.S_ISDIR(s.st_mode)) if nd else (not stat.S_ISREG(s.st_mode)): sys.exit(77)\\n"',
  '    " if s.st_dev!=ev or s.st_ino!=ei or rmid(d)!=em: sys.exit(77)\\n"',
  '    "def read_mnts():\\n"',
  '    " out=[]\\n"',
  '    " with open(\'/proc/self/mountinfo\',\'r\',encoding=\'utf-8\') as mi:\\n"',
  '    "  for ln in mi.read().splitlines():\\n"',
  '    "   tk=ln.split(\' \')\\n"',
  '    "   if \'-\' not in tk: continue\\n"',
  '    "   si=tk.index(\'-\')\\n"',
  '    "   if si<6 or si+2>=len(tk): continue\\n"',
  '    "   out.append((tk[0],unesc(tk[4])))\\n"',
  '    " return out\\n"',
  '    "def vpath(p,ev,ei,em,nd,mnts):\\n"',
  '    " pts=[x for x in p.split(\'/\') if x]\\n"',
  '    " dfd=os.open(\'/\',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NONBLOCK)\\n"',
  '    " try:\\n"',
  '    "  for i,sg in enumerate(pts):\\n"',
  '    "   lst=i==len(pts)-1\\n"',
  '    "   fl=(os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC|(os.O_DIRECTORY if nd else 0)) if (lst and hasattr(os,\'O_PATH\')) else (os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK|(os.O_DIRECTORY if (not lst or nd) else 0))\\n"',
  '    "   nfd=os.open(sg,fl,dir_fd=dfd);os.close(dfd);dfd=nfd\\n"',
  '    "  vfd(dfd,p,ev,ei,em,nd)\\n"',
  '    " finally:\\n"',
  '    "  if dfd>=0:\\n"',
  '    "   try: os.close(dfd)\\n"',
  '    "   except OSError: pass\\n"',
  '    " cov=[x for x in mnts if in_r(x[1],p)]\\n"',
  '    " if not cov: sys.exit(77)\\n"',
  '    " bl=max(len(x[1]) for x in cov);bs=[x for x in cov if len(x[1])==bl]\\n"',
  '    " if bs[-1][0]!=em or (bs[0][1]!=\'/\' and len(bs)!=1): sys.exit(77)\\n"',
  '    "try:\\n"',
  '    " vfd(cfg[\'tfd\'],cfg[\'tp\'],cfg[\'td\'],cfg[\'ti\'],cfg[\'m\'],cfg[\'wd\'])\\n"',
  '    " if cfg[\'pfd\']!=cfg[\'tfd\']: vfd(cfg[\'pfd\'],cfg[\'pp\'],cfg[\'pd\'],cfg[\'pi\'],cfg[\'m\'],True)\\n"',
  '    " mnts=read_mnts()\\n"',
  '    " vpath(cfg[\'tp\'],cfg[\'td\'],cfg[\'ti\'],cfg[\'m\'],cfg[\'wd\'],mnts)\\n"',
  '    " if cfg[\'pp\']!=cfg[\'tp\']: vpath(cfg[\'pp\'],cfg[\'pd\'],cfg[\'pi\'],cfg[\'m\'],True,mnts)\\n"',
  '    " if cfg[\'fc\']:\\n"',
  '    "  os.fchdir(cfg[\'pfd\'])\\n"',
  '    "  if os.getcwd()!=cfg[\'pp\']: sys.exit(77)\\n"',
  '    " for fdx in {cfg[\'tfd\'],cfg[\'pfd\']}:\\n"',
  '    "  try: os.set_inheritable(fdx,True)\\n"',
  '    "  except OSError: pass\\n"',
  '    "except SystemExit: raise\\n"',
  '    "except Exception: sys.exit(77)\\n"',
  '    "os.execv(argv[0],argv)\\n"',
  ")",
  "def try_portal_open_fd(open_fd, open_dir_mode, deadline):",
  '    py_rp = resolve_safe_abs_exe(os.environ.get("FP_PY_BIN", "") or sys.executable)',
  '    if not py_rp: return "unavailable"',
  "    rem_ms = int((deadline - time.monotonic()) * 1000)",
  '    if rem_ms <= 200: return "unavailable"',
  "    fast_wait_ms = min(2500, max(250, rem_ms - 600))",
  "    st_r, st_w = os.pipe()",
  "    dup_fd = -1",
  "    try:",
  "        dup_fd = os.dup(open_fd)",
  "        subprocess.Popen(",
  '            [py_rp, "-I", "-c", PORTAL_DETACHED_HELPER, str(dup_fd), "1" if open_dir_mode else "0", str(st_w), str(fast_wait_ms)],',
  '            cwd="/",',
  "            env=safe_gui_env(),",
  "            start_new_session=True,",
  "            stdin=subprocess.DEVNULL,",
  "            stdout=subprocess.DEVNULL,",
  "            stderr=subprocess.DEVNULL,",
  "            pass_fds=(dup_fd, st_w),",
  "        )",
  "    except OSError:",
  '        return "unavailable"',
  "    finally:",
  "        try: os.close(st_w)",
  "        except OSError: pass",
  "        if dup_fd >= 0:",
  "            try: os.close(dup_fd)",
  "            except OSError: pass",
  "    try:",
  '        buf = b""',
  "        while time.monotonic() < deadline:",
  "            wait_s = min(0.25, max(0.01, deadline - time.monotonic()))",
  "            rdy, _, _ = select.select([st_r], [], [], wait_s)",
  "            if not rdy: continue",
  "            ch = os.read(st_r, 64)",
  "            if not ch: break",
  "            buf += ch",
  '            if b"\\n" in buf: break',
  '        tag = buf.decode("ascii", "ignore").strip().upper()',
  '        if tag == "OK": return "ok"',
  '        if tag == "FAIL": return "failed"',
  '        if tag == "UNAVAIL": return "unavailable"',
  '        if tag == "PENDING": return "pending"',
  '        return "pending" if not tag else "unavailable"',
  "    except OSError:",
  '        return "pending"',
  "    finally:",
  "        try: os.close(st_r)",
  "        except OSError: pass",
  "def run_gui_opener(cmd, deadline, max_wait_ms, verify_ctx=None):",
  "    rem_s = deadline - time.monotonic()",
  "    if rem_s <= 0:",
  '        return "expired"',
  "    spawn_cmd = cmd",
  "    pass_fds = ()",
  "    if verify_ctx is not None:",
  '        py_rp = resolve_safe_abs_exe(os.environ.get("FP_PY_BIN", "") or sys.executable)',
  "        if not py_rp:",
  '            return "failed"',
  '        cfg_b64 = base64.b64encode(json.dumps(verify_ctx).encode("utf-8")).decode("ascii")',
  '        spawn_cmd = [py_rp, "-I", "-c", FALLBACK_PREEXEC_HELPER, cfg_b64] + list(cmd)',
  '        pass_fds = tuple(sorted({verify_ctx["tfd"], verify_ctx["pfd"]}))',
  "    try:",
  '        pr = subprocess.Popen(spawn_cmd, cwd="/", env=safe_gui_env(), start_new_session=True, pass_fds=pass_fds, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)',
  "    except OSError:",
  '        return "failed"',
  "    end_t = min(deadline, time.monotonic() + (max_wait_ms / 1000.0))",
  "    rc = None",
  "    while time.monotonic() < end_t:",
  "        rc = pr.poll()",
  "        if rc is not None: break",
  "        sleep_s = min(0.025, max(0.0, end_t - time.monotonic()))",
  "        if sleep_s > 0: time.sleep(sleep_s)",
  "    if rc is None:",
  "        rc = pr.poll()",
  "    if rc == 77:",
  '        return "changed"',
  "    if rc is not None:",
  '        return "ok" if rc == 0 else "failed"',
  '    return "pending"',
  "def open_with_gio_or_xdg(target_path, deadline, post_verify=None, verify_ctx=None):",
  '    gio_bin = find_abs_bin("gio")',
  '    xdg_bin = find_abs_bin("xdg-open")',
  "    if not gio_bin and not xdg_bin:",
  '        blk("NO_FILE_MANAGER")',
  "    if gio_bin:",
  '        g_res = run_gui_opener([gio_bin, "open", target_path], deadline, 2000, verify_ctx)',
  '        if g_res == "changed":',
  '            blk("TARGET_CHANGED")',
  '        if g_res == "ok":',
  "            if post_verify: post_verify()",
  '            print("===FP_LAUNCH_OK===")',
  "            return",
  '        if g_res == "pending":',
  '            print("===FP_LAUNCH_PENDING===")',
  "            return",
  '        if g_res == "expired":',
  '            blk("FILE_MANAGER_FAIL")',
  "    if xdg_bin:",
  "        x_res = run_gui_opener([xdg_bin, target_path], deadline, 2000, verify_ctx)",
  '        if x_res == "changed":',
  '            blk("TARGET_CHANGED")',
  '        if x_res == "ok":',
  "            if post_verify: post_verify()",
  '            print("===FP_LAUNCH_OK===")',
  "            return",
  '        if x_res == "pending":',
  '            print("===FP_LAUNCH_PENDING===")',
  "            return",
  '    blk("FILE_MANAGER_FAIL")',
  "def read_mountinfo_entries():",
  "    try:",
  '        with open("/proc/self/mountinfo", "r", encoding="utf-8") as mi:',
  "            lines = mi.read().splitlines()",
  "    except OSError:",
  '        blk("MOUNT_SCAN_FAIL")',
  "    out = []",
  "    for ln in lines:",
  '        toks = ln.split(" ")',
  '        if "-" not in toks: continue',
  '        si = toks.index("-")',
  "        if si < 6 or si + 2 >= len(toks): continue",
  "        out.append((toks[0], unesc(toks[4]), unesc(toks[si + 1]), unesc(toks[si + 2])))",
  "    return out",
  "def verify_live_pathname(path, exp_st, exp_mnt_id, need_dir, entries=None):",
  '    parts = [s for s in path.split("/") if s]',
  "    try:",
  '        dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NONBLOCK)',
  "    except OSError:",
  '        blk("TARGET_CHANGED")',
  "    try:",
  "        for i, seg in enumerate(parts):",
  "            last = i == len(parts) - 1",
  '            if last and hasattr(os, "O_PATH"):',
  "                fl = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC | (os.O_DIRECTORY if need_dir else 0)",
  "            else:",
  "                fl = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | (os.O_DIRECTORY if (not last or need_dir) else 0)",
  "            try:",
  "                nfd = os.open(seg, fl, dir_fd=dfd)",
  "            except OSError:",
  '                blk("TARGET_CHANGED")',
  "            os.close(dfd)",
  "            dfd = nfd",
  '        if os.readlink(f"/proc/self/fd/{dfd}") != path: blk("TARGET_CHANGED")',
  "        fst = os.fstat(dfd)",
  "        if need_dir:",
  '            if not stat.S_ISDIR(fst.st_mode): blk("TARGET_CHANGED")',
  "        else:",
  '            if not stat.S_ISREG(fst.st_mode): blk("TARGET_CHANGED")',
  '        if fst.st_dev != exp_st.st_dev or fst.st_ino != exp_st.st_ino: blk("TARGET_CHANGED")',
  "        fmnt = read_mnt_id(dfd)",
  '        if not fmnt or fmnt != exp_mnt_id: blk("MOUNT_CHANGED")',
  "    finally:",
  "        if dfd >= 0:",
  "            try: os.close(dfd)",
  "            except OSError: pass",
  "    cur_entries = entries if entries is not None else read_mountinfo_entries()",
  "    covering = [x for x in cur_entries if in_root(x[1], path)]",
  '    if not covering: blk("MOUNT_CHANGED")',
  "    best_len = max(len(x[1]) for x in covering)",
  "    best = [x for x in covering if len(x[1]) == best_len]",
  '    if best[-1][0] != exp_mnt_id or (best[0][1] != "/" and len(best) != 1): blk("MOUNT_CHANGED")',
  "def verify_pin_dir(dir_path):",
  '    if (ep and not in_root(ep, dir_path)) or (em and not in_root(em, dir_path)): blk("DIR_MOUNT_ESCAPE")',
  "    dfd = open_nofollow(dir_path, True)",
  '    if dfd < 0: blk("DIR_INVALID")',
  "    try:",
  '        if os.readlink(f"/proc/self/fd/{dfd}") != dir_path: blk("DIR_INVALID")',
  "        dst = os.fstat(dfd)",
  '        if not stat.S_ISDIR(dst.st_mode) or dst.st_dev != st.st_dev or read_mnt_id(dfd) != fd_mnt_id: blk("MOUNT_CHANGED")',
  "    except Exception:",
  "        os.close(dfd)",
  "        raise",
  "    return dfd",
  "fd = open_nofollow(obj, want_dir)",
  'if fd < 0: blk("TARGET_CHANGED")',
  "try:",
  '    real_fd = os.readlink(f"/proc/self/fd/{fd}")',
  '    if real_fd != obj: blk("TARGET_CHANGED")',
  "    st = os.fstat(fd)",
  "    if want_dir:",
  '        if not stat.S_ISDIR(st.st_mode): blk("TARGET_SYMLINK_OR_TYPE")',
  "    else:",
  '        if not stat.S_ISREG(st.st_mode): blk("TARGET_SYMLINK_OR_TYPE")',
  '    if mdev and str(st.st_dev) != mdev: blk("MOUNT_DEV_MISMATCH")',
  "    fd_mnt_id = read_mnt_id(fd)",
  '    if not fd_mnt_id: blk("MOUNT_VERIFY_FAIL")',
  "    try:",
  '        with open("/proc/self/mountinfo", "r", encoding="utf-8") as mi:',
  "            mi_lines = mi.read().splitlines()",
  "    except OSError:",
  '        blk("MOUNT_SCAN_FAIL")',
  "    matched_entry = None",
  "    all_entries = []",
  "    for ln in mi_lines:",
  '        toks = ln.split(" ")',
  '        if "-" not in toks: continue',
  '        si = toks.index("-")',
  "        if si < 6 or si + 2 >= len(toks): continue",
  "        e = (toks[0], unesc(toks[4]), unesc(toks[si + 1]), unesc(toks[si + 2]))",
  "        all_entries.append(e)",
  "        if toks[0] == fd_mnt_id: matched_entry = e",
  '    if not matched_entry: blk("MOUNT_CHANGED")',
  "    eid, emp, efst, esrc = matched_entry",
  '    if minst and f"linux-mnt-{eid}" != minst: blk("MOUNT_INSTANCE_MISMATCH")',
  '    if km and emp != km: blk("MOUNT_CHANGED")',
  '    if mfs and efst.lower() != mfs.lower(): blk("MOUNT_FS_MISMATCH")',
  '    if msrc and esrc != msrc: blk("MOUNT_SOURCE_MISMATCH")',
  "    if km:",
  "        same_mp = [x for x in all_entries if x[1] == km]",
  '        if len(same_mp) != 1: blk("MOUNT_CHANGED")',
  "        for x in all_entries:",
  '            if x[0] != eid and in_root(x[1], obj) and len(x[1]) > len(km): blk("NESTED_MOUNT")',
  '    if (em and km and em != km) or efst.lower() == "fuse.gvfsd-fuse":',
  '        if efst.lower() != "fuse.gvfsd-fuse" or not em or not in_root(km, em) or not in_root(em, obj) or len(em) <= len(km):',
  '            blk("MOUNT_CHANGED")',
  "        em_fd = open_nofollow(em, True)",
  '        if em_fd < 0: blk("GVFS_SHARE_OFFLINE")',
  "        try:",
  '            if os.readlink(f"/proc/self/fd/{em_fd}") != em: blk("MOUNT_CHANGED")',
  "            em_st = os.fstat(em_fd)",
  '            if not stat.S_ISDIR(em_st.st_mode) or em_st.st_dev != st.st_dev or read_mnt_id(em_fd) != fd_mnt_id: blk("MOUNT_CHANGED")',
  "        finally:",
  "            os.close(em_fd)",
  "        verify_gvfs_live(em, gvfs_uri)",
  '    if act == "open-native-terminal":',
  '        py_rp = resolve_safe_abs_exe(os.environ.get("FP_PY_BIN", "") or sys.executable)',
  "        user_shell = resolve_user_shell()",
  '        if not py_rp or not user_shell: blk("NO_TERMINAL")',
  '        obj_b64 = base64.b64encode(obj.encode("utf-8")).decode("ascii")',
  '        sh_b64 = base64.b64encode(user_shell.encode("utf-8")).decode("ascii")',
  "        ack_hex = os.urandom(16).hex()",
  '        ack_addr = b"\\x00fp-" + ack_hex.encode("ascii")',
  "        child_code = (",
  '            "import base64,os,socket,sys\\n"',
  '            "d=os.open(\'.\',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)\\n"',
  '            "s=os.fstat(d);m=\'\'\\n"',
  '            "with open(f\'/proc/self/fdinfo/{d}\') as f:\\n"',
  '            " for l in f:\\n"',
  '            "  if l.startswith(\'mnt_id:\'): m=l.split(\':\',1)[1].strip(); break\\n"',
  '            "rp=os.readlink(f\'/proc/self/fd/{d}\');os.close(d)\\n"',
  '            f"ok=(s.st_dev=={st.st_dev} and s.st_ino=={st.st_ino} and m=={fd_mnt_id!r} and rp==base64.b64decode(\'{obj_b64}\').decode(\'utf-8\'))\\n"',
  '            "go=False\\n"',
  '            "c=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\\n"',
  '            "try:\\n"',
  '            " c.settimeout(3.0)\\n"',
  '            f" c.connect(b\'\\\\x00fp-{ack_hex}\')\\n"',
  '            " c.sendall(b\'OK\\\\n\' if ok else b\'BAD\\\\n\')\\n"',
  '            " if ok:\\n"',
  '            "  rep=b\'\'\\n"',
  '            "  while b\'\\\\n\' not in rep and len(rep)<16:\\n"',
  '            "   ch=c.recv(16)\\n"',
  '            "   if not ch: break\\n"',
  '            "   rep+=ch\\n"',
  '            "  go=(rep.strip()==b\'GO\')\\n"',
  '            "except OSError:\\n"',
  '            " go=False\\n"',
  '            "finally:\\n"',
  '            " c.close()\\n"',
  '            "if not ok or not go: sys.exit(77)\\n"',
  '            f"sh=base64.b64decode(\'{sh_b64}\').decode(\'utf-8\');os.execv(sh,[sh])\\n"',
  "        )",
  '        term_cmd = resolve_linux_terminal(term, obj, [py_rp, "-I", "-c", child_code])',
  '        if not term_cmd: blk("NO_TERMINAL")',
  "        def cancel_proc(proc):",
  "            try: os.killpg(proc.pid, signal.SIGTERM)",
  "            except OSError:",
  "                try: proc.terminate()",
  "                except OSError: pass",
  "        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)",
  "        conn = None",
  "        try:",
  "            sock.bind(ack_addr)",
  "            sock.listen(1)",
  "            sock.settimeout(0.05)",
  "            os.fchdir(fd)",
  '            if os.getcwd() != obj: blk("CWD_CHANGED")',
  "            try:",
  "                pr = subprocess.Popen(term_cmd, env=safe_gui_env(), start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)",
  "            except OSError:",
  '                blk("SPAWN_FAIL")',
  "            deadline = time.monotonic() + 2.5",
  "            while time.monotonic() < deadline:",
  "                try:",
  "                    conn, _ = sock.accept()",
  "                    break",
  "                except socket.timeout:",
  "                    pass",
  "                rc_wait = pr.poll()",
  "                if rc_wait is not None and rc_wait != 0:",
  "                    try:",
  "                        sock.setblocking(False)",
  "                        conn, _ = sock.accept()",
  "                    except OSError:",
  "                        pass",
  "                    break",
  "            ack_msg = None",
  "            if conn is not None:",
  "                rem = deadline - time.monotonic()",
  "                if rem > 0:",
  "                    conn.settimeout(rem)",
  '                    buf = b""',
  "                    try:",
  '                        while b"\\n" not in buf and len(buf) < 16:',
  "                            ch = conn.recv(16)",
  "                            if not ch: break",
  "                            buf += ch",
  "                        if buf: ack_msg = buf.strip()",
  "                    except OSError:",
  "                        pass",
  '            if conn is not None and ack_msg == b"OK" and time.monotonic() < deadline:',
  "                rc = pr.poll()",
  "                if rc is not None and rc != 0:",
  '                    try: conn.sendall(b"NO\\n")',
  "                    except OSError: pass",
  "                    cancel_proc(pr)",
  '                    blk("SPAWN_FAIL")',
  "                try:",
  '                    conn.sendall(b"GO\\n")',
  "                except OSError:",
  "                    cancel_proc(pr)",
  '                    blk("HANDOFF_UNCONFIRMED")',
  "                try: conn.close()",
  "                except OSError: pass",
  "                conn = None",
  "                time.sleep(0.05)",
  "                rc = pr.poll()",
  '                if rc is not None and rc != 0: blk("SPAWN_FAIL")',
  '                print("===FP_LAUNCH_OK===")',
  '            elif ack_msg == b"BAD":',
  "                if conn is not None:",
  '                    try: conn.sendall(b"NO\\n")',
  "                    except OSError: pass",
  "                cancel_proc(pr)",
  '                blk("CWD_CHANGED")',
  "            else:",
  "                if conn is not None:",
  "                    try: conn.close()",
  "                    except OSError: pass",
  "                    conn = None",
  "                try: sock.close()",
  "                except OSError: pass",
  "                rc_end = pr.poll()",
  "                if rc_end is not None and rc_end != 0:",
  '                    blk("SPAWN_FAIL")',
  "                cancel_proc(pr)",
  '                blk("HANDOFF_UNCONFIRMED")',
  "        finally:",
  "            if conn is not None:",
  "                try: conn.close()",
  "                except OSError: pass",
  "            try: sock.close()",
  "            except OSError: pass",
  '    elif act == "reveal":',
  "        gui_deadline = time.monotonic() + 5.0",
  "        parent_obj = os.path.dirname(obj)",
  "        parent_in_scope = parent_obj != obj and (not ep or in_root(ep, parent_obj)) and (not em or in_root(em, parent_obj))",
  '        if not parent_in_scope and not want_dir: blk("DIR_MOUNT_ESCAPE")',
  "        reveal_self_dir = want_dir and not parent_in_scope",
  "        open_dir = obj if want_dir else parent_obj",
  "        pin_fd = fd if want_dir else verify_pin_dir(open_dir)",
  "        pin_st = st if want_dir else os.fstat(pin_fd)",
  "        def verify_reveal_live(shared_entries=None):",
  "            ents = shared_entries if shared_entries is not None else read_mountinfo_entries()",
  "            verify_live_pathname(obj, st, fd_mnt_id, want_dir, ents)",
  "            if open_dir != obj: verify_live_pathname(open_dir, pin_st, fd_mnt_id, True, ents)",
  '        rev_ctx = {"tfd": fd, "tp": obj, "td": st.st_dev, "ti": st.st_ino, "wd": want_dir, "pfd": pin_fd, "pp": open_dir, "pd": pin_st.st_dev, "pi": pin_st.st_ino, "m": fd_mnt_id, "fc": False}',
  '        rev_dir_ctx = {"tfd": fd, "tp": obj, "td": st.st_dev, "ti": st.st_ino, "wd": want_dir, "pfd": pin_fd, "pp": open_dir, "pd": pin_st.st_dev, "pi": pin_st.st_ino, "m": fd_mnt_id, "fc": True}',
  "        try:",
  "            verify_reveal_live(all_entries)",
  "            portal_res = try_portal_open_fd(fd, not reveal_self_dir, gui_deadline)",
  '            if portal_res == "ok":',
  "                verify_reveal_live()",
  '                print("===FP_LAUNCH_OK===")',
  '            elif portal_res == "pending":',
  '                print("===FP_LAUNCH_PENDING===")',
  '            elif portal_res == "failed":',
  '                blk("FILE_MANAGER_FAIL")',
  "            else:",
  '                gdbus_bin = find_abs_bin("gdbus")',
  "                revealed = False",
  "                if gdbus_bin:",
  '                    file_uri = "file://" + urllib.parse.quote(obj, safe="/")',
  '                    fm_method = "org.freedesktop.FileManager1.ShowFolders" if reveal_self_dir else "org.freedesktop.FileManager1.ShowItems"',
  '                    g_res = run_gui_opener([gdbus_bin, "call", "--session", "--dest", "org.freedesktop.FileManager1", "--object-path", "/org/freedesktop/FileManager1", "--method", fm_method, json.dumps([file_uri]), ""], gui_deadline, 2000, rev_ctx)',
  '                    if g_res == "changed":',
  '                        blk("TARGET_CHANGED")',
  '                    elif g_res == "ok":',
  "                        verify_reveal_live()",
  '                        print("===FP_LAUNCH_OK===")',
  "                        revealed = True",
  '                    elif g_res == "pending":',
  '                        print("===FP_LAUNCH_PENDING===")',
  "                        revealed = True",
  '                    elif g_res == "expired":',
  '                        blk("FILE_MANAGER_FAIL")',
  "                if not revealed:",
  "                    open_with_gio_or_xdg(open_dir, gui_deadline, verify_reveal_live, rev_dir_ctx)",
  "        finally:",
  "            if pin_fd != fd: os.close(pin_fd)",
  '    elif act == "open-containing-folder":',
  "        gui_deadline = time.monotonic() + 5.0",
  '        open_dir = obj if want_dir else os.path.dirname(obj)',
  "        pin_fd = fd if want_dir else verify_pin_dir(open_dir)",
  "        pin_st = st if want_dir else os.fstat(pin_fd)",
  "        def verify_dir_live(shared_entries=None):",
  "            verify_live_pathname(open_dir, pin_st, fd_mnt_id, True, shared_entries)",
  '        dir_ctx = {"tfd": pin_fd, "tp": open_dir, "td": pin_st.st_dev, "ti": pin_st.st_ino, "wd": True, "pfd": pin_fd, "pp": open_dir, "pd": pin_st.st_dev, "pi": pin_st.st_ino, "m": fd_mnt_id, "fc": True}',
  "        try:",
  "            verify_dir_live(all_entries)",
  "            portal_res = try_portal_open_fd(pin_fd, False, gui_deadline)",
  '            if portal_res == "ok":',
  "                verify_dir_live()",
  '                print("===FP_LAUNCH_OK===")',
  '            elif portal_res == "pending":',
  '                print("===FP_LAUNCH_PENDING===")',
  '            elif portal_res == "failed":',
  '                blk("FILE_MANAGER_FAIL")',
  "            else:",
  "                open_with_gio_or_xdg(open_dir, gui_deadline, verify_dir_live, dir_ctx)",
  "        finally:",
  "            if pin_fd != fd: os.close(pin_fd)",
  '    elif act == "open-default":',
  "        gui_deadline = time.monotonic() + 5.0",
  "        def verify_obj_live(shared_entries=None):",
  "            verify_live_pathname(obj, st, fd_mnt_id, want_dir, shared_entries)",
  "        verify_obj_live(all_entries)",
  "        portal_res = try_portal_open_fd(fd, False, gui_deadline)",
  '        if portal_res == "ok":',
  "            verify_obj_live()",
  '            print("===FP_LAUNCH_OK===")',
  '        elif portal_res == "pending":',
  '            print("===FP_LAUNCH_PENDING===")',
  '        elif portal_res == "failed":',
  '            blk("LAUNCH_FAIL")',
  "        else:",
  '            open_dir = obj if want_dir else os.path.dirname(obj)',
  "            pin_fd = fd if want_dir else verify_pin_dir(open_dir)",
  "            pin_st = st if want_dir else os.fstat(pin_fd)",
  "            def verify_def_live(shared_entries=None):",
  "                ents = shared_entries if shared_entries is not None else read_mountinfo_entries()",
  "                verify_live_pathname(obj, st, fd_mnt_id, want_dir, ents)",
  "                if open_dir != obj: verify_live_pathname(open_dir, pin_st, fd_mnt_id, True, ents)",
  '            def_ctx = {"tfd": fd, "tp": obj, "td": st.st_dev, "ti": st.st_ino, "wd": want_dir, "pfd": pin_fd, "pp": open_dir, "pd": pin_st.st_dev, "pi": pin_st.st_ino, "m": fd_mnt_id, "fc": want_dir}',
  "            try:",
  "                open_with_gio_or_xdg(obj, gui_deadline, verify_def_live, def_ctx)",
  "            finally:",
  "                if pin_fd != fd: os.close(pin_fd)",
  "    else:",
  '        blk("UNSUPPORTED_ACTION")',
  "finally:",
  "    os.close(fd)",
  "__FP_PY__",
  "_sleep1",
].join("\n");

/**
 * C# 5 Win32 path & handle verifier compiled inside PowerShell on Windows hosts.
 * - Abstracts Win32 P/Invoke via `IFpWinOps` so Win32 error paths can be exercised directly in tests.
 * - Requires positive handle-info verification AND positive non-reparse verification on target and
 *   every relevant ancestor before accepting SMB `FILE_NAME_OPENED` (`0x8`) fallback!
 * - Exposes `OpenVerified` to hold an open non-reparse handle (blocking delete/rename) across launch!
 */
const WIN_FP_CSHARP_CORE_BODY = [
  "using System;using System.Runtime.InteropServices;using S=System.String;using P=System.IntPtr;using SB=System.Text.StringBuilder;using U=System.UInt32;using B=System.Boolean;",
  "public interface IFpWinOps{P Open(S p,U a,U s,U f,out int e);S Final(P h,U f,out int e);U Attr(S p,out int e);B Info(P h,out U a,out U v,out int e);void Close(P h);}",
  "public static class FpWinPath{",
  "const StringComparison O=(StringComparison)4,I=(StringComparison)5;const CharSet C=CharSet.Unicode;static readonly P Z=P.Zero;",
  "[StructLayout(LayoutKind.Sequential)]struct BHI{public U a,b,c,d,e,f,g,v,h,i,j,k,l;}",
  '[DllImport("kernel32",SetLastError=true,CharSet=C)]static extern P CreateFileW(S p,U a,U s,P q,U d,U f,P t);',
  '[DllImport("kernel32",SetLastError=true,CharSet=C)]static extern U GetFinalPathNameByHandleW(P h,SB b,U c,U f);',
  '[DllImport("kernel32",SetLastError=true,CharSet=C)]static extern U GetFileAttributesW(S p);',
  '[DllImport("kernel32",SetLastError=true)]static extern B GetFileInformationByHandle(P h,out BHI b);',
  '[DllImport("kernel32")]static extern B CloseHandle(P h);',
  "static int LE(){return Marshal.GetLastWin32Error();}",
  "static B Ok(P h){return h!=Z&&h!=new P(-1);}",
  "static B N(S s){return S.IsNullOrEmpty(s);}",
  "static B E(S a,S b){return S.Equals(a,b,I);}",
  "static B SW(S a,S b){return a.StartsWith(b,I);}",
  "static B SO(S a,S b){return a.StartsWith(b,O);}",
  "static S Fl(P h,S m){Ops.Close(h);return m;}",
  "sealed class NativeOps:IFpWinOps{",
  "public P Open(S p,U a,U s,U f,out int e){var h=CreateFileW(EX(p),a,s,Z,3,f,Z);e=Ok(h)?0:LE();return h;}",
  "public S Final(P h,U f,out int e){e=0;var b=new SB(1024);U n=GetFinalPathNameByHandleW(h,b,1024,f);if(n>=1024){b=new SB((int)n+2);n=GetFinalPathNameByHandleW(h,b,(U)b.Capacity,f);}if(n==0){e=LE();return null;}return b.ToString();}",
  "public U Attr(S p,out int e){U a=GetFileAttributesW(EX(p));e=a==~0u?LE():0;return a;}",
  "public B Info(P h,out U a,out U v,out int e){BHI b;if(!GetFileInformationByHandle(h,out b)){a=v=0;e=LE();return false;}a=b.a;v=b.v;e=0;return true;}",
  "public void Close(P h){CloseHandle(h);}",
  "}",
  "public static IFpWinOps Ops=new NativeOps();",
  'static S St(S s){return SW(s,@"\\\\?\\UNC\\")?@"\\\\"+s.Substring(8):SO(s,@"\\\\?\\")?s.Substring(4):s;}',
  'static B Dt(S p){p+=@"\\";return p.IndexOf(@"\\..\\",O)>=0||p.IndexOf(@"\\.\\",O)>=0;}',
  'public static S Clean(S x){if(N(x))return "";var p=x.Replace(\'/\',\'\\\\\').TrimEnd(\'\\\\\');if(p=="")return p;B u=SO(p,@"\\\\");var b=u?p.Substring(2):p;while(b.Contains(@"\\\\"))b=b.Replace(@"\\\\",@"\\");return u?@"\\\\"+b:b;}',
  'static S EX(S p){if(N(p)||SO(p,@"\\\\?\\"))return p;var c=Clean(p);if(c.Length==2&&c[1]==\':\')c+=@"\\";if(c.Length<248)return p;return SO(c,@"\\\\")?@"\\\\?\\UNC\\"+c.Substring(2):(c.Length>=2&&c[1]==\':\'?@"\\\\?\\"+c:p);}',
  'static S PD(S p){var c=Clean(p);if(N(c)||(c.Length==2&&c[1]==\':\'))return "";int m=SO(c,@"\\\\")?c.IndexOf(\'\\\\\',2):(c.Length>2&&c[1]==\':\'&&c[2]==\'\\\\\'?2:-1);if(m>2)m=c.IndexOf(\'\\\\\',m+1);if(m<0)return "";int sl=c.LastIndexOf(\'\\\\\');return sl<m?"":(sl==2&&c[1]==\':\'?c.Substring(0,3):(sl==m?c.Substring(0,m):c.Substring(0,sl)));}',
  'public static S Parent(S p){return PD(p);}',
  'public static B In(S r,S c){r=Clean(r);c=Clean(c);return !N(r)&&!N(c)&&(E(c,r)||SW(c,r+@"\\"));}',
  "static int QR(S p,out int e){U a=Ops.Attr(p,out e),ha,hv;if(a!=~0u)return(a&1024)!=0?1:0;int oe,ie;var h=Ops.Open(p,0,7,0x2200000,out oe);if(!Ok(h)){if(oe!=0)e=oe;return -1;}try{if(!Ops.Info(h,out ha,out hv,out ie)){if(ie!=0)e=ie;return -1;}return(ha&1024)!=0?1:0;}finally{Ops.Close(h);}}",
  'static S CR(S x){int e,s=VerifyNoReparse(x,out e);return s==0?null:s==1?"SYMLINK":"ERR:REPARSE_UNKNOWN:"+e;}',
  "public static B IsReparsePoint(S x){var p=Clean(x);int e;return p.Length>0&&!(p.Length==2&&p[1]==':')&&QR(p,out e)==1;}",
  'public static int VerifyNoReparse(S x,out int e){e=0;var p=Clean(x);if(N(p)||Dt(p)){e=N(x)?87:161;return -1;}if(p.Length==2&&p[1]==\':\')return QR(p+@"\\",out e);int m=SO(p,@"\\\\")?p.IndexOf(\'\\\\\',2):p.Length>2&&p[1]==\':\'&&p[2]==\'\\\\\'?2:-1;if(m<0||(m>2&&(m=p.IndexOf(\'\\\\\',m+1))<0)){if(SO(p,@"\\\\")&&p.IndexOf(\'\\\\\',2)>2)return QR(p,out e);e=161;return -1;}for(var c=p;c.Length>m;){int st=QR(c,out e);if(st!=0)return st;int sl=c.LastIndexOf(\'\\\\\');if(sl<=m)break;c=c.Substring(0,sl);}return QR(m==2?p.Substring(0,2)+@"\\":p.Substring(0,m),out e);}',
  'public static S ResolveHandle(P h,S p){int err,oe,ie;U ha,hv;var nm=Ops.Final(h,0,out err);if(nm!=null)return "OK:"+St(nm);if(err==5){var op=Ops.Final(h,8,out oe);if(op!=null&&SW(op,@"\\\\?\\UNC\\")){var cl=St(op);if(Dt(cl))return "ERR:TRAVERSAL";if(!Ops.Info(h,out ha,out hv,out ie))return "ERR:HANDLE_INFO:"+ie;if((ha&1024)!=0)return "SYMLINK";var r1=CR(p);if(r1!=null)return r1;if(!E(Clean(cl),Clean(p))){var r2=CR(cl);if(r2!=null)return r2;}return "SMB:"+cl;}return "ERR:"+(oe!=0?oe:err);}return "ERR:"+err;}',
  'public static S Resolve(S p){if(N(p))return "MISSING";int ce;var h=Ops.Open(p,0,7,0x2000000,out ce);if(!Ok(h))return(ce==2||ce==3||ce==15||ce==21||ce==53||ce==67)?"MISSING":"ERR:"+ce;try{return ResolveHandle(h,p);}finally{Ops.Close(h);}}',
];

const WIN_FP_CSHARP_VERIFY_SOURCE = [
  ...WIN_FP_CSHARP_CORE_BODY,
  'static S VG(S g){if(N(g)||!SW(g,@"\\\\?\\Volume{"))return "";int i=g.IndexOf("}\\\\",O);return i>0?g.Substring(0,i+2):"";}',
  'public static S Vol(S p){if(N(p))return "";int ce,ie,ge;U ha,hv;var h=Ops.Open(p,0,7,0x2000000,out ce);if(!Ok(h))return "";try{return(Ops.Info(h,out ha,out hv,out ie)?hv.ToString():"")+"|"+VG(Ops.Final(h,1,out ge));}finally{Ops.Close(h);}}',
  "}",
].join("");

export const WIN_FP_CHILD_VERIFY_CSHARP_SOURCE = [
  "using System;using System.Runtime.InteropServices;using S=System.String;using P=System.IntPtr;using SB=System.Text.StringBuilder;using U=System.UInt32;",
  "public static class FpC{",
  "[StructLayout(LayoutKind.Sequential)]struct B{public U a,b,c,d,e,f,g,v,h,i,j,k,l;}",
  '[DllImport("kernel32",SetLastError=true,CharSet=CharSet.Unicode)]static extern P CreateFileW(S p,U a,U s,P q,U d,U f,P t);',
  '[DllImport("kernel32",SetLastError=true)]static extern bool GetFileInformationByHandle(P h,out B b);',
  '[DllImport("kernel32",SetLastError=true,CharSet=CharSet.Unicode)]static extern U GetFinalPathNameByHandleW(P h,SB b,U c,U f);',
  '[DllImport("kernel32")]static extern bool CloseHandle(P h);',
  'static S St(S s){return s.StartsWith(@"\\\\?\\UNC\\",(StringComparison)5)?@"\\\\"+s.Substring(8):s.StartsWith(@"\\\\?\\",(StringComparison)4)?s.Substring(4):s;}',
  'static S Cl(S x){if(S.IsNullOrEmpty(x))return "";var p=x.Replace(\'/\',\'\\\\\').TrimEnd(\'\\\\\');if(p=="")return p;bool u=p.StartsWith(@"\\\\",(StringComparison)4);var b=u?p.Substring(2):p;while(b.Contains(@"\\\\"))b=b.Replace(@"\\\\",@"\\");return u?@"\\\\"+b:b;}',
  "static S Fn(P h,U f,out int e){e=0;var sb=new SB(1024);U n=GetFinalPathNameByHandleW(h,sb,1024,f);if(n>=1024){sb=new SB((int)n+2);n=GetFinalPathNameByHandleW(h,sb,(U)sb.Capacity,f);}if(n==0){e=Marshal.GetLastWin32Error();return null;}return sb.ToString();}",
  'public static bool V(U v,U k,U l,S ep,S en){return V2(v,k,l,ep,en,null);}',
  'public static bool V2(U v,U k,U l,S ep,S en,S eg){var h=CreateFileW(".",0x00100080u,7,P.Zero,3,0x2200000,P.Zero);if(h==P.Zero||h==new P(-1))return false;try{B b;if(!GetFileInformationByHandle(h,out b))return false;if((b.a&1024)!=0||(b.a&16)==0||b.v!=v||b.k!=k||b.l!=l)return false;int e,oe;var fn=Fn(h,0,out e);if(fn==null&&e==5){var op=Fn(h,8,out oe);if(op!=null&&op.StartsWith(@"\\\\?\\UNC\\",(StringComparison)5))fn=op;}if(fn==null||!S.Equals(Cl(St(fn)),Cl(ep),(StringComparison)5))return false;if(!S.IsNullOrEmpty(eg)){using(var gv=System.Threading.EventWaitHandle.OpenExisting(eg))using(var ev=System.Threading.EventWaitHandle.OpenExisting(en)){ev.Set();return gv.WaitOne(2500);}}using(var ev=System.Threading.EventWaitHandle.OpenExisting(en))ev.Set();return true;}finally{CloseHandle(h);}}',
  "}",
].join("");

const WIN_FP_CHILD_VERIFY_CSHARP_B64 = encodeUtf8Base64(WIN_FP_CHILD_VERIFY_CSHARP_SOURCE);

export const WIN_FP_CSHARP_SOURCE = [
  ...WIN_FP_CSHARP_CORE_BODY,
  `const S CC="${WIN_FP_CHILD_VERIFY_CSHARP_B64}";`,
  "[StructLayout(LayoutKind.Sequential,CharSet=C)]struct SI{public int cb;public S r,d,t;public int x,y,xs,ys,xc,yc,fa,fl;public short sw,r2;public P r3,i,o,e;}",
  "[StructLayout(LayoutKind.Sequential)]struct PI{public P hp,ht;public int pid,tid;}",
  '[DllImport("mpr",CharSet=C)]static extern U WNetGetConnectionW(S l,SB r,ref U n);',
  '[DllImport("kernel32",SetLastError=true,CharSet=C)]static extern U GetShortPathNameW(S l,SB s,U c);',
  '[DllImport("kernel32",SetLastError=true,CharSet=C)]static extern B GetVolumePathNameW(S p,SB v,U c);',
  '[DllImport("kernel32",SetLastError=true,CharSet=C)]static extern B CreateProcessW(S a,SB c,P pa,P ta,B inh,U fl,P env,S cd,ref SI si,out PI pi);',
  '[DllImport("kernel32",SetLastError=true)]static extern U WaitForSingleObject(P h,U ms);',
  '[DllImport("kernel32",SetLastError=true)]static extern B GetExitCodeProcess(P h,out U ec);',
  '[DllImport("kernel32",SetLastError=true)]static extern B TerminateProcess(P h,U ec);',
  '[DllImport("ole32")]static extern int CoInitializeEx(P r,U c);',
  '[DllImport("ole32")]static extern void CoUninitialize();',
  '[DllImport("shell32",CharSet=C)]static extern P ILCreateFromPathW(S p);',
  '[DllImport("shell32")]static extern int SHOpenFolderAndSelectItems(P f,U c,P a,U fl);',
  '[DllImport("shell32")]static extern void ILFree(P p);',
  'static S UW(S r){return SO(r,"OK:")?r.Substring(3):SO(r,"SMB:")?r.Substring(4):null;}',
  'static B MC(S a,S b){var r=UW(Resolve(a));return !N(r)&&!N(b)&&E(Clean(r),Clean(b));}',
  'static S Sh(S d){U n=1024,rc;var b=new SB(1024);var l=d.Substring(0,2);if((rc=WNetGetConnectionW(l,b,ref n))==234){b=new SB((int)n);rc=WNetGetConnectionW(l,b,ref n);}return rc==0?b.ToString():"";}',
  'static S SP(S p){var ep=EX(p);var sb=new SB(1024);U n=GetShortPathNameW(ep,sb,1024);if(n>=1024){sb=new SB((int)n+2);n=GetShortPathNameW(ep,sb,(U)sb.Capacity);}if(n==0)return null;var s=St(sb.ToString());return s.Length==2&&s[1]==\':\'?s+"\\\\":s;}',
  'public static B Rv(S p){return Rv(p,null,null,null);}',
  'public static B Rv(S p,S ex,S sr,S par){if(N(p))return false;var tp=p.Length>259?SP(p):p;if(N(tp)||tp.Length>259)return false;if(!tp.Contains(",")&&!N(ex)&&!N(sr))return Sp(ex,"/select,"+QWt(tp),false,sr);B sel=false;try{int co=CoInitializeEx(Z,2u);try{var id=ILCreateFromPathW(tp);if(id!=Z){try{sel=SHOpenFolderAndSelectItems(id,0,Z,0)>=0;}finally{ILFree(id);}}}finally{if(co>=0)CoUninitialize();}}catch{sel=false;}if(sel)return true;if(!N(par)&&!N(ex)&&!N(sr)){var hp=Clean(par);if(hp.Length==2&&hp[1]==\':\')hp+="\\\\";if(hp.Length>259){var spp=SP(hp);if(!N(spp))hp=spp;}if(!N(hp)&&hp.Length<=259&&CR(hp)==null)return Sp(ex,QE(hp),false,sr);}return false;}',
  'public static S QE(S r){var x=r.Length==2&&r[1]==\':\'?r+"\\\\":r;return x.Length==3&&x[1]==\':\'&&x[2]==\'\\\\\'?x:"\\""+x.TrimEnd(\'\\\\\')+"\\"";}',
  'public static B Sp(S f,S a,B u,S w){try{var p=new System.Diagnostics.ProcessStartInfo(f,a);p.UseShellExecute=u;p.WorkingDirectory=w;return System.Diagnostics.Process.Start(p)!=null||u;}catch{return false;}}',
  'static System.Threading.EventWaitHandle MkEv(S nm,out B cr){var sec=new System.Security.AccessControl.EventWaitHandleSecurity();sec.SetAccessRuleProtection(true,false);sec.AddAccessRule(new System.Security.AccessControl.EventWaitHandleAccessRule(System.Security.Principal.WindowsIdentity.GetCurrent().User,System.Security.AccessControl.EventWaitHandleRights.FullControl,System.Security.AccessControl.AccessControlType.Allow));return new System.Threading.EventWaitHandle(false,System.Threading.EventResetMode.ManualReset,nm,out cr,sec);}',
  'static B IsPwsh(S px){return !N(px)&&(px.EndsWith("pwsh.exe",I)||px.EndsWith("pwsh-preview.exe",I));}',
  'static S ChildPs(BHI b,S ep64,S cbz,S en,S eg,S cd64){var pre=N(cd64)?"":"$cd=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\'"+cd64+"\'));Set-Location -LiteralPath $cd -EA 1;[IO.Directory]::SetCurrentDirectory((Get-Location).ProviderPath);";return "$fpEap=$ErrorActionPreference;$ErrorActionPreference=\'Stop\';try{"+pre+"$ep=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\'"+ep64+"\'));$ms=[IO.MemoryStream]::new([Convert]::FromBase64String(\'"+cbz+"\'));$gs=[IO.Compression.GZipStream]::new($ms,[IO.Compression.CompressionMode]::Decompress);$os=[IO.MemoryStream]::new();$gs.CopyTo($os);$gs.Dispose();$ms.Dispose();$a=[Reflection.Assembly]::Load($os.ToArray());$os.Dispose();if(-not [bool]$a.GetType(\'FpC\').GetMethod(\'V2\').Invoke($null,[object[]]@([uint32]"+b.v+",[uint32]"+b.k+",[uint32]"+b.l+",$ep,\'"+en+"\',\'"+eg+"\'))){exit 77}}catch{for($e=$_.Exception;$e;$e=$e.InnerException){if($e -is [IO.PathTooLongException]){exit 76}};exit 78};$ErrorActionPreference=$fpEap";}',
  'static S ChildPsPwsh(BHI b,S ep64,S en,S eg,S cd64){var pre=N(cd64)?"":"$cd=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\'"+cd64+"\'));Set-Location -LiteralPath $cd -EA 1;[IO.Directory]::SetCurrentDirectory((Get-Location).ProviderPath);";return "$fpEap=$ErrorActionPreference;$ErrorActionPreference=\'Stop\';try{"+pre+"$ep=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\'"+ep64+"\'));$da=[Runtime.InteropServices.DllImportAttribute];$ca=$da.GetConstructor([type[]]@([string]));$fi=[Reflection.FieldInfo[]]@($da.GetField(\'CharSet\'),$da.GetField(\'SetLastError\'));$tb=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly([Reflection.AssemblyName]\'FpC7\',[Reflection.Emit.AssemblyBuilderAccess]::Run).DefineDynamicModule(\'M\').DefineType(\'FpN7\',0x100181);$sp=@(@(\'CreateFileW\',[IntPtr],@([string],[uint32],[uint32],[IntPtr],[uint32],[uint32],[IntPtr])),@(\'GetFileInformationByHandle\',[bool],@([IntPtr],[byte[]])),@(\'GetFinalPathNameByHandleW\',[uint32],@([IntPtr],[Text.StringBuilder],[uint32],[uint32])),@(\'CloseHandle\',[bool],@([IntPtr])));foreach($x in $sp){$m=$tb.DefineMethod($x[0],0x2016,$x[1],[type[]]$x[2]);$m.SetImplementationFlags(128);$m.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ca,[object[]]@(\'kernel32\'),$fi,[object[]]@([Runtime.InteropServices.CharSet]3,$true)))};$n=$tb.CreateType();$h=$n::CreateFileW(\'.\',0x00100080,7,[IntPtr]::Zero,3,0x02200000,[IntPtr]::Zero);if($h -eq [IntPtr]::Zero -or $h -eq [IntPtr](-1)){exit 77};$ok=$false;try{$q=[byte[]]::new(52);if(-not $n::GetFileInformationByHandle($h,$q)){exit 77};$a=[BitConverter]::ToUInt32($q,0);$v=[BitConverter]::ToUInt32($q,28);$hi=[BitConverter]::ToUInt32($q,44);$lo=[BitConverter]::ToUInt32($q,48);if(($a -band 1024) -ne 0 -or ($a -band 16) -eq 0 -or $v -ne [uint32]"+b.v+" -or $hi -ne [uint32]"+b.k+" -or $lo -ne [uint32]"+b.l+"){exit 77};$f=0;$sb=[Text.StringBuilder]::new(1024);$ln=$n::GetFinalPathNameByHandleW($h,$sb,1024,0);if($ln -eq 0){$f=8;$ln=$n::GetFinalPathNameByHandleW($h,$sb,1024,8)};if($ln -ge 1024){$sb=[Text.StringBuilder]::new([int]$ln+2);$ln=$n::GetFinalPathNameByHandleW($h,$sb,[uint32]$sb.Capacity,$f)};if($ln -eq 0){exit 77};$fn=$sb.ToString();if($f -eq 8 -and -not $fn.StartsWith(\'\\\\\\\\?\\\\UNC\\\\\',[StringComparison]5)){exit 77};$fn=if($fn.StartsWith(\'\\\\\\\\?\\\\UNC\\\\\',[StringComparison]5)){\'\\\\\\\\\'+$fn.Substring(8)}elseif($fn.StartsWith(\'\\\\\\\\?\\\\\')){$fn.Substring(4)}else{$fn};function FpCl7([string]$x){if(!$x){return \'\'};$p=$x.Replace(\'/\',\'\\\\\').TrimEnd(\'\\\\\');if(!$p){return \'\'};$u=$p.StartsWith(\'\\\\\\\\\');$bd=if($u){$p.Substring(2)}else{$p};$bd=$bd -replace \'\\\\\\\\+\',\'\\\\\';if($u){\'\\\\\\\\\'+$bd}else{$bd}};if(-not (FpCl7 $fn).Equals((FpCl7 $ep),[StringComparison]5)){exit 77};$gv=[Threading.EventWaitHandle]::OpenExisting(\'"+eg+"\');$ev=[Threading.EventWaitHandle]::OpenExisting(\'"+en+"\');try{$ev.Set();$ok=$gv.WaitOne(2500)}finally{$ev.Dispose();$gv.Dispose()}}finally{[void]$n::CloseHandle($h)};if(-not $ok){exit 77}}catch{for($e=$_.Exception;$e;$e=$e.InnerException){if($e -is [IO.PathTooLongException]){exit 76}};exit 78};$ErrorActionPreference=$fpEap";}',
  "static S CB;",
  'static S Bld(){if(CB!=null)return CB;var cs=System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(CC));var td=System.IO.Path.GetTempPath();var dll=System.IO.Path.Combine(td,"fp-"+Guid.NewGuid().ToString("N")+".dll");var cp=new System.CodeDom.Compiler.CompilerParameters();cp.GenerateInMemory=false;cp.OutputAssembly=dll;cp.TempFiles=new System.CodeDom.Compiler.TempFileCollection(td,false);cp.ReferencedAssemblies.Add("System.dll");using(var pr=new Microsoft.CSharp.CSharpCodeProvider()){try{var cr=pr.CompileAssemblyFromSource(cp,cs);if(cr.Errors.HasErrors||!System.IO.File.Exists(dll))return null;var raw=System.IO.File.ReadAllBytes(dll);using(var ms=new System.IO.MemoryStream()){using(var gz=new System.IO.Compression.GZipStream(ms,System.IO.Compression.CompressionMode.Compress,true))gz.Write(raw,0,raw.Length);CB=Convert.ToBase64String(ms.ToArray());return CB;}}finally{try{cp.TempFiles.Delete();}catch{}try{if(System.IO.File.Exists(dll))System.IO.File.Delete(dll);}catch{}}}}',
  'public static S OpenVerified(S exp,B rd,U ev,S eg,S es,out P vh){vh=Z;if(N(exp))return "ERR:EMPTY";int ce,ie,ge;U ha,hv;var h=Ops.Open(exp,0x00100080u,7,0x2200000,out ce);if(!Ok(h))return "ERR:OPEN:"+ce;if(!Ops.Info(h,out ha,out hv,out ie))return Fl(h,"ERR:INFO:"+ie);if((ha&1024)!=0)return Fl(h,"SYMLINK");if(rd&&(ha&16)==0)return Fl(h,"ERR:NOT_DIR");if(ev!=0&&hv!=ev)return Fl(h,"ERR:MOUNT_SERIAL");if(!N(eg)){var gp=Ops.Final(h,1,out ge);if(N(gp)||!SW(gp,eg))return Fl(h,"ERR:MOUNT_GUID");}var cr=CR(exp);if(cr!=null)return Fl(h,cr);var r=ResolveHandle(h,exp);var u=UW(r);if(u==null)return Fl(h,r);var cg=Clean(u);if(!E(cg,Clean(exp)))return Fl(h,"ERR:MISMATCH");if(!N(es)&&SO(cg,@"\\\\")&&!In(es,cg))return Fl(h,"ERR:MOUNT_SHARE");vh=h;return "OK";}',
  'public static S G(S lt,S et,S lp,S ep,S lm,S em,B nt,B d,U ev,S eg,S es,out S ld,out P vh){vh=Z;ld="";if(!N(lm)&&IsReparsePoint(lm))return "MOUNT_SYMLINK";var clt=CR(lt);if(clt!=null)return clt;if(N(et)){var rlt=UW(Resolve(lt));if(N(rlt))return "TARGET_CHANGED";et=rlt;}else if(!MC(lt,et))return "TARGET_CHANGED";if(N(ep)){var rlp=UW(Resolve(lp));if(N(rlp))return "TARGET_CHANGED";ep=rlp;}else if(!MC(lp,ep))return "TARGET_CHANGED";if(!N(lm)){if(N(em)){var rlm=UW(Resolve(lm));if(N(rlm))return "MOUNT_CHANGED";em=rlm;}else if(!MC(lm,em))return "MOUNT_CHANGED";}ld=d?et:PD(et);var hp=nt?ld:et;if(!In(ep,et)||(!N(em)&&!In(em,et)))return "ESCAPE";if(!In(ep,hp)||(!N(em)&&!In(em,hp)))return "DIR_ESCAPE";var st=OpenVerified(hp,nt||d,ev,eg,es,out vh);if(st!="OK")return st;if(!MC(lt,et))return Fl(vh,"TARGET_CHANGED");if(!N(es)&&!N(lm)&&lm.Length>1&&lm[1]==\':\'&&!E(Clean(Sh(lm)),Clean(es)))return Fl(vh,"MOUNT_CHANGED");return "OK";}',
  'public static S LT(P vh,S ld,S px){return LT(vh,ld,px,null);}',
  'public static S LT(P vh,S ld,S px,S al){return LT(vh,ld,px,al,null);}',
  'public static S LT(P vh,S ld,S px,S al,S fb){var r=LT1(vh,ld,px,al);if(r=="SPAWN_FAIL"&&!N(fb)&&!E(px,fb))return LT1(vh,ld,fb,al);return r;}',
  'static S LT1(P vh,S ld,S px,S al){if(!Ok(vh)||N(ld)||N(px))return "SPAWN_FAIL";BHI b;if(!GetFileInformationByHandle(vh,out b))return "ERR:INFO:"+LE();if((b.a&1024)!=0)return "SYMLINK";if((b.a&16)==0)return "ERR:NOT_DIR";if((b.k|b.l)==0)return "NO_OBJECT_HANDOFF";var wd=ld.Length==2&&ld[1]==\':\'?ld+"\\\\":ld;B shd=false;if(wd.Length>258){S cand=null;if(!N(al)){var ra=Clean(al);if(ra.Length==2&&ra[1]==\':\')ra+="\\\\";if(ra.Length>0&&ra.Length<=258)cand=ra;}if(N(cand)){var sp=SP(wd);if(!N(sp)&&sp.Length<=258)cand=sp;}if(N(cand))return "PATH_TOO_LONG";int sce;var sh=Ops.Open(cand,0x00100080u,7,0x2200000,out sce);if(!Ok(sh))return "PATH_TOO_LONG";try{BHI sb2;if(!GetFileInformationByHandle(sh,out sb2))return "PATH_TOO_LONG";if((sb2.a&1024)!=0)return "SYMLINK";if((sb2.a&16)==0||sb2.v!=b.v||sb2.k!=b.k||sb2.l!=b.l)return "TARGET_CHANGED";var scr=CR(cand);if(scr!=null)return scr;var su=UW(ResolveHandle(sh,cand));if(su==null||!E(Clean(su),Clean(ld)))return "TARGET_CHANGED";}finally{Ops.Close(sh);}wd=cand;shd=true;}B pw=IsPwsh(px);S cbz=pw?null:Bld();if(!pw&&N(cbz))return "SPAWN_FAIL";var en="Local\\\\FP_"+Guid.NewGuid().ToString("N");var eg="Local\\\\FPG_"+Guid.NewGuid().ToString("N");B cr,cg;using(var ev=MkEv(en,out cr))using(var gv=MkEv(eg,out cg)){if(!cr||!cg)return "SPAWN_FAIL";var ep64=Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(Clean(ld)));var ps=pw?ChildPsPwsh(b,ep64,en,eg,null):ChildPs(b,ep64,cbz,en,eg,null);var cb=Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(ps));var cl=new SB("\\""+px+"\\" -NoProfile -NoExit -EncodedCommand "+cb);if(cl.Length>=32700)return "SPAWN_FAIL";var si=new SI();si.cb=Marshal.SizeOf(typeof(SI));PI pi;if(!CreateProcessW(px,cl,Z,Z,false,0x10u,Z,wd,ref si,out pi)){int pe=LE();return(wd.Length>=248&&(pe==206||pe==267))?"PATH_TOO_LONG":"SPAWN_FAIL";}try{for(int i=0;i<80;i++){if(ev.WaitOne(50)){if(WaitForSingleObject(pi.hp,0)==258u){gv.Set();return "OK";}U ec;return GetExitCodeProcess(pi.hp,out ec)?(ec==0?"OK":(ec==76&&shd?"PATH_TOO_LONG":"SPAWN_EXIT:"+ec)):"SPAWN_FAIL";}if(WaitForSingleObject(pi.hp,0)!=258u){U ec;if(GetExitCodeProcess(pi.hp,out ec))return(ec==76&&shd)?"PATH_TOO_LONG":"SPAWN_EXIT:"+ec;return "SPAWN_FAIL";}}TerminateProcess(pi.hp,1);return "HANDOFF_UNCONFIRMED";}finally{CloseHandle(pi.ht);CloseHandle(pi.hp);}}}',
  'public static S LiveShare(S d){return N(d)||d.Length<2||d[1]!=\':\'?"":Clean(Sh(d));}',
  'public static S CanonHandle(P vh,S fallback){var r=UW(ResolveHandle(vh,fallback));return N(r)?"":Clean(r);}',
  'static B SameH(S cand,BHI b,B wd){int ce;var ch=Ops.Open(cand,0x00100080u,7,0x2200000,out ce);if(!Ok(ch))return false;try{BHI cb;if(!GetFileInformationByHandle(ch,out cb))return false;if((cb.a&1024)!=0||(((cb.a&16)!=0)!=wd))return false;return cb.v==b.v&&cb.k==b.k&&cb.l==b.l&&CR(cand)==null;}finally{Ops.Close(ch);}}',
  'public static S Alias(P vh,S canon,S orig,S drv,S es,int maxLen,B wd){BHI b;if(!Ok(vh)||!GetFileInformationByHandle(vh,out b))return "";var rc=Clean(canon);if(rc.Length==2&&rc[1]==\':\')rc+="\\\\";if(rc.Length>0&&rc.Length<=maxLen)return rc;var sp=SP(rc);if(!N(sp)&&sp.Length<=maxLen&&SameH(sp,b,wd))return sp;if(!N(orig)&&!N(drv)){var ro=Clean(orig);if(ro.Length==2&&ro[1]==\':\')ro+="\\\\";if(ro.Length>0&&ro.Length<=maxLen){if(!N(es)&&!E(LiveShare(drv),Clean(es)))return "";if(SameH(ro,b,wd))return ro;}}return "";}',
  'static S QWt(S a){var sb=new SB("\\"");int bs=0;foreach(var ch in a){if(ch==\'\\\\\'){bs++;}else if(ch==\'"\'){sb.Append(\'\\\\\',bs*2+1).Append(\'"\');bs=0;}else{if(bs>0){sb.Append(\'\\\\\',bs);bs=0;}sb.Append(ch);}}if(bs>0)sb.Append(\'\\\\\',bs*2);return sb.Append(\'"\').ToString();}',
  'public static S WT(P vh,S ld,S w,S wt,S px,S sr){return WT(vh,ld,w,wt,px,sr,null);}',
  'public static S WT(P vh,S ld,S w,S wt,S px,S sr,S fb){var r=WT1(vh,ld,w,wt,px,sr);if(r=="WT_FAIL"&&!N(fb)&&!E(px,fb))return WT1(vh,ld,w,wt,fb,sr);return r;}',
  'static S WT1(P vh,S ld,S w,S wt,S px,S sr){if(!Ok(vh)||N(ld)||N(w)||N(wt)||N(px)||w.Length>247)return "WT_FAIL";BHI b;if(!GetFileInformationByHandle(vh,out b))return "TARGET_CHANGED";if((b.a&1024)!=0||(b.a&16)==0)return "TARGET_CHANGED";B pw=IsPwsh(px);S cbz=pw?null:Bld();if(!pw&&N(cbz))return "WT_FAIL";var en="Local\\\\FP_"+Guid.NewGuid().ToString("N");var eg="Local\\\\FPG_"+Guid.NewGuid().ToString("N");B cr,cg;using(var ev=MkEv(en,out cr))using(var gv=MkEv(eg,out cg)){if(!cr||!cg)return "WT_FAIL";var ep64=Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(Clean(ld)));var cd64=Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(w));var cb=Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(pw?ChildPsPwsh(b,ep64,en,eg,cd64):ChildPs(b,ep64,cbz,en,eg,cd64)));var pwDir=SO(w,@"\\\\")?sr:w;System.Diagnostics.Process pr=null;try{var psi=new System.Diagnostics.ProcessStartInfo(wt,"new-tab -d "+QWt(pwDir.Replace(";","\\\\;"))+" -- "+QWt(px)+" -NoProfile -NoExit -EncodedCommand "+cb);psi.UseShellExecute=false;psi.WorkingDirectory=sr;pr=System.Diagnostics.Process.Start(psi);}catch{return "WT_FAIL";}if(pr==null)return "WT_FAIL";for(int i=0;i<64;i++){if(ev.WaitOne(50)){if(pr.HasExited&&pr.ExitCode!=0)return "WT_FAIL";gv.Set();return "OK";}if(pr.HasExited&&pr.ExitCode!=0)return "WT_FAIL";}return "HANDOFF_UNCONFIRMED";}}',
  'public static B RevParOk(S lt,S cf,S lp,S lm,S es){var cp=PD(cf);var lpp=PD(lt);return !N(cp)&&!N(lpp)&&In(lp,lpp)&&(N(lm)||In(lm,lpp))&&(N(es)||In(es,cp))&&CR(cp)==null;}',
  'public static B NM(S[] l,S et,S ep,S em){int b=Math.Max(Clean(ep).Length,Clean(em).Length);if(l!=null)foreach(var s in l){var t=(s??"").Trim();if(t.Length>2&&char.IsLetter(t[0])&&t[1]==\':\'&&t[2]==\'\\\\\'&&In(t,et)&&Clean(t).Length>b)return true;}return false;}',
  'public static B NMV(S et,S ep,S em){if(N(et))return false;var sb=new SB(1024);if(!GetVolumePathNameW(EX(et),sb,1024))return false;var vc=Clean(St(sb.ToString()));int b=Math.Max(Clean(ep).Length,Clean(em).Length);return !N(vc)&&In(vc,et)&&vc.Length>b;}',
  "public static void CloseVerified(P h){if(Ok(h))Ops.Close(h);}",
  "}",
].join("");

const WIN_FP_CSHARP_LINES = [
  "Add-Type -TypeDefinition @'",
  WIN_FP_CSHARP_VERIFY_SOURCE,
  "'@;",
  "function B64([string]$s){if(-not $s){return ''};[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s))}",
  "function UW([string]$r){if($r -and $r.StartsWith('OK:')){return $r.Substring(3)};if($r -and $r.StartsWith('SMB:')){return $r.Substring(4)};return $null}",
  "function RA([string]$p){$c=$p;for($i=0;$i -lt 32;$i++){$d=if($c){[FpWinPath]::Parent($c)}else{''};if(-not $d -or $d -eq $c){break};$r=UW([FpWinPath]::Resolve($d));if($r){return $r};$c=$d};return ''}",
  "function EndOut([string]$m){Write-Output $m;Start-Sleep -Milliseconds 400;exit 0}",
];

const WIN_SNAPSHOT_COLLECT_LINES = [
  "$mi=@();try{$mi+=@(Get-SmbMapping|Select LocalPath,RemotePath,Status)}catch{};",
  "try{$mi+=@(Get-PSDrive -PSProvider FileSystem|?{$_.DisplayRoot}|Select @{N='LocalPath';E={$_.Name+':'}},@{N='RemotePath';E={$_.DisplayRoot}},@{N='Status';E={'OK'}})}catch{};",
  "$msJson=if($mi.Count -gt 0){$mi|ConvertTo-Json -Compress}else{'[]'};",
  "$mnOut=try{(& \"$env:SystemRoot\\System32\\net.exe\" use 2>$null)-join\"`n\"}catch{''};",
  "$mvOk='0';$mvOut='';try{$global:LASTEXITCODE=0;$mvL=& \"$env:SystemRoot\\System32\\mountvol.exe\" 2>$null;if($? -and $LASTEXITCODE -eq 0){$mvOk='1';$mvOut=$mvL-join\"`n\"}}catch{$mvOk='0';$mvOut=''};",
];

function encodeStdinChunkLines(tag: string, value: string, chunkSize = 180): string[] {
  if (!value) return [];
  const b64 = encodeUtf8Base64(value);
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += chunkSize) {
    lines.push(`${tag}${b64.slice(i, i + chunkSize)}`);
  }
  return lines;
}

const WIN_VERIFY_PRIMARY_BODY_LINES = [
  "if($mP -and [FpWinPath]::IsReparsePoint($mP)){EndOut '===FP_MOUNT_SYMLINK==='}",
  "$rtRaw=[FpWinPath]::Resolve($tP);$rpRaw=[FpWinPath]::Resolve($pP);",
  "if($rtRaw -eq 'SYMLINK' -or $rpRaw -eq 'SYMLINK'){EndOut '===FP_MOUNT_SYMLINK==='}",
  "if($rtRaw -eq 'MISSING' -or $rpRaw -eq 'MISSING'){EndOut '===FP_PATH_MISSING==='}",
  "$rt=UW $rtRaw;$rp=UW $rpRaw;if(-not $rt -or -not $rp){EndOut('===FP_VERIFY_ERR='+$rtRaw+';'+$rpRaw+'===')}",
  "$vi=[FpWinPath]::Vol($tP);",
  "$rm='';if($mP){$rmRaw=[FpWinPath]::Resolve($mP);if($rmRaw -eq 'SYMLINK'){EndOut '===FP_MOUNT_SYMLINK==='};if($rmRaw -eq 'MISSING'){EndOut '===FP_PATH_MISSING==='};$rm=UW $rmRaw;if(-not $rm){EndOut('===FP_VERIFY_ERR='+$rmRaw+'===')}}",
  ...WIN_SNAPSHOT_COLLECT_LINES,
  '$parts=@("T=$(B64 $rt)","P=$(B64 $rp)","M=$(B64 $rm)","VI=$(B64 $vi)","MO=win32","MS=$(B64 $msJson)","MN=$(B64 $mnOut)","MVOK=$mvOk","MV=$(B64 $mvOut)");',
  "foreach($mp in $extras){if(-not $mp){continue};if([FpWinPath]::IsReparsePoint($mp)){$parts+=\"X=$(B64 $mp)\"}else{$rmp=UW([FpWinPath]::Resolve($mp));if($rmp){$parts+=\"E=$(B64 $mp):$(B64 $rmp)\"}else{$parts+=\"U=$(B64 $mp):$(B64(RA $mp))\"}}}",
  'EndOut("===FP_VERIFY_OK==="+($parts -join "|")+"===FP_VERIFY_END===")',
];

function buildWindowsVerifyPhase1Script(input: {
  targetPath: string;
  prefixPath: string;
  mountpointPath: string | null;
  extraMountpoints: readonly string[];
}): string {
  const reqJson = JSON.stringify({
    t: input.targetPath.replaceAll("/", "\\"),
    p: input.prefixPath.replaceAll("/", "\\"),
    m: input.mountpointPath ? input.mountpointPath.replaceAll("/", "\\") : "",
    e: input.extraMountpoints.map((m) => m.replaceAll("/", "\\")),
  });
  const reqB64 = encodeUtf8Base64(reqJson);
  return [
    "$ErrorActionPreference='SilentlyContinue';",
    `$req=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${reqB64}'))|ConvertFrom-Json;`,
    ...WIN_FP_CSHARP_LINES,
    "$tP=[string]$req.t;$pP=[string]$req.p;$mP=[string]$req.m;$extras=@($req.e);",
    ...WIN_VERIFY_PRIMARY_BODY_LINES,
  ].join("\n");
}

function buildWindowsVerifySnapshotScript(): string {
  return [
    "$ErrorActionPreference='SilentlyContinue';",
    "function B64([string]$s){if(-not $s){return ''};[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s))}",
    ...WIN_SNAPSHOT_COLLECT_LINES,
    '$parts=@("MO=win32","MS=$(B64 $msJson)","MN=$(B64 $mnOut)","MVOK=$mvOk","MV=$(B64 $mvOut)");',
    'Write-Output("===FP_VERIFY_SNAP_OK==="+($parts -join "|")+"===FP_VERIFY_SNAP_END===");Start-Sleep -Milliseconds 400',
  ].join("\n");
}

function buildWindowsVerifySinglePathScript(pathValue: string, checkMountSymlink: boolean, includeVol = false): string {
  const reqB64 = encodeUtf8Base64(JSON.stringify({ p: pathValue.replaceAll("/", "\\"), cm: checkMountSymlink, v: includeVol }));
  return [
    "$ErrorActionPreference='SilentlyContinue';",
    `$req=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${reqB64}'))|ConvertFrom-Json;`,
    ...WIN_FP_CSHARP_LINES,
    "if($req.cm -and [FpWinPath]::IsReparsePoint($req.p)){EndOut '===FP_MOUNT_SYMLINK==='}",
    "$raw=[FpWinPath]::Resolve($req.p);",
    "if($raw -eq 'SYMLINK'){EndOut '===FP_MOUNT_SYMLINK==='}",
    "if($raw -eq 'MISSING'){EndOut '===FP_PATH_MISSING==='}",
    "$res=UW $raw;if(-not $res){EndOut('===FP_VERIFY_ERR='+$raw+'===')}",
    "$vt=if($req.v){'|VI='+$(B64([FpWinPath]::Vol($req.p)))}else{''};",
    'EndOut("===FP_VERIFY_PATH_OK===R=$(B64 $res)$vt===FP_VERIFY_PATH_END===")',
  ].join("\n");
}

function buildWindowsVerifyBatchScript(extraMountpoints: readonly string[]): string {
  const reqB64 = encodeUtf8Base64(JSON.stringify({ e: extraMountpoints.map((m) => m.replaceAll("/", "\\")) }));
  return [
    "$ErrorActionPreference='SilentlyContinue';",
    `$req=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${reqB64}'))|ConvertFrom-Json;`,
    ...WIN_FP_CSHARP_LINES,
    "$parts=@();",
    "foreach($mp in @($req.e)){if(-not $mp){continue};if([FpWinPath]::IsReparsePoint($mp)){$parts+=\"X=$(B64 $mp)\"}else{$rmp=UW([FpWinPath]::Resolve($mp));if($rmp){$parts+=\"E=$(B64 $mp):$(B64 $rmp)\"}else{$parts+=\"U=$(B64 $mp):$(B64(RA $mp))\"}}}",
    'EndOut("===FP_VERIFY_BATCH_OK==="+($parts -join "|")+"===FP_VERIFY_BATCH_END===")',
  ].join("\n");
}

const WIN_VERIFY_STDIN_PRIMARY_SCRIPT = [
  "$ErrorActionPreference='SilentlyContinue';",
  ...WIN_FP_CSHARP_LINES,
  "function DB([string]$b){if(-not $b){return ''};[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b))}",
  "$tB='';$pB='';$mB='';$cE='';$go=$false;$extras=New-Object Collections.ArrayList;Write-Output '===FP_VERIFY_READY===';",
  "while($true){$ln=[Console]::In.ReadLine();if($null -eq $ln){break};$ln=$ln.Trim();if($ln -eq 'GO'){$go=$true;break}elseif($ln.StartsWith('T+')){$tB+=$ln.Substring(2)}elseif($ln.StartsWith('P+')){$pB+=$ln.Substring(2)}elseif($ln.StartsWith('M+')){$mB+=$ln.Substring(2)}elseif($ln.StartsWith('E+')){$cE+=$ln.Substring(2)}elseif($ln -eq 'E!'){if($cE){[void]$extras.Add((DB $cE));$cE=''}}}",
  "if(-not $go){EndOut '===FP_VERIFY_ERR=NO_GO==='}",
  "$tP=DB $tB;$pP=DB $pB;$mP=DB $mB;",
  ...WIN_VERIFY_PRIMARY_BODY_LINES,
].join("\n");

const WIN_VERIFY_STDIN_BATCH_SCRIPT = [
  "$ErrorActionPreference='SilentlyContinue';",
  ...WIN_FP_CSHARP_LINES,
  "function DB([string]$b){if(-not $b){return ''};[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b))}",
  "$cE='';$go=$false;$extras=New-Object Collections.ArrayList;Write-Output '===FP_VERIFY_READY===';",
  "while($true){$ln=[Console]::In.ReadLine();if($null -eq $ln){break};$ln=$ln.Trim();if($ln -eq 'GO'){$go=$true;break}elseif($ln.StartsWith('E+')){$cE+=$ln.Substring(2)}elseif($ln -eq 'E!'){if($cE){[void]$extras.Add((DB $cE));$cE=''}}}",
  "if(-not $go){EndOut '===FP_VERIFY_ERR=NO_GO==='}",
  "$parts=@();",
  "foreach($mp in $extras){if(-not $mp){continue};if([FpWinPath]::IsReparsePoint($mp)){$parts+=\"X=$(B64 $mp)\"}else{$rmp=UW([FpWinPath]::Resolve($mp));if($rmp){$parts+=\"E=$(B64 $mp):$(B64 $rmp)\"}else{$parts+=\"U=$(B64 $mp):$(B64(RA $mp))\"}}}",
  'EndOut("===FP_VERIFY_BATCH_OK==="+($parts -join "|")+"===FP_VERIFY_BATCH_END===")',
].join("\n");

export function buildWindowsFixedSizeStdinVerifyCommand(input: {
  targetPath: string;
  prefixPath: string;
  mountpointPath: string | null;
  extraMountpoints: readonly string[];
}): WindowsCanonicalVerifyCommand {
  const encoded = encodePowerShellEncodedCommand(WIN_VERIFY_STDIN_PRIMARY_SCRIPT);
  const lines: string[] = [
    ...encodeStdinChunkLines("T+", input.targetPath.replaceAll("/", "\\"), 90),
    ...encodeStdinChunkLines("P+", input.prefixPath.replaceAll("/", "\\"), 90),
    ...(input.mountpointPath ? encodeStdinChunkLines("M+", input.mountpointPath.replaceAll("/", "\\"), 90) : []),
  ];
  for (const mp of input.extraMountpoints) {
    if (!mp) continue;
    lines.push(...encodeStdinChunkLines("E+", mp.replaceAll("/", "\\"), 90), "E!");
  }
  lines.push("GO");
  return {
    phase: "stdin",
    command: WIN_PS_EXE,
    args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
    script: WIN_VERIFY_STDIN_PRIMARY_SCRIPT,
    cmdLength: WIN_PS_CMD_OVERHEAD + encoded.length,
    mountpoints: [...input.extraMountpoints],
    stdinInput: `${lines.join("\n")}\n`,
  };
}

function buildWindowsFixedSizeStdinBatchCommand(extraMountpoints: readonly string[]): WindowsCanonicalVerifyCommand {
  const encoded = encodePowerShellEncodedCommand(WIN_VERIFY_STDIN_BATCH_SCRIPT);
  const lines: string[] = [];
  for (const mp of extraMountpoints) {
    if (!mp) continue;
    lines.push(...encodeStdinChunkLines("E+", mp.replaceAll("/", "\\"), 90), "E!");
  }
  lines.push("GO");
  return {
    phase: "stdin_batch",
    command: WIN_PS_EXE,
    args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
    script: WIN_VERIFY_STDIN_BATCH_SCRIPT,
    cmdLength: WIN_PS_CMD_OVERHEAD + encoded.length,
    mountpoints: [...extraMountpoints],
    stdinInput: `${lines.join("\n")}\n`,
  };
}

/**
 * Fixed child-terminal identity-verification bootstrap executed inside Windows Terminal / PowerShell.
 * Receives `{d, v, h, l, p, t}` strictly as UTF-8 Base64 JSON (zero path interpolation — immune to
 * PowerShell 5.1 curly apostrophes, quotes, `$`, semicolons, and Unicode), calls `Set-Location -LiteralPath`
 * + `[IO.Directory]::SetCurrentDirectory`, verifies `.` matches the parent's pinned directory handle
 * `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` via compiler-free in-memory `Reflection.Emit`
 * (zero `Add-Type` / `csc.exe`), and sends `OK:<tok>` or `BAD:<tok>` back over the current-user-ACL'd named pipe.
 */
const WIN_FAST_CHILD_VERIFY_TEMPLATE = [
  "$fpEap=$ErrorActionPreference;$ErrorActionPreference='Stop';",
  "$c=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__CFG__'))|ConvertFrom-Json;",
  "$ok=$false;$go=$false;",
  "try{",
  "Set-Location -LiteralPath ([string]$c.d) -EA 1;",
  "$gp=(Get-Location).ProviderPath;",
  "[IO.Directory]::SetCurrentDirectory([string]$c.d);",
  "if($gp){",
  "$da=[Runtime.InteropServices.DllImportAttribute];",
  "$ca=$da.GetConstructor([type[]]@([string]));",
  "$fi=[Reflection.FieldInfo[]]@($da.GetField('CharSet'),$da.GetField('SetLastError'));",
  "$tb=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly([Reflection.AssemblyName]'FpCA',[Reflection.Emit.AssemblyBuilderAccess]::Run).DefineDynamicModule('M').DefineType('FpCN',0x100181);",
  "$sp=@(@('CreateFileW',[IntPtr],@([string],[uint32],[uint32],[IntPtr],[uint32],[uint32],[IntPtr])),@('GetFileInformationByHandle',[bool],@([IntPtr],[byte[]])),@('CloseHandle',[bool],@([IntPtr])));",
  "foreach($x in $sp){$m=$tb.DefineMethod($x[0],0x2016,$x[1],[type[]]$x[2]);$m.SetImplementationFlags(128);$m.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ca,[object[]]@('kernel32'),$fi,[object[]]@([Runtime.InteropServices.CharSet]3,$true)))};",
  "$cn=$tb.CreateType();",
  "function FpExtC([string]$x){$r=if($x.Length -eq 2 -and $x[1] -eq ':'){$x+'\\'}else{$x};if($r.StartsWith('\\\\?\\')){$r}elseif($r.StartsWith('\\\\')){'\\\\?\\UNC\\'+$r.Substring(2)}else{'\\\\?\\'+$r}};",
  "function FpChk([string]$p){$h=$cn::CreateFileW($p,0x00100080,7,[IntPtr]::Zero,3,0x02200000,[IntPtr]::Zero);if($h -eq [IntPtr]::Zero -or $h -eq [IntPtr](-1)){return $false};try{$q=[byte[]]::new(52);if(-not $cn::GetFileInformationByHandle($h,$q)){return $false};$a=[BitConverter]::ToUInt32($q,0);$v=[int64][BitConverter]::ToUInt32($q,28);$hi=[int64][BitConverter]::ToUInt32($q,44);$lo=[int64][BitConverter]::ToUInt32($q,48);return (($a -band 1024) -eq 0 -and ($a -band 16) -ne 0 -and $v -eq [int64]$c.v -and $hi -eq [int64]$c.h -and $lo -eq [int64]$c.l)}finally{[void]$cn::CloseHandle($h)}};",
  "if((FpChk '.') -and (FpChk (FpExtC $gp))){$ok=$true}",
  "}",
  "}catch{$ok=$false};",
  "try{",
  "$cl=New-Object IO.Pipes.NamedPipeClientStream('.',[string]$c.p,[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous);",
  "try{",
  "$cl.Connect(2500);",
  "$msg=if($ok){'OK:'+[string]$c.t}else{'BAD:'+[string]$c.t};",
  "$bt=[Text.Encoding]::UTF8.GetBytes($msg+\"`n\");",
  "$cl.Write($bt,0,$bt.Length);",
  "$cl.Flush();",
  "if($ok){$buf=[byte[]]::new(128);$got=New-Object Text.StringBuilder;$sw=[Diagnostics.Stopwatch]::StartNew();while($sw.ElapsedMilliseconds -lt 2500){$ar=$cl.BeginRead($buf,0,$buf.Length,$null,$null);$rem=[Math]::Max(1,2500-[int]$sw.ElapsedMilliseconds);if(-not $ar.AsyncWaitHandle.WaitOne($rem)){break};$nr=$cl.EndRead($ar);if($nr -le 0){break};[void]$got.Append([Text.Encoding]::UTF8.GetString($buf,0,$nr));if($got.ToString().IndexOf(\"`n\") -ge 0){break}};if($got.ToString().Trim() -eq ('GO:'+[string]$c.t)){$go=$true}}",
  "}finally{$cl.Dispose()}",
  "}catch{$go=$false};",
  "if(-not $ok -or -not $go){exit 77};$ErrorActionPreference=$fpEap",
].join("");

const WIN_FAST_CHILD_VERIFY_TEMPLATE_B64 = encodeUtf8Base64(WIN_FAST_CHILD_VERIFY_TEMPLATE);

/**
 * Tiny fixed-size `-EncodedCommand` bootstrap (~2.1K encoded chars, well under 24K) that streams
 * `WIN_FAST_VERIFY_LAUNCH_SCRIPT` (`FS+`) and launch parameters over stdin, fails closed on EOF
 * without `GO`, and dot-sources the compiler-free fast verifier in the SAME single PowerShell process.
 */
const WIN_FAST_BOOTSTRAP_SCRIPT = [
  "$ErrorActionPreference='Stop';",
  "try{[Console]::SetIn([IO.StreamReader]::new([Console]::OpenStandardInput(16384),[Console]::InputEncoding,$false,16384))}catch{};",
  "function FpO($s){Write-Output $s}",
  "function FpD($b){if($b){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b))}else{''}}",
  "function FpBlk($c){FpO('===FP_LAUNCH_BLOCKED='+$c+'===');[Threading.Thread]::Sleep(300);exit 0}",
  "$b=@{};$go=0;$act='';$wd0=0;$tm='';FpO '===FP_LAUNCH_READY===';",
  "while($null -ne ($ln=[Console]::In.ReadLine())){$ln=$ln.Trim();if($ln -eq 'GO'){$go=1;break}elseif($ln.Length -gt 3 -and $ln[2] -eq '+'){$b[$ln.Substring(0,2)]+=$ln.Substring(3)}elseif($ln.StartsWith('ACT=')){$act=$ln.Substring(4)}elseif($ln -eq 'DIR=1'){$wd0=1}elseif($ln.StartsWith('TERM=')){$tm=$ln.Substring(5)}elseif($ln -eq 'PS=1'){$tm='powershell'}}",
  "if(-not $go){FpBlk 'NO_GO'}",
  "$fs=FpD $b['FS'];if(-not $fs){FpBlk 'NO_FS'};. ([scriptblock]::Create($fs))",
].join("\n");

const WIN_FAST_CORE_HEAD_LINES = [
  "$ErrorActionPreference='Stop';$O=[StringComparison]5;$Z=[IntPtr]::Zero;$H1=[IntPtr](-1);$UM=[uint32]::MaxValue;$K=4096;$OK='===FP_LAUNCH_OK===';$TC='TARGET_CHANGED';$TE='TARGET_ESCAPE';$RP='REPARSE_POINT';$LF='LAUNCH_FAIL';$TMsg='TARGET_MISSING';$MO='MOUNT_OFFLINE';$MS='MOUNT_SHARE';",
  "function FpC($x){if([string]::IsNullOrWhiteSpace($x)){return ''};$p=$x.Replace('/','\\').TrimEnd('\\');if(!$p -or $p -match '^\\\\\\\\[.?]\\\\|^\\\\\\?\\?\\\\'){return ''};$u=FpU $p;$b=if($u){$p.Substring(2)}else{$p};$b=$b -replace '\\\\+','\\';$r=if($u){'\\\\'+$b}else{$b};if(($r+'\\') -match '\\\\\\.\\.?\\\\'){return ''};$r}",
  "function FpU($s){$s.StartsWith('\\\\')}",
  "function FpR($c){if($c.Length -eq 2 -and $c[1] -eq ':'){$c+'\\'}else{$c}}",
  "function FpE($c){$r=FpR $c;if(FpU $r){'\\\\?\\UNC\\'+$r.Substring(2)}else{'\\\\?\\'+$r}}",
  "function FpM($c){if(FpU $c){$i=$c.IndexOf('\\',2);if($i -lt 3){-1}else{$j=$c.IndexOf('\\',$i+1);if($j -lt 0){$c.Length}else{$j}}}elseif($c.Length -ge 3 -and [char]::IsLetter($c[0]) -and $c[1] -eq ':' -and $c[2] -eq '\\'){2}else{-1}}",
  "function FpP($c){$mi=FpM $c;if($mi -lt 0){return ''};$s=$c.LastIndexOf('\\');if($s -lt $mi){return ''};if($s -eq $mi){$c.Substring(0,$mi)}else{$c.Substring(0,$s)}}",
  "function FpI($r,$c){$r -and $c -and ($c.Equals($r,$O) -or $c.StartsWith($r+'\\',$O))}",
  "function FpQW($a){'\"'+(($a -replace '(\\\\*)\"','$1$1\\\"') -replace '(\\\\+)$','$1$1')+'\"'}",
  "function FpQE($r){if($r.Length -eq 3 -and $r[1] -eq ':' -and $r[2] -eq '\\'){$r}else{'\"'+$r.TrimEnd('\\')+'\"'}}",
  "function FpSB($cap){[Text.StringBuilder]::new($cap)}",
  "function FpS($f,$a,$u,$w){$p=[Diagnostics.ProcessStartInfo]::new($f,$a);$p.UseShellExecute=$u;$p.WorkingDirectory=$w;[Diagnostics.Process]::Start($p)}",
  "function FpX($f,$a,$u,$w){try{if(!(FpS $f $a $u $w)){FpBlk $LF}}catch{FpBlk $LF}}",
  "function FpNat{if('FpW' -as [type]){return [FpW]};$tMap=@{S=[string];U=[uint32];P=[IntPtr];B=[bool];I=[int];Q=[Text.StringBuilder];Y=[byte[]];R=[uint32].MakeByRefType();V=[void]};$lMap=@{K='kernel32';S='shell32';M='mpr';O='ole32'};$dAttr=[Runtime.InteropServices.DllImportAttribute];$tb=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly([Reflection.AssemblyName]'FpA',[Reflection.Emit.AssemblyBuilderAccess]::Run).DefineDynamicModule('FpM').DefineType('FpW',0x100181);$ca=$dAttr.GetConstructor([type[]]@([string]));$fi=[Reflection.FieldInfo[]]@($dAttr.GetField('CharSet'),$dAttr.GetField('SetLastError'));foreach($sp in 'K,CreateFileW,P,SUUPUUP,1;K,CloseHandle,B,P;K,GetFileAttributesW,U,S,1;K,GetFileInformationByHandle,B,PY,1;K,GetFinalPathNameByHandleW,U,PQUU,1;K,GetShortPathNameW,U,SQU,1;K,QueryDosDeviceW,U,SQU,1;K,GetVolumePathNameW,B,SQU,1;M,WNetGetConnectionW,U,SQR;O,CoInitializeEx,I,PU;O,CoUninitialize,V,;S,ILCreateFromPathW,P,S;S,ILFree,V,P;S,SHOpenFolderAndSelectItems,I,PUPU'.Split(';')){$kp=$sp.Split(',');$pt=[Collections.Generic.List[type]]::new();if($kp[3]){foreach($pc in $kp[3].ToCharArray()){[void]$pt.Add($tMap[[string]$pc])}};$mb=$tb.DefineMethod($kp[1],0x2016,$tMap[$kp[2]],$pt.ToArray());$mb.SetImplementationFlags(128);$mb.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ca,[object[]]@($lMap[$kp[0]]),$fi,[object[]]@([Runtime.InteropServices.CharSet]3,[bool]$kp[4])))};$tb.CreateType()}",
  "function FpHI($h){$q=[byte[]]::new(52);if($N::GetFileInformationByHandle($h,$q)){@([BitConverter]::ToUInt32($q,0),[BitConverter]::ToUInt32($q,28),[BitConverter]::ToUInt32($q,44),[BitConverter]::ToUInt32($q,48))}else{$null}}",
  "function FpH($h){$i=FpHI $h;if($i){$i[0]}else{$UM}}",
  "function FpA($c){$a=$N::GetFileAttributesW((FpE $c));if($a -eq $UM -and (FpU $c)){$h=$N::CreateFileW((FpE $c),0x00100080,7,$Z,3,0x02200000,$Z);if($h -ne $Z -and $h -ne $H1){try{$a=FpH $h}finally{[void]$N::CloseHandle($h)}}};$a}",
  "function FpNoRep($c){if(!$c){return $false};$mi=if($c.Length -eq 2 -and $c[1] -eq ':'){2}else{FpM $c};if($mi -lt 0){return $false};$cur=$c;while($cur.Length -gt $mi){$a=FpA $cur;if($a -eq $UM -or ($a -band 1024)){return $false};$s=$cur.LastIndexOf('\\');if($s -le $mi){break};$cur=$cur.Substring(0,$s)};$a=FpA $c.Substring(0,$mi);($a -ne $UM) -and !($a -band 1024)}",
  "function FpN($c){if(!$c){FpBlk $TE};$mi=if($c.Length -eq 2 -and $c[1] -eq ':'){2}else{FpM $c};if($mi -lt 0){FpBlk $TE};$cur=$c;while($cur.Length -gt $mi){$a=FpA $cur;if($a -eq $UM){FpBlk $TMsg};if($a -band 1024){FpBlk $RP};$s=$cur.LastIndexOf('\\');if($s -le $mi){break};$cur=$cur.Substring(0,$s)};$a=FpA $c.Substring(0,$mi);if($a -eq $UM){FpBlk $MO};if($a -band 1024){FpBlk $RP}}",
  "function FpSh($dl){[uint32]$cap=$K;$sb=FpSB $K;$wc=$N::WNetGetConnectionW($dl,$sb,[ref]$cap);if($wc -eq 0 -and $sb.Length -gt 0){return FpC $sb.ToString()};if($wc -eq 1201){return ''};try{$pd=Get-PSDrive $dl[0] -PSProvider FileSystem -EA 0;if($pd.DisplayRoot){return FpC([string]$pd.DisplayRoot)}}catch{};try{$global:LASTEXITCODE=0;$nu=& \"$sr\\System32\\net.exe\" use $dl 2>$null;if($? -and !$LASTEXITCODE){foreach($nl in @($nu)){if($nl -match '(\\\\\\\\[^\\r\\n]+)'){return FpC $Matches[1].Trim()}}}}catch{};''}",
  "function FpSubst($dl){$dsb=FpSB $K;if($N::QueryDosDeviceW($dl,$dsb,$K) -gt 0){$subRaw=$dsb.ToString();if($subRaw.StartsWith('\\??\\')){return FpC $subRaw.Substring(4)}};''}",
  "function FpG($h,$s,$f){$N::GetFinalPathNameByHandleW($h,$s,$s.Capacity,$f)}",
  "function FpF($h){$f=0;$sb=FpSB $K;$ln=FpG $h $sb 0;if(!$ln){$f=8;$ln=FpG $h $sb 8};if(!$ln){return ''};if($ln -ge $K){$sb=FpSB([int]$ln+4);$ln=FpG $h $sb $f;if(!$ln){return ''}};$s=$sb.ToString();if($f -eq 8 -and !$s.StartsWith('\\\\?\\UNC\\',$O)){return ''};if($s.StartsWith('\\\\?\\UNC\\',$O)){$s='\\\\'+$s.Substring(8)}elseif($s.StartsWith('\\\\?\\')){$s=$s.Substring(4)};FpC $s}",
  "function FpSameObj($cand,$vVol,$vHi,$vLo,$wantDir){$ch=$N::CreateFileW((FpE $cand),0x00100080,7,$Z,3,0x02200000,$Z);if($ch -eq $Z -or $ch -eq $H1){return $false};try{$ci=FpHI $ch;if(!$ci){return $false};if($ci[0] -band 1024){return $false};$cd=($ci[0] -band 16) -ne 0;if($cd -ne $wantDir){return $false};return ($ci[1] -eq $vVol -and $ci[2] -eq $vHi -and $ci[3] -eq $vLo)}finally{[void]$N::CloseHandle($ch)}}",
  "function FpAlias($canon,$orig,$maxLen,$vVol,$vHi,$vLo,$wantDir){if($orig -and $drv){$ro=FpR $orig;if($ro.Length -le $maxLen){$drvOk=$false;if($ls){$lsNow=FpSh $drv;$drvOk=$lsNow -and $lsNow.Equals($ls,$O)}elseif($subT){$stNow=FpSubst $drv;$drvOk=$stNow -and $stNow.Equals($subT,$O)};if($drvOk -and (FpSameObj $orig $vVol $vHi $vLo $wantDir)){return $ro}}};$rc=FpR $canon;if($rc.Length -le $maxLen){return $rc};$sb=FpSB $K;$sl=$N::GetShortPathNameW((FpE $canon),$sb,$K);if($sl -gt 0 -and $sl -lt $K){$ss=$sb.ToString();if($ss.StartsWith('\\\\?\\UNC\\',$O)){$ss='\\\\'+$ss.Substring(8)}elseif($ss.StartsWith('\\\\?\\')){$ss=$ss.Substring(4)};$sc=FpC $ss;$rs=if($sc){FpR $sc}else{''};if($rs -and $rs.Length -le $maxLen -and (FpNoRep $sc) -and (FpSameObj $sc $vVol $vHi $vLo $wantDir)){return $rs}};''}",
];

/**
 * Self-contained Windows preferred-shell resolver shared by short-path External Terminal,
 * extended-path External Terminal, and Windows SSH Terminal launchers.
 * Resolves Windows Terminal's `defaultProfile` by GUID OR profile name (including built-in
 * Windows PowerShell `{61c54bbd-...}` / `"Windows PowerShell"` and PowerShell Preview even when
 * omitted from `profiles.list`) and picks the highest trusted `pwsh.exe` (e.g. `pwsh 7.7.0`)
 * unless legacy Windows PowerShell 5.1 is explicitly configured.
 */
const WIN_PS_SHELL_RESOLVER_FN =
  "function FpShell($la0,$px0){$oc0=[StringComparison]5;$sr0=if($env:SystemRoot){$env:SystemRoot}else{'C:\\Windows'};$pf0=if($env:ProgramFiles){$env:ProgramFiles}else{'C:\\Program Files'};$pf86=${env:ProgramFiles(x86)};$laApps=if($la0){\"$la0\\Microsoft\\WindowsApps\"}else{''};$trRoots=@($sr0,$pf0,$pf86,$laApps)|?{$_};function FpCl0($x0){if([string]::IsNullOrWhiteSpace($x0)){return ''};$p0=$x0.Replace('/','\\').TrimEnd('\\');if(!$p0 -or $p0.StartsWith('\\\\') -or ($p0+'\\') -match '\\\\\\.\\.?\\\\'){return ''};$p0 -replace '\\\\+','\\'};function FpTrP($cand0){$cc0=FpCl0 $cand0;if(!$cc0){return $false};foreach($trR in $trRoots){$rc0=FpCl0 $trR;if($rc0 -and ($cc0.Equals($rc0,$oc0) -or $cc0.StartsWith($rc0+'\\',$oc0))){return [IO.File]::Exists($cc0)}};$false};function FpJsonC([string]$js0){$jo0=[Text.StringBuilder]::new($js0.Length);$jin=$false;$jesc=$false;$ji0=0;$jn0=$js0.Length;while($ji0 -lt $jn0){$jc0=$js0[$ji0];if($jin){[void]$jo0.Append($jc0);if($jesc){$jesc=$false}elseif($jc0 -eq '\\'){$jesc=$true}elseif($jc0 -eq '\"'){$jin=$false};$ji0++;continue};if($jc0 -eq '\"'){$jin=$true;[void]$jo0.Append($jc0);$ji0++;continue};if($jc0 -eq '/' -and ($ji0+1) -lt $jn0 -and $js0[$ji0+1] -eq '/'){$ji0+=2;while($ji0 -lt $jn0 -and $js0[$ji0] -ne \"`n\"){$ji0++};continue};if($jc0 -eq '/' -and ($ji0+1) -lt $jn0 -and $js0[$ji0+1] -eq '*'){$ji0+=2;while(($ji0+1) -lt $jn0 -and !($js0[$ji0] -eq '*' -and $js0[$ji0+1] -eq '/')){$ji0++};$ji0+=2;continue};[void]$jo0.Append($jc0);$ji0++};$jr0=$jo0.ToString();$jo1=[Text.StringBuilder]::new($jr0.Length);$jin=$false;$jesc=$false;$ji0=0;$jn0=$jr0.Length;while($ji0 -lt $jn0){$jc0=$jr0[$ji0];if($jin){[void]$jo1.Append($jc0);if($jesc){$jesc=$false}elseif($jc0 -eq '\\'){$jesc=$true}elseif($jc0 -eq '\"'){$jin=$false};$ji0++;continue};if($jc0 -eq '\"'){$jin=$true;[void]$jo1.Append($jc0);$ji0++;continue};if($jc0 -eq ','){$jj0=$ji0+1;while($jj0 -lt $jn0 -and [char]::IsWhiteSpace($jr0[$jj0])){$jj0++};if($jj0 -lt $jn0 -and ($jr0[$jj0] -eq '}' -or $jr0[$jj0] -eq ']')){$ji0++;continue}};[void]$jo1.Append($jc0);$ji0++};$jo1.ToString()};$shCands=[Collections.Generic.List[string]]::new();foreach($cFile in @(\"$pf0\\PowerShell\\7\\pwsh.exe\",\"$pf0\\PowerShell\\7-preview\\pwsh.exe\",\"$laApps\\pwsh.exe\",\"$laApps\\pwsh-preview.exe\",\"$pf86\\PowerShell\\7\\pwsh.exe\",\"$pf86\\PowerShell\\7-preview\\pwsh.exe\")){if($cFile -and (FpTrP $cFile) -and !$shCands.Contains($cFile)){[void]$shCands.Add($cFile)}};try{$psDir=\"$pf0\\PowerShell\";if([IO.Directory]::Exists($psDir)){foreach($sd0 in [IO.Directory]::GetDirectories($psDir)){$pe0=\"$sd0\\pwsh.exe\";if((FpTrP $pe0) -and !$shCands.Contains($pe0)){[void]$shCands.Add($pe0)}}}}catch{};$prefPrev=$false;$legG='{61c54bbd-c2c6-5271-96e7-009a87ff44bf}';$prevG='{a3a2e83a-884a-5379-baa8-16f193a13b21}';if($la0){foreach($sf0 in @(\"$la0\\Packages\\Microsoft.WindowsTerminal_8wekyb3d8bbwe\\LocalState\\settings.json\",\"$la0\\Packages\\Microsoft.WindowsTerminalPreview_8wekyb3d8bbwe\\LocalState\\settings.json\",\"$la0\\Microsoft\\Windows Terminal\\settings.json\")){if(![IO.File]::Exists($sf0)){continue};try{$raw0=[IO.File]::ReadAllText($sf0);if($raw0.Length -gt 0 -and [int]$raw0[0] -eq 0xFEFF){$raw0=$raw0.Substring(1)};$cfg0=$null;try{$cfg0=$raw0|ConvertFrom-Json}catch{$cfg0=(FpJsonC $raw0)|ConvertFrom-Json};$dp0=([string]$cfg0.defaultProfile).Trim();if($dp0){$mPr=$null;if($cfg0.profiles -and $cfg0.profiles.list){foreach($wtPr in @($cfg0.profiles.list)){$g0=([string]$wtPr.guid).Trim();$n0=([string]$wtPr.name).Trim();if(($g0 -and $g0.Equals($dp0,$oc0)) -or ($n0 -and $n0.Equals($dp0,$oc0))){$mPr=$wtPr;break}}};if($mPr){$cl0=([string]$mPr.commandline).Trim();if($cl0){$exe0=if($cl0 -match '^\"([^\"]+)\"'){$Matches[1]}elseif($cl0 -match '(?i)^(.+?\\.exe)(?:\\s|$)'){$Matches[1]}else{$cl0.Split(' ')[0]};$exe0=([Environment]::ExpandEnvironmentVariables($exe0)).Replace('/','\\');if($exe0 -match '(?i)(^|\\\\)powershell\\.exe$' -and (!$exe0.Contains('\\') -or (FpTrP $exe0))){return $px0};if($exe0 -match '(?i)\\\\pwsh(-preview)?\\.exe$' -and (FpTrP $exe0)){return $exe0}};$mg0=([string]$mPr.guid).Trim();$mn0=([string]$mPr.name).Trim();if($mg0.Equals($legG,$oc0) -or $mn0.Equals('Windows PowerShell',$oc0)){return $px0};if($mg0.Equals($prevG,$oc0) -or $mn0 -match '(?i)preview'){$prefPrev=$true}}else{if($dp0.Equals($legG,$oc0) -or $dp0.Equals('Windows PowerShell',$oc0)){return $px0};if($dp0.Equals($prevG,$oc0) -or $dp0.Equals('PowerShell Preview',$oc0)){$prefPrev=$true}}};break}catch{}}};if($prefPrev){foreach($cFile in $shCands){if($cFile -match '(?i)(7-preview|pwsh-preview)'){return $cFile}}};$bestSh='';$bestV=[Version]'0.0.0.0';foreach($cFile in $shCands){$cVer=[Version]'0.0.0.0';try{$fvi=[Diagnostics.FileVersionInfo]::GetVersionInfo($cFile);$cVer=[Version]::new([Math]::Max(0,$fvi.FileMajorPart),[Math]::Max(0,$fvi.FileMinorPart),[Math]::Max(0,$fvi.FileBuildPart),[Math]::Max(0,$fvi.FilePrivatePart))}catch{};if(!$bestSh -or $cVer -gt $bestV){$bestSh=$cFile;$bestV=$cVer}};if($bestSh){$bestSh}else{$px0}}";

const WIN_FAST_TERM_SHARED_HELPERS = [
  "function FpPipeSrv($pn){$psSec=New-Object IO.Pipes.PipeSecurity;$psSec.SetAccessRuleProtection($true,$false);$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;$psSec.AddAccessRule((New-Object IO.Pipes.PipeAccessRule($sid,[IO.Pipes.PipeAccessRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow)));New-Object IO.Pipes.NamedPipeServerStream($pn,[IO.Pipes.PipeDirection]::InOut,1,[IO.Pipes.PipeTransmissionMode]::Byte,[IO.Pipes.PipeOptions]::Asynchronous,1024,1024,$psSec)}",
  "function FpReadP($srv,$remMs){$buf=[byte[]]::new(128);$got=FpSB 128;$sw=[Diagnostics.Stopwatch]::StartNew();while($sw.ElapsedMilliseconds -lt $remMs){$ar=$srv.BeginRead($buf,0,$buf.Length,$null,$null);$w=[Math]::Max(1,$remMs-[int]$sw.ElapsedMilliseconds);if(!$ar.AsyncWaitHandle.WaitOne($w)){return $null};$nr=$srv.EndRead($ar);if($nr -le 0){break};[void]$got.Append([Text.Encoding]::UTF8.GetString($buf,0,$nr));if($got.ToString().IndexOf(\"`n\") -ge 0){break}};$got.ToString().Trim()}",
  "function FpWaitAck($srv,$ar,$proc,$tok,$waitMs,$isWt){$sw=[Diagnostics.Stopwatch]::StartNew();$conn=$false;while($sw.ElapsedMilliseconds -lt $waitMs){if($ar.AsyncWaitHandle.WaitOne(40)){try{$srv.EndWaitForConnection($ar);$conn=$true}catch{return 'BAD'};break};if($isWt -and $proc -and $proc.HasExited -and $proc.ExitCode -ne 0){return 'WT_FAIL'};if(!$isWt -and $proc -and $proc.HasExited){if($ar.AsyncWaitHandle.WaitOne(120)){try{$srv.EndWaitForConnection($ar);$conn=$true}catch{return 'BAD'};break};return 'EXITED'}};if(!$conn){return 'TIMEOUT'};$rem=[Math]::Max(50,$waitMs-[int]$sw.ElapsedMilliseconds);$line=FpReadP $srv $rem;if($null -eq $line){return 'TIMEOUT'};if($line -eq ('OK:'+$tok)){try{$gb=[Text.Encoding]::UTF8.GetBytes('GO:'+$tok+\"`n\");$srv.Write($gb,0,$gb.Length);$srv.Flush();return 'OK'}catch{return 'BAD'}};try{$nb=[Text.Encoding]::UTF8.GetBytes(\"NO`n\");$srv.Write($nb,0,$nb.Length);$srv.Flush()}catch{};return 'BAD'}",
  WIN_PS_SHELL_RESOLVER_FN,
  "function FpRunT($isWt,$cmd,$arg,$useSh,$cwd0){$pn='fp-'+[Guid]::NewGuid().ToString('N');$tk=[Guid]::NewGuid().ToString('N');$ic=FpChildB64 $w $vVol $vHi $vLo $pn $tk;$srv=$null;$pr=$null;try{$srv=FpPipeSrv $pn;$ar=$srv.BeginWaitForConnection($null,$null);try{$pr=FpS $cmd ($arg+$ic) $useSh $cwd0}catch{$pr=$null};if(!$pr){return $(if($isWt){'WT_FAIL'}else{'LF'})};$res=FpWaitAck $srv $ar $pr $tk 7000 $isWt;if($res -eq 'OK'){return 'OK'};if($res -eq 'BAD'){FpBlk $TC};if($isWt -and $res -eq 'WT_FAIL'){return 'WT_FAIL'};if(!$isWt){try{if(!$pr.HasExited){$pr.Kill()}}catch{}};FpBlk 'HANDOFF_UNCONFIRMED'}finally{if($srv){try{$srv.Dispose()}catch{}}}}",
];

const WIN_FAST_TERM_HELPER_LINES = [
  ...WIN_FAST_TERM_SHARED_HELPERS,
  `function FpChildB64($dir,$vol,$hi,$lo,$pn,$tk){$jb=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@{d=$dir;v=[int64]$vol;h=[int64]$hi;l=[int64]$lo;p=$pn;t=$tk}|ConvertTo-Json -Compress)));$ct=FpD '${WIN_FAST_CHILD_VERIFY_TEMPLATE_B64}';[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ct.Replace('__CFG__',$jb)))}`,
];

const WIN_FAST_VERIFY_BODY_LINES = [
  "function FpV($pk0,$pf1){if($j){[string]$j.$pf1}else{FpD $b[$pk0]}}",
  "$lt=FpC(FpV 'LT' 'lt');$lp=FpC(FpV 'LP' 'lp');$lm=FpC(FpV 'LM' 'lm');$es=FpC(FpV 'ES' 'es');",
  "if(!(FpI $lp $lt) -or ($lm -and (!(FpI $lm $lp) -or !(FpI $lm $lt)))){FpBlk $TE}",
  "$sr=if($env:SystemRoot){$env:SystemRoot}else{'C:\\Windows'};$N=FpNat;",
  "$drv=if($lm -and $lm.Length -ge 2 -and $lm[1] -eq ':'){$lm.Substring(0,2)}elseif($lt.Length -ge 2 -and $lt[1] -eq ':'){$lt.Substring(0,2)}else{''};",
  "$ls='';$subT='';",
  "if($es){if($drv){$ls=FpSh $drv;if(!$ls){FpBlk $MO};if(!$ls.Equals($es,$O)){FpBlk $MS}}elseif(!(FpI $es $lt)){FpBlk $MS}}",
  "if($lm){$ma=FpA $lm;if($ma -eq $UM -or !($ma -band 16)){FpBlk $MO};FpN $lm}",
  "if((FpA $lp) -eq $UM){FpBlk $TMsg};FpN $lp;",
  "$ta=FpA $lt;if($ta -eq $UM){FpBlk $TMsg};$isD=($ta -band 16) -ne 0;if($wd0 -and !$isD){FpBlk $TC};FpN $lt;",
  "$dc=if($isD){$lt}else{FpP $lt};$nd=$act -eq 'open-native-terminal' -or $act -eq 'open-containing-folder';$needPar=$nd -or ($act -eq 'reveal' -and !$isD);",
  "if($needPar -and (!(FpI $lp $dc) -or ($lm -and !(FpI $lm $dc)))){FpBlk $TE}",
  "$op=if($nd){$dc}else{$lt};$wantD=$nd -or $isD;",
  "$vh=$N::CreateFileW((FpE $op),0x00100080,7,$Z,3,0x02200000,$Z);if($vh -eq $Z -or $vh -eq $H1){FpBlk $TC}",
  "try{",
  "$vi=FpHI $vh;if(!$vi){FpBlk $TC};$ha=$vi[0];$vVol=$vi[1];$vHi=$vi[2];$vLo=$vi[3];if($ha -band 1024){FpBlk $RP};if(($wantD -and !($ha -band 16)) -or (!$wantD -and ($ha -band 16))){FpBlk $TC}",
  "$fp=FpF $vh;$fpOk=$false;",
  "if($fp){$fpOk=$fp.Equals($op,$O);if(!$fpOk -and $drv -and $ls){$fpOk=$fp.Equals(($ls+$op.Substring(2)),$O)};if(!$fpOk -and $drv){$subCand=FpSubst $drv;if($subCand -and $fp.Equals(($subCand+$op.Substring(2)),$O)){$subT=$subCand;$fpOk=$true}};if(!$fpOk -and $drv -and !$ls){$ls=FpSh $drv;if($ls){$fpOk=$fp.Equals(($ls+$op.Substring(2)),$O)}}}elseif($drv){if(!$ls){$ls=FpSh $drv};if($ls -and (!$es -or $ls.Equals($es,$O))){$fp=$ls+$op.Substring(2);$fpOk=$true}}",
  "if(!$fp -or !$fpOk){FpBlk $TC}",
  "$bl=[Math]::Max($lp.Length,$lm.Length);$mvDone=$false;",
  "try{$global:LASTEXITCODE=0;$mvl=& \"$sr\\System32\\mountvol.exe\" 2>$null;if($? -and !$LASTEXITCODE){$mvDone=$true;foreach($ml in @($mvl)){$mt=([string]$ml).Trim();if($mt -match '^[A-Za-z]:\\\\'){$mc=FpC $mt;if((FpI $mc $lt) -and $mc.Length -gt $bl){FpBlk 'NESTED_MOUNT'}}}}}catch{}",
  "if(!$mvDone){$vsb=FpSB $K;if($N::GetVolumePathNameW((FpR $lt),$vsb,$K)){$vc=FpC $vsb.ToString();if((FpI $vc $lt) -and $vc.Length -gt $bl){FpBlk 'NESTED_MOUNT'}}}",
  "if($es -and $drv){$ls2=FpSh $drv;if(!$ls2 -or !$ls2.Equals($es,$O)){FpBlk $MS}}",
  "$dT=$fp;$dD=if($nd -or $isD){$fp}else{FpP $fp};$ex=\"$sr\\explorer.exe\";$px=\"$sr\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\";",
];

const WIN_FAST_FILE_DISPATCH_LINES = [
  "if($act -eq 'reveal'){if(!$isD){if(!$dD -or ($es -and !(FpI $es $dD)) -or !(FpNoRep $dD)){FpBlk $TE};$hT=FpAlias $dT $lt 259 $vVol $vHi $vLo $false;if(!$hT){FpBlk 'PATH_TOO_LONG'};if(!$hT.Contains(',')){FpX $ex ('/select,'+(FpQW $hT)) $false $sr}else{$selOk=$false;$co=$N::CoInitializeEx($Z,2);try{$pidl=$N::ILCreateFromPathW($hT);if($pidl -ne $Z){try{if($N::SHOpenFolderAndSelectItems($pidl,0,$Z,0) -ge 0){$selOk=$true}}finally{$N::ILFree($pidl)}}}finally{if($co -ge 0){$N::CoUninitialize()}};if(!$selOk){$hPar=FpR $dD;if($dc -and $drv -and (FpR $dc).Length -le 259){$hPar=FpR $dc};if($hPar.Length -le 259){FpX $ex (FpQE $hPar) $false $sr}else{FpBlk $LF}}}}else{$hT=FpAlias $dT $lt 259 $vVol $vHi $vLo $true;if(!$hT){FpBlk 'PATH_TOO_LONG'};FpX $ex (FpQE $hT) $false $sr};FpO $OK}",
  "elseif($act -eq 'open-containing-folder'){$hD=FpAlias $dD $op 259 $vVol $vHi $vLo $true;if(!$hD){FpBlk 'PATH_TOO_LONG'};FpX $ex (FpQE $hD) $false $sr;FpO $OK}",
  "elseif($act -eq 'open-default'){$hT=FpAlias $dT $lt 259 $vVol $vHi $vLo $isD;if(!$hT){FpBlk 'PATH_TOO_LONG'};$w=if($dD -and !(FpU $dD) -and (FpR $dD).Length -le 258){FpR $dD}elseif($dc -and !(FpU $dc) -and (FpR $dc).Length -le 258){FpR $dc}else{$sr};try{[void](FpS $hT '' $true $w)}catch{FpBlk $LF};FpO $OK}",
];

const WIN_FAST_TERM_DISPATCH_LINES = [
  "if($act -eq 'open-native-terminal'){$w=FpAlias $dD $op 247 $vVol $vHi $vLo $true;if(!$w){FpBlk 'PATH_TOO_LONG'};$la=$env:LOCALAPPDATA;$wt=if($la){\"$la\\Microsoft\\WindowsApps\\wt.exe\"}else{''};$shExe=if($tm -eq 'powershell'){$px}else{FpShell $la $px};$pw=if(FpU $w){$sr}else{$w};$launched='';if($tm -ne 'powershell' -and $wt -and [IO.File]::Exists($wt)){if((FpRunT $true $wt ('new-tab -d '+(FpQW($pw.Replace(';','\\;')))+' -- '+(FpQW $shExe)+' -NoExit -EncodedCommand ') $false $sr) -eq 'OK'){$launched='WT'}};if(!$launched){$rPs=FpRunT $false $shExe '-NoExit -EncodedCommand ' $true $pw;if($rPs -eq 'LF' -and $shExe -ne $px){$rPs=FpRunT $false $px '-NoExit -EncodedCommand ' $true $pw};if($rPs -eq 'LF'){FpBlk $LF};$launched='PS'};FpO('===FP_LAUNCH_TERM='+$launched+'===');FpO $OK}",
];

const WIN_FAST_DIRECT_FILE_BODY = [
  ...WIN_FAST_CORE_HEAD_LINES,
  ...WIN_FAST_VERIFY_BODY_LINES,
  ...WIN_FAST_FILE_DISPATCH_LINES,
  "else{FpBlk 'UNSUPPORTED_ACTION'}",
  "}finally{[void]$N::CloseHandle($vh)};[Threading.Thread]::Sleep(300)",
].join("\n");

const WIN_FAST_DIRECT_TERM_HELPER_LINES = [
  ...WIN_FAST_TERM_SHARED_HELPERS,
  `function FpChildB64($dir,$vol,$hi,$lo,$pn,$tk){$jb=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@{d=$dir;v=[int64]$vol;h=[int64]$hi;l=[int64]$lo;p=$pn;t=$tk}|ConvertTo-Json -Compress)));$ct=@'\n${WIN_FAST_CHILD_VERIFY_TEMPLATE}\n'@;[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ct.Replace('__CFG__',$jb)))}`,
];

const WIN_FAST_DIRECT_TERM_BODY = [
  ...WIN_FAST_CORE_HEAD_LINES,
  ...WIN_FAST_DIRECT_TERM_HELPER_LINES,
  ...WIN_FAST_VERIFY_BODY_LINES,
  ...WIN_FAST_TERM_DISPATCH_LINES,
  "else{FpBlk 'UNSUPPORTED_ACTION'}",
  "}finally{[void]$N::CloseHandle($vh)};[Threading.Thread]::Sleep(300)",
].join("\n");

let cachedDeflatedWinFastFile: { packed: string; len: number } | null = null;
let cachedDeflatedWinFastTerm: { packed: string; len: number } | null = null;

function getDeflatedWinFastBodyPacked(isTermAct: boolean): { packed: string; len: number } {
  if (isTermAct) {
    if (!cachedDeflatedWinFastTerm) {
      const deflated = deflateRawFixedHuffman(encodeUtf8Bytes(WIN_FAST_DIRECT_TERM_BODY));
      cachedDeflatedWinFastTerm = { packed: encodeBmp14(deflated), len: deflated.length };
    }
    return cachedDeflatedWinFastTerm;
  }
  if (!cachedDeflatedWinFastFile) {
    const deflated = deflateRawFixedHuffman(encodeUtf8Bytes(WIN_FAST_DIRECT_FILE_BODY));
    cachedDeflatedWinFastFile = { packed: encodeBmp14(deflated), len: deflated.length };
  }
  return cachedDeflatedWinFastFile;
}

/**
 * Fast single-pass pure-.NET Windows verify-and-launch script:
 * - ZERO `Add-Type` / `csc.exe` compilation on the normal hot path (<248-char lexical paths, including commas)!
 * - Runs ZERO-STDIN direct `-EncodedCommand` by default (immune to Windows ConPTY 254-char Console.In truncation!).
 * - Uses in-memory `System.Reflection.Emit` dynamic P/Invoke (~3ms, zero temp files, zero compiler) with:
 *   1. Open-file-safe `CreateFileW` (`0x00100080`, share=`7`) holding a verified handle through dispatch.
 *   2. Non-admin-safe nested mount detection (`mountvol.exe` when elevated, unprivileged `GetVolumePathNameW` fallback
 *      on standard Windows users + `FILE_ATTRIBUTE_REPARSE_POINT` ancestor walk).
 *   3. Generalized `GetFinalPathNameByHandleW` fallback (`FILE_NAME_OPENED` + live-verified mapped share fallback).
 *   4. Verified drive-letter display preference (`Z:\...`), direct `explorer.exe /select,` for non-comma Reveal,
 *      PIDL `SHOpenFolderAndSelectItems` (with Explorer parent fallback) for comma Reveal, and duplex
 *      `NamedPipeServerStream` child handle ack for `open-native-terminal`.
 */
export const WIN_FAST_VERIFY_LAUNCH_SCRIPT = [
  ...WIN_FAST_CORE_HEAD_LINES,
  ...WIN_FAST_TERM_HELPER_LINES,
  ...WIN_FAST_VERIFY_BODY_LINES,
  ...WIN_FAST_FILE_DISPATCH_LINES,
  `else${WIN_FAST_TERM_DISPATCH_LINES[0]}`,
  "else{FpBlk 'UNSUPPORTED_ACTION'}",
  "}finally{[void]$N::CloseHandle($vh)};[Threading.Thread]::Sleep(300)",
].join("\n");

const WIN_VERIFIED_LAUNCH_EXEC_LINES = [
  "$T=[FpWinPath];$nt=$q.act -eq 'open-native-terminal';$nd=$nt -or $q.act -eq 'open-containing-folder';$d=[bool]$q.dir;$ld='';$vh=[IntPtr]::Zero;",
  "$st=$T::G($q.lt,$q.et,$q.lp,$q.ep,$q.lm,$q.em,$nd,$d,[uint32]$q.ev,$q.eg,$q.es,[ref]$ld,[ref]$vh);if($st -ne 'OK'){FpBlk $st}",
  "try{$sr=if($env:SystemRoot){$env:SystemRoot}else{'C:\\Windows'};$px=\"$sr\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\";$ex=\"$sr\\explorer.exe\";",
  "$drv=if($q.lm.Length -ge 2 -and $q.lm[1] -eq ':'){$q.lm.Substring(0,2)}elseif($q.lt.Length -ge 2 -and $q.lt[1] -eq ':'){$q.lt.Substring(0,2)}else{''};",
  "$op=if($nd -and !$d){$T::Parent($q.lt)}else{$q.lt};$cf=$T::CanonHandle($vh,$op);if(!$cf){FpBlk 'TARGET_CHANGED'}",
  "$epE=if($q.ep){$q.ep}else{$q.lp};$emE=if($q.em){$q.em}else{$q.lm};",
  "$mvD=0;try{$global:LASTEXITCODE=0;$mvl=& \"$sr\\System32\\mountvol.exe\" 2>$null;if($? -and !$LASTEXITCODE){$mvD=1;if($T::NM([string[]]@($mvl),$q.lt,$q.lp,$q.lm) -or $T::NM([string[]]@($mvl),$cf,$epE,$emE)){FpBlk 'NESTED_MOUNT'}}}catch{};if(!$mvD){if($T::NMV($q.lt,$q.lp,$q.lm) -or $T::NMV($cf,$epE,$emE)){FpBlk 'NESTED_MOUNT'}}",
  "if($q.es -and $drv -and !$T::LiveShare($drv).Equals($T::Clean($q.es),5)){FpBlk 'MOUNT_SHARE'}",
  "function FpAl($c,$o,$m,$wd){$r=$T::Alias($vh,$c,$o,$drv,$q.es,$m,$wd);if(!$r){FpBlk 'PATH_TOO_LONG'};$r}",
  "function FpEx($p){if(!$T::Sp($ex,$T::QE($p),$false,$sr)){FpBlk 'LAUNCH_FAIL'}}",
  "if($nt){$wk=0;$la=$env:LOCALAPPDATA;$wt=if($la){\"$la\\Microsoft\\WindowsApps\\wt.exe\"}else{''};$wa=$T::Alias($vh,$ld,$op,$drv,$q.es,258,$true);$sh=$px;if(!$q.ps -and $b['SH']){.([scriptblock]::Create((FpD $b['SH'])));$sh=FpShell $la $px};if(!$q.ps -and $wt -and [IO.File]::Exists($wt) -and $wa -and $wa.Length -le 247){$wr=$T::WT($vh,$ld,$wa,$wt,$sh,$sr,$px);if($wr -eq 'OK'){$wk=1;FpO '===FP_LAUNCH_TERM=WT==='}elseif($wr -ne 'WT_FAIL'){FpBlk $wr}};if(!$wk){$lr=$T::LT($vh,$ld,$sh,$wa,$px);if($lr -ne 'OK'){FpBlk $lr};FpO '===FP_LAUNCH_TERM=PS==='};FpO $OK}",
  "elseif($q.act -eq 'reveal'){if(!$d){if(!$T::RevParOk($q.lt,$cf,$q.lp,$q.lm,$q.es)){FpBlk 'DIR_ESCAPE'};$hT=FpAl $cf $q.lt 259 $false;if(!$T::Rv($hT,$ex,$sr,$T::Parent($hT))){FpBlk 'LAUNCH_FAIL'}}else{FpEx(FpAl $cf $q.lt 259 $true)};FpO $OK}",
  "elseif($q.act -eq 'open-containing-folder'){FpEx(FpAl $ld $op 259 $true);FpO $OK}",
  "elseif($q.act -eq 'open-default'){$hT=FpAl $cf $q.lt 259 $d;if(!$T::Sp($hT,'',$true,$sr)){FpBlk 'LAUNCH_FAIL'};FpO $OK}",
  "else{FpBlk 'UNSUPPORTED_ACTION'}}finally{$T::CloseVerified($vh)};[Threading.Thread]::Sleep(300)",
];

const WIN_VERIFIED_LAUNCH_STDIN_SCRIPT = [
  "$ErrorActionPreference='Stop';$OK='===FP_LAUNCH_OK===';",
  "try{[Console]::SetIn([IO.StreamReader]::new([Console]::OpenStandardInput(16384),[Console]::InputEncoding,$false,16384))}catch{};",
  "function FpO($s){Write-Output $s};function FpD($b){if($b){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b))}else{''}}",
  "function FpBlk($c){FpO('===FP_LAUNCH_BLOCKED='+$c+'===');[Threading.Thread]::Sleep(300);exit 0}",
  "$b=@{};$go=0;$q=@{act='';ev=[uint32]0;dir=0;ps=0};FpO '===FP_LAUNCH_READY===';",
  "while($null -ne ($ln=[Console]::In.ReadLine())){$ln=$ln.Trim();if($ln -eq 'GO'){$go=1;break}elseif($ln.Length -gt 3 -and $ln[2] -eq '+'){$b[$ln.Substring(0,2)]+=$ln.Substring(3)}elseif($ln.StartsWith('ACT=')){$q.act=$ln.Substring(4)}elseif($ln.StartsWith('EV=')){$q.ev=[uint32]$ln.Substring(3)}elseif($ln -eq 'DIR=1'){$q.dir=1}elseif($ln -eq 'PS=1'){$q.ps=1}}",
  "if(-not $go){FpBlk 'NO_GO'}",
  "$cs=FpD $b['CS'];if(!$cs){FpBlk 'NO_CS'};try{Add-Type -TypeDefinition $cs}catch{FpBlk 'COMPILE_FAIL'}",
  "foreach($k0 in 'lt','et','lp','ep','lm','em','eg','es'){$q[$k0]=FpD $b[$k0.ToUpper()]}",
  ...WIN_VERIFIED_LAUNCH_EXEC_LINES,
].join("\n");

export interface WindowsVerifiedLaunchCommand {
  mode: "direct" | "stdin";
  fastPath: boolean;
  command: string;
  args: string[];
  script: string;
  cmdLength: number;
  stdinInput: string;
}

export function buildWindowsVerifiedLaunchCommand(
  input: {
    action: "reveal" | "open-containing-folder" | "open-default" | "open-native-terminal";
    isDirectory: boolean;
    terminalId?: string;
    lexicalTarget: string;
    expectedCanonicalTarget?: string;
    lexicalPrefix: string;
    expectedCanonicalPrefix?: string;
    lexicalMountpoint: string | null;
    expectedCanonicalMountpoint?: string | null;
    expectedTargetVolSerial?: number | null;
    expectedTargetVolGuid?: string | null;
    expectedMountSource?: string | null;
  },
  maxCmdChars = MAX_WIN_VERIFY_CMDLINE_CHARS,
): WindowsVerifiedLaunchCommand {
  const lt = input.lexicalTarget.replaceAll("/", "\\");
  const et = input.expectedCanonicalTarget ? input.expectedCanonicalTarget.replaceAll("/", "\\") : "";
  const lp = input.lexicalPrefix.replaceAll("/", "\\");
  const ep = input.expectedCanonicalPrefix ? input.expectedCanonicalPrefix.replaceAll("/", "\\") : "";
  const lm = input.lexicalMountpoint ? input.lexicalMountpoint.replaceAll("/", "\\") : "";
  const em = input.expectedCanonicalMountpoint ? input.expectedCanonicalMountpoint.replaceAll("/", "\\") : "";
  const ev = input.expectedTargetVolSerial && input.expectedTargetVolSerial > 0 ? Math.trunc(input.expectedTargetVolSerial) : 0;
  const eg = input.expectedTargetVolGuid ?? "";
  const es = input.expectedMountSource ? input.expectedMountSource.replaceAll("/", "\\") : "";
  const safeTermId = input.terminalId === "wt" || input.terminalId === "powershell" ? input.terminalId : "";
  const preferPs = safeTermId === "powershell";
  // Normal <248-char paths run ZERO-STDIN direct `-EncodedCommand` on the compiler-free Reflection.Emit
  // fast verifier (zero Add-Type/csc.exe, zero ConPTY stdin round-trips/truncation, ~150-300ms!).
  // Only >=248-char paths route to WIN_FP_CSHARP_SOURCE for extended-length child verification.
  const needsWin32LongPath = lt.length >= 248 || lp.length >= 248 || lm.length >= 248;

  if (!needsWin32LongPath) {
    const isTermAct = input.action === "open-native-terminal";
    const safeAct =
      input.action === "reveal" ||
      input.action === "open-containing-folder" ||
      input.action === "open-default" ||
      input.action === "open-native-terminal"
        ? input.action
        : "";
    const cfgB64 = encodeUtf8Base64(
      JSON.stringify({ act: safeAct, dir: input.isDirectory, tm: safeTermId, lt, lp, lm, es }),
    );
    const deflatedBody = getDeflatedWinFastBodyPacked(isTermAct);
    const directBody = isTermAct ? WIN_FAST_DIRECT_TERM_BODY : WIN_FAST_DIRECT_FILE_BODY;
    const directOuter = [
      "$ErrorActionPreference='Stop';$OK='===FP_LAUNCH_OK===';",
      "function FpO($s){Write-Output $s}",
      "function FpD($b){if($b){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b))}else{''}}",
      "function FpBlk($c){FpO('===FP_LAUNCH_BLOCKED='+$c+'===');[Threading.Thread]::Sleep(300);exit 0}",
      `$j=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${cfgB64}'))|ConvertFrom-Json;`,
      "$act=[string]$j.act;$wd0=if($j.dir){1}else{0};$tm=[string]$j.tm;$b=@{};",
      `$zb=[Collections.Generic.List[byte]]::new();$zv=0;$zn=0;foreach($zc in '${deflatedBody.packed}'.ToCharArray()){$zv=$zv -bor (([int]$zc - 19968) -shl $zn);$zn+=14;while($zn -ge 8){$zb.Add([byte]($zv -band 255));$zv=$zv -shr 8;$zn-=8}};`,
      `$zm=[IO.MemoryStream]::new($zb.ToArray(),0,${deflatedBody.len});`,
      "$zd=[IO.Compression.DeflateStream]::new($zm,[IO.Compression.CompressionMode]::Decompress);",
      "$zr=[IO.StreamReader]::new($zd,[Text.Encoding]::UTF8);$zs=$zr.ReadToEnd();$zr.Dispose();$zd.Dispose();$zm.Dispose();",
      ". ([scriptblock]::Create($zs))",
    ].join("\n");
    const directEncoded = encodePowerShellEncodedCommand(directOuter);
    const directCmdLength = WIN_PS_CMD_OVERHEAD + directEncoded.length;
    if (maxCmdChars <= 0 || directCmdLength <= maxCmdChars) {
      return {
        mode: "direct",
        fastPath: true,
        command: WIN_PS_EXE,
        args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", directEncoded],
        script: `${directOuter}\n${directBody}`,
        cmdLength: directCmdLength,
        stdinInput: "",
      };
    }

    const fastEncoded = encodePowerShellEncodedCommand(WIN_FAST_BOOTSTRAP_SCRIPT);
    const cmdLength = WIN_PS_CMD_OVERHEAD + fastEncoded.length;
    if (maxCmdChars > 0 && cmdLength > maxCmdChars) {
      throw new Error(`Windows fast verified launch command length ${cmdLength} exceeds budget ${maxCmdChars}`);
    }
    const lines: string[] = [
      ...encodeStdinChunkLines("FS+", WIN_FAST_VERIFY_LAUNCH_SCRIPT),
      `ACT=${input.action}`,
      ...(input.isDirectory ? ["DIR=1"] : []),
      ...(safeTermId ? [`TERM=${safeTermId}`] : []),
      ...encodeStdinChunkLines("LT+", lt),
      ...encodeStdinChunkLines("LP+", lp),
      ...(lm ? encodeStdinChunkLines("LM+", lm) : []),
      ...(es ? encodeStdinChunkLines("ES+", es) : []),
      "GO",
    ];
    return {
      mode: "stdin",
      fastPath: true,
      command: WIN_PS_EXE,
      args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", fastEncoded],
      script: `${WIN_FAST_BOOTSTRAP_SCRIPT}\n${WIN_FAST_VERIFY_LAUNCH_SCRIPT}`,
      cmdLength,
      stdinInput: `${lines.join("\n")}\n`,
    };
  }

  const stdinEncoded = encodePowerShellEncodedCommand(WIN_VERIFIED_LAUNCH_STDIN_SCRIPT);
  const cmdLength = WIN_PS_CMD_OVERHEAD + stdinEncoded.length;
  if (maxCmdChars > 0 && cmdLength > maxCmdChars) {
    throw new Error(`Windows verified launch command length ${cmdLength} exceeds budget ${maxCmdChars}`);
  }
  const lines: string[] = [
    ...encodeStdinChunkLines("CS+", WIN_FP_CSHARP_SOURCE),
    ...(input.action === "open-native-terminal" && !preferPs
      ? encodeStdinChunkLines("SH+", WIN_PS_SHELL_RESOLVER_FN)
      : []),
    `ACT=${input.action}`,
    ...(ev > 0 ? [`EV=${ev}`] : []),
    ...(input.isDirectory ? ["DIR=1"] : []),
    ...(preferPs ? ["PS=1"] : []),
    ...encodeStdinChunkLines("LT+", lt),
    ...(et ? encodeStdinChunkLines("ET+", et) : []),
    ...encodeStdinChunkLines("LP+", lp),
    ...(ep ? encodeStdinChunkLines("EP+", ep) : []),
    ...(lm ? encodeStdinChunkLines("LM+", lm) : []),
    ...(em ? encodeStdinChunkLines("EM+", em) : []),
    ...(eg ? encodeStdinChunkLines("EG+", eg) : []),
    ...(es ? encodeStdinChunkLines("ES+", es) : []),
    "GO",
  ];
  return {
    mode: "stdin",
    fastPath: false,
    command: WIN_PS_EXE,
    args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", stdinEncoded],
    script: WIN_VERIFIED_LAUNCH_STDIN_SCRIPT,
    cmdLength,
    stdinInput: `${lines.join("\n")}\n`,
  };
}

const WIN_SSH_LAUNCH_BODY_LINES = [
  "$dlStartTick = [Diagnostics.Stopwatch]::GetTimestamp();",
  "$dlSw = [Diagnostics.Stopwatch]::StartNew();",
  "$maxMs = if ($dlMs -gt 0) { [Math]::Min(6500, [int]$dlMs) } else { 5500 };",
  "$dlEndTick = $dlStartTick + [int64](([double]$maxMs / 1000.0) * [Diagnostics.Stopwatch]::Frequency);",
  "if ($rmMs -gt 0 -and $readyStartTick -gt 0) { $rmEndTick = $readyStartTick + [int64](([double]$rmMs / 1000.0) * [Diagnostics.Stopwatch]::Frequency); if ($rmEndTick -lt $dlEndTick) { $dlEndTick = $rmEndTick } };",
  "function FpRem{ $r = $maxMs - [int]$dlSw.ElapsedMilliseconds; if ($rmMs -gt 0 -and $null -ne $readySw) { $r2 = $rmMs - [int]$readySw.ElapsedMilliseconds; if ($r2 -lt $r) { $r = $r2 } }; return $r }",
  "function FpBlk($c){Write-Output('===FP_LAUNCH_BLOCKED='+$c+'===');Start-Sleep -Milliseconds 300;exit 0}",
  "function FpWinArg([string]$s){if($s.Length -eq 0){return '\"\"'};if($s -notmatch '[\\s\"]'){return $s};'\"'+(($s -replace '(\\\\*)\"','$1$1\\\"') -replace '(\\\\*)$','$1$1')+'\"'}",
  "$raw = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($ab)) | ConvertFrom-Json;",
  "$a = @($raw | ForEach-Object { [string]$_ });",
  "$sr = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\\Windows' };",
  "$pf = if ($env:ProgramFiles) { $env:ProgramFiles } else { 'C:\\Program Files' };",
  "$la = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { '' };",
  "$ssh = '';",
  "foreach ($cand in @((Join-Path $sr 'System32\\OpenSSH\\ssh.exe'), (Join-Path $pf 'OpenSSH\\ssh.exe'), (Join-Path $pf 'Git\\usr\\bin\\ssh.exe'))) { if ([IO.File]::Exists($cand)) { $ssh = $cand; break } };",
  "if (-not $ssh) { FpBlk 'NO_SSH' }",
  "$wt = if ($la) { Join-Path $la 'Microsoft\\WindowsApps\\wt.exe' } else { '' };",
  "$launched = $false;",
  "if (-not $preferPs -and $wt -and [IO.File]::Exists($wt)) {",
  "  $psFallback = Join-Path $sr 'System32\\WindowsPowerShell\\v1.0\\powershell.exe';",
  "  $psExe = FpShell $la $psFallback;",
  "  $wtAvail = FpRem;",
  "  if ($wtAvail -lt 1500) { FpBlk 'LAUNCH_TIMEOUT' }",
  "  $pn = 'fp-ssh-' + [Guid]::NewGuid().ToString('N'); $tk = [Guid]::NewGuid().ToString('N');",
  "  $pSrv = $null; $dispatched = $false; $childNotStarted = $false;",
  "  try {",
  "    $pSec = New-Object IO.Pipes.PipeSecurity; $pSec.SetAccessRuleProtection($true, $false);",
  "    $pSec.AddAccessRule((New-Object IO.Pipes.PipeAccessRule([Security.Principal.WindowsIdentity]::GetCurrent().User, [IO.Pipes.PipeAccessRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow)));",
  "    $pSrv = New-Object IO.Pipes.NamedPipeServerStream($pn, [IO.Pipes.PipeDirection]::InOut, 1, [IO.Pipes.PipeTransmissionMode]::Byte, [IO.Pipes.PipeOptions]::Asynchronous, 1024, 65536, $pSec);",
  "    $pAr = $pSrv.BeginWaitForConnection($null, $null);",
  "    $connBudget = [Math]::Max(500, [int]($wtAvail * 0.55));",
  "    $pInner = 'function FpA([string]$s){if($s.Length -eq 0){return ''\"\"''};if($s -notmatch ''[\\s\"]''){return $s};''\"''+(($s -replace ''(\\\\*)\"'',''$1$1\\\"'') -replace ''(\\\\*)$'',''$1$1'')+''\"''};$cl=New-Object IO.Pipes.NamedPipeClientStream(''.'',''' + $pn + ''',[IO.Pipes.PipeDirection]::InOut);$pr=$null;try{$cl.Connect(' + $connBudget + ');$rdr=New-Object IO.StreamReader($cl,[Text.Encoding]::UTF8,$false,4096,$true);$line=$rdr.ReadLine();if($null -eq $line){exit 78};$j=$line|ConvertFrom-Json;if($j.t -ne ''' + $tk + '''){exit 77};$je=[int64]$j.e;$qRes=[int64](0.25*[Diagnostics.Stopwatch]::Frequency);if($je -gt 0 -and ([Diagnostics.Stopwatch]::GetTimestamp()+$qRes) -ge $je){exit 79};$a=@($j.a|ForEach-Object{[string]$_});$p=New-Object Diagnostics.ProcessStartInfo;$p.FileName=[string]$j.s;$p.Arguments=($a|ForEach-Object{FpA $_})-join'' '';$p.UseShellExecute=$false;if($je -gt 0 -and ([Diagnostics.Stopwatch]::GetTimestamp()+$qRes) -ge $je){exit 79};try{$pr=[Diagnostics.Process]::Start($p)}catch{$pr=$null};$st=if($null -eq $pr){''FAIL:''}elseif(-not $pr.WaitForExit(150) -or $pr.ExitCode -eq 0){''OK:''}else{''EXITED:''};$ack=[Text.Encoding]::UTF8.GetBytes($st+''' + $tk + '''+\"`n\");try{$cl.Write($ack,0,$ack.Length);$cl.Flush()}catch{}}finally{$cl.Dispose()};if($pr){$pr.WaitForExit();exit $pr.ExitCode}else{exit 78}';",
  "    $pB64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($pInner));",
  "    $psi = New-Object Diagnostics.ProcessStartInfo;",
  "    $psi.FileName = $wt; $psi.Arguments = 'new-tab -- ' + (FpWinArg $psExe) + ' -NoProfile -EncodedCommand ' + $pB64; $psi.UseShellExecute = $false; $psi.WorkingDirectory = $sr;",
  "    $pr = [Diagnostics.Process]::Start($psi);",
  "    if ($pr) {",
  "      $conn = $false; $connCap = [int]$dlSw.ElapsedMilliseconds + $connBudget;",
  "      while ($dlSw.ElapsedMilliseconds -lt $connCap -and (FpRem) -gt 0) {",
  "        if ($pAr.AsyncWaitHandle.WaitOne(40)) { try { $pSrv.EndWaitForConnection($pAr); $conn = $true } catch {}; break }",
  "        if ($pr.HasExited -and $pr.ExitCode -ne 0) { break }",
  "      }",
  "      if ($conn) {",
  "        $bRem = FpRem;",
  "        if ($bRem -lt 300) { FpBlk 'LAUNCH_TIMEOUT' }",
  "        $dispatched = $true;",
  "        $pay = [Text.Encoding]::UTF8.GetBytes(((@{ s = $ssh; a = $a; t = $tk; e = $dlEndTick } | ConvertTo-Json -Compress) + \"`n\"));",
  "        $wrRem = [Math]::Min(1200, [Math]::Max(1, (FpRem)));",
  "        $wrAr = $pSrv.BeginWrite($pay, 0, $pay.Length, $null, $null);",
  "        if ($wrAr.AsyncWaitHandle.WaitOne($wrRem)) {",
  "          $pSrv.EndWrite($wrAr); $pSrv.Flush();",
  "          $abuf = [byte[]]::new(128); $agot = [Text.StringBuilder]::new(128);",
  "          while ((FpRem) -gt 0) {",
  "            $rdAr = $pSrv.BeginRead($abuf, 0, $abuf.Length, $null, $null);",
  "            $arem = [Math]::Max(1, (FpRem));",
  "            if (-not $rdAr.AsyncWaitHandle.WaitOne($arem)) { break }",
  "            $anr = $pSrv.EndRead($rdAr); if ($anr -le 0) { break }",
  "            [void]$agot.Append([Text.Encoding]::UTF8.GetString($abuf, 0, $anr));",
  "            if ($agot.ToString().IndexOf(\"`n\") -ge 0) { break }",
  "          }",
  "          $ackLine = $agot.ToString().Trim();",
  "          if ($ackLine -eq ('OK:' + $tk)) { $launched = $true; Write-Output '===FP_LAUNCH_TERM=WT==='; Write-Output '===FP_LAUNCH_OK===' }",
  "          elseif ($ackLine -eq ('FAIL:' + $tk)) { $childNotStarted = $true }",
  "          elseif ($ackLine -eq ('EXITED:' + $tk)) { FpBlk 'SPAWN_FAIL' }",
  "        }",
  "      }",
  "    }",
  "  } catch {} finally { if ($pSrv) { try { $pSrv.Dispose() } catch {} } }",
  "  if (-not $launched -and $dispatched -and -not $childNotStarted) { FpBlk 'HANDOFF_UNCONFIRMED' }",
  "}",
  "if (-not $launched) {",
  "  if ((FpRem) -lt 600) { FpBlk 'LAUNCH_TIMEOUT' }",
  "  $sshArgStr = ($a | ForEach-Object { FpWinArg $_ }) -join ' ';",
  "  try {",
  "    $psi = New-Object Diagnostics.ProcessStartInfo;",
  "    $psi.FileName = $ssh; $psi.Arguments = $sshArgStr; $psi.UseShellExecute = $true; $psi.WorkingDirectory = $sr;",
  "    $pr = [Diagnostics.Process]::Start($psi);",
  "    if (-not $pr) { FpBlk 'SPAWN_FAIL' }",
  "    $ex = $pr.WaitForExit(300);",
  "    if ($ex -and $pr.ExitCode -ne 0) { FpBlk 'SPAWN_FAIL' }",
  "    Write-Output '===FP_LAUNCH_TERM=SSH==='; Write-Output '===FP_LAUNCH_OK===';",
  "  } catch { FpBlk 'SPAWN_FAIL' }",
  "}",
  "Start-Sleep -Milliseconds 300",
];

export function buildWindowsPowerShellLaunchSsh(
  argv: string[],
  terminalId?: string,
  deadlineBudgetMs = WIN_SSH_MAX_HANDOFF_BUDGET_MS,
): string {
  const argsJsonB64 = encodeUtf8Base64(JSON.stringify(argv.slice(1)));
  const preferPs = terminalId === "powershell" ? "$true" : "$false";
  const clampedDl = Math.max(
    WIN_SSH_MIN_HANDOFF_BUDGET_MS,
    Math.min(WIN_SSH_MAX_HANDOFF_BUDGET_MS, Math.floor(deadlineBudgetMs)),
  );
  return [
    "$ErrorActionPreference='Stop';",
    WIN_PS_SHELL_RESOLVER_FN,
    `$ab = '${argsJsonB64}';`,
    `$preferPs = ${preferPs};`,
    `$dlMs = ${clampedDl};`,
    "$rmMs = 0; $readySw = $null; $readyStartTick = [int64]0;",
    ...WIN_SSH_LAUNCH_BODY_LINES,
  ].join("\n");
}

export interface WindowsSshLaunchCommand {
  mode: "direct" | "stdin";
  command: string;
  args: string[];
  script: string;
  cmdLength: number;
  stdinInput: string;
}

const WIN_SSH_DIRECT_BODY = [WIN_PS_SHELL_RESOLVER_FN, ...WIN_SSH_LAUNCH_BODY_LINES].join("\n");

let cachedDeflatedWinSsh: { packed: string; len: number } | null = null;
function getDeflatedWinSshBodyPacked(): { packed: string; len: number } {
  if (!cachedDeflatedWinSsh) {
    const deflated = deflateRawFixedHuffman(encodeUtf8Bytes(WIN_SSH_DIRECT_BODY));
    cachedDeflatedWinSsh = { packed: encodeBmp14(deflated), len: deflated.length };
  }
  return cachedDeflatedWinSsh;
}

let cachedWinSshStdinOuter: { script: string; encoded: string } | null = null;
function getWinSshStdinOuter(): { script: string; encoded: string } {
  if (!cachedWinSshStdinOuter) {
    const deflatedBody = getDeflatedWinSshBodyPacked();
    // Embed the deflated FpShell + SSH launch body right inside the fixed-size (~10.5K) outer
    // command so stdin only streams the compact `A+` argv + `DL=`/`RM=`/`GO` (~200B, 1 PTY write,
    // zero 6.6 KB `S+` PTY streaming!), while `$readySw` starts BEFORE `===FP_LAUNCH_READY===` so
    // `RM=` strictly caps total elapsed time from READY through GO delivery and handoff completion!
    const script = [
      "$ErrorActionPreference='Stop';",
      "try{[Console]::SetIn([IO.StreamReader]::new([Console]::OpenStandardInput(16384),[Console]::InputEncoding,$false,16384))}catch{};",
      "$ab='';$preferPs=$false;$dlMs=5500;$rmMs=0;$go=$false;$readyStartTick=[Diagnostics.Stopwatch]::GetTimestamp();$readySw=[Diagnostics.Stopwatch]::StartNew();Write-Output '===FP_LAUNCH_READY===';",
      "while($null -ne ($ln=[Console]::In.ReadLine())){$ln=$ln.Trim();if($ln -eq 'GO'){$go=$true;break}elseif($ln.StartsWith('A+')){$ab+=$ln.Substring(2)}elseif($ln.StartsWith('DL=')){$dlMs=[int]$ln.Substring(3)}elseif($ln.StartsWith('RM=')){$rmMs=[int]$ln.Substring(3)}elseif($ln -eq 'PS=1'){$preferPs=$true}}",
      "if(-not $go){Write-Output '===FP_LAUNCH_BLOCKED=NO_GO===';Start-Sleep -Milliseconds 300;exit 0}",
      "if(-not $ab){Write-Output '===FP_LAUNCH_BLOCKED=NO_ARGS===';Start-Sleep -Milliseconds 300;exit 0}",
      `$zb=[Collections.Generic.List[byte]]::new();$zv=0;$zn=0;foreach($zc in '${deflatedBody.packed}'.ToCharArray()){$zv=$zv -bor (([int]$zc - 19968) -shl $zn);$zn+=14;while($zn -ge 8){$zb.Add([byte]($zv -band 255));$zv=$zv -shr 8;$zn-=8}};`,
      `$zm=[IO.MemoryStream]::new($zb.ToArray(),0,${deflatedBody.len});`,
      "$zd=[IO.Compression.DeflateStream]::new($zm,[IO.Compression.CompressionMode]::Decompress);",
      "$zr=[IO.StreamReader]::new($zd,[Text.Encoding]::UTF8);$zs=$zr.ReadToEnd();$zr.Dispose();$zd.Dispose();$zm.Dispose();",
      ". ([scriptblock]::Create($zs))",
    ].join("\n");
    cachedWinSshStdinOuter = { script, encoded: encodePowerShellEncodedCommand(script) };
  }
  return cachedWinSshStdinOuter;
}

export function buildWindowsSshLaunchCommand(
  argv: string[],
  terminalId?: string,
  maxCmdChars = MAX_WIN_VERIFY_CMDLINE_CHARS,
  deadlineBudgetMs = WIN_SSH_MAX_HANDOFF_BUDGET_MS,
  dynamicStdinDeadline = false,
): WindowsSshLaunchCommand {
  const argsJsonB64 = encodeUtf8Base64(JSON.stringify(argv.slice(1)));
  const preferPs = terminalId === "powershell" ? "$true" : "$false";
  const clampedDl = Math.max(
    WIN_SSH_MIN_HANDOFF_BUDGET_MS,
    Math.min(WIN_SSH_MAX_HANDOFF_BUDGET_MS, Math.floor(deadlineBudgetMs)),
  );
  if (!dynamicStdinDeadline) {
    const deflatedBody = getDeflatedWinSshBodyPacked();
    const directOuter = [
      "$ErrorActionPreference='Stop';",
      `$ab='${argsJsonB64}';$preferPs=${preferPs};$dlMs=${clampedDl};$rmMs=0;$readySw=$null;$readyStartTick=[int64]0;`,
      `$zb=[Collections.Generic.List[byte]]::new();$zv=0;$zn=0;foreach($zc in '${deflatedBody.packed}'.ToCharArray()){$zv=$zv -bor (([int]$zc - 19968) -shl $zn);$zn+=14;while($zn -ge 8){$zb.Add([byte]($zv -band 255));$zv=$zv -shr 8;$zn-=8}};`,
      `$zm=[IO.MemoryStream]::new($zb.ToArray(),0,${deflatedBody.len});`,
      "$zd=[IO.Compression.DeflateStream]::new($zm,[IO.Compression.CompressionMode]::Decompress);",
      "$zr=[IO.StreamReader]::new($zd,[Text.Encoding]::UTF8);$zs=$zr.ReadToEnd();$zr.Dispose();$zd.Dispose();$zm.Dispose();",
      ". ([scriptblock]::Create($zs))",
    ].join("\n");
    const directEncoded = encodePowerShellEncodedCommand(directOuter);
    const directCmdLength = WIN_PS_CMD_OVERHEAD + directEncoded.length;
    if (maxCmdChars <= 0 || directCmdLength <= maxCmdChars) {
      return {
        mode: "direct",
        command: WIN_PS_EXE,
        args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", directEncoded],
        script: `${directOuter}\n${WIN_SSH_DIRECT_BODY}`,
        cmdLength: directCmdLength,
        stdinInput: "",
      };
    }
  }
  const stdinOuter = getWinSshStdinOuter();
  const stdinCmdLength = WIN_PS_CMD_OVERHEAD + stdinOuter.encoded.length;
  if (maxCmdChars > 0 && stdinCmdLength > maxCmdChars) {
    throw new Error(`Windows SSH stdin launch command length ${stdinCmdLength} exceeds budget ${maxCmdChars}`);
  }
  const lines: string[] = [];
  for (let i = 0; i < argsJsonB64.length; i += 180) {
    lines.push(`A+${argsJsonB64.slice(i, i + 180)}`);
  }
  if (terminalId === "powershell") {
    lines.push("PS=1");
  }
  lines.push(dynamicStdinDeadline ? WIN_SSH_DYNAMIC_DL_MARKER : `DL=${clampedDl}`);
  lines.push("GO");
  return {
    mode: "stdin",
    command: WIN_PS_EXE,
    args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", stdinOuter.encoded],
    script: `${stdinOuter.script}\n${WIN_SSH_DIRECT_BODY}`,
    cmdLength: stdinCmdLength,
    stdinInput: `${lines.join("\n")}\n`,
  };
}

const MAC_SSH_TERM_SCRIPT = [
  "cd / || exit 1",
  '_sleep1() { /bin/sleep 0.3 2>/dev/null || /bin/sleep 1 2>/dev/null || true; }',
  '_fail() { printf "===FP_LAUNCH_BLOCKED=%s===\\n" "$1"; _sleep1; exit 0; }',
  'if [ ! -x /usr/bin/ssh ]; then _fail "NO_SSH"; fi',
  'if [ ! -x /usr/bin/osascript ]; then _fail "NO_TERMINAL"; fi',
  '_app="$1"; _script="$2"; _cmd="$3"',
  'if /usr/bin/osascript -e "$_script" "$_cmd" >/dev/null 2>&1; then',
  '  if [ "$_app" = "iTerm" ]; then printf "===FP_LAUNCH_TERM=ITERM===\\n"; else printf "===FP_LAUNCH_TERM=TERMINAL===\\n"; fi',
  '  printf "===FP_LAUNCH_OK===\\n"',
  "else",
  '  _fail "SPAWN_FAIL"',
  "fi",
  "_sleep1",
].join("\n");

export const LINUX_REVEAL_SCRIPT = [
  "cd / || exit 1",
  "_find_sys() {",
  "  for _d in /usr/bin /bin /usr/local/bin; do",
  '    if [ -f "$_d/$1" ] && [ -x "$_d/$1" ]; then printf \'%s\' "$_d/$1"; return 0; fi',
  "  done",
  '  _rem="${PATH:-}:"',
  '  while [ -n "$_rem" ]; do',
  '    _d=${_rem%%:*}',
  '    _rem=${_rem#*:}',
  '    case "$_d" in',
  '      /*) if [ -f "$_d/$1" ] && [ -x "$_d/$1" ]; then printf \'%s\' "$_d/$1"; return 0; fi ;;',
  "    esac",
  "  done",
  "  return 1",
  "}",
  '_sl_bin=$(_find_sys sleep) || _sl_bin=""',
  '_sleep1() { [ -n "$_sl_bin" ] && { "$_sl_bin" 0.3 2>/dev/null || "$_sl_bin" 1 2>/dev/null || true; }; }',
  '_method="$1"; _uris="$2"; _exp_root="$3"; _fallback_dir="$4"; _target_uri="${5:-$_fallback_dir}"',
  'case "$_method" in ShowItems|ShowFolders|OpenUri) ;; *) echo "===FP_LAUNCH_BLOCKED=UNSUPPORTED_ACTION==="; _sleep1; exit 0 ;; esac',
  '_abs_path=""',
  '_rem="${PATH:-}:"',
  'while [ -n "$_rem" ]; do',
  '  _d=${_rem%%:*}',
  '  _rem=${_rem#*:}',
  '  case "$_d" in /*) _abs_path="${_abs_path:+${_abs_path}:}$_d" ;; esac',
  "done",
  'for _std in /usr/local/bin /usr/bin /bin; do',
  '  case ":$_abs_path:" in *":$_std:"*) ;; *) _abs_path="${_abs_path:+${_abs_path}:}$_std" ;; esac',
  "done",
  'export PATH="$_abs_path"',
  "_find_path() {",
  '  _p="${PATH:-}:"',
  '  while [ -n "$_p" ]; do',
  '    _d=${_p%%:*}',
  '    _p=${_p#*:}',
  '    case "$_d" in /*) if [ -f "$_d/$1" ] && [ -x "$_d/$1" ]; then printf \'%s\' "$_d/$1"; return 0; fi ;; esac',
  "  done",
  "  return 1",
  "}",
  '_gio=$(_find_path gio) || _gio=""',
  'if [ -z "$_gio" ] || [ -z "$_exp_root" ] || [ -z "$_fallback_dir" ] || [ -z "$_target_uri" ]; then echo "===FP_LAUNCH_BLOCKED=GVFS_VERIFY_FAIL==="; _sleep1; exit 0; fi',
  'case "$_exp_root" in sftp://*) ;; *) echo "===FP_LAUNCH_BLOCKED=GVFS_VERIFY_FAIL==="; _sleep1; exit 0 ;; esac',
  'case "$_fallback_dir" in sftp://*) ;; *) echo "===FP_LAUNCH_BLOCKED=GVFS_VERIFY_FAIL==="; _sleep1; exit 0 ;; esac',
  'case "$_target_uri" in sftp://*) ;; *) echo "===FP_LAUNCH_BLOCKED=GVFS_VERIFY_FAIL==="; _sleep1; exit 0 ;; esac',
  "_verify_gvfs() {",
  '  _py3=$(_find_path python3) || _py3=""',
  '  if [ -n "$_py3" ]; then',
  '    "$_py3" -I - "$_gio" "$_exp_root" "$_fallback_dir" "$_target_uri" "$_method" <<\'__FP_GVFS_CHK__\'',
  "import os, posixpath, re, subprocess, sys, time, urllib.parse",
  "gio_bin, exp_root, fb_uri, tgt_uri, method = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]",
  'def norm_p(p):',
  '    s = posixpath.normpath(urllib.parse.unquote(p or "/"))',
  '    return s if s.startswith("/") else "/" + s',
  'def parse_sftp(u):',
  '    p = urllib.parse.urlparse(u)',
  '    if p.scheme != "sftp" or not p.hostname: return None',
  '    usr = urllib.parse.unquote(p.username) if p.username else None',
  '    return (p.hostname.lower(), usr, p.port or 22, norm_p(p.path))',
  'def in_exp(cand, root):',
  '    if not cand or not root: return False',
  '    if cand[0] != root[0] or cand[1] != root[1] or cand[2] != root[2]: return False',
  '    return cand[3] == root[3] or (root[3] == "/" and cand[3].startswith("/")) or cand[3].startswith(root[3] + "/")',
  'def parse_gio_type(txt):',
  '    m = re.search(r"(?im)^\\s*standard::type:\\s*([^\\r\\n]+)", txt or "")',
  '    if not m: return None',
  '    v = m.group(1).strip().lower()',
  '    if v == "2" or v.startswith("directory"): return "directory"',
  '    if v == "1" or v.startswith("regular"): return "regular"',
  '    if v == "4" or v.startswith("symlink"): return "symlink"',
  '    return "other"',
  "exp = parse_sftp(exp_root)",
  "fb = parse_sftp(fb_uri)",
  "tgt = parse_sftp(tgt_uri)",
  "if not in_exp(fb, exp) or not in_exp(tgt, exp): sys.exit(2)",
  'env = dict(os.environ); env["LC_ALL"] = "C"; env["LANG"] = "C"',
  "deadline = time.monotonic() + 3.5",
  'try:',
  '    rem = max(0.2, deadline - time.monotonic())',
  '    pr = subprocess.run([gio_bin, "mount", "-li"], capture_output=True, text=True, timeout=rem, env=env)',
  'except Exception:',
  '    sys.exit(3)',
  'if pr.returncode != 0: sys.exit(3)',
  "found = False",
  'for blk in re.split(r"(?m)^\\s*Mount\\(\\d+\\):", pr.stdout)[1:]:',
  '    head = blk.splitlines()[0] if blk.splitlines() else ""',
  '    rm = re.search(r"->\\s*(sftp://[^\\s\\r\\n]+)", head, re.I) or re.search(r"Mount\\s+root:\\s*(sftp://[^\\s\\r\\n]+)", blk, re.I) or re.search(r"activation_root=(sftp://[^\\s\\r\\n]+)", blk, re.I) or re.search(r"default_location=(sftp://[^\\s\\r\\n]+)", blk, re.I)',
  '    if not rm: continue',
  '    cand = parse_sftp(rm.group(1).strip())',
  '    if cand and cand == exp:',
  '        found = True',
  '        break',
  'if not found: sys.exit(2)',
  'probes = [(tgt_uri, method != "OpenUri" and tgt_uri == fb_uri)]',
  'if fb_uri != tgt_uri: probes.append((fb_uri, method != "OpenUri"))',
  'for probe_uri, need_dir in probes:',
  '    rem = deadline - time.monotonic()',
  '    if rem <= 0: sys.exit(2)',
  '    try:',
  '        ir = subprocess.run([gio_bin, "info", "--nofollow-symlinks", "-a", "standard::type", probe_uri], capture_output=True, text=True, timeout=rem, env=env)',
  '    except Exception:',
  '        sys.exit(2)',
  '    if ir.returncode != 0: sys.exit(2)',
  '    tp = parse_gio_type(ir.stdout)',
  '    if tp is None or tp == "symlink": sys.exit(2)',
  '    if need_dir and tp != "directory": sys.exit(2)',
  '    if not need_dir and tp not in ("regular", "directory"): sys.exit(2)',
  'sys.exit(0)',
  "__FP_GVFS_CHK__",
  "    return $?",
  "  fi",
  '  _mnt_out=$(LC_ALL=C LANG=C "$_gio" mount -li 2>/dev/null) || return 3',
  '  _en="${_exp_root%/}"',
  '  _matched=0',
  '  _nl="',
  '"',
  '  _old_ifs=$IFS; IFS=$_nl',
  '  for _ln in $_mnt_out; do',
  '    case "$_ln" in',
  '      *"-> sftp://"*|*"Mount root: sftp://"*|*"activation_root=sftp://"*|*"default_location=sftp://"*)',
  '        _u="sftp://${_ln#*sftp://}"',
  '        _u="${_u%% *}"',
  '        _u="${_u%/}"',
  '        if [ "$_u" = "$_en" ]; then _matched=1; break; fi',
  '        ;;',
  '    esac',
  '  done',
  '  IFS=$_old_ifs',
  '  if [ "$_matched" -ne 1 ]; then return 2; fi',
  "  _chk_gio_uri() {",
  '    _gio_info=$(LC_ALL=C LANG=C "$_gio" info --nofollow-symlinks -a standard::type "$1" 2>/dev/null) || return 2',
  '    case "$_gio_info" in',
  '      *"standard::type: 2"*|*"standard::type: directory"*) return 0 ;;',
  '      *"standard::type: 1"*|*"standard::type: regular"*) [ "$2" = "dir" ] && return 2 || return 0 ;;',
  '      *) return 2 ;;',
  '    esac',
  "  }",
  '  _tgt_mode="any"; if [ "$_method" != "OpenUri" ] && [ "$_fallback_dir" = "$_target_uri" ]; then _tgt_mode="dir"; fi',
  '  _chk_gio_uri "$_target_uri" "$_tgt_mode" || return 2',
  '  if [ "$_fallback_dir" != "$_target_uri" ]; then',
  '    _chk_gio_uri "$_fallback_dir" "dir" || return 2',
  "  fi",
  "  return 0",
  "}",
  "_verify_gvfs; _vrc=$?",
  'if [ "$_vrc" -eq 3 ]; then echo "===FP_LAUNCH_BLOCKED=GVFS_VERIFY_FAIL==="; _sleep1; exit 0; fi',
  'if [ "$_vrc" -ne 0 ]; then echo "===FP_LAUNCH_BLOCKED=GVFS_SHARE_OFFLINE==="; _sleep1; exit 0; fi',
  'if [ "$_method" = "OpenUri" ]; then',
  '  if "$_gio" open "$_uris" >/dev/null 2>&1; then echo "===FP_LAUNCH_OK==="; else echo "===FP_LAUNCH_BLOCKED=LAUNCH_FAIL==="; fi',
  "  _sleep1; exit 0",
  "fi",
  '_gdbus=$(_find_path gdbus) || _gdbus=""',
  'if [ -n "$_gdbus" ] && "$_gdbus" call --session --dest org.freedesktop.FileManager1 --object-path /org/freedesktop/FileManager1 --method "org.freedesktop.FileManager1.$_method" "$_uris" "" >/dev/null 2>&1; then',
  '  echo "===FP_LAUNCH_OK==="',
  'elif "$_gio" open "$_fallback_dir" >/dev/null 2>&1; then',
  '  echo "===FP_LAUNCH_OK==="',
  "else",
  '  echo "===FP_LAUNCH_BLOCKED=FILE_MANAGER_FAIL==="',
  "fi",
  "_sleep1",
].join("\n");

export const LINUX_SSH_TERM_SCRIPT = [
  "cd / || exit 1",
  "_find_sys() {",
  "  for _d in /usr/bin /bin /usr/local/bin; do",
  '    if [ -f "$_d/$1" ] && [ -x "$_d/$1" ]; then printf \'%s\' "$_d/$1"; return 0; fi',
  "  done",
  '  _rem="${PATH:-}:"',
  '  while [ -n "$_rem" ]; do',
  '    _d=${_rem%%:*}',
  '    _rem=${_rem#*:}',
  '    case "$_d" in',
  '      /*) if [ -f "$_d/$1" ] && [ -x "$_d/$1" ]; then printf \'%s\' "$_d/$1"; return 0; fi ;;',
  "    esac",
  "  done",
  "  return 1",
  "}",
  "_find_abs() {",
  '  _seen_abs=0',
  '  _rem="${PATH:-}:"',
  '  while [ -n "$_rem" ]; do',
  '    _d=${_rem%%:*}',
  '    _rem=${_rem#*:}',
  '    case "$_d" in',
  '      /*) _seen_abs=1; if [ -f "$_d/$1" ] && [ -x "$_d/$1" ]; then printf \'%s\' "$_d/$1"; return 0; fi ;;',
  "    esac",
  "  done",
  '  if [ "$_seen_abs" -eq 0 ]; then',
  "    for _d in /usr/bin /bin /usr/local/bin; do",
  '      if [ -f "$_d/$1" ] && [ -x "$_d/$1" ]; then printf \'%s\' "$_d/$1"; return 0; fi',
  "    done",
  "  fi",
  "  return 1",
  "}",
  '_sl_bin=$(_find_sys sleep) || _sl_bin=""',
  '_sleep1() { [ -n "$_sl_bin" ] && { "$_sl_bin" 0.3 2>/dev/null || "$_sl_bin" 1 2>/dev/null || true; }; }',
  '_fail() { printf "===FP_LAUNCH_BLOCKED=%s===\\n" "$1"; _sleep1; exit 0; }',
  '_pref="$1"; shift',
  '_ssh_bin=$(_find_abs ssh) || _ssh_bin=$(_find_sys ssh) || _fail "NO_SSH"',
  '_cands="alacritty foot gnome-terminal konsole kitty wezterm xterm uxterm urxvt rxvt rxvt-unicode st x-terminal-emulator"',
  'case "$_pref" in',
  '  alacritty|foot|gnome-terminal|konsole|kitty|wezterm|xterm|uxterm|urxvt|rxvt|rxvt-unicode|st|x-terminal-emulator)',
  '    _cands="$_pref $_cands"',
  "    ;;",
  "esac",
  '_tname=""; _tbin=""',
  "for _t in $_cands; do",
  '  if _b=$(_find_abs "$_t"); then _tname="$_t"; _tbin="$_b"; break; fi',
  "done",
  'if [ -z "$_tbin" ]; then _fail "NO_TERMINAL"; fi',
  '_setsid=$(_find_sys setsid) || _setsid=""',
  "_launch() {",
  '  if [ -n "$_setsid" ]; then',
  "    ( trap '' HUP; exec \"$_setsid\" \"$@\" ) >/dev/null 2>&1 </dev/null &",
  "  else",
  "    ( trap '' HUP; exec \"$@\" ) >/dev/null 2>&1 </dev/null &",
  "  fi",
  '  _pid=$!',
  "}",
  'case "$_tname" in',
  '  gnome-terminal) _launch "$_tbin" -- "$_ssh_bin" "$@" ;;',
  '  wezterm) _launch "$_tbin" start -- "$_ssh_bin" "$@" ;;',
  '  kitty|foot) _launch "$_tbin" "$_ssh_bin" "$@" ;;',
  '  *) _launch "$_tbin" -e "$_ssh_bin" "$@" ;;',
  "esac",
  'if [ -n "$_sl_bin" ]; then "$_sl_bin" 0.2 2>/dev/null || "$_sl_bin" 1 2>/dev/null || true; fi',
  'if ! kill -0 "$_pid" 2>/dev/null; then',
  '  wait "$_pid" 2>/dev/null',
  '  _rc=$?',
  '  if [ "$_rc" -ne 0 ]; then _fail "SPAWN_FAIL"; fi',
  "fi",
  'printf "===FP_LAUNCH_OK===\\n"',
  "_sleep1",
].join("\n");

function resolveTerminalSender(
  handle: Awaited<ReturnType<ReturnType<typeof getPaseoClient>["terminals"]["create"]>>,
): ((data: string) => Promise<void>) | null {
  const dyn = handle as unknown as {
    write?: (data: string) => Promise<void> | void;
    send?: (data: string) => Promise<void> | void;
    sendInput?: (data: string) => Promise<void> | void;
    sendKeys?: (keys: string[]) => Promise<void> | void;
  };
  if (typeof dyn.write === "function") return (d: string) => Promise.resolve(dyn.write!(d));
  if (typeof dyn.sendInput === "function") return (d: string) => Promise.resolve(dyn.sendInput!(d));
  if (typeof dyn.send === "function") return (d: string) => Promise.resolve(dyn.send!(d));
  if (typeof dyn.sendKeys === "function") {
    return async (d: string) => {
      const parts = d.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
      for (let i = 0; i < parts.length; i += 1) {
        const line = parts[i];
        if (line.length > 0) await Promise.resolve(dyn.sendKeys!([line]));
        if (i < parts.length - 1) await Promise.resolve(dyn.sendKeys!(["Enter"]));
      }
    };
  }
  return null;
}

async function writeChunkedStdinToTerminal(
  sender: (data: string) => Promise<void>,
  stdinInput: string,
  useCrLf: boolean,
  deadlineMono: number,
  authorize?: () => Promise<boolean>,
  remAtReadyMs?: number,
): Promise<"ok" | "timeout" | "unauthorized" | "failed"> {
  // Keep every stdin line <= 180 chars (<254 Win32 console cap) and batch up to 1024B on Windows / 2048B on POSIX.
  const eol = useCrLf ? "\r\n" : "\n";
  const maxBatchBytes = useCrLf ? 1024 : 2048;
  const allLines = stdinInput.replace(/\r\n/g, "\n").split("\n").filter((l) => l.length > 0);
  const hasTrailingGo = allLines.length > 0 && allLines[allLines.length - 1].trim() === "GO";
  let payloadLines = hasTrailingGo ? allLines.slice(0, -1) : allLines;
  const hasDynamicDlBeforeGo =
    hasTrailingGo && payloadLines.length > 0 && payloadLines[payloadLines.length - 1].trim() === WIN_SSH_DYNAMIC_DL_MARKER;
  if (hasDynamicDlBeforeGo) {
    payloadLines = payloadLines.slice(0, -1);
  }

  const checkAuth = async (): Promise<"ok" | "timeout" | "unauthorized"> => {
    const authRem = deadlineMono - monotonicNowMs();
    if (authRem <= 0) return "timeout";
    if (authorize) {
      const okAuth = await withTimeout(authorize().catch(() => false), authRem, "timeout" as const);
      if (okAuth === "timeout") return "timeout";
      if (!okAuth) return "unauthorized";
    }
    return "ok";
  };

  const sendBounded = async (chunk: string, requireAuth: boolean): Promise<"ok" | "timeout" | "unauthorized" | "failed"> => {
    if (requireAuth) {
      const authStatus = await checkAuth();
      if (authStatus !== "ok") return authStatus;
    }
    const writeRem = deadlineMono - monotonicNowMs();
    if (writeRem <= 0) return "timeout";
    const writeRes = await withTimeout(
      sender(chunk).then(
        () => "ok" as const,
        () => "failed" as const,
      ),
      writeRem,
      "timeout" as const,
    );
    return writeRes;
  };

  const buildDynamicGoTail = (): string | null => {
    const remBeforeGo = deadlineMono - monotonicNowMs();
    const handoffBudget = remBeforeGo - WIN_SSH_STDIN_POST_GO_RESERVE_MS;
    if (handoffBudget < WIN_SSH_MIN_HANDOFF_BUDGET_MS) {
      return null;
    }
    const dlVal = Math.min(WIN_SSH_MAX_HANDOFF_BUDGET_MS, Math.floor(handoffBudget));
    const readyAnchor = remAtReadyMs ?? remBeforeGo;
    // `$readySw` on the desktop already covers `L_up` (READY delivery) + `L_down` (GO delivery), while
    // `DL` reserves `WIN_SSH_STDIN_POST_GO_RESERVE_MS` for localhost/low-latency return cushion.
    // Sending `RM = floor(readyAnchor)` avoids double-subtracting delayed READY captures while still
    // guaranteeing `T_end <= T_deadline - L_up` on every launch!
    const rmBudget = Math.floor(readyAnchor);
    if (rmBudget < WIN_SSH_MIN_HANDOFF_BUDGET_MS) {
      return null;
    }
    return `DL=${dlVal}${eol}RM=${rmBudget}${eol}GO${eol}`;
  };

  // Fast single-write path for compact dynamic-deadline SSH launches (~200B total -> 1 auth + 1 PTY write!).
  if (hasTrailingGo && hasDynamicDlBeforeGo) {
    const payloadBlock = payloadLines.length > 0 ? `${payloadLines.join(eol)}${eol}` : "";
    if (payloadBlock.length + 64 <= maxBatchBytes) {
      const authOnce = await checkAuth();
      if (authOnce !== "ok") return authOnce;
      const tail = buildDynamicGoTail();
      if (!tail) return "timeout";
      return sendBounded(`${payloadBlock}${tail}`, false);
    }
  }

  // Authorize ONCE before streaming multi-batch payload, and ALWAYS run a fresh authorization + deadline check immediately before sending `GO`!
  if (payloadLines.length > 0) {
    const initialAuth = await checkAuth();
    if (initialAuth !== "ok") return initialAuth;
  }

  let buf = "";
  for (const line of payloadLines) {
    const next = `${line}${eol}`;
    if (buf.length > 0 && buf.length + next.length > maxBatchBytes) {
      const res = await sendBounded(buf, false);
      if (res !== "ok") return res;
      buf = "";
    }
    buf += next;
  }
  if (buf.length > 0) {
    const res = await sendBounded(buf, false);
    if (res !== "ok") return res;
  }
  if (hasTrailingGo) {
    if (hasDynamicDlBeforeGo) {
      const authBeforeGo = await checkAuth();
      if (authBeforeGo !== "ok") return authBeforeGo;
      const tail = buildDynamicGoTail();
      if (!tail) return "timeout";
      return sendBounded(tail, false);
    }
    return sendBounded(`GO${eol}`, true);
  }
  return "ok";
}

async function runVerifiedLaunchTerminal(
  api: ReturnType<typeof getPaseoClient>,
  state: ZeroInstallLocalState,
  name: string,
  command: string,
  args: string[],
  stdinInput?: string,
  authorize?: () => Promise<boolean>,
  resolveAfterAuth?: (
    remainingMs: number,
  ) => { command: string; args: string[]; stdinInput?: string } | null,
): Promise<
  | { status: "ok"; launchedTerm?: string }
  | { status: "pending" }
  | { status: "unauthorized" | "unsupported" | "timeout" | "blocked"; reason: string }
> {
  const deadline = monotonicNowMs() + VERIFIED_LAUNCH_TIMEOUT_MS;
  if (authorize) {
    const rem0 = deadline - monotonicNowMs();
    if (rem0 <= 0) return { status: "timeout", reason: "Timed out before starting verified desktop launcher" };
    const auth0 = await withTimeout(authorize().catch(() => false), rem0, "timeout" as const);
    if (auth0 === "timeout") return { status: "timeout", reason: "Timed out checking authorization before launch" };
    if (!auth0) return { status: "unauthorized", reason: "Desktop host authorization is no longer valid" };
  }
  const createRem = deadline - monotonicNowMs();
  if (createRem <= 0) {
    return { status: "timeout", reason: "Timed out before starting verified desktop launcher" };
  }
  let effectiveCommand = command;
  let effectiveArgs = args;
  let effectiveStdin = stdinInput;
  if (resolveAfterAuth) {
    const resolved = resolveAfterAuth(createRem);
    if (!resolved) {
      return {
        status: "timeout",
        reason: "Insufficient time remaining after authorization for verified desktop launch",
      };
    }
    effectiveCommand = resolved.command;
    effectiveArgs = resolved.args;
    effectiveStdin = resolved.stdinInput;
  }
  const handle = await createBoundedTerminal(
    api,
    {
      workspaceId: state.workspaceId,
      cwd: state.cwd,
      name,
      command: effectiveCommand,
      args: effectiveArgs,
      size: { rows: 64, cols: 512 },
    },
    createRem,
  );
  if (!handle) {
    return { status: "unsupported", reason: "Failed to start verified desktop launcher on desktop host" };
  }
  try {
    let stdinSent = !effectiveStdin;
    const sender = effectiveStdin ? resolveTerminalSender(handle) : null;
    if (effectiveStdin && !sender) {
      return {
        status: "unsupported",
        reason: "Desktop terminal does not support stdin input required for verified desktop launch",
      };
    }
    const parseLaunchStatus = (compact: string) => {
      const blocked = /===FP_LAUNCH_BLOCKED=([^=]+)===/i.exec(compact);
      if (blocked) {
        const code = blocked[1].toUpperCase();
        if (code === "LAUNCH_TIMEOUT") {
          return {
            status: "timeout" as const,
            reason: "Desktop host ran out of time before SSH handoff could complete",
          };
        }
        if (
          code === "NO_OBJECT_HANDOFF" ||
          code === "PATH_TOO_LONG" ||
          code === "NO_TERMINAL" ||
          code === "NO_SSH" ||
          code === "NO_FILE_MANAGER" ||
          code === "FILE_MANAGER_FAIL" ||
          code === "LAUNCH_FAIL" ||
          code === "UNSUPPORTED_ACTION" ||
          code === "SPAWN_FAIL" ||
          code === "SHELL_ERR" ||
          code === "COMPILE_FAIL" ||
          code === "NO_CS" ||
          code === "NO_FS" ||
          code === "NO_GO" ||
          code === "NO_ARGS" ||
          code === "HANDOFF_UNCONFIRMED" ||
          code === "LAUNCH_PENDING" ||
          code === "PORTAL_TIMEOUT" ||
          code.startsWith("SPAWN_EXIT:")
        ) {
          return {
            status: "unsupported" as const,
            reason:
              code === "PATH_TOO_LONG"
                ? "Target directory path exceeds the Windows working-directory length limit (PATH_TOO_LONG)"
                : `Desktop host cannot perform this action (${blocked[1]})`,
          };
        }
        return {
          status: "blocked" as const,
          reason: `Target changed or failed daemon-side launch revalidation (${blocked[1]})`,
        };
      }
      if (compact.includes("===FP_LAUNCH_OK===")) {
        const termMatch = /===FP_LAUNCH_TERM=([^=]+)===/i.exec(compact);
        return { status: "ok" as const, launchedTerm: termMatch?.[1]?.toUpperCase() };
      }
      if (compact.includes("===FP_LAUNCH_PENDING===")) {
        return { status: "pending" as const };
      }
      return null;
    };
    let lastSig = "";
    let unchangedPolls = 0;
    while (true) {
      const remaining = deadline - monotonicNowMs();
      if (remaining <= 0) break;
      const cap = await withTimeout(
        handle.capture({ stripAnsi: true }).catch(() => null),
        remaining,
        null,
      );
      if (cap && Array.isArray(cap.lines) && cap.lines.length > 0) {
        const compact = cap.lines.join("").replace(/\s+/g, "");
        const parsed = parseLaunchStatus(compact);
        if (parsed) return parsed;
        if (!stdinSent && effectiveStdin && sender && compact.includes("===FP_LAUNCH_READY===")) {
          const remAtReady = deadline - monotonicNowMs();
          const writeStatus = await writeChunkedStdinToTerminal(
            sender,
            effectiveStdin,
            state.os === "win32",
            deadline,
            authorize,
            remAtReady,
          );
          if (writeStatus === "unauthorized") {
            return { status: "unauthorized", reason: "Desktop host authorization revoked before launch dispatch" };
          }
          if (writeStatus === "timeout") {
            return { status: "timeout", reason: "Timed out sending verified launch parameters to desktop host" };
          }
          if (writeStatus === "failed") {
            return { status: "unsupported", reason: "Failed writing verified launch parameters to desktop host terminal" };
          }
          stdinSent = true;
          unchangedPolls = 0;
        }
        const sig = `${compact.length}:${compact.slice(-128)}`;
        if (sig !== lastSig) {
          lastSig = sig;
          unchangedPolls = 0;
        } else {
          unchangedPolls += 1;
        }
      } else {
        unchangedPolls += 1;
      }
      const afterWait = deadline - monotonicNowMs();
      if (afterWait <= 0) break;
      const stepDelay = POLL_BACKOFF_MS[Math.min(unchangedPolls, POLL_BACKOFF_MS.length - 1)];
      await delayMs(Math.min(stepDelay, afterWait));
    }
    const finalCap = await withTimeout(handle.capture({ stripAnsi: true }).catch(() => null), 120, null);
    if (finalCap && Array.isArray(finalCap.lines) && finalCap.lines.length > 0) {
      const parsedFinal = parseLaunchStatus(finalCap.lines.join("").replace(/\s+/g, ""));
      if (parsedFinal) return parsedFinal;
    }
    return { status: "timeout", reason: "Timed out waiting for daemon-side verified launch confirmation" };
  } finally {
    await withTimeout(handle.kill().catch(() => undefined), PROBE_KILL_TIMEOUT_MS, undefined);
  }
}

interface DaemonLaunchVerifyGuard {
  lexicalTarget: string;
  expectedCanonicalTarget: string;
  lexicalPrefix: string;
  expectedCanonicalPrefix: string;
  lexicalMountpoint: string | null;
  expectedCanonicalMountpoint: string | null;
  expectedKernelMountpoint: string | null;
  expectedGvfsUri: string | null;
  expectedLiveInstanceId: string | null;
  expectedMountSource: string | null;
  expectedMountFsType: string | null;
  expectedTargetDev: string | null;
  expectedTargetVolSerial: number | null;
  expectedTargetVolGuid: string | null;
}

function parseSftpUriScope(rawUri: string): { host: string; user: string; port: string; path: string } | null {
  const clean = sanitizeSftpUri(rawUri);
  if (!clean) return null;
  try {
    const u = new URL(clean);
    if (u.protocol !== "sftp:" || !u.hostname) return null;
    const decoded = decodeURIComponent(u.pathname || "/");
    const normPath = decoded.replace(/\/+/g, "/").replace(/\/+$/, "") || "/";
    return {
      host: u.hostname.toLowerCase(),
      user: u.username ? decodeURIComponent(u.username) : "",
      port: u.port || "22",
      path: normPath,
    };
  } catch {
    return null;
  }
}

function isSftpUriWithinRoot(candidateUri: string, rootUri: string): { within: boolean; atRoot: boolean } {
  const c = parseSftpUriScope(candidateUri);
  const r = parseSftpUriScope(rootUri);
  if (!c || !r) return { within: false, atRoot: false };
  if (c.host !== r.host || c.user !== r.user || c.port !== r.port) {
    return { within: false, atRoot: false };
  }
  if (c.path === r.path) return { within: true, atRoot: true };
  if (r.path === "/" ? c.path.startsWith("/") : c.path.startsWith(`${r.path}/`)) {
    return { within: true, atRoot: false };
  }
  return { within: false, atRoot: false };
}

function deriveParentSftpUri(rawUri: string): string | null {
  try {
    const parsed = new URL(rawUri);
    const trimmed = parsed.pathname.replace(/\/+$/, "");
    const lastSlash = trimmed.lastIndexOf("/");
    const parentPath = lastSlash > 0 ? trimmed.slice(0, lastSlash) : "/";
    const auth = parsed.username ? `${parsed.username}@` : "";
    const hostPart =
      parsed.hostname.includes(":") && !parsed.hostname.startsWith("[")
        ? `[${parsed.hostname}]`
        : parsed.hostname;
    const portPart = parsed.port ? `:${parsed.port}` : "";
    return sanitizeSftpUri(`${parsed.protocol}//${auth}${hostPart}${portPart}${parentPath}`);
  } catch {
    return null;
  }
}

async function spawnOnLocalDaemon(
  api: ReturnType<typeof getPaseoClient>,
  state: ZeroInstallLocalState,
  spec: {
    action: DesktopExecuteRequest["action"];
    localPath: string | null;
    remoteUri: string | null;
    remoteMountBaseUri?: string | null;
    isDirectory: boolean;
    terminalId?: string;
    verifyGuard?: DaemonLaunchVerifyGuard;
    authorize?: () => Promise<boolean>;
    sshTarget?: {
      host: string;
      user?: string | null;
      port?: number | null;
      remoteDir: string;
      remoteFlavor: PlatformFlavor;
      remoteShellFlavor: RemoteShellFlavor;
    };
  },
): Promise<
  | { status: "launched"; targetLabel: string; detail: string }
  | { status: "pending"; targetLabel: string; detail: string }
  | { status: "unauthorized" | "unsupported" | "timeout" | "blocked"; reason: string }
> {
  if (spec.action === "open-ssh-terminal" && spec.sshTarget) {
    const built = buildSshArgvClient({
      host: spec.sshTarget.host,
      user: spec.sshTarget.user,
      port: spec.sshTarget.port,
      remoteDir: spec.sshTarget.remoteDir,
      remoteFlavor: spec.sshTarget.remoteFlavor,
      remoteShellFlavor: spec.sshTarget.remoteShellFlavor,
      sshBin: state.os === "darwin" ? "/usr/bin/ssh" : "ssh",
    });

    if (state.os === "darwin") {
      const app = spec.terminalId === "iTerm" ? "iTerm" : "Terminal";
      const script =
        app === "iTerm"
          ? 'on run argv\nset cmd to item 1 of argv\ntell application "iTerm" to create window with default profile command cmd\nend run'
          : 'on run argv\nset cmd to item 1 of argv\ntell application "Terminal"\nactivate\ndo script cmd\nend tell\nend run';
      const cmdLine = built.argv.map((tok) => quotePosixSingleArg(tok)).join(" ");
      const runRes = await runVerifiedLaunchTerminal(
        api,
        state,
        "FilePort SSH",
        "/bin/sh",
        ["-c", MAC_SSH_TERM_SCRIPT, "fp-mac-ssh", app, script, cmdLine],
        undefined,
        spec.authorize,
      );
      if (runRes.status !== "ok") {
        if (runRes.status === "pending") {
          return { status: "pending", targetLabel: `${app} (SSH)`, detail: built.displayPreview };
        }
        return runRes.status === "blocked" ? { status: "unsupported", reason: runRes.reason } : runRes;
      }
      const acceptedApp = runRes.launchedTerm === "ITERM" ? "iTerm" : "Terminal";
      return { status: "launched", targetLabel: `${acceptedApp} (SSH)`, detail: built.displayPreview };
    }

    if (state.os === "win32") {
      const runRes = await runVerifiedLaunchTerminal(
        api,
        state,
        "FilePort SSH",
        WIN_PS_EXE,
        [],
        undefined,
        spec.authorize,
        (remainingMs) => {
          const handoffBudget = remainingMs - WIN_SSH_STDIN_POST_GO_RESERVE_MS;
          if (handoffBudget < WIN_SSH_MIN_HANDOFF_BUDGET_MS) {
            return null;
          }
          // Always use the READY -> DL=<relMs> -> GO stdin handshake on live Windows SSH launches so
          // PowerShell boot latency is measured on the caller's own clock BEFORE GO, and post-GO
          // FpShell + wt.exe + ssh.exe handoff runs purely on a monotonic Stopwatch (100% immune
          // to remote clock skew, NTP jumps, and relay READY delivery jitter!).
          const sshCmd = buildWindowsSshLaunchCommand(
            built.argv,
            spec.terminalId,
            MAX_WIN_VERIFY_CMDLINE_CHARS,
            Math.min(WIN_SSH_MAX_HANDOFF_BUDGET_MS, handoffBudget),
            true,
          );
          return {
            command: sshCmd.command,
            args: sshCmd.args,
            stdinInput: sshCmd.stdinInput || undefined,
          };
        },
      );
      if (runRes.status !== "ok") {
        if (runRes.status === "pending") {
          return { status: "pending", targetLabel: "Windows Terminal (SSH)", detail: built.displayPreview };
        }
        return runRes.status === "blocked" ? { status: "unsupported", reason: runRes.reason } : runRes;
      }
      const sshLabel = runRes.launchedTerm === "SSH" ? "OpenSSH (SSH)" : "Windows Terminal (SSH)";
      return { status: "launched", targetLabel: sshLabel, detail: built.displayPreview };
    }

    const runRes = await runVerifiedLaunchTerminal(
      api,
      state,
      "FilePort SSH",
      "/bin/sh",
      ["-c", LINUX_SSH_TERM_SCRIPT, "fp-ssh", spec.terminalId ?? "", ...built.argv.slice(1)],
      undefined,
      spec.authorize,
    );
    if (runRes.status !== "ok") {
      if (runRes.status === "pending") {
        return { status: "pending", targetLabel: "Terminal (SSH)", detail: built.displayPreview };
      }
      return runRes.status === "blocked" ? { status: "unsupported", reason: runRes.reason } : runRes;
    }
    return { status: "launched", targetLabel: "Terminal (SSH)", detail: built.displayPreview };
  }

  // Linux URI-only GVFS reveal / open-containing-folder / open-default (no local filesystem target path) —
  // verify live GVFS endpoint/export in the launcher, enforce export-root parent containment, and fall back to GIO!
  if (
    state.os === "linux" &&
    !spec.localPath &&
    spec.remoteUri &&
    (spec.action === "reveal" || spec.action === "open-containing-folder" || spec.action === "open-default")
  ) {
    const uri = sanitizeSftpUri(spec.remoteUri);
    const baseUri = spec.remoteMountBaseUri ? sanitizeSftpUri(spec.remoteMountBaseUri) : null;
    if (!uri || !baseUri) {
      return { status: "blocked", reason: "Missing Linux target path or verified GVFS SFTP mount root URI" };
    }
    const targetScope = isSftpUriWithinRoot(uri, baseUri);
    if (!targetScope.within) {
      return { status: "blocked", reason: "Target SFTP URI lies outside the selected GVFS mount export root" };
    }
    if (spec.action === "open-default") {
      const runRes = await runVerifiedLaunchTerminal(
        api,
        state,
        "FilePort Open",
        "/bin/sh",
        ["-c", LINUX_REVEAL_SCRIPT, "fp", "OpenUri", uri, baseUri, uri, uri],
        undefined,
        spec.authorize,
      );
      if (runRes.status === "pending") {
        return { status: "pending", targetLabel: "Default App", detail: uri };
      }
      if (runRes.status !== "ok") return runRes;
      return { status: "launched", targetLabel: "Default App", detail: uri };
    }
    let dispatchUri = uri;
    let fallbackDirUri = uri;
    let method: "ShowItems" | "ShowFolders" = "ShowItems";
    if (spec.action === "open-containing-folder") {
      method = "ShowFolders";
      if (!spec.isDirectory) {
        const parentClean = deriveParentSftpUri(uri);
        if (!parentClean || !isSftpUriWithinRoot(parentClean, baseUri).within) {
          return {
            status: "blocked",
            reason: "Refusing to open a parent folder outside the verified GVFS mount export root",
          };
        }
        dispatchUri = parentClean;
        fallbackDirUri = parentClean;
      }
    } else if (targetScope.atRoot) {
      // Target IS the GVFS export root: open verified root dir itself on directories, and NEVER open an
      // out-of-scope parent on a file that is itself the export root!
      if (!spec.isDirectory) {
        return {
          status: "blocked",
          reason: "Refusing to reveal a file at the GVFS export root whose parent lies outside the mount",
        };
      }
      method = "ShowFolders";
      dispatchUri = uri;
      fallbackDirUri = uri;
    } else if (!spec.isDirectory) {
      const parentClean = deriveParentSftpUri(uri);
      if (!parentClean || !isSftpUriWithinRoot(parentClean, baseUri).within) {
        return {
          status: "blocked",
          reason: "Refusing to reveal a file whose parent folder escapes the verified GVFS mount export root",
        };
      }
      fallbackDirUri = parentClean;
    }
    const runRes = await runVerifiedLaunchTerminal(
      api,
      state,
      "FilePort Reveal",
      "/bin/sh",
      ["-c", LINUX_REVEAL_SCRIPT, "fp", method, `[${JSON.stringify(dispatchUri)}]`, baseUri, fallbackDirUri, dispatchUri],
      undefined,
      spec.authorize,
    );
    if (runRes.status === "pending") {
      return { status: "pending", targetLabel: "Files", detail: dispatchUri };
    }
    if (runRes.status !== "ok") return runRes;
    return { status: "launched", targetLabel: "Files", detail: dispatchUri };
  }

  if (!spec.localPath || !spec.verifyGuard) {
    return { status: "blocked", reason: "Missing verified local launch guard for desktop target" };
  }

  const guard = spec.verifyGuard;
  const termName =
    spec.action === "open-default"
      ? "FilePort Open"
      : spec.action === "open-native-terminal"
        ? "FilePort Terminal"
        : "FilePort Reveal";

  if (state.os === "win32") {
    if (isUnsafeWindowsNamespace(spec.localPath)) {
      return { status: "blocked", reason: "Unsafe or missing Windows target path" };
    }
    const winPath = spec.localPath.replaceAll("/", "\\");
    const winDir = spec.isDirectory ? winPath : dirnameForFlavor(winPath, "win32");
    const launchCmd = buildWindowsVerifiedLaunchCommand({
      action: spec.action as "reveal" | "open-containing-folder" | "open-default" | "open-native-terminal",
      isDirectory: spec.isDirectory,
      terminalId: spec.terminalId,
      lexicalTarget: guard.lexicalTarget,
      expectedCanonicalTarget: guard.expectedCanonicalTarget,
      lexicalPrefix: guard.lexicalPrefix,
      expectedCanonicalPrefix: guard.expectedCanonicalPrefix,
      lexicalMountpoint: guard.lexicalMountpoint,
      expectedCanonicalMountpoint: guard.expectedCanonicalMountpoint,
      expectedTargetVolSerial: guard.expectedTargetVolSerial,
      expectedTargetVolGuid: guard.expectedTargetVolGuid,
      expectedMountSource: guard.expectedMountSource,
    });
    const runRes = await runVerifiedLaunchTerminal(
      api,
      state,
      termName,
      launchCmd.command,
      launchCmd.args,
      launchCmd.stdinInput || undefined,
      spec.authorize,
    );
    if (runRes.status === "pending") {
      return { status: "pending", targetLabel: "File Explorer", detail: winPath };
    }
    if (runRes.status !== "ok") return runRes;
    if (spec.action === "reveal" || spec.action === "open-containing-folder") {
      return { status: "launched", targetLabel: "File Explorer", detail: winPath };
    }
    if (spec.action === "open-default") {
      return { status: "launched", targetLabel: "Default App", detail: winPath };
    }
    const winTermLabel =
      runRes.launchedTerm === "WT"
        ? "Windows Terminal"
        : runRes.launchedTerm === "PS"
          ? "PowerShell"
          : spec.terminalId === "powershell"
            ? "PowerShell"
            : "Windows Terminal";
    return { status: "launched", targetLabel: winTermLabel, detail: winDir };
  }

  // macOS or Linux daemon-side verified launch (object-backed handoff + mount identity verified against open object!)
  const osKind = state.os === "darwin" ? "darwin" : "linux";
  const termChoice =
    osKind === "darwin"
      ? spec.terminalId === "iTerm"
        ? "iTerm"
        : "Terminal"
      : (spec.terminalId ?? "");
  const runRes = await runVerifiedLaunchTerminal(
    api,
    state,
    termName,
    "/bin/sh",
    [
      "-c",
      POSIX_VERIFIED_LAUNCH_SCRIPT,
      "fp-launch",
      osKind,
      spec.action,
      spec.isDirectory ? "1" : "0",
      termChoice,
      guard.lexicalTarget,
      guard.expectedCanonicalTarget,
      guard.lexicalPrefix,
      guard.expectedCanonicalPrefix,
      guard.lexicalMountpoint ?? "",
      guard.expectedCanonicalMountpoint ?? "",
      guard.expectedLiveInstanceId ?? "",
      guard.expectedMountSource ?? "",
      guard.expectedMountFsType ?? "",
      guard.expectedTargetDev ?? "",
      guard.expectedKernelMountpoint ?? "",
      guard.expectedGvfsUri ?? "",
    ],
    undefined,
    spec.authorize,
  );
  const targetDir = spec.isDirectory ? spec.localPath : dirnameForFlavor(spec.localPath, "posix");
  if (runRes.status === "pending") {
    const pendingLabel =
      spec.action === "open-default"
        ? "Default App"
        : osKind === "darwin"
          ? "Finder"
          : "Files";
    return {
      status: "pending",
      targetLabel: pendingLabel,
      detail: spec.action === "open-containing-folder" ? targetDir : spec.localPath,
    };
  }
  if (runRes.status !== "ok") return runRes;
  if (osKind === "darwin") {
    if (spec.action === "reveal" || spec.action === "open-containing-folder") {
      return { status: "launched", targetLabel: "Finder", detail: spec.localPath };
    }
    if (spec.action === "open-default") {
      return { status: "launched", targetLabel: "Default App", detail: spec.localPath };
    }
    return { status: "launched", targetLabel: termChoice, detail: targetDir };
  }
  if (spec.action === "reveal" || spec.action === "open-containing-folder") {
    return { status: "launched", targetLabel: "Files", detail: spec.localPath };
  }
  if (spec.action === "open-default") {
    return { status: "launched", targetLabel: "Default App", detail: spec.localPath };
  }
  return { status: "launched", targetLabel: "Terminal", detail: targetDir };
}

function takeMaxFittingWindowsSlice(
  items: readonly string[],
  buildForSlice: (slice: readonly string[]) => string,
  maxCmdChars = MAX_WIN_VERIFY_CMDLINE_CHARS,
): { count: number; script: string; encoded: string; cmdLength: number } | null {
  const emptyScript = buildForSlice([]);
  const emptyEncoded = encodePowerShellEncodedCommand(emptyScript);
  const emptyLen = WIN_PS_CMD_OVERHEAD + emptyEncoded.length;
  if (emptyLen > maxCmdChars) {
    return null;
  }
  if (items.length === 0) {
    return { count: 0, script: emptyScript, encoded: emptyEncoded, cmdLength: emptyLen };
  }
  // Fast path: check if all items fit in one command.
  const fullScript = buildForSlice(items);
  const fullEncoded = encodePowerShellEncodedCommand(fullScript);
  const fullLen = WIN_PS_CMD_OVERHEAD + fullEncoded.length;
  if (fullLen <= maxCmdChars) {
    return { count: items.length, script: fullScript, encoded: fullEncoded, cmdLength: fullLen };
  }
  // Binary search largest prefix that stays within `maxCmdChars`.
  let lo = 0;
  let hi = items.length - 1;
  let best = { count: 0, script: emptyScript, encoded: emptyEncoded, cmdLength: emptyLen };
  while (lo <= hi) {
    const mid = Math.floor((lo + hi + 1) / 2);
    if (mid === 0) break;
    const sc = buildForSlice(items.slice(0, mid));
    const enc = encodePowerShellEncodedCommand(sc);
    const len = WIN_PS_CMD_OVERHEAD + enc.length;
    if (len <= maxCmdChars) {
      best = { count: mid, script: sc, encoded: enc, cmdLength: len };
      lo = mid;
      if (lo === hi) break;
    } else {
      hi = mid - 1;
    }
  }
  return best;
}

export interface WindowsCanonicalVerifyCommand {
  phase: "primary" | "snapshot" | "path" | "batch" | "stdin" | "stdin_batch";
  role?: "target" | "prefix" | "mountpoint";
  command: string;
  args: string[];
  script: string;
  cmdLength: number;
  mountpoints: string[];
  stdinInput?: string;
}

/**
 * Builds bounded Windows PowerShell verification command(s) whose encoded command-line length
 * stays strictly under `maxCmdChars` (default 24,000 << Windows 32,767 CreateProcess limit):
 * 1. Fast combined `primary` step when short paths fit.
 * 2. Separate fixed-size `snapshot` + per-path `path` steps + `batch` steps when combined required paths are long.
 * 3. Fixed-size `stdin` / `stdin_batch` verifier (constant command-line length, zero embedded paths) when any path
 *    is too long for inline `-EncodedCommand` (or when `preferFixedSizeStdin` is requested)!
 */
export function buildWindowsCanonicalVerifyPlan(
  input: {
    targetPath: string;
    prefixPath: string;
    mountpointPath: string | null;
    candidateMountpoints: readonly string[];
    preferFixedSizeStdin?: boolean;
  },
  maxCmdChars = MAX_WIN_VERIFY_CMDLINE_CHARS,
): WindowsCanonicalVerifyCommand[] | null {
  const uniqueExtras = [...new Set(input.candidateMountpoints.filter((m) => Boolean(m && m.trim())))];

  const appendExtraBatches = (commands: WindowsCanonicalVerifyCommand[], startIdx: number): boolean => {
    let idx = startIdx;
    while (idx < uniqueExtras.length) {
      const remaining = uniqueExtras.slice(idx);
      const batch = takeMaxFittingWindowsSlice(remaining, (slice) => buildWindowsVerifyBatchScript(slice), maxCmdChars);
      if (batch && batch.count > 0) {
        commands.push({
          phase: "batch",
          command: WIN_PS_EXE,
          args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", batch.encoded],
          script: batch.script,
          cmdLength: batch.cmdLength,
          mountpoints: remaining.slice(0, batch.count),
        });
        idx += batch.count;
      } else {
        // Fallback to fixed-size stdin batch for any extra mountpoint too long for inline `-EncodedCommand`.
        const stdinBatch = buildWindowsFixedSizeStdinBatchCommand(remaining);
        if (stdinBatch.cmdLength > maxCmdChars) return false;
        commands.push(stdinBatch);
        idx = uniqueExtras.length;
      }
    }
    return true;
  };

  if (input.preferFixedSizeStdin) {
    const stdinCmd = buildWindowsFixedSizeStdinVerifyCommand({
      targetPath: input.targetPath,
      prefixPath: input.prefixPath,
      mountpointPath: input.mountpointPath,
      extraMountpoints: uniqueExtras,
    });
    return stdinCmd.cmdLength <= maxCmdChars ? [stdinCmd] : null;
  }

  const primary = takeMaxFittingWindowsSlice(
    uniqueExtras,
    (slice) =>
      buildWindowsVerifyPhase1Script({
        targetPath: input.targetPath,
        prefixPath: input.prefixPath,
        mountpointPath: input.mountpointPath,
        extraMountpoints: slice,
      }),
    maxCmdChars,
  );
  if (primary) {
    const commands: WindowsCanonicalVerifyCommand[] = [
      {
        phase: "primary",
        command: WIN_PS_EXE,
        args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", primary.encoded],
        script: primary.script,
        cmdLength: primary.cmdLength,
        mountpoints: uniqueExtras.slice(0, primary.count),
      },
    ];
    return appendExtraBatches(commands, primary.count) ? commands : null;
  }

  // Required paths exceeded combined primary budget -> send snapshot + required paths separately!
  const snapScript = buildWindowsVerifySnapshotScript();
  const snapEncoded = encodePowerShellEncodedCommand(snapScript);
  const snapLen = WIN_PS_CMD_OVERHEAD + snapEncoded.length;
  const requiredDefs: Array<{ role: "target" | "prefix" | "mountpoint"; path: string; checkMount: boolean }> = [
    { role: "target", path: input.targetPath, checkMount: false },
    { role: "prefix", path: input.prefixPath, checkMount: false },
    ...(input.mountpointPath ? [{ role: "mountpoint" as const, path: input.mountpointPath, checkMount: true }] : []),
  ];
  const splitCommands: WindowsCanonicalVerifyCommand[] = [
    {
      phase: "snapshot",
      command: WIN_PS_EXE,
      args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", snapEncoded],
      script: snapScript,
      cmdLength: snapLen,
      mountpoints: [],
    },
  ];
  let splitFits = snapLen <= maxCmdChars;
  if (splitFits) {
    for (const def of requiredDefs) {
      const pScript = buildWindowsVerifySinglePathScript(def.path, def.checkMount, def.role === "target");
      const pEncoded = encodePowerShellEncodedCommand(pScript);
      const pLen = WIN_PS_CMD_OVERHEAD + pEncoded.length;
      if (pLen > maxCmdChars) {
        splitFits = false;
        break;
      }
      splitCommands.push({
        phase: "path",
        role: def.role,
        command: WIN_PS_EXE,
        args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", pEncoded],
        script: pScript,
        cmdLength: pLen,
        mountpoints: [],
      });
    }
  }
  if (splitFits && appendExtraBatches(splitCommands, 0)) {
    return splitCommands;
  }

  // Any single required path is too long for inline `-EncodedCommand` -> use fixed-size stdin verifier!
  const stdinCmd = buildWindowsFixedSizeStdinVerifyCommand({
    targetPath: input.targetPath,
    prefixPath: input.prefixPath,
    mountpointPath: input.mountpointPath,
    extraMountpoints: uniqueExtras,
  });
  return stdinCmd.cmdLength <= maxCmdChars ? [stdinCmd] : null;
}

function normalizeLocalPathForMountCheck(rawPath: string, flavor: PlatformFlavor): string | null {
  if (!rawPath) return null;
  if (flavor === "win32") {
    const trimmed = rawPath.trim();
    if (!trimmed) return null;
    if (isUnsafeWindowsNamespace(trimmed)) return null;
    const fwd = trimmed.replaceAll("\\", "/");
    if (/^[a-zA-Z]:/.test(fwd)) {
      const drive = fwd.slice(0, 2).toLowerCase();
      const rest = fwd.slice(2);
      const parts: string[] = [];
      for (const seg of rest.split("/")) {
        if (!seg || seg === ".") continue;
        if (seg === "..") {
          if (parts.length > 0) parts.pop();
          continue;
        }
        parts.push(seg.toLowerCase());
      }
      return parts.length === 0 ? `${drive}/` : `${drive}/${parts.join("/")}`;
    }
    if (fwd.startsWith("//")) {
      const rawSegs = fwd.slice(2).split("/").filter((s) => s.length > 0);
      if (rawSegs.length < 2) return null;
      const host = rawSegs[0].toLowerCase();
      const share = rawSegs[1].toLowerCase();
      const parts: string[] = [];
      for (const seg of rawSegs.slice(2)) {
        if (seg === ".") continue;
        if (seg === "..") {
          if (parts.length > 0) parts.pop();
          continue;
        }
        parts.push(seg.toLowerCase());
      }
      return parts.length === 0 ? `//${host}/${share}` : `//${host}/${share}/${parts.join("/")}`;
    }
    return null;
  }
  // Preserve exact POSIX path bytes (including significant trailing newlines or spaces in filenames!).
  if (!rawPath.startsWith("/")) return null;
  const parts: string[] = [];
  for (const seg of rawPath.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (parts.length > 0) parts.pop();
      continue;
    }
    parts.push(seg);
  }
  return parts.length === 0 ? "/" : `/${parts.join("/")}`;
}

function isNormalizedPathWithin(parentNorm: string, targetNorm: string): boolean {
  if (parentNorm === targetNorm) return true;
  if (parentNorm === "/") return targetNorm.startsWith("/");
  if (parentNorm.endsWith("/")) return targetNorm.startsWith(parentNorm);
  return targetNorm.startsWith(`${parentNorm}/`);
}

function verifyEffectiveMountForTarget(input: {
  localTargetPath: string;
  flavor: PlatformFlavor;
  mounts: readonly DiscoveredMount[];
  allMountTopology: readonly LocalOsTopologyEntry[];
  expectedMountId?: string | null;
  expectedLiveInstanceId?: string | null;
  expectedLocalPrefix?: string | null;
}): { ok: boolean; reason: string | null } {
  const normTarget = normalizeLocalPathForMountCheck(input.localTargetPath, input.flavor);
  if (!normTarget) {
    return { ok: false, reason: "Invalid or unsafe local launch target path" };
  }
  const normExpectedPrefix = input.expectedLocalPrefix
    ? normalizeLocalPathForMountCheck(input.expectedLocalPrefix, input.flavor)
    : null;
  if (input.expectedLocalPrefix && (!normExpectedPrefix || !isNormalizedPathWithin(normExpectedPrefix, normTarget))) {
    return { ok: false, reason: "Resolved launch target escapes the expected local mount prefix" };
  }

  const targetCovering: Array<{ mount: DiscoveredMount; norm: string }> = [];
  for (const mnt of input.mounts) {
    if (!mnt.localMountpoint) continue;
    const normMnt = normalizeLocalPathForMountCheck(mnt.localMountpoint, input.flavor);
    if (!normMnt) continue;
    if (isNormalizedPathWithin(normMnt, normTarget)) {
      targetCovering.push({ mount: mnt, norm: normMnt });
    }
  }
  targetCovering.sort((a, b) => b.norm.length - a.norm.length);

  if (input.expectedMountId) {
    const winner = targetCovering[0];
    if (!winner) {
      return {
        ok: false,
        reason: "Bound mount identity is offline or was remapped to a different share",
      };
    }
    const tiedWinners = targetCovering.filter((c) => c.norm === winner.norm);
    if (tiedWinners.length > 1) {
      return {
        ok: false,
        reason: "Multiple mounts occupy the same mountpoint; ambiguous overmount rejected",
      };
    }
    if (!doesDiscoveredMountMatchIdentity(winner.mount, input.expectedMountId)) {
      return {
        ok: false,
        reason: "Target path is covered by a different or nested filesystem mount than expected",
      };
    }
    if (input.expectedLiveInstanceId && winner.mount.liveInstanceId !== input.expectedLiveInstanceId) {
      return {
        ok: false,
        reason: "Expected mount instance was remounted or its OS instance identity changed",
      };
    }
    let samePathTopoCount = 0;
    for (const entry of input.allMountTopology) {
      const topoNorm = normalizeLocalPathForMountCheck(entry.mountpoint, input.flavor);
      if (!topoNorm || !isNormalizedPathWithin(topoNorm, normTarget)) continue;
      if (topoNorm.length > winner.norm.length) {
        return {
          ok: false,
          reason: `Target path is shadowed by a nested OS mountpoint (${entry.fsType}) beneath the expected share`,
        };
      }
      if (topoNorm === winner.norm) {
        samePathTopoCount += 1;
        if (samePathTopoCount > 1) {
          return {
            ok: false,
            reason: "Expected mountpoint is overmounted by another OS filesystem at the exact same path",
          };
        }
        if (
          winner.mount.liveInstanceId &&
          entry.liveInstanceId &&
          entry.liveInstanceId !== winner.mount.liveInstanceId
        ) {
          return {
            ok: false,
            reason: "Expected mountpoint is overmounted by another OS filesystem instance",
          };
        }
        if (
          entry.fsType &&
          winner.mount.fsType &&
          entry.fsType.toLowerCase() !== winner.mount.fsType.toLowerCase()
        ) {
          return {
            ok: false,
            reason: `Expected mountpoint filesystem type changed (${entry.fsType} !== ${winner.mount.fsType})`,
          };
        }
      }
    }
    return { ok: true, reason: null };
  }

  // Manual mapping without a bound `mountIdentity`: still reject any nested mount or overmount beneath `localPrefix`!
  const prefixCovering: Array<{ mount: DiscoveredMount; norm: string }> = [];
  if (normExpectedPrefix) {
    for (const mnt of input.mounts) {
      if (!mnt.localMountpoint) continue;
      const normMnt = normalizeLocalPathForMountCheck(mnt.localMountpoint, input.flavor);
      if (!normMnt) continue;
      if (isNormalizedPathWithin(normMnt, normExpectedPrefix)) {
        prefixCovering.push({ mount: mnt, norm: normMnt });
      }
    }
    prefixCovering.sort((a, b) => b.norm.length - a.norm.length);
  }
  const targetWinner = targetCovering[0] ?? null;
  const prefixWinner = prefixCovering[0] ?? null;
  if (targetWinner) {
    if (targetCovering.filter((c) => c.norm === targetWinner.norm).length > 1) {
      return {
        ok: false,
        reason: "Multiple mounts occupy the same mountpoint; ambiguous overmount rejected",
      };
    }
    if (normExpectedPrefix && targetWinner.norm.length > normExpectedPrefix.length) {
      return {
        ok: false,
        reason: "Target path is covered by a nested filesystem mount beneath the mapped prefix",
      };
    }
    if (prefixWinner && targetWinner.mount.mountId !== prefixWinner.mount.mountId) {
      return {
        ok: false,
        reason: "Target path is covered by a different filesystem mount than the mapped prefix",
      };
    }
  }
  let prefixTopoBestLen = 0;
  if (normExpectedPrefix) {
    for (const entry of input.allMountTopology) {
      const topoNorm = normalizeLocalPathForMountCheck(entry.mountpoint, input.flavor);
      if (topoNorm && isNormalizedPathWithin(topoNorm, normExpectedPrefix) && topoNorm.length > prefixTopoBestLen) {
        prefixTopoBestLen = topoNorm.length;
      }
    }
  }
  const boundaryLen = Math.max(normExpectedPrefix?.length ?? 0, prefixTopoBestLen, prefixWinner?.norm.length ?? 0);
  let samePrefixMountTopoCount = 0;
  for (const entry of input.allMountTopology) {
    const topoNorm = normalizeLocalPathForMountCheck(entry.mountpoint, input.flavor);
    if (!topoNorm || !isNormalizedPathWithin(topoNorm, normTarget)) continue;
    if (topoNorm.length > boundaryLen) {
      return {
        ok: false,
        reason: `Target path is shadowed by a nested OS mountpoint (${entry.fsType}) beneath the mapped prefix`,
      };
    }
    if (prefixWinner && topoNorm === prefixWinner.norm) {
      samePrefixMountTopoCount += 1;
      if (samePrefixMountTopoCount > 1) {
        return {
          ok: false,
          reason: "Mapped mountpoint is overmounted by another OS filesystem at the exact same path",
        };
      }
    }
  }
  return { ok: true, reason: null };
}

function createZeroInstallBridge(
  state: Omit<ZeroInstallLocalState, "autoBridge" | "explicitBridge">,
  refreshProbe: (
    authorize?: () => Promise<boolean>,
    options?: { force?: boolean; minFreshMs?: number },
  ) => Promise<boolean>,
): ZeroInstallLocalState {
  const fullState = state as ZeroInstallLocalState;

  const buildSnapshot = (): DesktopInfoSnapshot => ({
    capabilities: buildCapabilitiesFromState(fullState),
    selfServerId: fullState.localServerId,
    connectedHosts: fullState.connectedHosts,
  });

  const resolveCandidatesSync = (req: DesktopExecuteRequest): {
    status: "matched" | "ambiguous" | "unbound" | "unavailable";
    localPath: string | null;
    remoteUri: string | null;
    matchedMapping?: MountMapping;
    matchedMount?: DiscoveredMount;
    sshTarget?: {
      host: string;
      user?: string | null;
      port?: number | null;
      remoteDir: string;
      remoteFlavor: PlatformFlavor;
      remoteShellFlavor: RemoteShellFlavor;
    };
    candidates: DesktopCandidate[];
    reason: string | null;
  } => {
    const remoteFlavor: PlatformFlavor = req.remoteFlavor ?? "posix";
    const remoteHostId = req.remoteHostId ?? "";
    const remotePath = req.remotePath ?? "";
    if (!remoteHostId || !remotePath || !isAbsolutePathForFlavor(remotePath, remoteFlavor)) {
      return {
        status: "unavailable",
        localPath: null,
        remoteUri: null,
        candidates: [],
        reason: "Remote host ID and valid absolute target path are required",
      };
    }

    const hostEntry = fullState.connectedHosts.find((h) => h.serverId === remoteHostId);
    const liveRegistryPresent = hasPaseoDaemonRegistry();
    const liveRegistryEndpoint = liveRegistryPresent ? (readPaseoHostEndpoints().get(remoteHostId) ?? null) : null;
    const remoteEndpoint = liveRegistryPresent
      ? liveRegistryEndpoint
      : getEffectiveHostEndpointMeta(remoteHostId);
    const peerInfo = hostInspectCache.get(fullState.localServerId);
    const peerDataFresh = Boolean(
      peerInfo?.hostsListOk &&
        peerInfo.peersAtMs !== undefined &&
        Date.now() - peerInfo.peersAtMs < HOST_CACHE_TTL_MS,
    );
    const freshPeerHint = peerDataFresh ? hostEntry?.targetDescription : undefined;
    // Treat an authoritative registry profile with NO SSH endpoint as explicit absence (never fall back to stale req/peer SSH hints!).
    const validSshHint =
      liveRegistryPresent && liveRegistryEndpoint !== null
        ? pickValidSshTargetHint(liveRegistryEndpoint.sshTargetHint)
        : req.sshTargetAuthoritative === true
          ? pickValidSshTargetHint(req.sshTargetHint)
          : pickValidSshTargetHint(remoteEndpoint?.sshTargetHint, req.sshTargetHint, freshPeerHint);
    const parsedHint = parseSshTargetHint(validSshHint);

    // Keep SSH destination hosts strictly separate from direct-TCP/configured mount addresses!
    const sshSeedHosts: Array<string | null | undefined> = [req.remoteHostName, parsedHint?.host];
    if (req.remoteHostName) {
      sshSeedHosts.push(stripMdnsSuffix(req.remoteHostName));
    }
    const sshCandidateHosts = expandCandidateSshHosts(sshSeedHosts, fullState.sshAliases);
    const hasHostInSet = (set: Set<string>, host: string | null | undefined): boolean => {
      if (!host) return false;
      const lower = host.trim().toLowerCase();
      return set.has(lower) || set.has(stripMdnsSuffix(lower));
    };
    const sshHostMatches = (mountHost: string | null): boolean => hasHostInSet(sshCandidateHosts, mountHost);

    // When authoritative live registry is present, NEVER union stale request addresses with current registry addresses!
    const effectiveMountAddresses = liveRegistryPresent
      ? (liveRegistryEndpoint?.addresses ?? [])
      : remoteEndpoint && remoteEndpoint.addresses.length > 0
        ? remoteEndpoint.addresses
        : (req.remoteAddresses ?? []);
    const mountSeedHosts: Array<string | null | undefined> = [...sshSeedHosts];
    for (const addr of effectiveMountAddresses) {
      mountSeedHosts.push(addr, stripMdnsSuffix(addr));
    }
    const candidateHosts = expandCandidateSshHosts(mountSeedHosts, fullState.sshAliases);
    const mountHostMatches = (mountHost: string | null): boolean => hasHostInSet(candidateHosts, mountHost);

    // 1. Check desktop-scoped client-saved custom mappings (`local-mappings:v1`) first (0ms in-memory).
    //    Auto-generated mappings (`map-auto-*`) are revalidated against live mounts (BOTH mountIdentity AND mountpoint)
    //    and current endpoints so remounted shares or endpoint replacement never open stale destinations!
    const mappings = readClientMappingsForDesktop(fullState.localServerId).mappings.filter(
      (m) => m.enabled && m.remoteHostId === remoteHostId,
    );
    const hintHostSet = parsedHint ? expandCandidateSshHosts([parsedHint.host], fullState.sshAliases) : null;
    const matchedMappings: Array<{ mapping: MountMapping; localPath: string; depth: number }> = [];
    for (const mapping of mappings) {
      if (req.preferredMappingId && mapping.id !== req.preferredMappingId) continue;
      if (req.action === "open-ssh-terminal") {
        // Skip mappings without a valid SSH destination so verified SSH hints or live SSH mounts can resolve!
        if (!mapping.sshHost || !isSafeSshHost(mapping.sshHost)) continue;
        if (mapping.id.startsWith("map-auto-")) {
          const hintHostMismatch = hintHostSet !== null && !hasHostInSet(hintHostSet, mapping.sshHost);
          const hintUserMismatch = Boolean(
            parsedHint?.user && (mapping.sshUser?.trim() || "") !== parsedHint.user,
          );
          const expectedHintPort = parsedHint
            ? resolveEffectiveSshPortForHost(parsedHint.host, parsedHint.port, fullState.sshAliases)
            : null;
          const hintPortMismatch =
            expectedHintPort !== null && (mapping.sshPort ?? 22) !== expectedHintPort;
          const hostNotCurrent = !sshHostMatches(mapping.sshHost);
          if (hintHostMismatch || hintUserMismatch || hintPortMismatch || hostNotCurrent) {
            continue;
          }
          if (!parsedHint) {
            // With NO current SSH hint, accept auto-generated SSH destinations ONLY when corroborated
            // by a matching live SSH mount (`sshfs`/`sftp`/`fuse-t`) — never an SMB/NFS mount!
            const mappingHostSet = expandCandidateSshHosts([mapping.sshHost], fullState.sshAliases);
            const hasCorroboratingSshMount = fullState.mounts.some((mnt) => {
              if (!isSshMountProtocol(mnt.protocol)) {
                return false;
              }
              if (!sshHostMatches(mnt.remoteHost) || !hasHostInSet(mappingHostSet, mnt.remoteHost)) {
                return false;
              }
              if (mnt.remoteUser && mapping.sshUser && mnt.remoteUser.trim() !== mapping.sshUser.trim()) {
                return false;
              }
              if (
                (mapping.sshPort ?? 22) !==
                resolveEffectiveSshPortForHost(mnt.remoteHost, mnt.remotePort, fullState.sshAliases)
              ) {
                return false;
              }
              return true;
            });
            if (!hasCorroboratingSshMount) {
              continue;
            }
          }
        }
      } else if (mapping.id.startsWith("map-auto-")) {
        const normLocal = normalizeLocalPrefixKey(mapping.localPrefix);
        const liveMount = fullState.mounts.find((mnt) => {
          if (!mnt.localMountpoint || normalizeLocalPrefixKey(mnt.localMountpoint) !== normLocal) {
            return false;
          }
          return mapping.mountIdentity ? doesDiscoveredMountMatchIdentity(mnt, mapping.mountIdentity) : true;
        });
        if (
          !liveMount ||
          !mountHostMatches(liveMount.remoteHost) ||
          !isSshMountPortCompatible(liveMount, parsedHint, fullState.sshAliases) ||
          (isSshMountProtocol(liveMount.protocol) &&
            mapping.sshPort !== null &&
            mapping.sshPort !== undefined &&
            mapping.sshPort !==
              resolveEffectiveSshPortForHost(liveMount.remoteHost, liveMount.remotePort, fullState.sshAliases)) ||
          !isAutoMappingExportCompatible(liveMount, mapping.remotePrefix, {
            remotePath,
            remoteHomePath: req.remoteHomePath,
            sshUser: parsedHint?.user ?? liveMount.remoteUser,
            remoteFlavor,
          })
        ) {
          continue;
        }
      }
      const m = matchRemotePrefix(mapping.remotePrefix, remotePath, remoteFlavor, fullState.pathFlavor);
      if (!m.matched) continue;
      matchedMappings.push({
        mapping,
        localPath: joinPathForFlavor(mapping.localPrefix, m.relativeSegments, fullState.pathFlavor),
        depth: m.prefixDepth,
      });
    }

    if (matchedMappings.length > 0) {
      matchedMappings.sort((a, b) => b.depth - a.depth);
      const topDepth = matchedMappings[0].depth;
      const tied = matchedMappings.filter((item) => item.depth === topDepth);
      const toCandidates = (): DesktopCandidate[] =>
        tied.map((item) => ({
          source: "mapping",
          label: `${item.mapping.remoteHostLabel} (${item.mapping.localPrefix})`,
          localPath: item.localPath,
          protocol: item.mapping.protocol,
          mappingId: item.mapping.id,
        }));

      if (tied.length > 1 && !req.preferredLocalPath) {
        return {
          status: "ambiguous",
          localPath: null,
          remoteUri: null,
          candidates: toCandidates(),
          reason: "Multiple local mount mappings match this remote path; choose one",
        };
      }
      const chosen = req.preferredLocalPath
        ? tied.find((t) => t.localPath === req.preferredLocalPath)
        : tied[0];
      if (!chosen) {
        return {
          status: "ambiguous",
          localPath: null,
          remoteUri: null,
          candidates: toCandidates(),
          reason: "Selected mount candidate is no longer available",
        };
      }
      if (req.action === "open-ssh-terminal") {
        // Non-SSH mappings were already filtered out above, so `chosen.mapping.sshHost` is guaranteed safe.
        const remoteDir =
          req.remoteParentDir && isAbsolutePathForFlavor(req.remoteParentDir, remoteFlavor)
            ? req.remoteParentDir
            : remotePath;
        return {
          status: "matched",
          localPath: null,
          remoteUri: null,
          sshTarget: {
            host: chosen.mapping.sshHost!,
            user: chosen.mapping.sshUser,
            port: chosen.mapping.sshPort,
            remoteDir,
            remoteFlavor,
            remoteShellFlavor: chosen.mapping.remoteShellFlavor ?? "posix",
          },
          candidates: [],
          reason: null,
        };
      }
      return {
        status: "matched",
        localPath: chosen.localPath,
        remoteUri: null,
        matchedMapping: chosen.mapping,
        candidates: [],
        reason: null,
      };
    }

    // 2. Direct SSH terminal fallback (requires actual SSH hint or live SSHFS/SFTP/FUSE-T mount — never remoteHostName or directTcp!).
    // Require compatibility with any explicit hint user/port before borrowing parameters, and prefer exact SSH alias!
    if (req.action === "open-ssh-terminal") {
      const sshMounts = fullState.mounts.filter(
        (m) => m.protocol === "sshfs" || m.protocol === "sftp" || m.protocol === "fuse-t",
      );
      const matchingSshMount = parsedHint?.host
        ? null
        : (sshMounts.find((m) => sshHostMatches(m.remoteHost)) ?? null);
      const sshHost = parsedHint?.host ?? matchingSshMount?.remoteHost ?? null;
      if (sshHost && isSafeSshHost(sshHost)) {
        const chosenHostSet = expandCandidateSshHosts([sshHost], fullState.sshAliases);
        const compatibleMounts = sshMounts.filter((m) => {
          if (!hasHostInSet(chosenHostSet, m.remoteHost)) return false;
          if (parsedHint?.user && (!m.remoteUser || m.remoteUser.trim() !== parsedHint.user.trim())) {
            return false;
          }
          if (
            parsedHint?.port !== undefined &&
            (m.remotePort === null || m.remotePort === undefined || m.remotePort !== parsedHint.port)
          ) {
            return false;
          }
          return true;
        });
        const fallbackEndpoint = resolveFallbackSshEndpoint({
          sshHost,
          hintUser: parsedHint?.user ?? null,
          hintPort: parsedHint?.port ?? null,
          sshAliases: fullState.sshAliases,
          compatibleMounts,
        });
        const remoteDir =
          req.remoteParentDir && isAbsolutePathForFlavor(req.remoteParentDir, remoteFlavor)
            ? req.remoteParentDir
            : remotePath;
        return {
          status: "matched",
          localPath: null,
          remoteUri: null,
          sshTarget: {
            host: sshHost,
            user: fallbackEndpoint.user,
            port: fallbackEndpoint.port,
            remoteDir,
            remoteFlavor,
            remoteShellFlavor: req.remoteShellFlavor ?? (remoteFlavor === "posix" ? "posix" : "unknown"),
          },
          candidates: [],
          reason: null,
        };
      }
      return {
        status: "unbound",
        localPath: null,
        remoteUri: null,
        candidates: [],
        reason: "No SSH host target found for this remote workspace",
      };
    }

    // 3. Zero-config automatic mount matching against pre-warmed local mounts.
    const autoMatches: Array<{
      candidate: DesktopCandidate;
      mount: DiscoveredMount;
      localPath: string | null;
      remoteUri: string | null;
      supportsPosixCwd: boolean;
      depth: number;
    }> = [];

    if (candidateHosts.size > 0) {
      const requiresLocalFsMount =
        req.action === "open-native-terminal" || (req.action === "open-default" && fullState.os !== "linux");
      for (const mount of fullState.mounts) {
        if (
          requiresLocalFsMount &&
          (!mount.localMountpoint || (req.action === "open-native-terminal" && !mount.supportsPosixCwd))
        ) {
          continue;
        }
        if (!mountHostMatches(mount.remoteHost)) continue;
        if (!isSshMountPortCompatible(mount, parsedHint, fullState.sshAliases)) continue;
        const inferred = inferMountRemotePrefixes(mount, {
          remotePath,
          remoteHomePath: req.remoteHomePath,
          sshUser: parsedHint?.user ?? mount.remoteUser,
          remoteFlavor,
        });
        const prefixesToTry = inferred.filter(
          (cand) => cand.confidence === "exact" || !mount.remotePrefix,
        );
        for (const cand of prefixesToTry) {
          const m = matchRemotePrefix(cand.remotePrefix, remotePath, remoteFlavor, fullState.pathFlavor);
          if (!m.matched) continue;
          if (mount.localMountpoint) {
            const localPath = joinPathForFlavor(mount.localMountpoint, m.relativeSegments, fullState.pathFlavor);
            autoMatches.push({
              candidate: {
                source: "auto-mount",
                label: `${mount.protocol.toUpperCase()} · ${mount.remoteUser ? `${mount.remoteUser}@` : ""}${mount.localMountpoint}`,
                localPath,
                protocol: mount.protocol,
                mappingId: null,
              },
              mount,
              localPath,
              remoteUri: null,
              supportsPosixCwd: mount.supportsPosixCwd,
              depth: m.prefixDepth,
            });
            break;
          } else if (mount.remoteUri) {
            const baseClean = sanitizeSftpUri(mount.remoteUri);
            if (!baseClean) continue;
            const tail = m.relativeSegments.map(encodeURIComponent).join("/");
            const uriTarget = tail ? `${baseClean.replace(/\/+$/, "")}/${tail}` : baseClean;
            autoMatches.push({
              candidate: {
                source: "auto-mount",
                label: `${mount.protocol.toUpperCase()} · ${baseClean}`,
                localPath: uriTarget,
                protocol: mount.protocol,
                mappingId: null,
              },
              mount,
              localPath: null,
              remoteUri: uriTarget,
              supportsPosixCwd: false,
              depth: m.prefixDepth,
            });
            break;
          }
        }
      }
    }

    if (autoMatches.length === 0) {
      return {
        status: "unbound",
        localPath: null,
        remoteUri: null,
        candidates: [],
        reason: "No active local mount matched this remote path. Mount via SSHFS/SMB/NFS or bind a local folder.",
      };
    }

    autoMatches.sort((a, b) => b.depth - a.depth);
    if (autoMatches.length > 1 && !req.preferredLocalPath) {
      return {
        status: "ambiguous",
        localPath: null,
        remoteUri: null,
        candidates: autoMatches.map((a) => a.candidate),
        reason: "Multiple local mounts match this remote path; select one",
      };
    }
    const chosen = req.preferredLocalPath
      ? autoMatches.find((a) => a.candidate.localPath === req.preferredLocalPath)
      : autoMatches[0];
    if (!chosen) {
      return {
        status: "ambiguous",
        localPath: null,
        remoteUri: null,
        candidates: autoMatches.map((a) => a.candidate),
        reason: "Selected local mount candidate is no longer available",
      };
    }
    if (
      (req.action === "open-native-terminal" || (req.action === "open-default" && fullState.os !== "linux")) &&
      !chosen.localPath
    ) {
      return {
        status: "unavailable",
        localPath: null,
        remoteUri: chosen.remoteUri,
        candidates: [chosen.candidate],
        reason: "GVFS URI mount supports file-manager reveal and GIO open, but not direct local filesystem launch",
      };
    }
    return {
      status: "matched",
      localPath: chosen.localPath,
      remoteUri: chosen.remoteUri,
      matchedMount: chosen.mount,
      candidates: [],
      reason: null,
    };
  };

  const isLiveGuiState = (): boolean =>
    !fullState.revoked &&
    fullState.supportsNativeDesktopOpen &&
    stateByLocalServerId.get(fullState.localServerId) === fullState;

  let bridgeRefreshSeq = 0;

  // Construct an immutable bridge view whose local-transport authorization requirement is permanently
  // bound at resolution time (`requireLocalTransport`), completely independent of concurrent explicit resolutions!
  const buildBridgeView = (requireLocalTransport: boolean): RegisteredDesktopHostBridge => {
    const checkOperationAuthorized = async (extraAuthorize?: () => Promise<boolean>): Promise<boolean> => {
      if (!isLiveGuiState()) return false;
      if (extraAuthorize && !(await extraAuthorize())) return false;
      if (!isLiveGuiState()) return false;
      if (requireLocalTransport && !(await isDaemonStillLocalLive(fullState.localServerId))) {
        return false;
      }
      return isLiveGuiState();
    };

    const view: RegisteredDesktopHostBridge = {
      key: `zero-install:${fullState.localServerId}:${requireLocalTransport ? "auto" : "explicit"}`,
      hostId: fullState.localServerId,
      label: fullState.label,
      cachedInfo: buildSnapshot(),
      async refreshInfoWithStatus() {
        if (!(await checkOperationAuthorized())) {
          syncZeroInstallBridgeSnapshots(fullState, 0);
          return { status: "failed" as const };
        }
        const mySeq = ++bridgeRefreshSeq;
        const peerInfo = await inspectCandidatePeers(fullState.localServerId, true).catch(() => null);
        if (!(await checkOperationAuthorized())) {
          syncZeroInstallBridgeSnapshots(fullState, 0);
          return { status: "failed" as const };
        }
        if (mySeq !== bridgeRefreshSeq) {
          return {
            status: "superseded" as const,
            info: view.cachedInfo,
            refreshedAt: view.cachedInfoRefreshedAt ?? 0,
          };
        }
        if (!peerInfo?.hostsListOk) {
          syncZeroInstallBridgeSnapshots(fullState, 0);
          return { status: "failed" as const };
        }
        fullState.connectedHosts = peerInfo.connectedHosts;
        const refreshedAt = Date.now();
        syncZeroInstallBridgeSnapshots(fullState, refreshedAt);
        return { status: "ok" as const, info: view.cachedInfo!, refreshedAt };
      },
      async refreshInfo(): Promise<DesktopInfoSnapshot | null> {
        const res = await view.refreshInfoWithStatus!();
        return res.status === "ok" ? res.info : null;
      },
      async discoverMounts(forceRefresh = false, options?: { authorize?: () => Promise<boolean> }) {
        const authorizeOp = () => checkOperationAuthorized(options?.authorize);
        if (!(await authorizeOp())) {
          syncZeroInstallBridgeSnapshots(fullState);
          throw new Error("Desktop host GUI session is no longer active");
        }
        if (forceRefresh || Date.now() - fullState.scannedAtMs >= PROBE_TTL_MS) {
          const refreshedOk = await refreshProbe(authorizeOp, {
            force: forceRefresh,
            minFreshMs: forceRefresh ? undefined : PROBE_TTL_MS,
          }).catch(() => false);
          if (!refreshedOk || !(await authorizeOp())) {
            syncZeroInstallBridgeSnapshots(fullState);
            throw new Error("Desktop mount discovery refresh failed");
          }
        } else if (Date.now() - fullState.scannedAtMs >= PROBE_STALE_REFRESH_MS) {
          void refreshProbe(authorizeOp, { force: false, minFreshMs: PROBE_STALE_REFRESH_MS }).catch(() => {});
        }
        syncZeroInstallBridgeSnapshots(fullState);
        return {
          mounts: fullState.mounts,
          scannedAt: new Date(fullState.scannedAtMs).toISOString(),
          capabilities: buildCapabilitiesFromState(fullState),
        };
      },
      async listMappingsReadOnly() {
        const store = readClientMappingsForDesktop(fullState.localServerId);
        return { revision: store.revision, mappings: store.mappings };
      },
      async listMappings(options?: { isStillValid?: () => boolean; authorize?: () => Promise<boolean> }) {
        if (options?.isStillValid && !options.isStillValid()) {
          return { revision: "rev-0-empty", mappings: [] };
        }
        if (options?.authorize && !(await options.authorize())) {
          return { revision: "rev-0-empty", mappings: [] };
        }
        const store = readClientMappingsForDesktop(fullState.localServerId);
        return { revision: store.revision, mappings: store.mappings };
      },
      async saveMapping(
        expectedRevision,
        mapping,
        options?: {
          isStillValid?: () => boolean;
          authorize?: () => Promise<boolean>;
          replaceMappingIds?: readonly string[];
          originTag?: string;
        },
      ) {
        if (!(await checkOperationAuthorized(options?.authorize))) {
          syncZeroInstallBridgeSnapshots(fullState);
          throw new Error("Desktop host GUI session is no longer active");
        }
        if (options?.isStillValid && !options.isStillValid()) {
          return { status: "conflict" as const, revision: expectedRevision, mappings: [], error: "Cancelled" };
        }
        return saveClientMappingLocal(
          expectedRevision,
          { ...mapping, desktopHostId: fullState.localServerId },
          true,
          fullState.localServerId,
          options?.replaceMappingIds,
          options?.originTag,
        );
      },
      async removeMapping(
        expectedRevision,
        mappingId,
        options?: {
          isStillValid?: () => boolean;
          authorize?: () => Promise<boolean>;
          suppressAutoMount?: boolean;
          originTag?: string;
        },
      ) {
        if (!(await checkOperationAuthorized(options?.authorize))) {
          syncZeroInstallBridgeSnapshots(fullState);
          throw new Error("Desktop host GUI session is no longer active");
        }
        if (options?.isStillValid && !options.isStillValid()) {
          return { status: "conflict" as const, revision: expectedRevision, mappings: [], error: "Cancelled" };
        }
        return removeClientMappingLocal(
          expectedRevision,
          mappingId,
          fullState.localServerId,
          options?.suppressAutoMount !== false,
          options?.originTag,
        );
      },
      async executeDesktop(req: DesktopExecuteRequest): Promise<DesktopExecuteResult> {
        const unavailableGui = (): DesktopExecuteResult => ({
          status: "unavailable",
          effectiveAction: null,
          targetLabel: null,
          resolvedLocalPath: null,
          detail: null,
          reason: "Desktop host GUI session is no longer active",
          candidates: [],
        });
        const authorizeOp = () => checkOperationAuthorized();
        if (!(await authorizeOp())) {
          return unavailableGui();
        }
        // Fast single-pass reuse: avoid spawning a separate `FilePort Probe` when cached mount state is
        // fresh (`< EXECUTE_PROBE_FRESH_MS`) and topology scan succeeded — live share/mount identity,
        // containment, reparse-point/symlink checks, and nested-mount checks run directly inside the
        // single daemon-side verify-and-launch invocation!
        const probeAgeMs = Date.now() - fullState.scannedAtMs;
        const needsProbeRefresh =
          req.action === "open-ssh-terminal"
            ? probeAgeMs >= PROBE_TTL_MS
            : probeAgeMs >= EXECUTE_PROBE_FRESH_MS || fullState.topologyScanStatus !== "ok";
        if (needsProbeRefresh) {
          const refreshedOk = await refreshProbe(authorizeOp, {
            force: false,
            minFreshMs: req.action === "open-ssh-terminal" ? PROBE_TTL_MS : EXECUTE_PROBE_FRESH_MS,
          }).catch(() => false);
          if (!refreshedOk || !(await authorizeOp())) {
            return unavailableGui();
          }
        }
        const supportedActions = getZeroInstallSupportedDesktopActions(fullState);
        if (!supportedActions.includes(req.action)) {
          return {
            status: "unavailable",
            effectiveAction: null,
            targetLabel: null,
            resolvedLocalPath: null,
            detail: null,
            reason: "Desktop host cannot perform this action",
            candidates: [],
          };
        }

        let resolved = resolveCandidatesSync(req);
        if (
          resolved.status === "unbound" &&
          req.action !== "open-ssh-terminal" &&
          !needsProbeRefresh &&
          Date.now() - fullState.scannedAtMs >= 1_500
        ) {
          const refreshedOk = await refreshProbe(authorizeOp, { force: false, minFreshMs: 1_500 }).catch(() => false);
          if (!refreshedOk || !(await authorizeOp())) {
            return unavailableGui();
          }
          resolved = resolveCandidatesSync(req);
        }

        if (resolved.status !== "matched") {
          return {
            status: resolved.status,
            effectiveAction: null,
            targetLabel: null,
            resolvedLocalPath: resolved.localPath ?? resolved.remoteUri,
            detail: null,
            reason: resolved.reason,
            candidates: resolved.candidates,
          };
        }

        const launchLocalPath = resolved.localPath;
        let launchVerifyGuard: DaemonLaunchVerifyGuard | undefined;

        // Single-pass verified local launch: check cached mount topology in 0ms, derive the exact expected
        // OS mount identity / UNC share, and let the single daemon-side verify-and-launch script enforce
        // live share/mount identity, symlink/reparse-point safety, containment, and nested mounts!
        if (resolved.localPath && req.action !== "open-ssh-terminal") {
          if (fullState.topologyScanStatus !== "ok") {
            return {
              status: "mount_offline",
              effectiveAction: null,
              targetLabel: null,
              resolvedLocalPath: resolved.localPath,
              detail: null,
              reason: "Desktop OS mount topology scan failed; refusing mount-backed launch",
              candidates: [],
            };
          }
          const expectedMountId = resolved.matchedMapping
            ? resolved.matchedMapping.mountIdentity
            : (resolved.matchedMount?.mountId ?? null);
          const expectedLiveInstanceId = resolved.matchedMapping
            ? null
            : (resolved.matchedMount?.liveInstanceId ?? null);
          const expectedLocalPrefix = resolved.matchedMapping
            ? resolved.matchedMapping.localPrefix
            : (resolved.matchedMount?.localMountpoint ?? resolved.localPath);

          const lexicalMountCheck = verifyEffectiveMountForTarget({
            localTargetPath: resolved.localPath,
            flavor: fullState.pathFlavor,
            mounts: fullState.mounts,
            allMountTopology: fullState.allMountTopology,
            expectedMountId,
            expectedLiveInstanceId,
            expectedLocalPrefix,
          });
          if (!lexicalMountCheck.ok) {
            return {
              status: "mount_offline",
              effectiveAction: null,
              targetLabel: null,
              resolvedLocalPath: resolved.localPath,
              detail: null,
              reason: lexicalMountCheck.reason ?? "Bound mount identity is offline or was remapped to a different share",
              candidates: [],
            };
          }

          const lexTargetNorm = normalizeLocalPathForMountCheck(resolved.localPath, fullState.pathFlavor);
          const expectedMountpoint = expectedMountId
            ? (fullState.mounts.find((m) => doesDiscoveredMountMatchIdentity(m, expectedMountId))?.localMountpoint ?? null)
            : (resolved.matchedMount?.localMountpoint ?? null);

          let guardLexicalMountpoint = expectedMountpoint;
          let guardKernelMountpoint: string | null = null;
          let guardGvfsUri: string | null = null;
          let guardLiveInstanceId: string | null = expectedLiveInstanceId;
          let guardMountSource: string | null = null;
          let guardMountFsType: string | null = null;

          if (fullState.pathFlavor === "win32") {
            const shareMap = fullState.windowsShareTargets;
            const lookupShare = (mp: string | null): string | null => {
              if (!mp) return null;
              const k1 = mp.replaceAll("/", "\\").toLowerCase();
              const k2 = /^[a-z]:$/.test(k1) ? `${k1}\\` : k1;
              return shareMap.get(k2) ?? shareMap.get(k1) ?? null;
            };
            if (guardLexicalMountpoint) {
              guardMountSource = lookupShare(guardLexicalMountpoint);
            } else {
              const coveringWin = fullState.mounts
                .filter((m) => {
                  if (!m.localMountpoint) return false;
                  const nm = normalizeLocalPathForMountCheck(m.localMountpoint, "win32");
                  return Boolean(nm && lexTargetNorm && isNormalizedPathWithin(nm, lexTargetNorm));
                })
                .sort((a, b) => (b.localMountpoint?.length ?? 0) - (a.localMountpoint?.length ?? 0))[0];
              if (coveringWin?.localMountpoint) {
                guardLexicalMountpoint = coveringWin.localMountpoint;
                guardMountSource = lookupShare(coveringWin.localMountpoint);
                guardMountFsType = coveringWin.fsType;
              }
            }
            if (!guardMountSource) {
              const uncBase = (guardLexicalMountpoint ?? expectedLocalPrefix).replaceAll("/", "\\");
              const uncMatch = /^(\\\\[^\\]+\\[^\\]+)/.exec(uncBase);
              if (uncMatch) guardMountSource = uncMatch[1];
            }
          } else {
            const coveringTopo = fullState.allMountTopology
              .map((entry) => ({
                entry,
                normMp: normalizeLocalPathForMountCheck(entry.mountpoint, "posix"),
              }))
              .filter(
                (x): x is { entry: LocalOsTopologyEntry; normMp: string } =>
                  Boolean(x.normMp && lexTargetNorm && isNormalizedPathWithin(x.normMp, lexTargetNorm)),
              )
              .sort((a, b) => b.normMp.length - a.normMp.length)[0];
            if (coveringTopo) {
              guardKernelMountpoint = coveringTopo.entry.mountpoint;
              if (!guardLexicalMountpoint) guardLexicalMountpoint = coveringTopo.entry.mountpoint;
              if (!guardLiveInstanceId && coveringTopo.entry.liveInstanceId) {
                guardLiveInstanceId = coveringTopo.entry.liveInstanceId;
              }
              guardMountSource = coveringTopo.entry.sourceSpec ?? null;
              guardMountFsType = coveringTopo.entry.fsType || null;
              if (coveringTopo.entry.fsType.toLowerCase() === "fuse.gvfsd-fuse") {
                const matchedGvfs =
                  (expectedMountId ? fullState.mounts.find((m) => doesDiscoveredMountMatchIdentity(m, expectedMountId)) : null) ??
                  resolved.matchedMount ??
                  fullState.mounts
                    .filter((m) => {
                      if (!m.localMountpoint || m.fsType.toLowerCase() !== "gvfs-sftp") return false;
                      const nm = normalizeLocalPathForMountCheck(m.localMountpoint, "posix");
                      return Boolean(nm && lexTargetNorm && isNormalizedPathWithin(nm, lexTargetNorm));
                    })
                    .sort((a, b) => (b.localMountpoint?.length ?? 0) - (a.localMountpoint?.length ?? 0))[0] ??
                  null;
                if (matchedGvfs?.localMountpoint) {
                  guardLexicalMountpoint = matchedGvfs.localMountpoint;
                }
                guardGvfsUri = matchedGvfs?.remoteUri ?? null;
              }
            }
          }

          launchVerifyGuard = {
            lexicalTarget: resolved.localPath,
            expectedCanonicalTarget: "",
            lexicalPrefix: expectedLocalPrefix,
            expectedCanonicalPrefix: "",
            lexicalMountpoint: guardLexicalMountpoint,
            expectedCanonicalMountpoint: null,
            expectedKernelMountpoint: guardKernelMountpoint,
            expectedGvfsUri: guardGvfsUri,
            expectedLiveInstanceId: guardLiveInstanceId,
            expectedMountSource: guardMountSource,
            expectedMountFsType: guardMountFsType,
            expectedTargetDev: null,
            expectedTargetVolSerial: null,
            expectedTargetVolGuid: null,
          };
        }

        if (!(await authorizeOp())) {
          return unavailableGui();
        }
        const api = getPaseoClient(fullState.localServerId);

        const isDirectory =
          req.targetKind === "directory" ||
          (req.targetKind === undefined && req.remotePath === req.remoteParentDir);
        const launched = await spawnOnLocalDaemon(api, fullState, {
          action: req.action,
          localPath: launchLocalPath,
          remoteUri: resolved.remoteUri,
          remoteMountBaseUri: resolved.matchedMount?.remoteUri ?? null,
          isDirectory,
          terminalId: req.terminalId,
          verifyGuard: launchVerifyGuard,
          authorize: authorizeOp,
          sshTarget: resolved.sshTarget,
        });
        if (launched.status === "unauthorized") {
          return unavailableGui();
        }
        if (launched.status === "unsupported" || launched.status === "timeout") {
          return {
            status: "unavailable",
            effectiveAction: null,
            targetLabel: null,
            resolvedLocalPath: resolved.localPath ?? resolved.remoteUri,
            detail: null,
            reason: launched.reason,
            candidates: [],
          };
        }
        if (launched.status === "pending") {
          return {
            status: "pending",
            effectiveAction: req.action,
            targetLabel: launched.targetLabel,
            resolvedLocalPath: launchLocalPath ?? resolved.remoteUri,
            detail: launched.detail,
            reason: null,
            candidates: [],
          };
        }
        if (launched.status !== "launched") {
          // Live daemon verification detected a mount/share/target change -> force fresh probe next time!
          fullState.scannedAtMs = 0;
          return {
            status: "mount_offline",
            effectiveAction: null,
            targetLabel: null,
            resolvedLocalPath: resolved.localPath ?? resolved.remoteUri,
            detail: null,
            reason: launched.reason,
            candidates: [],
          };
        }

        return {
          status: "launched",
          effectiveAction: req.action,
          targetLabel: launched.targetLabel,
          resolvedLocalPath: launchLocalPath ?? resolved.remoteUri,
          detail: launched.detail,
          reason: null,
          candidates: [],
        };
      },
      async readLocalClipboardItems(inp) {
      const authorizeOp = () => checkOperationAuthorized();
      if (!(await authorizeOp())) {
        return { status: "unavailable", items: [], skippedCount: 0, reason: "no_gui_session" };
      }
      if (Date.now() - fullState.scannedAtMs >= PROBE_TTL_MS) {
        const refreshedOk = await refreshProbe(authorizeOp).catch(() => false);
        if (!refreshedOk || !(await authorizeOp())) {
          return { status: "unavailable", items: [], skippedCount: 0, reason: "no_gui_session" };
        }
      }
      if (fullState.os !== "win32" && fullState.os !== "darwin") {
        return { status: "unavailable", items: [], skippedCount: 0, reason: "unsupported_os" };
      }
      if (!(await authorizeOp())) {
        return { status: "unavailable", items: [], skippedCount: 0, reason: "no_gui_session" };
      }
      const api = getPaseoClient(fullState.localServerId);
      const echoB64 = inp.ignoreIfTextEquals ? encodeUtf8Base64(inp.ignoreIfTextEquals) : "";
      const MAX_ENTRIES = 150;
      const MAX_FILE_BYTES = 8 * 1024 * 1024;
      const MAX_TOTAL_BYTES = 24 * 1024 * 1024;
      const MAX_INLINE_FILE_BYTES = 128 * 1024;
      const MAX_INLINE_TOTAL_BYTES = 384 * 1024;
      const FALLBACK_WINDOW_BYTES = 512 * 1024;

      const extractMarkedPayload = (lines: readonly string[], startMarker: string, endMarker: string): string | null => {
        // Normalize wrapped PTY rows BEFORE searching so a marker split across two rows is still matched cleanly!
        const tail = lines.length > 2000 ? lines.slice(-2000) : lines;
        const compact = tail.join("").replace(/\s+/g, "");
        const sIdx = compact.indexOf(startMarker);
        if (sIdx < 0) return null;
        const eIdx = compact.indexOf(endMarker, sIdx + startMarker.length);
        if (eIdx <= sIdx) return null;
        return compact.slice(sIdx + startMarker.length, eIdx);
      };

      const runClipboardCommand = async (
        cmd: string,
        cmdArgs: string[],
        startMarker: string,
        endMarker: string,
        timeoutMs: number,
      ): Promise<string | null> => {
        if (!(await authorizeOp())) {
          return null;
        }
        const deadline = Date.now() + timeoutMs;
        const handle = await createBoundedTerminal(
          api,
          {
            workspaceId: fullState.workspaceId,
            cwd: fullState.cwd,
            name: "Folder ClipRead",
            command: cmd,
            args: cmdArgs,
            size: { rows: 64, cols: 512 },
          },
          Math.max(50, deadline - Date.now()),
        );
        if (!handle) {
          return null;
        }
        try {
          while (true) {
            const remaining = deadline - Date.now();
            if (remaining <= 0) break;
            const cap = await withTimeout(
              handle.capture({ stripAnsi: true }).catch(() => null),
              remaining,
              null,
            );
            if (cap && Array.isArray(cap.lines) && cap.lines.length > 0) {
              const found = extractMarkedPayload(cap.lines, startMarker, endMarker);
              if (found !== null) {
                return found;
              }
            }
            const afterWait = deadline - Date.now();
            if (afterWait <= 0) break;
            await delayMs(Math.min(40, afterWait));
          }
          return null;
        } finally {
          await withTimeout(handle.kill().catch(() => undefined), PROBE_KILL_TIMEOUT_MS, undefined);
        }
      };

      let manifestCmd: string;
      let manifestArgs: string[];
      if (fullState.os === "win32") {
        const ps = [
          "$ErrorActionPreference = 'SilentlyContinue';",
          "Add-Type -AssemblyName System.Windows.Forms;",
          `$echoB64 = '${echoB64}';`,
          "$files = [System.Windows.Forms.Clipboard]::GetFileDropList();",
          "$entries = New-Object System.Collections.ArrayList;",
          "$skipped = 0; $totalBytes = 0L; $inlineTotal = 0L;",
          "function Walk-ClipPath([string]$p, [string[]]$segs) {",
          `  if ($entries.Count -ge ${MAX_ENTRIES}) { $script:skipped++; return }`,
          "  $item = Get-Item -LiteralPath $p -Force;",
          "  if (-not $item -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { $script:skipped++; return }",
          "  if ($item.PSIsContainer) {",
          "    [void]$entries.Add(@{ kind='directory'; relativeSegments=$segs; localPath=$item.FullName; size=0; mtimeMs=0 });",
          "    foreach ($ch in (Get-ChildItem -LiteralPath $item.FullName -Force)) {",
          "      Walk-ClipPath $ch.FullName ($segs + @($ch.Name));",
          "    }",
          "  } else {",
          `    if ($item.Length -gt ${MAX_FILE_BYTES} -or ($script:totalBytes + $item.Length) -gt ${MAX_TOTAL_BYTES}) { $script:skipped++; return }`,
          "    $script:totalBytes += $item.Length;",
          "    $ms = [long]([DateTimeOffset]$item.LastWriteTimeUtc).ToUnixTimeMilliseconds();",
          "    $inB64 = $null;",
          `    if ($item.Length -le ${MAX_INLINE_FILE_BYTES} -and ($script:inlineTotal + $item.Length) -le ${MAX_INLINE_TOTAL_BYTES}) {`,
          "      $raw = [System.IO.File]::ReadAllBytes($item.FullName);",
          "      if ($raw.Length -eq $item.Length) { $inB64 = [System.Convert]::ToBase64String($raw); $script:inlineTotal += $item.Length }",
          "    }",
          "    [void]$entries.Add(@{ kind='file'; relativeSegments=$segs; localPath=$item.FullName; size=[long]$item.Length; mtimeMs=$ms; inlineB64=$inB64 });",
          "  }",
          "}",
          "$status = 'empty';",
          "if ($files -and $files.Count -gt 0) {",
          "  foreach ($f in $files) { if ($f) { Walk-ClipPath $f @((Split-Path -Leaf $f)) } }",
          "  if ($entries.Count -gt 0) { $status = 'staged' }",
          "} elseif ($echoB64) {",
          "  $txt = [System.Windows.Forms.Clipboard]::GetText();",
          "  $echo = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($echoB64));",
          "  if ($txt -eq $echo) { $status = 'unchanged_internal' }",
          "}",
          "$json = ConvertTo-Json @{ status=$status; entries=$entries; skippedCount=$skipped } -Depth 6 -Compress;",
          "$b64 = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($json));",
          "Write-Output ('===FP_CLIP_MANIFEST_START===' + $b64 + '===FP_CLIP_MANIFEST_END===');",
          // Keep process alive until reader captures output and kills the terminal!
          "Start-Sleep -Milliseconds 3000;",
        ].join(" ");
        manifestCmd = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
        manifestArgs = ["-NoProfile", "-NonInteractive", "-Sta", "-EncodedCommand", encodePowerShellEncodedCommand(ps)];
      } else {
        // Pure `/usr/bin/osascript` argv execution — ZERO `/bin/sh` wrapper, ZERO `$()` expansion,
        // inlines small files in 1 process, and stays alive 3 s so Paseo never tears down the terminal before capture()!
        const jxa = [
          "ObjC.import('AppKit'); ObjC.import('Foundation');",
          `var echoB64 = ${JSON.stringify(echoB64)};`,
          "var pb = $.NSPasteboard.generalPasteboard;",
          "var fm = $.NSFileManager.defaultManager;",
          "var urls = pb.readObjectsForClassesOptions($([$.NSURL]), $({NSPasteboardURLReadingFileURLsOnlyKey: true}));",
          "var entries = []; var skipped = 0; var totalBytes = 0; var inlineTotal = 0;",
          `var MAX_E = ${MAX_ENTRIES}, MAX_F = ${MAX_FILE_BYTES}, MAX_T = ${MAX_TOTAL_BYTES}, MAX_IF = ${MAX_INLINE_FILE_BYTES}, MAX_IT = ${MAX_INLINE_TOTAL_BYTES};`,
          "function walk(p, segs) {",
          "  if (entries.length >= MAX_E) { skipped++; return; }",
          "  var attr = fm.attributesOfItemAtPathError(p, null);",
          "  if (!attr) { skipped++; return; }",
          "  var ftype = ObjC.unwrap(attr.objectForKey($.NSFileType));",
          "  if (ftype === 'NSFileTypeSymbolicLink') { skipped++; return; }",
          "  if (ftype === 'NSFileTypeDirectory') {",
          "    entries.push({ kind: 'directory', relativeSegments: segs, localPath: p, size: 0, mtimeMs: 0 });",
          "    var kids = fm.contentsOfDirectoryAtPathError(p, null);",
          "    if (kids) {",
          "      for (var i = 0; i < Number(kids.count); i++) {",
          "        var nm = ObjC.unwrap(kids.objectAtIndex(i));",
          "        walk(p + '/' + nm, segs.concat([nm]));",
          "      }",
          "    }",
          "  } else if (ftype === 'NSFileTypeRegular') {",
          "    var sz = Number(attr.objectForKey($.NSFileSize));",
          "    if (sz > MAX_F || totalBytes + sz > MAX_T) { skipped++; return; }",
          "    totalBytes += sz;",
          "    var dt = attr.objectForKey($.NSFileModificationDate);",
          "    var ms = dt ? Math.round(Number(dt.timeIntervalSince1970) * 1000) : 0;",
          "    var inB64 = null;",
          "    if (sz <= MAX_IF && inlineTotal + sz <= MAX_IT) {",
          "      var raw = $.NSData.dataWithContentsOfFile(p);",
          "      if (raw && Number(raw.length) === sz) { inB64 = ObjC.unwrap(raw.base64EncodedStringWithOptions(0)); inlineTotal += sz; }",
          "    }",
          "    entries.push({ kind: 'file', relativeSegments: segs, localPath: p, size: sz, mtimeMs: ms, inlineB64: inB64 });",
          "  } else { skipped++; }",
          "}",
          "var status = 'empty';",
          "if (urls && Number(urls.count) > 0) {",
          "  for (var i = 0; i < Number(urls.count); i++) {",
          "    var u = urls.objectAtIndex(i);",
          "    if (u && u.isFileURL) {",
          "      var p = ObjC.unwrap(u.path);",
          "      var nm = p.split('/').filter(Boolean).pop();",
          "      if (nm) walk(p, [nm]);",
          "    }",
          "  }",
          "  if (entries.length > 0) status = 'staged';",
          "} else if (echoB64) {",
          "  var txt = pb.stringForType($.NSPasteboardTypeString);",
          "  var echoData = $.NSData.alloc.initWithBase64EncodedStringOptions(echoB64, 0);",
          "  var echoStr = echoData ? ObjC.unwrap($.NSString.alloc.initWithDataEncoding(echoData, $.NSUTF8StringEncoding)) : '';",
          "  if (txt && ObjC.unwrap(txt) === echoStr) status = 'unchanged_internal';",
          "}",
          "var json = JSON.stringify({ status: status, entries: entries, skippedCount: skipped });",
          "var data = $(json).dataUsingEncoding($.NSUTF8StringEncoding);",
          "var b64 = ObjC.unwrap(data.base64EncodedStringWithOptions(0));",
          "console.log('===FP_CLIP_MANIFEST_START===' + b64 + '===FP_CLIP_MANIFEST_END===');",
          "$.NSThread.sleepForTimeInterval(3.0);",
        ].join("\n");
        manifestCmd = "/usr/bin/osascript";
        manifestArgs = ["-l", "JavaScript", "-e", jxa];
      }

      const b64Manifest = await runClipboardCommand(
        manifestCmd,
        manifestArgs,
        "===FP_CLIP_MANIFEST_START===",
        "===FP_CLIP_MANIFEST_END===",
        6_000,
      );
      if (!(await authorizeOp())) {
        return { status: "unavailable", items: [], skippedCount: 0, reason: "no_gui_session" };
      }
      if (!b64Manifest) {
        return { status: "empty", items: [], skippedCount: 0 };
      }

      let parsed: {
        status?: string;
        entries?: Array<{
          kind: "file" | "directory";
          relativeSegments: string[];
          localPath: string;
          size: number;
          mtimeMs: number;
          inlineB64?: string | null;
        }>;
        skippedCount?: number;
      };
      try {
        const rawBytes = decodeBase64(b64Manifest, 2 * 1024 * 1024);
        parsed = JSON.parse(decodeUtf8Bytes(rawBytes));
      } catch {
        return { status: "empty", items: [], skippedCount: 0 };
      }

      if (parsed.status === "unchanged_internal") {
        return { status: "unchanged_internal", items: [], skippedCount: 0 };
      }
      if (parsed.status !== "staged" || !Array.isArray(parsed.entries) || parsed.entries.length === 0) {
        return { status: "empty", items: [], skippedCount: Number(parsed.skippedCount) || 0 };
      }

      const makeSliceBrowserFile = (ent: {
        relativeSegments: string[];
        localPath: string;
        size: number;
        mtimeMs: number;
        inlineB64?: string | null;
      }): BrowserFileLike => {
        const fileName = ent.relativeSegments[ent.relativeSegments.length - 1] ?? "clipboard.bin";
        const fileSize = Math.max(0, Number(ent.size) || 0);
        const expectedMtimeMs = Number(ent.mtimeMs) || 0;
        const pathB64 = encodeUtf8Base64(ent.localPath);

        // Fast path: small files already inlined in the single manifest process -> zero extra processes!
        let inlineBytes: Uint8Array | null = null;
        if (typeof ent.inlineB64 === "string") {
          try {
            const decoded = decodeBase64(ent.inlineB64, fileSize + 16);
            if (decoded.byteLength === fileSize) {
              inlineBytes = decoded;
            }
          } catch {
            inlineBytes = null;
          }
        }

        // Reusable single-file interactive reader (1 process per large file when PTY stdin is available)
        // with cached 512 KiB window fallback when stdin write/send is unavailable!
        let persistentHandle: Awaited<ReturnType<typeof api.terminals.create>> | null = null;
        let persistentSend: ((text: string) => Promise<void>) | null = null;
        let persistentUnavailable = false;
        let persistentSeq = 0;
        let cachedWindow: { start: number; bytes: Uint8Array } | null = null;

        const closePersistent = async () => {
          cachedWindow = null;
          inlineBytes = null;
          if (persistentHandle) {
            const h = persistentHandle;
            persistentHandle = null;
            persistentSend = null;
            await withTimeout(h.kill().catch(() => undefined), PROBE_KILL_TIMEOUT_MS, undefined);
          }
        };

        const ensurePersistentReader = async (): Promise<boolean> => {
          if (persistentUnavailable) return false;
          if (!(await authorizeOp())) return false;
          if (persistentHandle && persistentSend) return true;
          let cmd: string;
          let cmdArgs: string[];
          if (fullState.os === "win32") {
            const ps = [
              "$ErrorActionPreference = 'Stop';",
              `$p = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${pathB64}'));`,
              "$fi = [System.IO.FileInfo]::new($p);",
              `if (-not $fi.Exists -or $fi.Length -ne ${fileSize} -or ([long]([DateTimeOffset]$fi.LastWriteTimeUtc).ToUnixTimeMilliseconds()) -ne ${expectedMtimeMs}) { Write-Output '===FP_CLIP_READY_ERR==='; Start-Sleep -Milliseconds 2000; exit 1 }`,
              "$fs = [System.IO.File]::Open($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite);",
              "try {",
              "  Write-Output '===FP_CLIP_READY===';",
              "  while ($true) {",
              "    $line = [Console]::In.ReadLine();",
              "    if ($null -eq $line -or $line.Trim() -eq 'Q') { break }",
              "    $parts = $line.Trim().Split(' ');",
              "    if ($parts.Length -eq 4 -and $parts[0] -eq 'R') {",
              "      $seq = $parts[1]; $off = [long]$parts[2]; $len = [int]$parts[3];",
              "      $fi.Refresh();",
              `      if (-not $fi.Exists -or $fi.Length -ne ${fileSize} -or ([long]([DateTimeOffset]$fi.LastWriteTimeUtc).ToUnixTimeMilliseconds()) -ne ${expectedMtimeMs}) { Write-Output ('===FP_C_' + $seq + '_S===ERR===FP_C_' + $seq + '_E==='); break }`,
              "      [void]$fs.Seek($off, [System.IO.SeekOrigin]::Begin);",
              "      $buf = New-Object byte[] $len; $got = 0;",
              "      while ($got -lt $len) { $r = $fs.Read($buf, $got, $len - $got); if ($r -le 0) { break }; $got += $r }",
              "      if ($got -ne $len) { Write-Output ('===FP_C_' + $seq + '_S===ERR===FP_C_' + $seq + '_E==='); break }",
              "      $b64 = [System.Convert]::ToBase64String($buf);",
              "      [Console]::Write(([char]27) + '[2J' + ([char]27) + '[3J' + ([char]27) + '[H');",
              "      Write-Output ('===FP_C_' + $seq + '_S===' + $b64 + '===FP_C_' + $seq + '_E===');",
              "    }",
              "  }",
              "} finally { $fs.Close() }",
            ].join(" ");
            cmd = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
            cmdArgs = ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShellEncodedCommand(ps)];
          } else {
            const jxa = [
              "ObjC.import('Foundation');",
              `var pData = $.NSData.alloc.initWithBase64EncodedStringOptions(${JSON.stringify(pathB64)}, 0);`,
              "var p = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(pData, $.NSUTF8StringEncoding));",
              "var fm = $.NSFileManager.defaultManager;",
              "function checkMeta() {",
              "  var attr = fm.attributesOfItemAtPathError(p, null);",
              "  if (!attr) return false;",
              "  var sz = Number(attr.objectForKey($.NSFileSize));",
              "  var dt = attr.objectForKey($.NSFileModificationDate);",
              "  var ms = dt ? Math.round(Number(dt.timeIntervalSince1970) * 1000) : -1;",
              `  return sz === ${fileSize} && ms === ${expectedMtimeMs};`,
              "}",
              "var fh = checkMeta() ? $.NSFileHandle.fileHandleForReadingAtPath(p) : null;",
              "if (!fh) { console.log('===FP_CLIP_READY_ERR==='); $.NSThread.sleepForTimeInterval(2.0); } else {",
              "  console.log('===FP_CLIP_READY===');",
              "  var stdin = $.NSFileHandle.fileHandleWithStandardInput;",
              "  var bufStr = '';",
              "  while (true) {",
              "    var chunk = stdin.availableData;",
              "    if (!chunk || Number(chunk.length) === 0) break;",
              "    var s = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(chunk, $.NSUTF8StringEncoding));",
              "    if (!s) continue;",
              "    bufStr += s;",
              "    var nl;",
              "    while ((nl = bufStr.indexOf('\\n')) >= 0) {",
              "      var line = bufStr.slice(0, nl).trim();",
              "      bufStr = bufStr.slice(nl + 1);",
              "      if (line === 'Q') { fh.closeFile(); bufStr = ''; chunk = null; break; }",
              "      var parts = line.split(' ');",
              "      if (parts.length === 4 && parts[0] === 'R') {",
              "        var seq = parts[1], off = Number(parts[2]), len = Number(parts[3]);",
              "        if (!checkMeta()) { console.log('===FP_C_' + seq + '_S===ERR===FP_C_' + seq + '_E==='); fh.closeFile(); break; }",
              "        fh.seekToFileOffset(off);",
              "        var d = fh.readDataOfLength(len);",
              "        if (!d || Number(d.length) !== len) { console.log('===FP_C_' + seq + '_S===ERR===FP_C_' + seq + '_E==='); fh.closeFile(); break; }",
              "        console.log('\\x1b[2J\\x1b[3J\\x1b[H===FP_C_' + seq + '_S===' + ObjC.unwrap(d.base64EncodedStringWithOptions(0)) + '===FP_C_' + seq + '_E===');",
              "      }",
              "    }",
              "    if (!chunk) break;",
              "  }",
              "}",
            ].join("\n");
            cmd = "/usr/bin/osascript";
            cmdArgs = ["-l", "JavaScript", "-e", jxa];
          }
          try {
            const deadline = Date.now() + 4_000;
            const h = await createBoundedTerminal(
              api,
              {
                workspaceId: fullState.workspaceId,
                cwd: fullState.cwd,
                name: "Folder ClipStream",
                command: cmd,
                args: cmdArgs,
                size: { rows: 64, cols: 512 },
              },
              Math.max(50, deadline - Date.now()),
            );
            if (!h) {
              persistentUnavailable = true;
              return false;
            }
            const dyn = h as unknown as {
              write?: (data: string) => Promise<void> | void;
              send?: (data: string) => Promise<void> | void;
              sendInput?: (data: string) => Promise<void> | void;
            };
            const sender =
              typeof dyn.write === "function"
                ? (d: string) => Promise.resolve(dyn.write!(d))
                : typeof dyn.sendInput === "function"
                  ? (d: string) => Promise.resolve(dyn.sendInput!(d))
                  : typeof dyn.send === "function"
                    ? (d: string) => Promise.resolve(dyn.send!(d))
                    : null;
            if (!sender) {
              await withTimeout(h.kill().catch(() => undefined), PROBE_KILL_TIMEOUT_MS, undefined);
              persistentUnavailable = true;
              return false;
            }
            let ready = false;
            while (true) {
              const remaining = deadline - Date.now();
              if (remaining <= 0) break;
              const cap = await withTimeout(h.capture({ stripAnsi: true }).catch(() => null), remaining, null);
              const compact = (cap?.lines ?? []).slice(-64).join("").replace(/\s+/g, "");
              if (compact.includes("===FP_CLIP_READY_ERR===")) {
                await withTimeout(h.kill().catch(() => undefined), PROBE_KILL_TIMEOUT_MS, undefined);
                throw new Error("Local clipboard source file changed or became unreadable during upload");
              }
              if (compact.includes("===FP_CLIP_READY===")) {
                ready = true;
                break;
              }
              const afterWait = deadline - Date.now();
              if (afterWait <= 0) break;
              await delayMs(Math.min(40, afterWait));
            }
            if (!ready) {
              await withTimeout(h.kill().catch(() => undefined), PROBE_KILL_TIMEOUT_MS, undefined);
              persistentUnavailable = true;
              return false;
            }
            persistentHandle = h;
            persistentSend = sender;
            return true;
          } catch (err) {
            if (err instanceof Error && err.message.includes("Local clipboard source file")) {
              throw err;
            }
            persistentUnavailable = true;
            return false;
          }
        };

        const readFallbackWindow = async (winStart: number, winLen: number): Promise<Uint8Array> => {
          let cmd: string;
          let cmdArgs: string[];
          if (fullState.os === "win32") {
            const ps = [
              "$ErrorActionPreference = 'Stop';",
              `$p = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${pathB64}'));`,
              "$fi = [System.IO.FileInfo]::new($p);",
              `if (-not $fi.Exists -or $fi.Length -ne ${fileSize} -or ([long]([DateTimeOffset]$fi.LastWriteTimeUtc).ToUnixTimeMilliseconds()) -ne ${expectedMtimeMs}) { Write-Output '===FP_CLIP_CHUNK_START===ERR===FP_CLIP_CHUNK_END==='; Start-Sleep -Milliseconds 2000; exit 1 }`,
              "$fs = [System.IO.File]::Open($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite);",
              `try { [void]$fs.Seek(${winStart}, [System.IO.SeekOrigin]::Begin); $buf = New-Object byte[] ${winLen}; $got = 0; while ($got -lt ${winLen}) { $r = $fs.Read($buf, $got, ${winLen} - $got); if ($r -le 0) { break }; $got += $r }; if ($got -ne ${winLen}) { Write-Output '===FP_CLIP_CHUNK_START===ERR===FP_CLIP_CHUNK_END==='; Start-Sleep -Milliseconds 2000; exit 1 }; $b64 = [System.Convert]::ToBase64String($buf); Write-Output ('===FP_CLIP_CHUNK_START===' + $b64 + '===FP_CLIP_CHUNK_END===') } finally { $fs.Close() };`,
              "Start-Sleep -Milliseconds 3000;",
            ].join(" ");
            cmd = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
            cmdArgs = ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShellEncodedCommand(ps)];
          } else {
            const jxa = [
              "ObjC.import('Foundation');",
              `var pData = $.NSData.alloc.initWithBase64EncodedStringOptions(${JSON.stringify(pathB64)}, 0);`,
              "var p = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(pData, $.NSUTF8StringEncoding));",
              "var fm = $.NSFileManager.defaultManager;",
              "var attr = fm.attributesOfItemAtPathError(p, null);",
              "var sz = attr ? Number(attr.objectForKey($.NSFileSize)) : -1;",
              "var dt = attr ? attr.objectForKey($.NSFileModificationDate) : null;",
              "var ms = dt ? Math.round(Number(dt.timeIntervalSince1970) * 1000) : -1;",
              `if (!attr || sz !== ${fileSize} || ms !== ${expectedMtimeMs}) { console.log('===FP_CLIP_CHUNK_START===ERR===FP_CLIP_CHUNK_END==='); } else {`,
              "  var fh = $.NSFileHandle.fileHandleForReadingAtPath(p);",
              "  if (!fh) { console.log('===FP_CLIP_CHUNK_START===ERR===FP_CLIP_CHUNK_END==='); } else {",
              `    fh.seekToFileOffset(${winStart});`,
              `    var d = fh.readDataOfLength(${winLen});`,
              "    fh.closeFile();",
              `    if (!d || Number(d.length) !== ${winLen}) { console.log('===FP_CLIP_CHUNK_START===ERR===FP_CLIP_CHUNK_END==='); } else {`,
              "      console.log('===FP_CLIP_CHUNK_START===' + ObjC.unwrap(d.base64EncodedStringWithOptions(0)) + '===FP_CLIP_CHUNK_END===');",
              "    }",
              "  }",
              "}",
              "$.NSThread.sleepForTimeInterval(3.0);",
            ].join("\n");
            cmd = "/usr/bin/osascript";
            cmdArgs = ["-l", "JavaScript", "-e", jxa];
          }
          const chunkB64 = await runClipboardCommand(
            cmd,
            cmdArgs,
            "===FP_CLIP_CHUNK_START===",
            "===FP_CLIP_CHUNK_END===",
            8_000,
          );
          if (!chunkB64 || chunkB64 === "ERR") {
            throw new Error("Local clipboard source file changed or became unreadable during upload");
          }
          const bytes = decodeBase64(chunkB64, winLen + 16);
          if (bytes.byteLength !== winLen) {
            throw new Error("Local clipboard source file returned a short slice during upload");
          }
          return bytes;
        };

        return {
          name: fileName,
          size: fileSize,
          async close() {
            await closePersistent();
          },
          slice(start = 0, end = fileSize) {
            const clampedStart = Math.max(0, start);
            const clampedEnd = Math.min(fileSize, Math.max(clampedStart, end));
            const wanted = clampedEnd - clampedStart;
            return {
              arrayBuffer: async () => {
                if (wanted <= 0) return new ArrayBuffer(0);
                if (inlineBytes) {
                  const sub = inlineBytes.subarray(clampedStart, clampedEnd);
                  const copy = new Uint8Array(sub.byteLength);
                  copy.set(sub);
                  return copy.buffer;
                }
                if (
                  cachedWindow &&
                  clampedStart >= cachedWindow.start &&
                  clampedEnd <= cachedWindow.start + cachedWindow.bytes.byteLength
                ) {
                  const relStart = clampedStart - cachedWindow.start;
                  const sub = cachedWindow.bytes.subarray(relStart, relStart + wanted);
                  const copy = new Uint8Array(sub.byteLength);
                  copy.set(sub);
                  return copy.buffer;
                }
                if (await ensurePersistentReader()) {
                  const seq = ++persistentSeq;
                  const sMark = `===FP_C_${seq}_S===`;
                  const eMark = `===FP_C_${seq}_E===`;
                  const deadline = Date.now() + 8_000;
                  const sentOk = await withTimeout(
                    persistentSend!(`R ${seq} ${clampedStart} ${wanted}\n`).then(
                      () => true,
                      () => false,
                    ),
                    Math.max(50, deadline - Date.now()),
                    false,
                  );
                  if (sentOk) {
                    while (persistentHandle) {
                      const remaining = deadline - Date.now();
                      if (remaining <= 0) break;
                      const cap = await withTimeout(
                        persistentHandle.capture({ stripAnsi: true }).catch(() => null),
                        remaining,
                        null,
                      );
                      if (cap && Array.isArray(cap.lines) && cap.lines.length > 0) {
                        const payloadB64 = extractMarkedPayload(cap.lines, sMark, eMark);
                        if (payloadB64 !== null) {
                          if (!payloadB64 || payloadB64 === "ERR") {
                            await closePersistent();
                            throw new Error("Local clipboard source file changed or became unreadable during upload");
                          }
                          const bytes = decodeBase64(payloadB64, wanted + 16);
                          if (bytes.byteLength !== wanted) {
                            await closePersistent();
                            throw new Error("Local clipboard source file returned a short slice during upload");
                          }
                          const copy = new Uint8Array(bytes.byteLength);
                          copy.set(bytes);
                          return copy.buffer;
                        }
                      }
                      const afterWait = deadline - Date.now();
                      if (afterWait <= 0) break;
                      await delayMs(Math.min(35, afterWait));
                    }
                  }
                  await closePersistent();
                  persistentUnavailable = true;
                }
                const winLen = Math.min(Math.max(wanted, FALLBACK_WINDOW_BYTES), fileSize - clampedStart);
                const winBytes = await readFallbackWindow(clampedStart, winLen);
                cachedWindow = { start: clampedStart, bytes: winBytes };
                const sub = winBytes.subarray(0, wanted);
                const copy = new Uint8Array(sub.byteLength);
                copy.set(sub);
                return copy.buffer;
              },
            };
          },
        };
      };

      const items: DroppedUploadItem[] = [];
      for (const ent of parsed.entries) {
        if (!Array.isArray(ent.relativeSegments) || ent.relativeSegments.length === 0) continue;
        if (ent.kind === "directory") {
          items.push({ kind: "directory", relativeSegments: ent.relativeSegments });
        } else {
          items.push({
            kind: "file",
            relativeSegments: ent.relativeSegments,
            file: makeSliceBrowserFile(ent),
          });
        }
      }
      return {
        status: items.length > 0 ? "staged" : "empty",
        items,
        skippedCount: Number(parsed.skippedCount) || 0,
      };
    },
    };
    zeroInstallBridgeAuthMode.set(view, requireLocalTransport);
    return view;
  };

  fullState.autoBridge = buildBridgeView(true);
  fullState.explicitBridge = buildBridgeView(false);
  return fullState;
}

async function inspectCandidatePeers(
  serverId: string,
  forceRefresh: boolean,
): Promise<CachedHostInspect | null> {
  const cached = hostInspectCache.get(serverId);
  if (
    !forceRefresh &&
    cached &&
    cached.peersAtMs !== undefined &&
    Date.now() - cached.peersAtMs < HOST_CACHE_TTL_MS
  ) {
    return cached;
  }

  let api: ReturnType<typeof getPaseoClient>;
  try {
    api = getPaseoClient(serverId);
  } catch {
    if (forceRefresh) {
      const prev = hostInspectCache.get(serverId);
      hostInspectCache.set(serverId, {
        connectedHosts: [],
        hostsListOk: false,
        knownOs: undefined,
        hasGuiSession: undefined,
        failedRequiredOs: undefined,
        peersAtMs: undefined,
        probeAtMs: prev?.probeAtMs,
      });
    }
    return null;
  }

  const epochAtStart = cacheEpoch;
  const mySeq = (peerReadSeq.get(serverId) ?? 0) + 1;
  peerReadSeq.set(serverId, mySeq);

  const dir = await api.hosts.list().catch(() => null);
  if (epochAtStart !== cacheEpoch) {
    return null;
  }
  // Reject out-of-order peer responses so an older slow hosts.list() can never restore a removed peer!
  if (peerReadSeq.get(serverId) !== mySeq) {
    return hostInspectCache.get(serverId) ?? null;
  }
  const latestCached = hostInspectCache.get(serverId);
  const connectedHosts: DesktopInfoSnapshot["connectedHosts"] = dir
    ? dir.hosts
        .filter((h): h is typeof h & { serverId: string } => typeof h.serverId === "string" && h.serverId.length > 0)
        .map((h) => ({ serverId: h.serverId, label: h.label, targetDescription: h.targetDescription }))
    : [];
  const next: CachedHostInspect = {
    connectedHosts,
    hostsListOk: Boolean(dir),
    knownOs: forceRefresh ? undefined : latestCached?.knownOs,
    hasGuiSession: forceRefresh ? undefined : latestCached?.hasGuiSession,
    failedRequiredOs: forceRefresh ? undefined : latestCached?.failedRequiredOs,
    peersAtMs: dir ? Date.now() : undefined,
    probeAtMs: forceRefresh ? undefined : latestCached?.probeAtMs,
  };
  hostInspectCache.set(serverId, next);

  // Sync authoritative peer list onto any cached zero-install bridge (including empty lists when a peer was removed!).
  if (dir) {
    const existingState = stateByLocalServerId.get(serverId);
    if (existingState) {
      existingState.connectedHosts = connectedHosts;
      syncZeroInstallBridgeSnapshots(existingState);
    }
  }
  return next;
}

async function ensureZeroInstallBridgeForCandidate(input: {
  candidate: PluginHostSummary;
  connectedHosts: DesktopInfoSnapshot["connectedHosts"];
  peersAuthoritative?: boolean;
  forceRefresh?: boolean;
  requiredOs?: HostOs | null;
  prefetchedEntries?: ListedWorkspaceEntry[];
  verifyStillAllowed?: () => Promise<boolean>;
}): Promise<{ state: ZeroInstallLocalState; bridge: RegisteredDesktopHostBridge } | null> {
  const {
    candidate,
    connectedHosts,
    peersAuthoritative = false,
    forceRefresh = false,
    requiredOs = null,
    prefetchedEntries,
    verifyStillAllowed,
  } = input;
  const requireLocalTransport = Boolean(verifyStillAllowed);
  const pickBridge = (st: ZeroInstallLocalState): RegisteredDesktopHostBridge =>
    requireLocalTransport ? st.autoBridge : st.explicitBridge;

  const reuseCachedIfValid = (): ZeroInstallLocalState | null => {
    const cachedState = stateByLocalServerId.get(candidate.serverId);
    if (!cachedState || cachedState.revoked || !cachedState.supportsNativeDesktopOpen) return null;
    if (candidate.label) {
      cachedState.label = candidate.label;
    }
    if (peersAuthoritative || connectedHosts.length > 0) {
      cachedState.connectedHosts = connectedHosts;
    }
    syncZeroInstallBridgeSnapshots(cachedState);
    if (requiredOs && cachedState.os !== requiredOs) {
      return null;
    }
    if (Date.now() - cachedState.scannedAtMs >= PROBE_STALE_REFRESH_MS) {
      // Background stale refresh uses coalesced non-forced refresh (never bypassing inFlightRefreshPromise!).
      void pickBridge(cachedState).discoverMounts(false, { authorize: verifyStillAllowed }).catch(() => {});
    }
    return cachedState;
  };

  if (!forceRefresh) {
    if (verifyStillAllowed && !(await verifyStillAllowed())) {
      return null;
    }
    const fastHit = reuseCachedIfValid();
    if (fastHit) return { state: fastHit, bridge: pickBridge(fastHit) };

    const existingActive = activeNormalProbeByDaemon.get(candidate.serverId);
    if (
      existingActive &&
      existingActive.requireLocalTransport === requireLocalTransport &&
      (existingActive.requiredOs === null || existingActive.requiredOs === requiredOs)
    ) {
      const res = await existingActive.promise;
      if (verifyStillAllowed && !(await verifyStillAllowed())) {
        return null;
      }
      return res && !res.revoked && res.supportsNativeDesktopOpen && (!requiredOs || res.os === requiredOs)
        ? { state: res, bridge: pickBridge(res) }
        : null;
    }
  }

  const work = enqueueDaemonProbe(candidate.serverId, async (myGen, myEpoch): Promise<ZeroInstallLocalState | null> => {
    if (myEpoch !== cacheEpoch) return null;
    // Recheck locality INSIDE the serialized probe queue right BEFORE acquiring any daemon client!
    if (verifyStillAllowed && !(await verifyStillAllowed())) {
      return null;
    }

    if (!forceRefresh) {
      const queuedHit = reuseCachedIfValid();
      if (queuedHit) return queuedHit;
    }

    let api: ReturnType<typeof getPaseoClient>;
    try {
      api = getPaseoClient(candidate.serverId);
    } catch {
      return null;
    }

    const ws = await resolveSilentWorkspace(api, { requiredOs, prefetchedEntries, verifyStillAllowed });
    if (myEpoch !== cacheEpoch) return null;
    if (verifyStillAllowed && !(await verifyStillAllowed())) {
      return null;
    }
    if (!ws) {
      if (requiredOs) {
        const prev = hostInspectCache.get(candidate.serverId);
        const failed = new Set(prev?.failedRequiredOs ?? []);
        failed.add(requiredOs);
        hostInspectCache.set(candidate.serverId, {
          connectedHosts: prev?.connectedHosts ?? connectedHosts,
          hostsListOk: prev?.hostsListOk ?? peersAuthoritative,
          knownOs: prev?.knownOs,
          hasGuiSession: prev?.hasGuiSession,
          failedRequiredOs: failed,
          peersAtMs: prev?.peersAtMs,
          probeAtMs: Date.now(),
        });
      }
      return null;
    }
    if (requiredOs === "win32" && !ws.isWinHost) return null;
    if ((requiredOs === "darwin" || requiredOs === "linux") && ws.isWinHost) return null;

    const probe = await runLocalHostProbe(api, ws.workspaceId, ws.cwd, ws.isWinHost, { verifyStillAllowed }).catch(
      () => null,
    );
    if (myEpoch !== cacheEpoch || (lastCommittedProbeGen.get(candidate.serverId) ?? 0) > myGen) {
      return null;
    }
    // Never commit capabilities or OS when probe timed out, lacked `===FP_END===`, or lost locality mid-probe!
    if (!probe) {
      return null;
    }
    if (verifyStillAllowed && !(await verifyStillAllowed())) {
      return null;
    }

    lastCommittedProbeGen.set(candidate.serverId, myGen);
    const prevInspect = hostInspectCache.get(candidate.serverId);
    const latestConnected = prevInspect?.hostsListOk ? prevInspect.connectedHosts : connectedHosts;
    hostInspectCache.set(candidate.serverId, {
      connectedHosts: latestConnected,
      hostsListOk: prevInspect?.hostsListOk ?? peersAuthoritative,
      knownOs: probe.os,
      hasGuiSession: probe.hasGuiSession,
      failedRequiredOs: prevInspect?.failedRequiredOs,
      peersAtMs: prevInspect?.peersAtMs,
      probeAtMs: Date.now(),
    });
    rememberHostCapabilitiesMeta({
      hostId: candidate.serverId,
      label: candidate.label || candidate.serverId,
      homePath: probe.homePath,
      hostname: null,
      os: probe.os,
      pathFlavor: probe.pathFlavor,
    });

    // Require positive interactive GUI session evidence (`GUI=1`) before advertising desktop support!
    if (!probe.hasGuiSession) {
      revokeZeroInstallState(stateByLocalServerId.get(candidate.serverId));
      return null;
    }

    if (requiredOs && probe.os !== requiredOs) {
      return null;
    }

    const existing = stateByLocalServerId.get(candidate.serverId);
    if (existing && !existing.revoked) {
      existing.label = candidate.label || existing.label;
      existing.workspaceId = ws.workspaceId;
      existing.cwd = ws.cwd;
      existing.os = probe.os;
      existing.pathFlavor = probe.pathFlavor;
      existing.homePath = probe.homePath;
      existing.supportsNativeDesktopOpen = probe.hasGuiSession;
      existing.connectedHosts = latestConnected;
      existing.mounts = probe.mounts;
      existing.allMountTopology = probe.allMountTopology;
      existing.windowsShareTargets = probe.windowsShareTargets;
      existing.topologyScanStatus = probe.topologyScanStatus;
      existing.sshAliases = probe.sshAliases;
      existing.scannedAtMs = Date.now();
      existing.probeSeq = ++probeCommitSeq;
      syncZeroInstallBridgeSnapshots(existing);
      return existing;
    }

    let inFlightRefreshPromise: Promise<boolean> | null = null;
    const refreshProbe = async (
      authorize?: () => Promise<boolean>,
      options?: { force?: boolean; minFreshMs?: number },
    ): Promise<boolean> => {
      const checkCallerAllowed = async (): Promise<boolean> => {
        const curLive = stateByLocalServerId.get(candidate.serverId);
        if (!curLive || curLive.revoked) return false;
        if (authorize && !(await authorize())) return false;
        const afterLive = stateByLocalServerId.get(candidate.serverId);
        return Boolean(afterLive && !afterLive.revoked && afterLive.supportsNativeDesktopOpen);
      };
      if (!(await checkCallerAllowed())) return false;

      // Coalesce concurrent non-forced probe refreshes (e.g., background stale refresh + immediate action click)
      // while ALWAYS re-checking THIS caller's authorization after the shared probe finishes!
      const isForce = Boolean(options?.force);
      const minFreshMs = options?.minFreshMs;
      if (!isForce && inFlightRefreshPromise) {
        const sharedOk = await inFlightRefreshPromise.catch(() => false);
        if (!(await checkCallerAllowed())) return false;
        const afterShared = stateByLocalServerId.get(candidate.serverId);
        if (
          sharedOk &&
          afterShared &&
          !afterShared.revoked &&
          afterShared.topologyScanStatus === "ok" &&
          (minFreshMs === undefined || Date.now() - afterShared.scannedAtMs < minFreshMs)
        ) {
          return true;
        }
        // If the coalesced probe failed (e.g. another view lost authorization) or didn't refresh sufficiently,
        // fall through to run this caller's own authorized probe.
      }

      const queuedTask = enqueueDaemonProbe(candidate.serverId, async (refreshGen, refreshEpoch): Promise<boolean> => {
        if (refreshEpoch !== cacheEpoch) return false;
        const live = stateByLocalServerId.get(candidate.serverId);
        if (!live || live.revoked) return false;
        // Recheck per-operation authorization INSIDE the probe queue right BEFORE acquiring the daemon client!
        if (!(await checkCallerAllowed())) return false;
        // Post-queue freshness check: if an earlier queued probe JUST updated live state, reuse it without re-probing!
        if (
          !isForce &&
          minFreshMs !== undefined &&
          live.topologyScanStatus === "ok" &&
          Date.now() - live.scannedAtMs < minFreshMs
        ) {
          return true;
        }
        let freshApi: ReturnType<typeof getPaseoClient>;
        try {
          freshApi = getPaseoClient(candidate.serverId);
        } catch {
          return false;
        }
        // Recheck authorization right BEFORE creating the probe terminal!
        const freshProbe = await runLocalHostProbe(
          freshApi,
          live.workspaceId,
          live.cwd,
          live.os === "win32",
          { verifyStillAllowed: checkCallerAllowed },
        ).catch(() => null);
        if (
          !freshProbe ||
          refreshEpoch !== cacheEpoch ||
          (lastCommittedProbeGen.get(candidate.serverId) ?? 0) > refreshGen
        ) {
          return false;
        }
        // Recheck authorization right BEFORE committing refreshed probe state!
        if (!(await checkCallerAllowed())) return false;
        lastCommittedProbeGen.set(candidate.serverId, refreshGen);
        live.os = freshProbe.os;
        live.pathFlavor = freshProbe.pathFlavor;
        live.homePath = freshProbe.homePath;
        live.supportsNativeDesktopOpen = freshProbe.hasGuiSession;
        live.mounts = freshProbe.mounts;
        live.allMountTopology = freshProbe.allMountTopology;
        live.windowsShareTargets = freshProbe.windowsShareTargets;
        live.topologyScanStatus = freshProbe.topologyScanStatus;
        live.sshAliases = freshProbe.sshAliases;
        live.scannedAtMs = Date.now();
        live.probeSeq = ++probeCommitSeq;
        syncZeroInstallBridgeSnapshots(live);
        const prevRefreshInspect = hostInspectCache.get(candidate.serverId);
        hostInspectCache.set(candidate.serverId, {
          connectedHosts: prevRefreshInspect?.connectedHosts ?? live.connectedHosts,
          hostsListOk: prevRefreshInspect?.hostsListOk ?? false,
          knownOs: freshProbe.os,
          hasGuiSession: freshProbe.hasGuiSession,
          failedRequiredOs: prevRefreshInspect?.failedRequiredOs,
          peersAtMs: prevRefreshInspect?.peersAtMs,
          probeAtMs: Date.now(),
        });
        if (!freshProbe.hasGuiSession) {
          revokeZeroInstallState(live);
          return false;
        }
        return true;
      });

      const prevTracked = inFlightRefreshPromise;
      if (!prevTracked) {
        inFlightRefreshPromise = queuedTask;
      }
      try {
        return await queuedTask;
      } finally {
        if (inFlightRefreshPromise === queuedTask) {
          inFlightRefreshPromise = null;
        }
      }
    };

    const created = createZeroInstallBridge(
      {
        localServerId: candidate.serverId,
        label: candidate.label,
        workspaceId: ws.workspaceId,
        cwd: ws.cwd,
        os: probe.os,
        pathFlavor: probe.pathFlavor,
        homePath: probe.homePath,
        supportsNativeDesktopOpen: probe.hasGuiSession,
        revoked: false,
        connectedHosts: latestConnected,
        mounts: probe.mounts,
        allMountTopology: probe.allMountTopology,
        windowsShareTargets: probe.windowsShareTargets,
        topologyScanStatus: probe.topologyScanStatus,
        sshAliases: probe.sshAliases,
        scannedAtMs: Date.now(),
        probeSeq: ++probeCommitSeq,
      },
      refreshProbe,
    );
    stateByLocalServerId.set(candidate.serverId, created);
    return created;
  });

  if (!forceRefresh) {
    activeNormalProbeByDaemon.set(candidate.serverId, { requiredOs, requireLocalTransport, promise: work });
  }
  try {
    const res = await work;
    return res ? { state: res, bridge: pickBridge(res) } : null;
  } finally {
    if (!forceRefresh && activeNormalProbeByDaemon.get(candidate.serverId)?.promise === work) {
      activeNormalProbeByDaemon.delete(candidate.serverId);
    }
  }
}

function matchesRemoteHostByMounts(
  mounts: readonly DiscoveredMount[],
  sshAliases: readonly SshConfigAliasEntry[],
  currentHostId: string,
  currentHostLabel?: string | null,
  remoteEndpoint?: PaseoHostEndpointMeta | null,
): boolean {
  if (mounts.length === 0) return false;
  const meta = readHostCapabilitiesMeta(currentHostId);
  const selfBridge = listDesktopHostBridges().find(
    (b) => b.hostId === currentHostId || b.cachedInfo?.selfServerId === currentHostId,
  );
  const endpoint = remoteEndpoint ?? getEffectiveHostEndpointMeta(currentHostId);
  const parsedHint = parseSshTargetHint(endpoint?.sshTargetHint);
  const hostname = selfBridge?.cachedInfo?.capabilities.hostname ?? meta?.hostname ?? null;
  const seedHosts: Array<string | null | undefined> = [hostname, parsedHint?.host];
  if (hostname) {
    seedHosts.push(stripMdnsSuffix(hostname));
  }
  if (currentHostLabel && isSafeSshHost(currentHostLabel)) {
    seedHosts.push(currentHostLabel, stripMdnsSuffix(currentHostLabel));
  }
  if (endpoint) {
    for (const addr of endpoint.addresses) {
      seedHosts.push(addr, stripMdnsSuffix(addr));
    }
  }
  const candidateHosts = expandCandidateSshHosts(seedHosts, sshAliases);
  if (candidateHosts.size === 0) return false;
  return mounts.some((m) => {
    if (!m.remoteHost) return false;
    const lower = m.remoteHost.trim().toLowerCase();
    return candidateHosts.has(lower) || candidateHosts.has(stripMdnsSuffix(lower));
  });
}

/**
 * Discovers and pre-warms the local Paseo Desktop daemon `L` connected to remote SSH host `currentHostId`
 * WITHOUT requiring FilePort to be installed on `L` and WITHOUT any manual pairing.
 */
export async function warmZeroInstallLocalDesktop(input: {
  currentHostId: string;
  hosts: readonly PluginHostSummary[];
  preferredDesktopHostId?: string;
  forceRefresh?: boolean;
  onlyPreferred?: boolean;
  skipServerIds?: ReadonlySet<string>;
}): Promise<RegisteredDesktopHostBridge | null> {
  const pref = input.preferredDesktopHostId?.trim() || "";
  const clientOs = detectClientOs();
  const managedLocalServerId = await readManagedLocalServerIdTracked();
  const registryPresent = hasPaseoDaemonRegistry();
  const endpointMap = readPaseoHostEndpoints(input.hosts);
  const allHostIds = new Set<string>([input.currentHostId, ...input.hosts.map((h) => h.serverId)]);
  syncRememberedEndpointsAuthoritative(endpointMap, allHostIds, registryPresent);
  const effectiveEndpoints = new Map<string, PaseoHostEndpointMeta>();
  for (const sid of allHostIds) {
    const meta = endpointMap.get(sid) ?? getEffectiveHostEndpointMeta(sid);
    if (meta) effectiveEndpoints.set(sid, meta);
  }
  const hasVerifiedLocalTransport = (serverId: string): boolean =>
    serverId === managedLocalServerId || (registryPresent && endpointMap.get(serverId)?.isLoopback === true);
  const isKnownRemote = (serverId: string): boolean =>
    serverId !== managedLocalServerId && effectiveEndpoints.get(serverId)?.isLoopback === false;

  const candidates = input.hosts
    .filter((h) => {
      if (h.serverId === input.currentHostId || h.status !== "online") return false;
      const isPref = pref.length > 0 && h.serverId === pref;
      if (input.onlyPreferred && !isPref) return false;
      if (!isPref && input.skipServerIds?.has(h.serverId)) return false;
      if (!isPref && isKnownRemote(h.serverId)) return false;
      // Require verified local transport (or explicit preferred selection) before provisioning zero-install!
      if (!isPref && !hasVerifiedLocalTransport(h.serverId)) return false;
      return true;
    })
    .sort((a, b) => {
      if (pref && a.serverId === pref) return -1;
      if (pref && b.serverId === pref) return 1;
      if (clientOs) {
        const aOs = stateByLocalServerId.get(a.serverId)?.os ?? readHostCapabilitiesMeta(a.serverId)?.os ?? null;
        const bOs = stateByLocalServerId.get(b.serverId)?.os ?? readHostCapabilitiesMeta(b.serverId)?.os ?? null;
        if (aOs === clientOs && bOs !== clientOs) return -1;
        if (bOs === clientOs && aOs !== clientOs) return 1;
      }
      return 0;
    });
  if (candidates.length === 0) return null;

  // Manual preference disables the OS guard ONLY for the preferred host itself, never for fallback peers!
  const requiredOsFor = (serverId: string): HostOs | null => (pref && serverId === pref ? null : clientOs);

  const candidateSig = candidates
    .map((c) => c.serverId)
    .sort()
    .join(",");
  const inflightKey = `${input.currentHostId}:${pref}:${input.onlyPreferred ? 1 : 0}:${clientOs ?? ""}:${candidateSig}`;
  const existingInFlight = inFlightByRemoteHost.get(inflightKey);
  if (existingInFlight && !input.forceRefresh) {
    return existingInFlight;
  }

  const work = (async (): Promise<RegisteredDesktopHostBridge | null> => {
    const registeredBridges = listDesktopHostBridges();

    // 1. Handle explicit preferred candidate first (if online)
    const prefCandidate = pref ? candidates.find((c) => c.serverId === pref) : undefined;
    if (prefCandidate) {
      const regPref = registeredBridges.find(
        (b) => b.hostId === prefCandidate.serverId || b.cachedInfo?.selfServerId === prefCandidate.serverId,
      );
      if (regPref?.cachedInfo?.capabilities.supportsNativeDesktopOpen !== false) {
        const peerInfo = await inspectCandidatePeers(prefCandidate.serverId, Boolean(input.forceRefresh));
        const ensured = await ensureZeroInstallBridgeForCandidate({
          candidate: prefCandidate,
          connectedHosts: peerInfo?.connectedHosts ?? [],
          peersAuthoritative: Boolean(peerInfo?.hostsListOk),
          forceRefresh: input.forceRefresh,
          requiredOs: null,
        });
        if (ensured && !ensured.state.revoked && ensured.state.supportsNativeDesktopOpen) return ensured.bridge;
      }
      if (input.onlyPreferred) return null;
    }

    // 2. Automatic peer-link discovery: inspect ALL eligible verified-local candidates' peer lists BEFORE probing!
    const peerMatches: Array<{ candidate: PluginHostSummary; peerInfo: CachedHostInspect; peerSeq: number }> = [];
    for (const candidate of candidates) {
      if (pref && candidate.serverId === pref) continue;
      const candRequiredOs = requiredOsFor(candidate.serverId);
      const regBridge = registeredBridges.find(
        (b) => b.hostId === candidate.serverId || b.cachedInfo?.selfServerId === candidate.serverId,
      );
      if (regBridge?.cachedInfo?.capabilities.supportsNativeDesktopOpen === false) {
        continue;
      }

      const peerInfo = await inspectCandidatePeers(candidate.serverId, Boolean(input.forceRefresh));
      if (!peerInfo) continue;

      const listsRemote = peerInfo.connectedHosts.some((h) => h.serverId === input.currentHostId);
      if (!listsRemote) continue;

      const probeFresh = Boolean(
        !input.forceRefresh &&
          peerInfo.probeAtMs !== undefined &&
          Date.now() - peerInfo.probeAtMs < HOST_CACHE_TTL_MS,
      );
      if (probeFresh && peerInfo.hasGuiSession === false) {
        continue;
      }
      if (candRequiredOs) {
        if (probeFresh && peerInfo.failedRequiredOs?.has(candRequiredOs)) {
          continue;
        }
        const knownOs =
          stateByLocalServerId.get(candidate.serverId)?.os ??
          regBridge?.cachedInfo?.capabilities.os ??
          (probeFresh ? (peerInfo.knownOs ?? null) : null) ??
          readHostCapabilitiesMeta(candidate.serverId)?.os ??
          null;
        if (knownOs && knownOs !== candRequiredOs) {
          continue;
        }
      }

      peerMatches.push({ candidate, peerInfo, peerSeq: peerReadSeq.get(candidate.serverId) ?? 0 });
    }

    let chosen: { candidate: PluginHostSummary; peerInfo: CachedHostInspect; peerSeq: number } | null = null;
    if (peerMatches.length === 1) {
      chosen = peerMatches[0];
    } else if (peerMatches.length > 1) {
      const managedMatches = managedLocalServerId
        ? peerMatches.filter((m) => m.candidate.serverId === managedLocalServerId)
        : [];
      if (managedMatches.length === 1) {
        chosen = managedMatches[0];
      }
    }
    if (!chosen) return null;

    const isAutoCandidateStillLocal = async (serverId: string): Promise<boolean> =>
      isDesktopTargetLocallyAuthorizedLive(serverId, input.hosts);

    // Revalidate transport locality immediately BEFORE provisioning workspace/terminal probes!
    if (!(await isAutoCandidateStillLocal(chosen.candidate.serverId))) {
      return null;
    }

    const ensured = await ensureZeroInstallBridgeForCandidate({
      candidate: chosen.candidate,
      connectedHosts: chosen.peerInfo.connectedHosts,
      peersAuthoritative: chosen.peerInfo.hostsListOk,
      forceRefresh: input.forceRefresh,
      requiredOs: requiredOsFor(chosen.candidate.serverId),
      verifyStillAllowed: () => isAutoCandidateStillLocal(chosen.candidate.serverId),
    });
    if (!ensured || ensured.state.revoked || !ensured.state.supportsNativeDesktopOpen) {
      return null;
    }
    // Revalidate transport locality AGAIN before returning an automatic zero-install bridge!
    if (!(await isAutoCandidateStillLocal(chosen.candidate.serverId))) {
      return null;
    }
    // Recheck live peer list after probe: if a concurrent refresh removed `currentHostId`, do NOT return this bridge!
    const latestInspect = hostInspectCache.get(chosen.candidate.serverId);
    const latestPeers = latestInspect?.connectedHosts ?? ensured.state.connectedHosts;
    if (!latestPeers.some((h) => h.serverId === input.currentHostId)) {
      return null;
    }
    if (
      (peerReadSeq.get(chosen.candidate.serverId) ?? 0) !== chosen.peerSeq &&
      (!latestInspect?.hostsListOk || !latestInspect.connectedHosts.some((h) => h.serverId === input.currentHostId))
    ) {
      return null;
    }
    return ensured.bridge;
  })();

  inFlightByRemoteHost.set(inflightKey, work);
  try {
    return await work;
  } finally {
    if (inFlightByRemoteHost.get(inflightKey) === work) {
      inFlightByRemoteHost.delete(inflightKey);
    }
  }
}

export interface ResolvedRemoteDesktop {
  bridge: RegisteredDesktopHostBridge;
  isLocalSelf: boolean;
  sshTargetHint?: string;
  sshTargetAuthoritative?: boolean;
  remoteAddresses?: string[];
}

export type ResolvedDesktopTarget =
  | {
      kind: "remote_bridge";
      bridge: RegisteredDesktopHostBridge;
      sshTargetHint?: string;
      sshTargetAuthoritative?: boolean;
      remoteAddresses?: string[];
      /** True when this resolution call just executed a fresh zero-install OS mount probe. */
      freshlyProbedMounts?: boolean;
      /** Timestamp (ms) of the last genuine mount scan on this bridge, if known. */
      lastMountScanAtMs?: number;
      /** Already-fetched authorized mounts discovered during resolution, reusable by Settings when !forceRefresh. */
      preloadedMounts?: DiscoveredMount[];
      /** Already-fetched authorized mappings read during resolution, reusable by Settings when !forceRefresh. */
      preloadedMappings?: { revision: string; mappings: MountMapping[] };
    }
  | {
      kind: "local_self";
      bridge: RegisteredDesktopHostBridge | null;
      freshlyProbedMounts?: boolean;
      lastMountScanAtMs?: number;
      preloadedMounts?: DiscoveredMount[];
      preloadedMappings?: { revision: string; mappings: MountMapping[] };
    }
  | {
      kind: "none";
    };

/** Returns the last genuine mount-scan timestamp (ms) for a zero-install bridge, or null if unknown / not scanned yet. */
export function getBridgeLastMountScanAtMs(bridge: RegisteredDesktopHostBridge): number | null {
  if (!bridge.key.startsWith("zero-install:")) return null;
  const bid = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? null;
  if (!bid) return null;
  const st = stateByLocalServerId.get(bid);
  if (!st || st.revoked || st.scannedAtMs <= 0) return null;
  return st.scannedAtMs;
}

async function refreshRegisteredBridgeFresh(
  bridge: RegisteredDesktopHostBridge,
  forceRefresh: boolean,
): Promise<{ info: DesktopInfoSnapshot | null; fresh: boolean }> {
  // When the bridge exposes structured refresh status (all real bridges), keep freshness ownership in the bridge
  // so superseded resolver refreshes NEVER invalidate a newer direct refresh that succeeded!
  if (typeof bridge.refreshInfoWithStatus === "function") {
    const ownAt = bridge.cachedInfoRefreshedAt ?? 0;
    if (!forceRefresh && bridge.cachedInfo && ownAt > 0 && Date.now() - ownAt < HOST_CACHE_TTL_MS) {
      registeredBridgeInvalidated.delete(bridge);
      registeredBridgeInvalidatedAt.delete(bridge);
      registeredBridgeRefreshedAt.set(bridge, ownAt);
      return { info: bridge.cachedInfo, fresh: true };
    }
    const res = await bridge.refreshInfoWithStatus().catch(() => ({ status: "failed" as const }));
    if (res.status === "ok") {
      registeredBridgeInvalidated.delete(bridge);
      registeredBridgeInvalidatedAt.delete(bridge);
      registeredBridgeRefreshedAt.set(bridge, res.refreshedAt);
      return { info: res.info, fresh: true };
    }
    if (res.status === "superseded") {
      const liveAt = bridge.cachedInfoRefreshedAt ?? res.refreshedAt;
      const liveFresh = Boolean(bridge.cachedInfo && liveAt > 0 && Date.now() - liveAt < HOST_CACHE_TTL_MS);
      if (liveFresh) {
        registeredBridgeInvalidated.delete(bridge);
        registeredBridgeInvalidatedAt.delete(bridge);
        registeredBridgeRefreshedAt.set(bridge, liveAt);
      }
      return { info: bridge.cachedInfo, fresh: liveFresh };
    }
    // Failed: only treat as stale if a newer refresh on the bridge has not already restored freshness!
    const liveAt = bridge.cachedInfoRefreshedAt ?? 0;
    if (liveAt > 0 && Date.now() - liveAt < HOST_CACHE_TTL_MS && bridge.cachedInfo) {
      registeredBridgeInvalidated.delete(bridge);
      registeredBridgeInvalidatedAt.delete(bridge);
      registeredBridgeRefreshedAt.set(bridge, liveAt);
      return { info: bridge.cachedInfo, fresh: true };
    }
    registeredBridgeInvalidated.add(bridge);
    registeredBridgeInvalidatedAt.set(bridge, Date.now());
    registeredBridgeRefreshedAt.set(bridge, 0);
    return { info: bridge.cachedInfo, fresh: false };
  }

  // Fallback for bridges without `refreshInfoWithStatus` (e.g. lightweight custom test bridges).
  const invalidated = registeredBridgeInvalidated.has(bridge);
  const lastRefreshed = invalidated
    ? 0
    : Math.max(bridge.cachedInfoRefreshedAt ?? 0, registeredBridgeRefreshedAt.get(bridge) ?? 0);
  const stale = lastRefreshed <= 0 || Date.now() - lastRefreshed >= HOST_CACHE_TTL_MS;
  if (!forceRefresh && !invalidated && bridge.cachedInfo && !stale) {
    return { info: bridge.cachedInfo, fresh: true };
  }
  const epochAtStart = cacheEpoch;
  const mySeq = (registeredBridgeRefreshSeq.get(bridge) ?? 0) + 1;
  registeredBridgeRefreshSeq.set(bridge, mySeq);
  const info = await bridge.refreshInfo().catch(() => null);
  if (epochAtStart === cacheEpoch && registeredBridgeRefreshSeq.get(bridge) === mySeq) {
    if (info) {
      bridge.cachedInfo = info;
      registeredBridgeInvalidated.delete(bridge);
      registeredBridgeInvalidatedAt.delete(bridge);
      const now = Date.now();
      const refreshedAt =
        bridge.cachedInfoRefreshedAt &&
        bridge.cachedInfoRefreshedAt > lastRefreshed &&
        now - bridge.cachedInfoRefreshedAt < HOST_CACHE_TTL_MS
          ? bridge.cachedInfoRefreshedAt
          : now;
      bridge.cachedInfoRefreshedAt = refreshedAt;
      registeredBridgeRefreshedAt.set(bridge, refreshedAt);
      return { info, fresh: true };
    }
    // If a newer direct refresh advanced `cachedInfoRefreshedAt` while we ran, do NOT invalidate it!
    const liveAt = bridge.cachedInfoRefreshedAt ?? 0;
    if (liveAt > lastRefreshed && Date.now() - liveAt < HOST_CACHE_TTL_MS && bridge.cachedInfo) {
      registeredBridgeInvalidated.delete(bridge);
      registeredBridgeInvalidatedAt.delete(bridge);
      registeredBridgeRefreshedAt.set(bridge, liveAt);
      return { info: bridge.cachedInfo, fresh: true };
    }
    registeredBridgeInvalidated.add(bridge);
    registeredBridgeInvalidatedAt.set(bridge, Date.now());
    registeredBridgeRefreshedAt.set(bridge, 0);
    bridge.cachedInfoRefreshedAt = 0;
    return { info: bridge.cachedInfo, fresh: false };
  }
  if (registeredBridgeInvalidated.has(bridge)) {
    return { info: bridge.cachedInfo, fresh: false };
  }
  const latestRefreshed = Math.max(bridge.cachedInfoRefreshedAt ?? 0, registeredBridgeRefreshedAt.get(bridge) ?? 0);
  const newerCommitWon =
    registeredBridgeRefreshSeq.get(bridge) !== mySeq &&
    latestRefreshed > lastRefreshed &&
    Date.now() - latestRefreshed < HOST_CACHE_TTL_MS;
  return { info: bridge.cachedInfo, fresh: Boolean(bridge.cachedInfo && newerCommitWon) };
}

async function resolveDesktopInternal(input: {
  currentHostId: string;
  hosts: readonly PluginHostSummary[];
  preferredDesktopHostId?: string;
  forceRefresh?: boolean;
  currentHostOs?: HostOs | null;
  currentHostHasGui?: boolean | null;
}): Promise<ResolvedDesktopTarget> {
  const probeSeqAtStart = probeCommitSeq;
  const bridges = listDesktopHostBridges();
  let managedLocalServerId = await readManagedLocalServerIdTracked();
  const isSameHost = (b: RegisteredDesktopHostBridge, targetId: string) =>
    b.hostId === targetId || b.cachedInfo?.selfServerId === targetId;

  const hostStatusById = new Map(input.hosts.map((h) => [h.serverId, h.status]));
  const isBridgeOnline = (b: RegisteredDesktopHostBridge): boolean => {
    const id = b.hostId ?? b.cachedInfo?.selfServerId;
    if (!id || id === input.currentHostId) return true;
    const status = hostStatusById.get(id);
    return status === undefined || status === "online";
  };

  // Compute authoritative locality BEFORE refreshing bridges so known-remote & unverified daemons are never probed/initialized!
  const initialHostIds = new Set<string>([input.currentHostId, ...input.hosts.map((h) => h.serverId)]);
  for (const b of bridges) {
    const bid = b.hostId ?? b.cachedInfo?.selfServerId;
    if (bid) initialHostIds.add(bid);
  }
  let registryPresent = hasPaseoDaemonRegistry();
  let endpointMap = readPaseoHostEndpoints(input.hosts);
  syncRememberedEndpointsAuthoritative(endpointMap, initialHostIds, registryPresent);
  let effectiveEndpoints = new Map<string, PaseoHostEndpointMeta>();
  for (const sid of initialHostIds) {
    const meta = endpointMap.get(sid) ?? getEffectiveHostEndpointMeta(sid);
    if (meta) effectiveEndpoints.set(sid, meta);
  }
  const recomputeKnownRemoteIds = (): Set<string> => {
    const set = new Set<string>();
    for (const [sid, meta] of effectiveEndpoints.entries()) {
      if (meta.isLoopback === false && sid !== managedLocalServerId) {
        set.add(sid);
      }
    }
    return set;
  };
  let knownRemoteIds = recomputeKnownRemoteIds();
  const isKnownRemote = (serverId: string): boolean => knownRemoteIds.has(serverId);
  const hasPositiveLocality = (serverId: string): boolean =>
    serverId === managedLocalServerId || (registryPresent && endpointMap.get(serverId)?.isLoopback === true);

  // Live locality revalidation before provisioning zero-install workspaces/probes AND before returning any automatic target!
  const isCandidateStillLocalLive = async (serverId: string): Promise<boolean> =>
    isDesktopTargetLocallyAuthorizedLive(serverId, input.hosts);

  const pref = input.preferredDesktopHostId?.trim();
  const shouldRefreshBridge = (b: RegisteredDesktopHostBridge): boolean => {
    if (!isBridgeOnline(b)) return false;
    if (pref && isSameHost(b, pref)) return true;
    const bid = b.hostId ?? b.cachedInfo?.selfServerId ?? null;
    if (!bid) return true;
    if (isKnownRemote(bid)) return false;
    return hasPositiveLocality(bid);
  };

  const eligibleToRefresh = bridges.filter(shouldRefreshBridge);
  const refreshResults = await Promise.all(
    eligibleToRefresh.map((b) => refreshRegisteredBridgeFresh(b, Boolean(input.forceRefresh))),
  );
  const bridgeFreshMap = new Map<RegisteredDesktopHostBridge, boolean>();
  for (let i = 0; i < eligibleToRefresh.length; i += 1) {
    bridgeFreshMap.set(eligibleToRefresh[i], Boolean(refreshResults[i]?.fresh));
  }

  // Re-read authoritative locality AFTER awaiting bridge refreshes so mid-refresh registry changes take effect immediately!
  managedLocalServerId = await readManagedLocalServerIdTracked();
  const postRefreshIds = new Set<string>(initialHostIds);
  for (const b of bridges) {
    if (!b.label) {
      const summary = input.hosts.find((h) => isSameHost(b, h.serverId));
      if (summary?.label) b.label = summary.label;
    }
    const discoveredId = b.hostId ?? b.cachedInfo?.selfServerId;
    if (discoveredId) postRefreshIds.add(discoveredId);
  }
  registryPresent = hasPaseoDaemonRegistry();
  endpointMap = readPaseoHostEndpoints(input.hosts);
  syncRememberedEndpointsAuthoritative(endpointMap, postRefreshIds, registryPresent);
  effectiveEndpoints = new Map<string, PaseoHostEndpointMeta>();
  for (const sid of postRefreshIds) {
    const meta = endpointMap.get(sid) ?? getEffectiveHostEndpointMeta(sid);
    if (meta) effectiveEndpoints.set(sid, meta);
  }
  knownRemoteIds = recomputeKnownRemoteIds();

  const onlineBridges = bridges.filter(isBridgeOnline);
  const guiBridges = onlineBridges.filter((b) => b.cachedInfo?.capabilities.supportsNativeDesktopOpen === true);
  const nonGuiRegisteredIds = new Set<string>();
  for (const b of onlineBridges) {
    if (b.cachedInfo?.capabilities.supportsNativeDesktopOpen === false) {
      if (b.hostId) nonGuiRegisteredIds.add(b.hostId);
      if (b.cachedInfo.selfServerId) nonGuiRegisteredIds.add(b.cachedInfo.selfServerId);
    }
  }
  const isRegisteredNonGui = (serverId: string): boolean => nonGuiRegisteredIds.has(serverId);

  const onlineHostIds = new Set<string>([input.currentHostId]);
  for (const h of input.hosts) {
    if (h.status === "online") onlineHostIds.add(h.serverId);
  }
  for (const b of onlineBridges) {
    const bid = b.hostId ?? b.cachedInfo?.selfServerId;
    if (bid) onlineHostIds.add(bid);
  }

  const currentEndpoint = effectiveEndpoints.get(input.currentHostId) ?? null;

  const clientOs = detectClientOs();
  const isOsCompatible = (os: HostOs | null | undefined): boolean => !clientOs || !os || os === clientOs;

  const selfBridge = onlineBridges.find((b) => isSameHost(b, input.currentHostId)) ?? null;
  const selfGui = guiBridges.find((b) => isSameHost(b, input.currentHostId)) ?? null;
  const currentMeta = readHostCapabilitiesMeta(input.currentHostId);
  const currentOs: HostOs | null =
    input.currentHostOs ?? selfBridge?.cachedInfo?.capabilities.os ?? currentMeta?.os ?? null;
  const currentHasGui: boolean | null =
    input.currentHostHasGui ?? selfBridge?.cachedInfo?.capabilities.supportsNativeDesktopOpen ?? null;

  const isPeerDataFreshFor = (bridge: RegisteredDesktopHostBridge): boolean =>
    isRegisteredBridgeCurrentlyFresh(bridge);

  // Prefer current authoritative registry metadata; treat an authoritative profile with NO SSH endpoint as explicit absence!
  const resolveSshHintFor = (
    bridge: RegisteredDesktopHostBridge,
    liveEndpoint: PaseoHostEndpointMeta | null,
    isAuthoritativeProfile: boolean,
    snapshotOverride?: DesktopInfoSnapshot | null,
  ): string | undefined => {
    if (isAuthoritativeProfile) {
      return pickValidSshTargetHint(liveEndpoint?.sshTargetHint);
    }
    const endpointHint = pickValidSshTargetHint(liveEndpoint?.sshTargetHint);
    if (endpointHint) return endpointHint;
    if (!isPeerDataFreshFor(bridge)) return undefined;
    const bridgeInfo = snapshotOverride ?? bridge.cachedInfo;
    return pickValidSshTargetHint(
      bridgeInfo?.connectedHosts.find((h) => h.serverId === input.currentHostId)?.targetDescription,
    );
  };

  const preloadedMountsByBridge = new Map<
    RegisteredDesktopHostBridge,
    { mounts: DiscoveredMount[]; scannedAtMs: number; forced: boolean }
  >();
  const preloadedMappingsByBridge = new Map<RegisteredDesktopHostBridge, { revision: string; mappings: MountMapping[] }>();

  const buildRemoteTarget = (
    bridge: RegisteredDesktopHostBridge,
    snapshotOverride?: DesktopInfoSnapshot | null,
  ): ResolvedDesktopTarget => {
    const liveRegPresent = hasPaseoDaemonRegistry();
    const liveProfile = liveRegPresent ? (readPaseoHostEndpoints(input.hosts).get(input.currentHostId) ?? null) : null;
    const effectiveLive = liveRegPresent ? liveProfile : currentEndpoint;
    const sshTargetAuthoritative = Boolean(liveRegPresent && liveProfile !== null);
    const bid = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? null;
    const zeroState = bridge.key.startsWith("zero-install:") && bid ? (stateByLocalServerId.get(bid) ?? null) : null;
    const preMountRec = preloadedMountsByBridge.get(bridge) ?? null;
    const preMapRec = preloadedMappingsByBridge.get(bridge) ?? null;
    const lastMountScanAtMs =
      zeroState && !zeroState.revoked && zeroState.scannedAtMs > 0
        ? zeroState.scannedAtMs
        : preMountRec?.scannedAtMs;
    const preloadedMounts =
      zeroState && !zeroState.revoked && zeroState.scannedAtMs > 0
        ? [...zeroState.mounts]
        : preMountRec
          ? [...preMountRec.mounts]
          : undefined;
    return {
      kind: "remote_bridge",
      bridge,
      sshTargetHint: resolveSshHintFor(bridge, effectiveLive, sshTargetAuthoritative, snapshotOverride),
      sshTargetAuthoritative,
      remoteAddresses:
        effectiveLive && effectiveLive.addresses.length > 0 ? effectiveLive.addresses.slice(0, 16) : undefined,
      freshlyProbedMounts: Boolean((zeroState && zeroState.probeSeq > probeSeqAtStart) || preMountRec?.forced),
      ...(lastMountScanAtMs !== undefined ? { lastMountScanAtMs } : {}),
      ...(preloadedMounts ? { preloadedMounts } : {}),
      ...(preMapRec ? { preloadedMappings: { revision: preMapRec.revision, mappings: [...preMapRec.mappings] } } : {}),
    };
  };

  const returnAutomaticRemote = async (
    bridge: RegisteredDesktopHostBridge,
    opts?: { requireLivePeer?: boolean },
  ): Promise<ResolvedDesktopTarget | null> => {
    const bid = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? null;
    if (!bid || !(await isCandidateStillLocalLive(bid))) return null;
    if (bridge.key.startsWith("zero-install:")) {
      const warmed = stateByLocalServerId.get(bid);
      if (!warmed || warmed.revoked || !warmed.supportsNativeDesktopOpen) return null;
      const baseSnap = bridge.cachedInfo;
      if (!baseSnap || baseSnap.capabilities.supportsNativeDesktopOpen !== true) return null;
      if (opts?.requireLivePeer) {
        const latestInspect = hostInspectCache.get(bid);
        const peerFresh = Boolean(
          latestInspect?.hostsListOk &&
            latestInspect.peersAtMs !== undefined &&
            Date.now() - latestInspect.peersAtMs < HOST_CACHE_TTL_MS,
        );
        if (!peerFresh || !latestInspect!.connectedHosts.some((h) => h.serverId === input.currentHostId)) {
          return null;
        }
        return buildRemoteTarget(bridge, { ...baseSnap, connectedHosts: latestInspect!.connectedHosts });
      }
      return buildRemoteTarget(bridge, baseSnap);
    }
    if (!listDesktopHostBridges().includes(bridge)) return null;
    const liveSnapshot = bridge.cachedInfo;
    if (!liveSnapshot || liveSnapshot.capabilities.supportsNativeDesktopOpen !== true) return null;
    if (opts?.requireLivePeer) {
      if (!isPeerDataFreshFor(bridge)) return null;
      if (!liveSnapshot.connectedHosts.some((h) => h.serverId === input.currentHostId)) {
        return null;
      }
    }
    return buildRemoteTarget(bridge, liveSnapshot);
  };

  const returnAutomaticSelf = async (
    bridge: RegisteredDesktopHostBridge | null,
  ): Promise<ResolvedDesktopTarget | null> => {
    if (!(await isCandidateStillLocalLive(input.currentHostId))) return null;
    return { kind: "local_self", bridge };
  };

  const getKnownOsForHost = (serverId: string): HostOs | null => {
    if (serverId === input.currentHostId) return currentOs;
    const reg = onlineBridges.find((b) => isSameHost(b, serverId));
    if (reg?.cachedInfo?.capabilities.os) return reg.cachedInfo.capabilities.os;
    const warmed = stateByLocalServerId.get(serverId);
    if (warmed && !warmed.revoked) return warmed.os;
    const inspected = hostInspectCache.get(serverId);
    if (inspected?.knownOs && inspected.probeAtMs !== undefined && Date.now() - inspected.probeAtMs < HOST_CACHE_TTL_MS) {
      return inspected.knownOs;
    }
    return readHostCapabilitiesMeta(serverId)?.os ?? null;
  };

  // Tier 0: Explicit user preference (`preferredDesktopHostId` — the ONLY manual override for remote/cross-OS/unverified hosts)
  if (pref) {
    const matchedPref = guiBridges.find((b) => isSameHost(b, pref));
    if (matchedPref) {
      return isSameHost(matchedPref, input.currentHostId)
        ? { kind: "local_self", bridge: matchedPref }
        : buildRemoteTarget(matchedPref);
    }
    if (pref === input.currentHostId) {
      if (isRegisteredNonGui(pref) || currentHasGui === false) {
        return { kind: "none" };
      }
      if (!selfBridge && input.currentHostHasGui === true) {
        return { kind: "local_self", bridge: null };
      }
    } else if (!isRegisteredNonGui(pref)) {
      const zeroPref = await warmZeroInstallLocalDesktop({
        currentHostId: input.currentHostId,
        hosts: input.hosts,
        preferredDesktopHostId: pref,
        onlyPreferred: true,
        forceRefresh: input.forceRefresh,
      });
      if (zeroPref) {
        return buildRemoteTarget(zeroPref);
      }
    }
  }

  // Tier 1: Authoritative managed desktop daemon identity OR unique local transport (`directPipe`/`directSocket`/loopback `directTcp`)
  const localCandidateIds: string[] =
    managedLocalServerId &&
    onlineHostIds.has(managedLocalServerId) &&
    isOsCompatible(getKnownOsForHost(managedLocalServerId))
      ? [managedLocalServerId]
      : [...onlineHostIds].filter(
          (id) =>
            !isKnownRemote(id) &&
            registryPresent &&
            endpointMap.get(id)?.isLoopback === true &&
            isOsCompatible(getKnownOsForHost(id)),
        );

  if (localCandidateIds.length === 1) {
    const loopId = localCandidateIds[0];
    if (loopId === input.currentHostId) {
      if (selfGui && isOsCompatible(selfGui.cachedInfo?.capabilities.os ?? currentOs)) {
        const confirmed = await returnAutomaticSelf(selfGui);
        if (confirmed) return confirmed;
      }
      if (isRegisteredNonGui(loopId) || currentHasGui === false) {
        return { kind: "none" };
      }
      if (!selfBridge && input.currentHostHasGui === true && isOsCompatible(currentOs)) {
        const confirmed = await returnAutomaticSelf(null);
        if (confirmed) return confirmed;
      }
    } else {
      const regLoopGui = guiBridges.find((b) => isSameHost(b, loopId));
      if (regLoopGui && isOsCompatible(regLoopGui.cachedInfo?.capabilities.os)) {
        const confirmed = await returnAutomaticRemote(regLoopGui);
        if (confirmed) return confirmed;
      }
      if (isRegisteredNonGui(loopId)) {
        return { kind: "none" };
      }
      const loopSummary = input.hosts.find((h) => h.serverId === loopId && h.status === "online");
      if (loopSummary && (await isCandidateStillLocalLive(loopSummary.serverId))) {
        const peerInfo = await inspectCandidatePeers(loopSummary.serverId, Boolean(input.forceRefresh));
        // Revalidate transport locality immediately BEFORE provisioning zero-install workspace/terminal probe!
        if (await isCandidateStillLocalLive(loopSummary.serverId)) {
          const ensured = await ensureZeroInstallBridgeForCandidate({
            candidate: loopSummary,
            connectedHosts: peerInfo?.connectedHosts ?? [],
            peersAuthoritative: Boolean(peerInfo?.hostsListOk),
            forceRefresh: input.forceRefresh,
            requiredOs: clientOs,
            verifyStillAllowed: () => isCandidateStillLocalLive(loopSummary.serverId),
          });
          if (ensured && !ensured.state.revoked && ensured.state.supportsNativeDesktopOpen) {
            const confirmed = await returnAutomaticRemote(ensured.bridge);
            if (confirmed) return confirmed;
          }
          if (hostInspectCache.get(loopId)?.hasGuiSession === false) {
            return { kind: "none" };
          }
        }
      }
    }
  }

  // Verified-local, OS-compatible registered GUI bridges (positive locality required in ALL automatic tiers!)
  const otherGuiBridges = guiBridges
    .filter((b) => {
      if (isSameHost(b, input.currentHostId)) return false;
      const bid = b.hostId ?? b.cachedInfo?.selfServerId ?? "";
      if (!bid || isKnownRemote(bid) || !hasPositiveLocality(bid)) return false;
      return isOsCompatible(b.cachedInfo?.capabilities.os);
    })
    .sort((a, b) => {
      if (!clientOs) return 0;
      const aMatch = a.cachedInfo?.capabilities.os === clientOs ? 0 : 1;
      const bMatch = b.cachedInfo?.capabilities.os === clientOs ? 0 : 1;
      return aMatch - bMatch;
    });

  // Tier 2: Unified verified peer link (`connectedHosts` lists `currentHostId`) across BOTH registered & verified-local zero-install BEFORE probing!
  const peerCandidates = new Map<
    string,
    {
      serverId: string;
      guiBridge: RegisteredDesktopHostBridge | null;
      hostSummary: PluginHostSummary | null;
      connectedHosts: DesktopInfoSnapshot["connectedHosts"];
      peersAuthoritative: boolean;
      peerSeq: number;
    }
  >();

  for (const b of otherGuiBridges) {
    if (!bridgeFreshMap.get(b) || !isPeerDataFreshFor(b)) continue;
    const liveSnap = b.cachedInfo;
    if (liveSnap?.connectedHosts.some((h) => h.serverId === input.currentHostId)) {
      const bid = b.hostId ?? liveSnap.selfServerId ?? b.key;
      peerCandidates.set(bid, {
        serverId: bid,
        guiBridge: b,
        hostSummary: null,
        connectedHosts: liveSnap.connectedHosts,
        peersAuthoritative: true,
        peerSeq: 0,
      });
    }
  }

  for (const h of input.hosts) {
    if (h.serverId === input.currentHostId || h.status !== "online") continue;
    if (isRegisteredNonGui(h.serverId) || isKnownRemote(h.serverId)) continue;
    // Never provision a zero-install workspace/terminal on a host lacking verified local transport!
    if (!hasPositiveLocality(h.serverId)) continue;
    if (peerCandidates.has(h.serverId)) continue;
    if (otherGuiBridges.some((b) => isSameHost(b, h.serverId))) continue;
    if (!isOsCompatible(getKnownOsForHost(h.serverId))) continue;
    if (!(await isCandidateStillLocalLive(h.serverId))) continue;
    const peerInfo = await inspectCandidatePeers(h.serverId, Boolean(input.forceRefresh));
    if (!peerInfo) continue;
    if (!peerInfo.connectedHosts.some((p) => p.serverId === input.currentHostId)) continue;
    const probeFresh = Boolean(
      !input.forceRefresh &&
        peerInfo.probeAtMs !== undefined &&
        Date.now() - peerInfo.probeAtMs < HOST_CACHE_TTL_MS,
    );
    if (probeFresh && peerInfo.hasGuiSession === false) continue;
    if (clientOs && probeFresh && peerInfo.failedRequiredOs?.has(clientOs)) continue;
    peerCandidates.set(h.serverId, {
      serverId: h.serverId,
      guiBridge: null,
      hostSummary: h,
      connectedHosts: peerInfo.connectedHosts,
      peersAuthoritative: peerInfo.hostsListOk,
      peerSeq: peerReadSeq.get(h.serverId) ?? 0,
    });
  }

  let uniquePeer: {
    serverId: string;
    guiBridge: RegisteredDesktopHostBridge | null;
    hostSummary: PluginHostSummary | null;
    connectedHosts: DesktopInfoSnapshot["connectedHosts"];
    peersAuthoritative: boolean;
    peerSeq: number;
  } | null = null;
  if (peerCandidates.size === 1) {
    uniquePeer = [...peerCandidates.values()][0];
  } else if (peerCandidates.size > 1 && managedLocalServerId) {
    const managedPeer = peerCandidates.get(managedLocalServerId) ?? null;
    if (managedPeer) {
      uniquePeer = managedPeer;
    }
  }

  if (uniquePeer) {
    if (uniquePeer.guiBridge) {
      const confirmed = await returnAutomaticRemote(uniquePeer.guiBridge, { requireLivePeer: true });
      if (confirmed) return confirmed;
    }
    if (uniquePeer.hostSummary && (await isCandidateStillLocalLive(uniquePeer.serverId))) {
      const ensured = await ensureZeroInstallBridgeForCandidate({
        candidate: uniquePeer.hostSummary,
        connectedHosts: uniquePeer.connectedHosts,
        peersAuthoritative: uniquePeer.peersAuthoritative,
        forceRefresh: input.forceRefresh,
        requiredOs: clientOs,
        verifyStillAllowed: () => isCandidateStillLocalLive(uniquePeer.serverId),
      });
      if (ensured && !ensured.state.revoked && ensured.state.supportsNativeDesktopOpen) {
        // Recheck peer list AND live locality after probe so concurrent peer removal or transport switch cannot be bypassed!
        const latestInspect = hostInspectCache.get(uniquePeer.serverId);
        const latestPeers = latestInspect?.connectedHosts ?? ensured.state.connectedHosts;
        const peerStillValid =
          latestPeers.some((p) => p.serverId === input.currentHostId) &&
          ((peerReadSeq.get(uniquePeer.serverId) ?? 0) === uniquePeer.peerSeq ||
            (Boolean(latestInspect?.hostsListOk) &&
              latestInspect!.connectedHosts.some((p) => p.serverId === input.currentHostId)));
        if (peerStillValid) {
          const confirmed = await returnAutomaticRemote(ensured.bridge, { requireLivePeer: true });
          if (confirmed) return confirmed;
        }
      }
    }
  }

  // Tier 3: Verified saved mount mapping association (100% read-only selection; requires positive locality!)
  const mappedCandidates = new Map<
    string,
    {
      serverId: string;
      guiBridge: RegisteredDesktopHostBridge | null;
      hostSummary: PluginHostSummary | null;
    }
  >();
  const addMappedCandidate = (rawId: string) => {
    const did = rawId.trim();
    if (
      !did ||
      did === "local" ||
      did === input.currentHostId ||
      isRegisteredNonGui(did) ||
      isKnownRemote(did) ||
      !hasPositiveLocality(did) ||
      mappedCandidates.has(did)
    ) {
      return;
    }
    const gui = otherGuiBridges.find((b) => isSameHost(b, did)) ?? null;
    const summary = !gui ? (input.hosts.find((h) => h.serverId === did && h.status === "online") ?? null) : null;
    if (!gui && !summary) return;
    if (!isOsCompatible(getKnownOsForHost(did))) return;
    mappedCandidates.set(did, { serverId: did, guiBridge: gui, hostSummary: summary });
  };

  for (const m of readClientMappingsStore().mappings) {
    if (!m.enabled || m.remoteHostId !== input.currentHostId) continue;
    addMappedCandidate(m.desktopHostId ?? "");
  }
  for (const b of otherGuiBridges) {
    if (typeof b.listMappingsReadOnly !== "function") continue;
    const bid = b.hostId ?? b.cachedInfo?.selfServerId ?? "";
    if (!bid || !(await isCandidateStillLocalLive(bid))) continue;
    const mapRes = await b.listMappingsReadOnly().catch(() => null);
    if (
      mapRes &&
      listUnsyncedClientMappingOpsForDesktop(bid).length === 0 &&
      listPendingClientDeletesForDesktop(bid).length === 0
    ) {
      preloadedMappingsByBridge.set(b, mapRes);
    }
    if (mapRes?.mappings.some((m) => m.enabled && m.remoteHostId === input.currentHostId)) {
      addMappedCandidate(bid);
    }
  }

  if (mappedCandidates.size === 1) {
    const only = [...mappedCandidates.values()][0];
    if (only.guiBridge) {
      const confirmed = await returnAutomaticRemote(only.guiBridge);
      if (confirmed) return confirmed;
    }
    if (only.hostSummary && (await isCandidateStillLocalLive(only.hostSummary.serverId))) {
      const peerInfo = await inspectCandidatePeers(only.hostSummary.serverId, Boolean(input.forceRefresh));
      if (await isCandidateStillLocalLive(only.hostSummary.serverId)) {
        const ensured = await ensureZeroInstallBridgeForCandidate({
          candidate: only.hostSummary,
          connectedHosts: peerInfo?.connectedHosts ?? [],
          peersAuthoritative: Boolean(peerInfo?.hostsListOk),
          forceRefresh: input.forceRefresh,
          requiredOs: clientOs,
          verifyStillAllowed: () => isCandidateStillLocalLive(only.serverId),
        });
        if (ensured && !ensured.state.revoked && ensured.state.supportsNativeDesktopOpen) {
          const confirmed = await returnAutomaticRemote(ensured.bridge);
          if (confirmed) return confirmed;
        }
      }
    }
  }

  // Tier 4: Read-only unique live mount association (ZERO workspace creation or terminal spawning, requires positive locality!)
  const currentCannotBeLocalSelf =
    (clientOs !== null && ((currentOs !== null && currentOs !== clientOs) || currentHasGui === false)) ||
    isKnownRemote(input.currentHostId) ||
    !hasPositiveLocality(input.currentHostId);

  if (currentCannotBeLocalSelf) {
    const currentHostLabel =
      input.hosts.find((h) => h.serverId === input.currentHostId)?.label ??
      selfBridge?.label ??
      currentMeta?.label ??
      null;

    const mountWinnerById = new Map<string, RegisteredDesktopHostBridge>();
    const forcedMountScan = Boolean(input.forceRefresh);
    const tier4Results = await Promise.all(
      otherGuiBridges.map(async (b) => {
        if (clientOs && b.cachedInfo?.capabilities.os && b.cachedInfo.capabilities.os !== clientOs) {
          return null;
        }
        const bid = b.hostId ?? b.cachedInfo?.selfServerId ?? "";
        if (!bid || !(await isCandidateStillLocalLive(bid))) return null;
        const mRes = await b.discoverMounts(forcedMountScan).catch(() => null);
        return { b, bid, mRes };
      }),
    );
    for (const item of tier4Results) {
      if (!item) continue;
      const { b, bid, mRes } = item;
      if (mRes) {
        const parsedScan = Date.parse(mRes.scannedAt);
        preloadedMountsByBridge.set(b, {
          mounts: mRes.mounts,
          scannedAtMs: Number.isFinite(parsedScan) ? parsedScan : Date.now(),
          forced: forcedMountScan,
        });
      }
      if (mRes && matchesRemoteHostByMounts(mRes.mounts, [], input.currentHostId, currentHostLabel, currentEndpoint)) {
        mountWinnerById.set(bid, b);
      }
    }
    for (const candidate of input.hosts) {
      if (candidate.serverId === input.currentHostId || candidate.status !== "online") continue;
      if (
        isRegisteredNonGui(candidate.serverId) ||
        isKnownRemote(candidate.serverId) ||
        !hasPositiveLocality(candidate.serverId) ||
        mountWinnerById.has(candidate.serverId)
      ) {
        continue;
      }
      const existing = stateByLocalServerId.get(candidate.serverId);
      if (!existing || existing.revoked || !existing.supportsNativeDesktopOpen) continue;
      if (clientOs && existing.os !== clientOs) continue;
      if (
        matchesRemoteHostByMounts(
          existing.mounts,
          existing.sshAliases,
          input.currentHostId,
          currentHostLabel,
          currentEndpoint,
        )
      ) {
        mountWinnerById.set(candidate.serverId, existing.autoBridge);
      }
    }
    if (mountWinnerById.size === 1) {
      const winner = [...mountWinnerById.values()][0];
      const confirmed = await returnAutomaticRemote(winner);
      if (confirmed) return confirmed;
    }
  }

  // Tier 5: Verified local self — strictly requires positive locality (`managedLocalServerId === currentHostId` or `isLoopback === true`)!
  const selfAllowed = !isKnownRemote(input.currentHostId) && hasPositiveLocality(input.currentHostId);
  if (selfAllowed) {
    if (selfGui) {
      const selfOs = selfGui.cachedInfo?.capabilities.os ?? currentOs;
      if (!clientOs || !selfOs || selfOs === clientOs) {
        const confirmed = await returnAutomaticSelf(selfGui);
        if (confirmed) return confirmed;
      }
    } else if (
      !selfBridge &&
      (!pref || pref === input.currentHostId) &&
      input.currentHostHasGui === true &&
      (!clientOs || (currentOs !== null && currentOs === clientOs))
    ) {
      const confirmed = await returnAutomaticSelf(null);
      if (confirmed) return confirmed;
    }
  }

  // Fail closed: never route native desktop actions or clipboard reads to an unverified remote host.
  return { kind: "none" };
}

/**
 * Resolves the authoritative desktop execution target for Explorer (`panel.tsx`) and Settings (`connections.tsx`):
 * returns `{ kind: "remote_bridge", ... }`, `{ kind: "local_self", ... }`, or `{ kind: "none" }`.
 * Callers must require `kind === "local_self"` before running local-host desktop/clipboard/mapping RPCs.
 */
export async function resolveDesktopExecutionTarget(input: {
  currentHostId: string;
  hosts: readonly PluginHostSummary[];
  preferredDesktopHostId?: string;
  forceRefresh?: boolean;
  currentHostOs?: HostOs | null;
  currentHostHasGui?: boolean | null;
}): Promise<ResolvedDesktopTarget> {
  return resolveDesktopInternal(input);
}

/**
 * Unified desktop bridge resolver returning a concrete `RegisteredDesktopHostBridge` (or `null`).
 */
export async function resolveUnifiedDesktopBridge(input: {
  currentHostId: string;
  hosts: readonly PluginHostSummary[];
  preferredDesktopHostId?: string;
  forceRefresh?: boolean;
  currentHostOs?: HostOs | null;
  currentHostHasGui?: boolean | null;
}): Promise<ResolvedRemoteDesktop | null> {
  const target = await resolveDesktopInternal(input);
  if (target.kind === "remote_bridge") {
    return {
      bridge: target.bridge,
      isLocalSelf: false,
      sshTargetHint: target.sshTargetHint,
      sshTargetAuthoritative: target.sshTargetAuthoritative,
      remoteAddresses: target.remoteAddresses,
    };
  }
  if (target.kind === "local_self" && target.bridge) {
    return {
      bridge: target.bridge,
      isLocalSelf: true,
    };
  }
  return null;
}

function normalizeLocalPrefixKey(raw: string): string {
  const cleaned = raw.trim().replaceAll("\\", "/").replace(/\/+$/, "");
  if (/^[a-zA-Z]:$/.test(cleaned)) return `${cleaned.toLowerCase()}/`;
  if (/^[a-zA-Z]:\//.test(cleaned)) return cleaned.toLowerCase();
  return cleaned.length > 0 ? cleaned : "/";
}

function stripMdnsSuffix(host: string): string {
  return host.replace(/\.(local|lan)$/i, "");
}

const WIN_AUTOMAP_STDIN_SCRIPT = [
  "$ErrorActionPreference='SilentlyContinue';",
  "try{[Console]::SetIn([IO.StreamReader]::new([Console]::OpenStandardInput(16384),[Console]::InputEncoding,$false,16384))}catch{};",
  "Write-Output '===FP_AM_READY===';",
  "$b='';$i=0;",
  "while($null -ne ($ln=[Console]::In.ReadLine())){",
  "$ln=$ln.Trim();",
  "if($ln -eq 'GO'){break}",
  "elseif($ln.StartsWith('P+')){$b+=$ln.Substring(2)}",
  "elseif($ln -eq 'P!'){",
  "$p=if($b){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b))}else{''};",
  "$b='';",
  "if($p -and (Test-Path -LiteralPath $p)){Write-Output('===FP_HIT='+$i+'===')};",
  "$i++",
  "}",
  "};",
  "Write-Output '===FP_MATCH_DONE===';",
  "Start-Sleep -Milliseconds 300",
].join("\n");

/**
 * Probes ALL candidate local paths across one or more unknown-export mounts in a SINGLE bounded
 * authorized daemon terminal (`FilePort AutoMap`), using a zero-stdin direct `-EncodedCommand`
 * when candidates fit under the Windows command-line budget (zero ConPTY stdin overhead!) and
 * falling back to ConPTY-safe 180-char stdin frames only for huge candidate batches.
 */
async function probeExistingPrefixesBatchOnDaemon(
  state: ZeroInstallLocalState,
  candidates: ReadonlyArray<{ remotePrefix: string; localTestPath: string }>,
  requireLocalTransport: boolean,
  authorize?: () => Promise<boolean>,
): Promise<Set<number>> {
  const hits = new Set<number>();
  if (candidates.length === 0) return hits;
  if (authorize && !(await authorize())) return hits;
  if (requireLocalTransport && !(await isDaemonStillLocalLive(state.localServerId))) {
    return hits;
  }
  let api: ReturnType<typeof getPaseoClient>;
  try {
    api = getPaseoClient(state.localServerId);
  } catch {
    return hits;
  }

  let command: string;
  let args: string[];
  let stdinInput: string | undefined;
  if (state.os === "win32") {
    const stdinLines: string[] = [];
    for (const cand of candidates) {
      stdinLines.push(...encodeStdinChunkLines("P+", cand.localTestPath.replaceAll("/", "\\")), "P!");
    }
    stdinLines.push("GO");
    stdinInput = `${stdinLines.join("\n")}\n`;
    command = WIN_PS_EXE;
    args = ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShellEncodedCommand(WIN_AUTOMAP_STDIN_SCRIPT)];
  } else {
    command = "/bin/sh";
    args = [
      "-c",
      'i=0; for p in "$@"; do if [ -e "$p" ]; then printf "===FP_HIT=%d===\\n" "$i"; fi; i=$((i+1)); done; echo "===FP_MATCH_DONE==="; sleep 0.3 2>/dev/null || sleep 1',
      "fp",
      ...candidates.map((c) => c.localTestPath),
    ];
  }

  const deadline = monotonicNowMs() + PREFIX_PROBE_TIMEOUT_MS;
  const handle = await createBoundedTerminal(
    api,
    {
      workspaceId: state.workspaceId,
      cwd: state.cwd,
      name: "FilePort AutoMap",
      command,
      args,
      size: { rows: 64, cols: 240 },
    },
    Math.max(50, deadline - monotonicNowMs()),
  );
  if (!handle) {
    return hits;
  }

  let writeStarted = !stdinInput;
  const writeState: { outcome: "pending" | "ok" | "timeout" | "unauthorized" | "failed" } = {
    outcome: stdinInput ? "pending" : "ok",
  };
  const getWriteOutcome = (): "pending" | "ok" | "timeout" | "unauthorized" | "failed" => writeState.outcome;
  const sender = stdinInput ? resolveTerminalSender(handle) : null;
  let lastSig = "";
  let unchangedPolls = 0;
  const parseCompactHits = (compact: string): boolean => {
    const hitRe = /===FP_HIT=(\d+)===/g;
    let hm: RegExpExecArray | null;
    while ((hm = hitRe.exec(compact)) !== null) {
      const idx = Number.parseInt(hm[1], 10);
      if (Number.isInteger(idx) && idx >= 0 && idx < candidates.length) {
        hits.add(idx);
      }
    }
    const setMatch = /===FP_MATCH_SET=([0-9,]+)===/.exec(compact);
    if (setMatch) {
      for (const part of setMatch[1].split(",")) {
        const idx = Number.parseInt(part, 10);
        if (Number.isInteger(idx) && idx >= 0 && idx < candidates.length) {
          hits.add(idx);
        }
      }
      return true;
    }
    const matchIdx = /===FP_MATCH_IDX=(\d+)===/.exec(compact);
    if (matchIdx) {
      const idx = Number.parseInt(matchIdx[1], 10);
      if (Number.isInteger(idx) && idx >= 0 && idx < candidates.length) {
        hits.add(idx);
      }
      return true;
    }
    return compact.includes("===FP_MATCH_DONE===") || compact.includes("===FP_MATCH_NONE===");
  };
  try {
    while (true) {
      if (getWriteOutcome() === "unauthorized") {
        return new Set<number>();
      }
      const remaining = deadline - monotonicNowMs();
      if (remaining <= 0) break;
      const cap = await withTimeout(
        handle.capture({ stripAnsi: true }).catch(() => null),
        remaining,
        null,
      );
      if (getWriteOutcome() === "unauthorized") {
        return new Set<number>();
      }
      if (cap && Array.isArray(cap.lines) && cap.lines.length > 0) {
        // Compact out PTY wrapping newlines/whitespace so markers wrapped across rows ALWAYS parse!
        const compact = cap.lines.join("").replace(/\s+/g, "");
        if (!writeStarted && stdinInput && compact.includes("===FP_AM_READY===")) {
          if (!sender) {
            return hits;
          }
          writeStarted = true;
          unchangedPolls = 0;
          // Stream stdin concurrently WITHOUT pausing the writer for captures, while this polling loop
          // continues harvesting live `===FP_HIT=<i>===` frames in parallel even if a later write stalls (#12)!
          void writeChunkedStdinToTerminal(sender, stdinInput, true, deadline, authorize)
            .then((st) => {
              writeState.outcome = st;
            })
            .catch(() => {
              writeState.outcome = "failed";
            });
        }
        // Incrementally harvest bounded per-hit frames on EVERY poll so earlier hits survive later timeouts!
        if (parseCompactHits(compact)) {
          return getWriteOutcome() === "unauthorized" ? new Set<number>() : hits;
        }
        const sig = `${compact.length}:${compact.slice(-128)}`;
        if (sig !== lastSig) {
          lastSig = sig;
          unchangedPolls = 0;
        } else {
          unchangedPolls += 1;
        }
      } else {
        unchangedPolls += 1;
      }
      const curOutcome = getWriteOutcome();
      if (curOutcome === "unauthorized") {
        return new Set<number>();
      }
      if (curOutcome === "failed" || curOutcome === "timeout") {
        break;
      }
      const afterWait = deadline - monotonicNowMs();
      if (afterWait <= 0) break;
      const stepDelay = POLL_BACKOFF_MS[Math.min(unchangedPolls, POLL_BACKOFF_MS.length - 1)];
      await delayMs(Math.min(stepDelay, afterWait));
    }
    if (getWriteOutcome() === "unauthorized") {
      return new Set<number>();
    }
    // One bounded final capture to pick up any hit emitted right before timeout/writer exit.
    const finalCap = await withTimeout(handle.capture({ stripAnsi: true }).catch(() => null), 100, null);
    if (finalCap && Array.isArray(finalCap.lines) && finalCap.lines.length > 0) {
      parseCompactHits(finalCap.lines.join("").replace(/\s+/g, ""));
    }
    return getWriteOutcome() === "unauthorized" ? new Set<number>() : hits;
  } finally {
    await withTimeout(handle.kill().catch(() => undefined), PROBE_KILL_TIMEOUT_MS, undefined);
  }
}

/**
 * Automatically infers and materializes local mount mappings (e.g. SMB `192.168.137.12:/victel` ->
 * `/Users/victel -> Z:\` or home-relative SSHFS) into Saved Mount Mappings so the user never has
 * to fill in remote/local paths manually — while honoring explicit removals until `clearSuppressed: true`.
 */
export async function autoMaterializeMountMappings(input: {
  bridge: RegisteredDesktopHostBridge;
  remoteHostId: string;
  remoteHostLabel: string;
  remoteHomePath?: string | null;
  workspaceRootPath?: string | null;
  sampleRemotePath?: string | null;
  remoteHostName?: string | null;
  sshTargetHint?: string | null;
  remoteFlavor?: PlatformFlavor;
  clearSuppressed?: boolean;
  /** Optional already-discovered mounts to reuse without triggering a duplicate OS scan! */
  preloadedMounts?: readonly DiscoveredMount[];
  /** Optional already-loaded mapping snapshot to reuse without triggering a duplicate listMappings call! */
  preloadedMappings?: { revision: string; mappings: MountMapping[] };
  /** Optional surface-scoped tag forwarded to `saveMapping` so only self-originated notifications are ignored. */
  originTag?: string;
  /** Optional caller-side validity predicate rechecked before every state-mutating step. */
  isStillValid?: () => boolean;
  /** Optional async live authorization check revalidated immediately before dispatching reads/writes. */
  authorize?: () => Promise<boolean>;
}): Promise<{ revision: string; mappings: MountMapping[]; addedCount: number }> {
  const stillValid = (): boolean => (input.isStillValid ? input.isStillValid() : true);
  const authorizeOp = async (): Promise<boolean> => {
    if (!stillValid()) return false;
    if (input.authorize && !(await input.authorize())) return false;
    return stillValid();
  };
  if (!(await authorizeOp())) {
    return { revision: "rev-0-empty", mappings: [], addedCount: 0 };
  }
  const desktopHostId = input.bridge.hostId ?? input.bridge.cachedInfo?.selfServerId ?? null;
  if (input.clearSuppressed) {
    clearSuppressedAutoMountsForHost(input.remoteHostId, desktopHostId);
  }

  const cachedMeta = readHostCapabilitiesMeta(input.remoteHostId);
  const remoteHomePath = input.remoteHomePath ?? cachedMeta?.homePath ?? null;
  const workspaceRootPath = input.workspaceRootPath ?? cachedMeta?.workspaceRootPath ?? null;
  const sampleRemotePath = input.sampleRemotePath ?? workspaceRootPath;
  const remoteHostName = input.remoteHostName ?? cachedMeta?.hostname ?? null;
  const remoteFlavor: PlatformFlavor = input.remoteFlavor ?? cachedMeta?.pathFlavor ?? "posix";

  if (!(await authorizeOp())) {
    return { revision: "rev-0-empty", mappings: [], addedCount: 0 };
  }
  const [mountsRes, mapRes] = await Promise.all([
    input.preloadedMounts
      ? Promise.resolve({ mounts: [...input.preloadedMounts] })
      : input.bridge
          .discoverMounts(Boolean(input.clearSuppressed), { authorize: authorizeOp })
          .catch(() => ({ mounts: [] as DiscoveredMount[] })),
    input.preloadedMappings
      ? Promise.resolve({
          revision: input.preloadedMappings.revision,
          mappings: [...input.preloadedMappings.mappings],
        })
      : input.bridge
          .listMappings({ isStillValid: stillValid, authorize: authorizeOp })
          .catch(() => ({ revision: "rev-0-empty", mappings: [] as MountMapping[] })),
  ]);

  let revision = mapRes.revision;
  let mappings = mapRes.mappings;
  let addedCount = 0;

  if (!(await authorizeOp()) || mountsRes.mounts.length === 0) {
    return { revision, mappings, addedCount };
  }

  const zeroState = input.bridge.hostId ? stateByLocalServerId.get(input.bridge.hostId) ?? null : null;
  const bridgeRequiresLocal = zeroInstallBridgeAuthMode.get(input.bridge) === true;
  const sshAliases = zeroState?.sshAliases ?? [];
  const connectedEntry = input.bridge.cachedInfo?.connectedHosts.find((h) => h.serverId === input.remoteHostId);
  const liveRegistryPresent = hasPaseoDaemonRegistry();
  const liveProfile = liveRegistryPresent ? (readPaseoHostEndpoints().get(input.remoteHostId) ?? null) : null;
  const remoteEndpoint = liveRegistryPresent ? liveProfile : getEffectiveHostEndpointMeta(input.remoteHostId);
  const peerFresh = isRegisteredBridgeCurrentlyFresh(input.bridge);
  // Authoritative profile with no SSH endpoint is an explicit absence — never fall back to stale input/peer hints!
  const validSshHint =
    liveRegistryPresent && liveProfile !== null
      ? pickValidSshTargetHint(liveProfile.sshTargetHint)
      : pickValidSshTargetHint(
          remoteEndpoint?.sshTargetHint,
          input.sshTargetHint,
          peerFresh ? connectedEntry?.targetDescription : undefined,
        );
  const parsedHint = parseSshTargetHint(validSshHint);

  const seedHosts: Array<string | null | undefined> = [parsedHint?.host, remoteHostName];
  if (remoteHostName) {
    seedHosts.push(stripMdnsSuffix(remoteHostName));
  }
  if (isSafeSshHost(input.remoteHostLabel)) {
    seedHosts.push(input.remoteHostLabel, stripMdnsSuffix(input.remoteHostLabel));
  }
  if (remoteEndpoint) {
    for (const addr of remoteEndpoint.addresses) {
      seedHosts.push(addr, stripMdnsSuffix(addr));
    }
  }
  const candidateHosts = expandCandidateSshHosts(seedHosts, sshAliases);

  const localFlavor: PlatformFlavor =
    input.bridge.cachedInfo?.capabilities.pathFlavor ?? (zeroState?.pathFlavor ?? "posix");

  const hostMatches = (mountHost: string | null): boolean => {
    if (!mountHost) return false;
    const lower = mountHost.trim().toLowerCase();
    return candidateHosts.has(lower) || candidateHosts.has(stripMdnsSuffix(lower));
  };

  // Pass 1: identify eligible mounts and batch all unknown-export fallback candidates into ONE single daemon probe!
  interface PendingAutoMount {
    mount: DiscoveredMount;
    localMountpoint: string;
    chosenPrefix: string | null;
    probeSliceStart: number;
    probeSliceEnd: number;
    staleAutosAtSameLocal: MountMapping[];
  }
  const pendingMounts: PendingAutoMount[] = [];
  const batchedProbes: Array<{ remotePrefix: string; localTestPath: string }> = [];

  for (const mount of mountsRes.mounts) {
    if (!mount.localMountpoint) continue;
    if (!hostMatches(mount.remoteHost)) continue;
    if (!isSshMountPortCompatible(mount, parsedHint, sshAliases)) continue;

    const normMountLocal = normalizeLocalPrefixKey(mount.localMountpoint);
    const sameIdentityAlreadyMapped = mappings.some(
      (m) =>
        m.remoteHostId === input.remoteHostId &&
        Boolean(m.mountIdentity) &&
        doesDiscoveredMountMatchIdentity(mount, m.mountIdentity!),
    );
    if (sameIdentityAlreadyMapped) continue;

    // Always preserve user-confirmed manual bindings at the same drive/mountpoint!
    const manualAtSameLocal = mappings.some(
      (m) =>
        m.remoteHostId === input.remoteHostId &&
        !m.id.startsWith("map-auto-") &&
        normalizeLocalPrefixKey(m.localPrefix) === normMountLocal,
    );
    if (manualAtSameLocal) continue;

    // Collect stale auto-mappings at the same drive/mountpoint whose mount identity no longer matches.
    const staleAutosAtSameLocal = mappings.filter(
      (m) =>
        m.remoteHostId === input.remoteHostId &&
        m.id.startsWith("map-auto-") &&
        normalizeLocalPrefixKey(m.localPrefix) === normMountLocal &&
        (!m.mountIdentity || !doesDiscoveredMountMatchIdentity(mount, m.mountIdentity)),
    );

    if (isAutoMountSuppressed(input.remoteHostId, mount.mountId, mount.localMountpoint, desktopHostId)) {
      continue;
    }

    const candidates = inferMountRemotePrefixes(mount, {
      remotePath: sampleRemotePath,
      workspaceRootPath,
      remoteHomePath,
      sshUser: parsedHint?.user ?? mount.remoteUser,
      remoteFlavor,
    });

    // Apply the exact same export rules as direct automatic resolution (`cand.confidence === "exact" || !mount.remotePrefix`):
    // NEVER probe or save a guessed fallback prefix for a mount with a known, nonmatching export!
    const eligibleCandidates = candidates.filter(
      (cand) => cand.confidence === "exact" || !mount.remotePrefix,
    );
    const exactPrefix = eligibleCandidates.find((c) => c.confidence === "exact")?.remotePrefix ?? null;
    // When replacing a stale auto-mapping at the same drive/mountpoint, require an exact export match!
    if (staleAutosAtSameLocal.length > 0 && !exactPrefix) {
      continue;
    }

    const probeSliceStart = batchedProbes.length;
    if (
      !exactPrefix &&
      !mount.remotePrefix &&
      zeroState &&
      !zeroState.revoked &&
      zeroState.supportsNativeDesktopOpen &&
      sampleRemotePath &&
      isAbsolutePathForFlavor(sampleRemotePath, remoteFlavor)
    ) {
      for (const cand of eligibleCandidates) {
        if (cand.confidence !== "fallback") continue;
        const m = matchRemotePrefix(cand.remotePrefix, sampleRemotePath, remoteFlavor, localFlavor);
        if (!m.matched || m.relativeSegments.length === 0) continue;
        batchedProbes.push({
          remotePrefix: cand.remotePrefix,
          localTestPath: joinPathForFlavor(mount.localMountpoint, m.relativeSegments, localFlavor),
        });
      }
    }
    const probeSliceEnd = batchedProbes.length;

    if (exactPrefix || probeSliceEnd > probeSliceStart) {
      pendingMounts.push({
        mount,
        localMountpoint: mount.localMountpoint,
        chosenPrefix: exactPrefix,
        probeSliceStart,
        probeSliceEnd,
        staleAutosAtSameLocal,
      });
    }
  }

  // Execute AT MOST ONE batched daemon probe across ALL unknown-export mounts!
  if (batchedProbes.length > 0 && zeroState) {
    if (!(await authorizeOp())) {
      return { revision, mappings, addedCount };
    }
    const hitIndices = await probeExistingPrefixesBatchOnDaemon(
      zeroState,
      batchedProbes,
      bridgeRequiresLocal,
      authorizeOp,
    );
    if (!(await authorizeOp())) {
      return { revision, mappings, addedCount };
    }
    for (const pm of pendingMounts) {
      if (pm.chosenPrefix) continue;
      for (let i = pm.probeSliceStart; i < pm.probeSliceEnd; i += 1) {
        if (hitIndices.has(i)) {
          pm.chosenPrefix = batchedProbes[i].remotePrefix;
          break;
        }
      }
    }
  }

  // Pass 2: revision-checked saves with canonical Windows drive-root normalization (`Z:` -> `Z:\`)!
  for (const pm of pendingMounts) {
    const { mount, localMountpoint, chosenPrefix, staleAutosAtSameLocal } = pm;
    if (!chosenPrefix || !(await authorizeOp())) continue;

    // Recheck against latest `mappings` after earlier saves in this loop!
    const normMountLocal = normalizeLocalPrefixKey(localMountpoint);
    if (
      mappings.some(
        (m) =>
          m.remoteHostId === input.remoteHostId &&
          ((Boolean(m.mountIdentity) && doesDiscoveredMountMatchIdentity(mount, m.mountIdentity!)) ||
            (!m.id.startsWith("map-auto-") && normalizeLocalPrefixKey(m.localPrefix) === normMountLocal)),
      )
    ) {
      continue;
    }

    // Always preserve user-confirmed manual bindings covering the same remote prefix, even on another local drive!
    // Reuse the resolver's exact remote-prefix equality rules (case-insensitive on Windows, case-sensitive on POSIX).
    const manualForSameRemotePrefix = mappings.some(
      (m) =>
        m.remoteHostId === input.remoteHostId &&
        !m.id.startsWith("map-auto-") &&
        areRemotePrefixesEqual(
          m.remotePrefix,
          chosenPrefix,
          remoteFlavor === "win32" || m.remoteFlavor === "win32" ? "win32" : "posix",
        ),
    );
    if (manualForSameRemotePrefix) continue;

    const normalizedLocalPrefix =
      localFlavor === "win32" && /^[a-zA-Z]:$/.test(localMountpoint.trim())
        ? `${localMountpoint.trim()}\\`
        : localMountpoint;

    const isSshProto =
      mount.protocol === "sshfs" || mount.protocol === "sftp" || mount.protocol === "fuse-t";
    // Include remoteHostId in generated auto-mapping IDs so multiple Paseo profiles sharing one export never collide!
    const scopedAutoId = `map-auto-${sha256HexPure(`${input.remoteHostId}\0${mount.mountId}`).slice(0, 16)}`;
    const autoMapping: MountMapping = {
      id: scopedAutoId,
      desktopHostId: desktopHostId ?? "local",
      remoteHostId: input.remoteHostId,
      remoteHostLabel: input.remoteHostLabel,
      remotePrefix: chosenPrefix,
      remoteFlavor,
      remoteShellFlavor: remoteFlavor === "posix" ? "posix" : "unknown",
      localPrefix: normalizedLocalPrefix,
      protocol: mount.protocol,
      mountIdentity: mount.mountId,
      sshHost: isSshProto ? (mount.remoteHost ?? parsedHint?.host ?? null) : (parsedHint?.host ?? null),
      sshUser: isSshProto ? (mount.remoteUser ?? parsedHint?.user ?? null) : (parsedHint?.user ?? null),
      sshPort: isSshProto ? (mount.remotePort ?? parsedHint?.port ?? 22) : (parsedHint?.port ?? null),
      enabled: true,
    };

    if (!(await authorizeOp())) break;
    // Atomically write the new auto-mapping and remove any superseded stale auto-mapping(s) in ONE revision-checked save!
    const replaceMappingIds = staleAutosAtSameLocal
      .map((s) => s.id)
      .filter((id) => id !== autoMapping.id);
    const saved = await input.bridge
      .saveMapping(revision, autoMapping, {
        isStillValid: stillValid,
        authorize: authorizeOp,
        ...(replaceMappingIds.length > 0 ? { replaceMappingIds } : {}),
        ...(input.originTag ? { originTag: input.originTag } : {}),
      })
      .catch(() => null);
    if (saved && saved.status === "saved") {
      revision = saved.revision;
      mappings = saved.mappings;
      addedCount += 1;
    } else if (saved && saved.status === "conflict") {
      revision = saved.revision;
      mappings = saved.mappings;
    }
  }

  return { revision, mappings, addedCount };
}
