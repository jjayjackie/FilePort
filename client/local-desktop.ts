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
  normalizePrefixPath,
  quotePosixSingleArg,
} from "../shared/frames";
import {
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
  parseSshfsWinUnc,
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
const PROBE_POLL_INTERVAL_MS = 30;
const PROBE_TIMEOUT_MS = 2_000;
const PROBE_KILL_TIMEOUT_MS = 500;
const PATH_VERIFY_POLL_MS = 20;
const PATH_VERIFY_TIMEOUT_MS = 2_500;
const VERIFIED_LAUNCH_TIMEOUT_MS = 6_000;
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
  let timer: ReturnType<typeof setTimeout> | null = null;
  const timeoutPromise = new Promise<F>((resolve) => {
    timer = setTimeout(() => resolve(fallback), timeoutMs);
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

function encodeUtf8Base64(value: string): string {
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
  return encodeBase64(new Uint8Array(bytes));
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
  if (state.os === "darwin") {
    return ["reveal", "open-default", "open-containing-folder", "open-native-terminal", "open-ssh-terminal"];
  }
  if (state.os === "win32") {
    return ["open-native-terminal", "open-ssh-terminal"];
  }
  if (state.os === "linux") {
    const hasUriOnlyGvfs = state.mounts.some((m) => !m.localMountpoint && Boolean(m.remoteUri));
    return hasUriOnlyGvfs
      ? ["reveal", "open-containing-folder", "open-native-terminal", "open-ssh-terminal"]
      : ["open-native-terminal", "open-ssh-terminal"];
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
        ? ["powershell"]
        : state.os === "linux"
          ? ["alacritty", "foot", "xterm", "uxterm", "urxvt", "rxvt", "st", "x-terminal-emulator"]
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
    'echo "===FP_SSH==="; cat "$HOME/.ssh/config" 2>/dev/null; echo "===FP_END==="; sleep 2';

  const winProbe =
    'Write-Output "WIN32"; Write-Output ("HOME=" + $HOME); ' +
    "$sn = ([string]$env:SESSIONNAME).Trim().ToLower(); " +
    "$sid = try { [System.Diagnostics.Process]::GetCurrentProcess().SessionId } catch { 0 }; " +
    "$ui = try { [Environment]::UserInteractive } catch { $false }; " +
    "$gui = if ($sn -eq 'services') { 0 } elseif ($sn -eq 'console' -or $sn.StartsWith('rdp-tcp#')) { 1 } elseif (-not $sn -and $sid -gt 0 -and $ui) { 1 } else { 0 }; " +
    'Write-Output ("GUI=" + $gui); Write-Output "===FP_SMB==="; ' +
    "$items = @(); " +
    "try { $items += @(Get-SmbMapping | Select-Object LocalPath,RemotePath,Status) } catch {}; " +
    "try { $items += @(Get-PSDrive -PSProvider FileSystem | Where-Object { $_.DisplayRoot } | Select-Object @{N='LocalPath';E={$_.Name + ':'}},@{N='RemotePath';E={$_.DisplayRoot}},@{N='Status';E={'OK'}}) } catch {}; " +
    "if ($items.Count -gt 0) { $items | ConvertTo-Json -Compress }; " +
    'Write-Output "===FP_NET==="; try { & "$env:SystemRoot\\System32\\net.exe" use } catch {}; ' +
    "$mvOk = 0; $mvOut = ''; " +
    "try { $global:LASTEXITCODE = 0; $mvLines = & \"$env:SystemRoot\\System32\\mountvol.exe\" 2>$null; if ($? -and $LASTEXITCODE -eq 0) { $mvOk = 1; $mvOut = ($mvLines -join \"`n\") } } catch { $mvOk = 0 }; " +
    'Write-Output ("===FP_VOL_OK=" + $mvOk + "==="); Write-Output "===FP_VOL==="; if ($mvOut) { Write-Output $mvOut }; ' +
    'Write-Output "===FP_SSH==="; $p = Join-Path $HOME ".ssh\\config"; if (Test-Path -LiteralPath $p) { Get-Content -LiteralPath $p -Raw }; ' +
    'Write-Output "===FP_END==="; Start-Sleep -Seconds 2';

  const deadline = Date.now() + PROBE_TIMEOUT_MS;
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
    Math.max(50, deadline - Date.now()),
  );
  if (!handle) {
    return null;
  }

  let capturedText = "";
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
        capturedText = cap.lines.join("\n");
        if (capturedText.includes("===FP_END===")) {
          break;
        }
      }
      const afterWait = deadline - Date.now();
      if (afterWait <= 0) break;
      await delayMs(Math.min(PROBE_POLL_INTERVAL_MS, afterWait));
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
const MAX_POSIX_VERIFY_BATCH_COUNT = 32;
const MAX_POSIX_VERIFY_BATCH_BYTES = 12_000;
const WIN_PS_EXE = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const WIN_PS_CMD_OVERHEAD = WIN_PS_EXE.length + " -NoProfile -NonInteractive -EncodedCommand ".length;

type CanonicalTargetVerifyResult =
  | {
      status: "ok";
      canonicalTarget: string;
      canonicalPrefix: string;
      canonicalMountpoint: string | null;
      canonicalTargetDev: string | null;
      canonicalTargetVolSerial: number | null;
      canonicalTargetVolGuid: string | null;
      canonicalMap: Map<string, string>;
      symlinkedMountpoints: Set<string>;
      unresolvedAncestorMap: Map<string, string | null>;
      liveMounts: DiscoveredMount[] | null;
      liveTopology: LocalOsTopologyEntry[] | null;
      liveWindowsShareTargets: Map<string, string> | null;
      liveTopologyScanStatus: LocalTopologyScanStatus;
      liveTopologyScanError: string | null;
      hasLiveMountSnapshot: boolean;
    }
  | { status: "missing" | "mount_symlink" | "unauthorized" | "failed"; reason: string };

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
  '_sleep1() { [ -n "$_sl_bin" ] && "$_sl_bin" 1 || true; }',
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
 * Daemon-side verified POSIX launch script (macOS + Linux):
 * - Revalidates lexical/canonical target, prefix, mountpoint, and mount identity (device, instance ID,
 *   source spec, fsType, GVFS share identity, no overmount/nested mount) directly against an
 *   `O_NOFOLLOW | O_NONBLOCK`-opened kernel object (requiring strict regular file or directory)!
 * - Uses object-identity-preserving handoffs ONLY:
 *   - macOS: kernel volfs `NSURL.fileReferenceURL` derived directly from `/.vol/<st_dev>/<st_ino>`
 *     of the pinned `fd` (zero second pathname lookup!) and handed to `NSWorkspace` (fails closed
 *     with `NO_OBJECT_HANDOFF` if unsupported by volume!).
 *   - Linux: verified open `fd` checked via `/proc/self/fd` + `/proc/self/fdinfo` (`mnt_id`) +
 *     `/proc/self/mountinfo` (+ live `gio mount -li` for GVFS shares) and handed via `fchdir(fd)` +
 *     trusted absolute standalone terminal resolved from absolute-only `PATH` before `fchdir`!
 *     GUI file/folder actions fail closed (`NO_OBJECT_HANDOFF`) because Linux desktop handoffs
 *     convert descriptors back to pathname URIs before the recipient opens them.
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
  '_fail() { printf "===FP_LAUNCH_BLOCKED=%s===\\n" "$1"; _sleep1; exit 0; }',
  'if [ -n "$_lm" ] && [ -L "$_lm" ]; then _fail "MOUNT_SYMLINK"; fi',
  '_rt=$(_rp_x "$_lt") || _fail "TARGET_MISSING"; _rt=${_rt%x}',
  '_rpv=$(_rp_x "$_lp") || _fail "PREFIX_MISSING"; _rpv=${_rpv%x}',
  'if [ "$_rt" != "$_et" ] || [ "$_rpv" != "$_ep" ]; then _fail "TARGET_CHANGED"; fi',
  'if [ -n "$_lm" ]; then _rm=$(_rp_x "$_lm") || _fail "MOUNT_MISSING"; _rm=${_rm%x}; if [ "$_rm" != "$_em" ]; then _fail "MOUNT_CHANGED"; fi; fi',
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
  'export FP_ACT="$_act" FP_OBJ="$_obj" FP_IS_DIR="$_obj_dir" FP_TERM="$_term" FP_EM="$_em" FP_KM="$_km" FP_GVFS_URI="$_gvfs_uri" FP_MINST="$_m_inst" FP_MSRC="$_m_src" FP_MFS="$_m_fs" FP_MDEV="$_m_dev"',
  'if [ "$_os_kind" = "darwin" ]; then',
  '  if [ ! -x /usr/bin/osascript ]; then _fail "NO_OBJECT_HANDOFF"; fi',
  "  /usr/bin/osascript -l JavaScript <<'__FP_JXA__' 2>&1 || _fail \"SPAWN_FAIL\"",
  'ObjC.import("Foundation"); ObjC.import("AppKit"); ObjC.import("stdlib");',
  'ObjC.bindFunction("open", ["int", ["string", "int"]]);',
  'ObjC.bindFunction("openat", ["int", ["int", "string", "int"]]);',
  'ObjC.bindFunction("close", ["int", ["int"]]);',
  "var env = $.NSProcessInfo.processInfo.environment; var fd = -1;",
  'function gv(k){ var v = env.objectForKey(k); return v ? ObjC.unwrap(v) : ""; }',
  'function blk(c){ if (fd >= 0) { $.close(fd); fd = -1; } console.log("===FP_LAUNCH_BLOCKED=" + c + "==="); $.exit(0); }',
  "function runTask(bin, args, stdinFd){",
  "  var t = $.NSTask.alloc.init; t.launchPath = bin; t.arguments = $(args);",
  "  if (stdinFd >= 0) t.standardInput = $.NSFileHandle.alloc.initWithFileDescriptorCloseOnDealloc(stdinFd, false);",
  "  var p = $.NSPipe.pipe; t.standardOutput = p; t.standardError = $.NSPipe.pipe;",
  "  t.launch; var d = p.fileHandleForReading.readDataToEndOfFile; t.waitUntilExit;",
  '  var s = d ? ObjC.unwrap($.NSString.alloc.initWithDataEncoding(d, $.NSUTF8StringEncoding)) : "";',
  '  return { st: Number(t.terminationStatus), out: s || "" };',
  "}",
  'function inRoot(r, c){ if (r === "/") return c.indexOf("/") === 0; return c === r || c.indexOf(r + "/") === 0; }',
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
  'var em = gv("FP_EM"), msrc = gv("FP_MSRC"), mfs = gv("FP_MFS"), mdev = gv("FP_MDEV");',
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
  "    if (em) {",
  "      if (mp === em) exactMatches.push({ src: src, fst: fst });",
  '      else if (inRoot(mp, obj) && mp.length > em.length) blk("NESTED_MOUNT");',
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
  '  if (act === "open-native-terminal") {',
  '    var bid = term === "iTerm" ? "com.googlecode.iterm2" : "com.apple.Terminal";',
  '    if (!ws.openURLsWithAppBundleIdentifierOptionsAdditionalEventParamDescriptorLaunchIdentifiers($([refUrl]), bid, 0, null, null)) blk("SPAWN_FAIL");',
  '  } else if (act === "open-default") {',
  '    if (!ws.openURL(refUrl)) blk("SPAWN_FAIL");',
  '  } else if (act === "open-containing-folder" && wantDir) {',
  '    if (!ws.openURLsWithAppBundleIdentifierOptionsAdditionalEventParamDescriptorLaunchIdentifiers($([refUrl]), "com.apple.finder", 0, null, null)) blk("SPAWN_FAIL");',
  "  } else {",
  '    if (!ws.URLForApplicationWithBundleIdentifier("com.apple.finder")) blk("NO_FILE_MANAGER");',
  "    ws.activateFileViewerSelectingURLs($([refUrl]));",
  "  }",
  '  console.log("===FP_LAUNCH_OK===");',
  "} catch (e) {",
  '  console.log("===FP_LAUNCH_BLOCKED=SPAWN_FAIL===");',
  "} finally { if (fd >= 0) $.close(fd); }",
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
  "import base64, os, posixpath, re, shutil, signal, socket, stat, subprocess, sys, time, urllib.parse",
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
  "def resolve_linux_terminal(pref, child_argv):",
  '    allowed = {"alacritty", "foot", "xterm", "uxterm", "urxvt", "rxvt", "rxvt-unicode", "st"}',
  '    order = ["alacritty", "foot", "xterm", "uxterm", "urxvt", "rxvt", "st", "x-terminal-emulator"]',
  "    if pref in order: order = [pref] + [x for x in order if x != pref]",
  "    for cand in order:",
  "        rp = find_abs_bin(cand)",
  "        if not rp: continue",
  "        bn = os.path.basename(rp)",
  "        if bn not in allowed: continue",
  '        if bn == "foot": return [rp] + child_argv',
  '        return [rp, "-e"] + child_argv',
  "    return None",
  "def resolve_user_shell():",
  '    for sh_cand in (os.environ.get("SHELL", ""), "/bin/bash", "/bin/sh"):',
  "        rp = resolve_safe_abs_exe(sh_cand)",
  "        if rp: return rp",
  "    return None",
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
  '        if not py_rp or not user_shell: blk("NO_OBJECT_HANDOFF")',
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
  '        term_cmd = resolve_linux_terminal(term, [py_rp, "-I", "-c", child_code])',
  '        if not term_cmd: blk("NO_OBJECT_HANDOFF")',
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
  "            pr = subprocess.Popen(term_cmd, start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)",
  "            deadline = time.monotonic() + 2.5",
  "            while time.monotonic() < deadline:",
  "                try:",
  "                    conn, _ = sock.accept()",
  "                    break",
  "                except socket.timeout:",
  "                    pass",
  "                if pr.poll() is not None:",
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
  "                    buf = b\"\"",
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
  "                    try: conn.sendall(b\"NO\\n\")",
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
  "                if pr.poll() is not None:",
  '                    blk("SPAWN_FAIL")',
  "                cancel_proc(pr)",
  '                blk("HANDOFF_UNCONFIRMED")',
  "        finally:",
  "            if conn is not None:",
  "                try: conn.close()",
  "                except OSError: pass",
  "            try: sock.close()",
  "            except OSError: pass",
  "    else:",
  '        blk("NO_OBJECT_HANDOFF")',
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
  'public static bool V(U v,U k,U l,S ep,S en){var h=CreateFileW(".",0x00100081u,3,P.Zero,3,0x2200000,P.Zero);if(h==P.Zero||h==new P(-1))return false;try{B b;if(!GetFileInformationByHandle(h,out b))return false;if((b.a&1024)!=0||(b.a&16)==0||b.v!=v||b.k!=k||b.l!=l)return false;int e,oe;var fn=Fn(h,0,out e);if(fn==null&&e==5){var op=Fn(h,8,out oe);if(op!=null&&op.StartsWith(@"\\\\?\\UNC\\",(StringComparison)5))fn=op;}if(fn==null||!S.Equals(Cl(St(fn)),Cl(ep),(StringComparison)5))return false;using(var ev=System.Threading.EventWaitHandle.OpenExisting(en))ev.Set();return true;}finally{CloseHandle(h);}}',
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
  '[DllImport("kernel32",SetLastError=true,CharSet=C)]static extern B CreateProcessW(S a,SB c,P pa,P ta,B inh,U fl,P env,S cd,ref SI si,out PI pi);',
  '[DllImport("kernel32",SetLastError=true)]static extern U WaitForSingleObject(P h,U ms);',
  '[DllImport("kernel32",SetLastError=true)]static extern B GetExitCodeProcess(P h,out U ec);',
  '[DllImport("kernel32",SetLastError=true)]static extern B TerminateProcess(P h,U ec);',
  'static S UW(S r){return SO(r,"OK:")?r.Substring(3):SO(r,"SMB:")?r.Substring(4):null;}',
  'static B MC(S a,S b){var r=UW(Resolve(a));return !N(r)&&!N(b)&&E(Clean(r),Clean(b));}',
  'static S Sh(S d){U n=1024,rc;var b=new SB(1024);var l=d.Substring(0,2);if((rc=WNetGetConnectionW(l,b,ref n))==234){b=new SB((int)n);rc=WNetGetConnectionW(l,b,ref n);}return rc==0?b.ToString():"";}',
  'static S SP(S p){var ep=EX(p);var sb=new SB(1024);U n=GetShortPathNameW(ep,sb,1024);if(n>=1024){sb=new SB((int)n+2);n=GetShortPathNameW(ep,sb,(U)sb.Capacity);}if(n==0)return null;var s=St(sb.ToString());return s.Length==2&&s[1]==\':\'?s+"\\\\":s;}',
  "static S CB;",
  'static S Bld(){if(CB!=null)return CB;var cs=System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(CC));var td=System.IO.Path.GetTempPath();var dll=System.IO.Path.Combine(td,"fp-"+Guid.NewGuid().ToString("N")+".dll");var cp=new System.CodeDom.Compiler.CompilerParameters();cp.GenerateInMemory=false;cp.OutputAssembly=dll;cp.TempFiles=new System.CodeDom.Compiler.TempFileCollection(td,false);cp.ReferencedAssemblies.Add("System.dll");using(var pr=new Microsoft.CSharp.CSharpCodeProvider()){try{var cr=pr.CompileAssemblyFromSource(cp,cs);if(cr.Errors.HasErrors||!System.IO.File.Exists(dll))return null;var raw=System.IO.File.ReadAllBytes(dll);using(var ms=new System.IO.MemoryStream()){using(var gz=new System.IO.Compression.GZipStream(ms,System.IO.Compression.CompressionMode.Compress,true))gz.Write(raw,0,raw.Length);CB=Convert.ToBase64String(ms.ToArray());return CB;}}finally{try{cp.TempFiles.Delete();}catch{}try{if(System.IO.File.Exists(dll))System.IO.File.Delete(dll);}catch{}}}}',
  'public static S OpenVerified(S exp,B rd,U ev,S eg,S es,out P vh){vh=Z;if(N(exp))return "ERR:EMPTY";int ce,ie,ge;U ha,hv;var h=Ops.Open(exp,0x00100081u,3,0x2200000,out ce);if(!Ok(h))return "ERR:OPEN:"+ce;if(!Ops.Info(h,out ha,out hv,out ie))return Fl(h,"ERR:INFO:"+ie);if((ha&1024)!=0)return Fl(h,"SYMLINK");if(rd&&(ha&16)==0)return Fl(h,"ERR:NOT_DIR");if(ev!=0&&hv!=ev)return Fl(h,"ERR:MOUNT_SERIAL");if(!N(eg)){var gp=Ops.Final(h,1,out ge);if(N(gp)||!SW(gp,eg))return Fl(h,"ERR:MOUNT_GUID");}var cr=CR(exp);if(cr!=null)return Fl(h,cr);var r=ResolveHandle(h,exp);var u=UW(r);if(u==null)return Fl(h,r);var cg=Clean(u);if(!E(cg,Clean(exp)))return Fl(h,"ERR:MISMATCH");if(!N(es)&&SO(cg,@"\\\\")&&!In(es,cg))return Fl(h,"ERR:MOUNT_SHARE");vh=h;return "OK";}',
  'public static S G(S lt,S et,S lp,S ep,S lm,S em,B nt,B d,U ev,S eg,S es,out S ld,out P vh){vh=Z;ld="";if(!N(lm)&&IsReparsePoint(lm))return "MOUNT_SYMLINK";if(!MC(lt,et)||!MC(lp,ep))return "TARGET_CHANGED";if(!N(lm)&&!MC(lm,em))return "MOUNT_CHANGED";ld=d?et:PD(et);var hp=nt?ld:et;if(!In(ep,et)||(!N(em)&&!In(em,et)))return "ESCAPE";if(!In(ep,hp)||(!N(em)&&!In(em,hp)))return "DIR_ESCAPE";var st=OpenVerified(hp,nt||d,ev,eg,es,out vh);if(st!="OK")return st;if(!MC(lt,et))return Fl(vh,"TARGET_CHANGED");if(!N(es)&&!N(lm)&&lm.Length>1&&lm[1]==\':\'&&!E(Clean(Sh(lm)),Clean(es)))return Fl(vh,"MOUNT_CHANGED");return "OK";}',
  'public static S LT(P vh,S ld,S px){if(!Ok(vh)||N(ld)||N(px))return "SPAWN_FAIL";BHI b;if(!GetFileInformationByHandle(vh,out b))return "ERR:INFO:"+LE();if((b.a&1024)!=0)return "SYMLINK";if((b.a&16)==0)return "ERR:NOT_DIR";if((b.k|b.l)==0)return "NO_OBJECT_HANDOFF";var wd=ld.Length==2&&ld[1]==\':\'?ld+"\\\\":ld;B shd=false;if(wd.Length>258){var sp=SP(wd);if(N(sp)||sp.Length>258)return "PATH_TOO_LONG";int sce;var sh=Ops.Open(sp,0x00100081u,3,0x2200000,out sce);if(!Ok(sh))return "PATH_TOO_LONG";try{BHI sb2;if(!GetFileInformationByHandle(sh,out sb2))return "PATH_TOO_LONG";if((sb2.a&1024)!=0)return "SYMLINK";if((sb2.a&16)==0||sb2.v!=b.v||sb2.k!=b.k||sb2.l!=b.l)return "TARGET_CHANGED";var scr=CR(sp);if(scr!=null)return scr;var su=UW(ResolveHandle(sh,sp));if(su==null||!E(Clean(su),Clean(ld)))return "TARGET_CHANGED";}finally{Ops.Close(sh);}wd=sp;shd=true;}var cbz=Bld();if(N(cbz))return "SPAWN_FAIL";var en="Local\\\\FP_"+Guid.NewGuid().ToString("N");B cr;using(var ev=new System.Threading.EventWaitHandle(false,System.Threading.EventResetMode.ManualReset,en,out cr)){if(!cr)return "SPAWN_FAIL";var ep64=Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(Clean(ld)));var ps="$ErrorActionPreference=\'Stop\';try{$ep=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\'"+ep64+"\'));$ms=[IO.MemoryStream]::new([Convert]::FromBase64String(\'"+cbz+"\'));$gs=[IO.Compression.GZipStream]::new($ms,[IO.Compression.CompressionMode]::Decompress);$os=[IO.MemoryStream]::new();$gs.CopyTo($os);$gs.Dispose();$ms.Dispose();$a=[Reflection.Assembly]::Load($os.ToArray());$os.Dispose();if(-not [bool]$a.GetType(\'FpC\').GetMethod(\'V\').Invoke($null,[object[]]@([uint32]"+b.v+",[uint32]"+b.k+",[uint32]"+b.l+",$ep,\'"+en+"\'))){exit 77}}catch{for($e=$_.Exception;$e;$e=$e.InnerException){if($e -is [IO.PathTooLongException]){exit 76}};exit 78}";var cb=Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(ps));var cl=new SB("\\""+px+"\\" -NoProfile -NoExit -EncodedCommand "+cb);if(cl.Length>=32700)return "SPAWN_FAIL";var si=new SI();si.cb=Marshal.SizeOf(typeof(SI));PI pi;if(!CreateProcessW(px,cl,Z,Z,false,0x10u,Z,wd,ref si,out pi)){int pe=LE();return(wd.Length>=248&&(pe==206||pe==267))?"PATH_TOO_LONG":"SPAWN_FAIL";}try{for(int i=0;i<80;i++){if(ev.WaitOne(50)){U ec;if(WaitForSingleObject(pi.hp,0)==258u)return "OK";return GetExitCodeProcess(pi.hp,out ec)?(ec==0?"OK":(ec==76&&shd?"PATH_TOO_LONG":"SPAWN_EXIT:"+ec)):"SPAWN_FAIL";}if(WaitForSingleObject(pi.hp,0)!=258u){U ec;if(GetExitCodeProcess(pi.hp,out ec)){if(ec==0&&ev.WaitOne(0))return "OK";return(ec==76&&shd)?"PATH_TOO_LONG":"SPAWN_EXIT:"+ec;}return "SPAWN_FAIL";}}TerminateProcess(pi.hp,1);return "HANDOFF_UNCONFIRMED";}finally{CloseHandle(pi.ht);CloseHandle(pi.hp);}}}',
  'public static B NM(S[] l,S et,S ep,S em){int b=Math.Max(Clean(ep).Length,Clean(em).Length);if(l!=null)foreach(var s in l){var t=(s??"").Trim();if(t.Length>2&&char.IsLetter(t[0])&&t[1]==\':\'&&t[2]==\'\\\\\'&&In(t,et)&&Clean(t).Length>b)return true;}return false;}',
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

function encodeStdinChunkLines(tag: string, value: string): string[] {
  if (!value) return [];
  const b64 = encodeUtf8Base64(value);
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 96) {
    lines.push(`${tag}${b64.slice(i, i + 96)}`);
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
    ...encodeStdinChunkLines("T+", input.targetPath.replaceAll("/", "\\")),
    ...encodeStdinChunkLines("P+", input.prefixPath.replaceAll("/", "\\")),
    ...(input.mountpointPath ? encodeStdinChunkLines("M+", input.mountpointPath.replaceAll("/", "\\")) : []),
  ];
  for (const mp of input.extraMountpoints) {
    if (!mp) continue;
    lines.push(...encodeStdinChunkLines("E+", mp.replaceAll("/", "\\")), "E!");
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
    lines.push(...encodeStdinChunkLines("E+", mp.replaceAll("/", "\\")), "E!");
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

const WIN_VERIFIED_LAUNCH_EXEC_LINES = [
  "$T=[FpWinPath];$nt=$q.act -eq 'open-native-terminal';$d=[bool]$q.dir;$ld='';$vh=[IntPtr]::Zero;",
  "$st=$T::G($q.lt,$q.et,$q.lp,$q.ep,$q.lm,$q.em,$nt,$d,[uint32]$q.ev,$q.eg,$q.es,[ref]$ld,[ref]$vh);if($st -ne 'OK'){Blk $st}",
  "try{$sr=$env:SystemRoot;$mvl=$null;try{$global:LASTEXITCODE=0;$mvl=& \"$sr\\System32\\mountvol.exe\" 2>$null;if(-not $? -or $LASTEXITCODE -ne 0){Blk 'TOPO_FAIL'}}catch{Blk 'TOPO_FAIL'}",
  "if($T::NM([string[]]@($mvl),$q.et,$q.ep,$q.em)){Blk 'NESTED_MOUNT'}",
  "if($nt){$lr=$T::LT($vh,$ld,\"$sr\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\");if($lr -ne 'OK'){Blk $lr};echo '===FP_LAUNCH_OK==='}",
  "else{Blk 'NO_OBJECT_HANDOFF'}}finally{$T::CloseVerified($vh)};sleep -m 400",
];

const WIN_VERIFIED_LAUNCH_STDIN_SCRIPT = [
  "$ErrorActionPreference='Stop';",
  "function DB($b){if(-not $b){return ''};[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b))}",
  "function Blk($c){echo ('===FP_LAUNCH_BLOCKED='+$c+'===');sleep -m 400;exit 0}",
  "$b=@{};$go=$false;$q=@{act='';ev=[uint32]0;dir=$false;ps=$false;lt='';et='';lp='';ep='';lm='';em='';eg='';es=''};echo '===FP_LAUNCH_READY===';",
  "while($true){$ln=[Console]::In.ReadLine();if($null -eq $ln){break};$ln=$ln.Trim();if($ln -eq 'GO'){$go=$true;break}elseif($ln.Length -gt 3 -and $ln[2] -eq '+'){$b[$ln.Substring(0,2)]+=$ln.Substring(3)}elseif($ln.StartsWith('ACT=')){$q.act=$ln.Substring(4)}elseif($ln.StartsWith('EV=')){$q.ev=[uint32]$ln.Substring(3)}elseif($ln -eq 'DIR=1'){$q.dir=$true}elseif($ln -eq 'PS=1'){$q.ps=$true}}",
  "if(-not $go){Blk 'NO_GO'}",
  "$cs=DB $b['CS'];if(-not $cs){Blk 'NO_CS'};try{Add-Type -TypeDefinition $cs}catch{Blk 'COMPILE_FAIL'}",
  "$q.lt=DB $b['LT'];$q.et=DB $b['ET'];$q.lp=DB $b['LP'];$q.ep=DB $b['EP'];$q.lm=DB $b['LM'];$q.em=DB $b['EM'];$q.eg=DB $b['EG'];$q.es=DB $b['ES'];",
  ...WIN_VERIFIED_LAUNCH_EXEC_LINES,
].join("\n");

export interface WindowsVerifiedLaunchCommand {
  mode: "stdin";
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
    expectedCanonicalTarget: string;
    lexicalPrefix: string;
    expectedCanonicalPrefix: string;
    lexicalMountpoint: string | null;
    expectedCanonicalMountpoint: string | null;
    expectedTargetVolSerial?: number | null;
    expectedTargetVolGuid?: string | null;
    expectedMountSource?: string | null;
  },
  maxCmdChars = MAX_WIN_VERIFY_CMDLINE_CHARS,
): WindowsVerifiedLaunchCommand {
  const lt = input.lexicalTarget.replaceAll("/", "\\");
  const et = input.expectedCanonicalTarget.replaceAll("/", "\\");
  const lp = input.lexicalPrefix.replaceAll("/", "\\");
  const ep = input.expectedCanonicalPrefix.replaceAll("/", "\\");
  const lm = input.lexicalMountpoint ? input.lexicalMountpoint.replaceAll("/", "\\") : "";
  const em = input.expectedCanonicalMountpoint ? input.expectedCanonicalMountpoint.replaceAll("/", "\\") : "";
  const ev = input.expectedTargetVolSerial && input.expectedTargetVolSerial > 0 ? Math.trunc(input.expectedTargetVolSerial) : 0;
  const eg = input.expectedTargetVolGuid ?? "";
  const es = input.expectedMountSource ? input.expectedMountSource.replaceAll("/", "\\") : "";
  const preferPs = input.terminalId === "powershell";
  const stdinEncoded = encodePowerShellEncodedCommand(WIN_VERIFIED_LAUNCH_STDIN_SCRIPT);
  const cmdLength = WIN_PS_CMD_OVERHEAD + stdinEncoded.length;
  if (maxCmdChars > 0 && cmdLength > maxCmdChars) {
    throw new Error(`Windows verified launch command length ${cmdLength} exceeds budget ${maxCmdChars}`);
  }
  const lines: string[] = [
    ...encodeStdinChunkLines("CS+", WIN_FP_CSHARP_SOURCE),
    `ACT=${input.action}`,
    ...(ev > 0 ? [`EV=${ev}`] : []),
    ...(input.isDirectory ? ["DIR=1"] : []),
    ...(preferPs ? ["PS=1"] : []),
    ...encodeStdinChunkLines("LT+", lt),
    ...encodeStdinChunkLines("ET+", et),
    ...encodeStdinChunkLines("LP+", lp),
    ...encodeStdinChunkLines("EP+", ep),
    ...(lm ? encodeStdinChunkLines("LM+", lm) : []),
    ...(em ? encodeStdinChunkLines("EM+", em) : []),
    ...(eg ? encodeStdinChunkLines("EG+", eg) : []),
    ...(es ? encodeStdinChunkLines("ES+", es) : []),
    "GO",
  ];
  return {
    mode: "stdin",
    command: WIN_PS_EXE,
    args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", stdinEncoded],
    script: WIN_VERIFIED_LAUNCH_STDIN_SCRIPT,
    cmdLength,
    stdinInput: `${lines.join("\n")}\n`,
  };
}

function buildWindowsPowerShellLaunchSsh(argv: string[]): string {
  const argsJsonB64 = encodeUtf8Base64(JSON.stringify(argv.slice(1)));
  return [
    `$a = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${argsJsonB64}')) | ConvertFrom-Json;`,
    "$ssh = (Get-Command ssh.exe -ErrorAction SilentlyContinue).Source;",
    "if (-not $ssh) { $ssh = Join-Path $env:SystemRoot 'System32\\OpenSSH\\ssh.exe'; }",
    "if (Get-Command wt.exe -ErrorAction SilentlyContinue) {",
    "  $wtArgs = @('new-tab', '--', $ssh) + ($a | ForEach-Object { $_.Replace(';', '\\;') });",
    "  Start-Process -FilePath 'wt.exe' -ArgumentList $wtArgs;",
    "} else {",
    "  Start-Process -FilePath $ssh -ArgumentList $a;",
    "}",
  ].join(" ");
}

const LINUX_REVEAL_SCRIPT = [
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
  '_sleep1() { [ -n "$_sl_bin" ] && "$_sl_bin" 1 || true; }',
  '_gdbus=""',
  '_rem="${PATH:-}:"',
  'while [ -n "$_rem" ]; do',
  '  _d=${_rem%%:*}',
  '  _rem=${_rem#*:}',
  '  case "$_d" in',
  '    /*) if [ -f "$_d/gdbus" ] && [ -x "$_d/gdbus" ]; then _gdbus="$_d/gdbus"; break; fi ;;',
  "  esac",
  "done",
  'if [ -z "$_gdbus" ] && [ -f /usr/bin/gdbus ] && [ -x /usr/bin/gdbus ]; then _gdbus=/usr/bin/gdbus; fi',
  'if [ -z "$_gdbus" ]; then echo "===FP_LAUNCH_BLOCKED=NO_FILE_MANAGER==="; _sleep1; exit 0; fi',
  'if "$_gdbus" call --session --dest org.freedesktop.FileManager1 --object-path /org/freedesktop/FileManager1 --method org.freedesktop.FileManager1.ShowItems "$1" "" >/dev/null 2>&1; then',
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
  '_sleep1() { [ -n "$_sl_bin" ] && "$_sl_bin" 1 || true; }',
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
  };
  if (typeof dyn.write === "function") return (d: string) => Promise.resolve(dyn.write!(d));
  if (typeof dyn.sendInput === "function") return (d: string) => Promise.resolve(dyn.sendInput!(d));
  if (typeof dyn.send === "function") return (d: string) => Promise.resolve(dyn.send!(d));
  return null;
}

async function writeChunkedStdinToTerminal(
  sender: (data: string) => Promise<void>,
  stdinInput: string,
  useCrLf: boolean,
  deadline: number,
  authorize?: () => Promise<boolean>,
): Promise<"ok" | "timeout" | "unauthorized" | "failed"> {
  const eol = useCrLf ? "\r\n" : "\n";
  const allLines = stdinInput.replace(/\r\n/g, "\n").split("\n").filter((l) => l.length > 0);
  const hasTrailingGo = allLines.length > 0 && allLines[allLines.length - 1].trim() === "GO";
  const payloadLines = hasTrailingGo ? allLines.slice(0, -1) : allLines;

  const sendBounded = async (chunk: string): Promise<"ok" | "timeout" | "unauthorized" | "failed"> => {
    const authRem = deadline - Date.now();
    if (authRem <= 0) return "timeout";
    if (authorize) {
      const okAuth = await withTimeout(authorize().catch(() => false), authRem, "timeout" as const);
      if (okAuth === "timeout") return "timeout";
      if (!okAuth) return "unauthorized";
    }
    const writeRem = deadline - Date.now();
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

  let buf = "";
  for (const line of payloadLines) {
    const next = `${line}${eol}`;
    if (buf.length > 0 && buf.length + next.length > 512) {
      const res = await sendBounded(buf);
      if (res !== "ok") return res;
      buf = "";
    }
    buf += next;
  }
  if (buf.length > 0) {
    const res = await sendBounded(buf);
    if (res !== "ok") return res;
  }
  // Always revalidate authorization and remaining deadline immediately before sending `GO`!
  if (hasTrailingGo) {
    return sendBounded(`GO${eol}`);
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
): Promise<{ status: "ok" } | { status: "unauthorized" | "unsupported" | "blocked"; reason: string }> {
  const deadline = Date.now() + VERIFIED_LAUNCH_TIMEOUT_MS;
  if (authorize) {
    const rem0 = deadline - Date.now();
    if (rem0 <= 0) return { status: "blocked", reason: "Timed out before starting verified desktop launcher" };
    const auth0 = await withTimeout(authorize().catch(() => false), rem0, "timeout" as const);
    if (auth0 === "timeout") return { status: "blocked", reason: "Timed out checking authorization before launch" };
    if (!auth0) return { status: "unauthorized", reason: "Desktop host authorization is no longer valid" };
  }
  const createRem = deadline - Date.now();
  if (createRem <= 0) {
    return { status: "blocked", reason: "Timed out before starting verified desktop launcher" };
  }
  const handle = await createBoundedTerminal(
    api,
    {
      workspaceId: state.workspaceId,
      cwd: state.cwd,
      name,
      command,
      args,
      size: { rows: 64, cols: 512 },
    },
    createRem,
  );
  if (!handle) {
    return { status: "blocked", reason: "Failed to start verified desktop launcher on desktop host" };
  }
  try {
    let stdinSent = !stdinInput;
    const sender = stdinInput ? resolveTerminalSender(handle) : null;
    if (stdinInput && !sender) {
      return {
        status: "blocked",
        reason: "Desktop terminal does not support stdin input required for verified desktop launch",
      };
    }
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      const cap = await withTimeout(
        handle.capture({ stripAnsi: true }).catch(() => null),
        remaining,
        null,
      );
      if (cap && Array.isArray(cap.lines) && cap.lines.length > 0) {
        const compact = cap.lines.join("").replace(/\s+/g, "");
        const blocked = /===FP_LAUNCH_BLOCKED=([^=]+)===/i.exec(compact);
        if (blocked) {
          const code = blocked[1].toUpperCase();
          if (
            code === "NO_OBJECT_HANDOFF" ||
            code === "PATH_TOO_LONG" ||
            code === "NO_TERMINAL" ||
            code === "NO_SSH" ||
            code === "NO_FILE_MANAGER" ||
            code === "FILE_MANAGER_FAIL"
          ) {
            return {
              status: "unsupported",
              reason:
                code === "PATH_TOO_LONG"
                  ? "Target directory path exceeds the Windows working-directory length limit (PATH_TOO_LONG)"
                  : `Desktop host cannot perform this action in zero-install mode (${blocked[1]})`,
            };
          }
          return {
            status: "blocked",
            reason: `Target changed or failed daemon-side launch revalidation (${blocked[1]})`,
          };
        }
        if (compact.includes("===FP_LAUNCH_OK===")) {
          return { status: "ok" };
        }
        if (!stdinSent && stdinInput && sender && compact.includes("===FP_LAUNCH_READY===")) {
          const writeStatus = await writeChunkedStdinToTerminal(
            sender,
            stdinInput,
            state.os === "win32",
            deadline,
            authorize,
          );
          if (writeStatus === "unauthorized") {
            return { status: "unauthorized", reason: "Desktop host authorization revoked before launch dispatch" };
          }
          if (writeStatus === "timeout") {
            return { status: "blocked", reason: "Timed out sending verified launch parameters to desktop host" };
          }
          if (writeStatus === "failed") {
            return { status: "blocked", reason: "Failed writing verified launch parameters to desktop host terminal" };
          }
          stdinSent = true;
        }
      }
      const afterWait = deadline - Date.now();
      if (afterWait <= 0) break;
      await delayMs(Math.min(PATH_VERIFY_POLL_MS, afterWait));
    }
    return { status: "blocked", reason: "Timed out waiting for daemon-side verified launch confirmation" };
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

async function spawnOnLocalDaemon(
  api: ReturnType<typeof getPaseoClient>,
  state: ZeroInstallLocalState,
  spec: {
    action: DesktopExecuteRequest["action"];
    localPath: string | null;
    remoteUri: string | null;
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
  | { status: "unauthorized" | "unsupported" | "blocked"; reason: string }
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
      await api.terminals.create({
        workspaceId: state.workspaceId,
        cwd: state.cwd,
        name: "FilePort SSH",
        command: "/usr/bin/osascript",
        args: ["-e", script, cmdLine],
      });
      return { status: "launched", targetLabel: `${app} (SSH)`, detail: built.displayPreview };
    }

    if (state.os === "win32") {
      const encoded = encodePowerShellEncodedCommand(buildWindowsPowerShellLaunchSsh(built.argv));
      await api.terminals.create({
        workspaceId: state.workspaceId,
        cwd: state.cwd,
        name: "FilePort SSH",
        command: WIN_PS_EXE,
        args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
      });
      return { status: "launched", targetLabel: "Windows Terminal (SSH)", detail: built.displayPreview };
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
      return runRes.status === "blocked" ? { status: "unsupported", reason: runRes.reason } : runRes;
    }
    return { status: "launched", targetLabel: "Terminal (SSH)", detail: built.displayPreview };
  }

  // Linux URI-only GVFS reveal (no local filesystem target path) — await explicit gdbus confirmation!
  if (state.os === "linux" && !spec.localPath && spec.remoteUri && (spec.action === "reveal" || spec.action === "open-containing-folder")) {
    const uri = sanitizeSftpUri(spec.remoteUri);
    if (!uri) {
      return { status: "unsupported", reason: "Missing Linux target path or valid SFTP URI" };
    }
    const runRes = await runVerifiedLaunchTerminal(
      api,
      state,
      "FilePort Reveal",
      "/bin/sh",
      ["-c", LINUX_REVEAL_SCRIPT, "fp", `[${JSON.stringify(uri)}]`],
      undefined,
      spec.authorize,
    );
    if (runRes.status !== "ok") return runRes;
    return { status: "launched", targetLabel: "Files", detail: uri };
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
      launchCmd.stdinInput,
      spec.authorize,
    );
    if (runRes.status !== "ok") return runRes;
    if (spec.action === "reveal" || spec.action === "open-containing-folder") {
      return { status: "launched", targetLabel: "File Explorer", detail: winPath };
    }
    if (spec.action === "open-default") {
      return { status: "launched", targetLabel: "Default App", detail: winPath };
    }
    return { status: "launched", targetLabel: "PowerShell", detail: winDir };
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
  if (runRes.status !== "ok") return runRes;

  const targetDir = spec.isDirectory ? spec.localPath : dirnameForFlavor(spec.localPath, "posix");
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

function slicePosixMountpointBatch(items: readonly string[]): string[] {
  const batch: string[] = [];
  let bytes = 0;
  for (const item of items) {
    const nextBytes = item.length + 1;
    if (batch.length > 0 && (batch.length >= MAX_POSIX_VERIFY_BATCH_COUNT || bytes + nextBytes > MAX_POSIX_VERIFY_BATCH_BYTES)) {
      break;
    }
    batch.push(item);
    bytes += nextBytes;
  }
  return batch;
}

function decodeUtf8Base64Safe(b64: string, maxRawBytes = 512 * 1024): string | null {
  if (!b64) return "";
  try {
    return decodeUtf8Bytes(decodeBase64(b64, maxRawBytes));
  } catch {
    return null;
  }
}

function parseLiveMountSnapshotFromVerifyTokens(tokens: {
  mo: string | null;
  mt: string | null;
  mtok: string | null;
  mg: string | null;
  mv: string | null;
  mvok: string | null;
  ms: string | null;
  mn: string | null;
}): {
  mounts: DiscoveredMount[];
  allMountTopology: LocalOsTopologyEntry[];
  windowsShareTargets: Map<string, string>;
  topologyScanStatus: LocalTopologyScanStatus;
  topologyScanError: string | null;
} | null {
  if (tokens.mo === "win32") {
    if (tokens.ms === null && tokens.mn === null) return null;
    const merged = new Map<string, DiscoveredMount>();
    for (const m of parseWindowsSmbMappingsJson(tokens.ms ?? "")) {
      if (m.localMountpoint) merged.set(m.localMountpoint.toLowerCase(), m);
    }
    for (const m of parseWindowsNetUseOutput(tokens.mn ?? "")) {
      if (m.localMountpoint && !merged.has(m.localMountpoint.toLowerCase())) {
        merged.set(m.localMountpoint.toLowerCase(), m);
      }
    }
    const topoOk = tokens.mvok === "1";
    return {
      mounts: [...merged.values()],
      allMountTopology: topoOk ? parseWindowsMountVolOutput(tokens.mv ?? "") : [],
      windowsShareTargets: extractWindowsShareTargets(tokens.ms ?? "", tokens.mn ?? ""),
      topologyScanStatus: topoOk ? "ok" : "failed",
      topologyScanError: topoOk ? null : "Windows mountvol topology scan failed; refusing mount-backed launch",
    };
  }
  if (tokens.mo === "darwin") {
    if (tokens.mtok !== "1" || tokens.mt === null) {
      return {
        mounts: [],
        allMountTopology: [],
        windowsShareTargets: new Map<string, string>(),
        topologyScanStatus: "failed",
        topologyScanError: "macOS mount topology scan failed; refusing mount-backed launch",
      };
    }
    return {
      mounts: parseDarwinMountOutput(tokens.mt),
      allMountTopology: parseAllDarwinMountpoints(tokens.mt),
      windowsShareTargets: new Map<string, string>(),
      topologyScanStatus: "ok",
      topologyScanError: null,
    };
  }
  if (tokens.mo === "linux") {
    if (tokens.mtok !== "1" || tokens.mt === null) {
      return {
        mounts: [],
        allMountTopology: [],
        windowsShareTargets: new Map<string, string>(),
        topologyScanStatus: "failed",
        topologyScanError: "Linux mountinfo topology scan failed; refusing mount-backed launch",
      };
    }
    const mounts: DiscoveredMount[] = [...parseLinuxMountInfo(tokens.mt)];
    const allMountTopology = parseAllLinuxMountpoints(tokens.mt);
    const gvfsDirs = (tokens.mv ?? "")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.startsWith("/"));
    if (tokens.mg) {
      mounts.push(
        ...parseGioMountList(tokens.mg, (hints) => {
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
    return {
      mounts,
      allMountTopology,
      windowsShareTargets: new Map<string, string>(),
      topologyScanStatus: "ok",
      topologyScanError: null,
    };
  }
  return null;
}

function doesCanonicalUncMatchWindowsMount(uncPath: string, mount: DiscoveredMount): boolean {
  const normalized = uncPath.replaceAll("/", "\\");
  if (!normalized.startsWith("\\\\")) return true;
  const parsed = parseSshfsWinUnc(normalized);
  if ((mount.protocol === "smb" || mount.protocol === "sshfs") && parsed.protocol !== mount.protocol) {
    return false;
  }
  if (mount.remoteHost && parsed.remoteHost?.toLowerCase() !== mount.remoteHost.toLowerCase()) {
    return false;
  }
  if (mount.protocol === "sshfs") {
    if (mount.remoteUser && parsed.remoteUser?.toLowerCase() !== mount.remoteUser.toLowerCase()) {
      return false;
    }
    if (mount.remotePort && parsed.remotePort !== mount.remotePort) {
      return false;
    }
  }
  if (mount.remotePrefix) {
    const expPrefix = normalizePrefixPath(mount.remotePrefix, "posix").toLowerCase();
    const gotPrefix = parsed.remotePrefix ? normalizePrefixPath(parsed.remotePrefix, "posix").toLowerCase() : "";
    if (!gotPrefix) return false;
    if (expPrefix !== "/" && gotPrefix !== expPrefix && !gotPrefix.startsWith(`${expPrefix}/`)) {
      return false;
    }
  } else if (mount.protocol === "sshfs" && mount.mountRoot && mount.mountRoot !== "/") {
    const expSub = normalizePrefixPath(mount.mountRoot, "posix").toLowerCase();
    const gotSub = parsed.homeSubpath ? normalizePrefixPath(parsed.homeSubpath, "posix").toLowerCase() : "";
    if (!gotSub || (gotSub !== expSub && !gotSub.startsWith(`${expSub}/`))) {
      return false;
    }
  }
  return true;
}

function lookupCanonicalEntry(map: ReadonlyMap<string, string>, mp: string, flavor: PlatformFlavor): string | undefined {
  return map.get(mp) ?? (flavor === "win32" ? map.get(mp.replaceAll("/", "\\")) : undefined);
}

function hasCanonicalKey(set: ReadonlySet<string>, mp: string, flavor: PlatformFlavor): boolean {
  return set.has(mp) || (flavor === "win32" && set.has(mp.replaceAll("/", "\\")));
}

function lookupUnresolvedAncestor(
  map: ReadonlyMap<string, string | null>,
  mp: string,
  flavor: PlatformFlavor,
): { found: boolean; ancestor: string | null } {
  if (map.has(mp)) return { found: true, ancestor: map.get(mp) ?? null };
  if (flavor === "win32") {
    const winKey = mp.replaceAll("/", "\\");
    if (map.has(winKey)) return { found: true, ancestor: map.get(winKey) ?? null };
  }
  return { found: false, ancestor: null };
}

function ingestVerifyMountpointTokens(
  payload: string,
  canonicalMap: Map<string, string>,
  symlinkedMountpoints: Set<string>,
  unresolvedAncestorMap: Map<string, string | null>,
): void {
  for (const token of payload.split("|")) {
    if (token.startsWith("X=")) {
      const decodedX = decodeUtf8Base64Safe(token.slice(2));
      if (decodedX) symlinkedMountpoints.add(decodedX);
    } else if (token.startsWith("E=")) {
      const pair = token.slice(2);
      const colon = pair.indexOf(":");
      if (colon > 0) {
        const orig = decodeUtf8Base64Safe(pair.slice(0, colon));
        const real = decodeUtf8Base64Safe(pair.slice(colon + 1));
        if (orig && real) {
          canonicalMap.set(orig, real);
        }
      }
    } else if (token.startsWith("U=")) {
      const pair = token.slice(2);
      const colon = pair.indexOf(":");
      if (colon > 0) {
        const orig = decodeUtf8Base64Safe(pair.slice(0, colon));
        const anc = decodeUtf8Base64Safe(pair.slice(colon + 1));
        if (orig) {
          unresolvedAncestorMap.set(orig, anc && anc.length > 0 ? anc : null);
        }
      } else {
        const orig = decodeUtf8Base64Safe(pair);
        if (orig) unresolvedAncestorMap.set(orig, null);
      }
    }
  }
}

async function runVerifyTerminalCapture(
  api: ReturnType<typeof getPaseoClient>,
  state: ZeroInstallLocalState,
  command: string,
  args: string[],
  startMarker: string,
  endMarker: string,
  deadline: number,
  stdinInput?: string,
  authorize?: () => Promise<boolean>,
): Promise<
  | { status: "ok"; payload: string }
  | { status: "missing" | "mount_symlink" | "unauthorized" | "failed"; reason: string }
> {
  if (authorize) {
    const rem0 = deadline - Date.now();
    if (rem0 <= 0) return { status: "failed", reason: "Timed out verifying canonical target path on desktop host" };
    const auth0 = await withTimeout(authorize().catch(() => false), rem0, "timeout" as const);
    if (auth0 === "timeout") return { status: "failed", reason: "Timed out checking desktop authorization" };
    if (!auth0) return { status: "unauthorized", reason: "Desktop host authorization is no longer valid" };
  }
  const createRem = deadline - Date.now();
  if (createRem <= 0) {
    return { status: "failed", reason: "Timed out verifying canonical target path on desktop host" };
  }
  const handle = await createBoundedTerminal(
    api,
    {
      workspaceId: state.workspaceId,
      cwd: state.cwd,
      name: "FilePort Verify",
      command,
      args,
      size: { rows: 256, cols: 512 },
    },
    createRem,
  );
  if (!handle) {
    return { status: "failed", reason: "Failed to verify canonical target path on desktop host" };
  }
  try {
    let stdinSent = !stdinInput;
    const sender = stdinInput ? resolveTerminalSender(handle) : null;
    if (stdinInput && !sender) {
      return {
        status: "failed",
        reason: "Desktop terminal does not support stdin input for oversized verification paths",
      };
    }
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      const cap = await withTimeout(
        handle.capture({ stripAnsi: true }).catch(() => null),
        remaining,
        null,
      );
      if (cap && Array.isArray(cap.lines) && cap.lines.length > 0) {
        const compact = cap.lines.join("").replace(/\s+/g, "");
        if (compact.includes("===FP_MOUNT_SYMLINK===")) {
          return {
            status: "mount_symlink",
            reason: "Expected mountpoint leaf is a symbolic link or junction; refusing launch",
          };
        }
        if (compact.includes("===FP_PATH_MISSING===")) {
          return { status: "missing", reason: "missing" };
        }
        const errMatch = /===FP_VERIFY_ERR=([^=]+)===/i.exec(compact);
        if (errMatch) {
          return {
            status: "failed",
            reason: `Canonical path verification failed on desktop host (${errMatch[1]})`,
          };
        }
        const sIdx = compact.indexOf(startMarker);
        const eIdx = sIdx >= 0 ? compact.indexOf(endMarker, sIdx + startMarker.length) : -1;
        if (sIdx >= 0 && eIdx > sIdx) {
          return { status: "ok", payload: compact.slice(sIdx + startMarker.length, eIdx) };
        }
        if (!stdinSent && stdinInput && sender && compact.includes("===FP_VERIFY_READY===")) {
          const writeStatus = await writeChunkedStdinToTerminal(
            sender,
            stdinInput,
            state.os === "win32",
            deadline,
            authorize,
          );
          if (writeStatus === "unauthorized") {
            return { status: "unauthorized", reason: "Desktop host authorization revoked before verification dispatch" };
          }
          if (writeStatus === "timeout") {
            return { status: "failed", reason: "Timed out sending verification parameters to desktop host" };
          }
          if (writeStatus === "failed") {
            return { status: "failed", reason: "Failed writing verification parameters to desktop host terminal" };
          }
          stdinSent = true;
        }
      }
      const afterWait = deadline - Date.now();
      if (afterWait <= 0) break;
      await delayMs(Math.min(PATH_VERIFY_POLL_MS, afterWait));
    }
    return { status: "failed", reason: "Timed out verifying canonical target path on desktop host" };
  } finally {
    await withTimeout(handle.kill().catch(() => undefined), PROBE_KILL_TIMEOUT_MS, undefined);
  }
}

async function verifyAndResolveLaunchTargetOnDaemon(
  api: ReturnType<typeof getPaseoClient>,
  state: ZeroInstallLocalState,
  input: {
    targetPath: string;
    prefixPath: string;
    mountpointPath: string | null;
    candidateMountpoints: readonly string[];
    authorize?: () => Promise<boolean>;
  },
): Promise<CanonicalTargetVerifyResult> {
  if (input.authorize && !(await input.authorize())) {
    return { status: "unauthorized", reason: "Desktop host authorization is no longer valid" };
  }
  const allInitialCandidates = [...new Set(input.candidateMountpoints.filter((m) => Boolean(m && m.length > 0)))];

  let canonicalTarget: string | null = null;
  let canonicalPrefix: string | null = null;
  let canonicalMountpoint: string | null = null;
  let canonicalTargetDev: string | null = null;
  let canonicalTargetVolSerial: number | null = null;
  let canonicalTargetVolGuid: string | null = null;
  let mo: string | null = null;
  let mt: string | null = null;
  let mtok: string | null = null;
  let mg: string | null = null;
  let mv: string | null = null;
  let mvok: string | null = null;
  let ms: string | null = null;
  let mn: string | null = null;

  const canonicalMap = new Map<string, string>();
  const symlinkedMountpoints = new Set<string>();
  const unresolvedAncestorMap = new Map<string, string | null>();
  const sentInitialSet = new Set<string>();

  const parseVolToken = (b64Val: string) => {
    const decoded = decodeUtf8Base64Safe(b64Val);
    if (!decoded) return;
    const sep = decoded.indexOf("|");
    const rawSerial = (sep >= 0 ? decoded.slice(0, sep) : decoded).trim();
    const rawGuid = (sep >= 0 ? decoded.slice(sep + 1) : "").trim();
    if (/^\d+$/.test(rawSerial)) {
      const parsedNum = Number(rawSerial);
      if (Number.isSafeInteger(parsedNum) && parsedNum > 0) {
        canonicalTargetVolSerial = parsedNum;
      }
    }
    if (rawGuid.startsWith("\\\\?\\Volume{")) {
      canonicalTargetVolGuid = rawGuid;
    }
  };

  const ingestPrimaryTokens = (payload: string) => {
    ingestVerifyMountpointTokens(payload, canonicalMap, symlinkedMountpoints, unresolvedAncestorMap);
    for (const token of payload.split("|")) {
      if (token.startsWith("T=")) {
        canonicalTarget = decodeUtf8Base64Safe(token.slice(2));
      } else if (token.startsWith("P=")) {
        canonicalPrefix = decodeUtf8Base64Safe(token.slice(2));
      } else if (token.startsWith("M=")) {
        const decodedM = decodeUtf8Base64Safe(token.slice(2));
        canonicalMountpoint = decodedM && decodedM.length > 0 ? decodedM : null;
      } else if (token.startsWith("TD=")) {
        const rawDev = token.slice(3).trim();
        if (/^\d+$/.test(rawDev)) canonicalTargetDev = rawDev;
      } else if (token.startsWith("VI=")) {
        parseVolToken(token.slice(3));
      } else if (token.startsWith("MO=")) {
        mo = token.slice(3).trim().toLowerCase() || null;
      } else if (token.startsWith("MTOK=")) {
        mtok = token.slice(5).trim() || null;
      } else if (token.startsWith("MT=")) {
        mt = decodeUtf8Base64Safe(token.slice(3), 512 * 1024);
      } else if (token.startsWith("MG=")) {
        mg = decodeUtf8Base64Safe(token.slice(3), 512 * 1024);
      } else if (token.startsWith("MVOK=")) {
        mvok = token.slice(5).trim() || null;
      } else if (token.startsWith("MV=")) {
        mv = decodeUtf8Base64Safe(token.slice(3), 512 * 1024);
      } else if (token.startsWith("MS=")) {
        ms = decodeUtf8Base64Safe(token.slice(3), 512 * 1024);
      } else if (token.startsWith("MN=")) {
        mn = decodeUtf8Base64Safe(token.slice(3), 512 * 1024);
      }
    }
  };

  if (state.os === "win32") {
    const plan = buildWindowsCanonicalVerifyPlan({
      targetPath: input.targetPath,
      prefixPath: input.prefixPath,
      mountpointPath: input.mountpointPath,
      candidateMountpoints: allInitialCandidates,
    });
    if (!plan || plan.length === 0) {
      return {
        status: "failed",
        reason: "Verification command exceeds Windows command-line length limit",
      };
    }
    for (const step of plan) {
      if (input.authorize && !(await input.authorize())) {
        return { status: "unauthorized", reason: "Desktop host authorization is no longer valid" };
      }
      const markers =
        step.phase === "snapshot"
          ? { start: "===FP_VERIFY_SNAP_OK===", end: "===FP_VERIFY_SNAP_END===" }
          : step.phase === "path"
            ? { start: "===FP_VERIFY_PATH_OK===", end: "===FP_VERIFY_PATH_END===" }
            : step.phase === "batch" || step.phase === "stdin_batch"
              ? { start: "===FP_VERIFY_BATCH_OK===", end: "===FP_VERIFY_BATCH_END===" }
              : { start: "===FP_VERIFY_OK===", end: "===FP_VERIFY_END===" };
      const res = await runVerifyTerminalCapture(
        api,
        state,
        step.command,
        step.args,
        markers.start,
        markers.end,
        Date.now() + PATH_VERIFY_TIMEOUT_MS,
        step.stdinInput,
        input.authorize,
      );
      if (res.status === "missing") {
        return { status: "missing", reason: input.prefixPath };
      }
      if (res.status !== "ok") {
        return res;
      }
      if (step.phase === "path") {
        const toks = res.payload.split("|");
        const rTok = toks.find((tok) => tok.startsWith("R="));
        const viTok = toks.find((tok) => tok.startsWith("VI="));
        const decoded = rTok ? decodeUtf8Base64Safe(rTok.slice(2)) : null;
        if (step.role === "target") {
          canonicalTarget = decoded;
          if (viTok) parseVolToken(viTok.slice(3));
        } else if (step.role === "prefix") {
          canonicalPrefix = decoded;
        } else if (step.role === "mountpoint") {
          canonicalMountpoint = decoded && decoded.length > 0 ? decoded : null;
        }
      } else if (step.phase === "batch" || step.phase === "stdin_batch") {
        ingestVerifyMountpointTokens(res.payload, canonicalMap, symlinkedMountpoints, unresolvedAncestorMap);
      } else {
        ingestPrimaryTokens(res.payload);
      }
      for (const mp of step.mountpoints) sentInitialSet.add(mp);
    }
  } else {
    const firstBatch = slicePosixMountpointBatch(allInitialCandidates);
    const phase1Res = await runVerifyTerminalCapture(
      api,
      state,
      "/bin/sh",
      [
        "-c",
        POSIX_CANONICAL_VERIFY_SCRIPT,
        "fp",
        input.targetPath,
        input.prefixPath,
        input.mountpointPath ?? "",
        ...firstBatch,
      ],
      "===FP_VERIFY_OK===",
      "===FP_VERIFY_END===",
      Date.now() + PATH_VERIFY_TIMEOUT_MS,
      undefined,
      input.authorize,
    );
    if (phase1Res.status === "missing") {
      return { status: "missing", reason: input.prefixPath };
    }
    if (phase1Res.status !== "ok") {
      return phase1Res;
    }
    ingestPrimaryTokens(phase1Res.payload);
    for (const mp of firstBatch) sentInitialSet.add(mp);
  }

  if (
    !canonicalTarget ||
    !canonicalPrefix ||
    !isAbsolutePathForFlavor(canonicalTarget, state.pathFlavor) ||
    !isAbsolutePathForFlavor(canonicalPrefix, state.pathFlavor) ||
    (input.mountpointPath &&
      (canonicalMountpoint === null || !isAbsolutePathForFlavor(canonicalMountpoint, state.pathFlavor)))
  ) {
    return {
      status: "failed",
      reason: "Desktop host returned malformed canonical path verification payload",
    };
  }

  if (input.mountpointPath && canonicalMountpoint) {
    canonicalMap.set(input.mountpointPath, canonicalMountpoint);
    if (state.pathFlavor === "win32") {
      canonicalMap.set(input.mountpointPath.replaceAll("/", "\\"), canonicalMountpoint);
    }
  }

  const parsedLive = parseLiveMountSnapshotFromVerifyTokens({ mo, mt, mtok, mg, mv, mvok, ms, mn });

  // Collect ALL remaining mountpoints (beyond initial batches + any newly discovered in live verifier mount table)
  // so NO mountpoint beyond any fixed cutoff is ever skipped!
  const remainingSet = new Set<string>();
  const enqueueIfMissing = (mp: string | null | undefined) => {
    if (!mp || mp.length === 0) return;
    if (
      lookupCanonicalEntry(canonicalMap, mp, state.pathFlavor) !== undefined ||
      hasCanonicalKey(symlinkedMountpoints, mp, state.pathFlavor) ||
      lookupUnresolvedAncestor(unresolvedAncestorMap, mp, state.pathFlavor).found
    ) {
      return;
    }
    remainingSet.add(mp);
  };
  for (const mp of allInitialCandidates) {
    if (!sentInitialSet.has(mp)) enqueueIfMissing(mp);
  }
  if (parsedLive) {
    for (const mnt of parsedLive.mounts) enqueueIfMissing(mnt.localMountpoint);
    for (const entry of parsedLive.allMountTopology) enqueueIfMissing(entry.mountpoint);
  }

  const remainingList = [...remainingSet];
  let remIdx = 0;
  while (remIdx < remainingList.length) {
    if (input.authorize && !(await input.authorize())) {
      return { status: "unauthorized", reason: "Desktop host authorization is no longer valid" };
    }
    const sliceSource = remainingList.slice(remIdx);
    let batchCmd: string;
    let batchArgs: string[];
    let batchCount: number;
    let batchStdin: string | undefined;
    if (state.os === "win32") {
      const fitted = takeMaxFittingWindowsSlice(
        sliceSource,
        (slice) => buildWindowsVerifyBatchScript(slice),
        MAX_WIN_VERIFY_CMDLINE_CHARS,
      );
      if (fitted && fitted.count > 0) {
        batchCmd = WIN_PS_EXE;
        batchArgs = ["-NoProfile", "-NonInteractive", "-EncodedCommand", fitted.encoded];
        batchCount = fitted.count;
      } else {
        const stdinBatch = buildWindowsFixedSizeStdinBatchCommand(sliceSource);
        batchCmd = stdinBatch.command;
        batchArgs = stdinBatch.args;
        batchCount = sliceSource.length;
        batchStdin = stdinBatch.stdinInput;
      }
    } else {
      const batch = slicePosixMountpointBatch(sliceSource);
      batchCmd = "/bin/sh";
      batchArgs = ["-c", POSIX_CANONICAL_VERIFY_BATCH_SCRIPT, "fp-batch", ...batch];
      batchCount = batch.length;
    }

    const batchRes = await runVerifyTerminalCapture(
      api,
      state,
      batchCmd,
      batchArgs,
      "===FP_VERIFY_BATCH_OK===",
      "===FP_VERIFY_BATCH_END===",
      Date.now() + PATH_VERIFY_TIMEOUT_MS,
      batchStdin,
      input.authorize,
    );
    if (batchRes.status === "unauthorized") {
      return batchRes;
    }
    if (batchRes.status !== "ok") {
      return {
        status: "failed",
        reason: batchRes.reason || "Failed to canonicalize remaining desktop mountpoints",
      };
    }
    ingestVerifyMountpointTokens(batchRes.payload, canonicalMap, symlinkedMountpoints, unresolvedAncestorMap);
    remIdx += batchCount;
  }

  return {
    status: "ok",
    canonicalTarget,
    canonicalPrefix,
    canonicalMountpoint,
    canonicalTargetDev,
    canonicalTargetVolSerial,
    canonicalTargetVolGuid,
    canonicalMap,
    symlinkedMountpoints,
    unresolvedAncestorMap,
    liveMounts: parsedLive?.mounts ?? null,
    liveTopology: parsedLive?.allMountTopology ?? null,
    liveWindowsShareTargets: parsedLive?.windowsShareTargets ?? null,
    liveTopologyScanStatus: parsedLive?.topologyScanStatus ?? "failed",
    liveTopologyScanError: parsedLive?.topologyScanError ?? "Desktop host verifier did not report live OS mount topology",
    hasLiveMountSnapshot: parsedLive !== null,
  };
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
    if (winner.mount.mountId !== input.expectedMountId) {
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
  refreshProbe: (authorize?: () => Promise<boolean>) => Promise<boolean>,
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

    const isLinuxUriOnlyRevealAction =
      fullState.os === "linux" && (req.action === "reveal" || req.action === "open-containing-folder");

    // 1. Check desktop-scoped client-saved custom mappings (`local-mappings:v1`) first (0ms in-memory).
    //    Auto-generated mappings (`map-auto-*`) are revalidated against live mounts (BOTH mountIdentity AND mountpoint)
    //    and current endpoints so remounted shares or endpoint replacement never open stale destinations!
    //    On zero-install Linux Reveal, skip local filesystem mappings so URI-only GVFS mounts can still resolve.
    const mappings = isLinuxUriOnlyRevealAction
      ? []
      : readClientMappingsForDesktop(fullState.localServerId).mappings.filter(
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
          return mapping.mountIdentity ? mnt.mountId === mapping.mountIdentity : true;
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
      const requiresLocalFsMount = req.action === "open-native-terminal" || req.action === "open-default";
      for (const mount of fullState.mounts) {
        if (isLinuxUriOnlyRevealAction && (mount.localMountpoint || !mount.remoteUri)) continue;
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
    if ((req.action === "open-native-terminal" || req.action === "open-default") && !chosen.localPath) {
      return {
        status: "unavailable",
        localPath: null,
        remoteUri: chosen.remoteUri,
        candidates: [chosen.candidate],
        reason: "GVFS URI mount supports file-manager reveal but not direct local filesystem launch",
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
          const refreshedOk = await refreshProbe(authorizeOp).catch(() => false);
          if (!refreshedOk || !(await authorizeOp())) {
            syncZeroInstallBridgeSnapshots(fullState);
            throw new Error("Desktop mount discovery refresh failed");
          }
        } else if (Date.now() - fullState.scannedAtMs >= PROBE_STALE_REFRESH_MS) {
          void refreshProbe(authorizeOp).catch(() => {});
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
        );
      },
      async removeMapping(
        expectedRevision,
        mappingId,
        options?: {
          isStillValid?: () => boolean;
          authorize?: () => Promise<boolean>;
          suppressAutoMount?: boolean;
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
        // For local/mount actions, ALWAYS refresh live mount observations before launch so a remapped drive
        // cannot match a cached mount snapshot; for SSH actions, refresh once probe TTL expires.
        const needsFreshMountCheck = req.action !== "open-ssh-terminal";
        if (needsFreshMountCheck || Date.now() - fullState.scannedAtMs >= PROBE_TTL_MS) {
          const refreshedOk = await refreshProbe(authorizeOp).catch(() => false);
          if (!refreshedOk || !(await authorizeOp())) {
            return unavailableGui();
          }
        }
        const unsupportedZeroInstallGuiReason = (): string =>
          fullState.os === "win32"
            ? "Zero-install mode on Windows supports verified External Terminal launch only; install the FilePort plugin on the Windows desktop for File Explorer and Open With actions"
            : "Zero-install mode on Linux supports verified External Terminal launch only for mounted files; install the FilePort plugin on the Linux desktop for file manager and Open With actions";
        const supportedActions = getZeroInstallSupportedDesktopActions(fullState);
        if (!supportedActions.includes(req.action)) {
          return {
            status: "unavailable",
            effectiveAction: null,
            targetLabel: null,
            resolvedLocalPath: null,
            detail: null,
            reason: unsupportedZeroInstallGuiReason(),
            candidates: [],
          };
        }
        const resolved = resolveCandidatesSync(req);

        if (
          (fullState.os === "win32" || fullState.os === "linux") &&
          req.action !== "open-native-terminal" &&
          req.action !== "open-ssh-terminal" &&
          !(
            fullState.os === "linux" &&
            (req.action === "reveal" || req.action === "open-containing-folder") &&
            ((resolved.status === "matched" && !resolved.localPath && Boolean(resolved.remoteUri)) ||
              resolved.status === "ambiguous")
          )
        ) {
          return {
            status: "unavailable",
            effectiveAction: null,
            targetLabel: null,
            resolvedLocalPath: resolved.localPath,
            detail: null,
            reason: unsupportedZeroInstallGuiReason(),
            candidates: [],
          };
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

        let launchLocalPath = resolved.localPath;
        let launchVerifyGuard: DaemonLaunchVerifyGuard | undefined;

        // Resolve and verify BOTH lexical AND daemon-canonical paths + live OS mount identity + containment
        // for ALL non-SSH local targets (saved mappings AND directly inferred mounts), then recheck identity
        // AND revalidate the target inside the daemon-side launch operation with a verified handle!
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

          if (!(await authorizeOp())) {
            return unavailableGui();
          }
          const verifyApi = getPaseoClient(fullState.localServerId);
          const expectedMountpoint = expectedMountId
            ? (fullState.mounts.find((m) => m.mountId === expectedMountId)?.localMountpoint ?? null)
            : (resolved.matchedMount?.localMountpoint ?? null);
          const candidateMountpoints: string[] = [];
          for (const mnt of fullState.mounts) {
            if (mnt.localMountpoint) candidateMountpoints.push(mnt.localMountpoint);
          }
          for (const entry of fullState.allMountTopology) {
            if (entry.mountpoint) candidateMountpoints.push(entry.mountpoint);
          }

          const verified = await verifyAndResolveLaunchTargetOnDaemon(verifyApi, fullState, {
            targetPath: resolved.localPath,
            prefixPath: expectedLocalPrefix,
            mountpointPath: expectedMountpoint,
            candidateMountpoints,
            authorize: authorizeOp,
          });
          if (verified.status === "unauthorized" || !(await authorizeOp())) {
            return unavailableGui();
          }
          if (verified.status !== "ok") {
            return {
              status: "mount_offline",
              effectiveAction: null,
              targetLabel: null,
              resolvedLocalPath: resolved.localPath,
              detail: null,
              reason: verified.reason,
              candidates: [],
            };
          }
          if (
            !verified.hasLiveMountSnapshot ||
            !verified.liveMounts ||
            !verified.liveTopology ||
            verified.liveTopologyScanStatus !== "ok"
          ) {
            return {
              status: "mount_offline",
              effectiveAction: null,
              targetLabel: null,
              resolvedLocalPath: resolved.localPath,
              detail: null,
              reason:
                verified.liveTopologyScanError ??
                "Desktop host verifier did not report live OS mount identity; refusing launch",
              candidates: [],
            };
          }

          const normCanonTarget = normalizeLocalPathForMountCheck(verified.canonicalTarget, fullState.pathFlavor);
          const normCanonPrefix = normalizeLocalPathForMountCheck(verified.canonicalPrefix, fullState.pathFlavor);
          const normCanonMount = verified.canonicalMountpoint
            ? normalizeLocalPathForMountCheck(verified.canonicalMountpoint, fullState.pathFlavor)
            : null;
          if (
            !normCanonTarget ||
            !normCanonPrefix ||
            !isNormalizedPathWithin(normCanonPrefix, normCanonTarget) ||
            (expectedMountpoint &&
              (!normCanonMount ||
                !isNormalizedPathWithin(normCanonMount, normCanonPrefix) ||
                !isNormalizedPathWithin(normCanonMount, normCanonTarget)))
          ) {
            return {
              status: "mount_offline",
              effectiveAction: null,
              targetLabel: null,
              resolvedLocalPath: resolved.localPath,
              detail: null,
              reason: "Resolved canonical path escapes the expected mount or mapping prefix",
              candidates: [],
            };
          }

          const lexTargetNorm = normalizeLocalPathForMountCheck(resolved.localPath, fullState.pathFlavor);
          const isMountpointProvablyDisjoint = (mp: string): boolean => {
            const origNorm = normalizeLocalPathForMountCheck(mp, fullState.pathFlavor);
            if (
              origNorm &&
              (isNormalizedPathWithin(origNorm, normCanonTarget) ||
                isNormalizedPathWithin(origNorm, normCanonPrefix) ||
                (lexTargetNorm !== null && isNormalizedPathWithin(origNorm, lexTargetNorm)))
            ) {
              return false;
            }
            const ancRes = lookupUnresolvedAncestor(verified.unresolvedAncestorMap, mp, fullState.pathFlavor);
            if (!ancRes.found || !ancRes.ancestor) return false;
            const normAnc = normalizeLocalPathForMountCheck(ancRes.ancestor, fullState.pathFlavor);
            if (!normAnc) return false;
            return !isNormalizedPathWithin(normAnc, normCanonTarget);
          };

          const validateSnapshotWithVerified = (
            snapMounts: readonly DiscoveredMount[],
            snapTopology: readonly LocalOsTopologyEntry[],
          ): { ok: boolean; reason: string | null } => {
            if (expectedMountId) {
              const liveExpected = snapMounts.find(
                (m) =>
                  m.mountId === expectedMountId &&
                  (!expectedLiveInstanceId || m.liveInstanceId === expectedLiveInstanceId),
              );
              if (!liveExpected || !liveExpected.localMountpoint) {
                return {
                  ok: false,
                  reason: "Bound mount identity is offline or was remapped to a different share",
                };
              }
              if (expectedMountpoint) {
                const expNorm = normalizeLocalPathForMountCheck(expectedMountpoint, fullState.pathFlavor);
                const liveNorm = normalizeLocalPathForMountCheck(liveExpected.localMountpoint, fullState.pathFlavor);
                if (!expNorm || !liveNorm || expNorm !== liveNorm) {
                  return { ok: false, reason: "Bound mountpoint changed after discovery; refusing launch" };
                }
              }
              if (fullState.pathFlavor === "win32") {
                if (
                  verified.canonicalTarget.startsWith("\\\\") &&
                  !doesCanonicalUncMatchWindowsMount(verified.canonicalTarget, liveExpected)
                ) {
                  return {
                    ok: false,
                    reason: "Verified Windows UNC target share does not match the expected mount identity",
                  };
                }
                if (
                  verified.canonicalMountpoint?.startsWith("\\\\") &&
                  !doesCanonicalUncMatchWindowsMount(verified.canonicalMountpoint, liveExpected)
                ) {
                  return {
                    ok: false,
                    reason: "Verified Windows UNC mountpoint share does not match the expected mount identity",
                  };
                }
              }
            }

            const canonicalMounts: DiscoveredMount[] = [];
            for (const mnt of snapMounts) {
              if (!mnt.localMountpoint) {
                canonicalMounts.push(mnt);
                continue;
              }
              if (hasCanonicalKey(verified.symlinkedMountpoints, mnt.localMountpoint, fullState.pathFlavor)) {
                continue;
              }
              const canonMp = lookupCanonicalEntry(verified.canonicalMap, mnt.localMountpoint, fullState.pathFlavor);
              if (canonMp === undefined) {
                if (!isMountpointProvablyDisjoint(mnt.localMountpoint)) {
                  return {
                    ok: false,
                    reason: `Unable to establish canonical path for potentially covering mountpoint: ${mnt.localMountpoint}`,
                  };
                }
                continue;
              }
              if (
                fullState.pathFlavor === "win32" &&
                canonMp.startsWith("\\\\") &&
                !doesCanonicalUncMatchWindowsMount(canonMp, mnt)
              ) {
                return {
                  ok: false,
                  reason: "Mapped drive resolved to a different UNC share than discovered; refusing launch",
                };
              }
              canonicalMounts.push({ ...mnt, localMountpoint: canonMp });
            }

            const canonicalTopology: LocalOsTopologyEntry[] = [];
            for (const entry of snapTopology) {
              if (hasCanonicalKey(verified.symlinkedMountpoints, entry.mountpoint, fullState.pathFlavor)) {
                continue;
              }
              const canonMp = lookupCanonicalEntry(verified.canonicalMap, entry.mountpoint, fullState.pathFlavor);
              if (canonMp === undefined) {
                if (!isMountpointProvablyDisjoint(entry.mountpoint)) {
                  return {
                    ok: false,
                    reason: `Unable to establish canonical path for potentially covering OS mountpoint: ${entry.mountpoint}`,
                  };
                }
                continue;
              }
              canonicalTopology.push({ ...entry, mountpoint: canonMp });
            }

            return verifyEffectiveMountForTarget({
              localTargetPath: verified.canonicalTarget,
              flavor: fullState.pathFlavor,
              mounts: canonicalMounts,
              allMountTopology: canonicalTopology,
              expectedMountId,
              expectedLiveInstanceId,
              expectedLocalPrefix: verified.canonicalPrefix,
            });
          };

          // Validate against the live OS mount snapshot captured DURING canonicalization (never stale discovery state!).
          const canonicalMountCheck = validateSnapshotWithVerified(verified.liveMounts, verified.liveTopology);
          if (!canonicalMountCheck.ok) {
            return {
              status: "mount_offline",
              effectiveAction: null,
              targetLabel: null,
              resolvedLocalPath: resolved.localPath,
              detail: null,
              reason:
                canonicalMountCheck.reason ??
                "Resolved canonical path is shadowed by a nested or different filesystem mount",
              candidates: [],
            };
          }

          // Recheck live mount identity again right at launch so a remount after verification cannot proceed!
          const atLaunchRefreshOk = await refreshProbe(authorizeOp).catch(() => false);
          if (!atLaunchRefreshOk || !(await authorizeOp())) {
            return unavailableGui();
          }
          if (fullState.topologyScanStatus !== "ok") {
            return {
              status: "mount_offline",
              effectiveAction: null,
              targetLabel: null,
              resolvedLocalPath: resolved.localPath,
              detail: null,
              reason: "At-launch desktop OS mount topology scan failed; refusing mount-backed launch",
              candidates: [],
            };
          }
          const atLaunchLexicalCheck = verifyEffectiveMountForTarget({
            localTargetPath: resolved.localPath,
            flavor: fullState.pathFlavor,
            mounts: fullState.mounts,
            allMountTopology: fullState.allMountTopology,
            expectedMountId,
            expectedLiveInstanceId,
            expectedLocalPrefix,
          });
          if (!atLaunchLexicalCheck.ok) {
            return {
              status: "mount_offline",
              effectiveAction: null,
              targetLabel: null,
              resolvedLocalPath: resolved.localPath,
              detail: null,
              reason:
                atLaunchLexicalCheck.reason ??
                "Mount identity changed before launch; refusing to open replacement share",
              candidates: [],
            };
          }
          const atLaunchCanonicalCheck = validateSnapshotWithVerified(fullState.mounts, fullState.allMountTopology);
          if (!atLaunchCanonicalCheck.ok) {
            return {
              status: "mount_offline",
              effectiveAction: null,
              targetLabel: null,
              resolvedLocalPath: resolved.localPath,
              detail: null,
              reason:
                atLaunchCanonicalCheck.reason ??
                "Mount identity or topology changed before launch; refusing launch",
              candidates: [],
            };
          }
          // Derive the exact OS mount identity (liveInstanceId, sourceSpec/UNC share, fsType, mountpoint)
          // covering the verified target so the daemon-side launch helper verifies mount identity directly
          // against the kernel object it opens!
          let guardLexicalMountpoint = expectedMountpoint;
          let guardCanonicalMountpoint = verified.canonicalMountpoint;
          let guardKernelMountpoint: string | null = null;
          let guardGvfsUri: string | null = null;
          let guardLiveInstanceId: string | null = expectedLiveInstanceId;
          let guardMountSource: string | null = null;
          let guardMountFsType: string | null = null;

          if (fullState.pathFlavor === "win32") {
            const shareMap = verified.liveWindowsShareTargets ?? fullState.windowsShareTargets;
            const lookupShare = (mp: string | null): string | null => {
              if (!mp) return null;
              const k1 = mp.replaceAll("/", "\\").toLowerCase();
              const k2 = /^[a-z]:$/.test(k1) ? `${k1}\\` : k1;
              return shareMap.get(k2) ?? shareMap.get(k1) ?? null;
            };
            if (guardLexicalMountpoint) {
              guardMountSource = lookupShare(guardLexicalMountpoint);
            } else {
              // For manual mappings without explicit mountIdentity, find any covering drive/share!
              const coveringWin = fullState.mounts
                .filter((m) => {
                  if (!m.localMountpoint) return false;
                  const nm = normalizeLocalPathForMountCheck(m.localMountpoint, "win32");
                  return Boolean(nm && lexTargetNorm && isNormalizedPathWithin(nm, lexTargetNorm));
                })
                .sort((a, b) => (b.localMountpoint?.length ?? 0) - (a.localMountpoint?.length ?? 0))[0];
              if (coveringWin?.localMountpoint) {
                guardLexicalMountpoint = coveringWin.localMountpoint;
                guardCanonicalMountpoint =
                  lookupCanonicalEntry(verified.canonicalMap, coveringWin.localMountpoint, "win32") ??
                  coveringWin.localMountpoint;
                guardMountSource = lookupShare(coveringWin.localMountpoint);
                guardMountFsType = coveringWin.fsType;
              }
            }
            if (!guardMountSource) {
              const uncBase = (guardCanonicalMountpoint ?? guardLexicalMountpoint ?? "").replaceAll("/", "\\");
              const uncMatch = /^(\\\\[^\\]+\\[^\\]+)/.exec(uncBase);
              if (uncMatch) guardMountSource = uncMatch[1];
            }
          } else {
            const coveringTopo = fullState.allMountTopology
              .map((entry) => {
                const canonMp = lookupCanonicalEntry(verified.canonicalMap, entry.mountpoint, "posix");
                const normMp = canonMp ? normalizeLocalPathForMountCheck(canonMp, "posix") : null;
                return { entry, canonMp, normMp };
              })
              .filter(
                (x): x is { entry: LocalOsTopologyEntry; canonMp: string; normMp: string } =>
                  Boolean(x.canonMp && x.normMp && isNormalizedPathWithin(x.normMp, normCanonTarget)),
              )
              .sort((a, b) => b.normMp.length - a.normMp.length)[0];
            if (coveringTopo) {
              guardKernelMountpoint = coveringTopo.canonMp;
              if (!guardLexicalMountpoint) guardLexicalMountpoint = coveringTopo.entry.mountpoint;
              if (!guardCanonicalMountpoint) guardCanonicalMountpoint = coveringTopo.canonMp;
              if (!guardLiveInstanceId && coveringTopo.entry.liveInstanceId) {
                guardLiveInstanceId = coveringTopo.entry.liveInstanceId;
              }
              guardMountSource = coveringTopo.entry.sourceSpec ?? null;
              guardMountFsType = coveringTopo.entry.fsType || null;
              if (coveringTopo.entry.fsType.toLowerCase() === "fuse.gvfsd-fuse") {
                const matchedGvfs =
                  (expectedMountId ? fullState.mounts.find((m) => m.mountId === expectedMountId) : null) ??
                  resolved.matchedMount ??
                  fullState.mounts
                    .filter((m) => {
                      if (!m.localMountpoint || m.fsType.toLowerCase() !== "gvfs-sftp") return false;
                      const nm = normalizeLocalPathForMountCheck(m.localMountpoint, "posix");
                      return Boolean(nm && isNormalizedPathWithin(nm, normCanonTarget));
                    })
                    .sort((a, b) => (b.localMountpoint?.length ?? 0) - (a.localMountpoint?.length ?? 0))[0] ??
                  null;
                if (matchedGvfs?.localMountpoint) {
                  guardLexicalMountpoint = matchedGvfs.localMountpoint;
                  guardCanonicalMountpoint =
                    lookupCanonicalEntry(verified.canonicalMap, matchedGvfs.localMountpoint, "posix") ??
                    matchedGvfs.localMountpoint;
                }
                guardGvfsUri = matchedGvfs?.remoteUri ?? null;
              }
            }
          }

          launchLocalPath = verified.canonicalTarget;
          launchVerifyGuard = {
            lexicalTarget: resolved.localPath,
            expectedCanonicalTarget: verified.canonicalTarget,
            lexicalPrefix: expectedLocalPrefix,
            expectedCanonicalPrefix: verified.canonicalPrefix,
            lexicalMountpoint: guardLexicalMountpoint,
            expectedCanonicalMountpoint: guardCanonicalMountpoint,
            expectedKernelMountpoint: guardKernelMountpoint,
            expectedGvfsUri: guardGvfsUri,
            expectedLiveInstanceId: guardLiveInstanceId,
            expectedMountSource: guardMountSource,
            expectedMountFsType: guardMountFsType,
            expectedTargetDev: verified.canonicalTargetDev,
            expectedTargetVolSerial: verified.canonicalTargetVolSerial,
            expectedTargetVolGuid: verified.canonicalTargetVolGuid,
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
          isDirectory,
          terminalId: req.terminalId,
          verifyGuard: launchVerifyGuard,
          authorize: authorizeOp,
          sshTarget: resolved.sshTarget,
        });
        if (launched.status === "unauthorized") {
          return unavailableGui();
        }
        if (launched.status === "unsupported") {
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
        if (launched.status !== "launched") {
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
      void pickBridge(cachedState).discoverMounts(true, { authorize: verifyStillAllowed }).catch(() => {});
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
      syncZeroInstallBridgeSnapshots(existing);
      return existing;
    }

    const refreshProbe = async (authorize?: () => Promise<boolean>): Promise<boolean> => {
      return enqueueDaemonProbe(candidate.serverId, async (refreshGen, refreshEpoch): Promise<boolean> => {
        if (refreshEpoch !== cacheEpoch) return false;
        const live = stateByLocalServerId.get(candidate.serverId);
        if (!live || live.revoked) return false;
        const checkAllowed = async (): Promise<boolean> => {
          const curLive = stateByLocalServerId.get(candidate.serverId);
          if (!curLive || curLive.revoked) return false;
          if (authorize && !(await authorize())) return false;
          const afterLive = stateByLocalServerId.get(candidate.serverId);
          return Boolean(afterLive && !afterLive.revoked && afterLive.supportsNativeDesktopOpen);
        };
        // Recheck per-operation authorization INSIDE the probe queue right BEFORE acquiring the daemon client!
        if (!(await checkAllowed())) return false;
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
          { verifyStillAllowed: checkAllowed },
        ).catch(() => null);
        if (
          !freshProbe ||
          refreshEpoch !== cacheEpoch ||
          (lastCommittedProbeGen.get(candidate.serverId) ?? 0) > refreshGen
        ) {
          return false;
        }
        // Recheck authorization right BEFORE committing refreshed probe state!
        if (!(await checkAllowed())) return false;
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
    }
  | {
      kind: "local_self";
      bridge: RegisteredDesktopHostBridge | null;
    }
  | {
      kind: "none";
    };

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

  const buildRemoteTarget = (
    bridge: RegisteredDesktopHostBridge,
    snapshotOverride?: DesktopInfoSnapshot | null,
  ): ResolvedDesktopTarget => {
    const liveRegPresent = hasPaseoDaemonRegistry();
    const liveProfile = liveRegPresent ? (readPaseoHostEndpoints(input.hosts).get(input.currentHostId) ?? null) : null;
    const effectiveLive = liveRegPresent ? liveProfile : currentEndpoint;
    const sshTargetAuthoritative = Boolean(liveRegPresent && liveProfile !== null);
    return {
      kind: "remote_bridge",
      bridge,
      sshTargetHint: resolveSshHintFor(bridge, effectiveLive, sshTargetAuthoritative, snapshotOverride),
      sshTargetAuthoritative,
      remoteAddresses:
        effectiveLive && effectiveLive.addresses.length > 0 ? effectiveLive.addresses.slice(0, 16) : undefined,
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
    for (const b of otherGuiBridges) {
      if (clientOs && b.cachedInfo?.capabilities.os && b.cachedInfo.capabilities.os !== clientOs) continue;
      const bid = b.hostId ?? b.cachedInfo?.selfServerId ?? "";
      if (!bid || !(await isCandidateStillLocalLive(bid))) continue;
      const mRes = await b.discoverMounts(false).catch(() => null);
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

async function probeFirstExistingPrefixOnDaemon(
  state: ZeroInstallLocalState,
  candidates: ReadonlyArray<{ remotePrefix: string; localTestPath: string }>,
  requireLocalTransport: boolean,
  authorize?: () => Promise<boolean>,
): Promise<string | null> {
  if (candidates.length === 0) return null;
  if (authorize && !(await authorize())) return null;
  if (requireLocalTransport && !(await isDaemonStillLocalLive(state.localServerId))) {
    return null;
  }
  let api: ReturnType<typeof getPaseoClient>;
  try {
    api = getPaseoClient(state.localServerId);
  } catch {
    return null;
  }

  let command: string;
  let args: string[];
  if (state.os === "win32") {
    const jsonB64 = encodeUtf8Base64(JSON.stringify(candidates.map((c) => c.localTestPath.replaceAll("/", "\\"))));
    const script =
      `$paths = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${jsonB64}')) | ConvertFrom-Json; ` +
      "$hit = -1; " +
      "for ($i = 0; $i -lt $paths.Count; $i++) { if (Test-Path -LiteralPath $paths[$i]) { $hit = $i; break } }; " +
      "if ($hit -ge 0) { Write-Output ('===FP_MATCH_IDX=' + $hit + '===') } else { Write-Output '===FP_MATCH_NONE===' }; " +
      "Start-Sleep -Milliseconds 400";
    command = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    args = ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShellEncodedCommand(script)];
  } else {
    command = "/bin/sh";
    args = [
      "-c",
      'i=0; for p in "$@"; do if [ -e "$p" ]; then printf "===FP_MATCH_IDX=%s===\\n" "$i"; sleep 1; exit 0; fi; i=$((i+1)); done; echo "===FP_MATCH_NONE==="; sleep 1',
      "fp",
      ...candidates.map((c) => c.localTestPath),
    ];
  }

  const deadline = Date.now() + PATH_VERIFY_TIMEOUT_MS;
  const handle = await createBoundedTerminal(
    api,
    {
      workspaceId: state.workspaceId,
      cwd: state.cwd,
      name: "FilePort AutoMap",
      command,
      args,
      size: { rows: 16, cols: 240 },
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
        const joined = cap.lines.join("\n");
        const matchIdx = /===FP_MATCH_IDX=(\d+)===/.exec(joined);
        if (matchIdx) {
          const idx = Number.parseInt(matchIdx[1], 10);
          return candidates[idx]?.remotePrefix ?? null;
        }
        if (joined.includes("===FP_MATCH_NONE===")) {
          return null;
        }
      }
      const afterWait = deadline - Date.now();
      if (afterWait <= 0) break;
      await delayMs(Math.min(PATH_VERIFY_POLL_MS, afterWait));
    }
    return null;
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
    input.bridge
      .discoverMounts(Boolean(input.clearSuppressed), { authorize: authorizeOp })
      .catch(() => ({ mounts: [] as DiscoveredMount[] })),
    input.bridge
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

  for (const mount of mountsRes.mounts) {
    if (!mount.localMountpoint) continue;
    if (!hostMatches(mount.remoteHost)) continue;
    if (!isSshMountPortCompatible(mount, parsedHint, sshAliases)) continue;

    const normMountLocal = normalizeLocalPrefixKey(mount.localMountpoint);
    const sameIdentityAlreadyMapped = mappings.some(
      (m) => m.remoteHostId === input.remoteHostId && m.mountIdentity === mount.mountId,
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
        m.mountIdentity !== mount.mountId,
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
    let chosenPrefix: string | null = exactPrefix;

    if (
      !chosenPrefix &&
      !mount.remotePrefix &&
      zeroState &&
      !zeroState.revoked &&
      zeroState.supportsNativeDesktopOpen &&
      sampleRemotePath &&
      isAbsolutePathForFlavor(sampleRemotePath, remoteFlavor)
    ) {
      const probeItems: Array<{ remotePrefix: string; localTestPath: string }> = [];
      for (const cand of eligibleCandidates) {
        if (cand.confidence !== "fallback") continue;
        const m = matchRemotePrefix(cand.remotePrefix, sampleRemotePath, remoteFlavor, localFlavor);
        if (!m.matched || m.relativeSegments.length === 0) continue;
        probeItems.push({
          remotePrefix: cand.remotePrefix,
          localTestPath: joinPathForFlavor(mount.localMountpoint, m.relativeSegments, localFlavor),
        });
      }
      if (probeItems.length > 0) {
        if (!(await authorizeOp())) break;
        chosenPrefix = await probeFirstExistingPrefixOnDaemon(
          zeroState,
          probeItems,
          bridgeRequiresLocal,
          authorizeOp,
        );
        if (!(await authorizeOp())) break;
      }
    }

    if (!chosenPrefix || !(await authorizeOp())) continue;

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
      localPrefix: mount.localMountpoint,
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
