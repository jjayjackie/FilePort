import { access, constants, lstat, readFile, realpath } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import {
  dirnameForFlavor,
  isAbsolutePathForFlavor,
  isSafeSshHost,
  isUnsafeWindowsNamespace,
  matchRemotePrefix,
} from "../../shared/frames";
import type {
  DesktopActionKind,
  DesktopCandidate,
  DesktopExecuteResult,
  DesktopResolveResult,
  EntryKind,
  HostSettings,
  MountMapping,
  PlatformFlavor,
  RemoteShellFlavor,
} from "../../shared/schemas";
import { entryKindFromStats } from "../filesystem";
import { isPathWithin, type RootManager, verifyPathDescendsFromRoot } from "../roots";
import { randomCap, safeTruncate } from "../storage";
import {
  buildSshArgv,
  type DesktopLaunchEnvironment,
  detectAvailableTerminals,
  launchNativeSshTerminal,
  launchNativeTerminalAtDir,
  launchOpenWithDefaultApp,
  launchRevealInFileManager,
} from "./launch";
import {
  expandCandidateSshHosts,
  inferMountRemotePrefixes,
  isAutoMappingExportCompatible,
  isSshMountPortCompatible,
  isSshMountProtocol,
  parseSshConfigAliases,
  parseSshTargetHint,
  resolveEffectiveSshPortForHost,
  resolveFallbackSshEndpoint,
  sanitizeSftpUri,
  type SshConfigAliasEntry,
} from "../../shared/mount-parsers";
import type { MountMappingStore } from "./mappings";
import type { FreshMountTopologySnapshot, MountDiscoveryService } from "./mounts/index";

export { parseSshConfigAliases, parseSshTargetHint, type SshConfigAliasEntry };

function normalizeLocalPrefixForCompare(raw: string): string {
  const cleaned = raw.trim().replaceAll("\\", "/").replace(/\/+$/, "");
  if (/^[a-zA-Z]:$/.test(cleaned)) return `${cleaned.toLowerCase()}/`;
  if (/^[a-zA-Z]:\//.test(cleaned)) return cleaned.toLowerCase();
  return cleaned.length > 0 ? cleaned : "/";
}

function stripMdnsSuffixServer(host: string): string {
  return host.replace(/\.(local|lan)$/i, "");
}

class DesktopRevalidationError extends Error {
  readonly executeStatus: "mount_offline" | "unavailable";

  constructor(message: string, executeStatus: "mount_offline" | "unavailable") {
    super(message);
    this.name = "DesktopRevalidationError";
    this.executeStatus = executeStatus;
  }
}

const SSH_CONFIG_CACHE_TTL_MS = 30_000;
let cachedSshAliases: { entries: SshConfigAliasEntry[]; atMs: number } | null = null;

async function readLocalSshConfigAliases(): Promise<SshConfigAliasEntry[]> {
  const now = Date.now();
  if (cachedSshAliases && now - cachedSshAliases.atMs < SSH_CONFIG_CACHE_TTL_MS) {
    return cachedSshAliases.entries;
  }
  try {
    const home = homedir();
    if (!home) return [];
    const text = await readFile(join(home, ".ssh", "config"), "utf8");
    const entries = parseSshConfigAliases(text);
    cachedSshAliases = { entries, atMs: now };
    return entries;
  } catch {
    cachedSshAliases = { entries: [], atMs: now };
    return [];
  }
}

interface PendingDesktopAction {
  token: string;
  deviceId: string;
  effectiveAction: DesktopActionKind;
  mode: "local_workspace" | "remote_handoff";
  localSession: string | null;
  localTargetCap: string | null;
  mappingId: string | null;
  mappingRevision: string | null;
  expectedMountId: string | null;
  expectedLiveInstanceId: string | null;
  expectedLocalDev: string | null;
  containmentRoots: string[];
  localMountpoint: string | null;
  localPath: string | null;
  remoteUri: string | null;
  verifiedEntryKind: EntryKind;
  sshTarget: {
    host: string;
    user?: string | null;
    port?: number | null;
    remoteDir: string;
    remoteFlavor: PlatformFlavor;
    remoteShellFlavor: RemoteShellFlavor;
  } | null;
  expiresAtMs: number;
}

const ACTION_TOKEN_TTL_MS = 60_000;

/**
 * Resolves a local workspace handle OR remote handoff path against explicit desktop mappings
 * and verified unambiguous automatic mounts, issuing single-use expiring action tokens for `desktop.open`.
 * - Verifies the effective OS mount on the **final resolved target path** (catching nested mounts inside a mapping prefix!).
 * - Binds persistent `mountId`, OS kernel `liveInstanceId` (when platform-backed, e.g. Linux mountinfo), AND
 *   final target device ID `expectedLocalDev` between resolve and open.
 * - Uses the desktop owner's confirmed `mapping.remoteShellFlavor` (never overridden by remote handoff input!).
 * - Re-prompts `ambiguous` if `preferredLocalPath` does not match any live candidate (never silently picks `[0]`).
 */
export class DesktopActionResolver {
  private readonly pendingTokens = new Map<string, PendingDesktopAction>();

  constructor(
    private readonly discovery: MountDiscoveryService,
    private readonly mappingStore: MountMappingStore,
    private readonly launchEnv: DesktopLaunchEnvironment,
    private readonly roots: RootManager,
    private readonly getHostSettings: () => HostSettings,
  ) {}

  private localFlavor(): PlatformFlavor {
    return this.launchEnv.platform === "win32" ? "win32" : "posix";
  }

  /** Verifies that `candidatePath` exists, is readable, and canonically resides beneath EVERY required root. */
  private async inspectAndContainLocalTarget(
    candidatePath: string,
    containmentRoots: string[],
  ): Promise<{ ok: true; canonicalPath: string; actualKind: EntryKind; dev: string } | { ok: false; reason: string }> {
    if (this.localFlavor() === "win32" && isUnsafeWindowsNamespace(candidatePath)) {
      return { ok: false, reason: "Unsafe Windows device path rejected" };
    }
    const absTarget = this.localFlavor() === "win32" ? candidatePath : resolve(candidatePath);
    const st = await lstat(absTarget).catch(() => null);
    if (!st) {
      return { ok: false, reason: "Resolved target path does not exist on the desktop host" };
    }
    const canonicalTarget = await realpath(absTarget).catch(() => null);
    if (!canonicalTarget) {
      return { ok: false, reason: "Resolved target path cannot be canonically resolved (broken link or unreachable)" };
    }
    for (const root of containmentRoots) {
      const canonicalRoot = await realpath(root).catch(() => null);
      if (
        !canonicalRoot ||
        !isPathWithin(canonicalRoot, canonicalTarget, this.launchEnv.platform) ||
        !(await verifyPathDescendsFromRoot(canonicalRoot, canonicalTarget))
      ) {
        return {
          ok: false,
          reason: "Target symlink or path resolves outside the verified local mount or mapped prefix",
        };
      }
    }
    const readable = await access(canonicalTarget, constants.R_OK)
      .then(() => true)
      .catch(() => false);
    if (!readable) {
      return { ok: false, reason: "Resolved target path is not readable on the desktop host" };
    }
    const finalStat = await lstat(canonicalTarget, { bigint: true });
    return {
      ok: true,
      canonicalPath: canonicalTarget,
      actualKind: entryKindFromStats(finalStat),
      dev: String(finalStat.dev),
    };
  }

  async resolveAction(
    input: {
      deviceId?: string;
      mode?: "local_workspace" | "remote_handoff";
      localSession?: string;
      localTargetCap?: string;
      remoteHostId?: string;
      remoteHostName?: string;
      remoteHomePath?: string | null;
      remoteAddresses?: string[];
      sshTargetHint?: string;
      remotePath?: string;
      remoteParentDir?: string;
      remoteFlavor: PlatformFlavor;
      remoteShellFlavor?: RemoteShellFlavor;
      action: DesktopActionKind;
      preferredMappingId?: string;
      preferredLocalPath?: string;
    },
    options?: { fastDirect?: boolean },
  ): Promise<DesktopResolveResult> {
    const deviceId = input.deviceId?.trim() || "direct";
    const fastDirect = Boolean(options?.fastDirect);
    this.pruneTokens();
    const needsTerminalList =
      !fastDirect || input.action === "open-native-terminal" || input.action === "open-ssh-terminal";
    const availableTerminals = needsTerminalList ? await detectAvailableTerminals(this.launchEnv) : [];
    const mode = input.mode ?? "remote_handoff";

    if (!this.launchEnv.hasGuiSession()) {
      return {
        status: "unavailable",
        requestedAction: input.action,
        effectiveAction: null,
        resolvedLocalPath: null,
        sshCommandPreview: null,
        actionToken: null,
        expiresAt: null,
        reason: "Desktop host has no interactive GUI session (headless daemon, container, or service account)",
        candidates: [],
        availableTerminals,
      };
    }

    // Case 1: Authenticated same-host local workspace (server-verified via L's RootManager session + handle!).
    if (mode === "local_workspace") {
      if (!input.localSession || !input.localTargetCap) {
        return {
          status: "unavailable",
          requestedAction: input.action,
          effectiveAction: null,
          resolvedLocalPath: null,
          sshCommandPreview: null,
          actionToken: null,
          expiresAt: null,
          reason: "Local desktop action requires an active session and authorized capability handle",
          candidates: [],
          availableTerminals,
        };
      }
      let authorizedPath: string;
      let authorizingRootPath: string;
      try {
        const { session, handle, root } = this.roots.requireHandle(input.localSession, input.localTargetCap);
        await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: false });
        authorizedPath = handle.canonicalPath;
        authorizingRootPath = root.canonicalPath;
      } catch (error) {
        return {
          status: "unavailable",
          requestedAction: input.action,
          effectiveAction: null,
          resolvedLocalPath: null,
          sshCommandPreview: null,
          actionToken: null,
          expiresAt: null,
          reason: error instanceof Error ? error.message : "Local workspace handle is invalid or unauthorized",
          candidates: [],
          availableTerminals,
        };
      }

      const check = await this.inspectAndContainLocalTarget(authorizedPath, [authorizingRootPath]);
      if (!check.ok) {
        return {
          status: "unavailable",
          requestedAction: input.action,
          effectiveAction: null,
          resolvedLocalPath: null,
          sshCommandPreview: null,
          actionToken: null,
          expiresAt: null,
          reason: check.reason,
          candidates: [],
          availableTerminals,
        };
      }

      const effectiveAction: DesktopActionKind =
        input.action === "open-ssh-terminal" ? "open-native-terminal" : input.action;
      const finalPath =
        effectiveAction === "open-native-terminal" && check.actualKind !== "directory"
          ? dirname(check.canonicalPath)
          : check.canonicalPath;
      const finalKind: EntryKind = effectiveAction === "open-native-terminal" ? "directory" : check.actualKind;
      const finalStat = await lstat(finalPath, { bigint: true }).catch(() => null);

      return this.issueLocalMatch({
        deviceId,
        requestedAction: input.action,
        effectiveAction,
        mode: "local_workspace",
        localSession: input.localSession,
        localTargetCap: input.localTargetCap,
        mappingId: null,
        mappingRevision: null,
        expectedMountId: null,
        expectedLiveInstanceId: null,
        expectedLocalDev: finalStat ? String(finalStat.dev) : check.dev,
        containmentRoots: [authorizingRootPath],
        localMountpoint: null,
        localPath: finalPath,
        remoteUri: null,
        verifiedEntryKind: finalKind,
        availableTerminals,
      });
    }

    if (!input.remoteHostId || !input.remotePath || !isAbsolutePathForFlavor(input.remotePath, input.remoteFlavor)) {
      return {
        status: "unavailable",
        requestedAction: input.action,
        effectiveAction: null,
        resolvedLocalPath: null,
        sshCommandPreview: null,
        actionToken: null,
        expiresAt: null,
        reason: "Remote host ID and valid absolute target path are required",
        candidates: [],
        availableTerminals,
      };
    }

    const remoteHostId = input.remoteHostId;
    const remotePath = input.remotePath;

    // Case 2: Remote host -> match explicit enabled mappings first (longest whole-segment prefix).
    // Match remote prefixes FIRST before scanning mounts, and reuse ONE fresh, unbounded mount+topology
    // snapshot across all auto-mapping revalidations and subsequent verification checks!
    const { revision: mappingRevision, mappings } = await this.mappingStore.list();
    const enabledForHost = mappings.filter((m) => m.enabled && m.remoteHostId === remoteHostId);
    const parsedHint = parseSshTargetHint(input.sshTargetHint);
    const buildHostMatchSets = (aliases: SshConfigAliasEntry[]) => {
      const sshSeeds: Array<string | null | undefined> = [
        input.remoteHostName,
        input.remoteHostName ? stripMdnsSuffixServer(input.remoteHostName) : null,
        parsedHint?.host,
      ];
      const sshSet = expandCandidateSshHosts(sshSeeds, aliases);
      const mountSeeds: Array<string | null | undefined> = [...sshSeeds];
      for (const addr of input.remoteAddresses ?? []) {
        mountSeeds.push(addr, stripMdnsSuffixServer(addr));
      }
      const mountSet = expandCandidateSshHosts(mountSeeds, aliases);
      const hasHost = (set: Set<string>, host: string | null | undefined): boolean => {
        if (!host) return false;
        const lower = host.trim().toLowerCase();
        return set.has(lower) || set.has(stripMdnsSuffixServer(lower));
      };
      return { sshSet, mountSet, hasHost };
    };

    let freshSnapshot: FreshMountTopologySnapshot | null = null;
    const ensureFreshSnapshot = async (): Promise<FreshMountTopologySnapshot> => {
      if (!freshSnapshot) {
        freshSnapshot = await this.discovery.captureFreshSnapshot();
      }
      return freshSnapshot;
    };
    let preSshAliases: SshConfigAliasEntry[] | null = null;
    let preMatchSets: ReturnType<typeof buildHostMatchSets> | null = null;
    let hintHostSet: Set<string> | null = null;
    const ensureSshMatchContext = async () => {
      if (!preSshAliases) {
        preSshAliases = await readLocalSshConfigAliases();
        preMatchSets = buildHostMatchSets(preSshAliases);
        hintHostSet = parsedHint ? expandCandidateSshHosts([parsedHint.host], preSshAliases) : null;
      }
      return { aliases: preSshAliases, matchSets: preMatchSets!, hintHosts: hintHostSet };
    };

    const matchedMappings: Array<{ mapping: MountMapping; localPath: string; depth: number }> = [];
    for (const mapping of enabledForHost) {
      if (input.preferredMappingId && mapping.id !== input.preferredMappingId) continue;
      // Check remote prefix FIRST (0ms pure check) before doing any mount or SSH config scans!
      const match = matchRemotePrefix(mapping.remotePrefix, remotePath, input.remoteFlavor, this.localFlavor());
      if (!match.matched) continue;

      if (input.action === "open-ssh-terminal") {
        // Skip mappings without an SSH destination so verified SSH hints or live SSH mounts can still resolve!
        if (!mapping.sshHost || !isSafeSshHost(mapping.sshHost)) continue;
        if (mapping.id.startsWith("map-auto-")) {
          const { aliases, matchSets, hintHosts } = await ensureSshMatchContext();
          const hintHostMismatch =
            hintHosts !== null && !matchSets.hasHost(hintHosts, mapping.sshHost);
          const hintUserMismatch = Boolean(
            parsedHint?.user && (mapping.sshUser?.trim() || "") !== parsedHint.user,
          );
          const expectedHintPort = parsedHint
            ? resolveEffectiveSshPortForHost(parsedHint.host, parsedHint.port, aliases)
            : null;
          const hintPortMismatch =
            expectedHintPort !== null && (mapping.sshPort ?? 22) !== expectedHintPort;
          const hostNotCurrent = !matchSets.hasHost(matchSets.sshSet, mapping.sshHost);
          if (hintHostMismatch || hintUserMismatch || hintPortMismatch || hostNotCurrent) {
            continue;
          }
          // With NO current SSH hint, accept auto-generated SSH destinations ONLY when corroborated by a matching live SSH mount!
          if (!parsedHint) {
            const snap = await ensureFreshSnapshot();
            const mappingHostSet = expandCandidateSshHosts([mapping.sshHost], aliases);
            const hasCorroboratingSshMount = snap.mounts.some((mnt) => {
              if (!isSshMountProtocol(mnt.protocol)) {
                return false;
              }
              if (!matchSets.hasHost(mappingHostSet, mnt.remoteHost)) {
                return false;
              }
              if (mnt.remoteUser && mapping.sshUser && mnt.remoteUser.trim() !== mapping.sshUser.trim()) {
                return false;
              }
              if (
                (mapping.sshPort ?? 22) !==
                resolveEffectiveSshPortForHost(mnt.remoteHost, mnt.remotePort, aliases)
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
        const { aliases, matchSets } = await ensureSshMatchContext();
        const snap = await ensureFreshSnapshot();
        const liveVerify = await this.discovery.verifyLiveMount(
          mapping.localPrefix,
          mapping.mountIdentity,
          null,
          { snapshot: snap },
        );
        const liveMount = liveVerify.live ? liveVerify.mount : null;
        if (
          !liveMount?.localMountpoint ||
          normalizeLocalPrefixForCompare(liveMount.localMountpoint) !==
            normalizeLocalPrefixForCompare(mapping.localPrefix) ||
          !matchSets.hasHost(matchSets.mountSet, liveMount.remoteHost) ||
          !isSshMountPortCompatible(liveMount, parsedHint, aliases) ||
          (isSshMountProtocol(liveMount.protocol) &&
            mapping.sshPort !== null &&
            mapping.sshPort !== undefined &&
            mapping.sshPort !== resolveEffectiveSshPortForHost(liveMount.remoteHost, liveMount.remotePort, aliases)) ||
          !isAutoMappingExportCompatible(liveMount, mapping.remotePrefix, {
            remotePath,
            remoteHomePath: input.remoteHomePath,
            sshUser: parsedHint?.user ?? liveMount.remoteUser,
            remoteFlavor: input.remoteFlavor,
          })
        ) {
          continue;
        }
      }
      const localPath = join(mapping.localPrefix, ...match.relativeSegments);
      matchedMappings.push({ mapping, localPath, depth: match.prefixDepth });
    }

    if (matchedMappings.length > 0) {
      matchedMappings.sort((a, b) => b.depth - a.depth);
      const topDepth = matchedMappings[0].depth;
      const tied = matchedMappings.filter((m) => m.depth === topDepth);
      const toCandidates = (list: typeof tied): DesktopCandidate[] =>
        list.map((item) => ({
          source: "mapping" as const,
          label: `${item.mapping.remoteHostLabel} (${item.mapping.localPrefix})`,
          localPath: item.localPath,
          protocol: item.mapping.protocol,
          mappingId: item.mapping.id,
        }));

      if (tied.length > 1 && !input.preferredLocalPath) {
        return {
          status: "ambiguous",
          requestedAction: input.action,
          effectiveAction: null,
          resolvedLocalPath: null,
          sshCommandPreview: null,
          actionToken: null,
          expiresAt: null,
          reason: "Multiple desktop mount mappings match this remote path; choose one",
          candidates: toCandidates(tied),
          availableTerminals,
        };
      }

      let chosen = tied[0];
      if (input.preferredLocalPath) {
        const exact = tied.find((t) => t.localPath === input.preferredLocalPath);
        if (!exact) {
          // NEVER silently fall back to `tied[0]` when an explicit preferredLocalPath no longer matches!
          return {
            status: "ambiguous",
            requestedAction: input.action,
            effectiveAction: null,
            resolvedLocalPath: null,
            sshCommandPreview: null,
            actionToken: null,
            expiresAt: null,
            reason: "Selected mount candidate is no longer available; choose from current matching mappings",
            candidates: toCandidates(tied),
            availableTerminals,
          };
        }
        chosen = exact;
      }

      // Explicit SSH terminal action: desktop owner's confirmed mapping strictly controls `remoteShellFlavor`!
      if (input.action === "open-ssh-terminal") {
        if (!chosen.mapping.sshHost || !isSafeSshHost(chosen.mapping.sshHost)) {
          return {
            status: "unavailable",
            requestedAction: input.action,
            effectiveAction: null,
            resolvedLocalPath: null,
            sshCommandPreview: null,
            actionToken: null,
            expiresAt: null,
            reason: "This mount mapping has no confirmed SSH host configured; edit the mapping in Connections to add sshHost.",
            candidates: [],
            availableTerminals,
          };
        }
        const liveStat = await lstat(chosen.localPath).catch(() => null);
        let remoteDir: string;
        if (liveStat) {
          remoteDir = liveStat.isDirectory() ? remotePath : dirnameForFlavor(remotePath, input.remoteFlavor);
        } else if (input.remoteParentDir && isAbsolutePathForFlavor(input.remoteParentDir, input.remoteFlavor)) {
          remoteDir = input.remoteParentDir;
        } else {
          remoteDir = remotePath;
        }
        // Desktop owner's saved mapping controls shell flavor (NEVER overridden by remote handoff input!).
        const shellFlavor: RemoteShellFlavor = chosen.mapping.remoteShellFlavor ?? "unknown";
        const { displayPreview } = buildSshArgv({
          host: chosen.mapping.sshHost,
          user: chosen.mapping.sshUser,
          port: chosen.mapping.sshPort,
          remoteDir,
          remoteFlavor: input.remoteFlavor,
          remoteShellFlavor: shellFlavor,
        });
        const issued = this.createToken({
          deviceId,
          effectiveAction: "open-ssh-terminal",
          mode: "remote_handoff",
          localSession: null,
          localTargetCap: null,
          mappingId: chosen.mapping.id,
          mappingRevision,
          expectedMountId: null,
          expectedLiveInstanceId: null,
          expectedLocalDev: null,
          containmentRoots: [],
          localMountpoint: null,
          localPath: null,
          remoteUri: null,
          verifiedEntryKind: "directory",
          sshTarget: {
            host: chosen.mapping.sshHost,
            user: chosen.mapping.sshUser,
            port: chosen.mapping.sshPort,
            remoteDir,
            remoteFlavor: input.remoteFlavor,
            remoteShellFlavor: shellFlavor,
          },
        });
        return {
          status: "matched",
          requestedAction: input.action,
          effectiveAction: "open-ssh-terminal",
          resolvedLocalPath: null,
          sshCommandPreview: displayPreview,
          actionToken: issued.token,
          expiresAt: issued.expiresAt,
          reason: null,
          candidates: [],
          availableTerminals,
        };
      }

      // Verify the effective live OS mount covering the **final chosen.localPath** against a FRESH OS topology scan!
      const case2Snap = await ensureFreshSnapshot();
      const liveCheck = await this.discovery.verifyLiveMount(chosen.localPath, chosen.mapping.mountIdentity, null, {
        snapshot: case2Snap,
      });
      if (!liveCheck.live || !liveCheck.mount?.localMountpoint) {
        return {
          status: "mount_offline",
          requestedAction: input.action,
          effectiveAction: null,
          resolvedLocalPath: chosen.localPath,
          sshCommandPreview: null,
          actionToken: null,
          expiresAt: null,
          reason: liveCheck.reason ?? "Mapped mount is currently offline; refusing to open unmounted local directory",
          candidates: [],
          availableTerminals,
        };
      }

      // If a manual mapping lacks a bound `mountIdentity`, require a fully specified and matching
      // live endpoint (concrete protocol — NEVER `"unknown"` wildcard — exact host, compatible port,
      // compatible user, and matching/enclosing export prefix) so a different share/port/user/export
      // on the same server is NEVER silently launched!
      if (!chosen.mapping.mountIdentity) {
        const expectedHost = chosen.mapping.sshHost?.trim().toLowerCase() ?? "";
        const actualHost = liveCheck.mount.remoteHost?.trim().toLowerCase() ?? "";
        const concreteProtocolMatch =
          chosen.mapping.protocol !== "unknown" &&
          liveCheck.mount.protocol !== "unknown" &&
          chosen.mapping.protocol === liveCheck.mount.protocol;

        const isSshProto =
          chosen.mapping.protocol === "sshfs" ||
          chosen.mapping.protocol === "sftp" ||
          chosen.mapping.protocol === "fuse-t";
        const expectedPort = isSshProto ? (chosen.mapping.sshPort ?? 22) : null;
        const actualPort = isSshProto ? (liveCheck.mount.remotePort ?? 22) : null;
        const portMatches = !isSshProto || expectedPort === actualPort;

        const expectedUser = chosen.mapping.sshUser?.trim() || null;
        const actualUser = liveCheck.mount.remoteUser?.trim() || null;
        const userMatches =
          (expectedUser === null && actualUser === null) ||
          (expectedUser !== null && actualUser !== null && expectedUser === actualUser);

        const normPosixPrefix = (p: string) => {
          const clean = p.replace(/\/+$/, "");
          return clean.length > 0 ? clean : "/";
        };
        const liveExport = liveCheck.mount.remotePrefix ? normPosixPrefix(liveCheck.mount.remotePrefix) : null;
        const mappedExport = normPosixPrefix(chosen.mapping.remotePrefix);
        const exportMatches =
          liveExport !== null &&
          (mappedExport === liveExport || isPathWithin(liveExport, mappedExport, "linux"));

        if (!expectedHost || !actualHost || expectedHost !== actualHost || !concreteProtocolMatch || !portMatches || !userMatches || !exportMatches) {
          return {
            status: "unavailable",
            requestedAction: input.action,
            effectiveAction: null,
            resolvedLocalPath: chosen.localPath,
            sshCommandPreview: null,
            actionToken: null,
            expiresAt: null,
            reason:
              "Manual mapping is not bound to a verified mount identity or exact matching remote share (protocol, host, port, user, and export); bind the live mount in Connections before launching",
            candidates: [],
            availableTerminals,
          };
        }
      }

      // Contain canonically beneath BOTH the effective OS mountpoint AND the configured mapping.localPrefix!
      const containmentRoots = [liveCheck.mount.localMountpoint, chosen.mapping.localPrefix];
      const check = await this.inspectAndContainLocalTarget(chosen.localPath, containmentRoots);
      if (!check.ok) {
        return {
          status: "unavailable",
          requestedAction: input.action,
          effectiveAction: null,
          resolvedLocalPath: null,
          sshCommandPreview: null,
          actionToken: null,
          expiresAt: null,
          reason: check.reason,
          candidates: [],
          availableTerminals,
        };
      }

      // Re-verify the effective OS mount on the canonical target path as well (in case a symlink resolved into a nested mount!).
      const canonicalMountCheck = await this.discovery.verifyLiveMount(
        check.canonicalPath,
        chosen.mapping.mountIdentity ?? liveCheck.mount.mountId,
        liveCheck.mount.liveInstanceId ?? null,
        { snapshot: case2Snap },
      );
      if (!canonicalMountCheck.live || !canonicalMountCheck.mount?.localMountpoint) {
        return {
          status: "mount_offline",
          requestedAction: input.action,
          effectiveAction: null,
          resolvedLocalPath: check.canonicalPath,
          sshCommandPreview: null,
          actionToken: null,
          expiresAt: null,
          reason: canonicalMountCheck.reason ?? "Canonical target resolves into a different or offline mount",
          candidates: [],
          availableTerminals,
        };
      }

      const targetPath =
        input.action === "open-native-terminal" && check.actualKind !== "directory"
          ? dirname(check.canonicalPath)
          : check.canonicalPath;
      const targetKind: EntryKind = input.action === "open-native-terminal" ? "directory" : check.actualKind;
      const finalTargetStat = await lstat(targetPath, { bigint: true }).catch(() => null);

      return this.issueLocalMatch({
        deviceId,
        requestedAction: input.action,
        effectiveAction: input.action,
        mode: "remote_handoff",
        localSession: null,
        localTargetCap: null,
        mappingId: chosen.mapping.id,
        mappingRevision,
        expectedMountId: canonicalMountCheck.mount.mountId,
        expectedLiveInstanceId: canonicalMountCheck.mount.liveInstanceId ?? null,
        expectedLocalDev: finalTargetStat ? String(finalTargetStat.dev) : check.dev,
        containmentRoots,
        localMountpoint: canonicalMountCheck.mount.localMountpoint,
        localPath: targetPath,
        remoteUri: null,
        verifiedEntryKind: targetKind,
        availableTerminals,
      });
    }

    // Case 3: Zero-config automatic mount discovery + ~/.ssh/config alias & home-prefix matching!
    const case3Snap = await ensureFreshSnapshot();
    const mounts = case3Snap.mounts;
    const { aliases: sshAliases, matchSets } = await ensureSshMatchContext();
    const { sshSet: sshCandidateHosts, mountSet: mountCandidateHosts, hasHost } = matchSets;

    // Zero-config SSH terminal fallback when no explicit mapping exists yet: require an actual SSH hint or live SSH mount!
    // Require compatibility with any explicit hint user/port before borrowing parameters, and prefer exact SSH alias!
    if (input.action === "open-ssh-terminal") {
      const sshMounts = mounts.filter(
        (m) => m.protocol === "sshfs" || m.protocol === "sftp" || m.protocol === "fuse-t",
      );
      const matchingSshMount = parsedHint?.host
        ? null
        : (sshMounts.find((m) => hasHost(sshCandidateHosts, m.remoteHost)) ?? null);
      const sshHost = parsedHint?.host ?? matchingSshMount?.remoteHost ?? null;
      if (sshHost && isSafeSshHost(sshHost)) {
        const chosenHostSet = expandCandidateSshHosts([sshHost], sshAliases);
        const compatibleMounts = sshMounts.filter((m) => {
          if (!hasHost(chosenHostSet, m.remoteHost)) return false;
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
          sshAliases,
          compatibleMounts,
        });
        const sshUser = fallbackEndpoint.user;
        const sshPort = fallbackEndpoint.port;
        const remoteDir =
          input.remoteParentDir && isAbsolutePathForFlavor(input.remoteParentDir, input.remoteFlavor)
            ? input.remoteParentDir
            : remotePath;
        const shellFlavor: RemoteShellFlavor =
          input.remoteShellFlavor ?? (input.remoteFlavor === "posix" ? "posix" : "unknown");
        const { displayPreview } = buildSshArgv({
          host: sshHost,
          user: sshUser,
          port: sshPort,
          remoteDir,
          remoteFlavor: input.remoteFlavor,
          remoteShellFlavor: shellFlavor,
        });
        const issued = this.createToken({
          deviceId,
          effectiveAction: "open-ssh-terminal",
          mode: "remote_handoff",
          localSession: null,
          localTargetCap: null,
          mappingId: null,
          mappingRevision: null,
          expectedMountId: null,
          expectedLiveInstanceId: null,
          expectedLocalDev: null,
          containmentRoots: [],
          localMountpoint: null,
          localPath: null,
          remoteUri: null,
          verifiedEntryKind: "directory",
          sshTarget: {
            host: sshHost,
            user: sshUser,
            port: sshPort,
            remoteDir,
            remoteFlavor: input.remoteFlavor,
            remoteShellFlavor: shellFlavor,
          },
        });
        return {
          status: "matched",
          requestedAction: input.action,
          effectiveAction: "open-ssh-terminal",
          resolvedLocalPath: null,
          sshCommandPreview: displayPreview,
          actionToken: issued.token,
          expiresAt: issued.expiresAt,
          reason: null,
          candidates: [],
          availableTerminals,
        };
      }
    }

    const autoMatches: Array<{
      candidate: DesktopCandidate;
      mountId: string;
      liveInstanceId: string | null;
      localMountpoint: string | null;
      remoteUri: string | null;
      supportsPosixCwd: boolean;
      depth: number;
    }> = [];

    if (mountCandidateHosts.size > 0 && input.action !== "open-ssh-terminal") {
      const requiresLocalFsMount = input.action === "open-native-terminal" || input.action === "open-default";
      const hostMounts = mounts.filter(
        (m) =>
          m.remoteHost &&
          mountCandidateHosts.has(m.remoteHost.toLowerCase()) &&
          isSshMountPortCompatible(m, parsedHint, sshAliases) &&
          (!requiresLocalFsMount ||
            (Boolean(m.localMountpoint) && (input.action !== "open-native-terminal" || m.supportsPosixCwd))),
      );
      for (const mount of hostMounts) {
        const inferredCandidates = inferMountRemotePrefixes(mount, {
          remotePath,
          remoteHomePath: input.remoteHomePath,
          sshUser: parsedHint?.user ?? mount.remoteUser,
          remoteFlavor: input.remoteFlavor,
        });
        // Require an exact export match (or home-relative mount with no remotePrefix); never guess a fallback prefix for a mismatched share!
        const prefixesToTry = inferredCandidates.filter(
          (cand) => cand.confidence === "exact" || !mount.remotePrefix,
        );

        for (const cand of prefixesToTry) {
          const match = matchRemotePrefix(cand.remotePrefix, remotePath, input.remoteFlavor, this.localFlavor());
          if (!match.matched) continue;

          if (mount.localMountpoint) {
            const localPath = join(mount.localMountpoint, ...match.relativeSegments);
            if (!mount.remotePrefix || mount.requiresExplicitMapping || cand.confidence === "fallback") {
              const existsCheck = await this.inspectAndContainLocalTarget(localPath, [mount.localMountpoint]);
              if (!existsCheck.ok) continue;
            }
            autoMatches.push({
              candidate: {
                source: "auto-mount",
                label: `${mount.protocol.toUpperCase()} · ${mount.remoteUser ? `${mount.remoteUser}@` : ""}${mount.localMountpoint}`,
                localPath,
                protocol: mount.protocol,
                mappingId: null,
              },
              mountId: mount.mountId,
              liveInstanceId: mount.liveInstanceId ?? null,
              localMountpoint: mount.localMountpoint,
              remoteUri: null,
              supportsPosixCwd: mount.supportsPosixCwd,
              depth: match.prefixDepth,
            });
            break;
          } else if (mount.remoteUri && !mount.requiresExplicitMapping) {
            const baseClean = sanitizeSftpUri(mount.remoteUri);
            if (!baseClean) continue;
            const tail = match.relativeSegments.map(encodeURIComponent).join("/");
            const uriTarget = tail ? `${baseClean.replace(/\/+$/, "")}/${tail}` : baseClean;
            autoMatches.push({
              candidate: {
                source: "auto-mount",
                label: `${mount.protocol.toUpperCase()} · ${baseClean}`,
                localPath: uriTarget,
                protocol: mount.protocol,
                mappingId: null,
              },
              mountId: mount.mountId,
              liveInstanceId: mount.liveInstanceId ?? null,
              localMountpoint: null,
              remoteUri: uriTarget,
              supportsPosixCwd: false,
              depth: match.prefixDepth,
            });
            break;
          }
        }
      }
    }

    if (autoMatches.length > 0) {
      if (autoMatches.length > 1 && !input.preferredLocalPath) {
        return {
          status: "ambiguous",
          requestedAction: input.action,
          effectiveAction: null,
          resolvedLocalPath: null,
          sshCommandPreview: null,
          actionToken: null,
          expiresAt: null,
          reason: "Multiple automatic mounts match this remote host/path; select one or save an explicit mapping",
          candidates: autoMatches.map((t) => t.candidate),
          availableTerminals,
        };
      }
      autoMatches.sort((a, b) => b.depth - a.depth);
      let chosen = autoMatches[0];
      if (input.preferredLocalPath) {
        const exact = autoMatches.find((t) => t.candidate.localPath === input.preferredLocalPath);
        if (!exact) {
          return {
            status: "ambiguous",
            requestedAction: input.action,
            effectiveAction: null,
            resolvedLocalPath: null,
            sshCommandPreview: null,
            actionToken: null,
            expiresAt: null,
            reason: "Selected automatic mount candidate is no longer available; choose from current candidates",
            candidates: autoMatches.map((t) => t.candidate),
            availableTerminals,
          };
        }
        chosen = exact;
      }

      if (
        (input.action === "open-native-terminal" || input.action === "open-default") &&
        (!chosen.supportsPosixCwd || !chosen.localMountpoint)
      ) {
        return {
          status: "unavailable",
          requestedAction: input.action,
          effectiveAction: null,
          resolvedLocalPath: chosen.candidate.localPath,
          sshCommandPreview: null,
          actionToken: null,
          expiresAt: null,
          reason: "GVFS URI mount supports file-manager reveal but not direct local filesystem launch",
          candidates: [chosen.candidate],
          availableTerminals,
        };
      }

      if (chosen.localMountpoint) {
        const check = await this.inspectAndContainLocalTarget(chosen.candidate.localPath, [chosen.localMountpoint]);
        if (!check.ok) {
          return {
            status: "unavailable",
            requestedAction: input.action,
            effectiveAction: null,
            resolvedLocalPath: null,
            sshCommandPreview: null,
            actionToken: null,
            expiresAt: null,
            reason: check.reason,
            candidates: [],
            availableTerminals,
          };
        }
        const liveTargetCheck = await this.discovery.verifyLiveMount(
          check.canonicalPath,
          chosen.mountId,
          chosen.liveInstanceId,
          { snapshot: case3Snap },
        );
        if (!liveTargetCheck.live || !liveTargetCheck.mount?.localMountpoint) {
          return {
            status: "mount_offline",
            requestedAction: input.action,
            effectiveAction: null,
            resolvedLocalPath: check.canonicalPath,
            sshCommandPreview: null,
            actionToken: null,
            expiresAt: null,
            reason: liveTargetCheck.reason ?? "Target path lies on a different or offline mount",
            candidates: [],
            availableTerminals,
          };
        }

        const targetPath =
          input.action === "open-native-terminal" && check.actualKind !== "directory"
            ? dirname(check.canonicalPath)
            : check.canonicalPath;
        const targetKind: EntryKind = input.action === "open-native-terminal" ? "directory" : check.actualKind;
        const finalTargetStat = await lstat(targetPath, { bigint: true }).catch(() => null);

        return this.issueLocalMatch({
          deviceId,
          requestedAction: input.action,
          effectiveAction: input.action,
          mode: "remote_handoff",
          localSession: null,
          localTargetCap: null,
          mappingId: null,
          mappingRevision: null,
          expectedMountId: liveTargetCheck.mount.mountId,
          expectedLiveInstanceId: liveTargetCheck.mount.liveInstanceId ?? null,
          expectedLocalDev: finalTargetStat ? String(finalTargetStat.dev) : check.dev,
          containmentRoots: [liveTargetCheck.mount.localMountpoint],
          localMountpoint: liveTargetCheck.mount.localMountpoint,
          localPath: targetPath,
          remoteUri: null,
          verifiedEntryKind: targetKind,
          availableTerminals,
        });
      }

      return this.issueLocalMatch({
        deviceId,
        requestedAction: input.action,
        effectiveAction: "reveal",
        mode: "remote_handoff",
        localSession: null,
        localTargetCap: null,
        mappingId: null,
        mappingRevision: null,
        expectedMountId: chosen.mountId,
        expectedLiveInstanceId: chosen.liveInstanceId,
        expectedLocalDev: null,
        containmentRoots: [],
        localMountpoint: null,
        localPath: null,
        remoteUri: chosen.remoteUri,
        verifiedEntryKind: "file",
        availableTerminals,
      });
    }

    return {
      status: "unbound",
      requestedAction: input.action,
      effectiveAction: null,
      resolvedLocalPath: null,
      sshCommandPreview: null,
      actionToken: null,
      expiresAt: null,
      reason:
        input.action === "open-ssh-terminal"
          ? "No SSH host target found for this remote workspace."
          : "No active local mount matched this remote path. Mount via SSHFS/SMB/NFS or bind a local folder.",
      candidates: [],
      availableTerminals,
    };
  }

  /**
   * 1-step zero-pairing desktop execution: resolves AND immediately launches Finder / File Explorer /
   * Files / Default App / Native Terminal / SSH Terminal in a single fast pass (`<10ms` on warm cache)!
   */
  async executeAction(input: {
    mode?: "local_workspace" | "remote_mount";
    localSession?: string;
    localTargetCap?: string;
    remoteHostId?: string;
    remoteHostName?: string;
    remoteHomePath?: string | null;
    remoteAddresses?: string[];
    sshTargetHint?: string;
    remotePath?: string;
    remoteParentDir?: string;
    remoteFlavor: PlatformFlavor;
    remoteShellFlavor?: RemoteShellFlavor;
    action: DesktopActionKind;
    preferredMappingId?: string;
    preferredLocalPath?: string;
    terminalId?: string;
  }): Promise<DesktopExecuteResult> {
    const resolveParams = {
      deviceId: "direct",
      mode: (input.mode === "remote_mount" ? "remote_handoff" : (input.mode ?? "local_workspace")) as
        | "local_workspace"
        | "remote_handoff",
      localSession: input.localSession,
      localTargetCap: input.localTargetCap,
      remoteHostId: input.remoteHostId,
      remoteHostName: input.remoteHostName,
      remoteHomePath: input.remoteHomePath,
      remoteAddresses: input.remoteAddresses,
      sshTargetHint: input.sshTargetHint,
      remotePath: input.remotePath,
      remoteParentDir: input.remoteParentDir,
      remoteFlavor: input.remoteFlavor,
      remoteShellFlavor: input.remoteShellFlavor,
      action: input.action,
      preferredMappingId: input.preferredMappingId,
      preferredLocalPath: input.preferredLocalPath,
    };

    let resolved = await this.resolveAction(resolveParams, { fastDirect: true });
    if (
      (resolved.status === "unbound" || resolved.status === "mount_offline") &&
      !this.discovery.hasCustomDiscover() &&
      (this.discovery.lastScanAgeMs() ?? Number.POSITIVE_INFINITY) > 1500
    ) {
      await this.discovery.discover(true).catch(() => {});
      resolved = await this.resolveAction(resolveParams, { fastDirect: false });
    }

    if (resolved.status !== "matched" || !resolved.actionToken) {
      return {
        status: resolved.status === "matched" ? "unavailable" : resolved.status,
        effectiveAction: resolved.effectiveAction,
        targetLabel: null,
        resolvedLocalPath: resolved.resolvedLocalPath,
        detail: null,
        reason: resolved.reason,
        candidates: resolved.candidates,
      };
    }
    let opened: {
      launched: boolean;
      effectiveAction: DesktopActionKind;
      targetLabel: string;
      detail?: string;
    };
    try {
      opened = await this.openAction({
        deviceId: "direct",
        actionToken: resolved.actionToken,
        terminalId: input.terminalId,
      });
    } catch (error) {
      if (error instanceof DesktopRevalidationError) {
        return {
          status: error.executeStatus,
          effectiveAction: null,
          targetLabel: null,
          resolvedLocalPath: resolved.resolvedLocalPath,
          detail: null,
          reason: error.message,
          candidates: [],
        };
      }
      throw error;
    }
    return {
      status: "launched",
      effectiveAction: opened.effectiveAction,
      targetLabel: opened.targetLabel,
      resolvedLocalPath: resolved.resolvedLocalPath,
      detail: opened.detail ?? resolved.resolvedLocalPath,
      reason: null,
      candidates: [],
    };
  }

  async openAction(input: {
    deviceId?: string;
    actionToken: string;
    terminalId?: string;
  }): Promise<{
    launched: boolean;
    effectiveAction: DesktopActionKind;
    targetLabel: string;
    detail?: string;
  }> {
    const deviceId = input.deviceId?.trim() || "direct";
    this.pruneTokens();
    const pending = this.pendingTokens.get(input.actionToken);
    if (!pending || pending.deviceId !== deviceId) {
      throw new Error("Desktop action token is invalid, expired, or already consumed");
    }
    this.pendingTokens.delete(input.actionToken);

    const effectiveTerminal = input.terminalId?.trim() || this.getHostSettings().preferredTerminal || "auto";

    let verifiedKind = pending.verifiedEntryKind;
    if (pending.mode === "local_workspace") {
      if (!pending.localSession || !pending.localTargetCap) {
        throw new DesktopRevalidationError("Local desktop action token missing workspace authorization", "unavailable");
      }
      try {
        const { session, handle } = this.roots.requireHandle(pending.localSession, pending.localTargetCap);
        await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: false });
      } catch (error) {
        throw new DesktopRevalidationError(
          error instanceof Error ? error.message : String(error),
          "unavailable",
        );
      }
    }

    if (pending.mappingId && pending.mappingRevision) {
      const current = await this.mappingStore.list();
      const status = pending.expectedMountId ? "mount_offline" : "unavailable";
      if (current.revision !== pending.mappingRevision) {
        throw new DesktopRevalidationError(
          "Mount mappings changed since resolution; resolve again before opening",
          status,
        );
      }
      const mapping = current.mappings.find((m) => m.id === pending.mappingId && m.enabled);
      if (!mapping) {
        throw new DesktopRevalidationError("Mount mapping was disabled or removed before launch", status);
      }
    }

    // Revalidate effective mount on the **final target path** against a FRESH unbounded scan
    // (requiring exact liveInstanceId equality when captured) immediately before launch!
    if (pending.expectedMountId) {
      if (pending.localPath && pending.localMountpoint) {
        const live = await this.discovery.verifyLiveMount(
          pending.localPath,
          pending.expectedMountId,
          pending.expectedLiveInstanceId,
        );
        if (!live.live) {
          throw new DesktopRevalidationError(
            live.reason ?? "Mounted filesystem went offline or was remounted before launch",
            "mount_offline",
          );
        }
      } else {
        const { mounts } = await this.discovery.captureFreshSnapshot();
        const match = mounts.find(
          (m) =>
            m.mountId === pending.expectedMountId &&
            (!pending.expectedLiveInstanceId || m.liveInstanceId === pending.expectedLiveInstanceId),
        );
        if (!match) {
          throw new DesktopRevalidationError("GVFS mount is no longer active or was remounted", "mount_offline");
        }
      }
    }

    if (pending.localPath) {
      const recheck = await this.inspectAndContainLocalTarget(pending.localPath, pending.containmentRoots);
      const status = pending.expectedMountId ? "mount_offline" : "unavailable";
      if (!recheck.ok) {
        throw new DesktopRevalidationError(recheck.reason, status);
      }
      if (pending.expectedLocalDev && recheck.dev !== pending.expectedLocalDev) {
        throw new DesktopRevalidationError(
          "Target filesystem device changed between resolution and launch; resolve again",
          status,
        );
      }
      verifiedKind = recheck.actualKind;
    }

    if (pending.effectiveAction === "open-default") {
      if (!pending.localPath) {
        throw new Error("Default app open requires a verified local path");
      }
      const res = await launchOpenWithDefaultApp(this.launchEnv, pending.localPath);
      return {
        launched: true,
        effectiveAction: "open-default",
        targetLabel: res.targetLabel,
        detail: safeTruncate(pending.localPath, 512),
      };
    }

    if (pending.effectiveAction === "reveal" || pending.effectiveAction === "open-containing-folder") {
      const res = await launchRevealInFileManager(
        this.launchEnv,
        { localPath: pending.localPath, remoteUri: pending.remoteUri },
        verifiedKind,
      );
      const rawDetail = pending.localPath ?? pending.remoteUri;
      return {
        launched: true,
        effectiveAction: res.effectiveAction,
        targetLabel: res.targetLabel,
        detail: rawDetail ? safeTruncate(rawDetail, 512) : undefined,
      };
    }

    if (pending.effectiveAction === "open-native-terminal") {
      if (!pending.localPath || verifiedKind !== "directory") {
        throw new Error("Native terminal target must be a verified local directory");
      }
      const res = await launchNativeTerminalAtDir(this.launchEnv, pending.localPath, effectiveTerminal);
      return {
        launched: true,
        effectiveAction: "open-native-terminal",
        targetLabel: res.targetLabel,
        detail: safeTruncate(pending.localPath, 512),
      };
    }

    if (pending.effectiveAction === "open-ssh-terminal") {
      if (!pending.sshTarget) throw new Error("SSH target missing for SSH terminal launch");
      const res = await launchNativeSshTerminal(this.launchEnv, pending.sshTarget, effectiveTerminal);
      return {
        launched: true,
        effectiveAction: "open-ssh-terminal",
        targetLabel: res.targetLabel,
        detail: safeTruncate(res.preview, 512),
      };
    }

    throw new Error(`Unsupported desktop action: ${pending.effectiveAction}`);
  }

  private issueLocalMatch(input: {
    deviceId: string;
    requestedAction: DesktopActionKind;
    effectiveAction: DesktopActionKind;
    mode: "local_workspace" | "remote_handoff";
    localSession: string | null;
    localTargetCap: string | null;
    mappingId: string | null;
    mappingRevision: string | null;
    expectedMountId: string | null;
    expectedLiveInstanceId: string | null;
    expectedLocalDev: string | null;
    containmentRoots: string[];
    localMountpoint: string | null;
    localPath: string | null;
    remoteUri: string | null;
    verifiedEntryKind: EntryKind;
    availableTerminals: string[];
  }): DesktopResolveResult {
    const issued = this.createToken({
      deviceId: input.deviceId,
      effectiveAction: input.effectiveAction,
      mode: input.mode,
      localSession: input.localSession,
      localTargetCap: input.localTargetCap,
      mappingId: input.mappingId,
      mappingRevision: input.mappingRevision,
      expectedMountId: input.expectedMountId,
      expectedLiveInstanceId: input.expectedLiveInstanceId,
      expectedLocalDev: input.expectedLocalDev,
      containmentRoots: input.containmentRoots,
      localMountpoint: input.localMountpoint,
      localPath: input.localPath,
      remoteUri: input.remoteUri,
      verifiedEntryKind: input.verifiedEntryKind,
      sshTarget: null,
    });
    return {
      status: "matched",
      requestedAction: input.requestedAction,
      effectiveAction: input.effectiveAction,
      resolvedLocalPath: input.localPath ?? input.remoteUri,
      sshCommandPreview: null,
      actionToken: issued.token,
      expiresAt: issued.expiresAt,
      reason: null,
      candidates: [],
      availableTerminals: input.availableTerminals,
    };
  }

  private createToken(input: Omit<PendingDesktopAction, "token" | "expiresAtMs">): { token: string; expiresAt: string } {
    const token = randomCap();
    const expiresAtMs = Date.now() + ACTION_TOKEN_TTL_MS;
    this.pendingTokens.set(token, { ...input, token, expiresAtMs });
    return { token, expiresAt: new Date(expiresAtMs).toISOString() };
  }

  private pruneTokens(): void {
    const now = Date.now();
    for (const [token, pending] of this.pendingTokens) {
      if (pending.expiresAtMs <= now) this.pendingTokens.delete(token);
    }
  }
}
