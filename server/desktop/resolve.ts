import { access, constants, lstat, realpath } from "node:fs/promises";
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
  launchRevealInFileManager,
} from "./launch";
import type { MountMappingStore } from "./mappings";
import type { MountDiscoveryService } from "./mounts/index";
import { sanitizeSftpUri } from "./mounts/linux";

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

  async resolveAction(input: {
    deviceId: string;
    mode?: "local_workspace" | "remote_handoff";
    localSession?: string;
    localTargetCap?: string;
    remoteHostId?: string;
    remoteHostName?: string;
    remotePath?: string;
    remoteParentDir?: string;
    remoteFlavor: PlatformFlavor;
    remoteShellFlavor?: RemoteShellFlavor;
    action: DesktopActionKind;
    preferredMappingId?: string;
    preferredLocalPath?: string;
  }): Promise<DesktopResolveResult> {
    this.pruneTokens();
    const availableTerminals = await detectAvailableTerminals(this.launchEnv);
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
        deviceId: input.deviceId,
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
    const { revision: mappingRevision, mappings } = await this.mappingStore.list();
    const enabledForHost = mappings.filter((m) => m.enabled && m.remoteHostId === remoteHostId);

    const matchedMappings: Array<{ mapping: MountMapping; localPath: string; depth: number }> = [];
    for (const mapping of enabledForHost) {
      if (input.preferredMappingId && mapping.id !== input.preferredMappingId) continue;
      const match = matchRemotePrefix(mapping.remotePrefix, remotePath, input.remoteFlavor, this.localFlavor());
      if (!match.matched) continue;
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
          deviceId: input.deviceId,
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

      // Verify the effective live OS mount covering the **final chosen.localPath** (catches nested mounts inside localPrefix!).
      const liveCheck = await this.discovery.verifyLiveMount(chosen.localPath, chosen.mapping.mountIdentity);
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

        const isSshProto = chosen.mapping.protocol === "sshfs" || chosen.mapping.protocol === "sftp";
        const expectedPort = chosen.mapping.sshPort ?? (isSshProto ? 22 : null);
        const actualPort = liveCheck.mount.remotePort ?? (isSshProto ? 22 : null);
        const portMatches = expectedPort === actualPort;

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
          (mappedExport === liveExport || isPathWithin(liveExport, mappedExport, "posix"));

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
        deviceId: input.deviceId,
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

    // Case 3: Automatic discovery match (fresh OS scan, ONLY unambiguous verified mounts with !requiresExplicitMapping).
    const { mounts } = await this.discovery.discover(true);
    const autoMatches: Array<{
      candidate: DesktopCandidate;
      mountId: string;
      liveInstanceId: string | null;
      localMountpoint: string | null;
      remoteUri: string | null;
      supportsPosixCwd: boolean;
      depth: number;
    }> = [];
    const expectedHost = input.remoteHostName?.trim().toLowerCase() ?? "";

    if (expectedHost && input.action !== "open-ssh-terminal") {
      const hostMounts = mounts.filter(
        (m) => !m.requiresExplicitMapping && m.remoteHost && m.remoteHost.toLowerCase() === expectedHost && m.remotePrefix,
      );
      for (const mount of hostMounts) {
        const match = matchRemotePrefix(mount.remotePrefix!, remotePath, input.remoteFlavor, this.localFlavor());
        if (!match.matched) continue;

        if (mount.localMountpoint) {
          const localPath = join(mount.localMountpoint, ...match.relativeSegments);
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
        } else if (mount.remoteUri) {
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
          // NEVER silently fall back to `autoMatches[0]` when an explicit selection is stale!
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

      if (input.action === "open-native-terminal" && (!chosen.supportsPosixCwd || !chosen.localMountpoint)) {
        return {
          status: "unavailable",
          requestedAction: input.action,
          effectiveAction: null,
          resolvedLocalPath: chosen.candidate.localPath,
          sshCommandPreview: null,
          actionToken: null,
          expiresAt: null,
          reason: "GVFS URI mount supports file-manager reveal but not POSIX terminal working directory",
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
        // Verify effective mount on the final canonical target (rejecting nested mounts covering the file!).
        const liveTargetCheck = await this.discovery.verifyLiveMount(
          check.canonicalPath,
          chosen.mountId,
          chosen.liveInstanceId,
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
          deviceId: input.deviceId,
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

      // Sanitized GVFS URI reveal
      return this.issueLocalMatch({
        deviceId: input.deviceId,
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
          ? "No confirmed SSH host mapping exists for this remote host. Configure SSH host details in FilePort Connections."
          : "No verified local mount mapping covers this remote path. Bind a local mount in FilePort Connections.",
      candidates: [],
      availableTerminals,
    };
  }

  async openAction(input: {
    deviceId: string;
    actionToken: string;
    terminalId?: string;
  }): Promise<{
    launched: boolean;
    effectiveAction: DesktopActionKind;
    targetLabel: string;
    detail?: string;
  }> {
    this.pruneTokens();
    const pending = this.pendingTokens.get(input.actionToken);
    if (!pending || pending.deviceId !== input.deviceId) {
      throw new Error("Desktop action token is invalid, expired, or already consumed");
    }
    this.pendingTokens.delete(input.actionToken);

    const effectiveTerminal = input.terminalId?.trim() || this.getHostSettings().preferredTerminal || "auto";

    if (pending.mode === "local_workspace") {
      if (!pending.localSession || !pending.localTargetCap) {
        throw new Error("Local desktop action token missing workspace authorization");
      }
      const { session, handle } = this.roots.requireHandle(pending.localSession, pending.localTargetCap);
      await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: false });
    }

    if (pending.mappingId && pending.mappingRevision) {
      const current = await this.mappingStore.list();
      if (current.revision !== pending.mappingRevision) {
        throw new Error("Mount mappings changed since resolution; resolve again before opening");
      }
      const mapping = current.mappings.find((m) => m.id === pending.mappingId && m.enabled);
      if (!mapping) {
        throw new Error("Mount mapping was disabled or removed before launch");
      }
    }

    // Revalidate effective mount on the **final target path** (requiring exact liveInstanceId equality when captured)!
    if (pending.expectedMountId) {
      if (pending.localPath && pending.localMountpoint) {
        const live = await this.discovery.verifyLiveMount(
          pending.localPath,
          pending.expectedMountId,
          pending.expectedLiveInstanceId,
        );
        if (!live.live) {
          throw new Error(live.reason ?? "Mounted filesystem went offline or was remounted before launch");
        }
      } else {
        const { mounts } = await this.discovery.discover(true);
        const match = mounts.find(
          (m) =>
            m.mountId === pending.expectedMountId &&
            (!pending.expectedLiveInstanceId || m.liveInstanceId === pending.expectedLiveInstanceId),
        );
        if (!match) {
          throw new Error("GVFS mount is no longer active or was remounted");
        }
      }
    }

    let verifiedKind = pending.verifiedEntryKind;
    if (pending.localPath) {
      const recheck = await this.inspectAndContainLocalTarget(pending.localPath, pending.containmentRoots);
      if (!recheck.ok) {
        throw new Error(recheck.reason);
      }
      if (pending.expectedLocalDev && recheck.dev !== pending.expectedLocalDev) {
        throw new Error("Target filesystem device changed between resolution and launch; resolve again");
      }
      verifiedKind = recheck.actualKind;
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
