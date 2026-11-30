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
import { isPathWithin, type RootManager } from "../roots";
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
 * - NEVER trusts caller-supplied `remoteHostInstanceId` to bypass mount checks!
 *   Same-host `mode: "local_workspace"` strictly authenticates `(localSession, localTargetCap)`
 *   against L's own `RootManager` both at resolve AND at open!
 * - Enforces canonical containment inside BOTH the OS mountpoint AND the configured `mapping.localPrefix`.
 * - Binds BOTH persistent `mountId` AND ephemeral `liveInstanceId` (e.g. Linux kernel mount ID).
 * - Bounds `sshCommandPreview` (<= 1024) and `openAction.detail` (<= 512) so long paths never fail output validation.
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
  ): Promise<{ ok: true; canonicalPath: string; actualKind: EntryKind } | { ok: false; reason: string }> {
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
      if (!canonicalRoot || !isPathWithin(canonicalRoot, canonicalTarget, this.launchEnv.platform)) {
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
    const finalStat = await lstat(canonicalTarget);
    return {
      ok: true,
      canonicalPath: canonicalTarget,
      actualKind: entryKindFromStats(finalStat),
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
          candidates: tied.map((item) => ({
            source: "mapping" as const,
            label: `${item.mapping.remoteHostLabel} (${item.mapping.localPrefix})`,
            localPath: item.localPath,
            protocol: item.mapping.protocol,
            mappingId: item.mapping.id,
          })),
          availableTerminals,
        };
      }

      const chosen =
        (input.preferredLocalPath ? tied.find((t) => t.localPath === input.preferredLocalPath) : null) ?? tied[0];

      // Explicit SSH terminal action requires a verified SSH endpoint configured on the mapping.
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
          remoteDir = liveStat.isDirectory()
            ? remotePath
            : dirnameForFlavor(remotePath, input.remoteFlavor);
        } else if (input.remoteParentDir && isAbsolutePathForFlavor(input.remoteParentDir, input.remoteFlavor)) {
          remoteDir = input.remoteParentDir;
        } else {
          remoteDir = remotePath;
        }
        const shellFlavor: RemoteShellFlavor =
          input.remoteShellFlavor ??
          chosen.mapping.remoteShellFlavor ??
          (input.remoteFlavor === "posix" ? "posix" : "unknown");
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

      // Revalidate live mount immediately BEFORE resolving local target!
      const liveCheck = await this.discovery.verifyLiveMount(chosen.mapping.localPrefix, chosen.mapping.mountIdentity);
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

      // Contain canonically beneath BOTH the OS mountpoint AND the configured mapping.localPrefix!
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

      const targetPath =
        input.action === "open-native-terminal" && check.actualKind !== "directory"
          ? dirname(check.canonicalPath)
          : check.canonicalPath;
      const targetKind: EntryKind = input.action === "open-native-terminal" ? "directory" : check.actualKind;

      return this.issueLocalMatch({
        deviceId: input.deviceId,
        requestedAction: input.action,
        effectiveAction: input.action,
        mode: "remote_handoff",
        localSession: null,
        localTargetCap: null,
        mappingId: chosen.mapping.id,
        mappingRevision,
        expectedMountId: liveCheck.mount.mountId,
        expectedLiveInstanceId: liveCheck.mount.liveInstanceId ?? null,
        containmentRoots,
        localMountpoint: liveCheck.mount.localMountpoint,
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
      // Collect ALL mounts referencing this hostname so distinct user/port mounts force disambiguation!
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
      // Never auto-select silently when multiple automatic mounts match the same remote host!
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
      const chosen =
        (input.preferredLocalPath ? autoMatches.find((t) => t.candidate.localPath === input.preferredLocalPath) : null) ??
        autoMatches[0];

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
        const targetPath =
          input.action === "open-native-terminal" && check.actualKind !== "directory"
            ? dirname(check.canonicalPath)
            : check.canonicalPath;
        const targetKind: EntryKind = input.action === "open-native-terminal" ? "directory" : check.actualKind;
        return this.issueLocalMatch({
          deviceId: input.deviceId,
          requestedAction: input.action,
          effectiveAction: input.action,
          mode: "remote_handoff",
          localSession: null,
          localTargetCap: null,
          mappingId: null,
          mappingRevision: null,
          expectedMountId: chosen.mountId,
          expectedLiveInstanceId: chosen.liveInstanceId,
          containmentRoots: [chosen.localMountpoint],
          localMountpoint: chosen.localMountpoint,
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
    // Single-use token: delete immediately BEFORE revalidation & execution.
    this.pendingTokens.delete(input.actionToken);

    const effectiveTerminal = input.terminalId?.trim() || this.getHostSettings().preferredTerminal || "auto";

    // Revalidate local workspace handle authorization IMMEDIATELY before launch!
    if (pending.mode === "local_workspace") {
      if (!pending.localSession || !pending.localTargetCap) {
        throw new Error("Local desktop action token missing workspace authorization");
      }
      const { session, handle } = this.roots.requireHandle(pending.localSession, pending.localTargetCap);
      await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: false });
    }

    // Revalidate mapping revision and enabled state IMMEDIATELY before launch!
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

    // Revalidate BOTH persistent mountId AND ephemeral liveInstanceId IMMEDIATELY before launch!
    if (pending.expectedMountId) {
      if (pending.localMountpoint) {
        const live = await this.discovery.verifyLiveMount(
          pending.localMountpoint,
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
            (!pending.expectedLiveInstanceId || !m.liveInstanceId || m.liveInstanceId === pending.expectedLiveInstanceId),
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
