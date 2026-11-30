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
} from "../../shared/schemas";
import { entryKindFromStats } from "../filesystem";
import { isPathWithin } from "../roots";
import { randomCap } from "../storage";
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
  isSameHostLocal: boolean;
  mappingId: string | null;
  mappingRevision: string | null;
  expectedMountId: string | null;
  localMountpoint: string | null;
  localPath: string | null;
  remoteUri: string | null;
  verifiedEntryKind: EntryKind;
  sshTarget: { host: string; user?: string | null; port?: number | null; remoteDir: string } | null;
  expiresAtMs: number;
}

const ACTION_TOKEN_TTL_MS = 60_000;

/**
 * Resolves a remote (or local) path against explicit desktop mappings and verified automatic
 * network mounts, issuing single-use expiring action tokens for `desktop.open`.
 * - Derives same-host identity strictly from L's own `hostInstanceId` (never caller-supplied labels/IDs).
 * - Verifies canonical containment inside the live mountpoint and reads actual `lstat` kind on disk.
 * - Revalidates live mount identity, mapping revision, and canonical containment IMMEDIATELY at `openAction`.
 */
export class DesktopActionResolver {
  private readonly pendingTokens = new Map<string, PendingDesktopAction>();

  constructor(
    private readonly discovery: MountDiscoveryService,
    private readonly mappingStore: MountMappingStore,
    private readonly launchEnv: DesktopLaunchEnvironment,
    private readonly getHostInstanceId: () => Promise<string>,
    private readonly getHostSettings: () => HostSettings,
  ) {}

  private localFlavor(): PlatformFlavor {
    return this.launchEnv.platform === "win32" ? "win32" : "posix";
  }

  /** Verifies that `candidatePath` exists, is readable, and canonically resides beneath `mountRoot` (if mounted). */
  private async inspectAndContainLocalTarget(
    candidatePath: string,
    mountRoot: string | null,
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
    if (mountRoot) {
      const canonicalMount = await realpath(mountRoot).catch(() => null);
      if (!canonicalMount || !isPathWithin(canonicalMount, canonicalTarget, this.launchEnv.platform)) {
        return {
          ok: false,
          reason: "Target symlink or path resolves outside the verified local mountpoint",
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
    remoteHostId: string;
    remoteHostInstanceId?: string;
    remoteHostName?: string;
    remotePath: string;
    remoteFlavor: PlatformFlavor;
    action: DesktopActionKind;
    preferredMappingId?: string;
    preferredLocalPath?: string;
  }): Promise<DesktopResolveResult> {
    this.pruneTokens();
    const availableTerminals = await detectAvailableTerminals(this.launchEnv);
    const localHostInstanceId = await this.getHostInstanceId();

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

    if (!isAbsolutePathForFlavor(input.remotePath, input.remoteFlavor)) {
      return {
        status: "unavailable",
        requestedAction: input.action,
        effectiveAction: null,
        resolvedLocalPath: null,
        sshCommandPreview: null,
        actionToken: null,
        expiresAt: null,
        reason: "Target path must be a valid absolute path",
        candidates: [],
        availableTerminals,
      };
    }

    // Case 1: Authenticated same-host local workspace (server-verified via L's own hostInstanceId!).
    if (input.remoteHostInstanceId && input.remoteHostInstanceId === localHostInstanceId) {
      const check = await this.inspectAndContainLocalTarget(input.remotePath, null);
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
      // Compute target directory AFTER normalizing effectiveAction so files NEVER become terminal cwd!
      const finalPath =
        effectiveAction === "open-native-terminal" && check.actualKind !== "directory"
          ? dirname(check.canonicalPath)
          : check.canonicalPath;
      const finalKind: EntryKind = effectiveAction === "open-native-terminal" ? "directory" : check.actualKind;

      return this.issueLocalMatch({
        deviceId: input.deviceId,
        requestedAction: input.action,
        effectiveAction,
        isSameHostLocal: true,
        mappingId: null,
        mappingRevision: null,
        expectedMountId: null,
        localMountpoint: null,
        localPath: finalPath,
        remoteUri: null,
        verifiedEntryKind: finalKind,
        availableTerminals,
      });
    }

    // Case 2: Remote host -> match explicit enabled mappings first (longest whole-segment prefix).
    const { revision: mappingRevision, mappings } = await this.mappingStore.list();
    const enabledForHost = mappings.filter((m) => m.enabled && m.remoteHostId === input.remoteHostId);

    const matchedMappings: Array<{ mapping: MountMapping; localPath: string; depth: number }> = [];
    for (const mapping of enabledForHost) {
      if (input.preferredMappingId && mapping.id !== input.preferredMappingId) continue;
      const match = matchRemotePrefix(mapping.remotePrefix, input.remotePath, input.remoteFlavor, this.localFlavor());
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
        // Check live mount if present to distinguish file vs directory, else use remote flavor parent cleanly.
        const liveStat = await lstat(chosen.localPath).catch(() => null);
        const remoteDir =
          liveStat && !liveStat.isDirectory()
            ? dirnameForFlavor(input.remotePath, input.remoteFlavor)
            : input.remotePath;
        const { displayPreview } = buildSshArgv({
          host: chosen.mapping.sshHost,
          user: chosen.mapping.sshUser,
          port: chosen.mapping.sshPort,
          remoteDir,
        });
        const issued = this.createToken({
          deviceId: input.deviceId,
          effectiveAction: "open-ssh-terminal",
          isSameHostLocal: false,
          mappingId: chosen.mapping.id,
          mappingRevision,
          expectedMountId: null,
          localMountpoint: null,
          localPath: null,
          remoteUri: null,
          verifiedEntryKind: "directory",
          sshTarget: {
            host: chosen.mapping.sshHost,
            user: chosen.mapping.sshUser,
            port: chosen.mapping.sshPort,
            remoteDir,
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

      const check = await this.inspectAndContainLocalTarget(chosen.localPath, liveCheck.mount.localMountpoint);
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
        isSameHostLocal: false,
        mappingId: chosen.mapping.id,
        mappingRevision,
        expectedMountId: liveCheck.mount.mountId,
        localMountpoint: liveCheck.mount.localMountpoint,
        localPath: targetPath,
        remoteUri: null,
        verifiedEntryKind: targetKind,
        availableTerminals,
      });
    }

    // Case 3: Automatic discovery match (fresh OS scan, ONLY mounts with verified remote host & !requiresExplicitMapping).
    const { mounts } = await this.discovery.discover(true);
    const autoMatches: Array<{
      candidate: DesktopCandidate;
      mountId: string;
      localMountpoint: string | null;
      remoteUri: string | null;
      supportsPosixCwd: boolean;
      depth: number;
    }> = [];
    const expectedHost = input.remoteHostName?.trim().toLowerCase() ?? "";

    if (expectedHost && input.action !== "open-ssh-terminal") {
      for (const mount of mounts) {
        if (mount.requiresExplicitMapping || !mount.remoteHost || !mount.remotePrefix) continue;
        if (mount.remoteHost.toLowerCase() !== expectedHost) continue;
        const match = matchRemotePrefix(mount.remotePrefix, input.remotePath, input.remoteFlavor, this.localFlavor());
        if (!match.matched) continue;

        if (mount.localMountpoint) {
          const localPath = join(mount.localMountpoint, ...match.relativeSegments);
          autoMatches.push({
            candidate: {
              source: "auto-mount",
              label: `${mount.protocol.toUpperCase()} · ${mount.localMountpoint}`,
              localPath,
              protocol: mount.protocol,
              mappingId: null,
            },
            mountId: mount.mountId,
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
            localMountpoint: null,
            remoteUri: uriTarget,
            supportsPosixCwd: false,
            depth: match.prefixDepth,
          });
        }
      }
    }

    if (autoMatches.length > 0) {
      autoMatches.sort((a, b) => b.depth - a.depth);
      const topDepth = autoMatches[0].depth;
      const tied = autoMatches.filter((m) => m.depth === topDepth);
      if (tied.length > 1 && !input.preferredLocalPath) {
        return {
          status: "ambiguous",
          requestedAction: input.action,
          effectiveAction: null,
          resolvedLocalPath: null,
          sshCommandPreview: null,
          actionToken: null,
          expiresAt: null,
          reason: "Multiple automatic mounts match this remote path; select one or save an explicit mapping",
          candidates: tied.map((t) => t.candidate),
          availableTerminals,
        };
      }
      const chosen =
        (input.preferredLocalPath ? tied.find((t) => t.candidate.localPath === input.preferredLocalPath) : null) ??
        tied[0];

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
        const check = await this.inspectAndContainLocalTarget(chosen.candidate.localPath, chosen.localMountpoint);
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
          isSameHostLocal: false,
          mappingId: null,
          mappingRevision: null,
          expectedMountId: chosen.mountId,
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
        isSameHostLocal: false,
        mappingId: null,
        mappingRevision: null,
        expectedMountId: chosen.mountId,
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

    // Revalidate live mount instance identity & canonical target containment IMMEDIATELY before launch!
    if (pending.expectedMountId) {
      if (pending.localMountpoint) {
        const live = await this.discovery.verifyLiveMount(pending.localMountpoint, pending.expectedMountId);
        if (!live.live) {
          throw new Error(live.reason ?? "Mounted filesystem went offline or changed before launch");
        }
      } else {
        const { mounts } = await this.discovery.discover(true);
        if (!mounts.some((m) => m.mountId === pending.expectedMountId)) {
          throw new Error("GVFS mount is no longer active");
        }
      }
    }

    let verifiedKind = pending.verifiedEntryKind;
    if (pending.localPath) {
      const recheck = await this.inspectAndContainLocalTarget(
        pending.localPath,
        pending.isSameHostLocal ? null : pending.localMountpoint,
      );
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
      return {
        launched: true,
        effectiveAction: res.effectiveAction,
        targetLabel: res.targetLabel,
        detail: pending.localPath ?? pending.remoteUri ?? undefined,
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
        detail: pending.localPath,
      };
    }

    if (pending.effectiveAction === "open-ssh-terminal") {
      if (!pending.sshTarget) throw new Error("SSH target missing for SSH terminal launch");
      const res = await launchNativeSshTerminal(this.launchEnv, pending.sshTarget, effectiveTerminal);
      return {
        launched: true,
        effectiveAction: "open-ssh-terminal",
        targetLabel: res.targetLabel,
        detail: res.preview,
      };
    }

    throw new Error(`Unsupported desktop action: ${pending.effectiveAction}`);
  }

  private issueLocalMatch(input: {
    deviceId: string;
    requestedAction: DesktopActionKind;
    effectiveAction: DesktopActionKind;
    isSameHostLocal: boolean;
    mappingId: string | null;
    mappingRevision: string | null;
    expectedMountId: string | null;
    localMountpoint: string | null;
    localPath: string | null;
    remoteUri: string | null;
    verifiedEntryKind: EntryKind;
    availableTerminals: string[];
  }): DesktopResolveResult {
    const issued = this.createToken({
      deviceId: input.deviceId,
      effectiveAction: input.effectiveAction,
      isSameHostLocal: input.isSameHostLocal,
      mappingId: input.mappingId,
      mappingRevision: input.mappingRevision,
      expectedMountId: input.expectedMountId,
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
