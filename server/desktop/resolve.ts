import { access, constants, lstat } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { isSafeSshHost, matchRemotePrefix } from "../../shared/frames";
import type {
  DesktopActionKind,
  DesktopCandidate,
  DesktopResolveResult,
  EntryKind,
  MountMapping,
  PlatformFlavor,
} from "../../shared/schemas";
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

interface PendingDesktopAction {
  token: string;
  deviceId: string;
  effectiveAction: DesktopActionKind;
  localPath: string | null;
  entryKind: EntryKind;
  sshTarget: { host: string; user?: string | null; port?: number | null; remoteDir: string } | null;
  expiresAtMs: number;
}

const ACTION_TOKEN_TTL_MS = 60_000;

/**
 * Resolves a remote (or local) path against explicit desktop mappings and verified automatic
 * network mounts, issuing single-use expiring action tokens for `desktop.open`.
 */
export class DesktopActionResolver {
  private readonly pendingTokens = new Map<string, PendingDesktopAction>();

  constructor(
    private readonly discovery: MountDiscoveryService,
    private readonly mappingStore: MountMappingStore,
    private readonly launchEnv: DesktopLaunchEnvironment,
  ) {}

  async resolveAction(input: {
    deviceId: string;
    desktopHostId: string;
    remoteHostId: string;
    remoteHostName?: string;
    remotePath: string;
    remoteFlavor: PlatformFlavor;
    entryKind: EntryKind;
    action: DesktopActionKind;
    preferredMappingId?: string;
    preferredLocalPath?: string;
  }): Promise<DesktopResolveResult> {
    this.pruneTokens();
    const availableTerminals = await detectAvailableTerminals(this.launchEnv);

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

    // Case 1: Local workspace on this same desktop daemon.
    if (input.desktopHostId === input.remoteHostId) {
      const localAbs = this.launchEnv.platform === "win32" ? input.remotePath : resolve(input.remotePath);
      const st = await lstat(localAbs).catch(() => null);
      if (!st) {
        return {
          status: "unavailable",
          requestedAction: input.action,
          effectiveAction: null,
          resolvedLocalPath: localAbs,
          sshCommandPreview: null,
          actionToken: null,
          expiresAt: null,
          reason: "Target path no longer exists on the local desktop host",
          candidates: [],
          availableTerminals,
        };
      }
      const readable = await access(localAbs, constants.R_OK)
        .then(() => true)
        .catch(() => false);
      if (!readable) {
        return {
          status: "unavailable",
          requestedAction: input.action,
          effectiveAction: null,
          resolvedLocalPath: localAbs,
          sshCommandPreview: null,
          actionToken: null,
          expiresAt: null,
          reason: "Target path is not readable on the local desktop host",
          candidates: [],
          availableTerminals,
        };
      }
      const targetForAction =
        input.action === "open-native-terminal" && input.entryKind !== "directory" ? dirname(localAbs) : localAbs;
      const effectiveAction: DesktopActionKind =
        input.action === "open-ssh-terminal" ? "open-native-terminal" : input.action;
      return this.issueLocalMatch({
        deviceId: input.deviceId,
        requestedAction: input.action,
        effectiveAction,
        localPath: targetForAction,
        entryKind: input.entryKind,
        availableTerminals,
      });
    }

    // Case 2: Remote workspace -> match explicit enabled mappings first (longest whole-segment prefix).
    const { mappings } = await this.mappingStore.list();
    const enabledForHost = mappings.filter(
      (m) => m.enabled && m.desktopHostId === input.desktopHostId && m.remoteHostId === input.remoteHostId,
    );

    const matchedMappings: Array<{ mapping: MountMapping; localPath: string; depth: number }> = [];
    for (const mapping of enabledForHost) {
      if (input.preferredMappingId && mapping.id !== input.preferredMappingId) continue;
      const match = matchRemotePrefix(mapping.remotePrefix, input.remotePath, input.remoteFlavor);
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

      // Handle explicit SSH terminal request using mapping's SSH identity even if mount is offline.
      if (input.action === "open-ssh-terminal" && chosen.mapping.sshHost && isSafeSshHost(chosen.mapping.sshHost)) {
        const remoteDir = input.entryKind === "directory" ? input.remotePath : dirname(input.remotePath);
        const { displayPreview } = buildSshArgv({
          host: chosen.mapping.sshHost,
          user: chosen.mapping.sshUser,
          port: chosen.mapping.sshPort,
          remoteDir,
        });
        const issued = this.createToken({
          deviceId: input.deviceId,
          effectiveAction: "open-ssh-terminal",
          localPath: null,
          entryKind: input.entryKind,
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

      // Revalidate the live mount right before issuing a local reveal/terminal token!
      const liveCheck = await this.discovery.verifyLiveMount(chosen.mapping.localPrefix, chosen.mapping.mountIdentity);
      if (!liveCheck.live) {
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

      const targetPath =
        input.action === "open-native-terminal" && input.entryKind !== "directory"
          ? dirname(chosen.localPath)
          : chosen.localPath;
      return this.issueLocalMatch({
        deviceId: input.deviceId,
        requestedAction: input.action,
        effectiveAction: input.action,
        localPath: targetPath,
        entryKind: input.entryKind,
        availableTerminals,
      });
    }

    // Case 3: Automatic discovery match (ONLY mounts with verified host identity and !requiresExplicitMapping).
    const { mounts } = await this.discovery.discover(false);
    const autoMatches: Array<{ candidate: DesktopCandidate; supportsPosixCwd: boolean; depth: number }> = [];
    const expectedHost = input.remoteHostName?.trim().toLowerCase() ?? "";

    if (expectedHost) {
      for (const mount of mounts) {
        if (mount.requiresExplicitMapping || !mount.remoteHost || !mount.remotePrefix) continue;
        if (mount.remoteHost.toLowerCase() !== expectedHost) continue;
        const match = matchRemotePrefix(mount.remotePrefix, input.remotePath, input.remoteFlavor);
        if (!match.matched) continue;
        const localPath = mount.supportsPosixCwd
          ? join(mount.localMountpoint, ...match.relativeSegments)
          : `${mount.localMountpoint.replace(/\/+$/, "")}/${match.relativeSegments.map(encodeURIComponent).join("/")}`;
        autoMatches.push({
          candidate: {
            source: "auto-mount",
            label: `${mount.protocol.toUpperCase()} · ${mount.localMountpoint}`,
            localPath,
            protocol: mount.protocol,
            mappingId: null,
          },
          supportsPosixCwd: mount.supportsPosixCwd,
          depth: match.prefixDepth,
        });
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
      if (input.action === "open-native-terminal" && !chosen.supportsPosixCwd) {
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
      const targetPath =
        input.action === "open-native-terminal" && input.entryKind !== "directory"
          ? dirname(chosen.candidate.localPath)
          : chosen.candidate.localPath;
      return this.issueLocalMatch({
        deviceId: input.deviceId,
        requestedAction: input.action,
        effectiveAction: input.action,
        localPath: targetPath,
        entryKind: input.entryKind,
        availableTerminals,
      });
    }

    // Case 4: Unbound SSH fallback when user explicitly asks for Open SSH Terminal and remoteHostName is safe.
    if (input.action === "open-ssh-terminal" && input.remoteHostName && isSafeSshHost(input.remoteHostName)) {
      const remoteDir = input.entryKind === "directory" ? input.remotePath : dirname(input.remotePath);
      const { displayPreview } = buildSshArgv({ host: input.remoteHostName, remoteDir });
      const issued = this.createToken({
        deviceId: input.deviceId,
        effectiveAction: "open-ssh-terminal",
        localPath: null,
        entryKind: input.entryKind,
        sshTarget: { host: input.remoteHostName, remoteDir },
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

    return {
      status: "unbound",
      requestedAction: input.action,
      effectiveAction: null,
      resolvedLocalPath: null,
      sshCommandPreview: null,
      actionToken: null,
      expiresAt: null,
      reason: "No verified local mount mapping covers this remote path. Bind a local mount in FilePort Connections.",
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
    // Single-use token: delete immediately before execution to eliminate replay races.
    this.pendingTokens.delete(input.actionToken);

    if (pending.effectiveAction === "reveal" || pending.effectiveAction === "open-containing-folder") {
      if (!pending.localPath) throw new Error("Resolved local path missing for reveal action");
      const res = await launchRevealInFileManager(this.launchEnv, pending.localPath, pending.entryKind);
      return {
        launched: true,
        effectiveAction: res.effectiveAction,
        targetLabel: res.targetLabel,
        detail: pending.localPath,
      };
    }

    if (pending.effectiveAction === "open-native-terminal") {
      if (!pending.localPath) throw new Error("Resolved local path missing for terminal launch");
      const res = await launchNativeTerminalAtDir(this.launchEnv, pending.localPath, input.terminalId);
      return {
        launched: true,
        effectiveAction: "open-native-terminal",
        targetLabel: res.targetLabel,
        detail: pending.localPath,
      };
    }

    if (pending.effectiveAction === "open-ssh-terminal") {
      if (!pending.sshTarget) throw new Error("SSH target missing for SSH terminal launch");
      const res = await launchNativeSshTerminal(this.launchEnv, pending.sshTarget, input.terminalId);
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
    localPath: string;
    entryKind: EntryKind;
    availableTerminals: string[];
  }): DesktopResolveResult {
    const issued = this.createToken({
      deviceId: input.deviceId,
      effectiveAction: input.effectiveAction,
      localPath: input.localPath,
      entryKind: input.entryKind,
      sshTarget: null,
    });
    return {
      status: "matched",
      requestedAction: input.requestedAction,
      effectiveAction: input.effectiveAction,
      resolvedLocalPath: input.localPath,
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
