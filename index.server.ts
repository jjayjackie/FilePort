import type { PluginServerContext } from "@getpaseo/plugin/server";
import {
  clipboardPaste,
  desktopClipboardStage,
  desktopExecute,
  desktopInfo,
  desktopOpen,
  desktopResolve,
  dirList,
  dirParent,
  dirResolve,
  dirResolvePath,
  downloadBegin,
  downloadClose,
  downloadPrepare,
  downloadRead,
  downloadRead64,
  entryCopy,
  entryCreate,
  entryDeletePermanent,
  entryMove,
  entryPreview,
  entryReadText,
  entryRename,
  entryStat,
  entryWriteText,
  jobCancel,
  jobStatus,
  mappingList,
  mappingRemove,
  mappingSave,
  mountsDiscover,
  opStatus,
  rootsGrant,
  rootsOpen,
  rootsRevoke,
  searchStart,
  sessionOpen,
  terminalStartupPoll,
  terminalStartupPrepare,
  transferAbort,
  transferStatus,
  trashList,
  trashPreviewPurge,
  trashPurge,
  trashPut,
  trashRestore,
  uploadBegin,
  uploadFinish,
  uploadPut,
  uploadPut64,
  wireEcho,
} from "./shared/contracts";
import { HostSettingsSchema, hostSettingsDefinition, type HostSettings } from "./shared/schemas";
import { parseSshTargetHint } from "./shared/mount-parsers";
import { FilePortService } from "./server/service";

/**
 * Runs in the daemon subprocess of the host where FilePort is installed.
 * Awaits initial host policy load (failing closed on invalid policy) and reconciles
 * preconfigured root changes live.
 */
export default function contribute(server: PluginServerContext) {
  let currentSettings: HostSettings = HostSettingsSchema.parse({});
  const hostSettings = server.registerSettings(hostSettingsDefinition);

  const service = new FilePortService({
    getHostSettings: () => currentSettings,
    resolveWorkspaceDirectory: async () => {
      throw new Error("Workspace directory must be resolved via session.open handler");
    },
  });

  let settingsChain: Promise<void> = Promise.resolve();
  let settingsSeq = 0;

  const applySettingsState = (
    state: Awaited<ReturnType<typeof hostSettings.read>>,
  ): Promise<void> => {
    const seq = ++settingsSeq;
    settingsChain = settingsChain
      .catch(() => {})
      .then(async () => {
        // Ignore superseded snapshots if a newer host-policy event was already queued.
        if (seq !== settingsSeq) return;
        if (state.status === "ready") {
          currentSettings = state.values;
          service.roots.setPolicyError(null);
          await service.roots.reconcileConfiguredRoots(currentSettings);
        } else {
          service.roots.setPolicyError(state.error);
        }
      });
    return settingsChain;
  };

  const initialPolicyPromise = hostSettings.read().then((state) => applySettingsState(state));
  const unsubscribeSettings = hostSettings.subscribe((state) => {
    void applySettingsState(state);
  });

  const ensureReady = async () => {
    await initialPolicyPromise;
    await settingsChain;
    await service.init();
  };

  server.handle(wireEcho, (bytes) => bytes);

  server.handle(sessionOpen, async ({ workspaceId }, { paseo }) => {
    await ensureReady();
    const ws = await paseo.workspaces.ref(workspaceId).refresh();
    const directory = ws?.workspaceDirectory;
    if (!directory) {
      throw new Error(`Workspace ${workspaceId} is unavailable or has no directory`);
    }
    const opened = await service.roots.openSession(workspaceId, directory);
    const capabilities = await service.getHostCapabilities();
    return {
      session: opened.session.sessionId,
      workspaceRoot: opened.workspaceRoot,
      initialDir: opened.initialDir,
      roots: opened.roots,
      capabilities,
      limits: service.getResourceLimits(),
    };
  });

  server.handle(rootsOpen, async ({ session, rootId }) => {
    await ensureReady();
    return service.fs.openRoot(session, rootId);
  });
  server.handle(rootsGrant, async ({ session, path, mode, label }) => {
    await ensureReady();
    return service.roots.grantRoot(session, path, mode, label);
  });
  server.handle(rootsRevoke, async ({ session, rootId }) => {
    await ensureReady();
    return service.roots.revokeRoot(session, rootId);
  });

  server.handle(dirParent, async ({ session, dir }) => {
    await ensureReady();
    return service.fs.parentDir(session, dir);
  });
  server.handle(dirResolve, async ({ session, rootId, segments }) => {
    await ensureReady();
    return service.fs.resolveSegments(session, rootId, segments);
  });
  server.handle(dirResolvePath, async ({ session, path }) => {
    await ensureReady();
    return service.fs.resolvePath(session, path);
  });
  server.handle(dirList, async (input) => {
    await ensureReady();
    return service.fs.listDirectory(input);
  });
  server.handle(entryStat, async ({ session, entry }) => {
    await ensureReady();
    return service.fs.statEntry(session, entry);
  });
  server.handle(entryPreview, async ({ session, entry }) => {
    await ensureReady();
    return service.fs.previewEntry(session, entry);
  });
  server.handle(entryReadText, async ({ session, entry, maxBytes }) => {
    await ensureReady();
    return service.fs.readEntryText(session, entry, maxBytes);
  });
  server.handle(entryWriteText, async (input) => {
    await ensureReady();
    return service.fs.writeEntryText(input);
  });
  server.handle(entryDeletePermanent, async (input) => {
    await ensureReady();
    return service.fs.deleteEntriesPermanent(input);
  });

  server.handle(searchStart, async (input) => {
    await ensureReady();
    return service.jobs.startSearch(input);
  });
  server.handle(jobStatus, async (input) => {
    await ensureReady();
    return service.jobs.getStatus(input);
  });
  server.handle(jobCancel, async (input) => {
    await ensureReady();
    return service.jobs.cancel(input);
  });
  server.handle(opStatus, async ({ session, op }) => {
    await ensureReady();
    return service.getOperationStatus(session, op);
  });

  server.handle(entryCreate, async (input) => {
    await ensureReady();
    return service.fs.createEntry(input);
  });
  server.handle(entryRename, async (input) => {
    await ensureReady();
    return service.runWithRpcDeadline(
      input.op,
      () => service.fs.renameEntry(input),
      () => ({
        op: input.op,
        status: "pending",
        message: "Rename is continuing in background; reconciling via op.status",
        committedAt: new Date().toISOString(),
      }),
      undefined,
      input.session,
    );
  });
  server.handle(entryCopy, async (input) => {
    await ensureReady();
    return service.jobs.startCopyOrMove({ ...input, mode: "copy" });
  });
  server.handle(entryMove, async (input) => {
    await ensureReady();
    return service.jobs.startCopyOrMove({ ...input, mode: "move" });
  });

  server.handle(trashPut, async (input) => {
    await ensureReady();
    return service.runWithRpcDeadline(
      input.op,
      () => service.trash.put(input),
      () => ({ trashed: [], conflicts: [], pending: true, op: input.op }),
      undefined,
      input.session,
    );
  });
  server.handle(trashList, async (input) => {
    await ensureReady();
    return service.trash.list(input);
  });
  server.handle(trashRestore, async (input) => {
    await ensureReady();
    return service.runWithRpcDeadline(
      input.op,
      () => service.trash.restore(input),
      () => ({
        op: input.op,
        status: "pending",
        message: "Restore is continuing in background; reconciling via op.status",
        committedAt: new Date().toISOString(),
      }),
      undefined,
      input.session,
    );
  });
  server.handle(trashPreviewPurge, async (input) => {
    await ensureReady();
    return service.trash.previewPurge(input);
  });
  server.handle(trashPurge, async (input) => {
    await ensureReady();
    return service.runWithRpcDeadline(
      input.op,
      () => service.trash.purge(input),
      () => ({ purgedCount: 0, reclaimedBytes: 0, pending: true, op: input.op }),
      undefined,
      input.session,
    );
  });

  server.handle(uploadBegin, async (input) => {
    await ensureReady();
    return service.transfers.beginUpload(input);
  });
  server.handle(uploadPut, async (frame) => {
    await ensureReady();
    return service.transfers.putBinaryChunk(frame);
  });
  server.handle(uploadPut64, async (input) => {
    await ensureReady();
    return service.transfers.putBase64Chunk(input);
  });
  server.handle(uploadFinish, async (input) => {
    await ensureReady();
    return service.transfers.finishUpload(input);
  });
  server.handle(transferStatus, async ({ transfer }) => {
    await ensureReady();
    return service.transfers.getStatus(transfer);
  });
  server.handle(transferAbort, async ({ transfer }) => {
    await ensureReady();
    return service.transfers.abortTransfer(transfer);
  });

  server.handle(downloadPrepare, async (input) => {
    await ensureReady();
    return service.jobs.startDownloadPrepare(input);
  });
  server.handle(downloadBegin, async (input) => {
    await ensureReady();
    return service.transfers.beginDownload(input);
  });
  server.handle(downloadRead, async (input) => {
    await ensureReady();
    return service.transfers.readDownloadBinary(input);
  });
  server.handle(downloadRead64, async (input) => {
    await ensureReady();
    return service.transfers.readDownloadBase64(input);
  });
  server.handle(downloadClose, async ({ transfer }) => {
    await ensureReady();
    return service.transfers.closeDownload(transfer);
  });

  // Zero-pairing desktop host info, mount discovery, optional mappings, and direct 1-click OS launchers
  server.handle(desktopInfo, async (input, { paseo }) => {
    const capabilities = input.readOnly
      ? await service.getHostCapabilitiesReadOnly()
      : (await ensureReady(), await service.getHostCapabilities());
    const dir = await paseo?.hosts?.list?.().catch(() => null);
    const selfServerId = dir?.self?.serverId ?? null;
    const connectedHosts = (dir?.hosts ?? [])
      .filter((h): h is typeof h & { serverId: string } => typeof h.serverId === "string" && h.serverId.length > 0)
      .map((h) => ({
        serverId: h.serverId,
        label: h.label ?? null,
        targetDescription: h.targetDescription,
      }));
    return { capabilities, selfServerId, connectedHosts };
  });

  server.handle(mountsDiscover, async ({ forceRefresh, readOnly }) => {
    const capabilities = readOnly
      ? await service.getHostCapabilitiesReadOnly()
      : (await ensureReady(), await service.getHostCapabilities());
    const result = await service.mountDiscovery.discover(forceRefresh);
    return { ...result, capabilities };
  });
  server.handle(mappingList, async (input) => {
    if (input.readOnly) {
      return service.mappings.listReadOnly();
    }
    await ensureReady();
    return service.mappings.list();
  });
  server.handle(mappingSave, async ({ expectedRevision, mapping, replaceMappingIds }) => {
    await ensureReady();
    return service.mappings.save(expectedRevision, mapping, { replaceMappingIds });
  });
  server.handle(mappingRemove, async ({ expectedRevision, mappingId }) => {
    await ensureReady();
    return service.mappings.remove(expectedRevision, mappingId);
  });
  server.handle(desktopResolve, async (input, { paseo }) => {
    await ensureReady();
    let sshTargetHint = parseSshTargetHint(input.sshTargetHint) ? input.sshTargetHint : undefined;
    if (!sshTargetHint && !input.sshTargetAuthoritative && input.remoteHostId) {
      const dir = await paseo?.hosts?.list?.().catch(() => null);
      const matched = dir?.hosts?.find((h) => h.serverId === input.remoteHostId);
      if (matched?.targetDescription && parseSshTargetHint(matched.targetDescription)) {
        sshTargetHint = matched.targetDescription;
      }
    }
    return service.desktopResolver.resolveAction({
      mode: input.mode,
      localSession: input.localSession,
      localTargetCap: input.localTargetCap,
      remoteHostId: input.remoteHostId,
      remoteHostName: input.remoteHostName,
      remoteHomePath: input.remoteHomePath,
      remoteAddresses: input.remoteAddresses,
      sshTargetHint,
      remotePath: input.remotePath,
      remoteParentDir: input.remoteParentDir,
      remoteFlavor: input.remoteFlavor,
      remoteShellFlavor: input.remoteShellFlavor,
      targetKind: input.targetKind,
      action: input.action,
      preferredMappingId: input.preferredMappingId,
      preferredLocalPath: input.preferredLocalPath,
    });
  });
  server.handle(desktopOpen, async ({ actionToken, terminalId }) => {
    await ensureReady();
    return service.desktopResolver.openAction({
      actionToken,
      terminalId,
    });
  });
  server.handle(desktopExecute, async (input, { paseo }) => {
    await ensureReady();
    let sshTargetHint = parseSshTargetHint(input.sshTargetHint) ? input.sshTargetHint : undefined;
    if (!sshTargetHint && !input.sshTargetAuthoritative && input.remoteHostId) {
      const dir = await paseo?.hosts?.list?.().catch(() => null);
      const matched = dir?.hosts?.find((h) => h.serverId === input.remoteHostId);
      if (matched?.targetDescription && parseSshTargetHint(matched.targetDescription)) {
        sshTargetHint = matched.targetDescription;
      }
    }
    return service.desktopResolver.executeAction({
      mode: input.mode,
      localSession: input.localSession,
      localTargetCap: input.localTargetCap,
      remoteHostId: input.remoteHostId,
      remoteHostName: input.remoteHostName,
      remoteHomePath: input.remoteHomePath,
      remoteAddresses: input.remoteAddresses,
      sshTargetHint,
      remotePath: input.remotePath,
      remoteParentDir: input.remoteParentDir,
      remoteFlavor: input.remoteFlavor,
      remoteShellFlavor: input.remoteShellFlavor,
      targetKind: input.targetKind,
      action: input.action,
      preferredMappingId: input.preferredMappingId,
      preferredLocalPath: input.preferredLocalPath,
      terminalId: input.terminalId,
    });
  });
  server.handle(clipboardPaste, async (input) => {
    await ensureReady();
    return service.desktopClipboard.pasteIntoSession(input);
  });
  server.handle(desktopClipboardStage, async (input) => {
    await ensureReady();
    return service.desktopClipboard.stageForRemoteUpload(input);
  });
  server.handle(terminalStartupPrepare, async (input) => {
    await ensureReady();
    return service.prepareTerminalStartup(input.session);
  });
  server.handle(terminalStartupPoll, async (input) => {
    await ensureReady();
    return service.pollTerminalStartup(input.session, input.token, Boolean(input.cleanup));
  });

  return async () => {
    unsubscribeSettings();
    await service.dispose();
  };
}
