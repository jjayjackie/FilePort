import type { PluginServerContext } from "@getpaseo/plugin/server";
import {
  desktopOpen,
  desktopPairBegin,
  desktopPairFinish,
  desktopPairRevoke,
  desktopPairStatus,
  desktopResolve,
  dirList,
  dirParent,
  dirResolve,
  dirResolvePath,
  downloadBegin,
  downloadClose,
  downloadRead,
  downloadRead64,
  entryCopy,
  entryCreate,
  entryMove,
  entryPreview,
  entryRename,
  entryStat,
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
import { FilePortService } from "./server/service";

/**
 * Runs in the daemon subprocess of the host where FilePort is installed.
 * Each Paseo host runs its own isolated filesystem grants, transfer staging, trash, and desktop adapters.
 */
export default function contribute(server: PluginServerContext) {
  let currentSettings: HostSettings = HostSettingsSchema.parse({});
  const hostSettings = server.registerSettings(hostSettingsDefinition);

  const unsubscribeSettings = hostSettings.subscribe((state) => {
    if (state.status === "ready") {
      currentSettings = state.values;
    }
  });
  void hostSettings.read().then((state) => {
    if (state.status === "ready") {
      currentSettings = state.values;
    }
  });

  const serviceByContext = new FilePortService({
    getHostSettings: () => currentSettings,
    resolveWorkspaceDirectory: async () => {
      throw new Error("Workspace directory must be resolved via session.open handler");
    },
  });

  server.handle(wireEcho, (bytes) => bytes);

  server.handle(sessionOpen, async ({ workspaceId }, { paseo }) => {
    await serviceByContext.init();
    const ws = await paseo.workspaces.ref(workspaceId).refresh();
    const directory = ws?.workspaceDirectory;
    if (!directory) {
      throw new Error(`Workspace ${workspaceId} is unavailable or has no directory`);
    }
    const opened = await serviceByContext.roots.openSession(workspaceId, directory);
    const capabilities = await serviceByContext.getHostCapabilities();
    return {
      session: opened.session.sessionId,
      workspaceRoot: opened.workspaceRoot,
      initialDir: opened.initialDir,
      roots: opened.roots,
      capabilities,
      limits: serviceByContext.getResourceLimits(),
    };
  });

  server.handle(rootsOpen, ({ session, rootId }) => serviceByContext.fs.openRoot(session, rootId));
  server.handle(rootsGrant, ({ session, path, mode, label }) =>
    serviceByContext.roots.grantRoot(session, path, mode, label),
  );
  server.handle(rootsRevoke, ({ session, rootId }) => serviceByContext.roots.revokeRoot(session, rootId));

  server.handle(dirParent, ({ session, dir }) => serviceByContext.fs.parentDir(session, dir));
  server.handle(dirResolve, ({ session, rootId, segments }) =>
    serviceByContext.fs.resolveSegments(session, rootId, segments),
  );
  server.handle(dirResolvePath, ({ session, path }) => serviceByContext.fs.resolvePath(session, path));
  server.handle(dirList, (input) => serviceByContext.fs.listDirectory(input));
  server.handle(entryStat, ({ session, entry }) => serviceByContext.fs.statEntry(session, entry));
  server.handle(entryPreview, ({ session, entry }) => serviceByContext.fs.previewEntry(session, entry));

  server.handle(searchStart, (input) => serviceByContext.jobs.startSearch(input));
  server.handle(jobStatus, (input) => serviceByContext.jobs.getStatus(input));
  server.handle(jobCancel, (input) => serviceByContext.jobs.cancel(input));
  server.handle(opStatus, async ({ session, op }) => {
    serviceByContext.roots.requireSession(session);
    const receipt = await serviceByContext.journal.lookup(op);
    return receipt ? { found: true, receipt } : { found: false };
  });

  server.handle(entryCreate, (input) => serviceByContext.fs.createEntry(input));
  server.handle(entryRename, (input) => serviceByContext.fs.renameEntry(input));
  server.handle(entryCopy, (input) => serviceByContext.jobs.startCopyOrMove({ ...input, mode: "copy" }));
  server.handle(entryMove, (input) => serviceByContext.jobs.startCopyOrMove({ ...input, mode: "move" }));

  server.handle(trashPut, (input) => serviceByContext.trash.put(input));
  server.handle(trashList, (input) => serviceByContext.trash.list(input));
  server.handle(trashRestore, (input) => serviceByContext.trash.restore(input));
  server.handle(trashPreviewPurge, (input) => serviceByContext.trash.previewPurge(input));
  server.handle(trashPurge, (input) => serviceByContext.trash.purge(input));

  server.handle(uploadBegin, (input) => serviceByContext.transfers.beginUpload(input));
  server.handle(uploadPut, (frame) => serviceByContext.transfers.putBinaryChunk(frame));
  server.handle(uploadPut64, (input) => serviceByContext.transfers.putBase64Chunk(input));
  server.handle(uploadFinish, (input) => serviceByContext.transfers.finishUpload(input));
  server.handle(transferStatus, ({ transfer }) => serviceByContext.transfers.getStatus(transfer));
  server.handle(transferAbort, ({ transfer }) => serviceByContext.transfers.abortTransfer(transfer));

  server.handle(downloadBegin, (input) => serviceByContext.transfers.beginDownload(input));
  server.handle(downloadRead, (input) => serviceByContext.transfers.readDownloadBinary(input));
  server.handle(downloadRead64, (input) => serviceByContext.transfers.readDownloadBase64(input));
  server.handle(downloadClose, ({ transfer }) => serviceByContext.transfers.closeDownload(transfer));

  // Desktop pairing, mount discovery, mappings, and authenticated OS launchers
  server.handle(desktopPairStatus, async ({ deviceId }) => {
    const status = await serviceByContext.pairing.getStatus(deviceId);
    const capabilities = await serviceByContext.getHostCapabilities();
    return { ...status, capabilities };
  });
  server.handle(desktopPairBegin, ({ deviceId, deviceLabel }) =>
    serviceByContext.pairing.begin(deviceId, deviceLabel),
  );
  server.handle(desktopPairFinish, (input) => serviceByContext.pairing.finish(input));
  server.handle(desktopPairRevoke, ({ deviceId }) => serviceByContext.pairing.revoke(deviceId));

  server.handle(mountsDiscover, async ({ proof, forceRefresh }) => {
    await serviceByContext.pairing.verifyProof(proof, "mounts.discover");
    const result = await serviceByContext.mountDiscovery.discover(forceRefresh);
    const capabilities = await serviceByContext.getHostCapabilities();
    return { ...result, capabilities };
  });
  server.handle(mappingList, async ({ proof }) => {
    await serviceByContext.pairing.verifyProof(proof, "mapping.list");
    return serviceByContext.mappings.list();
  });
  server.handle(mappingSave, async ({ proof, expectedRevision, mapping }) => {
    await serviceByContext.pairing.verifyProof(proof, "mapping.save");
    return serviceByContext.mappings.save(expectedRevision, mapping);
  });
  server.handle(mappingRemove, async ({ proof, expectedRevision, mappingId }) => {
    await serviceByContext.pairing.verifyProof(proof, "mapping.remove");
    return serviceByContext.mappings.remove(expectedRevision, mappingId);
  });
  server.handle(desktopResolve, async (input) => {
    await serviceByContext.pairing.verifyProof(input.proof, "desktop.resolve");
    return serviceByContext.desktopResolver.resolveAction({
      deviceId: input.proof.deviceId,
      desktopHostId: input.desktopHostId,
      remoteHostId: input.remoteHostId,
      remoteHostName: input.remoteHostName,
      remotePath: input.remotePath,
      remoteFlavor: input.remoteFlavor,
      entryKind: input.entryKind,
      action: input.action,
      preferredMappingId: input.preferredMappingId,
      preferredLocalPath: input.preferredLocalPath,
    });
  });
  server.handle(desktopOpen, async ({ proof, actionToken, terminalId }) => {
    await serviceByContext.pairing.verifyProof(proof, "desktop.open");
    return serviceByContext.desktopResolver.openAction({
      deviceId: proof.deviceId,
      actionToken,
      terminalId,
    });
  });

  return async () => {
    unsubscribeSettings();
    await serviceByContext.dispose();
  };
}
