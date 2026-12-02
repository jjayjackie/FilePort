import type {
  PluginClientContext,
  PluginIcon,
  PluginSurfaceProps,
  PluginWorkspacePanelProps,
} from "@getpaseo/plugin/client";
import { useCallback, useEffect } from "react";
import { SettingsScreen } from "./client/connections";
import { FolderComparePanel } from "./client/editor";
import folderSvg from "./client/icons/folder.svg";
import { messages } from "./client/messages";
import { FilePortPanel } from "./client/panel";
import { disposeHostTransferQueue } from "./client/transfers";
import {
  acknowledgeSyncedClientDeletes,
  acknowledgeSyncedClientMappings,
  clearRemovedClientMappingIfMatches,
  getPendingClientDeleteGeneration,
  listPendingClientDeletesForDesktop,
  listUnsyncedClientMappingOpsForDesktop,
  makeAutoMountSuppressKey,
  mergeDaemonMappingsWithClientVisibility,
  mirrorDaemonMappingsToClient,
  mountMappingFingerprint,
  notifyDesktopMappingsChanged,
  readClientMappingsForDesktop,
  registerDesktopHostBridge,
  serializeDesktopMappingSync,
  suppressAutoMountKey,
  type DesktopInfoSnapshot,
  type RegisteredDesktopHostBridge,
} from "./client/web";
import {
  desktopClipboardStage,
  desktopExecute,
  desktopInfo,
  dirList,
  dirResolvePath,
  downloadClose,
  downloadPrepare,
  downloadRead,
  downloadRead64,
  entryReadText,
  jobStatus,
  mappingList,
  mappingRemove,
  mappingSave,
  mountsDiscover,
  opStatus,
  sessionOpen,
  trashPut,
} from "./shared/contracts";
import { MAX_REPLACE_MAPPING_IDS } from "./shared/frames";

const PANEL_ID = "browser";
export const COMPARE_PANEL_ID = "compare";
const SETTINGS_ID = "settings";

export const FOLDER_ICON: PluginIcon = { svg: folderSvg };
export const FILE_PORT_ICON: PluginIcon = FOLDER_ICON;

/**
 * Registers Folder in Paseo with zero pairing and zero custom editor clutter:
 * - Explorer & Workspace File Browser panel (`locations: ["explorer", "workspace"]`) opening files
 *   directly into Paseo's native multi-tab file editor/viewer
 * - Settings screen for host policies and optional SSH/SMB mount overrides
 * - Command Center entry to open Folder directly inside Explorer
 * - Live zero-pairing in-window Desktop RPC Bridge (plus zero-local-plugin fallback in `local-desktop.ts`)
 */
export default function contribute(client: PluginClientContext) {
  let boundHostId: string | null = null;
  let disposed = false;
  let refreshSeq = 0;
  const bridgeKey = `fp-${Math.random().toString(36).slice(2)}-${Date.now()}`;

  const bridge: RegisteredDesktopHostBridge = {
    key: bridgeKey,
    cachedInfo: null,
    workspaceRpc: {
      async sessionOpen(workspaceId) {
        const res = await client.rpc(sessionOpen, { workspaceId, protocol: 1 });
        return {
          session: res.session,
          initialDir: { dir: res.initialDir.dir, displayPath: res.initialDir.displayPath },
        };
      },
      async dirResolvePath(session, path) {
        const res = await client.rpc(dirResolvePath, { session, path });
        return {
          status: res.status,
          directory: res.directory ? { dir: res.directory.dir, displayPath: res.directory.displayPath } : undefined,
        };
      },
      async dirList(session, dir, cursor, exactName) {
        const res = await client.rpc(dirList, {
          session,
          dir,
          cursor,
          exactName,
          limit: 200,
          hidden: true,
          sort: "name",
          direction: "asc",
        });
        return { items: res.items, nextCursor: res.nextCursor };
      },
      downloadPrepare(input) {
        return client.rpc(downloadPrepare, input);
      },
      async jobStatus(session, jobId) {
        const res = await client.rpc(jobStatus, { session, jobId, limit: 1 });
        return {
          status: res.status,
          preparedDownload: res.preparedDownload,
          error: res.error,
        };
      },
      downloadRead(transfer, offset, length) {
        return client.rpc(downloadRead, { transfer, offset, length });
      },
      downloadRead64(transfer, offset, length) {
        return client.rpc(downloadRead64, { transfer, offset, length });
      },
      async downloadClose(transfer) {
        await client.rpc(downloadClose, { transfer });
      },
      entryReadText(session, entry, maxBytes) {
        return client.rpc(entryReadText, { session, entry, maxBytes });
      },
      async trashPut(session, entries, op) {
        const res = await client.rpc(trashPut, { session, entries, op });
        return {
          pending: res.pending,
          trashedCount: res.trashed.length,
          conflicts: res.conflicts,
        };
      },
      async opStatus(session, op) {
        const res = await client.rpc(opStatus, { session, op });
        return {
          found: res.found,
          receipt: res.receipt ? { status: res.receipt.status } : undefined,
          trashPut: res.trashPut
            ? {
                trashedCount: res.trashPut.trashed.length,
                conflictsCount: res.trashPut.conflicts.length,
              }
            : undefined,
        };
      },
    },
    async refreshInfoWithStatus() {
      if (disposed) {
        return { status: "failed" as const };
      }
      const mySeq = ++refreshSeq;
      try {
        const info = await client.rpc(desktopInfo, { readOnly: true });
        if (disposed) {
          return { status: "failed" as const };
        }
        if (mySeq !== refreshSeq) {
          return {
            status: "superseded" as const,
            info: bridge.cachedInfo,
            refreshedAt: bridge.cachedInfoRefreshedAt ?? 0,
          };
        }
        const refreshedAt = Date.now();
        bridge.cachedInfo = info;
        bridge.cachedInfoRefreshedAt = refreshedAt;
        if (!bridge.hostId && info.selfServerId) {
          bridge.hostId = info.selfServerId;
        }
        if (info.capabilities.supportsNativeDesktopOpen) {
          void bridge.discoverMounts(false).catch(() => {});
        }
        return { status: "ok" as const, info, refreshedAt };
      } catch {
        if (disposed) {
          return { status: "failed" as const };
        }
        if (mySeq !== refreshSeq) {
          return {
            status: "superseded" as const,
            info: bridge.cachedInfo,
            refreshedAt: bridge.cachedInfoRefreshedAt ?? 0,
          };
        }
        // Invalidate freshness on latest refresh failure so stale peer lists are never treated as fresh!
        bridge.cachedInfoRefreshedAt = 0;
        return { status: "failed" as const };
      }
    },
    async refreshInfo(): Promise<DesktopInfoSnapshot | null> {
      const res = await bridge.refreshInfoWithStatus!();
      return res.status === "ok" ? res.info : null;
    },
    executeDesktop(input) {
      if (disposed || (bridge.cachedInfo && !bridge.cachedInfo.capabilities.supportsNativeDesktopOpen)) {
        return Promise.resolve({
          status: "unavailable",
          effectiveAction: null,
          targetLabel: null,
          resolvedLocalPath: null,
          detail: null,
          reason: "Desktop host GUI session is no longer active",
          candidates: [],
        });
      }
      return client.rpc(desktopExecute, {
        mode: input.mode ?? "remote_mount",
        localSession: input.localSession,
        localTargetCap: input.localTargetCap,
        remoteHostId: input.remoteHostId,
        remoteHostName: input.remoteHostName,
        remoteHomePath: input.remoteHomePath,
        remoteAddresses: input.remoteAddresses?.slice(0, 16),
        sshTargetHint: input.sshTargetHint,
        sshTargetAuthoritative: input.sshTargetAuthoritative,
        remotePath: input.remotePath,
        remoteParentDir: input.remoteParentDir,
        remoteFlavor: input.remoteFlavor ?? "posix",
        remoteShellFlavor: input.remoteShellFlavor,
        targetKind: input.targetKind,
        action: input.action,
        preferredMappingId: input.preferredMappingId,
        preferredLocalPath: input.preferredLocalPath,
        terminalId: input.terminalId,
      });
    },
    async discoverMounts(forceRefresh = false, options?: { authorize?: () => Promise<boolean> }) {
      if (disposed) {
        throw new Error("Desktop host bridge has been disposed");
      }
      if (options?.authorize && !(await options.authorize())) {
        throw new Error("Desktop host authorization is no longer valid");
      }
      if (disposed) {
        throw new Error("Desktop host bridge has been disposed");
      }
      return client.rpc(mountsDiscover, { forceRefresh, readOnly: true });
    },
    listMappingsReadOnly() {
      if (disposed) {
        return Promise.reject(new Error("Desktop host bridge has been disposed"));
      }
      return client.rpc(mappingList, { readOnly: true });
    },
    async listMappings(options?: { isStillValid?: () => boolean; authorize?: () => Promise<boolean> }) {
      if (disposed) {
        throw new Error("Desktop host bridge has been disposed");
      }
      const stillValid = (): boolean => !disposed && (options?.isStillValid ? options.isStillValid() : true);
      const stillAuthorized = async (): Promise<boolean> => {
        if (!stillValid()) return false;
        if (options?.authorize && !(await options.authorize())) return false;
        return stillValid();
      };
      if (!(await stillAuthorized())) {
        return { revision: "rev-0-empty", mappings: [] };
      }
      const selfId = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? null;
      const runSync = async () => {
        if (disposed) {
          throw new Error("Desktop host bridge has been disposed");
        }
        if (!(await stillAuthorized())) {
          return { revision: "rev-0-empty", mappings: [] };
        }
        let res = await client.rpc(mappingList, {});
        const effectiveId = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? selfId;
        if (!(await stillAuthorized())) {
          return effectiveId
            ? {
                revision: res.revision,
                mappings: mergeDaemonMappingsWithClientVisibility(effectiveId, res.mappings),
              }
            : res;
        }
        if (effectiveId) {
          const selectRpcReplaceIds = (
            fullReplaceIds: readonly string[],
            daemonRows: ReadonlyArray<{ id: string }>,
          ): string[] => {
            if (fullReplaceIds.length <= MAX_REPLACE_MAPPING_IDS) {
              return [...fullReplaceIds];
            }
            const daemonIds = new Set(daemonRows.map((row) => row.id));
            return fullReplaceIds.filter((id) => daemonIds.has(id));
          };
          const pendingIds = listUnsyncedClientMappingOpsForDesktop(effectiveId).map((op) => op.mapping.id);
          for (const itemId of pendingIds) {
            // Complete async authorization FIRST, then synchronously re-read the latest pending mapping &
            // replacement IDs immediately before dispatch so edits/removals during authorization never send stale writes!
            if (!(await stillAuthorized())) break;
            const latestOp = listUnsyncedClientMappingOpsForDesktop(effectiveId).find((op) => op.mapping.id === itemId);
            if (!latestOp) continue;
            const latestItem = latestOp.mapping;
            const latestReplaceIds = latestOp.replaceMappingIds.filter((id) => id && id !== itemId);
            const itemFp = mountMappingFingerprint(latestItem);
            const daemonMatchesLatest =
              res.mappings.some((existing) => existing.id === itemId && mountMappingFingerprint(existing) === itemFp) &&
              !latestReplaceIds.some((rid) => res.mappings.some((existing) => existing.id === rid));
            if (daemonMatchesLatest) {
              acknowledgeSyncedClientMappings(
                [{ id: itemId, fingerprint: itemFp, replaceMappingIds: latestReplaceIds, opGen: latestOp.opGen }],
                effectiveId,
              );
              continue;
            }
            const initialRpcReplaceIds = selectRpcReplaceIds(latestReplaceIds, res.mappings);
            if (initialRpcReplaceIds.length > MAX_REPLACE_MAPPING_IDS) {
              throw new Error(
                `Cannot sync mapping ${itemId}: ${initialRpcReplaceIds.length} live daemon replacement IDs exceed atomic limit (${MAX_REPLACE_MAPPING_IDS})`,
              );
            }
            let saved = await client
              .rpc(mappingSave, {
                expectedRevision: res.revision,
                mapping: { ...latestItem, desktopHostId: effectiveId },
                ...(initialRpcReplaceIds.length > 0 ? { replaceMappingIds: initialRpcReplaceIds } : {}),
              })
              .catch(() => null);
            let committedFp = itemFp;
            let committedReplaceIds = latestReplaceIds;
            let committedOpGen = latestOp.opGen;
            if (saved && saved.status === "conflict") {
              if (!(await stillAuthorized())) break;
              const refreshed = await client.rpc(mappingList, {}).catch(() => null);
              if (!refreshed) continue;
              res = refreshed;
              // Complete async authorization FIRST, then synchronously re-read latest pending edit & replacement IDs immediately before retry dispatch!
              if (!(await stillAuthorized())) break;
              const retryOp = listUnsyncedClientMappingOpsForDesktop(effectiveId).find(
                (op) => op.mapping.id === itemId,
              );
              if (!retryOp) continue;
              const retryItem = retryOp.mapping;
              committedFp = mountMappingFingerprint(retryItem);
              committedReplaceIds = retryOp.replaceMappingIds.filter((id) => id && id !== itemId);
              committedOpGen = retryOp.opGen;
              const daemonMatchesRetry =
                res.mappings.some(
                  (existing) => existing.id === itemId && mountMappingFingerprint(existing) === committedFp,
                ) && !committedReplaceIds.some((rid) => res.mappings.some((existing) => existing.id === rid));
              if (daemonMatchesRetry) {
                acknowledgeSyncedClientMappings(
                  [{ id: itemId, fingerprint: committedFp, replaceMappingIds: committedReplaceIds, opGen: committedOpGen }],
                  effectiveId,
                );
                continue;
              }
              const retryRpcReplaceIds = selectRpcReplaceIds(committedReplaceIds, res.mappings);
              if (retryRpcReplaceIds.length > MAX_REPLACE_MAPPING_IDS) {
                throw new Error(
                  `Cannot sync mapping ${itemId}: ${retryRpcReplaceIds.length} live daemon replacement IDs exceed atomic limit (${MAX_REPLACE_MAPPING_IDS})`,
                );
              }
              saved = await client
                .rpc(mappingSave, {
                  expectedRevision: res.revision,
                  mapping: { ...retryItem, desktopHostId: effectiveId },
                  ...(retryRpcReplaceIds.length > 0 ? { replaceMappingIds: retryRpcReplaceIds } : {}),
                })
                .catch(() => null);
            }
            if (saved && saved.status === "saved") {
              res = { revision: saved.revision, mappings: saved.mappings };
              acknowledgeSyncedClientMappings(
                [{ id: itemId, fingerprint: committedFp, replaceMappingIds: committedReplaceIds, opGen: committedOpGen }],
                effectiveId,
              );
            }
          }
          // Sync any pending offline deletions (including superseded IDs from promote-then-delete chains)
          // before mirroring daemon rows back into the client store!
          const pendingDeleteIds = listPendingClientDeletesForDesktop(effectiveId);
          for (const delId of pendingDeleteIds) {
            const initialDelGen = getPendingClientDeleteGeneration(delId, effectiveId);
            if (!res.mappings.some((existing) => existing.id === delId)) {
              if (initialDelGen !== null) {
                acknowledgeSyncedClientDeletes([delId], effectiveId, new Map([[delId, initialDelGen]]));
              }
              continue;
            }
            if (!(await stillAuthorized())) break;
            const preRpcDelGen = getPendingClientDeleteGeneration(delId, effectiveId);
            if (preRpcDelGen === null || !listPendingClientDeletesForDesktop(effectiveId).includes(delId)) continue;
            if (!res.mappings.some((existing) => existing.id === delId)) {
              acknowledgeSyncedClientDeletes([delId], effectiveId, new Map([[delId, preRpcDelGen]]));
              continue;
            }
            let ackGen = preRpcDelGen;
            let removed = await client
              .rpc(mappingRemove, { expectedRevision: res.revision, mappingId: delId })
              .catch(() => null);
            if (removed && removed.status === "conflict") {
              if (!(await stillAuthorized())) break;
              const refreshed = await client.rpc(mappingList, {}).catch(() => null);
              if (!refreshed) continue;
              res = refreshed;
              if (!(await stillAuthorized())) break;
              const retryDelGen = getPendingClientDeleteGeneration(delId, effectiveId);
              if (retryDelGen === null || !listPendingClientDeletesForDesktop(effectiveId).includes(delId)) continue;
              if (!res.mappings.some((existing) => existing.id === delId)) {
                acknowledgeSyncedClientDeletes([delId], effectiveId, new Map([[delId, retryDelGen]]));
                continue;
              }
              ackGen = retryDelGen;
              removed = await client
                .rpc(mappingRemove, { expectedRevision: res.revision, mappingId: delId })
                .catch(() => null);
            }
            if (removed && removed.status === "saved") {
              res = { revision: removed.revision, mappings: removed.mappings };
              acknowledgeSyncedClientDeletes([delId], effectiveId, new Map([[delId, ackGen]]));
            }
          }
          if (await stillAuthorized()) {
            mirrorDaemonMappingsToClient(effectiveId, res.mappings);
            return {
              revision: res.revision,
              mappings: readClientMappingsForDesktop(effectiveId).mappings,
            };
          }
          return {
            revision: res.revision,
            mappings: mergeDaemonMappingsWithClientVisibility(effectiveId, res.mappings),
          };
        }
        return res;
      };
      return selfId ? serializeDesktopMappingSync(selfId, runSync) : runSync();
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
      if (disposed) {
        throw new Error("Desktop host bridge has been disposed");
      }
      if (bridge.cachedInfo && !bridge.cachedInfo.capabilities.supportsNativeDesktopOpen) {
        throw new Error("Desktop host GUI session is no longer active");
      }
      const selfId = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? null;
      const replaceIds = (options?.replaceMappingIds ?? []).filter((id) => id && id !== mapping.id);
      if (replaceIds.length > MAX_REPLACE_MAPPING_IDS) {
        throw new Error(`Replacement mapping chain exceeds atomic limit (${MAX_REPLACE_MAPPING_IDS})`);
      }
      const runSave = async () => {
        if (disposed) {
          throw new Error("Desktop host bridge has been disposed");
        }
        if (bridge.cachedInfo && !bridge.cachedInfo.capabilities.supportsNativeDesktopOpen) {
          throw new Error("Desktop host GUI session is no longer active");
        }
        if (options?.isStillValid && !options.isStillValid()) {
          return { status: "conflict" as const, revision: expectedRevision, mappings: [], error: "Cancelled" };
        }
        if (options?.authorize && !(await options.authorize())) {
          return { status: "conflict" as const, revision: expectedRevision, mappings: [], error: "Cancelled" };
        }
        if (disposed || (options?.isStillValid && !options.isStillValid())) {
          return { status: "conflict" as const, revision: expectedRevision, mappings: [], error: "Cancelled" };
        }
        const preSaveDesktopId = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? selfId;
        const preSaveDeleteGen = preSaveDesktopId
          ? getPendingClientDeleteGeneration(mapping.id, preSaveDesktopId)
          : null;
        const preSaveUnsyncedOps = preSaveDesktopId ? listUnsyncedClientMappingOpsForDesktop(preSaveDesktopId) : [];
        const preSaveOwnPendingOp = preSaveUnsyncedOps.find((op) => op.mapping.id === mapping.id) ?? null;
        const preSaveOwnPendingFp = preSaveOwnPendingOp ? mountMappingFingerprint(preSaveOwnPendingOp.mapping) : null;
        const preReplaceOps = new Map<
          string,
          { fingerprint: string; replaceMappingIds: string[]; opGen: number }
        >();
        const effectiveReplaceSet = new Set<string>(replaceIds);
        if (preSaveOwnPendingOp) {
          for (const carriedId of preSaveOwnPendingOp.replaceMappingIds) {
            if (carriedId && carriedId !== mapping.id) {
              effectiveReplaceSet.add(carriedId);
            }
          }
        }
        if (preSaveDesktopId && replaceIds.length > 0) {
          for (const rid of replaceIds) {
            const pendingOp = preSaveUnsyncedOps.find((op) => op.mapping.id === rid);
            if (pendingOp) {
              preReplaceOps.set(rid, {
                fingerprint: mountMappingFingerprint(pendingOp.mapping),
                replaceMappingIds: pendingOp.replaceMappingIds,
                opGen: pendingOp.opGen,
              });
              for (const carriedId of pendingOp.replaceMappingIds) {
                if (carriedId && carriedId !== mapping.id) {
                  effectiveReplaceSet.add(carriedId);
                }
              }
            }
          }
        }
        const effectiveReplaceIds = [...effectiveReplaceSet];
        if (effectiveReplaceIds.length > MAX_REPLACE_MAPPING_IDS) {
          throw new Error(`Replacement mapping chain exceeds atomic limit (${MAX_REPLACE_MAPPING_IDS})`);
        }
        const res = await client.rpc(mappingSave, {
          expectedRevision,
          mapping,
          ...(effectiveReplaceIds.length > 0 ? { replaceMappingIds: effectiveReplaceIds } : {}),
        });
        const effectiveId = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? selfId;
        if (res.status === "saved") {
          if (effectiveId) {
            if (preSaveDeleteGen !== null) {
              acknowledgeSyncedClientDeletes([mapping.id], effectiveId, new Map([[mapping.id, preSaveDeleteGen]]));
            }
            if (preSaveOwnPendingOp && preSaveOwnPendingFp) {
              acknowledgeSyncedClientMappings(
                [
                  {
                    id: mapping.id,
                    fingerprint: preSaveOwnPendingFp,
                    replaceMappingIds: preSaveOwnPendingOp.replaceMappingIds,
                    opGen: preSaveOwnPendingOp.opGen,
                  },
                ],
                effectiveId,
              );
            }
            for (const [rid, op] of preReplaceOps.entries()) {
              clearRemovedClientMappingIfMatches(effectiveId, rid, op.fingerprint, {
                replaceMappingIds: op.replaceMappingIds,
                opGen: op.opGen,
              });
            }
            mirrorDaemonMappingsToClient(effectiveId, res.mappings);
            if (!disposed) notifyDesktopMappingsChanged(options?.originTag);
            return {
              ...res,
              mappings: readClientMappingsForDesktop(effectiveId).mappings,
            };
          }
          if (!disposed) notifyDesktopMappingsChanged(options?.originTag);
        } else if (effectiveId) {
          return {
            ...res,
            mappings: mergeDaemonMappingsWithClientVisibility(effectiveId, res.mappings),
          };
        }
        return res;
      };
      return selfId ? serializeDesktopMappingSync(selfId, runSave) : runSave();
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
      if (disposed) {
        throw new Error("Desktop host bridge has been disposed");
      }
      if (bridge.cachedInfo && !bridge.cachedInfo.capabilities.supportsNativeDesktopOpen) {
        throw new Error("Desktop host GUI session is no longer active");
      }
      const selfId = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? null;
      const suppressAuto = options?.suppressAutoMount !== false;
      const runRemove = async () => {
        if (disposed) {
          throw new Error("Desktop host bridge has been disposed");
        }
        if (bridge.cachedInfo && !bridge.cachedInfo.capabilities.supportsNativeDesktopOpen) {
          throw new Error("Desktop host GUI session is no longer active");
        }
        if (options?.isStillValid && !options.isStillValid()) {
          return { status: "conflict" as const, revision: expectedRevision, mappings: [], error: "Cancelled" };
        }
        if (options?.authorize && !(await options.authorize())) {
          return { status: "conflict" as const, revision: expectedRevision, mappings: [], error: "Cancelled" };
        }
        const before = await client.rpc(mappingList, { readOnly: true }).catch(() => null);
        if (disposed) {
          throw new Error("Desktop host bridge has been disposed");
        }
        if (bridge.cachedInfo && !bridge.cachedInfo.capabilities.supportsNativeDesktopOpen) {
          throw new Error("Desktop host GUI session is no longer active");
        }
        if (options?.isStillValid && !options.isStillValid()) {
          return { status: "conflict" as const, revision: expectedRevision, mappings: [], error: "Cancelled" };
        }
        if (options?.authorize && !(await options.authorize())) {
          return { status: "conflict" as const, revision: expectedRevision, mappings: [], error: "Cancelled" };
        }
        if (disposed || (options?.isStillValid && !options.isStillValid())) {
          return { status: "conflict" as const, revision: expectedRevision, mappings: [], error: "Cancelled" };
        }
        // Capture any pending client operation (fingerprint, replacement IDs, opGen) BEFORE deletion so we clear
        // ONLY that exact version on success (preventing resurrection while preserving any newer offline operation!).
        const preDeleteDesktopId = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? selfId;
        const preDeleteGen = preDeleteDesktopId
          ? getPendingClientDeleteGeneration(mappingId, preDeleteDesktopId)
          : null;
        const preDeletePendingOp = preDeleteDesktopId
          ? listUnsyncedClientMappingOpsForDesktop(preDeleteDesktopId).find((op) => op.mapping.id === mappingId) ?? null
          : null;
        const preDeletePendingFp = preDeletePendingOp ? mountMappingFingerprint(preDeletePendingOp.mapping) : null;
        const removed = before?.mappings.find((m) => m.id === mappingId);
        const res = await client.rpc(mappingRemove, { expectedRevision, mappingId });
        const effectiveId = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? selfId;
        if (res.status === "saved") {
          if (removed && suppressAuto) {
            suppressAutoMountKey(
              makeAutoMountSuppressKey(removed.remoteHostId, removed.mountIdentity, removed.localPrefix, effectiveId),
            );
            suppressAutoMountKey(
              makeAutoMountSuppressKey(removed.remoteHostId, null, removed.localPrefix, effectiveId),
            );
          }
          if (effectiveId) {
            if (preDeleteGen !== null) {
              acknowledgeSyncedClientDeletes([mappingId], effectiveId, new Map([[mappingId, preDeleteGen]]));
            }
            if (preDeletePendingOp && preDeletePendingFp) {
              clearRemovedClientMappingIfMatches(effectiveId, mappingId, preDeletePendingFp, {
                replaceMappingIds: preDeletePendingOp.replaceMappingIds,
                opGen: preDeletePendingOp.opGen,
              });
            }
            mirrorDaemonMappingsToClient(effectiveId, res.mappings);
            if (!disposed) notifyDesktopMappingsChanged(options?.originTag);
            return {
              ...res,
              mappings: readClientMappingsForDesktop(effectiveId).mappings,
            };
          }
          if (!disposed) notifyDesktopMappingsChanged(options?.originTag);
        } else if (effectiveId) {
          return {
            ...res,
            mappings: mergeDaemonMappingsWithClientVisibility(effectiveId, res.mappings),
          };
        }
        return res;
      };
      return selfId ? serializeDesktopMappingSync(selfId, runRemove) : runRemove();
    },
    stageClipboard(input) {
      if (disposed || (bridge.cachedInfo && !bridge.cachedInfo.capabilities.supportsNativeDesktopOpen)) {
        return Promise.resolve({
          status: "unavailable",
          items: [],
          skippedCount: 0,
          reason: "no_gui_session",
        });
      }
      return client.rpc(desktopClipboardStage, {
        ignoreIfTextEquals: input.ignoreIfTextEquals,
        allowText: input.allowText ?? false,
      });
    },
  };

  const unregisterBridge = registerDesktopHostBridge(bridge);
  // Warm desktop capabilities & connected host list immediately in background so first right-click is instant!
  void bridge.refreshInfo();

  function useBindBridgeIdentity(hostId: string, label: string) {
    if (!bridge.hostId && hostId) {
      boundHostId = hostId;
      bridge.hostId = hostId;
    }
    if (!bridge.label && label) {
      bridge.label = label;
    }
    useEffect(() => {
      boundHostId = hostId;
      bridge.hostId = hostId;
      bridge.label = label;
      if (!bridge.cachedInfo) {
        void bridge.refreshInfo();
      }
    }, [hostId, label]);
  }

  function BoundFilePortPanel(props: PluginWorkspacePanelProps) {
    useBindBridgeIdentity(props.host.id, props.host.label);
    const handleOpenComparePanel = useCallback(() => {
      client.openPanel(COMPARE_PANEL_ID, {
        workspaceId: props.workspaceId,
        location: "workspace",
      });
    }, [props.workspaceId]);
    return <FilePortPanel {...props} onOpenComparePanel={handleOpenComparePanel} />;
  }

  function BoundFolderComparePanel(props: PluginWorkspacePanelProps) {
    useBindBridgeIdentity(props.host.id, props.host.label);
    return <FolderComparePanel {...props} />;
  }

  function BoundSettingsScreen(props: PluginSurfaceProps) {
    useBindBridgeIdentity(props.host.id, props.host.label);
    return <SettingsScreen {...props} />;
  }

  const removers = [
    client.addWorkspacePanel({
      id: PANEL_ID,
      title: messages.message("app.panelTitle"),
      icon: FOLDER_ICON,
      locations: ["explorer", "workspace"],
      Component: BoundFilePortPanel,
    }),
    client.addWorkspacePanel({
      id: COMPARE_PANEL_ID,
      title: messages.message("app.editorTitle"),
      icon: "GitCompare",
      locations: ["workspace"],
      Component: BoundFolderComparePanel,
    }),
    client.addSettingsScreen({
      id: SETTINGS_ID,
      title: messages.message("app.settingsTitle"),
      icon: FOLDER_ICON,
      Component: BoundSettingsScreen,
    }),
    client.addCommandCenterItem({
      id: "open-folder-explorer",
      title: messages.message("app.openInExplorer"),
      icon: FOLDER_ICON,
      context: "workspace",
      keywords: [
        "folder",
        "file",
        "files",
        "explorer",
        "parent",
        "upload",
        "ssh",
        "finder",
        "terminal",
        "mount",
        "clipboard",
        "文件",
        "文件夹",
        "侧栏",
        "上级目录",
        "上传",
        "挂载",
        "剪切板",
      ],
      onSelect({ openPanel }) {
        openPanel(PANEL_ID, { location: "explorer" });
      },
    }),
  ];

  return async () => {
    disposed = true;
    unregisterBridge();
    if (boundHostId) {
      disposeHostTransferQueue(boundHostId);
      boundHostId = null;
    }
    for (const remove of removers) await remove();
  };
}
