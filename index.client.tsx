import type {
  PluginClientContext,
  PluginIcon,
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
  acknowledgeSyncedClientMappings,
  listUnsyncedClientMappingsForDesktop,
  makeAutoMountSuppressKey,
  mirrorDaemonMappingsToClient,
  mountMappingFingerprint,
  notifyDesktopMappingsChanged,
  registerDesktopHostBridge,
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
    async refreshInfo(): Promise<DesktopInfoSnapshot | null> {
      try {
        const info = await client.rpc(desktopInfo, {});
        bridge.cachedInfo = info;
        if (!bridge.hostId && info.selfServerId) {
          bridge.hostId = info.selfServerId;
        }
        if (info.capabilities.supportsNativeDesktopOpen) {
          void bridge.discoverMounts(false).catch(() => {});
        }
        return info;
      } catch {
        return bridge.cachedInfo;
      }
    },
    executeDesktop(input) {
      return client.rpc(desktopExecute, {
        mode: input.mode ?? "remote_mount",
        localSession: input.localSession,
        localTargetCap: input.localTargetCap,
        remoteHostId: input.remoteHostId,
        remoteHostName: input.remoteHostName,
        remoteHomePath: input.remoteHomePath,
        sshTargetHint: input.sshTargetHint,
        remotePath: input.remotePath,
        remoteParentDir: input.remoteParentDir,
        remoteFlavor: input.remoteFlavor ?? "posix",
        remoteShellFlavor: input.remoteShellFlavor,
        action: input.action,
        preferredMappingId: input.preferredMappingId,
        preferredLocalPath: input.preferredLocalPath,
        terminalId: input.terminalId,
      });
    },
    discoverMounts(forceRefresh = false) {
      return client.rpc(mountsDiscover, { forceRefresh });
    },
    async listMappings() {
      let res = await client.rpc(mappingList, {});
      const selfId = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? null;
      if (selfId) {
        const pending = listUnsyncedClientMappingsForDesktop(selfId);
        const synced: Array<{ id: string; fingerprint: string }> = [];
        for (const item of pending) {
          const itemFp = mountMappingFingerprint(item);
          if (res.mappings.some((existing) => existing.id === item.id && mountMappingFingerprint(existing) === itemFp)) {
            synced.push({ id: item.id, fingerprint: itemFp });
            continue;
          }
          let saved = await client
            .rpc(mappingSave, {
              expectedRevision: res.revision,
              mapping: { ...item, desktopHostId: selfId },
            })
            .catch(() => null);
          if (saved && saved.status === "conflict") {
            const refreshed = await client.rpc(mappingList, {}).catch(() => null);
            if (refreshed) {
              res = refreshed;
              if (
                res.mappings.some(
                  (existing) => existing.id === item.id && mountMappingFingerprint(existing) === itemFp,
                )
              ) {
                synced.push({ id: item.id, fingerprint: itemFp });
                continue;
              }
              saved = await client
                .rpc(mappingSave, {
                  expectedRevision: res.revision,
                  mapping: { ...item, desktopHostId: selfId },
                })
                .catch(() => null);
            }
          }
          if (saved && saved.status === "saved") {
            res = { revision: saved.revision, mappings: saved.mappings };
            synced.push({ id: item.id, fingerprint: itemFp });
          }
        }
        acknowledgeSyncedClientMappings(synced);
        mirrorDaemonMappingsToClient(selfId, res.mappings);
      }
      return res;
    },
    async saveMapping(expectedRevision, mapping) {
      const res = await client.rpc(mappingSave, { expectedRevision, mapping });
      if (res.status === "saved") {
        const selfId = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? null;
        if (selfId) mirrorDaemonMappingsToClient(selfId, res.mappings);
        notifyDesktopMappingsChanged();
      }
      return res;
    },
    async removeMapping(expectedRevision, mappingId) {
      const before = await client.rpc(mappingList, {}).catch(() => null);
      const removed = before?.mappings.find((m) => m.id === mappingId);
      const res = await client.rpc(mappingRemove, { expectedRevision, mappingId });
      if (res.status === "saved") {
        if (removed) {
          suppressAutoMountKey(
            makeAutoMountSuppressKey(removed.remoteHostId, removed.mountIdentity, removed.localPrefix),
          );
          suppressAutoMountKey(makeAutoMountSuppressKey(removed.remoteHostId, null, removed.localPrefix));
        }
        const selfId = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? null;
        if (selfId) mirrorDaemonMappingsToClient(selfId, res.mappings);
        notifyDesktopMappingsChanged();
      }
      return res;
    },
    stageClipboard(input) {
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
      Component: SettingsScreen,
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
    unregisterBridge();
    if (boundHostId) {
      disposeHostTransferQueue(boundHostId);
      boundHostId = null;
    }
    for (const remove of removers) await remove();
  };
}
