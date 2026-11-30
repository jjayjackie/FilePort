import type {
  PluginClientContext,
  PluginIcon,
  PluginWorkspacePanelProps,
} from "@getpaseo/plugin/client";
import { useEffect } from "react";
import { SettingsScreen } from "./client/connections";
import filePortSvg from "./client/icons/file-port.svg";
import { messages } from "./client/messages";
import { FilePortPanel } from "./client/panel";
import { disposeHostTransferQueue } from "./client/transfers";
import {
  makeAutoMountSuppressKey,
  mirrorDaemonMappingsToClient,
  notifyDesktopMappingsChanged,
  registerDesktopHostBridge,
  suppressAutoMountKey,
  takeUnsyncedClientMappingsForDesktop,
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
const SETTINGS_ID = "settings";

export const FILE_PORT_ICON: PluginIcon = { svg: filePortSvg };

/**
 * Registers FilePort in Paseo with zero pairing and zero custom editor clutter:
 * - Explorer & Workspace File Browser panel (`locations: ["explorer", "workspace"]`) opening files
 *   directly into Paseo's native multi-tab file editor/viewer
 * - Settings screen for host policies and optional SSH mount overrides
 * - Command Center entry to open FilePort directly inside Explorer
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
      async dirList(session, dir, cursor) {
        const res = await client.rpc(dirList, {
          session,
          dir,
          cursor,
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
      async trashPut(session, entries, op) {
        const res = await client.rpc(trashPut, { session, entries, op });
        return { pending: res.pending, conflicts: res.conflicts };
      },
      async opStatus(session, op) {
        const res = await client.rpc(opStatus, { session, op });
        return { found: res.found, receipt: res.receipt ? { status: res.receipt.status } : undefined };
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
        const pending = takeUnsyncedClientMappingsForDesktop(selfId);
        for (const item of pending) {
          if (res.mappings.some((existing) => existing.id === item.id)) continue;
          const saved = await client
            .rpc(mappingSave, {
              expectedRevision: res.revision,
              mapping: { ...item, desktopHostId: selfId },
            })
            .catch(() => null);
          if (saved && saved.status === "saved") {
            res = { revision: saved.revision, mappings: saved.mappings };
          }
        }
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
    return <FilePortPanel {...props} />;
  }

  const removers = [
    client.addWorkspacePanel({
      id: PANEL_ID,
      title: messages.message("app.panelTitle"),
      icon: FILE_PORT_ICON,
      locations: ["explorer", "workspace"],
      Component: BoundFilePortPanel,
    }),
    client.addSettingsScreen({
      id: SETTINGS_ID,
      title: messages.message("app.settingsTitle"),
      icon: FILE_PORT_ICON,
      Component: SettingsScreen,
    }),
    client.addCommandCenterItem({
      id: "open-file-port-explorer",
      title: messages.message("app.openInExplorer"),
      icon: FILE_PORT_ICON,
      context: "workspace",
      keywords: [
        "file",
        "files",
        "explorer",
        "parent",
        "upload",
        "ssh",
        "finder",
        "terminal",
        "mount",
        "文件",
        "侧栏",
        "上级目录",
        "上传",
        "挂载",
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
