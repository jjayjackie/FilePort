import type {
  PluginClientContext,
  PluginIcon,
  PluginWorkspacePanelProps,
} from "@getpaseo/plugin/client";
import { useCallback, useEffect } from "react";
import { SettingsScreen } from "./client/connections";
import { FilePortEditorPanel } from "./client/editor";
import filePortSvg from "./client/icons/file-port.svg";
import { messages } from "./client/messages";
import { FilePortPanel } from "./client/panel";
import { disposeHostTransferQueue } from "./client/transfers";
import {
  registerDesktopHostBridge,
  type DesktopInfoSnapshot,
  type RegisteredDesktopHostBridge,
} from "./client/web";
import {
  desktopExecute,
  desktopInfo,
  mappingList,
  mappingSave,
  mountsDiscover,
} from "./shared/contracts";

const PANEL_ID = "browser";
const EDITOR_PANEL_ID = "editor";
const SETTINGS_ID = "settings";

export const FILE_PORT_ICON: PluginIcon = { svg: filePortSvg };

/**
 * Registers FilePort in Paseo with zero pairing and zero screen hijacking:
 * - Explorer & Workspace File Browser panel (`locations: ["explorer", "workspace"]`)
 * - Direct Side Editor & Diff panel (`locations: ["workspace"]`) for 1-click file opening & compare
 * - Settings screen for host policies and optional SSH mount overrides
 * - Command Center entry to open FilePort directly inside Explorer
 * - Live zero-pairing in-window Desktop RPC Bridge so remote SSH workspaces invoke local Finder /
 *   File Explorer / Default App / Native Terminal immediately in 1 click without switching screens!
 */
export default function contribute(client: PluginClientContext) {
  let boundHostId: string | null = null;
  const bridgeKey = `fp-${Math.random().toString(36).slice(2)}-${Date.now()}`;

  const bridge: RegisteredDesktopHostBridge = {
    key: bridgeKey,
    cachedInfo: null,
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
    listMappings() {
      return client.rpc(mappingList, {});
    },
    saveMapping(expectedRevision, mapping) {
      return client.rpc(mappingSave, { expectedRevision, mapping });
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
    const openSideEditor = useCallback(() => {
      client.openPanel(EDITOR_PANEL_ID, {
        workspaceId: props.workspaceId,
        location: "workspace",
      });
    }, [props.workspaceId]);
    return <FilePortPanel {...props} openSideEditor={openSideEditor} />;
  }

  function BoundFilePortEditorPanel(props: PluginWorkspacePanelProps) {
    useBindBridgeIdentity(props.host.id, props.host.label);
    return <FilePortEditorPanel {...props} />;
  }

  const removers = [
    client.addWorkspacePanel({
      id: PANEL_ID,
      title: messages.message("app.panelTitle"),
      icon: FILE_PORT_ICON,
      locations: ["explorer", "workspace"],
      Component: BoundFilePortPanel,
    }),
    client.addWorkspacePanel({
      id: EDITOR_PANEL_ID,
      title: messages.message("app.editorTitle"),
      icon: "FileCode2",
      locations: ["workspace"],
      Component: BoundFilePortEditorPanel,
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
