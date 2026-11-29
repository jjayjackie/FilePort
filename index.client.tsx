import type {
  PluginClientContext,
  PluginIcon,
  PluginOpenScreenInput,
  PluginSidebarItemProps,
  PluginWorkspacePanelProps,
} from "@getpaseo/plugin/client";
import { SidebarRow } from "@getpaseo/plugin/client/ui";
import { useEffect } from "react";
import { desktopOpen, desktopResolve } from "./shared/contracts";
import { ConnectionsScreen, SettingsScreen } from "./client/connections";
import filePortSvg from "./client/icons/file-port.svg";
import { messages } from "./client/messages";
import { FilePortPanel } from "./client/panel";
import { disposeHostTransferQueue } from "./client/transfers";
import { createDesktopProof, registerLocalDesktopReceiver, type DesktopHandoffRequest } from "./client/web";

const CONNECTIONS_SCREEN_ID = "connections";
const PANEL_ID = "browser";
const SETTINGS_ID = "settings";

export const FILE_PORT_ICON: PluginIcon = { svg: filePortSvg };

/**
 * Registers FilePort in Paseo:
 * - Workspace & Explorer sidebar panel (`locations: ["explorer", "workspace"]`)
 * - Global Connections screen & sidebar row for desktop pairing and SSH mount mappings
 * - Settings screen for host policies and device preferences
 * - Command Center entries to open FilePort directly inside Explorer or open Connections
 */
export default function contribute(client: PluginClientContext) {
  let activeHostId: string | null = null;
  let unregisterReceiver: (() => void) | null = null;

  const openScreenStable = (input: PluginOpenScreenInput) => client.openScreen(input);

  function ensureLocalReceiverRegistered(hostId: string) {
    if (activeHostId === hostId && unregisterReceiver) return;
    unregisterReceiver?.();
    activeHostId = hostId;
    unregisterReceiver = registerLocalDesktopReceiver(hostId, async (req: DesktopHandoffRequest) => {
      const resolveProof = createDesktopProof(hostId, "desktop.resolve");
      if (!resolveProof) {
        return { accepted: true, status: "prompted", message: "Local desktop host is not paired yet" };
      }
      try {
        const resolved = await client.rpc(desktopResolve, {
          proof: resolveProof,
          desktopHostId: hostId,
          remoteHostId: req.remoteHostId,
          remoteHostName: req.remoteHostName,
          remotePath: req.remotePath,
          remoteFlavor: req.remoteFlavor,
          entryKind: req.entryKind,
          action: req.action,
        });
        if (resolved.status === "matched" && resolved.actionToken) {
          const openProof = createDesktopProof(hostId, "desktop.open");
          if (!openProof) return { accepted: false, status: "rejected" };
          const opened = await client.rpc(desktopOpen, {
            proof: openProof,
            actionToken: resolved.actionToken,
          });
          return {
            accepted: true,
            launched: opened.launched,
            status: "launched",
            message: `${opened.targetLabel}: ${opened.detail ?? req.remotePath}`,
          };
        }
        return {
          accepted: true,
          status: "prompted",
          message: resolved.reason ?? "Requires mapping selection",
        };
      } catch (error) {
        return {
          accepted: false,
          status: "unavailable",
          message: error instanceof Error ? error.message : String(error),
        };
      }
    });
  }

  function SidebarItem({ host, currentScreen, openScreen }: PluginSidebarItemProps) {
    useEffect(() => {
      ensureLocalReceiverRegistered(host.id);
    }, [host.id]);
    return (
      <SidebarRow
        icon={FILE_PORT_ICON}
        active={currentScreen?.screenId === CONNECTIONS_SCREEN_ID}
        onPress={() => openScreen({ screenId: CONNECTIONS_SCREEN_ID })}
      />
    );
  }

  function BoundFilePortPanel(props: PluginWorkspacePanelProps) {
    useEffect(() => {
      ensureLocalReceiverRegistered(props.host.id);
    }, [props.host.id]);
    return <FilePortPanel {...props} openScreen={openScreenStable} />;
  }

  const removers = [
    client.addWorkspacePanel({
      id: PANEL_ID,
      title: messages.message("app.panelTitle"),
      icon: FILE_PORT_ICON,
      locations: ["explorer", "workspace"],
      Component: BoundFilePortPanel,
    }),
    client.addScreen({
      id: CONNECTIONS_SCREEN_ID,
      title: messages.message("app.connectionsTitle"),
      Component: ConnectionsScreen,
    }),
    client.addSidebarHeaderItem({
      id: "file-port-connections",
      title: messages.message("app.sidebarConnections"),
      Component: SidebarItem,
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
    client.addCommandCenterItem({
      id: "open-file-port-connections",
      title: messages.message("app.openConnections"),
      icon: "HardDrive",
      context: "global",
      keywords: ["fileport", "mount", "sshfs", "finder", "explorer", "terminal", "pairing", "挂载", "配对"],
      onSelect({ openScreen }) {
        openScreen({ screenId: CONNECTIONS_SCREEN_ID });
      },
    }),
  ];

  return async () => {
    unregisterReceiver?.();
    unregisterReceiver = null;
    if (activeHostId) {
      disposeHostTransferQueue(activeHostId);
      activeHostId = null;
    }
    for (const remove of removers) await remove();
  };
}
