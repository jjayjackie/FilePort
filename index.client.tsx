import type {
  PluginClientContext,
  PluginIcon,
  PluginOpenScreenInput,
  PluginScreenProps,
  PluginSidebarItemProps,
  PluginWorkspacePanelProps,
} from "@getpaseo/plugin/client";
import { useSettings } from "@getpaseo/plugin/client";
import { SidebarRow } from "@getpaseo/plugin/client/ui";
import { useEffect } from "react";
import { ConnectionsScreen, SettingsScreen } from "./client/connections";
import filePortSvg from "./client/icons/file-port.svg";
import { messages } from "./client/messages";
import { FilePortPanel } from "./client/panel";
import { disposeHostTransferQueue } from "./client/transfers";
import {
  peekPendingHandoffRequest,
  registerLocalDesktopReceiver,
  type DesktopHandoffRequest,
} from "./client/web";
import { deviceSettingsDefinition } from "./shared/schemas";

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
 * - Prompt-only same-window handoff receiver on L (NEVER auto-launches or discloses local paths to R)
 */
export default function contribute(client: PluginClientContext) {
  let activeHostId: string | null = null;
  let unregisterReceiver: (() => void) | null = null;
  // Fail-closed until device settings affirmatively report ready with enableSameWindowHandoff === true.
  let sameWindowHandoffEnabled = false;

  const openScreenStable = (input: PluginOpenScreenInput) => client.openScreen(input);

  function ensureLocalReceiverRegistered(hostId: string) {
    if (activeHostId === hostId && unregisterReceiver) return;
    unregisterReceiver?.();
    activeHostId = hostId;
    unregisterReceiver = registerLocalDesktopReceiver(hostId, async (req: DesktopHandoffRequest) => {
      // Enforce the device's same-window handoff consent preference strictly AT the receiver!
      if (!sameWindowHandoffEnabled) {
        return {
          accepted: false,
          status: "rejected",
          message: "Same-window desktop handoff is disabled on this device",
        };
      }
      // Verify the request exists in the pending handoff queue, targets this host L, and has not expired.
      const pending = peekPendingHandoffRequest(req.requestId);
      if (!pending || pending.desktopHostId !== hostId || Date.now() > pending.expiresAtMs) {
        return {
          accepted: false,
          status: "rejected",
          message: "Desktop handoff request is invalid or expired",
        };
      }
      // Prompt-only on L: open L's Connections confirmation screen so the user inspects origin,
      // action, and resolved destination on L and gives a fresh local confirmation click.
      // NEVER auto-launch and NEVER return local paths or SSH commands to the originating host R!
      client.openScreen({
        screenId: CONNECTIONS_SCREEN_ID,
        params: { req: pending.requestId },
      });
      return {
        accepted: true,
        status: "prompted",
      };
    });
  }

  function useSyncDesktopReceiver(hostId: string) {
    const devicePrefs = useSettings(deviceSettingsDefinition);
    const handoffAllowed =
      devicePrefs.status === "ready" && devicePrefs.values.enableSameWindowHandoff === true;
    useEffect(() => {
      sameWindowHandoffEnabled = handoffAllowed;
    }, [handoffAllowed]);
    useEffect(() => {
      ensureLocalReceiverRegistered(hostId);
    }, [hostId]);
  }

  function SidebarItem({ host, currentScreen, openScreen }: PluginSidebarItemProps) {
    useSyncDesktopReceiver(host.id);
    return (
      <SidebarRow
        icon={FILE_PORT_ICON}
        active={currentScreen?.screenId === CONNECTIONS_SCREEN_ID}
        onPress={() => openScreen({ screenId: CONNECTIONS_SCREEN_ID })}
      />
    );
  }

  function BoundFilePortPanel(props: PluginWorkspacePanelProps) {
    useSyncDesktopReceiver(props.host.id);
    return <FilePortPanel {...props} openScreen={openScreenStable} />;
  }

  function BoundConnectionsScreen(props: PluginScreenProps) {
    useSyncDesktopReceiver(props.host.id);
    return <ConnectionsScreen {...props} />;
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
      Component: BoundConnectionsScreen,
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
    sameWindowHandoffEnabled = false;
    unregisterReceiver?.();
    unregisterReceiver = null;
    if (activeHostId) {
      disposeHostTransferQueue(activeHostId);
      activeHostId = null;
    }
    for (const remove of removers) await remove();
  };
}
