import {
  useHosts,
  useRpc,
  useSettings,
  useTranslation,
  type PluginSurfaceProps,
} from "@getpaseo/plugin/client";
import {
  Modal,
  ScrollView,
  SettingsCard,
  SettingsRow,
  SettingsSection,
  SettingsSelect,
  SettingsSwitch,
  TextInput,
  useToast,
} from "@getpaseo/plugin/client/ui";
import { useCallback, useEffect, useRef, useState } from "react";
import { Text, View } from "react-native";
import {
  desktopInfo,
  mappingList,
  mappingRemove,
  mappingSave,
  mountsDiscover,
} from "../shared/contracts";
import { inferBestRemotePrefixForMount, parseSshTargetHint } from "../shared/mount-parsers";
import {
  deviceSettingsDefinition,
  hostSettingsDefinition,
  type DiscoveredMount,
  type MountMapping,
  type MountProtocol,
  type PlatformFlavor,
  type RemoteShellFlavor,
} from "../shared/schemas";
import { randomUuidClient } from "./crypto";
import { autoMaterializeMountMappings, resolveUnifiedDesktopBridge } from "./local-desktop";
import { messages } from "./messages";
import { Badge, Banner, Button, Divider, useText } from "./ui";
import {
  readHostCapabilitiesMeta,
  rememberHostCapabilitiesMeta,
  subscribeDesktopMappingsChanged,
  type RegisteredDesktopHostBridge,
} from "./web";

function normalizeLocalPrefixForMatch(value: string): string {
  const trimmed = value.trim().replaceAll("\\", "/");
  const stripped = trimmed.replace(/\/+$/, "");
  if (/^[a-zA-Z]:$/.test(stripped)) return `${stripped.toLowerCase()}/`;
  if (/^[a-zA-Z]:\//.test(stripped)) return stripped.toLowerCase();
  return stripped.length > 0 ? stripped : "/";
}

function findCoveringDiscoveredMount(localPrefix: string, mounts: DiscoveredMount[]): DiscoveredMount | null {
  const normTarget = normalizeLocalPrefixForMatch(localPrefix);
  if (!normTarget) return null;
  let best: { mount: DiscoveredMount; len: number } | null = null;
  for (const m of mounts) {
    if (!m.localMountpoint) continue;
    const normMount = normalizeLocalPrefixForMatch(m.localMountpoint);
    const mountBase = normMount.endsWith("/") ? normMount : `${normMount}/`;
    const matches = normTarget === normMount || normTarget.startsWith(mountBase);
    if (matches && (!best || normMount.length > best.len)) {
      best = { mount: m, len: normMount.length };
    }
  }
  return best?.mount ?? null;
}

/**
 * Compact inline quick-bind modal shown inside FilePort Explorer when an SSH host has no
 * matching local mount, when a saved mapping points to an offline/missing folder, or when
 * the user clicks "Configure Local Mount…" from the sidebar to edit/remove a saved mapping.
 */
export function QuickMountBindModal({
  theme,
  open,
  desktopBridge,
  remoteHostId,
  remoteHostLabel,
  remotePrefix,
  remoteFlavor,
  remoteHomePath,
  workspaceRootPath,
  remoteHostName,
  sshTargetHint,
  hasPendingAction = true,
  onBound,
  onClose,
}: {
  theme: PluginSurfaceProps["theme"];
  open: boolean;
  desktopBridge: RegisteredDesktopHostBridge | null;
  remoteHostId: string;
  remoteHostLabel: string;
  remotePrefix: string;
  remoteFlavor: PlatformFlavor;
  remoteHomePath?: string | null;
  workspaceRootPath?: string | null;
  remoteHostName?: string | null;
  sshTargetHint?: string;
  hasPendingAction?: boolean;
  onBound(): void;
  onClose(): void;
}) {
  const { t } = useTranslation(messages);
  const toast = useToast();
  const tx = useText(theme);
  const c = theme.colors;

  const [mounts, setMounts] = useState<DiscoveredMount[]>([]);
  const [hostMappings, setHostMappings] = useState<MountMapping[]>([]);
  const [editingMappingId, setEditingMappingId] = useState<string | null>(null);
  const [localPrefix, setLocalPrefix] = useState("");
  const [prefixInput, setPrefixInput] = useState(remotePrefix || "/");
  const [selectedMount, setSelectedMount] = useState<DiscoveredMount | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const initializedForOpenRef = useRef(false);

  const parsedSshHint = parseSshTargetHint(sshTargetHint);

  const loadModalState = useCallback(
    async (forceMountScan: boolean, prefillFromExisting: boolean) => {
      if (!desktopBridge) return;
      setLoading(true);
      try {
        if (prefillFromExisting) {
          await autoMaterializeMountMappings({
            bridge: desktopBridge,
            remoteHostId,
            remoteHostLabel,
            remoteHomePath,
            workspaceRootPath,
            sampleRemotePath: remotePrefix,
            remoteHostName,
            sshTargetHint,
            remoteFlavor,
          }).catch(() => null);
        }
        const [mountsRes, mapRes] = await Promise.all([
          desktopBridge.discoverMounts(forceMountScan).catch(() => ({ mounts: [] as DiscoveredMount[] })),
          desktopBridge.listMappings().catch(() => ({ revision: "rev-0-empty", mappings: [] as MountMapping[] })),
        ]);
        const forHost = mapRes.mappings.filter((m) => m.remoteHostId === remoteHostId);
        setMounts(mountsRes.mounts);
        setHostMappings(forHost);
        if (prefillFromExisting) {
          if (forHost.length > 0) {
            const first = forHost[0];
            setEditingMappingId(first.id);
            setPrefixInput(first.remotePrefix);
            setLocalPrefix(first.localPrefix);
            setSelectedMount(
              mountsRes.mounts.find((m) => m.mountId === first.mountIdentity) ?? null,
            );
          } else if (mountsRes.mounts.length === 1 && mountsRes.mounts[0].localMountpoint) {
            const single = mountsRes.mounts[0];
            const inferred = inferBestRemotePrefixForMount(single, {
              remotePath: remotePrefix,
              workspaceRootPath,
              remoteHomePath,
              sshUser: parseSshTargetHint(sshTargetHint)?.user ?? single.remoteUser,
              remoteFlavor,
            });
            setEditingMappingId(null);
            setSelectedMount(single);
            setLocalPrefix(single.localMountpoint ?? "");
            setPrefixInput(inferred ?? remotePrefix ?? "/");
          } else {
            setEditingMappingId(null);
            setPrefixInput(remotePrefix || "/");
            setLocalPrefix("");
            setSelectedMount(null);
          }
        }
      } finally {
        setLoading(false);
      }
    },
    [
      desktopBridge,
      remoteFlavor,
      remoteHomePath,
      remoteHostId,
      remoteHostLabel,
      remoteHostName,
      remotePrefix,
      sshTargetHint,
      workspaceRootPath,
    ],
  );

  useEffect(() => {
    if (!open) {
      initializedForOpenRef.current = false;
      return;
    }
    if (!desktopBridge) return;
    const shouldPrefill = !initializedForOpenRef.current;
    initializedForOpenRef.current = true;
    void loadModalState(true, shouldPrefill);
  }, [desktopBridge, loadModalState, open]);

  useEffect(() => {
    if (!open || !desktopBridge) return;
    return subscribeDesktopMappingsChanged(() => {
      void loadModalState(false, false);
    });
  }, [desktopBridge, loadModalState, open]);

  const handleSave = async () => {
    if (!desktopBridge || !localPrefix.trim() || !prefixInput.trim()) return;
    setSaving(true);
    try {
      const current = await desktopBridge.listMappings();
      const trimmedPrefix = prefixInput.trim();
      const trimmedLocal = localPrefix.trim();
      const effectiveMount = selectedMount ?? findCoveringDiscoveredMount(trimmedLocal, mounts);
      const matchedExisting = editingMappingId
        ? current.mappings.find((m) => m.id === editingMappingId)
        : current.mappings.find(
            (m) => m.remoteHostId === remoteHostId && m.remotePrefix.trim() === trimmedPrefix,
          );
      const proto: MountProtocol = effectiveMount?.protocol ?? matchedExisting?.protocol ?? "sshfs";
      const isSshProto = proto === "sshfs" || proto === "sftp" || proto === "fuse-t";
      const mapping: MountMapping = {
        id: matchedExisting?.id ?? `map-${randomUuidClient().slice(0, 12)}`,
        desktopHostId: desktopBridge.hostId ?? desktopBridge.cachedInfo?.selfServerId ?? "local",
        remoteHostId,
        remoteHostLabel,
        remotePrefix: trimmedPrefix,
        remoteFlavor,
        remoteShellFlavor:
          matchedExisting?.remoteShellFlavor ?? (remoteFlavor === "posix" ? "posix" : "unknown"),
        localPrefix: trimmedLocal,
        protocol: proto,
        mountIdentity: effectiveMount?.mountId ?? matchedExisting?.mountIdentity ?? null,
        sshHost: effectiveMount?.remoteHost ?? matchedExisting?.sshHost ?? null,
        sshUser: effectiveMount?.remoteUser ?? matchedExisting?.sshUser ?? null,
        sshPort: isSshProto ? (effectiveMount?.remotePort ?? matchedExisting?.sshPort ?? 22) : null,
        enabled: true,
      };
      const res = await desktopBridge.saveMapping(current.revision, mapping);
      if (res.status === "saved") {
        setHostMappings(res.mappings.filter((m) => m.remoteHostId === remoteHostId));
        toast.show(t("settings.saved"), { variant: "success" });
        onBound();
      } else {
        toast.error(res.error ?? t("common.revisionConflict"));
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setSaving(false);
    }
  };

  const handleRemove = async (mappingId: string) => {
    if (!desktopBridge) return;
    setSaving(true);
    try {
      const current = await desktopBridge.listMappings();
      const res = await desktopBridge.removeMapping(current.revision, mappingId);
      if (res.status === "saved") {
        const nextForHost = res.mappings.filter((m) => m.remoteHostId === remoteHostId);
        setHostMappings(nextForHost);
        if (editingMappingId === mappingId) {
          setEditingMappingId(null);
          setPrefixInput(remotePrefix || "/");
          setLocalPrefix("");
          setSelectedMount(null);
        }
        toast.show(t("settings.saved"), { variant: "success" });
      } else {
        toast.error(res.error ?? t("common.revisionConflict"));
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setSaving(false);
    }
  };

  const desktopLabel =
    desktopBridge?.label ?? desktopBridge?.cachedInfo?.capabilities.hostname ?? desktopBridge?.hostId ?? null;

  return (
    <Modal title={t("connections.quickBindTitle")} open={open} onOpenChange={(next) => !next && onClose()}>
      <Modal.Content>
        <View style={{ gap: 10 }}>
          <Text style={tx.muted}>
            {t(hostMappings.length > 0 ? "connections.quickBindMatchedHint" : "connections.quickBindHint", {
              host: remoteHostLabel,
            })}
          </Text>
          {desktopLabel ? (
            <View style={{ flexDirection: "row" }}>
              <Badge theme={theme} label={t("connections.activeDesktopHost", { host: desktopLabel })} />
            </View>
          ) : null}

          {hostMappings.length > 0 ? (
            <View style={{ gap: 6 }}>
              <Text style={tx.microLabel}>{t("connections.savedMappingsSection")}</Text>
              {hostMappings.map((m) => (
                <View
                  key={m.id}
                  style={{
                    flexDirection: "row",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    padding: 8,
                    borderWidth: 1,
                    borderColor: editingMappingId === m.id ? c.accent : c.border,
                    borderRadius: 5,
                    backgroundColor: c.surface1,
                  }}
                >
                  <View style={{ flex: 1, gap: 3 }}>
                    <Text numberOfLines={1} style={tx.mono}>
                      {m.remotePrefix} → {m.localPrefix}
                    </Text>
                    <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                      <Text numberOfLines={1} style={tx.muted}>
                        {m.protocol.toUpperCase()}
                      </Text>
                      {m.id.startsWith("map-auto-") ? (
                        <Badge theme={theme} label={t("connections.autoBadge")} />
                      ) : null}
                    </View>
                  </View>
                  <View style={{ flexDirection: "row", gap: 6 }}>
                    <Button
                      theme={theme}
                      label={t("connections.editMapping")}
                      compact
                      variant={editingMappingId === m.id ? "primary" : "secondary"}
                      onPress={() => {
                        setEditingMappingId(m.id);
                        setPrefixInput(m.remotePrefix);
                        setLocalPrefix(m.localPrefix);
                        setSelectedMount(mounts.find((d) => d.mountId === m.mountIdentity) ?? null);
                      }}
                    />
                    <Button
                      theme={theme}
                      label={t("connections.removeMapping")}
                      compact
                      variant="danger"
                      disabled={saving}
                      onPress={() => void handleRemove(m.id)}
                    />
                  </View>
                </View>
              ))}
              <Divider theme={theme} />
            </View>
          ) : null}

          {loading ? (
            <Text style={tx.muted}>{t("common.loading")}</Text>
          ) : mounts.length > 0 ? (
            <View style={{ gap: 6 }}>
              <Text style={tx.microLabel}>{t("connections.mountsSection")}</Text>
              {mounts.map((m) => {
                const inferred = inferBestRemotePrefixForMount(m, {
                  remotePath: remotePrefix,
                  workspaceRootPath,
                  remoteHomePath,
                  sshUser: parsedSshHint?.user ?? m.remoteUser,
                  remoteFlavor,
                });
                const isAlreadyBound = hostMappings.some(
                  (hm) =>
                    hm.mountIdentity === m.mountId ||
                    (m.localMountpoint &&
                      normalizeLocalPrefixForMatch(hm.localPrefix) === normalizeLocalPrefixForMatch(m.localMountpoint)),
                );
                return (
                  <View
                    key={m.mountId}
                    style={{
                      flexDirection: "row",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      padding: 8,
                      borderWidth: 1,
                      borderColor: selectedMount?.mountId === m.mountId ? c.accent : c.border,
                      borderRadius: 5,
                      backgroundColor: c.surface1,
                    }}
                  >
                    <View style={{ flex: 1, gap: 2 }}>
                      <Text numberOfLines={1} style={tx.mono}>
                        {m.localMountpoint ?? m.remoteUri ?? m.mountId}
                      </Text>
                      <Text numberOfLines={1} style={tx.muted}>
                        {m.protocol.toUpperCase()}
                        {m.remoteHost ? ` · ${m.remoteHost}` : ""}
                        {m.remotePrefix ? `:${m.remotePrefix}` : ""}
                        {inferred && inferred !== m.remotePrefix ? ` → ${inferred}` : ""}
                      </Text>
                    </View>
                    <Button
                      theme={theme}
                      label={isAlreadyBound ? t("connections.boundBadge") : t("connections.bindMount")}
                      compact
                      variant={selectedMount?.mountId === m.mountId ? "primary" : "secondary"}
                      onPress={() => {
                        setSelectedMount(m);
                        if (m.localMountpoint) setLocalPrefix(m.localMountpoint);
                        setPrefixInput(inferred ?? m.remotePrefix ?? remotePrefix ?? "/");
                      }}
                    />
                  </View>
                );
              })}
            </View>
          ) : (
            <Text style={tx.muted}>{t("connections.noMounts")}</Text>
          )}
          <Divider theme={theme} />
          <TextInput
            value={prefixInput}
            onChangeText={setPrefixInput}
            placeholder={t("connections.remotePrefix")}
            placeholderTextColor={c.foregroundMuted}
            style={{
              borderWidth: 1,
              borderColor: c.border,
              borderRadius: 5,
              paddingHorizontal: 10,
              paddingVertical: 7,
              color: c.foreground,
              backgroundColor: c.surface0,
              fontSize: 12,
              fontFamily: "monospace",
            }}
          />
          <TextInput
            value={localPrefix}
            onChangeText={setLocalPrefix}
            placeholder={t("connections.localPrefix")}
            placeholderTextColor={c.foregroundMuted}
            style={{
              borderWidth: 1,
              borderColor: c.border,
              borderRadius: 5,
              paddingHorizontal: 10,
              paddingVertical: 7,
              color: c.foreground,
              backgroundColor: c.surface0,
              fontSize: 12,
              fontFamily: "monospace",
            }}
          />
          <View style={{ flexDirection: "row", justifyContent: "flex-end", gap: 8 }}>
            <Button theme={theme} label={t("dialogs.cancel")} variant="ghost" onPress={onClose} />
            <Button
              theme={theme}
              label={hasPendingAction ? t("connections.saveAndOpen") : t("connections.saveMapping")}
              variant="primary"
              busy={saving}
              disabled={!localPrefix.trim() || !prefixInput.trim()}
              onPress={() => void handleSave()}
            />
          </View>
        </View>
      </Modal.Content>
    </Modal>
  );
}

/**
 * Clean zero-pairing FilePort Settings screen: host policies, explorer preferences,
 * and optional SSH mount overrides (standard SSHFS/macFUSE/FUSE-T/WinFsp/GVFS mounts
 * auto-match with zero setup).
 */
export function SettingsScreen({ theme, host }: PluginSurfaceProps) {
  const { t } = useTranslation(messages);
  const toast = useToast();
  const tx = useText(theme);
  const c = theme.colors;
  const hostPolicy = useSettings(hostSettingsDefinition);
  const devicePrefs = useSettings(deviceSettingsDefinition);
  const hosts = useHosts();

  const callDesktopInfo = useRpc(desktopInfo);
  const callMountsDiscover = useRpc(mountsDiscover);
  const callMappingList = useRpc(mappingList);
  const callMappingSave = useRpc(mappingSave);
  const callMappingRemove = useRpc(mappingRemove);

  const [preferredHostDraft, setPreferredHostDraft] = useState("");
  const initializedDraftRef = useRef(false);
  const prefsReady = devicePrefs.status === "ready";
  const persistedDesktopHostId = prefsReady ? devicePrefs.values.preferredDesktopHostId : "";

  const [mounts, setMounts] = useState<DiscoveredMount[]>([]);
  const [mappings, setMappings] = useState<MountMapping[]>([]);
  const [mappingsRevision, setMappingsRevision] = useState("rev-0-empty");
  const [mountBusy, setMountBusy] = useState(false);
  const activeBridgeRef = useRef<RegisteredDesktopHostBridge | null>(null);
  const [activeDesktopLabel, setActiveDesktopLabel] = useState<string | null>(null);

  const [editingMappingId, setEditingMappingId] = useState<string | null>(null);
  const [remoteHostId, setRemoteHostId] = useState("");
  const [remoteHostLabel, setRemoteHostLabel] = useState("");
  const [remotePrefix, setRemotePrefix] = useState("/");
  const [localPrefix, setLocalPrefix] = useState("");
  const [protocol, setProtocol] = useState<MountProtocol>("sshfs");
  const [mountIdentity, setMountIdentity] = useState<string | null>(null);
  const [sshHost, setSshHost] = useState("");
  const [sshUser, setSshUser] = useState("");
  const [sshPort, setSshPort] = useState("");
  const [remoteShellFlavor, setRemoteShellFlavor] = useState<RemoteShellFlavor>("posix");

  useEffect(() => {
    if (prefsReady && !initializedDraftRef.current) {
      initializedDraftRef.current = true;
      setPreferredHostDraft(persistedDesktopHostId);
    }
  }, [persistedDesktopHostId, prefsReady]);

  const loadMountsAndMappings = useCallback(
    async (forceRefresh = false) => {
      setMountBusy(true);
      try {
        const [selfInfo, resolved] = await Promise.all([
          callDesktopInfo({}).catch(() => null),
          resolveUnifiedDesktopBridge({
            currentHostId: host.id,
            hosts,
            preferredDesktopHostId: persistedDesktopHostId,
            forceRefresh,
          }),
        ]);
        if (selfInfo) {
          rememberHostCapabilitiesMeta({
            hostId: host.id,
            label: host.label,
            homePath: selfInfo.capabilities.homePath,
            hostname: selfInfo.capabilities.hostname,
            os: selfInfo.capabilities.os,
            pathFlavor: selfInfo.capabilities.pathFlavor,
          });
        }
        activeBridgeRef.current = resolved?.bridge ?? null;
        if (resolved?.bridge) {
          const desktopName =
            resolved.bridge.label ??
            resolved.bridge.cachedInfo?.capabilities.hostname ??
            resolved.bridge.hostId ??
            host.label;
          setActiveDesktopLabel(desktopName);
          if (!resolved.isLocalSelf) {
            setRemoteHostId((prev) => prev || host.id);
            setRemoteHostLabel((prev) => prev || host.label);
            await autoMaterializeMountMappings({
              bridge: resolved.bridge,
              remoteHostId: host.id,
              remoteHostLabel: host.label,
              remoteHomePath: selfInfo?.capabilities.homePath ?? null,
              remoteHostName: selfInfo?.capabilities.hostname ?? null,
              sshTargetHint: resolved.sshTargetHint,
              remoteFlavor: selfInfo?.capabilities.pathFlavor ?? "posix",
              clearSuppressed: forceRefresh,
            }).catch(() => null);
          } else {
            const connected = resolved.bridge.cachedInfo?.connectedHosts ?? [];
            for (const conn of connected) {
              if (conn.serverId === host.id) continue;
              const meta = readHostCapabilitiesMeta(conn.serverId);
              await autoMaterializeMountMappings({
                bridge: resolved.bridge,
                remoteHostId: conn.serverId,
                remoteHostLabel: conn.label ?? meta?.label ?? conn.serverId,
                remoteHomePath: meta?.homePath ?? null,
                workspaceRootPath: meta?.workspaceRootPath ?? null,
                remoteHostName: meta?.hostname ?? null,
                sshTargetHint: conn.targetDescription,
                remoteFlavor: meta?.pathFlavor ?? "posix",
                clearSuppressed: forceRefresh,
              }).catch(() => null);
            }
          }
          const [mRes, mapRes] = await Promise.all([
            resolved.bridge.discoverMounts(forceRefresh),
            resolved.bridge.listMappings(),
          ]);
          setMounts(mRes.mounts);
          setMappings(mapRes.mappings);
          setMappingsRevision(mapRes.revision);
        } else {
          setActiveDesktopLabel(host.label);
          const [mRes, mapRes] = await Promise.all([
            callMountsDiscover({ forceRefresh }),
            callMappingList({}),
          ]);
          setMounts(mRes.mounts);
          setMappings(mapRes.mappings);
          setMappingsRevision(mapRes.revision);
        }
      } catch {
        // Silently degrade if host is headless or mount inspection unsupported.
      } finally {
        setMountBusy(false);
      }
    },
    [callDesktopInfo, callMappingList, callMountsDiscover, host.id, host.label, hosts, persistedDesktopHostId],
  );

  useEffect(() => {
    void loadMountsAndMappings(false);
  }, [loadMountsAndMappings]);

  useEffect(() => {
    return subscribeDesktopMappingsChanged(() => {
      void loadMountsAndMappings(false);
    });
  }, [loadMountsAndMappings]);

  const resetMappingForm = () => {
    setEditingMappingId(null);
    setRemoteHostId("");
    setRemoteHostLabel("");
    setRemotePrefix("/");
    setLocalPrefix("");
    setProtocol("sshfs");
    setMountIdentity(null);
    setSshHost("");
    setSshUser("");
    setSshPort("");
    setRemoteShellFlavor("posix");
  };

  const handleSaveMapping = async () => {
    if (!remoteHostId.trim() || !remotePrefix.trim() || !localPrefix.trim()) return;
    setMountBusy(true);
    try {
      const bridge = activeBridgeRef.current;
      const trimmedRemoteHostId = remoteHostId.trim();
      const trimmedRemotePrefix = remotePrefix.trim();
      const trimmedLocalPrefix = localPrefix.trim();
      const coveringMount = mountIdentity ? null : findCoveringDiscoveredMount(trimmedLocalPrefix, mounts);
      const effectiveProto: MountProtocol = coveringMount?.protocol ?? protocol;
      const isSshProto = effectiveProto === "sshfs" || effectiveProto === "sftp" || effectiveProto === "fuse-t";
      const parsedPort = sshPort.trim() ? Number.parseInt(sshPort.trim(), 10) : null;
      const existingSame = editingMappingId
        ? mappings.find((m) => m.id === editingMappingId)
        : mappings.find(
            (m) => m.remoteHostId === trimmedRemoteHostId && m.remotePrefix.trim() === trimmedRemotePrefix,
          );
      const mapping: MountMapping = {
        id: existingSame?.id ?? `map-${randomUuidClient().slice(0, 12)}`,
        desktopHostId: bridge?.hostId ?? bridge?.cachedInfo?.selfServerId ?? host.id,
        remoteHostId: trimmedRemoteHostId,
        remoteHostLabel: remoteHostLabel.trim() || trimmedRemoteHostId,
        remotePrefix: trimmedRemotePrefix,
        remoteFlavor: "posix",
        remoteShellFlavor,
        localPrefix: trimmedLocalPrefix,
        protocol: effectiveProto,
        mountIdentity: mountIdentity ?? coveringMount?.mountId ?? null,
        sshHost: sshHost.trim() || coveringMount?.remoteHost || null,
        sshUser: sshUser.trim() || coveringMount?.remoteUser || null,
        sshPort:
          isSshProto && parsedPort && Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535
            ? parsedPort
            : isSshProto
              ? (coveringMount?.remotePort ?? null)
              : null,
        enabled: true,
      };
      const res = bridge
        ? await bridge.saveMapping(mappingsRevision, mapping)
        : await callMappingSave({ expectedRevision: mappingsRevision, mapping });
      setMappings(res.mappings);
      setMappingsRevision(res.revision);
      if (res.status === "saved") {
        resetMappingForm();
        toast.show(t("settings.saved"), { variant: "success" });
      } else {
        toast.error(res.error ?? t("common.revisionConflict"));
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setMountBusy(false);
    }
  };

  const handleRemoveMapping = async (mappingId: string) => {
    setMountBusy(true);
    try {
      const bridge = activeBridgeRef.current;
      const res = bridge
        ? await bridge.removeMapping(mappingsRevision, mappingId)
        : await callMappingRemove({ expectedRevision: mappingsRevision, mappingId });
      setMappings(res.mappings);
      setMappingsRevision(res.revision);
      if (editingMappingId === mappingId) {
        resetMappingForm();
      }
      if (res.status === "saved") {
        toast.show(t("settings.saved"), { variant: "success" });
      } else {
        toast.error(res.error ?? t("common.revisionConflict"));
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setMountBusy(false);
    }
  };

  const saveHostPolicy = async (next: Parameters<typeof hostPolicy.save>[0], revision: string) => {
    const ok = await hostPolicy.save(next, revision);
    if (ok) {
      toast.show(t("settings.saved"), { variant: "success" });
    } else if (hostPolicy.saveError) {
      toast.error(hostPolicy.saveError);
    }
  };

  const saveDevicePrefs = async (next: Parameters<typeof devicePrefs.save>[0], revision: string) => {
    const ok = await devicePrefs.save(next, revision);
    if (ok) {
      toast.show(t("settings.saved"), { variant: "success" });
    } else if (devicePrefs.saveError) {
      toast.error(devicePrefs.saveError);
    }
  };

  return (
    <ScrollView
      style={{ flex: 1, backgroundColor: c.surface0 }}
      contentContainerStyle={{ padding: 16, gap: 16 }}
    >
      <SettingsSection title={t("settings.hostPolicySection")}>
        <SettingsCard>
          {hostPolicy.status === "ready" ? (
            <>
              {hostPolicy.saveError ? (
                <View style={{ padding: 8 }}>
                  <Banner theme={theme} tone="danger" icon="AlertCircle" message={hostPolicy.saveError} />
                </View>
              ) : null}
              <SettingsSwitch
                label={t("settings.allowWiderGrants")}
                hint={t("settings.allowWiderGrantsHint")}
                value={hostPolicy.values.allowWiderRootGrants}
                disabled={hostPolicy.saving}
                onValueChange={(next) => {
                  void saveHostPolicy(
                    { ...hostPolicy.values, allowWiderRootGrants: next },
                    hostPolicy.revision,
                  );
                }}
              />
              <SettingsSelect
                label={t("settings.preferredTerminal")}
                value={hostPolicy.values.preferredTerminal}
                disabled={hostPolicy.saving}
                options={[
                  { value: "auto", label: "Auto" },
                  { value: "Terminal", label: "macOS Terminal" },
                  { value: "iTerm", label: "iTerm2" },
                  { value: "wt", label: "Windows Terminal" },
                  { value: "gnome-terminal", label: "GNOME Terminal" },
                  { value: "kitty", label: "kitty" },
                  { value: "alacritty", label: "Alacritty" },
                  { value: "wezterm", label: "WezTerm" },
                ]}
                onValueChange={(val) => {
                  void saveHostPolicy(
                    { ...hostPolicy.values, preferredTerminal: val },
                    hostPolicy.revision,
                  );
                }}
              />
            </>
          ) : hostPolicy.status === "error" || hostPolicy.status === "invalid" ? (
            <View style={{ padding: 10 }}>
              <Banner
                theme={theme}
                tone="danger"
                icon="AlertCircle"
                message={t("settings.loadError", { error: hostPolicy.error })}
              />
            </View>
          ) : (
            <SettingsRow label={t("common.loading")} />
          )}
        </SettingsCard>
      </SettingsSection>

      <SettingsSection title={t("settings.deviceSection")}>
        <SettingsCard>
          {devicePrefs.status === "ready" ? (
            <>
              {devicePrefs.saveError ? (
                <View style={{ padding: 8 }}>
                  <Banner theme={theme} tone="danger" icon="AlertCircle" message={devicePrefs.saveError} />
                </View>
              ) : null}
              <SettingsSwitch
                label={t("settings.showHiddenDefault")}
                value={devicePrefs.values.showHiddenFiles}
                disabled={devicePrefs.saving}
                onValueChange={(next) => {
                  void saveDevicePrefs(
                    { ...devicePrefs.values, showHiddenFiles: next },
                    devicePrefs.revision,
                  );
                }}
              />
              <SettingsSwitch
                label={t("settings.autoRevealActiveFile")}
                hint={t("settings.autoRevealActiveFileHint")}
                value={devicePrefs.values.autoRevealActiveFile}
                disabled={devicePrefs.saving}
                onValueChange={(next) => {
                  void saveDevicePrefs(
                    { ...devicePrefs.values, autoRevealActiveFile: next },
                    devicePrefs.revision,
                  );
                }}
              />
              <SettingsSwitch
                label={t("settings.rememberRecents")}
                value={devicePrefs.values.rememberRecentPaths}
                disabled={devicePrefs.saving}
                onValueChange={(next) => {
                  void saveDevicePrefs(
                    { ...devicePrefs.values, rememberRecentPaths: next },
                    devicePrefs.revision,
                  );
                }}
              />
              <SettingsSwitch
                label={t("settings.showPreviewOnWide")}
                value={devicePrefs.values.showPreviewPaneOnWide}
                disabled={devicePrefs.saving}
                onValueChange={(next) => {
                  void saveDevicePrefs(
                    { ...devicePrefs.values, showPreviewPaneOnWide: next },
                    devicePrefs.revision,
                  );
                }}
              />
              <View style={{ padding: 12, gap: 8 }}>
                <Text style={tx.body}>{t("settings.preferredDesktopHost")}</Text>
                <Text style={tx.muted}>{t("settings.preferredDesktopHostHint")}</Text>
                {hosts.length > 0 ? (
                  <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                    <Button
                      theme={theme}
                      label={t("settings.autoDetectDesktop")}
                      compact
                      variant={preferredHostDraft === "" ? "primary" : "secondary"}
                      onPress={() => setPreferredHostDraft("")}
                    />
                    {hosts.map((h) => (
                      <Button
                        key={h.serverId}
                        theme={theme}
                        label={h.label}
                        compact
                        variant={preferredHostDraft === h.serverId ? "primary" : "secondary"}
                        onPress={() => setPreferredHostDraft(h.serverId)}
                      />
                    ))}
                  </View>
                ) : null}
                <View style={{ flexDirection: "row", gap: 8 }}>
                  <TextInput
                    value={preferredHostDraft}
                    onChangeText={setPreferredHostDraft}
                    placeholder={t("settings.autoDetectDesktop")}
                    placeholderTextColor={c.foregroundMuted}
                    style={{
                      flex: 1,
                      borderWidth: 1,
                      borderColor: c.border,
                      borderRadius: 5,
                      paddingHorizontal: 10,
                      paddingVertical: 7,
                      color: c.foreground,
                      backgroundColor: c.surface0,
                      fontSize: 12,
                      fontFamily: "monospace",
                    }}
                  />
                  <Button
                    theme={theme}
                    label={t("settings.saveHostId")}
                    variant="primary"
                    busy={devicePrefs.saving}
                    onPress={() => {
                      void saveDevicePrefs(
                        { ...devicePrefs.values, preferredDesktopHostId: preferredHostDraft.trim() },
                        devicePrefs.revision,
                      );
                    }}
                  />
                </View>
              </View>
            </>
          ) : devicePrefs.status === "error" || devicePrefs.status === "invalid" ? (
            <View style={{ padding: 10 }}>
              <Banner
                theme={theme}
                tone="danger"
                icon="AlertCircle"
                message={t("settings.loadError", { error: devicePrefs.error })}
              />
            </View>
          ) : (
            <SettingsRow label={t("common.loading")} />
          )}
        </SettingsCard>
      </SettingsSection>

      {/* Optional zero-pairing SSH / network mount overrides */}
      <SettingsSection title={t("connections.mappingsSection")}>
        <SettingsCard>
          <View style={{ padding: 12, gap: 10 }}>
            <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              <View style={{ flex: 1, gap: 4 }}>
                <Text style={tx.muted}>{t("connections.subtitle")}</Text>
                {activeDesktopLabel ? (
                  <View style={{ flexDirection: "row" }}>
                    <Badge theme={theme} label={t("connections.activeDesktopHost", { host: activeDesktopLabel })} />
                  </View>
                ) : null}
              </View>
              <Button
                theme={theme}
                label={t("connections.discoverRefresh")}
                icon="RefreshCw"
                compact
                busy={mountBusy}
                onPress={() => void loadMountsAndMappings(true)}
              />
            </View>

            {mounts.length > 0 ? (
              <View style={{ gap: 6 }}>
                <Text style={tx.microLabel}>{t("connections.mountsSection")}</Text>
                {mounts.map((m) => {
                  const connectedHosts = activeBridgeRef.current?.cachedInfo?.connectedHosts ?? [];
                  const matchedConn = m.remoteHost
                    ? connectedHosts.find((ch) => {
                        const hint = parseSshTargetHint(ch.targetDescription);
                        return hint?.host.toLowerCase() === m.remoteHost?.toLowerCase();
                      })
                    : undefined;
                  const targetHostIdForInfer = matchedConn?.serverId ?? (remoteHostId || host.id);
                  const targetMeta = readHostCapabilitiesMeta(targetHostIdForInfer);
                  const parsedConnHint = matchedConn ? parseSshTargetHint(matchedConn.targetDescription) : null;
                  const inferred = inferBestRemotePrefixForMount(m, {
                    remoteHomePath: targetMeta?.homePath ?? null,
                    workspaceRootPath: targetMeta?.workspaceRootPath ?? null,
                    sshUser: parsedConnHint?.user ?? m.remoteUser,
                    remoteFlavor: targetMeta?.pathFlavor ?? "posix",
                  });
                  const isBound = mappings.some(
                    (mp) =>
                      mp.mountIdentity === m.mountId ||
                      (m.localMountpoint &&
                        normalizeLocalPrefixForMatch(mp.localPrefix) === normalizeLocalPrefixForMatch(m.localMountpoint)),
                  );
                  return (
                    <View
                      key={m.mountId}
                      style={{
                        flexDirection: "row",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 8,
                        padding: 8,
                        borderWidth: 1,
                        borderColor: c.border,
                        borderRadius: 5,
                        backgroundColor: c.surface0,
                      }}
                    >
                      <View style={{ flex: 1, gap: 2 }}>
                        <Text numberOfLines={1} style={tx.mono}>
                          {m.localMountpoint ?? m.remoteUri ?? m.mountId}
                        </Text>
                        <Text numberOfLines={1} style={tx.muted}>
                          {m.protocol.toUpperCase()}
                          {m.remoteHost ? ` · ${m.remoteHost}` : ""}
                          {m.remotePrefix ? `:${m.remotePrefix}` : ""}
                          {inferred && inferred !== m.remotePrefix ? ` → ${inferred}` : ""}
                        </Text>
                      </View>
                      <Button
                        theme={theme}
                        label={isBound ? t("connections.boundBadge") : t("connections.bindMount")}
                        compact
                        onPress={() => {
                          setEditingMappingId(null);
                          if (matchedConn) {
                            setRemoteHostId(matchedConn.serverId);
                            const hostSummary = hosts.find((h) => h.serverId === matchedConn.serverId);
                            setRemoteHostLabel(hostSummary?.label ?? matchedConn.label ?? matchedConn.serverId);
                          }
                          setLocalPrefix(m.localMountpoint ?? "");
                          setRemotePrefix(inferred ?? m.remotePrefix ?? "/");
                          setProtocol(m.protocol);
                          setMountIdentity(m.mountId);
                          setSshHost(m.remoteHost ?? "");
                          setSshUser(m.remoteUser ?? parsedConnHint?.user ?? "");
                          const isSsh = m.protocol === "sshfs" || m.protocol === "sftp" || m.protocol === "fuse-t";
                          setSshPort(isSsh && m.remotePort ? String(m.remotePort) : "");
                        }}
                      />
                    </View>
                  );
                })}
              </View>
            ) : null}

            {mappings.length > 0 ? (
              <View style={{ gap: 6 }}>
                <Divider theme={theme} />
                <Text style={tx.microLabel}>{t("connections.savedMappingsSection")}</Text>
                {mappings.map((m) => (
                  <View
                    key={m.id}
                    style={{
                      flexDirection: "row",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      padding: 8,
                      borderWidth: 1,
                      borderColor: editingMappingId === m.id ? c.accent : c.border,
                      borderRadius: 5,
                      backgroundColor: c.surface0,
                    }}
                  >
                    <View style={{ flex: 1, gap: 2 }}>
                      <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                        <Text style={[tx.body, { fontWeight: "600" }]}>{m.remoteHostLabel}</Text>
                        <Badge theme={theme} label={m.protocol.toUpperCase()} />
                        {m.id.startsWith("map-auto-") ? (
                          <Badge theme={theme} label={t("connections.autoBadge")} />
                        ) : null}
                      </View>
                      <Text numberOfLines={1} style={tx.monoMuted}>
                        {m.remotePrefix} → {m.localPrefix}
                      </Text>
                    </View>
                    <View style={{ flexDirection: "row", gap: 6 }}>
                      <Button
                        theme={theme}
                        label={t("connections.editMapping")}
                        variant={editingMappingId === m.id ? "primary" : "secondary"}
                        compact
                        onPress={() => {
                          setEditingMappingId(m.id);
                          setRemoteHostId(m.remoteHostId);
                          setRemoteHostLabel(m.remoteHostLabel);
                          setRemotePrefix(m.remotePrefix);
                          setLocalPrefix(m.localPrefix);
                          setProtocol(m.protocol);
                          setMountIdentity(m.mountIdentity);
                          setSshHost(m.sshHost ?? "");
                          setSshUser(m.sshUser ?? "");
                          setSshPort(m.sshPort ? String(m.sshPort) : "");
                          setRemoteShellFlavor(m.remoteShellFlavor ?? "posix");
                        }}
                      />
                      <Button
                        theme={theme}
                        label={t("connections.removeMapping")}
                        variant="danger"
                        compact
                        onPress={() => void handleRemoveMapping(m.id)}
                      />
                    </View>
                  </View>
                ))}
              </View>
            ) : null}

            <Divider theme={theme} />
            <Text style={tx.microLabel}>
              {editingMappingId ? t("connections.updateMapping") : t("connections.addMapping")}
            </Text>
            {hosts.length > 0 ? (
              <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                {hosts.map((h) => (
                  <Button
                    key={h.serverId}
                    theme={theme}
                    label={h.label}
                    compact
                    variant={remoteHostId === h.serverId ? "primary" : "secondary"}
                    onPress={() => {
                      setRemoteHostId(h.serverId);
                      setRemoteHostLabel(h.label);
                    }}
                  />
                ))}
              </View>
            ) : null}
            <View style={{ flexDirection: "row", gap: 8 }}>
              <TextInput
                value={remotePrefix}
                onChangeText={setRemotePrefix}
                placeholder={t("connections.remotePrefix")}
                placeholderTextColor={c.foregroundMuted}
                style={{
                  flex: 1,
                  borderWidth: 1,
                  borderColor: c.border,
                  borderRadius: 5,
                  paddingHorizontal: 10,
                  paddingVertical: 7,
                  color: c.foreground,
                  backgroundColor: c.surface0,
                  fontSize: 12,
                  fontFamily: "monospace",
                }}
              />
              <TextInput
                value={localPrefix}
                onChangeText={setLocalPrefix}
                placeholder={t("connections.localPrefix")}
                placeholderTextColor={c.foregroundMuted}
                style={{
                  flex: 1,
                  borderWidth: 1,
                  borderColor: c.border,
                  borderRadius: 5,
                  paddingHorizontal: 10,
                  paddingVertical: 7,
                  color: c.foreground,
                  backgroundColor: c.surface0,
                  fontSize: 12,
                  fontFamily: "monospace",
                }}
              />
            </View>
            <View style={{ flexDirection: "row", gap: 8 }}>
              <Button
                theme={theme}
                label={editingMappingId ? t("connections.updateMapping") : t("connections.saveMapping")}
                icon="Save"
                variant="primary"
                compact
                busy={mountBusy}
                disabled={!remoteHostId.trim() || !remotePrefix.trim() || !localPrefix.trim()}
                onPress={() => void handleSaveMapping()}
              />
              {editingMappingId ? (
                <Button
                  theme={theme}
                  label={t("connections.cancelEdit")}
                  variant="ghost"
                  compact
                  onPress={resetMappingForm}
                />
              ) : null}
            </View>
          </View>
        </SettingsCard>
      </SettingsSection>
    </ScrollView>
  );
}
