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
  mappingList,
  mappingRemove,
  mappingSave,
  mountsDiscover,
} from "../shared/contracts";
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
import { messages } from "./messages";
import { Badge, Banner, Button, Divider, useText } from "./ui";
import type { RegisteredDesktopHostBridge } from "./web";

/**
 * Compact inline quick-bind modal shown inside FilePort Explorer ONLY when the user clicks
 * "Show in File Explorer" on an SSH host that has no matching local mount yet (never navigates away!).
 */
export function QuickMountBindModal({
  theme,
  open,
  desktopBridge,
  remoteHostId,
  remoteHostLabel,
  remotePrefix,
  remoteFlavor,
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
  onBound(): void;
  onClose(): void;
}) {
  const { t } = useTranslation(messages);
  const toast = useToast();
  const tx = useText(theme);
  const c = theme.colors;

  const [mounts, setMounts] = useState<DiscoveredMount[]>([]);
  const [localPrefix, setLocalPrefix] = useState("");
  const [prefixInput, setPrefixInput] = useState(remotePrefix || "/");
  const [selectedMount, setSelectedMount] = useState<DiscoveredMount | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setPrefixInput(remotePrefix || "/");
    setLocalPrefix("");
    setSelectedMount(null);
  }, [open, remotePrefix]);

  useEffect(() => {
    if (!open || !desktopBridge) return;
    let active = true;
    setLoading(true);
    void desktopBridge
      .discoverMounts(true)
      .then((res) => {
        if (active) setMounts(res.mounts);
      })
      .catch(() => {
        if (active) setMounts([]);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [desktopBridge, open]);

  const handleSave = async () => {
    if (!desktopBridge || !localPrefix.trim() || !prefixInput.trim()) return;
    setSaving(true);
    try {
      const current = await desktopBridge.listMappings();
      const proto: MountProtocol = selectedMount?.protocol ?? "sshfs";
      const isSshProto = proto === "sshfs" || proto === "sftp" || proto === "fuse-t";
      const mapping: MountMapping = {
        id: `map-${randomUuidClient().slice(0, 12)}`,
        desktopHostId: desktopBridge.hostId ?? desktopBridge.cachedInfo?.selfServerId ?? "local",
        remoteHostId,
        remoteHostLabel,
        remotePrefix: prefixInput.trim(),
        remoteFlavor,
        remoteShellFlavor: remoteFlavor === "posix" ? "posix" : "unknown",
        localPrefix: localPrefix.trim(),
        protocol: proto,
        mountIdentity: selectedMount?.mountId ?? null,
        sshHost: selectedMount?.remoteHost ?? null,
        sshUser: selectedMount?.remoteUser ?? null,
        sshPort: isSshProto ? (selectedMount?.remotePort ?? 22) : null,
        enabled: true,
      };
      const res = await desktopBridge.saveMapping(current.revision, mapping);
      if (res.status === "saved") {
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

  return (
    <Modal title={t("connections.quickBindTitle")} open={open} onOpenChange={(next) => !next && onClose()}>
      <Modal.Content>
        <View style={{ gap: 10 }}>
          <Text style={tx.muted}>{t("connections.quickBindHint", { host: remoteHostLabel })}</Text>
          {loading ? (
            <Text style={tx.muted}>{t("common.loading")}</Text>
          ) : mounts.length > 0 ? (
            <View style={{ gap: 6 }}>
              <Text style={tx.microLabel}>{t("connections.mountsSection")}</Text>
              {mounts.map((m) => (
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
                    </Text>
                  </View>
                  <Button
                    theme={theme}
                    label={t("connections.bindMount")}
                    compact
                    variant={selectedMount?.mountId === m.mountId ? "primary" : "secondary"}
                    onPress={() => {
                      setSelectedMount(m);
                      if (m.localMountpoint) setLocalPrefix(m.localMountpoint);
                      if (m.remotePrefix) setPrefixInput(m.remotePrefix);
                    }}
                  />
                </View>
              ))}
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
              label={t("connections.saveAndOpen")}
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
        const [mRes, mapRes] = await Promise.all([
          callMountsDiscover({ forceRefresh }),
          callMappingList({}),
        ]);
        setMounts(mRes.mounts);
        setMappings(mapRes.mappings);
        setMappingsRevision(mapRes.revision);
      } catch {
        // Silently degrade if host is headless or mount inspection unsupported.
      } finally {
        setMountBusy(false);
      }
    },
    [callMappingList, callMountsDiscover],
  );

  useEffect(() => {
    void loadMountsAndMappings(false);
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
      const isSshProto = protocol === "sshfs" || protocol === "sftp" || protocol === "fuse-t";
      const parsedPort = sshPort.trim() ? Number.parseInt(sshPort.trim(), 10) : null;
      const mapping: MountMapping = {
        id: editingMappingId ?? `map-${randomUuidClient().slice(0, 12)}`,
        desktopHostId: host.id,
        remoteHostId: remoteHostId.trim(),
        remoteHostLabel: remoteHostLabel.trim() || remoteHostId.trim(),
        remotePrefix: remotePrefix.trim(),
        remoteFlavor: "posix",
        remoteShellFlavor,
        localPrefix: localPrefix.trim(),
        protocol,
        mountIdentity,
        sshHost: sshHost.trim() || null,
        sshUser: sshUser.trim() || null,
        sshPort:
          isSshProto && parsedPort && Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535
            ? parsedPort
            : null,
        enabled: true,
      };
      const res = await callMappingSave({ expectedRevision: mappingsRevision, mapping });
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
      const res = await callMappingRemove({ expectedRevision: mappingsRevision, mappingId });
      setMappings(res.mappings);
      setMappingsRevision(res.revision);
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
              <Text style={[tx.muted, { flex: 1 }]}>{t("connections.subtitle")}</Text>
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
                {mounts.map((m) => (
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
                      </Text>
                    </View>
                    <Button
                      theme={theme}
                      label={t("connections.bindMount")}
                      compact
                      onPress={() => {
                        setEditingMappingId(null);
                        setLocalPrefix(m.localMountpoint ?? "");
                        setRemotePrefix(m.remotePrefix ?? "/");
                        setProtocol(m.protocol);
                        setMountIdentity(m.mountId);
                        setSshHost(m.remoteHost ?? "");
                        setSshUser(m.remoteUser ?? "");
                        const isSsh = m.protocol === "sshfs" || m.protocol === "sftp" || m.protocol === "fuse-t";
                        setSshPort(isSsh && m.remotePort ? String(m.remotePort) : "");
                      }}
                    />
                  </View>
                ))}
              </View>
            ) : null}

            {mappings.length > 0 ? (
              <View style={{ gap: 6 }}>
                <Divider theme={theme} />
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
                      borderColor: c.border,
                      borderRadius: 5,
                      backgroundColor: c.surface0,
                    }}
                  >
                    <View style={{ flex: 1, gap: 2 }}>
                      <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                        <Text style={[tx.body, { fontWeight: "600" }]}>{m.remoteHostLabel}</Text>
                        <Badge theme={theme} label={m.protocol.toUpperCase()} />
                      </View>
                      <Text numberOfLines={1} style={tx.monoMuted}>
                        {m.remotePrefix} → {m.localPrefix}
                      </Text>
                    </View>
                    <Button
                      theme={theme}
                      label={t("connections.removeMapping")}
                      variant="danger"
                      compact
                      onPress={() => void handleRemoveMapping(m.id)}
                    />
                  </View>
                ))}
              </View>
            ) : null}

            <Divider theme={theme} />
            <Text style={tx.microLabel}>{t("connections.addMapping")}</Text>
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
                label={t("connections.saveMapping")}
                icon="Save"
                variant="primary"
                compact
                busy={mountBusy}
                disabled={!remoteHostId.trim() || !remotePrefix.trim() || !localPrefix.trim()}
                onPress={() => void handleSaveMapping()}
              />
            </View>
          </View>
        </SettingsCard>
      </SettingsSection>
    </ScrollView>
  );
}
