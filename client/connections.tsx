import {
  useHosts,
  useRpc,
  useSettings,
  useTranslation,
  type PluginScreenProps,
  type PluginSurfaceProps,
} from "@getpaseo/plugin/client";
import {
  Icon,
  ScrollView,
  SettingsCard,
  SettingsInput,
  SettingsRow,
  SettingsSection,
  SettingsSelect,
  SettingsSwitch,
  TextInput,
  useToast,
} from "@getpaseo/plugin/client/ui";
import { useCallback, useEffect, useState } from "react";
import { Text, View } from "react-native";
import {
  desktopOpen,
  desktopPairBegin,
  desktopPairFinish,
  desktopPairRevoke,
  desktopPairStatus,
  desktopResolve,
  mappingList,
  mappingRemove,
  mappingSave,
  mountsDiscover,
} from "../shared/contracts";
import {
  deviceSettingsDefinition,
  hostSettingsDefinition,
  type DesktopResolveResult,
  type DiscoveredMount,
  type HostCapabilities,
  type MountMapping,
} from "../shared/schemas";
import { randomHexClient, randomUuidClient } from "./crypto";
import { messages } from "./messages";
import { Badge, Banner, Button, Divider, useText } from "./ui";
import {
  clearPairedSecret,
  consumePendingHandoffRequest,
  createDesktopProof,
  getOrCreateDeviceId,
  readPairedSecret,
  savePairedSecret,
  type DesktopHandoffRequest,
} from "./web";

/**
 * Global Connections screen: pairs the local desktop host, inspects OS mounts,
 * edits persistent remote-to-local mount mappings, and confirms desktop handoff requests.
 */
export function ConnectionsScreen({ theme, host, params }: PluginScreenProps) {
  const { t } = useTranslation(messages);
  const toast = useToast();
  const tx = useText(theme);
  const c = theme.colors;
  const hosts = useHosts();
  const deviceSettings = useSettings(deviceSettingsDefinition);

  const callPairStatus = useRpc(desktopPairStatus);
  const callPairBegin = useRpc(desktopPairBegin);
  const callPairFinish = useRpc(desktopPairFinish);
  const callPairRevoke = useRpc(desktopPairRevoke);
  const callMountsDiscover = useRpc(mountsDiscover);
  const callMappingList = useRpc(mappingList);
  const callMappingSave = useRpc(mappingSave);
  const callMappingRemove = useRpc(mappingRemove);
  const callDesktopResolve = useRpc(desktopResolve);
  const callDesktopOpen = useRpc(desktopOpen);

  const deviceId = getOrCreateDeviceId();
  const [paired, setPaired] = useState(false);
  const [pairedAt, setPairedAt] = useState<string | null>(null);
  const [capabilities, setCapabilities] = useState<HostCapabilities | null>(null);
  const [challenge, setChallenge] = useState<{ challengeId: string; challengeCode: string } | null>(null);
  const [codeInput, setCodeInput] = useState("");
  const [mounts, setMounts] = useState<DiscoveredMount[]>([]);
  const [mappings, setMappings] = useState<MountMapping[]>([]);
  const [mappingsRevision, setMappingsRevision] = useState("rev-0-empty");
  const [busy, setBusy] = useState(false);

  // Mapping editor fields
  const [remoteHostId, setRemoteHostId] = useState("");
  const [remoteHostLabel, setRemoteHostLabel] = useState("");
  const [remotePrefix, setRemotePrefix] = useState("/");
  const [localPrefix, setLocalPrefix] = useState("");
  const [sshHost, setSshHost] = useState("");
  const [sshUser, setSshUser] = useState("");
  const [sshPort, setSshPort] = useState("22");

  // Pending desktop handoff request (via URL param `req` or manual pasteable locator)
  const [handoffReq, setHandoffReq] = useState<DesktopHandoffRequest | null>(null);
  const [resolvedHandoff, setResolvedHandoff] = useState<DesktopResolveResult | null>(null);
  const [manualLocator, setManualLocator] = useState("");

  const refreshPairingAndData = useCallback(async () => {
    setBusy(true);
    try {
      const status = await callPairStatus({ deviceId });
      const hasLocalSecret = Boolean(readPairedSecret(host.id));
      const isEffectivelyPaired = status.paired && hasLocalSecret;
      setPaired(isEffectivelyPaired);
      setPairedAt(status.pairedAt);
      setCapabilities(status.capabilities);

      if (isEffectivelyPaired) {
        const discoverProof = createDesktopProof(host.id, "mounts.discover");
        const listProof = createDesktopProof(host.id, "mapping.list");
        if (discoverProof && listProof) {
          const [mRes, mapRes] = await Promise.all([
            callMountsDiscover({ proof: discoverProof, forceRefresh: false }),
            callMappingList({ proof: listProof }),
          ]);
          setMounts(mRes.mounts);
          setMappings(mapRes.mappings);
          setMappingsRevision(mapRes.revision);
        }
      } else {
        setMounts([]);
        setMappings([]);
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }, [callMappingList, callMountsDiscover, callPairStatus, deviceId, host.id, toast]);

  useEffect(() => {
    void refreshPairingAndData();
  }, [refreshPairingAndData]);

  // Consume expiring handoff request ID passed via screen URL params.
  useEffect(() => {
    const reqId = params.req;
    if (!reqId) return;
    const req = consumePendingHandoffRequest(reqId);
    if (req) setHandoffReq(req);
  }, [params.req]);

  const resolveHandoffRequest = useCallback(
    async (req: DesktopHandoffRequest, preferredLocalPath?: string) => {
      const proof = createDesktopProof(host.id, "desktop.resolve");
      if (!proof) {
        toast.error(t("connections.pairMissing"));
        return;
      }
      try {
        const res = await callDesktopResolve({
          proof,
          desktopHostId: host.id,
          remoteHostId: req.remoteHostId,
          remoteHostName: req.remoteHostName,
          remotePath: req.remotePath,
          remoteFlavor: req.remoteFlavor,
          entryKind: req.entryKind,
          action: req.action,
          preferredLocalPath,
        });
        setResolvedHandoff(res);
      } catch (error) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    },
    [callDesktopResolve, host.id, t, toast],
  );

  useEffect(() => {
    if (handoffReq && paired) {
      void resolveHandoffRequest(handoffReq);
    }
  }, [handoffReq, paired, resolveHandoffRequest]);

  const handleStartPair = async () => {
    setBusy(true);
    try {
      const started = await callPairBegin({ deviceId, deviceLabel: "Paseo Client" });
      setChallenge({ challengeId: started.challengeId, challengeCode: started.challengeCode });
      setCodeInput(started.challengeCode);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  };

  const handleFinishPair = async () => {
    if (!challenge) return;
    setBusy(true);
    try {
      const secret = randomHexClient(32);
      const res = await callPairFinish({
        challengeId: challenge.challengeId,
        challengeCode: codeInput,
        deviceId,
        deviceLabel: "Paseo Client",
        deviceSecret: secret,
      });
      if (res.paired) {
        savePairedSecret(host.id, secret);
        setChallenge(null);
        setCodeInput("");
        if (deviceSettings.status === "ready" && !deviceSettings.values.preferredDesktopHostId) {
          void deviceSettings.save(
            { ...deviceSettings.values, preferredDesktopHostId: host.id },
            deviceSettings.revision,
          );
        }
        toast.show(t("connections.pairedBadge"), { variant: "success" });
        await refreshPairingAndData();
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  };

  const handleRevokePair = async () => {
    setBusy(true);
    try {
      await callPairRevoke({ deviceId });
      clearPairedSecret(host.id);
      setPaired(false);
      setMounts([]);
      setMappings([]);
      toast.show(t("connections.unpairedBadge"), { variant: "info" });
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  };

  const handleForceDiscover = async () => {
    const proof = createDesktopProof(host.id, "mounts.discover");
    if (!proof) return;
    setBusy(true);
    try {
      const res = await callMountsDiscover({ proof, forceRefresh: true });
      setMounts(res.mounts);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  };

  const prefillFromMount = (mount: DiscoveredMount) => {
    setLocalPrefix(mount.localMountpoint);
    setRemotePrefix(mount.remotePrefix || "/");
    if (mount.remoteHost) setSshHost(mount.remoteHost);
    if (mount.remoteUser) setSshUser(mount.remoteUser);
    if (mount.remotePort) setSshPort(String(mount.remotePort));
    const otherHost = hosts.find((h) => h.serverId !== host.id);
    if (otherHost && !remoteHostId) {
      setRemoteHostId(otherHost.serverId);
      setRemoteHostLabel(otherHost.label);
    }
  };

  const handleSaveMapping = async () => {
    if (!remoteHostId.trim() || !remotePrefix.trim() || !localPrefix.trim()) return;
    const proof = createDesktopProof(host.id, "mapping.save");
    if (!proof) return;
    setBusy(true);
    try {
      const parsedPort = Number.parseInt(sshPort, 10);
      const mapping: MountMapping = {
        id: randomUuidClient(),
        desktopHostId: host.id,
        remoteHostId: remoteHostId.trim(),
        remoteHostLabel: remoteHostLabel.trim() || remoteHostId.trim(),
        remotePrefix: remotePrefix.trim(),
        remoteFlavor: "posix",
        localPrefix: localPrefix.trim(),
        protocol: "sshfs",
        mountIdentity: null,
        sshHost: sshHost.trim() || null,
        sshUser: sshUser.trim() || null,
        sshPort: Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535 ? parsedPort : null,
        enabled: true,
      };
      const res = await callMappingSave({ proof, expectedRevision: mappingsRevision, mapping });
      setMappings(res.mappings);
      setMappingsRevision(res.revision);
      if (res.status === "conflict") {
        toast.error(res.error ?? "Revision conflict");
      } else {
        setLocalPrefix("");
        toast.show(t("settings.saved"), { variant: "success" });
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleMapping = async (item: MountMapping) => {
    const proof = createDesktopProof(host.id, "mapping.save");
    if (!proof) return;
    const res = await callMappingSave({
      proof,
      expectedRevision: mappingsRevision,
      mapping: { ...item, enabled: !item.enabled },
    });
    setMappings(res.mappings);
    setMappingsRevision(res.revision);
  };

  const handleRemoveMapping = async (mappingId: string) => {
    const proof = createDesktopProof(host.id, "mapping.remove");
    if (!proof) return;
    const res = await callMappingRemove({ proof, expectedRevision: mappingsRevision, mappingId });
    setMappings(res.mappings);
    setMappingsRevision(res.revision);
  };

  const handleConfirmDesktopOpen = async () => {
    if (!resolvedHandoff?.actionToken) return;
    const proof = createDesktopProof(host.id, "desktop.open");
    if (!proof) return;
    try {
      const res = await callDesktopOpen({ proof, actionToken: resolvedHandoff.actionToken });
      toast.show(`${res.targetLabel}: ${res.detail ?? ""}`, { variant: "success" });
      setHandoffReq(null);
      setResolvedHandoff(null);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    }
  };

  const handleParseManualLocator = () => {
    const raw = manualLocator.trim();
    if (!raw) return;
    try {
      const parsed = JSON.parse(raw) as Partial<DesktopHandoffRequest>;
      if (parsed.remoteHostId && parsed.remotePath) {
        const req: DesktopHandoffRequest = {
          requestId: randomUuidClient(),
          desktopHostId: host.id,
          remoteHostId: parsed.remoteHostId,
          remoteHostName: parsed.remoteHostName ?? parsed.remoteHostId,
          remotePath: parsed.remotePath,
          remoteFlavor: parsed.remoteFlavor ?? "posix",
          entryKind: parsed.entryKind ?? "file",
          action: parsed.action ?? "reveal",
          createdAtMs: Date.now(),
          expiresAtMs: Date.now() + 60_000,
        };
        setHandoffReq(req);
        setManualLocator("");
        return;
      }
    } catch {
      // Allow `remoteHostId:/path/to/file` shorthand.
      const idx = raw.indexOf(":");
      if (idx > 0) {
        const req: DesktopHandoffRequest = {
          requestId: randomUuidClient(),
          desktopHostId: host.id,
          remoteHostId: raw.slice(0, idx).trim(),
          remoteHostName: raw.slice(0, idx).trim(),
          remotePath: raw.slice(idx + 1).trim(),
          remoteFlavor: "posix",
          entryKind: "file",
          action: "reveal",
          createdAtMs: Date.now(),
          expiresAtMs: Date.now() + 60_000,
        };
        setHandoffReq(req);
        setManualLocator("");
      }
    }
  };

  return (
    <ScrollView style={{ flex: 1, backgroundColor: c.surface0 }} contentContainerStyle={{ padding: 16, gap: 16 }}>
      <View style={{ gap: 4 }}>
        <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
          <Text style={tx.title}>{t("app.connectionsTitle")}</Text>
          <Badge theme={theme} label={host.label} tone="accent" icon="Server" />
          <Badge
            theme={theme}
            label={paired ? t("connections.pairedBadge") : t("connections.unpairedBadge")}
            tone={paired ? "success" : "warning"}
          />
        </View>
        <Text style={tx.muted}>{t("connections.subtitle")}</Text>
      </View>

      {handoffReq ? (
        <View
          style={{
            borderWidth: 1,
            borderColor: c.accent,
            borderRadius: 6,
            padding: 12,
            backgroundColor: c.surface1,
            gap: 8,
          }}
        >
          <Text style={tx.title}>{t("connections.handoffTitle")}</Text>
          <Text style={tx.body}>
            {t("connections.handoffBody", {
              desktopHost: host.label,
              remoteHost: handoffReq.remoteHostName,
              remotePath: handoffReq.remotePath,
            })}
          </Text>
          {resolvedHandoff?.status === "matched" ? (
            <>
              {resolvedHandoff.resolvedLocalPath ? (
                <Text style={tx.mono}>
                  {t("connections.handoffResolved", { path: resolvedHandoff.resolvedLocalPath })}
                </Text>
              ) : null}
              {resolvedHandoff.sshCommandPreview ? (
                <Text style={tx.mono}>
                  {t("connections.handoffSshPreview", { command: resolvedHandoff.sshCommandPreview })}
                </Text>
              ) : null}
              <View style={{ flexDirection: "row", gap: 8 }}>
                <Button
                  theme={theme}
                  label={t("connections.handoffConfirm")}
                  icon="ExternalLink"
                  variant="primary"
                  onPress={() => void handleConfirmDesktopOpen()}
                />
                <Button
                  theme={theme}
                  label={t("dialogs.cancel")}
                  variant="ghost"
                  onPress={() => {
                    setHandoffReq(null);
                    setResolvedHandoff(null);
                  }}
                />
              </View>
            </>
          ) : resolvedHandoff?.status === "ambiguous" ? (
            <View style={{ gap: 6 }}>
              <Text style={tx.muted}>{t("connections.handoffAmbiguous")}</Text>
              {resolvedHandoff.candidates.map((cand) => (
                <Button
                  key={cand.localPath}
                  theme={theme}
                  label={`${cand.label} → ${cand.localPath}`}
                  compact
                  onPress={() => void resolveHandoffRequest(handoffReq, cand.localPath)}
                />
              ))}
            </View>
          ) : resolvedHandoff ? (
            <Banner
              theme={theme}
              tone="warning"
              icon="AlertTriangle"
              message={
                resolvedHandoff.status === "mount_offline"
                  ? t("connections.handoffOffline")
                  : resolvedHandoff.reason ?? t("connections.handoffUnbound")
              }
            />
          ) : null}
        </View>
      ) : null}

      {/* Pairing section */}
      <View
        style={{
          borderWidth: 1,
          borderColor: c.border,
          borderRadius: 6,
          padding: 12,
          backgroundColor: c.surface1,
          gap: 10,
        }}
      >
        <Text style={tx.microLabel}>{t("connections.pairingSection")}</Text>
        {capabilities && !capabilities.supportsNativeDesktopOpen ? (
          <Banner
            theme={theme}
            tone="warning"
            icon="MonitorOff"
            message={capabilities.desktopOpenUnavailableReason ?? "No GUI session detected"}
          />
        ) : null}
        {paired ? (
          <View style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <Text style={tx.monoMuted}>{pairedAt ? `Paired · ${pairedAt}` : host.id}</Text>
            <Button
              theme={theme}
              label={t("connections.pairRevoke")}
              icon="Unlink"
              variant="danger"
              compact
              busy={busy}
              onPress={() => void handleRevokePair()}
            />
          </View>
        ) : challenge ? (
          <View style={{ gap: 8 }}>
            <Text style={tx.mono}>
              {t("connections.pairCodeHint", { host: host.label, code: challenge.challengeCode })}
            </Text>
            <View style={{ flexDirection: "row", gap: 8 }}>
              <TextInput
                value={codeInput}
                onChangeText={setCodeInput}
                placeholder={t("connections.pairCodePlaceholder")}
                placeholderTextColor={c.foregroundMuted}
                style={{
                  flex: 1,
                  borderWidth: 1,
                  borderColor: c.border,
                  borderRadius: 5,
                  paddingHorizontal: 10,
                  paddingVertical: 6,
                  color: c.foreground,
                  backgroundColor: c.surface0,
                  fontFamily: "monospace",
                }}
              />
              <Button
                theme={theme}
                label={t("connections.pairVerify")}
                variant="primary"
                busy={busy}
                onPress={() => void handleFinishPair()}
              />
            </View>
          </View>
        ) : (
          <View style={{ gap: 8 }}>
            <Text style={tx.muted}>{t("connections.pairMissing")}</Text>
            <View style={{ flexDirection: "row" }}>
              <Button
                theme={theme}
                label={t("connections.pairStart")}
                icon="KeyRound"
                variant="primary"
                busy={busy}
                onPress={() => void handleStartPair()}
              />
            </View>
          </View>
        )}
      </View>

      {/* Discovered OS Mounts */}
      {paired ? (
        <View
          style={{
            borderWidth: 1,
            borderColor: c.border,
            borderRadius: 6,
            padding: 12,
            backgroundColor: c.surface1,
            gap: 10,
          }}
        >
          <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}>
            <Text style={tx.microLabel}>{t("connections.mountsSection")}</Text>
            <Button
              theme={theme}
              label={t("connections.discoverRefresh")}
              icon="RefreshCw"
              compact
              busy={busy}
              onPress={() => void handleForceDiscover()}
            />
          </View>
          {mounts.length === 0 ? (
            <Text style={tx.muted}>{t("connections.noMounts")}</Text>
          ) : (
            <View style={{ gap: 6 }}>
              {mounts.map((mount) => (
                <View
                  key={mount.mountId}
                  style={{
                    borderWidth: 1,
                    borderColor: c.border,
                    borderRadius: 5,
                    padding: 8,
                    backgroundColor: c.surface0,
                    gap: 4,
                  }}
                >
                  <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                    <Badge theme={theme} label={mount.protocol.toUpperCase()} tone="accent" />
                    <Text numberOfLines={1} style={[tx.mono, { flex: 1 }]}>
                      {mount.localMountpoint}
                    </Text>
                    <Button
                      theme={theme}
                      label={t("connections.bindMount")}
                      compact
                      onPress={() => prefillFromMount(mount)}
                    />
                  </View>
                  {mount.remoteHost || mount.remotePrefix ? (
                    <Text style={tx.monoMuted}>
                      {mount.remoteUser ? `${mount.remoteUser}@` : ""}
                      {mount.remoteHost ?? "?"}:{mount.remotePrefix ?? "/"}
                    </Text>
                  ) : null}
                  {mount.requiresExplicitMapping ? (
                    <Text style={{ color: c.statusWarning, fontSize: 11 }}>
                      {mount.note ?? t("connections.explicitRequired")}
                    </Text>
                  ) : null}
                </View>
              ))}
            </View>
          )}
        </View>
      ) : null}

      {/* Persistent Mappings CRUD */}
      {paired ? (
        <View
          style={{
            borderWidth: 1,
            borderColor: c.border,
            borderRadius: 6,
            padding: 12,
            backgroundColor: c.surface1,
            gap: 10,
          }}
        >
          <Text style={tx.microLabel}>{t("connections.mappingsSection")}</Text>
          {mappings.length === 0 ? (
            <Text style={tx.muted}>{t("connections.noMappings")}</Text>
          ) : (
            <View style={{ gap: 6 }}>
              {mappings.map((item) => (
                <View
                  key={item.id}
                  style={{
                    borderWidth: 1,
                    borderColor: c.border,
                    borderRadius: 5,
                    padding: 8,
                    backgroundColor: c.surface0,
                    gap: 4,
                  }}
                >
                  <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                    <Icon name="ArrowLeftRight" size={13} color={c.accent} />
                    <Text numberOfLines={1} style={[tx.body, { flex: 1, fontWeight: "600" }]}>
                      {item.remoteHostLabel}
                    </Text>
                    <Button
                      theme={theme}
                      label={item.enabled ? t("connections.enable") : t("connections.disable")}
                      compact
                      onPress={() => void handleToggleMapping(item)}
                    />
                    <Button
                      theme={theme}
                      label={t("connections.removeMapping")}
                      variant="danger"
                      compact
                      onPress={() => void handleRemoveMapping(item.id)}
                    />
                  </View>
                  <Text style={tx.monoMuted}>
                    {item.remotePrefix} → {item.localPrefix}
                  </Text>
                </View>
              ))}
            </View>
          )}

          <Divider theme={theme} />
          <Text style={tx.microLabel}>{t("connections.addMapping")}</Text>
          <View style={{ gap: 8 }}>
            <TextInput
              value={remoteHostId}
              onChangeText={setRemoteHostId}
              placeholder={t("connections.remoteHostId")}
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
              }}
            />
            <TextInput
              value={remoteHostLabel}
              onChangeText={setRemoteHostLabel}
              placeholder={t("connections.remoteHostLabel")}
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
              }}
            />
            <TextInput
              value={remotePrefix}
              onChangeText={setRemotePrefix}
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
            <View style={{ flexDirection: "row", gap: 8 }}>
              <TextInput
                value={sshHost}
                onChangeText={setSshHost}
                placeholder={t("connections.sshHost")}
                placeholderTextColor={c.foregroundMuted}
                style={{
                  flex: 2,
                  borderWidth: 1,
                  borderColor: c.border,
                  borderRadius: 5,
                  paddingHorizontal: 10,
                  paddingVertical: 7,
                  color: c.foreground,
                  backgroundColor: c.surface0,
                  fontSize: 12,
                }}
              />
              <TextInput
                value={sshUser}
                onChangeText={setSshUser}
                placeholder={t("connections.sshUser")}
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
                }}
              />
              <TextInput
                value={sshPort}
                onChangeText={setSshPort}
                placeholder={t("connections.sshPort")}
                placeholderTextColor={c.foregroundMuted}
                style={{
                  width: 72,
                  borderWidth: 1,
                  borderColor: c.border,
                  borderRadius: 5,
                  paddingHorizontal: 8,
                  paddingVertical: 7,
                  color: c.foreground,
                  backgroundColor: c.surface0,
                  fontSize: 12,
                  fontFamily: "monospace",
                }}
              />
            </View>
            <View style={{ flexDirection: "row" }}>
              <Button
                theme={theme}
                label={t("connections.saveMapping")}
                icon="Save"
                variant="primary"
                busy={busy}
                disabled={!remoteHostId.trim() || !remotePrefix.trim() || !localPrefix.trim()}
                onPress={() => void handleSaveMapping()}
              />
            </View>
          </View>
        </View>
      ) : null}

      {/* Manual remote locator handoff */}
      {paired ? (
        <View
          style={{
            borderWidth: 1,
            borderColor: c.border,
            borderRadius: 6,
            padding: 12,
            backgroundColor: c.surface1,
            gap: 8,
          }}
        >
          <Text style={tx.microLabel}>{t("connections.handoffLocatorLabel")}</Text>
          <View style={{ flexDirection: "row", gap: 8 }}>
            <TextInput
              value={manualLocator}
              onChangeText={setManualLocator}
              placeholder={t("connections.handoffLocatorPlaceholder")}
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
            <Button theme={theme} label={t("dialogs.confirm")} onPress={handleParseManualLocator} />
          </View>
        </View>
      ) : null}
    </ScrollView>
  );
}

/**
 * Native Paseo Settings Screen for host policy & device preferences.
 */
export function SettingsScreen({ theme }: PluginSurfaceProps) {
  const { t } = useTranslation(messages);
  const toast = useToast();
  const hostPolicy = useSettings(hostSettingsDefinition);
  const devicePrefs = useSettings(deviceSettingsDefinition);
  const hosts = useHosts();

  return (
    <ScrollView
      style={{ flex: 1, backgroundColor: theme.colors.surface0 }}
      contentContainerStyle={{ padding: 16, gap: 16 }}
    >
      <SettingsSection title={t("settings.hostPolicySection")}>
        <SettingsCard>
          {hostPolicy.status === "ready" ? (
            <>
              <SettingsSwitch
                label={t("settings.allowWiderGrants")}
                hint={t("settings.allowWiderGrantsHint")}
                value={hostPolicy.values.allowWiderRootGrants}
                disabled={hostPolicy.saving}
                onValueChange={(next) => {
                  void hostPolicy
                    .save({ ...hostPolicy.values, allowWiderRootGrants: next }, hostPolicy.revision)
                    .then((ok) => ok && toast.show(t("settings.saved"), { variant: "success" }));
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
                  void hostPolicy
                    .save({ ...hostPolicy.values, preferredTerminal: val }, hostPolicy.revision)
                    .then((ok) => ok && toast.show(t("settings.saved"), { variant: "success" }));
                }}
              />
            </>
          ) : (
            <SettingsRow label={t("common.loading")} />
          )}
        </SettingsCard>
      </SettingsSection>

      <SettingsSection title={t("settings.deviceSection")}>
        <SettingsCard>
          {devicePrefs.status === "ready" ? (
            <>
              <SettingsSwitch
                label={t("settings.showHiddenDefault")}
                value={devicePrefs.values.showHiddenFiles}
                disabled={devicePrefs.saving}
                onValueChange={(next) => {
                  void devicePrefs.save({ ...devicePrefs.values, showHiddenFiles: next }, devicePrefs.revision);
                }}
              />
              <SettingsSwitch
                label={t("settings.rememberRecents")}
                value={devicePrefs.values.rememberRecentPaths}
                disabled={devicePrefs.saving}
                onValueChange={(next) => {
                  void devicePrefs.save({ ...devicePrefs.values, rememberRecentPaths: next }, devicePrefs.revision);
                }}
              />
              <SettingsSwitch
                label={t("settings.sameWindowHandoff")}
                hint={t("settings.sameWindowHandoffHint")}
                value={devicePrefs.values.enableSameWindowHandoff}
                disabled={devicePrefs.saving}
                onValueChange={(next) => {
                  void devicePrefs.save(
                    { ...devicePrefs.values, enableSameWindowHandoff: next },
                    devicePrefs.revision,
                  );
                }}
              />
              <SettingsSwitch
                label={t("settings.showPreviewOnWide")}
                value={devicePrefs.values.showPreviewPaneOnWide}
                disabled={devicePrefs.saving}
                onValueChange={(next) => {
                  void devicePrefs.save(
                    { ...devicePrefs.values, showPreviewPaneOnWide: next },
                    devicePrefs.revision,
                  );
                }}
              />
              <SettingsInput
                label={t("settings.preferredDesktopHost")}
                initialValue={devicePrefs.values.preferredDesktopHostId}
                placeholder={hosts[0]?.serverId ?? "srv_local"}
                disabled={devicePrefs.saving}
                onChangeText={(next) => {
                  void devicePrefs.save(
                    { ...devicePrefs.values, preferredDesktopHostId: next.trim() },
                    devicePrefs.revision,
                  );
                }}
              />
            </>
          ) : (
            <SettingsRow label={t("common.loading")} />
          )}
        </SettingsCard>
      </SettingsSection>
    </ScrollView>
  );
}
