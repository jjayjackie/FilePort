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
  type DesktopActionKind,
  type DesktopResolveResult,
  type DiscoveredMount,
  type HostCapabilities,
  type MountMapping,
  type MountProtocol,
  type PlatformFlavor,
  type RemoteShellFlavor,
} from "../shared/schemas";
import { randomHexClient, randomUuidClient } from "./crypto";
import { messages } from "./messages";
import { Badge, Banner, Button, Divider, useText } from "./ui";
import {
  clearPairedCredential,
  consumePendingHandoffRequest,
  createDesktopProof,
  getOrCreateDeviceId,
  peekPendingHandoffRequest,
  readPairedCredential,
  savePairedCredential,
  updatePairedEpoch,
  type DesktopHandoffRequest,
} from "./web";

export type ParsedManualLocator =
  | {
      kind: "bind";
      remoteHostId: string;
      remoteHostName: string;
      remotePrefix: string;
      remoteFlavor: PlatformFlavor;
    }
  | {
      kind: "handoff";
      remoteHostId: string;
      remoteHostName: string;
      remotePath: string;
      remoteParentDir?: string;
      remoteFlavor: PlatformFlavor;
      remoteShellFlavor?: RemoteShellFlavor;
      entryKind: DesktopHandoffRequest["entryKind"];
      action: DesktopActionKind;
    };

/**
 * Parses either a JSON desktop handoff locator or a `host:/path` text locator WITHOUT trimming
 * leading/trailing whitespace from valid filesystem paths (so `host:/srv/name ` preserves `name `).
 */
export function parseManualLocatorInput(rawInput: string): ParsedManualLocator | null {
  if (!rawInput || rawInput.replace(/[\r\n]/g, "").length === 0) return null;
  if (/^\s*\{/.test(rawInput)) {
    try {
      const parsed = JSON.parse(rawInput.trim()) as Partial<DesktopHandoffRequest>;
      if (parsed.remoteHostId && parsed.remotePath) {
        if (parsed.bindOnly) {
          return {
            kind: "bind",
            remoteHostId: parsed.remoteHostId,
            remoteHostName: parsed.remoteHostName ?? parsed.remoteHostId,
            remotePrefix: parsed.remoteParentDir ?? parsed.remotePath,
            remoteFlavor: parsed.remoteFlavor === "win32" ? "win32" : "posix",
          };
        }
        return {
          kind: "handoff",
          remoteHostId: parsed.remoteHostId,
          remoteHostName: parsed.remoteHostName ?? parsed.remoteHostId,
          remotePath: parsed.remotePath,
          remoteParentDir: parsed.remoteParentDir,
          remoteFlavor: parsed.remoteFlavor ?? "posix",
          remoteShellFlavor: parsed.remoteShellFlavor,
          entryKind: parsed.entryKind ?? "file",
          action: parsed.action ?? "reveal",
        };
      }
    } catch {
      // Fall through to host:path text parser below.
    }
  }
  const withoutNewlines = rawInput.replace(/^[\r\n]+|[\r\n]+$/g, "");
  const idx = withoutNewlines.indexOf(":");
  if (idx <= 0) return null;
  const hostPart = withoutNewlines.slice(0, idx).trim();
  const pathPart = withoutNewlines.slice(idx + 1);
  if (!hostPart || pathPart.length === 0) return null;
  return {
    kind: "handoff",
    remoteHostId: hostPart,
    remoteHostName: hostPart,
    remotePath: pathPart,
    remoteFlavor: "posix",
    entryKind: "file",
    action: "reveal",
  };
}

/**
 * Global Connections screen: pairs the local desktop host via an out-of-band local verification
 * file (`pairing-code.txt`), inspects active OS mounts, manages persistent remote-to-local mount
 * mappings (including in-place edits), and confirms desktop handoff requests locally on L.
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
  const [serverPaired, setServerPaired] = useState(false);
  const [legacyRePairRequired, setLegacyRePairRequired] = useState(false);
  const [pairedAt, setPairedAt] = useState<string | null>(null);
  const [capabilities, setCapabilities] = useState<HostCapabilities | null>(null);
  const [challenge, setChallenge] = useState<{
    challengeId: string;
    challengeFilePath: string;
    purpose: "pair" | "revoke";
  } | null>(null);
  const [codeInput, setCodeInput] = useState("");
  const [mounts, setMounts] = useState<DiscoveredMount[]>([]);
  const [mappings, setMappings] = useState<MountMapping[]>([]);
  const [mappingsRevision, setMappingsRevision] = useState("rev-0-empty");
  const [busy, setBusy] = useState(false);

  // Mapping editor fields (supports both add & in-place edit preserving protocol/flavor/shell/identity)
  const [editingMappingId, setEditingMappingId] = useState<string | null>(null);
  const [editingEnabled, setEditingEnabled] = useState(true);
  const [remoteHostId, setRemoteHostId] = useState("");
  const [remoteHostLabel, setRemoteHostLabel] = useState("");
  const [remotePrefix, setRemotePrefix] = useState("/");
  const [remoteFlavor, setRemoteFlavor] = useState<PlatformFlavor>("posix");
  const [remoteShellFlavor, setRemoteShellFlavor] = useState<RemoteShellFlavor>("unknown");
  const [localPrefix, setLocalPrefix] = useState("");
  const [protocol, setProtocol] = useState<MountProtocol>("sshfs");
  const [mountIdentity, setMountIdentity] = useState<string | null>(null);
  const [sshHost, setSshHost] = useState("");
  const [sshUser, setSshUser] = useState("");
  const [sshPort, setSshPort] = useState("22");

  // Pending desktop handoff request (verified against active host BEFORE consumption!)
  const [wrongHostTarget, setWrongHostTarget] = useState<string | null>(null);
  const [handoffReq, setHandoffReq] = useState<DesktopHandoffRequest | null>(null);
  const [resolvedHandoff, setResolvedHandoff] = useState<DesktopResolveResult | null>(null);
  const [resolvingHandoff, setResolvingHandoff] = useState(false);
  const [manualLocator, setManualLocator] = useState("");
  const resolveGenRef = useRef(0);

  const resetMappingForm = () => {
    setEditingMappingId(null);
    setEditingEnabled(true);
    setRemoteHostId("");
    setRemoteHostLabel("");
    setRemotePrefix("/");
    setRemoteFlavor("posix");
    setRemoteShellFlavor("unknown");
    setLocalPrefix("");
    setProtocol("sshfs");
    setMountIdentity(null);
    setSshHost("");
    setSshUser("");
    setSshPort("22");
  };

  const refreshEpochIfStale = useCallback(async (): Promise<boolean> => {
    try {
      const status = await callPairStatus({ deviceId });
      if (status.paired) {
        updatePairedEpoch(host.id, status.hostInstanceId, status.epoch);
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }, [callPairStatus, deviceId, host.id]);

  const refreshPairingAndData = useCallback(async () => {
    setBusy(true);
    try {
      const status = await callPairStatus({ deviceId });
      setServerPaired(status.paired);
      setLegacyRePairRequired(Boolean(status.legacyRePairRequired));
      setPairedAt(status.pairedAt);
      setCapabilities(status.capabilities);

      if (status.paired) {
        updatePairedEpoch(host.id, status.hostInstanceId, status.epoch);
      }

      const localCred = readPairedCredential(host.id);
      const isEffectivelyPaired =
        status.paired &&
        Boolean(localCred) &&
        localCred?.hostInstanceId === status.hostInstanceId;
      setPaired(isEffectivelyPaired);

      if (isEffectivelyPaired) {
        const discoverPayload = { forceRefresh: false };
        const discoverProof = createDesktopProof(host.id, "mounts.discover", discoverPayload);
        const listProof = createDesktopProof(host.id, "mapping.list", {});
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

  // Prefill mapping editor from explicit bind params (e.g. "Bind local mount…" from local host)
  useEffect(() => {
    if (params.bindHostId) setRemoteHostId(params.bindHostId);
    if (params.bindHostLabel) setRemoteHostLabel(params.bindHostLabel);
    if (params.bindRemotePath) setRemotePrefix(params.bindRemotePath);
    if (params.bindRemoteFlavor === "posix" || params.bindRemoteFlavor === "win32") {
      setRemoteFlavor(params.bindRemoteFlavor);
      setRemoteShellFlavor("unknown");
    }
  }, [params.bindHostId, params.bindHostLabel, params.bindRemoteFlavor, params.bindRemotePath]);

  // Peek at handoff request FIRST and check destination host BEFORE consuming it!
  useEffect(() => {
    const reqId = params.req;
    if (!reqId) return;
    const peeked = peekPendingHandoffRequest(reqId);
    if (!peeked) return;
    if (peeked.desktopHostId !== host.id) {
      setWrongHostTarget(peeked.desktopHostId);
      setHandoffReq(null);
      setResolvedHandoff(null);
      return;
    }
    const consumed = consumePendingHandoffRequest(reqId, host.id);
    if (consumed.status === "consumed") {
      resolveGenRef.current += 1;
      setWrongHostTarget(null);
      setResolvedHandoff(null);
      if (consumed.request.bindOnly) {
        setHandoffReq(null);
        setEditingMappingId(null);
        setRemoteHostId(consumed.request.remoteHostId);
        setRemoteHostLabel(consumed.request.remoteHostName);
        setRemotePrefix(consumed.request.remoteParentDir ?? consumed.request.remotePath);
        setRemoteFlavor(consumed.request.remoteFlavor);
        setRemoteShellFlavor("unknown");
      } else {
        setHandoffReq(consumed.request);
      }
    }
  }, [host.id, params.req]);

  const resolveHandoffRequest = useCallback(
    async (
      req: DesktopHandoffRequest,
      options: { preferredMappingId?: string; preferredLocalPath?: string } = {},
    ) => {
      const gen = ++resolveGenRef.current;
      // Clear any previous token IMMEDIATELY so stale tokens can never be confirmed while loading!
      setResolvedHandoff(null);
      setResolvingHandoff(true);

      const payload = {
        mode: "remote_handoff" as const,
        remoteHostId: req.remoteHostId,
        remoteHostName: req.remoteHostName,
        remotePath: req.remotePath,
        remoteParentDir: req.remoteParentDir,
        remoteFlavor: req.remoteFlavor,
        remoteShellFlavor: req.remoteShellFlavor,
        action: req.action,
        preferredMappingId: options.preferredMappingId,
        preferredLocalPath: options.preferredLocalPath,
      };
      const attemptResolve = async () => {
        const proof = createDesktopProof(host.id, "desktop.resolve", payload);
        if (!proof) {
          throw new Error(t("connections.pairMissing"));
        }
        return callDesktopResolve({ proof, ...payload });
      };
      try {
        let res: DesktopResolveResult;
        try {
          res = await attemptResolve();
        } catch (firstErr) {
          const msg = firstErr instanceof Error ? firstErr.message : String(firstErr);
          if (msg.includes("epoch is stale") && (await refreshEpochIfStale())) {
            res = await attemptResolve();
          } else {
            throw firstErr;
          }
        }
        if (gen !== resolveGenRef.current) return;
        setResolvedHandoff(res);
      } catch (error) {
        if (gen === resolveGenRef.current) {
          toast.error(error instanceof Error ? error.message : String(error));
        }
      } finally {
        if (gen === resolveGenRef.current) {
          setResolvingHandoff(false);
        }
      }
    },
    [callDesktopResolve, host.id, refreshEpochIfStale, t, toast],
  );

  useEffect(() => {
    if (handoffReq && paired) {
      void resolveHandoffRequest(handoffReq);
    }
  }, [handoffReq, paired, resolveHandoffRequest]);

  const handleStartPair = async (purpose: "pair" | "revoke" = "pair") => {
    setBusy(true);
    try {
      const started = await callPairBegin({
        deviceId,
        deviceLabel: "Paseo Client",
        purpose,
      });
      // Code is NEVER returned over RPC; user reads it from started.challengeFilePath on this desktop!
      setChallenge({
        challengeId: started.challengeId,
        challengeFilePath: started.challengeFilePath,
        purpose,
      });
      setCodeInput("");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  };

  const handleFinishChallenge = async () => {
    if (!challenge || !codeInput.trim()) return;
    setBusy(true);
    try {
      if (challenge.purpose === "revoke") {
        await callPairRevoke({
          deviceId,
          challengeId: challenge.challengeId,
          challengeCode: codeInput.trim(),
        });
        clearPairedCredential(host.id);
        setChallenge(null);
        setCodeInput("");
        setPaired(false);
        setServerPaired(false);
        setMounts([]);
        setMappings([]);
        toast.show(t("connections.unpairedBadge"), { variant: "info" });
        return;
      }

      const secret = randomHexClient(32);
      const res = await callPairFinish({
        challengeId: challenge.challengeId,
        challengeCode: codeInput.trim(),
        deviceId,
        deviceLabel: "Paseo Client",
        deviceSecret: secret,
        replaceExisting: serverPaired,
      });
      if (res.paired) {
        savePairedCredential(host.id, {
          secret,
          hostInstanceId: res.hostInstanceId,
          epoch: res.epoch,
        });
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
    const proof = createDesktopProof(host.id, "desktop.pair.revoke", { deviceId });
    if (!proof) {
      // No local secret in this browser session -> initiate local file-verified recovery revoke.
      await handleStartPair("revoke");
      return;
    }
    setBusy(true);
    try {
      await callPairRevoke({ deviceId, proof });
      clearPairedCredential(host.id);
      setPaired(false);
      setServerPaired(false);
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
    const payload = { forceRefresh: true };
    const proof = createDesktopProof(host.id, "mounts.discover", payload);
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
    // Carry actual discovered protocol, identity, and local mountpoint — NEVER auto-guess remoteHostId
    // or default an unknown home-relative Windows SSHFS remotePrefix (`null`) to `"/"`!
    setEditingMappingId(null);
    setEditingEnabled(true);
    setLocalPrefix(mount.localMountpoint ?? "");
    setRemotePrefix(mount.remotePrefix ?? "");
    setProtocol(mount.protocol);
    setMountIdentity(mount.mountId);
    setRemoteFlavor("posix");
    setRemoteShellFlavor("unknown");
    setSshHost(mount.remoteHost ?? "");
    setSshUser(mount.remoteUser ?? "");
    setSshPort(mount.remotePort ? String(mount.remotePort) : "22");
  };

  const loadMappingForEdit = (item: MountMapping) => {
    setEditingMappingId(item.id);
    setEditingEnabled(item.enabled);
    setRemoteHostId(item.remoteHostId);
    setRemoteHostLabel(item.remoteHostLabel);
    setRemotePrefix(item.remotePrefix);
    setRemoteFlavor(item.remoteFlavor);
    setRemoteShellFlavor(item.remoteShellFlavor ?? "unknown");
    setLocalPrefix(item.localPrefix);
    setProtocol(item.protocol);
    setMountIdentity(item.mountIdentity);
    setSshHost(item.sshHost ?? "");
    setSshUser(item.sshUser ?? "");
    setSshPort(item.sshPort ? String(item.sshPort) : "22");
  };

  const handleSaveMapping = async () => {
    // Preserve leading/trailing spaces in filesystem prefixes (valid POSIX names); trim only non-path fields!
    if (!remoteHostId.trim() || remotePrefix.trim().length === 0 || localPrefix.trim().length === 0) return;
    const parsedPort = Number.parseInt(sshPort, 10);
    const mapping: MountMapping = {
      id: editingMappingId ?? randomUuidClient(),
      desktopHostId: host.id,
      remoteHostId: remoteHostId.trim(),
      remoteHostLabel: remoteHostLabel.trim() || remoteHostId.trim(),
      remotePrefix,
      remoteFlavor,
      remoteShellFlavor,
      localPrefix,
      protocol,
      mountIdentity,
      sshHost: sshHost.trim() || null,
      sshUser: sshUser.trim() || null,
      sshPort: Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535 ? parsedPort : null,
      enabled: editingMappingId ? editingEnabled : true,
    };
    const payload = { expectedRevision: mappingsRevision, mapping };
    const proof = createDesktopProof(host.id, "mapping.save", payload);
    if (!proof) return;

    setBusy(true);
    try {
      const res = await callMappingSave({ proof, ...payload });
      setMappings(res.mappings);
      setMappingsRevision(res.revision);
      if (res.status === "conflict") {
        toast.error(res.error ?? t("common.revisionConflict"));
      } else {
        resetMappingForm();
        toast.show(t("settings.saved"), { variant: "success" });
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleMapping = async (item: MountMapping) => {
    const updated: MountMapping = { ...item, enabled: !item.enabled };
    const payload = { expectedRevision: mappingsRevision, mapping: updated };
    const proof = createDesktopProof(host.id, "mapping.save", payload);
    if (!proof) return;
    try {
      const res = await callMappingSave({ proof, ...payload });
      setMappings(res.mappings);
      setMappingsRevision(res.revision);
      if (res.status === "conflict" && res.error) toast.error(res.error);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    }
  };

  const handleRemoveMapping = async (mappingId: string) => {
    const payload = { expectedRevision: mappingsRevision, mappingId };
    const proof = createDesktopProof(host.id, "mapping.remove", payload);
    if (!proof) return;
    try {
      const res = await callMappingRemove({ proof, ...payload });
      setMappings(res.mappings);
      setMappingsRevision(res.revision);
      if (editingMappingId === mappingId) resetMappingForm();
      if (res.status === "conflict" && res.error) toast.error(res.error);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    }
  };

  const handleConfirmDesktopOpen = async () => {
    if (resolvingHandoff || !resolvedHandoff?.actionToken) return;
    const token = resolvedHandoff.actionToken;
    const payload = { actionToken: token };
    const attemptOpen = async () => {
      const proof = createDesktopProof(host.id, "desktop.open", payload);
      if (!proof) throw new Error(t("connections.pairMissing"));
      return callDesktopOpen({ proof, actionToken: token });
    };
    setBusy(true);
    try {
      let res;
      try {
        res = await attemptOpen();
      } catch (firstErr) {
        const msg = firstErr instanceof Error ? firstErr.message : String(firstErr);
        if (msg.includes("epoch is stale") && (await refreshEpochIfStale())) {
          res = await attemptOpen();
        } else {
          throw firstErr;
        }
      }
      toast.show(`${res.targetLabel}: ${res.detail ?? ""}`, { variant: "success" });
      resolveGenRef.current += 1;
      setHandoffReq(null);
      setResolvedHandoff(null);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  };

  const handleParseManualLocator = () => {
    const parsedLocator = parseManualLocatorInput(manualLocator);
    if (!parsedLocator) return;
    resolveGenRef.current += 1;
    setWrongHostTarget(null);
    setResolvedHandoff(null);
    if (parsedLocator.kind === "bind") {
      // Preserve bind-only intent from manual locator -> prefill mapping editor directly!
      setHandoffReq(null);
      setEditingMappingId(null);
      setRemoteHostId(parsedLocator.remoteHostId);
      setRemoteHostLabel(parsedLocator.remoteHostName);
      setRemotePrefix(parsedLocator.remotePrefix);
      setRemoteFlavor(parsedLocator.remoteFlavor);
      setRemoteShellFlavor("unknown");
      setManualLocator("");
      return;
    }
    const req: DesktopHandoffRequest = {
      requestId: randomUuidClient(),
      desktopHostId: host.id,
      remoteHostId: parsedLocator.remoteHostId,
      remoteHostName: parsedLocator.remoteHostName,
      remotePath: parsedLocator.remotePath,
      remoteParentDir: parsedLocator.remoteParentDir,
      remoteFlavor: parsedLocator.remoteFlavor,
      remoteShellFlavor: parsedLocator.remoteShellFlavor,
      entryKind: parsedLocator.entryKind,
      action: parsedLocator.action,
      createdAtMs: Date.now(),
      expiresAtMs: Date.now() + 60_000,
    };
    setHandoffReq(req);
    setManualLocator("");
  };

  const desktopActionLabelKey = (action: DesktopActionKind): `desktopAction.${DesktopActionKind}` =>
    `desktopAction.${action}`;

  const otherHosts = hosts.filter((h) => h.serverId !== host.id);
  const wrongHostLabel =
    wrongHostTarget ? hosts.find((h) => h.serverId === wrongHostTarget)?.label ?? wrongHostTarget : null;

  return (
    <ScrollView style={{ flex: 1, backgroundColor: c.surface0 }} contentContainerStyle={{ padding: 16, gap: 16 }}>
      <View style={{ gap: 4 }}>
        <View style={{ flexDirection: "row", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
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

      {wrongHostLabel ? (
        <Banner
          theme={theme}
          tone="warning"
          icon="AlertTriangle"
          message={t("connections.handoffWrongHost", { targetHost: wrongHostLabel })}
        />
      ) : null}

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
          <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
            <Text style={[tx.title, { flex: 1 }]}>{t("connections.handoffTitle")}</Text>
            <Badge theme={theme} label={t(desktopActionLabelKey(handoffReq.action))} tone="accent" />
          </View>
          <Text style={tx.body}>
            {t("connections.handoffBody", {
              desktopHost: host.label,
              remoteHost: handoffReq.remoteHostName,
              remotePath: handoffReq.remotePath,
            })}
          </Text>
          {resolvingHandoff ? (
            <Text style={tx.muted}>{t("common.loading")}</Text>
          ) : resolvedHandoff?.status === "matched" ? (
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
                  busy={busy}
                  disabled={resolvingHandoff || !resolvedHandoff.actionToken}
                  onPress={() => void handleConfirmDesktopOpen()}
                />
                <Button
                  theme={theme}
                  label={t("dialogs.cancel")}
                  variant="ghost"
                  onPress={() => {
                    resolveGenRef.current += 1;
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
                  key={`${cand.mappingId ?? cand.source}:${cand.localPath}`}
                  theme={theme}
                  label={`${cand.label} → ${cand.localPath}`}
                  compact
                  onPress={() =>
                    void resolveHandoffRequest(handoffReq, {
                      preferredMappingId: cand.mappingId ?? undefined,
                      preferredLocalPath: cand.localPath,
                    })
                  }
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
        {legacyRePairRequired ? (
          <Banner
            theme={theme}
            tone="warning"
            icon="ShieldAlert"
            message={t("connections.legacyRePairRequired")}
          />
        ) : null}
        {capabilities && !capabilities.supportsNativeDesktopOpen ? (
          <Banner
            theme={theme}
            tone="warning"
            icon="MonitorOff"
            message={capabilities.desktopOpenUnavailableReason ?? t("common.noGuiSession")}
          />
        ) : null}
        {paired ? (
          <View style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <Text style={tx.monoMuted}>
              {pairedAt ? t("connections.pairedSince", { time: pairedAt }) : host.id}
            </Text>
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
              {t("connections.pairFileHint", { path: challenge.challengeFilePath })}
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
                disabled={!codeInput.trim()}
                onPress={() => void handleFinishChallenge()}
              />
              <Button
                theme={theme}
                label={t("dialogs.cancel")}
                variant="ghost"
                onPress={() => {
                  setChallenge(null);
                  setCodeInput("");
                }}
              />
            </View>
          </View>
        ) : (
          <View style={{ gap: 8 }}>
            <Text style={tx.muted}>{t("connections.pairMissing")}</Text>
            <View style={{ flexDirection: "row", gap: 8, flexWrap: "wrap" }}>
              <Button
                theme={theme}
                label={t("connections.pairStart")}
                icon="KeyRound"
                variant="primary"
                busy={busy}
                disabled={Boolean(capabilities && !capabilities.supportsNativeDesktopOpen)}
                onPress={() => void handleStartPair("pair")}
              />
              {serverPaired ? (
                <Button
                  theme={theme}
                  label={t("connections.pairRevoke")}
                  icon="Unlink"
                  variant="danger"
                  busy={busy}
                  onPress={() => void handleStartPair("revoke")}
                />
              ) : null}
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
                      {mount.localMountpoint ?? mount.remoteUri ?? mount.mountId}
                    </Text>
                    {mount.localMountpoint ? (
                      <Button
                        theme={theme}
                        label={t("connections.bindMount")}
                        compact
                        onPress={() => prefillFromMount(mount)}
                      />
                    ) : null}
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

      {/* Persistent Mappings CRUD (add, edit in place, toggle, remove) */}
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
                    borderColor: editingMappingId === item.id ? c.accent : c.border,
                    borderRadius: 5,
                    padding: 8,
                    backgroundColor: c.surface0,
                    gap: 4,
                  }}
                >
                  <View style={{ flexDirection: "row", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                    <Icon name="ArrowLeftRight" size={13} color={c.accent} />
                    <Text numberOfLines={1} style={[tx.body, { flex: 1, fontWeight: "600" }]}>
                      {item.remoteHostLabel}
                    </Text>
                    <Badge theme={theme} label={item.protocol.toUpperCase()} />
                    <Button
                      theme={theme}
                      label={t("connections.editMapping")}
                      icon="Pencil"
                      compact
                      onPress={() => loadMappingForEdit(item)}
                    />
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
          <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}>
            <Text style={tx.microLabel}>
              {editingMappingId ? t("connections.editMapping") : t("connections.addMapping")}
            </Text>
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

          {otherHosts.length > 0 ? (
            <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
              {otherHosts.map((h) => (
                <Button
                  key={h.serverId}
                  theme={theme}
                  label={`${h.label} (${h.serverId})`}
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
            <View style={{ flexDirection: "row", gap: 6, flexWrap: "wrap" }}>
              {(["posix", "win32"] as const).map((fl) => (
                <Button
                  key={fl}
                  theme={theme}
                  label={fl.toUpperCase()}
                  compact
                  variant={remoteFlavor === fl ? "primary" : "secondary"}
                  onPress={() => {
                    setRemoteFlavor(fl);
                    if (fl === "win32" && remoteShellFlavor === "posix") {
                      setRemoteShellFlavor("unknown");
                    }
                  }}
                />
              ))}
              {(["sshfs", "sftp", "smb", "nfs", "fuse-t"] as const).map((proto) => (
                <Button
                  key={proto}
                  theme={theme}
                  label={proto.toUpperCase()}
                  compact
                  variant={protocol === proto ? "primary" : "secondary"}
                  onPress={() => setProtocol(proto)}
                />
              ))}
            </View>
            <View style={{ gap: 4 }}>
              <Text style={tx.microLabel}>{t("connections.remoteShellFlavor")}</Text>
              <View style={{ flexDirection: "row", gap: 6, flexWrap: "wrap" }}>
                {(
                  [
                    { id: "posix", label: t("connections.shellPosix") },
                    { id: "cmd", label: t("connections.shellCmd") },
                    { id: "powershell", label: t("connections.shellPowershell") },
                    { id: "unknown", label: t("connections.shellUnknown") },
                  ] as const
                ).map((sh) => (
                  <Button
                    key={sh.id}
                    theme={theme}
                    label={sh.label}
                    compact
                    variant={remoteShellFlavor === sh.id ? "primary" : "secondary"}
                    onPress={() => setRemoteShellFlavor(sh.id)}
                  />
                ))}
              </View>
            </View>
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
            <View style={{ flexDirection: "row", gap: 8 }}>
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
 * Surfaces load/validation/save errors cleanly and saves `preferredDesktopHostId`
 * explicitly via draft + Save (never issuing revision-checked writes per keystroke).
 */
export function SettingsScreen({ theme }: PluginSurfaceProps) {
  const { t } = useTranslation(messages);
  const toast = useToast();
  const tx = useText(theme);
  const c = theme.colors;
  const hostPolicy = useSettings(hostSettingsDefinition);
  const devicePrefs = useSettings(deviceSettingsDefinition);
  const hosts = useHosts();

  const [preferredHostDraft, setPreferredHostDraft] = useState("");
  const initializedDraftRef = useRef(false);
  const prefsReady = devicePrefs.status === "ready";
  const persistedDesktopHostId = prefsReady ? devicePrefs.values.preferredDesktopHostId : "";

  useEffect(() => {
    if (prefsReady && !initializedDraftRef.current) {
      initializedDraftRef.current = true;
      setPreferredHostDraft(persistedDesktopHostId);
    }
  }, [persistedDesktopHostId, prefsReady]);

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
                label={t("settings.sameWindowHandoff")}
                hint={t("settings.sameWindowHandoffHint")}
                value={devicePrefs.values.enableSameWindowHandoff}
                disabled={devicePrefs.saving}
                onValueChange={(next) => {
                  void saveDevicePrefs(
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
                  void saveDevicePrefs(
                    { ...devicePrefs.values, showPreviewPaneOnWide: next },
                    devicePrefs.revision,
                  );
                }}
              />
              <View style={{ padding: 12, gap: 8 }}>
                <Text style={tx.body}>{t("settings.preferredDesktopHost")}</Text>
                {hosts.length > 0 ? (
                  <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                    {hosts.map((h) => (
                      <Button
                        key={h.serverId}
                        theme={theme}
                        label={`${h.label} (${h.serverId})`}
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
                    placeholder={hosts[0]?.serverId ?? "srv_local"}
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
    </ScrollView>
  );
}
