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
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Text, View } from "react-native";
import {
  desktopInfo,
  mappingList,
  mappingRemove,
  mappingSave,
  mountsDiscover,
} from "../shared/contracts";
import { areRemotePrefixesEqual, isAbsolutePathForFlavor, normalizePrefixPath } from "../shared/frames";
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
import {
  autoMaterializeMountMappings,
  hasPositiveDesktopLocalitySync,
  isDesktopTargetLocallyAuthorizedLive,
  resolveDesktopExecutionTarget,
} from "./local-desktop";
import { messages } from "./messages";
import { Badge, Banner, Button, Divider, useText } from "./ui";
import {
  hasPaseoDaemonRegistry,
  listDesktopHostBridges,
  readHostCapabilitiesMeta,
  readPaseoHostEndpoints,
  rememberHostCapabilitiesMeta,
  subscribeDesktopMappingsChanged,
  type RegisteredDesktopHostBridge,
} from "./web";

function isDesktopTargetStillAuthorizedSync(
  bridge: RegisteredDesktopHostBridge | null,
  preferredDesktopHostId: string,
  currentHostId: string,
  liveHosts: ReadonlyArray<{ serverId: string; status: string }>,
): boolean {
  const pref = preferredDesktopHostId.trim();
  if (bridge) {
    const bid = bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? null;
    if (!bid) return false;
    const summary = liveHosts.find((h) => h.serverId === bid);
    if (summary && summary.status !== "online") return false;
    if (bridge.cachedInfo?.capabilities.supportsNativeDesktopOpen === false) return false;
    if (!bridge.key.startsWith("zero-install:") && !listDesktopHostBridges().includes(bridge)) {
      return false;
    }
    // Explicit preference overrides locality ONLY when it matches THIS exact target desktop!
    if (pref.length > 0 && pref === bid) {
      return true;
    }
    return hasPositiveDesktopLocalitySync(bid, liveHosts);
  }
  if (pref.length > 0 && pref === currentHostId) {
    return true;
  }
  return hasPositiveDesktopLocalitySync(currentHostId, liveHosts);
}

async function isDesktopTargetStillAuthorizedLive(
  bridge: RegisteredDesktopHostBridge | null,
  preferredDesktopHostId: string,
  currentHostId: string,
  liveHosts: ReadonlyArray<{ serverId: string; status: string }>,
): Promise<boolean> {
  const pref = preferredDesktopHostId.trim();
  const targetId = bridge ? (bridge.hostId ?? bridge.cachedInfo?.selfServerId ?? null) : currentHostId;
  if (!targetId) return false;
  if (bridge) {
    const summary = liveHosts.find((h) => h.serverId === targetId);
    if (summary && summary.status !== "online") return false;
    if (bridge.cachedInfo?.capabilities.supportsNativeDesktopOpen === false) return false;
    if (!bridge.key.startsWith("zero-install:") && !listDesktopHostBridges().includes(bridge)) {
      return false;
    }
  }
  if (pref.length > 0 && pref === targetId) {
    return true;
  }
  return isDesktopTargetLocallyAuthorizedLive(targetId, liveHosts);
}

function resolveLiveSshHintForRemote(
  remoteHostId: string,
  fallbackHint?: string | null,
  connectedHosts?: ReadonlyArray<{ serverId: string; targetDescription: string }>,
): ReturnType<typeof parseSshTargetHint> {
  if (hasPaseoDaemonRegistry()) {
    const liveProfile = readPaseoHostEndpoints().get(remoteHostId) ?? null;
    if (liveProfile !== null) {
      // Authoritative registry profile with no SSH endpoint is explicit absence!
      return parseSshTargetHint(liveProfile.sshTargetHint);
    }
  }
  const fromFallback = parseSshTargetHint(fallbackHint);
  if (fromFallback) return fromFallback;
  const conn = connectedHosts?.find((h) => h.serverId === remoteHostId);
  return parseSshTargetHint(conn?.targetDescription);
}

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
  modalInstanceId = 0,
  isBridgeValid,
  authorizeBridge,
  revalidateBridge,
  remoteHostId,
  remoteHostLabel,
  remotePrefix,
  remoteFlavor,
  remoteHomePath,
  workspaceRootPath,
  remoteHostName,
  sshTargetHint,
  hasPendingAction = true,
  skipInitialForceMountScan = false,
  onBound,
  onClose,
}: {
  theme: PluginSurfaceProps["theme"];
  open: boolean;
  desktopBridge: RegisteredDesktopHostBridge | null;
  modalInstanceId?: number;
  isBridgeValid?: () => boolean;
  authorizeBridge?: () => Promise<boolean>;
  revalidateBridge?: () => Promise<boolean | { ok: boolean; sshTargetHint?: string }>;
  remoteHostId: string;
  remoteHostLabel: string;
  remotePrefix: string;
  remoteFlavor: PlatformFlavor;
  remoteHomePath?: string | null;
  workspaceRootPath?: string | null;
  remoteHostName?: string | null;
  sshTargetHint?: string;
  hasPendingAction?: boolean;
  skipInitialForceMountScan?: boolean;
  onBound(boundInstanceId?: number): void;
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
  const [loadedInstanceKey, setLoadedInstanceKey] = useState<string | null>(null);
  const loadedInstanceKeyRef = useRef<string | null>(null);
  const mountedRef = useRef(true);
  const openRef = useRef(open);
  openRef.current = open;
  const bridgeRef = useRef(desktopBridge);
  bridgeRef.current = desktopBridge;
  const modalInstanceIdRef = useRef(modalInstanceId);
  modalInstanceIdRef.current = modalInstanceId;
  const isBridgeValidRef = useRef(isBridgeValid);
  isBridgeValidRef.current = isBridgeValid;
  const authorizeBridgeRef = useRef(authorizeBridge);
  authorizeBridgeRef.current = authorizeBridge;
  const revalidateBridgeRef = useRef(revalidateBridge);
  revalidateBridgeRef.current = revalidateBridge;
  const skipInitialForceMountScanRef = useRef(skipInitialForceMountScan);
  skipInitialForceMountScanRef.current = skipInitialForceMountScan;
  const loadSeqRef = useRef(0);
  const surfaceOriginTagRef = useRef(`quickbind:${Math.random().toString(36).slice(2)}:${Date.now()}`);
  const initializedKeyRef = useRef<string | null>(null);
  const hasCommittedInitialPrefillRef = useRef<string | null>(null);
  const instanceKey = open && desktopBridge ? `${desktopBridge.key}::${remoteHostId}::${modalInstanceId}` : null;
  const snapshotReady = Boolean(instanceKey) && loadedInstanceKey === instanceKey && !loading;

  const resetDraftState = useCallback(() => {
    loadedInstanceKeyRef.current = null;
    hasCommittedInitialPrefillRef.current = null;
    setLoadedInstanceKey(null);
    setMounts([]);
    setHostMappings([]);
    setEditingMappingId(null);
    setSelectedMount(null);
    setLocalPrefix("");
    setPrefixInput(remotePrefix || "/");
  }, [remotePrefix]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const isTargetStillValid = useCallback(
    (expectedBridge: RegisteredDesktopHostBridge, expectedInstanceId: number): boolean => {
      if (
        !mountedRef.current ||
        !openRef.current ||
        bridgeRef.current !== expectedBridge ||
        modalInstanceIdRef.current !== expectedInstanceId
      ) {
        return false;
      }
      if (isBridgeValidRef.current && !isBridgeValidRef.current()) return false;
      return true;
    },
    [],
  );

  const parsedSshHint = parseSshTargetHint(sshTargetHint);

  const loadModalState = useCallback(
    async (forceMountScan: boolean, prefillFromExisting: boolean, expectedInstanceKey: string) => {
      const myInstanceId = modalInstanceIdRef.current;
      if (!desktopBridge || !isTargetStillValid(desktopBridge, myInstanceId)) return;
      const myBridge = desktopBridge;
      const mySeq = ++loadSeqRef.current;
      const isCurrentLoad = (): boolean =>
        mySeq === loadSeqRef.current && isTargetStillValid(myBridge, myInstanceId);
      const isCurrentLoadAuthorized = async (): Promise<boolean> => {
        if (!isCurrentLoad()) return false;
        if (authorizeBridgeRef.current && !(await authorizeBridgeRef.current())) return false;
        return isCurrentLoad();
      };
      setLoading(true);
      try {
        let effectiveSshHint = sshTargetHint;
        if (revalidateBridgeRef.current) {
          const reval = await revalidateBridgeRef.current();
          if (typeof reval === "boolean") {
            if (!reval) return;
          } else {
            if (!reval.ok) return;
            effectiveSshHint = reval.sshTargetHint;
          }
        }
        if (!(await isCurrentLoadAuthorized())) return;
        const [mountsRes, mapRes] = await Promise.all([
          myBridge
            .discoverMounts(forceMountScan, { authorize: isCurrentLoadAuthorized })
            .catch(() => ({ mounts: [] as DiscoveredMount[] })),
          myBridge.listMappings({ isStillValid: isCurrentLoad, authorize: isCurrentLoadAuthorized }),
        ]);
        if (!(await isCurrentLoadAuthorized())) return;
        const effectivePrefill = prefillFromExisting || hasCommittedInitialPrefillRef.current !== expectedInstanceKey;
        let finalMappings = mapRes.mappings;
        if (effectivePrefill) {
          const matRes = await autoMaterializeMountMappings({
            bridge: myBridge,
            remoteHostId,
            remoteHostLabel,
            remoteHomePath,
            workspaceRootPath,
            sampleRemotePath: remotePrefix,
            remoteHostName,
            sshTargetHint: effectiveSshHint,
            remoteFlavor,
            preloadedMounts: mountsRes.mounts,
            preloadedMappings: mapRes,
            originTag: surfaceOriginTagRef.current,
            isStillValid: isCurrentLoad,
            authorize: isCurrentLoadAuthorized,
          }).catch(() => null);
          if (!(await isCurrentLoadAuthorized())) return;
          if (matRes) {
            finalMappings = matRes.mappings;
          }
        }
        const forHost = finalMappings.filter((m) => m.remoteHostId === remoteHostId);
        setMounts(mountsRes.mounts);
        setHostMappings(forHost);
        if (effectivePrefill) {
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
              sshUser: parseSshTargetHint(effectiveSshHint)?.user ?? single.remoteUser,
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
          hasCommittedInitialPrefillRef.current = expectedInstanceKey;
        }
        loadedInstanceKeyRef.current = expectedInstanceKey;
        setLoadedInstanceKey(expectedInstanceKey);
      } catch {
        // Keep mutations disabled if mapping snapshot failed to load for this modal instance.
        if (mountedRef.current && mySeq === loadSeqRef.current) {
          loadedInstanceKeyRef.current = null;
          setLoadedInstanceKey(null);
        }
      } finally {
        if (mountedRef.current && mySeq === loadSeqRef.current) {
          setLoading(false);
        }
      }
    },
    [
      desktopBridge,
      isTargetStillValid,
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
    if (!open || !desktopBridge || !instanceKey) {
      if (initializedKeyRef.current !== null || loadedInstanceKeyRef.current !== null) {
        loadSeqRef.current += 1;
        initializedKeyRef.current = null;
        resetDraftState();
      }
      return;
    }
    const isNewInstance = initializedKeyRef.current !== instanceKey;
    if (isNewInstance) {
      resetDraftState();
      initializedKeyRef.current = instanceKey;
    }
    void loadModalState(!skipInitialForceMountScanRef.current, isNewInstance, instanceKey);
  }, [desktopBridge, instanceKey, loadModalState, open, resetDraftState]);

  useEffect(() => {
    if (!open || !desktopBridge || !instanceKey) return;
    return subscribeDesktopMappingsChanged((originTag) => {
      if (originTag === surfaceOriginTagRef.current) return;
      void loadModalState(false, false, instanceKey);
    });
  }, [desktopBridge, instanceKey, loadModalState, open]);

  const handleSave = async () => {
    const myInstanceId = modalInstanceIdRef.current;
    const myInstanceKey = desktopBridge ? `${desktopBridge.key}::${remoteHostId}::${myInstanceId}` : null;
    if (
      !desktopBridge ||
      !myInstanceKey ||
      loadedInstanceKeyRef.current !== myInstanceKey ||
      !localPrefix.trim() ||
      !prefixInput.trim() ||
      !isTargetStillValid(desktopBridge, myInstanceId)
    ) {
      return;
    }
    const myBridge = desktopBridge;
    const isMutationStillValid = (): boolean =>
      isTargetStillValid(myBridge, myInstanceId) && loadedInstanceKeyRef.current === myInstanceKey;
    const isMutationAuthorized = async (): Promise<boolean> => {
      if (!isMutationStillValid()) return false;
      if (authorizeBridgeRef.current && !(await authorizeBridgeRef.current())) return false;
      return isMutationStillValid();
    };
    setSaving(true);
    try {
      if (!(await isMutationAuthorized())) return;
      const current = await myBridge.listMappings({
        isStillValid: isMutationStillValid,
        authorize: isMutationAuthorized,
      });
      if (!(await isMutationAuthorized())) return;
      let effectiveSshHint = sshTargetHint;
      if (revalidateBridgeRef.current) {
        const reval = await revalidateBridgeRef.current();
        if (typeof reval === "boolean") {
          if (!reval) return;
        } else {
          if (!reval.ok) return;
          effectiveSshHint = reval.sshTargetHint;
        }
      }
      if (!(await isMutationAuthorized())) return;
      const trimmedPrefix = prefixInput.trim();
      const trimmedLocal = localPrefix.trim();
      const normLocal = normalizeLocalPrefixForMatch(trimmedLocal);
      const selectedCoversLocal = Boolean(
        selectedMount?.localMountpoint &&
          (() => {
            const normSel = normalizeLocalPrefixForMatch(selectedMount.localMountpoint);
            const selBase = normSel.endsWith("/") ? normSel : `${normSel}/`;
            return normLocal === normSel || normLocal.startsWith(selBase);
          })(),
      );
      const coveringMount = findCoveringDiscoveredMount(trimmedLocal, mounts);
      const effectiveMount = selectedCoversLocal ? selectedMount : coveringMount;
      const normTrimmedRemote = normalizePrefixPath(trimmedPrefix, remoteFlavor) || trimmedPrefix;
      const matchedExisting = editingMappingId
        ? current.mappings.find((m) => m.id === editingMappingId)
        : current.mappings.find(
            (m) =>
              m.remoteHostId === remoteHostId &&
              (areRemotePrefixesEqual(
                m.remotePrefix,
                trimmedPrefix,
                remoteFlavor === "win32" || m.remoteFlavor === "win32" ? "win32" : "posix",
              ) ||
                (normalizePrefixPath(m.remotePrefix, m.remoteFlavor) || m.remotePrefix.trim()) === normTrimmedRemote),
          );
      // Promote user-confirmed edits of auto-generated mappings (`map-auto-*`) to manual IDs atomically!
      const promotedFromAutoId = matchedExisting?.id.startsWith("map-auto-") ? matchedExisting.id : null;
      const manualExisting = matchedExisting && !promotedFromAutoId ? matchedExisting : null;
      const nextId = manualExisting ? manualExisting.id : `map-${randomUuidClient().slice(0, 12)}`;
      const proto: MountProtocol = effectiveMount?.protocol ?? matchedExisting?.protocol ?? "sshfs";
      const isSshProto = proto === "sshfs" || proto === "sftp" || proto === "fuse-t";
      const preservedMountIdentity =
        effectiveMount?.mountId ??
        (matchedExisting &&
        normalizeLocalPrefixForMatch(matchedExisting.localPrefix) === normLocal
          ? matchedExisting.mountIdentity
          : null);
      // Quick Bind edits only paths: preserve a manual mapping's SSH fields strictly as a unit,
      // and derive SSH fields ONLY for new or promoted automatic mappings!
      let resolvedSshHost: string | null;
      let resolvedSshUser: string | null;
      let resolvedSshPort: number | null;
      if (manualExisting) {
        resolvedSshHost = manualExisting.sshHost;
        resolvedSshUser = manualExisting.sshHost ? manualExisting.sshUser : null;
        resolvedSshPort = manualExisting.sshHost ? manualExisting.sshPort : null;
      } else {
        const liveSshProfile = resolveLiveSshHintForRemote(
          remoteHostId,
          effectiveSshHint,
          myBridge.cachedInfo?.connectedHosts,
        );
        resolvedSshHost = isSshProto
          ? (effectiveMount?.remoteHost ?? liveSshProfile?.host ?? null)
          : (liveSshProfile?.host ?? null);
        const mountMatchesChosenHost = Boolean(
          isSshProto &&
            resolvedSshHost &&
            effectiveMount?.remoteHost &&
            effectiveMount.remoteHost.toLowerCase() === resolvedSshHost.toLowerCase(),
        );
        const profileMatchesChosenHost = Boolean(
          resolvedSshHost &&
            liveSshProfile?.host &&
            liveSshProfile.host.toLowerCase() === resolvedSshHost.toLowerCase(),
        );
        resolvedSshUser = resolvedSshHost
          ? ((mountMatchesChosenHost ? effectiveMount?.remoteUser : null) ??
              (profileMatchesChosenHost ? liveSshProfile?.user : null) ??
              null)
          : null;
        resolvedSshPort = resolvedSshHost
          ? ((mountMatchesChosenHost ? effectiveMount?.remotePort : null) ??
              (profileMatchesChosenHost ? liveSshProfile?.port : null) ??
              null)
          : null;
      }
      const mapping: MountMapping = {
        id: nextId,
        desktopHostId: myBridge.hostId ?? myBridge.cachedInfo?.selfServerId ?? "local",
        remoteHostId,
        remoteHostLabel,
        remotePrefix: trimmedPrefix,
        remoteFlavor,
        remoteShellFlavor:
          manualExisting?.remoteShellFlavor ?? (remoteFlavor === "posix" ? "posix" : "unknown"),
        localPrefix: trimmedLocal,
        protocol: proto,
        mountIdentity: preservedMountIdentity,
        sshHost: resolvedSshHost,
        sshUser: resolvedSshUser,
        sshPort: resolvedSshPort,
        enabled: true,
      };
      const res = await myBridge.saveMapping(current.revision, mapping, {
        isStillValid: isMutationStillValid,
        authorize: isMutationAuthorized,
        ...(promotedFromAutoId ? { replaceMappingIds: [promotedFromAutoId] } : {}),
      });
      if (!isMutationStillValid()) return;
      if (res.status === "saved") {
        setHostMappings(res.mappings.filter((m) => m.remoteHostId === remoteHostId));
        toast.show(t("settings.saved"), { variant: "success" });
        onBound(myInstanceId);
      } else {
        toast.error(res.error ?? t("common.revisionConflict"));
      }
    } catch (error) {
      if (isMutationStillValid()) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    } finally {
      if (mountedRef.current) {
        setSaving(false);
      }
    }
  };

  const handleRemove = async (mappingId: string) => {
    const myInstanceId = modalInstanceIdRef.current;
    const myInstanceKey = desktopBridge ? `${desktopBridge.key}::${remoteHostId}::${myInstanceId}` : null;
    if (
      !desktopBridge ||
      !myInstanceKey ||
      loadedInstanceKeyRef.current !== myInstanceKey ||
      !isTargetStillValid(desktopBridge, myInstanceId)
    ) {
      return;
    }
    const myBridge = desktopBridge;
    const isMutationStillValid = (): boolean =>
      isTargetStillValid(myBridge, myInstanceId) && loadedInstanceKeyRef.current === myInstanceKey;
    const isMutationAuthorized = async (): Promise<boolean> => {
      if (!isMutationStillValid()) return false;
      if (authorizeBridgeRef.current && !(await authorizeBridgeRef.current())) return false;
      return isMutationStillValid();
    };
    setSaving(true);
    try {
      if (!(await isMutationAuthorized())) return;
      const current = await myBridge.listMappings({
        isStillValid: isMutationStillValid,
        authorize: isMutationAuthorized,
      });
      if (!(await isMutationAuthorized())) return;
      if (revalidateBridgeRef.current) {
        const reval = await revalidateBridgeRef.current();
        if (typeof reval === "boolean" ? !reval : !reval.ok) {
          return;
        }
      }
      if (!(await isMutationAuthorized())) return;
      const res = await myBridge.removeMapping(current.revision, mappingId, {
        isStillValid: isMutationStillValid,
        authorize: isMutationAuthorized,
      });
      if (!isMutationStillValid()) return;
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
      if (isTargetStillValid(myBridge, myInstanceId)) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    } finally {
      if (mountedRef.current) {
        setSaving(false);
      }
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
                      disabled={!snapshotReady || saving}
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
                      disabled={!snapshotReady || saving}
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
                    (!hm.id.startsWith("map-auto-") &&
                      Boolean(m.localMountpoint) &&
                      normalizeLocalPrefixForMatch(hm.localPrefix) ===
                        normalizeLocalPrefixForMatch(m.localMountpoint!)),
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
              disabled={!snapshotReady || saving || !localPrefix.trim() || !prefixInput.trim()}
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
  const lastPersistedRef = useRef<string | null>(null);
  const devicePrefsLoading = devicePrefs.status === "loading";
  const prefsReady = devicePrefs.status === "ready";
  const persistedDesktopHostId = prefsReady ? devicePrefs.values.preferredDesktopHostId : "";

  const hostsKey = useMemo(
    () => hosts.map((h) => `${h.serverId}:${h.status}:${h.label}`).join("|"),
    [hosts],
  );
  const hostsRef = useRef(hosts);
  hostsRef.current = hosts;
  const stableHosts = useMemo(() => {
    void hostsKey;
    return hostsRef.current;
  }, [hostsKey]);

  const [mounts, setMounts] = useState<DiscoveredMount[]>([]);
  const [mappings, setMappings] = useState<MountMapping[]>([]);
  const [mappingsRevision, setMappingsRevision] = useState("rev-0-empty");
  const [mountBusy, setMountBusy] = useState(false);
  const [mutatingBusy, setMutatingBusy] = useState(false);
  const controlsBusy = mountBusy || mutatingBusy;
  const activeBridgeRef = useRef<RegisteredDesktopHostBridge | null>(null);
  const activeDesktopIdentityRef = useRef<string | null>(null);
  const activeSshHintRef = useRef<string | undefined>(undefined);
  const selfHostHasGuiRef = useRef<boolean | null>(null);
  const persistedDesktopHostIdRef = useRef(persistedDesktopHostId);
  persistedDesktopHostIdRef.current = persistedDesktopHostId;
  const [activeDesktopLabel, setActiveDesktopLabel] = useState<string | null>(null);
  const [committedSelectionKey, setCommittedSelectionKey] = useState<string | null>(null);
  const committedSelectionKeyRef = useRef<string | null>(null);
  const mountedRef = useRef(true);
  const loadGenRef = useRef(0);
  const surfaceOriginTagRef = useRef(`settings:${Math.random().toString(36).slice(2)}:${Date.now()}`);
  const mutGenRef = useRef(0);
  const prevPersistedForLoadRef = useRef<string | null>(null);
  const selectionKey = `${host.id}::${persistedDesktopHostId.trim()}`;
  const selectionKeyRef = useRef(selectionKey);
  selectionKeyRef.current = selectionKey;
  const prevSelectionKeyRef = useRef(selectionKey);

  const snapshotMatchesSelection = !devicePrefsLoading && committedSelectionKey === selectionKey;
  const mutationsDisabled = controlsBusy || !snapshotMatchesSelection || !activeDesktopLabel;

  const [editingMappingId, setEditingMappingId] = useState<string | null>(null);
  const [remoteHostId, setRemoteHostId] = useState("");
  const [remoteHostLabel, setRemoteHostLabel] = useState("");
  const [remotePrefix, setRemotePrefix] = useState("/");
  const [remoteFlavor, setRemoteFlavor] = useState<PlatformFlavor>("posix");
  const [localPrefix, setLocalPrefix] = useState("");
  const [protocol, setProtocol] = useState<MountProtocol>("sshfs");
  const [mountIdentity, setMountIdentity] = useState<string | null>(null);
  const [sshHost, setSshHost] = useState("");
  const [sshUser, setSshUser] = useState("");
  const [sshPort, setSshPort] = useState("");
  const sshEditedRef = useRef({ host: false, user: false, port: false });
  const [remoteShellFlavor, setRemoteShellFlavor] = useState<RemoteShellFlavor>("posix");

  const resetMappingForm = useCallback(() => {
    setEditingMappingId(null);
    setRemoteHostId("");
    setRemoteHostLabel("");
    setRemotePrefix("/");
    setRemoteFlavor("posix");
    setLocalPrefix("");
    setProtocol("sshfs");
    setMountIdentity(null);
    setSshHost("");
    setSshUser("");
    setSshPort("");
    sshEditedRef.current = { host: false, user: false, port: false };
    setRemoteShellFlavor("posix");
  }, []);

  const clearDesktopSnapshot = useCallback(
    (markCommittedKey: string | null) => {
      if (activeDesktopIdentityRef.current !== null) {
        resetMappingForm();
      }
      activeBridgeRef.current = null;
      activeDesktopIdentityRef.current = null;
      activeSshHintRef.current = undefined;
      committedSelectionKeyRef.current = markCommittedKey;
      setCommittedSelectionKey(markCommittedKey);
      setActiveDesktopLabel(null);
      setMounts([]);
      setMappings([]);
      setMappingsRevision("rev-0-empty");
    },
    [resetMappingForm],
  );

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Immediately invalidate stale desktop snapshot and edit draft whenever selection changes!
  useEffect(() => {
    if (prevSelectionKeyRef.current !== selectionKey) {
      prevSelectionKeyRef.current = selectionKey;
      resetMappingForm();
      clearDesktopSnapshot(null);
    }
  }, [clearDesktopSnapshot, resetMappingForm, selectionKey]);

  useEffect(() => {
    if (!prefsReady) return;
    const normalized = persistedDesktopHostId.trim();
    if (lastPersistedRef.current !== normalized) {
      lastPersistedRef.current = normalized;
      setPreferredHostDraft(normalized);
    }
  }, [persistedDesktopHostId, prefsReady]);

  const loadMountsAndMappings = useCallback(
    async (options: { forceRefresh?: boolean; clearSuppressed?: boolean } = {}) => {
      if (devicePrefsLoading) return;
      const forceRefresh = Boolean(options.forceRefresh);
      const clearSuppressed = Boolean(options.clearSuppressed);
      const mySelectionKey = selectionKeyRef.current;
      const myGen = ++loadGenRef.current;
      const isLoadStillValid = (): boolean =>
        mountedRef.current && myGen === loadGenRef.current && selectionKeyRef.current === mySelectionKey;
      if (committedSelectionKeyRef.current !== mySelectionKey) {
        clearDesktopSnapshot(null);
      }
      setMountBusy(true);
      try {
        const selfInfo = await callDesktopInfo({ readOnly: true }).catch(() => null);
        if (!isLoadStillValid()) return;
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
        const cachedSelfMeta = readHostCapabilitiesMeta(host.id);
        const effectiveSelfOs = selfInfo?.capabilities.os ?? cachedSelfMeta?.os ?? null;
        const effectiveSelfGui = selfInfo?.capabilities.supportsNativeDesktopOpen ?? null;
        selfHostHasGuiRef.current = effectiveSelfGui;

        const target = await resolveDesktopExecutionTarget({
          currentHostId: host.id,
          hosts: stableHosts,
          preferredDesktopHostId: persistedDesktopHostId,
          forceRefresh,
          currentHostOs: effectiveSelfOs,
          currentHostHasGui: effectiveSelfGui,
        });
        if (!isLoadStillValid()) return;

        if (target.kind === "remote_bridge") {
          const remoteBridge = target.bridge;
          const isLoadBridgeStillValid = (): boolean =>
            isLoadStillValid() &&
            isDesktopTargetStillAuthorizedSync(remoteBridge, persistedDesktopHostId, host.id, hostsRef.current);
          const isLoadBridgeStillValidLive = async (): Promise<boolean> =>
            isLoadStillValid() &&
            (await isDesktopTargetStillAuthorizedLive(remoteBridge, persistedDesktopHostId, host.id, hostsRef.current));
          if (!(await isLoadBridgeStillValidLive())) {
            clearDesktopSnapshot(null);
            return;
          }
          const nextDesktopIdentity = `remote:${remoteBridge.hostId ?? remoteBridge.cachedInfo?.selfServerId ?? remoteBridge.key}`;
          const matchedHostSummary = stableHosts.find(
            (h) =>
              h.serverId === remoteBridge.hostId ||
              (remoteBridge.cachedInfo?.selfServerId && h.serverId === remoteBridge.cachedInfo.selfServerId),
          );
          const desktopName =
            matchedHostSummary?.label ??
            remoteBridge.label ??
            remoteBridge.cachedInfo?.capabilities.hostname ??
            remoteBridge.hostId ??
            host.label;
          const canReusePreloadedMounts = Boolean(
            target.preloadedMounts && (!forceRefresh || target.freshlyProbedMounts),
          );
          const canReusePreloadedMappings = Boolean(target.preloadedMappings);
          const [mRes, mapRes] = await Promise.all([
            canReusePreloadedMounts
              ? Promise.resolve({ mounts: target.preloadedMounts! })
              : remoteBridge.discoverMounts(forceRefresh && !target.freshlyProbedMounts, {
                  authorize: isLoadBridgeStillValidLive,
                }),
            canReusePreloadedMappings
              ? Promise.resolve(target.preloadedMappings!)
              : remoteBridge.listMappings({ isStillValid: isLoadBridgeStillValid, authorize: isLoadBridgeStillValidLive }),
          ]);
          if (!(await isLoadBridgeStillValidLive())) {
            if (isLoadStillValid()) clearDesktopSnapshot(null);
            return;
          }
          const matRes = await autoMaterializeMountMappings({
            bridge: remoteBridge,
            remoteHostId: host.id,
            remoteHostLabel: host.label,
            remoteHomePath: selfInfo?.capabilities.homePath ?? cachedSelfMeta?.homePath ?? null,
            remoteHostName: selfInfo?.capabilities.hostname ?? cachedSelfMeta?.hostname ?? null,
            sshTargetHint: target.sshTargetHint,
            remoteFlavor: selfInfo?.capabilities.pathFlavor ?? cachedSelfMeta?.pathFlavor ?? "posix",
            clearSuppressed,
            preloadedMounts: mRes.mounts,
            preloadedMappings: mapRes,
            originTag: surfaceOriginTagRef.current,
            isStillValid: isLoadBridgeStillValid,
            authorize: isLoadBridgeStillValidLive,
          }).catch(() => null);
          if (!(await isLoadBridgeStillValidLive())) {
            if (isLoadStillValid()) clearDesktopSnapshot(null);
            return;
          }
          const finalMappings = matRes ? matRes.mappings : mapRes.mappings;
          const finalRevision = matRes ? matRes.revision : mapRes.revision;
          // If Auto resolved a different desktop host under the same selectionKey, clear stale edit draft!
          const desktopIdentityChanged =
            activeDesktopIdentityRef.current !== null && activeDesktopIdentityRef.current !== nextDesktopIdentity;
          if (desktopIdentityChanged) {
            resetMappingForm();
          }
          activeBridgeRef.current = remoteBridge;
          activeDesktopIdentityRef.current = nextDesktopIdentity;
          activeSshHintRef.current = target.sshTargetHint;
          committedSelectionKeyRef.current = mySelectionKey;
          setCommittedSelectionKey(mySelectionKey);
          setActiveDesktopLabel(desktopName);
          if (desktopIdentityChanged) {
            setRemoteHostId(host.id);
            setRemoteHostLabel(host.label);
          } else {
            setRemoteHostId((prev) => prev || host.id);
            setRemoteHostLabel((prev) => prev || host.label);
          }
          setMounts(mRes.mounts);
          setMappings(finalMappings);
          setMappingsRevision(finalRevision);
        } else if (target.kind === "local_self") {
          const localBridge = target.bridge;
          if (localBridge) {
            const isLoadBridgeStillValid = (): boolean =>
              isLoadStillValid() &&
              isDesktopTargetStillAuthorizedSync(localBridge, persistedDesktopHostId, host.id, hostsRef.current);
            const isLoadBridgeStillValidLive = async (): Promise<boolean> =>
              isLoadStillValid() &&
              (await isDesktopTargetStillAuthorizedLive(localBridge, persistedDesktopHostId, host.id, hostsRef.current));
            if (!(await isLoadBridgeStillValidLive())) {
              clearDesktopSnapshot(null);
              return;
            }
            const nextDesktopIdentity = `self-bridge:${localBridge.hostId ?? localBridge.cachedInfo?.selfServerId ?? localBridge.key}`;
            const matchedHostSummary = stableHosts.find(
              (h) =>
                h.serverId === localBridge.hostId ||
                (localBridge.cachedInfo?.selfServerId && h.serverId === localBridge.cachedInfo.selfServerId),
            );
            const desktopName =
              matchedHostSummary?.label ??
              localBridge.label ??
              localBridge.cachedInfo?.capabilities.hostname ??
              localBridge.hostId ??
              host.label;
            const canReuseLocalMounts = Boolean(
              target.preloadedMounts && (!forceRefresh || target.freshlyProbedMounts),
            );
            const canReuseLocalMappings = Boolean(target.preloadedMappings);
            const [mRes, mapRes] = await Promise.all([
              canReuseLocalMounts
                ? Promise.resolve({ mounts: target.preloadedMounts! })
                : localBridge.discoverMounts(forceRefresh && !target.freshlyProbedMounts, {
                    authorize: isLoadBridgeStillValidLive,
                  }),
              canReuseLocalMappings
                ? Promise.resolve(target.preloadedMappings!)
                : localBridge.listMappings({ isStillValid: isLoadBridgeStillValid, authorize: isLoadBridgeStillValidLive }),
            ]);
            if (!(await isLoadBridgeStillValidLive())) {
              if (isLoadStillValid()) clearDesktopSnapshot(null);
              return;
            }
            let curRevision = mapRes.revision;
            let curMappings = mapRes.mappings;
            const connected = localBridge.cachedInfo?.connectedHosts ?? [];
            for (const conn of connected) {
              if (!(await isLoadBridgeStillValidLive())) {
                if (isLoadStillValid()) clearDesktopSnapshot(null);
                return;
              }
              if (conn.serverId === host.id) continue;
              const meta = readHostCapabilitiesMeta(conn.serverId);
              const matRes = await autoMaterializeMountMappings({
                bridge: localBridge,
                remoteHostId: conn.serverId,
                remoteHostLabel: conn.label ?? meta?.label ?? conn.serverId,
                remoteHomePath: meta?.homePath ?? null,
                workspaceRootPath: meta?.workspaceRootPath ?? null,
                remoteHostName: meta?.hostname ?? null,
                sshTargetHint: conn.targetDescription,
                remoteFlavor: meta?.pathFlavor ?? "posix",
                clearSuppressed,
                preloadedMounts: mRes.mounts,
                preloadedMappings: { revision: curRevision, mappings: curMappings },
                originTag: surfaceOriginTagRef.current,
                isStillValid: isLoadBridgeStillValid,
                authorize: isLoadBridgeStillValidLive,
              }).catch(() => null);
              if (matRes) {
                curRevision = matRes.revision;
                curMappings = matRes.mappings;
              }
            }
            if (!(await isLoadBridgeStillValidLive())) {
              if (isLoadStillValid()) clearDesktopSnapshot(null);
              return;
            }
            if (activeDesktopIdentityRef.current !== null && activeDesktopIdentityRef.current !== nextDesktopIdentity) {
              resetMappingForm();
            }
            activeBridgeRef.current = localBridge;
            activeDesktopIdentityRef.current = nextDesktopIdentity;
            activeSshHintRef.current = undefined;
            committedSelectionKeyRef.current = mySelectionKey;
            setCommittedSelectionKey(mySelectionKey);
            setActiveDesktopLabel(desktopName);
            setMounts(mRes.mounts);
            setMappings(curMappings);
            setMappingsRevision(curRevision);
          } else {
            const isLoadSelfStillValidLive = async (): Promise<boolean> =>
              isLoadStillValid() &&
              (await isDesktopTargetStillAuthorizedLive(null, persistedDesktopHostId, host.id, hostsRef.current));
            if (!(await isLoadSelfStillValidLive())) {
              clearDesktopSnapshot(null);
              return;
            }
            const nextDesktopIdentity = `self-rpc:${host.id}`;
            const [mRes, mapRes] = await Promise.all([
              callMountsDiscover({ forceRefresh, readOnly: true }),
              callMappingList({}),
            ]);
            if (!(await isLoadSelfStillValidLive())) {
              if (isLoadStillValid()) clearDesktopSnapshot(null);
              return;
            }
            if (activeDesktopIdentityRef.current !== null && activeDesktopIdentityRef.current !== nextDesktopIdentity) {
              resetMappingForm();
            }
            activeBridgeRef.current = null;
            activeDesktopIdentityRef.current = nextDesktopIdentity;
            activeSshHintRef.current = undefined;
            committedSelectionKeyRef.current = mySelectionKey;
            setCommittedSelectionKey(mySelectionKey);
            setActiveDesktopLabel(host.label);
            setMounts(mRes.mounts);
            setMappings(mapRes.mappings);
            setMappingsRevision(mapRes.revision);
          }
        } else {
          clearDesktopSnapshot(mySelectionKey);
        }
      } catch {
        // Clear any stale desktop snapshot on load error so mutations stay disabled until a valid load commits.
        if (mountedRef.current && myGen === loadGenRef.current) {
          clearDesktopSnapshot(null);
        }
      } finally {
        if (mountedRef.current && myGen === loadGenRef.current) {
          setMountBusy(false);
        }
      }
    },
    [
      callDesktopInfo,
      callMappingList,
      callMountsDiscover,
      clearDesktopSnapshot,
      devicePrefsLoading,
      host.id,
      host.label,
      persistedDesktopHostId,
      resetMappingForm,
      stableHosts,
    ],
  );

  useEffect(() => {
    if (devicePrefsLoading) return;
    const normalized = persistedDesktopHostId.trim();
    const changed = prevPersistedForLoadRef.current !== null && prevPersistedForLoadRef.current !== normalized;
    prevPersistedForLoadRef.current = normalized;
    void loadMountsAndMappings({ forceRefresh: changed, clearSuppressed: false });
  }, [devicePrefsLoading, loadMountsAndMappings, persistedDesktopHostId]);

  useEffect(() => {
    return subscribeDesktopMappingsChanged((originTag) => {
      if (originTag === surfaceOriginTagRef.current) return;
      if (!devicePrefsLoading) {
        void loadMountsAndMappings({ forceRefresh: false, clearSuppressed: false });
      }
    });
  }, [devicePrefsLoading, loadMountsAndMappings]);

  const revalidateSettingsDesktopTarget = useCallback(
    async (
      expectedSelectionKey: string,
      expectedDesktopIdentity: string,
      expectedBridge: RegisteredDesktopHostBridge | null,
      expectedPreferredHostId: string,
    ): Promise<boolean> => {
      if (
        !mountedRef.current ||
        selectionKeyRef.current !== expectedSelectionKey ||
        committedSelectionKeyRef.current !== expectedSelectionKey ||
        activeDesktopIdentityRef.current !== expectedDesktopIdentity ||
        activeBridgeRef.current !== expectedBridge ||
        !(await isDesktopTargetStillAuthorizedLive(
          expectedBridge,
          expectedPreferredHostId,
          host.id,
          hostsRef.current,
        ))
      ) {
        clearDesktopSnapshot(null);
        return false;
      }
      const selfMeta = readHostCapabilitiesMeta(host.id);
      const latest = await resolveDesktopExecutionTarget({
        currentHostId: host.id,
        hosts: hostsRef.current,
        preferredDesktopHostId: expectedPreferredHostId,
        currentHostOs: selfMeta?.os ?? null,
        currentHostHasGui: selfHostHasGuiRef.current,
      }).catch(() => ({ kind: "none" as const }));
      if (
        !mountedRef.current ||
        selectionKeyRef.current !== expectedSelectionKey ||
        committedSelectionKeyRef.current !== expectedSelectionKey ||
        activeDesktopIdentityRef.current !== expectedDesktopIdentity ||
        activeBridgeRef.current !== expectedBridge
      ) {
        return false;
      }
      const stillMatches = expectedBridge
        ? (latest.kind === "remote_bridge" || latest.kind === "local_self") && latest.bridge === expectedBridge
        : latest.kind === "local_self" && latest.bridge === null;
      if (
        !stillMatches ||
        !(await isDesktopTargetStillAuthorizedLive(
          expectedBridge,
          expectedPreferredHostId,
          host.id,
          hostsRef.current,
        ))
      ) {
        clearDesktopSnapshot(null);
        return false;
      }
      return true;
    },
    [clearDesktopSnapshot, host.id],
  );

  const handleSaveMapping = async () => {
    if (mutationsDisabled || !remoteHostId.trim() || !remotePrefix.trim() || !localPrefix.trim()) return;
    const trimmedPort = sshPort.trim();
    let validEditedPort: number | null = null;
    if (trimmedPort !== "") {
      const parsedPort = /^\d{1,5}$/.test(trimmedPort) ? Number.parseInt(trimmedPort, 10) : Number.NaN;
      if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
        toast.error(t("connections.invalidSshPort"));
        return;
      }
      validEditedPort = parsedPort;
    }
    const expectedSelectionKey = selectionKeyRef.current;
    const expectedDesktopIdentity = activeDesktopIdentityRef.current;
    const expectedPreferredHostId = persistedDesktopHostIdRef.current;
    if (committedSelectionKeyRef.current !== expectedSelectionKey || !expectedDesktopIdentity) return;
    const myMutGen = ++mutGenRef.current;
    const bridge = activeBridgeRef.current;
    if (!bridge && !activeDesktopLabel) {
      toast.error(t("common.noGuiSession"));
      return;
    }
    const isSettingsMutationStillValid = (): boolean =>
      mountedRef.current &&
      selectionKeyRef.current === expectedSelectionKey &&
      committedSelectionKeyRef.current === expectedSelectionKey &&
      activeDesktopIdentityRef.current === expectedDesktopIdentity &&
      activeBridgeRef.current === bridge &&
      isDesktopTargetStillAuthorizedSync(bridge, expectedPreferredHostId, host.id, hostsRef.current);
    const isSettingsMutationStillValidLive = async (): Promise<boolean> =>
      mountedRef.current &&
      selectionKeyRef.current === expectedSelectionKey &&
      committedSelectionKeyRef.current === expectedSelectionKey &&
      activeDesktopIdentityRef.current === expectedDesktopIdentity &&
      activeBridgeRef.current === bridge &&
      (await isDesktopTargetStillAuthorizedLive(bridge, expectedPreferredHostId, host.id, hostsRef.current));
    if (!isSettingsMutationStillValid()) {
      clearDesktopSnapshot(null);
      toast.error(t("common.noGuiSession"));
      return;
    }
    setMutatingBusy(true);
    try {
      if (
        !(await revalidateSettingsDesktopTarget(
          expectedSelectionKey,
          expectedDesktopIdentity,
          bridge,
          expectedPreferredHostId,
        ))
      ) {
        if (mountedRef.current) toast.error(t("common.noGuiSession"));
        return;
      }
      const trimmedRemoteHostId = remoteHostId.trim();
      const trimmedRemotePrefix = remotePrefix.trim();
      const trimmedLocalPrefix = localPrefix.trim();
      const selectedHostMeta = readHostCapabilitiesMeta(trimmedRemoteHostId);
      const inferredFromPrefix: PlatformFlavor | null =
        !trimmedRemotePrefix.startsWith("/") && isAbsolutePathForFlavor(trimmedRemotePrefix, "win32")
          ? "win32"
          : isAbsolutePathForFlavor(trimmedRemotePrefix, "posix")
            ? "posix"
            : isAbsolutePathForFlavor(trimmedRemotePrefix, "win32")
              ? "win32"
              : null;
      const probeFlavor: PlatformFlavor = selectedHostMeta?.pathFlavor ?? inferredFromPrefix ?? remoteFlavor;
      const normTrimmedRemote = normalizePrefixPath(trimmedRemotePrefix, probeFlavor) || trimmedRemotePrefix;
      const existingSame = editingMappingId
        ? mappings.find((m) => m.id === editingMappingId)
        : mappings.find(
            (m) =>
              m.remoteHostId === trimmedRemoteHostId &&
              (areRemotePrefixesEqual(
                m.remotePrefix,
                trimmedRemotePrefix,
                probeFlavor === "win32" || m.remoteFlavor === "win32" ? "win32" : "posix",
              ) ||
                (normalizePrefixPath(m.remotePrefix, m.remoteFlavor) || m.remotePrefix.trim()) === normTrimmedRemote),
          );
      // Promote user-confirmed edits of auto-generated mappings (`map-auto-*`) to manual IDs atomically!
      const promotedFromAutoId = existingSame?.id.startsWith("map-auto-") ? existingSame.id : null;
      const nextId =
        existingSame && !promotedFromAutoId ? existingSame.id : `map-${randomUuidClient().slice(0, 12)}`;
      const coveringMount = findCoveringDiscoveredMount(trimmedLocalPrefix, mounts);
      const effectiveMountIdentity = coveringMount
        ? coveringMount.mountId
        : mountIdentity &&
            (!existingSame ||
              normalizeLocalPrefixForMatch(existingSame.localPrefix) ===
                normalizeLocalPrefixForMatch(trimmedLocalPrefix))
          ? mountIdentity
          : null;
      const effectiveProto: MountProtocol = coveringMount?.protocol ?? protocol;
      const isSshProto = effectiveProto === "sshfs" || effectiveProto === "sftp" || effectiveProto === "fuse-t";
      const sshEdited = sshEditedRef.current;

      let resolvedSshHost: string | null;
      let resolvedSshUser: string | null;
      let resolvedSshPort: number | null;
      if (promotedFromAutoId) {
        // Preserve values the user explicitly edited in the visible SSH fields, and rederive untouched automatic values!
        const liveProfile = resolveLiveSshHintForRemote(
          trimmedRemoteHostId,
          trimmedRemoteHostId === host.id ? activeSshHintRef.current : undefined,
          bridge?.cachedInfo?.connectedHosts,
        );
        const derivedHost = isSshProto
          ? (coveringMount?.remoteHost ?? liveProfile?.host ?? null)
          : (liveProfile?.host ?? null);
        const profileMatchesDerivedHost = Boolean(
          derivedHost && liveProfile?.host && liveProfile.host.toLowerCase() === derivedHost.toLowerCase(),
        );
        const derivedUser = derivedHost
          ? isSshProto
            ? (coveringMount?.remoteUser ?? (profileMatchesDerivedHost ? liveProfile?.user : null) ?? null)
            : ((profileMatchesDerivedHost ? liveProfile?.user : null) ?? null)
          : null;
        const derivedPort = derivedHost
          ? isSshProto
            ? (coveringMount?.remotePort ?? (profileMatchesDerivedHost ? liveProfile?.port : null) ?? null)
            : ((profileMatchesDerivedHost ? liveProfile?.port : null) ?? null)
          : null;

        resolvedSshHost = sshEdited.host ? (sshHost.trim() || null) : derivedHost;
        const hostMatchesDerived = Boolean(
          resolvedSshHost && derivedHost && resolvedSshHost.toLowerCase() === derivedHost.toLowerCase(),
        );
        resolvedSshUser = resolvedSshHost
          ? sshEdited.user
            ? (sshUser.trim() || null)
            : hostMatchesDerived
              ? derivedUser
              : null
          : null;
        resolvedSshPort = resolvedSshHost
          ? sshEdited.port
            ? validEditedPort
            : hostMatchesDerived
              ? derivedPort
              : null
          : null;
      } else {
        resolvedSshHost = sshEdited.host
          ? (sshHost.trim() || null)
          : (sshHost.trim() || (isSshProto ? (coveringMount?.remoteHost ?? null) : null));
        resolvedSshUser = resolvedSshHost
          ? sshEdited.user
            ? (sshUser.trim() || null)
            : (sshUser.trim() || (isSshProto ? (coveringMount?.remoteUser ?? null) : null))
          : null;
        resolvedSshPort = resolvedSshHost
          ? sshEdited.port
            ? validEditedPort
            : (validEditedPort ?? (isSshProto ? (coveringMount?.remotePort ?? null) : null))
          : null;
      }
      const effectiveRemoteFlavor: PlatformFlavor =
        existingSame &&
        existingSame.remoteHostId === trimmedRemoteHostId &&
        isAbsolutePathForFlavor(trimmedRemotePrefix, existingSame.remoteFlavor)
          ? existingSame.remoteFlavor
          : probeFlavor;
      const mapping: MountMapping = {
        id: nextId,
        desktopHostId: bridge?.hostId ?? bridge?.cachedInfo?.selfServerId ?? host.id,
        remoteHostId: trimmedRemoteHostId,
        remoteHostLabel: remoteHostLabel.trim() || trimmedRemoteHostId,
        remotePrefix: trimmedRemotePrefix,
        remoteFlavor: effectiveRemoteFlavor,
        remoteShellFlavor,
        localPrefix: trimmedLocalPrefix,
        protocol: effectiveProto,
        mountIdentity: effectiveMountIdentity,
        sshHost: resolvedSshHost,
        sshUser: resolvedSshUser,
        sshPort: resolvedSshPort,
        enabled: true,
      };
      if (!(await isSettingsMutationStillValidLive())) {
        clearDesktopSnapshot(null);
        if (mountedRef.current) toast.error(t("common.noGuiSession"));
        return;
      }
      const replaceMappingIds = promotedFromAutoId ? [promotedFromAutoId] : undefined;
      const res = bridge
        ? await bridge.saveMapping(mappingsRevision, mapping, {
            isStillValid: isSettingsMutationStillValid,
            authorize: isSettingsMutationStillValidLive,
            ...(replaceMappingIds ? { replaceMappingIds } : {}),
          })
        : await callMappingSave({
            expectedRevision: mappingsRevision,
            mapping,
            ...(replaceMappingIds ? { replaceMappingIds } : {}),
          });
      if (!(await isSettingsMutationStillValidLive())) {
        return;
      }
      setMappings(res.mappings);
      setMappingsRevision(res.revision);
      if (res.status === "saved") {
        resetMappingForm();
        toast.show(t("settings.saved"), { variant: "success" });
      } else {
        toast.error(res.error ?? t("common.revisionConflict"));
      }
    } catch (error) {
      if (isSettingsMutationStillValid()) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    } finally {
      if (mountedRef.current && mutGenRef.current === myMutGen) {
        setMutatingBusy(false);
      }
    }
  };

  const handleRemoveMapping = async (mappingId: string) => {
    if (mutationsDisabled) return;
    const expectedSelectionKey = selectionKeyRef.current;
    const expectedDesktopIdentity = activeDesktopIdentityRef.current;
    const expectedPreferredHostId = persistedDesktopHostIdRef.current;
    if (committedSelectionKeyRef.current !== expectedSelectionKey || !expectedDesktopIdentity) return;
    const myMutGen = ++mutGenRef.current;
    const bridge = activeBridgeRef.current;
    if (!bridge && !activeDesktopLabel) {
      toast.error(t("common.noGuiSession"));
      return;
    }
    const isSettingsRemovalStillValid = (): boolean =>
      mountedRef.current &&
      selectionKeyRef.current === expectedSelectionKey &&
      committedSelectionKeyRef.current === expectedSelectionKey &&
      activeDesktopIdentityRef.current === expectedDesktopIdentity &&
      activeBridgeRef.current === bridge &&
      isDesktopTargetStillAuthorizedSync(bridge, expectedPreferredHostId, host.id, hostsRef.current);
    const isSettingsRemovalStillValidLive = async (): Promise<boolean> =>
      mountedRef.current &&
      selectionKeyRef.current === expectedSelectionKey &&
      committedSelectionKeyRef.current === expectedSelectionKey &&
      activeDesktopIdentityRef.current === expectedDesktopIdentity &&
      activeBridgeRef.current === bridge &&
      (await isDesktopTargetStillAuthorizedLive(bridge, expectedPreferredHostId, host.id, hostsRef.current));
    if (!isSettingsRemovalStillValid()) {
      clearDesktopSnapshot(null);
      toast.error(t("common.noGuiSession"));
      return;
    }
    setMutatingBusy(true);
    try {
      if (
        !(await revalidateSettingsDesktopTarget(
          expectedSelectionKey,
          expectedDesktopIdentity,
          bridge,
          expectedPreferredHostId,
        ))
      ) {
        if (mountedRef.current) toast.error(t("common.noGuiSession"));
        return;
      }
      if (!(await isSettingsRemovalStillValidLive())) {
        clearDesktopSnapshot(null);
        if (mountedRef.current) toast.error(t("common.noGuiSession"));
        return;
      }
      const res = bridge
        ? await bridge.removeMapping(mappingsRevision, mappingId, {
            isStillValid: isSettingsRemovalStillValid,
            authorize: isSettingsRemovalStillValidLive,
          })
        : await callMappingRemove({ expectedRevision: mappingsRevision, mappingId });
      if (!(await isSettingsRemovalStillValidLive())) {
        return;
      }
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
      if (isSettingsRemovalStillValid()) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    } finally {
      if (mountedRef.current && mutGenRef.current === myMutGen) {
        setMutatingBusy(false);
      }
    }
  };

  const saveHostPolicy = async (next: Parameters<typeof hostPolicy.save>[0], revision: string) => {
    const ok = await hostPolicy.save(next, revision);
    if (ok) {
      toast.show(t("settings.saved"), { variant: "success" });
    } else {
      toast.error(hostPolicy.saveError ?? t("settings.saveError"));
    }
  };

  const saveDevicePrefs = async (
    next: Parameters<typeof devicePrefs.save>[0],
    revision: string,
  ): Promise<boolean> => {
    const ok = await devicePrefs.save(next, revision);
    if (ok) {
      toast.show(t("settings.saved"), { variant: "success" });
    } else {
      toast.error(devicePrefs.saveError ?? t("settings.saveError"));
    }
    return ok;
  };

  const handleSelectPreferredDesktopHost = async (nextHostId: string) => {
    if (devicePrefs.status !== "ready" || devicePrefs.saving) return;
    const trimmed = nextHostId.trim();
    setPreferredHostDraft(trimmed);
    if (trimmed === persistedDesktopHostId.trim()) {
      void loadMountsAndMappings({ forceRefresh: true, clearSuppressed: false });
      return;
    }
    const ok = await saveDevicePrefs(
      { ...devicePrefs.values, preferredDesktopHostId: trimmed },
      devicePrefs.revision,
    );
    if (!ok && mountedRef.current) {
      setPreferredHostDraft(persistedDesktopHostId.trim());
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
                {activeDesktopLabel ? (
                  <View style={{ flexDirection: "row" }}>
                    <Badge theme={theme} label={t("connections.activeDesktopHost", { host: activeDesktopLabel })} />
                  </View>
                ) : null}
                {hosts.length > 0 ? (
                  <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                    <Button
                      theme={theme}
                      label={t("settings.autoDetectDesktop")}
                      compact
                      disabled={devicePrefs.saving}
                      variant={preferredHostDraft.trim() === "" ? "primary" : "secondary"}
                      onPress={() => void handleSelectPreferredDesktopHost("")}
                    />
                    {hosts.map((h) => (
                      <Button
                        key={h.serverId}
                        theme={theme}
                        label={h.label}
                        compact
                        disabled={devicePrefs.saving}
                        variant={preferredHostDraft.trim() === h.serverId ? "primary" : "secondary"}
                        onPress={() => void handleSelectPreferredDesktopHost(h.serverId)}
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
                    onPress={() => void handleSelectPreferredDesktopHost(preferredHostDraft)}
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
                onPress={() => void loadMountsAndMappings({ forceRefresh: true, clearSuppressed: true })}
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
                      (!mp.id.startsWith("map-auto-") &&
                        Boolean(m.localMountpoint) &&
                        normalizeLocalPrefixForMatch(mp.localPrefix) ===
                          normalizeLocalPrefixForMatch(m.localMountpoint!)),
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
                        disabled={mutationsDisabled}
                        onPress={() => {
                          setEditingMappingId(null);
                          if (matchedConn) {
                            setRemoteHostId(matchedConn.serverId);
                            const hostSummary = hosts.find((h) => h.serverId === matchedConn.serverId);
                            setRemoteHostLabel(hostSummary?.label ?? matchedConn.label ?? matchedConn.serverId);
                          }
                          setRemoteFlavor(targetMeta?.pathFlavor ?? "posix");
                          setLocalPrefix(m.localMountpoint ?? "");
                          setRemotePrefix(inferred ?? m.remotePrefix ?? "/");
                          setProtocol(m.protocol);
                          setMountIdentity(m.mountId);
                          const isSsh = m.protocol === "sshfs" || m.protocol === "sftp" || m.protocol === "fuse-t";
                          setSshHost(isSsh ? (m.remoteHost ?? parsedConnHint?.host ?? "") : (parsedConnHint?.host ?? ""));
                          setSshUser(isSsh ? (m.remoteUser ?? parsedConnHint?.user ?? "") : (parsedConnHint?.user ?? ""));
                          setSshPort(
                            isSsh && m.remotePort
                              ? String(m.remotePort)
                              : parsedConnHint?.port
                                ? String(parsedConnHint.port)
                                : "",
                          );
                          sshEditedRef.current = { host: false, user: false, port: false };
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
                        disabled={mutationsDisabled}
                        onPress={() => {
                          setEditingMappingId(m.id);
                          setRemoteHostId(m.remoteHostId);
                          setRemoteHostLabel(m.remoteHostLabel);
                          setRemotePrefix(m.remotePrefix);
                          setRemoteFlavor(m.remoteFlavor);
                          setLocalPrefix(m.localPrefix);
                          setProtocol(m.protocol);
                          setMountIdentity(m.mountIdentity);
                          setSshHost(m.sshHost ?? "");
                          setSshUser(m.sshUser ?? "");
                          setSshPort(m.sshPort ? String(m.sshPort) : "");
                          sshEditedRef.current = { host: false, user: false, port: false };
                          setRemoteShellFlavor(m.remoteShellFlavor ?? "posix");
                        }}
                      />
                      <Button
                        theme={theme}
                        label={t("connections.removeMapping")}
                        variant="danger"
                        compact
                        disabled={mutationsDisabled}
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
                      const meta = readHostCapabilitiesMeta(h.serverId);
                      setRemoteFlavor(meta?.pathFlavor ?? "posix");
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
              <TextInput
                value={sshHost}
                onChangeText={(value) => {
                  setSshHost(value);
                  sshEditedRef.current.host = true;
                }}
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
                  fontFamily: "monospace",
                }}
              />
              <TextInput
                value={sshUser}
                onChangeText={(value) => {
                  setSshUser(value);
                  sshEditedRef.current.user = true;
                }}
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
                  fontFamily: "monospace",
                }}
              />
              <TextInput
                value={sshPort}
                onChangeText={(value) => {
                  setSshPort(value);
                  sshEditedRef.current.port = true;
                }}
                placeholder={t("connections.sshPort")}
                placeholderTextColor={c.foregroundMuted}
                style={{
                  width: 96,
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
                busy={controlsBusy}
                disabled={mutationsDisabled || !remoteHostId.trim() || !remotePrefix.trim() || !localPrefix.trim()}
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
