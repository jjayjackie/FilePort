import type { PluginTheme } from "@getpaseo/plugin";
import { usePaseo, useRpc, useTerminals, useTranslation } from "@getpaseo/plugin/client";
import { Icon, Modal, ScrollView, useToast } from "@getpaseo/plugin/client/ui";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Pressable, Text, View } from "react-native";
import {
  downloadBegin,
  downloadClose,
  downloadRead,
  downloadRead64,
  entryCreate,
  transferAbort,
  trashList,
  trashPreviewPurge,
  trashPurge,
  trashRestore,
  uploadBegin,
  uploadFinish,
  uploadPut,
  uploadPut64,
  wireEcho,
} from "../shared/contracts";
import { formatByteSize } from "../shared/frames";
import type { TrashItem } from "../shared/schemas";
import { randomUuidClient } from "./crypto";
import { messages } from "./messages";
import type { TransferItemState, TransferRpcBindings } from "./transfers";
import { Badge, Button, ConfirmDialog, Divider, useText } from "./ui";

/**
 * Binds all transfer RPCs against the active surface's `PluginRpcProvider`.
 */
export function useTransferRpc(): TransferRpcBindings {
  const callWireEcho = useRpc(wireEcho);
  const callEntryCreate = useRpc(entryCreate);
  const callUploadBegin = useRpc(uploadBegin);
  const callUploadPut = useRpc(uploadPut);
  const callUploadPut64 = useRpc(uploadPut64);
  const callUploadFinish = useRpc(uploadFinish);
  const callTransferAbort = useRpc(transferAbort);
  const callDownloadBegin = useRpc(downloadBegin);
  const callDownloadRead = useRpc(downloadRead);
  const callDownloadRead64 = useRpc(downloadRead64);
  const callDownloadClose = useRpc(downloadClose);

  return useMemo(
    () => ({
      wireEcho: callWireEcho,
      entryCreate: callEntryCreate,
      uploadBegin: callUploadBegin,
      uploadPut: callUploadPut,
      uploadPut64: callUploadPut64,
      uploadFinish: callUploadFinish,
      transferAbort: callTransferAbort,
      downloadBegin: callDownloadBegin,
      downloadRead: callDownloadRead,
      downloadRead64: callDownloadRead64,
      downloadClose: callDownloadClose,
    }),
    [
      callDownloadBegin,
      callDownloadClose,
      callDownloadRead,
      callDownloadRead64,
      callEntryCreate,
      callTransferAbort,
      callUploadBegin,
      callUploadFinish,
      callUploadPut,
      callUploadPut64,
      callWireEcho,
    ],
  );
}

/**
 * Creates a Paseo integrated terminal at the exact target `cwd` (never creating duplicates while
 * awaiting observation), observes `useTerminals`, and focuses the created terminal via `ref.focus()`.
 */
export function useOpenPaseoTerminalAtDir(hostId: string, workspaceId: string) {
  const paseo = usePaseo();
  const terminals = useTerminals({ hosts: [hostId] });
  const pendingFocusIdRef = useRef<string | null>(null);
  const creatingRef = useRef(false);

  useEffect(() => {
    const targetId = pendingFocusIdRef.current;
    if (!targetId) return;
    const match = terminals.find((ref) => ref.id === targetId);
    if (match) {
      pendingFocusIdRef.current = null;
      paseo.terminals.ref(match).focus();
    }
  }, [paseo, terminals]);

  return useCallback(
    async (cwd: string) => {
      if (creatingRef.current) return;
      creatingRef.current = true;
      try {
        const handle = await paseo.terminals.create({ workspaceId, cwd });
        const immediate = terminals.find((ref) => ref.id === handle.id);
        if (immediate) {
          paseo.terminals.ref(immediate).focus();
        } else {
          pendingFocusIdRef.current = handle.id;
        }
      } finally {
        creatingRef.current = false;
      }
    },
    [paseo, terminals, workspaceId],
  );
}

export function TrashModal({
  theme,
  open,
  session,
  onClose,
  onMutated,
}: {
  theme: PluginTheme;
  open: boolean;
  session: string | null;
  onClose(): void;
  onMutated(): void;
}) {
  const { t } = useTranslation(messages);
  const toast = useToast();
  const tx = useText(theme);
  const c = theme.colors;

  const callTrashList = useRpc(trashList);
  const callTrashRestore = useRpc(trashRestore);
  const callTrashPreviewPurge = useRpc(trashPreviewPurge);
  const callTrashPurge = useRpc(trashPurge);

  const [items, setItems] = useState<TrashItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [pendingPurge, setPendingPurge] = useState<{
    token: string;
    count: number;
    totalBytes: number;
  } | null>(null);

  const load = useCallback(async () => {
    if (!session) return;
    setLoading(true);
    try {
      const res = await callTrashList({ session, limit: 100 });
      setItems(res.items);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setLoading(false);
    }
  }, [callTrashList, session, toast]);

  useEffect(() => {
    if (open && session) {
      void load();
    }
  }, [open, session, load]);

  const handleRestore = async (item: TrashItem) => {
    if (!session) return;
    setBusyId(item.trashId);
    try {
      const receipt = await callTrashRestore({
        session,
        trashId: item.trashId,
        policy: "keepBoth",
        op: randomUuidClient(),
      });
      if (receipt.status === "committed") {
        toast.show(t("trash.restored", { name: receipt.entry?.name ?? item.originalName }), {
          variant: "success",
        });
        onMutated();
        await load();
      } else {
        toast.error(receipt.conflict?.message ?? receipt.message ?? "Restore failed");
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusyId(null);
    }
  };

  const handleRequestPurge = async (trashIds?: string[], all = false) => {
    if (!session) return;
    try {
      const preview = await callTrashPreviewPurge({ session, trashIds, all });
      if (preview.count === 0) return;
      setPendingPurge({
        token: preview.confirmToken,
        count: preview.count,
        totalBytes: preview.totalBytes,
      });
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    }
  };

  const handleConfirmPurge = async () => {
    if (!session || !pendingPurge) return;
    setBusyId("purge");
    try {
      const res = await callTrashPurge({
        session,
        confirmToken: pendingPurge.token,
        op: randomUuidClient(),
      });
      setPendingPurge(null);
      toast.show(t("trash.purged", { count: res.purgedCount }), { variant: "success" });
      await load();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <>
      <Modal title={t("trash.title")} open={open} onOpenChange={(next) => !next && onClose()}>
        <Modal.Content>
          <View style={{ gap: 10 }}>
            <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}>
              <Badge theme={theme} label={t("common.itemsCount", { count: items.length })} />
              <View style={{ flexDirection: "row", gap: 6 }}>
                <Button theme={theme} label={t("nav.refresh")} icon="RefreshCw" compact onPress={() => void load()} />
                <Button
                  theme={theme}
                  label={t("trash.purgeAll")}
                  icon="Trash2"
                  variant="danger"
                  compact
                  disabled={items.length === 0}
                  onPress={() => void handleRequestPurge(undefined, true)}
                />
              </View>
            </View>
            <Divider theme={theme} />
            {loading ? (
              <Text style={tx.muted}>{t("common.loading")}</Text>
            ) : items.length === 0 ? (
              <Text style={tx.muted}>{t("trash.empty")}</Text>
            ) : (
              <ScrollView style={{ maxHeight: 360 }}>
                <View style={{ gap: 6 }}>
                  {items.map((item) => (
                    <View
                      key={item.trashId}
                      style={{
                        borderWidth: 1,
                        borderColor: c.border,
                        borderRadius: 5,
                        padding: 8,
                        backgroundColor: c.surface1,
                        gap: 6,
                      }}
                    >
                      <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                        <Icon
                          name={item.kind === "directory" ? "Folder" : "File"}
                          size={14}
                          color={c.foregroundMuted}
                        />
                        <Text numberOfLines={1} style={[tx.body, { flex: 1, fontWeight: "600" }]}>
                          {item.originalName}
                        </Text>
                        <Text style={tx.monoMuted}>{formatByteSize(item.size)}</Text>
                      </View>
                      <Text numberOfLines={1} style={tx.monoMuted}>
                        {item.originalPath}
                      </Text>
                      <View style={{ flexDirection: "row", justifyContent: "flex-end", gap: 6 }}>
                        <Button
                          theme={theme}
                          label={t("trash.restore")}
                          icon="RotateCcw"
                          compact
                          busy={busyId === item.trashId}
                          onPress={() => void handleRestore(item)}
                        />
                        <Button
                          theme={theme}
                          label={t("trash.purgeSelected")}
                          icon="Trash2"
                          variant="danger"
                          compact
                          disabled={busyId !== null}
                          onPress={() => void handleRequestPurge([item.trashId], false)}
                        />
                      </View>
                    </View>
                  ))}
                </View>
              </ScrollView>
            )}
          </View>
        </Modal.Content>
      </Modal>

      <ConfirmDialog
        theme={theme}
        open={Boolean(pendingPurge)}
        title={t("trash.confirmPurgeTitle")}
        body={t("trash.confirmPurgeBody", {
          count: pendingPurge?.count ?? 0,
          size: formatByteSize(pendingPurge?.totalBytes ?? 0),
        })}
        confirmLabel={t("trash.purgeSelected")}
        cancelLabel={t("dialogs.cancel")}
        tone="danger"
        busy={busyId === "purge"}
        onConfirm={() => void handleConfirmPurge()}
        onClose={() => setPendingPurge(null)}
      />
    </>
  );
}

export function TransferQueueModal({
  theme,
  open,
  items,
  onCancel,
  onClearDone,
  onClose,
}: {
  theme: PluginTheme;
  open: boolean;
  items: readonly TransferItemState[];
  onCancel(id: string): void;
  onClearDone(): void;
  onClose(): void;
}) {
  const { t } = useTranslation(messages);
  const tx = useText(theme);
  const c = theme.colors;

  return (
    <Modal title={t("transfer.queueTitle")} open={open} onOpenChange={(next) => !next && onClose()}>
      <Modal.Content>
        <View style={{ gap: 10 }}>
          <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}>
            <Badge theme={theme} label={t("common.itemsCount", { count: items.length })} />
            <Button theme={theme} label={t("transfer.clearDone")} compact onPress={onClearDone} />
          </View>
          <ScrollView style={{ maxHeight: 380 }}>
            <View style={{ gap: 6 }}>
              {items.map((item) => {
                const pct =
                  item.totalBytes > 0
                    ? Math.min(100, Math.round((item.bytesTransferred / item.totalBytes) * 100))
                    : item.phase === "committed"
                      ? 100
                      : 0;
                const tone =
                  item.phase === "committed"
                    ? "success"
                    : item.phase === "failed"
                      ? "danger"
                      : item.phase === "conflict"
                        ? "warning"
                        : "accent";
                return (
                  <View
                    key={item.id}
                    style={{
                      borderWidth: 1,
                      borderColor: c.border,
                      borderRadius: 5,
                      padding: 8,
                      backgroundColor: c.surface1,
                      gap: 5,
                    }}
                  >
                    <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                      <Icon
                        name={item.direction === "upload" ? "Upload" : "Download"}
                        size={13}
                        color={c.foregroundMuted}
                      />
                      <Text numberOfLines={1} style={[tx.body, { flex: 1, fontWeight: "600" }]}>
                        {item.relativePath}
                      </Text>
                      <Badge theme={theme} label={`${pct}%`} tone={tone} />
                      {item.phase === "pending" || item.phase === "transferring" || item.phase === "conflict" ? (
                        <Pressable onPress={() => onCancel(item.id)} hitSlop={6}>
                          <Icon name="X" size={14} color={c.foregroundMuted} />
                        </Pressable>
                      ) : null}
                    </View>
                    <Text style={tx.monoMuted}>
                      {formatByteSize(item.bytesTransferred)} / {formatByteSize(item.totalBytes)} · {item.phase}
                    </Text>
                    {item.error ? (
                      <Text style={{ color: c.statusDanger, fontSize: 11 }}>{item.error}</Text>
                    ) : null}
                    {item.conflict ? (
                      <View style={{ gap: 6, marginTop: 4 }}>
                        <Text style={tx.muted}>
                          {t("transfer.conflictBody", {
                            name: item.conflict.fileName,
                            path: item.conflict.destDisplayPath,
                          })}
                        </Text>
                        <View style={{ flexDirection: "row", gap: 6, flexWrap: "wrap" }}>
                          <Button
                            theme={theme}
                            label={t("transfer.skip")}
                            compact
                            onPress={() => item.conflict?.resolve("skip")}
                          />
                          <Button
                            theme={theme}
                            label={t("transfer.keepBoth")}
                            compact
                            variant="primary"
                            onPress={() => item.conflict?.resolve("keepBoth")}
                          />
                          <Button
                            theme={theme}
                            label={t("transfer.replace")}
                            compact
                            variant="danger"
                            onPress={() => item.conflict?.resolve("replace")}
                          />
                        </View>
                      </View>
                    ) : null}
                  </View>
                );
              })}
            </View>
          </ScrollView>
        </View>
      </Modal.Content>
    </Modal>
  );
}
