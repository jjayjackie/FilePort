import type { PluginTheme } from "@getpaseo/plugin";
import { usePaseo, useRpc, useTerminals, useTranslation } from "@getpaseo/plugin/client";
import { Icon, Modal, ScrollView, useToast } from "@getpaseo/plugin/client/ui";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Pressable, Text, View } from "react-native";
import {
  downloadClose,
  downloadPrepare,
  downloadRead,
  downloadRead64,
  entryCreate,
  jobCancel,
  jobStatus,
  opStatus,
  transferAbort,
  transferStatus,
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
import type { MutationConflict, RootGrant, TransferPhase, TrashItem } from "../shared/schemas";
import { randomUuidClient } from "./crypto";
import { messages } from "./messages";
import type { TransferErrorCode, TransferItemState, TransferRpcBindings } from "./transfers";
import { Badge, Button, ConfirmDialog, Divider, useText } from "./ui";

export function conflictLabelKey(code: MutationConflict["code"]): `conflict.${MutationConflict["code"]}` {
  return `conflict.${code}`;
}

export function formatConflictForDisplay(
  conflict: MutationConflict | undefined,
  translate: (key: string, params?: Record<string, string | number>) => string,
  fallback: string,
): string {
  if (!conflict) return fallback;
  const summary = translate(conflictLabelKey(conflict.code));
  const names = conflict.affectedNames?.filter(Boolean) ?? [];
  const count = conflict.affectedCount;
  if (names.length === 0 && !count) return summary;
  const shown = names.slice(0, 3);
  const sample = shown.join(", ");
  const effectiveTotal = Math.max(count ?? 0, names.length);
  const extraCount = Math.max(0, effectiveTotal - shown.length);
  const detailText =
    sample && extraCount > 0
      ? `${sample} (+${extraCount})`
      : sample || (count !== undefined ? String(count) : "");
  return detailText ? translate("conflict.withDetails", { summary, details: detailText }) : summary;
}

/**
 * Reconciles a host mutation that handed off with `status: "pending"` before Paseo's 30s RPC timeout
 * by polling `op.status` with exponential backoff until the host settles the operation.
 */
export async function pollPendingOperationReceipt(
  callOpStatus: (input: { session: string; op: string }) => Promise<{
    found: boolean;
    receipt?: import("../shared/schemas").OperationReceipt;
    trashPut?: { trashed: TrashItem[]; conflicts: MutationConflict[] };
    trashPurge?: { purgedCount: number; reclaimedBytes: number; hasMore?: boolean; remainingCount?: number };
  }>,
  session: string,
  op: string,
  options?: { baseMs?: number; maxMs?: number; maxAttempts?: number },
): Promise<import("../shared/schemas").OperationReceipt> {
  let delayMs = options?.baseMs ?? 300;
  const maxMs = options?.maxMs ?? 3000;
  const maxAttempts = options?.maxAttempts ?? 120;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    try {
      const res = await callOpStatus({ session, op });
      if (res.found && res.receipt && res.receipt.status !== "pending") {
        return res.receipt;
      }
    } catch {
      // Keep retrying transient errors until settled or bounded limit reached.
    }
    await new Promise<void>((resolveWait) => {
      setTimeout(() => resolveWait(), delayMs);
    });
    delayMs = Math.min(maxMs, Math.round(delayMs * 1.4));
  }
  return {
    op,
    status: "indeterminate",
    message: "Operation is still running or unconfirmed on host; refresh to verify outcome",
    committedAt: new Date().toISOString(),
  };
}

export function transferErrorLabelKey(code: TransferErrorCode): `transfer.error.${TransferErrorCode}` {
  return `transfer.error.${code}`;
}

export interface TerminalLaunchQueueController<THandle extends { id: string }> {
  enqueue(cwd: string): Promise<THandle>;
  getLatestSeq(): number;
}

/**
 * Pure FIFO terminal-creation queue:
 * - Each enqueued request gets its own Promise so an individual failure rejects ONLY its caller
 *   and NEVER strands subsequent queued requests!
 * - Tracks `latestSeq` so an older terminal finishing after a newer click NEVER steals focus!
 */
export function createTerminalLaunchQueue<THandle extends { id: string }>(
  createFn: (cwd: string) => Promise<THandle>,
  onCreatedLatest: (handle: THandle) => void,
  onStartNewRequest?: () => void,
): TerminalLaunchQueueController<THandle> {
  let latestSeq = 0;
  let draining = false;
  const queue: Array<{
    cwd: string;
    seq: number;
    resolve: (handle: THandle) => void;
    reject: (error: unknown) => void;
  }> = [];

  const drain = async () => {
    if (draining) return;
    draining = true;
    try {
      while (queue.length > 0) {
        const next = queue.shift()!;
        try {
          const handle = await createFn(next.cwd);
          if (next.seq === latestSeq) {
            onCreatedLatest(handle);
          }
          next.resolve(handle);
        } catch (error) {
          // Reject ONLY this entry's caller and continue draining remaining queued requests!
          next.reject(error);
        }
      }
    } finally {
      draining = false;
    }
  };

  return {
    enqueue(cwd: string): Promise<THandle> {
      const seq = ++latestSeq;
      onStartNewRequest?.();
      return new Promise<THandle>((resolve, reject) => {
        if (queue.length >= 4) {
          const dropped = queue.pop();
          dropped?.reject(new Error("Superseded by newer terminal launch request"));
        }
        queue.push({ cwd, seq, resolve, reject });
        void drain();
      });
    },
    getLatestSeq: () => latestSeq,
  };
}

/**
 * Binds all transfer & job RPCs against the active surface's `PluginRpcProvider`.
 */
export function useTransferRpc(): TransferRpcBindings {
  const callWireEcho = useRpc(wireEcho);
  const callEntryCreate = useRpc(entryCreate);
  const callUploadBegin = useRpc(uploadBegin);
  const callUploadPut = useRpc(uploadPut);
  const callUploadPut64 = useRpc(uploadPut64);
  const callUploadFinish = useRpc(uploadFinish);
  const callTransferStatus = useRpc(transferStatus);
  const callTransferAbort = useRpc(transferAbort);
  const callDownloadPrepare = useRpc(downloadPrepare);
  const callDownloadRead = useRpc(downloadRead);
  const callDownloadRead64 = useRpc(downloadRead64);
  const callDownloadClose = useRpc(downloadClose);
  const callJobStatus = useRpc(jobStatus);
  const callJobCancel = useRpc(jobCancel);
  const callOpStatus = useRpc(opStatus);

  return useMemo(
    () => ({
      wireEcho: callWireEcho,
      entryCreate: callEntryCreate,
      uploadBegin: callUploadBegin,
      uploadPut: callUploadPut,
      uploadPut64: callUploadPut64,
      uploadFinish: callUploadFinish,
      transferStatus: callTransferStatus,
      transferAbort: callTransferAbort,
      downloadPrepare: callDownloadPrepare,
      downloadRead: callDownloadRead,
      downloadRead64: callDownloadRead64,
      downloadClose: callDownloadClose,
      jobStatus: callJobStatus,
      jobCancel: callJobCancel,
      opStatus: callOpStatus,
    }),
    [
      callDownloadClose,
      callDownloadPrepare,
      callDownloadRead,
      callDownloadRead64,
      callEntryCreate,
      callJobCancel,
      callJobStatus,
      callOpStatus,
      callTransferAbort,
      callTransferStatus,
      callUploadBegin,
      callUploadFinish,
      callUploadPut,
      callUploadPut64,
      callWireEcho,
    ],
  );
}

/**
 * Creates Paseo integrated terminals at target `cwd`s in FIFO order (queueing rapid clicks
 * instead of dropping them) and tracks ONLY the latest user focus intent so an older terminal
 * arriving after a newer one can NEVER steal focus back!
 */
export function useOpenPaseoTerminalAtDir(hostId: string, workspaceId: string) {
  const paseo = usePaseo();
  const terminals = useTerminals({ hosts: [hostId] });
  const terminalsRef = useRef(terminals);
  terminalsRef.current = terminals;
  const [latestPendingFocusId, setLatestPendingFocusId] = useState<string | null>(null);

  useEffect(() => {
    if (!latestPendingFocusId) return;
    const match = terminals.find((ref) => ref.id === latestPendingFocusId);
    if (!match) return;
    setLatestPendingFocusId(null);
    paseo.terminals.ref(match).focus();
  }, [latestPendingFocusId, paseo, terminals]);

  const queueController = useMemo(
    () =>
      createTerminalLaunchQueue(
        (cwd) => paseo.terminals.create({ workspaceId, cwd }),
        (handle) => {
          const immediate = terminalsRef.current.find((ref) => ref.id === handle.id);
          if (immediate) {
            setLatestPendingFocusId(null);
            paseo.terminals.ref(immediate).focus();
          } else {
            setLatestPendingFocusId(handle.id);
          }
        },
        () => {
          setLatestPendingFocusId(null);
        },
      ),
    [paseo, workspaceId],
  );

  return useCallback(
    (cwd: string) => queueController.enqueue(cwd).then(() => undefined),
    [queueController],
  );
}

export function TrashModal({
  theme,
  open,
  session,
  roots,
  onClose,
  onMutated,
}: {
  theme: PluginTheme;
  open: boolean;
  session: string | null;
  roots: readonly RootGrant[];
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
  const callOpStatus = useRpc(opStatus);

  const [items, setItems] = useState<TrashItem[]>([]);
  const [total, setTotal] = useState(0);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [restoreDestCap, setRestoreDestCap] = useState<string>("");
  const [pendingPurge, setPendingPurge] = useState<{
    token: string;
    count: number;
    totalBytes: number;
    hasUnknownSizes: boolean;
  } | null>(null);

  const writableRoots = useMemo(() => roots.filter((r) => r.mode === "write"), [roots]);

  const load = useCallback(
    async (cursor?: string, append = false) => {
      if (!session) return;
      setLoading(true);
      try {
        const res = await callTrashList({ session, cursor, limit: 100 });
        setItems((prev) => (append ? [...prev, ...res.items] : res.items));
        setTotal(res.total);
        setNextCursor(res.nextCursor);
      } catch (error) {
        toast.error(error instanceof Error ? error.message : String(error));
      } finally {
        setLoading(false);
      }
    },
    [callTrashList, session, toast],
  );

  useEffect(() => {
    if (open && session) {
      void load(undefined, false);
    }
  }, [open, session, load]);

  const handleRestore = async (item: TrashItem) => {
    if (!session) return;
    setBusyId(item.trashId);
    try {
      const opId = randomUuidClient();
      let receipt = await callTrashRestore({
        session,
        trashId: item.trashId,
        destination: restoreDestCap || undefined,
        policy: "keepBoth",
        op: opId,
      });
      if (receipt.status === "pending") {
        receipt = await pollPendingOperationReceipt(callOpStatus, session, opId);
      }
      if (receipt.status === "committed") {
        if (receipt.warnings && receipt.warnings.length > 0) {
          toast.show(
            formatConflictForDisplay(
              receipt.warnings[0],
              (key, params) => t(key as Parameters<typeof t>[0], params as never),
              t("conflict.partial_cleanup"),
            ),
            { variant: "warning" },
          );
        } else {
          toast.show(t("trash.restored", { name: receipt.entry?.name ?? item.originalName }), {
            variant: "success",
          });
        }
        onMutated();
        await load(undefined, false);
      } else {
        toast.error(
          formatConflictForDisplay(
            receipt.conflict,
            (key, params) => t(key as Parameters<typeof t>[0], params as never),
            receipt.message ?? t("common.restoreFailed"),
          ),
        );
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
        hasUnknownSizes: preview.hasUnknownSizes,
      });
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    }
  };

  const handleConfirmPurge = async () => {
    if (!session || !pendingPurge) return;
    setBusyId("purge");
    try {
      const opId = randomUuidClient();
      const res = await callTrashPurge({
        session,
        confirmToken: pendingPurge.token,
        op: opId,
      });
      if (res.pending) {
        const settled = await pollPendingOperationReceipt(callOpStatus, session, opId);
        setPendingPurge(null);
        if (settled.status === "committed") {
          toast.show(settled.message ?? t("trash.purged", { count: pendingPurge.count }), { variant: "success" });
        } else {
          toast.show(settled.message ?? t("conflict.partial_cleanup"), { variant: "warning" });
        }
        await load(undefined, false);
        return;
      }
      setPendingPurge(null);
      toast.show(t("trash.purged", { count: res.purgedCount }), { variant: "success" });
      await load(undefined, false);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusyId(null);
    }
  };

  const purgeSizeLabel = pendingPurge
    ? `${formatByteSize(pendingPurge.totalBytes)}${
        pendingPurge.hasUnknownSizes ? ` ${t("trash.sizeUnknownSuffix")}` : ""
      }`
    : "0 B";

  return (
    <>
      <Modal title={t("trash.title")} open={open} onOpenChange={(next) => !next && onClose()}>
        <Modal.Content>
          <View style={{ gap: 10 }}>
            <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}>
              <Badge theme={theme} label={t("common.itemsCount", { count: total })} />
              <View style={{ flexDirection: "row", gap: 6 }}>
                <Button
                  theme={theme}
                  label={t("nav.refresh")}
                  icon="RefreshCw"
                  compact
                  onPress={() => void load(undefined, false)}
                />
                <Button
                  theme={theme}
                  label={t("trash.purgeAll")}
                  icon="Trash2"
                  variant="danger"
                  compact
                  disabled={total === 0}
                  onPress={() => void handleRequestPurge(undefined, true)}
                />
              </View>
            </View>

            {/* Authorized restore target selector (supports restoring even when original root was revoked) */}
            {writableRoots.length > 0 ? (
              <View style={{ gap: 4 }}>
                <Text style={tx.microLabel}>{t("trash.restoreDestination")}</Text>
                <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 5 }}>
                  <Button
                    theme={theme}
                    label={t("trash.restoreOriginal")}
                    compact
                    variant={restoreDestCap === "" ? "primary" : "secondary"}
                    onPress={() => setRestoreDestCap("")}
                  />
                  {writableRoots.map((root) => (
                    <Button
                      key={root.rootId}
                      theme={theme}
                      label={root.label}
                      compact
                      variant={restoreDestCap === root.dirCap ? "primary" : "secondary"}
                      onPress={() => setRestoreDestCap(root.dirCap)}
                    />
                  ))}
                </View>
              </View>
            ) : null}

            <Divider theme={theme} />
            {loading && items.length === 0 ? (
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
                        <Text style={tx.monoMuted}>
                          {formatByteSize(item.size)}
                          {item.sizeKnown === false ? ` ${t("trash.sizeUnknownSuffix")}` : ""}
                        </Text>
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
                  {nextCursor ? (
                    <View style={{ alignItems: "center", paddingTop: 4 }}>
                      <Button
                        theme={theme}
                        label={t("common.loadMore")}
                        compact
                        busy={loading}
                        onPress={() => void load(nextCursor, true)}
                      />
                    </View>
                  ) : null}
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
          size: purgeSizeLabel,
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

function phaseLabelKey(phase: TransferPhase): `transfer.phase.${TransferPhase}` {
  return `transfer.phase.${phase}`;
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
                      : item.phase === "conflict" || item.phase === "skipped" || item.phase === "indeterminate"
                        ? "warning"
                        : "accent";
                const cancellable =
                  item.phase === "pending" ||
                  item.phase === "transferring" ||
                  item.phase === "committing" ||
                  item.phase === "conflict";
                const errorDisplay = item.errorCode
                  ? t(transferErrorLabelKey(item.errorCode), item.errorParams)
                  : item.error;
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
                      {cancellable ? (
                        <Pressable
                          accessibilityRole="button"
                          accessibilityLabel={t("transfer.cancel")}
                          onPress={() => onCancel(item.id)}
                          hitSlop={6}
                        >
                          <Icon name="X" size={14} color={c.foregroundMuted} />
                        </Pressable>
                      ) : null}
                    </View>
                    <Text style={tx.monoMuted}>
                      {formatByteSize(item.bytesTransferred)} / {formatByteSize(item.totalBytes)} ·{" "}
                      {t(phaseLabelKey(item.phase))}
                    </Text>
                    {errorDisplay ? (
                      <Text style={{ color: c.statusDanger, fontSize: 11 }}>{errorDisplay}</Text>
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
                          {item.conflict.canKeepBoth ? (
                            <Button
                              theme={theme}
                              label={t("transfer.keepBoth")}
                              compact
                              variant="primary"
                              onPress={() => item.conflict?.resolve("keepBoth")}
                            />
                          ) : null}
                          {item.conflict.canReplace ? (
                            <Button
                              theme={theme}
                              label={t("transfer.replace")}
                              compact
                              variant="danger"
                              onPress={() => item.conflict?.resolve("replace")}
                            />
                          ) : null}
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
