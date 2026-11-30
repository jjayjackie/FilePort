import { useSyncExternalStore } from "react";
import type { RpcInput, RpcOutput } from "@getpaseo/plugin";
import type {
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
  uploadBegin,
  uploadFinish,
  uploadPut,
  uploadPut64,
} from "../shared/contracts";
import {
  BASE64_RAW_CHUNK_BYTES,
  BINARY_CHUNK_BYTES,
  decodeBase64,
  encodeBase64,
  encodeUploadFrame,
} from "../shared/frames";
import type { ConflictPolicy, FileEntry, MutationConflict, TransferPhase } from "../shared/schemas";
import { randomUuidClient, Sha256Hasher } from "./crypto";
import {
  openDownloadWriter,
  type BrowserFileLike,
  type CrossHostWorkspaceRpc,
  type DownloadWriter,
  type DroppedUploadItem,
  type PreAcquiredSaveTarget,
} from "./web";

export interface TransferRpcBindings {
  wireEcho(bytes: Uint8Array): Promise<Uint8Array>;
  entryCreate(input: RpcInput<typeof entryCreate>): Promise<RpcOutput<typeof entryCreate>>;
  uploadBegin(input: RpcInput<typeof uploadBegin>): Promise<RpcOutput<typeof uploadBegin>>;
  uploadPut(frame: Uint8Array): Promise<RpcOutput<typeof uploadPut>>;
  uploadPut64(input: RpcInput<typeof uploadPut64>): Promise<RpcOutput<typeof uploadPut64>>;
  uploadFinish(input: RpcInput<typeof uploadFinish>): Promise<RpcOutput<typeof uploadFinish>>;
  transferStatus(input: RpcInput<typeof transferStatus>): Promise<RpcOutput<typeof transferStatus>>;
  transferAbort(input: RpcInput<typeof transferAbort>): Promise<RpcOutput<typeof transferAbort>>;
  downloadPrepare(input: RpcInput<typeof downloadPrepare>): Promise<RpcOutput<typeof downloadPrepare>>;
  downloadRead(input: RpcInput<typeof downloadRead>): Promise<Uint8Array>;
  downloadRead64(input: RpcInput<typeof downloadRead64>): Promise<RpcOutput<typeof downloadRead64>>;
  downloadClose(input: RpcInput<typeof downloadClose>): Promise<RpcOutput<typeof downloadClose>>;
  jobStatus(input: RpcInput<typeof jobStatus>): Promise<RpcOutput<typeof jobStatus>>;
  jobCancel(input: RpcInput<typeof jobCancel>): Promise<RpcOutput<typeof jobCancel>>;
  opStatus(input: RpcInput<typeof opStatus>): Promise<RpcOutput<typeof opStatus>>;
}

export interface TransferConflictPrompt {
  code: MutationConflict["code"];
  message: string;
  canKeepBoth: boolean;
  canReplace: boolean;
  existingEntry?: FileEntry;
  parentCap: string;
  fileName: string;
  destDisplayPath: string;
  resolve(choice: ConflictPolicy): void;
}

export type TransferErrorCode =
  | "keepBothDenied"
  | "replaceDenied"
  | "uploadFailed"
  | "parentHandleUnavailable"
  | "dirCollision"
  | "checksumMismatch"
  | "downloadPrepFailed"
  | "targetDirUnavailable"
  | "indeterminateOutcome";

export interface TransferItemState {
  id: string;
  direction: "upload" | "download";
  name: string;
  relativePath: string;
  phase: TransferPhase;
  bytesTransferred: number;
  totalBytes: number;
  serverTransferId?: string;
  error?: string;
  errorCode?: TransferErrorCode;
  errorParams?: Record<string, string | number>;
  conflict?: TransferConflictPrompt;
}

interface UploadTask {
  item: TransferItemState;
  rpc: TransferRpcBindings;
  session: string;
  parentCap: string;
  destDisplayPath: string;
  file: BrowserFileLike;
  policy: ConflictPolicy;
  expectedDestRev?: string;
  op: string;
  cancelled: boolean;
  onDirectoryMutated?: () => void;
}

interface DownloadTask {
  item: TransferItemState;
  rpc: TransferRpcBindings;
  session: string;
  cancelled: boolean;
  jobId?: string;
  transferId?: string;
  writer?: DownloadWriter;
}

function canOfferReplace(conflict?: MutationConflict): boolean {
  if (!conflict) return false;
  if (conflict.code !== "exists" && conflict.code !== "revision_mismatch") return false;
  const existing = conflict.existingEntry;
  return Boolean(existing && existing.kind === "file" && existing.writable);
}

function canOfferKeepBoth(conflict?: MutationConflict): boolean {
  if (!conflict) return true;
  return conflict.code !== "boundary_denied" && conflict.code !== "protected_path";
}

/**
 * Installation-lifetime transfer queue preserved across panel remounts.
 * - Probes binary frame transport (`wire.echo`) once per queue instance
 * - Honors server-advertised `maxConcurrentTransfers`
 * - Fails blocked subtrees cleanly without ever flattening into a parent directory
 * - Suspends conflicted uploads outside worker slots so unrelated transfers proceed
 * - Reconciles ambiguous network failures via `op.status` and `transfer.status`
 * - Supports full cancellation & clean disposal for both uploads and downloads
 */
export class TransferQueue {
  private readonly items: TransferItemState[] = [];
  private readonly itemsById = new Map<string, TransferItemState>();
  private readonly pendingUploads: UploadTask[] = [];
  private readonly activeUploads = new Map<string, UploadTask>();
  private readonly conflictUploads = new Map<string, UploadTask>();
  private readonly activeDownloads = new Map<string, DownloadTask>();
  private readonly listeners = new Set<() => void>();
  private readonly itemSettledCallbacks = new Map<string, (item: TransferItemState) => void>();
  private readonly itemSnapshots = new Map<string, TransferItemState>();
  private readonly dirtyItemIds = new Set<string>();
  private notifyTimer: ReturnType<typeof setTimeout> | null = null;
  private snapshotDirty = false;
  private snapshot: readonly TransferItemState[] = [];
  private binarySupported: boolean | null = null;
  private maxConcurrent = 2;
  private disposed = false;
  private readonly pollBaseMs: number;
  private readonly pollMaxMs: number;
  private readonly maxUnknownPolls: number;

  constructor(options?: { pollBaseMs?: number; pollMaxMs?: number; maxUnknownPolls?: number }) {
    this.pollBaseMs = options?.pollBaseMs ?? 300;
    this.pollMaxMs = options?.pollMaxMs ?? 5000;
    this.maxUnknownPolls = options?.maxUnknownPolls ?? 8;
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  getSnapshot = (): readonly TransferItemState[] => {
    if (this.snapshotDirty) {
      this.rebuildSnapshot();
    }
    return this.snapshot;
  };

  setMaxConcurrent(limit: number): void {
    const clamped = Math.max(1, Math.min(4, Math.floor(limit)));
    if (clamped !== this.maxConcurrent) {
      this.maxConcurrent = clamped;
      this.pump();
    }
  }

  private isItemSnapshotFresh(cached: TransferItemState, live: TransferItemState): boolean {
    return (
      cached.phase === live.phase &&
      cached.bytesTransferred === live.bytesTransferred &&
      cached.totalBytes === live.totalBytes &&
      cached.name === live.name &&
      cached.relativePath === live.relativePath &&
      cached.error === live.error &&
      cached.errorCode === live.errorCode &&
      cached.conflict === live.conflict &&
      cached.serverTransferId === live.serverTransferId
    );
  }

  private rebuildSnapshot(): void {
    const dirty = this.dirtyItemIds.size > 0 ? new Set(this.dirtyItemIds) : null;
    this.dirtyItemIds.clear();
    const nextSnapshot: TransferItemState[] = new Array(this.items.length);
    for (let i = 0; i < this.items.length; i += 1) {
      const item = this.items[i];
      const cached = this.itemSnapshots.get(item.id);
      if (cached && (!dirty || !dirty.has(item.id)) && this.isItemSnapshotFresh(cached, item)) {
        nextSnapshot[i] = cached;
      } else {
        const snap = { ...item };
        this.itemSnapshots.set(item.id, snap);
        nextSnapshot[i] = snap;
      }
    }
    this.snapshotDirty = false;
    this.snapshot = nextSnapshot;
  }

  private flushListeners(): void {
    if (this.disposed) return;
    if (this.notifyTimer !== null) {
      clearTimeout(this.notifyTimer);
      this.notifyTimer = null;
    }
    if (this.listeners.size > 0) {
      if (this.snapshotDirty) {
        this.rebuildSnapshot();
      }
      for (const listener of this.listeners) listener();
    }
  }

  private scheduleNotify(): void {
    if (this.disposed || this.listeners.size === 0) return;
    if (this.notifyTimer !== null) return;
    this.notifyTimer = setTimeout(() => {
      this.notifyTimer = null;
      this.flushListeners();
    }, 32);
  }

  /**
   * O(1) per-item transition handler: delivers terminal batch callbacks immediately without scanning
   * the whole queue, and coalesces high-frequency UI snapshot notifications across large batches.
   */
  private emitItem(item: TransferItemState, immediate = false): void {
    if (this.disposed) return;
    this.dirtyItemIds.add(item.id);
    this.snapshotDirty = true;

    let settledCb: ((snap: TransferItemState) => void) | undefined;
    let settledSnap: TransferItemState | undefined;
    if (TERMINAL_TRANSFER_PHASES.has(item.phase)) {
      const cb = this.itemSettledCallbacks.get(item.id);
      if (cb) {
        this.itemSettledCallbacks.delete(item.id);
        settledSnap = { ...item };
        this.itemSnapshots.set(item.id, settledSnap);
        settledCb = cb;
      }
    }

    if (immediate) {
      this.flushListeners();
    } else {
      this.scheduleNotify();
    }
    if (settledCb && settledSnap) {
      settledCb(settledSnap);
    }
  }

  /** Structural/batch notification: marks snapshot dirty and flushes any newly settled callbacks. */
  private emit(): void {
    if (this.disposed) return;
    this.snapshotDirty = true;
    const settledToNotify: Array<{ cb: (item: TransferItemState) => void; item: TransferItemState }> = [];
    for (const [id, cb] of this.itemSettledCallbacks) {
      const live = this.itemsById.get(id);
      if (live && TERMINAL_TRANSFER_PHASES.has(live.phase)) {
        this.itemSettledCallbacks.delete(id);
        const snap = { ...live };
        this.itemSnapshots.set(id, snap);
        settledToNotify.push({ cb, item: snap });
      }
    }
    this.flushListeners();
    for (const { cb, item } of settledToNotify) {
      cb(item);
    }
  }

  private async probeBinary(rpc: TransferRpcBindings): Promise<boolean> {
    if (this.binarySupported !== null) return this.binarySupported;
    try {
      const probe = new Uint8Array([0x5a]);
      const echoed = await rpc.wireEcho(probe);
      this.binarySupported = echoed instanceof Uint8Array && echoed.byteLength === 1 && echoed[0] === 0x5a;
    } catch {
      this.binarySupported = false;
    }
    return this.binarySupported;
  }

  async enqueueDroppedItems(input: {
    rpc: TransferRpcBindings;
    session: string;
    targetDirCap: string;
    targetDisplayPath: string;
    dropped: DroppedUploadItem[];
    onDirectoryMutated?: () => void;
    onItemSettled?: (item: TransferItemState) => void;
  }): Promise<string[]> {
    const createdIds: string[] = [];
    const registerBatchItem = (stateItem: TransferItemState): void => {
      createdIds.push(stateItem.id);
      if (input.onItemSettled) {
        if (TERMINAL_TRANSFER_PHASES.has(stateItem.phase)) {
          // Immediately report already-terminal items so `clearCompleted()` during pending directory RPCs can never hang the batch!
          input.onItemSettled({ ...stateItem });
        } else {
          this.itemSettledCallbacks.set(stateItem.id, input.onItemSettled);
        }
      }
      this.items.unshift(stateItem);
      this.itemsById.set(stateItem.id, stateItem);
    };
    if (this.disposed || input.dropped.length === 0) return createdIds;

    const dirCaps = new Map<string, string>();
    dirCaps.set("", input.targetDirCap);
    const failedDirs = new Map<string, string>();
    const dirsWithFiles = new Set<string>();

    const neededDirs = new Set<string>();
    for (const item of input.dropped) {
      if (item.kind === "directory") {
        for (let d = 1; d <= item.relativeSegments.length; d += 1) {
          neededDirs.add(item.relativeSegments.slice(0, d).join("/"));
        }
      } else {
        for (let d = 1; d < item.relativeSegments.length; d += 1) {
          const prefix = item.relativeSegments.slice(0, d).join("/");
          neededDirs.add(prefix);
          dirsWithFiles.add(prefix);
        }
      }
    }

    const sortedDirs = [...neededDirs].sort(
      (a, b) => a.split("/").length - b.split("/").length || a.localeCompare(b),
    );
    let createdAnyDir = false;

    for (const dirRel of sortedDirs) {
      if (this.disposed) return createdIds;
      const parts = dirRel.split("/");
      const parentKey = parts.slice(0, -1).join("/");
      const folderName = parts[parts.length - 1];
      if (!folderName) continue;

      const parentFailure = failedDirs.get(parentKey);
      if (parentFailure) {
        failedDirs.set(dirRel, parentFailure);
        continue;
      }

      const parentCap = dirCaps.get(parentKey);
      if (!parentCap) {
        failedDirs.set(dirRel, "parentHandleUnavailable");
        continue;
      }

      try {
        const receipt = await input.rpc.entryCreate({
          session: input.session,
          parent: parentCap,
          kind: "directory",
          name: folderName,
          op: randomUuidClient(),
        });
        if (receipt.status === "committed" && receipt.entry) {
          dirCaps.set(dirRel, receipt.entry.id);
          createdAnyDir = true;
        } else if (receipt.status === "conflict" && receipt.conflict?.existingEntry?.kind === "directory") {
          dirCaps.set(dirRel, receipt.conflict.existingEntry.id);
        } else {
          const reason = receipt.conflict?.message ?? receipt.message;
          failedDirs.set(dirRel, reason ?? `dirCollision:${folderName}`);
          registerBatchItem({
            id: randomUuidClient(),
            direction: "upload",
            name: folderName,
            relativePath: dirRel,
            phase: "failed",
            bytesTransferred: 0,
            totalBytes: 0,
            ...(reason
              ? { error: reason }
              : { errorCode: "dirCollision" as const, errorParams: { name: folderName } }),
          });
        }
      } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        failedDirs.set(dirRel, reason);
        registerBatchItem({
          id: randomUuidClient(),
          direction: "upload",
          name: folderName,
          relativePath: dirRel,
          phase: "failed",
          bytesTransferred: 0,
          totalBytes: 0,
          error: reason,
        });
      }
    }

    if (this.disposed) return createdIds;

    // Surface explicitly dropped empty directories that were created cleanly.
    for (const item of input.dropped) {
      if (item.kind !== "directory") continue;
      const dirRel = item.relativeSegments.join("/");
      if (!dirsWithFiles.has(dirRel) && dirCaps.has(dirRel)) {
        registerBatchItem({
          id: randomUuidClient(),
          direction: "upload",
          name: item.relativeSegments[item.relativeSegments.length - 1] ?? dirRel,
          relativePath: dirRel,
          phase: "committed",
          bytesTransferred: 0,
          totalBytes: 0,
        });
      }
    }

    if (createdAnyDir && !this.disposed) {
      input.onDirectoryMutated?.();
    }

    for (const item of input.dropped) {
      if (item.kind !== "file" || !item.file) continue;
      const parentKey = item.relativeSegments.slice(0, -1).join("/");
      const fileName = item.relativeSegments[item.relativeSegments.length - 1];
      if (!fileName) continue;

      const blockedReason = failedDirs.get(parentKey);
      const parentCap = dirCaps.get(parentKey);

      if (blockedReason || !parentCap) {
        // NEVER fall back to input.targetDirCap — mark the affected file failed explicitly!
        const isParentCode = blockedReason === "parentHandleUnavailable";
        const isDirCollision = blockedReason?.startsWith("dirCollision:");
        registerBatchItem({
          id: randomUuidClient(),
          direction: "upload",
          name: fileName,
          relativePath: item.relativeSegments.join("/"),
          phase: "failed",
          bytesTransferred: 0,
          totalBytes: item.file.size,
          ...(isParentCode
            ? { errorCode: "parentHandleUnavailable" as const }
            : isDirCollision
              ? { errorCode: "dirCollision" as const, errorParams: { name: blockedReason!.slice("dirCollision:".length) } }
              : blockedReason
                ? { error: blockedReason }
                : { errorCode: "targetDirUnavailable" as const, errorParams: { path: parentKey || "/" } }),
        });
        continue;
      }

      const stateItem: TransferItemState = {
        id: randomUuidClient(),
        direction: "upload",
        name: fileName,
        relativePath: item.relativeSegments.join("/"),
        phase: "pending",
        bytesTransferred: 0,
        totalBytes: item.file.size,
      };
      registerBatchItem(stateItem);
      this.pendingUploads.push({
        item: stateItem,
        rpc: input.rpc,
        session: input.session,
        parentCap,
        destDisplayPath: parentKey ? `${input.targetDisplayPath}/${parentKey}` : input.targetDisplayPath,
        file: item.file,
        policy: "fail",
        op: randomUuidClient(),
        cancelled: false,
        onDirectoryMutated: input.onDirectoryMutated,
      });
    }

    if (this.disposed) return createdIds;
    this.emit();
    this.pump();
    return createdIds;
  }

  private pump(): void {
    if (this.disposed) return;
    while (this.activeUploads.size < this.maxConcurrent && this.pendingUploads.length > 0) {
      const task = this.pendingUploads.shift()!;
      if (task.cancelled) continue;
      this.activeUploads.set(task.item.id, task);
      void this.runUploadTask(task).finally(() => {
        this.activeUploads.delete(task.item.id);
        this.pump();
        if (this.activeUploads.size === 0 && this.pendingUploads.length === 0 && this.snapshotDirty) {
          this.flushListeners();
        }
      });
    }
  }

  private suspendForConflict(task: UploadTask, conflict?: MutationConflict): void {
    task.item.phase = "conflict";
    const prompt: TransferConflictPrompt = {
      code: conflict?.code ?? "exists",
      message: conflict?.message ?? `Conflict on ${task.item.name}`,
      canKeepBoth: canOfferKeepBoth(conflict),
      canReplace: canOfferReplace(conflict),
      existingEntry: conflict?.existingEntry,
      parentCap: task.parentCap,
      fileName: task.item.name,
      destDisplayPath: task.destDisplayPath,
      resolve: (choice) => {
        if (!this.conflictUploads.has(task.item.id)) return;
        this.conflictUploads.delete(task.item.id);
        task.item.conflict = undefined;
        if (task.cancelled || this.disposed) {
          task.item.phase = "aborted";
          void task.file.close?.();
          this.emitItem(task.item, true);
          return;
        }
        if (choice === "skip") {
          task.item.phase = "skipped";
          void task.file.close?.();
          this.emitItem(task.item, true);
          return;
        }
        if (choice === "keepBoth" && !prompt.canKeepBoth) {
          task.item.phase = "failed";
          task.item.error = undefined;
          task.item.errorCode = "keepBothDenied";
          void task.file.close?.();
          this.emitItem(task.item, true);
          return;
        }
        if (choice === "replace" && !prompt.canReplace) {
          task.item.phase = "failed";
          task.item.error = undefined;
          task.item.errorCode = "replaceDenied";
          void task.file.close?.();
          this.emitItem(task.item, true);
          return;
        }
        task.policy = choice;
        task.expectedDestRev = conflict?.existingEntry?.revision;
        task.op = randomUuidClient();
        task.item.serverTransferId = undefined;
        task.item.bytesTransferred = 0;
        task.item.phase = "pending";
        task.item.error = undefined;
        task.item.errorCode = undefined;
        task.item.errorParams = undefined;
        this.pendingUploads.push(task);
        this.emitItem(task.item, true);
        this.pump();
      },
    };
    task.item.conflict = prompt;
    this.conflictUploads.set(task.item.id, task);
    this.emitItem(task.item, true);
  }

  /**
   * Reconciles a slow or temporarily disconnected upload commit with exponential backoff:
   * - If `transfer.status` reports `"transferring"` with all bytes acknowledged (`acknowledgedOffset === size`),
   *   the `upload.finish` request itself never reached/started on the host -> retries `upload.finish`!
   * - If both `transfer.status` and `op.status` fail or report unknown after bounded retries (e.g. daemon
   *   restarted with an invalidated session), returns `"unknown_outcome"` so the item transitions to
   *   recoverable `"indeterminate"` and RELEASES its queue slot instead of polling forever!
   * - NEVER falsely aborts an active commit unless the user explicitly cancels.
   */
  private async pollUntilCommitSettled(
    task: UploadTask,
    transferId: string,
    finalDigest: string,
  ): Promise<
    | { kind: "transfer"; status: RpcOutput<typeof transferStatus> }
    | { kind: "receipt"; receipt: NonNullable<RpcOutput<typeof opStatus>["receipt"]> }
    | { kind: "unknown_outcome"; message: string }
    | { kind: "cancelled" }
  > {
    if (task.item.phase !== "committing") {
      task.item.phase = "committing";
      this.emitItem(task.item);
    }
    let delayMs = this.pollBaseMs;
    let finishRetries = 0;
    let consecutiveUnconfirmed = 0;
    while (!task.cancelled && !this.disposed) {
      let transferUnavailable = false;
      let opUnavailable = false;
      try {
        const st = await task.rpc.transferStatus({ transfer: transferId });
        if ((st.phase === "transferring" || st.phase === "pending") && st.acknowledgedOffset === task.file.size) {
          // Lost `upload.finish` request: all bytes were acknowledged by the host, so retry `upload.finish`!
          if (finishRetries < 3) {
            finishRetries += 1;
            try {
              const retried = await task.rpc.uploadFinish({
                transfer: transferId,
                size: task.file.size,
                sha256: finalDigest,
                op: task.op,
              });
              if (retried.status !== "indeterminate" && retried.status !== "pending") {
                return { kind: "receipt", receipt: retried };
              }
              delayMs = this.pollBaseMs;
              consecutiveUnconfirmed = 0;
            } catch {
              transferUnavailable = true;
            }
          } else {
            return {
              kind: "unknown_outcome",
              message: "Upload finish request was not confirmed after retries; verify destination before retrying",
            };
          }
        } else if (st.phase !== "committing") {
          return { kind: "transfer", status: st };
        } else {
          delayMs = this.pollBaseMs;
          consecutiveUnconfirmed = 0;
        }
      } catch {
        transferUnavailable = true;
      }

      if (task.cancelled || this.disposed) break;

      try {
        const opRes = await task.rpc.opStatus({ session: task.session, op: task.op });
        if (opRes.found && opRes.receipt) {
          if (opRes.receipt.status === "pending") {
            consecutiveUnconfirmed = 0;
          } else if (opRes.receipt.status !== "indeterminate") {
            return { kind: "receipt", receipt: opRes.receipt };
          } else if (transferUnavailable) {
            return { kind: "receipt", receipt: opRes.receipt };
          }
        } else if (transferUnavailable) {
          opUnavailable = true;
        }
      } catch {
        opUnavailable = true;
      }

      if (transferUnavailable && opUnavailable) {
        consecutiveUnconfirmed += 1;
        if (consecutiveUnconfirmed >= this.maxUnknownPolls) {
          return {
            kind: "unknown_outcome",
            message:
              "Upload outcome could not be confirmed after reconnect (lease/session unavailable); verify destination before retrying",
          };
        }
      }

      if (task.cancelled || this.disposed) break;
      await new Promise<void>((r) => {
        setTimeout(() => r(), delayMs);
      });
      if (transferUnavailable || opUnavailable) {
        delayMs = Math.min(this.pollMaxMs, Math.max(this.pollBaseMs, delayMs * 2));
      } else {
        delayMs = Math.min(this.pollMaxMs, Math.round(delayMs * 1.25));
      }
    }
    return { kind: "cancelled" };
  }

  private async runUploadTask(task: UploadTask): Promise<void> {
    const { rpc } = task;
    const useBinary = await this.probeBinary(rpc);
    const chunkSize = useBinary ? BINARY_CHUNK_BYTES : BASE64_RAW_CHUNK_BYTES;

    let transferId: string | undefined;
    let commitStarted = false;
    let finalDigest: string | null = null;

    try {
      if (task.cancelled || this.disposed) {
        task.item.phase = "aborted";
        this.emitItem(task.item);
        return;
      }

      const beginRes = await rpc.uploadBegin({
        session: task.session,
        parent: task.parentCap,
        name: task.item.name,
        size: task.file.size,
        policy: task.policy,
        expectedDestRev: task.expectedDestRev,
        op: task.op,
      });

      if (beginRes.status === "skipped") {
        if (beginRes.receipt?.status === "committed") {
          // Replayed settled commit from idempotent retry MUST render as committed, never skipped!
          task.item.phase = "committed";
          task.item.bytesTransferred = task.file.size;
          this.emitItem(task.item);
          if (!this.disposed) task.onDirectoryMutated?.();
          return;
        }
        if (beginRes.receipt?.status === "indeterminate") {
          task.item.phase = "indeterminate";
          task.item.errorCode = "indeterminateOutcome";
          task.item.error = beginRes.receipt.message;
          this.emitItem(task.item);
          return;
        }
        task.item.phase = "skipped";
        this.emitItem(task.item);
        return;
      }

      if (beginRes.status === "conflict") {
        this.suspendForConflict(task, beginRes.conflict);
        return;
      }

      transferId = beginRes.transfer!;
      task.item.serverTransferId = transferId;
      task.item.phase = "transferring";
      this.emitItem(task.item);

      const hasher = new Sha256Hasher();
      let offset = beginRes.nextOffset ?? 0;
      let hashedOffset = 0;
      let chunkRetries = 0;

      // Validate remote source revision & size before streaming or committing (critical for 0-byte files too!).
      if (task.file.prepare) {
        await task.file.prepare();
      }

      // If resuming mid-file (idempotent uploadBegin replay), catch hasher up to `offset`.
      while (hashedOffset < offset) {
        const end = Math.min(hashedOffset + chunkSize, offset);
        const expectedLen = end - hashedOffset;
        const buf = await task.file.slice(hashedOffset, end).arrayBuffer();
        const bytes = new Uint8Array(buf);
        if (bytes.byteLength !== expectedLen) {
          throw new Error("Source file shrank or returned a short slice during resume");
        }
        hasher.update(bytes);
        hashedOffset = end;
      }

      while (offset < task.file.size) {
        if (task.cancelled || this.disposed) {
          const st = await rpc.transferAbort({ transfer: transferId }).catch(() => null);
          task.item.phase = st?.phase === "committed" ? "committed" : "aborted";
          this.emitItem(task.item);
          return;
        }
        const end = Math.min(offset + chunkSize, task.file.size);
        const expectedLen = end - offset;
        const sliceBuf = await task.file.slice(offset, end).arrayBuffer();
        const chunk = new Uint8Array(sliceBuf);
        if (chunk.byteLength !== expectedLen) {
          throw new Error("Source file shrank or returned a short slice during upload");
        }

        try {
          let nextOffset: number;
          if (useBinary) {
            const frame = encodeUploadFrame(transferId, offset, chunk);
            const ack = await rpc.uploadPut(frame);
            nextOffset = ack.nextOffset;
          } else {
            const ack = await rpc.uploadPut64({
              transfer: transferId,
              offset,
              data: encodeBase64(chunk),
            });
            nextOffset = ack.nextOffset;
          }
          if (nextOffset <= offset) {
            throw new Error("Upload chunk acknowledgement made no progress");
          }
          if (nextOffset >= end && hashedOffset === offset) {
            hasher.update(chunk);
            hashedOffset = end;
          }
          offset = nextOffset;
          chunkRetries = 0;
          task.item.bytesTransferred = offset;
          this.emitItem(task.item);
        } catch (chunkErr) {
          if (task.cancelled || this.disposed) throw chunkErr;
          // Reconcile server state before failing or aborting!
          const st = await rpc.transferStatus({ transfer: transferId }).catch(() => null);
          if (st?.phase === "committed") {
            task.item.phase = "committed";
            task.item.bytesTransferred = task.file.size;
            this.emitItem(task.item);
            if (!this.disposed) task.onDirectoryMutated?.();
            return;
          }
          if (st && (st.phase === "pending" || st.phase === "transferring") && chunkRetries < 2) {
            chunkRetries += 1;
            if (st.acknowledgedOffset >= end && hashedOffset === offset) {
              hasher.update(chunk);
              hashedOffset = end;
            }
            offset = st.acknowledgedOffset;
            task.item.bytesTransferred = offset;
            this.emitItem(task.item);
            continue;
          }
          throw chunkErr;
        }
      }

      if (task.cancelled || this.disposed) {
        const status = await rpc.transferAbort({ transfer: transferId }).catch(() => null);
        task.item.phase = status?.phase === "committed" ? "committed" : "aborted";
        this.emitItem(task.item);
        return;
      }

      const computedDigest = hasher.digestHex();
      if (task.file.expectedSha256 && computedDigest !== task.file.expectedSha256) {
        await rpc.transferAbort({ transfer: transferId }).catch(() => {});
        task.item.phase = "failed";
        task.item.errorCode = "checksumMismatch";
        task.item.error = "Source file changed while streaming";
        this.emitItem(task.item);
        return;
      }
      finalDigest = computedDigest;
      const applyPolledOutcome = async (): Promise<RpcOutput<typeof uploadFinish> | "done"> => {
        const reconciled = await this.pollUntilCommitSettled(task, transferId!, computedDigest);
        if (reconciled.kind === "cancelled") {
          const abortSt = await rpc.transferAbort({ transfer: transferId! }).catch(() => null);
          if (abortSt?.phase === "committed" || abortSt?.finalReceipt?.status === "committed") {
            task.item.phase = "committed";
            task.item.bytesTransferred = task.file.size;
            this.emitItem(task.item);
            if (!this.disposed) task.onDirectoryMutated?.();
            return "done";
          }
          task.item.phase = "aborted";
          this.emitItem(task.item);
          return "done";
        }
        if (reconciled.kind === "unknown_outcome") {
          // Recoverable unknown outcome: transition to `"indeterminate"` and RELEASE queue slot!
          task.item.phase = "indeterminate";
          task.item.errorCode = "indeterminateOutcome";
          task.item.error = reconciled.message;
          this.emitItem(task.item);
          return "done";
        }
        if (reconciled.kind === "receipt") {
          return reconciled.receipt;
        }
        const st = reconciled.status;
        if (st.finalReceipt) {
          return st.finalReceipt;
        }
        if (st.phase === "committed") {
          task.item.phase = "committed";
          task.item.bytesTransferred = task.file.size;
          this.emitItem(task.item);
          if (!this.disposed) task.onDirectoryMutated?.();
          return "done";
        }
        if (st.phase === "aborted" || st.phase === "expired") {
          task.item.phase = st.phase;
          this.emitItem(task.item);
          return "done";
        }
        if (st.phase === "skipped") {
          task.item.phase = "skipped";
          this.emitItem(task.item);
          return "done";
        }
        if (st.phase === "indeterminate") {
          task.item.phase = "indeterminate";
          task.item.errorCode = "indeterminateOutcome";
          if (st.error) task.item.error = st.error;
          this.emitItem(task.item);
          return "done";
        }
        return {
          op: task.op,
          status: "failed",
          message: st.error,
          committedAt: new Date().toISOString(),
        };
      };

      commitStarted = true;
      task.item.phase = "committing";
      this.emitItem(task.item);

      let finishReceipt: RpcOutput<typeof uploadFinish>;
      try {
        finishReceipt = await rpc.uploadFinish({
          transfer: transferId,
          size: task.file.size,
          sha256: finalDigest,
          op: task.op,
        });
      } catch (finishErr) {
        if (task.cancelled || this.disposed) throw finishErr;
        // Reconcile slow cross-volume commits, lost finish requests, & transient disconnects BEFORE failing!
        const polled = await applyPolledOutcome();
        if (polled === "done") return;
        finishReceipt = polled;
      }

      // Handle server soft-timeout handoff (`indeterminate` or `pending` while server phase is `"committing"`).
      if (finishReceipt.status === "indeterminate" || finishReceipt.status === "pending") {
        const polled = await applyPolledOutcome();
        if (polled === "done") return;
        finishReceipt = polled;
      }

      if (finishReceipt.status === "skipped") {
        task.item.phase = "skipped";
        this.emitItem(task.item);
        return;
      }

      if (finishReceipt.status === "conflict") {
        this.suspendForConflict(task, finishReceipt.conflict);
        return;
      }

      if (finishReceipt.status === "indeterminate" || finishReceipt.status === "pending") {
        // Explicit host-settled indeterminate outcome: keep recoverable `"indeterminate"` phase, release queue slot, NEVER send abort!
        task.item.phase = "indeterminate";
        task.item.errorCode = "indeterminateOutcome";
        if (finishReceipt.message) task.item.error = finishReceipt.message;
        this.emitItem(task.item);
        return;
      }

      if (finishReceipt.status === "failed") {
        task.item.phase = "failed";
        if (finishReceipt.message) {
          task.item.error = finishReceipt.message;
        } else {
          task.item.errorCode = "uploadFailed";
        }
        this.emitItem(task.item);
        return;
      }

      task.item.phase = "committed";
      task.item.bytesTransferred = task.file.size;
      this.emitItem(task.item);
      if (!this.disposed) task.onDirectoryMutated?.();
    } catch (error) {
      // If commit had already started and user did NOT cancel, NEVER abort on a transient transport error!
      if (commitStarted && transferId && !task.cancelled && !this.disposed) {
        const reconciled = await this.pollUntilCommitSettled(task, transferId, finalDigest ?? "");
        if (reconciled.kind === "transfer" && (reconciled.status.phase === "committed" || reconciled.status.finalReceipt?.status === "committed")) {
          task.item.phase = "committed";
          task.item.bytesTransferred = task.file.size;
          this.emitItem(task.item);
          if (!this.disposed) task.onDirectoryMutated?.();
          return;
        }
        if (reconciled.kind === "receipt" && reconciled.receipt.status === "committed") {
          task.item.phase = "committed";
          task.item.bytesTransferred = task.file.size;
          this.emitItem(task.item);
          if (!this.disposed) task.onDirectoryMutated?.();
          return;
        }
        if (reconciled.kind === "unknown_outcome") {
          task.item.phase = "indeterminate";
          task.item.errorCode = "indeterminateOutcome";
          task.item.error = reconciled.message;
          this.emitItem(task.item);
          return;
        }
        if (reconciled.kind === "cancelled") {
          const abortSt = await rpc.transferAbort({ transfer: transferId }).catch(() => null);
          task.item.phase =
            abortSt?.phase === "committed" || abortSt?.finalReceipt?.status === "committed" ? "committed" : "aborted";
          this.emitItem(task.item);
          return;
        }
      }
      // Check op.status before aborting in case the server committed right as transport dropped.
      if (!task.cancelled && !this.disposed) {
        const opCheck = await rpc.opStatus({ session: task.session, op: task.op }).catch(() => null);
        if (opCheck?.found && opCheck.receipt?.status === "committed") {
          task.item.phase = "committed";
          task.item.bytesTransferred = task.file.size;
          this.emitItem(task.item);
          task.onDirectoryMutated?.();
          return;
        }
      }
      if (transferId && (!commitStarted || task.cancelled || this.disposed)) {
        // ALWAYS inspect transferAbort's returned TransferStatus — if commit won the race, honor committed!
        const abortSt = await rpc.transferAbort({ transfer: transferId }).catch(() => null);
        if (abortSt?.phase === "committed" || abortSt?.finalReceipt?.status === "committed") {
          task.item.phase = "committed";
          task.item.bytesTransferred = task.file.size;
          task.item.error = undefined;
          task.item.errorCode = undefined;
          this.emitItem(task.item);
          if (!this.disposed) task.onDirectoryMutated?.();
          return;
        }
      }
      task.item.phase = task.cancelled || this.disposed ? "aborted" : "failed";
      if (!task.cancelled && !this.disposed) {
        task.item.error = error instanceof Error ? error.message : String(error);
      }
      this.emitItem(task.item);
    } finally {
      // Keep source download/clipboard leases open across conflict retries; close ONLY once upload settles terminally!
      if (TERMINAL_TRANSFER_PHASES.has(task.item.phase)) {
        void task.file.close?.();
      }
    }
  }

  /**
   * Streams a file or directory `.tar` download via asynchronous `download.prepare` job + chunked reads.
   * Requires a `PreAcquiredSaveTarget` obtained synchronously during the user click gesture BEFORE any RPC.
   */
  async downloadEntry(input: {
    rpc: TransferRpcBindings;
    session: string;
    entry: FileEntry;
    format: "file" | "tar";
    saveTarget: PreAcquiredSaveTarget;
  }): Promise<{ ok: true; fileName: string } | { ok: false; reason: string }> {
    if (this.disposed) return { ok: false, reason: "cancelled" };
    if (input.saveTarget.status === "cancelled") {
      return { ok: false, reason: "cancelled" };
    }
    if (input.saveTarget.status === "unsupported") {
      return { ok: false, reason: "unsupported" };
    }

    const initialName = input.format === "tar" ? `${input.entry.name}.tar` : input.entry.name;
    const item: TransferItemState = {
      id: randomUuidClient(),
      direction: "download",
      name: initialName,
      relativePath: initialName,
      phase: "pending",
      bytesTransferred: 0,
      totalBytes: input.format === "file" ? input.entry.size : 0,
    };
    const dlTask: DownloadTask = {
      item,
      rpc: input.rpc,
      session: input.session,
      cancelled: false,
    };
    this.items.unshift(item);
    this.itemsById.set(item.id, item);
    this.activeDownloads.set(item.id, dlTask);
    this.emit();

    let transferId: string | null = null;

    try {
      const useBinary = await this.probeBinary(input.rpc);
      const chunkSize = useBinary ? BINARY_CHUNK_BYTES : BASE64_RAW_CHUNK_BYTES;

      if (dlTask.cancelled || this.disposed) {
        item.phase = "aborted";
        this.emitItem(item, true);
        return { ok: false, reason: "cancelled" };
      }

      // Prepare download asynchronously as a cancellable job (avoids Paseo's 30s RPC timeout!).
      const { jobId } = await input.rpc.downloadPrepare({
        session: input.session,
        entry: input.entry.id,
        expectedRev: input.entry.revision,
        format: input.format,
        op: randomUuidClient(),
      });
      dlTask.jobId = jobId;

      let prepared = null;
      while (true) {
        if (dlTask.cancelled || this.disposed) {
          await input.rpc.jobCancel({ session: input.session, jobId }).catch(() => {});
          item.phase = "aborted";
          this.emitItem(item, true);
          return { ok: false, reason: "cancelled" };
        }
        const st = await input.rpc.jobStatus({ session: input.session, jobId, limit: 1 });
        if (st.status === "completed" && st.preparedDownload) {
          prepared = st.preparedDownload;
          break;
        }
        if (st.status === "cancelled") {
          item.phase = "aborted";
          this.emitItem(item, true);
          return { ok: false, reason: "cancelled" };
        }
        if (st.status === "failed") {
          item.phase = "failed";
          if (st.error) item.error = st.error;
          else item.errorCode = "downloadPrepFailed";
          this.emitItem(item, true);
          return { ok: false, reason: st.error ?? "download_prep_failed" };
        }
        await new Promise<void>((r) => {
          setTimeout(() => r(), 150);
        });
      }

      transferId = prepared.transfer;
      dlTask.transferId = transferId;
      item.name = prepared.fileName;
      item.relativePath = prepared.fileName;
      item.totalBytes = prepared.totalSize;
      item.serverTransferId = prepared.transfer;
      item.phase = "transferring";
      this.emitItem(item, true);

      if (dlTask.cancelled || this.disposed) {
        item.phase = "aborted";
        this.emitItem(item, true);
        return { ok: false, reason: "cancelled" };
      }

      const writer = await openDownloadWriter({
        target: input.saveTarget,
        fileName: prepared.fileName,
        mimeType: prepared.mimeType,
        totalSize: prepared.totalSize,
      });
      if ("error" in writer) {
        item.phase = writer.error === "cancelled" ? "aborted" : "failed";
        if (writer.error !== "cancelled") item.error = writer.error;
        this.emitItem(item, true);
        return { ok: false, reason: writer.error };
      }
      dlTask.writer = writer;

      const hasher = new Sha256Hasher();
      let offset = 0;
      while (offset < prepared.totalSize) {
        if (dlTask.cancelled || this.disposed) {
          await writer.abort().catch(() => {});
          item.phase = "aborted";
          this.emitItem(item, true);
          return { ok: false, reason: "cancelled" };
        }
        let bytes: Uint8Array;
        if (useBinary) {
          bytes = await input.rpc.downloadRead({
            transfer: prepared.transfer,
            offset,
            length: Math.min(chunkSize, prepared.totalSize - offset),
          });
        } else {
          const res = await input.rpc.downloadRead64({
            transfer: prepared.transfer,
            offset,
            length: Math.min(chunkSize, prepared.totalSize - offset),
          });
          bytes = decodeBase64(res.data, BASE64_RAW_CHUNK_BYTES);
        }
        if (dlTask.cancelled || this.disposed) {
          await writer.abort().catch(() => {});
          item.phase = "aborted";
          this.emitItem(item, true);
          return { ok: false, reason: "cancelled" };
        }
        if (bytes.byteLength === 0) break;
        hasher.update(bytes);
        await writer.write(bytes);
        offset += bytes.byteLength;
        item.bytesTransferred = offset;
        this.emitItem(item);
      }

      if (hasher.digestHex() !== prepared.sha256) {
        await writer.abort().catch(() => {});
        item.phase = "failed";
        item.errorCode = "checksumMismatch";
        this.emitItem(item, true);
        return { ok: false, reason: "checksum_mismatch" };
      }
      await writer.finish();
      item.phase = "committed";
      item.bytesTransferred = prepared.totalSize;
      this.emitItem(item, true);
      return { ok: true, fileName: prepared.fileName };
    } catch (error) {
      await dlTask.writer?.abort().catch(() => {});
      if (dlTask.cancelled || this.disposed) {
        item.phase = "aborted";
        this.emitItem(item, true);
        return { ok: false, reason: "cancelled" };
      }
      item.phase = "failed";
      item.error = error instanceof Error ? error.message : String(error);
      this.emitItem(item, true);
      return { ok: false, reason: item.error };
    } finally {
      this.activeDownloads.delete(item.id);
      if (transferId) {
        await input.rpc.downloadClose({ transfer: transferId }).catch(() => {});
      }
    }
  }

  cancel(id: string): void {
    const activeUpload = this.activeUploads.get(id);
    if (activeUpload) {
      activeUpload.cancelled = true;
      if (activeUpload.item.serverTransferId) {
        void activeUpload.rpc
          .transferAbort({ transfer: activeUpload.item.serverTransferId })
          .then((st) => {
            if (st.phase === "committed" || st.finalReceipt?.status === "committed") {
              activeUpload.item.phase = "committed";
              activeUpload.item.bytesTransferred = activeUpload.file.size;
              activeUpload.item.error = undefined;
              activeUpload.item.errorCode = undefined;
              this.emit();
              if (!this.disposed) activeUpload.onDirectoryMutated?.();
            }
          })
          .catch(() => {});
      }
    }
    const conflictUpload = this.conflictUploads.get(id);
    if (conflictUpload) {
      conflictUpload.cancelled = true;
      conflictUpload.item.conflict?.resolve("skip");
    }
    const pendingIdx = this.pendingUploads.findIndex((t) => t.item.id === id);
    if (pendingIdx >= 0) {
      this.pendingUploads[pendingIdx].cancelled = true;
      this.pendingUploads[pendingIdx].item.phase = "aborted";
      void this.pendingUploads[pendingIdx].file.close?.();
      this.pendingUploads.splice(pendingIdx, 1);
    }
    const activeDownload = this.activeDownloads.get(id);
    if (activeDownload) {
      activeDownload.cancelled = true;
      if (activeDownload.jobId) {
        void activeDownload.rpc.jobCancel({ session: activeDownload.session, jobId: activeDownload.jobId }).catch(() => {});
      }
      if (activeDownload.transferId) {
        void activeDownload.rpc.downloadClose({ transfer: activeDownload.transferId }).catch(() => {});
      }
      void activeDownload.writer?.abort().catch(() => {});
      activeDownload.item.phase = "aborted";
    }
    this.emit();
  }

  clearCompleted(): void {
    const flushed: Array<{ cb: (item: TransferItemState) => void; item: TransferItemState }> = [];
    for (let i = this.items.length - 1; i >= 0; i -= 1) {
      const item = this.items[i];
      const phase = item.phase;
      if (
        phase === "committed" ||
        phase === "skipped" ||
        phase === "aborted" ||
        phase === "failed" ||
        phase === "indeterminate"
      ) {
        const cb = this.itemSettledCallbacks.get(item.id);
        if (cb) {
          this.itemSettledCallbacks.delete(item.id);
          flushed.push({ cb, item: { ...item } });
        }
        this.itemSnapshots.delete(item.id);
        this.dirtyItemIds.delete(item.id);
        this.itemsById.delete(item.id);
        this.items.splice(i, 1);
      }
    }
    this.emit();
    for (const { cb, item } of flushed) {
      cb(item);
    }
  }

  /** Aborts all active/pending uploads and downloads, releases writers/leases, and detaches listeners. */
  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    if (this.notifyTimer !== null) {
      clearTimeout(this.notifyTimer);
      this.notifyTimer = null;
    }
    this.dirtyItemIds.clear();
    this.itemSnapshots.clear();
    this.itemsById.clear();
    this.snapshotDirty = false;

    for (const task of this.pendingUploads.splice(0)) {
      task.cancelled = true;
      task.item.phase = "aborted";
      task.onDirectoryMutated = undefined;
      void task.file.close?.();
    }
    for (const task of this.conflictUploads.values()) {
      task.cancelled = true;
      task.item.conflict = undefined;
      task.item.phase = "aborted";
      task.onDirectoryMutated = undefined;
      void task.file.close?.();
    }
    this.conflictUploads.clear();
    for (const task of this.activeUploads.values()) {
      task.cancelled = true;
      task.onDirectoryMutated = undefined;
      void task.file.close?.();
      if (task.item.serverTransferId) {
        void task.rpc.transferAbort({ transfer: task.item.serverTransferId }).catch(() => {});
      }
    }
    for (const dl of this.activeDownloads.values()) {
      dl.cancelled = true;
      if (dl.jobId) {
        void dl.rpc.jobCancel({ session: dl.session, jobId: dl.jobId }).catch(() => {});
      }
      if (dl.transferId) {
        void dl.rpc.downloadClose({ transfer: dl.transferId }).catch(() => {});
      }
      void dl.writer?.abort().catch(() => {});
    }
    for (const [id, cb] of this.itemSettledCallbacks.entries()) {
      const existing = this.items.find((it) => it.id === id);
      cb(
        existing
          ? { ...existing, phase: TERMINAL_TRANSFER_PHASES.has(existing.phase) ? existing.phase : "aborted" }
          : {
              id,
              direction: "upload",
              name: "",
              relativePath: "",
              phase: "aborted",
              bytesTransferred: 0,
              totalBytes: 0,
            },
      );
    }
    this.itemSettledCallbacks.clear();
    this.listeners.clear();
  }
}

const queuesByHost = new Map<string, TransferQueue>();

export function getHostTransferQueue(hostId: string): TransferQueue {
  let queue = queuesByHost.get(hostId);
  if (!queue) {
    queue = new TransferQueue();
    queuesByHost.set(hostId, queue);
  }
  return queue;
}

export function disposeHostTransferQueue(hostId: string): void {
  const existing = queuesByHost.get(hostId);
  if (existing) {
    existing.dispose();
    queuesByHost.delete(hostId);
  }
}

export function useTransferQueue(hostId: string): {
  queue: TransferQueue;
  items: readonly TransferItemState[];
} {
  const queue = getHostTransferQueue(hostId);
  const items = useSyncExternalStore(queue.subscribe, queue.getSnapshot, queue.getSnapshot);
  return { queue, items };
}

const TERMINAL_TRANSFER_PHASES = new Set<TransferPhase>([
  "committed",
  "skipped",
  "aborted",
  "failed",
  "expired",
  "indeterminate",
]);

/**
 * Streaming `BrowserFileLike` backed by a remote FilePort host's chunked download RPCs,
 * enabling constant-memory cross-host file/folder copy, cut, paste, and drag-and-drop
 * directly through the destination host's `TransferQueue` with SHA-256 verification.
 */
export class RemoteEntryBrowserFile implements BrowserFileLike {
  readonly name: string;
  readonly size: number;
  private transferId: string | null = null;
  private preparedSha256: string | undefined;
  private closed = false;
  private preferBase64 = false;

  constructor(
    private readonly rpc: CrossHostWorkspaceRpc,
    private readonly session: string,
    private readonly entry: FileEntry,
  ) {
    this.name = entry.name;
    this.size = entry.size;
  }

  get expectedSha256(): string | undefined {
    return this.preparedSha256;
  }

  async prepare(): Promise<void> {
    await this.ensurePrepared();
  }

  private async ensurePrepared(): Promise<string> {
    if (this.transferId) return this.transferId;
    const { jobId } = await this.rpc.downloadPrepare({
      session: this.session,
      entry: this.entry.id,
      expectedRev: this.entry.revision,
      format: "file",
      op: randomUuidClient(),
    });
    for (let attempt = 0; attempt < 600; attempt += 1) {
      const st = await this.rpc.jobStatus(this.session, jobId);
      if (st.status === "completed" && st.preparedDownload) {
        if (st.preparedDownload.totalSize !== this.size) {
          await this.rpc.downloadClose(st.preparedDownload.transfer).catch(() => {});
          throw new Error("Source file size changed during cross-host transfer preparation");
        }
        this.transferId = st.preparedDownload.transfer;
        this.preparedSha256 = st.preparedDownload.sha256;
        return this.transferId;
      }
      if (st.status === "failed" || st.status === "cancelled") {
        throw new Error(st.error ?? `Cross-host transfer preparation ${st.status}`);
      }
      await new Promise<void>((r) => {
        setTimeout(() => r(), 100);
      });
    }
    throw new Error("Timed out preparing cross-host file transfer");
  }

  private async closeIfOpen(): Promise<void> {
    if (this.closed || !this.transferId) return;
    this.closed = true;
    const id = this.transferId;
    this.transferId = null;
    await this.rpc.downloadClose(id).catch(() => {});
  }

  async close(): Promise<void> {
    await this.closeIfOpen();
  }

  slice(start = 0, end = this.size): { arrayBuffer(): Promise<ArrayBuffer> } {
    const clampedStart = Math.max(0, start);
    const clampedEnd = Math.min(this.size, Math.max(clampedStart, end));
    return {
      arrayBuffer: async () => {
        if (clampedEnd <= clampedStart) {
          return new ArrayBuffer(0);
        }
        const totalWanted = clampedEnd - clampedStart;
        const out = new Uint8Array(totalWanted);
        const transferId = await this.ensurePrepared();
        let cursor = clampedStart;
        let written = 0;
        while (cursor < clampedEnd) {
          const remaining = clampedEnd - cursor;
          let chunk: Uint8Array;
          if (!this.preferBase64) {
            try {
              const len = Math.min(BINARY_CHUNK_BYTES, remaining);
              chunk = await this.rpc.downloadRead(transferId, cursor, len);
            } catch {
              this.preferBase64 = true;
              const len = Math.min(BASE64_RAW_CHUNK_BYTES, remaining);
              const res = await this.rpc.downloadRead64(transferId, cursor, len);
              chunk = decodeBase64(res.data, BASE64_RAW_CHUNK_BYTES);
            }
          } else {
            const len = Math.min(BASE64_RAW_CHUNK_BYTES, remaining);
            const res = await this.rpc.downloadRead64(transferId, cursor, len);
            chunk = decodeBase64(res.data, BASE64_RAW_CHUNK_BYTES);
          }
          if (chunk.byteLength === 0) break;
          const take = Math.min(chunk.byteLength, totalWanted - written);
          out.set(chunk.subarray(0, take), written);
          written += take;
          cursor += take;
        }
        if (written < totalWanted) {
          throw new Error("Remote source file ended prematurely during transfer");
        }
        return out.buffer.slice(0, written);
      },
    };
  }
}

/**
 * Streams files and recursive directory trees from `sourceRpc` (Workspace A on Host A)
 * directly into `destQueue` / `destRpc` (Workspace B on Host B).
 * For `mode === "cut"`, moves source entries into Host A's Trash ONLY after every single
 * item in the transfer batch commits with zero failures or skipped entries.
 */
export async function executeCrossHostEntryTransfer(input: {
  sourceRpc: CrossHostWorkspaceRpc;
  payload: {
    sourceWorkspaceId: string;
    sourceSession: string;
    sourceParentPath: string;
    entries: FileEntry[];
  };
  mode: "copy" | "cut";
  destQueue: TransferQueue;
  destRpc: TransferRpcBindings;
  destSession: string;
  destDirCap: string;
  destDisplayPath: string;
  onDestMutated?: () => void;
  maxEntries?: number;
}): Promise<{
  transferredCount: number;
  skippedCount: number;
  allCommitted: boolean;
  sourceCleaned: boolean;
}> {
  const maxEntries = input.maxEntries ?? 2000;
  let activeSourceSession = input.payload.sourceSession;
  let resolvedEntries = input.payload.entries;

  // Verify source session is still live; if expired, reopen sourceWorkspaceId and re-acquire fresh handles!
  const probe = await input.sourceRpc
    .dirResolvePath(activeSourceSession, input.payload.sourceParentPath)
    .catch(() => null);
  if (!probe || probe.status !== "ok") {
    const reopened = await input.sourceRpc.sessionOpen(input.payload.sourceWorkspaceId);
    activeSourceSession = reopened.session;
    const parentResolved = await input.sourceRpc.dirResolvePath(
      activeSourceSession,
      input.payload.sourceParentPath,
    );
    if (parentResolved.status !== "ok" || !parentResolved.directory) {
      throw new Error("Source workspace directory is no longer accessible for cross-host transfer");
    }
    const rematched: FileEntry[] = [];
    for (const orig of input.payload.entries) {
      // O(1) exact-name resolution avoids enumerating huge parent directories & capability FIFO eviction!
      const exactRes = await input.sourceRpc.dirList(
        activeSourceSession,
        parentResolved.directory.dir,
        undefined,
        orig.name,
      );
      const hit = exactRes.items.find(
        (item) =>
          item.displayPath === orig.displayPath &&
          item.kind === orig.kind &&
          item.revision === orig.revision,
      );
      if (hit) rematched.push(hit);
    }
    if (rematched.length !== input.payload.entries.length) {
      throw new Error("Source entry changed or was replaced in the origin workspace");
    }
    resolvedEntries = rematched;
  }

  const dropped: DroppedUploadItem[] = [];
  const expectedTreeByRootEntryId = new Map<
    string,
    Array<{
      relativePath: string;
      kind: "file" | "directory" | "link" | "other";
      expectedRev: string;
    }>
  >();
  let skippedCount = 0;
  let visitedCount = 0;

  const walkEntry = async (
    entry: FileEntry,
    prefix: string[],
    rootDirManifest: Array<{
      relativePath: string;
      kind: "file" | "directory" | "link" | "other";
      expectedRev: string;
    }> | null,
    relInsideRoot: string,
  ): Promise<void> => {
    if (visitedCount >= maxEntries) {
      skippedCount += 1;
      return;
    }
    visitedCount += 1;
    const rel = [...prefix, entry.name];
    if (rootDirManifest && relInsideRoot) {
      rootDirManifest.push({
        relativePath: relInsideRoot,
        kind: entry.kind,
        expectedRev: entry.revision,
      });
    }
    if (entry.kind === "file") {
      dropped.push({
        kind: "file",
        relativeSegments: rel,
        file: new RemoteEntryBrowserFile(input.sourceRpc, activeSourceSession, entry),
      });
      return;
    }
    if (entry.kind === "directory") {
      dropped.push({ kind: "directory", relativeSegments: rel });
      const seenCursors = new Set<string>();
      let cursor: string | undefined;
      while (true) {
        if (visitedCount >= maxEntries) {
          skippedCount += 1;
          break;
        }
        const page = await input.sourceRpc.dirList(activeSourceSession, entry.id, cursor);
        let budgetExhausted = false;
        for (const child of page.items) {
          if (visitedCount >= maxEntries) {
            skippedCount += 1;
            budgetExhausted = true;
            break;
          }
          const childRelInsideRoot = relInsideRoot ? `${relInsideRoot}/${child.name}` : child.name;
          await walkEntry(child, rel, rootDirManifest, childRelInsideRoot);
        }
        if (budgetExhausted) break;
        if (!page.nextCursor || seenCursors.has(page.nextCursor)) break;
        seenCursors.add(page.nextCursor);
        cursor = page.nextCursor;
      }
      return;
    }
    // Symlinks / special files cannot be faithfully streamed across hosts
    skippedCount += 1;
  };

  for (const entry of resolvedEntries) {
    if (entry.kind === "directory") {
      const manifest: Array<{
        relativePath: string;
        kind: "file" | "directory" | "link" | "other";
        expectedRev: string;
      }> = [];
      expectedTreeByRootEntryId.set(entry.id, manifest);
      await walkEntry(entry, [], manifest, "");
    } else {
      await walkEntry(entry, [], null, "");
    }
  }

  if (dropped.length === 0) {
    return { transferredCount: 0, skippedCount, allCommitted: false, sourceCleaned: false };
  }

  // Track every batch item's terminal outcome independently of the visible queue so `clearCompleted()`
  // can NEVER hide a failed/skipped/aborted file and trigger source cleanup!
  const settledOutcomes = new Map<string, TransferPhase>();
  let resolveBatchWait: (() => void) | null = null;
  let expectedIdSet: Set<string> | null = null;
  let settledExpectedCount = 0;
  const checkBatchDone = () => {
    if (resolveBatchWait && expectedIdSet && expectedIdSet.size > 0 && settledExpectedCount >= expectedIdSet.size) {
      const done = resolveBatchWait;
      resolveBatchWait = null;
      done();
    }
  };

  const expectedBatchIds = await input.destQueue.enqueueDroppedItems({
    rpc: input.destRpc,
    session: input.destSession,
    targetDirCap: input.destDirCap,
    targetDisplayPath: input.destDisplayPath,
    dropped,
    onDirectoryMutated: input.onDestMutated,
    onItemSettled: (item) => {
      if (!settledOutcomes.has(item.id)) {
        settledOutcomes.set(item.id, item.phase);
        if (expectedIdSet?.has(item.id)) {
          settledExpectedCount += 1;
        }
      }
      checkBatchDone();
    },
  });

  expectedIdSet = new Set(expectedBatchIds);
  settledExpectedCount = 0;
  for (const id of expectedIdSet) {
    if (settledOutcomes.has(id)) {
      settledExpectedCount += 1;
    }
  }

  if (expectedIdSet.size > 0 && settledExpectedCount < expectedIdSet.size) {
    await new Promise<void>((resolveWait) => {
      resolveBatchWait = resolveWait;
      checkBatchDone();
    });
  }

  const committedCount = expectedBatchIds.filter((id) => settledOutcomes.get(id) === "committed").length;
  const allCommitted =
    expectedBatchIds.length > 0 &&
    expectedBatchIds.every((id) => settledOutcomes.get(id) === "committed") &&
    skippedCount === 0;

  let sourceCleaned = false;
  if (input.mode === "cut" && allCommitted) {
    // Pass the complete walked tree manifest to the source host so `trash.put` verifies top-level AND
    // every nested entry's kind & revision under its server-side mutation lock before trashing!
    const opId = randomUuidClient();
    const trashRes = await input.sourceRpc.trashPut(
      activeSourceSession,
      resolvedEntries.map((e) => ({
        entry: e.id,
        expectedRev: e.revision,
        ...(e.kind === "directory" ? { expectedTree: expectedTreeByRootEntryId.get(e.id) ?? [] } : {}),
      })),
      opId,
    );
    if (trashRes.pending) {
      for (let i = 0; i < 60; i += 1) {
        const st = await input.sourceRpc.opStatus(activeSourceSession, opId).catch(() => null);
        if (st?.found && st.receipt?.status && st.receipt.status !== "pending") {
          sourceCleaned =
            st.receipt.status === "committed" &&
            st.trashPut !== undefined &&
            st.trashPut.conflictsCount === 0 &&
            st.trashPut.trashedCount === resolvedEntries.length;
          break;
        }
        await new Promise<void>((r) => {
          setTimeout(() => r(), 150);
        });
      }
    } else {
      sourceCleaned =
        trashRes.conflicts.length === 0 &&
        (trashRes.trashedCount === undefined || trashRes.trashedCount === resolvedEntries.length);
    }
  }

  return {
    transferredCount: committedCount,
    skippedCount,
    allCommitted,
    sourceCleaned,
  };
}

/**
 * Streaming `BrowserFileLike` backed by an already-staged clipboard download lease on a local desktop host,
 * letting a remote SSH Folder workspace pull OS clipboard files/folders/screenshots with constant memory.
 */
export class StagedClipboardBrowserFile implements BrowserFileLike {
  readonly name: string;
  readonly size: number;
  readonly expectedSha256?: string;
  private closed = false;
  private preferBase64 = false;

  constructor(
    private readonly rpc: CrossHostWorkspaceRpc,
    private readonly transferId: string,
    name: string,
    size: number,
    expectedSha256?: string,
  ) {
    this.name = name;
    this.size = size;
    this.expectedSha256 = expectedSha256;
  }

  private async closeIfOpen(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await this.rpc.downloadClose(this.transferId).catch(() => {});
  }

  async close(): Promise<void> {
    await this.closeIfOpen();
  }

  slice(start = 0, end = this.size): { arrayBuffer(): Promise<ArrayBuffer> } {
    const clampedStart = Math.max(0, start);
    const clampedEnd = Math.min(this.size, Math.max(clampedStart, end));
    return {
      arrayBuffer: async () => {
        if (clampedEnd <= clampedStart) {
          return new ArrayBuffer(0);
        }
        const totalWanted = clampedEnd - clampedStart;
        const out = new Uint8Array(totalWanted);
        let cursor = clampedStart;
        let written = 0;
        while (cursor < clampedEnd) {
          const remaining = clampedEnd - cursor;
          let chunk: Uint8Array;
          if (!this.preferBase64) {
            try {
              const len = Math.min(BINARY_CHUNK_BYTES, remaining);
              chunk = await this.rpc.downloadRead(this.transferId, cursor, len);
            } catch {
              this.preferBase64 = true;
              const len = Math.min(BASE64_RAW_CHUNK_BYTES, remaining);
              const res = await this.rpc.downloadRead64(this.transferId, cursor, len);
              chunk = decodeBase64(res.data, BASE64_RAW_CHUNK_BYTES);
            }
          } else {
            const len = Math.min(BASE64_RAW_CHUNK_BYTES, remaining);
            const res = await this.rpc.downloadRead64(this.transferId, cursor, len);
            chunk = decodeBase64(res.data, BASE64_RAW_CHUNK_BYTES);
          }
          if (chunk.byteLength === 0) break;
          const take = Math.min(chunk.byteLength, totalWanted - written);
          out.set(chunk.subarray(0, take), written);
          written += take;
          cursor += take;
        }
        if (written < totalWanted) {
          throw new Error("Staged clipboard source ended prematurely during transfer");
        }
        return out.buffer.slice(0, written);
      },
    };
  }
}
