import { useSyncExternalStore } from "react";
import type { RpcInput, RpcOutput } from "@getpaseo/plugin";
import type {
  downloadBegin,
  downloadClose,
  downloadRead,
  downloadRead64,
  entryCreate,
  transferAbort,
  uploadBegin,
  uploadFinish,
  uploadPut,
  uploadPut64,
  wireEcho,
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
import { createDownloadWriter, type BrowserFileLike, type DroppedUploadItem } from "./web";

export interface TransferRpcBindings {
  wireEcho(bytes: Uint8Array): Promise<Uint8Array>;
  entryCreate(input: RpcInput<typeof entryCreate>): Promise<RpcOutput<typeof entryCreate>>;
  uploadBegin(input: RpcInput<typeof uploadBegin>): Promise<RpcOutput<typeof uploadBegin>>;
  uploadPut(frame: Uint8Array): Promise<RpcOutput<typeof uploadPut>>;
  uploadPut64(input: RpcInput<typeof uploadPut64>): Promise<RpcOutput<typeof uploadPut64>>;
  uploadFinish(input: RpcInput<typeof uploadFinish>): Promise<RpcOutput<typeof uploadFinish>>;
  transferAbort(input: RpcInput<typeof transferAbort>): Promise<RpcOutput<typeof transferAbort>>;
  downloadBegin(input: RpcInput<typeof downloadBegin>): Promise<RpcOutput<typeof downloadBegin>>;
  downloadRead(input: RpcInput<typeof downloadRead>): Promise<Uint8Array>;
  downloadRead64(input: RpcInput<typeof downloadRead64>): Promise<RpcOutput<typeof downloadRead64>>;
  downloadClose(input: RpcInput<typeof downloadClose>): Promise<RpcOutput<typeof downloadClose>>;
}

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
  conflict?: {
    existingEntry?: FileEntry;
    parentCap: string;
    fileName: string;
    destDisplayPath: string;
    resolve(choice: ConflictPolicy): void;
  };
}

interface UploadTask {
  item: TransferItemState;
  session: string;
  parentCap: string;
  destDisplayPath: string;
  file: BrowserFileLike;
  policy: ConflictPolicy;
  expectedDestRev?: string;
  cancelled: boolean;
}

/**
 * Installation-lifetime transfer queue preserved across panel remounts.
 * Performs a single-byte binary transport probe (`wire.echo`), schedules up to 2 concurrent
 * transfers, tracks server-acknowledged offsets, and handles conflict prompts & cancellation.
 */
export class TransferQueue {
  private readonly items: TransferItemState[] = [];
  private readonly pendingUploads: UploadTask[] = [];
  private readonly activeTasks = new Map<string, UploadTask>();
  private readonly listeners = new Set<() => void>();
  private snapshot: readonly TransferItemState[] = [];
  private binarySupported: boolean | null = null;
  private maxConcurrent = 2;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  getSnapshot = (): readonly TransferItemState[] => this.snapshot;

  private emit(): void {
    this.snapshot = this.items.map((item) => ({ ...item }));
    for (const listener of this.listeners) listener();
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
  }): Promise<void> {
    const dirCaps = new Map<string, string>();
    dirCaps.set("", input.targetDirCap);

    const neededDirs = new Set<string>();
    for (const item of input.dropped) {
      if (item.kind === "directory") {
        for (let d = 1; d <= item.relativeSegments.length; d += 1) {
          neededDirs.add(item.relativeSegments.slice(0, d).join("/"));
        }
      } else {
        for (let d = 1; d < item.relativeSegments.length; d += 1) {
          neededDirs.add(item.relativeSegments.slice(0, d).join("/"));
        }
      }
    }

    const sortedDirs = [...neededDirs].sort(
      (a, b) => a.split("/").length - b.split("/").length || a.localeCompare(b),
    );
    let createdAnyDir = false;
    for (const dirRel of sortedDirs) {
      const parts = dirRel.split("/");
      const parentKey = parts.slice(0, -1).join("/");
      const folderName = parts[parts.length - 1];
      const parentCap = dirCaps.get(parentKey);
      if (!parentCap || !folderName) continue;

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
      }
    }

    if (createdAnyDir) {
      input.onDirectoryMutated?.();
    }

    for (const item of input.dropped) {
      if (item.kind !== "file" || !item.file) continue;
      const parentKey = item.relativeSegments.slice(0, -1).join("/");
      const fileName = item.relativeSegments[item.relativeSegments.length - 1];
      const parentCap = dirCaps.get(parentKey) ?? input.targetDirCap;
      if (!fileName) continue;

      const stateItem: TransferItemState = {
        id: randomUuidClient(),
        direction: "upload",
        name: fileName,
        relativePath: item.relativeSegments.join("/"),
        phase: "pending",
        bytesTransferred: 0,
        totalBytes: item.file.size,
      };
      this.items.unshift(stateItem);
      this.pendingUploads.push({
        item: stateItem,
        session: input.session,
        parentCap,
        destDisplayPath: parentKey ? `${input.targetDisplayPath}/${parentKey}` : input.targetDisplayPath,
        file: item.file,
        policy: "fail",
        cancelled: false,
      });
    }

    this.emit();
    this.pump(input.rpc, input.onDirectoryMutated);
  }

  private pump(rpc: TransferRpcBindings, onDirectoryMutated?: () => void): void {
    while (this.activeTasks.size < this.maxConcurrent && this.pendingUploads.length > 0) {
      const task = this.pendingUploads.shift()!;
      if (task.cancelled) continue;
      this.activeTasks.set(task.item.id, task);
      void this.runUploadTask(rpc, task, onDirectoryMutated).finally(() => {
        this.activeTasks.delete(task.item.id);
        this.pump(rpc, onDirectoryMutated);
      });
    }
  }

  private async runUploadTask(
    rpc: TransferRpcBindings,
    task: UploadTask,
    onDirectoryMutated?: () => void,
  ): Promise<void> {
    const useBinary = await this.probeBinary(rpc);
    const chunkSize = useBinary ? BINARY_CHUNK_BYTES : BASE64_RAW_CHUNK_BYTES;

    try {
      while (!task.cancelled) {
        const op = randomUuidClient();
        const beginRes = await rpc.uploadBegin({
          session: task.session,
          parent: task.parentCap,
          name: task.item.name,
          size: task.file.size,
          policy: task.policy,
          expectedDestRev: task.expectedDestRev,
          op,
        });

        if (beginRes.status === "skipped") {
          task.item.phase = "committed";
          task.item.bytesTransferred = task.file.size;
          this.emit();
          return;
        }

        if (beginRes.status === "conflict") {
          const choice = await this.waitForConflictDecision(task, beginRes.conflict);
          if (task.cancelled || choice === "skip") {
            task.item.phase = task.cancelled ? "aborted" : "committed";
            this.emit();
            return;
          }
          task.policy = choice;
          task.expectedDestRev = beginRes.conflict?.existingEntry?.revision;
          continue;
        }

        const transferId = beginRes.transfer!;
        task.item.serverTransferId = transferId;
        task.item.phase = "transferring";
        this.emit();

        const hasher = new Sha256Hasher();
        let offset = beginRes.nextOffset ?? 0;

        while (offset < task.file.size) {
          if (task.cancelled) {
            await rpc.transferAbort({ transfer: transferId }).catch(() => {});
            task.item.phase = "aborted";
            this.emit();
            return;
          }
          const end = Math.min(offset + chunkSize, task.file.size);
          const sliceBuf = await task.file.slice(offset, end).arrayBuffer();
          const chunk = new Uint8Array(sliceBuf);
          hasher.update(chunk);

          if (useBinary) {
            const frame = encodeUploadFrame(transferId, offset, chunk);
            const ack = await rpc.uploadPut(frame);
            offset = ack.nextOffset;
          } else {
            const ack = await rpc.uploadPut64({
              transfer: transferId,
              offset,
              data: encodeBase64(chunk),
            });
            offset = ack.nextOffset;
          }
          task.item.bytesTransferred = offset;
          this.emit();
        }

        if (task.cancelled) {
          const status = await rpc.transferAbort({ transfer: transferId }).catch(() => null);
          task.item.phase = status?.phase === "committed" ? "committed" : "aborted";
          this.emit();
          return;
        }

        const finishReceipt = await rpc.uploadFinish({
          transfer: transferId,
          size: task.file.size,
          sha256: hasher.digestHex(),
          op,
        });

        if (finishReceipt.status === "conflict") {
          const choice = await this.waitForConflictDecision(task, finishReceipt.conflict);
          if (task.cancelled || choice === "skip") {
            task.item.phase = task.cancelled ? "aborted" : "committed";
            this.emit();
            return;
          }
          task.policy = choice;
          task.expectedDestRev = finishReceipt.conflict?.existingEntry?.revision;
          continue;
        }

        task.item.phase = "committed";
        task.item.bytesTransferred = task.file.size;
        this.emit();
        onDirectoryMutated?.();
        return;
      }
    } catch (error) {
      if (task.item.serverTransferId) {
        await rpc.transferAbort({ transfer: task.item.serverTransferId }).catch(() => {});
      }
      task.item.phase = task.cancelled ? "aborted" : "failed";
      task.item.error = error instanceof Error ? error.message : String(error);
      this.emit();
    }
  }

  private waitForConflictDecision(task: UploadTask, conflict?: MutationConflict): Promise<ConflictPolicy> {
    return new Promise((resolve) => {
      task.item.phase = "conflict";
      task.item.conflict = {
        existingEntry: conflict?.existingEntry,
        parentCap: task.parentCap,
        fileName: task.item.name,
        destDisplayPath: task.destDisplayPath,
        resolve: (choice) => {
          task.item.conflict = undefined;
          resolve(choice);
        },
      };
      this.emit();
    });
  }

  async downloadEntry(input: {
    rpc: TransferRpcBindings;
    session: string;
    entry: FileEntry;
    format: "file" | "tar";
  }): Promise<{ ok: true; fileName: string } | { ok: false; reason: string }> {
    const useBinary = await this.probeBinary(input.rpc);
    const chunkSize = useBinary ? BINARY_CHUNK_BYTES : BASE64_RAW_CHUNK_BYTES;

    const begun = await input.rpc.downloadBegin({
      session: input.session,
      entry: input.entry.id,
      expectedRev: input.entry.revision,
      format: input.format,
      op: randomUuidClient(),
    });

    const writer = await createDownloadWriter({
      fileName: begun.fileName,
      mimeType: begun.mimeType,
      totalSize: begun.totalSize,
    });
    if ("error" in writer) {
      await input.rpc.downloadClose({ transfer: begun.transfer }).catch(() => {});
      return {
        ok: false,
        reason: writer.error === "blob_limit_exceeded" ? "blob_limit_exceeded" : "unsupported",
      };
    }

    const item: TransferItemState = {
      id: randomUuidClient(),
      direction: "download",
      name: begun.fileName,
      relativePath: begun.fileName,
      phase: "transferring",
      bytesTransferred: 0,
      totalBytes: begun.totalSize,
      serverTransferId: begun.transfer,
    };
    this.items.unshift(item);
    this.emit();

    try {
      const hasher = new Sha256Hasher();
      let offset = 0;
      while (offset < begun.totalSize) {
        let bytes: Uint8Array;
        if (useBinary) {
          bytes = await input.rpc.downloadRead({
            transfer: begun.transfer,
            offset,
            length: Math.min(chunkSize, begun.totalSize - offset),
          });
        } else {
          const res = await input.rpc.downloadRead64({
            transfer: begun.transfer,
            offset,
            length: Math.min(chunkSize, begun.totalSize - offset),
          });
          bytes = decodeBase64(res.data, BASE64_RAW_CHUNK_BYTES);
        }
        if (bytes.byteLength === 0) break;
        hasher.update(bytes);
        await writer.write(bytes);
        offset += bytes.byteLength;
        item.bytesTransferred = offset;
        this.emit();
      }

      if (hasher.digestHex() !== begun.sha256) {
        throw new Error("Downloaded file SHA-256 checksum mismatch");
      }
      await writer.finish();
      item.phase = "committed";
      this.emit();
      return { ok: true, fileName: begun.fileName };
    } catch (error) {
      await writer.abort().catch(() => {});
      item.phase = "failed";
      item.error = error instanceof Error ? error.message : String(error);
      this.emit();
      return { ok: false, reason: item.error };
    } finally {
      await input.rpc.downloadClose({ transfer: begun.transfer }).catch(() => {});
    }
  }

  cancel(id: string): void {
    const active = this.activeTasks.get(id);
    if (active) {
      active.cancelled = true;
      active.item.conflict?.resolve("skip");
    }
    const idx = this.pendingUploads.findIndex((t) => t.item.id === id);
    if (idx >= 0) {
      this.pendingUploads[idx].cancelled = true;
      this.pendingUploads[idx].item.phase = "aborted";
      this.pendingUploads.splice(idx, 1);
    }
    this.emit();
  }

  clearCompleted(): void {
    for (let i = this.items.length - 1; i >= 0; i -= 1) {
      const phase = this.items[i].phase;
      if (phase === "committed" || phase === "aborted" || phase === "failed") {
        this.items.splice(i, 1);
      }
    }
    this.emit();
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
  queuesByHost.delete(hostId);
}

export function useTransferQueue(hostId: string): {
  queue: TransferQueue;
  items: readonly TransferItemState[];
} {
  const queue = getHostTransferQueue(hostId);
  const items = useSyncExternalStore(queue.subscribe, queue.getSnapshot, queue.getSnapshot);
  return { queue, items };
}
