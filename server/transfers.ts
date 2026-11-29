import { createHash } from "node:crypto";
import { chmod, open, readdir, realpath, rename, rm, stat } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { basename, extname, join } from "node:path";
import {
  BASE64_RAW_CHUNK_BYTES,
  BINARY_CHUNK_BYTES,
  decodeBase64,
  decodeUploadFrame,
  encodeBase64,
} from "../shared/frames";
import type {
  ConflictPolicy,
  HostSettings,
  MutationConflict,
  OperationReceipt,
  TransferPhase,
  TransferStatus,
} from "../shared/schemas";
import { buildKeepBothName, type FilesystemService, formatRevision, statOptional } from "./filesystem";
import type { OperationJournal } from "./journal";
import { type RootManager, validateOsSegmentName } from "./roots";
import { ensurePrivateDir, KeyedMutex, randomCap, sha256Hex } from "./storage";
import { createDirectoryTarArchive } from "./tar";

interface ChunkDigest {
  offset: number;
  length: number;
  sha256: string;
}

interface UploadLease {
  transfer: string;
  direction: "upload";
  sessionId: string;
  rootId: string;
  parentDir: string;
  targetName: string;
  declaredSize: number;
  policy: ConflictPolicy;
  expectedDestRev?: string;
  op: string;
  stagingPath: string;
  handle: FileHandle | null;
  phase: TransferPhase;
  acknowledgedOffset: number;
  chunkHistory: Map<number, ChunkDigest>;
  expiresAtMs: number;
  finalReceipt?: OperationReceipt;
  error?: string;
}

interface DownloadLease {
  transfer: string;
  direction: "download";
  sessionId: string;
  fileName: string;
  mimeType: string;
  totalSize: number;
  sha256: string;
  handle: FileHandle | null;
  tempArchivePath: string | null;
  phase: TransferPhase;
  acknowledgedOffset: number;
  expiresAtMs: number;
  error?: string;
}

type AnyLease = UploadLease | DownloadLease;

const STAGING_PREFIX = ".fileport-stage-";

export class TransferManager {
  private readonly stagingFallbackDir: string;
  private readonly leases = new Map<string, AnyLease>();
  private readonly mutex = new KeyedMutex();
  private reaperTimer: ReturnType<typeof setInterval> | null = null;

  constructor(
    dataDir: string,
    private readonly roots: RootManager,
    private readonly fsService: FilesystemService,
    private readonly journal: OperationJournal,
    private readonly getHostSettings: () => HostSettings,
  ) {
    this.stagingFallbackDir = join(dataDir, "staging");
    this.roots.addProtectedPath(this.stagingFallbackDir);
  }

  async startupCleanup(): Promise<void> {
    await ensurePrivateDir(this.stagingFallbackDir);
    const names = await readdir(this.stagingFallbackDir).catch(() => []);
    for (const name of names) {
      if (name.startsWith(STAGING_PREFIX)) {
        await rm(join(this.stagingFallbackDir, name), { force: true }).catch(() => {});
      }
    }
    this.reaperTimer = setInterval(() => {
      void this.reapExpiredLeases();
    }, 60_000);
    this.reaperTimer.unref?.();
  }

  private totalActiveStagedBytes(): number {
    let total = 0;
    for (const lease of this.leases.values()) {
      if (lease.phase === "pending" || lease.phase === "transferring") {
        total += lease.direction === "upload" ? lease.declaredSize : lease.tempArchivePath ? lease.totalSize : 0;
      }
    }
    return total;
  }

  async beginUpload(input: {
    session: string;
    parent: string;
    name: string;
    size: number;
    policy: ConflictPolicy;
    expectedDestRev?: string;
    op: string;
  }): Promise<{
    status: "ready" | "skipped" | "conflict";
    transfer?: string;
    nextOffset?: number;
    expiresAt?: string;
    conflict?: MutationConflict;
    receipt?: OperationReceipt;
  }> {
    validateOsSegmentName(input.name);
    const { session, handle, root } = this.roots.requireHandle(input.session, input.parent);
    const parentDir = await realpath(handle.canonicalPath);
    if (!this.roots.hasWriteAccess(parentDir)) {
      return {
        status: "conflict",
        conflict: {
          code: "boundary_denied",
          message: "Destination directory is read-only; grant write access before uploading",
        },
      };
    }

    const existingReceipt = await this.journal.lookup(
      input.op,
      this.journal.hashRequest("upload.finish", { parentDir, name: input.name, size: input.size }),
    ).catch(() => null);
    if (existingReceipt && existingReceipt.status === "committed") {
      return { status: "skipped", receipt: existingReceipt };
    }

    const settings = this.getHostSettings();
    if (this.totalActiveStagedBytes() + input.size > settings.maxStagedBytes) {
      throw new Error(`Host staged transfer quota exceeded (${settings.maxStagedBytes} bytes)`);
    }

    // Pre-check destination conflict so the client can prompt before transferring bytes.
    const targetPath = join(parentDir, input.name);
    const existing = await statOptional(targetPath);
    if (existing) {
      if (input.policy === "skip") {
        return {
          status: "skipped",
          receipt: {
            op: input.op,
            status: "skipped",
            committedAt: new Date().toISOString(),
          },
        };
      }
      if (input.policy === "fail") {
        return {
          status: "conflict",
          conflict: {
            code: "exists",
            message: `Destination already exists: ${input.name}`,
            existingEntry: await this.fsService.buildEntry(session, root.rootId, targetPath, existing),
          },
        };
      }
      if (input.policy === "replace") {
        if (!existing.isFile()) {
          return {
            status: "conflict",
            conflict: {
              code: "type_mismatch",
              message: `Cannot replace non-file entry with uploaded file: ${input.name}`,
              existingEntry: await this.fsService.buildEntry(session, root.rootId, targetPath, existing),
            },
          };
        }
        if (input.expectedDestRev && formatRevision(existing) !== input.expectedDestRev) {
          return {
            status: "conflict",
            conflict: {
              code: "revision_mismatch",
              message: `Destination changed on disk since conflict preview: ${input.name}`,
              existingEntry: await this.fsService.buildEntry(session, root.rootId, targetPath, existing),
            },
          };
        }
      }
    }

    const transfer = randomCap();
    const stageName = `${STAGING_PREFIX}${transfer.slice(0, 16)}.tmp`;
    // Prefer same-filesystem staging beside destination for atomic rename; fall back to private staging dir if needed.
    let stagingPath = join(parentDir, stageName);
    let fd: FileHandle;
    try {
      fd = await open(stagingPath, "wx+", 0o600);
    } catch {
      await ensurePrivateDir(this.stagingFallbackDir);
      stagingPath = join(this.stagingFallbackDir, stageName);
      fd = await open(stagingPath, "wx+", 0o600);
    }

    const expiresAtMs = Date.now() + settings.transferLeaseMs;
    const lease: UploadLease = {
      transfer,
      direction: "upload",
      sessionId: input.session,
      rootId: root.rootId,
      parentDir,
      targetName: input.name,
      declaredSize: input.size,
      policy: input.policy,
      expectedDestRev: input.expectedDestRev,
      op: input.op,
      stagingPath,
      handle: fd,
      phase: "pending",
      acknowledgedOffset: 0,
      chunkHistory: new Map(),
      expiresAtMs,
    };
    this.leases.set(transfer, lease);

    return {
      status: "ready",
      transfer,
      nextOffset: 0,
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  async putBinaryChunk(frame: Uint8Array): Promise<{ nextOffset: number }> {
    const decoded = decodeUploadFrame(frame);
    return this.writeUploadChunk(decoded.transfer, decoded.offset, decoded.data, BINARY_CHUNK_BYTES);
  }

  async putBase64Chunk(input: { transfer: string; offset: number; data: string }): Promise<{ nextOffset: number }> {
    const bytes = decodeBase64(input.data, BASE64_RAW_CHUNK_BYTES);
    return this.writeUploadChunk(input.transfer, input.offset, bytes, BASE64_RAW_CHUNK_BYTES);
  }

  private async writeUploadChunk(
    transfer: string,
    offset: number,
    bytes: Uint8Array,
    maxChunkBytes: number,
  ): Promise<{ nextOffset: number }> {
    if (bytes.byteLength > maxChunkBytes) {
      throw new Error(`Upload chunk exceeds maximum size (${maxChunkBytes} bytes)`);
    }
    return this.mutex.run(`transfer:${transfer}`, async () => {
      const lease = this.requireUploadLease(transfer);
      if (lease.phase === "committed" || lease.phase === "aborted" || lease.phase === "expired" || lease.phase === "failed") {
        throw new Error(`Upload transfer is already terminal (${lease.phase})`);
      }
      if (Date.now() > lease.expiresAtMs) {
        await this.expireLease(lease);
        throw new Error("Upload lease expired");
      }

      const chunkHash = sha256Hex(bytes);
      // Idempotent retry check for previously acknowledged chunk at this exact offset.
      const prev = lease.chunkHistory.get(offset);
      if (prev) {
        if (prev.length === bytes.byteLength && prev.sha256 === chunkHash) {
          lease.expiresAtMs = Date.now() + this.getHostSettings().transferLeaseMs;
          return { nextOffset: lease.acknowledgedOffset };
        }
        throw new Error(`Conflicting duplicate chunk at offset ${offset}`);
      }

      if (offset !== lease.acknowledgedOffset) {
        throw new Error(`Out-of-order upload chunk: expected offset ${lease.acknowledgedOffset}, got ${offset}`);
      }
      if (offset + bytes.byteLength > lease.declaredSize) {
        throw new Error("Upload chunk exceeds declared file size");
      }
      if (!lease.handle) {
        throw new Error("Upload staging handle is closed");
      }

      if (bytes.byteLength > 0) {
        const res = await lease.handle.write(bytes, 0, bytes.byteLength, offset);
        if (res.bytesWritten !== bytes.byteLength) {
          throw new Error("Short write to upload staging file");
        }
      }
      lease.phase = "transferring";
      lease.acknowledgedOffset += bytes.byteLength;
      lease.chunkHistory.set(offset, { offset, length: bytes.byteLength, sha256: chunkHash });
      lease.expiresAtMs = Date.now() + this.getHostSettings().transferLeaseMs;
      return { nextOffset: lease.acknowledgedOffset };
    });
  }

  async finishUpload(input: {
    transfer: string;
    size: number;
    sha256: string;
    op: string;
  }): Promise<OperationReceipt> {
    return this.mutex.run(`transfer:${input.transfer}`, async () => {
      const lease = this.requireUploadLease(input.transfer);
      if (lease.finalReceipt) {
        return lease.finalReceipt;
      }
      if (lease.phase === "aborted" || lease.phase === "expired") {
        throw new Error(`Cannot finish upload in terminal state: ${lease.phase}`);
      }
      if (input.size !== lease.declaredSize || lease.acknowledgedOffset !== lease.declaredSize) {
        throw new Error(
          `Upload size mismatch: declared ${lease.declaredSize}, acknowledged ${lease.acknowledgedOffset}, finish ${input.size}`,
        );
      }
      if (!lease.handle) {
        throw new Error("Upload staging handle is unavailable");
      }

      const session = this.roots.requireSession(lease.sessionId);
      const root = this.roots.requireRoot(lease.rootId);
      await lease.handle.sync();

      // Verify SHA-256 over the staged file directly from the pinned descriptor.
      const actualHash = await hashFileHandle(lease.handle, lease.declaredSize);
      if (actualHash !== input.sha256) {
        await this.cleanupUploadLease(lease, "failed", "SHA-256 verification failed");
        throw new Error("Uploaded file SHA-256 digest mismatch");
      }
      await lease.handle.close();
      lease.handle = null;
      if (process.platform !== "win32") {
        await chmod(lease.stagingPath, 0o644).catch(() => {});
      }

      const receipt = await this.fsService.targetMutex.run(`entry:${lease.parentDir}:${lease.targetName}`, async () => {
        const desiredPath = join(lease.parentDir, lease.targetName);
        const existing = await statOptional(desiredPath);
        let finalPath = desiredPath;

        if (existing) {
          if (lease.policy === "skip") {
            await rm(lease.stagingPath, { force: true }).catch(() => {});
            const skipped: OperationReceipt = {
              op: input.op,
              status: "skipped",
              committedAt: new Date().toISOString(),
            };
            lease.phase = "committed";
            lease.finalReceipt = skipped;
            return skipped;
          }
          if (lease.policy === "fail") {
            await rm(lease.stagingPath, { force: true }).catch(() => {});
            const conflictReceipt: OperationReceipt = {
              op: input.op,
              status: "conflict",
              conflict: {
                code: "exists",
                message: `Destination already exists: ${lease.targetName}`,
                existingEntry: await this.fsService.buildEntry(session, root.rootId, desiredPath, existing),
              },
              committedAt: new Date().toISOString(),
            };
            lease.phase = "conflict";
            lease.finalReceipt = conflictReceipt;
            return conflictReceipt;
          }
          if (lease.policy === "keepBoth") {
            let candidate: string | null = null;
            for (let attempt = 1; attempt <= 500; attempt += 1) {
              const p = join(lease.parentDir, buildKeepBothName(lease.targetName, attempt));
              if (!(await statOptional(p))) {
                candidate = p;
                break;
              }
            }
            if (!candidate) {
              await rm(lease.stagingPath, { force: true }).catch(() => {});
              throw new Error(`Unable to allocate unique filename for ${lease.targetName}`);
            }
            finalPath = candidate;
          } else if (lease.policy === "replace") {
            if (!existing.isFile()) {
              await rm(lease.stagingPath, { force: true }).catch(() => {});
              const conflictReceipt: OperationReceipt = {
                op: input.op,
                status: "conflict",
                conflict: {
                  code: "type_mismatch",
                  message: `Cannot replace non-file entry: ${lease.targetName}`,
                  existingEntry: await this.fsService.buildEntry(session, root.rootId, desiredPath, existing),
                },
                committedAt: new Date().toISOString(),
              };
              lease.phase = "conflict";
              lease.finalReceipt = conflictReceipt;
              return conflictReceipt;
            }
            if (lease.expectedDestRev && formatRevision(existing) !== lease.expectedDestRev) {
              await rm(lease.stagingPath, { force: true }).catch(() => {});
              const conflictReceipt: OperationReceipt = {
                op: input.op,
                status: "conflict",
                conflict: {
                  code: "revision_mismatch",
                  message: `Destination changed on disk before upload commit: ${lease.targetName}`,
                  existingEntry: await this.fsService.buildEntry(session, root.rootId, desiredPath, existing),
                },
                committedAt: new Date().toISOString(),
              };
              lease.phase = "conflict";
              lease.finalReceipt = conflictReceipt;
              return conflictReceipt;
            }
            // Safe atomic replace preserving displaced version if publish fails.
            await publishReplacingSafely(lease.stagingPath, desiredPath);
            const entry = await this.fsService.buildEntry(session, root.rootId, desiredPath);
            const committed: OperationReceipt = {
              op: input.op,
              status: "committed",
              entry,
              committedAt: new Date().toISOString(),
            };
            lease.phase = "committed";
            lease.finalReceipt = committed;
            return committed;
          }
        }

        await publishFreshSafely(lease.stagingPath, finalPath);
        const entry = await this.fsService.buildEntry(session, root.rootId, finalPath);
        const committed: OperationReceipt = {
          op: input.op,
          status: "committed",
          entry,
          committedAt: new Date().toISOString(),
        };
        lease.phase = "committed";
        lease.finalReceipt = committed;
        return committed;
      });

      const reqHash = this.journal.hashRequest("upload.finish", {
        parentDir: lease.parentDir,
        name: lease.targetName,
        size: lease.declaredSize,
      });
      await this.journal.record(input.op, reqHash, receipt);
      return receipt;
    });
  }

  async beginDownload(input: {
    session: string;
    entry: string;
    expectedRev: string;
    format: "file" | "tar";
    op: string;
  }): Promise<{
    transfer: string;
    fileName: string;
    mimeType: string;
    totalSize: number;
    sha256: string;
    expiresAt: string;
  }> {
    const { handle } = this.roots.requireHandle(input.session, input.entry);
    const settings = this.getHostSettings();
    const st = await statOptional(handle.lexicalPath);
    if (!st) throw new Error("Download entry no longer exists");
    if (st.isSymbolicLink()) {
      throw new Error("Direct download of symbolic links is not supported; open target explicitly");
    }
    if (formatRevision(st) !== input.expectedRev) {
      throw new Error("Entry changed on disk since it was listed; refresh and retry download");
    }

    const transfer = randomCap();
    const expiresAtMs = Date.now() + settings.transferLeaseMs;

    if (st.isDirectory() || input.format === "tar") {
      if (!st.isDirectory()) {
        throw new Error("Tar format download requires a directory entry");
      }
      await ensurePrivateDir(this.stagingFallbackDir);
      const archivePath = join(this.stagingFallbackDir, `${STAGING_PREFIX}dl-${transfer.slice(0, 16)}.tar`);
      const folderName = basename(handle.canonicalPath) || "archive";
      try {
        const tarRes = await createDirectoryTarArchive({
          sourceDir: handle.canonicalPath,
          rootFolderName: folderName,
          outputPath: archivePath,
          maxEntries: settings.maxRecursiveEntries,
          maxBytes: settings.maxStagedBytes,
          maxDepth: settings.maxPathSegments,
        });
        const fd = await open(archivePath, "r");
        const lease: DownloadLease = {
          transfer,
          direction: "download",
          sessionId: input.session,
          fileName: `${folderName}.tar`,
          mimeType: "application/x-tar",
          totalSize: tarRes.totalSize,
          sha256: tarRes.sha256,
          handle: fd,
          tempArchivePath: archivePath,
          phase: "pending",
          acknowledgedOffset: 0,
          expiresAtMs,
        };
        this.leases.set(transfer, lease);
        return {
          transfer,
          fileName: lease.fileName,
          mimeType: lease.mimeType,
          totalSize: lease.totalSize,
          sha256: lease.sha256,
          expiresAt: new Date(expiresAtMs).toISOString(),
        };
      } catch (error) {
        await rm(archivePath, { force: true }).catch(() => {});
        throw error;
      }
    }

    if (!st.isFile()) {
      throw new Error("Only regular files and directories can be downloaded");
    }
    const fd = await open(handle.lexicalPath, "r");
    try {
      const fdStat = await fd.stat();
      if (!fdStat.isFile() || formatRevision(fdStat) !== input.expectedRev) {
        throw new Error("File changed while opening for download");
      }
      const digest = await hashFileHandle(fd, fdStat.size);
      const fileName = basename(handle.lexicalPath);
      const lease: DownloadLease = {
        transfer,
        direction: "download",
        sessionId: input.session,
        fileName,
        mimeType: guessMimeType(fileName),
        totalSize: fdStat.size,
        sha256: digest,
        handle: fd,
        tempArchivePath: null,
        phase: "pending",
        acknowledgedOffset: 0,
        expiresAtMs,
      };
      this.leases.set(transfer, lease);
      return {
        transfer,
        fileName,
        mimeType: lease.mimeType,
        totalSize: fdStat.size,
        sha256: digest,
        expiresAt: new Date(expiresAtMs).toISOString(),
      };
    } catch (error) {
      await fd.close().catch(() => {});
      throw error;
    }
  }

  async readDownloadBinary(input: { transfer: string; offset: number; length: number }): Promise<Uint8Array> {
    const chunk = await this.readDownloadBytes(input.transfer, input.offset, Math.min(input.length, BINARY_CHUNK_BYTES));
    return chunk;
  }

  async readDownloadBase64(input: {
    transfer: string;
    offset: number;
    length: number;
  }): Promise<{ data: string; bytesRead: number; eof: boolean }> {
    const lease = this.requireDownloadLease(input.transfer);
    const chunk = await this.readDownloadBytes(
      input.transfer,
      input.offset,
      Math.min(input.length, BASE64_RAW_CHUNK_BYTES),
    );
    return {
      data: encodeBase64(chunk),
      bytesRead: chunk.byteLength,
      eof: input.offset + chunk.byteLength >= lease.totalSize,
    };
  }

  private async readDownloadBytes(transfer: string, offset: number, length: number): Promise<Uint8Array> {
    return this.mutex.run(`transfer:${transfer}`, async () => {
      const lease = this.requireDownloadLease(transfer);
      if (lease.phase === "aborted" || lease.phase === "expired") {
        throw new Error(`Download transfer is closed (${lease.phase})`);
      }
      if (Date.now() > lease.expiresAtMs) {
        await this.expireLease(lease);
        throw new Error("Download lease expired");
      }
      if (!lease.handle) throw new Error("Download file handle is closed");
      if (offset >= lease.totalSize) {
        return new Uint8Array(0);
      }
      const toRead = Math.min(length, lease.totalSize - offset);
      const buf = Buffer.allocUnsafe(toRead);
      let bytesRead = 0;
      while (bytesRead < toRead) {
        const res = await lease.handle.read(buf, bytesRead, toRead - bytesRead, offset + bytesRead);
        if (res.bytesRead === 0) break;
        bytesRead += res.bytesRead;
      }
      lease.phase = offset + bytesRead >= lease.totalSize ? "committed" : "transferring";
      lease.acknowledgedOffset = Math.max(lease.acknowledgedOffset, offset + bytesRead);
      lease.expiresAtMs = Date.now() + this.getHostSettings().transferLeaseMs;
      return new Uint8Array(buf.buffer, buf.byteOffset, bytesRead);
    });
  }

  async closeDownload(transfer: string): Promise<{ closed: boolean }> {
    return this.mutex.run(`transfer:${transfer}`, async () => {
      const lease = this.leases.get(transfer);
      if (!lease || lease.direction !== "download") return { closed: false };
      await this.cleanupDownloadLease(lease, lease.phase === "committed" ? "committed" : "aborted");
      return { closed: true };
    });
  }

  async getStatus(transfer: string): Promise<TransferStatus> {
    const lease = this.leases.get(transfer);
    if (!lease) {
      throw new Error("Transfer not found or already cleaned up");
    }
    return this.formatStatus(lease);
  }

  async abortTransfer(transfer: string): Promise<TransferStatus> {
    return this.mutex.run(`transfer:${transfer}`, async () => {
      const lease = this.leases.get(transfer);
      if (!lease) {
        throw new Error("Transfer not found");
      }
      // If commit already won the race, return the committed state and final receipt accurately.
      if (lease.phase === "committed") {
        return this.formatStatus(lease);
      }
      if (lease.direction === "upload") {
        await this.cleanupUploadLease(lease, "aborted");
      } else {
        await this.cleanupDownloadLease(lease, "aborted");
      }
      return this.formatStatus(lease);
    });
  }

  private formatStatus(lease: AnyLease): TransferStatus {
    return {
      transfer: lease.transfer,
      direction: lease.direction,
      phase: lease.phase,
      acknowledgedOffset: lease.acknowledgedOffset,
      totalSize: lease.direction === "upload" ? lease.declaredSize : lease.totalSize,
      expiresAt: new Date(lease.expiresAtMs).toISOString(),
      finalReceipt: lease.direction === "upload" ? lease.finalReceipt : undefined,
      error: lease.error,
    };
  }

  private requireUploadLease(transfer: string): UploadLease {
    const lease = this.leases.get(transfer);
    if (!lease || lease.direction !== "upload") throw new Error("Unknown upload transfer handle");
    return lease;
  }

  private requireDownloadLease(transfer: string): DownloadLease {
    const lease = this.leases.get(transfer);
    if (!lease || lease.direction !== "download") throw new Error("Unknown download transfer handle");
    return lease;
  }

  private async expireLease(lease: AnyLease): Promise<void> {
    if (lease.direction === "upload") {
      await this.cleanupUploadLease(lease, "expired", "Transfer lease expired");
    } else {
      await this.cleanupDownloadLease(lease, "expired");
    }
  }

  private async cleanupUploadLease(lease: UploadLease, phase: TransferPhase, error?: string): Promise<void> {
    lease.phase = phase;
    if (error) lease.error = error;
    if (lease.handle) {
      await lease.handle.close().catch(() => {});
      lease.handle = null;
    }
    await rm(lease.stagingPath, { force: true }).catch(() => {});
  }

  private async cleanupDownloadLease(lease: DownloadLease, phase: TransferPhase): Promise<void> {
    lease.phase = phase;
    if (lease.handle) {
      await lease.handle.close().catch(() => {});
      lease.handle = null;
    }
    if (lease.tempArchivePath) {
      await rm(lease.tempArchivePath, { force: true }).catch(() => {});
      lease.tempArchivePath = null;
    }
  }

  private async reapExpiredLeases(): Promise<void> {
    const now = Date.now();
    for (const lease of this.leases.values()) {
      if ((lease.phase === "pending" || lease.phase === "transferring") && now > lease.expiresAtMs) {
        await this.mutex.run(`transfer:${lease.transfer}`, async () => {
          if ((lease.phase === "pending" || lease.phase === "transferring") && Date.now() > lease.expiresAtMs) {
            await this.expireLease(lease);
          }
        });
      }
      // Evict old terminal leases after 30 minutes.
      if (
        (lease.phase === "committed" || lease.phase === "aborted" || lease.phase === "expired" || lease.phase === "failed") &&
        now > lease.expiresAtMs + 30 * 60 * 1000
      ) {
        this.leases.delete(lease.transfer);
      }
    }
  }

  async dispose(): Promise<void> {
    if (this.reaperTimer) {
      clearInterval(this.reaperTimer);
      this.reaperTimer = null;
    }
    for (const lease of this.leases.values()) {
      if (lease.direction === "upload") {
        await this.cleanupUploadLease(lease, lease.phase === "committed" ? "committed" : "aborted");
      } else {
        await this.cleanupDownloadLease(lease, lease.phase === "committed" ? "committed" : "aborted");
      }
    }
    this.leases.clear();
  }
}

async function hashFileHandle(fd: FileHandle, expectedSize: number): Promise<string> {
  const hash = createHash("sha256");
  const buf = Buffer.allocUnsafe(64 * 1024);
  let offset = 0;
  while (offset < expectedSize) {
    const toRead = Math.min(buf.byteLength, expectedSize - offset);
    const { bytesRead } = await fd.read(buf, 0, toRead, offset);
    if (bytesRead === 0) break;
    hash.update(buf.subarray(0, bytesRead));
    offset += bytesRead;
  }
  if (offset !== expectedSize) {
    throw new Error(`Unexpected EOF while hashing file (read ${offset} of ${expectedSize})`);
  }
  return hash.digest("hex");
}

async function publishFreshSafely(stagingPath: string, destPath: string): Promise<void> {
  try {
    await rename(stagingPath, destPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code !== "EXDEV") throw error;
    const st = await stat(stagingPath);
    const reader = await open(stagingPath, "r");
    let writer: FileHandle | null = null;
    try {
      writer = await open(destPath, "wx", st.mode & 0o777);
      const buf = Buffer.allocUnsafe(64 * 1024);
      let offset = 0;
      while (true) {
        const { bytesRead } = await reader.read(buf, 0, buf.byteLength, offset);
        if (bytesRead === 0) break;
        await writer.write(buf, 0, bytesRead, offset);
        offset += bytesRead;
      }
      await writer.sync();
      await writer.close();
      writer = null;
    } catch (inner) {
      if (writer) await writer.close().catch(() => {});
      await rm(destPath, { force: true }).catch(() => {});
      throw inner;
    } finally {
      await reader.close().catch(() => {});
    }
    await rm(stagingPath, { force: true }).catch(() => {});
  }
}

async function publishReplacingSafely(stagingPath: string, destPath: string): Promise<void> {
  const backupPath = `${destPath}.fileport-bak-${randomCap().slice(0, 10)}`;
  await rename(destPath, backupPath);
  try {
    await publishFreshSafely(stagingPath, destPath);
    await rm(backupPath, { force: true }).catch(() => {});
  } catch (error) {
    // Restore displaced original file so failed replace never destroys user data.
    await rename(backupPath, destPath).catch(() => {});
    await rm(stagingPath, { force: true }).catch(() => {});
    throw error;
  }
}

function guessMimeType(fileName: string): string {
  const ext = extname(fileName).toLowerCase();
  const table: Record<string, string> = {
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".ts": "text/typescript; charset=utf-8",
    ".tsx": "text/typescript; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".pdf": "application/pdf",
    ".zip": "application/zip",
    ".tar": "application/x-tar",
    ".gz": "application/gzip",
  };
  return table[ext] ?? "application/octet-stream";
}
