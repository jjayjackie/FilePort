import { createHash, type Hash } from "node:crypto";
import { constants, link, lstat, open, realpath, rename, rm, unlink } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { basename, dirname, extname, join } from "node:path";
import { z } from "zod";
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
  PreparedDownload,
  TransferPhase,
  TransferStatus,
} from "../shared/schemas";
import {
  buildKeepBothName,
  type FilesystemService,
  formatRevision,
  publishFileNoReplace,
  statOptional,
  unlinkIfOwned,
} from "./filesystem";
import type { OperationJournal } from "./journal";
import { isPathWithin, type RootManager, validateOsSegmentName } from "./roots";
import {
  BACKUP_MARKER,
  ensurePrivateDir,
  isProcessAlive,
  KeyedMutex,
  randomCap,
  readPrivateJson,
  sha256Hex,
  STAGING_PREFIX,
  writePrivateJsonAtomic,
} from "./storage";

interface LastChunkReceipt {
  offset: number;
  length: number;
  sha256: string;
}

interface UploadLease {
  transfer: string;
  direction: "upload";
  sessionId: string;
  rootId: string;
  grantGeneration: number;
  parentDir: string;
  targetName: string;
  declaredSize: number;
  reservedBytes: number;
  policy: ConflictPolicy;
  expectedDestRev?: string;
  op: string;
  requestHash: string;
  stagingPath: string;
  stageIdentity: { dev: bigint; ino: bigint };
  lastWrittenMtimeNs: bigint | null;
  handle: FileHandle | null;
  hasher: Hash;
  phase: TransferPhase;
  acknowledgedOffset: number;
  lastChunk: LastChunkReceipt | null;
  expiresAtMs: number;
  finalReceipt?: OperationReceipt;
  error?: string;
}

interface DownloadLease {
  transfer: string;
  direction: "download";
  sessionId: string;
  rootId: string;
  sourceCanonicalPath: string;
  grantGeneration: number;
  fileName: string;
  mimeType: string;
  totalSize: number;
  reservedBytes: number;
  sha256: string;
  handle: FileHandle | null;
  tempArchivePath: string | null;
  phase: TransferPhase;
  acknowledgedOffset: number;
  expiresAtMs: number;
  error?: string;
}

type AnyLease = UploadLease | DownloadLease;

interface ActivePreparation {
  id: string;
  path: string;
  chargedBytes: number;
  released: boolean;
}

const StageManifestSchema = z.strictObject({
  version: z.literal(1),
  stages: z.array(
    z.strictObject({
      transfer: z.string().regex(/^[0-9a-f]{64}$/),
      path: z.string().min(1).max(4096),
      pid: z.number().int().positive(),
    }),
  ),
});

const INLINE_HASH_THRESHOLD_BYTES = 4 * 1024 * 1024;
const ZERO_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

export interface TarPreparationReservation {
  chargeBytes: (delta: number) => void;
  transferToDownloadLease: (input: {
    sessionId: string;
    rootId: string;
    sourceCanonicalPath: string;
    grantGeneration: number;
    fileName: string;
    totalSize: number;
    sha256: string;
  }) => Promise<PreparedDownload>;
  release: () => Promise<void>;
}

export class TransferManager {
  private readonly stagingFallbackDir: string;
  private readonly stageManifestPath: string;
  private readonly leases = new Map<string, AnyLease>();
  private readonly activePreparations = new Map<string, ActivePreparation>();
  private readonly foreignPidStages: Array<{ transfer: string; path: string; pid: number }> = [];
  private readonly mutex = new KeyedMutex();
  private reservedStagedBytes = 0;
  private activeSlotCount = 0;
  private reaperTimer: ReturnType<typeof setInterval> | null = null;
  private unsubscribeRevoke: (() => void) | null = null;

  constructor(
    dataDir: string,
    private readonly roots: RootManager,
    private readonly fsService: FilesystemService,
    private readonly journal: OperationJournal,
    private readonly getHostSettings: () => HostSettings,
  ) {
    this.stagingFallbackDir = join(dataDir, "staging");
    this.stageManifestPath = join(dataDir, "active-stages.json");
    this.roots.addExcludedDirectory(this.stagingFallbackDir);
  }

  async startupCleanup(): Promise<void> {
    await ensurePrivateDir(this.stagingFallbackDir);
    await this.mutex.run("stage-manifest", async () => {
      // Sweep ONLY staging entries belonging to dead PIDs (or our own PID) so another live worker
      // sharing a data directory never has its active staging files deleted out from under it!
      const raw = await readPrivateJson<unknown>(this.stageManifestPath).catch(() => null);
      const parsed = StageManifestSchema.safeParse(raw);
      if (parsed.success) {
        const retained: Array<{ transfer: string; path: string; pid: number }> = [];
        for (const entry of parsed.data.stages) {
          if (entry.pid !== process.pid && isProcessAlive(entry.pid)) {
            retained.push(entry);
            continue;
          }
          if (basename(entry.path).startsWith(STAGING_PREFIX)) {
            await rm(entry.path, { force: true }).catch(() => {});
          }
        }
        this.foreignPidStages.length = 0;
        this.foreignPidStages.push(...retained);
        await writePrivateJsonAtomic(this.stageManifestPath, { version: 1, stages: retained });
      }
    });

    this.unsubscribeRevoke = this.roots.onRevoke(({ canonicalPath }) => {
      void this.abortLeasesUnderPath(canonicalPath);
    });

    this.reaperTimer = setInterval(() => {
      void this.reapExpiredLeases();
    }, 60_000);
    this.reaperTimer.unref?.();
  }

  private async persistStageManifest(bestEffort = false): Promise<void> {
    const task = async () => {
      const stages: Array<{ transfer: string; path: string; pid: number }> = this.foreignPidStages.filter((entry) =>
        isProcessAlive(entry.pid),
      );
      for (const lease of this.leases.values()) {
        if (lease.direction === "upload" && lease.handle) {
          stages.push({ transfer: lease.transfer, path: lease.stagingPath, pid: process.pid });
        } else if (lease.direction === "download" && lease.tempArchivePath) {
          stages.push({ transfer: lease.transfer, path: lease.tempArchivePath, pid: process.pid });
        }
      }
      for (const prep of this.activePreparations.values()) {
        if (!prep.released) {
          stages.push({ transfer: prep.id, path: prep.path, pid: process.pid });
        }
      }
      await writePrivateJsonAtomic(this.stageManifestPath, { version: 1, stages });
    };
    try {
      await this.mutex.run("stage-manifest", task);
    } catch (error) {
      if (!bestEffort) throw error;
    }
  }

  /** Atomically reserves a transfer slot and byte budget BEFORE opening any OS file handle. */
  reserveCapacity(bytes: number): { release: () => void } {
    const settings = this.getHostSettings();
    const maxSlots = Math.max(1, settings.maxConcurrentTransfers);
    if (this.activeSlotCount + 1 > maxSlots) {
      throw new Error(`Host concurrent transfer limit reached (${maxSlots} active transfers)`);
    }
    if (this.reservedStagedBytes + bytes > settings.maxStagedBytes) {
      throw new Error(`Host staged transfer quota exceeded (${settings.maxStagedBytes} bytes)`);
    }
    this.activeSlotCount += 1;
    this.reservedStagedBytes += bytes;
    let released = false;
    return {
      release: () => {
        if (released) return;
        released = true;
        this.activeSlotCount = Math.max(0, this.activeSlotCount - 1);
        this.reservedStagedBytes = Math.max(0, this.reservedStagedBytes - bytes);
      },
    };
  }

  /**
   * Reserves 1 shared transfer slot + live byte budget + stage-manifest registration
   * BEFORE opening a directory tar archive, so concurrent tar builds share `maxConcurrentTransfers`
   * and `maxStagedBytes` in real time and crash leftovers are always tracked.
   */
  async reserveTarPreparation(archivePath: string): Promise<TarPreparationReservation> {
    const settings = this.getHostSettings();
    const maxSlots = Math.max(1, settings.maxConcurrentTransfers);
    if (this.activeSlotCount + 1 > maxSlots) {
      throw new Error(`Host concurrent transfer limit reached (${maxSlots} active transfers)`);
    }
    this.activeSlotCount += 1;
    const prep: ActivePreparation = {
      id: randomCap(),
      path: archivePath,
      chargedBytes: 0,
      released: false,
    };
    this.activePreparations.set(prep.id, prep);
    try {
      await this.persistStageManifest(false);
    } catch (error) {
      prep.released = true;
      this.activePreparations.delete(prep.id);
      this.activeSlotCount = Math.max(0, this.activeSlotCount - 1);
      throw error;
    }

    const releaseInternal = async (removeFile: boolean): Promise<void> => {
      if (prep.released) return;
      prep.released = true;
      this.activePreparations.delete(prep.id);
      this.activeSlotCount = Math.max(0, this.activeSlotCount - 1);
      this.reservedStagedBytes = Math.max(0, this.reservedStagedBytes - prep.chargedBytes);
      prep.chargedBytes = 0;
      if (removeFile) {
        await rm(archivePath, { force: true }).catch(() => {});
      }
      await this.persistStageManifest(true);
    };

    return {
      chargeBytes: (delta: number) => {
        if (prep.released || delta <= 0) return;
        const limit = this.getHostSettings().maxStagedBytes;
        if (this.reservedStagedBytes + delta > limit) {
          throw new Error(`Host staged transfer quota exceeded (${limit} bytes)`);
        }
        this.reservedStagedBytes += delta;
        prep.chargedBytes += delta;
      },
      transferToDownloadLease: async (input) => {
        if (prep.released) {
          throw new Error("Tar preparation reservation was already released");
        }
        const readFlags = constants.O_RDONLY | (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
        const fd = await open(archivePath, readFlags);
        try {
          const delta = input.totalSize - prep.chargedBytes;
          const limit = this.getHostSettings().maxStagedBytes;
          if (delta > 0 && this.reservedStagedBytes + delta > limit) {
            throw new Error(`Host staged transfer quota exceeded (${limit} bytes)`);
          }
          this.reservedStagedBytes = Math.max(0, this.reservedStagedBytes + delta);
          // Hand off slot & bytes atomically from preparation to DownloadLease.
          prep.released = true;
          prep.chargedBytes = 0;
          this.activePreparations.delete(prep.id);

          const transfer = randomCap();
          const expiresAtMs = Date.now() + this.getHostSettings().transferLeaseMs;
          const lease: DownloadLease = {
            transfer,
            direction: "download",
            sessionId: input.sessionId,
            rootId: input.rootId,
            sourceCanonicalPath: input.sourceCanonicalPath,
            grantGeneration: input.grantGeneration,
            fileName: input.fileName,
            mimeType: "application/x-tar",
            totalSize: input.totalSize,
            reservedBytes: input.totalSize,
            sha256: input.sha256,
            handle: fd,
            tempArchivePath: archivePath,
            phase: "pending",
            acknowledgedOffset: 0,
            expiresAtMs,
          };
          this.leases.set(transfer, lease);
          await this.persistStageManifest(false);
          return {
            transfer,
            fileName: lease.fileName,
            mimeType: lease.mimeType,
            totalSize: lease.totalSize,
            sha256: lease.sha256,
            expiresAt: new Date(expiresAtMs).toISOString(),
          };
        } catch (error) {
          await fd.close().catch(() => {});
          await releaseInternal(true);
          throw error;
        }
      },
      release: async () => releaseInternal(true),
    };
  }

  private releaseLeaseReservation(lease: AnyLease): void {
    if (lease.reservedBytes >= 0) {
      this.activeSlotCount = Math.max(0, this.activeSlotCount - 1);
      this.reservedStagedBytes = Math.max(0, this.reservedStagedBytes - lease.reservedBytes);
      lease.reservedBytes = -1;
    }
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
    if (this.roots.isExcludedInternalPath(input.name, input.name)) {
      return {
        status: "conflict",
        conflict: { code: "protected_path", message: "Reserved internal filename cannot be uploaded" },
      };
    }

    return this.mutex.run(`op:${input.op}`, async () => {
      const { session, handle, root } = this.roots.requireHandle(input.session, input.parent);
      await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath);
      const parentDir = await realpath(handle.lexicalPath);
      if (!this.roots.hasWriteAccess(session, parentDir)) {
        return {
          status: "conflict",
          conflict: {
            code: "boundary_denied",
            message: "Destination directory is read-only; grant write access before uploading",
          },
        };
      }

      const requestHash = this.journal.hashRequest("upload", {
        parentDir,
        name: input.name,
        size: input.size,
        policy: input.policy,
        expectedDestRev: input.expectedDestRev ?? null,
      });

      // Check existing in-memory active lease for this op ID BEFORE allocating a second lease!
      for (const existingLease of this.leases.values()) {
        if (existingLease.direction === "upload" && existingLease.op === input.op) {
          if (existingLease.requestHash !== requestHash) {
            throw new Error(`Operation ID ${input.op} was already used with a different request payload`);
          }
          if (existingLease.finalReceipt) {
            return existingLease.finalReceipt.status === "conflict"
              ? {
                  status: "conflict",
                  conflict: existingLease.finalReceipt.conflict,
                  receipt: existingLease.finalReceipt,
                }
              : { status: "skipped", receipt: existingLease.finalReceipt };
          }
          if (
            (existingLease.phase === "pending" || existingLease.phase === "transferring") &&
            Date.now() <= existingLease.expiresAtMs
          ) {
            return {
              status: "ready",
              transfer: existingLease.transfer,
              nextOffset: existingLease.acknowledgedOffset,
              expiresAt: new Date(existingLease.expiresAtMs).toISOString(),
            };
          }
        }
      }

      // Do NOT suppress operation-ID mismatch errors — let lookup throw cleanly if op was reused!
      const existingReceipt = await this.journal.lookup(input.op, requestHash);
      if (existingReceipt && existingReceipt.status === "committed") {
        return { status: "skipped", receipt: existingReceipt };
      }

      const targetPath = join(parentDir, input.name);
      const existing = await statOptional(targetPath);
      if (existing) {
        if (input.policy === "skip") {
          return {
            status: "skipped",
            receipt: { op: input.op, status: "skipped", committedAt: new Date().toISOString() },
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
          if (!input.expectedDestRev) {
            return {
              status: "conflict",
              conflict: {
                code: "revision_mismatch",
                message: "Replace policy requires expectedDestRev from the conflict preview",
                existingEntry: await this.fsService.buildEntry(session, root.rootId, targetPath, existing),
              },
            };
          }
          if (formatRevision(existing) !== input.expectedDestRev) {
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
      } else if (input.policy === "replace" && input.expectedDestRev) {
        return {
          status: "conflict",
          conflict: {
            code: "not_found",
            message: `Expected destination to replace disappeared on disk: ${input.name}`,
          },
        };
      }

      // Reserve slot & bytes atomically BEFORE opening staging file inside private 0700 staging dir!
      const reservation = this.reserveCapacity(input.size);
      const settings = this.getHostSettings();
      const transfer = randomCap();
      const stageName = `${STAGING_PREFIX}${process.pid}-${transfer.slice(0, 16)}.tmp`;
      await ensurePrivateDir(this.stagingFallbackDir);
      const stagingPath = join(this.stagingFallbackDir, stageName);
      let fd: FileHandle;
      let stageIdentity: { dev: bigint; ino: bigint };
      try {
        // 0o666 inside private 0700 directory preserves exact process umask while keeping bytes owner-private!
        fd = await open(stagingPath, "wx+", 0o666);
        const st = await fd.stat({ bigint: true });
        stageIdentity = { dev: st.dev, ino: st.ino };
      } catch (error) {
        reservation.release();
        throw error;
      }

      const expiresAtMs = Date.now() + settings.transferLeaseMs;
      const lease: UploadLease = {
        transfer,
        direction: "upload",
        sessionId: input.session,
        rootId: root.rootId,
        grantGeneration: this.roots.getGrantGeneration(),
        parentDir,
        targetName: input.name,
        declaredSize: input.size,
        reservedBytes: input.size,
        policy: input.policy,
        expectedDestRev: input.expectedDestRev,
        op: input.op,
        requestHash,
        stagingPath,
        stageIdentity,
        lastWrittenMtimeNs: null,
        handle: fd,
        hasher: createHash("sha256"),
        phase: "pending",
        acknowledgedOffset: 0,
        lastChunk: null,
        expiresAtMs,
      };
      this.leases.set(transfer, lease);
      try {
        await this.persistStageManifest(false);
      } catch (error) {
        this.leases.delete(transfer);
        await this.cleanupUploadLease(lease, "failed", "Failed to record staging manifest");
        throw error;
      }

      return {
        status: "ready",
        transfer,
        nextOffset: 0,
        expiresAt: new Date(expiresAtMs).toISOString(),
      };
    });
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
      if (
        lease.phase === "committed" ||
        lease.phase === "aborted" ||
        lease.phase === "expired" ||
        lease.phase === "failed" ||
        lease.phase === "conflict"
      ) {
        throw new Error(`Upload transfer is already terminal (${lease.phase})`);
      }
      if (Date.now() > lease.expiresAtMs) {
        await this.expireLease(lease);
        throw new Error("Upload lease expired");
      }

      const session = this.roots.requireSession(lease.sessionId);
      if (!this.roots.hasWriteAccess(session, lease.parentDir)) {
        await this.cleanupUploadLease(lease, "aborted", "Write permission revoked during upload");
        throw new Error("Write permission revoked during upload");
      }

      const chunkHash = sha256Hex(bytes);
      if (lease.lastChunk && lease.lastChunk.offset === offset) {
        if (lease.lastChunk.length === bytes.byteLength && lease.lastChunk.sha256 === chunkHash) {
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

      let written = 0;
      while (written < bytes.byteLength) {
        const res = await lease.handle.write(bytes, written, bytes.byteLength - written, offset + written);
        if (res.bytesWritten <= 0) {
          throw new Error("Short write to upload staging file");
        }
        written += res.bytesWritten;
      }

      if (bytes.byteLength > 0) {
        lease.hasher.update(bytes);
      }
      const postWriteStat = await lease.handle.stat({ bigint: true });
      lease.lastWrittenMtimeNs = postWriteStat.mtimeNs;
      lease.phase = "transferring";
      lease.acknowledgedOffset += bytes.byteLength;
      lease.lastChunk = { offset, length: bytes.byteLength, sha256: chunkHash };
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
      // Validate op ID match BEFORE returning any cached finalReceipt!
      if (input.op !== lease.op) {
        throw new Error("upload.finish operation ID must match upload.begin operation ID");
      }
      if (lease.finalReceipt) {
        return lease.finalReceipt;
      }
      if (lease.phase === "aborted" || lease.phase === "expired" || lease.phase === "failed") {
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
      const actualHash = lease.hasher.digest("hex");
      if (actualHash !== input.sha256) {
        await this.cleanupUploadLease(lease, "failed", "SHA-256 verification failed");
        throw new Error("Uploaded file SHA-256 digest mismatch");
      }

      // Sync while pinned handle is still open; verify staged identity, size, and detect tampering.
      await lease.handle.sync();
      const stageFdStat = await lease.handle.stat({ bigint: true });
      const stagePathStat = await statOptional(lease.stagingPath);
      if (
        !stageFdStat.isFile() ||
        Number(stageFdStat.size) !== lease.declaredSize ||
        stageFdStat.dev !== lease.stageIdentity.dev ||
        stageFdStat.ino !== lease.stageIdentity.ino ||
        !stagePathStat ||
        stagePathStat.dev !== lease.stageIdentity.dev ||
        stagePathStat.ino !== lease.stageIdentity.ino
      ) {
        await this.cleanupUploadLease(lease, "failed", "Staged file mutated or swapped before publication");
        throw new Error("Staged file integrity check failed before publication");
      }
      if (lease.lastWrittenMtimeNs !== null && stageFdStat.mtimeNs !== lease.lastWrittenMtimeNs) {
        const verifiedDiskHash =
          lease.declaredSize === 0 ? ZERO_SHA256 : await hashFileHandle(lease.handle, lease.declaredSize);
        if (verifiedDiskHash !== input.sha256) {
          await this.cleanupUploadLease(lease, "failed", "Staged file contents modified on disk before publication");
          throw new Error("Staged file contents modified before publication");
        }
      }

      const desiredPath = join(lease.parentDir, lease.targetName);
      // Record durable intent atomically BEFORE publishing!
      const { alreadySettled } = await this.journal.beginIntent(input.op, "upload", lease.requestHash, {
        targetPath: desiredPath,
        expectedSha256: input.sha256,
        stagePath: lease.stagingPath,
      });
      if (alreadySettled) {
        await this.cleanupUploadLease(lease, alreadySettled.status === "committed" ? "committed" : "failed");
        lease.finalReceipt = alreadySettled;
        return alreadySettled;
      }

      let receipt: OperationReceipt;
      try {
        receipt = await this.fsService.targetMutex.run(`entry:${lease.parentDir}:${lease.targetName}`, async () => {
        // Recheck write authorization, grant generation, and ancestor confinement IMMEDIATELY before publishing.
        await this.roots.assertConfinedNoSymlinkAncestors(session, lease.parentDir);
        const currentRoot = this.roots.findAuthorizingRoot(session, lease.parentDir);
        const grantRevoked =
          lease.grantGeneration !== this.roots.getGrantGeneration() &&
          (!currentRoot || !this.roots.hasWriteAccess(session, lease.parentDir));
        if (!currentRoot || !this.roots.hasWriteAccess(session, lease.parentDir) || grantRevoked) {
          await this.cleanupUploadLease(lease, "failed", "Write authority revoked before publication");
          const denied: OperationReceipt = {
            op: input.op,
            status: "conflict",
            conflict: { code: "boundary_denied", message: "Write permission was revoked before upload commit" },
            committedAt: new Date().toISOString(),
          };
          lease.finalReceipt = denied;
          return denied;
        }

        const parentStat = await lstat(lease.parentDir, { bigint: true });
        const sameVolume = stageFdStat.dev === parentStat.dev;
        const existing = await statOptional(desiredPath);

        if (existing) {
          if (lease.policy === "skip") {
            await this.cleanupUploadLease(lease, "skipped");
            const skipped: OperationReceipt = {
              op: input.op,
              status: "skipped",
              committedAt: new Date().toISOString(),
            };
            lease.finalReceipt = skipped;
            return skipped;
          }
          if (lease.policy === "fail") {
            await this.cleanupUploadLease(lease, "conflict");
            const conflictReceipt: OperationReceipt = {
              op: input.op,
              status: "conflict",
              conflict: {
                code: "exists",
                message: `Destination already exists: ${lease.targetName}`,
                existingEntry: await this.fsService.buildEntry(session, currentRoot.rootId, desiredPath, existing),
              },
              committedAt: new Date().toISOString(),
            };
            lease.finalReceipt = conflictReceipt;
            return conflictReceipt;
          }
          if (lease.policy === "replace") {
            if (!existing.isFile()) {
              await this.cleanupUploadLease(lease, "conflict");
              const conflictReceipt: OperationReceipt = {
                op: input.op,
                status: "conflict",
                conflict: {
                  code: "type_mismatch",
                  message: `Cannot replace non-file entry: ${lease.targetName}`,
                  existingEntry: await this.fsService.buildEntry(session, currentRoot.rootId, desiredPath, existing),
                },
                committedAt: new Date().toISOString(),
              };
              lease.finalReceipt = conflictReceipt;
              return conflictReceipt;
            }
            if (!lease.expectedDestRev || formatRevision(existing) !== lease.expectedDestRev) {
              await this.cleanupUploadLease(lease, "conflict");
              const conflictReceipt: OperationReceipt = {
                op: input.op,
                status: "conflict",
                conflict: {
                  code: "revision_mismatch",
                  message: `Destination changed on disk before upload commit: ${lease.targetName}`,
                  existingEntry: await this.fsService.buildEntry(session, currentRoot.rootId, desiredPath, existing),
                },
                committedAt: new Date().toISOString(),
              };
              lease.finalReceipt = conflictReceipt;
              return conflictReceipt;
            }
            // Preserve exact original file mode including 0o000 / 0o600 / 0o755!
            const existingMode = Number(existing.mode) & 0o777;
            await publishFromVerifiedStage({
              lease,
              destPath: desiredPath,
              expectedSha256: input.sha256,
              sameVolume,
              replaceMode: existingMode,
            });
            this.releaseLeaseReservation(lease);
            lease.phase = "committed";
            const entry = await this.fsService.buildEntry(session, currentRoot.rootId, desiredPath);
            const committed: OperationReceipt = {
              op: input.op,
              status: "committed",
              entry,
              committedAt: new Date().toISOString(),
            };
            lease.finalReceipt = committed;
            return committed;
          }
        } else if (lease.policy === "replace" && lease.expectedDestRev) {
          await this.cleanupUploadLease(lease, "conflict");
          const conflictReceipt: OperationReceipt = {
            op: input.op,
            status: "conflict",
            conflict: {
              code: "not_found",
              message: `Expected destination disappeared before replace commit: ${lease.targetName}`,
            },
            committedAt: new Date().toISOString(),
          };
          lease.finalReceipt = conflictReceipt;
          return conflictReceipt;
        }

        // Fresh publish or keepBoth publish preserving process umask and NEVER exposing partial content!
        let publishedPath: string;
        if (lease.policy === "keepBoth" && existing) {
          publishedPath = await publishKeepBothFromStage({
            lease,
            parentDir: lease.parentDir,
            targetName: lease.targetName,
            expectedSha256: input.sha256,
            sameVolume,
          });
        } else {
          const ok = await publishFromVerifiedStage({
            lease,
            destPath: desiredPath,
            expectedSha256: input.sha256,
            sameVolume,
            replaceMode: null,
          });
          if (!ok) {
            if (lease.policy === "keepBoth") {
              publishedPath = await publishKeepBothFromStage({
                lease,
                parentDir: lease.parentDir,
                targetName: lease.targetName,
                expectedSha256: input.sha256,
                sameVolume,
              });
            } else {
              await this.cleanupUploadLease(lease, "conflict");
              const nowExisting = await statOptional(desiredPath);
              const conflictReceipt: OperationReceipt = {
                op: input.op,
                status: "conflict",
                conflict: {
                  code: "exists",
                  message: `Competing file appeared before publish: ${lease.targetName}`,
                  existingEntry: nowExisting
                    ? await this.fsService.buildEntry(session, currentRoot.rootId, desiredPath, nowExisting)
                    : undefined,
                },
                committedAt: new Date().toISOString(),
              };
              lease.finalReceipt = conflictReceipt;
              return conflictReceipt;
            }
          } else {
            publishedPath = desiredPath;
          }
        }

        this.releaseLeaseReservation(lease);
        lease.phase = "committed";
        const entry = await this.fsService.buildEntry(session, currentRoot.rootId, publishedPath);
        const committed: OperationReceipt = {
          op: input.op,
          status: "committed",
          entry,
          committedAt: new Date().toISOString(),
        };
        lease.finalReceipt = committed;
        return committed;
        });
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        await this.cleanupUploadLease(lease, "failed", message);
        const failedReceipt: OperationReceipt = {
          op: input.op,
          status: "failed",
          message,
          committedAt: new Date().toISOString(),
        };
        lease.finalReceipt = failedReceipt;
        await this.journal.recordSettled(input.op, "upload", lease.requestHash, failedReceipt).catch(() => {});
        await this.persistStageManifest(true);
        throw error;
      }

      await this.journal.recordSettled(input.op, "upload", lease.requestHash, receipt);
      await this.persistStageManifest(true);
      return receipt;
    });
  }

  /** Registers an already-prepared tar archive (created asynchronously) as a ready download lease. */
  async registerPreparedTarDownload(input: {
    sessionId: string;
    rootId: string;
    sourceCanonicalPath: string;
    grantGeneration: number;
    archivePath: string;
    fileName: string;
    totalSize: number;
    sha256: string;
  }): Promise<PreparedDownload> {
    const reservation = this.reserveCapacity(input.totalSize);
    const readFlags = constants.O_RDONLY | (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
    let fd: FileHandle;
    try {
      fd = await open(input.archivePath, readFlags);
    } catch (error) {
      reservation.release();
      throw error;
    }
    const transfer = randomCap();
    const expiresAtMs = Date.now() + this.getHostSettings().transferLeaseMs;
    const lease: DownloadLease = {
      transfer,
      direction: "download",
      sessionId: input.sessionId,
      rootId: input.rootId,
      sourceCanonicalPath: input.sourceCanonicalPath,
      grantGeneration: input.grantGeneration,
      fileName: input.fileName,
      mimeType: "application/x-tar",
      totalSize: input.totalSize,
      reservedBytes: input.totalSize,
      sha256: input.sha256,
      handle: fd,
      tempArchivePath: input.archivePath,
      phase: "pending",
      acknowledgedOffset: 0,
      expiresAtMs,
    };
    this.leases.set(transfer, lease);
    try {
      await this.persistStageManifest(false);
    } catch (error) {
      this.leases.delete(transfer);
      await this.cleanupDownloadLease(lease, "failed");
      throw error;
    }
    return {
      transfer,
      fileName: lease.fileName,
      mimeType: lease.mimeType,
      totalSize: lease.totalSize,
      sha256: lease.sha256,
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  async beginDownload(
    input: {
      session: string;
      entry: string;
      expectedRev: string;
      format: "file" | "tar";
      op: string;
    },
    options: { allowLargeInlineHash?: boolean; signal?: AbortSignal } = {},
  ): Promise<PreparedDownload> {
    const { session, handle, root } = this.roots.requireHandle(input.session, input.entry);
    await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: false });
    const st = await statOptional(handle.lexicalPath);
    if (!st) throw new Error("Download entry no longer exists");
    if (st.isSymbolicLink()) {
      throw new Error("Direct download of symbolic links is not supported; open target explicitly");
    }
    if (formatRevision(st) !== input.expectedRev) {
      throw new Error("Entry changed on disk since it was listed; refresh and retry download");
    }
    if (st.isDirectory() || input.format === "tar") {
      throw new Error("Use download.prepare for directory archive downloads so preparation stays cancellable");
    }
    if (!st.isFile()) {
      throw new Error("Only regular files and directories can be downloaded");
    }
    if (!options.allowLargeInlineHash && Number(st.size) > INLINE_HASH_THRESHOLD_BYTES) {
      throw new Error("File exceeds inline download preparation threshold; use download.prepare job instead");
    }

    const reservation = this.reserveCapacity(0);
    let opened: Awaited<ReturnType<RootManager["openFileConfinedNoFollow"]>>;
    try {
      opened = await this.roots.openFileConfinedNoFollow(session, handle.lexicalPath);
    } catch (error) {
      reservation.release();
      throw error;
    }

    const { fd, fdStat } = opened;
    try {
      if (!fdStat.isFile() || formatRevision(fdStat) !== input.expectedRev) {
        throw new Error("File changed while opening for download");
      }
      const totalSize = Number(fdStat.size);
      const digest =
        totalSize === 0 ? ZERO_SHA256 : await hashFileHandle(fd, totalSize, options.signal);
      const fileName = basename(handle.lexicalPath);
      const transfer = randomCap();
      const expiresAtMs = Date.now() + this.getHostSettings().transferLeaseMs;
      const lease: DownloadLease = {
        transfer,
        direction: "download",
        sessionId: input.session,
        rootId: root.rootId,
        sourceCanonicalPath: opened.canonicalPath,
        grantGeneration: this.roots.getGrantGeneration(),
        fileName,
        mimeType: guessMimeType(fileName),
        totalSize,
        reservedBytes: 0,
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
        totalSize,
        sha256: digest,
        expiresAt: new Date(expiresAtMs).toISOString(),
      };
    } catch (error) {
      await fd.close().catch(() => {});
      reservation.release();
      throw error;
    }
  }

  async readDownloadBinary(input: { transfer: string; offset: number; length: number }): Promise<Uint8Array> {
    return this.readDownloadBytes(input.transfer, input.offset, Math.min(input.length, BINARY_CHUNK_BYTES));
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
      if (lease.phase === "aborted" || lease.phase === "expired" || lease.phase === "failed") {
        throw new Error(`Download transfer is closed (${lease.phase})`);
      }
      if (Date.now() > lease.expiresAtMs) {
        await this.expireLease(lease);
        throw new Error("Download lease expired");
      }
      // Recheck read authorization & grant generation on every read!
      const session = this.roots.requireSession(lease.sessionId);
      const currentAuth = this.roots.findAuthorizingRoot(session, lease.sourceCanonicalPath);
      if (!currentAuth) {
        await this.cleanupDownloadLease(lease, "aborted");
        throw new Error("Root authorization revoked during download");
      }
      if (lease.grantGeneration !== this.roots.getGrantGeneration()) {
        // Re-verify confinement when policy/grants changed mid-download.
        const stillConfined = await this.roots
          .assertConfinedNoSymlinkAncestors(session, lease.sourceCanonicalPath, { allowFinalSymlink: false })
          .then(() => true)
          .catch(() => false);
        if (!stillConfined) {
          await this.cleanupDownloadLease(lease, "aborted");
          throw new Error("Root authorization changed during download");
        }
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
      await this.persistStageManifest(true);
      return { closed: true };
    });
  }

  async getStatus(transfer: string): Promise<TransferStatus> {
    const lease = this.leases.get(transfer);
    if (!lease) throw new Error("Transfer not found or already cleaned up");
    return this.formatStatus(lease);
  }

  async abortTransfer(transfer: string): Promise<TransferStatus> {
    return this.mutex.run(`transfer:${transfer}`, async () => {
      const lease = this.leases.get(transfer);
      if (!lease) throw new Error("Transfer not found");
      if (lease.phase === "committed") {
        if (lease.direction === "download") {
          await this.cleanupDownloadLease(lease, "committed");
        }
        return this.formatStatus(lease);
      }
      if (lease.direction === "upload") {
        await this.cleanupUploadLease(lease, "aborted");
      } else {
        await this.cleanupDownloadLease(lease, "aborted");
      }
      await this.persistStageManifest(true);
      return this.formatStatus(lease);
    });
  }

  private async abortLeasesUnderPath(revokedCanonicalPath: string): Promise<void> {
    for (const lease of this.leases.values()) {
      const targetPath = lease.direction === "upload" ? lease.parentDir : lease.sourceCanonicalPath;
      if (isPathWithin(revokedCanonicalPath, targetPath)) {
        await this.mutex.run(`transfer:${lease.transfer}`, async () => {
          if (lease.phase === "pending" || lease.phase === "transferring") {
            if (lease.direction === "upload") {
              await this.cleanupUploadLease(lease, "aborted", "Root authorization revoked");
            } else {
              await this.cleanupDownloadLease(lease, "aborted");
            }
          }
        });
      }
    }
    await this.persistStageManifest(true);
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
    await unlinkIfOwned(lease.stagingPath, lease.stageIdentity.dev, lease.stageIdentity.ino);
    this.releaseLeaseReservation(lease);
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
    this.releaseLeaseReservation(lease);
  }

  private async reapExpiredLeases(): Promise<void> {
    const now = Date.now();
    let changed = false;
    for (const lease of [...this.leases.values()]) {
      await this.mutex.run(`transfer:${lease.transfer}`, async () => {
        if ((lease.phase === "pending" || lease.phase === "transferring") && now > lease.expiresAtMs) {
          await this.expireLease(lease);
          changed = true;
        }
        if (lease.direction === "download" && lease.phase === "committed" && now > lease.expiresAtMs) {
          await this.cleanupDownloadLease(lease, "committed");
          changed = true;
        }
        const isTerminal =
          lease.phase === "committed" ||
          lease.phase === "skipped" ||
          lease.phase === "conflict" ||
          lease.phase === "aborted" ||
          lease.phase === "expired" ||
          lease.phase === "failed";
        if (isTerminal && now > lease.expiresAtMs + 30 * 60 * 1000) {
          if (lease.direction === "upload") await this.cleanupUploadLease(lease, lease.phase);
          else await this.cleanupDownloadLease(lease, lease.phase);
          this.leases.delete(lease.transfer);
          changed = true;
        }
      });
    }
    if (changed) await this.persistStageManifest(true);
  }

  getStagingFallbackDir(): string {
    return this.stagingFallbackDir;
  }

  async dispose(): Promise<void> {
    this.unsubscribeRevoke?.();
    this.unsubscribeRevoke = null;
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
    for (const prep of this.activePreparations.values()) {
      if (!prep.released) {
        prep.released = true;
        await rm(prep.path, { force: true }).catch(() => {});
      }
    }
    this.activePreparations.clear();
    await this.persistStageManifest(true);
  }
}

export async function hashFileHandle(
  fd: FileHandle,
  expectedSize: number,
  signal?: AbortSignal,
): Promise<string> {
  const hash = createHash("sha256");
  const buf = Buffer.allocUnsafe(64 * 1024);
  let offset = 0;
  while (offset < expectedSize) {
    if (signal?.aborted) {
      throw new Error("Download preparation cancelled");
    }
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

/**
 * Publishes an upload lease safely into `destPath`:
 * - When `sameVolume`: uses atomic `rename` (for replace) or `link` + `unlink` (for no-replace),
 *   never overwriting a competing file or exposing partial bytes.
 * - When cross-volume (`!sameVolume`): streams directly from the STILL-OPEN verified `lease.handle`
 *   while re-computing SHA-256 into a destination-local exclusive temp file (`0o666` inheriting umask
 *   for fresh files, or `replaceMode` on replace), `fsync`s, and atomically publishes via `rename` or
 *   `publishFileNoReplace` (`link`+`unlink`). Partial content is NEVER visible at `destPath`!
 * - Returns `false` if no-replace publication hit `EEXIST` (leaving `lease` intact for `keepBoth` retry!).
 */
async function publishFromVerifiedStage(input: {
  lease: UploadLease;
  destPath: string;
  expectedSha256: string;
  sameVolume: boolean;
  replaceMode: number | null;
}): Promise<boolean> {
  const { lease, destPath, expectedSha256, sameVolume, replaceMode } = input;
  if (!lease.handle) {
    throw new Error("Upload staging handle is closed");
  }

  if (sameVolume) {
    if (replaceMode !== null && process.platform !== "win32") {
      await lease.handle.chmod(replaceMode & 0o777).catch(() => {});
    }
    await lease.handle.close();
    lease.handle = null;

    if (replaceMode !== null) {
      await rename(lease.stagingPath, destPath);
      return true;
    }
    try {
      await link(lease.stagingPath, destPath);
      await unlink(lease.stagingPath).catch(() => {});
      return true;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code === "EEXIST") {
        // Re-open staging handle for potential keepBoth retry!
        lease.handle = await open(lease.stagingPath, "r").catch(() => null);
        return false;
      }
      if (code !== "EXDEV" && code !== "EPERM" && code !== "ENOTSUP") {
        throw error;
      }
      // Fall through to destination-local temp copy below if hardlinks unsupported on filesystem.
      lease.handle = await open(lease.stagingPath, "r");
    }
  }

  // Cross-volume or non-hardlink filesystem: copy from open `lease.handle` into destination-local hidden temp file!
  const localTmp = join(dirname(destPath), `${STAGING_PREFIX}pub-${process.pid}-${randomCap().slice(0, 12)}${BACKUP_MARKER}`);
  let writer: FileHandle | null = null;
  let tmpIdentity: { dev: bigint; ino: bigint } | null = null;
  try {
    // Fresh files use 0o666 so OS applies process umask; replace creates 0o600 then applies exact replaceMode!
    const createMode = replaceMode !== null ? 0o600 : 0o666;
    writer = await open(localTmp, "wx", createMode);
    const tmpStat = await writer.stat({ bigint: true });
    tmpIdentity = { dev: tmpStat.dev, ino: tmpStat.ino };

    const hash = createHash("sha256");
    const buf = Buffer.allocUnsafe(64 * 1024);
    let offset = 0;
    while (offset < lease.declaredSize) {
      const toRead = Math.min(buf.byteLength, lease.declaredSize - offset);
      const { bytesRead } = await lease.handle.read(buf, 0, toRead, offset);
      if (bytesRead === 0) break;
      hash.update(buf.subarray(0, bytesRead));
      let writtenTotal = 0;
      while (writtenTotal < bytesRead) {
        const res = await writer.write(buf, writtenTotal, bytesRead - writtenTotal, offset + writtenTotal);
        if (res.bytesWritten <= 0) throw new Error("Short write during upload publication");
        writtenTotal += res.bytesWritten;
      }
      offset += bytesRead;
    }
    const copyDigest = hash.digest("hex");
    if (offset !== lease.declaredSize || copyDigest !== expectedSha256) {
      throw new Error("Staged upload failed SHA-256 verification during publication");
    }
    if (replaceMode !== null && process.platform !== "win32") {
      await writer.chmod(replaceMode & 0o777).catch(() => {});
    }
    await writer.sync();
    await writer.close();
    writer = null;

    if (replaceMode !== null) {
      await rename(localTmp, destPath);
    } else {
      try {
        await publishFileNoReplace(localTmp, destPath);
      } catch (error) {
        if ((error as NodeJS.ErrnoException)?.code === "EEXIST") {
          await unlinkIfOwned(localTmp, tmpIdentity.dev, tmpIdentity.ino);
          return false;
        }
        throw error;
      }
    }
    tmpIdentity = null;

    await lease.handle.close().catch(() => {});
    lease.handle = null;
    await unlinkIfOwned(lease.stagingPath, lease.stageIdentity.dev, lease.stageIdentity.ino);
    return true;
  } catch (error) {
    if (writer) await writer.close().catch(() => {});
    if (tmpIdentity) {
      await unlinkIfOwned(localTmp, tmpIdentity.dev, tmpIdentity.ino);
    }
    throw error;
  }
}

async function publishKeepBothFromStage(input: {
  lease: UploadLease;
  parentDir: string;
  targetName: string;
  expectedSha256: string;
  sameVolume: boolean;
}): Promise<string> {
  for (let attempt = 1; attempt <= 500; attempt += 1) {
    const candidatePath = join(input.parentDir, buildKeepBothName(input.targetName, attempt));
    const published = await publishFromVerifiedStage({
      lease: input.lease,
      destPath: candidatePath,
      expectedSha256: input.expectedSha256,
      sameVolume: input.sameVolume,
      replaceMode: null,
    });
    if (published) return candidatePath;
  }
  throw new Error(`Unable to allocate unique filename for ${input.targetName}`);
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
