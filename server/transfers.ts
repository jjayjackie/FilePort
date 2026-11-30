import { createHash, type Hash } from "node:crypto";
import { constants, lstat, open, readdir, realpath, rename, rm, unlink } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { basename, extname, join } from "node:path";
import { z } from "zod";
import {
  BASE64_RAW_CHUNK_BYTES,
  BINARY_CHUNK_BYTES,
  decodeBase64,
  decodeUploadFrame,
  encodeBase64,
} from "../shared/frames";
import {
  makeConflict,
  type ConflictPolicy,
  type HostSettings,
  type MutationConflict,
  type OperationReceipt,
  type PreparedDownload,
  type TransferPhase,
  type TransferStatus,
} from "../shared/schemas";
import {
  buildKeepBothName,
  type FilesystemService,
  formatRevision,
  hashFileNoFollow,
  publishFileNoReplace,
  statOptional,
  unlinkIfOwned,
} from "./filesystem";
import type { OperationJournal } from "./journal";
import { isPathWithin, type RootManager, type SessionRecord, validateOsSegmentName } from "./roots";
import {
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
  expectedSha256?: string;
  op: string;
  requestHash: string;
  stagingPath: string;
  stageIdentity: { dev: bigint; ino: bigint };
  localTempPath: string | null;
  localTempIdentity: { dev: bigint; ino: bigint } | null;
  lastWrittenMtimeNs: bigint | null;
  handle: FileHandle | null;
  hasher: Hash;
  phase: TransferPhase;
  acknowledgedOffset: number;
  lastChunk: LastChunkReceipt | null;
  expiresAtMs: number;
  abortedByRevocation: boolean;
  commitPromise: Promise<OperationReceipt> | null;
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
  tempArchiveIdentity: { dev: bigint; ino: bigint } | null;
  phase: TransferPhase;
  acknowledgedOffset: number;
  expiresAtMs: number;
  error?: string;
}

type AnyLease = UploadLease | DownloadLease;

interface ActivePreparation {
  id: string;
  path: string;
  identity: { dev: bigint; ino: bigint } | null;
  chargedBytes: number;
  released: boolean;
}

const StageEntrySchema = z.strictObject({
  transfer: z.string().regex(/^[0-9a-f]{64}$/),
  path: z.string().min(1).max(4096),
  pid: z.number().int().positive(),
  dev: z.string().min(1).max(64).optional(),
  ino: z.string().min(1).max(64).optional(),
});
type StageEntry = z.infer<typeof StageEntrySchema>;

const StageManifestSchema = z.strictObject({
  version: z.literal(1),
  stages: z.array(StageEntrySchema),
});

const INLINE_HASH_THRESHOLD_BYTES = 4 * 1024 * 1024;
const ZERO_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/** Soft deadline well below Paseo v0.18.1's 30s RPC timeout so slow cross-volume commits hand off to polling cleanly. */
const UPLOAD_FINISH_SOFT_TIMEOUT_MS = 20_000;

export interface TarPreparationReservation {
  markCreated: (identity: { dev: bigint; ino: bigint }) => void;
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
  private readonly stageManifestsDir: string;
  private readonly legacyStageManifestPath: string;
  private readonly workerId: string;
  private readonly stageManifestPath: string;
  private readonly leases = new Map<string, AnyLease>();
  private readonly activePreparations = new Map<string, ActivePreparation>();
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
    this.stageManifestsDir = join(dataDir, "stage-manifests");
    this.legacyStageManifestPath = join(dataDir, "active-stages.json");
    this.workerId = `${process.pid}-${randomCap().slice(0, 12)}`;
    this.stageManifestPath = join(this.stageManifestsDir, `${this.workerId}.json`);
    this.roots.addExcludedDirectory(this.stagingFallbackDir);
    this.roots.addExcludedDirectory(this.stageManifestsDir);
  }

  async startupCleanup(): Promise<void> {
    await ensurePrivateDir(this.stagingFallbackDir);
    await ensurePrivateDir(this.stageManifestsDir);
    await this.mutex.run("stage-manifest", async () => {
      // 1. Reconcile any legacy `active-stages.json` WITHOUT ever deleting identity-less entries!
      const legacyRaw = await readPrivateJson<unknown>(this.legacyStageManifestPath).catch(() => null);
      const legacyParsed = StageManifestSchema.safeParse(legacyRaw);
      if (legacyParsed.success) {
        const preservedLegacy: StageEntry[] = [];
        for (const entry of legacyParsed.data.stages) {
          if (entry.pid !== process.pid && isProcessAlive(entry.pid)) {
            preservedLegacy.push(entry);
            continue;
          }
          if (basename(entry.path).startsWith(STAGING_PREFIX) && entry.dev && entry.ino) {
            await unlinkIfOwned(entry.path, BigInt(entry.dev), BigInt(entry.ino));
          } else {
            // Preserve identity-less entries for manual recovery — NEVER unlink solely by pathname!
            preservedLegacy.push(entry);
          }
        }
        if (preservedLegacy.length === 0) {
          await unlink(this.legacyStageManifestPath).catch(() => {});
        } else {
          await writePrivateJsonAtomic(this.legacyStageManifestPath, { version: 1, stages: preservedLegacy });
        }
      }

      // 2. Reconcile per-worker manifests from dead workers ONLY — never overwriting active sibling workers!
      const manifestFiles = await readdir(this.stageManifestsDir).catch(() => [] as string[]);
      for (const fileName of manifestFiles) {
        if (!fileName.endsWith(".json") || fileName === `${this.workerId}.json`) continue;
        const manifestFilePath = join(this.stageManifestsDir, fileName);
        const raw = await readPrivateJson<unknown>(manifestFilePath).catch(() => null);
        const parsed = StageManifestSchema.safeParse(raw);
        if (!parsed.success) continue;
        const hasLivePid = parsed.data.stages.some((entry) => entry.pid !== process.pid && isProcessAlive(entry.pid));
        if (hasLivePid) continue;

        const preserved: StageEntry[] = [];
        for (const entry of parsed.data.stages) {
          if (basename(entry.path).startsWith(STAGING_PREFIX) && entry.dev && entry.ino) {
            await unlinkIfOwned(entry.path, BigInt(entry.dev), BigInt(entry.ino));
          } else {
            preserved.push(entry);
          }
        }
        if (preserved.length === 0) {
          await unlink(manifestFilePath).catch(() => {});
        } else {
          await writePrivateJsonAtomic(manifestFilePath, { version: 1, stages: preserved });
        }
      }
    });

    this.unsubscribeRevoke = this.roots.onRevoke(({ canonicalPath }) => {
      // Synchronously flag matching upload leases BEFORE awaiting any mutex so in-flight copies abort immediately!
      for (const lease of this.leases.values()) {
        if (lease.direction === "upload" && isPathWithin(canonicalPath, lease.parentDir)) {
          lease.abortedByRevocation = true;
        }
      }
      void this.abortLeasesUnderPath(canonicalPath);
    });

    this.reaperTimer = setInterval(() => {
      void this.reapExpiredLeases();
    }, 60_000);
    this.reaperTimer.unref?.();
  }

  private async persistStageManifest(bestEffort = false): Promise<void> {
    const task = async () => {
      const stages: StageEntry[] = [];
      for (const lease of this.leases.values()) {
        if (lease.direction === "upload") {
          if (lease.handle || lease.phase === "committing") {
            stages.push({
              transfer: lease.transfer,
              path: lease.stagingPath,
              pid: process.pid,
              dev: String(lease.stageIdentity.dev),
              ino: String(lease.stageIdentity.ino),
            });
          }
          if (lease.localTempPath && lease.localTempIdentity) {
            stages.push({
              transfer: lease.transfer,
              path: lease.localTempPath,
              pid: process.pid,
              dev: String(lease.localTempIdentity.dev),
              ino: String(lease.localTempIdentity.ino),
            });
          }
        } else if (lease.direction === "download" && lease.tempArchivePath && lease.tempArchiveIdentity) {
          stages.push({
            transfer: lease.transfer,
            path: lease.tempArchivePath,
            pid: process.pid,
            dev: String(lease.tempArchiveIdentity.dev),
            ino: String(lease.tempArchiveIdentity.ino),
          });
        }
      }
      for (const prep of this.activePreparations.values()) {
        if (!prep.released && prep.identity) {
          stages.push({
            transfer: prep.id,
            path: prep.path,
            pid: process.pid,
            dev: String(prep.identity.dev),
            ino: String(prep.identity.ino),
          });
        }
      }
      if (stages.length === 0) {
        await unlink(this.stageManifestPath).catch(() => {});
      } else {
        await writePrivateJsonAtomic(this.stageManifestPath, { version: 1, stages });
      }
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
   * Reserves 1 shared transfer slot + live byte budget BEFORE opening a directory tar archive.
   * Ownership of `archivePath` is recorded ONLY after `markCreated({ dev, ino })` confirms exclusive creation,
   * so an `EEXIST` collision NEVER deletes a pre-existing file!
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
      identity: null,
      chargedBytes: 0,
      released: false,
    };
    this.activePreparations.set(prep.id, prep);

    const releaseInternal = async (removeOwnedFile: boolean): Promise<void> => {
      if (prep.released) return;
      prep.released = true;
      this.activePreparations.delete(prep.id);
      this.activeSlotCount = Math.max(0, this.activeSlotCount - 1);
      this.reservedStagedBytes = Math.max(0, this.reservedStagedBytes - prep.chargedBytes);
      prep.chargedBytes = 0;
      if (removeOwnedFile && prep.identity) {
        await unlinkIfOwned(archivePath, prep.identity.dev, prep.identity.ino);
        prep.identity = null;
      }
      await this.persistStageManifest(true);
    };

    return {
      markCreated: (identity) => {
        if (prep.released) return;
        prep.identity = identity;
        void this.persistStageManifest(true);
      },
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
        let addedLeaseId: string | null = null;
        let appliedDelta = 0;
        try {
          const fdStat = await fd.stat({ bigint: true });
          if (prep.identity && (fdStat.dev !== prep.identity.dev || fdStat.ino !== prep.identity.ino)) {
            throw new Error("Prepared tar archive identity changed before download handoff");
          }
          const delta = input.totalSize - prep.chargedBytes;
          const limit = this.getHostSettings().maxStagedBytes;
          if (delta > 0 && this.reservedStagedBytes + delta > limit) {
            throw new Error(`Host staged transfer quota exceeded (${limit} bytes)`);
          }
          this.reservedStagedBytes = Math.max(0, this.reservedStagedBytes + delta);
          appliedDelta = delta;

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
            tempArchiveIdentity: prep.identity ?? { dev: fdStat.dev, ino: fdStat.ino },
            phase: "pending",
            acknowledgedOffset: 0,
            expiresAtMs,
          };
          this.leases.set(transfer, lease);
          addedLeaseId = transfer;

          // Keep `prep` active until manifest persistence succeeds so failure cleanly unwinds BOTH lease and prep!
          await this.persistStageManifest(false);

          prep.released = true;
          prep.chargedBytes = 0;
          this.activePreparations.delete(prep.id);
          // Re-persist best-effort to deduplicate prep entry now that lease owns the archive.
          await this.persistStageManifest(true);

          return {
            transfer,
            fileName: lease.fileName,
            mimeType: lease.mimeType,
            totalSize: lease.totalSize,
            sha256: lease.sha256,
            expiresAt: new Date(expiresAtMs).toISOString(),
          };
        } catch (error) {
          if (addedLeaseId) {
            this.leases.delete(addedLeaseId);
          }
          if (appliedDelta !== 0) {
            this.reservedStagedBytes = Math.max(0, this.reservedStagedBytes - appliedDelta);
          }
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

      // Helper to reissue a session-bound entry handle using the ACTUAL published path (including Keep Both suffix!).
      const reissueCommittedReceipt = async (
        receipt: OperationReceipt,
        persistedPublishedPath?: string,
      ): Promise<OperationReceipt> => {
        if (receipt.status !== "committed") return receipt;
        const actualPath = persistedPublishedPath ?? receipt.entry?.displayPath ?? join(parentDir, input.name);
        const authRoot = this.roots.findAuthorizingRoot(session, actualPath);
        const st = await statOptional(actualPath).catch(() => null);
        if (authRoot && st) {
          return { ...receipt, entry: await this.fsService.buildEntry(session, authRoot.rootId, actualPath, st) };
        }
        return receipt;
      };

      // Check existing in-memory active lease for this op ID BEFORE allocating a second lease!
      for (const existingLease of this.leases.values()) {
        if (existingLease.direction === "upload" && existingLease.op === input.op) {
          if (existingLease.requestHash !== requestHash) {
            throw new Error(`Operation ID ${input.op} was already used with a different request payload`);
          }
          if (existingLease.finalReceipt) {
            const reissued = await reissueCommittedReceipt(existingLease.finalReceipt);
            return reissued.status === "conflict"
              ? {
                  status: "conflict",
                  conflict: reissued.conflict,
                  receipt: reissued,
                }
              : { status: "skipped", receipt: reissued };
          }
          if (
            (existingLease.phase === "pending" ||
              existingLease.phase === "transferring" ||
              existingLease.phase === "committing") &&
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

      const existingRecord = await this.journal.lookupRecord(input.op, requestHash);
      if (existingRecord && existingRecord.receipt.status === "committed") {
        // Reissue a fresh session-bound cap for the ACTUAL persisted published path (not input.name on Keep Both!).
        const reissued = await reissueCommittedReceipt(
          existingRecord.receipt,
          existingRecord.resultData?.uploadDigest?.publishedPath,
        );
        return { status: "skipped", receipt: reissued };
      }

      const targetPath = join(parentDir, input.name);
      if (
        input.policy !== "keepBoth" &&
        (!this.roots.hasWriteAccess(session, targetPath) || this.roots.isBlockedByReadPolicyForCreate(targetPath, "file"))
      ) {
        return {
          status: "conflict",
          conflict: makeConflict({
            code: "boundary_denied",
            message: `Destination path is restricted by read-only policy: ${input.name}`,
          }),
        };
      }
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
          if (this.roots.isProtectedFromDestruction(session, targetPath)) {
            return {
              status: "conflict",
              conflict: {
                code: "protected_path",
                message: `Protected path cannot be replaced: ${input.name}`,
                existingEntry: await this.fsService.buildEntry(session, root.rootId, targetPath, existing),
              },
            };
          }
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

      // Ensure private staging dir BEFORE reserving capacity so directory failures never leak slots/bytes!
      await ensurePrivateDir(this.stagingFallbackDir);
      const reservation = this.reserveCapacity(input.size);
      const settings = this.getHostSettings();
      const transfer = randomCap();
      const stageName = `${STAGING_PREFIX}${process.pid}-${transfer.slice(0, 16)}.tmp`;
      const stagingPath = join(this.stagingFallbackDir, stageName);
      let fd: FileHandle;
      let stageIdentity: { dev: bigint; ino: bigint };
      try {
        // Replace uploads start 0o600 and restore exact destination mode fail-closed; fresh uploads use 0o666 (umask).
        const createMode = input.policy === "replace" ? 0o600 : 0o666;
        fd = await open(stagingPath, "wx+", createMode);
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
        localTempPath: null,
        localTempIdentity: null,
        lastWrittenMtimeNs: null,
        handle: fd,
        hasher: createHash("sha256"),
        phase: "pending",
        acknowledgedOffset: 0,
        lastChunk: null,
        expiresAtMs,
        abortedByRevocation: false,
        commitPromise: null,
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
        lease.phase === "committing" ||
        lease.phase === "committed" ||
        lease.phase === "aborted" ||
        lease.phase === "expired" ||
        lease.phase === "failed" ||
        lease.phase === "conflict"
      ) {
        throw new Error(`Upload transfer is already ${lease.phase}`);
      }
      if (Date.now() > lease.expiresAtMs) {
        await this.expireLease(lease);
        throw new Error("Upload lease expired");
      }

      const session = this.roots.requireSession(lease.sessionId);
      if (lease.abortedByRevocation || !this.roots.hasWriteAccess(session, lease.parentDir)) {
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
    const startRes = await this.mutex.run(`transfer:${input.transfer}`, async (): Promise<{
      immediate?: OperationReceipt;
      commitPromise?: Promise<OperationReceipt>;
    }> => {
      const lease = this.requireUploadLease(input.transfer);
      // Validate op ID, size, and accepted digest BEFORE returning any cached finalReceipt!
      if (input.op !== lease.op) {
        throw new Error("upload.finish operation ID must match upload.begin operation ID");
      }
      if (input.size !== lease.declaredSize) {
        throw new Error(
          `Upload size mismatch: declared ${lease.declaredSize}, finish ${input.size}`,
        );
      }
      if (lease.expectedSha256 && input.sha256 !== lease.expectedSha256) {
        throw new Error("upload.finish SHA-256 digest does not match the settled upload digest");
      }
      if (lease.finalReceipt) {
        return { immediate: lease.finalReceipt };
      }
      if (lease.commitPromise) {
        return { commitPromise: lease.commitPromise };
      }
      if (lease.phase === "aborted" || lease.phase === "expired" || lease.phase === "failed") {
        throw new Error(`Cannot finish upload in terminal state: ${lease.phase}`);
      }
      if (lease.acknowledgedOffset !== lease.declaredSize) {
        throw new Error(
          `Upload size mismatch: declared ${lease.declaredSize}, acknowledged ${lease.acknowledgedOffset}`,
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
      lease.expectedSha256 = input.sha256;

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
      const { alreadySettled, resultData } = await this.journal.beginIntent(input.op, "upload", lease.requestHash, {
        phase: "staging",
        targetPath: desiredPath,
        expectedSha256: input.sha256,
        stagePath: lease.stagingPath,
        stageIdentity: { dev: String(lease.stageIdentity.dev), ino: String(lease.stageIdentity.ino) },
      });
      if (alreadySettled) {
        if (
          resultData?.uploadDigest &&
          (resultData.uploadDigest.size !== input.size || resultData.uploadDigest.sha256 !== input.sha256)
        ) {
          throw new Error("upload.finish payload does not match persisted settled upload digest");
        }
        await this.cleanupUploadLease(lease, alreadySettled.status === "committed" ? "committed" : "failed");
        lease.finalReceipt = alreadySettled;
        return { immediate: alreadySettled };
      }

      // Transition to explicit `"committing"` phase and run publication detached from the RPC timer so
      // slow cross-volume commits never falsely fail on Paseo's 30s RPC deadline!
      lease.phase = "committing";
      const commitPromise = this.runUploadCommit(lease, session, input, stageFdStat.dev);
      lease.commitPromise = commitPromise;
      return { commitPromise };
    });

    if (startRes.immediate) return startRes.immediate;
    return raceWithSoftCommitTimeout(startRes.commitPromise!, input.op);
  }

  private async runUploadCommit(
    lease: UploadLease,
    session: SessionRecord,
    input: { transfer: string; size: number; sha256: string; op: string },
    stageDev: bigint,
  ): Promise<OperationReceipt> {
    const desiredPath = join(lease.parentDir, lease.targetName);
    let localWriter: FileHandle | null = null;
    let localTmpPath: string | null = null;
    let localTmpId: { dev: bigint; ino: bigint } | null = null;

    const cleanupLocalTmp = async () => {
      if (localWriter) {
        await localWriter.close().catch(() => {});
        localWriter = null;
      }
      if (localTmpPath && localTmpId) {
        await unlinkIfOwned(localTmpPath, localTmpId.dev, localTmpId.ino);
      }
      localTmpPath = null;
      localTmpId = null;
      lease.localTempPath = null;
      lease.localTempIdentity = null;
    };

    try {
      const parentStat = await lstat(lease.parentDir, { bigint: true });
      const sameVolume = stageDev === parentStat.dev;

      // Cross-volume stage FIRST (outside targetMutex!) while polling `lease.abortedByRevocation` every chunk!
      if (!sameVolume) {
        if (lease.abortedByRevocation || !this.roots.hasWriteAccess(session, lease.parentDir)) {
          await this.cleanupUploadLease(lease, "aborted", "Write authority revoked before cross-volume staging");
          const denied: OperationReceipt = {
            op: input.op,
            status: "conflict",
            conflict: { code: "boundary_denied", message: "Write permission was revoked before upload commit" },
            committedAt: new Date().toISOString(),
          };
          lease.finalReceipt = denied;
          await this.journal.recordSettled(input.op, "upload", lease.requestHash, denied).catch(() => {});
          await this.persistStageManifest(true);
          return denied;
        }
        await this.roots.assertConfinedNoSymlinkAncestors(session, lease.parentDir);

        localTmpPath = join(lease.parentDir, `${STAGING_PREFIX}pub-${process.pid}-${randomCap().slice(0, 12)}.tmp`);
        // ALWAYS create destination-local staging temp strictly 0600 (owner-only!) so group/other users
        // in shared directories can NEVER read or tamper with staged upload bytes before commit!
        localWriter = await open(localTmpPath, "wx", 0o600);
        if (process.platform !== "win32") {
          await localWriter.chmod(0o600);
          const permCheck = await localWriter.stat();
          if ((permCheck.mode & 0o077) !== 0) {
            throw new Error("Failed to keep destination-local staging temp private (0600)");
          }
        }
        const tmpStat = await localWriter.stat({ bigint: true });
        localTmpId = { dev: tmpStat.dev, ino: tmpStat.ino };
        lease.localTempPath = localTmpPath;
        lease.localTempIdentity = localTmpId;
        // Durably persist destination-temp ownership BEFORE writing/publishing (fail closed, NOT best-effort!).
        await this.persistStageManifest(false);

        if (!lease.handle) throw new Error("Upload staging handle closed during cross-volume staging");
        const hash = createHash("sha256");
        const buf = Buffer.allocUnsafe(64 * 1024);
        let offset = 0;
        while (offset < lease.declaredSize) {
          if (lease.abortedByRevocation) {
            throw new Error("Write authority revoked during cross-volume upload commit");
          }
          const toRead = Math.min(buf.byteLength, lease.declaredSize - offset);
          const { bytesRead } = await lease.handle.read(buf, 0, toRead, offset);
          if (bytesRead === 0) break;
          hash.update(buf.subarray(0, bytesRead));
          let writtenTotal = 0;
          while (writtenTotal < bytesRead) {
            const res = await localWriter.write(buf, writtenTotal, bytesRead - writtenTotal, offset + writtenTotal);
            if (res.bytesWritten <= 0) throw new Error("Short write during cross-volume upload staging");
            writtenTotal += res.bytesWritten;
          }
          offset += bytesRead;
          lease.expiresAtMs = Date.now() + this.getHostSettings().transferLeaseMs;
        }
        const copyDigest = hash.digest("hex");
        if (offset !== lease.declaredSize || copyDigest !== input.sha256) {
          throw new Error("Staged upload failed SHA-256 verification during cross-volume copy");
        }
        await localWriter.sync();
      }

      // Now enter `targetMutex` for the atomic commit-point authorization, revision check, mode preservation, and publish!
      const receipt = await this.fsService.targetMutex.run(`entry:${lease.parentDir}:${lease.targetName}`, async () => {
        if (lease.abortedByRevocation) {
          await cleanupLocalTmp();
          await this.cleanupUploadLease(lease, "aborted", "Write authority revoked before upload publication");
          const denied: OperationReceipt = {
            op: input.op,
            status: "conflict",
            conflict: makeConflict({ code: "boundary_denied", message: "Write permission was revoked before upload commit" }),
            committedAt: new Date().toISOString(),
          };
          lease.finalReceipt = denied;
          return denied;
        }

        const { root: currentRoot, ancestorIdentities } = await this.roots.assertConfinedNoSymlinkAncestors(
          session,
          lease.parentDir,
        );
        if (!this.roots.hasWriteAccess(session, lease.parentDir)) {
          await cleanupLocalTmp();
          await this.cleanupUploadLease(lease, "failed", "Write authority revoked before publication");
          const denied: OperationReceipt = {
            op: input.op,
            status: "conflict",
            conflict: makeConflict({ code: "boundary_denied", message: "Write permission was revoked before upload commit" }),
            committedAt: new Date().toISOString(),
          };
          lease.finalReceipt = denied;
          return denied;
        }

        const stagePathToPublish = sameVolume ? lease.stagingPath : localTmpPath!;
        const stageIdToPublish = sameVolume ? lease.stageIdentity : localTmpId!;
        const stageHandle = sameVolume ? lease.handle : localWriter;
        if (!stageHandle) {
          throw new Error("Staged file handle closed before publication");
        }

        // For cross-volume uploads, verify the ACTUAL destination-side temp bytes (SHA-256 + size + dev/ino)
        // inside the commit lock before applying final permissions or publishing!
        if (!sameVolume) {
          const verifiedDestTmp = await hashFileNoFollow(stagePathToPublish);
          if (
            verifiedDestTmp.stat.dev !== stageIdToPublish.dev ||
            verifiedDestTmp.stat.ino !== stageIdToPublish.ino ||
            Number(verifiedDestTmp.stat.size) !== lease.declaredSize ||
            verifiedDestTmp.sha256 !== input.sha256
          ) {
            throw new Error("Destination-side staged temp failed integrity/SHA-256 verification before commit");
          }
        }

        const existing = await statOptional(desiredPath);

        if (existing) {
          if (lease.policy === "skip") {
            await cleanupLocalTmp();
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
            await cleanupLocalTmp();
            await this.cleanupUploadLease(lease, "conflict");
            const conflictReceipt: OperationReceipt = {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({
                code: "exists",
                message: `Destination already exists: ${lease.targetName}`,
                existingEntry: await this.fsService.buildEntry(session, currentRoot.rootId, desiredPath, existing),
              }),
              committedAt: new Date().toISOString(),
            };
            lease.finalReceipt = conflictReceipt;
            return conflictReceipt;
          }
          if (lease.policy === "replace") {
            if (this.roots.isProtectedFromDestruction(session, desiredPath)) {
              await cleanupLocalTmp();
              await this.cleanupUploadLease(lease, "conflict");
              const conflictReceipt: OperationReceipt = {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "protected_path",
                  message: `Protected path cannot be replaced: ${lease.targetName}`,
                  existingEntry: await this.fsService.buildEntry(session, currentRoot.rootId, desiredPath, existing),
                }),
                committedAt: new Date().toISOString(),
              };
              lease.finalReceipt = conflictReceipt;
              return conflictReceipt;
            }
            if (
              !this.roots.hasWriteAccess(session, desiredPath) ||
              this.roots.isBlockedByReadPolicyForCreate(desiredPath, "file")
            ) {
              await cleanupLocalTmp();
              await this.cleanupUploadLease(lease, "conflict");
              const conflictReceipt: OperationReceipt = {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "boundary_denied",
                  message: `Destination is restricted to read-only access: ${lease.targetName}`,
                  existingEntry: await this.fsService.buildEntry(session, currentRoot.rootId, desiredPath, existing),
                }),
                committedAt: new Date().toISOString(),
              };
              lease.finalReceipt = conflictReceipt;
              return conflictReceipt;
            }
            if (!existing.isFile()) {
              await cleanupLocalTmp();
              await this.cleanupUploadLease(lease, "conflict");
              const conflictReceipt: OperationReceipt = {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "type_mismatch",
                  message: `Cannot replace non-file entry: ${lease.targetName}`,
                  existingEntry: await this.fsService.buildEntry(session, currentRoot.rootId, desiredPath, existing),
                }),
                committedAt: new Date().toISOString(),
              };
              lease.finalReceipt = conflictReceipt;
              return conflictReceipt;
            }
            if (!lease.expectedDestRev || formatRevision(existing) !== lease.expectedDestRev) {
              await cleanupLocalTmp();
              await this.cleanupUploadLease(lease, "conflict");
              const conflictReceipt: OperationReceipt = {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "revision_mismatch",
                  message: `Destination changed on disk before upload commit: ${lease.targetName}`,
                  existingEntry: await this.fsService.buildEntry(session, currentRoot.rootId, desiredPath, existing),
                }),
                committedAt: new Date().toISOString(),
              };
              lease.finalReceipt = conflictReceipt;
              return conflictReceipt;
            }

            // Fail-closed POSIX mode preservation on open descriptor BEFORE publishing!
            const existingMode = Number(existing.mode) & 0o777;
            if (process.platform !== "win32") {
              await stageHandle.chmod(existingMode);
              const postModeStat = await stageHandle.stat();
              if ((postModeStat.mode & 0o777) !== existingMode) {
                throw new Error(
                  `Failed to preserve destination file permissions on ${lease.targetName} (expected ${existingMode.toString(8)}, got ${(postModeStat.mode & 0o777).toString(8)})`,
                );
              }
            }

            await this.journal.updateIntentEvidence(input.op, {
              phase: "publishing",
              targetPath: desiredPath,
              expectedSha256: input.sha256,
              priorTargetRev: formatRevision(existing),
              priorTargetIdentity: { dev: String(existing.dev), ino: String(existing.ino) },
              stagePath: stagePathToPublish,
              stageIdentity: { dev: String(stageIdToPublish.dev), ino: String(stageIdToPublish.ino) },
              stageDisposable: true,
            });

            await stageHandle.close();
            if (sameVolume) lease.handle = null;
            else localWriter = null;

            // Verify staged file identity AND ancestor chain IMMEDIATELY before atomic replace rename!
            const prePubStageStat = await statOptional(stagePathToPublish);
            if (
              !prePubStageStat ||
              prePubStageStat.dev !== stageIdToPublish.dev ||
              prePubStageStat.ino !== stageIdToPublish.ino
            ) {
              throw new Error("Staged upload file identity changed before replace commit");
            }
            await this.roots.verifyAncestorChainUnchanged(currentRoot, ancestorIdentities);
            if (
              lease.abortedByRevocation ||
              !this.roots.hasWriteAccess(session, lease.parentDir) ||
              !this.roots.hasWriteAccess(session, desiredPath)
            ) {
              throw new Error("Write authority revoked before replace commit");
            }
            const finalCheckDest = await statOptional(desiredPath);
            if (!finalCheckDest || formatRevision(finalCheckDest) !== lease.expectedDestRev) {
              await cleanupLocalTmp();
              await this.cleanupUploadLease(lease, "conflict");
              const conflictReceipt: OperationReceipt = {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "revision_mismatch",
                  message: `Destination changed on disk right before replace commit: ${lease.targetName}`,
                  existingEntry: finalCheckDest
                    ? await this.fsService.buildEntry(session, currentRoot.rootId, desiredPath, finalCheckDest)
                    : undefined,
                }),
                committedAt: new Date().toISOString(),
              };
              lease.finalReceipt = conflictReceipt;
              return conflictReceipt;
            }

            await rename(stagePathToPublish, desiredPath);
            localTmpPath = null;
            localTmpId = null;
            lease.localTempPath = null;
            lease.localTempIdentity = null;

            if (!sameVolume) {
              if (lease.handle) {
                await lease.handle.close().catch(() => {});
                lease.handle = null;
              }
              await unlinkIfOwned(lease.stagingPath, lease.stageIdentity.dev, lease.stageIdentity.ino);
            }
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
          await cleanupLocalTmp();
          await this.cleanupUploadLease(lease, "conflict");
          const conflictReceipt: OperationReceipt = {
            op: input.op,
            status: "conflict",
            conflict: makeConflict({
              code: "not_found",
              message: `Expected destination disappeared before replace commit: ${lease.targetName}`,
            }),
            committedAt: new Date().toISOString(),
          };
          lease.finalReceipt = conflictReceipt;
          return conflictReceipt;
        }

        // Fresh publish or keepBoth publish via OS-atomic no-replace (NEVER overwriting competing files!).
        // Set standard 0644 permissions on the verified open handle right before atomic link publication.
        if (process.platform !== "win32") {
          await stageHandle.chmod(0o644);
          const postModeStat = await stageHandle.stat();
          if ((postModeStat.mode & 0o777) !== 0o644) {
            throw new Error("Failed to set verified permissions on staged upload before publication");
          }
        }
        await stageHandle.close();
        if (sameVolume) lease.handle = null;
        else localWriter = null;

        const prePubStageStat = await statOptional(stagePathToPublish);
        if (
          !prePubStageStat ||
          prePubStageStat.dev !== stageIdToPublish.dev ||
          prePubStageStat.ino !== stageIdToPublish.ino
        ) {
          throw new Error("Staged upload file identity changed before publication");
        }

        let unsupportedError: string | null = null;
        const attemptPublishNoReplace = async (destCandidate: string): Promise<boolean> => {
          // Check proposed candidate path against read-only configured/unavailable policy BEFORE journal write!
          if (
            !this.roots.hasWriteAccess(session, destCandidate) ||
            this.roots.isBlockedByReadPolicyForCreate(destCandidate, "file")
          ) {
            throw new Error(`Destination path is restricted by read-only policy: ${basename(destCandidate)}`);
          }
          // Record EXACT chosen candidate targetPath + priorTargetRev: null BEFORE publishing!
          await this.journal.updateIntentEvidence(input.op, {
            phase: "publishing",
            targetPath: destCandidate,
            expectedSha256: input.sha256,
            priorTargetRev: null,
            stagePath: stagePathToPublish,
            stageIdentity: { dev: String(stageIdToPublish.dev), ino: String(stageIdToPublish.ino) },
            stageDisposable: true,
          });
          // Re-verify authority & ancestor chain AFTER journal write and IMMEDIATELY BEFORE EACH candidate publish!
          await this.roots.verifyAncestorChainUnchanged(currentRoot, ancestorIdentities);
          if (
            lease.abortedByRevocation ||
            !this.roots.hasWriteAccess(session, lease.parentDir) ||
            !this.roots.hasWriteAccess(session, destCandidate) ||
            this.roots.isBlockedByReadPolicyForCreate(destCandidate, "file")
          ) {
            throw new Error("Write authority revoked before publication");
          }
          try {
            const pub = await publishFileNoReplace(stagePathToPublish, destCandidate, {
              removeSource: true,
              mode: Number(prePubStageStat.mode) & 0o777,
            });
            if (!pub.sourceRemoved) {
              await unlinkIfOwned(stagePathToPublish, stageIdToPublish.dev, stageIdToPublish.ino);
            }
            return true;
          } catch (error) {
            const code = (error as NodeJS.ErrnoException)?.code;
            if (code === "EEXIST") {
              return false;
            }
            if (code === "EOPNOTSUPP" || code === "ENOTSUP") {
              unsupportedError =
                error instanceof Error
                  ? error.message
                  : "Filesystem does not support atomic exclusive file publication";
              return false;
            }
            throw error;
          }
        };

        let publishedPath: string | null = null;
        if (lease.policy === "keepBoth" && existing) {
          for (let attempt = 1; attempt <= 500; attempt += 1) {
            const candidate = join(lease.parentDir, buildKeepBothName(lease.targetName, attempt));
            if (
              !this.roots.hasWriteAccess(session, candidate) ||
              this.roots.isBlockedByReadPolicyForCreate(candidate, "file")
            ) {
              continue;
            }
            if (await attemptPublishNoReplace(candidate)) {
              publishedPath = candidate;
              break;
            }
            if (unsupportedError) break;
          }
          if (unsupportedError) {
            await cleanupLocalTmp();
            await this.cleanupUploadLease(lease, "conflict", unsupportedError);
            const conflictReceipt: OperationReceipt = {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({ code: "unsupported", message: unsupportedError }),
              committedAt: new Date().toISOString(),
            };
            lease.finalReceipt = conflictReceipt;
            return conflictReceipt;
          }
          if (!publishedPath) {
            throw new Error(`Unable to allocate unique filename for ${lease.targetName}`);
          }
        } else {
          if (await attemptPublishNoReplace(desiredPath)) {
            publishedPath = desiredPath;
          } else if (unsupportedError) {
            await cleanupLocalTmp();
            await this.cleanupUploadLease(lease, "conflict", unsupportedError);
            const conflictReceipt: OperationReceipt = {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({ code: "unsupported", message: unsupportedError }),
              committedAt: new Date().toISOString(),
            };
            lease.finalReceipt = conflictReceipt;
            return conflictReceipt;
          } else if (lease.policy === "keepBoth") {
            for (let attempt = 1; attempt <= 500; attempt += 1) {
              const candidate = join(lease.parentDir, buildKeepBothName(lease.targetName, attempt));
              if (
                !this.roots.hasWriteAccess(session, candidate) ||
                this.roots.isBlockedByReadPolicyForCreate(candidate, "file")
              ) {
                continue;
              }
              if (await attemptPublishNoReplace(candidate)) {
                publishedPath = candidate;
                break;
              }
              if (unsupportedError) break;
            }
            if (unsupportedError) {
              await cleanupLocalTmp();
              await this.cleanupUploadLease(lease, "conflict", unsupportedError);
              const conflictReceipt: OperationReceipt = {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({ code: "unsupported", message: unsupportedError }),
                committedAt: new Date().toISOString(),
              };
              lease.finalReceipt = conflictReceipt;
              return conflictReceipt;
            }
            if (!publishedPath) {
              throw new Error(`Unable to allocate unique filename for ${lease.targetName}`);
            }
          } else {
            await cleanupLocalTmp();
            await this.cleanupUploadLease(lease, "conflict");
            const nowExisting = await statOptional(desiredPath);
            const conflictReceipt: OperationReceipt = {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({
                code: "exists",
                message: `Competing file appeared before publish: ${lease.targetName}`,
                existingEntry: nowExisting
                  ? await this.fsService.buildEntry(session, currentRoot.rootId, desiredPath, nowExisting)
                  : undefined,
              }),
              committedAt: new Date().toISOString(),
            };
            lease.finalReceipt = conflictReceipt;
            return conflictReceipt;
          }
        }

        localTmpPath = null;
        localTmpId = null;
        lease.localTempPath = null;
        lease.localTempIdentity = null;
        if (!sameVolume) {
          if (lease.handle) {
            await lease.handle.close().catch(() => {});
            lease.handle = null;
          }
          await unlinkIfOwned(lease.stagingPath, lease.stageIdentity.dev, lease.stageIdentity.ino);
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

      // Separate final receipt-persistence errors from publication errors!
      // If publication already succeeded, NEVER downgrade `lease.phase` to "failed" or return a false failed receipt!
      try {
        await this.journal.recordSettled(
          input.op,
          "upload",
          lease.requestHash,
          receipt,
          receipt.status === "committed"
            ? {
                uploadDigest: {
                  size: input.size,
                  sha256: input.sha256,
                  ...(receipt.entry?.displayPath ? { publishedPath: receipt.entry.displayPath } : {}),
                },
              }
            : undefined,
        );
      } catch (persistErr) {
        if (receipt.status === "committed") {
          const msg = `Upload published to disk, but journal receipt persistence failed (${persistErr instanceof Error ? persistErr.message : String(persistErr)}); recovery evidence retained`;
          const indeterminate: OperationReceipt = {
            op: input.op,
            status: "indeterminate",
            entry: receipt.entry,
            message: msg,
            committedAt: receipt.committedAt,
          };
          lease.phase = "committed";
          lease.finalReceipt = receipt;
          await this.persistStageManifest(true);
          return indeterminate;
        }
        throw persistErr;
      }
      await this.persistStageManifest(true);
      return receipt;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      await cleanupLocalTmp();
      const targetPhase: TransferPhase = lease.abortedByRevocation ? "aborted" : "failed";
      await this.cleanupUploadLease(lease, targetPhase, message);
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
  }

  /** Registers an already-prepared tar archive as a ready download lease. */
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
    let fdStat: Awaited<ReturnType<FileHandle["stat"]>> & { dev: bigint; ino: bigint };
    try {
      fd = await open(input.archivePath, readFlags);
      fdStat = (await fd.stat({ bigint: true })) as Awaited<ReturnType<FileHandle["stat"]>> & {
        dev: bigint;
        ino: bigint;
      };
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
      tempArchiveIdentity: { dev: fdStat.dev, ino: fdStat.ino },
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
      const digest = totalSize === 0 ? ZERO_SHA256 : await hashFileHandle(fd, totalSize, options.signal);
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
        tempArchiveIdentity: null,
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
      const session = this.roots.requireSession(lease.sessionId);
      const currentAuth = this.roots.findAuthorizingRoot(session, lease.sourceCanonicalPath);
      if (!currentAuth) {
        await this.cleanupDownloadLease(lease, "aborted");
        throw new Error("Root authorization revoked during download");
      }
      if (lease.grantGeneration !== this.roots.getGrantGeneration()) {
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
    const pre = this.leases.get(transfer);
    if (!pre) throw new Error("Transfer not found");
    if (pre.direction === "upload" && pre.phase === "committing" && pre.commitPromise) {
      // Request abort (stops pre-publish copy if not yet committed) and wait for the true terminal state!
      pre.abortedByRevocation = true;
      await pre.commitPromise.catch(() => {});
      return this.formatStatus(pre);
    }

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
        lease.abortedByRevocation = true;
        if (lease.commitPromise) {
          await lease.commitPromise.catch(() => {});
          return this.formatStatus(lease);
        }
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
        if (lease.direction === "upload") {
          lease.abortedByRevocation = true;
        }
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
    if (lease.localTempPath && lease.localTempIdentity) {
      await unlinkIfOwned(lease.localTempPath, lease.localTempIdentity.dev, lease.localTempIdentity.ino);
      lease.localTempPath = null;
      lease.localTempIdentity = null;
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
      if (lease.tempArchiveIdentity) {
        await unlinkIfOwned(lease.tempArchivePath, lease.tempArchiveIdentity.dev, lease.tempArchiveIdentity.ino);
      } else {
        await rm(lease.tempArchivePath, { force: true }).catch(() => {});
      }
      lease.tempArchivePath = null;
      lease.tempArchiveIdentity = null;
    }
    this.releaseLeaseReservation(lease);
  }

  private async reapExpiredLeases(): Promise<void> {
    const now = Date.now();
    let changed = false;
    for (const lease of [...this.leases.values()]) {
      if (lease.direction === "upload" && lease.phase === "committing") continue;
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
        lease.abortedByRevocation = true;
        if (lease.commitPromise) {
          await lease.commitPromise.catch(() => {});
        }
        await this.cleanupUploadLease(lease, lease.phase === "committed" ? "committed" : "aborted");
      } else {
        await this.cleanupDownloadLease(lease, lease.phase === "committed" ? "committed" : "aborted");
      }
    }
    this.leases.clear();
    for (const prep of this.activePreparations.values()) {
      if (!prep.released) {
        prep.released = true;
        if (prep.identity) {
          await unlinkIfOwned(prep.path, prep.identity.dev, prep.identity.ino);
        }
      }
    }
    this.activePreparations.clear();
    await this.persistStageManifest(true);
  }
}

async function raceWithSoftCommitTimeout(
  commitPromise: Promise<OperationReceipt>,
  op: string,
  timeoutMs = UPLOAD_FINISH_SOFT_TIMEOUT_MS,
): Promise<OperationReceipt> {
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    const softTimeout = new Promise<OperationReceipt>((resolveTimeout) => {
      timer = setTimeout(() => {
        resolveTimeout({
          op,
          status: "indeterminate",
          message: "Upload is still committing on host; poll transfer.status for final receipt",
          committedAt: new Date().toISOString(),
        });
      }, timeoutMs);
      timer.unref?.();
    });
    return await Promise.race([commitPromise, softTimeout]);
  } finally {
    if (timer) clearTimeout(timer);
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
