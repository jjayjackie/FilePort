import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { link, lstat, mkdir, open, readdir, rename, rmdir, unlink } from "node:fs/promises";
import { basename, join, resolve } from "node:path";
import { z } from "zod";
import {
  makeConflict,
  MutationConflictSchema,
  OperationReceiptSchema,
  PathStringSchema,
  TrashItemSchema,
  type MutationConflict,
  type OperationReceipt,
} from "../shared/schemas";
import {
  canonicalRequestHash,
  ensurePrivateDir,
  isInternalArtifactName,
  isProcessAlive,
  KeyedMutex,
  randomCap,
  readPrivateJson,
  safeTruncate,
  withPrivateFileLock,
  writePrivateJsonAtomic,
} from "./storage";
import { hasUsableFileIdentity, isPathWithin } from "./roots";
import { removeOwnedStageTree, unlinkIfOwned } from "./safe-remove";

/** Module-level registry of live `OperationJournal` instances inside the current process. */
const ACTIVE_JOURNAL_WORKERS = new Set<string>();

export const ObjectIdentitySchema = z.strictObject({
  dev: z.string().min(1).max(64),
  ino: z.string().min(1).max(64),
});
export type ObjectIdentity = z.infer<typeof ObjectIdentitySchema>;

export const SingleItemEvidenceSchema = z.strictObject({
  itemKey: z.string().min(1).max(256).optional(),
  phase: z
    .enum(["staging", "backup_planned", "backup_created", "publishing", "cleanup", "committed", "failed"])
    .optional(),
  sourcePath: z.string().max(4096).optional(),
  targetPath: z.string().max(4096).optional(),
  publishedPath: z.string().max(4096).optional(),
  expectedSha256: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  /** Target revision before publication, or `null` if target was confirmed absent prior to publication. */
  priorTargetRev: z.string().max(256).nullable().optional(),
  priorTargetIdentity: ObjectIdentitySchema.optional(),
  backupPath: z.string().max(4096).optional(),
  backupIdentity: ObjectIdentitySchema.optional(),
  backupKind: z.enum(["file", "dir"]).optional(),
  backupExpectedRev: z.string().max(256).optional(),
  backupPlanned: z.boolean().optional(),
  stagePath: z.string().max(4096).optional(),
  stageIdentity: ObjectIdentitySchema.optional(),
  /**
   * True ONLY for disposable operation temp files/dirs that recovery may safely unlink on rollback.
   * MUST be strictly `true` (opt-in!) — omitted (`undefined`, e.g. from older releases like 1eb3491)
   * or `false` ALWAYS preserves durable user data (such as recoverable Trash payloads or live sources)!
   */
  stageDisposable: z.boolean().optional(),
  /** Intended final POSIX permission mode to apply and verify on the published inode before settling. */
  expectedFinalMode: z.number().int().min(0).max(0o7777).optional(),
  /** Stable per-item payload metadata used to reconstruct faithful typed batch results on recovery. */
  trashItem: TrashItemSchema.optional(),
  reclaimedBytes: z.number().int().nonnegative().optional(),
});
export type SingleItemEvidence = z.infer<typeof SingleItemEvidenceSchema>;

export const RecoveryEvidenceSchema = SingleItemEvidenceSchema.extend({
  isBatch: z.boolean().optional(),
  plannedItemCount: z.number().int().nonnegative().optional(),
  batchItems: z.array(SingleItemEvidenceSchema).max(500).optional(),
});
export type RecoveryEvidence = z.infer<typeof RecoveryEvidenceSchema>;

export const JournalResultDataSchema = z.strictObject({
  trashPut: z
    .strictObject({
      trashed: z.array(TrashItemSchema),
      conflicts: z.array(MutationConflictSchema),
    })
    .optional(),
  trashRestore: z
    .strictObject({
      restoredPath: PathStringSchema.optional(),
      conflict: MutationConflictSchema.optional(),
      warnings: z.array(MutationConflictSchema).max(16).optional(),
    })
    .optional(),
  trashPurge: z
    .strictObject({
      purgedCount: z.number().int().nonnegative(),
      reclaimedBytes: z.number().int().nonnegative(),
      hasMore: z.boolean().optional(),
      remainingCount: z.number().int().nonnegative().optional(),
    })
    .optional(),
  jobResult: z
    .strictObject({
      committedPaths: z.array(PathStringSchema),
      conflicts: z.array(MutationConflictSchema),
    })
    .optional(),
  uploadDigest: z
    .strictObject({
      size: z.number().int().nonnegative(),
      sha256: z.string().regex(/^[0-9a-f]{64}$/),
      publishedPath: PathStringSchema.optional(),
    })
    .optional(),
  requestMeta: z
    .strictObject({
      destinationPath: PathStringSchema.optional(),
      policy: z.string().max(32).optional(),
      canonicalSourcePaths: z.array(PathStringSchema).optional(),
    })
    .optional(),
});
export type JournalResultData = z.infer<typeof JournalResultDataSchema>;

const JournalRecordV2Schema = z.strictObject({
  op: z.uuid(),
  scope: z.string().min(1).max(64),
  requestHash: z.string().regex(/^[0-9a-f]{64}$/),
  /** Raw caller-parameter fingerprint for validating replays even after source caps become stale. */
  rawRequestHash: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  /** Canonical workspace root owning this operation (enforces workspace isolation in `op.status`). */
  ownerWorkspaceRoot: z.string().max(4096).optional(),
  /** Live worker ownership metadata preventing sibling workers from recovering active `in_flight` ops. */
  ownerPid: z.number().int().positive().optional(),
  ownerWorkerId: z.string().min(1).max(64).optional(),
  state: z.enum(["in_flight", "settled"]),
  evidence: RecoveryEvidenceSchema.optional(),
  receipt: OperationReceiptSchema.optional(),
  resultData: JournalResultDataSchema.optional(),
  recordedAtMs: z.number().int().nonnegative(),
});
type JournalRecord = z.infer<typeof JournalRecordV2Schema>;

/** Legacy Round-1 v1 record schema (records may lack `scope` and `state`). */
const JournalRecordLegacyV1Schema = z.object({
  op: z.uuid(),
  scope: z.string().min(1).max(64).optional(),
  requestHash: z.string().regex(/^[0-9a-f]{64}$/),
  state: z.enum(["in_flight", "settled"]).optional(),
  receipt: OperationReceiptSchema.optional(),
  recordedAtMs: z.number().int().nonnegative(),
});

const MAX_RECORDS = 1000;
const RECORD_TTL_MS = 24 * 60 * 60 * 1000;

interface StatSnapshot {
  dev: string;
  ino: string;
  size: bigint;
  mtimeNs: bigint;
  mode: number;
  isFile: boolean;
  isDirectory: boolean;
  isSymbolicLink: boolean;
}

export async function readObjectIdentity(targetPath: string): Promise<ObjectIdentity | undefined> {
  try {
    const st = await lstat(targetPath, { bigint: true });
    if (!hasUsableFileIdentity(st)) return undefined;
    return { dev: String(st.dev), ino: String(st.ino) };
  } catch {
    return undefined;
  }
}

type StatInspection =
  | { status: "ok"; snap: StatSnapshot }
  | { status: "missing" }
  | { status: "error"; code?: string; message: string };

async function inspectStatSnapshot(targetPath: string): Promise<StatInspection> {
  try {
    const st = await lstat(targetPath, { bigint: true });
    return {
      status: "ok",
      snap: {
        dev: String(st.dev),
        ino: String(st.ino),
        size: st.size,
        mtimeNs: st.mtimeNs,
        mode: Number(st.mode),
        isFile: st.isFile(),
        isDirectory: st.isDirectory(),
        isSymbolicLink: st.isSymbolicLink(),
      },
    };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT") return { status: "missing" };
    return {
      status: "error",
      code,
      message: error instanceof Error ? error.message : String(error),
    };
  }
}

async function readStatSnapshot(targetPath: string): Promise<StatSnapshot | null> {
  const res = await inspectStatSnapshot(targetPath);
  return res.status === "ok" ? res.snap : null;
}

function isRecordOwnerAlive(rec: JournalRecord): boolean {
  if (typeof rec.ownerPid !== "number") return false;
  if (rec.ownerPid === process.pid) {
    return typeof rec.ownerWorkerId === "string" && ACTIVE_JOURNAL_WORKERS.has(rec.ownerWorkerId);
  }
  return isProcessAlive(rec.ownerPid);
}

/**
 * Applies and verifies intended final POSIX permissions on a published regular file inode
 * without following symlinks, verifying `(dev, ino)` before `fchmod`.
 */
async function applyFinalModeInRecovery(
  targetPath: string,
  expectedSnap: StatSnapshot,
  expectedFinalMode: number,
): Promise<{ ok: boolean; reason?: string }> {
  if (process.platform === "win32") return { ok: true };
  let fd: Awaited<ReturnType<typeof open>> | null = null;
  try {
    const flags =
      constants.O_RDONLY |
      (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0) |
      (typeof constants.O_NONBLOCK === "number" ? constants.O_NONBLOCK : 0);
    fd = await open(targetPath, flags);
    const fdStat = await fd.stat({ bigint: true });
    if (!fdStat.isFile() || String(fdStat.dev) !== expectedSnap.dev || String(fdStat.ino) !== expectedSnap.ino) {
      return { ok: false, reason: "Published file identity changed before recovery permission finalization" };
    }
    const desired = expectedFinalMode & 0o7777;
    if ((Number(fdStat.mode) & 0o7777) !== desired) {
      await fd.chmod(desired);
      const post = await fd.stat({ bigint: true });
      if ((Number(post.mode) & 0o777) !== (desired & 0o777)) {
        return {
          ok: false,
          reason: `Recovery permission finalization mismatch: expected ${(desired & 0o777).toString(8)}, got ${(Number(post.mode) & 0o777).toString(8)}`,
        };
      }
    }
    return { ok: true };
  } catch (error) {
    return { ok: false, reason: error instanceof Error ? error.message : String(error) };
  } finally {
    if (fd) await fd.close().catch(() => {});
  }
}

function sameIdentity(a: { dev: string; ino: string } | null | undefined, b: ObjectIdentity | undefined): boolean {
  return Boolean(a && b && hasUsableFileIdentity(a) && hasUsableFileIdentity(b) && a.dev === b.dev && a.ino === b.ino);
}

function formatBigStatRevision(snap: StatSnapshot): string {
  return `${snap.mtimeNs.toString()}:${snap.size.toString()}:${snap.dev}:${snap.ino}:${String(snap.mode & 0o7777)}`;
}

/**
 * Strictly proves whether `stagePath` is a plugin-owned disposable temporary artifact.
 * Rejects omitted `stageDisposable`, unknown provenance, missing identity, or anything inside Trash!
 */
function isProvenDisposableStage(
  stagePath: string | undefined,
  stageIdentity: ObjectIdentity | undefined,
  stageDisposable: boolean | undefined,
  dataDir: string,
): boolean {
  if (stageDisposable !== true) return false;
  if (!stagePath || !hasUsableFileIdentity(stageIdentity)) return false;
  const resolvedStage = resolve(stagePath);
  const trashRoot = resolve(join(dataDir, "trash"));
  if (isPathWithin(trashRoot, resolvedStage)) return false;
  const stagingRoot = resolve(join(dataDir, "staging"));
  if (isPathWithin(stagingRoot, resolvedStage)) return true;
  return isInternalArtifactName(basename(resolvedStage));
}

async function removeDisposableStageIfOwned(
  targetPath: string | undefined,
  expectedIdentity: ObjectIdentity | undefined,
  stageDisposable: boolean | undefined,
  dataDir: string,
): Promise<{ cleaned: boolean; warning?: MutationConflict }> {
  if (!isProvenDisposableStage(targetPath, expectedIdentity, stageDisposable, dataDir)) {
    return { cleaned: false };
  }
  if (!targetPath || !expectedIdentity) return { cleaned: false };
  const inspected = await inspectStatSnapshot(targetPath);
  if (inspected.status === "missing") return { cleaned: true };
  if (inspected.status === "error") {
    return {
      cleaned: false,
      warning: makeConflict({
        code: "partial_cleanup",
        message: `Could not inspect disposable stage during recovery (${inspected.message}); preserved on disk`,
      }),
    };
  }
  const current = inspected.snap;
  if (current.isSymbolicLink || !sameIdentity(current, expectedIdentity)) return { cleaned: false };
  try {
    if (current.isDirectory) {
      // Mount-aware, identity-checked recursive removal (never crosses st_dev or Linux mountpoints!).
      await removeOwnedStageTree(targetPath, expectedIdentity);
      return { cleaned: true };
    }
    const res = await unlinkIfOwned(targetPath, BigInt(expectedIdentity.dev), BigInt(expectedIdentity.ino));
    if (!res.unlinked) {
      return {
        cleaned: false,
        warning: makeConflict({
          code: "partial_cleanup",
          message: res.reason ?? "Could not safely unlink disposable stage file during recovery",
        }),
      };
    }
    return { cleaned: true };
  } catch (error) {
    return {
      cleaned: false,
      warning: makeConflict({
        code: "partial_cleanup",
        message: `Preserved disposable stage after safe cleanup check failed: ${error instanceof Error ? error.message : String(error)}`,
      }),
    };
  }
}

/**
 * Disposes a displaced backup using the exact same non-recursive, revision-aware safety rules
 * as live disposal:
 * - Distinguishes `ENOENT` from inspection errors (`EACCES`/`EIO`), NEVER treating an unreadable backup as disposed!
 * - Directory backup: MUST match `(dev, ino)` AND still be completely empty, removed strictly via `rmdir`.
 * - File backup: MUST match `(dev, ino)` AND exact recorded `backupExpectedRev`, removed via `unlink`.
 * - Never recursively deletes or swallows errors — returns explicit warning when preserved!
 */
async function disposeBackupVerifiedInRecovery(
  backupPath: string,
  backupIdentity: ObjectIdentity | undefined,
  backupKind: "file" | "dir" | undefined,
  backupExpectedRev: string | undefined,
): Promise<{ disposed: boolean; warning?: MutationConflict }> {
  if (!hasUsableFileIdentity(backupIdentity)) {
    return {
      disposed: false,
      warning: makeConflict({
        code: "partial_cleanup",
        message: "Displaced backup lacks verifiable object identity; preserved on disk for inspection",
      }),
    };
  }
  const inspected = await inspectStatSnapshot(backupPath);
  if (inspected.status === "missing") return { disposed: true };
  if (inspected.status === "error") {
    return {
      disposed: false,
      warning: makeConflict({
        code: "partial_cleanup",
        message: `Cannot inspect displaced backup during recovery (${inspected.message}); preserved on disk`,
      }),
    };
  }
  const snap = inspected.snap;
  if (snap.isSymbolicLink || !sameIdentity(snap, backupIdentity)) {
    return {
      disposed: false,
      warning: makeConflict({
        code: "revision_mismatch",
        message: "Displaced backup identity changed prior to cleanup; preserved on disk",
      }),
    };
  }
  const expectedDir = backupKind === "dir" || (!backupKind && snap.isDirectory);
  if (expectedDir) {
    if (!snap.isDirectory) {
      return {
        disposed: false,
        warning: makeConflict({
          code: "revision_mismatch",
          message: "Displaced directory backup changed type prior to cleanup; preserved on disk",
        }),
      };
    }
    const children = await readdir(backupPath).catch(() => null);
    if (!children || children.length > 0) {
      return {
        disposed: false,
        warning: makeConflict({
          code: "partial_cleanup",
          message: "Displaced directory backup is no longer empty; preserved on disk to protect added files",
        }),
      };
    }
    try {
      await rmdir(backupPath);
      return { disposed: true };
    } catch (error) {
      return {
        disposed: false,
        warning: makeConflict({
          code: "partial_cleanup",
          message: `Preserved displaced directory backup after rmdir failed: ${error instanceof Error ? error.message : String(error)}`,
        }),
      };
    }
  }

  if (!snap.isFile) {
    return {
      disposed: false,
      warning: makeConflict({
        code: "revision_mismatch",
        message: "Displaced file backup changed type prior to cleanup; preserved on disk",
      }),
    };
  }
  if (!backupExpectedRev || formatBigStatRevision(snap) !== backupExpectedRev) {
    return {
      disposed: false,
      warning: makeConflict({
        code: "revision_mismatch",
        message: "Displaced file backup revision missing or modified on disk; preserved instead of unlinking",
      }),
    };
  }
  try {
    await unlink(backupPath);
    return { disposed: true };
  } catch (error) {
    return {
      disposed: false,
      warning: makeConflict({
        code: "partial_cleanup",
        message: `Preserved displaced file backup after unlink failed: ${error instanceof Error ? error.message : String(error)}`,
      }),
    };
  }
}

/**
 * Restores a displaced backup into `targetPath` EXCLUSIVELY without ever clobbering a competing
 * entry (file OR empty directory!) that appeared at `targetPath`:
 * - Regular file: OS-atomic `link(backup, target)` + `unlink(backup)`.
 * - Empty directory: OS-atomic exclusive `mkdir(target, mode)` + `rmdir(backup)` (zero clobber on all OSes!).
 * - Non-empty directory: native exclusive `rename` on Windows; retained safely on POSIX instead of racing `rename`.
 */
async function restoreBackupExclusive(
  backupPath: string,
  targetPath: string,
  bakSnap: StatSnapshot,
): Promise<boolean> {
  try {
    if (bakSnap.isFile) {
      await link(backupPath, targetPath);
      await unlink(backupPath).catch(() => {});
      return true;
    }
    if (bakSnap.isDirectory) {
      const children = await readdir(backupPath).catch(() => null);
      if (children && children.length === 0) {
        await mkdir(targetPath, { mode: bakSnap.mode & 0o777 });
        try {
          await rmdir(backupPath);
          return true;
        } catch {
          // A file was concurrently added to backupPath after readdir; keep backup intact!
          await rmdir(targetPath).catch(() => {});
          return false;
        }
      }
      if (process.platform === "win32") {
        // Windows MoveFileExW refuses to overwrite any existing file or directory when moving a directory.
        await rename(backupPath, targetPath);
        return true;
      }
      // On POSIX, ordinary rename(nonEmptyDir, targetPath) can overwrite a competing empty dir; preserve backup!
      return false;
    }
    return false;
  } catch {
    return false;
  }
}

async function sha256OfFile(path: string): Promise<string | null> {
  let fd: Awaited<ReturnType<typeof open>> | null = null;
  try {
    const flags =
      process.platform !== "win32" && typeof constants.O_NOFOLLOW === "number"
        ? constants.O_RDONLY | constants.O_NOFOLLOW
        : constants.O_RDONLY;
    fd = await open(path, flags);
    const st = await fd.stat();
    if (!st.isFile()) return null;
    const hash = createHash("sha256");
    const buf = Buffer.allocUnsafe(64 * 1024);
    let offset = 0;
    while (true) {
      const { bytesRead } = await fd.read(buf, 0, buf.byteLength, offset);
      if (bytesRead === 0) break;
      hash.update(buf.subarray(0, bytesRead));
      offset += bytesRead;
    }
    return hash.digest("hex");
  } catch {
    return null;
  } finally {
    if (fd) await fd.close().catch(() => {});
  }
}

function sanitizeConflict(conflict: NonNullable<OperationReceipt["conflict"]>): NonNullable<OperationReceipt["conflict"]> {
  return {
    ...conflict,
    message: safeTruncate(conflict.message, 512),
    ...(conflict.affectedNames
      ? { affectedNames: conflict.affectedNames.slice(0, 10).map((n) => safeTruncate(n, 256)) }
      : {}),
  };
}

function sanitizeReceipt(receipt: OperationReceipt): OperationReceipt {
  const sanitized: OperationReceipt = {
    ...receipt,
    ...(receipt.message !== undefined ? { message: safeTruncate(receipt.message, 512) } : {}),
    ...(receipt.conflict ? { conflict: sanitizeConflict(receipt.conflict) } : {}),
    ...(receipt.warnings ? { warnings: receipt.warnings.slice(0, 16).map(sanitizeConflict) } : {}),
  };
  return OperationReceiptSchema.parse(sanitized);
}

function validateJournalRecord(record: JournalRecord): JournalRecord {
  const normalized: JournalRecord = {
    ...record,
    ...(record.receipt ? { receipt: sanitizeReceipt(record.receipt) } : {}),
  };
  return JournalRecordV2Schema.parse(normalized);
}

const BATCH_SCOPES = new Set(["trash.put", "trash.purge", "job.copy", "job.move"]);

/**
 * Version-2 durable write-ahead intent + receipt journal keyed by `(op, requestHash)`.
 * - Verifies private `dataDir` ownership before reading recovery evidence.
 * - Fails closed on non-ENOENT I/O or JSON envelope errors rather than wiping persisted state.
 * - Validates every record individually before persistence and on load (isolating any malformed record).
 * - Preserves durable user data (`stageDisposable: false`) during rollback and uses exclusive rollback.
 * - Persists per-item batch recovery state and transactional in-memory updates.
 */
export class OperationJournal {
  private readonly dataDir: string;
  private readonly filePath: string;
  private readonly lockPath: string;
  readonly workerId: string;
  private readonly mutex = new KeyedMutex();
  private readonly records = new Map<string, JournalRecord>();
  private loadPromise: Promise<void> | null = null;
  private isolatedMalformedRecords = 0;

  constructor(dataDir: string) {
    this.dataDir = dataDir;
    this.filePath = join(dataDir, "operation-journal.json");
    this.lockPath = join(dataDir, ".operation-journal.lock");
    this.workerId = randomCap().slice(0, 16);
    ACTIVE_JOURNAL_WORKERS.add(this.workerId);
  }

  dispose(): void {
    ACTIVE_JOURNAL_WORKERS.delete(this.workerId);
  }

  getIsolatedMalformedCount(): number {
    return this.isolatedMalformedRecords;
  }

  async ensureLoaded(): Promise<void> {
    if (!this.loadPromise) {
      this.loadPromise = this.loadInternal().catch((err) => {
        this.loadPromise = null;
        throw err;
      });
    }
    return this.loadPromise;
  }

  private async reconcileSingleItemEvidence(
    ev: SingleItemEvidence | undefined,
  ): Promise<{ outcome: "failed" | "committed" | "indeterminate"; message: string; warnings: MutationConflict[] }> {
    const warnings: MutationConflict[] = [];

    if (ev?.phase === "committed") {
      return { outcome: "committed", message: "Item was marked committed prior to interruption", warnings };
    }
    if (ev?.phase === "failed") {
      return { outcome: "failed", message: "Item had already failed prior to interruption", warnings };
    }

    // 0. Trash permanent purge item: targetPath lives inside `<dataDir>/trash` with recorded reclaimedBytes.
    //    Distinguishes verified ENOENT (purged) vs still-present (not purged) vs inspection error (indeterminate).
    if (
      ev?.phase === "cleanup" &&
      ev.targetPath &&
      typeof ev.reclaimedBytes === "number" &&
      !ev.backupPath &&
      isPathWithin(resolve(join(this.dataDir, "trash")), resolve(ev.targetPath))
    ) {
      const inspected = await inspectStatSnapshot(ev.targetPath);
      if (inspected.status === "missing") {
        return { outcome: "committed", message: "Verified trash item purged on disk during restart recovery", warnings };
      }
      if (inspected.status === "ok") {
        return { outcome: "failed", message: "Trash item was not purged before interruption; still intact in trash", warnings };
      }
      warnings.push(
        makeConflict({
          code: "partial_cleanup",
          message: `Could not inspect trash purge item during recovery: ${inspected.message}`,
        }),
      );
      return { outcome: "indeterminate", message: warnings[0].message, warnings };
    }

    // 1. Displaced backup reconciliation (covers BOTH pre-rename `backup_planned` AND post-rename!).
    if (ev?.backupPath && ev.targetPath) {
      const bakInspect = await inspectStatSnapshot(ev.backupPath);
      const tgtInspect = await inspectStatSnapshot(ev.targetPath);
      if (bakInspect.status === "error" || tgtInspect.status === "error") {
        const errMsg =
          bakInspect.status === "error"
            ? `Cannot inspect displaced backup (${bakInspect.message})`
            : `Cannot inspect target (${tgtInspect.status === "error" ? tgtInspect.message : "unknown"})`;
        warnings.push(makeConflict({ code: "partial_cleanup", message: errMsg }));
        return { outcome: "indeterminate", message: errMsg, warnings };
      }
      const bakSnap = bakInspect.status === "ok" ? bakInspect.snap : null;
      const tgtSnap = tgtInspect.status === "ok" ? tgtInspect.snap : null;
      const bakOwned = sameIdentity(bakSnap, ev.backupIdentity);

      // Crash happened BEFORE rename(targetPath, backupPath): backup absent and target still has original identity!
      if (!bakSnap && tgtSnap && (ev.phase === "backup_planned" || ev.backupPlanned)) {
        const expectedOrig = ev.backupIdentity ?? ev.priorTargetIdentity;
        if (sameIdentity(tgtSnap, expectedOrig)) {
          const stgClean = await removeDisposableStageIfOwned(ev.stagePath, ev.stageIdentity, ev.stageDisposable, this.dataDir);
          if (stgClean.warning) warnings.push(stgClean.warning);
          return {
            outcome: "failed",
            message: "Interrupted before target displacement; original target untouched",
            warnings,
          };
        }
      }

      if (bakOwned && bakSnap && !tgtSnap) {
        const restored = await restoreBackupExclusive(ev.backupPath, ev.targetPath, bakSnap);
        if (restored) {
          // If an isolated live source was moved to stagePath (`stageDisposable: false`), restore it too!
          if (ev.stageDisposable === false && ev.sourcePath && ev.stagePath && ev.stageIdentity) {
            const srcInspect = await inspectStatSnapshot(ev.sourcePath);
            const stgInspect = await inspectStatSnapshot(ev.stagePath);
            if (srcInspect.status === "missing" && stgInspect.status === "ok" && sameIdentity(stgInspect.snap, ev.stageIdentity)) {
              const srcRestored = await restoreBackupExclusive(ev.stagePath, ev.sourcePath, stgInspect.snap);
              if (!srcRestored) {
                warnings.push(
                  makeConflict({
                    code: "partial_cleanup",
                    message: "Isolated source could not be exclusively restored; preserved on disk",
                  }),
                );
              }
            } else if (srcInspect.status === "error" || stgInspect.status === "error") {
              warnings.push(
                makeConflict({
                  code: "partial_cleanup",
                  message: "Could not verify isolated source state during recovery; preserved on disk",
                }),
              );
            }
          }
          // NEVER delete durable user data (only proven opt-in disposable temps with `stageDisposable === true`)!
          const stgClean = await removeDisposableStageIfOwned(ev.stagePath, ev.stageIdentity, ev.stageDisposable, this.dataDir);
          if (stgClean.warning) warnings.push(stgClean.warning);
          return {
            outcome: warnings.length > 0 ? "indeterminate" : "failed",
            message:
              warnings.length > 0
                ? "Restored displaced target backup, but cleanup or isolated source restoration was incomplete"
                : "Interrupted operation rolled back cleanly from backup after daemon restart",
            warnings,
          };
        }
        return {
          outcome: "indeterminate",
          message: "Interrupted operation could not exclusively restore displaced backup; backup preserved on disk",
          warnings,
        };
      }

      if (bakOwned && tgtSnap) {
        const inPublishOrCleanup = ev.phase === "publishing" || ev.phase === "cleanup";
        // STRICT publication proof: NEVER delete a displaced original based solely on matching SHA-256
        // bytes (a competing editor could have written identical bytes while FilePort never published!).
        // Require the target inode on disk to match the recorded staged object identity!
        const matchedByStageInode =
          inPublishOrCleanup &&
          sameIdentity(tgtSnap, ev.stageIdentity) &&
          (!ev.expectedSha256 || (tgtSnap.isFile && (await sha256OfFile(ev.targetPath)) === ev.expectedSha256));
        if (matchedByStageInode) {
          // Apply & verify intended final POSIX mode BEFORE disposing the backup!
          if (ev.expectedFinalMode !== undefined && process.platform !== "win32" && tgtSnap.isFile) {
            const modeApplied = await applyFinalModeInRecovery(ev.targetPath, tgtSnap, ev.expectedFinalMode);
            if (!modeApplied.ok) {
              warnings.push(
                makeConflict({
                  code: "partial_cleanup",
                  message: modeApplied.reason ?? "Could not finalize file permissions during recovery; backup preserved",
                }),
              );
              return {
                outcome: "indeterminate",
                message: "Published target verified, but final permissions could not be applied; displaced backup preserved",
                warnings,
              };
            }
          }
          const disp = await disposeBackupVerifiedInRecovery(
            ev.backupPath,
            ev.backupIdentity,
            ev.backupKind,
            ev.backupExpectedRev,
          );
          if (!disp.disposed && disp.warning) {
            warnings.push(disp.warning);
          }
          const stgClean = await removeDisposableStageIfOwned(ev.stagePath, ev.stageIdentity, ev.stageDisposable, this.dataDir);
          if (stgClean.warning) warnings.push(stgClean.warning);
          return {
            outcome: disp.disposed && !stgClean.warning ? "committed" : "indeterminate",
            message:
              disp.disposed && !stgClean.warning
                ? "Verified committed target identity on disk during restart recovery"
                : "Committed target verified, but displaced backup or temp cleanup requires inspection",
            warnings,
          };
        }
        warnings.push(
          makeConflict({
            code: "partial_cleanup",
            message:
              "Interrupted operation left both target and backup without matching published inode; backup preserved on disk",
          }),
        );
        return {
          outcome: "indeterminate",
          message: "Interrupted operation left both target and backup without matching published inode; verify target and preserved backup",
          warnings,
        };
      }
    }

    // 2. Crash before publication even started (`phase === "staging"`): requires concrete targetPath proof.
    if (ev?.phase === "staging" && ev.targetPath) {
      const tgtInspect = await inspectStatSnapshot(ev.targetPath);
      if (tgtInspect.status === "error") {
        warnings.push(makeConflict({ code: "partial_cleanup", message: `Cannot inspect target during staging recovery: ${tgtInspect.message}` }));
        return { outcome: "indeterminate", message: warnings[0].message, warnings };
      }
      const tgtSnap = tgtInspect.status === "ok" ? tgtInspect.snap : null;
      const targetUntouched =
        (ev.priorTargetRev === null && tgtSnap === null) ||
        sameIdentity(tgtSnap, ev.priorTargetIdentity);
      if (targetUntouched) {
        // Restore isolated live source if it was moved out of sourcePath prior to publish.
        if (ev.stageDisposable === false && ev.sourcePath && ev.stagePath && ev.stageIdentity) {
          const srcInspect = await inspectStatSnapshot(ev.sourcePath);
          const stgInspect = await inspectStatSnapshot(ev.stagePath);
          if (srcInspect.status === "missing" && stgInspect.status === "ok" && sameIdentity(stgInspect.snap, ev.stageIdentity)) {
            const restored = await restoreBackupExclusive(ev.stagePath, ev.sourcePath, stgInspect.snap);
            if (!restored) {
              return {
                outcome: "indeterminate",
                message: "Interrupted during staging; isolated source preserved on disk",
                warnings,
              };
            }
          }
        }
        const stgClean = await removeDisposableStageIfOwned(ev.stagePath, ev.stageIdentity, ev.stageDisposable, this.dataDir);
        if (stgClean.warning) warnings.push(stgClean.warning);
        return {
          outcome: stgClean.warning ? "indeterminate" : "failed",
          message: stgClean.warning
            ? "Operation interrupted during staging, but temporary stage cleanup failed"
            : "Operation interrupted during staging before publication",
          warnings,
        };
      }
    }

    // 3. Publication/cleanup phase without backup: require proof that target is OUR published object,
    //    NEVER trusting a matching SHA-256 on an already-existing identical file!
    if (ev?.targetPath && (ev.phase === "publishing" || ev.phase === "cleanup")) {
      const tgtInspect = await inspectStatSnapshot(ev.targetPath);
      if (tgtInspect.status === "error") {
        warnings.push(makeConflict({ code: "partial_cleanup", message: `Cannot inspect published target during recovery: ${tgtInspect.message}` }));
        return { outcome: "indeterminate", message: warnings[0].message, warnings };
      }
      const tgtSnap = tgtInspect.status === "ok" ? tgtInspect.snap : null;
      if (tgtSnap) {
        const matchedStageInode =
          sameIdentity(tgtSnap, ev.stageIdentity) &&
          (!ev.expectedSha256 || (tgtSnap.isFile && (await sha256OfFile(ev.targetPath)) === ev.expectedSha256));

        const stageInspect = ev.stagePath ? await inspectStatSnapshot(ev.stagePath) : { status: "missing" as const };
        const stageGone = stageInspect.status === "missing";
        // Only fall back to digest-only absent-prior match for legacy records lacking `stageIdentity`!
        const matchedNewAbsentTarget =
          !matchedStageInode &&
          !ev.stageIdentity &&
          ev.priorTargetRev === null &&
          Boolean(ev.expectedSha256) &&
          tgtSnap.isFile &&
          stageGone &&
          (await sha256OfFile(ev.targetPath)) === ev.expectedSha256;

        if (matchedStageInode || matchedNewAbsentTarget) {
          if (ev.expectedFinalMode !== undefined && process.platform !== "win32" && tgtSnap.isFile) {
            const modeApplied = await applyFinalModeInRecovery(ev.targetPath, tgtSnap, ev.expectedFinalMode);
            if (!modeApplied.ok) {
              warnings.push(
                makeConflict({
                  code: "partial_cleanup",
                  message: modeApplied.reason ?? "Could not finalize file permissions during recovery",
                }),
              );
              return {
                outcome: "indeterminate",
                message: "Published target verified, but final permissions could not be applied during recovery",
                warnings,
              };
            }
          }
          const stgClean = await removeDisposableStageIfOwned(ev.stagePath, ev.stageIdentity, ev.stageDisposable, this.dataDir);
          if (stgClean.warning) warnings.push(stgClean.warning);
          return {
            outcome: stgClean.warning ? "indeterminate" : "committed",
            message: stgClean.warning
              ? "Verified published target, but temporary stage cleanup failed"
              : "Verified published target identity on disk during restart recovery",
            warnings,
          };
        }
      } else if (ev.priorTargetRev === null && ev.stagePath && ev.stageIdentity) {
        const stageInspect = await inspectStatSnapshot(ev.stagePath);
        if (stageInspect.status === "ok" && sameIdentity(stageInspect.snap, ev.stageIdentity)) {
          if (ev.stageDisposable === false && ev.sourcePath) {
            const srcInspect = await inspectStatSnapshot(ev.sourcePath);
            if (srcInspect.status === "missing") {
              const restored = await restoreBackupExclusive(ev.stagePath, ev.sourcePath, stageInspect.snap);
              if (!restored) {
                return {
                  outcome: "indeterminate",
                  message: "Interrupted before publication; isolated source preserved on disk",
                  warnings,
                };
              }
            }
          }
          const stgClean = await removeDisposableStageIfOwned(ev.stagePath, ev.stageIdentity, ev.stageDisposable, this.dataDir);
          if (stgClean.warning) warnings.push(stgClean.warning);
          return {
            outcome: stgClean.warning ? "indeterminate" : "failed",
            message: stgClean.warning
              ? "Interrupted before publication, but disposable stage cleanup failed"
              : "Interrupted before target publication; preserved durable state and cleaned disposable temp",
            warnings,
          };
        }
      }
    }

    return {
      outcome: "indeterminate",
      message: "Operation was interrupted by daemon restart; verify target state before retrying",
      warnings,
    };
  }

  private async reconcileInterruptedRecord(rec: JournalRecord): Promise<JournalRecord> {
    const ev = rec.evidence;
    const nowIso = new Date().toISOString();
    const isBatchRecord = Boolean(ev?.isBatch || ev?.batchItems || BATCH_SCOPES.has(rec.scope));

    if (isBatchRecord) {
      const items = ev?.batchItems ?? [];
      if (items.length === 0) {
        return validateJournalRecord({
          ...rec,
          state: "settled",
          receipt: {
            op: rec.op,
            status: "indeterminate",
            message: "Batch operation was interrupted before per-item settlement; verify affected entries",
            committedAt: nowIso,
          },
        });
      }

      let failedCount = 0;
      let committedCount = 0;
      let indeterminateCount = 0;
      const warnings: MutationConflict[] = [];
      const committedItems: SingleItemEvidence[] = [];
      for (const item of items) {
        const res = await this.reconcileSingleItemEvidence(item);
        warnings.push(...res.warnings);
        if (res.outcome === "committed") {
          committedCount += 1;
          committedItems.push(item);
        } else if (res.outcome === "failed") {
          failedCount += 1;
        } else {
          indeterminateCount += 1;
        }
      }

      const planned = ev?.plannedItemCount;
      let status: OperationReceipt["status"] = "indeterminate";
      let message = `Batch operation interrupted (${committedCount} committed, ${failedCount} rolled back, ${indeterminateCount} indeterminate)`;
      let reconstructedResultData: JournalResultData | undefined = rec.resultData;

      if (indeterminateCount === 0 && committedCount === 0 && planned !== undefined && failedCount === planned) {
        status = "failed";
        message = "Interrupted batch operation had no committed items";
      } else if (
        indeterminateCount === 0 &&
        failedCount === 0 &&
        warnings.length === 0 &&
        planned !== undefined &&
        committedCount === planned
      ) {
        // Reconstruct typed batch resultData strictly from persisted per-item metadata; if any
        // required metadata is missing, remain indeterminate instead of settling without typed replay data!
        if (rec.scope === "trash.put") {
          const trashed = committedItems.map((i) => i.trashItem).filter((t): t is NonNullable<typeof t> => Boolean(t));
          if (trashed.length === committedItems.length) {
            status = "committed";
            message = "Verified all planned trash items committed during restart recovery";
            reconstructedResultData = { ...rec.resultData, trashPut: { trashed, conflicts: [] } };
          }
        } else if (rec.scope === "trash.purge") {
          const hasAllBytes = committedItems.every((i) => typeof i.reclaimedBytes === "number");
          if (hasAllBytes) {
            const reclaimedBytes = committedItems.reduce((sum, i) => sum + (i.reclaimedBytes ?? 0), 0);
            status = "committed";
            message = "Verified all planned trash purge items committed during restart recovery";
            reconstructedResultData = { ...rec.resultData, trashPurge: { purgedCount: committedCount, reclaimedBytes } };
          }
        } else if (rec.scope === "job.copy" || rec.scope === "job.move") {
          const paths = committedItems
            .map((i) => i.publishedPath ?? i.targetPath)
            .filter((p): p is string => Boolean(p));
          if (paths.length === committedItems.length) {
            status = "committed";
            message = "Verified all planned batch items committed during restart recovery";
            reconstructedResultData = { ...rec.resultData, jobResult: { committedPaths: paths, conflicts: [] } };
          }
        }
      } else if (committedCount > 0) {
        // Carry partial applied batch outcomes faithfully through replay alongside indeterminate status!
        if (rec.scope === "trash.put") {
          const trashed = committedItems.map((i) => i.trashItem).filter((t): t is NonNullable<typeof t> => Boolean(t));
          if (trashed.length > 0) {
            reconstructedResultData = {
              ...rec.resultData,
              trashPut: {
                trashed,
                conflicts: warnings.length > 0 ? warnings.slice(0, 16) : [makeConflict({ code: "partial_cleanup", message })],
              },
            };
          }
        } else if (rec.scope === "trash.purge") {
          const reclaimedBytes = committedItems.reduce((sum, i) => sum + (i.reclaimedBytes ?? 0), 0);
          reconstructedResultData = {
            ...rec.resultData,
            trashPurge: {
              purgedCount: committedCount,
              reclaimedBytes,
              hasMore: failedCount > 0 || indeterminateCount > 0,
              remainingCount: failedCount + indeterminateCount,
            },
          };
        } else if (rec.scope === "job.copy" || rec.scope === "job.move") {
          const paths = committedItems
            .map((i) => i.publishedPath ?? i.targetPath)
            .filter((p): p is string => Boolean(p));
          if (paths.length > 0) {
            reconstructedResultData = {
              ...rec.resultData,
              jobResult: {
                committedPaths: paths,
                conflicts: warnings.length > 0 ? warnings.slice(0, 16) : [makeConflict({ code: "partial_cleanup", message })],
              },
            };
          }
        }
      }

      return validateJournalRecord({
        ...rec,
        state: "settled",
        ...(reconstructedResultData ? { resultData: reconstructedResultData } : {}),
        receipt: {
          op: rec.op,
          status,
          message,
          ...(warnings.length > 0 ? { warnings: warnings.slice(0, 16) } : {}),
          committedAt: nowIso,
        },
      });
    }

    const single = await this.reconcileSingleItemEvidence(ev);
    let reconstructedSingleResult = rec.resultData;
    if (single.outcome === "committed" && rec.scope === "trash.restore" && ev?.targetPath) {
      reconstructedSingleResult = {
        ...rec.resultData,
        trashRestore: {
          restoredPath: ev.publishedPath ?? ev.targetPath,
          ...(single.warnings.length > 0 ? { warnings: single.warnings.slice(0, 16) } : {}),
        },
      };
    } else if (single.outcome === "committed" && rec.scope === "upload" && ev?.targetPath && ev.expectedSha256) {
      const pubPath = ev.publishedPath ?? ev.targetPath;
      const st = await readStatSnapshot(pubPath);
      if (st?.isFile) {
        reconstructedSingleResult = {
          ...rec.resultData,
          uploadDigest: {
            size: Number(st.size),
            sha256: ev.expectedSha256,
            publishedPath: pubPath,
          },
        };
      }
    }
    return validateJournalRecord({
      ...rec,
      state: "settled",
      ...(reconstructedSingleResult ? { resultData: reconstructedSingleResult } : {}),
      ...(ev ? { evidence: { ...ev, ...(single.outcome === "committed" && ev.targetPath ? { publishedPath: ev.publishedPath ?? ev.targetPath } : {}) } } : {}),
      receipt: {
        op: rec.op,
        status: single.outcome,
        message: single.message,
        ...(single.warnings.length > 0 ? { warnings: single.warnings.slice(0, 16) } : {}),
        committedAt: nowIso,
      },
    });
  }

  private async readRecordsFromDiskUnlocked(): Promise<{
    records: Map<string, JournalRecord>;
    legacyUpgrade: boolean;
    malformedCount: number;
  }> {
    const raw = await readPrivateJson<unknown>(this.filePath);
    const loaded = new Map<string, JournalRecord>();
    if (raw === null) {
      return { records: loaded, legacyUpgrade: false, malformedCount: 0 };
    }
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("Persisted operation-journal.json has invalid envelope; refusing to overwrite");
    }
    const envelope = raw as { version?: unknown; records?: unknown };
    if ((envelope.version !== 2 && envelope.version !== 1) || !Array.isArray(envelope.records)) {
      throw new Error("Persisted operation-journal.json has unsupported version or records list");
    }
    let malformedCount = 0;
    for (const item of envelope.records) {
      if (envelope.version === 2) {
        const parsed = JournalRecordV2Schema.safeParse(item);
        if (parsed.success) {
          loaded.set(parsed.data.op, parsed.data);
        } else {
          malformedCount += 1;
        }
      } else {
        const parsed = JournalRecordLegacyV1Schema.safeParse(item);
        if (parsed.success) {
          const r = parsed.data;
          loaded.set(r.op, {
            op: r.op,
            scope: r.scope ?? "legacy",
            requestHash: r.requestHash,
            state: r.state ?? (r.receipt ? "settled" : "in_flight"),
            receipt: r.receipt,
            recordedAtMs: r.recordedAtMs,
          });
        } else {
          malformedCount += 1;
        }
      }
    }
    return { records: loaded, legacyUpgrade: envelope.version === 1, malformedCount };
  }

  private async loadInternal(): Promise<void> {
    // Establish private-store trust BEFORE reading or acting on recovery evidence!
    await ensurePrivateDir(this.dataDir);
    // Serialize startup recovery & merge across live workers/processes using an exclusive lockfile!
    await withPrivateFileLock(this.lockPath, this.workerId, ACTIVE_JOURNAL_WORKERS, async () => {
      const { records: diskMap, legacyUpgrade, malformedCount } = await this.readRecordsFromDiskUnlocked();
      this.isolatedMalformedRecords += malformedCount;
      let dirty = legacyUpgrade || malformedCount > 0;

      const cutoff = Date.now() - RECORD_TTL_MS;
      const merged = new Map<string, JournalRecord>();
      for (const rec of diskMap.values()) {
        if (rec.recordedAtMs < cutoff && rec.state === "settled") {
          dirty = true;
          continue;
        }
        if (rec.state === "in_flight") {
          // NEVER reconcile another live worker's active `in_flight` operation!
          if (isRecordOwnerAlive(rec)) {
            merged.set(rec.op, rec);
            continue;
          }
          const reconciled = await this.reconcileInterruptedRecord(rec);
          merged.set(reconciled.op, reconciled);
          dirty = true;
        } else {
          merged.set(rec.op, rec);
        }
      }
      if (dirty) {
        const serialized = [...merged.values()].map((rec) => validateJournalRecord(rec));
        await writePrivateJsonAtomic(this.filePath, {
          version: 2 as const,
          records: serialized,
        });
      }
      this.records.clear();
      for (const [k, v] of merged) {
        this.records.set(k, v);
      }
    });
  }

  private async refreshRecordIfNeeded(op: string): Promise<JournalRecord | undefined> {
    const local = this.records.get(op);
    if (local && local.state === "settled") return local;
    try {
      const { records: diskMap } = await this.readRecordsFromDiskUnlocked();
      const fresh = diskMap.get(op);
      if (fresh) {
        this.records.set(op, fresh);
        return fresh;
      }
    } catch {
      // Fall back to in-memory cache if read fails transiently.
    }
    return local;
  }

  hashRequest(scope: string, payload: unknown): string {
    return canonicalRequestHash(scope, payload);
  }

  async lookup(op: string, expectedRequestHash?: string): Promise<OperationReceipt | null> {
    const found = await this.lookupRecord(op, expectedRequestHash);
    return found ? found.receipt : null;
  }

  /**
   * Workspace-scoped status lookup for `op.status`.
   * Rejects cross-workspace disclosures and reports `status: "pending"` while an operation
   * continues running on the host after exceeding the initial RPC soft deadline.
   */
  async lookupStatusForWorkspace(
    op: string,
    ownerWorkspaceRoot: string,
  ): Promise<{
    inProgress: boolean;
    receipt: OperationReceipt;
    resultData?: JournalResultData;
    targetPath?: string;
  } | null> {
    await this.ensureLoaded();
    const record = await this.refreshRecordIfNeeded(op);
    if (!record) return null;
    if (!record.ownerWorkspaceRoot || record.ownerWorkspaceRoot !== ownerWorkspaceRoot) {
      return null;
    }
    const targetPath =
      record.resultData?.uploadDigest?.publishedPath ??
      record.resultData?.trashRestore?.restoredPath ??
      record.evidence?.publishedPath ??
      record.evidence?.targetPath;
    if (record.state === "in_flight") {
      return {
        inProgress: true,
        receipt: sanitizeReceipt({
          op: record.op,
          status: "pending",
          message: "Operation is still in progress on host",
          committedAt: new Date(record.recordedAtMs).toISOString(),
        }),
        resultData: record.resultData,
        targetPath,
      };
    }
    if (!record.receipt) return null;
    return {
      inProgress: false,
      receipt: record.receipt,
      resultData: record.resultData,
      targetPath,
    };
  }

  async lookupRecord(
    op: string,
    expectedRequestHash?: string,
  ): Promise<{ receipt: OperationReceipt; resultData?: JournalResultData } | null> {
    await this.ensureLoaded();
    const record = await this.refreshRecordIfNeeded(op);
    if (!record) return null;
    if (expectedRequestHash && record.requestHash !== expectedRequestHash) {
      throw new Error(`Operation ID ${op} was already used with a different request payload`);
    }
    if (record.state === "in_flight") {
      throw new Error(`Operation ${op} is currently in progress`);
    }
    if (!record.receipt) return null;
    return { receipt: record.receipt, resultData: record.resultData };
  }

  /**
   * Looks up a settled operation by `(op, expectedScope)` even when source capabilities have
   * already been consumed by successful move/trash completion. Validates `expectedRawRequestHash`
   * when supplied so a different request of the same length can never replay an unrelated op!
   */
  async lookupSettledByOp(
    op: string,
    expectedScope: string,
    expectedRawRequestHash?: string,
  ): Promise<{
    requestHash: string;
    rawRequestHash?: string;
    receipt: OperationReceipt;
    resultData?: JournalResultData;
  } | null> {
    await this.ensureLoaded();
    const record = await this.refreshRecordIfNeeded(op);
    if (!record || record.state !== "settled" || !record.receipt) return null;
    if (record.scope !== expectedScope) {
      throw new Error(`Operation ID ${op} was already used for a different operation (${record.scope})`);
    }
    if (expectedRawRequestHash) {
      if (!record.rawRequestHash || record.rawRequestHash !== expectedRawRequestHash) {
        throw new Error(`Operation ID ${op} was already used with different request arguments`);
      }
    }
    return {
      requestHash: record.requestHash,
      rawRequestHash: record.rawRequestHash,
      receipt: record.receipt,
      resultData: record.resultData,
    };
  }

  private buildPrunedCopy(base: Map<string, JournalRecord>): Map<string, JournalRecord> {
    const next = new Map(base);
    const cutoff = Date.now() - RECORD_TTL_MS;
    for (const [op, rec] of next) {
      if (rec.recordedAtMs < cutoff && rec.state === "settled") {
        next.delete(op);
      }
    }
    if (next.size > MAX_RECORDS) {
      const settled = [...next.values()]
        .filter((r) => r.state === "settled")
        .sort((a, b) => a.recordedAtMs - b.recordedAtMs);
      for (const extra of settled.slice(0, Math.max(0, next.size - MAX_RECORDS))) {
        next.delete(extra.op);
      }
    }
    return next;
  }

  /**
   * Transactional cross-worker read-modify-write update under exclusive lockfile so concurrent
   * workers sharing a dataDir NEVER overwrite each other's receipts or live `in_flight` intents!
   */
  private async commitRecordTransactional(record: JournalRecord, shouldPrune = false): Promise<void> {
    const validated = validateJournalRecord(record);
    await this.mutex.run("persist", async () => {
      await withPrivateFileLock(this.lockPath, this.workerId, ACTIVE_JOURNAL_WORKERS, async () => {
        const { records: diskMap } = await this.readRecordsFromDiskUnlocked();
        const candidate = new Map(diskMap);
        candidate.set(validated.op, validated);
        const finalMap = shouldPrune ? this.buildPrunedCopy(candidate) : candidate;
        const serialized = [...finalMap.values()].map((rec) => validateJournalRecord(rec));
        await writePrivateJsonAtomic(this.filePath, {
          version: 2 as const,
          records: serialized,
        });
        this.records.clear();
        for (const [k, v] of finalMap) {
          this.records.set(k, v);
        }
      });
    });
  }

  async executeIdempotent(
    op: string,
    scope: string,
    payload: unknown,
    runner: (
      updateEvidence: (evidence: RecoveryEvidence) => Promise<void>,
      markPublished: (publishedPath?: string) => void,
    ) => Promise<OperationReceipt>,
    initialEvidence?: RecoveryEvidence,
    options?: { ownerWorkspaceRoot?: string; rawRequestHash?: string },
  ): Promise<OperationReceipt> {
    const requestHash = this.hashRequest(scope, payload);
    return this.mutex.run(`op:${op}`, async () => {
      await this.ensureLoaded();
      const existing = await this.refreshRecordIfNeeded(op);
      if (existing) {
        if (existing.requestHash !== requestHash) {
          throw new Error(`Operation ID ${op} was already used with a different request payload`);
        }
        if (existing.state === "settled" && existing.receipt) {
          return existing.receipt;
        }
        throw new Error(`Operation ${op} is already in progress`);
      }

      const inFlight = validateJournalRecord({
        op,
        scope,
        requestHash,
        ...(options?.rawRequestHash ? { rawRequestHash: options.rawRequestHash } : {}),
        ...(options?.ownerWorkspaceRoot ? { ownerWorkspaceRoot: options.ownerWorkspaceRoot } : {}),
        ownerPid: process.pid,
        ownerWorkerId: this.workerId,
        state: "in_flight",
        evidence: initialEvidence,
        recordedAtMs: Date.now(),
      });
      await this.commitRecordTransactional(inFlight, false);

      let filesystemPublished = false;
      let publishedPathRecorded: string | undefined;
      const markPublished = (pubPath?: string) => {
        filesystemPublished = true;
        if (pubPath) publishedPathRecorded = pubPath;
      };

      const updateEvidence = async (evidence: RecoveryEvidence) => {
        const cur = this.records.get(op);
        if (!cur || cur.state !== "in_flight") return;
        const next = validateJournalRecord({
          ...cur,
          evidence: { ...cur.evidence, ...evidence },
        });
        await this.commitRecordTransactional(next, false);
      };

      let rawReceipt: OperationReceipt;
      try {
        rawReceipt = await runner(updateEvidence, markPublished);
      } catch (error) {
        const cur = this.records.get(op);
        let unrestoredBackupOnDisk = false;
        if (!filesystemPublished && cur?.evidence?.backupPath) {
          const bakSnap = await readStatSnapshot(cur.evidence.backupPath);
          if (bakSnap && (!cur.evidence.backupIdentity || sameIdentity(bakSnap, cur.evidence.backupIdentity))) {
            unrestoredBackupOnDisk = true;
          }
        }
        if (filesystemPublished || unrestoredBackupOnDisk) {
          // NEVER overwrite recovery evidence with a `failed` receipt after filesystem publication
          // OR while a displaced backup still resides unrestored on disk!
          const indeterminateReceipt = sanitizeReceipt({
            op,
            status: "indeterminate",
            message: filesystemPublished
              ? `Post-publication error (filesystem mutation already applied): ${
                  error instanceof Error ? error.message : String(error)
                }`
              : `Operation failed while displaced backup remains on disk: ${
                  error instanceof Error ? error.message : String(error)
                }`,
            committedAt: new Date().toISOString(),
          });
          const settledIndeterminate = validateJournalRecord({
            op,
            scope,
            requestHash,
            ...(cur?.rawRequestHash ? { rawRequestHash: cur.rawRequestHash } : {}),
            ...(cur?.ownerWorkspaceRoot ? { ownerWorkspaceRoot: cur.ownerWorkspaceRoot } : {}),
            state: "settled",
            evidence: {
              ...cur?.evidence,
              ...(publishedPathRecorded ? { publishedPath: publishedPathRecorded } : {}),
            },
            receipt: indeterminateReceipt,
            recordedAtMs: Date.now(),
          });
          await this.commitRecordTransactional(settledIndeterminate, true).catch(() => {});
          return indeterminateReceipt;
        }
        const failedReceipt = sanitizeReceipt({
          op,
          status: "failed",
          message: error instanceof Error ? error.message : String(error),
          committedAt: new Date().toISOString(),
        });
        const settled = validateJournalRecord({
          op,
          scope,
          requestHash,
          ...(cur?.rawRequestHash ? { rawRequestHash: cur.rawRequestHash } : {}),
          ...(cur?.ownerWorkspaceRoot ? { ownerWorkspaceRoot: cur.ownerWorkspaceRoot } : {}),
          state: "settled",
          receipt: failedReceipt,
          recordedAtMs: Date.now(),
        });
        await this.commitRecordTransactional(settled, true).catch(() => {});
        throw error;
      }

      // Separate settlement persistence from mutation execution: if journal persistence fails AFTER
      // runner succeeded, NEVER catch and overwrite the record with `state: "failed"`!
      const receipt = sanitizeReceipt(rawReceipt);
      const cur = this.records.get(op);
      const settled = validateJournalRecord({
        op,
        scope,
        requestHash,
        ...(cur?.rawRequestHash ? { rawRequestHash: cur.rawRequestHash } : {}),
        ...(cur?.ownerWorkspaceRoot ? { ownerWorkspaceRoot: cur.ownerWorkspaceRoot } : {}),
        state: "settled",
        ...(publishedPathRecorded || cur?.evidence
          ? {
              evidence: {
                ...cur?.evidence,
                ...(publishedPathRecorded ? { publishedPath: publishedPathRecorded } : {}),
              },
            }
          : {}),
        receipt,
        recordedAtMs: Date.now(),
      });
      try {
        await this.commitRecordTransactional(settled, true);
        return receipt;
      } catch (persistError) {
        // Leave the in-flight recovery evidence intact on disk and surface an indeterminate receipt.
        return sanitizeReceipt({
          ...receipt,
          status: "indeterminate",
          message: `Operation completed on disk, but journal settlement failed: ${
            persistError instanceof Error ? persistError.message : String(persistError)
          }`,
        });
      }
    });
  }

  /**
   * Serializes write-ahead intent admission per `op` ID.
   * Persists before activating in memory so failed writes never strand an in-flight intent.
   */
  async beginIntent(
    op: string,
    scope: string,
    requestHash: string,
    evidence?: RecoveryEvidence,
    options?: { ownerWorkspaceRoot?: string; rawRequestHash?: string },
  ): Promise<{ alreadySettled: OperationReceipt | null; resultData?: JournalResultData }> {
    return this.mutex.run(`op:${op}`, async () => {
      await this.ensureLoaded();
      const existing = await this.refreshRecordIfNeeded(op);
      if (existing) {
        if (existing.requestHash !== requestHash) {
          throw new Error(`Operation ID ${op} was already used with a different request payload`);
        }
        if (existing.state === "settled" && existing.receipt) {
          return { alreadySettled: existing.receipt, resultData: existing.resultData };
        }
        throw new Error(`Operation ${op} is already in progress`);
      }
      const inFlight = validateJournalRecord({
        op,
        scope,
        requestHash,
        ...(options?.rawRequestHash ? { rawRequestHash: options.rawRequestHash } : {}),
        ...(options?.ownerWorkspaceRoot ? { ownerWorkspaceRoot: options.ownerWorkspaceRoot } : {}),
        ownerPid: process.pid,
        ownerWorkerId: this.workerId,
        state: "in_flight",
        evidence,
        recordedAtMs: Date.now(),
      });
      await this.commitRecordTransactional(inFlight, false);
      return { alreadySettled: null };
    });
  }

  async updateIntentEvidence(op: string, evidence: RecoveryEvidence): Promise<void> {
    await this.mutex.run(`op:${op}`, async () => {
      await this.ensureLoaded();
      const existing = this.records.get(op);
      if (!existing || existing.state !== "in_flight") return;
      const next = validateJournalRecord({
        ...existing,
        evidence: { ...existing.evidence, ...evidence },
      });
      await this.commitRecordTransactional(next, false);
    });
  }

  /** Upserts a per-item recovery entry inside a batch operation's durable evidence array. */
  async upsertBatchItemEvidence(op: string, item: SingleItemEvidence & { itemKey: string }): Promise<void> {
    await this.upsertBatchItemsEvidence(op, [item]);
  }

  /** Atomically upserts multiple per-item recovery entries in a single journal flush. */
  async upsertBatchItemsEvidence(
    op: string,
    items: Array<SingleItemEvidence & { itemKey: string }>,
  ): Promise<void> {
    if (items.length === 0) return;
    await this.mutex.run(`op:${op}`, async () => {
      await this.ensureLoaded();
      const existing = this.records.get(op);
      if (!existing || existing.state !== "in_flight") return;
      const prevItems = [...(existing.evidence?.batchItems ?? [])];
      const byKey = new Map<string, number>();
      for (let i = 0; i < prevItems.length; i += 1) {
        const k = prevItems[i].itemKey;
        if (k) byKey.set(k, i);
      }
      for (const item of items) {
        const idx = byKey.get(item.itemKey);
        if (idx !== undefined) {
          prevItems[idx] = { ...prevItems[idx], ...item };
        } else {
          byKey.set(item.itemKey, prevItems.length);
          prevItems.push(item);
        }
      }
      const next = validateJournalRecord({
        ...existing,
        evidence: {
          ...existing.evidence,
          isBatch: true,
          batchItems: prevItems,
        },
      });
      await this.commitRecordTransactional(next, false);
    });
  }

  async recordSettled(
    op: string,
    scope: string,
    requestHash: string,
    receipt: OperationReceipt,
    resultData?: JournalResultData,
    options?: { ownerWorkspaceRoot?: string; rawRequestHash?: string; preserveEvidence?: boolean },
  ): Promise<void> {
    await this.mutex.run(`op:${op}`, async () => {
      await this.ensureLoaded();
      const existing = this.records.get(op);
      if (existing && existing.requestHash !== requestHash) {
        throw new Error(`Operation ID ${op} was already used with a different request payload`);
      }
      const ownerWorkspaceRoot = options?.ownerWorkspaceRoot ?? existing?.ownerWorkspaceRoot;
      const rawRequestHash = options?.rawRequestHash ?? existing?.rawRequestHash;
      const settled = validateJournalRecord({
        op,
        scope,
        requestHash,
        ...(rawRequestHash ? { rawRequestHash } : {}),
        ...(ownerWorkspaceRoot ? { ownerWorkspaceRoot } : {}),
        state: "settled",
        ...(options?.preserveEvidence && existing?.evidence ? { evidence: existing.evidence } : {}),
        receipt: sanitizeReceipt(receipt),
        ...(resultData ? { resultData } : {}),
        recordedAtMs: Date.now(),
      });
      await this.commitRecordTransactional(settled, true);
    });
  }
}
