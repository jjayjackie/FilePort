import { createHash } from "node:crypto";
import { link, lstat, open, rename, rm, unlink } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import {
  MutationConflictSchema,
  OperationReceiptSchema,
  PathStringSchema,
  TrashItemSchema,
  type OperationReceipt,
} from "../shared/schemas";
import {
  canonicalRequestHash,
  ensurePrivateDir,
  KeyedMutex,
  readPrivateJson,
  safeTruncate,
  writePrivateJsonAtomic,
} from "./storage";

export const ObjectIdentitySchema = z.strictObject({
  dev: z.string().min(1).max(64),
  ino: z.string().min(1).max(64),
});
export type ObjectIdentity = z.infer<typeof ObjectIdentitySchema>;

export const SingleItemEvidenceSchema = z.strictObject({
  itemKey: z.string().min(1).max(256).optional(),
  phase: z.enum(["staging", "backup_created", "publishing", "cleanup", "committed", "failed"]).optional(),
  targetPath: z.string().max(4096).optional(),
  expectedSha256: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  /** Target revision before publication, or `null` if target was confirmed absent prior to publication. */
  priorTargetRev: z.string().max(256).nullable().optional(),
  priorTargetIdentity: ObjectIdentitySchema.optional(),
  backupPath: z.string().max(4096).optional(),
  backupIdentity: ObjectIdentitySchema.optional(),
  stagePath: z.string().max(4096).optional(),
  stageIdentity: ObjectIdentitySchema.optional(),
  /**
   * True ONLY for disposable operation temp files/dirs that recovery may safely unlink on rollback.
   * MUST be `false` for durable user data (such as a recoverable Trash payload or live move source)!
   */
  stageDisposable: z.boolean().optional(),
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
  isFile: boolean;
  isDirectory: boolean;
  isSymbolicLink: boolean;
}

export async function readObjectIdentity(targetPath: string): Promise<ObjectIdentity | undefined> {
  try {
    const st = await lstat(targetPath, { bigint: true });
    return { dev: String(st.dev), ino: String(st.ino) };
  } catch {
    return undefined;
  }
}

async function readStatSnapshot(targetPath: string): Promise<StatSnapshot | null> {
  try {
    const st = await lstat(targetPath, { bigint: true });
    return {
      dev: String(st.dev),
      ino: String(st.ino),
      isFile: st.isFile(),
      isDirectory: st.isDirectory(),
      isSymbolicLink: st.isSymbolicLink(),
    };
  } catch {
    return null;
  }
}

function sameIdentity(a: { dev: string; ino: string } | null | undefined, b: ObjectIdentity | undefined): boolean {
  return Boolean(a && b && a.dev === b.dev && a.ino === b.ino);
}

async function removeIfOwned(
  targetPath: string | undefined,
  expectedIdentity: ObjectIdentity | undefined,
  disposable = true,
): Promise<void> {
  if (!disposable || !targetPath || !expectedIdentity) return;
  const current = await readStatSnapshot(targetPath);
  if (!sameIdentity(current, expectedIdentity)) return;
  await rm(targetPath, { recursive: Boolean(current?.isDirectory), force: true }).catch(() => {});
}

/**
 * Restores a displaced backup into `targetPath` exclusively without clobbering any target
 * that reappeared during crash recovery. For regular files, uses OS-atomic `link` + `unlink`.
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
    const existingTarget = await readStatSnapshot(targetPath);
    if (existingTarget) {
      return false;
    }
    await rename(backupPath, targetPath);
    return true;
  } catch {
    return false;
  }
}

async function sha256OfFile(path: string): Promise<string | null> {
  let fd: Awaited<ReturnType<typeof open>> | null = null;
  try {
    const st = await lstat(path);
    if (!st.isFile()) return null;
    fd = await open(path, "r");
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
  private readonly mutex = new KeyedMutex();
  private readonly records = new Map<string, JournalRecord>();
  private loadPromise: Promise<void> | null = null;
  private isolatedMalformedRecords = 0;

  constructor(dataDir: string) {
    this.dataDir = dataDir;
    this.filePath = join(dataDir, "operation-journal.json");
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
  ): Promise<{ outcome: "failed" | "committed" | "indeterminate"; message: string }> {
    const disposable = ev?.stageDisposable !== false;

    if (ev?.phase === "committed") {
      return { outcome: "committed", message: "Item was marked committed prior to interruption" };
    }
    if (ev?.phase === "failed") {
      return { outcome: "failed", message: "Item had already failed prior to interruption" };
    }

    // 1. Displaced backup reconciliation (requires recorded backupIdentity to confirm ownership!).
    if (ev?.backupPath && ev.targetPath) {
      const bakSnap = await readStatSnapshot(ev.backupPath);
      const tgtSnap = await readStatSnapshot(ev.targetPath);
      const bakOwned = sameIdentity(bakSnap, ev.backupIdentity);

      if (bakOwned && bakSnap && !tgtSnap) {
        const restored = await restoreBackupExclusive(ev.backupPath, ev.targetPath, bakSnap);
        if (restored) {
          // NEVER delete durable user data (e.g. recoverable Trash payload when stageDisposable === false)!
          await removeIfOwned(ev.stagePath, ev.stageIdentity, disposable);
          return {
            outcome: "failed",
            message: "Interrupted operation rolled back cleanly from backup after daemon restart",
          };
        }
        return {
          outcome: "indeterminate",
          message: "Interrupted operation could not exclusively restore displaced backup; backup preserved on disk",
        };
      }

      if (bakOwned && tgtSnap) {
        const inPublishOrCleanup = ev.phase === "publishing" || ev.phase === "cleanup";
        const matchedByStageInode = inPublishOrCleanup && sameIdentity(tgtSnap, ev.stageIdentity);
        let matchedByNewDigest = false;
        if (
          !matchedByStageInode &&
          inPublishOrCleanup &&
          ev.expectedSha256 &&
          tgtSnap.isFile &&
          (ev.priorTargetIdentity ? !sameIdentity(tgtSnap, ev.priorTargetIdentity) : ev.priorTargetRev === null)
        ) {
          matchedByNewDigest = (await sha256OfFile(ev.targetPath)) === ev.expectedSha256;
        }
        if (matchedByStageInode || matchedByNewDigest) {
          await removeIfOwned(ev.backupPath, ev.backupIdentity, true);
          await removeIfOwned(ev.stagePath, ev.stageIdentity, disposable);
          return {
            outcome: "committed",
            message: "Verified committed target identity on disk during restart recovery",
          };
        }
        return {
          outcome: "indeterminate",
          message: "Interrupted operation left both target and backup; verify target and preserved backup",
        };
      }
    }

    // 2. Crash before publication even started (`phase === "staging"`): requires concrete targetPath proof.
    if (ev?.phase === "staging" && ev.targetPath) {
      const tgtSnap = await readStatSnapshot(ev.targetPath);
      const targetUntouched =
        (ev.priorTargetRev === null && tgtSnap === null) ||
        sameIdentity(tgtSnap, ev.priorTargetIdentity);
      if (targetUntouched) {
        await removeIfOwned(ev.stagePath, ev.stageIdentity, disposable);
        return {
          outcome: "failed",
          message: "Operation interrupted during staging before publication",
        };
      }
    }

    // 3. Publication/cleanup phase without backup: require proof that target is OUR published object,
    //    NEVER trusting a matching SHA-256 on an already-existing identical file!
    if (ev?.targetPath && (ev.phase === "publishing" || ev.phase === "cleanup")) {
      const tgtSnap = await readStatSnapshot(ev.targetPath);
      if (tgtSnap) {
        const matchedStageInode =
          sameIdentity(tgtSnap, ev.stageIdentity) &&
          (!ev.expectedSha256 || (tgtSnap.isFile && (await sha256OfFile(ev.targetPath)) === ev.expectedSha256));

        const stageGone = !ev.stagePath || (await readStatSnapshot(ev.stagePath)) === null;
        const matchedNewAbsentTarget =
          !matchedStageInode &&
          ev.priorTargetRev === null &&
          Boolean(ev.expectedSha256) &&
          tgtSnap.isFile &&
          stageGone &&
          (await sha256OfFile(ev.targetPath)) === ev.expectedSha256;

        if (matchedStageInode || matchedNewAbsentTarget) {
          await removeIfOwned(ev.stagePath, ev.stageIdentity, disposable);
          return {
            outcome: "committed",
            message: "Verified published target identity on disk during restart recovery",
          };
        }
      } else if (ev.priorTargetRev === null && ev.stagePath && ev.stageIdentity) {
        const stageSnap = await readStatSnapshot(ev.stagePath);
        if (sameIdentity(stageSnap, ev.stageIdentity)) {
          await removeIfOwned(ev.stagePath, ev.stageIdentity, disposable);
          return {
            outcome: "failed",
            message: "Interrupted before target publication; preserved durable state and cleaned disposable temp",
          };
        }
      }
    }

    return {
      outcome: "indeterminate",
      message: "Operation was interrupted by daemon restart; verify target state before retrying",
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
      for (const item of items) {
        const res = await this.reconcileSingleItemEvidence(item);
        if (res.outcome === "committed") committedCount += 1;
        else if (res.outcome === "failed") failedCount += 1;
        else indeterminateCount += 1;
      }

      const planned = ev?.plannedItemCount;
      let status: OperationReceipt["status"] = "indeterminate";
      let message = `Batch operation interrupted (${committedCount} committed, ${failedCount} rolled back, ${indeterminateCount} indeterminate)`;
      if (indeterminateCount === 0 && committedCount === 0 && planned !== undefined && failedCount === planned) {
        status = "failed";
        message = "Interrupted batch operation had no committed items";
      } else if (indeterminateCount === 0 && failedCount === 0 && planned !== undefined && committedCount === planned) {
        status = "committed";
        message = "Verified all planned batch items committed during restart recovery";
      }

      return validateJournalRecord({
        ...rec,
        state: "settled",
        receipt: {
          op: rec.op,
          status,
          message,
          committedAt: nowIso,
        },
      });
    }

    const single = await this.reconcileSingleItemEvidence(ev);
    return validateJournalRecord({
      ...rec,
      state: "settled",
      receipt: {
        op: rec.op,
        status: single.outcome,
        message: single.message,
        committedAt: nowIso,
      },
    });
  }

  private async loadInternal(): Promise<void> {
    // Establish private-store trust BEFORE reading or acting on recovery evidence!
    await ensurePrivateDir(this.dataDir);
    // Propagate I/O or JSON syntax failures (readPrivateJson returns null ONLY for ENOENT).
    const raw = await readPrivateJson<unknown>(this.filePath);
    if (raw === null) return;

    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("Persisted operation-journal.json has invalid envelope; refusing to overwrite");
    }
    const envelope = raw as { version?: unknown; records?: unknown };
    if ((envelope.version !== 2 && envelope.version !== 1) || !Array.isArray(envelope.records)) {
      throw new Error("Persisted operation-journal.json has unsupported version or records list");
    }

    const loadedRecords: JournalRecord[] = [];
    let dirty = envelope.version === 1;

    for (const item of envelope.records) {
      if (envelope.version === 2) {
        const parsed = JournalRecordV2Schema.safeParse(item);
        if (parsed.success) {
          loadedRecords.push(parsed.data);
        } else {
          this.isolatedMalformedRecords += 1;
          dirty = true;
        }
      } else {
        const parsed = JournalRecordLegacyV1Schema.safeParse(item);
        if (parsed.success) {
          const r = parsed.data;
          loadedRecords.push({
            op: r.op,
            scope: r.scope ?? "legacy",
            requestHash: r.requestHash,
            state: r.state ?? (r.receipt ? "settled" : "in_flight"),
            receipt: r.receipt,
            recordedAtMs: r.recordedAtMs,
          });
        } else {
          this.isolatedMalformedRecords += 1;
          dirty = true;
        }
      }
    }

    const cutoff = Date.now() - RECORD_TTL_MS;
    for (const rec of loadedRecords) {
      if (rec.recordedAtMs < cutoff && rec.state === "settled") {
        dirty = true;
        continue;
      }
      if (rec.state === "in_flight") {
        const reconciled = await this.reconcileInterruptedRecord(rec);
        this.records.set(reconciled.op, reconciled);
        dirty = true;
      } else {
        this.records.set(rec.op, rec);
      }
    }
    if (dirty) {
      await this.persistMap(this.records);
    }
  }

  hashRequest(scope: string, payload: unknown): string {
    return canonicalRequestHash(scope, payload);
  }

  async lookup(op: string, expectedRequestHash?: string): Promise<OperationReceipt | null> {
    const found = await this.lookupRecord(op, expectedRequestHash);
    return found ? found.receipt : null;
  }

  async lookupRecord(
    op: string,
    expectedRequestHash?: string,
  ): Promise<{ receipt: OperationReceipt; resultData?: JournalResultData } | null> {
    await this.ensureLoaded();
    const record = this.records.get(op);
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
   * already been consumed by successful move/trash completion.
   */
  async lookupSettledByOp(
    op: string,
    expectedScope: string,
  ): Promise<{ requestHash: string; receipt: OperationReceipt; resultData?: JournalResultData } | null> {
    await this.ensureLoaded();
    const record = this.records.get(op);
    if (!record || record.state !== "settled" || !record.receipt) return null;
    if (record.scope !== expectedScope) {
      throw new Error(`Operation ID ${op} was already used for a different operation (${record.scope})`);
    }
    return {
      requestHash: record.requestHash,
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

  /** Persists a candidate map BEFORE mutating `this.records`, keeping memory transactional on disk failure. */
  private async commitRecordTransactional(record: JournalRecord, shouldPrune = false): Promise<void> {
    const validated = validateJournalRecord(record);
    await this.mutex.run("persist", async () => {
      const candidate = new Map(this.records);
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
  }

  private async persistMap(map: Map<string, JournalRecord>): Promise<void> {
    await this.mutex.run("persist", async () => {
      const serialized = [...map.values()].map((rec) => validateJournalRecord(rec));
      await writePrivateJsonAtomic(this.filePath, {
        version: 2 as const,
        records: serialized,
      });
    });
  }

  async executeIdempotent(
    op: string,
    scope: string,
    payload: unknown,
    runner: (updateEvidence: (evidence: RecoveryEvidence) => Promise<void>) => Promise<OperationReceipt>,
    initialEvidence?: RecoveryEvidence,
  ): Promise<OperationReceipt> {
    const requestHash = this.hashRequest(scope, payload);
    return this.mutex.run(`op:${op}`, async () => {
      await this.ensureLoaded();
      const existing = this.records.get(op);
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
        state: "in_flight",
        evidence: initialEvidence,
        recordedAtMs: Date.now(),
      });
      await this.commitRecordTransactional(inFlight, false);

      const updateEvidence = async (evidence: RecoveryEvidence) => {
        const cur = this.records.get(op);
        if (!cur || cur.state !== "in_flight") return;
        const next = validateJournalRecord({
          ...cur,
          evidence: { ...cur.evidence, ...evidence },
        });
        await this.commitRecordTransactional(next, false);
      };

      try {
        const rawReceipt = await runner(updateEvidence);
        const receipt = sanitizeReceipt(rawReceipt);
        const settled = validateJournalRecord({
          op,
          scope,
          requestHash,
          state: "settled",
          receipt,
          recordedAtMs: Date.now(),
        });
        await this.commitRecordTransactional(settled, true);
        return receipt;
      } catch (error) {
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
          state: "settled",
          receipt: failedReceipt,
          recordedAtMs: Date.now(),
        });
        await this.commitRecordTransactional(settled, true).catch(() => {});
        throw error;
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
  ): Promise<{ alreadySettled: OperationReceipt | null; resultData?: JournalResultData }> {
    return this.mutex.run(`op:${op}`, async () => {
      await this.ensureLoaded();
      const existing = this.records.get(op);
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
    await this.mutex.run(`op:${op}`, async () => {
      await this.ensureLoaded();
      const existing = this.records.get(op);
      if (!existing || existing.state !== "in_flight") return;
      const prevItems = [...(existing.evidence?.batchItems ?? [])];
      const idx = prevItems.findIndex((entry) => entry.itemKey === item.itemKey);
      if (idx >= 0) {
        prevItems[idx] = { ...prevItems[idx], ...item };
      } else {
        prevItems.push(item);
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
  ): Promise<void> {
    await this.mutex.run(`op:${op}`, async () => {
      await this.ensureLoaded();
      const existing = this.records.get(op);
      if (existing && existing.requestHash !== requestHash) {
        throw new Error(`Operation ID ${op} was already used with a different request payload`);
      }
      const settled = validateJournalRecord({
        op,
        scope,
        requestHash,
        state: "settled",
        receipt: sanitizeReceipt(receipt),
        ...(resultData ? { resultData } : {}),
        recordedAtMs: Date.now(),
      });
      await this.commitRecordTransactional(settled, true);
    });
  }
}
