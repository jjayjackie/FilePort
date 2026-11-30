import { createHash } from "node:crypto";
import { lstat, open, rename, rm } from "node:fs/promises";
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

export const RecoveryEvidenceSchema = z.strictObject({
  phase: z.enum(["staging", "backup_created", "publishing", "cleanup"]).optional(),
  targetPath: z.string().max(4096).optional(),
  expectedSha256: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  /** Target revision before publication, or `null` if target was confirmed absent prior to publication. */
  priorTargetRev: z.string().max(256).nullable().optional(),
  priorTargetIdentity: ObjectIdentitySchema.optional(),
  backupPath: z.string().max(4096).optional(),
  backupIdentity: ObjectIdentitySchema.optional(),
  stagePath: z.string().max(4096).optional(),
  stageIdentity: ObjectIdentitySchema.optional(),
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

async function removeIfOwned(targetPath: string | undefined, expectedIdentity: ObjectIdentity | undefined): Promise<void> {
  if (!targetPath || !expectedIdentity) return;
  const current = await readStatSnapshot(targetPath);
  if (!sameIdentity(current, expectedIdentity)) return;
  await rm(targetPath, { recursive: Boolean(current?.isDirectory), force: true }).catch(() => {});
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

function sanitizeReceipt(receipt: OperationReceipt): OperationReceipt {
  const sanitized: OperationReceipt = {
    ...receipt,
    ...(receipt.message !== undefined ? { message: safeTruncate(receipt.message, 512) } : {}),
    ...(receipt.conflict
      ? {
          conflict: {
            ...receipt.conflict,
            message: safeTruncate(receipt.conflict.message, 512),
          },
        }
      : {}),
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

/**
 * Version-2 durable write-ahead intent + receipt journal keyed by `(op, requestHash)`.
 * - Fails closed on non-ENOENT I/O or JSON envelope errors rather than wiping persisted state.
 * - Validates every record individually before persistence and on load (isolating any malformed record).
 * - Stores structured batch results in typed `resultData` instead of overflowing `OperationReceipt.message`.
 * - Reconciles interrupted `in_flight` operations using recorded phase, prior target state, and `(dev, ino)`
 *   ownership identities — preserving recovery artifacts and returning `"indeterminate"` whenever proof is incomplete.
 */
export class OperationJournal {
  private readonly filePath: string;
  private readonly mutex = new KeyedMutex();
  private readonly records = new Map<string, JournalRecord>();
  private loadPromise: Promise<void> | null = null;
  private isolatedMalformedRecords = 0;

  constructor(dataDir: string) {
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

  private async reconcileInterruptedRecord(rec: JournalRecord): Promise<JournalRecord> {
    const ev = rec.evidence;
    const nowIso = new Date().toISOString();

    // 1. Displaced backup reconciliation (requires recorded backupIdentity to confirm ownership!).
    if (ev?.backupPath && ev.targetPath) {
      const bakSnap = await readStatSnapshot(ev.backupPath);
      const tgtSnap = await readStatSnapshot(ev.targetPath);
      const bakOwned = sameIdentity(bakSnap, ev.backupIdentity);

      if (bakOwned && !tgtSnap) {
        try {
          await rename(ev.backupPath, ev.targetPath);
          await removeIfOwned(ev.stagePath, ev.stageIdentity);
          return validateJournalRecord({
            ...rec,
            state: "settled",
            receipt: {
              op: rec.op,
              status: "failed",
              message: "Interrupted operation rolled back cleanly from backup after daemon restart",
              committedAt: nowIso,
            },
          });
        } catch {
          // NEVER swallow failed rollback! Preserve backupPath on disk and mark indeterminate.
          return validateJournalRecord({
            ...rec,
            state: "settled",
            receipt: {
              op: rec.op,
              status: "indeterminate",
              message: "Interrupted operation could not restore displaced backup; backup preserved on disk",
              committedAt: nowIso,
            },
          });
        }
      }

      if (bakOwned && tgtSnap) {
        // Target and backup both exist: ONLY prove committed if target is demonstrably OUR published object!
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
          await removeIfOwned(ev.backupPath, ev.backupIdentity);
          await removeIfOwned(ev.stagePath, ev.stageIdentity);
          return validateJournalRecord({
            ...rec,
            state: "settled",
            receipt: {
              op: rec.op,
              status: "committed",
              message: "Verified committed target identity on disk during restart recovery",
              committedAt: nowIso,
            },
          });
        }
        // Cannot prove ownership of target -> preserve backup and mark indeterminate!
        return validateJournalRecord({
          ...rec,
          state: "settled",
          receipt: {
            op: rec.op,
            status: "indeterminate",
            message: "Interrupted operation left both target and backup; verify target and preserved backup",
            committedAt: nowIso,
          },
        });
      }
    }

    // 2. Crash before publication even started (`phase === "staging"`):
    if (ev?.phase === "staging") {
      const tgtSnap = ev.targetPath ? await readStatSnapshot(ev.targetPath) : null;
      const targetUntouched =
        !ev.targetPath ||
        (ev.priorTargetRev === null && tgtSnap === null) ||
        sameIdentity(tgtSnap, ev.priorTargetIdentity);
      if (targetUntouched) {
        await removeIfOwned(ev.stagePath, ev.stageIdentity);
        return validateJournalRecord({
          ...rec,
          state: "settled",
          receipt: {
            op: rec.op,
            status: "failed",
            message: "Operation interrupted during staging before publication",
            committedAt: nowIso,
          },
        });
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
          await removeIfOwned(ev.stagePath, ev.stageIdentity);
          return validateJournalRecord({
            ...rec,
            state: "settled",
            receipt: {
              op: rec.op,
              status: "committed",
              message: "Verified published target identity on disk during restart recovery",
              committedAt: nowIso,
            },
          });
        }
      } else if (ev.priorTargetRev === null && ev.stagePath && ev.stageIdentity) {
        // Target was absent before AND is still absent, while our owned stage file is still sitting untouched.
        const stageSnap = await readStatSnapshot(ev.stagePath);
        if (sameIdentity(stageSnap, ev.stageIdentity)) {
          await removeIfOwned(ev.stagePath, ev.stageIdentity);
          return validateJournalRecord({
            ...rec,
            state: "settled",
            receipt: {
              op: rec.op,
              status: "failed",
              message: "Interrupted before target publication; cleaned up staged temp file",
              committedAt: nowIso,
            },
          });
        }
      }
    }

    // 4. Whenever evidence cannot establish the exact outcome, preserve files and return indeterminate.
    return validateJournalRecord({
      ...rec,
      state: "settled",
      receipt: {
        op: rec.op,
        status: "indeterminate",
        message: "Operation was interrupted by daemon restart; verify target state before retrying",
        committedAt: nowIso,
      },
    });
  }

  private async loadInternal(): Promise<void> {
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
          // Isolate malformed individual record while retaining all valid sibling records.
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
      await this.persist();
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
      this.records.set(op, inFlight);
      await this.persist();

      const updateEvidence = async (evidence: RecoveryEvidence) => {
        const cur = this.records.get(op);
        if (!cur || cur.state !== "in_flight") return;
        const next = validateJournalRecord({
          ...cur,
          evidence: { ...cur.evidence, ...evidence },
        });
        this.records.set(op, next);
        await this.persist();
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
        this.records.set(op, settled);
        this.prune();
        await this.persist();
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
        this.records.set(op, settled);
        this.prune();
        await this.persist();
        throw error;
      }
    });
  }

  /**
   * Serializes write-ahead intent admission per `op` ID.
   * Rejects duplicate concurrent `in_flight` operations and mismatched payloads.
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
      this.records.set(op, inFlight);
      await this.persist();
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
      this.records.set(op, next);
      await this.persist();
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
      this.records.set(op, settled);
      this.prune();
      await this.persist();
    });
  }

  private prune(): void {
    const cutoff = Date.now() - RECORD_TTL_MS;
    for (const [op, rec] of this.records) {
      if (rec.recordedAtMs < cutoff && rec.state === "settled") {
        this.records.delete(op);
      }
    }
    if (this.records.size > MAX_RECORDS) {
      const settled = [...this.records.values()]
        .filter((r) => r.state === "settled")
        .sort((a, b) => a.recordedAtMs - b.recordedAtMs);
      for (const extra of settled.slice(0, Math.max(0, this.records.size - MAX_RECORDS))) {
        this.records.delete(extra.op);
      }
    }
  }

  private async persist(): Promise<void> {
    await this.mutex.run("persist", async () => {
      const records = [...this.records.values()].map((rec) => validateJournalRecord(rec));
      await writePrivateJsonAtomic(this.filePath, {
        version: 2 as const,
        records,
      });
    });
  }
}
