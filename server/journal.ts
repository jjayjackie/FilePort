import { createHash } from "node:crypto";
import { lstat, open, rename, rm } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { OperationReceiptSchema, type OperationReceipt } from "../shared/schemas";
import { canonicalRequestHash, KeyedMutex, readPrivateJson, writePrivateJsonAtomic } from "./storage";

const RecoveryEvidenceSchema = z.strictObject({
  targetPath: z.string().max(4096).optional(),
  expectedSha256: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  backupPath: z.string().max(4096).optional(),
  stagePath: z.string().max(4096).optional(),
});
export type RecoveryEvidence = z.infer<typeof RecoveryEvidenceSchema>;

const JournalRecordV2Schema = z.strictObject({
  op: z.uuid(),
  scope: z.string().min(1).max(64),
  requestHash: z.string().regex(/^[0-9a-f]{64}$/),
  state: z.enum(["in_flight", "settled"]),
  evidence: RecoveryEvidenceSchema.optional(),
  receipt: OperationReceiptSchema.optional(),
  recordedAtMs: z.number().int().nonnegative(),
});
type JournalRecord = z.infer<typeof JournalRecordV2Schema>;

const JournalFileV2Schema = z.strictObject({
  version: z.literal(2),
  records: z.array(JournalRecordV2Schema),
});

/** Legacy Round-1 v1 schema (records may lack `scope` and `state`). */
const JournalRecordLegacyV1Schema = z.object({
  op: z.uuid(),
  scope: z.string().min(1).max(64).optional(),
  requestHash: z.string().regex(/^[0-9a-f]{64}$/),
  state: z.enum(["in_flight", "settled"]).optional(),
  receipt: OperationReceiptSchema.optional(),
  recordedAtMs: z.number().int().nonnegative(),
});
const JournalFileV1Schema = z.object({
  version: z.literal(1),
  records: z.array(JournalRecordLegacyV1Schema),
});

const MAX_RECORDS = 1000;
const RECORD_TTL_MS = 24 * 60 * 60 * 1000;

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

/**
 * Version-2 durable write-ahead intent + receipt journal keyed by `(op, requestHash)`.
 * - Explicitly migrates legacy v1 records on load without discarding settled receipts.
 * - Serializes admission per `op` ID and rejects concurrent duplicate in-flight intents or payload mismatches.
 * - On daemon restart, reconciles recorded filesystem evidence (`backupPath`, `targetPath`, `expectedSha256`)
 *   and marks unverifiable interrupted operations as explicit `"indeterminate"` (never falsely `"failed"`!).
 */
export class OperationJournal {
  private readonly filePath: string;
  private readonly mutex = new KeyedMutex();
  private readonly records = new Map<string, JournalRecord>();
  private loadPromise: Promise<void> | null = null;

  constructor(dataDir: string) {
    this.filePath = join(dataDir, "operation-journal.json");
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

    // 1. If a displaced backup exists while targetPath is absent, restore the backup cleanly!
    if (ev?.backupPath && ev.targetPath) {
      const bakExists = await lstat(ev.backupPath).then(() => true).catch(() => false);
      const tgtExists = await lstat(ev.targetPath).then(() => true).catch(() => false);
      if (bakExists && !tgtExists) {
        await rename(ev.backupPath, ev.targetPath).catch(() => {});
        return {
          ...rec,
          state: "settled",
          receipt: {
            op: rec.op,
            status: "failed",
            message: "Interrupted operation rolled back cleanly from backup after daemon restart",
            committedAt: nowIso,
          },
        };
      }
      if (bakExists && tgtExists) {
        // Target published before backup cleanup; remove leftover backup if target matches expected hash.
        if (ev.expectedSha256 && (await sha256OfFile(ev.targetPath)) === ev.expectedSha256) {
          await rm(ev.backupPath, { recursive: true, force: true }).catch(() => {});
          return {
            ...rec,
            state: "settled",
            receipt: {
              op: rec.op,
              status: "committed",
              message: "Verified committed target on disk during restart recovery",
              committedAt: nowIso,
            },
          };
        }
      }
    }

    // 2. If targetPath + expectedSha256 matches on disk, confirm committed deterministically!
    if (ev?.targetPath && ev.expectedSha256) {
      const actualHash = await sha256OfFile(ev.targetPath);
      if (actualHash === ev.expectedSha256) {
        if (ev.stagePath) await rm(ev.stagePath, { force: true }).catch(() => {});
        return {
          ...rec,
          state: "settled",
          receipt: {
            op: rec.op,
            status: "committed",
            message: "Verified published file digest on disk during restart recovery",
            committedAt: nowIso,
          },
        };
      }
    }

    // 3. Otherwise do NOT falsely claim "failed" when the mutation may have landed before crash!
    return {
      ...rec,
      state: "settled",
      receipt: {
        op: rec.op,
        status: "indeterminate",
        message: "Operation was interrupted by daemon restart; verify target state before retrying",
        committedAt: nowIso,
      },
    };
  }

  private async loadInternal(): Promise<void> {
    const raw = await readPrivateJson<unknown>(this.filePath).catch(() => null);
    let loadedRecords: JournalRecord[] = [];
    let dirty = false;

    const v2 = JournalFileV2Schema.safeParse(raw);
    if (v2.success) {
      loadedRecords = v2.data.records;
    } else {
      const v1 = JournalFileV1Schema.safeParse(raw);
      if (v1.success) {
        dirty = true;
        loadedRecords = v1.data.records.map((r) => ({
          op: r.op,
          scope: r.scope ?? "legacy",
          requestHash: r.requestHash,
          state: r.state ?? (r.receipt ? "settled" : "in_flight"),
          receipt: r.receipt,
          recordedAtMs: r.recordedAtMs,
        }));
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
    await this.ensureLoaded();
    const record = this.records.get(op);
    if (!record) return null;
    if (expectedRequestHash && record.requestHash !== expectedRequestHash) {
      throw new Error(`Operation ID ${op} was already used with a different request payload`);
    }
    if (record.state === "in_flight") {
      throw new Error(`Operation ${op} is currently in progress`);
    }
    return record.receipt ?? null;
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

      this.records.set(op, {
        op,
        scope,
        requestHash,
        state: "in_flight",
        evidence: initialEvidence,
        recordedAtMs: Date.now(),
      });
      await this.persist();

      const updateEvidence = async (evidence: RecoveryEvidence) => {
        const cur = this.records.get(op);
        if (!cur || cur.state !== "in_flight") return;
        this.records.set(op, { ...cur, evidence: { ...cur.evidence, ...evidence } });
        await this.persist();
      };

      try {
        const receipt = await runner(updateEvidence);
        this.records.set(op, {
          op,
          scope,
          requestHash,
          state: "settled",
          receipt,
          recordedAtMs: Date.now(),
        });
        this.prune();
        await this.persist();
        return receipt;
      } catch (error) {
        this.records.set(op, {
          op,
          scope,
          requestHash,
          state: "settled",
          receipt: {
            op,
            status: "failed",
            message: error instanceof Error ? error.message : String(error),
            committedAt: new Date().toISOString(),
          },
          recordedAtMs: Date.now(),
        });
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
  ): Promise<{ alreadySettled: OperationReceipt | null }> {
    return this.mutex.run(`op:${op}`, async () => {
      await this.ensureLoaded();
      const existing = this.records.get(op);
      if (existing) {
        if (existing.requestHash !== requestHash) {
          throw new Error(`Operation ID ${op} was already used with a different request payload`);
        }
        if (existing.state === "settled" && existing.receipt) {
          return { alreadySettled: existing.receipt };
        }
        throw new Error(`Operation ${op} is already in progress`);
      }
      this.records.set(op, {
        op,
        scope,
        requestHash,
        state: "in_flight",
        evidence,
        recordedAtMs: Date.now(),
      });
      await this.persist();
      return { alreadySettled: null };
    });
  }

  async updateIntentEvidence(op: string, evidence: RecoveryEvidence): Promise<void> {
    await this.mutex.run(`op:${op}`, async () => {
      await this.ensureLoaded();
      const existing = this.records.get(op);
      if (!existing || existing.state !== "in_flight") return;
      this.records.set(op, {
        ...existing,
        evidence: { ...existing.evidence, ...evidence },
      });
      await this.persist();
    });
  }

  async recordSettled(op: string, scope: string, requestHash: string, receipt: OperationReceipt): Promise<void> {
    await this.mutex.run(`op:${op}`, async () => {
      await this.ensureLoaded();
      const existing = this.records.get(op);
      if (existing && existing.requestHash !== requestHash) {
        throw new Error(`Operation ID ${op} was already used with a different request payload`);
      }
      this.records.set(op, {
        op,
        scope,
        requestHash,
        state: "settled",
        receipt,
        recordedAtMs: Date.now(),
      });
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
      const payload = {
        version: 2 as const,
        records: [...this.records.values()],
      };
      await writePrivateJsonAtomic(this.filePath, payload);
    });
  }
}
