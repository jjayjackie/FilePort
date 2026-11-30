import { join } from "node:path";
import { z } from "zod";
import { OperationReceiptSchema, type OperationReceipt } from "../shared/schemas";
import { canonicalRequestHash, KeyedMutex, readPrivateJson, writePrivateJsonAtomic } from "./storage";

const JournalRecordSchema = z.strictObject({
  op: z.uuid(),
  scope: z.string().min(1).max(64),
  requestHash: z.string().regex(/^[0-9a-f]{64}$/),
  state: z.enum(["in_flight", "settled"]),
  receipt: OperationReceiptSchema.optional(),
  recordedAtMs: z.number().int().nonnegative(),
});
type JournalRecord = z.infer<typeof JournalRecordSchema>;

const JournalFileSchema = z.strictObject({
  version: z.literal(1),
  records: z.array(JournalRecordSchema),
});

const MAX_RECORDS = 1000;
const RECORD_TTL_MS = 24 * 60 * 60 * 1000;

/**
 * Durable intent + receipt journal keyed by `(op, requestHash)`.
 * - Writes `in_flight` intent BEFORE mutating disk so crashes are reconciled deterministically on startup.
 * - Rejects reusing an operation ID with a different canonical request payload.
 * - Never drops mismatched operation ID errors silently.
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
      this.loadPromise = this.loadInternal();
    }
    return this.loadPromise;
  }

  private async loadInternal(): Promise<void> {
    const raw = await readPrivateJson<unknown>(this.filePath).catch(() => null);
    const parsed = JournalFileSchema.safeParse(raw);
    let dirty = false;
    if (parsed.success) {
      const cutoff = Date.now() - RECORD_TTL_MS;
      for (const rec of parsed.data.records) {
        if (rec.recordedAtMs < cutoff) {
          dirty = true;
          continue;
        }
        if (rec.state === "in_flight") {
          // Reconcile interrupted in-flight operations on restart with an explicit uncertain/failed receipt.
          this.records.set(rec.op, {
            ...rec,
            state: "settled",
            receipt: {
              op: rec.op,
              status: "failed",
              message: "Operation was interrupted by daemon restart before completion",
              committedAt: new Date().toISOString(),
            },
          });
          dirty = true;
        } else {
          this.records.set(rec.op, rec);
        }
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
    runner: () => Promise<OperationReceipt>,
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

      // Persist durable intent BEFORE mutating filesystem.
      this.records.set(op, {
        op,
        scope,
        requestHash,
        state: "in_flight",
        recordedAtMs: Date.now(),
      });
      await this.persist();

      try {
        const receipt = await runner();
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

  async recordIntent(op: string, scope: string, requestHash: string): Promise<void> {
    await this.ensureLoaded();
    const existing = this.records.get(op);
    if (existing && existing.requestHash !== requestHash) {
      throw new Error(`Operation ID ${op} was already used with a different request payload`);
    }
    if (existing && existing.state === "settled") return;
    this.records.set(op, {
      op,
      scope,
      requestHash,
      state: "in_flight",
      recordedAtMs: Date.now(),
    });
    await this.persist();
  }

  async recordSettled(op: string, scope: string, requestHash: string, receipt: OperationReceipt): Promise<void> {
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
        version: 1 as const,
        records: [...this.records.values()],
      };
      await writePrivateJsonAtomic(this.filePath, payload);
    });
  }
}
