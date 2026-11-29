import { join } from "node:path";
import type { OperationReceipt } from "../shared/schemas";
import { KeyedMutex, readPrivateJson, sha256Hex, writePrivateJsonAtomic } from "./storage";

interface JournalRecord {
  op: string;
  requestHash: string;
  receipt: OperationReceipt;
  recordedAtMs: number;
}

interface JournalFile {
  version: 1;
  records: JournalRecord[];
}

const MAX_RECORDS = 1000;
const RECORD_TTL_MS = 24 * 60 * 60 * 1000;

/**
 * Durable operation journal providing idempotent receipts keyed by `(op, requestHash)`.
 * Rejects reusing an operation ID with a different request body.
 */
export class OperationJournal {
  private readonly filePath: string;
  private readonly mutex = new KeyedMutex();
  private readonly records = new Map<string, JournalRecord>();
  private loaded = false;

  constructor(dataDir: string) {
    this.filePath = join(dataDir, "operation-journal.json");
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    const raw = await readPrivateJson<JournalFile>(this.filePath).catch(() => null);
    if (raw && raw.version === 1 && Array.isArray(raw.records)) {
      const cutoff = Date.now() - RECORD_TTL_MS;
      for (const rec of raw.records) {
        if (rec && typeof rec.op === "string" && typeof rec.requestHash === "string" && rec.recordedAtMs >= cutoff) {
          this.records.set(rec.op, rec);
        }
      }
    }
    this.loaded = true;
  }

  hashRequest(scope: string, payload: unknown): string {
    return sha256Hex(`${scope}:${JSON.stringify(payload)}`);
  }

  async lookup(op: string, requestHash?: string): Promise<OperationReceipt | null> {
    await this.ensureLoaded();
    const record = this.records.get(op);
    if (!record) return null;
    if (requestHash && record.requestHash !== requestHash) {
      throw new Error(`Operation ID ${op} was already used with a different request payload`);
    }
    return record.receipt;
  }

  async executeIdempotent(
    op: string,
    scope: string,
    payload: unknown,
    runner: () => Promise<OperationReceipt>,
  ): Promise<OperationReceipt> {
    const requestHash = this.hashRequest(scope, payload);
    return this.mutex.run(`op:${op}`, async () => {
      const existing = await this.lookup(op, requestHash);
      if (existing) return existing;
      const receipt = await runner();
      await this.record(op, requestHash, receipt);
      return receipt;
    });
  }

  async record(op: string, requestHash: string, receipt: OperationReceipt): Promise<void> {
    await this.ensureLoaded();
    this.records.set(op, {
      op,
      requestHash,
      receipt,
      recordedAtMs: Date.now(),
    });
    this.prune();
    await this.persist();
  }

  private prune(): void {
    const cutoff = Date.now() - RECORD_TTL_MS;
    for (const [op, rec] of this.records) {
      if (rec.recordedAtMs < cutoff) this.records.delete(op);
    }
    if (this.records.size > MAX_RECORDS) {
      const sorted = [...this.records.values()].sort((a, b) => a.recordedAtMs - b.recordedAtMs);
      for (const extra of sorted.slice(0, sorted.length - MAX_RECORDS)) {
        this.records.delete(extra.op);
      }
    }
  }

  private async persist(): Promise<void> {
    await this.mutex.run("persist", async () => {
      const payload: JournalFile = {
        version: 1,
        records: [...this.records.values()],
      };
      await writePrivateJsonAtomic(this.filePath, payload);
    });
  }
}
