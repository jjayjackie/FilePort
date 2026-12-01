import { join } from "node:path";
import { z } from "zod";
import { isAbsolutePathForFlavor, normalizePrefixPath } from "../../shared/frames";
import { MountMappingSchema, type MountMapping } from "../../shared/schemas";
import {
  ensurePrivateDir,
  KeyedMutex,
  randomCap,
  readPrivateJson,
  sha256Hex,
  withPrivateFileLock,
  writePrivateJsonAtomic,
} from "../storage";

const ACTIVE_MAPPING_WORKERS = new Set<string>();

const MappingsFileV2Schema = z.strictObject({
  version: z.literal(2),
  counter: z.number().int().nonnegative(),
  revision: z.string().min(1).max(256),
  mappings: z.array(MountMappingSchema),
});

const MappingsFileLegacyV1Schema = z.strictObject({
  version: z.literal(1),
  counter: z.number().int().nonnegative(),
  revision: z.string().min(1).max(256),
  mappings: z.array(MountMappingSchema),
});

/**
 * Owner-only persistent mount mappings store (v2) on the local desktop daemon:
 * - Verifies private `dataDir` ownership before reading mappings.
 * - Fails closed on non-ENOENT read errors or corrupted JSON (never silently wipes intact mappings!).
 * - Migrates legacy v1 stores (which prefilled `remoteShellFlavor: "posix"` automatically) to `"unknown"`
 *   so automatic POSIX `cd` requires explicit desktop-owner confirmation!
 * - Optimistic revision checking, absolute-path validation, and transactional in-memory commits.
 */
export class MountMappingStore {
  private readonly dataDir: string;
  private readonly filePath: string;
  private readonly lockPath: string;
  private readonly workerId = randomCap();
  private readonly mutex = new KeyedMutex();
  private counter = 0;
  private revision = "rev-0-empty";
  private mappings: MountMapping[] = [];
  private loadPromise: Promise<void> | null = null;

  constructor(
    dataDir: string,
    private readonly localPlatform: NodeJS.Platform = process.platform,
  ) {
    this.dataDir = dataDir;
    this.filePath = join(dataDir, "mount-mappings.json");
    this.lockPath = join(dataDir, ".mount-mappings.lock");
    ACTIVE_MAPPING_WORKERS.add(this.workerId);
  }

  dispose(): void {
    ACTIVE_MAPPING_WORKERS.delete(this.workerId);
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

  private async loadInternal(): Promise<void> {
    await ensurePrivateDir(this.dataDir);
    await withPrivateFileLock(this.lockPath, this.workerId, ACTIVE_MAPPING_WORKERS, async () => {
      await this.reloadFromDiskLocked();
    });
  }

  private async reloadFromDiskLocked(): Promise<void> {
    // Propagate I/O or JSON syntax errors (readPrivateJson returns null ONLY for ENOENT).
    const raw = await readPrivateJson<unknown>(this.filePath);
    if (raw === null) {
      this.counter = 0;
      this.revision = "rev-0-empty";
      this.mappings = [];
      return;
    }

    const parsedV2 = MappingsFileV2Schema.safeParse(raw);
    if (parsedV2.success) {
      this.counter = parsedV2.data.counter;
      this.mappings = parsedV2.data.mappings;
      this.revision = parsedV2.data.revision || this.computeRevision(this.counter, this.mappings);
      return;
    }

    const parsedV1 = MappingsFileLegacyV1Schema.safeParse(raw);
    if (parsedV1.success) {
      // Legacy v1 client automatically prefilled `"posix"` without explicit owner confirmation:
      // downgrade unconfirmed legacy `"posix"` entries to `"unknown"` (plain `ssh -t`) on migration to v2!
      const migrated: MountMapping[] = parsedV1.data.mappings.map((m) => ({
        ...m,
        remoteShellFlavor: m.remoteShellFlavor === "posix" ? "unknown" : m.remoteShellFlavor,
      }));
      const nextCounter = parsedV1.data.counter + 1;
      const nextRevision = this.computeRevision(nextCounter, migrated);
      await writePrivateJsonAtomic(this.filePath, {
        version: 2 as const,
        counter: nextCounter,
        revision: nextRevision,
        mappings: migrated,
      });
      this.counter = nextCounter;
      this.revision = nextRevision;
      this.mappings = migrated;
      return;
    }

    throw new Error(`Persisted mount-mappings.json is corrupted: ${parsedV2.error.message}`);
  }

  private computeRevision(counter: number, mappings: MountMapping[]): string {
    return `rev-${counter}-${sha256Hex(JSON.stringify(mappings)).slice(0, 12)}`;
  }

  private async commitNextState(nextMappings: MountMapping[]): Promise<void> {
    const nextCounter = this.counter + 1;
    const nextRevision = this.computeRevision(nextCounter, nextMappings);
    const payload = {
      version: 2 as const,
      counter: nextCounter,
      revision: nextRevision,
      mappings: nextMappings,
    };
    await writePrivateJsonAtomic(this.filePath, payload);
    this.counter = nextCounter;
    this.revision = nextRevision;
    this.mappings = nextMappings;
  }

  /**
   * Pure read-only lookup for candidate selection: reads v2 or legacy v1 files without creating
   * directories, acquiring lock files, or writing migrations to disk.
   */
  async listReadOnly(): Promise<{ revision: string; mappings: MountMapping[] }> {
    const raw = await readPrivateJson<unknown>(this.filePath);
    if (raw === null) {
      return { revision: "rev-0-empty", mappings: [] };
    }
    const parsedV2 = MappingsFileV2Schema.safeParse(raw);
    if (parsedV2.success) {
      const revision = parsedV2.data.revision || this.computeRevision(parsedV2.data.counter, parsedV2.data.mappings);
      return { revision, mappings: [...parsedV2.data.mappings] };
    }
    const parsedV1 = MappingsFileLegacyV1Schema.safeParse(raw);
    if (parsedV1.success) {
      const downgraded: MountMapping[] = parsedV1.data.mappings.map((m) => ({
        ...m,
        remoteShellFlavor: m.remoteShellFlavor === "posix" ? "unknown" : m.remoteShellFlavor,
      }));
      return {
        revision: parsedV1.data.revision || this.computeRevision(parsedV1.data.counter, downgraded),
        mappings: downgraded,
      };
    }
    throw new Error(`Persisted mount-mappings.json is corrupted: ${parsedV2.error.message}`);
  }

  async list(): Promise<{ revision: string; mappings: MountMapping[] }> {
    await this.ensureLoaded();
    return this.mutex.run("mappings", async () => {
      await withPrivateFileLock(this.lockPath, this.workerId, ACTIVE_MAPPING_WORKERS, async () => {
        await this.reloadFromDiskLocked();
      });
      return { revision: this.revision, mappings: [...this.mappings] };
    });
  }

  async save(
    expectedRevision: string,
    inputMapping: MountMapping,
    options?: { replaceMappingIds?: readonly string[] },
  ): Promise<{
    status: "saved" | "conflict";
    revision: string;
    mappings: MountMapping[];
    error?: string;
  }> {
    await this.ensureLoaded();
    const localFlavor = this.localPlatform === "win32" ? "win32" : "posix";
    if (!isAbsolutePathForFlavor(inputMapping.remotePrefix, inputMapping.remoteFlavor)) {
      throw new Error(`Remote prefix must be a valid absolute ${inputMapping.remoteFlavor} path`);
    }
    if (!isAbsolutePathForFlavor(inputMapping.localPrefix, localFlavor)) {
      throw new Error(`Local mount prefix must be a valid absolute ${localFlavor} path`);
    }

    return this.mutex.run("mappings", async () =>
      withPrivateFileLock(this.lockPath, this.workerId, ACTIVE_MAPPING_WORKERS, async () => {
        await this.reloadFromDiskLocked();
        if (expectedRevision !== this.revision) {
          return {
            status: "conflict" as const,
            revision: this.revision,
            mappings: [...this.mappings],
            error: "Mount mappings changed on disk; reload and retry",
          };
        }
        const normalized: MountMapping = {
          ...inputMapping,
          remotePrefix: normalizePrefixPath(inputMapping.remotePrefix, inputMapping.remoteFlavor),
          localPrefix: normalizePrefixPath(inputMapping.localPrefix, localFlavor),
        };
        const replaceSet = new Set(
          (options?.replaceMappingIds ?? []).filter((id) => id && id !== normalized.id),
        );
        const nextMappings = this.mappings.filter(
          (item) => item.id !== normalized.id && !replaceSet.has(item.id),
        );
        nextMappings.push(normalized);
        await this.commitNextState(nextMappings);
        return {
          status: "saved" as const,
          revision: this.revision,
          mappings: [...this.mappings],
        };
      }),
    );
  }

  async remove(
    expectedRevision: string,
    mappingId: string,
  ): Promise<{
    status: "saved" | "conflict";
    revision: string;
    mappings: MountMapping[];
    error?: string;
  }> {
    await this.ensureLoaded();
    return this.mutex.run("mappings", async () =>
      withPrivateFileLock(this.lockPath, this.workerId, ACTIVE_MAPPING_WORKERS, async () => {
        await this.reloadFromDiskLocked();
        if (expectedRevision !== this.revision) {
          return {
            status: "conflict" as const,
            revision: this.revision,
            mappings: [...this.mappings],
            error: "Mount mappings changed on disk; reload and retry",
          };
        }
        const nextMappings = this.mappings.filter((item) => item.id !== mappingId);
        if (nextMappings.length !== this.mappings.length) {
          await this.commitNextState(nextMappings);
        }
        return {
          status: "saved" as const,
          revision: this.revision,
          mappings: [...this.mappings],
        };
      }),
    );
  }
}
