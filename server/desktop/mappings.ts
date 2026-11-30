import { join } from "node:path";
import { z } from "zod";
import { isAbsolutePathForFlavor, normalizePrefixPath } from "../../shared/frames";
import { MountMappingSchema, type MountMapping } from "../../shared/schemas";
import { KeyedMutex, readPrivateJson, sha256Hex, writePrivateJsonAtomic } from "../storage";

const MappingsFileSchema = z.strictObject({
  version: z.literal(1),
  counter: z.number().int().nonnegative(),
  revision: z.string().min(1).max(256),
  mappings: z.array(MountMappingSchema),
});

/**
 * Owner-only persistent mount mappings store on the local desktop daemon:
 * - Fails closed on non-ENOENT read errors or corrupted JSON (never silently wipes intact mappings!).
 * - Optimistic revision checking, absolute-path validation, and transactional in-memory commits.
 */
export class MountMappingStore {
  private readonly filePath: string;
  private readonly mutex = new KeyedMutex();
  private counter = 0;
  private revision = "rev-0-empty";
  private mappings: MountMapping[] = [];
  private loadPromise: Promise<void> | null = null;

  constructor(
    dataDir: string,
    private readonly localPlatform: NodeJS.Platform = process.platform,
  ) {
    this.filePath = join(dataDir, "mount-mappings.json");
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
    // Propagate I/O or JSON syntax errors (readPrivateJson returns null ONLY for ENOENT).
    const raw = await readPrivateJson<unknown>(this.filePath);
    if (raw === null) return;
    const parsed = MappingsFileSchema.safeParse(raw);
    if (!parsed.success) {
      throw new Error(`Persisted mount-mappings.json is corrupted: ${parsed.error.message}`);
    }
    this.counter = parsed.data.counter;
    this.mappings = parsed.data.mappings;
    this.revision = parsed.data.revision || this.computeRevision(this.counter, this.mappings);
  }

  private computeRevision(counter: number, mappings: MountMapping[]): string {
    return `rev-${counter}-${sha256Hex(JSON.stringify(mappings)).slice(0, 12)}`;
  }

  private async commitNextState(nextMappings: MountMapping[]): Promise<void> {
    const nextCounter = this.counter + 1;
    const nextRevision = this.computeRevision(nextCounter, nextMappings);
    const payload = {
      version: 1 as const,
      counter: nextCounter,
      revision: nextRevision,
      mappings: nextMappings,
    };
    await writePrivateJsonAtomic(this.filePath, payload);
    this.counter = nextCounter;
    this.revision = nextRevision;
    this.mappings = nextMappings;
  }

  async list(): Promise<{ revision: string; mappings: MountMapping[] }> {
    await this.ensureLoaded();
    return { revision: this.revision, mappings: [...this.mappings] };
  }

  async save(
    expectedRevision: string,
    inputMapping: MountMapping,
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

    return this.mutex.run("mappings", async () => {
      if (expectedRevision !== this.revision) {
        return {
          status: "conflict",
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
      const nextMappings = [...this.mappings];
      const idx = nextMappings.findIndex((item) => item.id === normalized.id);
      if (idx >= 0) {
        nextMappings[idx] = normalized;
      } else {
        nextMappings.push(normalized);
      }
      await this.commitNextState(nextMappings);
      return {
        status: "saved",
        revision: this.revision,
        mappings: [...this.mappings],
      };
    });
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
    return this.mutex.run("mappings", async () => {
      if (expectedRevision !== this.revision) {
        return {
          status: "conflict",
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
        status: "saved",
        revision: this.revision,
        mappings: [...this.mappings],
      };
    });
  }
}
