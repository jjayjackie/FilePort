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
 * Owner-only persistent mount mappings store on the local desktop daemon, with optimistic
 * revision checking, absolute-path validation, and in-place editing by stable ID.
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
      this.loadPromise = this.loadInternal();
    }
    return this.loadPromise;
  }

  private async loadInternal(): Promise<void> {
    const raw = await readPrivateJson<unknown>(this.filePath).catch(() => null);
    const parsed = MappingsFileSchema.safeParse(raw);
    if (parsed.success) {
      this.counter = parsed.data.counter;
      this.mappings = parsed.data.mappings;
      this.revision = parsed.data.revision || this.computeRevision();
    }
  }

  private computeRevision(): string {
    return `rev-${this.counter}-${sha256Hex(JSON.stringify(this.mappings)).slice(0, 12)}`;
  }

  private async persist(): Promise<void> {
    this.counter += 1;
    this.revision = this.computeRevision();
    const payload = {
      version: 1 as const,
      counter: this.counter,
      revision: this.revision,
      mappings: this.mappings,
    };
    await writePrivateJsonAtomic(this.filePath, payload);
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
      const idx = this.mappings.findIndex((item) => item.id === normalized.id);
      if (idx >= 0) {
        this.mappings[idx] = normalized;
      } else {
        this.mappings.push(normalized);
      }
      await this.persist();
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
      const next = this.mappings.filter((item) => item.id !== mappingId);
      if (next.length !== this.mappings.length) {
        this.mappings = next;
        await this.persist();
      }
      return {
        status: "saved",
        revision: this.revision,
        mappings: [...this.mappings],
      };
    });
  }
}
