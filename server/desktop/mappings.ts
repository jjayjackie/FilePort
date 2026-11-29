import { join } from "node:path";
import { normalizePrefixPath } from "../../shared/frames";
import type { MountMapping } from "../../shared/schemas";
import { KeyedMutex, readPrivateJson, sha256Hex, writePrivateJsonAtomic } from "../storage";

interface MappingsFile {
  version: 1;
  counter: number;
  revision: string;
  mappings: MountMapping[];
}

/**
 * Owner-only persistent mount mappings store on the local desktop daemon, with optimistic
 * revision checking to avoid conflicting concurrent edits.
 */
export class MountMappingStore {
  private readonly filePath: string;
  private readonly mutex = new KeyedMutex();
  private counter = 0;
  private revision = "rev-0-empty";
  private mappings: MountMapping[] = [];
  private loaded = false;

  constructor(dataDir: string) {
    this.filePath = join(dataDir, "mount-mappings.json");
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    const raw = await readPrivateJson<MappingsFile>(this.filePath).catch(() => null);
    if (raw && raw.version === 1 && Array.isArray(raw.mappings)) {
      this.counter = typeof raw.counter === "number" ? raw.counter : 0;
      this.mappings = raw.mappings;
      this.revision = typeof raw.revision === "string" && raw.revision ? raw.revision : this.computeRevision();
    }
    this.loaded = true;
  }

  private computeRevision(): string {
    return `rev-${this.counter}-${sha256Hex(JSON.stringify(this.mappings)).slice(0, 12)}`;
  }

  private async persist(): Promise<void> {
    this.counter += 1;
    this.revision = this.computeRevision();
    const payload: MappingsFile = {
      version: 1,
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

  async save(expectedRevision: string, inputMapping: MountMapping): Promise<{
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
      const normalized: MountMapping = {
        ...inputMapping,
        remotePrefix: normalizePrefixPath(inputMapping.remotePrefix, inputMapping.remoteFlavor),
        localPrefix: inputMapping.localPrefix.trim(),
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

  async remove(expectedRevision: string, mappingId: string): Promise<{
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
