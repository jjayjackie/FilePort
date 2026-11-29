import { lstat, mkdir, readdir, rename, rm } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import type { ConflictPolicy, MutationConflict, OperationReceipt, TrashItem } from "../shared/schemas";
import {
  buildKeepBothName,
  copySingleFileAtomic,
  entryKindFromStats,
  type FilesystemService,
  formatRevision,
  statOptional,
} from "./filesystem";
import type { OperationJournal } from "./journal";
import type { RootManager } from "./roots";
import { ensurePrivateDir, KeyedMutex, randomCap, readPrivateJson, writePrivateJsonAtomic } from "./storage";

interface TrashIndexFile {
  version: 1;
  items: TrashItem[];
}

interface PendingPurgeConfirmation {
  token: string;
  sessionId: string;
  trashIds: string[];
  expiresAtMs: number;
}

/**
 * Per-host recoverable trash stored privately under `$PASEO_HOME/plugin-data/file-port/trash`.
 * Supports same-volume rename or verified cross-volume copy, collision-safe restore,
 * and two-step preview -> confirmation-token permanent purge.
 */
export class TrashService {
  private readonly trashRoot: string;
  private readonly indexPath: string;
  private readonly mutex = new KeyedMutex();
  private readonly items = new Map<string, TrashItem>();
  private readonly purgeTokens = new Map<string, PendingPurgeConfirmation>();
  private loaded = false;

  constructor(
    dataDir: string,
    private readonly roots: RootManager,
    private readonly fsService: FilesystemService,
    private readonly journal: OperationJournal,
  ) {
    this.trashRoot = join(dataDir, "trash");
    this.indexPath = join(this.trashRoot, "index.json");
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    await ensurePrivateDir(this.trashRoot);
    const raw = await readPrivateJson<TrashIndexFile>(this.indexPath).catch(() => null);
    if (raw && raw.version === 1 && Array.isArray(raw.items)) {
      for (const item of raw.items) {
        if (item && typeof item.trashId === "string") {
          const payloadPath = this.payloadPath(item.trashId, item.originalName);
          if (await statOptional(payloadPath)) {
            this.items.set(item.trashId, item);
          }
        }
      }
    }
    this.loaded = true;
  }

  private itemDir(trashId: string): string {
    return join(this.trashRoot, trashId);
  }

  private payloadPath(trashId: string, originalName: string): string {
    return join(this.itemDir(trashId), originalName);
  }

  private async persistIndex(): Promise<void> {
    const payload: TrashIndexFile = {
      version: 1,
      items: [...this.items.values()].sort((a, b) => b.deletedAt.localeCompare(a.deletedAt)),
    };
    await writePrivateJsonAtomic(this.indexPath, payload);
  }

  async put(input: {
    session: string;
    entries: Array<{ entry: string; expectedRev: string }>;
    op: string;
  }): Promise<{ trashed: TrashItem[]; conflicts: MutationConflict[] }> {
    await this.ensureLoaded();
    return this.mutex.run("trash-mutation", async () => {
      const trashed: TrashItem[] = [];
      const conflicts: MutationConflict[] = [];

      for (const req of input.entries) {
        let resolved: ReturnType<RootManager["requireHandle"]>;
        try {
          resolved = this.roots.requireHandle(input.session, req.entry);
        } catch (error) {
          conflicts.push({
            code: "boundary_denied",
            message: error instanceof Error ? error.message : "Invalid file handle",
          });
          continue;
        }
        const { session, handle, root } = resolved;
        const sourcePath = handle.lexicalPath;
        if (this.roots.isProtectedPath(handle.canonicalPath)) {
          conflicts.push({
            code: "protected_path",
            message: `Protected root or system directory cannot be deleted: ${basename(sourcePath)}`,
          });
          continue;
        }
        if (!this.roots.hasWriteAccess(dirname(sourcePath))) {
          conflicts.push({
            code: "boundary_denied",
            message: `Parent directory is read-only: ${basename(sourcePath)}`,
          });
          continue;
        }
        const st = await statOptional(sourcePath);
        if (!st) {
          conflicts.push({ code: "not_found", message: `Entry no longer exists: ${basename(sourcePath)}` });
          continue;
        }
        const currentRev = formatRevision(st);
        if (currentRev !== req.expectedRev) {
          conflicts.push({
            code: "revision_mismatch",
            message: `Entry changed on disk since preview: ${basename(sourcePath)}`,
            existingEntry: await this.fsService.buildEntry(session, root.rootId, sourcePath, st),
          });
          continue;
        }

        const trashId = randomCap();
        const originalName = basename(sourcePath);
        const destDir = this.itemDir(trashId);
        const destPath = this.payloadPath(trashId, originalName);
        await ensurePrivateDir(destDir);

        try {
          await moveIntoTrash(sourcePath, destPath);
        } catch (error) {
          await rm(destDir, { recursive: true, force: true }).catch(() => {});
          conflicts.push({
            code: "boundary_denied",
            message: error instanceof Error ? error.message : "Failed to move entry to trash",
          });
          continue;
        }

        const item: TrashItem = {
          trashId,
          originalPath: sourcePath,
          originalName,
          kind: entryKindFromStats(st),
          size: st.isFile() ? st.size : 0,
          deletedAt: new Date().toISOString(),
          revision: currentRev,
        };
        this.items.set(trashId, item);
        trashed.push(item);
      }

      if (trashed.length > 0) {
        await this.persistIndex();
      }
      return { trashed, conflicts };
    });
  }

  async list(input: { session: string; cursor?: string; limit: number }): Promise<{
    items: TrashItem[];
    nextCursor: string | null;
    total: number;
  }> {
    this.roots.requireSession(input.session);
    await this.ensureLoaded();
    const sorted = [...this.items.values()].sort((a, b) => b.deletedAt.localeCompare(a.deletedAt));
    const offset = input.cursor ? Number.parseInt(input.cursor, 10) : 0;
    const safeOffset = Number.isFinite(offset) && offset >= 0 ? offset : 0;
    const page = sorted.slice(safeOffset, safeOffset + input.limit);
    const nextCursor = safeOffset + input.limit < sorted.length ? String(safeOffset + input.limit) : null;
    return { items: page, nextCursor, total: sorted.length };
  }

  async restore(input: {
    session: string;
    trashId: string;
    destination?: string;
    policy: ConflictPolicy;
    op: string;
  }): Promise<OperationReceipt> {
    await this.ensureLoaded();
    const session = this.roots.requireSession(input.session);
    return this.journal.executeIdempotent(
      input.op,
      "trash.restore",
      { trashId: input.trashId, destination: input.destination ?? null, policy: input.policy },
      async () =>
        this.mutex.run("trash-mutation", async () => {
          const item = this.items.get(input.trashId);
          if (!item) {
            return {
              op: input.op,
              status: "conflict",
              conflict: { code: "not_found", message: "Trash item was already restored or purged" },
              committedAt: new Date().toISOString(),
            };
          }

          let targetDir: string;
          let targetRootId: string;
          if (input.destination) {
            const destHandle = this.roots.requireHandle(input.session, input.destination);
            targetDir = destHandle.handle.canonicalPath;
            targetRootId = destHandle.root.rootId;
          } else {
            targetDir = dirname(item.originalPath);
            const grant = this.roots.findAuthorizingRoot(targetDir);
            if (!grant) {
              return {
                op: input.op,
                status: "conflict",
                conflict: {
                  code: "boundary_denied",
                  message: "Original directory is outside currently authorized roots; choose an authorized destination",
                },
                committedAt: new Date().toISOString(),
              };
            }
            targetRootId = grant.rootId;
          }

          if (!this.roots.hasWriteAccess(targetDir)) {
            return {
              op: input.op,
              status: "conflict",
              conflict: { code: "boundary_denied", message: "Restore destination is read-only" },
              committedAt: new Date().toISOString(),
            };
          }

          const srcPayload = this.payloadPath(item.trashId, item.originalName);
          if (!(await statOptional(srcPayload))) {
            this.items.delete(item.trashId);
            await this.persistIndex();
            return {
              op: input.op,
              status: "conflict",
              conflict: { code: "not_found", message: "Trash payload missing on disk" },
              committedAt: new Date().toISOString(),
            };
          }

          await mkdir(targetDir, { recursive: true });
          const desiredPath = join(targetDir, item.originalName);
          let finalDest = desiredPath;
          const existing = await statOptional(desiredPath);
          if (existing) {
            if (input.policy === "skip") {
              return { op: input.op, status: "skipped", committedAt: new Date().toISOString() };
            }
            if (input.policy === "fail") {
              return {
                op: input.op,
                status: "conflict",
                conflict: {
                  code: "exists",
                  message: `Entry already exists at restore destination: ${item.originalName}`,
                  existingEntry: await this.fsService.buildEntry(session, targetRootId, desiredPath, existing),
                },
                committedAt: new Date().toISOString(),
              };
            }
            if (input.policy === "keepBoth" || input.policy === "replace") {
              // Restore always preserves both items on collision by default; even if replace was passed
              // on a mismatched type, fall back safely to keepBoth unless exact file overwrite.
              if (input.policy === "replace" && existing.isFile() && item.kind === "file") {
                await rm(desiredPath, { force: true });
                finalDest = desiredPath;
              } else {
                let allocated: string | null = null;
                for (let attempt = 1; attempt <= 500; attempt += 1) {
                  const candidate = join(targetDir, buildKeepBothName(item.originalName, attempt));
                  if (!(await statOptional(candidate))) {
                    allocated = candidate;
                    break;
                  }
                }
                if (!allocated) {
                  return {
                    op: input.op,
                    status: "conflict",
                    conflict: { code: "exists", message: "Could not allocate collision-free restore filename" },
                    committedAt: new Date().toISOString(),
                  };
                }
                finalDest = allocated;
              }
            }
          }

          await moveIntoTrash(srcPayload, finalDest);
          await rm(this.itemDir(item.trashId), { recursive: true, force: true }).catch(() => {});
          this.items.delete(item.trashId);
          await this.persistIndex();
          const entry = await this.fsService.buildEntry(session, targetRootId, finalDest);
          return {
            op: input.op,
            status: "committed",
            entry,
            committedAt: new Date().toISOString(),
          };
        }),
    );
  }

  async previewPurge(input: { session: string; trashIds?: string[]; all: boolean }): Promise<{
    confirmToken: string;
    expiresAt: string;
    count: number;
    totalBytes: number;
    items: TrashItem[];
  }> {
    this.roots.requireSession(input.session);
    await this.ensureLoaded();
    this.pruneTokens();

    const selected: TrashItem[] = input.all
      ? [...this.items.values()]
      : (input.trashIds ?? []).map((id) => this.items.get(id)).filter((item): item is TrashItem => Boolean(item));

    const token = randomCap();
    const expiresAtMs = Date.now() + 2 * 60 * 1000;
    this.purgeTokens.set(token, {
      token,
      sessionId: input.session,
      trashIds: selected.map((item) => item.trashId),
      expiresAtMs,
    });
    const totalBytes = selected.reduce((sum, item) => sum + item.size, 0);
    return {
      confirmToken: token,
      expiresAt: new Date(expiresAtMs).toISOString(),
      count: selected.length,
      totalBytes,
      items: selected,
    };
  }

  async purge(input: { session: string; confirmToken: string; op: string }): Promise<{
    purgedCount: number;
    reclaimedBytes: number;
  }> {
    this.roots.requireSession(input.session);
    await this.ensureLoaded();
    return this.mutex.run("trash-mutation", async () => {
      this.pruneTokens();
      const pending = this.purgeTokens.get(input.confirmToken);
      if (!pending || pending.sessionId !== input.session) {
        throw new Error("Purge confirmation token is invalid, expired, or already used");
      }
      this.purgeTokens.delete(input.confirmToken);

      let purgedCount = 0;
      let reclaimedBytes = 0;
      for (const trashId of pending.trashIds) {
        const item = this.items.get(trashId);
        if (!item) continue;
        await rm(this.itemDir(trashId), { recursive: true, force: true });
        this.items.delete(trashId);
        purgedCount += 1;
        reclaimedBytes += item.size;
      }
      if (purgedCount > 0) {
        await this.persistIndex();
      }
      return { purgedCount, reclaimedBytes };
    });
  }

  private pruneTokens(): void {
    const now = Date.now();
    for (const [token, pending] of this.purgeTokens) {
      if (pending.expiresAtMs <= now) this.purgeTokens.delete(token);
    }
  }
}

async function moveIntoTrash(sourcePath: string, destPath: string): Promise<void> {
  try {
    await rename(sourcePath, destPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code !== "EXDEV") {
      throw error;
    }
    await copyCrossVolume(sourcePath, destPath);
    await rm(sourcePath, { recursive: true, force: true });
  }
}

async function copyCrossVolume(sourcePath: string, destPath: string): Promise<void> {
  const st = await lstat(sourcePath);
  if (st.isSymbolicLink()) {
    throw new Error("Cross-volume trash of symbolic links is not supported; use permanent delete");
  }
  if (st.isDirectory()) {
    await mkdir(destPath, { recursive: false, mode: st.mode & 0o777 });
    for (const child of await readdir(sourcePath)) {
      await copyCrossVolume(join(sourcePath, child), join(destPath, child));
    }
  } else if (st.isFile()) {
    await copySingleFileAtomic(sourcePath, destPath, st.mode & 0o777);
  } else {
    throw new Error("Special filesystem entries cannot be moved across volumes");
  }
}
