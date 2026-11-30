import { lstat, mkdir, readdir, realpath, rename, rm } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { z } from "zod";
import { isValidSegmentName } from "../shared/frames";
import {
  TrashItemSchema,
  type ConflictPolicy,
  type MutationConflict,
  type OperationReceipt,
  type TrashItem,
} from "../shared/schemas";
import {
  buildKeepBothName,
  copySingleFileAtomic,
  entryKindFromStats,
  type FilesystemService,
  formatRevision,
  statOptional,
} from "./filesystem";
import type { OperationJournal } from "./journal";
import { isPathWithin, type RootManager } from "./roots";
import {
  BACKUP_MARKER,
  ensurePrivateDir,
  KeyedMutex,
  randomCap,
  readPrivateJson,
  writePrivateJsonAtomic,
} from "./storage";

const TrashIndexFileSchema = z.strictObject({
  version: z.literal(1),
  items: z.array(TrashItemSchema),
});

interface PendingPurgeConfirmation {
  token: string;
  sessionId: string;
  trashIds: string[];
  expiresAtMs: number;
}

const CAP_HEX = /^[0-9a-f]{64}$/;
const MAX_SIZE_WALK_ENTRIES = 5000;

/**
 * Per-host recoverable trash stored privately under `$PASEO_HOME/plugin-data/<id>/trash`.
 * - Schema-validates all persisted records and verifies every item is a direct child of `trashRoot`.
 * - Persists per-item `meta.json` inside each item directory before index update so crashes recover cleanly.
 * - Computes accurate recursive directory sizes (or marks `sizeKnown: false` above budget).
 * - Never destroys an existing file before restore succeeds.
 */
export class TrashService {
  private readonly trashRoot: string;
  private readonly indexPath: string;
  private readonly mutex = new KeyedMutex();
  private readonly items = new Map<string, TrashItem>();
  private readonly purgeTokens = new Map<string, PendingPurgeConfirmation>();
  private loadPromise: Promise<void> | null = null;

  constructor(
    dataDir: string,
    private readonly roots: RootManager,
    private readonly fsService: FilesystemService,
    private readonly journal: OperationJournal,
  ) {
    this.trashRoot = join(dataDir, "trash");
    this.indexPath = join(this.trashRoot, "index.json");
    this.roots.addExcludedDirectory(this.trashRoot);
  }

  async ensureLoaded(): Promise<void> {
    if (!this.loadPromise) {
      this.loadPromise = this.loadInternal();
    }
    return this.loadPromise;
  }

  private async loadInternal(): Promise<void> {
    await ensurePrivateDir(this.trashRoot);
    const raw = await readPrivateJson<unknown>(this.indexPath).catch(() => null);
    const parsed = TrashIndexFileSchema.safeParse(raw);
    if (parsed.success) {
      for (const item of parsed.data.items) {
        if (!this.isOwnedTrashItem(item.trashId, item.originalName)) continue;
        const payloadPath = this.payloadPath(item.trashId, item.originalName);
        if (await statOptional(payloadPath)) {
          this.items.set(item.trashId, item);
        }
      }
    }

    // Reconcile any orphaned item directories written before a crash updated index.json.
    const dirs = await readdir(this.trashRoot).catch(() => [] as string[]);
    let recovered = false;
    for (const dirName of dirs) {
      if (!CAP_HEX.test(dirName) || this.items.has(dirName)) continue;
      const metaRaw = await readPrivateJson<unknown>(join(this.itemDir(dirName), "meta.json")).catch(() => null);
      const metaParsed = TrashItemSchema.safeParse(metaRaw);
      if (!metaParsed.success || metaParsed.data.trashId !== dirName) continue;
      if (!this.isOwnedTrashItem(metaParsed.data.trashId, metaParsed.data.originalName)) continue;
      if (await statOptional(this.payloadPath(dirName, metaParsed.data.originalName))) {
        this.items.set(dirName, metaParsed.data);
        recovered = true;
      }
    }
    if (recovered) {
      await this.persistIndex();
    }
  }

  private isOwnedTrashItem(trashId: string, originalName: string): boolean {
    if (!CAP_HEX.test(trashId) || !isValidSegmentName(originalName)) return false;
    const itemDir = resolve(this.itemDir(trashId));
    const trashBase = resolve(this.trashRoot);
    if (dirname(itemDir) !== trashBase) return false;
    const payload = resolve(this.payloadPath(trashId, originalName));
    return dirname(payload) === itemDir && isPathWithin(trashBase, payload);
  }

  private itemDir(trashId: string): string {
    if (!CAP_HEX.test(trashId)) throw new Error("Invalid trash item identifier");
    return join(this.trashRoot, trashId);
  }

  private payloadPath(trashId: string, originalName: string): string {
    if (!isValidSegmentName(originalName)) throw new Error("Invalid trash payload filename");
    return join(this.itemDir(trashId), originalName);
  }

  private async persistIndex(): Promise<void> {
    const payload = {
      version: 1 as const,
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
          await this.roots.assertConfinedNoSymlinkAncestors(resolved.session, resolved.handle.lexicalPath, {
            allowFinalSymlink: true,
          });
        } catch (error) {
          conflicts.push({
            code: "boundary_denied",
            message: error instanceof Error ? error.message : "Invalid file handle",
          });
          continue;
        }
        const { session, handle, root } = resolved;
        const sourcePath = handle.lexicalPath;
        if (this.roots.isProtectedFromDestruction(session, handle.canonicalPath)) {
          conflicts.push({
            code: "protected_path",
            message: `Protected root or ancestor directory cannot be deleted: ${basename(sourcePath)}`,
          });
          continue;
        }
        if (!this.roots.hasWriteAccess(session, dirname(sourcePath))) {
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

        // Prevent crossing nested mountpoints on directory trash.
        const parentStat = await statOptional(dirname(sourcePath));
        if (st.isDirectory() && parentStat && st.dev !== parentStat.dev) {
          conflicts.push({
            code: "protected_path",
            message: `Refusing to trash mounted filesystem root: ${basename(sourcePath)}`,
          });
          continue;
        }

        const sizeInfo = st.isFile()
          ? { size: Number(st.size), sizeKnown: true }
          : st.isDirectory()
            ? await measureDirectorySizeBounded(sourcePath, st.dev)
            : { size: 0, sizeKnown: true };

        const trashId = randomCap();
        const originalName = basename(sourcePath);
        if (!this.isOwnedTrashItem(trashId, originalName)) {
          conflicts.push({ code: "boundary_denied", message: `Invalid entry name for trash: ${originalName}` });
          continue;
        }

        const destDir = this.itemDir(trashId);
        const destPath = this.payloadPath(trashId, originalName);
        await ensurePrivateDir(destDir);

        const item: TrashItem = {
          trashId,
          originalPath: sourcePath,
          originalName,
          kind: entryKindFromStats(st),
          size: sizeInfo.size,
          sizeKnown: sizeInfo.sizeKnown,
          deletedAt: new Date().toISOString(),
          revision: currentRev,
        };

        try {
          // Persist per-item metadata FIRST so crashes before index update still recover cleanly.
          await writePrivateJsonAtomic(join(destDir, "meta.json"), item);
          await moveIntoTrashSafely(sourcePath, destPath, currentRev);
        } catch (error) {
          await rm(destDir, { recursive: true, force: true }).catch(() => {});
          conflicts.push({
            code: "boundary_denied",
            message: error instanceof Error ? error.message : "Failed to move entry to trash",
          });
          continue;
        }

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
          if (!item || !this.isOwnedTrashItem(item.trashId, item.originalName)) {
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
            await this.roots.assertConfinedNoSymlinkAncestors(session, destHandle.handle.lexicalPath);
            targetDir = await realpath(destHandle.handle.lexicalPath);
            targetRootId = destHandle.root.rootId;
          } else {
            // Re-validate original parent directory without trusting unverified symlinked ancestors.
            const origParent = dirname(item.originalPath);
            const canonicalParent = await realpath(origParent).catch(() => null);
            if (!canonicalParent) {
              return {
                op: input.op,
                status: "conflict",
                conflict: {
                  code: "boundary_denied",
                  message: "Original parent directory no longer exists; choose an authorized restore destination",
                },
                committedAt: new Date().toISOString(),
              };
            }
            const grant = this.roots.findAuthorizingRoot(session, canonicalParent);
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
            await this.roots.assertConfinedNoSymlinkAncestors(session, canonicalParent);
            targetDir = canonicalParent;
            targetRootId = grant.rootId;
          }

          if (!this.roots.hasWriteAccess(session, targetDir)) {
            return {
              op: input.op,
              status: "conflict",
              conflict: { code: "boundary_denied", message: "Restore destination is read-only" },
              committedAt: new Date().toISOString(),
            };
          }

          const srcPayload = this.payloadPath(item.trashId, item.originalName);
          const srcStat = await statOptional(srcPayload);
          if (!srcStat) {
            this.items.delete(item.trashId);
            await this.persistIndex();
            return {
              op: input.op,
              status: "conflict",
              conflict: { code: "not_found", message: "Trash payload missing on disk" },
              committedAt: new Date().toISOString(),
            };
          }

          const desiredPath = join(targetDir, item.originalName);
          let finalDest = desiredPath;
          let replaceBackup: string | null = null;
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
            if (input.policy === "replace" && existing.isFile() && item.kind === "file") {
              // Preserve displaced file in backup until restore move succeeds!
              replaceBackup = join(targetDir, `.${item.originalName}${BACKUP_MARKER}${randomCap().slice(0, 8)}`);
              await rename(desiredPath, replaceBackup);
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

          try {
            await moveIntoTrashSafely(srcPayload, finalDest, formatRevision(srcStat));
            if (replaceBackup) {
              await rm(replaceBackup, { force: true }).catch(() => {});
            }
          } catch (error) {
            if (replaceBackup) {
              await rename(replaceBackup, desiredPath).catch(() => {});
            }
            throw error;
          }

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
    hasUnknownSizes: boolean;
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
    const hasUnknownSizes = selected.some((item) => !item.sizeKnown);
    return {
      confirmToken: token,
      expiresAt: new Date(expiresAtMs).toISOString(),
      count: selected.length,
      totalBytes,
      hasUnknownSizes,
      items: selected,
    };
  }

  async purge(input: { session: string; confirmToken: string; op: string }): Promise<{
    purgedCount: number;
    reclaimedBytes: number;
  }> {
    this.roots.requireSession(input.session);
    await this.ensureLoaded();
    const opHash = this.journal.hashRequest("trash.purge", {
      confirmToken: input.confirmToken,
      session: input.session,
    });

    return this.mutex.run("trash-mutation", async () => {
      const prev = await this.journal.lookup(input.op, opHash);
      if (prev && prev.status === "committed" && prev.message) {
        const parsed = JSON.parse(prev.message) as { purgedCount: number; reclaimedBytes: number };
        return parsed;
      }

      this.pruneTokens();
      const pending = this.purgeTokens.get(input.confirmToken);
      if (!pending || pending.sessionId !== input.session) {
        throw new Error("Purge confirmation token is invalid, expired, or already used");
      }
      this.purgeTokens.delete(input.confirmToken);
      await this.journal.recordIntent(input.op, "trash.purge", opHash);

      let purgedCount = 0;
      let reclaimedBytes = 0;
      const trashBase = resolve(this.trashRoot);

      for (const trashId of pending.trashIds) {
        const item = this.items.get(trashId);
        if (!item || !this.isOwnedTrashItem(item.trashId, item.originalName)) continue;
        const ownedDir = resolve(this.itemDir(trashId));
        if (dirname(ownedDir) !== trashBase) continue;
        await rm(ownedDir, { recursive: true, force: true });
        this.items.delete(trashId);
        purgedCount += 1;
        reclaimedBytes += item.size;
      }
      if (purgedCount > 0) {
        await this.persistIndex();
      }
      const result = { purgedCount, reclaimedBytes };
      await this.journal.recordSettled(input.op, "trash.purge", opHash, {
        op: input.op,
        status: "committed",
        message: JSON.stringify(result),
        committedAt: new Date().toISOString(),
      });
      return result;
    });
  }

  private pruneTokens(): void {
    const now = Date.now();
    for (const [token, pending] of this.purgeTokens) {
      if (pending.expiresAtMs <= now) this.purgeTokens.delete(token);
    }
  }
}

async function measureDirectorySizeBounded(dirPath: string, rootDev: bigint): Promise<{ size: number; sizeKnown: boolean }> {
  let size = 0;
  let count = 0;
  const queue: string[] = [dirPath];
  while (queue.length > 0) {
    const next = queue.shift()!;
    const names = await readdir(next).catch(() => null);
    if (!names) return { size, sizeKnown: false };
    for (const name of names) {
      count += 1;
      if (count > MAX_SIZE_WALK_ENTRIES) {
        return { size, sizeKnown: false };
      }
      const child = join(next, name);
      const st = await statOptional(child).catch(() => null);
      if (!st || st.isSymbolicLink() || st.dev !== rootDev) continue;
      if (st.isFile()) size += Number(st.size);
      else if (st.isDirectory()) queue.push(child);
    }
  }
  return { size, sizeKnown: true };
}

/**
 * Moves `sourcePath` to `destPath`. On cross-volume `EXDEV`, pre-validates that no symlinks,
 * nested mounts, or special files exist, copies completely, verifies source remained unchanged,
 * and ONLY THEN unlinks the source.
 */
async function moveIntoTrashSafely(sourcePath: string, destPath: string, expectedSourceRev: string): Promise<void> {
  try {
    await rename(sourcePath, destPath);
    return;
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code !== "EXDEV") {
      throw error;
    }
  }
  const rootStat = await lstat(sourcePath, { bigint: true });
  await validateCrossVolumeCopyable(sourcePath, rootStat.dev);
  await copyCrossVolumeStrict(sourcePath, destPath, rootStat.dev);
  // Confirm top-level source revision did not mutate before unlinking source!
  const postStat = await lstat(sourcePath, { bigint: true });
  if (formatRevision(postStat) !== expectedSourceRev) {
    await rm(destPath, { recursive: true, force: true }).catch(() => {});
    throw new Error("Source entry changed concurrently during cross-volume move; original preserved");
  }
  await rm(sourcePath, { recursive: true, force: true });
}

async function validateCrossVolumeCopyable(targetPath: string, rootDev: bigint): Promise<void> {
  const st = await lstat(targetPath, { bigint: true });
  if (st.isSymbolicLink()) {
    throw new Error("Cross-volume trash of symbolic links is not supported");
  }
  if (st.dev !== rootDev) {
    throw new Error("Cross-volume trash refuses to cross nested mountpoints");
  }
  if (st.isDirectory()) {
    for (const child of await readdir(targetPath)) {
      await validateCrossVolumeCopyable(join(targetPath, child), rootDev);
    }
  } else if (!st.isFile()) {
    throw new Error("Special filesystem entries cannot be moved across volumes");
  }
}

async function copyCrossVolumeStrict(sourcePath: string, destPath: string, rootDev: bigint): Promise<void> {
  const st = await lstat(sourcePath, { bigint: true });
  if (st.isSymbolicLink() || st.dev !== rootDev) {
    throw new Error("Unexpected symbolic link or mountpoint encountered during cross-volume copy");
  }
  if (st.isDirectory()) {
    await mkdir(destPath, { recursive: false, mode: Number(st.mode) & 0o777 });
    for (const child of await readdir(sourcePath)) {
      await copyCrossVolumeStrict(join(sourcePath, child), join(destPath, child), rootDev);
    }
  } else if (st.isFile()) {
    await copySingleFileAtomic(sourcePath, destPath, Number(st.mode) & 0o777);
  } else {
    throw new Error("Special filesystem entry cannot be copied across volumes");
  }
}
