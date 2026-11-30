import { chmod, lstat, readdir, realpath, rename } from "node:fs/promises";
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
  entryKindFromStats,
  type FilesystemService,
  formatRevision,
  publishDirectoryNoReplace,
  publishFileNoReplace,
  readLinuxMountpoints,
  removeVerifiedManifestSource,
  rollbackBackupSafe,
  safeRemoveTree,
  statOptional,
  verifyCopiedTreeManifestOnSource,
  verifyPublishedTreeManifestOnDestination,
} from "./filesystem";
import type { ObjectIdentity, OperationJournal } from "./journal";
import { isPathWithin, type RootManager, type SessionRecord } from "./roots";
import {
  BACKUP_MARKER,
  ensurePrivateDir,
  KeyedMutex,
  randomCap,
  readPrivateJson,
  safeTruncate,
  STAGING_PREFIX,
  writePrivateJsonAtomic,
} from "./storage";

const StoredTrashRecordSchema = z.strictObject({
  item: TrashItemSchema,
  ownerWorkspacePath: z.string().min(1).max(4096).nullable(),
  payloadLayout: z.enum(["v2", "legacy"]),
});
type StoredTrashRecord = z.infer<typeof StoredTrashRecordSchema>;

const TrashIndexFileV2Schema = z.strictObject({
  version: z.literal(2),
  records: z.array(StoredTrashRecordSchema),
});

const TrashIndexFileV1Schema = z.object({
  version: z.literal(1),
  items: z.array(TrashItemSchema),
});

const TrashMetaV2Schema = z.strictObject({
  version: z.literal(2),
  item: TrashItemSchema,
  ownerWorkspacePath: z.string().min(1).max(4096).nullable(),
  payloadLayout: z.literal("v2"),
});

interface PendingPurgeConfirmation {
  token: string;
  sessionId: string;
  trashIds: string[];
  expiresAtMs: number;
}

const CAP_HEX = /^[0-9a-f]{64}$/;
const MAX_SIZE_WALK_ENTRIES = 5000;
const PAYLOAD_ENTRY_NAME = "payload";

/**
 * Per-host recoverable trash stored privately under `<dataDir>/trash`.
 * - Separates view/restore visibility (`canSessionViewTrash`) from permanent-purge authority (`canSessionPurgeTrash`,
 *   which requires active write authority so a read-only grant can NEVER permanently purge another workspace's trash!).
 * - Stores batch results in typed `JournalResultData` instead of overflowing `OperationReceipt.message`.
 * - Uses manifest-driven cross-volume copy/verify/cleanup with narrowly authorized payload source prefix for restore!
 */
export class TrashService {
  private readonly trashRoot: string;
  private readonly indexPath: string;
  private readonly mutex = new KeyedMutex();
  private readonly records = new Map<string, StoredTrashRecord>();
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
      this.loadPromise = this.loadInternal().catch((err) => {
        this.loadPromise = null;
        throw err;
      });
    }
    return this.loadPromise;
  }

  private async loadInternal(): Promise<void> {
    await ensurePrivateDir(this.trashRoot);
    // Propagate I/O or JSON syntax errors (readPrivateJson returns null ONLY for ENOENT).
    const raw = await readPrivateJson<unknown>(this.indexPath);
    let dirty = false;

    if (raw !== null) {
      const v2 = TrashIndexFileV2Schema.safeParse(raw);
      if (v2.success) {
        for (const rec of v2.data.records) {
          if (!this.isOwnedTrashItem(rec.item.trashId, rec.item.originalName)) continue;
          const p = this.resolvePayloadPath(rec);
          if (await statOptional(p)) {
            this.records.set(rec.item.trashId, rec);
          } else {
            dirty = true;
          }
        }
      } else {
        const v1 = TrashIndexFileV1Schema.safeParse(raw);
        if (v1.success) {
          dirty = true;
          for (const item of v1.data.items) {
            if (!this.isOwnedTrashItem(item.trashId, item.originalName)) continue;
            const migratedItem: TrashItem =
              item.kind === "directory" && item.size === 0 ? { ...item, sizeKnown: false } : item;
            const v2Payload = join(this.itemDir(item.trashId), PAYLOAD_ENTRY_NAME);
            const legacyPayload = join(this.itemDir(item.trashId), item.originalName);
            if (await statOptional(v2Payload)) {
              this.records.set(item.trashId, {
                item: migratedItem,
                ownerWorkspacePath: null,
                payloadLayout: "v2",
              });
            } else if (await statOptional(legacyPayload)) {
              this.records.set(item.trashId, {
                item: migratedItem,
                ownerWorkspacePath: null,
                payloadLayout: "legacy",
              });
            }
          }
        } else {
          throw new Error("Persisted trash index.json is corrupted; refusing to overwrite");
        }
      }
    }

    // Reconcile any orphaned item directories written before a crash updated index.json.
    const dirs = await readdir(this.trashRoot).catch(() => [] as string[]);
    for (const dirName of dirs) {
      if (!CAP_HEX.test(dirName) || this.records.has(dirName)) continue;
      const metaRaw = await readPrivateJson<unknown>(join(this.itemDir(dirName), "meta.json")).catch(() => null);
      const metaV2 = TrashMetaV2Schema.safeParse(metaRaw);
      if (metaV2.success && metaV2.data.item.trashId === dirName) {
        if (
          this.isOwnedTrashItem(metaV2.data.item.trashId, metaV2.data.item.originalName) &&
          (await statOptional(join(this.itemDir(dirName), PAYLOAD_ENTRY_NAME)))
        ) {
          this.records.set(dirName, {
            item: metaV2.data.item,
            ownerWorkspacePath: metaV2.data.ownerWorkspacePath,
            payloadLayout: "v2",
          });
          dirty = true;
        }
        continue;
      }
      const metaV1 = TrashItemSchema.safeParse(metaRaw);
      if (metaV1.success && metaV1.data.trashId === dirName) {
        if (!this.isOwnedTrashItem(metaV1.data.trashId, metaV1.data.originalName)) continue;
        const legacyPayload = join(this.itemDir(dirName), metaV1.data.originalName);
        if (await statOptional(legacyPayload)) {
          const migratedItem: TrashItem =
            metaV1.data.kind === "directory" && metaV1.data.size === 0
              ? { ...metaV1.data, sizeKnown: false }
              : metaV1.data;
          this.records.set(dirName, {
            item: migratedItem,
            ownerWorkspacePath: null,
            payloadLayout: "legacy",
          });
          dirty = true;
        }
      }
    }

    if (dirty) {
      await this.persistIndex();
    }
  }

  /** Visibility check for `trash.list` and `trash.restore` (restore also requires write access to restore destination). */
  private canSessionViewTrash(session: SessionRecord, rec: StoredTrashRecord): boolean {
    if (rec.ownerWorkspacePath && rec.ownerWorkspacePath === session.workspaceGrant.canonicalPath) {
      return true;
    }
    const origParent = dirname(rec.item.originalPath);
    return Boolean(this.roots.findAuthorizingRoot(session, origParent));
  }

  /**
   * Destructive authorization check for `trash.preview-purge` and `trash.purge`:
   * requires either owning workspace WITH write access, OR explicit write access to the item's original parent!
   * A read-only grant covering another workspace's parent NEVER grants permanent purge authority!
   */
  private canSessionPurgeTrash(session: SessionRecord, rec: StoredTrashRecord): boolean {
    const origParent = dirname(rec.item.originalPath);
    if (rec.ownerWorkspacePath && rec.ownerWorkspacePath === session.workspaceGrant.canonicalPath) {
      return (
        this.roots.hasWriteAccess(session, session.workspaceGrant.canonicalPath) ||
        this.roots.hasWriteAccess(session, origParent)
      );
    }
    return this.roots.hasWriteAccess(session, origParent);
  }

  private isOwnedTrashItem(trashId: string, originalName: string): boolean {
    if (!CAP_HEX.test(trashId) || !isValidSegmentName(originalName)) return false;
    const itemDir = resolve(this.itemDir(trashId));
    const trashBase = resolve(this.trashRoot);
    if (dirname(itemDir) !== trashBase) return false;
    const v2Payload = resolve(join(itemDir, PAYLOAD_ENTRY_NAME));
    return dirname(v2Payload) === itemDir && isPathWithin(trashBase, v2Payload);
  }

  private itemDir(trashId: string): string {
    if (!CAP_HEX.test(trashId)) throw new Error("Invalid trash item identifier");
    return join(this.trashRoot, trashId);
  }

  private resolvePayloadPath(rec: StoredTrashRecord): string {
    if (rec.payloadLayout === "legacy") {
      if (!isValidSegmentName(rec.item.originalName)) throw new Error("Invalid trash payload filename");
      return join(this.itemDir(rec.item.trashId), rec.item.originalName);
    }
    return join(this.itemDir(rec.item.trashId), PAYLOAD_ENTRY_NAME);
  }

  private async persistIndex(): Promise<void> {
    const payload = {
      version: 2 as const,
      records: [...this.records.values()].sort((a, b) => b.item.deletedAt.localeCompare(a.item.deletedAt)),
    };
    await writePrivateJsonAtomic(this.indexPath, payload);
  }

  async put(input: {
    session: string;
    entries: Array<{ entry: string; expectedRev: string }>;
    op: string;
  }): Promise<{ trashed: TrashItem[]; conflicts: MutationConflict[] }> {
    await this.ensureLoaded();
    const sessionCheck = this.roots.requireSession(input.session);

    // Reconnect-safe canonical idempotency key (NO ephemeral session or capability IDs!).
    const canonicalEntries = input.entries.map((req) => {
      try {
        const r = this.roots.requireHandle(input.session, req.entry);
        return { path: r.handle.canonicalPath, expectedRev: req.expectedRev };
      } catch {
        return { path: `invalid:${req.entry}`, expectedRev: req.expectedRev };
      }
    });
    const requestHash = this.journal.hashRequest("trash.put", {
      workspacePath: sessionCheck.workspaceGrant.canonicalPath,
      entries: canonicalEntries,
    });

    return this.mutex.run("trash-mutation", async () => {
      const prev = await this.journal.lookupRecord(input.op, requestHash);
      if (prev && prev.receipt.status === "committed" && prev.resultData?.trashPut) {
        return prev.resultData.trashPut;
      }
      await this.journal.beginIntent(input.op, "trash.put", requestHash, { phase: "staging" });

      const trashed: TrashItem[] = [];
      const conflicts: MutationConflict[] = [];
      const linuxMounts = await readLinuxMountpoints({ required: true });

      try {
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

          // Prevent trashing mounted filesystem roots (both st_dev changes and Linux bind-mounts on dirs OR files).
          const parentStat = await statOptional(dirname(sourcePath));
          if ((parentStat && st.dev !== parentStat.dev) || linuxMounts.has(resolve(sourcePath))) {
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
          const destPath = join(destDir, PAYLOAD_ENTRY_NAME);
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
          const record: StoredTrashRecord = {
            item,
            ownerWorkspacePath: sessionCheck.workspaceGrant.canonicalPath,
            payloadLayout: "v2",
          };

          let movedToTrash = false;
          try {
            await writePrivateJsonAtomic(join(destDir, "meta.json"), {
              version: 2 as const,
              item,
              ownerWorkspacePath: record.ownerWorkspacePath,
              payloadLayout: "v2" as const,
            });
            const moveResult = await this.moveCrossVolumeAware({
              sourcePath,
              destPath,
              expectedSourceRev: currentRev,
              allowReplaceDest: false,
            });
            movedToTrash = true;
            if (moveResult.partialSourceCleanupError) {
              conflicts.push({
                code: "partial_cleanup",
                message: safeTruncate(
                  `Copied safely to trash, but source cleanup was partial: ${moveResult.partialSourceCleanupError}`,
                  512,
                ),
              });
            }
          } catch (error) {
            if (!movedToTrash) {
              await safeRemoveTree(destDir).catch(() => {});
            }
            conflicts.push({
              code: "boundary_denied",
              message: safeTruncate(
                error instanceof Error ? error.message : "Failed to move entry to trash",
                512,
              ),
            });
            continue;
          }

          this.records.set(trashId, record);
          trashed.push(item);
        }

        if (trashed.length > 0) {
          await this.persistIndex();
        }
        const result = { trashed, conflicts };
        // Store structured batch result in typed `resultData.trashPut` (NEVER overflow `OperationReceipt.message`!).
        await this.journal.recordSettled(
          input.op,
          "trash.put",
          requestHash,
          {
            op: input.op,
            status: "committed",
            message: `Moved ${trashed.length} item(s) to trash (${conflicts.length} conflict(s))`,
            committedAt: new Date().toISOString(),
          },
          { trashPut: result },
        );
        return result;
      } catch (error) {
        await this.journal
          .recordSettled(input.op, "trash.put", requestHash, {
            op: input.op,
            status: "failed",
            message: safeTruncate(error instanceof Error ? error.message : String(error), 512),
            committedAt: new Date().toISOString(),
          })
          .catch(() => {});
        throw error;
      }
    });
  }

  async list(input: { session: string; cursor?: string; limit: number }): Promise<{
    items: TrashItem[];
    nextCursor: string | null;
    total: number;
  }> {
    const session = this.roots.requireSession(input.session);
    await this.ensureLoaded();
    const visible = [...this.records.values()]
      .filter((rec) => this.canSessionViewTrash(session, rec))
      .map((rec) => rec.item)
      .sort((a, b) => b.deletedAt.localeCompare(a.deletedAt));
    const offset = input.cursor ? Number.parseInt(input.cursor, 10) : 0;
    const safeOffset = Number.isFinite(offset) && offset >= 0 ? offset : 0;
    const page = visible.slice(safeOffset, safeOffset + input.limit);
    const nextCursor = safeOffset + input.limit < visible.length ? String(safeOffset + input.limit) : null;
    return { items: page, nextCursor, total: visible.length };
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

    let destCanonicalForHash: string | null = null;
    if (input.destination) {
      const destHandle = this.roots.requireHandle(input.session, input.destination);
      destCanonicalForHash = destHandle.handle.canonicalPath;
    }

    const receipt = await this.journal.executeIdempotent(
      input.op,
      "trash.restore",
      {
        workspacePath: session.workspaceGrant.canonicalPath,
        trashId: input.trashId,
        destinationPath: destCanonicalForHash,
        policy: input.policy,
      },
      async (updateEvidence) =>
        this.mutex.run("trash-mutation", async () => {
          const rec = this.records.get(input.trashId);
          if (!rec || !this.isOwnedTrashItem(rec.item.trashId, rec.item.originalName)) {
            return {
              op: input.op,
              status: "conflict",
              conflict: { code: "not_found", message: "Trash item was already restored or purged" },
              committedAt: new Date().toISOString(),
            };
          }
          if (!this.canSessionViewTrash(session, rec)) {
            return {
              op: input.op,
              status: "conflict",
              conflict: {
                code: "boundary_denied",
                message: "Trash item belongs to another workspace outside this session's authorized roots",
              },
              committedAt: new Date().toISOString(),
            };
          }

          const item = rec.item;
          let targetDir: string;
          let targetRootId: string;
          if (input.destination) {
            const destHandle = this.roots.requireHandle(input.session, input.destination);
            await this.roots.assertConfinedNoSymlinkAncestors(session, destHandle.handle.lexicalPath);
            targetDir = await realpath(destHandle.handle.lexicalPath);
            targetRootId = destHandle.root.rootId;
          } else {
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

          const srcPayload = this.resolvePayloadPath(rec);
          const srcStat = await statOptional(srcPayload);
          if (!srcStat) {
            this.records.delete(item.trashId);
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
          let replaceBackupIdentity: ObjectIdentity | undefined;
          let allowReplaceDest = false;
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
              const existingCanonical = existing.isSymbolicLink() ? resolve(desiredPath) : await realpath(desiredPath);
              if (this.roots.isProtectedFromDestruction(session, existingCanonical)) {
                return {
                  op: input.op,
                  status: "conflict",
                  conflict: {
                    code: "protected_path",
                    message: `Protected path cannot be replaced during restore: ${item.originalName}`,
                    existingEntry: await this.fsService.buildEntry(session, targetRootId, desiredPath, existing),
                  },
                  committedAt: new Date().toISOString(),
                };
              }
              if (!this.roots.hasWriteAccess(session, existingCanonical)) {
                return {
                  op: input.op,
                  status: "conflict",
                  conflict: {
                    code: "boundary_denied",
                    message: `Restore destination is read-only: ${item.originalName}`,
                    existingEntry: await this.fsService.buildEntry(session, targetRootId, desiredPath, existing),
                  },
                  committedAt: new Date().toISOString(),
                };
              }
              replaceBackup = join(targetDir, `.${item.originalName}${BACKUP_MARKER}${randomCap().slice(0, 8)}`);
              replaceBackupIdentity = { dev: String(existing.dev), ino: String(existing.ino) };
              await updateEvidence({
                phase: "backup_created",
                targetPath: desiredPath,
                priorTargetRev: formatRevision(existing),
                priorTargetIdentity: replaceBackupIdentity,
                backupPath: replaceBackup,
                backupIdentity: replaceBackupIdentity,
              });
              await rename(desiredPath, replaceBackup);
              finalDest = desiredPath;
              allowReplaceDest = true;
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

          await updateEvidence({
            phase: "publishing",
            targetPath: finalDest,
            stagePath: srcPayload,
            stageIdentity: { dev: String(srcStat.dev), ino: String(srcStat.ino) },
          });

          let restoredDest = false;
          let moveResult: { partialSourceCleanupError?: string };
          try {
            moveResult = await this.moveCrossVolumeAware({
              sourcePath: srcPayload,
              destPath: finalDest,
              expectedSourceRev: formatRevision(srcStat),
              allowReplaceDest,
              // Narrowly authorize reading the verified trash payload inside FilePort's private trash root!
              allowSourcePrefix: srcPayload,
            });
            restoredDest = true;
            if (replaceBackup) {
              await safeRemoveTree(replaceBackup).catch(() => {});
              replaceBackup = null;
            }
          } catch (error) {
            if (replaceBackup && !restoredDest) {
              // Non-clobbering backup restore: retains backup if a competing entry appeared at desiredPath!
              const rb = await rollbackBackupSafe(replaceBackup, desiredPath, replaceBackupIdentity);
              if (rb.restored) replaceBackup = null;
            }
            if ((error as NodeJS.ErrnoException)?.code === "EEXIST") {
              const raced = await statOptional(finalDest);
              return {
                op: input.op,
                status: "conflict",
                conflict: {
                  code: "exists",
                  message: `Competing entry appeared at restore destination: ${item.originalName}`,
                  existingEntry: raced
                    ? await this.fsService.buildEntry(session, targetRootId, finalDest, raced)
                    : undefined,
                },
                committedAt: new Date().toISOString(),
              };
            }
            throw error;
          }

          const entry = await this.fsService.buildEntry(session, targetRootId, finalDest);

          // Keep the trash record & recovery directory intact if payload cleanup did not complete!
          if (moveResult.partialSourceCleanupError) {
            return {
              op: input.op,
              status: "committed",
              entry,
              message: safeTruncate(
                `Restored to destination, but trash cleanup did not finish (record retained): ${moveResult.partialSourceCleanupError}`,
                512,
              ),
              committedAt: new Date().toISOString(),
            };
          }

          await safeRemoveTree(this.itemDir(item.trashId)).catch(() => {});
          this.records.delete(item.trashId);
          await this.persistIndex();
          return {
            op: input.op,
            status: "committed",
            entry,
            committedAt: new Date().toISOString(),
          };
        }),
    );

    // Reissue fresh entry handle when replaying a settled restore receipt across reconnects!
    if (receipt.status === "committed" && receipt.entry) {
      const restoredPath = receipt.entry.displayPath;
      const authRoot = this.roots.findAuthorizingRoot(session, restoredPath);
      const st = await statOptional(restoredPath).catch(() => null);
      if (authRoot && st) {
        return { ...receipt, entry: await this.fsService.buildEntry(session, authRoot.rootId, restoredPath, st) };
      }
    }
    return receipt;
  }

  async previewPurge(input: { session: string; trashIds?: string[]; all: boolean }): Promise<{
    confirmToken: string;
    expiresAt: string;
    count: number;
    totalBytes: number;
    hasUnknownSizes: boolean;
    items: TrashItem[];
  }> {
    const session = this.roots.requireSession(input.session);
    await this.ensureLoaded();
    this.pruneTokens();

    const selectedRecords: StoredTrashRecord[] = input.all
      ? [...this.records.values()].filter((rec) => this.canSessionPurgeTrash(session, rec))
      : (input.trashIds ?? [])
          .map((id) => this.records.get(id))
          .filter((rec): rec is StoredTrashRecord => Boolean(rec && this.canSessionPurgeTrash(session, rec)));

    const selected = selectedRecords.map((rec) => rec.item);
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
    const session = this.roots.requireSession(input.session);
    await this.ensureLoaded();
    const opHash = this.journal.hashRequest("trash.purge", {
      confirmToken: input.confirmToken,
      workspacePath: session.workspaceGrant.canonicalPath,
    });

    return this.mutex.run("trash-mutation", async () => {
      const prev = await this.journal.lookupRecord(input.op, opHash);
      if (prev && prev.receipt.status === "committed" && prev.resultData?.trashPurge) {
        return prev.resultData.trashPurge;
      }

      this.pruneTokens();
      const pending = this.purgeTokens.get(input.confirmToken);
      if (!pending || pending.sessionId !== input.session) {
        throw new Error("Purge confirmation token is invalid, expired, or already used");
      }
      this.purgeTokens.delete(input.confirmToken);
      await this.journal.beginIntent(input.op, "trash.purge", opHash, { phase: "staging" });

      let purgedCount = 0;
      let reclaimedBytes = 0;
      const trashBase = resolve(this.trashRoot);

      try {
        for (const trashId of pending.trashIds) {
          const rec = this.records.get(trashId);
          if (!rec || !this.isOwnedTrashItem(rec.item.trashId, rec.item.originalName)) continue;
          // Recheck destructive purge authorization at token consumption time!
          if (!this.canSessionPurgeTrash(session, rec)) continue;
          const ownedDir = resolve(this.itemDir(trashId));
          if (dirname(ownedDir) !== trashBase) continue;
          await safeRemoveTree(ownedDir);
          this.records.delete(trashId);
          purgedCount += 1;
          reclaimedBytes += rec.item.size;
        }
        if (purgedCount > 0) {
          await this.persistIndex();
        }
        const result = { purgedCount, reclaimedBytes };
        await this.journal.recordSettled(
          input.op,
          "trash.purge",
          opHash,
          {
            op: input.op,
            status: "committed",
            message: `Purged ${purgedCount} item(s), reclaimed ${reclaimedBytes} bytes`,
            committedAt: new Date().toISOString(),
          },
          { trashPurge: result },
        );
        return result;
      } catch (error) {
        await this.journal
          .recordSettled(input.op, "trash.purge", opHash, {
            op: input.op,
            status: "failed",
            message: safeTruncate(error instanceof Error ? error.message : String(error), 512),
            committedAt: new Date().toISOString(),
          })
          .catch(() => {});
        throw error;
      }
    });
  }

  /**
   * Moves `sourcePath` to `destPath` safely without overwriting competing entries when `!allowReplaceDest`:
   * - Same-volume no-replace uses `publishFileNoReplace` (files/links) or `publishDirectoryNoReplace` (dirs).
   * - Cross-volume `EXDEV` stages into a sibling temp path with full `CopiedTreeManifest`, verifies source
   *   directory membership & files, publishes atomically, verifies destination against manifest, and executes
   *   manifest-driven source cleanup that NEVER deletes uncopied/changed descendants!
   */
  private async moveCrossVolumeAware(input: {
    sourcePath: string;
    destPath: string;
    expectedSourceRev: string;
    allowReplaceDest: boolean;
    allowSourcePrefix?: string;
  }): Promise<{ partialSourceCleanupError?: string }> {
    const srcStat = await lstat(input.sourcePath, { bigint: true });
    try {
      if (input.allowReplaceDest) {
        await rename(input.sourcePath, input.destPath);
        return {};
      }
      if (!srcStat.isDirectory()) {
        const pub = await publishFileNoReplace(input.sourcePath, input.destPath, {
          removeSource: true,
          mode: Number(srcStat.mode) & 0o777,
        });
        return pub.sourceRemoved ? {} : { partialSourceCleanupError: pub.sourceCleanupError ?? "Source unlink failed" };
      }
      const pub = await publishDirectoryNoReplace(input.sourcePath, input.destPath, { expectedSrcStat: srcStat });
      return pub.sourceRemoved ? {} : { partialSourceCleanupError: pub.sourceCleanupError ?? "Source rmdir failed" };
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code !== "EXDEV") {
        throw error;
      }
    }

    // Cross-volume EXDEV fallback: stage completely in destination directory with full manifest!
    const stageDest = join(dirname(input.destPath), `${STAGING_PREFIX}tr-${process.pid}-${randomCap().slice(0, 10)}`);
    let published = false;
    let copyRes: Awaited<ReturnType<FilesystemService["copyTreeSafe"]>>;
    try {
      copyRes = await this.fsService.copyTreeSafe({
        sourcePath: input.sourcePath,
        destPath: stageDest,
        maxDepth: 64,
        maxEntries: 50_000,
        counter: { count: 0 },
        shouldCancel: () => false,
        strictComplete: true,
        allowSourcePrefix: input.allowSourcePrefix,
        deferRootDirMode: srcStat.isDirectory() && !input.allowReplaceDest,
      });
      if (copyRes.skippedCount > 0) {
        throw new Error("Cross-volume trash/restore skipped entries; refusing to delete source");
      }
      const postStat = await lstat(input.sourcePath, { bigint: true });
      if (formatRevision(postStat) !== input.expectedSourceRev) {
        throw new Error("Source entry changed concurrently during cross-volume move; original preserved");
      }
      await verifyCopiedTreeManifestOnSource(copyRes.manifest);

      if (input.allowReplaceDest) {
        await rename(stageDest, input.destPath);
        if (srcStat.isDirectory() && copyRes.manifest.rootDirMode !== undefined && process.platform !== "win32") {
          await chmod(input.destPath, copyRes.manifest.rootDirMode);
        }
      } else if (srcStat.isFile()) {
        const pub = await publishFileNoReplace(stageDest, input.destPath, {
          removeSource: true,
          mode: Number(srcStat.mode) & 0o777,
        });
        if (!pub.sourceRemoved) {
          await safeRemoveTree(stageDest).catch(() => {});
        }
      } else {
        await publishDirectoryNoReplace(stageDest, input.destPath, {
          finalMode: copyRes.manifest.rootDirMode,
        });
      }
      published = true;
    } catch (error) {
      if (!published) {
        await safeRemoveTree(stageDest).catch(() => {});
      }
      throw error;
    }

    // Destination is published — verify destination against manifest BEFORE manifest-driven source cleanup!
    try {
      await verifyPublishedTreeManifestOnDestination(copyRes.manifest, input.destPath);
      const cleanup = await removeVerifiedManifestSource(copyRes.manifest);
      if (!cleanup.fullyCleaned) {
        const parts: string[] = [];
        if (cleanup.preservedPaths.length > 0) {
          parts.push(`preserved ${cleanup.preservedPaths.length} changed/uncopied entry(ies)`);
        }
        if (cleanup.errors.length > 0) {
          parts.push(cleanup.errors.slice(0, 2).join("; "));
        }
        return { partialSourceCleanupError: parts.join("; ") || "Source cleanup incomplete" };
      }
      return {};
    } catch (error) {
      return { partialSourceCleanupError: error instanceof Error ? error.message : String(error) };
    }
  }

  private pruneTokens(): void {
    const now = Date.now();
    for (const [token, pending] of this.purgeTokens) {
      if (pending.expiresAtMs <= now) this.purgeTokens.delete(token);
    }
  }
}

async function measureDirectorySizeBounded(
  dirPath: string,
  rootDev: bigint,
): Promise<{ size: number; sizeKnown: boolean }> {
  let size = 0;
  let count = 0;
  const linuxMounts = await readLinuxMountpoints();
  const rootResolved = resolve(dirPath);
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
      const resolvedChild = resolve(child);
      if (resolvedChild !== rootResolved && linuxMounts.has(resolvedChild)) continue;
      if (st.isFile()) size += Number(st.size);
      else if (st.isDirectory()) queue.push(child);
    }
  }
  return { size, sizeKnown: true };
}
