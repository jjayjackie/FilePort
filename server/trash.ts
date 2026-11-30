import { chmod, lstat, mkdir, readdir, realpath, rename, rmdir, unlink, utimes } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { z } from "zod";
import { isValidSegmentName } from "../shared/frames";
import {
  makeConflict,
  TrashItemSchema,
  type ConflictPolicy,
  type MutationConflict,
  type OperationReceipt,
  type TrashItem,
} from "../shared/schemas";
import {
  assertVolumeSupportsHardLinks,
  buildKeepBothName,
  checkIsMountpoint,
  createDisplacedBackupVerified,
  DisplacementUncertainError,
  disposeVerifiedBackup,
  entryKindFromStats,
  type FilesystemService,
  formatRevision,
  publishDirectoryNoReplace,
  publishFileNoReplace,
  publishSymlinkNoReplace,
  readLinuxMountpoints,
  removeOwnedStageTree,
  removeVerifiedManifestSource,
  rollbackBackupSafe,
  safeRemoveTree,
  statOptional,
  type VerifiedBackupResult,
  verifyCopiedTreeManifestOnSource,
  verifyPublishedTreeManifestOnDestination,
} from "./filesystem";
import type { ObjectIdentity, OperationJournal } from "./journal";
import { isPathWithin, type RootManager, type SessionRecord } from "./roots";
import {
  ensurePrivateDir,
  ISOLATE_PREFIX,
  KeyedMutex,
  randomCap,
  readPrivateJson,
  safeTruncate,
  STAGING_PREFIX,
  syncDirectory,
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
const MAX_PURGE_BATCH_SIZE = 500;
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
   * Destructive consumption check for `trash.restore`, `trash.preview-purge`, and `trash.purge`:
   * ALWAYS requires active write authority over the item's original parent scope (`origParent`).
   * An owning workspace can STILL view its items in `trash.list` (`canSessionViewTrash`), but once an
   * external root grant is revoked or downgraded to read-only, the workspace CANNOT purge or restore
   * (even to an alternate destination) items from that revoked scope!
   */
  private canSessionPurgeTrash(session: SessionRecord, rec: StoredTrashRecord): boolean {
    const origParent = dirname(rec.item.originalPath);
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

  private async verifyDirectoryTreeManifest(
    rootDir: string,
    expectedTree: ReadonlyArray<{
      relativePath: string;
      kind: "file" | "directory" | "link" | "other";
      expectedRev: string;
    }>,
  ): Promise<boolean> {
    const expectedMap = new Map<string, { kind: "file" | "directory" | "link" | "other"; expectedRev: string }>();
    for (const item of expectedTree) {
      expectedMap.set(item.relativePath, { kind: item.kind, expectedRev: item.expectedRev });
    }
    let matchedCount = 0;
    const walk = async (dirPath: string, relPrefix: string): Promise<boolean> => {
      const dirents = await readdir(dirPath, { withFileTypes: true }).catch(() => null);
      if (!dirents) return false;
      for (const dirent of dirents) {
        // NEVER skip internal artifact filenames: if a recovery backup or staging artifact exists inside
        // the source directory that was not transferred to the destination, verification MUST fail!
        const rel = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
        const expected = expectedMap.get(rel);
        if (!expected) return false;
        const fullPath = join(dirPath, dirent.name);
        const st = await lstat(fullPath, { bigint: true }).catch(() => null);
        if (!st) return false;
        const actualKind = entryKindFromStats(st);
        const actualRev = formatRevision(st);
        if (actualKind !== expected.kind || actualRev !== expected.expectedRev) {
          return false;
        }
        matchedCount += 1;
        if (actualKind === "directory") {
          const ok = await walk(fullPath, rel);
          if (!ok) return false;
        }
      }
      return true;
    };
    const walkedOk = await walk(rootDir, "");
    return walkedOk && matchedCount === expectedMap.size;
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
    entries: Array<{
      entry: string;
      expectedRev: string;
      expectedTree?: Array<{
        relativePath: string;
        kind: "file" | "directory" | "link" | "other";
        expectedRev: string;
      }>;
    }>;
    op: string;
  }): Promise<{ trashed: TrashItem[]; conflicts: MutationConflict[] }> {
    await this.ensureLoaded();
    const sessionCheck = this.roots.requireSession(input.session);

    // Reconnect-safe canonical idempotency key (NO ephemeral session or capability IDs!).
    const canonicalEntries = input.entries.map((req) => {
      try {
        const r = this.roots.requireHandle(input.session, req.entry);
        return { path: r.handle.canonicalPath, expectedRev: req.expectedRev, expectedTree: req.expectedTree };
      } catch {
        return { path: `invalid:${req.entry}`, expectedRev: req.expectedRev, expectedTree: req.expectedTree };
      }
    });
    const requestHash = this.journal.hashRequest("trash.put", {
      workspacePath: sessionCheck.workspaceGrant.canonicalPath,
      entries: canonicalEntries,
    });
    const rawRequestHash = this.journal.hashRequest("trash.put.raw", {
      workspacePath: sessionCheck.workspaceGrant.canonicalPath,
      entries: input.entries,
    });

    return this.mutex.run("trash-mutation", async () => {
      // Handle replays even after a completed trash.put removed the original source capabilities.
      // Validate exact requestHash OR exact rawRequestHash, and NEVER fall through to re-mutation if settled!
      const settledByOp = await this.journal.lookupSettledByOp(input.op, "trash.put");
      if (settledByOp) {
        const hashMatches = settledByOp.requestHash === requestHash;
        const rawMatches = Boolean(settledByOp.rawRequestHash && settledByOp.rawRequestHash === rawRequestHash);
        if (!hashMatches && !rawMatches) {
          throw new Error(`Operation ID ${input.op} was already used with a different trash.put payload`);
        }
        if (settledByOp.receipt.status === "committed" && settledByOp.resultData?.trashPut) {
          return settledByOp.resultData.trashPut;
        }
        return {
          trashed: settledByOp.resultData?.trashPut?.trashed ?? [],
          conflicts: settledByOp.resultData?.trashPut?.conflicts ?? [
            makeConflict({
              code: "partial_cleanup",
              message:
                settledByOp.receipt.message ??
                "Previous trash.put operation ended in an uncertain state; inspect trash before retrying",
            }),
          ],
        };
      }

      const prev = await this.journal.lookupRecord(input.op, requestHash);
      if (prev) {
        if (prev.receipt.status === "committed" && prev.resultData?.trashPut) {
          return prev.resultData.trashPut;
        }
        return {
          trashed: prev.resultData?.trashPut?.trashed ?? [],
          conflicts: prev.resultData?.trashPut?.conflicts ?? [
            makeConflict({
              code: "partial_cleanup",
              message: prev.receipt.message ?? "Previous trash.put operation ended in an uncertain state",
            }),
          ],
        };
      }
      await this.journal.beginIntent(
        input.op,
        "trash.put",
        requestHash,
        {
          phase: "staging",
          isBatch: true,
          plannedItemCount: input.entries.length,
          batchItems: [],
        },
        {
          ownerWorkspaceRoot: sessionCheck.workspaceGrant.canonicalPath,
          rawRequestHash,
        },
      );

      const trashed: TrashItem[] = [];
      const conflicts: MutationConflict[] = [];
      let hadUncertain = false;

      try {
        let itemIndex = 0;
        for (const req of input.entries) {
          const itemKey = `trash-put-${itemIndex}`;
          itemIndex += 1;
          let resolved: ReturnType<RootManager["requireHandle"]>;
          try {
            resolved = this.roots.requireHandle(input.session, req.entry);
            await this.roots.assertConfinedNoSymlinkAncestors(resolved.session, resolved.handle.lexicalPath, {
              allowFinalSymlink: true,
            });
          } catch (error) {
            conflicts.push(
              makeConflict({
                code: "boundary_denied",
                message: error instanceof Error ? error.message : "Invalid file handle",
              }),
            );
            continue;
          }
          const { session, handle, root } = resolved;
          const sourcePath = handle.lexicalPath;
          const sourceParent = dirname(sourcePath);
          if (this.roots.isProtectedFromDestruction(session, handle.canonicalPath)) {
            conflicts.push(
              makeConflict({
                code: "protected_path",
                message: `Protected root or ancestor directory cannot be deleted: ${basename(sourcePath)}`,
              }),
            );
            continue;
          }
          if (!this.roots.hasWriteAccess(session, sourceParent)) {
            conflicts.push(
              makeConflict({
                code: "boundary_denied",
                message: `Parent directory is read-only: ${basename(sourcePath)}`,
              }),
            );
            continue;
          }
          const st = await statOptional(sourcePath);
          if (!st) {
            conflicts.push(makeConflict({ code: "not_found", message: `Entry no longer exists: ${basename(sourcePath)}` }));
            continue;
          }
          const currentRev = formatRevision(st);
          if (currentRev !== req.expectedRev) {
            conflicts.push(
              makeConflict({
                code: "revision_mismatch",
                message: `Entry changed on disk since preview: ${basename(sourcePath)}`,
                existingEntry: await this.fsService.buildEntry(session, root.rootId, sourcePath, st),
              }),
            );
            continue;
          }

          if (req.expectedTree && st.isDirectory()) {
            const manifestMatches = await this.verifyDirectoryTreeManifest(sourcePath, req.expectedTree);
            if (!manifestMatches) {
              conflicts.push(
                makeConflict({
                  code: "revision_mismatch",
                  message: `Nested entry changed inside directory before cleanup: ${basename(sourcePath)}`,
                  existingEntry: await this.fsService.buildEntry(session, root.rootId, sourcePath, st),
                }),
              );
              continue;
            }
          }

          // Prevent trashing mounted filesystem roots (both st_dev changes and Linux bind-mounts on dirs OR files).
          if (!st.isSymbolicLink()) {
            const mountCheck = await checkIsMountpoint(sourcePath);
            if (mountCheck.isMount) {
              conflicts.push(
                makeConflict({
                  code: "protected_path",
                  message: `Refusing to trash mounted filesystem root: ${basename(sourcePath)}`,
                }),
              );
              continue;
            }
          }

          const sizeInfo = st.isFile()
            ? { size: Number(st.size), sizeKnown: true }
            : st.isDirectory()
              ? await measureDirectorySizeBounded(sourcePath, st.dev)
              : { size: 0, sizeKnown: true };

          const trashId = randomCap();
          const originalName = basename(sourcePath);
          if (!this.isOwnedTrashItem(trashId, originalName)) {
            conflicts.push(makeConflict({ code: "boundary_denied", message: `Invalid entry name for trash: ${originalName}` }));
            continue;
          }

          const destDir = this.itemDir(trashId);
          const destPath = join(destDir, PAYLOAD_ENTRY_NAME);
          // Exclusively create the private trash item dir so `payload` inside it has zero competitors!
          await mkdir(destDir, { recursive: false, mode: 0o700 });
          await ensurePrivateDir(destDir, true);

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

          const metaPath = join(destDir, "meta.json");
          let movedToTrash = false;
          try {
            await writePrivateJsonAtomic(metaPath, {
              version: 2 as const,
              item,
              ownerWorkspacePath: record.ownerWorkspacePath,
              payloadLayout: "v2" as const,
            });
            await this.journal.upsertBatchItemEvidence(input.op, {
              itemKey,
              phase: "publishing",
              targetPath: destPath,
              priorTargetRev: null,
              stagePath: sourcePath,
              stageIdentity: { dev: String(st.dev), ino: String(st.ino) },
              // Record trashItem BEFORE moving so crash recovery after move reconstructs trashPut accurately!
              trashItem: item,
              // Live user source is NEVER disposable on crash recovery!
              stageDisposable: false,
            });
            const moveResult = await this.moveCrossVolumeAware({
              session,
              sourcePath,
              destPath,
              expectedSourceRev: currentRev,
              exclusivePrivateDestParent: true,
              expectedTree: req.expectedTree,
              onSourceIsolated: async (isolatedPath, isoIdentity) => {
                await this.journal.upsertBatchItemEvidence(input.op, {
                  itemKey,
                  phase: "publishing",
                  targetPath: destPath,
                  priorTargetRev: null,
                  stagePath: isolatedPath,
                  stageIdentity: isoIdentity,
                  trashItem: item,
                  stageDisposable: false,
                });
              },
              checkAuthority: () =>
                this.roots.hasWriteAccess(session, sourceParent) &&
                !this.roots.isProtectedFromDestruction(session, handle.canonicalPath),
            });
            if (moveResult.manifestMismatch) {
              if (moveResult.manifestMismatch.restoredCleanly) {
                await unlink(metaPath).catch(() => {});
                await rmdir(destDir).catch(() => {});
                await this.journal.upsertBatchItemEvidence(input.op, {
                  itemKey,
                  phase: "failed",
                  targetPath: destPath,
                  stagePath: sourcePath,
                  stageDisposable: false,
                });
                conflicts.push(
                  makeConflict({
                    code: "revision_mismatch",
                    message: `Nested entry changed inside directory during isolation; source restored: ${originalName}`,
                    affectedNames: [originalName],
                    affectedCount: 1,
                  }),
                );
                continue;
              }
              movedToTrash = true;
              this.records.set(trashId, record);
              trashed.push(item);
              await this.journal.upsertBatchItemEvidence(input.op, {
                itemKey,
                phase: "committed",
                targetPath: destPath,
                publishedPath: destPath,
                trashItem: item,
                stageDisposable: false,
              });
              conflicts.push(
                makeConflict({
                  code: "revision_mismatch",
                  message: `Nested entry changed inside directory during isolation; preserved safely in trash: ${originalName}`,
                  affectedNames: [originalName],
                  affectedCount: 1,
                }),
              );
              continue;
            }
            movedToTrash = true;
            await this.journal.upsertBatchItemEvidence(input.op, {
              itemKey,
              phase: "committed",
              targetPath: destPath,
              publishedPath: destPath,
              trashItem: item,
              stageDisposable: false,
            });
            if (moveResult.partialSourceCleanupError) {
              conflicts.push(
                makeConflict({
                  code: "partial_cleanup",
                  message: `Copied safely to trash, but source cleanup was partial: ${moveResult.partialSourceCleanupError}`,
                  affectedNames: moveResult.preservedPaths ?? [originalName],
                  affectedCount: (moveResult.preservedPaths?.length ?? 0) || 1,
                }),
              );
            }
          } catch (error) {
            if (error instanceof DisplacementUncertainError) {
              hadUncertain = true;
            }
            if (!movedToTrash) {
              // NEVER recursively discard destDir if a payload exists inside it! Only remove meta.json + empty dir.
              const payloadExists = await statOptional(destPath);
              if (!payloadExists) {
                await unlink(metaPath).catch(() => {});
                await rmdir(destDir).catch(() => {});
              }
            }
            conflicts.push(
              makeConflict({
                code: error instanceof DisplacementUncertainError ? "partial_cleanup" : "boundary_denied",
                message: error instanceof Error ? error.message : "Failed to move entry to trash",
                affectedNames: [originalName],
                affectedCount: 1,
              }),
            );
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
            status: hadUncertain ? "indeterminate" : "committed",
            ...(conflicts.length > 0 ? { conflict: conflicts[0], warnings: conflicts.slice(0, 10) } : {}),
            message: `Moved ${trashed.length} item(s) to trash (${conflicts.length} conflict(s))`,
            committedAt: new Date().toISOString(),
          },
          {
            trashPut: result,
            requestMeta: {
              destinationPath: sessionCheck.workspaceGrant.canonicalPath,
              canonicalSourcePaths: canonicalEntries.map((e) => e.path),
            },
          },
          {
            ownerWorkspaceRoot: sessionCheck.workspaceGrant.canonicalPath,
            rawRequestHash,
            preserveEvidence: hadUncertain,
          },
        );
        return result;
      } catch (error) {
        if (trashed.length > 0) {
          await this.persistIndex().catch(() => {});
        }
        await this.journal
          .recordSettled(
            input.op,
            "trash.put",
            requestHash,
            {
              op: input.op,
              status: trashed.length > 0 ? "indeterminate" : "failed",
              message: safeTruncate(error instanceof Error ? error.message : String(error), 512),
              committedAt: new Date().toISOString(),
            },
            trashed.length > 0 ? { trashPut: { trashed, conflicts } } : undefined,
            {
              ownerWorkspaceRoot: sessionCheck.workspaceGrant.canonicalPath,
              rawRequestHash,
              preserveEvidence: trashed.length > 0,
            },
          )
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
      async (updateEvidence, markPublished) =>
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
          // Consuming a trash item (including restoring to an alternate directory!) removes the owner's
          // recoverable payload and record — require active destructive write authority over the item's scope!
          if (!this.canSessionPurgeTrash(session, rec)) {
            return {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({
                code: "boundary_denied",
                message: "Write authority over the trash item's original scope is required to consume or restore it",
              }),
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
                conflict: makeConflict({
                  code: "boundary_denied",
                  message: "Original parent directory no longer exists; choose an authorized restore destination",
                }),
                committedAt: new Date().toISOString(),
              };
            }
            const grant = this.roots.findAuthorizingRoot(session, canonicalParent);
            if (!grant) {
              return {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "boundary_denied",
                  message: "Original directory is outside currently authorized roots; choose an authorized destination",
                }),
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
              conflict: makeConflict({ code: "boundary_denied", message: "Restore destination is read-only" }),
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
              conflict: makeConflict({ code: "not_found", message: "Trash payload missing on disk" }),
              committedAt: new Date().toISOString(),
            };
          }

          const desiredPath = join(targetDir, item.originalName);
          const itemPolicyKind: "file" | "directory" = srcStat.isDirectory() ? "directory" : "file";
          let finalDest = desiredPath;
          let verifiedBackup: VerifiedBackupResult | null = null;
          const existing = await statOptional(desiredPath);

          if (existing) {
            if (input.policy === "skip") {
              return { op: input.op, status: "skipped", committedAt: new Date().toISOString() };
            }
            if (input.policy === "fail") {
              return {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "exists",
                  message: `Entry already exists at restore destination: ${item.originalName}`,
                  existingEntry: await this.fsService.buildEntry(session, targetRootId, desiredPath, existing),
                }),
                committedAt: new Date().toISOString(),
              };
            }
            if (input.policy === "replace" && existing.isFile() && item.kind === "file") {
              const existingCanonical = existing.isSymbolicLink() ? resolve(desiredPath) : await realpath(desiredPath);
              if (this.roots.isProtectedFromDestruction(session, existingCanonical)) {
                return {
                  op: input.op,
                  status: "conflict",
                  conflict: makeConflict({
                    code: "protected_path",
                    message: `Protected path cannot be replaced during restore: ${item.originalName}`,
                    existingEntry: await this.fsService.buildEntry(session, targetRootId, desiredPath, existing),
                  }),
                  committedAt: new Date().toISOString(),
                };
              }
              if (
                !this.roots.hasWriteAccess(session, existingCanonical) ||
                this.roots.isBlockedByReadPolicyForCreate(desiredPath, itemPolicyKind)
              ) {
                return {
                  op: input.op,
                  status: "conflict",
                  conflict: makeConflict({
                    code: "boundary_denied",
                    message: `Restore destination is read-only: ${item.originalName}`,
                    existingEntry: await this.fsService.buildEntry(session, targetRootId, desiredPath, existing),
                  }),
                  committedAt: new Date().toISOString(),
                };
              }
              try {
                // Fail closed BEFORE displacing live target if the volume lacks hard-link support!
                await assertVolumeSupportsHardLinks(targetDir);
                verifiedBackup = await createDisplacedBackupVerified({
                  destPath: desiredPath,
                  expectedIdentity: { dev: String(existing.dev), ino: String(existing.ino) },
                  expectedRev: formatRevision(existing),
                  expectedKind: "file",
                  // Write-ahead durability BEFORE rename(desiredPath, backupPath)!
                  onBeforeRename: async (plan) => {
                    await updateEvidence({
                      phase: "backup_planned",
                      targetPath: desiredPath,
                      priorTargetRev: plan.expectedRev,
                      priorTargetIdentity: plan.backupIdentity,
                      backupPath: plan.backupPath,
                      backupIdentity: plan.backupIdentity,
                      backupKind: plan.backupKind,
                      backupExpectedRev: plan.expectedRev,
                      backupPlanned: true,
                      stagePath: srcPayload,
                      stageIdentity: { dev: String(srcStat.dev), ino: String(srcStat.ino) },
                      stageDisposable: false,
                    });
                  },
                  onUnrestoredDisplacement: async (info) => {
                    await updateEvidence({
                      phase: "backup_created",
                      targetPath: desiredPath,
                      backupPath: info.backupPath,
                      ...(info.actualIdentity ? { backupIdentity: info.actualIdentity } : {}),
                      backupPlanned: false,
                      stageDisposable: false,
                    }).catch(() => {});
                  },
                });
              } catch (err) {
                if (err instanceof DisplacementUncertainError) {
                  const warn = makeConflict({
                    code: "partial_cleanup",
                    message: err.message,
                    affectedNames: [basename(err.backupPath)],
                    affectedCount: 1,
                  });
                  return {
                    op: input.op,
                    status: "indeterminate",
                    warnings: [warn],
                    message: err.message,
                    committedAt: new Date().toISOString(),
                  };
                }
                const errCode = (err as NodeJS.ErrnoException)?.code;
                if (errCode === "EOPNOTSUPP" || errCode === "ENOTSUP") {
                  return {
                    op: input.op,
                    status: "conflict",
                    conflict: makeConflict({
                      code: "unsupported",
                      message:
                        err instanceof Error
                          ? err.message
                          : `Filesystem does not support atomic exclusive restore: ${item.originalName}`,
                    }),
                    committedAt: new Date().toISOString(),
                  };
                }
                if (errCode === "REVISION_MISMATCH") {
                  return {
                    op: input.op,
                    status: "conflict",
                    conflict: makeConflict({
                      code: "revision_mismatch",
                      message: err instanceof Error ? err.message : `Restore target changed before replace: ${item.originalName}`,
                    }),
                    committedAt: new Date().toISOString(),
                  };
                }
                throw err;
              }
              finalDest = desiredPath;
            } else {
              let allocated: string | null = null;
              for (let attempt = 1; attempt <= 500; attempt += 1) {
                const candidate = join(targetDir, buildKeepBothName(item.originalName, attempt));
                if (
                  !this.roots.hasWriteAccess(session, candidate) ||
                  this.roots.isBlockedByReadPolicyForCreate(candidate, itemPolicyKind)
                ) {
                  continue;
                }
                if (!(await statOptional(candidate))) {
                  allocated = candidate;
                  break;
                }
              }
              if (!allocated) {
                return {
                  op: input.op,
                  status: "conflict",
                  conflict: makeConflict({ code: "exists", message: "Could not allocate collision-free restore filename" }),
                  committedAt: new Date().toISOString(),
                };
              }
              finalDest = allocated;
            }
          } else if (
            !this.roots.hasWriteAccess(session, desiredPath) ||
            this.roots.isBlockedByReadPolicyForCreate(desiredPath, itemPolicyKind)
          ) {
            return {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({
                code: "boundary_denied",
                message: `Restore destination is restricted by read-only policy: ${item.originalName}`,
              }),
              committedAt: new Date().toISOString(),
            };
          }

          let restoredDest = false;
          let moveResult: {
            partialSourceCleanupError?: string;
            preservedPaths?: string[];
            partialDestinationLeft?: boolean;
          };
          const warnings: MutationConflict[] = [];
          try {
            // Keep backup rollback ownership covering BOTH post-displacement journal updates AND publish!
            if (verifiedBackup) {
              await updateEvidence({
                phase: "backup_created",
                targetPath: desiredPath,
                priorTargetRev: verifiedBackup.expectedRev,
                priorTargetIdentity: verifiedBackup.backupIdentity,
                backupPath: verifiedBackup.backupPath,
                backupIdentity: verifiedBackup.backupIdentity,
                backupKind: verifiedBackup.backupKind,
                backupExpectedRev: verifiedBackup.expectedRev,
                backupPlanned: false,
                stagePath: srcPayload,
                stageIdentity: { dev: String(srcStat.dev), ino: String(srcStat.ino) },
                // CRITICAL: Trash payload is durable user data — crash recovery MUST NEVER delete it on rollback!
                stageDisposable: false,
              });
            }
            await updateEvidence({
              phase: "publishing",
              targetPath: finalDest,
              stagePath: srcPayload,
              stageIdentity: { dev: String(srcStat.dev), ino: String(srcStat.ino) },
              // CRITICAL: Trash payload is durable user data — crash recovery MUST NEVER delete it on rollback!
              stageDisposable: false,
            });

            // Always publish EXCLUSIVELY into the vacated or absent finalDest (NEVER overwrite-capable rename!).
            moveResult = await this.moveCrossVolumeAware({
              session,
              sourcePath: srcPayload,
              destPath: finalDest,
              expectedSourceRev: formatRevision(srcStat),
              exclusivePrivateDestParent: false,
              // Narrowly authorize reading the verified trash payload inside FilePort's private trash root!
              allowSourcePrefix: srcPayload,
              checkAuthority: () =>
                this.canSessionPurgeTrash(session, rec) &&
                this.roots.hasWriteAccess(session, targetDir) &&
                this.roots.hasWriteAccess(session, finalDest) &&
                !this.roots.isBlockedByReadPolicyForCreate(finalDest, itemPolicyKind),
            });
            if (moveResult.partialDestinationLeft) {
              if (verifiedBackup) {
                const rb = await rollbackBackupSafe(verifiedBackup.backupPath, desiredPath, verifiedBackup.backupIdentity);
                if (rb.restored) {
                  verifiedBackup = null;
                } else {
                  warnings.push(
                    makeConflict({
                      code: "partial_cleanup",
                      message: `Displaced restore backup could not be restored automatically and was preserved on disk: ${basename(verifiedBackup.backupPath)}`,
                      affectedNames: [basename(verifiedBackup.backupPath)],
                      affectedCount: 1,
                    }),
                  );
                }
              }
              warnings.push(
                makeConflict({
                  code: "partial_cleanup",
                  message:
                    moveResult.partialSourceCleanupError ??
                    "Restore left a partial destination; original trash payload preserved intact",
                }),
              );
              return {
                op: input.op,
                status: "indeterminate",
                warnings,
                message: warnings[0].message,
                committedAt: new Date().toISOString(),
              };
            }
            restoredDest = true;
            markPublished(finalDest);
            if (verifiedBackup) {
              const disposed = await disposeVerifiedBackup(verifiedBackup);
              if (!disposed.disposed && disposed.reason) {
                warnings.push(
                  makeConflict({
                    code: "partial_cleanup",
                    message: disposed.reason,
                    affectedNames: [basename(verifiedBackup.backupPath)],
                    affectedCount: 1,
                  }),
                );
              }
              verifiedBackup = null;
            }
          } catch (error) {
            let backupUnrestored = false;
            if (verifiedBackup && !restoredDest) {
              // Non-clobbering backup restore: retains backup if a competing entry appeared at desiredPath!
              const rb = await rollbackBackupSafe(verifiedBackup.backupPath, desiredPath, verifiedBackup.backupIdentity);
              if (rb.restored) {
                verifiedBackup = null;
              } else {
                backupUnrestored = true;
                warnings.push(
                  makeConflict({
                    code: "partial_cleanup",
                    message: `Displaced restore backup could not be restored automatically and was preserved on disk: ${basename(verifiedBackup.backupPath)}`,
                    affectedNames: [basename(verifiedBackup.backupPath)],
                    affectedCount: 1,
                  }),
                );
              }
            }
            if ((error as NodeJS.ErrnoException)?.code === "EEXIST") {
              const raced = await statOptional(finalDest);
              return {
                op: input.op,
                status: backupUnrestored ? "indeterminate" : "conflict",
                conflict: makeConflict({
                  code: "exists",
                  message: `Competing entry appeared at restore destination: ${item.originalName}`,
                  existingEntry: raced
                    ? await this.fsService.buildEntry(session, targetRootId, finalDest, raced)
                    : undefined,
                }),
                ...(warnings.length > 0 ? { warnings, message: warnings[0].message } : {}),
                committedAt: new Date().toISOString(),
              };
            }
            if (backupUnrestored) {
              return {
                op: input.op,
                status: "indeterminate",
                warnings,
                message: safeTruncate(
                  `${error instanceof Error ? error.message : String(error)}; ${warnings[0].message}`,
                  512,
                ),
                committedAt: new Date().toISOString(),
              };
            }
            if (
              (error as NodeJS.ErrnoException)?.code === "EACCES" ||
              (error instanceof Error && /read-only|revoked|boundary/i.test(error.message))
            ) {
              return {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "boundary_denied",
                  message: error instanceof Error ? error.message : "Restore path is restricted by read-only policy",
                }),
                committedAt: new Date().toISOString(),
              };
            }
            if ((error as NodeJS.ErrnoException)?.code === "EOPNOTSUPP") {
              return {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "unsupported",
                  message: error instanceof Error ? error.message : "Filesystem does not support atomic exclusive restore",
                }),
                committedAt: new Date().toISOString(),
              };
            }
            throw error;
          }

          const entry = await this.fsService.buildEntry(session, targetRootId, finalDest);

          // Keep the trash record & recovery directory intact if payload cleanup did not complete!
          if (moveResult.partialSourceCleanupError) {
            warnings.push(
              makeConflict({
                code: "partial_cleanup",
                message: `Restored to destination, but trash cleanup did not finish (record retained): ${moveResult.partialSourceCleanupError}`,
                affectedNames: moveResult.preservedPaths ?? [item.originalName],
                affectedCount: (moveResult.preservedPaths?.length ?? 0) || 1,
              }),
            );
            return {
              op: input.op,
              status: "committed",
              entry,
              warnings,
              message: warnings[0].message,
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
            ...(warnings.length > 0 ? { warnings, message: warnings[0].message } : {}),
            committedAt: new Date().toISOString(),
          };
        }),
      { phase: "staging", stageDisposable: false },
      { ownerWorkspaceRoot: session.workspaceGrant.canonicalPath },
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
    totalEligibleCount: number;
    hasMore: boolean;
  }> {
    const session = this.roots.requireSession(input.session);
    await this.ensureLoaded();
    this.pruneTokens();

    const allEligibleRecords: StoredTrashRecord[] = input.all
      ? [...this.records.values()]
          .filter((rec) => this.canSessionPurgeTrash(session, rec))
          .sort((a, b) => b.item.deletedAt.localeCompare(a.item.deletedAt))
      : (input.trashIds ?? [])
          .map((id) => this.records.get(id))
          .filter((rec): rec is StoredTrashRecord => Boolean(rec && this.canSessionPurgeTrash(session, rec)));

    // Partition selection strictly to <= MAX_PURGE_BATCH_SIZE (500) so the journal's per-item
    // evidence array never overflows mid-purge after items have already been permanently removed!
    const batchRecords = allEligibleRecords.slice(0, MAX_PURGE_BATCH_SIZE);
    const selected = batchRecords.map((rec) => rec.item);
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
    const totalEligibleCount = allEligibleRecords.length;
    return {
      confirmToken: token,
      expiresAt: new Date(expiresAtMs).toISOString(),
      count: selected.length,
      totalBytes,
      hasUnknownSizes,
      items: selected,
      totalEligibleCount,
      hasMore: totalEligibleCount > selected.length,
    };
  }

  async purge(input: { session: string; confirmToken: string; op: string }): Promise<{
    purgedCount: number;
    reclaimedBytes: number;
    hasMore?: boolean;
    remainingCount?: number;
  }> {
    const session = this.roots.requireSession(input.session);
    await this.ensureLoaded();
    const opHash = this.journal.hashRequest("trash.purge", {
      confirmToken: input.confirmToken,
      workspacePath: session.workspaceGrant.canonicalPath,
    });

    return this.mutex.run("trash-mutation", async () => {
      const settledByOp = await this.journal.lookupSettledByOp(input.op, "trash.purge");
      if (settledByOp) {
        if (settledByOp.requestHash !== opHash) {
          throw new Error(`Operation ID ${input.op} was already used with a different trash.purge token`);
        }
        if (settledByOp.receipt.status === "committed" && settledByOp.resultData?.trashPurge) {
          return settledByOp.resultData.trashPurge;
        }
        throw new Error(
          settledByOp.receipt.message ?? "Previous trash.purge operation ended in an uncertain state; refresh trash list",
        );
      }

      const prev = await this.journal.lookupRecord(input.op, opHash);
      if (prev) {
        if (prev.receipt.status === "committed" && prev.resultData?.trashPurge) {
          return prev.resultData.trashPurge;
        }
        throw new Error(prev.receipt.message ?? "Previous trash.purge operation ended in an uncertain state");
      }

      this.pruneTokens();
      const pending = this.purgeTokens.get(input.confirmToken);
      if (!pending || pending.sessionId !== input.session) {
        throw new Error("Purge confirmation token is invalid, expired, or already used");
      }
      this.purgeTokens.delete(input.confirmToken);
      const boundedIds = pending.trashIds.slice(0, MAX_PURGE_BATCH_SIZE);
      await this.journal.beginIntent(
        input.op,
        "trash.purge",
        opHash,
        {
          phase: "cleanup",
          isBatch: true,
          plannedItemCount: boundedIds.length,
          batchItems: [],
        },
        {
          ownerWorkspaceRoot: session.workspaceGrant.canonicalPath,
          rawRequestHash: opHash,
        },
      );

      let purgedCount = 0;
      let reclaimedBytes = 0;
      const PURGE_CHECKPOINT_BATCH = 25;
      const trashBase = resolve(this.trashRoot);

      try {
        // Process in write-ahead partitions of 25: journal every item in the partition BEFORE unlinking
        // any of them so a crash mid-partition accurately reconciles purged (ENOENT) vs remaining items!
        for (let offset = 0; offset < boundedIds.length; offset += PURGE_CHECKPOINT_BATCH) {
          const sliceIds = boundedIds.slice(offset, offset + PURGE_CHECKPOINT_BATCH);
          const plannedChunk: Array<{
            trashId: string;
            rec: StoredTrashRecord;
            ownedDir: string;
          }> = [];
          for (const trashId of sliceIds) {
            const rec = this.records.get(trashId);
            if (!rec || !this.isOwnedTrashItem(rec.item.trashId, rec.item.originalName)) continue;
            // Recheck destructive purge authorization at token consumption time!
            if (!this.canSessionPurgeTrash(session, rec)) continue;
            const ownedDir = resolve(this.itemDir(trashId));
            if (dirname(ownedDir) !== trashBase) continue;
            plannedChunk.push({ trashId, rec, ownedDir });
          }
          if (plannedChunk.length === 0) continue;

          // Write-ahead durability BEFORE removing any payload in this partition!
          await this.journal.upsertBatchItemsEvidence(
            input.op,
            plannedChunk.map((entry) => ({
              itemKey: `purge-${entry.trashId}`,
              phase: "cleanup" as const,
              targetPath: entry.ownedDir,
              reclaimedBytes: entry.rec.item.size,
              stageDisposable: false,
            })),
          );

          const committedChunk: Array<{
            itemKey: string;
            phase: "committed";
            targetPath: string;
            reclaimedBytes: number;
            stageDisposable: false;
          }> = [];
          for (const entry of plannedChunk) {
            await safeRemoveTree(entry.ownedDir);
            this.records.delete(entry.trashId);
            purgedCount += 1;
            reclaimedBytes += entry.rec.item.size;
            committedChunk.push({
              itemKey: `purge-${entry.trashId}`,
              phase: "committed",
              targetPath: entry.ownedDir,
              reclaimedBytes: entry.rec.item.size,
              stageDisposable: false,
            });
          }

          await this.persistIndex();
          await this.journal.upsertBatchItemsEvidence(input.op, committedChunk);
        }
        const remainingCount = [...this.records.values()].filter((rec) =>
          this.canSessionPurgeTrash(session, rec),
        ).length;
        const result = {
          purgedCount,
          reclaimedBytes,
          hasMore: remainingCount > 0,
          remainingCount,
        };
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
          {
            ownerWorkspaceRoot: session.workspaceGrant.canonicalPath,
            rawRequestHash: opHash,
          },
        );
        return result;
      } catch (error) {
        if (purgedCount > 0) {
          await this.persistIndex().catch(() => {});
        }
        await this.journal
          .recordSettled(
            input.op,
            "trash.purge",
            opHash,
            {
              op: input.op,
              status: purgedCount > 0 ? "indeterminate" : "failed",
              message: safeTruncate(error instanceof Error ? error.message : String(error), 512),
              committedAt: new Date().toISOString(),
            },
            purgedCount > 0 ? { trashPurge: { purgedCount, reclaimedBytes } } : undefined,
            {
              ownerWorkspaceRoot: session.workspaceGrant.canonicalPath,
              rawRequestHash: opHash,
              preserveEvidence: purgedCount > 0,
            },
          )
          .catch(() => {});
        throw error;
      }
    });
  }

  /**
   * Moves `sourcePath` to `destPath` safely without splitting a live directory or overwriting competing entries:
   * - Verifies `expectedSourceRev` and live write authority (`checkAuthority`) BEFORE touching source/destination!
   * - When `exclusivePrivateDestParent === true` (e.g. `trash.put` into an exclusively created private `0700` item dir),
   *   same-volume move uses a single atomic `rename(sourcePath, destPath)` (preserving inode & metadata with zero splitting!).
   * - When publishing into a shared user directory (`exclusivePrivateDestParent === false`), symlinks use OS-atomic
   *   `publishSymlinkNoReplace`, files use OS-atomic `publishFileNoReplace`, and directories use private-staged
   *   `publishLiveDirectoryNoReplace` (preserving symlinks without following, validating read-only policy descendants,
   *   and verifying destination SHA-256!).
   * - Cross-volume `EXDEV` stages with full SHA-256 `CopiedTreeManifest`, checks live authority & read-only policy,
   *   captures stage identity AT creation (`onStageRootCreated`) for ownership-aware cleanup, and verifies destination
   *   bytes before isolated source cleanup!
   */
  /**
   * Exclusively restores an isolated directory back to `targetPath` WITHOUT ever overwriting a
   * newly created empty directory or file that reclaimed `targetPath`.
   */
  private async restoreIsolatedDirectoryExclusive(input: {
    session?: SessionRecord;
    isolatedDir: string;
    targetPath: string;
    checkAuthority: () => boolean;
  }): Promise<boolean> {
    try {
      if (process.platform === "win32") {
        // On Windows, MoveFile/rename refuses to overwrite any existing target directory (even empty).
        if (await statOptional(input.targetPath)) return false;
        await rename(input.isolatedDir, input.targetPath);
        return true;
      }
      const isoStat = await lstat(input.isolatedDir, { bigint: true });
      const parentStat = await lstat(dirname(input.targetPath), { bigint: true });
      const moved = await this.fsService.publishLiveDirectoryNoReplace({
        session: input.session,
        sourceDir: input.isolatedDir,
        destDir: input.targetPath,
        expectedSourceIdentity: { dev: String(isoStat.dev), ino: String(isoStat.ino) },
        expectedDestParentIdentity: { dev: String(parentStat.dev), ino: String(parentStat.ino) },
        maxDepth: 64,
        maxEntries: 50_000,
        allowSourcePrefix: input.isolatedDir,
        preserveSymlinks: true,
        checkAuthority: input.checkAuthority,
      });
      return !moved.partialOutcome && moved.cleanup.fullyCleaned;
    } catch {
      return false;
    }
  }

  private async moveCrossVolumeAware(input: {
    session?: SessionRecord;
    sourcePath: string;
    destPath: string;
    expectedSourceRev: string;
    exclusivePrivateDestParent: boolean;
    allowSourcePrefix?: string;
    expectedTree?: ReadonlyArray<{
      relativePath: string;
      kind: "file" | "directory" | "link" | "other";
      expectedRev: string;
    }>;
    onSourceIsolated?: (isolatedPath: string, identity: ObjectIdentity) => Promise<void>;
    checkAuthority: () => boolean;
  }): Promise<{
    partialSourceCleanupError?: string;
    preservedPaths?: string[];
    partialDestinationLeft?: boolean;
    manifestMismatch?: { restoredCleanly: boolean };
  }> {
    if (!input.checkAuthority()) {
      throw new Error("Write authority revoked before move");
    }
    const srcStat = await lstat(input.sourcePath, { bigint: true });
    if (formatRevision(srcStat) !== input.expectedSourceRev) {
      throw new Error("Source entry changed concurrently before move; original preserved");
    }
    const destParentStat = await lstat(dirname(input.destPath), { bigint: true });
    const srcIdentity: ObjectIdentity = { dev: String(srcStat.dev), ino: String(srcStat.ino) };
    const destParentIdentity: ObjectIdentity = { dev: String(destParentStat.dev), ino: String(destParentStat.ino) };
    const sameVolume = srcStat.dev === destParentStat.dev;

    if (sameVolume) {
      if (input.exclusivePrivateDestParent) {
        // Parent dir was exclusively created by Folder (`0700`); single atomic rename preserves all inodes & metadata!
        await rename(input.sourcePath, input.destPath);
        await syncDirectory(dirname(input.destPath)).catch(() => {});
        await syncDirectory(dirname(input.sourcePath)).catch(() => {});
        if (input.expectedTree && srcStat.isDirectory()) {
          const isolatedMatches = await this.verifyDirectoryTreeManifest(input.destPath, input.expectedTree);
          if (!isolatedMatches) {
            const restoredCleanly = await this.restoreIsolatedDirectoryExclusive({
              session: input.session,
              isolatedDir: input.destPath,
              targetPath: input.sourcePath,
              checkAuthority: input.checkAuthority,
            });
            return { manifestMismatch: { restoredCleanly } };
          }
        }
        return {};
      }
      if (srcStat.isSymbolicLink()) {
        const pubSym = await publishSymlinkNoReplace(input.sourcePath, input.destPath, { removeSource: true });
        return pubSym.sourceRemoved
          ? {}
          : {
              partialSourceCleanupError: pubSym.sourceCleanupError ?? "Source symlink unlink failed",
              preservedPaths: [basename(input.sourcePath)],
            };
      }
      if (!srcStat.isDirectory()) {
        const pub = await publishFileNoReplace(input.sourcePath, input.destPath, {
          removeSource: true,
          mode: Number(srcStat.mode) & 0o7777,
        });
        return pub.sourceRemoved
          ? {}
          : {
              partialSourceCleanupError: pub.sourceCleanupError ?? "Source unlink failed",
              preservedPaths: [basename(input.sourcePath)],
            };
      }
      if (process.platform === "win32") {
        await this.fsService.assertDirectorySubtreeAllowedAtDest(input.sourcePath, input.destPath, 64, 50_000);
        if (!input.checkAuthority()) {
          throw new Error("Write authority revoked before directory restore");
        }
        await rename(input.sourcePath, input.destPath);
        return {};
      }
      // Restoring a directory into a shared user directory via private staging (preserving symlinks & checking RO policy)!
      const moved = await this.fsService.publishLiveDirectoryNoReplace({
        session: input.session,
        sourceDir: input.sourcePath,
        destDir: input.destPath,
        expectedSourceIdentity: srcIdentity,
        expectedDestParentIdentity: destParentIdentity,
        maxDepth: 64,
        maxEntries: 50_000,
        allowSourcePrefix: input.allowSourcePrefix,
        preserveSymlinks: true,
        checkAuthority: input.checkAuthority,
      });
      if (moved.partialOutcome) {
        return {
          partialDestinationLeft: true,
          partialSourceCleanupError: moved.partialReason ?? "Partial destination left during directory restore",
          preservedPaths: [basename(input.sourcePath)],
        };
      }
      if (!moved.cleanup.fullyCleaned) {
        return {
          partialSourceCleanupError:
            moved.cleanup.errors.slice(0, 2).join("; ") ||
            `preserved ${moved.cleanup.preservedPaths.length} entry(ies)`,
          preservedPaths: moved.cleanup.preservedPaths,
        };
      }
      return {};
    }

    // Cross-volume EXDEV fallback:
    // When `expectedTree` is provided for a directory trash move, FIRST isolate the tree on the SOURCE filesystem
    // (preserving source `dev`/`ino`) and verify the manifest BEFORE copying across filesystems or deleting anything!
    let effectiveSourcePath = input.sourcePath;
    let isolatedOnSourceFs: string | null = null;
    let crossVolumeManifestMismatch = false;
    if (input.exclusivePrivateDestParent && input.expectedTree && srcStat.isDirectory()) {
      const isoCandidate = join(dirname(input.sourcePath), `${ISOLATE_PREFIX}${process.pid}-${randomCap().slice(0, 10)}`);
      // Persist the randomized isolation path & source identity to the journal BEFORE renaming!
      await input.onSourceIsolated?.(isoCandidate, srcIdentity);
      await rename(input.sourcePath, isoCandidate);
      await syncDirectory(dirname(input.sourcePath)).catch(() => {});
      isolatedOnSourceFs = isoCandidate;
      effectiveSourcePath = isoCandidate;

      const isolatedMatches = await this.verifyDirectoryTreeManifest(isoCandidate, input.expectedTree);
      if (!isolatedMatches) {
        const restoredCleanly = await this.restoreIsolatedDirectoryExclusive({
          session: input.session,
          isolatedDir: isoCandidate,
          targetPath: input.sourcePath,
          checkAuthority: input.checkAuthority,
        });
        if (restoredCleanly) {
          return { manifestMismatch: { restoredCleanly: true } };
        }
        // Original path was already reclaimed: preserve isolated tree safely into Trash and report revision_mismatch!
        crossVolumeManifestMismatch = true;
      }
    }

    const stageDest = join(dirname(input.destPath), `${STAGING_PREFIX}tr-${process.pid}-${randomCap().slice(0, 10)}`);
    const stageState: { identity?: ObjectIdentity } = {};
    let published = false;
    let copyRes: Awaited<ReturnType<FilesystemService["copyTreeSafe"]>>;
    try {
      copyRes = await this.fsService.copyTreeSafe({
        session: input.exclusivePrivateDestParent ? undefined : input.session,
        sourcePath: effectiveSourcePath,
        destPath: stageDest,
        expectedSourceIdentity: srcIdentity,
        expectedDestParentIdentity: destParentIdentity,
        maxDepth: 64,
        maxEntries: 50_000,
        counter: { count: 0 },
        shouldCancel: () => !input.checkAuthority(),
        strictComplete: true,
        preserveSymlinks: true,
        policyDestRoot: input.exclusivePrivateDestParent ? undefined : input.destPath,
        allowSourcePrefix: isolatedOnSourceFs ?? input.allowSourcePrefix,
        deferRootDirMode: srcStat.isDirectory(),
        onStageRootCreated: async (_createdStagePath, stageId) => {
          stageState.identity = stageId;
        },
      });
      if (!stageState.identity) {
        const stagedPre = await statOptional(stageDest);
        stageState.identity = stagedPre ? { dev: String(stagedPre.dev), ino: String(stagedPre.ino) } : undefined;
      }
      if (copyRes.skippedCount > 0) {
        throw new Error("Cross-volume trash/restore skipped entries; refusing to delete source");
      }
      if (!input.checkAuthority()) {
        throw new Error("Write authority revoked during cross-volume copy; original preserved");
      }
      if (!input.exclusivePrivateDestParent) {
        this.roots.assertTreePathsNotBlockedByReadPolicy(input.destPath, [
          ...copyRes.manifest.directories
            .filter((d) => d.relativePath.length > 0)
            .map((d) => ({ relPath: d.relativePath, kind: "directory" as const })),
          ...copyRes.manifest.files.map((f) => ({ relPath: f.relativePath, kind: "file" as const })),
          ...(copyRes.manifest.symlinks ?? []).map((s) => ({ relPath: s.relativePath, kind: "symlink" as const })),
        ]);
      }
      const postStat = await lstat(effectiveSourcePath, { bigint: true });
      if (!isolatedOnSourceFs && formatRevision(postStat) !== input.expectedSourceRev) {
        throw new Error("Source entry changed concurrently during cross-volume move; original preserved");
      }
      await verifyCopiedTreeManifestOnSource(copyRes.manifest);

      if (input.exclusivePrivateDestParent) {
        // Inside exclusively created private trash dir (`0700`): single atomic rename of staged tree -> payload!
        await rename(stageDest, input.destPath);
        if (srcStat.isDirectory() && copyRes.manifest.rootDirMode !== undefined && process.platform !== "win32") {
          await chmod(input.destPath, copyRes.manifest.rootDirMode);
        }
        if (srcStat.isDirectory() && copyRes.manifest.rootDirAtime && copyRes.manifest.rootDirMtime) {
          await utimes(input.destPath, copyRes.manifest.rootDirAtime, copyRes.manifest.rootDirMtime).catch(() => {});
        }
        await syncDirectory(dirname(input.destPath)).catch(() => {});
      } else if (srcStat.isSymbolicLink()) {
        const pub = await publishSymlinkNoReplace(stageDest, input.destPath, { removeSource: true });
        if (!pub.sourceRemoved && stageState.identity) {
          await removeOwnedStageTree(stageDest, stageState.identity).catch(() => {});
        }
      } else if (srcStat.isFile()) {
        const pub = await publishFileNoReplace(stageDest, input.destPath, {
          removeSource: true,
          mode: Number(srcStat.mode) & 0o7777,
        });
        if (!pub.sourceRemoved && stageState.identity) {
          await removeOwnedStageTree(stageDest, stageState.identity).catch(() => {});
        }
      } else {
        const pub = await publishDirectoryNoReplace(stageDest, input.destPath, {
          finalMode: copyRes.manifest.rootDirMode,
          preserveAtime: copyRes.manifest.rootDirAtime,
          preserveMtime: copyRes.manifest.rootDirMtime,
        });
        if (pub.partialDestinationLeft) {
          return {
            partialDestinationLeft: true,
            partialSourceCleanupError: pub.sourceCleanupError ?? "Partial destination left during cross-volume restore",
            preservedPaths: [basename(input.sourcePath)],
          };
        }
      }
      published = true;
    } catch (error) {
      if (!published && stageState.identity) {
        await removeOwnedStageTree(stageDest, stageState.identity).catch(() => {});
      }
      if (!published && isolatedOnSourceFs) {
        await this.restoreIsolatedDirectoryExclusive({
          session: input.session,
          isolatedDir: isolatedOnSourceFs,
          targetPath: input.sourcePath,
          checkAuthority: input.checkAuthority,
        });
      }
      throw error;
    }

    // Destination is published — verify FULL SHA-256 bytes on destination BEFORE manifest-driven source cleanup!
    try {
      await verifyPublishedTreeManifestOnDestination(copyRes.manifest, input.destPath);
      const cleanup = await removeVerifiedManifestSource(copyRes.manifest, () => !input.checkAuthority());
      if (!cleanup.fullyCleaned) {
        const parts: string[] = [];
        if (cleanup.preservedPaths.length > 0) {
          parts.push(`preserved ${cleanup.preservedPaths.length} changed/uncopied entry(ies)`);
        }
        if (cleanup.errors.length > 0) {
          parts.push(cleanup.errors.slice(0, 2).join("; "));
        }
        return {
          partialSourceCleanupError: parts.join("; ") || "Source cleanup incomplete",
          preservedPaths: cleanup.preservedPaths,
          ...(crossVolumeManifestMismatch ? { manifestMismatch: { restoredCleanly: false } } : {}),
        };
      }
      return crossVolumeManifestMismatch ? { manifestMismatch: { restoredCleanly: false } } : {};
    } catch (error) {
      return {
        partialSourceCleanupError: error instanceof Error ? error.message : String(error),
        preservedPaths: [basename(input.sourcePath)],
        ...(crossVolumeManifestMismatch ? { manifestMismatch: { restoredCleanly: false } } : {}),
      };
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
  const linuxMounts = await readLinuxMountpoints({ required: true });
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
