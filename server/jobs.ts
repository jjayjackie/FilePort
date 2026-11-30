import { lstat, readdir, realpath } from "node:fs/promises";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import {
  boundWireText,
  makeConflict,
  type ConflictPolicy,
  type FileEntry,
  type HostSettings,
  type JobStatus,
  type MutationConflict,
  type PreparedDownload,
  type SearchHit,
} from "../shared/schemas";
import {
  assertVolumeSupportsHardLinks,
  checkIsMountpoint,
  createDisplacedBackupVerified,
  DisplacementUncertainError,
  disposeVerifiedBackup,
  entryKindFromStats,
  type FilesystemService,
  formatRevision,
  moveFileSameVolumeIsolated,
  publishDirectoryNoReplace,
  publishFileNoReplace,
  publishSymlinkNoReplace,
  readLinuxMountpoints,
  removeOwnedStageTree,
  removeVerifiedManifestSource,
  rollbackBackupSafe,
  statOptional,
  type VerifiedBackupResult,
  verifyCopiedTreeManifestOnSource,
  verifyPublishedTreeManifestOnDestination,
} from "./filesystem";
import type { ObjectIdentity, OperationJournal } from "./journal";
import { isPathWithin, type RootManager } from "./roots";
import { ensurePrivateDir, KeyedMutex, randomCap, STAGING_PREFIX } from "./storage";
import { createDirectoryTarArchive } from "./tar";
import type { TarPreparationReservation, TransferManager } from "./transfers";

interface InternalJob {
  jobId: string;
  op?: string;
  sessionId: string;
  watchedPaths: string[];
  grantGeneration: number;
  kind: "search" | "copy" | "move" | "tar";
  status: "running" | "completed" | "cancelled" | "failed";
  controller: AbortController;
  scannedCount: number;
  processedCount: number;
  totalCount: number | null;
  truncated: boolean;
  searchHits: SearchHit[];
  committedItems: FileEntry[];
  conflicts: MutationConflict[];
  preparedDownload?: PreparedDownload;
  error?: string;
  updatedAtMs: number;
}

const MAX_JOBS = 200;
const MAX_RUNNING_JOBS = 8;

/**
 * Bounded, cancellable background job runner for recursive search, multi-entry copy/move,
 * and asynchronous tar/large-file download preparation.
 * - Reserves `runningJobCount` synchronously BEFORE yielding and releases ONLY in the worker's `finally`.
 * - Uses canonical-path idempotency keys and typed journal `resultData` so retries survive reconnects.
 * - Uses manifest-driven cross-volume move cleanup and OS-atomic no-replace publication for both files and dirs.
 */
export class JobManager {
  private readonly jobs = new Map<string, InternalJob>();
  private readonly opToJob = new Map<string, { jobId: string; requestHash: string }>();
  private readonly mutex = new KeyedMutex();
  private runningJobCount = 0;
  private unsubscribeRevoke: (() => void) | null = null;

  constructor(
    private readonly roots: RootManager,
    private readonly fsService: FilesystemService,
    private readonly transfers: TransferManager,
    private readonly getHostSettings: () => HostSettings,
    private readonly journal: OperationJournal,
  ) {
    this.unsubscribeRevoke = this.roots.onRevoke(({ canonicalPath }) => {
      for (const job of this.jobs.values()) {
        if (
          job.status === "running" &&
          job.watchedPaths.some((watched) => isPathWithin(canonicalPath, watched))
        ) {
          job.controller.abort();
          job.error = "Root authorization revoked";
        }
      }
    });
  }

  /** Synchronously reserves one running-job slot; must be released ONLY when the worker exits! */
  private reserveRunningJobSlot(): () => void {
    if (this.runningJobCount >= MAX_RUNNING_JOBS) {
      throw new Error(`Maximum concurrent background jobs reached (${MAX_RUNNING_JOBS}); wait or cancel an active job`);
    }
    this.runningJobCount += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.runningJobCount = Math.max(0, this.runningJobCount - 1);
    };
  }

  private evictCompletedJobsIfNeeded(): void {
    if (this.jobs.size < MAX_JOBS) return;
    const finished = [...this.jobs.values()]
      .filter((j) => j.status !== "running")
      .sort((a, b) => a.updatedAtMs - b.updatedAtMs);
    for (const j of finished.slice(0, Math.max(1, this.jobs.size - MAX_JOBS + 1))) {
      this.jobs.delete(j.jobId);
      if (j.op && this.opToJob.get(j.op)?.jobId === j.jobId) {
        this.opToJob.delete(j.op);
      }
    }
  }

  async startSearch(input: {
    session: string;
    dir: string;
    query: string;
    hidden: boolean;
    op: string;
  }): Promise<{ jobId: string }> {
    const { session, handle } = this.roots.requireHandle(input.session, input.dir);
    await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: true });
    const startDir = await realpath(handle.lexicalPath);
    const authorizingRoot = this.roots.findAuthorizingRoot(session, startDir);
    if (!authorizingRoot) {
      throw new Error("Search root lies outside authorized roots");
    }
    await this.roots.verifyRootIdentity(authorizingRoot);
    const st = await lstat(startDir, { bigint: true });
    if (!st.isDirectory()) throw new Error("Search root must be a directory");

    const releaseSlot = this.reserveRunningJobSlot();
    this.evictCompletedJobsIfNeeded();
    const jobId = randomCap();
    const controller = new AbortController();
    const job: InternalJob = {
      jobId,
      sessionId: input.session,
      watchedPaths: [startDir],
      grantGeneration: this.roots.getGrantGeneration(),
      kind: "search",
      status: "running",
      controller,
      scannedCount: 0,
      processedCount: 0,
      totalCount: null,
      truncated: false,
      searchHits: [],
      committedItems: [],
      conflicts: [],
      updatedAtMs: Date.now(),
    };
    this.jobs.set(jobId, job);

    const needle = input.query.trim().toLowerCase();
    const settings = this.getHostSettings();
    const maxEntries = settings.maxRecursiveEntries;
    const maxDepth = settings.maxPathSegments;
    const startDev = st.dev;
    const resolvedStart = resolve(startDir);

    void (async () => {
      try {
        // Fail closed on Linux if /proc/self/mountinfo is unreadable so bind mounts are never silently entered!
        const linuxMounts = await readLinuxMountpoints({ required: true });
        const queue: Array<{ dirPath: string; depth: number }> = [{ dirPath: startDir, depth: 0 }];
        while (queue.length > 0 && !controller.signal.aborted) {
          const next = queue.shift()!;
          if (next.depth > maxDepth) {
            job.truncated = true;
            continue;
          }
          if (!this.roots.findAuthorizingRoot(session, next.dirPath)) {
            controller.abort();
            break;
          }
          let pinned: Awaited<ReturnType<RootManager["openPinnedDirectory"]>> | null = null;
          try {
            pinned = await this.roots.openPinnedDirectory(session, next.dirPath);
          } catch {
            continue;
          }
          try {
            const readDirTarget =
              process.platform === "linux" && pinned.dirFd && pinned.dirFd.fd >= 0
                ? `/proc/self/fd/${pinned.dirFd.fd}`
                : pinned.canonicalDir;
            const names = await readdir(readDirTarget).catch(() => [] as string[]);
            const parentCap = this.roots.issueCap(session, authorizingRoot.rootId, pinned.canonicalDir);
            for (const name of names) {
              if (controller.signal.aborted) break;
              if (!input.hidden && name.startsWith(".")) continue;
              const fullPath = join(pinned.canonicalDir, name);
              if (this.roots.isExcludedInternalPath(fullPath, name)) continue;
              job.scannedCount += 1;
              if (job.scannedCount > maxEntries) {
                job.truncated = true;
                break;
              }
              const childStat = await statOptional(pinned.childPath(name)).catch(() => null);
              if (!childStat) continue;

              // Respect BOTH st_dev AND Linux same-device bind-mounts (for both files and directories)!
              const resolvedChild = resolve(fullPath);
              const isNestedMount =
                childStat.dev !== startDev || (resolvedChild !== resolvedStart && linuxMounts.has(resolvedChild));
              if (isNestedMount) continue;

              if (name.toLowerCase().includes(needle)) {
                const entry = await this.fsService.buildEntry(session, authorizingRoot.rootId, fullPath, childStat);
                const rel = relative(startDir, fullPath).split(sep).join("/");
                job.searchHits.push({
                  entry,
                  relativePath: rel,
                  parentCap,
                  parentDisplayPath: pinned.canonicalDir,
                });
                job.processedCount = job.searchHits.length;
              }
              if (childStat.isDirectory() && !childStat.isSymbolicLink() && next.depth + 1 <= maxDepth) {
                queue.push({ dirPath: fullPath, depth: next.depth + 1 });
              }
            }
          } finally {
            await pinned.close();
          }
          if (job.truncated) break;
          job.updatedAtMs = Date.now();
        }
        job.status = controller.signal.aborted ? "cancelled" : "completed";
      } catch (error) {
        job.status = controller.signal.aborted ? "cancelled" : "failed";
        job.error = boundWireText(error instanceof Error ? error.message : String(error), 512);
      } finally {
        job.updatedAtMs = Date.now();
        releaseSlot();
      }
    })();

    return { jobId };
  }

  async startDownloadPrepare(input: {
    session: string;
    entry: string;
    expectedRev: string;
    format: "file" | "tar";
    op: string;
  }): Promise<{ jobId: string }> {
    const { session, handle, root } = this.roots.requireHandle(input.session, input.entry);
    await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: false });
    const st = await statOptional(handle.lexicalPath);
    if (!st) throw new Error("Download entry no longer exists");
    if (st.isSymbolicLink()) {
      throw new Error("Direct download of symbolic links is not supported");
    }
    if (formatRevision(st) !== input.expectedRev) {
      throw new Error("Entry changed on disk since it was listed; refresh and retry");
    }

    const releaseSlot = this.reserveRunningJobSlot();
    this.evictCompletedJobsIfNeeded();
    const jobId = randomCap();
    const controller = new AbortController();
    const generation = this.roots.getGrantGeneration();
    const job: InternalJob = {
      jobId,
      sessionId: input.session,
      watchedPaths: [handle.canonicalPath],
      grantGeneration: generation,
      kind: "tar",
      status: "running",
      controller,
      scannedCount: 0,
      processedCount: 0,
      totalCount: null,
      truncated: false,
      searchHits: [],
      committedItems: [],
      conflicts: [],
      updatedAtMs: Date.now(),
    };
    this.jobs.set(jobId, job);

    const settings = this.getHostSettings();

    void (async () => {
      let prep: TarPreparationReservation | null = null;
      try {
        if (st.isFile() && input.format === "file") {
          const prepared = await this.transfers.beginDownload(input, {
            allowLargeInlineHash: true,
            signal: controller.signal,
          });
          if (controller.signal.aborted) {
            await this.transfers.closeDownload(prepared.transfer).catch(() => {});
            job.status = "cancelled";
            return;
          }
          job.preparedDownload = prepared;
          job.status = "completed";
          return;
        }
        if (!st.isDirectory()) {
          throw new Error("Tar download requires a directory entry");
        }
        const stagingDir = this.transfers.getStagingFallbackDir();
        await ensurePrivateDir(stagingDir);
        const archivePath = join(stagingDir, `${STAGING_PREFIX}tar-${jobId.slice(0, 16)}.tar`);
        const folderName = basename(handle.canonicalPath) || "archive";

        prep = await this.transfers.reserveTarPreparation(archivePath);
        const expectedRootIdentity = { dev: String(st.dev), ino: String(st.ino) };
        const tarRes = await createDirectoryTarArchive({
          sourceDir: handle.canonicalPath,
          expectedRootIdentity,
          verifyStillAuthorized: async () => {
            if (!this.roots.findAuthorizingRoot(session, handle.canonicalPath)) {
              throw new Error("Root authorization was revoked while archiving directory");
            }
            await this.roots.assertConfinedNoSymlinkAncestors(session, handle.canonicalPath);
          },
          rootFolderName: folderName,
          outputPath: archivePath,
          maxEntries: settings.maxRecursiveEntries,
          maxBytes: settings.maxStagedBytes,
          maxDepth: settings.maxPathSegments,
          shouldExclude: (abs, name) => this.roots.isExcludedInternalPath(abs, name),
          onCreated: async (id) => {
            await prep!.markCreated(id);
          },
          onBytesWritten: (delta) => prep!.chargeBytes(delta),
          signal: controller.signal,
        });
        if (controller.signal.aborted || !this.roots.findAuthorizingRoot(session, handle.canonicalPath)) {
          await prep.release();
          prep = null;
          job.status = "cancelled";
          return;
        }
        const prepared = await prep.transferToDownloadLease({
          sessionId: input.session,
          rootId: root.rootId,
          sourceCanonicalPath: handle.canonicalPath,
          grantGeneration: generation,
          fileName: `${folderName}.tar`,
          totalSize: tarRes.totalSize,
          sha256: tarRes.sha256,
        });
        prep = null;
        job.scannedCount = tarRes.entryCount;
        job.processedCount = tarRes.entryCount;
        job.preparedDownload = prepared;
        job.status = "completed";
      } catch (error) {
        if (prep) await prep.release().catch(() => {});
        job.status = controller.signal.aborted ? "cancelled" : "failed";
        job.error = error instanceof Error ? error.message : String(error);
      } finally {
        job.updatedAtMs = Date.now();
        releaseSlot();
      }
    })();

    return { jobId };
  }

  async startCopyOrMove(input: {
    mode: "copy" | "move";
    session: string;
    sourceSession?: string;
    entries: string[];
    expectedRevs?: string[];
    destination: string;
    policy: ConflictPolicy;
    op: string;
  }): Promise<{ jobId: string }> {
    const destResolved = this.roots.requireHandle(input.session, input.destination);
    await this.roots.assertConfinedNoSymlinkAncestors(destResolved.session, destResolved.handle.lexicalPath);
    const destDir = await realpath(destResolved.handle.lexicalPath);
    const destStat = await lstat(destDir);
    if (!destStat.isDirectory()) throw new Error("Destination must be a directory");
    if (!this.roots.hasWriteAccess(destResolved.session, destDir)) {
      throw new Error("Destination directory is read-only");
    }

    const effectiveSourceSessionId = input.sourceSession ?? input.session;
    let sourceSessionWorkspace: string | undefined;
    if (effectiveSourceSessionId !== input.session) {
      sourceSessionWorkspace = this.roots.requireSession(effectiveSourceSessionId).workspaceGrant.canonicalPath;
    }

    // Reconnect-safe canonical idempotency key (hashes workspace + canonical source paths, NOT ephemeral session/caps!).
    const sourcePathsForHash: string[] = [];
    const watchedPaths: string[] = [destDir];
    for (const entryCap of input.entries) {
      try {
        const src = this.roots.requireHandle(effectiveSourceSessionId, entryCap);
        sourcePathsForHash.push(src.handle.canonicalPath);
        watchedPaths.push(src.handle.canonicalPath);
      } catch {
        sourcePathsForHash.push(`invalid:${entryCap}`);
      }
    }

    const requestHash = this.journal.hashRequest(`job.${input.mode}`, {
      workspacePath: destResolved.session.workspaceGrant.canonicalPath,
      ...(sourceSessionWorkspace ? { sourceSessionWorkspace } : {}),
      sourcePaths: sourcePathsForHash,
      destDir,
      policy: input.policy,
      ...(input.expectedRevs ? { expectedRevs: input.expectedRevs } : {}),
    });
    const rawRequestHash = this.journal.hashRequest(`job.${input.mode}.raw`, {
      workspacePath: destResolved.session.workspaceGrant.canonicalPath,
      ...(sourceSessionWorkspace ? { sourceSessionWorkspace } : {}),
      entries: input.entries,
      destination: input.destination,
      policy: input.policy,
      ...(input.expectedRevs ? { expectedRevs: input.expectedRevs } : {}),
    });

    const admitted = await this.mutex.run(`op:${input.op}`, async (): Promise<{
      reusedJobId?: string;
      job?: InternalJob;
      releaseSlot?: () => void;
    }> => {
      const buildReplayJob = async (
        persisted: { receipt: import("../shared/schemas").OperationReceipt; resultData?: import("./journal").JournalResultData },
        effectiveRequestHash: string,
      ) => {
        const reissuedItems: FileEntry[] = [];
        const committedPaths = persisted.resultData?.jobResult?.committedPaths ?? [];
        for (const committedPath of committedPaths) {
          const st = await statOptional(committedPath).catch(() => null);
          if (st && this.roots.findAuthorizingRoot(destResolved.session, committedPath)) {
            reissuedItems.push(
              await this.fsService.buildEntry(destResolved.session, destResolved.root.rootId, committedPath, st),
            );
          }
        }
        if (reissuedItems.length === 0 && persisted.receipt.entry) {
          const fallbackPath = persisted.receipt.entry.displayPath;
          const st = await statOptional(fallbackPath).catch(() => null);
          if (st && this.roots.findAuthorizingRoot(destResolved.session, fallbackPath)) {
            reissuedItems.push(
              await this.fsService.buildEntry(destResolved.session, destResolved.root.rootId, fallbackPath, st),
            );
          }
        }
        const replayedConflicts =
          persisted.resultData?.jobResult?.conflicts ??
          (persisted.receipt.conflict ? [persisted.receipt.conflict] : []);

        const replayJobId = randomCap();
        this.evictCompletedJobsIfNeeded();
        this.jobs.set(replayJobId, {
          jobId: replayJobId,
          op: input.op,
          sessionId: input.session,
          watchedPaths: [destDir],
          grantGeneration: this.roots.getGrantGeneration(),
          kind: input.mode,
          status: persisted.receipt.status === "committed" ? "completed" : "failed",
          controller: new AbortController(),
          scannedCount: 0,
          processedCount: reissuedItems.length,
          totalCount: input.entries.length,
          truncated: false,
          searchHits: [],
          committedItems: reissuedItems,
          conflicts: replayedConflicts,
          error: persisted.receipt.message,
          updatedAtMs: Date.now(),
        });
        this.opToJob.set(input.op, { jobId: replayJobId, requestHash: effectiveRequestHash });
        return { reusedJobId: replayJobId };
      };

      const existingOp = this.opToJob.get(input.op);
      if (existingOp) {
        const existingJob = this.jobs.get(existingOp.jobId);
        if (existingOp.requestHash === requestHash && existingJob && existingJob.sessionId === input.session) {
          return { reusedJobId: existingOp.jobId };
        }
      }

      // Check if this op was ALREADY settled (validates exact requestHash OR exact rawRequestHash
      // so a different request of the same length can NEVER replay an unrelated settled op!).
      const settledByOp = await this.journal.lookupSettledByOp(input.op, `job.${input.mode}`);
      if (settledByOp) {
        const hashMatches = settledByOp.requestHash === requestHash;
        const rawMatches = Boolean(settledByOp.rawRequestHash && settledByOp.rawRequestHash === rawRequestHash);
        if (!hashMatches && !rawMatches) {
          throw new Error(`Operation ID ${input.op} was already used with a different ${input.mode} payload`);
        }
        return buildReplayJob(settledByOp, settledByOp.requestHash);
      }

      const persisted = await this.journal.lookupRecord(input.op, requestHash);
      if (persisted) {
        return buildReplayJob(persisted, requestHash);
      }

      // Reserve running slot SYNCHRONOUSLY BEFORE any await so concurrent different op IDs cannot exceed MAX_RUNNING_JOBS!
      const releaseSlot = this.reserveRunningJobSlot();
      try {
        this.evictCompletedJobsIfNeeded();
        await this.journal.beginIntent(
          input.op,
          `job.${input.mode}`,
          requestHash,
          {
            phase: "staging",
            isBatch: true,
            plannedItemCount: input.entries.length,
            batchItems: [],
          },
          {
            ownerWorkspaceRoot: destResolved.session.workspaceGrant.canonicalPath,
            rawRequestHash,
          },
        );

        const jobId = randomCap();
        const controller = new AbortController();
        const job: InternalJob = {
          jobId,
          op: input.op,
          sessionId: input.session,
          watchedPaths,
          grantGeneration: this.roots.getGrantGeneration(),
          kind: input.mode,
          status: "running",
          controller,
          scannedCount: 0,
          processedCount: 0,
          totalCount: input.entries.length,
          truncated: false,
          searchHits: [],
          committedItems: [],
          conflicts: [],
          updatedAtMs: Date.now(),
        };
        this.jobs.set(jobId, job);
        this.opToJob.set(input.op, { jobId, requestHash });
        return { job, releaseSlot };
      } catch (error) {
        releaseSlot();
        throw error;
      }
    });

    if (admitted.reusedJobId || !admitted.job || !admitted.releaseSlot) {
      return { jobId: admitted.reusedJobId! };
    }

    const job = admitted.job;
    const releaseSlot = admitted.releaseSlot;
    const jobId = job.jobId;
    const controller = job.controller;
    const settings = this.getHostSettings();
    const session = destResolved.session;
    const destRoot = destResolved.root;

    void (async () => {
      let hadUnrestoredBackup = false;
      let hadPartialOutcome = false;
      let anyFilesystemPublished = false;
      try {
        const counter = { count: 0 };
        let itemIndex = 0;
        for (const entryCap of input.entries) {
          const itemKey = `item-${itemIndex}`;
          itemIndex += 1;
          if (controller.signal.aborted) break;
          let resolved: ReturnType<RootManager["requireHandle"]>;
          try {
            resolved = this.roots.requireHandle(effectiveSourceSessionId, entryCap);
            await this.roots.assertConfinedNoSymlinkAncestors(resolved.session, resolved.handle.lexicalPath, {
              allowFinalSymlink: input.mode === "move",
            });
          } catch (error) {
            job.conflicts.push(
              makeConflict({
                code: "boundary_denied",
                message: error instanceof Error ? error.message : "Invalid source handle",
              }),
            );
            continue;
          }

          const srcSession = resolved.session;
          const sourcePath = resolved.handle.lexicalPath;
          const sourceParentDir = dirname(sourcePath);
          const sourceName = basename(sourcePath);

          if (input.mode === "move") {
            if (this.roots.isProtectedFromDestruction(srcSession, resolved.handle.canonicalPath)) {
              job.conflicts.push(
                makeConflict({
                  code: "protected_path",
                  message: `Protected root or ancestor directory cannot be moved: ${sourceName}`,
                  affectedNames: [sourceName],
                  affectedCount: 1,
                }),
              );
              continue;
            }
            if (!this.roots.hasWriteAccess(srcSession, sourceParentDir)) {
              job.conflicts.push(
                makeConflict({
                  code: "boundary_denied",
                  message: `Source directory is read-only: ${sourceName}`,
                  affectedNames: [sourceName],
                  affectedCount: 1,
                }),
              );
              continue;
            }
          }

          if (!this.roots.hasWriteAccess(session, destDir)) {
            job.conflicts.push(makeConflict({ code: "boundary_denied", message: "Destination write access was revoked" }));
            break;
          }

          const srcStat = await statOptional(sourcePath);
          if (!srcStat) {
            job.conflicts.push(makeConflict({ code: "not_found", message: `Source entry missing: ${sourceName}` }));
            continue;
          }
          if (input.mode === "move" && !srcStat.isSymbolicLink()) {
            const mountCheck = await checkIsMountpoint(sourcePath);
            if (mountCheck.isMount) {
              job.conflicts.push(
                makeConflict({
                  code: "protected_path",
                  message: `Mounted filesystem root or bind-mount cannot be moved: ${sourceName}`,
                  affectedNames: [sourceName],
                  affectedCount: 1,
                }),
              );
              continue;
            }
          }
          if (srcStat.isDirectory() && isPathWithin(sourcePath, destDir)) {
            job.conflicts.push(
              makeConflict({
                code: "boundary_denied",
                message: `Cannot ${input.mode} directory into itself: ${sourceName}`,
                affectedNames: [sourceName],
                affectedCount: 1,
              }),
            );
            continue;
          }

          const itemExpectedRev =
            input.mode === "move" && input.expectedRevs && itemIndex - 1 < input.expectedRevs.length
              ? input.expectedRevs[itemIndex - 1]
              : undefined;

          const destLockKey = `entry:${destDir}:${sourceName}`;
          const sourceLockKey = `entry:${sourceParentDir}:${sourceName}`;
          const runWithOrderedEntryLocks = async (fn: () => Promise<void>): Promise<void> => {
            if (input.mode === "move" && sourceLockKey !== destLockKey) {
              const [firstKey, secondKey] =
                sourceLockKey < destLockKey ? [sourceLockKey, destLockKey] : [destLockKey, sourceLockKey];
              await this.fsService.targetMutex.run(firstKey, () => this.fsService.targetMutex.run(secondKey, fn));
              return;
            }
            await this.fsService.targetMutex.run(destLockKey, fn);
          };

          await runWithOrderedEntryLocks(async () => {
            if (controller.signal.aborted) return;
            await this.roots.assertConfinedNoSymlinkAncestors(session, destDir);
            if (!this.roots.hasWriteAccess(session, destDir)) {
              job.conflicts.push(makeConflict({ code: "boundary_denied", message: "Destination write access was revoked" }));
              controller.abort();
              return;
            }
            if (input.mode === "move" && !this.roots.hasWriteAccess(srcSession, sourceParentDir)) {
              job.conflicts.push(
                makeConflict({ code: "boundary_denied", message: `Source write access was revoked: ${sourceName}` }),
              );
              controller.abort();
              return;
            }
            if (itemExpectedRev) {
              const liveSrcStat = await statOptional(sourcePath);
              if (!liveSrcStat) {
                job.conflicts.push(makeConflict({ code: "not_found", message: `Source entry missing: ${sourceName}` }));
                return;
              }
              if (formatRevision(liveSrcStat) !== itemExpectedRev) {
                job.conflicts.push(
                  makeConflict({
                    code: "revision_mismatch",
                    message: `Source entry changed since it was cut: ${sourceName}`,
                    affectedNames: [sourceName],
                    affectedCount: 1,
                  }),
                );
                return;
              }
            }

            const decision = await this.fsService.resolveDestinationForPolicy({
              session,
              destRootId: destRoot.rootId,
              destDir,
              desiredName: sourceName,
              sourceStat: srcStat,
              policy: input.policy,
            });
            if (decision.action === "skip") {
              job.processedCount += 1;
              return;
            }
            if (decision.action === "conflict") {
              job.conflicts.push(decision.conflict);
              return;
            }

            let verifiedBackup: VerifiedBackupResult | null = null;
            let stageDest: string | null = null;
            let stageIdentity: ObjectIdentity | undefined;
            let publishedDest = false;
            const expectedKind = entryKindFromStats(srcStat);

            const restoreDisplacedBackupIfNeeded = async (): Promise<void> => {
              if (!verifiedBackup || publishedDest) return;
              const rb = await rollbackBackupSafe(
                verifiedBackup.backupPath,
                decision.destPath,
                verifiedBackup.backupIdentity,
              );
              if (rb.restored) {
                verifiedBackup = null;
              } else {
                hadUnrestoredBackup = true;
                job.conflicts.push(
                  makeConflict({
                    code: "partial_cleanup",
                    message: `Displaced backup could not be restored automatically and was preserved on disk: ${basename(verifiedBackup.backupPath)}`,
                    affectedNames: [basename(verifiedBackup.backupPath)],
                    affectedCount: 1,
                  }),
                );
              }
            };

            const displaceTargetVerified = async (): Promise<
              { ok: true; backup: VerifiedBackupResult | null } | { ok: false }
            > => {
              if (!decision.replaceExisting) return { ok: true, backup: null };
              let createdBackup: VerifiedBackupResult;
              try {
                createdBackup = await createDisplacedBackupVerified({
                  destPath: decision.destPath,
                  expectedIdentity: decision.existingIdentity,
                  expectedRev: decision.existingRev,
                  expectedKind,
                  requireEmptyDir: srcStat.isDirectory(),
                  assertAllowed: () => {
                    if (decision.existingCanonical && this.roots.isProtectedFromDestruction(session, decision.existingCanonical)) {
                      const err = new Error(`Protected workspace or authorized root cannot be replaced: ${sourceName}`) as NodeJS.ErrnoException;
                      err.code = "PROTECTED_PATH";
                      throw err;
                    }
                    if (
                      !this.roots.hasWriteAccess(session, decision.existingCanonical ?? decision.destPath) ||
                      this.roots.isBlockedByReadPolicyForCreate(decision.destPath, srcStat.isDirectory() ? "directory" : "file")
                    ) {
                      const err = new Error(`Destination write access was revoked before replace: ${sourceName}`) as NodeJS.ErrnoException;
                      err.code = "BOUNDARY_DENIED";
                      throw err;
                    }
                  },
                  // Write-ahead durability BEFORE rename(destPath, backupPath)!
                  onBeforeRename: async (plan) => {
                    await this.journal.upsertBatchItemEvidence(input.op, {
                      itemKey,
                      phase: "backup_planned",
                      targetPath: decision.destPath,
                      priorTargetRev: plan.expectedRev,
                      priorTargetIdentity: plan.backupIdentity,
                      backupPath: plan.backupPath,
                      backupIdentity: plan.backupIdentity,
                      backupKind: plan.backupKind,
                      backupExpectedRev: plan.expectedRev,
                      backupPlanned: true,
                      stageDisposable: input.mode === "copy",
                    });
                  },
                  onUnrestoredDisplacement: async (info) => {
                    hadUnrestoredBackup = true;
                    await this.journal
                      .upsertBatchItemEvidence(input.op, {
                        itemKey,
                        phase: "backup_created",
                        targetPath: decision.destPath,
                        backupPath: info.backupPath,
                        ...(info.actualIdentity ? { backupIdentity: info.actualIdentity } : {}),
                        backupPlanned: false,
                        stageDisposable: false,
                      })
                      .catch(() => {});
                  },
                });
              } catch (err) {
                if (err instanceof DisplacementUncertainError) {
                  hadUnrestoredBackup = true;
                  job.conflicts.push(
                    makeConflict({
                      code: "partial_cleanup",
                      message: err.message,
                      affectedNames: [basename(err.backupPath)],
                      affectedCount: 1,
                    }),
                  );
                  return { ok: false };
                }
                const code = (err as NodeJS.ErrnoException)?.code;
                if (code === "ENOENT") return { ok: true, backup: null };
                if (code === "PROTECTED_PATH" || code === "EACCES") {
                  job.conflicts.push(
                    makeConflict({
                      code: "protected_path",
                      message: err instanceof Error ? err.message : `Protected path cannot be replaced: ${sourceName}`,
                      affectedNames: [sourceName],
                      affectedCount: 1,
                    }),
                  );
                  return { ok: false };
                }
                if (code === "BOUNDARY_DENIED") {
                  job.conflicts.push(
                    makeConflict({
                      code: "boundary_denied",
                      message: err instanceof Error ? err.message : `Destination write access denied: ${sourceName}`,
                      affectedNames: [sourceName],
                      affectedCount: 1,
                    }),
                  );
                  return { ok: false };
                }
                if (code === "REVISION_MISMATCH") {
                  job.conflicts.push(
                    makeConflict({
                      code: "revision_mismatch",
                      message: err instanceof Error ? err.message : `Destination changed concurrently before replace: ${sourceName}`,
                      affectedNames: [sourceName],
                      affectedCount: 1,
                    }),
                  );
                  return { ok: false };
                }
                throw err;
              }
              // Take immediate rollback ownership BEFORE any subsequent journal write!
              verifiedBackup = createdBackup;
              await this.journal.upsertBatchItemEvidence(input.op, {
                itemKey,
                phase: "backup_created",
                targetPath: decision.destPath,
                priorTargetRev: createdBackup.expectedRev,
                priorTargetIdentity: createdBackup.backupIdentity,
                backupPath: createdBackup.backupPath,
                backupIdentity: createdBackup.backupIdentity,
                backupKind: createdBackup.backupKind,
                backupExpectedRev: createdBackup.expectedRev,
                backupPlanned: false,
                stageDisposable: input.mode === "copy",
              });
              return { ok: true, backup: createdBackup };
            };

            try {
              const destParentStat = await lstat(destDir, { bigint: true });
              const destParentIdentity: ObjectIdentity = {
                dev: String(destParentStat.dev),
                ino: String(destParentStat.ino),
              };
              const srcIdentity: ObjectIdentity = { dev: String(srcStat.dev), ino: String(srcStat.ino) };

              if (input.mode === "move") {
                // Check same-volume vs cross-volume BEFORE displacing any target!
                const sameVolume = srcStat.dev === destParentStat.dev;

                if (sameVolume) {
                  if (srcStat.isDirectory()) {
                    await this.fsService.assertDirectorySubtreeAllowedAtDest(
                      sourcePath,
                      decision.destPath,
                      settings.maxPathSegments,
                      settings.maxRecursiveEntries,
                    );
                  } else if (srcStat.isFile()) {
                    // Fail closed BEFORE displacing live target if the volume lacks hard-link support!
                    try {
                      await assertVolumeSupportsHardLinks(destDir);
                    } catch (probeErr) {
                      if ((probeErr as NodeJS.ErrnoException)?.code === "EOPNOTSUPP") {
                        job.conflicts.push(
                          makeConflict({
                            code: "unsupported",
                            message:
                              probeErr instanceof Error
                                ? probeErr.message
                                : `Atomic no-replace move unsupported for ${sourceName}`,
                            affectedNames: [sourceName],
                            affectedCount: 1,
                          }),
                        );
                        return;
                      }
                      throw probeErr;
                    }
                  }
                  const disp = await displaceTargetVerified();
                  if (!disp.ok) return;
                  verifiedBackup = disp.backup;
                  await this.journal.upsertBatchItemEvidence(input.op, {
                    itemKey,
                    phase: "publishing",
                    sourcePath,
                    targetPath: decision.destPath,
                    stagePath: sourcePath,
                    stageIdentity: srcIdentity,
                    stageDisposable: false,
                  });

                  try {
                    if (!srcStat.isDirectory()) {
                      // Isolate source before link+unlink so a competing save at sourcePath can NEVER be unlinked!
                      const pub = await moveFileSameVolumeIsolated(sourcePath, decision.destPath, {
                        expectedSrcStat: srcStat,
                        expectedRev: itemExpectedRev ?? formatRevision(srcStat),
                        mode: Number(srcStat.mode) & 0o7777,
                        checkAuthority: () =>
                          !controller.signal.aborted &&
                          this.roots.hasWriteAccess(session, destDir) &&
                          this.roots.hasWriteAccess(srcSession, sourceParentDir),
                        onBeforeIsolate: async (isoPath, srcId) => {
                          await this.journal.upsertBatchItemEvidence(input.op, {
                            itemKey,
                            phase: "publishing",
                            sourcePath,
                            targetPath: decision.destPath,
                            stagePath: isoPath,
                            stageIdentity: srcId,
                            stageDisposable: false,
                          });
                        },
                        onUnrestoredDisplacement: async (info) => {
                          hadUnrestoredBackup = true;
                          await this.journal
                            .upsertBatchItemEvidence(input.op, {
                              itemKey,
                              phase: "publishing",
                              sourcePath,
                              targetPath: decision.destPath,
                              stagePath: info.backupPath,
                              ...(info.actualIdentity ? { stageIdentity: info.actualIdentity } : {}),
                              stageDisposable: false,
                            })
                            .catch(() => {});
                        },
                      });
                      publishedDest = true;
                      anyFilesystemPublished = true;
                      if (!pub.sourceRemoved && pub.sourceCleanupError) {
                        job.conflicts.push(
                          makeConflict({
                            code: "partial_cleanup",
                            message: `Moved ${sourceName} to destination, but original file could not be unlinked: ${pub.sourceCleanupError}`,
                            affectedNames: [sourceName],
                            affectedCount: 1,
                          }),
                        );
                      }
                    } else {
                      // Private-staged directory move preserving symlinks & intra-tree hardlinks with live authority checks!
                      const moved = await this.fsService.publishLiveDirectoryNoReplace({
                        session,
                        sourceDir: sourcePath,
                        destDir: decision.destPath,
                        expectedSourceIdentity: srcIdentity,
                        expectedDestParentIdentity: destParentIdentity,
                        detectUnsupportedMetadata: true,
                        maxDepth: settings.maxPathSegments,
                        maxEntries: settings.maxRecursiveEntries,
                        shouldCancel: () => controller.signal.aborted,
                        checkAuthority: () =>
                          this.roots.hasWriteAccess(session, destDir) &&
                          this.roots.hasWriteAccess(srcSession, sourceParentDir),
                        preserveSymlinks: true,
                        onStageCreated: async (stageDir, stageId) => {
                          await this.journal.upsertBatchItemEvidence(input.op, {
                            itemKey,
                            phase: "staging",
                            sourcePath,
                            targetPath: decision.destPath,
                            stagePath: stageDir,
                            stageIdentity: stageId,
                            stageDisposable: true,
                          });
                        },
                        onBeforePublish: async () => {
                          await this.journal.upsertBatchItemEvidence(input.op, {
                            itemKey,
                            phase: "publishing",
                            targetPath: decision.destPath,
                            publishedPath: decision.destPath,
                          });
                        },
                        onBeforeIsolateSourceFile: async (info) => {
                          await this.journal
                            .upsertBatchItemEvidence(input.op, {
                              itemKey,
                              phase: "cleanup",
                              sourcePath: info.sourcePath,
                              targetPath: decision.destPath,
                              stagePath: info.isolatedPath,
                              stageIdentity: info.sourceIdentity,
                              stageDisposable: false,
                            })
                            .catch(() => {});
                        },
                      });
                      if (moved.partialOutcome) {
                        hadPartialOutcome = true;
                        await restoreDisplacedBackupIfNeeded();
                        job.conflicts.push(
                          makeConflict({
                            code: "partial_cleanup",
                            message: moved.partialReason ?? `Partial directory move for ${sourceName}; original preserved`,
                            affectedNames: [sourceName],
                            affectedCount: 1,
                          }),
                        );
                        return;
                      }
                      publishedDest = true;
                      anyFilesystemPublished = true;
                      if (!moved.cleanup.fullyCleaned) {
                        job.conflicts.push(
                          makeConflict({
                            code: "partial_cleanup",
                            message: `Moved directory ${sourceName} safely, but original retained ${moved.cleanup.preservedPaths.length} changed/uncopied item(s)`,
                            affectedNames: moved.cleanup.preservedPaths,
                            affectedCount: moved.cleanup.preservedPaths.length || moved.cleanup.errors.length || 1,
                          }),
                        );
                      }
                    }
                  } catch (error) {
                    if (error instanceof DisplacementUncertainError) {
                      hadUnrestoredBackup = true;
                      await restoreDisplacedBackupIfNeeded();
                      job.conflicts.push(
                        makeConflict({
                          code: "partial_cleanup",
                          message: error.message,
                          affectedNames: [basename(error.backupPath)],
                          affectedCount: 1,
                        }),
                      );
                      return;
                    }
                    const code = (error as NodeJS.ErrnoException)?.code;
                    if (code === "REVISION_MISMATCH") {
                      await restoreDisplacedBackupIfNeeded();
                      job.conflicts.push(
                        makeConflict({
                          code: "revision_mismatch",
                          message:
                            error instanceof Error
                              ? error.message
                              : `Source entry changed concurrently before move: ${sourceName}`,
                          affectedNames: [sourceName],
                          affectedCount: 1,
                        }),
                      );
                      return;
                    }
                    if (code === "EEXIST") {
                      await restoreDisplacedBackupIfNeeded();
                      job.conflicts.push(
                        makeConflict({
                          code: "exists",
                          message: `Competing entry appeared at destination: ${sourceName}`,
                          affectedNames: [sourceName],
                          affectedCount: 1,
                        }),
                      );
                      return;
                    }
                    if (code === "EOPNOTSUPP" || code === "ENOTSUP") {
                      await restoreDisplacedBackupIfNeeded();
                      job.conflicts.push(
                        makeConflict({
                          code: "unsupported",
                          message: error instanceof Error ? error.message : `Atomic no-replace move unsupported for ${sourceName}`,
                          affectedNames: [sourceName],
                          affectedCount: 1,
                        }),
                      );
                      return;
                    }
                    throw error;
                  }
                } else {
                  // Cross-volume EXDEV move: copy completely into an owned hidden stage with full SHA-256 manifest BEFORE displacing target!
                  if (srcStat.isFile()) {
                    try {
                      await assertVolumeSupportsHardLinks(destDir);
                    } catch (probeErr) {
                      if ((probeErr as NodeJS.ErrnoException)?.code === "EOPNOTSUPP") {
                        job.conflicts.push(
                          makeConflict({
                            code: "unsupported",
                            message:
                              probeErr instanceof Error
                                ? probeErr.message
                                : `Atomic no-replace move unsupported for ${sourceName}`,
                            affectedNames: [sourceName],
                            affectedCount: 1,
                          }),
                        );
                        return;
                      }
                      throw probeErr;
                    }
                  }
                  stageDest = join(destDir, `${STAGING_PREFIX}mv-${process.pid}-${randomCap().slice(0, 10)}`);
                  const srcRev = formatRevision(srcStat);
                  const copyRes = await this.fsService.copyTreeSafe({
                    session,
                    sourcePath,
                    destPath: stageDest,
                    expectedSourceIdentity: srcIdentity,
                    expectedDestParentIdentity: destParentIdentity,
                    maxDepth: settings.maxPathSegments,
                    maxEntries: settings.maxRecursiveEntries,
                    counter,
                    shouldCancel: () =>
                      controller.signal.aborted ||
                      !this.roots.hasWriteAccess(session, destDir) ||
                      !this.roots.hasWriteAccess(srcSession, sourceParentDir),
                    strictComplete: true,
                    preserveSymlinks: true,
                    policyDestRoot: decision.destPath,
                    deferRootDirMode: srcStat.isDirectory(),
                    onStageRootCreated: async (createdStagePath, stageId) => {
                      stageIdentity = stageId;
                      await this.journal.upsertBatchItemEvidence(input.op, {
                        itemKey,
                        phase: "staging",
                        sourcePath,
                        targetPath: decision.destPath,
                        stagePath: createdStagePath,
                        stageIdentity: stageId,
                        stageDisposable: true,
                      });
                    },
                  });
                  if (!stageIdentity) {
                    const stagedPre = await statOptional(stageDest);
                    stageIdentity = stagedPre ? { dev: String(stagedPre.dev), ino: String(stagedPre.ino) } : undefined;
                  }
                  if (copyRes.skippedCount > 0) {
                    throw new Error("Cross-volume move skipped entries; refusing to delete source");
                  }
                  const postSrcStat = await statOptional(sourcePath);
                  if (!postSrcStat || formatRevision(postSrcStat) !== srcRev) {
                    throw new Error("Source changed concurrently during cross-volume move; original preserved");
                  }
                  await verifyCopiedTreeManifestOnSource(copyRes.manifest);

                  if (
                    controller.signal.aborted ||
                    !this.roots.hasWriteAccess(session, destDir) ||
                    !this.roots.hasWriteAccess(srcSession, sourceParentDir)
                  ) {
                    throw new Error("Write authority revoked or cancelled before cross-volume move commit");
                  }
                  await this.roots.assertConfinedNoSymlinkAncestors(session, destDir);
                  // Re-validate ALL manifest final paths against current live host policy before publishing!
                  this.roots.assertTreePathsNotBlockedByReadPolicy(decision.destPath, [
                    ...copyRes.manifest.directories
                      .filter((d) => d.relativePath.length > 0)
                      .map((d) => ({ relPath: d.relativePath, kind: "directory" as const })),
                    ...copyRes.manifest.files.map((f) => ({ relPath: f.relativePath, kind: "file" as const })),
                    ...(copyRes.manifest.symlinks ?? []).map((s) => ({ relPath: s.relativePath, kind: "symlink" as const })),
                  ]);

                  // Displace target AFTER staging & source verification, re-verifying exact revision/emptiness!
                  const disp = await displaceTargetVerified();
                  if (!disp.ok) return;
                  verifiedBackup = disp.backup;

                  const stageStat = await lstat(stageDest, { bigint: true });
                  stageIdentity = { dev: String(stageStat.dev), ino: String(stageStat.ino) };
                  await this.journal.upsertBatchItemEvidence(input.op, {
                    itemKey,
                    phase: "publishing",
                    targetPath: decision.destPath,
                    stagePath: stageDest,
                    stageIdentity,
                    stageDisposable: true,
                    ...(copyRes.manifest.rootKind === "file" && copyRes.manifest.files[0]
                      ? { expectedSha256: copyRes.manifest.files[0].sha256 }
                      : {}),
                  });

                  // Publish EXCLUSIVELY into the vacated or absent name (NEVER overwrite-capable rename!).
                  if (srcStat.isSymbolicLink()) {
                    try {
                      const pub = await publishSymlinkNoReplace(stageDest, decision.destPath, {
                        removeSource: true,
                      });
                      if (!pub.sourceRemoved && stageIdentity) {
                        await removeOwnedStageTree(stageDest, stageIdentity).catch(() => {});
                      }
                    } catch (err) {
                      if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
                        await restoreDisplacedBackupIfNeeded();
                        job.conflicts.push(
                          makeConflict({
                            code: "exists",
                            message: `Competing entry appeared at destination: ${sourceName}`,
                            affectedNames: [sourceName],
                            affectedCount: 1,
                          }),
                        );
                        return;
                      }
                      throw err;
                    }
                  } else if (srcStat.isFile()) {
                    try {
                      const pub = await publishFileNoReplace(stageDest, decision.destPath, {
                        removeSource: true,
                        mode: Number(srcStat.mode) & 0o7777,
                      });
                      if (!pub.sourceRemoved && stageIdentity) {
                        await removeOwnedStageTree(stageDest, stageIdentity).catch(() => {});
                      }
                    } catch (err) {
                      const code = (err as NodeJS.ErrnoException)?.code;
                      if (code === "EEXIST") {
                        await restoreDisplacedBackupIfNeeded();
                        job.conflicts.push(
                          makeConflict({
                            code: "exists",
                            message: `Competing entry appeared at destination: ${sourceName}`,
                            affectedNames: [sourceName],
                            affectedCount: 1,
                          }),
                        );
                        return;
                      }
                      if (code === "EOPNOTSUPP" || code === "ENOTSUP") {
                        await restoreDisplacedBackupIfNeeded();
                        job.conflicts.push(
                          makeConflict({
                            code: "unsupported",
                            message: err instanceof Error ? err.message : `Atomic no-replace move unsupported for ${sourceName}`,
                            affectedNames: [sourceName],
                            affectedCount: 1,
                          }),
                        );
                        return;
                      }
                      throw err;
                    }
                  } else {
                    try {
                      const pub = await publishDirectoryNoReplace(stageDest, decision.destPath, {
                        finalMode: copyRes.manifest.rootDirMode,
                        preserveAtime: copyRes.manifest.rootDirAtime,
                        preserveMtime: copyRes.manifest.rootDirMtime,
                      });
                      if (pub.partialDestinationLeft) {
                        hadPartialOutcome = true;
                        await restoreDisplacedBackupIfNeeded();
                        job.conflicts.push(
                          makeConflict({
                            code: "partial_cleanup",
                            message: pub.sourceCleanupError ?? `Partial directory move for ${sourceName}; original preserved`,
                            affectedNames: [sourceName],
                            affectedCount: 1,
                          }),
                        );
                        return;
                      }
                    } catch (err) {
                      if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
                        await restoreDisplacedBackupIfNeeded();
                        job.conflicts.push(
                          makeConflict({
                            code: "exists",
                            message: `Competing entry appeared at destination: ${sourceName}`,
                            affectedNames: [sourceName],
                            affectedCount: 1,
                          }),
                        );
                        return;
                      }
                      throw err;
                    }
                  }
                  stageDest = null;
                  stageIdentity = undefined;
                  publishedDest = true;
                  anyFilesystemPublished = true;

                  if (verifiedBackup) {
                    const disposed = await disposeVerifiedBackup(verifiedBackup);
                    if (!disposed.disposed && disposed.reason) {
                      job.conflicts.push(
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

                  // Verify ALL published bytes (full SHA-256!) BEFORE deleting source, then run isolated manifest cleanup!
                  try {
                    await verifyPublishedTreeManifestOnDestination(copyRes.manifest, decision.destPath);
                    const cleanup = await removeVerifiedManifestSource(
                      copyRes.manifest,
                      () => controller.signal.aborted || !this.roots.hasWriteAccess(srcSession, sourceParentDir),
                      async (info) => {
                        await this.journal
                          .upsertBatchItemEvidence(input.op, {
                            itemKey,
                            phase: "cleanup",
                            sourcePath: info.sourcePath,
                            targetPath: decision.destPath,
                            stagePath: info.isolatedPath,
                            stageIdentity: info.sourceIdentity,
                            stageDisposable: false,
                          })
                          .catch(() => {});
                      },
                    );
                    if (!cleanup.fullyCleaned) {
                      job.conflicts.push(
                        makeConflict({
                          code: "partial_cleanup",
                          message: `Destination copy verified safely, but source cleanup was partial (${cleanup.preservedPaths.length} preserved)`,
                          affectedNames: cleanup.preservedPaths,
                          affectedCount: cleanup.preservedPaths.length || cleanup.errors.length || 1,
                        }),
                      );
                    }
                  } catch (cleanupError) {
                    const msg = cleanupError instanceof Error ? cleanupError.message : String(cleanupError);
                    job.conflicts.push(
                      makeConflict({
                        code: "partial_cleanup",
                        message: `Destination copy committed, but source cleanup aborted: ${msg}`,
                        affectedNames: [sourceName],
                        affectedCount: 1,
                      }),
                    );
                  }
                }
              } else {
                // Copy mode: stage completely into unique owned temp path BEFORE touching decision.destPath!
                if (srcStat.isFile()) {
                  try {
                    await assertVolumeSupportsHardLinks(destDir);
                  } catch (probeErr) {
                    if ((probeErr as NodeJS.ErrnoException)?.code === "EOPNOTSUPP") {
                      job.conflicts.push(
                        makeConflict({
                          code: "unsupported",
                          message:
                            probeErr instanceof Error
                              ? probeErr.message
                              : `Atomic no-replace copy unsupported for ${sourceName}`,
                          affectedNames: [sourceName],
                          affectedCount: 1,
                        }),
                      );
                      return;
                    }
                    throw probeErr;
                  }
                }
                stageDest = join(destDir, `${STAGING_PREFIX}cp-${process.pid}-${randomCap().slice(0, 10)}`);
                const copyRes = await this.fsService.copyTreeSafe({
                  session,
                  sourcePath,
                  destPath: stageDest,
                  expectedSourceIdentity: srcIdentity,
                  expectedDestParentIdentity: destParentIdentity,
                  maxDepth: settings.maxPathSegments,
                  maxEntries: settings.maxRecursiveEntries,
                  counter,
                  shouldCancel: () => controller.signal.aborted || !this.roots.hasWriteAccess(session, destDir),
                  policyDestRoot: decision.destPath,
                  deferRootDirMode: srcStat.isDirectory(),
                  onStageRootCreated: async (createdStagePath, stageId) => {
                    stageIdentity = stageId;
                    await this.journal.upsertBatchItemEvidence(input.op, {
                      itemKey,
                      phase: "staging",
                      sourcePath,
                      targetPath: decision.destPath,
                      stagePath: createdStagePath,
                      stageIdentity: stageId,
                      stageDisposable: true,
                    });
                  },
                });
                if (!stageIdentity) {
                  const stagedPre = await statOptional(stageDest);
                  stageIdentity = stagedPre ? { dev: String(stagedPre.dev), ino: String(stagedPre.ino) } : undefined;
                }

                // Commit-point cancellation, confinement, RO policy, and authority recheck AFTER staging completes!
                if (controller.signal.aborted) return;
                await this.roots.assertConfinedNoSymlinkAncestors(session, destDir);
                if (!this.roots.hasWriteAccess(session, destDir)) {
                  job.conflicts.push(makeConflict({ code: "boundary_denied", message: "Destination write access was revoked" }));
                  controller.abort();
                  return;
                }
                this.roots.assertTreePathsNotBlockedByReadPolicy(decision.destPath, [
                  ...copyRes.manifest.directories
                    .filter((d) => d.relativePath.length > 0)
                    .map((d) => ({ relPath: d.relativePath, kind: "directory" as const })),
                  ...copyRes.manifest.files.map((f) => ({ relPath: f.relativePath, kind: "file" as const })),
                ]);

                const disp = await displaceTargetVerified();
                if (!disp.ok) return;
                verifiedBackup = disp.backup;

                const stageStat = await lstat(stageDest, { bigint: true });
                stageIdentity = { dev: String(stageStat.dev), ino: String(stageStat.ino) };
                await this.journal.upsertBatchItemEvidence(input.op, {
                  itemKey,
                  phase: "publishing",
                  targetPath: decision.destPath,
                  stagePath: stageDest,
                  stageIdentity,
                  stageDisposable: true,
                  ...(copyRes.manifest.rootKind === "file" && copyRes.manifest.files[0]
                    ? { expectedSha256: copyRes.manifest.files[0].sha256 }
                    : {}),
                });

                // Always publish EXCLUSIVELY into the vacated or absent destination!
                if (srcStat.isSymbolicLink()) {
                  try {
                    const pub = await publishSymlinkNoReplace(stageDest, decision.destPath, {
                      removeSource: true,
                    });
                    if (!pub.sourceRemoved && stageIdentity) {
                      await removeOwnedStageTree(stageDest, stageIdentity).catch(() => {});
                    }
                  } catch (err) {
                    if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
                      await restoreDisplacedBackupIfNeeded();
                      job.conflicts.push(
                        makeConflict({
                          code: "exists",
                          message: `Competing entry appeared at destination: ${sourceName}`,
                          affectedNames: [sourceName],
                          affectedCount: 1,
                        }),
                      );
                      return;
                    }
                    throw err;
                  }
                } else if (srcStat.isFile()) {
                  try {
                    const pub = await publishFileNoReplace(stageDest, decision.destPath, {
                      removeSource: true,
                      mode: Number(srcStat.mode) & 0o7777,
                    });
                    if (!pub.sourceRemoved && stageIdentity) {
                      await removeOwnedStageTree(stageDest, stageIdentity).catch(() => {});
                    }
                  } catch (err) {
                    const code = (err as NodeJS.ErrnoException)?.code;
                    if (code === "EEXIST") {
                      await restoreDisplacedBackupIfNeeded();
                      job.conflicts.push(
                        makeConflict({
                          code: "exists",
                          message: `Competing entry appeared at destination: ${sourceName}`,
                          affectedNames: [sourceName],
                          affectedCount: 1,
                        }),
                      );
                      return;
                    }
                    if (code === "EOPNOTSUPP" || code === "ENOTSUP") {
                      await restoreDisplacedBackupIfNeeded();
                      job.conflicts.push(
                        makeConflict({
                          code: "unsupported",
                          message: err instanceof Error ? err.message : `Atomic no-replace copy unsupported for ${sourceName}`,
                          affectedNames: [sourceName],
                          affectedCount: 1,
                        }),
                      );
                      return;
                    }
                    throw err;
                  }
                } else {
                  try {
                    const pub = await publishDirectoryNoReplace(stageDest, decision.destPath, {
                      finalMode: copyRes.manifest.rootDirMode,
                      preserveAtime: copyRes.manifest.rootDirAtime,
                      preserveMtime: copyRes.manifest.rootDirMtime,
                    });
                    if (pub.partialDestinationLeft) {
                      hadPartialOutcome = true;
                      await restoreDisplacedBackupIfNeeded();
                      job.conflicts.push(
                        makeConflict({
                          code: "partial_cleanup",
                          message: pub.sourceCleanupError ?? `Partial directory copy for ${sourceName}`,
                          affectedNames: [sourceName],
                          affectedCount: 1,
                        }),
                      );
                      return;
                    }
                  } catch (err) {
                    if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
                      await restoreDisplacedBackupIfNeeded();
                      job.conflicts.push(
                        makeConflict({
                          code: "exists",
                          message: `Competing entry appeared at destination: ${sourceName}`,
                          affectedNames: [sourceName],
                          affectedCount: 1,
                        }),
                      );
                      return;
                    }
                    throw err;
                  }
                }
                stageDest = null;
                stageIdentity = undefined;
                publishedDest = true;
                anyFilesystemPublished = true;

                // Surface skipped symlinks/mounts/special/excluded entries with bounded schema-safe fields!
                if (copyRes.skippedCount > 0) {
                  job.conflicts.push(
                    makeConflict({
                      code: "skipped_entry",
                      message: `Copied ${sourceName} with ${copyRes.skippedCount} skipped entry(ies)`,
                      affectedNames: copyRes.skippedReasons,
                      affectedCount: copyRes.skippedCount,
                    }),
                  );
                }
              }

              if (verifiedBackup) {
                const disposed = await disposeVerifiedBackup(verifiedBackup);
                if (!disposed.disposed && disposed.reason) {
                  job.conflicts.push(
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
              if (stageDest && stageIdentity) {
                await removeOwnedStageTree(stageDest, stageIdentity).catch(() => {});
                stageDest = null;
                stageIdentity = undefined;
              }
              await restoreDisplacedBackupIfNeeded();
              throw error;
            } finally {
              if (stageDest && stageIdentity) {
                await removeOwnedStageTree(stageDest, stageIdentity).catch(() => {});
              }
            }

            if (publishedDest) {
              await this.journal.upsertBatchItemEvidence(input.op, {
                itemKey,
                phase: "committed",
                targetPath: decision.destPath,
                publishedPath: decision.destPath,
              });
              const committedEntry = await this.fsService.buildEntry(session, destRoot.rootId, decision.destPath);
              job.committedItems.push(committedEntry);
              job.processedCount += 1;
              job.scannedCount = counter.count;
              job.updatedAtMs = Date.now();
            }
          });
        }
        job.status = controller.signal.aborted ? "cancelled" : "completed";
        const isIndeterminate = hadUnrestoredBackup || hadPartialOutcome;
        try {
          await this.journal.recordSettled(
            input.op,
            `job.${input.mode}`,
            requestHash,
            {
              op: input.op,
              status: isIndeterminate ? "indeterminate" : job.status === "completed" ? "committed" : "failed",
              entry: job.committedItems[0],
              conflict: job.conflicts[0],
              ...(job.conflicts.length > 0 ? { warnings: job.conflicts.slice(0, 10) } : {}),
              message: job.error ? boundWireText(job.error, 512) : undefined,
              committedAt: new Date().toISOString(),
            },
            {
              jobResult: {
                committedPaths: job.committedItems.map((item) => item.displayPath),
                conflicts: job.conflicts,
              },
              requestMeta: {
                destinationPath: destDir,
                policy: input.policy,
                canonicalSourcePaths: sourcePathsForHash,
              },
            },
            {
              ownerWorkspaceRoot: destResolved.session.workspaceGrant.canonicalPath,
              rawRequestHash,
              preserveEvidence: isIndeterminate,
            },
          );
        } catch (settleErr) {
          const msg = boundWireText(
            `Operation completed, but journal settlement failed: ${settleErr instanceof Error ? settleErr.message : String(settleErr)}`,
            512,
          );
          job.error = msg;
          job.conflicts.push(makeConflict({ code: "partial_cleanup", message: msg }));
        }
      } catch (error) {
        job.status = controller.signal.aborted ? "cancelled" : "failed";
        job.error = boundWireText(error instanceof Error ? error.message : String(error), 512);
        const preserveEvidence =
          hadUnrestoredBackup || hadPartialOutcome || anyFilesystemPublished || job.committedItems.length > 0;
        try {
          await this.journal.recordSettled(
            input.op,
            `job.${input.mode}`,
            requestHash,
            {
              op: input.op,
              status: preserveEvidence ? "indeterminate" : "failed",
              ...(job.conflicts.length > 0 ? { warnings: job.conflicts.slice(0, 10) } : {}),
              message: job.error,
              committedAt: new Date().toISOString(),
            },
            {
              jobResult: {
                committedPaths: job.committedItems.map((item) => item.displayPath),
                conflicts: job.conflicts,
              },
              requestMeta: {
                destinationPath: destDir,
                policy: input.policy,
                canonicalSourcePaths: sourcePathsForHash,
              },
            },
            {
              ownerWorkspaceRoot: destResolved.session.workspaceGrant.canonicalPath,
              rawRequestHash,
              preserveEvidence,
            },
          );
        } catch (settleErr) {
          job.error = boundWireText(
            `${job.error}; journal settlement failed: ${settleErr instanceof Error ? settleErr.message : String(settleErr)}`,
            512,
          );
        }
      } finally {
        job.updatedAtMs = Date.now();
        releaseSlot();
      }
    })();

    return { jobId };
  }

  getStatus(input: { session: string; jobId: string; cursor?: string; limit: number }): JobStatus {
    this.roots.requireSession(input.session);
    const job = this.jobs.get(input.jobId);
    if (!job || job.sessionId !== input.session) {
      throw new Error("Job not found");
    }
    const offset = input.cursor ? Number.parseInt(input.cursor, 10) : 0;
    const safeOffset = Number.isFinite(offset) && offset >= 0 ? offset : 0;
    if (job.kind === "search") {
      const slice = job.searchHits.slice(safeOffset, safeOffset + input.limit);
      const nextCursor = safeOffset + input.limit < job.searchHits.length ? String(safeOffset + input.limit) : null;
      return {
        jobId: job.jobId,
        kind: job.kind,
        status: job.status,
        scannedCount: job.scannedCount,
        processedCount: job.processedCount,
        totalCount: job.searchHits.length,
        truncated: job.truncated,
        searchHits: slice,
        nextCursor,
        error: job.error,
      };
    }
    return {
      jobId: job.jobId,
      kind: job.kind,
      status: job.status,
      scannedCount: job.scannedCount,
      processedCount: job.processedCount,
      totalCount: job.totalCount,
      truncated: job.truncated,
      committedItems: job.committedItems.slice(safeOffset, safeOffset + input.limit),
      conflicts: job.conflicts,
      preparedDownload: job.preparedDownload,
      error: job.error,
    };
  }

  cancel(input: { session: string; jobId: string }): JobStatus {
    this.roots.requireSession(input.session);
    const job = this.jobs.get(input.jobId);
    if (!job || job.sessionId !== input.session) {
      throw new Error("Job not found");
    }
    // Abort controller ONLY — the background worker's `finally` releases `runningJobCount` when it actually exits!
    job.controller.abort();
    return this.getStatus({ session: input.session, jobId: input.jobId, limit: 100 });
  }

  dispose(): void {
    this.unsubscribeRevoke?.();
    this.unsubscribeRevoke = null;
    for (const job of this.jobs.values()) {
      job.controller.abort();
    }
    this.jobs.clear();
    this.opToJob.clear();
  }
}
