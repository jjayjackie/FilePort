import { lstat, readdir, realpath, rename, rm } from "node:fs/promises";
import { basename, dirname, join, relative, sep } from "node:path";
import type {
  ConflictPolicy,
  FileEntry,
  HostSettings,
  JobStatus,
  MutationConflict,
  PreparedDownload,
  SearchHit,
} from "../shared/schemas";
import { type FilesystemService, formatRevision, statOptional } from "./filesystem";
import { isPathWithin, type RootManager } from "./roots";
import { BACKUP_MARKER, ensurePrivateDir, randomCap, STAGING_PREFIX } from "./storage";
import { createDirectoryTarArchive } from "./tar";
import type { TransferManager } from "./transfers";

interface InternalJob {
  jobId: string;
  sessionId: string;
  rootPath: string;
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

/**
 * Bounded, cancellable background job runner for recursive search, multi-entry copy/move,
 * and asynchronous tar/large-file download preparation.
 * - Immediately cancels active jobs when an underlying root grant is revoked.
 * - Never follows symlinks or crosses mountpoints or accesses FilePort private data.
 * - Never deletes destinations before replacement succeeds or deletes incomplete cross-volume sources.
 */
export class JobManager {
  private readonly jobs = new Map<string, InternalJob>();
  private unsubscribeRevoke: (() => void) | null = null;

  constructor(
    private readonly roots: RootManager,
    private readonly fsService: FilesystemService,
    private readonly transfers: TransferManager,
    private readonly getHostSettings: () => HostSettings,
  ) {
    this.unsubscribeRevoke = this.roots.onRevoke(({ canonicalPath }) => {
      for (const job of this.jobs.values()) {
        if (job.status === "running" && isPathWithin(canonicalPath, job.rootPath)) {
          job.controller.abort();
          job.status = "cancelled";
          job.error = "Root authorization revoked";
        }
      }
    });
  }

  private evictCompletedJobsIfNeeded(): void {
    if (this.jobs.size < MAX_JOBS) return;
    const finished = [...this.jobs.values()]
      .filter((j) => j.status !== "running")
      .sort((a, b) => a.updatedAtMs - b.updatedAtMs);
    for (const j of finished.slice(0, Math.max(1, this.jobs.size - MAX_JOBS + 1))) {
      this.jobs.delete(j.jobId);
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
    // Reauthorize the resolved realpath — an outside symlink MUST be rejected!
    const authorizingRoot = this.roots.findAuthorizingRoot(session, startDir);
    if (!authorizingRoot) {
      throw new Error("Search root lies outside authorized roots");
    }
    const st = await lstat(startDir, { bigint: true });
    if (!st.isDirectory()) throw new Error("Search root must be a directory");

    this.evictCompletedJobsIfNeeded();
    const jobId = randomCap();
    const controller = new AbortController();
    const job: InternalJob = {
      jobId,
      sessionId: input.session,
      rootPath: startDir,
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

    void (async () => {
      try {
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
          const names = await readdir(next.dirPath).catch(() => [] as string[]);
          const parentCap = this.roots.issueCap(session, authorizingRoot.rootId, next.dirPath);
          for (const name of names) {
            if (controller.signal.aborted) break;
            if (!input.hidden && name.startsWith(".")) continue;
            const fullPath = join(next.dirPath, name);
            if (this.roots.isExcludedInternalPath(fullPath, name)) continue;
            job.scannedCount += 1;
            if (job.scannedCount > maxEntries) {
              job.truncated = true;
              break;
            }
            const childStat = await statOptional(fullPath).catch(() => null);
            if (!childStat) continue;

            if (name.toLowerCase().includes(needle)) {
              const entry = await this.fsService.buildEntry(session, authorizingRoot.rootId, fullPath, childStat);
              const rel = relative(startDir, fullPath).split(sep).join("/");
              job.searchHits.push({
                entry,
                relativePath: rel,
                parentCap,
                parentDisplayPath: next.dirPath,
              });
              job.processedCount = job.searchHits.length;
            }
            // Never follow symlinks or cross nested mount boundaries during recursive search.
            if (
              childStat.isDirectory() &&
              !childStat.isSymbolicLink() &&
              childStat.dev === startDev &&
              next.depth + 1 <= maxDepth
            ) {
              queue.push({ dirPath: fullPath, depth: next.depth + 1 });
            }
          }
          if (job.truncated) break;
          job.updatedAtMs = Date.now();
        }
        job.status = controller.signal.aborted ? "cancelled" : "completed";
      } catch (error) {
        job.status = controller.signal.aborted ? "cancelled" : "failed";
        job.error = error instanceof Error ? error.message : String(error);
      } finally {
        job.updatedAtMs = Date.now();
      }
    })();

    return { jobId };
  }

  /**
   * Prepares a directory `.tar` archive (or regular file) asynchronously so large operations
   * never exceed Paseo's 30-second RPC deadline and remain cancellable.
   */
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

    this.evictCompletedJobsIfNeeded();
    const jobId = randomCap();
    const controller = new AbortController();
    const job: InternalJob = {
      jobId,
      sessionId: input.session,
      rootPath: handle.canonicalPath,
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
    const generation = this.roots.getGrantGeneration();

    void (async () => {
      let archivePath: string | null = null;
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
        archivePath = join(stagingDir, `${STAGING_PREFIX}tar-${jobId.slice(0, 16)}.tar`);
        const folderName = basename(handle.canonicalPath) || "archive";
        const tarRes = await createDirectoryTarArchive({
          sourceDir: handle.canonicalPath,
          rootFolderName: folderName,
          outputPath: archivePath,
          maxEntries: settings.maxRecursiveEntries,
          maxBytes: settings.maxStagedBytes,
          maxDepth: settings.maxPathSegments,
          shouldExclude: (abs, name) => this.roots.isExcludedInternalPath(abs, name),
          signal: controller.signal,
        });
        if (controller.signal.aborted || !this.roots.findAuthorizingRoot(session, handle.canonicalPath)) {
          await rm(archivePath, { force: true }).catch(() => {});
          job.status = "cancelled";
          return;
        }
        const prepared = await this.transfers.registerPreparedTarDownload({
          sessionId: input.session,
          rootId: root.rootId,
          sourceCanonicalPath: handle.canonicalPath,
          grantGeneration: generation,
          archivePath,
          fileName: `${folderName}.tar`,
          totalSize: tarRes.totalSize,
          sha256: tarRes.sha256,
        });
        archivePath = null; // Ownership transferred to TransferManager lease
        job.scannedCount = tarRes.entryCount;
        job.processedCount = tarRes.entryCount;
        job.preparedDownload = prepared;
        job.status = "completed";
      } catch (error) {
        if (archivePath) await rm(archivePath, { force: true }).catch(() => {});
        job.status = controller.signal.aborted ? "cancelled" : "failed";
        job.error = error instanceof Error ? error.message : String(error);
      } finally {
        job.updatedAtMs = Date.now();
      }
    })();

    return { jobId };
  }

  async startCopyOrMove(input: {
    mode: "copy" | "move";
    session: string;
    entries: string[];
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

    this.evictCompletedJobsIfNeeded();
    const jobId = randomCap();
    const controller = new AbortController();
    const job: InternalJob = {
      jobId,
      sessionId: input.session,
      rootPath: destDir,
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

    const settings = this.getHostSettings();
    const session = destResolved.session;
    const destRoot = destResolved.root;

    void (async () => {
      try {
        const counter = { count: 0 };
        for (const entryCap of input.entries) {
          if (controller.signal.aborted) break;
          let resolved: ReturnType<RootManager["requireHandle"]>;
          try {
            resolved = this.roots.requireHandle(input.session, entryCap);
            await this.roots.assertConfinedNoSymlinkAncestors(session, resolved.handle.lexicalPath, {
              allowFinalSymlink: input.mode === "move",
            });
          } catch (error) {
            job.conflicts.push({
              code: "boundary_denied",
              message: error instanceof Error ? error.message : "Invalid source handle",
            });
            continue;
          }

          const sourcePath = resolved.handle.lexicalPath;
          const sourceName = basename(sourcePath);

          if (input.mode === "move") {
            if (this.roots.isProtectedFromDestruction(session, resolved.handle.canonicalPath)) {
              job.conflicts.push({
                code: "protected_path",
                message: `Protected root or ancestor directory cannot be moved: ${sourceName}`,
              });
              continue;
            }
            if (!this.roots.hasWriteAccess(session, dirname(sourcePath))) {
              job.conflicts.push({
                code: "boundary_denied",
                message: `Source directory is read-only: ${sourceName}`,
              });
              continue;
            }
          }

          if (!this.roots.hasWriteAccess(session, destDir)) {
            job.conflicts.push({ code: "boundary_denied", message: "Destination write access was revoked" });
            break;
          }

          const srcStat = await statOptional(sourcePath);
          if (!srcStat) {
            job.conflicts.push({ code: "not_found", message: `Source entry missing: ${sourceName}` });
            continue;
          }
          if (srcStat.isDirectory() && isPathWithin(sourcePath, destDir)) {
            job.conflicts.push({
              code: "boundary_denied",
              message: `Cannot ${input.mode} directory into itself: ${sourceName}`,
            });
            continue;
          }

          await this.fsService.targetMutex.run(`entry:${destDir}:${sourceName}`, async () => {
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

            // Preserve existing destination via atomic backup swap until operation fully succeeds!
            let replaceBackup: string | null = null;
            if (decision.replaceExisting) {
              replaceBackup = join(destDir, `.${sourceName}${BACKUP_MARKER}${randomCap().slice(0, 8)}`);
              await rename(decision.destPath, replaceBackup);
            }

            try {
              if (input.mode === "move") {
                try {
                  await rename(sourcePath, decision.destPath);
                } catch (error) {
                  if ((error as NodeJS.ErrnoException)?.code !== "EXDEV") throw error;
                  const srcRev = formatRevision(srcStat);
                  const copyRes = await this.fsService.copyTreeSafe({
                    sourcePath,
                    destPath: decision.destPath,
                    maxDepth: settings.maxPathSegments,
                    maxEntries: settings.maxRecursiveEntries,
                    counter,
                    shouldCancel: () => controller.signal.aborted,
                    strictComplete: true,
                  });
                  if (copyRes.skippedCount > 0) {
                    throw new Error("Cross-volume move skipped entries; refusing to delete source");
                  }
                  const postSrcStat = await statOptional(sourcePath);
                  if (!postSrcStat || formatRevision(postSrcStat) !== srcRev) {
                    throw new Error("Source changed concurrently during cross-volume move; original preserved");
                  }
                  await rm(sourcePath, { recursive: true, force: true });
                }
              } else {
                await this.fsService.copyTreeSafe({
                  sourcePath,
                  destPath: decision.destPath,
                  maxDepth: settings.maxPathSegments,
                  maxEntries: settings.maxRecursiveEntries,
                  counter,
                  shouldCancel: () => controller.signal.aborted,
                });
              }
              if (replaceBackup) {
                await rm(replaceBackup, { recursive: true, force: true }).catch(() => {});
              }
            } catch (error) {
              // Roll back partial destination and restore displaced backup!
              await rm(decision.destPath, { recursive: true, force: true }).catch(() => {});
              if (replaceBackup) {
                await rename(replaceBackup, decision.destPath).catch(() => {});
              }
              throw error;
            }

            const committedEntry = await this.fsService.buildEntry(session, destRoot.rootId, decision.destPath);
            job.committedItems.push(committedEntry);
            job.processedCount += 1;
            job.scannedCount = counter.count;
            job.updatedAtMs = Date.now();
          });
        }
        job.status = controller.signal.aborted ? "cancelled" : "completed";
      } catch (error) {
        job.status = controller.signal.aborted ? "cancelled" : "failed";
        job.error = error instanceof Error ? error.message : String(error);
      } finally {
        job.updatedAtMs = Date.now();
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
        totalCount: job.totalCount,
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
    job.controller.abort();
    if (job.status === "running") {
      job.status = "cancelled";
    }
    return this.getStatus({ session: input.session, jobId: input.jobId, limit: 100 });
  }

  dispose(): void {
    this.unsubscribeRevoke?.();
    this.unsubscribeRevoke = null;
    for (const job of this.jobs.values()) {
      job.controller.abort();
    }
    this.jobs.clear();
  }
}
