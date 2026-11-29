import { lstat, readdir, realpath, rename, rm } from "node:fs/promises";
import { basename, dirname, join, relative, sep } from "node:path";
import type {
  ConflictPolicy,
  FileEntry,
  HostSettings,
  JobStatus,
  MutationConflict,
  SearchHit,
} from "../shared/schemas";
import { entryKindFromStats, type FilesystemService, statOptional } from "./filesystem";
import { isPathWithin, type RootManager } from "./roots";
import { randomCap } from "./storage";

interface InternalJob {
  jobId: string;
  sessionId: string;
  kind: "search" | "copy" | "move";
  status: "running" | "completed" | "cancelled" | "failed";
  cancelled: boolean;
  scannedCount: number;
  processedCount: number;
  totalCount: number | null;
  truncated: boolean;
  searchHits: SearchHit[];
  committedItems: FileEntry[];
  conflicts: MutationConflict[];
  error?: string;
  updatedAtMs: number;
}

/**
 * Bounded, cancellable background job runner for recursive filename search and multi-entry copy/move.
 * Never follows symlinks or junctions during traversal.
 */
export class JobManager {
  private readonly jobs = new Map<string, InternalJob>();

  constructor(
    private readonly roots: RootManager,
    private readonly fsService: FilesystemService,
    private readonly getHostSettings: () => HostSettings,
  ) {}

  async startSearch(input: {
    session: string;
    dir: string;
    query: string;
    hidden: boolean;
    op: string;
  }): Promise<{ jobId: string }> {
    const { session, handle, root } = this.roots.requireHandle(input.session, input.dir);
    const startDir = await realpath(handle.canonicalPath);
    const st = await lstat(startDir);
    if (!st.isDirectory()) throw new Error("Search root must be a directory");

    const jobId = randomCap();
    const job: InternalJob = {
      jobId,
      sessionId: input.session,
      kind: "search",
      status: "running",
      cancelled: false,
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

    void (async () => {
      try {
        const queue: Array<{ dirPath: string; depth: number }> = [{ dirPath: startDir, depth: 0 }];
        while (queue.length > 0 && !job.cancelled) {
          const next = queue.shift()!;
          if (next.depth > maxDepth) {
            job.truncated = true;
            continue;
          }
          const names = await readdir(next.dirPath).catch(() => [] as string[]);
          const parentCap = this.roots.issueCap(session, root.rootId, next.dirPath);
          for (const name of names) {
            if (job.cancelled) break;
            if (!input.hidden && name.startsWith(".")) continue;
            job.scannedCount += 1;
            if (job.scannedCount > maxEntries) {
              job.truncated = true;
              break;
            }
            const fullPath = join(next.dirPath, name);
            const childStat = await statOptional(fullPath).catch(() => null);
            if (!childStat) continue;

            if (name.toLowerCase().includes(needle)) {
              const entry = await this.fsService.buildEntry(session, root.rootId, fullPath, childStat);
              const rel = relative(startDir, fullPath).split(sep).join("/");
              job.searchHits.push({ entry, relativePath: rel, parentCap });
              job.processedCount = job.searchHits.length;
            }
            // Never descend into symlinks during recursive search.
            if (childStat.isDirectory() && !childStat.isSymbolicLink() && next.depth + 1 <= maxDepth) {
              queue.push({ dirPath: fullPath, depth: next.depth + 1 });
            }
          }
          if (job.truncated) break;
          job.updatedAtMs = Date.now();
        }
        job.status = job.cancelled ? "cancelled" : "completed";
      } catch (error) {
        job.status = "failed";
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
    const destDir = await realpath(destResolved.handle.canonicalPath);
    const destStat = await lstat(destDir);
    if (!destStat.isDirectory()) throw new Error("Destination must be a directory");
    if (!this.roots.hasWriteAccess(destDir)) {
      throw new Error("Destination directory is read-only");
    }

    const jobId = randomCap();
    const job: InternalJob = {
      jobId,
      sessionId: input.session,
      kind: input.mode,
      status: "running",
      cancelled: false,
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
          if (job.cancelled) break;
          let resolved: ReturnType<RootManager["requireHandle"]>;
          try {
            resolved = this.roots.requireHandle(input.session, entryCap);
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
            if (this.roots.isProtectedPath(resolved.handle.canonicalPath)) {
              job.conflicts.push({
                code: "protected_path",
                message: `Protected directory cannot be moved: ${sourceName}`,
              });
              continue;
            }
            if (!this.roots.hasWriteAccess(dirname(sourcePath))) {
              job.conflicts.push({
                code: "boundary_denied",
                message: `Source directory is read-only: ${sourceName}`,
              });
              continue;
            }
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
              sourceKind: entryKindFromStats(srcStat),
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
            if (decision.replaceExisting) {
              await rm(decision.destPath, { recursive: true, force: true });
            }
            if (input.mode === "move") {
              try {
                await rename(sourcePath, decision.destPath);
              } catch (error) {
                if ((error as NodeJS.ErrnoException)?.code !== "EXDEV") throw error;
                await this.fsService.copyTreeSafe({
                  sourcePath,
                  destPath: decision.destPath,
                  maxDepth: settings.maxPathSegments,
                  maxEntries: settings.maxRecursiveEntries,
                  counter,
                  shouldCancel: () => job.cancelled,
                });
                await rm(sourcePath, { recursive: true, force: true });
              }
            } else {
              await this.fsService.copyTreeSafe({
                sourcePath,
                destPath: decision.destPath,
                maxDepth: settings.maxPathSegments,
                maxEntries: settings.maxRecursiveEntries,
                counter,
                shouldCancel: () => job.cancelled,
              });
            }
            const committedEntry = await this.fsService.buildEntry(session, destRoot.rootId, decision.destPath);
            job.committedItems.push(committedEntry);
            job.processedCount += 1;
            job.scannedCount = counter.count;
            job.updatedAtMs = Date.now();
          });
        }
        job.status = job.cancelled ? "cancelled" : "completed";
      } catch (error) {
        job.status = job.cancelled ? "cancelled" : "failed";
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
      error: job.error,
    };
  }

  cancel(input: { session: string; jobId: string }): JobStatus {
    this.roots.requireSession(input.session);
    const job = this.jobs.get(input.jobId);
    if (!job || job.sessionId !== input.session) {
      throw new Error("Job not found");
    }
    job.cancelled = true;
    if (job.status === "running") {
      job.status = "cancelled";
    }
    return this.getStatus({ session: input.session, jobId: input.jobId, limit: 100 });
  }

  dispose(): void {
    for (const job of this.jobs.values()) {
      job.cancelled = true;
    }
    this.jobs.clear();
  }
}
