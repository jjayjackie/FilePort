import { lstat, readdir, readFile, unlink } from "node:fs/promises";
import { homedir, hostname } from "node:os";
import { join } from "node:path";
import { BASE64_RAW_CHUNK_BYTES, BINARY_CHUNK_BYTES } from "../shared/frames";
import {
  HostSettingsSchema,
  type HostCapabilities,
  type HostOs,
  type HostSettings,
  type MutationConflict,
  type OperationReceipt,
  type ResourceLimits,
  type TrashItem,
} from "../shared/schemas";
import { DesktopClipboardService, type OsClipboardReaderFn } from "./desktop/clipboard";
import {
  createDefaultLaunchEnv,
  type DesktopLaunchEnvironment,
  detectAvailableTerminals,
  resolveHostIntegratedTerminalShell,
} from "./desktop/launch";
import { MountMappingStore } from "./desktop/mappings";
import {
  MountDiscoveryService,
  type MountDiscoveryFn,
  type OsTopologyFn,
  type TargetedMountVerifyFn,
} from "./desktop/mounts/index";
import { DesktopActionResolver } from "./desktop/resolve";
import { FilesystemService, statOptional } from "./filesystem";
import { JobManager } from "./jobs";
import { OperationJournal } from "./journal";
import { RootManager, type SessionRecord } from "./roots";
import {
  ensurePrivateDir,
  loadOrCreateHostInstanceId,
  migrateLegacyPluginDataIfNeeded,
  randomCap,
  readHostInstanceIdReadOnly,
  resolvePluginDataDir,
} from "./storage";
import { TransferManager } from "./transfers";
import { TrashService } from "./trash";

export interface FilePortServiceOptions {
  dataDir?: string;
  getHostSettings?: () => HostSettings;
  resolveWorkspaceDirectory: (workspaceId: string) => Promise<string>;
  mountDiscover?: MountDiscoveryFn;
  mountTopology?: OsTopologyFn;
  mountTargetedVerify?: TargetedMountVerifyFn;
  launchEnv?: DesktopLaunchEnvironment;
  clipboardReader?: OsClipboardReaderFn;
  /** Soft RPC deadline (ms) before long mutations hand off to background + `op.status` polling (default 20s < Paseo 30s). */
  rpcMutationDeadlineMs?: number;
}

const DEFAULT_RPC_MUTATION_DEADLINE_MS = 20_000;
const MAX_ACTIVE_TERM_STARTUPS = 64;
const MAX_CLEANED_TERM_TOMBSTONES = 256;
const TERM_STARTUP_TTL_MS = 30_000;
const TERM_STARTUP_CANCEL_SWEEP_MS = 10_000;
const TERM_STARTUP_STALE_SWEEP_AGE_MS = TERM_STARTUP_TTL_MS * 2;

export class FilePortService {
  readonly dataDir: string;
  readonly journal: OperationJournal;
  readonly roots: RootManager;
  readonly fs: FilesystemService;
  readonly trash: TrashService;
  readonly transfers: TransferManager;
  readonly jobs: JobManager;
  readonly mappings: MountMappingStore;
  readonly mountDiscovery: MountDiscoveryService;
  readonly desktopResolver: DesktopActionResolver;
  readonly desktopClipboard: DesktopClipboardService;
  private readonly getHostSettings: () => HostSettings;
  private readonly resolveWorkspaceDirectory: (workspaceId: string) => Promise<string>;
  private readonly launchEnv: DesktopLaunchEnvironment;
  private readonly rpcMutationDeadlineMs: number;
  private readonly inFlightRpcOps = new Map<string, { promise: Promise<unknown>; ownerWorkspaceRoot?: string }>();
  private initPromise: Promise<void> | null = null;
  private hostInstanceIdPromise: Promise<string> | null = null;
  private ephemeralHostInstanceId: string | null = null;

  constructor(options: FilePortServiceOptions) {
    this.dataDir = resolvePluginDataDir(options.dataDir);
    const defaultSettings = HostSettingsSchema.parse({});
    this.getHostSettings = options.getHostSettings ?? (() => defaultSettings);
    this.resolveWorkspaceDirectory = options.resolveWorkspaceDirectory;
    this.launchEnv = options.launchEnv ?? createDefaultLaunchEnv();
    this.rpcMutationDeadlineMs = options.rpcMutationDeadlineMs ?? DEFAULT_RPC_MUTATION_DEADLINE_MS;

    this.journal = new OperationJournal(this.dataDir);
    this.roots = new RootManager(this.dataDir, this.getHostSettings);
    this.fs = new FilesystemService(this.roots, this.journal, this.getHostSettings);
    this.trash = new TrashService(this.dataDir, this.roots, this.fs, this.journal);
    this.transfers = new TransferManager(this.dataDir, this.roots, this.fs, this.journal, this.getHostSettings);
    this.jobs = new JobManager(this.roots, this.fs, this.transfers, this.getHostSettings, this.journal);
    this.mappings = new MountMappingStore(this.dataDir, this.launchEnv.platform);
    this.mountDiscovery = new MountDiscoveryService(
      options.mountDiscover,
      options.mountTopology,
      options.mountTargetedVerify,
    );
    this.desktopResolver = new DesktopActionResolver(
      this.mountDiscovery,
      this.mappings,
      this.launchEnv,
      this.roots,
      this.getHostSettings,
    );
    this.desktopClipboard = new DesktopClipboardService(
      this.roots,
      this.transfers,
      this.launchEnv,
      this.getHostSettings,
      options.clipboardReader,
    );
  }

  getHostInstanceId(): Promise<string> {
    if (!this.hostInstanceIdPromise) {
      this.hostInstanceIdPromise = loadOrCreateHostInstanceId(this.dataDir).catch((err) => {
        this.hostInstanceIdPromise = null;
        throw err;
      });
    }
    return this.hostInstanceIdPromise;
  }

  async init(): Promise<void> {
    if (!this.initPromise) {
      this.initPromise = (async () => {
        // Establish and verify owner-only permissions (including Windows owner SID + DACL)
        // BEFORE reading recovery evidence, pairing state, grants, or mappings!
        await ensurePrivateDir(this.dataDir);
        await migrateLegacyPluginDataIfNeeded(this.dataDir);
        await this.sweepStaleTermStatusFiles(true);
        await this.getHostInstanceId();
        await this.journal.ensureLoaded();
        await this.roots.ensureInitialized();
        await this.trash.ensureLoaded();
        await this.transfers.startupCleanup();
        await this.mappings.ensureLoaded();
      })().catch((err) => {
        this.initPromise = null;
        throw err;
      });
    }
    return this.initPromise;
  }

  getResourceLimits(): ResourceLimits {
    const s = this.getHostSettings();
    return {
      binaryChunkBytes: BINARY_CHUNK_BYTES,
      base64RawChunkBytes: BASE64_RAW_CHUNK_BYTES,
      maxPathSegments: s.maxPathSegments,
      maxRecursiveEntries: s.maxRecursiveEntries,
      transferLeaseMs: s.transferLeaseMs,
      maxConcurrentTransfers: s.maxConcurrentTransfers,
      maxStagedBytes: s.maxStagedBytes,
      previewMaxBytes: s.previewMaxBytes,
    };
  }

  private async buildHostCapabilities(hostInstanceId: string): Promise<HostCapabilities> {
    const platform = this.launchEnv.platform;
    const os: HostOs = platform === "darwin" || platform === "linux" || platform === "win32" ? platform : "other";
    const hasGui = this.launchEnv.hasGuiSession();
    const [availableTerminals, defaultShell] = await Promise.all([
      detectAvailableTerminals(this.launchEnv),
      resolveHostIntegratedTerminalShell(this.launchEnv),
    ]);
    const fileManagerLabel: HostCapabilities["fileManagerLabel"] =
      os === "darwin" ? "finder" : os === "win32" ? "explorer" : os === "linux" ? "files" : "folder";
    return {
      hostInstanceId,
      os,
      pathFlavor: os === "win32" ? "win32" : "posix",
      hostname: hostname() || "paseo-host",
      homePath: homedir() || null,
      allowWiderRootGrants: this.getHostSettings().allowWiderRootGrants,
      supportsNativeDesktopOpen: hasGui,
      desktopOpenUnavailableReason: hasGui
        ? null
        : "No interactive desktop GUI session is available on this host",
      availableTerminals,
      defaultShell,
      fileManagerLabel,
      supportedDesktopActions: hasGui
        ? ["reveal", "open-default", "open-containing-folder", "open-native-terminal", "open-ssh-terminal"]
        : [],
    };
  }

  async getHostCapabilities(): Promise<HostCapabilities> {
    const hostInstanceId = await this.getHostInstanceId();
    return this.buildHostCapabilities(hostInstanceId);
  }

  /**
   * Pure read-only capability query for desktop candidate selection: never creates `dataDir`,
   * never writes `host-instance-id.json`, and never triggers `service.init()` migrations.
   */
  async getHostCapabilitiesReadOnly(): Promise<HostCapabilities> {
    const existing = await readHostInstanceIdReadOnly(this.dataDir);
    if (existing) {
      return this.buildHostCapabilities(existing);
    }
    if (!this.ephemeralHostInstanceId) {
      this.ephemeralHostInstanceId = randomCap();
    }
    return this.buildHostCapabilities(this.ephemeralHostInstanceId);
  }

  async openSession(workspaceId: string) {
    await this.init();
    const wsDir = await this.resolveWorkspaceDirectory(workspaceId);
    const opened = await this.roots.openSession(workspaceId, wsDir);
    const capabilities = await this.getHostCapabilities();
    return {
      session: opened.session.sessionId,
      workspaceRoot: opened.workspaceRoot,
      initialDir: opened.initialDir,
      roots: opened.roots,
      capabilities,
      limits: this.getResourceLimits(),
    };
  }

  private async sanitizeConflictForSession(
    session: SessionRecord,
    conflict: MutationConflict,
  ): Promise<MutationConflict> {
    if (!conflict.existingEntry) return conflict;
    const conflictPath = conflict.existingEntry.displayPath;
    const authRoot = this.roots.findAuthorizingRoot(session, conflictPath);
    const st = authRoot ? await statOptional(conflictPath).catch(() => null) : null;
    if (authRoot && st) {
      return {
        ...conflict,
        existingEntry: await this.fs.buildEntry(session, authRoot.rootId, conflictPath, st),
      };
    }
    const nextConflict = { ...conflict };
    delete nextConflict.existingEntry;
    return nextConflict;
  }

  /**
   * Workspace-scoped `op.status` lookup that prevents cross-workspace leakage and rebuilds (or omits)
   * entry capabilities strictly according to the requesting session's CURRENT root grants!
   */
  async getOperationStatus(
    sessionId: string,
    op: string,
  ): Promise<{
    found: boolean;
    receipt?: OperationReceipt;
    trashPut?: { trashed: TrashItem[]; conflicts: MutationConflict[] };
    trashPurge?: { purgedCount: number; reclaimedBytes: number; hasMore?: boolean; remainingCount?: number };
  }> {
    await this.init();
    const session = this.roots.requireSession(sessionId);
    const looked = await this.journal.lookupStatusForWorkspace(op, session.workspaceGrant.canonicalPath);
    if (!looked) {
      const active = this.inFlightRpcOps.get(op);
      if (active && active.ownerWorkspaceRoot === session.workspaceGrant.canonicalPath) {
        return {
          found: true,
          receipt: {
            op,
            status: "pending",
            message: "Operation is still in progress on host",
            committedAt: new Date().toISOString(),
          },
        };
      }
      return { found: false };
    }
    if (looked.inProgress) {
      return { found: true, receipt: looked.receipt };
    }

    const baseReceipt: OperationReceipt = { ...looked.receipt };
    const targetPath = baseReceipt.entry?.displayPath ?? looked.targetPath;
    if (baseReceipt.entry) {
      delete baseReceipt.entry;
    }
    if (targetPath && baseReceipt.status === "committed") {
      const authRoot = this.roots.findAuthorizingRoot(session, targetPath);
      if (authRoot) {
        const st = await statOptional(targetPath).catch(() => null);
        if (st) {
          baseReceipt.entry = await this.fs.buildEntry(session, authRoot.rootId, targetPath, st);
        }
      }
    }
    if (baseReceipt.conflict) {
      baseReceipt.conflict = await this.sanitizeConflictForSession(session, baseReceipt.conflict);
    }
    if (baseReceipt.warnings && baseReceipt.warnings.length > 0) {
      baseReceipt.warnings = await Promise.all(
        baseReceipt.warnings.map((w) => this.sanitizeConflictForSession(session, w)),
      );
    }
    let sanitizedTrashPut = looked.resultData?.trashPut;
    if (sanitizedTrashPut && sanitizedTrashPut.conflicts.length > 0) {
      sanitizedTrashPut = {
        ...sanitizedTrashPut,
        conflicts: await Promise.all(
          sanitizedTrashPut.conflicts.map((c) => this.sanitizeConflictForSession(session, c)),
        ),
      };
    }
    return {
      found: true,
      receipt: baseReceipt,
      ...(sanitizedTrashPut ? { trashPut: sanitizedTrashPut } : {}),
      ...(looked.resultData?.trashPurge ? { trashPurge: looked.resultData.trashPurge } : {}),
    };
  }

  /**
   * Executes a potentially long host mutation with a soft RPC deadline (default 20s < Paseo's 30s timeout).
   * Fast operations return synchronously; slow operations return a `"pending"` handoff before the RPC
   * deadline while completing cleanly on the host so the client can reconcile via `op.status`!
   */
  async runWithRpcDeadline<T>(
    op: string,
    task: () => Promise<T>,
    onDeadline: () => T,
    deadlineMs = this.rpcMutationDeadlineMs,
    sessionId?: string,
  ): Promise<T> {
    let ownerWorkspaceRoot: string | undefined;
    if (sessionId) {
      try {
        ownerWorkspaceRoot = this.roots.requireSession(sessionId).workspaceGrant.canonicalPath;
      } catch {
        ownerWorkspaceRoot = undefined;
      }
    }
    const taskPromise = task();
    const record = { promise: taskPromise, ownerWorkspaceRoot };
    this.inFlightRpcOps.set(op, record);
    let timedOut = false;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const cleanup = () => {
      if (this.inFlightRpcOps.get(op) === record) {
        this.inFlightRpcOps.delete(op);
      }
    };
    // Prevent unhandled rejection if the operation handed off to background after deadlineMs.
    taskPromise.then(
      () => cleanup(),
      () => cleanup(),
    );

    try {
      return await Promise.race([
        taskPromise.finally(() => {
          if (timer) {
            clearTimeout(timer);
            timer = null;
          }
        }),
        new Promise<T>((resolveDeadline) => {
          timer = setTimeout(() => {
            timedOut = true;
            resolveDeadline(onDeadline());
          }, Math.max(1, deadlineMs));
        }),
      ]);
    } catch (error) {
      if (timedOut) {
        return onDeadline();
      }
      throw error;
    }
  }

  async waitForInFlightOp(op: string): Promise<void> {
    const active = this.inFlightRpcOps.get(op);
    if (active) {
      await active.promise.catch(() => {});
    }
  }

  private readonly pendingTermStartups = new Map<
    string,
    {
      sessionId: string;
      statusPath: string;
      expiresAtMs: number;
      cleaned?: boolean;
      resolved?: { status: "ok" | "error"; error?: string };
    }
  >();
  private termStatusDirIdentity: { path: string; dev: bigint; ino: bigint } | null = null;
  private termStatusDirInitPromise: Promise<{ dev: bigint; ino: bigint }> | null = null;
  private termStartupSweepTimer: ReturnType<typeof setTimeout> | null = null;
  private termStartupSweepAtMs = 0;
  private staleTermStatusSweepTimer: ReturnType<typeof setTimeout> | null = null;
  private postInitSweepAtMs = 0;
  private readonly untrackedStatusFirstSeen = new Map<string, number>();
  private disposed = false;

  private async sweepStaleTermStatusFiles(schedulePostInitFollowUp = false): Promise<void> {
    if (this.disposed) return;
    if (this.staleTermStatusSweepTimer) {
      clearTimeout(this.staleTermStatusSweepTimer);
      this.staleTermStatusSweepTimer = null;
    }
    const now = Date.now();
    if (schedulePostInitFollowUp) {
      this.postInitSweepAtMs = Math.max(this.postInitSweepAtMs, now + TERM_STARTUP_STALE_SWEEP_AGE_MS);
    } else if (this.postInitSweepAtMs > 0 && now >= this.postInitSweepAtMs) {
      this.postInitSweepAtMs = 0;
    }
    const statusDir = join(this.dataDir, "term-status");
    const dirSt = await lstat(statusDir).catch(() => null);
    let earliestFollowUp = Number.POSITIVE_INFINITY;
    if (dirSt && !dirSt.isSymbolicLink() && dirSt.isDirectory()) {
      const trackedPaths = new Set<string>();
      for (const entry of this.pendingTermStartups.values()) {
        trackedPaths.add(entry.statusPath);
      }
      const seenUntracked = new Set<string>();
      const names = await readdir(statusDir).catch(() => []);
      for (const name of names) {
        if (!name.endsWith(".txt")) continue;
        const full = join(statusDir, name);
        if (trackedPaths.has(full)) continue;
        const st = await lstat(full).catch(() => null);
        if (!st || !st.isFile() || st.isSymbolicLink()) continue;
        const firstSeen = this.untrackedStatusFirstSeen.get(full) ?? now;
        const ageByMtime = now - st.mtimeMs;
        const ageByObserved = now - firstSeen;
        if (ageByMtime >= TERM_STARTUP_STALE_SWEEP_AGE_MS || ageByObserved >= TERM_STARTUP_STALE_SWEEP_AGE_MS) {
          this.untrackedStatusFirstSeen.delete(full);
          await unlink(full).catch(() => {});
        } else {
          seenUntracked.add(full);
          if (!this.untrackedStatusFirstSeen.has(full)) {
            this.untrackedStatusFirstSeen.set(full, firstSeen);
          }
          // Bound due time by `firstSeen + TTL*2` so future-dated mtime files never overflow
          // Node's 32-bit setTimeout limit or spin, and still get swept after 60s of observation!
          const mtimeDue =
            st.mtimeMs <= now ? st.mtimeMs + TERM_STARTUP_STALE_SWEEP_AGE_MS : Number.POSITIVE_INFINITY;
          const observedDue = firstSeen + TERM_STARTUP_STALE_SWEEP_AGE_MS;
          const dueAt = Math.min(mtimeDue, observedDue);
          if (dueAt < earliestFollowUp) earliestFollowUp = dueAt;
        }
      }
      for (const key of [...this.untrackedStatusFirstSeen.keys()]) {
        if (!seenUntracked.has(key)) {
          this.untrackedStatusFirstSeen.delete(key);
        }
      }
    } else {
      this.untrackedStatusFirstSeen.clear();
    }
    if (this.postInitSweepAtMs > 0 && this.postInitSweepAtMs < earliestFollowUp) {
      // Retain the post-init sweep horizon even if an almost-stale file triggers an earlier sweep,
      // ensuring a pre-reload wrapper writing shortly after init() is still discovered and cleaned up!
      earliestFollowUp = this.postInitSweepAtMs;
    }
    if (Number.isFinite(earliestFollowUp) && !this.disposed && !this.staleTermStatusSweepTimer) {
      const delay = Math.min(
        TERM_STARTUP_STALE_SWEEP_AGE_MS + 50,
        Math.max(50, earliestFollowUp - Date.now() + 50),
      );
      const timer = setTimeout(() => {
        if (this.staleTermStatusSweepTimer === timer) {
          this.staleTermStatusSweepTimer = null;
        }
        void this.sweepStaleTermStatusFiles(false).catch(() => {});
      }, delay);
      if (typeof (timer as { unref?: () => void }).unref === "function") {
        (timer as { unref: () => void }).unref();
      }
      this.staleTermStatusSweepTimer = timer;
    }
  }

  private async ensureTermStatusDir(): Promise<string> {
    const statusDir = join(this.dataDir, "term-status");
    const cached = this.termStatusDirIdentity;
    if (cached && cached.path === statusDir) {
      const st = await lstat(statusDir, { bigint: true }).catch(() => null);
      if (st && !st.isSymbolicLink() && st.isDirectory() && st.dev === cached.dev && st.ino === cached.ino) {
        return statusDir;
      }
      this.termStatusDirIdentity = null;
    }
    if (!this.termStatusDirInitPromise) {
      this.termStatusDirInitPromise = ensurePrivateDir(statusDir, false)
        .then((id) => {
          this.termStatusDirIdentity = { path: statusDir, dev: id.dev, ino: id.ino };
          return id;
        })
        .finally(() => {
          this.termStatusDirInitPromise = null;
        });
    }
    await this.termStatusDirInitPromise;
    return statusDir;
  }

  private scheduleTermStartupSweep(): void {
    if (this.pendingTermStartups.size === 0) return;
    let nextAt = Number.POSITIVE_INFINITY;
    for (const entry of this.pendingTermStartups.values()) {
      if (entry.expiresAtMs < nextAt) nextAt = entry.expiresAtMs;
    }
    if (!Number.isFinite(nextAt)) return;
    const targetAt = nextAt + 25;
    if (this.termStartupSweepTimer && this.termStartupSweepAtMs <= targetAt) return;
    if (this.termStartupSweepTimer) {
      clearTimeout(this.termStartupSweepTimer);
      this.termStartupSweepTimer = null;
      this.termStartupSweepAtMs = 0;
    }
    const delay = Math.max(50, targetAt - Date.now());
    this.termStartupSweepAtMs = Date.now() + delay;
    const timer = setTimeout(() => {
      if (this.termStartupSweepTimer === timer) {
        this.termStartupSweepTimer = null;
        this.termStartupSweepAtMs = 0;
      }
      this.pruneExpiredTermStartups();
      this.scheduleTermStartupSweep();
    }, delay);
    if (typeof (timer as { unref?: () => void }).unref === "function") {
      (timer as { unref: () => void }).unref();
    }
    this.termStartupSweepTimer = timer;
  }

  private countActiveTermStartups(): number {
    let active = 0;
    for (const entry of this.pendingTermStartups.values()) {
      if (!entry.cleaned) active += 1;
    }
    return active;
  }

  private pruneExpiredTermStartups(now = Date.now()): void {
    for (const [token, entry] of this.pendingTermStartups) {
      if (entry.expiresAtMs <= now) {
        this.pendingTermStartups.delete(token);
        void unlink(entry.statusPath).catch(() => {});
      }
    }
    if (this.pendingTermStartups.size === 0 && this.termStartupSweepTimer) {
      clearTimeout(this.termStartupSweepTimer);
      this.termStartupSweepTimer = null;
      this.termStartupSweepAtMs = 0;
    }
  }

  async prepareTerminalStartup(sessionId: string): Promise<{ token: string; statusPath: string }> {
    this.roots.requireSession(sessionId);
    this.pruneExpiredTermStartups();
    if (this.countActiveTermStartups() >= MAX_ACTIVE_TERM_STARTUPS) {
      throw new Error("Too many concurrent integrated terminal startups; please retry");
    }
    const statusDir = await this.ensureTermStatusDir();
    // Re-check capacity synchronously after awaiting directory initialization so concurrent
    // prepares can never race past MAX_ACTIVE_TERM_STARTUPS or evict active launches!
    const now = Date.now();
    this.pruneExpiredTermStartups(now);
    if (this.countActiveTermStartups() >= MAX_ACTIVE_TERM_STARTUPS) {
      throw new Error("Too many concurrent integrated terminal startups; please retry");
    }
    const token = randomCap();
    const statusPath = join(statusDir, `${token}.txt`);
    this.pendingTermStartups.set(token, {
      sessionId,
      statusPath,
      expiresAtMs: now + TERM_STARTUP_TTL_MS,
    });
    this.scheduleTermStartupSweep();
    return { token, statusPath };
  }

  async pollTerminalStartup(
    sessionId: string,
    token: string,
    cleanup = false,
  ): Promise<{ status: "pending" | "ok" | "error"; error?: string }> {
    this.roots.requireSession(sessionId);
    this.pruneExpiredTermStartups();
    const entry = this.pendingTermStartups.get(token);
    if (!entry || entry.sessionId !== sessionId || entry.cleaned) {
      return { status: "error", error: "Terminal startup status token expired or invalid" };
    }
    if (cleanup) {
      // Mutate token state synchronously BEFORE awaiting unlink so a concurrent expiry timer
      // firing during unlink cannot detach this entry from pendingTermStartups!
      const statusPath = entry.statusPath;
      if (entry.resolved) {
        this.pendingTermStartups.delete(token);
        if (this.pendingTermStartups.size === 0 && this.termStartupSweepTimer) {
          clearTimeout(this.termStartupSweepTimer);
          this.termStartupSweepTimer = null;
          this.termStartupSweepAtMs = 0;
        }
      } else {
        // Retain a bounded tombstone through a full grace window from cancellation so a shell
        // that writes its status file just before kill arrives still gets swept cleanly on expiry.
        entry.cleaned = true;
        entry.expiresAtMs = Date.now() + TERM_STARTUP_CANCEL_SWEEP_MS;
        let cleanedCount = 0;
        let oldestCleanedKey: string | null = null;
        for (const [k, v] of this.pendingTermStartups) {
          if (v.cleaned) {
            cleanedCount += 1;
            if (!oldestCleanedKey) oldestCleanedKey = k;
          }
        }
        if (cleanedCount > MAX_CLEANED_TERM_TOMBSTONES && oldestCleanedKey) {
          const evicted = this.pendingTermStartups.get(oldestCleanedKey);
          this.pendingTermStartups.delete(oldestCleanedKey);
          if (evicted) void unlink(evicted.statusPath).catch(() => {});
        }
        this.scheduleTermStartupSweep();
      }
      await unlink(statusPath).catch(() => {});
      return { status: "pending" };
    }
    if (entry.resolved) {
      return entry.resolved;
    }
    let st;
    try {
      st = await lstat(entry.statusPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") return { status: "pending" };
      const resolved = { status: "error" as const, error: "Failed to read terminal startup status" };
      entry.resolved = resolved;
      return resolved;
    }
    const myUid = typeof process.getuid === "function" ? process.getuid() : null;
    if (!st.isFile() || st.isSymbolicLink() || st.size > 2048 || (myUid !== null && st.uid !== myUid)) {
      await unlink(entry.statusPath).catch(() => {});
      const resolved = { status: "error" as const, error: "Rejected unsafe terminal startup status file" };
      entry.resolved = resolved;
      return resolved;
    }
    const raw = await readFile(entry.statusPath, "utf8").catch(() => "");
    if (!raw.includes("\n")) {
      return { status: "pending" };
    }
    await unlink(entry.statusPath).catch(() => {});
    const firstLine = raw.split(/\r?\n/, 1)[0]?.trim() ?? "";
    if (firstLine === "OK") {
      const resolved = { status: "ok" as const };
      entry.resolved = resolved;
      return resolved;
    }
    if (firstLine.startsWith("ERR:")) {
      const resolved = {
        status: "error" as const,
        error: firstLine.slice(4).trim().slice(0, 1000) || "Failed to change directory in integrated terminal",
      };
      entry.resolved = resolved;
      return resolved;
    }
    const resolved = { status: "error" as const, error: "Unexpected terminal startup status response" };
    entry.resolved = resolved;
    return resolved;
  }

  async dispose(): Promise<void> {
    this.disposed = true;
    if (this.termStartupSweepTimer) {
      clearTimeout(this.termStartupSweepTimer);
      this.termStartupSweepTimer = null;
      this.termStartupSweepAtMs = 0;
    }
    if (this.staleTermStatusSweepTimer) {
      clearTimeout(this.staleTermStatusSweepTimer);
      this.staleTermStatusSweepTimer = null;
    }
    this.postInitSweepAtMs = 0;
    this.untrackedStatusFirstSeen.clear();
    this.termStatusDirIdentity = null;
    this.termStatusDirInitPromise = null;
    for (const entry of this.pendingTermStartups.values()) {
      await unlink(entry.statusPath).catch(() => {});
    }
    this.pendingTermStartups.clear();
    this.jobs.dispose();
    await this.transfers.dispose();
    this.journal.dispose();
    this.mappings.dispose();
    this.roots.dispose();
  }
}
