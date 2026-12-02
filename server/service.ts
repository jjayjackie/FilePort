import { lstat, readFile, unlink } from "node:fs/promises";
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
      resolved?: { status: "ok" | "error"; error?: string };
    }
  >();

  private pruneExpiredTermStartups(now = Date.now()): void {
    for (const [token, entry] of this.pendingTermStartups) {
      if (entry.expiresAtMs <= now) {
        this.pendingTermStartups.delete(token);
        void unlink(entry.statusPath).catch(() => {});
      }
    }
  }

  async prepareTerminalStartup(sessionId: string): Promise<{ token: string; statusPath: string }> {
    this.roots.requireSession(sessionId);
    const now = Date.now();
    this.pruneExpiredTermStartups(now);
    while (this.pendingTermStartups.size >= 64) {
      const oldest = this.pendingTermStartups.keys().next().value;
      if (!oldest) break;
      const entry = this.pendingTermStartups.get(oldest);
      this.pendingTermStartups.delete(oldest);
      if (entry) void unlink(entry.statusPath).catch(() => {});
    }
    const statusDir = join(this.dataDir, "term-status");
    await ensurePrivateDir(statusDir);
    const token = randomCap();
    const statusPath = join(statusDir, `${token}.txt`);
    this.pendingTermStartups.set(token, {
      sessionId,
      statusPath,
      expiresAtMs: now + 30_000,
    });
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
    if (!entry || entry.sessionId !== sessionId) {
      return { status: "error", error: "Terminal startup status token expired or invalid" };
    }
    if (cleanup) {
      this.pendingTermStartups.delete(token);
      await unlink(entry.statusPath).catch(() => {});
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
