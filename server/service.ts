import { homedir, hostname } from "node:os";
import { BASE64_RAW_CHUNK_BYTES, BINARY_CHUNK_BYTES } from "../shared/frames";
import {
  HostSettingsSchema,
  type HostCapabilities,
  type HostOs,
  type HostSettings,
  type ResourceLimits,
} from "../shared/schemas";
import {
  createDefaultLaunchEnv,
  type DesktopLaunchEnvironment,
  detectAvailableTerminals,
} from "./desktop/launch";
import { MountMappingStore } from "./desktop/mappings";
import { MountDiscoveryService, type MountDiscoveryFn, type OsTopologyFn } from "./desktop/mounts/index";
import { DesktopPairingService } from "./desktop/pairing";
import { DesktopActionResolver } from "./desktop/resolve";
import { FilesystemService } from "./filesystem";
import { JobManager } from "./jobs";
import { OperationJournal } from "./journal";
import { RootManager } from "./roots";
import {
  ensurePrivateDir,
  loadOrCreateHostInstanceId,
  migrateLegacyPluginDataIfNeeded,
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
  launchEnv?: DesktopLaunchEnvironment;
}

export class FilePortService {
  readonly dataDir: string;
  readonly journal: OperationJournal;
  readonly roots: RootManager;
  readonly fs: FilesystemService;
  readonly trash: TrashService;
  readonly transfers: TransferManager;
  readonly jobs: JobManager;
  readonly pairing: DesktopPairingService;
  readonly mappings: MountMappingStore;
  readonly mountDiscovery: MountDiscoveryService;
  readonly desktopResolver: DesktopActionResolver;
  private readonly getHostSettings: () => HostSettings;
  private readonly resolveWorkspaceDirectory: (workspaceId: string) => Promise<string>;
  private readonly launchEnv: DesktopLaunchEnvironment;
  private initPromise: Promise<void> | null = null;
  private hostInstanceIdPromise: Promise<string> | null = null;

  constructor(options: FilePortServiceOptions) {
    this.dataDir = resolvePluginDataDir(options.dataDir);
    const defaultSettings = HostSettingsSchema.parse({});
    this.getHostSettings = options.getHostSettings ?? (() => defaultSettings);
    this.resolveWorkspaceDirectory = options.resolveWorkspaceDirectory;
    this.launchEnv = options.launchEnv ?? createDefaultLaunchEnv();

    const getHostInstanceId = () => this.getHostInstanceId();

    this.journal = new OperationJournal(this.dataDir);
    this.roots = new RootManager(this.dataDir, this.getHostSettings);
    this.fs = new FilesystemService(this.roots, this.journal, this.getHostSettings);
    this.trash = new TrashService(this.dataDir, this.roots, this.fs, this.journal);
    this.transfers = new TransferManager(this.dataDir, this.roots, this.fs, this.journal, this.getHostSettings);
    this.jobs = new JobManager(this.roots, this.fs, this.transfers, this.getHostSettings, this.journal);
    this.pairing = new DesktopPairingService(
      this.dataDir,
      getHostInstanceId,
      () => this.launchEnv.hasGuiSession(),
    );
    this.mappings = new MountMappingStore(this.dataDir, this.launchEnv.platform);
    this.mountDiscovery = new MountDiscoveryService(options.mountDiscover, options.mountTopology);
    this.desktopResolver = new DesktopActionResolver(
      this.mountDiscovery,
      this.mappings,
      this.launchEnv,
      this.roots,
      this.getHostSettings,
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
        await this.pairing.ensureLoaded();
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

  async getHostCapabilities(): Promise<HostCapabilities> {
    const hostInstanceId = await this.getHostInstanceId();
    const platform = this.launchEnv.platform;
    const os: HostOs = platform === "darwin" || platform === "linux" || platform === "win32" ? platform : "other";
    const hasGui = this.launchEnv.hasGuiSession();
    const availableTerminals = await detectAvailableTerminals(this.launchEnv);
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
      fileManagerLabel,
    };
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

  async dispose(): Promise<void> {
    this.jobs.dispose();
    await this.transfers.dispose();
    this.roots.dispose();
  }
}
