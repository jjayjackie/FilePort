import { defineSettings } from "@getpaseo/plugin";
import { z } from "zod";
import {
  BASE64_MAX_CHARS,
  DEFAULT_MAX_CONCURRENT_TRANSFERS,
  DEFAULT_MAX_PATH_SEGMENTS,
  DEFAULT_MAX_RECURSIVE_ENTRIES,
  DEFAULT_MAX_STAGED_BYTES,
  DEFAULT_PREVIEW_MAX_BYTES,
  DEFAULT_TRANSFER_LEASE_MS,
  isValidSegmentName,
} from "./frames";

export const CapSchema = z.string().regex(/^[0-9a-f]{64}$/);
export const OpIdSchema = z.uuid();
export const OffsetSchema = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
export const RevSchema = z.string().min(1).max(256);
export const PathStringSchema = z.string().min(1).max(4096);
export const NameSchema = z
  .string()
  .min(1)
  .max(255)
  .refine(isValidSegmentName, "Invalid filesystem segment name");

export const EntryKindSchema = z.enum(["file", "directory", "link", "other"]);
export type EntryKind = z.infer<typeof EntryKindSchema>;

export const LinkTargetKindSchema = z.enum(["file", "directory", "broken", "outside", "loop", "other"]);
export type LinkTargetKind = z.infer<typeof LinkTargetKindSchema>;

export const RootModeSchema = z.enum(["read", "write"]);
export type RootMode = z.infer<typeof RootModeSchema>;

export const RootOriginSchema = z.enum(["workspace", "home", "granted", "configured"]);
export type RootOrigin = z.infer<typeof RootOriginSchema>;

export const SortFieldSchema = z.enum(["name", "modified", "size"]);
export type SortField = z.infer<typeof SortFieldSchema>;

export const SortDirectionSchema = z.enum(["asc", "desc"]);
export type SortDirection = z.infer<typeof SortDirectionSchema>;

export const ConflictPolicySchema = z.enum(["fail", "skip", "keepBoth", "replace"]);
export type ConflictPolicy = z.infer<typeof ConflictPolicySchema>;

export const PlatformFlavorSchema = z.enum(["posix", "win32"]);
export type PlatformFlavor = z.infer<typeof PlatformFlavorSchema>;

export const RemoteShellFlavorSchema = z.enum(["posix", "cmd", "powershell", "unknown"]);
export type RemoteShellFlavor = z.infer<typeof RemoteShellFlavorSchema>;

export const HostOsSchema = z.enum(["darwin", "linux", "win32", "other"]);
export type HostOs = z.infer<typeof HostOsSchema>;

export const EntrySchema = z.strictObject({
  id: CapSchema,
  name: z.string().min(1).max(512),
  kind: EntryKindSchema,
  revision: RevSchema,
  size: z.number().int().nonnegative(),
  modifiedAt: z.string().min(1).max(64),
  permissions: z.string().max(32),
  hidden: z.boolean(),
  readable: z.boolean(),
  writable: z.boolean(),
  linkTargetKind: LinkTargetKindSchema.optional(),
  displayPath: PathStringSchema,
  workspaceRelativePath: z.string().nullable().optional(),
});
export type FileEntry = z.infer<typeof EntrySchema>;

export const RootGrantSchema = z.strictObject({
  rootId: CapSchema,
  label: z.string().min(1).max(256),
  displayPath: PathStringSchema,
  mode: RootModeSchema,
  origin: RootOriginSchema,
  dirCap: CapSchema,
  removable: z.boolean(),
});
export type RootGrant = z.infer<typeof RootGrantSchema>;

export const BreadcrumbSegmentSchema = z.strictObject({
  label: z.string().min(1).max(256),
  displayPath: PathStringSchema,
  dirCap: CapSchema.nullable(),
  authorized: z.boolean(),
});
export type BreadcrumbSegment = z.infer<typeof BreadcrumbSegmentSchema>;

export const DirectoryContextSchema = z.strictObject({
  dir: CapSchema,
  rootId: CapSchema,
  displayPath: PathStringSchema,
  workspaceRelativePath: z.string().nullable(),
  mode: RootModeSchema,
  canGoUp: z.boolean(),
  upBoundaryReason: z.enum(["fs_root", "grant_boundary", "permission_denied"]).nullable(),
  proposedParentPath: PathStringSchema.nullable(),
  breadcrumbs: z.array(BreadcrumbSegmentSchema),
});
export type DirectoryContext = z.infer<typeof DirectoryContextSchema>;

export const ResourceLimitsSchema = z.strictObject({
  binaryChunkBytes: z.number().int().positive(),
  base64RawChunkBytes: z.number().int().positive(),
  maxPathSegments: z.number().int().positive(),
  maxRecursiveEntries: z.number().int().positive(),
  transferLeaseMs: z.number().int().positive(),
  maxConcurrentTransfers: z.number().int().positive(),
  maxStagedBytes: z.number().int().positive(),
  previewMaxBytes: z.number().int().positive(),
});
export type ResourceLimits = z.infer<typeof ResourceLimitsSchema>;

export const DesktopActionKindSchema = z.enum([
  "reveal",
  "open-default",
  "open-containing-folder",
  "open-native-terminal",
  "open-ssh-terminal",
]);
export type DesktopActionKind = z.infer<typeof DesktopActionKindSchema>;

export const HostCapabilitiesSchema = z.strictObject({
  hostInstanceId: CapSchema,
  os: HostOsSchema,
  pathFlavor: PlatformFlavorSchema,
  hostname: z.string().min(1).max(255),
  homePath: PathStringSchema.nullable(),
  allowWiderRootGrants: z.boolean(),
  supportsNativeDesktopOpen: z.boolean(),
  desktopOpenUnavailableReason: z.string().nullable(),
  availableTerminals: z.array(z.string().min(1).max(64)),
  defaultShell: z.string().min(1).max(512).optional(),
  fileManagerLabel: z.enum(["finder", "explorer", "files", "folder"]),
  supportedDesktopActions: z.array(DesktopActionKindSchema).optional(),
});
export type HostCapabilities = z.infer<typeof HostCapabilitiesSchema>;

export const MutationConflictSchema = z.strictObject({
  code: z.enum([
    "exists",
    "revision_mismatch",
    "type_mismatch",
    "protected_path",
    "boundary_denied",
    "not_found",
    "skipped_entry",
    "partial_cleanup",
    "unsupported",
  ]),
  message: z.string().min(1).max(512),
  existingEntry: EntrySchema.optional(),
  affectedNames: z.array(z.string().min(1).max(256)).max(10).optional(),
  affectedCount: z.number().int().nonnegative().optional(),
});
export type MutationConflict = z.infer<typeof MutationConflictSchema>;

export function boundWireText(text: string, maxLen = 512): string {
  const clean = text.length > 0 ? text : "Operation conflict";
  if (clean.length <= maxLen) return clean;
  if (maxLen <= 1) return clean.slice(0, maxLen);
  return `${clean.slice(0, maxLen - 1)}…`;
}

/** Constructs a wire-safe `MutationConflict` whose message and sample names are always schema-bounded. */
export function makeConflict(input: {
  code: MutationConflict["code"];
  message: string;
  existingEntry?: FileEntry;
  affectedNames?: string[];
  affectedCount?: number;
}): MutationConflict {
  const boundedNames = input.affectedNames
    ?.filter((n) => n.length > 0)
    .slice(0, 10)
    .map((n) => boundWireText(n, 256));
  return {
    code: input.code,
    message: boundWireText(input.message, 512),
    ...(input.existingEntry ? { existingEntry: input.existingEntry } : {}),
    ...(boundedNames && boundedNames.length > 0 ? { affectedNames: boundedNames } : {}),
    ...(input.affectedCount !== undefined ? { affectedCount: input.affectedCount } : {}),
  };
}

export const OperationReceiptSchema = z.strictObject({
  op: OpIdSchema,
  status: z.enum(["pending", "committed", "skipped", "conflict", "failed", "indeterminate"]),
  entry: EntrySchema.optional(),
  conflict: MutationConflictSchema.optional(),
  warnings: z.array(MutationConflictSchema).max(16).optional(),
  message: z.string().max(512).optional(),
  committedAt: z.string().min(1).max(64),
});
export type OperationReceipt = z.infer<typeof OperationReceiptSchema>;

export const TrashItemSchema = z.strictObject({
  trashId: CapSchema,
  originalPath: PathStringSchema,
  originalName: NameSchema,
  kind: EntryKindSchema,
  size: z.number().int().nonnegative(),
  sizeKnown: z.boolean().default(true),
  deletedAt: z.string().min(1).max(64),
  revision: RevSchema,
  sha256: z.string().regex(/^[0-9a-f]{64}$/).optional(),
});
export type TrashItem = z.infer<typeof TrashItemSchema>;

export const TransferPhaseSchema = z.enum([
  "pending",
  "transferring",
  "committing",
  "conflict",
  "committed",
  "skipped",
  "aborted",
  "expired",
  "failed",
  "indeterminate",
]);
export type TransferPhase = z.infer<typeof TransferPhaseSchema>;

export const TransferStatusSchema = z.strictObject({
  transfer: CapSchema,
  direction: z.enum(["upload", "download"]),
  phase: TransferPhaseSchema,
  acknowledgedOffset: OffsetSchema,
  totalSize: OffsetSchema,
  expiresAt: z.string().min(1).max(64),
  finalReceipt: OperationReceiptSchema.optional(),
  error: z.string().max(512).optional(),
});
export type TransferStatus = z.infer<typeof TransferStatusSchema>;

export const SearchHitSchema = z.strictObject({
  entry: EntrySchema,
  relativePath: z.string().min(1).max(4096),
  parentCap: CapSchema,
  parentDisplayPath: PathStringSchema,
});
export type SearchHit = z.infer<typeof SearchHitSchema>;

export const PreparedDownloadSchema = z.strictObject({
  transfer: CapSchema,
  fileName: z.string().min(1).max(512),
  mimeType: z.string().min(1).max(128),
  totalSize: OffsetSchema,
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  expiresAt: z.string().min(1).max(64),
});
export type PreparedDownload = z.infer<typeof PreparedDownloadSchema>;

export const JobStatusSchema = z.strictObject({
  jobId: CapSchema,
  kind: z.enum(["search", "copy", "move", "tar"]),
  status: z.enum(["running", "completed", "cancelled", "failed"]),
  scannedCount: z.number().int().nonnegative(),
  processedCount: z.number().int().nonnegative(),
  totalCount: z.number().int().nonnegative().nullable(),
  truncated: z.boolean(),
  searchHits: z.array(SearchHitSchema).optional(),
  nextCursor: z.string().max(256).nullable().optional(),
  committedItems: z.array(EntrySchema).optional(),
  conflicts: z.array(MutationConflictSchema).optional(),
  preparedDownload: PreparedDownloadSchema.optional(),
  error: z.string().max(512).optional(),
});
export type JobStatus = z.infer<typeof JobStatusSchema>;

export const MountProtocolSchema = z.enum(["sshfs", "sftp", "smb", "nfs", "fuse-t", "unknown"]);
export type MountProtocol = z.infer<typeof MountProtocolSchema>;

export const DiscoveredMountSchema = z.strictObject({
  /** Persistent endpoint identity used for saving/matching mappings across reconnects. */
  mountId: z.string().min(1).max(128),
  /** Ephemeral OS mount-instance identity (e.g. Linux kernel mount ID) that changes on unmount/remount. */
  liveInstanceId: z.string().min(1).max(128).optional(),
  /** Observed raw Windows UNC source path (e.g. `\\\\sshfs.r\\user@host\\srv`) for exact legacy mountId matching without provider guesswork. */
  windowsUncSource: z.string().max(4096).optional(),
  protocol: MountProtocolSchema,
  /** POSIX or Windows filesystem mountpoint; null for URI-only mounts (e.g. GVFS without FUSE path). */
  localMountpoint: PathStringSchema.nullable(),
  /** Sanitized file-manager URI without credentials, query, or fragment (for URI-only GVFS). */
  remoteUri: z.string().max(4096).nullable(),
  remoteHost: z.string().max(255).nullable(),
  remoteUser: z.string().max(64).nullable(),
  remotePort: z.number().int().min(1).max(65535).nullable(),
  remotePrefix: z.string().max(4096).nullable(),
  mountRoot: z.string().max(4096).nullable(),
  fsType: z.string().min(1).max(64),
  requiresExplicitMapping: z.boolean(),
  supportsPosixCwd: z.boolean(),
  note: z.string().max(256).nullable(),
});
export type DiscoveredMount = z.infer<typeof DiscoveredMountSchema>;

export const MappingIdSchema = z.string().min(1).max(128);

export const MountMappingSchema = z.strictObject({
  id: MappingIdSchema,
  desktopHostId: z.string().min(1).max(256),
  remoteHostId: z.string().min(1).max(256),
  remoteHostLabel: z.string().min(1).max(256),
  remotePrefix: PathStringSchema,
  remoteFlavor: PlatformFlavorSchema,
  remoteShellFlavor: RemoteShellFlavorSchema.default("unknown"),
  localPrefix: PathStringSchema,
  protocol: MountProtocolSchema,
  mountIdentity: z.string().max(256).nullable(),
  sshHost: z.string().max(255).nullable(),
  sshUser: z.string().max(64).nullable(),
  sshPort: z.number().int().min(1).max(65535).nullable(),
  enabled: z.boolean(),
});
export type MountMapping = z.infer<typeof MountMappingSchema>;

export const DesktopCandidateSchema = z.strictObject({
  source: z.enum(["mapping", "auto-mount"]),
  label: z.string().min(1).max(256),
  localPath: PathStringSchema,
  protocol: MountProtocolSchema,
  mappingId: z.string().max(128).nullable(),
});
export type DesktopCandidate = z.infer<typeof DesktopCandidateSchema>;

export const DesktopResolveResultSchema = z.strictObject({
  status: z.enum(["matched", "ambiguous", "unbound", "mount_offline", "unavailable"]),
  requestedAction: DesktopActionKindSchema,
  effectiveAction: DesktopActionKindSchema.nullable(),
  resolvedLocalPath: PathStringSchema.nullable(),
  sshCommandPreview: z.string().max(1024).nullable(),
  actionToken: CapSchema.nullable(),
  expiresAt: z.string().max(64).nullable(),
  reason: z.string().max(512).nullable(),
  candidates: z.array(DesktopCandidateSchema),
  availableTerminals: z.array(z.string().min(1).max(64)),
});
export type DesktopResolveResult = z.infer<typeof DesktopResolveResultSchema>;

export const DesktopExecuteResultSchema = z.strictObject({
  status: z.enum(["launched", "pending", "ambiguous", "unbound", "mount_offline", "unavailable"]),
  effectiveAction: DesktopActionKindSchema.nullable(),
  targetLabel: z.string().max(128).nullable(),
  resolvedLocalPath: PathStringSchema.nullable(),
  detail: z.string().max(512).nullable(),
  reason: z.string().max(512).nullable(),
  candidates: z.array(DesktopCandidateSchema),
});
export type DesktopExecuteResult = z.infer<typeof DesktopExecuteResultSchema>;

export const Base64PayloadSchema = z.string().max(BASE64_MAX_CHARS);

/** Host-scoped settings persisted by Paseo daemon for this plugin installation. */
export const HostSettingsSchema = z.strictObject({
  allowWiderRootGrants: z.boolean().default(true),
  preconfiguredRoots: z
    .array(
      z.strictObject({
        path: PathStringSchema,
        label: z.string().min(1).max(128),
        mode: RootModeSchema.default("read"),
      }),
    )
    .max(32)
    .default([]),
  preferredTerminal: z.string().max(64).default("auto"),
  maxPathSegments: z.number().int().min(8).max(128).default(DEFAULT_MAX_PATH_SEGMENTS),
  maxRecursiveEntries: z.number().int().min(100).max(50_000).default(DEFAULT_MAX_RECURSIVE_ENTRIES),
  transferLeaseMs: z.number().int().min(60_000).max(3_600_000).default(DEFAULT_TRANSFER_LEASE_MS),
  maxConcurrentTransfers: z.number().int().min(1).max(4).default(DEFAULT_MAX_CONCURRENT_TRANSFERS),
  maxStagedBytes: z.number().int().min(16 * 1024 * 1024).max(2 * 1024 * 1024 * 1024).default(DEFAULT_MAX_STAGED_BYTES),
  previewMaxBytes: z.number().int().min(4096).max(1024 * 1024).default(DEFAULT_PREVIEW_MAX_BYTES),
});
export type HostSettings = z.infer<typeof HostSettingsSchema>;

export const hostSettingsDefinition = defineSettings({
  id: "host_policy",
  scope: "host",
  version: 1,
  schema: HostSettingsSchema,
});

/** Device-scoped settings persisted per Paseo app client. */
export const DeviceSettingsSchema = z.strictObject({
  showHiddenFiles: z.boolean().default(false),
  sortField: SortFieldSchema.default("name"),
  sortDirection: SortDirectionSchema.default("asc"),
  rememberRecentPaths: z.boolean().default(true),
  preferredDesktopHostId: z.string().max(256).default(""),
  enableSameWindowHandoff: z.boolean().default(true),
  showPreviewPaneOnWide: z.boolean().default(true),
  autoRevealActiveFile: z.boolean().default(true),
});
export type DeviceSettings = z.infer<typeof DeviceSettingsSchema>;

export const deviceSettingsDefinition = defineSettings({
  id: "device_prefs",
  scope: "device",
  version: 1,
  schema: DeviceSettingsSchema,
});

/** Tab persisted UI state stored via Paseo's `useTabState`. */
export const PanelTabStateSchema = z.strictObject({
  version: z.literal(1),
  currentPath: z.string().max(4096).nullable(),
  showHidden: z.boolean().optional(),
  sortField: SortFieldSchema.optional(),
  sortDirection: SortDirectionSchema.optional(),
  autoReveal: z.boolean().optional(),
});
export type PanelTabState = z.infer<typeof PanelTabStateSchema>;

export const DEFAULT_PANEL_TAB_STATE: PanelTabState = {
  version: 1,
  currentPath: null,
};

/** Persisted state for the dedicated full-tab Folder Compare workspace panel. */
export const CompareTabStateSchema = z.strictObject({
  version: z.literal(1),
  leftHostId: z.string().max(256).nullable(),
  leftWorkspaceId: z.string().max(256).nullable(),
  leftPath: z.string().max(4096).nullable(),
  leftName: z.string().max(512).nullable(),
  rightHostId: z.string().max(256).nullable(),
  rightWorkspaceId: z.string().max(256).nullable(),
  rightPath: z.string().max(4096).nullable(),
  rightName: z.string().max(512).nullable(),
  viewMode: z.enum(["split", "unified"]).optional(),
  collapseUnchanged: z.boolean().optional(),
});
export type CompareTabState = z.infer<typeof CompareTabStateSchema>;

export const DEFAULT_COMPARE_TAB_STATE: CompareTabState = {
  version: 1,
  leftHostId: null,
  leftWorkspaceId: null,
  leftPath: null,
  leftName: null,
  rightHostId: null,
  rightWorkspaceId: null,
  rightPath: null,
  rightName: null,
};
