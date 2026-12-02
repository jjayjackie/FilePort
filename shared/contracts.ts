import { defineRpc } from "@getpaseo/plugin";
import { z } from "zod";
import { MAX_REPLACE_MAPPING_IDS } from "./frames";
import {
  Base64PayloadSchema,
  CapSchema,
  ConflictPolicySchema,
  DesktopActionKindSchema,
  DesktopExecuteResultSchema,
  DesktopResolveResultSchema,
  DirectoryContextSchema,
  DiscoveredMountSchema,
  EntryKindSchema,
  EntrySchema,
  HostCapabilitiesSchema,
  JobStatusSchema,
  MappingIdSchema,
  MountMappingSchema,
  MutationConflictSchema,
  NameSchema,
  OffsetSchema,
  OpIdSchema,
  OperationReceiptSchema,
  PathStringSchema,
  PlatformFlavorSchema,
  PreparedDownloadSchema,
  RemoteShellFlavorSchema,
  ResourceLimitsSchema,
  RevSchema,
  RootGrantSchema,
  RootModeSchema,
  SortDirectionSchema,
  SortFieldSchema,
  TransferStatusSchema,
  TrashItemSchema,
} from "./schemas";

/**
 * Every RPC method name strictly matches Paseo v0.18.1's `^[a-z][a-z0-9._-]*$` contract.
 */

/** Single-byte binary transport capability probe (top-level Uint8Array). */
export const wireEcho = defineRpc({
  name: "wire.echo",
  input: z.instanceof(Uint8Array),
  output: z.instanceof(Uint8Array),
});

export const sessionOpen = defineRpc({
  name: "session.open",
  input: z.strictObject({
    workspaceId: z.string().min(1).max(256),
    protocol: z.literal(1),
  }),
  output: z.strictObject({
    session: CapSchema,
    workspaceRoot: RootGrantSchema,
    initialDir: DirectoryContextSchema,
    roots: z.array(RootGrantSchema),
    capabilities: HostCapabilitiesSchema,
    limits: ResourceLimitsSchema,
  }),
});

export const rootsOpen = defineRpc({
  name: "roots.open",
  input: z.strictObject({
    session: CapSchema,
    rootId: CapSchema,
  }),
  output: DirectoryContextSchema,
});

export const rootsGrant = defineRpc({
  name: "roots.grant",
  input: z.strictObject({
    session: CapSchema,
    path: PathStringSchema,
    mode: RootModeSchema,
    label: z.string().min(1).max(128).optional(),
  }),
  output: z.strictObject({
    root: RootGrantSchema,
    directory: DirectoryContextSchema,
    roots: z.array(RootGrantSchema),
  }),
});

export const rootsRevoke = defineRpc({
  name: "roots.revoke",
  input: z.strictObject({
    session: CapSchema,
    rootId: CapSchema,
  }),
  output: z.strictObject({
    revoked: z.boolean(),
    roots: z.array(RootGrantSchema),
  }),
});

export const dirParent = defineRpc({
  name: "dir.parent",
  input: z.strictObject({
    session: CapSchema,
    dir: CapSchema,
  }),
  output: z.strictObject({
    status: z.enum(["ok", "boundary"]),
    directory: DirectoryContextSchema.optional(),
    boundaryReason: z.enum(["fs_root", "grant_boundary", "permission_denied"]).optional(),
    proposedParentPath: PathStringSchema.nullable().optional(),
  }),
});

export const dirResolve = defineRpc({
  name: "dir.resolve",
  input: z.strictObject({
    session: CapSchema,
    rootId: CapSchema,
    segments: z.array(NameSchema).max(128),
  }),
  output: z.strictObject({
    status: z.enum(["ok", "boundary", "not_found"]),
    directory: DirectoryContextSchema.optional(),
    entry: EntrySchema.optional(),
    proposedPath: PathStringSchema.nullable().optional(),
    reason: z.string().max(256).optional(),
  }),
});

export const dirResolvePath = defineRpc({
  name: "dir.resolve-path",
  input: z.strictObject({
    session: CapSchema,
    path: PathStringSchema,
  }),
  output: z.strictObject({
    status: z.enum(["ok", "boundary", "not_found"]),
    directory: DirectoryContextSchema.optional(),
    proposedPath: PathStringSchema.nullable().optional(),
    reason: z.string().max(256).optional(),
  }),
});

export const dirList = defineRpc({
  name: "dir.list",
  input: z.strictObject({
    session: CapSchema,
    dir: CapSchema,
    cursor: z.string().max(256).optional(),
    limit: z.number().int().min(1).max(200).default(100),
    hidden: z.boolean().default(false),
    sort: SortFieldSchema.default("name"),
    direction: SortDirectionSchema.default("asc"),
    filter: z.string().max(256).optional(),
    exactName: NameSchema.optional(),
    bypassCache: z.boolean().default(false),
  }),
  output: z.strictObject({
    directory: DirectoryContextSchema,
    items: z.array(EntrySchema),
    nextCursor: z.string().max(256).nullable(),
    totalVisible: z.number().int().nonnegative(),
    revision: RevSchema,
  }),
});

export const entryStat = defineRpc({
  name: "entry.stat",
  input: z.strictObject({
    session: CapSchema,
    entry: CapSchema,
  }),
  output: z.strictObject({
    entry: EntrySchema,
    workspaceRelativePath: z.string().nullable(),
    canOpenInPaseo: z.boolean(),
    canPreview: z.boolean(),
    canWrite: z.boolean(),
    linkTargetDisplay: z.string().max(4096).nullable(),
    /** Canonical directory path to request a grant for when a symlink points outside authorized roots. */
    grantTargetDir: PathStringSchema.nullable(),
  }),
});

export const entryPreview = defineRpc({
  name: "entry.preview",
  input: z.strictObject({
    session: CapSchema,
    entry: CapSchema,
  }),
  output: z.strictObject({
    mode: z.enum(["text", "hex", "unsupported"]),
    content: z.string(),
    truncated: z.boolean(),
    bytesRead: z.number().int().nonnegative(),
    totalSize: z.number().int().nonnegative(),
    revision: RevSchema,
    reason: z.string().max(256).optional(),
  }),
});

export const entryReadText = defineRpc({
  name: "entry.read-text",
  input: z.strictObject({
    session: CapSchema,
    entry: CapSchema,
    maxBytes: z.number().int().min(4096).max(2 * 1024 * 1024).default(1024 * 1024),
  }),
  output: z.strictObject({
    mode: z.enum(["text", "binary"]),
    content: z.string(),
    revision: RevSchema,
    size: z.number().int().nonnegative(),
    truncated: z.boolean(),
    writable: z.boolean(),
  }),
});

export const entryWriteText = defineRpc({
  name: "entry.write-text",
  input: z.strictObject({
    session: CapSchema,
    entry: CapSchema,
    content: z.string().max(2 * 1024 * 1024),
    expectedRev: RevSchema,
    op: OpIdSchema,
  }),
  output: OperationReceiptSchema,
});

export const entryDeletePermanent = defineRpc({
  name: "entry.delete",
  input: z.strictObject({
    session: CapSchema,
    entries: z
      .array(
        z.strictObject({
          entry: CapSchema,
          expectedRev: RevSchema,
        }),
      )
      .min(1)
      .max(200),
    op: OpIdSchema,
  }),
  output: z.strictObject({
    deletedCount: z.number().int().nonnegative(),
    conflicts: z.array(MutationConflictSchema),
  }),
});

export const searchStart = defineRpc({
  name: "search.start",
  input: z.strictObject({
    session: CapSchema,
    dir: CapSchema,
    query: z.string().min(1).max(256),
    hidden: z.boolean().default(false),
    op: OpIdSchema,
  }),
  output: z.strictObject({
    jobId: CapSchema,
  }),
});

export const entryCreate = defineRpc({
  name: "entry.create",
  input: z.strictObject({
    session: CapSchema,
    parent: CapSchema,
    kind: z.enum(["file", "directory"]),
    name: NameSchema,
    op: OpIdSchema,
  }),
  output: OperationReceiptSchema,
});

export const entryRename = defineRpc({
  name: "entry.rename",
  input: z.strictObject({
    session: CapSchema,
    entry: CapSchema,
    expectedRev: RevSchema,
    name: NameSchema,
    op: OpIdSchema,
  }),
  output: OperationReceiptSchema,
});

export const entryCopy = defineRpc({
  name: "entry.copy",
  input: z.strictObject({
    session: CapSchema,
    sourceSession: CapSchema.optional(),
    entries: z.array(CapSchema).min(1).max(200),
    destination: CapSchema,
    policy: ConflictPolicySchema.default("fail"),
    op: OpIdSchema,
  }),
  output: z.strictObject({
    jobId: CapSchema,
  }),
});

export const entryMove = defineRpc({
  name: "entry.move",
  input: z.strictObject({
    session: CapSchema,
    sourceSession: CapSchema.optional(),
    entries: z.array(CapSchema).min(1).max(200),
    expectedRevs: z.array(RevSchema).max(200).optional(),
    destination: CapSchema,
    policy: ConflictPolicySchema.default("fail"),
    op: OpIdSchema,
  }),
  output: z.strictObject({
    jobId: CapSchema,
  }),
});

export const trashPut = defineRpc({
  name: "trash.put",
  input: z.strictObject({
    session: CapSchema,
    entries: z
      .array(
        z.strictObject({
          entry: CapSchema,
          expectedRev: RevSchema,
          expectedTree: z
            .array(
              z.strictObject({
                relativePath: z.string().min(1).max(2048),
                kind: z.enum(["file", "directory", "link", "other"]),
                expectedRev: RevSchema,
              }),
            )
            .max(5000)
            .optional(),
        }),
      )
      .min(1)
      .max(200),
    op: OpIdSchema,
  }),
  output: z.strictObject({
    trashed: z.array(TrashItemSchema),
    conflicts: z.array(MutationConflictSchema),
    pending: z.boolean().optional(),
    op: OpIdSchema.optional(),
  }),
});

export const trashList = defineRpc({
  name: "trash.list",
  input: z.strictObject({
    session: CapSchema,
    cursor: z.string().max(256).optional(),
    limit: z.number().int().min(1).max(200).default(100),
  }),
  output: z.strictObject({
    items: z.array(TrashItemSchema),
    nextCursor: z.string().max(256).nullable(),
    total: z.number().int().nonnegative(),
  }),
});

export const trashRestore = defineRpc({
  name: "trash.restore",
  input: z.strictObject({
    session: CapSchema,
    trashId: CapSchema,
    destination: CapSchema.optional(),
    policy: ConflictPolicySchema.default("keepBoth"),
    op: OpIdSchema,
  }),
  output: OperationReceiptSchema,
});

export const trashPreviewPurge = defineRpc({
  name: "trash.preview-purge",
  input: z.strictObject({
    session: CapSchema,
    trashIds: z.array(CapSchema).min(1).max(200).optional(),
    all: z.boolean().default(false),
  }),
  output: z.strictObject({
    confirmToken: CapSchema,
    expiresAt: z.string().min(1).max(64),
    count: z.number().int().nonnegative(),
    totalBytes: z.number().int().nonnegative(),
    hasUnknownSizes: z.boolean(),
    items: z.array(TrashItemSchema),
    totalEligibleCount: z.number().int().nonnegative().optional(),
    hasMore: z.boolean().optional(),
  }),
});

export const trashPurge = defineRpc({
  name: "trash.purge",
  input: z.strictObject({
    session: CapSchema,
    confirmToken: CapSchema,
    op: OpIdSchema,
  }),
  output: z.strictObject({
    purgedCount: z.number().int().nonnegative(),
    reclaimedBytes: z.number().int().nonnegative(),
    hasMore: z.boolean().optional(),
    remainingCount: z.number().int().nonnegative().optional(),
    pending: z.boolean().optional(),
    op: OpIdSchema.optional(),
  }),
});

export const uploadBegin = defineRpc({
  name: "upload.begin",
  input: z.strictObject({
    session: CapSchema,
    parent: CapSchema,
    name: NameSchema,
    size: OffsetSchema,
    policy: ConflictPolicySchema.default("fail"),
    expectedDestRev: RevSchema.optional(),
    op: OpIdSchema,
  }),
  output: z.strictObject({
    status: z.enum(["ready", "skipped", "conflict"]),
    transfer: CapSchema.optional(),
    nextOffset: OffsetSchema.optional(),
    expiresAt: z.string().max(64).optional(),
    conflict: MutationConflictSchema.optional(),
    receipt: OperationReceiptSchema.optional(),
  }),
});

/** Top-level binary chunk upload `[version:u8][transfer:32B][offset:u64be][data]`. */
export const uploadPut = defineRpc({
  name: "upload.put",
  input: z.instanceof(Uint8Array),
  output: z.strictObject({
    nextOffset: OffsetSchema,
  }),
});

/** Canonical bounded base64 chunk fallback when binary transport is unavailable. */
export const uploadPut64 = defineRpc({
  name: "upload.put64",
  input: z.strictObject({
    transfer: CapSchema,
    offset: OffsetSchema,
    data: Base64PayloadSchema,
  }),
  output: z.strictObject({
    nextOffset: OffsetSchema,
  }),
});

export const uploadFinish = defineRpc({
  name: "upload.finish",
  input: z.strictObject({
    transfer: CapSchema,
    size: OffsetSchema,
    sha256: CapSchema,
    op: OpIdSchema,
  }),
  output: OperationReceiptSchema,
});

export const transferStatus = defineRpc({
  name: "transfer.status",
  input: z.strictObject({
    transfer: CapSchema,
  }),
  output: TransferStatusSchema,
});

export const transferAbort = defineRpc({
  name: "transfer.abort",
  input: z.strictObject({
    transfer: CapSchema,
  }),
  output: TransferStatusSchema,
});

/**
 * Starts asynchronous download preparation (pinning a file or creating a POSIX ustar `.tar`)
 * as a cancellable job so large files/folders never hit Paseo's 30-second RPC timeout.
 */
export const downloadPrepare = defineRpc({
  name: "download.prepare",
  input: z.strictObject({
    session: CapSchema,
    entry: CapSchema,
    expectedRev: RevSchema,
    format: z.enum(["file", "tar"]).default("file"),
    op: OpIdSchema,
  }),
  output: z.strictObject({
    jobId: CapSchema,
  }),
});

/** Direct fast-path download open for regular files (returns prepared transfer handle without blocking hash). */
export const downloadBegin = defineRpc({
  name: "download.begin",
  input: z.strictObject({
    session: CapSchema,
    entry: CapSchema,
    expectedRev: RevSchema,
    format: z.enum(["file", "tar"]).default("file"),
    op: OpIdSchema,
  }),
  output: PreparedDownloadSchema,
});

export const downloadRead = defineRpc({
  name: "download.read",
  input: z.strictObject({
    transfer: CapSchema,
    offset: OffsetSchema,
    length: z.number().int().min(1).max(256 * 1024),
  }),
  output: z.instanceof(Uint8Array),
});

export const downloadRead64 = defineRpc({
  name: "download.read64",
  input: z.strictObject({
    transfer: CapSchema,
    offset: OffsetSchema,
    length: z.number().int().min(1).max(192 * 1024),
  }),
  output: z.strictObject({
    data: Base64PayloadSchema,
    bytesRead: z.number().int().nonnegative(),
    eof: z.boolean(),
  }),
});

export const downloadClose = defineRpc({
  name: "download.close",
  input: z.strictObject({
    transfer: CapSchema,
  }),
  output: z.strictObject({
    closed: z.boolean(),
  }),
});

export const jobStatus = defineRpc({
  name: "job.status",
  input: z.strictObject({
    session: CapSchema,
    jobId: CapSchema,
    cursor: z.string().max(256).optional(),
    limit: z.number().int().min(1).max(200).default(100),
  }),
  output: JobStatusSchema,
});

export const jobCancel = defineRpc({
  name: "job.cancel",
  input: z.strictObject({
    session: CapSchema,
    jobId: CapSchema,
  }),
  output: JobStatusSchema,
});

export const opStatus = defineRpc({
  name: "op.status",
  input: z.strictObject({
    session: CapSchema,
    op: OpIdSchema,
  }),
  output: z.strictObject({
    found: z.boolean(),
    receipt: OperationReceiptSchema.optional(),
    trashPut: z
      .strictObject({
        trashed: z.array(TrashItemSchema),
        conflicts: z.array(MutationConflictSchema),
      })
      .optional(),
    trashPurge: z
      .strictObject({
        purgedCount: z.number().int().nonnegative(),
        reclaimedBytes: z.number().int().nonnegative(),
        hasMore: z.boolean().optional(),
        remainingCount: z.number().int().nonnegative().optional(),
      })
      .optional(),
  }),
});

// --- Zero-pairing desktop discovery, mount mappings, and direct 1-click OS launchers ---

export const desktopInfo = defineRpc({
  name: "desktop.info",
  input: z.strictObject({
    readOnly: z.boolean().optional(),
  }),
  output: z.strictObject({
    capabilities: HostCapabilitiesSchema,
    selfServerId: z.string().nullable(),
    connectedHosts: z.array(
      z.strictObject({
        serverId: z.string(),
        label: z.string().nullable(),
        targetDescription: z.string(),
      }),
    ),
  }),
});

export const mountsDiscover = defineRpc({
  name: "mounts.discover",
  input: z.strictObject({
    forceRefresh: z.boolean().default(false),
    readOnly: z.boolean().optional(),
  }),
  output: z.strictObject({
    mounts: z.array(DiscoveredMountSchema),
    scannedAt: z.string().min(1).max(64),
    capabilities: HostCapabilitiesSchema,
  }),
});

export const mappingList = defineRpc({
  name: "mapping.list",
  input: z.strictObject({
    readOnly: z.boolean().optional(),
  }),
  output: z.strictObject({
    revision: RevSchema,
    mappings: z.array(MountMappingSchema),
  }),
});

export const mappingSave = defineRpc({
  name: "mapping.save",
  input: z.strictObject({
    expectedRevision: RevSchema,
    mapping: MountMappingSchema,
    replaceMappingIds: z.array(MappingIdSchema).max(MAX_REPLACE_MAPPING_IDS).optional(),
  }),
  output: z.strictObject({
    status: z.enum(["saved", "conflict"]),
    revision: RevSchema,
    mappings: z.array(MountMappingSchema),
    error: z.string().max(256).optional(),
  }),
});

export const mappingRemove = defineRpc({
  name: "mapping.remove",
  input: z.strictObject({
    expectedRevision: RevSchema,
    mappingId: MappingIdSchema,
  }),
  output: z.strictObject({
    status: z.enum(["saved", "conflict"]),
    revision: RevSchema,
    mappings: z.array(MountMappingSchema),
    error: z.string().max(256).optional(),
  }),
});

export const desktopResolve = defineRpc({
  name: "desktop.resolve",
  input: z.strictObject({
    mode: z.enum(["local_workspace", "remote_handoff"]).default("remote_handoff"),
    localSession: CapSchema.optional(),
    localTargetCap: CapSchema.optional(),
    remoteHostId: z.string().min(1).max(256).optional(),
    remoteHostName: z.string().max(255).optional(),
    remoteHomePath: PathStringSchema.nullable().optional(),
    remoteAddresses: z.array(z.string().max(255)).max(16).optional(),
    sshTargetHint: z.string().max(512).optional(),
    sshTargetAuthoritative: z.boolean().optional(),
    remotePath: PathStringSchema.optional(),
    remoteParentDir: PathStringSchema.optional(),
    remoteFlavor: PlatformFlavorSchema.default("posix"),
    remoteShellFlavor: RemoteShellFlavorSchema.optional(),
    targetKind: EntryKindSchema.optional(),
    action: DesktopActionKindSchema,
    preferredMappingId: z.string().max(128).optional(),
    preferredLocalPath: PathStringSchema.optional(),
  }),
  output: DesktopResolveResultSchema,
});

export const desktopOpen = defineRpc({
  name: "desktop.open",
  input: z.strictObject({
    actionToken: CapSchema,
    terminalId: z.string().max(64).optional(),
  }),
  output: z.strictObject({
    launched: z.boolean(),
    effectiveAction: DesktopActionKindSchema,
    targetLabel: z.string().min(1).max(128),
    detail: z.string().max(512).optional(),
  }),
});

export const desktopExecute = defineRpc({
  name: "desktop.execute",
  input: z.strictObject({
    mode: z.enum(["local_workspace", "remote_mount"]).default("local_workspace"),
    localSession: CapSchema.optional(),
    localTargetCap: CapSchema.optional(),
    remoteHostId: z.string().min(1).max(256).optional(),
    remoteHostName: z.string().max(255).optional(),
    remoteHomePath: PathStringSchema.nullable().optional(),
    remoteAddresses: z.array(z.string().max(255)).max(16).optional(),
    sshTargetHint: z.string().max(512).optional(),
    sshTargetAuthoritative: z.boolean().optional(),
    remotePath: PathStringSchema.optional(),
    remoteParentDir: PathStringSchema.optional(),
    remoteFlavor: PlatformFlavorSchema.default("posix"),
    remoteShellFlavor: RemoteShellFlavorSchema.optional(),
    targetKind: EntryKindSchema.optional(),
    action: DesktopActionKindSchema,
    preferredMappingId: z.string().max(128).optional(),
    preferredLocalPath: PathStringSchema.optional(),
    terminalId: z.string().max(64).optional(),
  }),
  output: DesktopExecuteResultSchema,
});

export const clipboardPaste = defineRpc({
  name: "clipboard.paste",
  input: z.strictObject({
    session: CapSchema,
    destination: CapSchema,
    policy: ConflictPolicySchema.default("keepBoth"),
    ignoreIfTextEquals: z.string().max(65536).optional(),
    allowText: z.boolean().default(true),
    op: OpIdSchema,
  }),
  output: z.strictObject({
    status: z.enum(["committed", "unchanged_internal", "empty", "unavailable"]),
    count: z.number().int().nonnegative(),
    createdNames: z.array(NameSchema).max(200),
    skippedCount: z.number().int().nonnegative().default(0),
    reason: z.string().max(256).optional(),
  }),
});

export const desktopClipboardStage = defineRpc({
  name: "desktop.clipboard-stage",
  input: z.strictObject({
    ignoreIfTextEquals: z.string().max(65536).optional(),
    allowText: z.boolean().default(false),
  }),
  output: z.strictObject({
    status: z.enum(["staged", "unchanged_internal", "empty", "unavailable"]),
    items: z
      .array(
        z.strictObject({
          kind: z.enum(["file", "directory"]),
          relativeSegments: z.array(NameSchema).min(1).max(64),
          size: z.number().int().nonnegative(),
          transfer: CapSchema.optional(),
          sha256: z.string().regex(/^[0-9a-f]{64}$/).optional(),
        }),
      )
      .max(2000),
    skippedCount: z.number().int().nonnegative().default(0),
    reason: z.string().max(256).optional(),
  }),
});

export const terminalStartupPrepare = defineRpc({
  name: "terminal.startup-prepare",
  input: z.strictObject({
    session: CapSchema,
  }),
  output: z.strictObject({
    token: CapSchema,
    statusPath: PathStringSchema,
  }),
});

export const terminalStartupPoll = defineRpc({
  name: "terminal.startup-poll",
  input: z.strictObject({
    session: CapSchema,
    token: CapSchema,
    cleanup: z.boolean().optional(),
  }),
  output: z.strictObject({
    status: z.enum(["pending", "ok", "error"]),
    error: z.string().max(1024).optional(),
  }),
});
