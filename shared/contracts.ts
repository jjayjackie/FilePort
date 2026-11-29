import { defineRpc } from "@getpaseo/plugin";
import { z } from "zod";
import {
  Base64PayloadSchema,
  CapSchema,
  ConflictPolicySchema,
  DesktopActionKindSchema,
  DesktopProofSchema,
  DesktopResolveResultSchema,
  DirectoryContextSchema,
  DiscoveredMountSchema,
  EntryKindSchema,
  EntrySchema,
  HostCapabilitiesSchema,
  JobStatusSchema,
  MountMappingSchema,
  MutationConflictSchema,
  NameSchema,
  OffsetSchema,
  OpIdSchema,
  OperationReceiptSchema,
  PathStringSchema,
  PlatformFlavorSchema,
  ResourceLimitsSchema,
  RevSchema,
  RootGrantSchema,
  RootModeSchema,
  SortDirectionSchema,
  SortFieldSchema,
  TransferStatusSchema,
  TrashItemSchema,
} from "./schemas";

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
  name: "dir.resolvePath",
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
    entries: z.array(CapSchema).min(1).max(200),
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
        }),
      )
      .min(1)
      .max(200),
    op: OpIdSchema,
  }),
  output: z.strictObject({
    trashed: z.array(TrashItemSchema),
    conflicts: z.array(MutationConflictSchema),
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
  name: "trash.previewPurge",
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
    items: z.array(TrashItemSchema),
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
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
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

export const downloadBegin = defineRpc({
  name: "download.begin",
  input: z.strictObject({
    session: CapSchema,
    entry: CapSchema,
    expectedRev: RevSchema,
    format: z.enum(["file", "tar"]).default("file"),
    op: OpIdSchema,
  }),
  output: z.strictObject({
    transfer: CapSchema,
    fileName: z.string().min(1).max(512),
    mimeType: z.string().min(1).max(128),
    totalSize: OffsetSchema,
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
    expiresAt: z.string().min(1).max(64),
  }),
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
  }),
});

// --- Desktop pairing, mount discovery, persistent mappings, and local OS openers ---

export const desktopPairStatus = defineRpc({
  name: "desktop.pair.status",
  input: z.strictObject({
    deviceId: z.string().min(8).max(128),
  }),
  output: z.strictObject({
    paired: z.boolean(),
    pairedAt: z.string().max(64).nullable(),
    deviceCount: z.number().int().nonnegative(),
    capabilities: HostCapabilitiesSchema,
  }),
});

export const desktopPairBegin = defineRpc({
  name: "desktop.pair.begin",
  input: z.strictObject({
    deviceId: z.string().min(8).max(128),
    deviceLabel: z.string().min(1).max(128),
  }),
  output: z.strictObject({
    challengeId: CapSchema,
    challengeCode: z.string().regex(/^[A-Z0-9]{6}$/),
    expiresAt: z.string().min(1).max(64),
    note: z.string().max(256),
  }),
});

export const desktopPairFinish = defineRpc({
  name: "desktop.pair.finish",
  input: z.strictObject({
    challengeId: CapSchema,
    challengeCode: z.string().min(6).max(12),
    deviceId: z.string().min(8).max(128),
    deviceLabel: z.string().min(1).max(128),
    deviceSecret: z.string().regex(/^[0-9a-f]{64}$/),
  }),
  output: z.strictObject({
    paired: z.boolean(),
    pairedAt: z.string().min(1).max(64),
  }),
});

export const desktopPairRevoke = defineRpc({
  name: "desktop.pair.revoke",
  input: z.strictObject({
    deviceId: z.string().min(8).max(128),
  }),
  output: z.strictObject({
    revoked: z.boolean(),
  }),
});

export const mountsDiscover = defineRpc({
  name: "mounts.discover",
  input: z.strictObject({
    proof: DesktopProofSchema,
    forceRefresh: z.boolean().default(false),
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
    proof: DesktopProofSchema,
  }),
  output: z.strictObject({
    revision: RevSchema,
    mappings: z.array(MountMappingSchema),
  }),
});

export const mappingSave = defineRpc({
  name: "mapping.save",
  input: z.strictObject({
    proof: DesktopProofSchema,
    expectedRevision: RevSchema,
    mapping: MountMappingSchema,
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
    proof: DesktopProofSchema,
    expectedRevision: RevSchema,
    mappingId: z.string().min(1).max(128),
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
    proof: DesktopProofSchema,
    desktopHostId: z.string().min(1).max(256),
    remoteHostId: z.string().min(1).max(256),
    remoteHostName: z.string().max(255).optional(),
    remotePath: PathStringSchema,
    remoteFlavor: PlatformFlavorSchema.default("posix"),
    entryKind: EntryKindSchema.default("file"),
    action: DesktopActionKindSchema,
    preferredMappingId: z.string().max(128).optional(),
    preferredLocalPath: PathStringSchema.optional(),
  }),
  output: DesktopResolveResultSchema,
});

export const desktopOpen = defineRpc({
  name: "desktop.open",
  input: z.strictObject({
    proof: DesktopProofSchema,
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
