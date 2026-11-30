import {
  access,
  chmod,
  constants,
  link,
  lstat,
  mkdir,
  open,
  readdir,
  readFile,
  readlink,
  realpath,
  rename,
  rmdir,
  stat,
  unlink,
} from "node:fs/promises";
import type { BigIntStats, Stats } from "node:fs";
import { basename, dirname, extname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { isUnsafeWindowsNamespace } from "../shared/frames";
import type {
  ConflictPolicy,
  DirectoryContext,
  EntryKind,
  FileEntry,
  HostSettings,
  LinkTargetKind,
  MutationConflict,
  OperationReceipt,
  SortDirection,
  SortField,
} from "../shared/schemas";
import type { ObjectIdentity, OperationJournal } from "./journal";
import {
  isFilesystemRoot,
  isPathWithin,
  type RootManager,
  type SessionRecord,
  validateOsSegmentName,
} from "./roots";
import { isInternalArtifactName, KeyedMutex, randomCap } from "./storage";

export function formatRevision(st: Stats | BigIntStats): string {
  const mtimeNs =
    "mtimeNs" in st && typeof st.mtimeNs === "bigint"
      ? st.mtimeNs.toString()
      : String(Math.trunc(Number(st.mtimeMs) * 1_000_000));
  return `${mtimeNs}:${String(st.size)}:${String(st.dev)}:${String(st.ino)}:${String(Number(st.mode) & 0o7777)}`;
}

export function isSameFilesystemObject(a: Stats | BigIntStats, b: Stats | BigIntStats): boolean {
  if (BigInt(a.ino) === 0n || BigInt(b.ino) === 0n) return false;
  return BigInt(a.dev) === BigInt(b.dev) && BigInt(a.ino) === BigInt(b.ino);
}

export function formatPermissions(mode: number | bigint): string {
  const perms = Number(mode) & 0o777;
  const bits = [
    perms & 0o400 ? "r" : "-",
    perms & 0o200 ? "w" : "-",
    perms & 0o100 ? "x" : "-",
    perms & 0o040 ? "r" : "-",
    perms & 0o020 ? "w" : "-",
    perms & 0o010 ? "x" : "-",
    perms & 0o004 ? "r" : "-",
    perms & 0o002 ? "w" : "-",
    perms & 0o001 ? "x" : "-",
  ].join("");
  return `${bits} (${perms.toString(8).padStart(3, "0")})`;
}

export function entryKindFromStats(st: Stats | BigIntStats): EntryKind {
  if (st.isSymbolicLink()) return "link";
  if (st.isDirectory()) return "directory";
  if (st.isFile()) return "file";
  return "other";
}

export function buildKeepBothName(originalName: string, attempt: number): string {
  if (attempt <= 0) return originalName;
  const ext = extname(originalName);
  const hasRealExt = ext.length > 0 && ext.length < originalName.length && !originalName.startsWith(".");
  const stem = hasRealExt ? originalName.slice(0, -ext.length) : originalName;
  const suffix = attempt === 1 ? " (copy)" : ` (copy ${attempt})`;
  return `${stem}${suffix}${hasRealExt ? ext : ""}`;
}

export async function statOptional(targetPath: string): Promise<BigIntStats | null> {
  try {
    return await lstat(targetPath, { bigint: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw error;
  }
}

interface RawListedItem {
  name: string;
  fullPath: string;
  kind: EntryKind;
  linkTargetKind?: LinkTargetKind;
  st: BigIntStats;
}

interface CachedListing {
  queryKey: string;
  sessionId: string;
  dir: string;
  revision: string;
  items: RawListedItem[];
  expiresAtMs: number;
}

export interface CopiedFileRecord {
  relativePath: string;
  sourcePath: string;
  sourceDev: bigint;
  sourceIno: bigint;
  sourceRevision: string;
  destSize: number;
  mode: number;
}

export interface CopiedDirRecord {
  relativePath: string;
  sourcePath: string;
  sourceDev: bigint;
  sourceIno: bigint;
  mode: number;
  copiedChildNames: string[];
}

export interface CopiedTreeManifest {
  rootKind: "file" | "directory";
  rootSourcePath: string;
  rootSourceDev: bigint;
  rootDirMode?: number;
  /** Directories in pre-order (root first; iterating in reverse visits children before parents). */
  directories: CopiedDirRecord[];
  files: CopiedFileRecord[];
}

export interface ManifestCleanupResult {
  fullyCleaned: boolean;
  preservedPaths: string[];
  errors: string[];
}

export interface PublishResult {
  sourceRemoved: boolean;
  sourceCleanupError?: string;
}

const MAX_LISTING_CACHE = 48;
const MAX_CURSORS = 256;

export class FilesystemService {
  readonly targetMutex = new KeyedMutex();
  private readonly listingCache = new Map<string, CachedListing>();
  private readonly cursors = new Map<
    string,
    { queryKey: string; sessionId: string; dir: string; offset: number; revision: string; expiresAtMs: number }
  >();

  constructor(
    private readonly roots: RootManager,
    private readonly journal: OperationJournal,
    private readonly getHostSettings: () => HostSettings,
  ) {}

  async buildEntry(
    session: SessionRecord,
    rootId: string,
    fullPath: string,
    stInput?: BigIntStats,
  ): Promise<FileEntry> {
    if (this.roots.isExcludedInternalPath(fullPath)) {
      throw new Error("Access to FilePort private plugin data is forbidden");
    }
    const st = stInput ?? (await lstat(fullPath, { bigint: true }));
    const kind = entryKindFromStats(st);
    const name = basename(fullPath) || fullPath;
    let linkTargetKind: LinkTargetKind | undefined;
    let capCanonical = fullPath;

    if (kind === "link") {
      try {
        const resolved = await realpath(fullPath);
        if (this.roots.isExcludedInternalPath(resolved)) {
          linkTargetKind = "outside";
        } else {
          const targetStat = await stat(resolved);
          const authorized = Boolean(this.roots.findAuthorizingRoot(session, resolved));
          if (!authorized) {
            linkTargetKind = "outside";
          } else if (targetStat.isDirectory()) {
            linkTargetKind = "directory";
          } else if (targetStat.isFile()) {
            linkTargetKind = "file";
          } else {
            linkTargetKind = "other";
          }
        }
      } catch (error) {
        const code = (error as NodeJS.ErrnoException)?.code;
        linkTargetKind = code === "ELOOP" ? "loop" : "broken";
      }
      capCanonical = fullPath;
    } else {
      capCanonical = await realpath(fullPath).catch(() => fullPath);
    }

    const readable = await access(fullPath, constants.R_OK)
      .then(() => true)
      .catch(() => false);
    const writable =
      this.roots.hasWriteAccess(session, dirname(fullPath)) &&
      (await access(fullPath, constants.W_OK)
        .then(() => true)
        .catch(() => false));

    const cap = this.roots.issueCap(session, rootId, capCanonical, fullPath, kind === "link");
    const wsRel = this.roots.workspaceRelativePath(session, kind === "link" ? fullPath : capCanonical);
    return {
      id: cap,
      name,
      kind,
      revision: formatRevision(st),
      size: st.isFile() ? Number(st.size) : 0,
      modifiedAt: st.mtime.toISOString(),
      permissions: formatPermissions(st.mode),
      hidden: name.startsWith("."),
      readable,
      writable,
      linkTargetKind,
      displayPath: fullPath,
      workspaceRelativePath: wsRel,
    };
  }

  async openRoot(sessionId: string, rootId: string): Promise<DirectoryContext> {
    const session = this.roots.requireSession(sessionId);
    const root = this.roots.requireRootForSession(session, rootId);
    await this.roots.verifyRootIdentity(root);
    return this.roots.buildDirectoryContext(session, root, root.canonicalPath, root.canonicalPath);
  }

  async parentDir(sessionId: string, dirCap: string): Promise<{
    status: "ok" | "boundary";
    directory?: DirectoryContext;
    boundaryReason?: "fs_root" | "grant_boundary" | "permission_denied";
    proposedParentPath?: string | null;
  }> {
    const { session, handle } = this.roots.requireHandle(sessionId, dirCap);
    const currentCanonical = await realpath(handle.canonicalPath);
    const currentRoot = this.roots.findAuthorizingRoot(session, currentCanonical);
    if (!currentRoot) {
      throw new Error("Current directory is no longer authorized");
    }
    await this.roots.verifyRootIdentity(currentRoot);
    if (isFilesystemRoot(currentCanonical)) {
      return { status: "boundary", boundaryReason: "fs_root", proposedParentPath: null };
    }
    const parentPath = dirname(currentCanonical);
    if (this.roots.isExcludedInternalPath(parentPath)) {
      return { status: "boundary", boundaryReason: "grant_boundary", proposedParentPath: null };
    }
    const parentGrant = this.roots.findAuthorizingRoot(session, parentPath);
    if (!parentGrant) {
      return {
        status: "boundary",
        boundaryReason: "grant_boundary",
        proposedParentPath: parentPath,
      };
    }
    await this.roots.verifyRootIdentity(parentGrant);
    const readable = await access(parentPath, constants.R_OK)
      .then(() => true)
      .catch(() => false);
    if (!readable) {
      return {
        status: "boundary",
        boundaryReason: "permission_denied",
        proposedParentPath: parentPath,
      };
    }
    const directory = await this.roots.buildDirectoryContext(session, parentGrant, parentPath, parentPath);
    return { status: "ok", directory };
  }

  async resolveSegments(sessionId: string, rootId: string, segments: string[]): Promise<{
    status: "ok" | "boundary" | "not_found";
    directory?: DirectoryContext;
    entry?: FileEntry;
    proposedPath?: string | null;
    reason?: string;
  }> {
    const session = this.roots.requireSession(sessionId);
    const root = this.roots.requireRootForSession(session, rootId);
    await this.roots.verifyRootIdentity(root);
    const maxSegments = this.getHostSettings().maxPathSegments;
    if (segments.length > maxSegments) {
      return { status: "boundary", reason: `Path exceeds maximum segment depth (${maxSegments})` };
    }

    let currentPath = root.canonicalPath;
    for (const segment of segments) {
      validateOsSegmentName(segment);
      const nextLexical = join(currentPath, segment);
      if (this.roots.isExcludedInternalPath(nextLexical, segment)) {
        return { status: "boundary", reason: "Access to FilePort private plugin data is forbidden" };
      }
      const st = await statOptional(nextLexical);
      if (!st) return { status: "not_found", reason: `Segment not found: ${segment}` };
      if (st.isSymbolicLink()) {
        let resolved: string;
        try {
          resolved = await realpath(nextLexical);
        } catch (error) {
          const code = (error as NodeJS.ErrnoException)?.code;
          return {
            status: "not_found",
            reason: code === "ELOOP" ? "Symlink loop detected" : "Broken symbolic link",
          };
        }
        if (this.roots.isExcludedInternalPath(resolved)) {
          return { status: "boundary", reason: "Symbolic link target is private plugin data" };
        }
        const targetGrant = this.roots.findAuthorizingRoot(session, resolved);
        if (!targetGrant) {
          const targetStat = await stat(resolved).catch(() => null);
          const grantDir = targetStat?.isDirectory() ? resolved : dirname(resolved);
          return {
            status: "boundary",
            proposedPath: grantDir,
            reason: "Symbolic link target lies outside authorized roots",
          };
        }
        await this.roots.verifyRootIdentity(targetGrant);
        currentPath = resolved;
      } else {
        currentPath = nextLexical;
      }
    }

    const finalCanonical = await realpath(currentPath);
    const authorizingRoot = this.roots.findAuthorizingRoot(session, finalCanonical);
    if (!authorizingRoot) {
      return {
        status: "boundary",
        proposedPath: finalCanonical,
        reason: "Resolved path lies outside authorized roots",
      };
    }
    await this.roots.verifyRootIdentity(authorizingRoot);
    const finalStat = await lstat(finalCanonical, { bigint: true });
    if (finalStat.isDirectory()) {
      const directory = await this.roots.buildDirectoryContext(session, authorizingRoot, finalCanonical, currentPath);
      return { status: "ok", directory };
    }
    const entry = await this.buildEntry(session, authorizingRoot.rootId, finalCanonical, finalStat);
    return { status: "ok", entry };
  }

  async resolvePath(sessionId: string, requestedPath: string): Promise<{
    status: "ok" | "boundary" | "not_found";
    directory?: DirectoryContext;
    proposedPath?: string | null;
    reason?: string;
  }> {
    const session = this.roots.requireSession(sessionId);
    if (!isAbsolute(requestedPath.trim()) || isUnsafeWindowsNamespace(requestedPath)) {
      return { status: "boundary", reason: "Target path must be a valid absolute path" };
    }
    const abs = resolve(requestedPath.trim());
    const canonical = await realpath(abs).catch(() => null);
    if (!canonical) {
      return { status: "not_found", reason: "Directory does not exist" };
    }
    if (this.roots.isExcludedInternalPath(canonical)) {
      return { status: "boundary", reason: "Access to FilePort private plugin data is forbidden" };
    }
    const st = await lstat(canonical).catch(() => null);
    if (!st || !st.isDirectory()) {
      return { status: "not_found", reason: "Target is not a directory" };
    }
    const authorizingRoot = this.roots.findAuthorizingRoot(session, canonical);
    if (!authorizingRoot) {
      return {
        status: "boundary",
        proposedPath: canonical,
        reason: "Directory lies outside currently authorized roots",
      };
    }
    await this.roots.verifyRootIdentity(authorizingRoot);
    const directory = await this.roots.buildDirectoryContext(session, authorizingRoot, canonical, canonical);
    return { status: "ok", directory };
  }

  async listDirectory(input: {
    session: string;
    dir: string;
    cursor?: string;
    limit: number;
    hidden: boolean;
    sort: SortField;
    direction: SortDirection;
    filter?: string;
    bypassCache?: boolean;
  }): Promise<{
    directory: DirectoryContext;
    items: FileEntry[];
    nextCursor: string | null;
    totalVisible: number;
    revision: string;
  }> {
    const { session, handle } = this.roots.requireHandle(input.session, input.dir);
    let targetDir: string;
    if (handle.isSymlink) {
      // Verify BOTH the symlink's own parent confinement/root identity AND the resolved target's confinement/root identity!
      await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: true });
      targetDir = await realpath(handle.lexicalPath);
      await this.roots.assertConfinedNoSymlinkAncestors(session, targetDir, { allowFinalSymlink: false });
    } else {
      await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: false });
      targetDir = await realpath(handle.lexicalPath);
    }
    const authorizingRoot = this.roots.findAuthorizingRoot(session, targetDir);
    if (!authorizingRoot) {
      throw new Error("Directory is outside authorized roots");
    }
    await this.roots.verifyRootIdentity(authorizingRoot);
    const dirStat = await lstat(targetDir, { bigint: true });
    if (!dirStat.isDirectory()) {
      throw new Error("Target handle is not a directory");
    }
    const revision = formatRevision(dirStat);
    const directory = await this.roots.buildDirectoryContext(session, authorizingRoot, targetDir, targetDir);

    const needle = input.filter?.trim().toLowerCase() ?? "";
    const queryKey = `${session.sessionId}|${targetDir}|${revision}|${input.hidden ? "1" : "0"}|${input.sort}|${input.direction}|${needle}`;

    let startOffset = 0;
    if (input.cursor) {
      this.pruneCaches();
      const saved = this.cursors.get(input.cursor);
      if (!saved || saved.queryKey !== queryKey || saved.sessionId !== session.sessionId) {
        throw new Error("Directory listing cursor expired or mismatched query; please refresh");
      }
      startOffset = saved.offset;
    }

    let cached = input.bypassCache && !input.cursor ? undefined : this.listingCache.get(queryKey);
    if (!cached || cached.expiresAtMs <= Date.now()) {
      const rawNames = await readdir(targetDir);
      const rawItems: RawListedItem[] = [];
      for (const name of rawNames) {
        if (!input.hidden && name.startsWith(".")) continue;
        if (needle && !name.toLowerCase().includes(needle)) continue;
        const childPath = join(targetDir, name);
        if (this.roots.isExcludedInternalPath(childPath, name)) continue;
        const childStat = await statOptional(childPath).catch(() => null);
        if (!childStat) continue;
        const kind = entryKindFromStats(childStat);
        let linkTargetKind: LinkTargetKind | undefined;
        if (kind === "link") {
          try {
            const resolved = await realpath(childPath);
            if (this.roots.isExcludedInternalPath(resolved) || !this.roots.findAuthorizingRoot(session, resolved)) {
              linkTargetKind = "outside";
            } else {
              const targetStat = await stat(resolved);
              linkTargetKind = targetStat.isDirectory() ? "directory" : targetStat.isFile() ? "file" : "other";
            }
          } catch (error) {
            linkTargetKind = (error as NodeJS.ErrnoException)?.code === "ELOOP" ? "loop" : "broken";
          }
        }
        rawItems.push({ name, fullPath: childPath, kind, linkTargetKind, st: childStat });
      }

      const dirRank = (item: RawListedItem): number =>
        item.kind === "directory" || (item.kind === "link" && item.linkTargetKind === "directory") ? 0 : 1;
      const mul = input.direction === "desc" ? -1 : 1;
      rawItems.sort((a, b) => {
        const rankDiff = dirRank(a) - dirRank(b);
        if (rankDiff !== 0) return rankDiff;
        if (input.sort === "modified") {
          const diff = Number(a.st.mtimeNs - b.st.mtimeNs);
          return diff !== 0 ? diff * mul : a.name.localeCompare(b.name);
        }
        if (input.sort === "size") {
          const sizeA = a.st.isFile() ? Number(a.st.size) : 0;
          const sizeB = b.st.isFile() ? Number(b.st.size) : 0;
          const diff = sizeA - sizeB;
          return diff !== 0 ? diff * mul : a.name.localeCompare(b.name);
        }
        return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" }) * mul;
      });

      this.evictListingCacheIfNeeded();
      cached = {
        queryKey,
        sessionId: session.sessionId,
        dir: targetDir,
        revision,
        items: rawItems,
        expiresAtMs: Date.now() + 60_000,
      };
      this.listingCache.set(queryKey, cached);
    }

    const slice = cached.items.slice(startOffset, startOffset + input.limit);
    const pageItems: FileEntry[] = [];
    for (const item of slice) {
      const freshStat = await statOptional(item.fullPath).catch(() => null);
      if (!freshStat) continue;
      pageItems.push(await this.buildEntry(session, authorizingRoot.rootId, item.fullPath, freshStat));
    }

    let nextCursor: string | null = null;
    if (startOffset + input.limit < cached.items.length) {
      if (this.cursors.size >= MAX_CURSORS) {
        const firstKey = this.cursors.keys().next().value;
        if (firstKey) this.cursors.delete(firstKey);
      }
      const token = randomCap().slice(0, 32);
      this.cursors.set(token, {
        queryKey,
        sessionId: session.sessionId,
        dir: targetDir,
        offset: startOffset + input.limit,
        revision,
        expiresAtMs: Date.now() + 5 * 60 * 1000,
      });
      nextCursor = token;
    }

    return {
      directory,
      items: pageItems,
      nextCursor,
      totalVisible: cached.items.length,
      revision,
    };
  }

  async statEntry(sessionId: string, entryCap: string): Promise<{
    entry: FileEntry;
    workspaceRelativePath: string | null;
    canOpenInPaseo: boolean;
    canPreview: boolean;
    canWrite: boolean;
    linkTargetDisplay: string | null;
    grantTargetDir: string | null;
  }> {
    const { session, handle, root } = this.roots.requireHandle(sessionId, entryCap);
    await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: true });
    const st = await lstat(handle.lexicalPath, { bigint: true });
    const entry = await this.buildEntry(session, root.rootId, handle.lexicalPath, st);
    const wsRel = this.roots.workspaceRelativePath(session, handle.isSymlink ? handle.lexicalPath : handle.canonicalPath);
    let linkTargetDisplay: string | null = null;
    let grantTargetDir: string | null = null;

    if (st.isSymbolicLink()) {
      linkTargetDisplay = await readlink(handle.lexicalPath).catch(() => null);
      if (entry.linkTargetKind === "outside") {
        const canonicalTarget = await realpath(handle.lexicalPath).catch(() => null);
        if (canonicalTarget && !this.roots.isExcludedInternalPath(canonicalTarget)) {
          const targetStat = await stat(canonicalTarget).catch(() => null);
          if (targetStat?.isDirectory()) {
            grantTargetDir = canonicalTarget;
          } else if (targetStat?.isFile()) {
            const parent = dirname(canonicalTarget);
            if (!this.roots.isExcludedInternalPath(parent)) grantTargetDir = parent;
          }
        }
      }
    }

    const isRegular = st.isFile() || (st.isSymbolicLink() && entry.linkTargetKind === "file");
    return {
      entry,
      workspaceRelativePath: wsRel,
      canOpenInPaseo: Boolean(isRegular && wsRel !== null && wsRel !== "."),
      canPreview: isRegular,
      canWrite: this.roots.hasWriteAccess(session, dirname(handle.lexicalPath)),
      linkTargetDisplay,
      grantTargetDir,
    };
  }

  async previewEntry(sessionId: string, entryCap: string): Promise<{
    mode: "text" | "hex" | "unsupported";
    content: string;
    truncated: boolean;
    bytesRead: number;
    totalSize: number;
    revision: string;
    reason?: string;
  }> {
    const { session, handle } = this.roots.requireHandle(sessionId, entryCap);
    await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: true });
    const st = await lstat(handle.lexicalPath, { bigint: true });

    let openPath = handle.lexicalPath;
    if (st.isSymbolicLink()) {
      const target = await realpath(handle.lexicalPath).catch(() => null);
      if (!target || this.roots.isExcludedInternalPath(target) || !this.roots.findAuthorizingRoot(session, target)) {
        return {
          mode: "unsupported",
          content: "",
          truncated: false,
          bytesRead: 0,
          totalSize: 0,
          revision: formatRevision(st),
          reason: "Symbolic link target is outside authorized roots",
        };
      }
      const targetStat = await statOptional(target);
      if (!targetStat || !targetStat.isFile()) {
        return {
          mode: "unsupported",
          content: "",
          truncated: false,
          bytesRead: 0,
          totalSize: 0,
          revision: formatRevision(targetStat ?? st),
          reason: "Preview is only supported for regular files",
        };
      }
      openPath = target;
    } else if (!st.isFile()) {
      return {
        mode: "unsupported",
        content: "",
        truncated: false,
        bytesRead: 0,
        totalSize: 0,
        revision: formatRevision(st),
        reason: "Preview is only supported for regular files",
      };
    }

    const { fd, fdStat } = await this.roots.openFileConfinedNoFollow(session, openPath);
    try {
      const totalSize = Number(fdStat.size);
      const maxBytes = this.getHostSettings().previewMaxBytes;
      const toRead = Math.min(totalSize, maxBytes);
      const buf = Buffer.allocUnsafe(toRead);
      let bytesRead = 0;
      while (bytesRead < toRead) {
        const res = await fd.read(buf, bytesRead, toRead - bytesRead, bytesRead);
        if (res.bytesRead === 0) break;
        bytesRead += res.bytesRead;
      }
      const slice = buf.subarray(0, bytesRead);
      const truncated = totalSize > bytesRead;
      if (detectBinaryBuffer(slice)) {
        const hexSample = slice.subarray(0, Math.min(slice.byteLength, 2048));
        return {
          mode: "hex",
          content: formatHexDump(hexSample),
          truncated: totalSize > hexSample.byteLength,
          bytesRead: hexSample.byteLength,
          totalSize,
          revision: formatRevision(fdStat),
        };
      }
      return {
        mode: "text",
        content: slice.toString("utf8"),
        truncated,
        bytesRead,
        totalSize,
        revision: formatRevision(fdStat),
      };
    } finally {
      await fd.close().catch(() => {});
    }
  }

  async createEntry(input: {
    session: string;
    parent: string;
    kind: "file" | "directory";
    name: string;
    op: string;
  }): Promise<OperationReceipt> {
    validateOsSegmentName(input.name);
    if (this.roots.isExcludedInternalPath(input.name, input.name)) {
      return {
        op: input.op,
        status: "conflict",
        conflict: { code: "protected_path", message: "Reserved internal filename cannot be created" },
        committedAt: new Date().toISOString(),
      };
    }
    const { session, handle, root } = this.roots.requireHandle(input.session, input.parent);
    await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath);
    const parentDir = await realpath(handle.lexicalPath);
    if (!this.roots.hasWriteAccess(session, parentDir)) {
      return {
        op: input.op,
        status: "conflict",
        conflict: {
          code: "boundary_denied",
          message: "Current root is read-only; grant write access before creating entries",
        },
        committedAt: new Date().toISOString(),
      };
    }

    const receipt = await this.journal.executeIdempotent(
      input.op,
      "entry.create",
      { parentDir, kind: input.kind, name: input.name },
      async (updateEvidence) =>
        this.targetMutex.run(`entry:${parentDir}:${input.name}`, async () => {
          // Re-verify ancestor confinement, root identity, and write authority INSIDE the lock right before creation!
          const { root: liveRoot, ancestorIdentities } = await this.roots.assertConfinedNoSymlinkAncestors(
            session,
            parentDir,
          );
          if (!this.roots.hasWriteAccess(session, parentDir)) {
            return {
              op: input.op,
              status: "conflict",
              conflict: {
                code: "boundary_denied",
                message: "Write access to parent directory was revoked before create",
              },
              committedAt: new Date().toISOString(),
            };
          }

          const targetPath = join(parentDir, input.name);
          const existing = await statOptional(targetPath);
          if (existing) {
            return {
              op: input.op,
              status: "conflict",
              conflict: {
                code: "exists",
                message: `Entry already exists: ${input.name}`,
                existingEntry: await this.buildEntry(session, liveRoot.rootId, targetPath, existing),
              },
              committedAt: new Date().toISOString(),
            };
          }

          await updateEvidence({
            phase: "publishing",
            targetPath,
            priorTargetRev: null,
          });

          try {
            if (input.kind === "directory") {
              await mkdir(targetPath, { recursive: false });
              await this.roots.verifyAncestorChainUnchanged(liveRoot, ancestorIdentities);
            } else {
              const fd = await open(targetPath, "wx", 0o666);
              try {
                await this.roots.verifyOpenedFdConfinement(session, fd, targetPath, liveRoot, ancestorIdentities);
              } finally {
                await fd.close().catch(() => {});
              }
            }
          } catch (error) {
            if ((error as NodeJS.ErrnoException)?.code === "EEXIST") {
              const raced = await statOptional(targetPath);
              return {
                op: input.op,
                status: "conflict",
                conflict: {
                  code: "exists",
                  message: `Entry already exists: ${input.name}`,
                  existingEntry: raced ? await this.buildEntry(session, liveRoot.rootId, targetPath, raced) : undefined,
                },
                committedAt: new Date().toISOString(),
              };
            }
            throw error;
          }

          const created = await this.buildEntry(session, liveRoot.rootId, targetPath);
          return {
            op: input.op,
            status: "committed",
            entry: created,
            committedAt: new Date().toISOString(),
          };
        }),
    );

    if (receipt.status === "committed" && receipt.entry) {
      const targetPath = join(parentDir, input.name);
      const st = await statOptional(targetPath);
      if (st) {
        return { ...receipt, entry: await this.buildEntry(session, root.rootId, targetPath, st) };
      }
    }
    return receipt;
  }

  async renameEntry(input: {
    session: string;
    entry: string;
    expectedRev: string;
    name: string;
    op: string;
  }): Promise<OperationReceipt> {
    validateOsSegmentName(input.name);
    if (this.roots.isExcludedInternalPath(input.name, input.name)) {
      return {
        op: input.op,
        status: "conflict",
        conflict: { code: "protected_path", message: "Reserved internal filename cannot be used" },
        committedAt: new Date().toISOString(),
      };
    }
    const { session, handle, root } = this.roots.requireHandle(input.session, input.entry);
    await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: true });
    const sourcePath = handle.lexicalPath;
    const parentDir = dirname(sourcePath);

    if (this.roots.isProtectedFromDestruction(session, handle.canonicalPath)) {
      return {
        op: input.op,
        status: "conflict",
        conflict: { code: "protected_path", message: "Protected root or ancestor directory cannot be renamed" },
        committedAt: new Date().toISOString(),
      };
    }
    if (!this.roots.hasWriteAccess(session, parentDir)) {
      return {
        op: input.op,
        status: "conflict",
        conflict: { code: "boundary_denied", message: "Parent directory is read-only" },
        committedAt: new Date().toISOString(),
      };
    }

    return this.journal.executeIdempotent(
      input.op,
      "entry.rename",
      { sourcePath, expectedRev: input.expectedRev, name: input.name },
      async (updateEvidence) =>
        this.targetMutex.run(`dir:${parentDir}`, async () => {
          // Re-verify confinement, root identity, protection, and write access INSIDE the lock!
          await this.roots.assertConfinedNoSymlinkAncestors(session, sourcePath, { allowFinalSymlink: true });
          if (this.roots.isProtectedFromDestruction(session, handle.canonicalPath)) {
            return {
              op: input.op,
              status: "conflict",
              conflict: { code: "protected_path", message: "Protected root or ancestor directory cannot be renamed" },
              committedAt: new Date().toISOString(),
            };
          }
          if (!this.roots.hasWriteAccess(session, parentDir)) {
            return {
              op: input.op,
              status: "conflict",
              conflict: { code: "boundary_denied", message: "Parent directory write access was revoked" },
              committedAt: new Date().toISOString(),
            };
          }

          const srcStat = await statOptional(sourcePath);
          if (!srcStat) {
            return {
              op: input.op,
              status: "conflict",
              conflict: { code: "not_found", message: "Source entry no longer exists" },
              committedAt: new Date().toISOString(),
            };
          }
          if (formatRevision(srcStat) !== input.expectedRev) {
            return {
              op: input.op,
              status: "conflict",
              conflict: {
                code: "revision_mismatch",
                message: "Entry changed on disk since it was last listed",
                existingEntry: await this.buildEntry(session, root.rootId, sourcePath, srcStat),
              },
              committedAt: new Date().toISOString(),
            };
          }

          const destPath = join(parentDir, input.name);
          let cleanupWarning: string | undefined;
          if (destPath !== sourcePath) {
            const existing = await statOptional(destPath);
            const isCaseOnlySameObject = existing !== null && isSameFilesystemObject(srcStat, existing);
            if (existing && !isCaseOnlySameObject) {
              return {
                op: input.op,
                status: "conflict",
                conflict: {
                  code: "exists",
                  message: `Destination already exists: ${input.name}`,
                  existingEntry: await this.buildEntry(session, root.rootId, destPath, existing),
                },
                committedAt: new Date().toISOString(),
              };
            }
            await updateEvidence({
              phase: "publishing",
              targetPath: destPath,
              priorTargetRev: isCaseOnlySameObject ? formatRevision(existing!) : null,
              stageIdentity: { dev: String(srcStat.dev), ino: String(srcStat.ino) },
            });

            if (isCaseOnlySameObject) {
              await rename(sourcePath, destPath);
            } else if (!srcStat.isDirectory()) {
              try {
                const pub = await publishFileNoReplace(sourcePath, destPath, {
                  removeSource: true,
                  mode: Number(srcStat.mode) & 0o777,
                });
                if (!pub.sourceRemoved && pub.sourceCleanupError) {
                  cleanupWarning = `Renamed destination created, but original entry could not be unlinked: ${pub.sourceCleanupError}`;
                }
              } catch (error) {
                const code = (error as NodeJS.ErrnoException)?.code;
                if (code === "EEXIST") {
                  const raced = await statOptional(destPath);
                  return {
                    op: input.op,
                    status: "conflict",
                    conflict: {
                      code: "exists",
                      message: `Destination already exists: ${input.name}`,
                      existingEntry: raced ? await this.buildEntry(session, root.rootId, destPath, raced) : undefined,
                    },
                    committedAt: new Date().toISOString(),
                  };
                }
                if (code === "EOPNOTSUPP" || code === "ENOTSUP") {
                  return {
                    op: input.op,
                    status: "conflict",
                    conflict: {
                      code: "unsupported",
                      message: error instanceof Error ? error.message : "Filesystem does not support atomic no-replace rename",
                    },
                    committedAt: new Date().toISOString(),
                  };
                }
                throw error;
              }
            } else {
              // Directory no-replace rename via OS-atomic mkdir + child move (NEVER overwrites a competing empty dir!).
              try {
                const pub = await publishDirectoryNoReplace(sourcePath, destPath, { expectedSrcStat: srcStat });
                if (!pub.sourceRemoved && pub.sourceCleanupError) {
                  cleanupWarning = `Renamed directory created, but original directory was not fully cleared: ${pub.sourceCleanupError}`;
                }
              } catch (error) {
                const code = (error as NodeJS.ErrnoException)?.code;
                if (code === "EEXIST") {
                  const raced = await statOptional(destPath);
                  return {
                    op: input.op,
                    status: "conflict",
                    conflict: {
                      code: "exists",
                      message: `Destination already exists: ${input.name}`,
                      existingEntry: raced ? await this.buildEntry(session, root.rootId, destPath, raced) : undefined,
                    },
                    committedAt: new Date().toISOString(),
                  };
                }
                throw error;
              }
            }
          }
          const entry = await this.buildEntry(session, root.rootId, destPath);
          return {
            op: input.op,
            status: "committed",
            entry,
            ...(cleanupWarning ? { message: cleanupWarning } : {}),
            committedAt: new Date().toISOString(),
          };
        }),
      { targetPath: join(parentDir, input.name), phase: "staging" },
    );
  }

  async resolveDestinationForPolicy(input: {
    session: SessionRecord;
    destRootId: string;
    destDir: string;
    desiredName: string;
    sourceStat: BigIntStats;
    policy: ConflictPolicy;
  }): Promise<
    | {
        action: "proceed";
        destPath: string;
        replaceExisting: boolean;
        existingCanonical?: string;
        existingIdentity?: ObjectIdentity;
        existingRev?: string;
      }
    | { action: "skip" }
    | { action: "conflict"; conflict: MutationConflict }
  > {
    const baseTarget = join(input.destDir, input.desiredName);
    const existing = await statOptional(baseTarget);
    if (!existing) {
      return { action: "proceed", destPath: baseTarget, replaceExisting: false };
    }
    if (isSameFilesystemObject(input.sourceStat, existing)) {
      if (input.policy === "keepBoth") {
        // Copying onto self with keepBoth allocates a fresh copy name cleanly.
      } else if (input.policy === "skip") {
        return { action: "skip" };
      } else {
        return {
          action: "conflict",
          conflict: {
            code: "exists",
            message: `Source and destination refer to the same file or directory: ${input.desiredName}`,
            existingEntry: await this.buildEntry(input.session, input.destRootId, baseTarget, existing),
          },
        };
      }
    }
    if (input.policy === "skip") {
      return { action: "skip" };
    }
    if (input.policy === "fail") {
      return {
        action: "conflict",
        conflict: {
          code: "exists",
          message: `Destination already exists: ${input.desiredName}`,
          existingEntry: await this.buildEntry(input.session, input.destRootId, baseTarget, existing),
        },
      };
    }
    if (input.policy === "keepBoth") {
      for (let attempt = 1; attempt <= 500; attempt += 1) {
        const candidateName = buildKeepBothName(input.desiredName, attempt);
        const candidatePath = join(input.destDir, candidateName);
        if (!(await statOptional(candidatePath))) {
          return { action: "proceed", destPath: candidatePath, replaceExisting: false };
        }
      }
      return {
        action: "conflict",
        conflict: { code: "exists", message: `Unable to allocate unique copy name for ${input.desiredName}` },
      };
    }

    // policy === "replace": verify protection and effective write access on the EXACT existing destination!
    const existingCanonical = existing.isSymbolicLink() ? resolve(baseTarget) : await realpath(baseTarget);
    if (this.roots.isProtectedFromDestruction(input.session, existingCanonical)) {
      return {
        action: "conflict",
        conflict: {
          code: "protected_path",
          message: `Protected workspace or authorized root cannot be replaced: ${input.desiredName}`,
          existingEntry: await this.buildEntry(input.session, input.destRootId, baseTarget, existing),
        },
      };
    }
    if (!this.roots.hasWriteAccess(input.session, existingCanonical)) {
      return {
        action: "conflict",
        conflict: {
          code: "boundary_denied",
          message: `Destination is restricted to read-only access and cannot be replaced: ${input.desiredName}`,
          existingEntry: await this.buildEntry(input.session, input.destRootId, baseTarget, existing),
        },
      };
    }

    // Never merge file <-> directory or wipe non-empty directory.
    const existingKind = entryKindFromStats(existing);
    const sourceKind = entryKindFromStats(input.sourceStat);
    if (existingKind !== sourceKind) {
      return {
        action: "conflict",
        conflict: {
          code: "type_mismatch",
          message: `Cannot replace ${existingKind} with ${sourceKind}: ${input.desiredName}`,
          existingEntry: await this.buildEntry(input.session, input.destRootId, baseTarget, existing),
        },
      };
    }
    if (existing.isDirectory()) {
      const children = await readdir(baseTarget);
      if (children.length > 0) {
        return {
          action: "conflict",
          conflict: {
            code: "type_mismatch",
            message: `Refusing to silently replace non-empty directory: ${input.desiredName}`,
            existingEntry: await this.buildEntry(input.session, input.destRootId, baseTarget, existing),
          },
        };
      }
    }
    return {
      action: "proceed",
      destPath: baseTarget,
      replaceExisting: true,
      existingCanonical,
      existingIdentity: { dev: String(existing.dev), ino: String(existing.ino) },
      existingRev: formatRevision(existing),
    };
  }

  /**
   * Copies a file or directory tree into a fresh destination path safely:
   * - Never follows symlinks or crosses mount boundaries (`st.dev !== rootDev` or Linux nested bind-mounts on dirs OR files).
   * - Excludes FilePort private plugin data & staging artifacts, with an optional narrow `allowSourcePrefix`
   *   exclusively for verified trash restore payloads.
   * - Records a full `CopiedTreeManifest` (directory membership, object identities, revisions, sizes, modes) so
   *   cross-volume move/trash can verify BOTH source AND destination and NEVER delete uncopied descendants!
   * - Preserves directory and file permissions fail-closed (no swallowed chmod failures).
   */
  async copyTreeSafe(input: {
    sourcePath: string;
    destPath: string;
    maxDepth: number;
    maxEntries: number;
    counter: { count: number };
    shouldCancel: () => boolean;
    strictComplete?: boolean;
    /** Narrowly exempts a verified trash payload root prefix while still rejecting internal staging/meta files. */
    allowSourcePrefix?: string;
    /** Keep the top-level copied directory at 0o700 so publishDirectoryNoReplace can move children before applying final mode. */
    deferRootDirMode?: boolean;
  }): Promise<{ skippedCount: number; skippedReasons: string[]; manifest: CopiedTreeManifest }> {
    if (input.shouldCancel()) throw new Error("Operation cancelled");
    const srcStat = await lstat(input.sourcePath, { bigint: true });
    if (srcStat.isSymbolicLink()) {
      throw new Error(`Refusing to follow symbolic link during copy: ${basename(input.sourcePath)}`);
    }
    if (srcStat.isDirectory() && isPathWithin(input.sourcePath, input.destPath)) {
      throw new Error("Cannot copy a directory into itself");
    }

    const rootDev = srcStat.dev;
    const linuxMounts = await readLinuxMountpoints({ required: Boolean(input.strictComplete) });
    const resolvedRoot = resolve(input.sourcePath);
    const allowedPrefix = input.allowSourcePrefix ? resolve(input.allowSourcePrefix) : null;
    let skippedCount = 0;
    const skippedReasons: string[] = [];
    const directories: CopiedDirRecord[] = [];
    const files: CopiedFileRecord[] = [];

    const recordSkip = (reason: string) => {
      skippedCount += 1;
      if (skippedReasons.length < 10 && !skippedReasons.includes(reason)) {
        skippedReasons.push(reason);
      }
    };

    const isExcludedForCopy = (candidatePath: string): boolean => {
      const name = basename(candidatePath);
      if (isInternalArtifactName(name)) return true;
      const resolved = resolve(candidatePath);
      if (allowedPrefix && isPathWithin(allowedPrefix, resolved)) {
        return false;
      }
      return this.roots.isExcludedInternalPath(resolved, name);
    };

    const walk = async (src: string, dst: string, relPath: string, depth: number): Promise<boolean> => {
      if (input.shouldCancel()) throw new Error("Operation cancelled");
      if (depth > input.maxDepth) throw new Error(`Copy exceeded maximum path depth (${input.maxDepth})`);
      if (isExcludedForCopy(src)) {
        if (input.strictComplete) {
          throw new Error("Cannot move directory containing FilePort private plugin data");
        }
        recordSkip(`excluded:${basename(src)}`);
        return false;
      }
      const st = await lstat(src, { bigint: true });
      if (st.isSymbolicLink()) {
        if (input.strictComplete) {
          throw new Error(`Cross-volume move cannot transfer symbolic link safely: ${basename(src)}`);
        }
        recordSkip(`symlink:${basename(src)}`);
        return false;
      }
      const resolvedSrc = resolve(src);
      const isNestedMount =
        st.dev !== rootDev || (resolvedSrc !== resolvedRoot && linuxMounts.has(resolvedSrc));
      if (isNestedMount) {
        if (input.strictComplete) {
          throw new Error(`Cross-volume move cannot cross nested mountpoint: ${basename(src)}`);
        }
        recordSkip(`mountpoint:${basename(src)}`);
        return false;
      }
      input.counter.count += 1;
      if (input.counter.count > input.maxEntries) {
        throw new Error(`Copy exceeded maximum entry budget (${input.maxEntries})`);
      }
      if (st.isDirectory()) {
        const dirMode = Number(st.mode) & 0o777;
        await mkdir(dst, { recursive: false, mode: 0o700 });
        const dirRecord: CopiedDirRecord = {
          relativePath: relPath,
          sourcePath: src,
          sourceDev: st.dev,
          sourceIno: st.ino,
          mode: dirMode,
          copiedChildNames: [],
        };
        directories.push(dirRecord);

        const children = await readdir(src);
        for (const child of children) {
          const childRel = relPath ? join(relPath, child) : child;
          const copiedChild = await walk(join(src, child), join(dst, child), childRel, depth + 1);
          if (copiedChild) {
            dirRecord.copiedChildNames.push(child);
          }
        }
        if (process.platform !== "win32" && !(depth === 0 && input.deferRootDirMode)) {
          await chmod(dst, dirMode);
          const postDirStat = await lstat(dst);
          if ((postDirStat.mode & 0o777) !== dirMode) {
            throw new Error(`Failed to preserve directory permissions on ${basename(dst)}`);
          }
        }
        return true;
      }
      if (st.isFile()) {
        const fileMode = Number(st.mode) & 0o777;
        const copied = await copySingleFileAtomic(src, dst, fileMode, {
          allowReplace: false,
          expectedSrcStat: st,
        });
        files.push({
          relativePath: relPath,
          sourcePath: src,
          sourceDev: st.dev,
          sourceIno: st.ino,
          sourceRevision: copied.sourcePostRev,
          destSize: copied.size,
          mode: fileMode,
        });
        return true;
      }
      if (input.strictComplete) {
        throw new Error(`Cross-volume move cannot transfer special filesystem entry: ${basename(src)}`);
      }
      recordSkip(`special:${basename(src)}`);
      return false;
    };

    await walk(input.sourcePath, input.destPath, "", 0);
    return {
      skippedCount,
      skippedReasons,
      manifest: {
        rootKind: srcStat.isDirectory() ? "directory" : "file",
        rootSourcePath: input.sourcePath,
        rootSourceDev: rootDev,
        rootDirMode: srcStat.isDirectory() ? Number(srcStat.mode) & 0o777 : undefined,
        directories,
        files,
      },
    };
  }

  private evictListingCacheIfNeeded(): void {
    const now = Date.now();
    for (const [k, v] of this.listingCache) {
      if (v.expiresAtMs <= now) this.listingCache.delete(k);
    }
    while (this.listingCache.size >= MAX_LISTING_CACHE) {
      const oldest = this.listingCache.keys().next().value;
      if (!oldest) break;
      this.listingCache.delete(oldest);
    }
  }

  private pruneCaches(): void {
    const now = Date.now();
    for (const [key, value] of this.cursors) {
      if (value.expiresAtMs <= now) this.cursors.delete(key);
    }
  }
}

/**
 * Verifies BEFORE publishing that EVERY copied directory kept its exact `(dev, ino)` and exact
 * child-name membership (no uncopied files appeared in nested directories!) AND EVERY copied
 * file kept its exact `(dev, ino)`, revision, and size.
 */
export async function verifyCopiedTreeManifestOnSource(manifest: CopiedTreeManifest): Promise<void> {
  for (const dir of manifest.directories) {
    const st = await statOptional(dir.sourcePath);
    if (!st || st.isSymbolicLink() || !st.isDirectory() || st.dev !== dir.sourceDev || st.ino !== dir.sourceIno) {
      throw new Error(`Source directory changed concurrently during cross-volume move: ${basename(dir.sourcePath)}`);
    }
    const currentNames = await readdir(dir.sourcePath);
    const copiedSet = new Set(dir.copiedChildNames);
    for (const name of currentNames) {
      if (!copiedSet.has(name)) {
        throw new Error(
          `Uncopied descendant appeared in source directory during cross-volume move: ${join(dir.relativePath || ".", name)}`,
        );
      }
    }
    if (currentNames.length !== copiedSet.size) {
      throw new Error(`Source directory membership changed during cross-volume move: ${basename(dir.sourcePath)}`);
    }
  }
  for (const file of manifest.files) {
    const st = await statOptional(file.sourcePath);
    if (
      !st ||
      st.isSymbolicLink() ||
      !st.isFile() ||
      st.dev !== file.sourceDev ||
      st.ino !== file.sourceIno ||
      formatRevision(st) !== file.sourceRevision ||
      Number(st.size) !== file.destSize
    ) {
      throw new Error(`Descendant source file changed concurrently during cross-volume move: ${basename(file.sourcePath)}`);
    }
  }
}

/**
 * Verifies AFTER publishing and BEFORE deleting source that EVERY directory and regular file in
 * `manifest` is present at `publishedRootPath` with matching type and byte size.
 */
export async function verifyPublishedTreeManifestOnDestination(
  manifest: CopiedTreeManifest,
  publishedRootPath: string,
): Promise<void> {
  for (const dir of manifest.directories) {
    const dstPath = dir.relativePath ? join(publishedRootPath, dir.relativePath) : publishedRootPath;
    const st = await statOptional(dstPath);
    if (!st || st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`Published destination directory missing during verification: ${dir.relativePath || basename(publishedRootPath)}`);
    }
  }
  for (const file of manifest.files) {
    const dstPath = file.relativePath ? join(publishedRootPath, file.relativePath) : publishedRootPath;
    const st = await statOptional(dstPath);
    if (!st || st.isSymbolicLink() || !st.isFile() || Number(st.size) !== file.destSize) {
      throw new Error(`Published destination file verification failed: ${file.relativePath || basename(publishedRootPath)}`);
    }
  }
}

/**
 * Manifest-driven bottom-up source remover for cross-volume moves/trash:
 * - NEVER enumerates and deletes arbitrary entries!
 * - Unlinks ONLY files in `manifest.files` whose current `(dev, ino, revision, size)` STILL match the copied snapshot.
 * - Removes ONLY directories in `manifest.directories` (deepest first) whose `(dev, ino)` still match AND that are completely empty.
 * - Preserves every unexpected, newly-added, or modified descendant untouched and returns them in `preservedPaths`.
 */
export async function removeVerifiedManifestSource(
  manifest: CopiedTreeManifest,
  shouldAbort?: () => boolean,
): Promise<ManifestCleanupResult> {
  const preservedPaths: string[] = [];
  const errors: string[] = [];
  const linuxMounts = await readLinuxMountpoints({ required: true });
  const rootResolved = resolve(manifest.rootSourcePath);

  for (const file of manifest.files) {
    if (shouldAbort?.()) {
      errors.push("Cleanup aborted before all source files were removed");
      break;
    }
    const label = file.relativePath || basename(file.sourcePath);
    try {
      const st = await statOptional(file.sourcePath);
      if (!st) continue;
      const resolvedFile = resolve(file.sourcePath);
      if (resolvedFile !== rootResolved && linuxMounts.has(resolvedFile)) {
        preservedPaths.push(label);
        errors.push(`Refusing to unlink mounted file: ${label}`);
        continue;
      }
      if (
        st.isSymbolicLink() ||
        !st.isFile() ||
        st.dev !== file.sourceDev ||
        st.ino !== file.sourceIno ||
        formatRevision(st) !== file.sourceRevision ||
        Number(st.size) !== file.destSize
      ) {
        preservedPaths.push(label);
        continue;
      }
      await unlink(file.sourcePath);
    } catch (error) {
      preservedPaths.push(label);
      errors.push(`${label}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  for (let i = manifest.directories.length - 1; i >= 0; i -= 1) {
    if (shouldAbort?.()) {
      errors.push("Cleanup aborted before all source directories were removed");
      break;
    }
    const dir = manifest.directories[i];
    const label = dir.relativePath || basename(dir.sourcePath);
    try {
      const st = await statOptional(dir.sourcePath);
      if (!st) continue;
      const resolvedDir = resolve(dir.sourcePath);
      if (resolvedDir !== rootResolved && linuxMounts.has(resolvedDir)) {
        preservedPaths.push(label);
        errors.push(`Refusing to remove mounted directory: ${label}`);
        continue;
      }
      if (st.isSymbolicLink() || !st.isDirectory() || st.dev !== dir.sourceDev || st.ino !== dir.sourceIno) {
        preservedPaths.push(label);
        continue;
      }
      const remaining = await readdir(dir.sourcePath);
      if (remaining.length > 0) {
        for (const extra of remaining) {
          const extraLabel = dir.relativePath ? join(dir.relativePath, extra) : extra;
          if (!preservedPaths.includes(extraLabel)) {
            preservedPaths.push(extraLabel);
          }
        }
        continue;
      }
      await rmdir(dir.sourcePath);
    } catch (error) {
      preservedPaths.push(label);
      errors.push(`${label}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  return {
    fullyCleaned: preservedPaths.length === 0 && errors.length === 0,
    preservedPaths,
    errors,
  };
}

function unescapeMountinfoToken(token: string): string {
  return token.replace(/\\([0-7]{3})/g, (_m, oct: string) => String.fromCharCode(Number.parseInt(oct, 8)));
}

/**
 * Reads Linux `/proc/self/mountinfo` to detect nested bind-mounts (directories AND files) that share `st_dev`.
 * When `options.required === true` on Linux, fails closed if `/proc/self/mountinfo` cannot be read.
 */
export async function readLinuxMountpoints(options: { required?: boolean } = {}): Promise<Set<string>> {
  const result = new Set<string>();
  if (process.platform !== "linux") return result;
  try {
    const raw = await readFile("/proc/self/mountinfo", "utf8");
    for (const line of raw.split(/\r?\n/)) {
      if (!line.trim()) continue;
      const fields = line.split(" ");
      if (fields.length >= 5 && fields[4]) {
        result.add(resolve(unescapeMountinfoToken(fields[4])));
      }
    }
  } catch (error) {
    if (options.required) {
      throw new Error(
        `Cannot determine Linux mount boundaries (/proc/self/mountinfo unreadable): ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }
  return result;
}

/**
 * Unlinks `targetPath` ONLY if its current OS identity `(dev, ino)` still matches the object
 * created by this operation, guaranteeing a competing file is never deleted on error.
 */
export async function unlinkIfOwned(targetPath: string, expectedDev: bigint, expectedIno: bigint): Promise<void> {
  try {
    const current = await lstat(targetPath, { bigint: true });
    if (expectedIno !== 0n) {
      if (current.dev !== expectedDev || current.ino !== expectedIno) return;
    } else if (!isInternalArtifactName(basename(targetPath))) {
      return;
    }
    await unlink(targetPath);
  } catch {
    // Already removed or inaccessible.
  }
}

/**
 * Bottom-up safe tree removal for owned staging/trash directories that NEVER follows symlinks,
 * NEVER crosses `st_dev` mount boundaries, NEVER descends into Linux nested bind-mounts (files or dirs),
 * and fails closed on Linux if `/proc/self/mountinfo` cannot be read!
 */
export async function safeRemoveTree(
  rootPath: string,
  expectedDev?: bigint,
  shouldAbort?: () => boolean,
): Promise<void> {
  const rootStat = await statOptional(rootPath);
  if (!rootStat) return;
  const dev = expectedDev ?? rootStat.dev;
  const linuxMounts = await readLinuxMountpoints({ required: true });
  const rootResolved = resolve(rootPath);

  const removeNode = async (current: string, isRoot: boolean): Promise<void> => {
    if (shouldAbort?.()) throw new Error("Operation cancelled");
    const st = await statOptional(current);
    if (!st) return;
    if (st.dev !== dev) {
      throw new Error(`Refusing to delete across mountpoint boundary: ${basename(current)}`);
    }
    const resolvedCur = resolve(current);
    if (!isRoot && resolvedCur !== rootResolved && linuxMounts.has(resolvedCur)) {
      throw new Error(`Refusing to delete nested mountpoint: ${basename(current)}`);
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      await unlink(current);
      return;
    }
    const children = await readdir(current);
    for (const child of children) {
      await removeNode(join(current, child), false);
    }
    await rmdir(current);
  };

  await removeNode(rootPath, true);
}

/**
 * Publishes `srcPath` to `destPath` WITHOUT EVER overwriting any competing entry at `destPath`:
 * 1. Tries OS-atomic `link(srcPath, destPath)` -> throws `EEXIST` if destination exists, or `EXDEV` across volumes.
 *    If `options.removeSource !== false`, unlinks `srcPath` and explicitly reports any unlink failure instead of swallowing it!
 * 2. When hard links are unsupported on the same filesystem (`EPERM` / `ENOTSUP` / `ENOSYS`):
 *    - For regular files, uses OS-atomic `open(destPath, "wx", mode)` (NEVER falls back to racy `rename`!),
 *      copies & verifies source revision + permissions, and tracks source removal cleanly.
 *    - For symbolic links / special entries, throws `EOPNOTSUPP` instead of calling racy `rename`.
 */
export async function publishFileNoReplace(
  srcPath: string,
  destPath: string,
  options: { removeSource?: boolean; mode?: number } = {},
): Promise<PublishResult> {
  const removeSource = options.removeSource !== false;
  try {
    await link(srcPath, destPath);
    if (!removeSource) return { sourceRemoved: false };
    try {
      await unlink(srcPath);
      return { sourceRemoved: true };
    } catch (unlinkErr) {
      if ((unlinkErr as NodeJS.ErrnoException)?.code === "ENOENT") {
        return { sourceRemoved: true };
      }
      return {
        sourceRemoved: false,
        sourceCleanupError: unlinkErr instanceof Error ? unlinkErr.message : String(unlinkErr),
      };
    }
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    if (code === "EEXIST" || code === "EXDEV") throw error;
    if (code !== "EPERM" && code !== "ENOTSUP" && code !== "ENOSYS") throw error;
  }

  // Hard links unsupported on this filesystem: NEVER fall back to racy rename!
  const srcStat = await lstat(srcPath, { bigint: true });
  const destParentStat = await lstat(dirname(destPath), { bigint: true });
  if (srcStat.dev !== destParentStat.dev) {
    const exdev = new Error("Cross-device link not permitted") as NodeJS.ErrnoException;
    exdev.code = "EXDEV";
    throw exdev;
  }
  if (!srcStat.isFile()) {
    const err = new Error(
      `Filesystem does not support atomic no-replace publication for non-regular entry: ${basename(srcPath)}`,
    ) as NodeJS.ErrnoException;
    err.code = "EOPNOTSUPP";
    throw err;
  }

  const effectiveMode = typeof options.mode === "number" ? options.mode & 0o777 : Number(srcStat.mode) & 0o777;
  const readFlags = constants.O_RDONLY | (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
  const reader = await open(srcPath, readFlags);
  let writer: Awaited<ReturnType<typeof open>> | null = null;
  let destIdentity: { dev: bigint; ino: bigint } | null = null;
  try {
    const preReaderStat = await reader.stat({ bigint: true });
    if (!preReaderStat.isFile() || preReaderStat.dev !== srcStat.dev || preReaderStat.ino !== srcStat.ino) {
      throw new Error(`Source file changed before exclusive publication: ${basename(srcPath)}`);
    }
    const sourcePreRev = formatRevision(preReaderStat);

    // OS-atomic O_CREAT | O_EXCL (`wx`) — guaranteed never to overwrite any competing file!
    writer = await open(destPath, "wx", 0o600);
    const createdStat = await writer.stat({ bigint: true });
    destIdentity = { dev: createdStat.dev, ino: createdStat.ino };

    const buf = Buffer.allocUnsafe(64 * 1024);
    let offset = 0;
    while (true) {
      const { bytesRead } = await reader.read(buf, 0, buf.byteLength, offset);
      if (bytesRead === 0) break;
      let writtenTotal = 0;
      while (writtenTotal < bytesRead) {
        const res = await writer.write(buf, writtenTotal, bytesRead - writtenTotal, offset + writtenTotal);
        if (res.bytesWritten <= 0) throw new Error("Short write during exclusive no-replace publication");
        writtenTotal += res.bytesWritten;
      }
      offset += bytesRead;
    }

    const postReaderStat = await reader.stat({ bigint: true });
    if (formatRevision(postReaderStat) !== sourcePreRev || Number(postReaderStat.size) !== offset) {
      throw new Error(`Source file changed concurrently during exclusive publication: ${basename(srcPath)}`);
    }

    if (process.platform !== "win32") {
      await writer.chmod(effectiveMode);
      const postModeStat = await writer.stat();
      if ((postModeStat.mode & 0o777) !== effectiveMode) {
        throw new Error(`Failed to preserve permissions during exclusive publication of ${basename(destPath)}`);
      }
    }
    await writer.sync();
    await writer.close();
    writer = null;
    destIdentity = null;
  } catch (error) {
    if (writer) await writer.close().catch(() => {});
    if (destIdentity) {
      await unlinkIfOwned(destPath, destIdentity.dev, destIdentity.ino);
    }
    throw error;
  } finally {
    await reader.close().catch(() => {});
  }

  if (!removeSource) return { sourceRemoved: false };
  try {
    await unlink(srcPath);
    return { sourceRemoved: true };
  } catch (unlinkErr) {
    if ((unlinkErr as NodeJS.ErrnoException)?.code === "ENOENT") {
      return { sourceRemoved: true };
    }
    return {
      sourceRemoved: false,
      sourceCleanupError: unlinkErr instanceof Error ? unlinkErr.message : String(unlinkErr),
    };
  }
}

/**
 * Publishes directory `srcDir` into `destDir` WITHOUT EVER replacing an existing competing entry
 * (including a competing empty directory, which POSIX `rename` would silently clobber!):
 * - Throws `EXDEV` immediately if `srcDir` and `dirname(destDir)` are on different devices.
 * - Atomically claims `destDir` via `mkdir(destDir, { recursive: false, mode: 0o700 })` (`EEXIST` on any competitor!).
 * - Moves each direct child from `srcDir` into the newly-claimed empty `destDir`, restores `finalMode`,
 *   and removes `srcDir` via `rmdir` (never deleting concurrently-added children in `srcDir`!).
 */
export async function publishDirectoryNoReplace(
  srcDir: string,
  destDir: string,
  options: { finalMode?: number; expectedSrcStat?: BigIntStats } = {},
): Promise<PublishResult> {
  const srcStat = options.expectedSrcStat ?? (await lstat(srcDir, { bigint: true }));
  if (srcStat.isSymbolicLink() || !srcStat.isDirectory()) {
    throw new Error(`Source is not a regular directory: ${basename(srcDir)}`);
  }
  const destParentStat = await lstat(dirname(destDir), { bigint: true });
  if (srcStat.dev !== destParentStat.dev) {
    const exdev = new Error("Cross-device directory move") as NodeJS.ErrnoException;
    exdev.code = "EXDEV";
    throw exdev;
  }

  const targetMode = typeof options.finalMode === "number" ? options.finalMode & 0o777 : Number(srcStat.mode) & 0o777;
  // OS-atomic exclusive directory creation — fails with EEXIST if ANY file, symlink, or empty dir exists!
  await mkdir(destDir, { recursive: false, mode: 0o700 });

  const movedChildren: Array<{ name: string; isDir: boolean }> = [];
  const sourceCleanupErrors: string[] = [];

  try {
    const children = await readdir(srcDir);
    for (const child of children) {
      const srcChild = join(srcDir, child);
      const dstChild = join(destDir, child);
      const childStat = await lstat(srcChild, { bigint: true });
      if (childStat.isDirectory()) {
        // dstChild is inside our freshly claimed empty destDir.
        await rename(srcChild, dstChild);
        movedChildren.push({ name: child, isDir: true });
      } else {
        const pub = await publishFileNoReplace(srcChild, dstChild, {
          removeSource: true,
          mode: Number(childStat.mode) & 0o777,
        });
        if (!pub.sourceRemoved && pub.sourceCleanupError) {
          sourceCleanupErrors.push(`${child}: ${pub.sourceCleanupError}`);
        }
        movedChildren.push({ name: child, isDir: false });
      }
    }

    if (process.platform !== "win32") {
      await chmod(destDir, targetMode);
      const postModeStat = await lstat(destDir);
      if ((postModeStat.mode & 0o777) !== targetMode) {
        throw new Error(`Failed to preserve directory permissions on ${basename(destDir)}`);
      }
    }
  } catch (error) {
    // Roll back children we moved back into srcDir (without overwriting anything) and remove destDir if empty.
    for (let i = movedChildren.length - 1; i >= 0; i -= 1) {
      const item = movedChildren[i];
      const srcChild = join(srcDir, item.name);
      const dstChild = join(destDir, item.name);
      if (!(await statOptional(srcChild))) {
        if (item.isDir) {
          await rename(dstChild, srcChild).catch(() => {});
        } else {
          await publishFileNoReplace(dstChild, srcChild, { removeSource: true }).catch(() => {});
        }
      }
    }
    await rmdir(destDir).catch(() => {});
    throw error;
  }

  try {
    await rmdir(srcDir);
  } catch (rmdirErr) {
    if ((rmdirErr as NodeJS.ErrnoException)?.code !== "ENOENT") {
      sourceCleanupErrors.push(rmdirErr instanceof Error ? rmdirErr.message : String(rmdirErr));
    }
  }

  return sourceCleanupErrors.length === 0
    ? { sourceRemoved: true }
    : { sourceRemoved: false, sourceCleanupError: sourceCleanupErrors.join("; ") };
}

/**
 * Restores a displaced replace backup back to `destPath` WITHOUT EVER overwriting a new competing entry
 * that appeared at `destPath`. If rollback encounters a competing entry or fails, retains `backupPath` intact on disk!
 */
export async function rollbackBackupSafe(
  backupPath: string,
  destPath: string,
  expectedBackupIdentity?: ObjectIdentity,
): Promise<{ restored: boolean; retainedBackupPath?: string; reason?: string }> {
  const bakStat = await statOptional(backupPath);
  if (!bakStat) {
    return { restored: false, reason: "backup_missing" };
  }
  if (
    expectedBackupIdentity &&
    (String(bakStat.dev) !== expectedBackupIdentity.dev || String(bakStat.ino) !== expectedBackupIdentity.ino)
  ) {
    return { restored: false, retainedBackupPath: backupPath, reason: "backup_identity_mismatch" };
  }
  try {
    if (bakStat.isDirectory()) {
      await publishDirectoryNoReplace(backupPath, destPath, { expectedSrcStat: bakStat });
    } else {
      const pub = await publishFileNoReplace(backupPath, destPath, {
        removeSource: true,
        mode: Number(bakStat.mode) & 0o777,
      });
      if (!pub.sourceRemoved && pub.sourceCleanupError) {
        return { restored: true, retainedBackupPath: backupPath, reason: pub.sourceCleanupError };
      }
    }
    return { restored: true };
  } catch (error) {
    return {
      restored: false,
      retainedBackupPath: backupPath,
      reason: error instanceof Error ? error.message : String(error),
    };
  }
}

/**
 * Copies a single file to `destPath` safely via an exclusive same-directory temp file:
 * - Opens source with `O_NOFOLLOW` and verifies `(dev, ino)` & pre/post revision stability.
 * - Preserves exact permissions fail-closed (verifies mode on descriptor before publishing!).
 * - Publishes via OS-atomic no-replace (`publishFileNoReplace`) unless `allowReplace: true`.
 * - On error, unlinks the temp file ONLY if `(dev, ino)` matches our created file.
 */
export async function copySingleFileAtomic(
  srcPath: string,
  destPath: string,
  mode = 0o644,
  options: { allowReplace?: boolean; expectedSrcStat?: BigIntStats } = {},
): Promise<{ sourcePreRev: string; sourcePostRev: string; size: number }> {
  const effectiveMode = typeof mode === "number" ? mode & 0o777 : 0o644;
  const tmpPath = join(dirname(destPath), `.fileport-copy-${process.pid}-${randomCap().slice(0, 12)}`);
  const readFlags = constants.O_RDONLY | (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
  const reader = await open(srcPath, readFlags);
  let writer: Awaited<ReturnType<typeof open>> | null = null;
  let tmpIdentity: { dev: bigint; ino: bigint } | null = null;
  try {
    const preReaderStat = await reader.stat({ bigint: true });
    if (!preReaderStat.isFile()) {
      throw new Error(`Source is not a regular file: ${basename(srcPath)}`);
    }
    if (
      options.expectedSrcStat &&
      (preReaderStat.dev !== options.expectedSrcStat.dev || preReaderStat.ino !== options.expectedSrcStat.ino)
    ) {
      throw new Error(`Source file identity changed before copy: ${basename(srcPath)}`);
    }
    const sourcePreRev = formatRevision(preReaderStat);

    writer = await open(tmpPath, "wx", 0o600);
    const tmpStat = await writer.stat({ bigint: true });
    tmpIdentity = { dev: tmpStat.dev, ino: tmpStat.ino };

    const buf = Buffer.allocUnsafe(64 * 1024);
    let offset = 0;
    while (true) {
      const { bytesRead } = await reader.read(buf, 0, buf.byteLength, offset);
      if (bytesRead === 0) break;
      let writtenTotal = 0;
      while (writtenTotal < bytesRead) {
        const res = await writer.write(buf, writtenTotal, bytesRead - writtenTotal, offset + writtenTotal);
        if (res.bytesWritten <= 0) {
          throw new Error("Short write while copying file");
        }
        writtenTotal += res.bytesWritten;
      }
      offset += bytesRead;
    }

    const postReaderStat = await reader.stat({ bigint: true });
    const sourcePostRev = formatRevision(postReaderStat);
    if (sourcePostRev !== sourcePreRev || Number(postReaderStat.size) !== offset) {
      throw new Error(`Source file changed concurrently while copying: ${basename(srcPath)}`);
    }

    if (process.platform !== "win32") {
      await writer.chmod(effectiveMode);
      const postModeStat = await writer.stat();
      if ((postModeStat.mode & 0o777) !== effectiveMode) {
        throw new Error(
          `Failed to preserve file permissions on ${basename(destPath)} (expected ${effectiveMode.toString(8)}, got ${(postModeStat.mode & 0o777).toString(8)})`,
        );
      }
    }
    await writer.sync();
    await writer.close();
    writer = null;

    if (options.allowReplace) {
      await rename(tmpPath, destPath);
    } else {
      const pub = await publishFileNoReplace(tmpPath, destPath, { removeSource: true, mode: effectiveMode });
      if (!pub.sourceRemoved && tmpIdentity) {
        await unlinkIfOwned(tmpPath, tmpIdentity.dev, tmpIdentity.ino);
      }
    }
    tmpIdentity = null;
    return { sourcePreRev, sourcePostRev, size: offset };
  } catch (error) {
    if (writer) await writer.close().catch(() => {});
    if (tmpIdentity) {
      await unlinkIfOwned(tmpPath, tmpIdentity.dev, tmpIdentity.ino);
    }
    throw error;
  } finally {
    await reader.close().catch(() => {});
  }
}

function detectBinaryBuffer(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.byteLength, 8192);
  let suspicious = 0;
  for (let i = 0; i < sampleLen; i += 1) {
    const byte = buf[i];
    if (byte === 0) return true;
    if (byte < 0x09 || (byte > 0x0d && byte < 0x20)) suspicious += 1;
  }
  return sampleLen > 0 && suspicious / sampleLen > 0.15;
}

function formatHexDump(buf: Buffer): string {
  const lines: string[] = [];
  for (let offset = 0; offset < buf.byteLength; offset += 16) {
    const chunk = buf.subarray(offset, Math.min(offset + 16, buf.byteLength));
    const addr = offset.toString(16).padStart(8, "0");
    const hex = [...chunk].map((b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
    const ascii = [...chunk].map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${addr}  ${hex}  |${ascii}|`);
  }
  return lines.join("\n");
}
