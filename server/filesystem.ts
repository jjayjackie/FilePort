import { createHash } from "node:crypto";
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
import { basename, dirname, extname, isAbsolute, join, resolve } from "node:path";
import { isUnsafeWindowsNamespace } from "../shared/frames";
import {
  makeConflict,
  type ConflictPolicy,
  type DirectoryContext,
  type EntryKind,
  type FileEntry,
  type HostSettings,
  type LinkTargetKind,
  type MutationConflict,
  type OperationReceipt,
  type SortDirection,
  type SortField,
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
  sha256: string;
  destDev: bigint;
  destIno: bigint;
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
    // Preserve leading/trailing spaces in POSIX filesystem paths (never trim path strings).
    if (!isAbsolute(requestedPath) || isUnsafeWindowsNamespace(requestedPath)) {
      return { status: "boundary", reason: "Target path must be a valid absolute path" };
    }
    const abs = resolve(requestedPath);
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
          const targetPath = join(parentDir, input.name);
          if (
            !this.roots.hasWriteAccess(session, parentDir) ||
            !this.roots.hasWriteAccess(session, targetPath) ||
            this.roots.isBlockedByReadPolicyForCreate(targetPath, input.kind)
          ) {
            return {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({
                code: "boundary_denied",
                message: `Write access is denied or restricted by a read-only policy for ${input.name}`,
              }),
              committedAt: new Date().toISOString(),
            };
          }

          await updateEvidence({
            phase: "publishing",
            targetPath,
            priorTargetRev: null,
          });

          // Pin the verified parent directory handle AFTER journal write (zero intervening journal awaits!)
          // and on Linux anchor mkdir/open directly to `/proc/self/fd/<parentFd>/<name>`.
          const pinned = await this.roots.openPinnedDirectory(session, parentDir);
          try {
            if (
              !this.roots.hasWriteAccess(session, pinned.canonicalDir) ||
              !this.roots.hasWriteAccess(session, targetPath) ||
              this.roots.isBlockedByReadPolicyForCreate(targetPath, input.kind)
            ) {
              return {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "boundary_denied",
                  message: "Write access was revoked before create",
                }),
                committedAt: new Date().toISOString(),
              };
            }

            const pinnedTarget = pinned.childPath(input.name);
            const existing = await statOptional(pinnedTarget);
            if (existing) {
              return {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "exists",
                  message: `Entry already exists: ${input.name}`,
                  existingEntry: await this.buildEntry(session, pinned.root.rootId, targetPath, existing),
                }),
                committedAt: new Date().toISOString(),
              };
            }

            try {
              if (input.kind === "directory") {
                await mkdir(pinnedTarget, { recursive: false });
                await this.roots.verifyAncestorChainUnchanged(pinned.root, pinned.ancestorIdentities);
              } else {
                const createFlags =
                  constants.O_CREAT |
                  constants.O_EXCL |
                  constants.O_WRONLY |
                  (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
                const fd = await open(pinnedTarget, createFlags, 0o666);
                try {
                  await this.roots.verifyOpenedFdConfinement(
                    session,
                    fd,
                    targetPath,
                    pinned.root,
                    pinned.ancestorIdentities,
                  );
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
                  conflict: makeConflict({
                    code: "exists",
                    message: `Entry already exists: ${input.name}`,
                    existingEntry: raced ? await this.buildEntry(session, pinned.root.rootId, targetPath, raced) : undefined,
                  }),
                  committedAt: new Date().toISOString(),
                };
              }
              throw error;
            }

            const created = await this.buildEntry(session, pinned.root.rootId, targetPath);
            return {
              op: input.op,
              status: "committed",
              entry: created,
              committedAt: new Date().toISOString(),
            };
          } finally {
            await pinned.close();
          }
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
        conflict: makeConflict({
          code: "protected_path",
          message: "Protected root or ancestor directory cannot be renamed",
        }),
        committedAt: new Date().toISOString(),
      };
    }
    if (!this.roots.hasWriteAccess(session, parentDir)) {
      return {
        op: input.op,
        status: "conflict",
        conflict: makeConflict({ code: "boundary_denied", message: "Parent directory is read-only" }),
        committedAt: new Date().toISOString(),
      };
    }

    return this.journal.executeIdempotent(
      input.op,
      "entry.rename",
      { sourcePath, expectedRev: input.expectedRev, name: input.name },
      async (updateEvidence) =>
        this.targetMutex.run(`dir:${parentDir}`, async () => {
          // Re-verify confinement, root identity, protection, mountpoint safety, and write access INSIDE the lock!
          await this.roots.assertConfinedNoSymlinkAncestors(session, sourcePath, { allowFinalSymlink: true });
          if (this.roots.isProtectedFromDestruction(session, handle.canonicalPath)) {
            return {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({
                code: "protected_path",
                message: "Protected root or ancestor directory cannot be renamed",
              }),
              committedAt: new Date().toISOString(),
            };
          }
          if (!this.roots.hasWriteAccess(session, parentDir)) {
            return {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({ code: "boundary_denied", message: "Parent directory write access was revoked" }),
              committedAt: new Date().toISOString(),
            };
          }

          const srcStat = await statOptional(sourcePath);
          if (!srcStat) {
            return {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({ code: "not_found", message: "Source entry no longer exists" }),
              committedAt: new Date().toISOString(),
            };
          }
          if (!srcStat.isSymbolicLink()) {
            const mountCheck = await checkIsMountpoint(sourcePath);
            if (mountCheck.isMount) {
              return {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "protected_path",
                  message: `Mounted filesystem root or bind-mount cannot be renamed: ${basename(sourcePath)}`,
                }),
                committedAt: new Date().toISOString(),
              };
            }
          }
          if (formatRevision(srcStat) !== input.expectedRev) {
            return {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({
                code: "revision_mismatch",
                message: "Entry changed on disk since it was last listed",
                existingEntry: await this.buildEntry(session, root.rootId, sourcePath, srcStat),
              }),
              committedAt: new Date().toISOString(),
            };
          }

          const destPath = join(parentDir, input.name);
          const proposedKind = srcStat.isDirectory() ? "directory" : "file";
          if (
            !this.roots.hasWriteAccess(session, destPath) ||
            this.roots.isBlockedByReadPolicyForCreate(destPath, proposedKind)
          ) {
            return {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({
                code: "boundary_denied",
                message: `Destination path is restricted by read-only policy: ${input.name}`,
              }),
              committedAt: new Date().toISOString(),
            };
          }

          const warnings: MutationConflict[] = [];
          if (destPath !== sourcePath) {
            const existing = await statOptional(destPath);
            const isCaseOnlySameObject = existing !== null && isSameFilesystemObject(srcStat, existing);
            if (existing && !isCaseOnlySameObject) {
              return {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "exists",
                  message: `Destination already exists: ${input.name}`,
                  existingEntry: await this.buildEntry(session, root.rootId, destPath, existing),
                }),
                committedAt: new Date().toISOString(),
              };
            }
            await updateEvidence({
              phase: "publishing",
              targetPath: destPath,
              priorTargetRev: isCaseOnlySameObject ? formatRevision(existing!) : null,
              stagePath: sourcePath,
              stageIdentity: { dev: String(srcStat.dev), ino: String(srcStat.ino) },
              // Live user source is NEVER disposable during crash recovery!
              stageDisposable: false,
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
                  warnings.push(
                    makeConflict({
                      code: "partial_cleanup",
                      message: `Renamed destination created, but original entry could not be unlinked: ${pub.sourceCleanupError}`,
                      affectedNames: [basename(sourcePath)],
                      affectedCount: 1,
                    }),
                  );
                }
              } catch (error) {
                const code = (error as NodeJS.ErrnoException)?.code;
                if (code === "EEXIST") {
                  const raced = await statOptional(destPath);
                  return {
                    op: input.op,
                    status: "conflict",
                    conflict: makeConflict({
                      code: "exists",
                      message: `Destination already exists: ${input.name}`,
                      existingEntry: raced ? await this.buildEntry(session, root.rootId, destPath, raced) : undefined,
                    }),
                    committedAt: new Date().toISOString(),
                  };
                }
                if (code === "EOPNOTSUPP" || code === "ENOTSUP") {
                  return {
                    op: input.op,
                    status: "conflict",
                    conflict: makeConflict({
                      code: "unsupported",
                      message: error instanceof Error ? error.message : "Filesystem does not support atomic no-replace rename",
                    }),
                    committedAt: new Date().toISOString(),
                  };
                }
                throw error;
              }
            } else {
              // Live directory rename WITHOUT splitting the live source:
              // Exclusively claim `destPath` (`mkdir`), copy-with-SHA256-manifest keeping live source intact,
              // verify all published destination digests, then remove ONLY verified unchanged manifest entries!
              try {
                const settings = this.getHostSettings();
                const moved = await this.publishLiveDirectoryNoReplace({
                  session,
                  sourceDir: sourcePath,
                  destDir: destPath,
                  maxDepth: settings.maxPathSegments,
                  maxEntries: settings.maxRecursiveEntries,
                });
                if (!moved.cleanup.fullyCleaned) {
                  warnings.push(
                    makeConflict({
                      code: "partial_cleanup",
                      message: `Renamed directory verified at destination, but original source retained changed or uncopied items (${moved.cleanup.preservedPaths.length})`,
                      affectedNames: moved.cleanup.preservedPaths,
                      affectedCount: moved.cleanup.preservedPaths.length || moved.cleanup.errors.length || 1,
                    }),
                  );
                }
              } catch (error) {
                const code = (error as NodeJS.ErrnoException)?.code;
                if (code === "EEXIST") {
                  const raced = await statOptional(destPath);
                  return {
                    op: input.op,
                    status: "conflict",
                    conflict: makeConflict({
                      code: "exists",
                      message: `Destination already exists: ${input.name}`,
                      existingEntry: raced ? await this.buildEntry(session, root.rootId, destPath, raced) : undefined,
                    }),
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
            ...(warnings.length > 0 ? { warnings, message: warnings[0].message } : {}),
            committedAt: new Date().toISOString(),
          };
        }),
      { targetPath: join(parentDir, input.name), phase: "staging", stagePath: sourcePath, stageDisposable: false },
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
    const sourceKindForPolicy: "file" | "directory" = input.sourceStat.isDirectory() ? "directory" : "file";
    const existing = await statOptional(baseTarget);
    if (!existing) {
      if (
        !this.roots.hasWriteAccess(input.session, baseTarget) ||
        this.roots.isBlockedByReadPolicyForCreate(baseTarget, sourceKindForPolicy)
      ) {
        return {
          action: "conflict",
          conflict: makeConflict({
            code: "boundary_denied",
            message: `Destination is restricted by read-only policy: ${input.desiredName}`,
          }),
        };
      }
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
        if (
          !this.roots.hasWriteAccess(input.session, candidatePath) ||
          this.roots.isBlockedByReadPolicyForCreate(candidatePath, sourceKindForPolicy)
        ) {
          continue;
        }
        if (!(await statOptional(candidatePath))) {
          return { action: "proceed", destPath: candidatePath, replaceExisting: false };
        }
      }
      return {
        action: "conflict",
        conflict: makeConflict({ code: "exists", message: `Unable to allocate unique copy name for ${input.desiredName}` }),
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
    /** Keep the top-level copied directory at 0o700 so caller can finalize mode after verification. */
    deferRootDirMode?: boolean;
    /** True when the caller already exclusively claimed `destPath` via `mkdir(..., { recursive: false })`. */
    destRootAlreadyCreated?: boolean;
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
    // Fail closed on Linux whenever /proc/self/mountinfo cannot be read so nested bind mounts are never missed!
    const linuxMounts = await readLinuxMountpoints({ required: true });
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

    const walk = async (
      src: string,
      srcOpenPath: string,
      dst: string,
      relPath: string,
      depth: number,
    ): Promise<boolean> => {
      if (input.shouldCancel()) throw new Error("Operation cancelled");
      if (depth > input.maxDepth) throw new Error(`Copy exceeded maximum path depth (${input.maxDepth})`);
      if (isExcludedForCopy(src)) {
        if (input.strictComplete) {
          throw new Error("Cannot move directory containing FilePort private plugin data");
        }
        recordSkip(`excluded:${basename(src)}`);
        return false;
      }
      const st = await lstat(srcOpenPath, { bigint: true });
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
        if (!(depth === 0 && input.destRootAlreadyCreated)) {
          await mkdir(dst, { recursive: false, mode: 0o700 });
        }
        const dirRecord: CopiedDirRecord = {
          relativePath: relPath,
          sourcePath: src,
          sourceDev: st.dev,
          sourceIno: st.ino,
          mode: dirMode,
          copiedChildNames: [],
        };
        directories.push(dirRecord);

        // Pin source directory handle on POSIX so child operations stay anchored to the verified directory inode!
        let pinnedDirFd: Awaited<ReturnType<typeof open>> | null = null;
        if (process.platform !== "win32" && typeof constants.O_DIRECTORY === "number") {
          const dirFlags =
            constants.O_RDONLY |
            constants.O_DIRECTORY |
            (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
          pinnedDirFd = await open(srcOpenPath, dirFlags);
        }
        try {
          let readDirTarget = srcOpenPath;
          let childOpenBase: string | null = null;
          if (pinnedDirFd) {
            const fdSt = await pinnedDirFd.stat({ bigint: true });
            if (!fdSt.isDirectory() || fdSt.dev !== st.dev || fdSt.ino !== st.ino) {
              throw new Error(`Source directory changed concurrently during copy: ${basename(src)}`);
            }
            if (process.platform === "linux" && typeof pinnedDirFd.fd === "number" && pinnedDirFd.fd >= 0) {
              readDirTarget = `/proc/self/fd/${pinnedDirFd.fd}`;
              childOpenBase = readDirTarget;
            }
          }
          const children = await readdir(readDirTarget);
          for (const child of children) {
            const childRel = relPath ? join(relPath, child) : child;
            const childSrc = join(src, child);
            const childOpen = childOpenBase ? `${childOpenBase}/${child}` : childSrc;
            const copiedChild = await walk(childSrc, childOpen, join(dst, child), childRel, depth + 1);
            if (copiedChild) {
              dirRecord.copiedChildNames.push(child);
            }
          }
        } finally {
          if (pinnedDirFd) await pinnedDirFd.close().catch(() => {});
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
        const copied = await copySingleFileAtomic(srcOpenPath, dst, fileMode, {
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
          sha256: copied.sha256,
          destDev: copied.destDev,
          destIno: copied.destIno,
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

    await walk(input.sourcePath, input.sourcePath, input.destPath, "", 0);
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

  /**
   * Moves a LIVE user directory to `destDir` WITHOUT EVER splitting the live source directory
   * and WITHOUT EVER clobbering a competing entry (including a competing empty directory):
   * 1. Exclusively claims `destDir` via `mkdir(destDir, { recursive: false, mode: 0o700 })` (`EEXIST` on competitor!).
   * 2. Copies the complete source tree into `destDir` while computing SHA-256 digests and keeping `sourceDir` intact.
   * 3. Verifies EVERY published file's actual SHA-256 digest & structure on `destDir`.
   * 4. Restores `destDir` permissions fail-closed.
   * 5. Removes ONLY verified unchanged manifest entries from `sourceDir`, preserving any changed/added items!
   * On any error before step 5, `sourceDir` remains 100% untouched (zero splitting, zero destructive rollback).
   */
  async publishLiveDirectoryNoReplace(input: {
    session?: SessionRecord;
    sourceDir: string;
    destDir: string;
    maxDepth: number;
    maxEntries: number;
    shouldCancel?: () => boolean;
    checkAuthority?: () => boolean;
    allowSourcePrefix?: string;
    onManifestCopied?: (manifest: CopiedTreeManifest) => Promise<void>;
  }): Promise<{ manifest: CopiedTreeManifest; cleanup: ManifestCleanupResult }> {
    const srcStat = await lstat(input.sourceDir, { bigint: true });
    if (srcStat.isSymbolicLink() || !srcStat.isDirectory()) {
      throw new Error(`Source is not a regular directory: ${basename(input.sourceDir)}`);
    }
    const targetMode = Number(srcStat.mode) & 0o777;
    await mkdir(input.destDir, { recursive: false, mode: 0o700 });

    const { manifest } = await this.copyTreeSafe({
      sourcePath: input.sourceDir,
      destPath: input.destDir,
      maxDepth: input.maxDepth,
      maxEntries: input.maxEntries,
      counter: { count: 0 },
      shouldCancel: () => Boolean(input.shouldCancel?.() || (input.checkAuthority && !input.checkAuthority())),
      strictComplete: true,
      allowSourcePrefix: input.allowSourcePrefix,
      deferRootDirMode: true,
      destRootAlreadyCreated: true,
    });

    if (input.onManifestCopied) {
      await input.onManifestCopied(manifest);
    }

    // Verify ALL published bytes on disk (full SHA-256) BEFORE touching the live source!
    await verifyPublishedTreeManifestOnDestination(manifest, input.destDir);

    if (process.platform !== "win32") {
      await chmod(input.destDir, targetMode);
      const postDirStat = await lstat(input.destDir);
      if ((postDirStat.mode & 0o777) !== targetMode) {
        throw new Error(`Failed to preserve directory permissions on ${basename(input.destDir)}`);
      }
    }

    const cleanup = await removeVerifiedManifestSource(
      manifest,
      () => Boolean(input.shouldCancel?.() || (input.checkAuthority && !input.checkAuthority())),
    );
    return { manifest, cleanup };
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

/** Computes SHA-256 digest of a regular file opened with `O_NOFOLLOW`, also returning its `fstat`. */
export async function hashFileNoFollow(filePath: string): Promise<{ sha256: string; stat: BigIntStats }> {
  const readFlags = constants.O_RDONLY | (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
  const fd = await open(filePath, readFlags);
  try {
    const fdStat = await fd.stat({ bigint: true });
    if (!fdStat.isFile()) {
      throw new Error(`Expected regular file for digest verification: ${basename(filePath)}`);
    }
    const hash = createHash("sha256");
    const buf = Buffer.allocUnsafe(64 * 1024);
    let offset = 0;
    while (true) {
      const { bytesRead } = await fd.read(buf, 0, buf.byteLength, offset);
      if (bytesRead === 0) break;
      hash.update(buf.subarray(0, bytesRead));
      offset += bytesRead;
    }
    return { sha256: hash.digest("hex"), stat: fdStat };
  } finally {
    await fd.close().catch(() => {});
  }
}

/**
 * Checks whether `targetPath` itself is a mounted filesystem root or Linux bind-mount (file or dir).
 * Fails closed on Linux if `/proc/self/mountinfo` cannot be read.
 */
export async function checkIsMountpoint(targetPath: string): Promise<{ isMount: boolean; reason?: string }> {
  const resolved = resolve(targetPath);
  const linuxMounts = await readLinuxMountpoints({ required: true });
  if (linuxMounts.has(resolved)) {
    return { isMount: true, reason: "Entry is an active Linux mountpoint or bind-mount" };
  }
  const st = await statOptional(resolved);
  if (!st || st.isSymbolicLink()) return { isMount: false };
  const parent = dirname(resolved);
  if (parent === resolved) {
    return { isMount: true, reason: "Filesystem root cannot be moved or removed" };
  }
  const parentSt = await statOptional(parent);
  if (parentSt && st.dev !== parentSt.dev) {
    return { isMount: true, reason: "Entry resides on a different mounted filesystem than its parent" };
  }
  return { isMount: false };
}

/**
 * Verifies AFTER publishing and BEFORE deleting source that EVERY directory and regular file in
 * `manifest` is present at `publishedRootPath`, opened with `O_NOFOLLOW`, has matching byte size,
 * AND has the EXACT expected SHA-256 content digest on disk!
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
    const preSt = await statOptional(dstPath);
    if (!preSt || preSt.isSymbolicLink() || !preSt.isFile()) {
      throw new Error(`Published destination file missing or replaced by non-file: ${file.relativePath || basename(publishedRootPath)}`);
    }
    const { sha256, stat: fdStat } = await hashFileNoFollow(dstPath);
    if (Number(fdStat.size) !== file.destSize || sha256 !== file.sha256) {
      throw new Error(
        `Published destination content verification failed (size/SHA-256 mismatch): ${file.relativePath || basename(publishedRootPath)}`,
      );
    }
  }
}

/**
 * Manifest-driven bottom-up source remover for cross-volume moves/trash:
 * - NEVER enumerates and deletes arbitrary entries!
 * - Pins each parent directory descriptor on POSIX (and traverses via `/proc/self/fd/<dirFd>/<name>` on Linux)
 *   before checking `(dev, ino, revision, size)` and unlinking!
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
    let parentFd: Awaited<ReturnType<typeof open>> | null = null;
    try {
      const parentDir = dirname(file.sourcePath);
      const childName = basename(file.sourcePath);
      let targetOpPath = file.sourcePath;
      if (process.platform !== "win32" && typeof constants.O_DIRECTORY === "number") {
        const dirFlags =
          constants.O_RDONLY |
          constants.O_DIRECTORY |
          (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
        parentFd = await open(parentDir, dirFlags);
        if (process.platform === "linux" && typeof parentFd.fd === "number" && parentFd.fd >= 0) {
          targetOpPath = `/proc/self/fd/${parentFd.fd}/${childName}`;
        }
      }
      const st = await statOptional(targetOpPath);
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
      await unlink(targetOpPath);
    } catch (error) {
      preservedPaths.push(label);
      errors.push(`${label}: ${error instanceof Error ? error.message : String(error)}`);
    } finally {
      if (parentFd) await parentFd.close().catch(() => {});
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
 * Publishes `srcPath` to `destPath` WITHOUT EVER overwriting any competing entry at `destPath`
 * AND WITHOUT EVER exposing partial/incomplete bytes at the visible final pathname:
 * - Uses OS-atomic `link(srcPath, destPath)` -> throws `EEXIST` if destination exists, or `EXDEV` across volumes.
 * - When hard links are unsupported on the same filesystem (`EPERM` / `ENOTSUP` / `ENOSYS` / `EOPNOTSUPP`),
 *   fails closed with `EOPNOTSUPP` instead of streaming partial chunks at the visible final name!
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
    if (code !== "EPERM" && code !== "ENOTSUP" && code !== "ENOSYS" && code !== "EOPNOTSUPP") {
      throw error;
    }
  }

  // Distinguish EXDEV (cross-volume) from same-filesystem lack of hardlink support.
  const srcStat = await lstat(srcPath, { bigint: true });
  const destParentStat = await lstat(dirname(destPath), { bigint: true });
  if (srcStat.dev !== destParentStat.dev) {
    const exdev = new Error("Cross-device link not permitted") as NodeJS.ErrnoException;
    exdev.code = "EXDEV";
    throw exdev;
  }
  const unsupported = new Error(
    `Filesystem does not support atomic exclusive publication without exposing partial content: ${basename(destPath)}`,
  ) as NodeJS.ErrnoException;
  unsupported.code = "EOPNOTSUPP";
  throw unsupported;
}

export interface VerifiedBackupResult {
  backupPath: string;
  backupIdentity: ObjectIdentity;
  expectedRev: string;
  kind: EntryKind;
}

/**
 * Displaces an existing destination into an internal backup name for Replace operations with strict
 * pre- AND post-displacement verification:
 * - Verifies `(dev, ino)`, exact `formatRevision(st)` (catching in-place file edits!), entry kind,
 *   mountpoint/protection checks, and directory emptiness BEFORE displacing.
 * - Re-verifies exact `(dev, ino)`, `formatRevision(st)`, and directory emptiness AFTER displacement
 *   (once hidden under the internal backup name). If ANY child or edit raced in, rolls back safely
 *   and throws `REVISION_MISMATCH` without deleting the backup!
 */
export async function createDisplacedBackupVerified(input: {
  destPath: string;
  expectedIdentity?: ObjectIdentity;
  expectedRev?: string;
  expectedKind: EntryKind;
  requireEmptyDir?: boolean;
  assertAllowed?: () => void;
}): Promise<VerifiedBackupResult> {
  input.assertAllowed?.();
  const cur = await statOptional(input.destPath);
  if (!cur) {
    const err = new Error("Destination disappeared before replace") as NodeJS.ErrnoException;
    err.code = "ENOENT";
    throw err;
  }
  if (!cur.isSymbolicLink()) {
    const mnt = await checkIsMountpoint(input.destPath);
    if (mnt.isMount) {
      const err = new Error(mnt.reason ?? "Mounted filesystem cannot be replaced") as NodeJS.ErrnoException;
      err.code = "EACCES";
      throw err;
    }
  }
  const curKind = entryKindFromStats(cur);
  if (curKind !== input.expectedKind) {
    const err = new Error("Destination entry type changed before replace") as NodeJS.ErrnoException;
    err.code = "REVISION_MISMATCH";
    throw err;
  }
  const curIdentity: ObjectIdentity = { dev: String(cur.dev), ino: String(cur.ino) };
  if (
    input.expectedIdentity &&
    (curIdentity.dev !== input.expectedIdentity.dev || curIdentity.ino !== input.expectedIdentity.ino)
  ) {
    const err = new Error("Destination identity changed before replace") as NodeJS.ErrnoException;
    err.code = "REVISION_MISMATCH";
    throw err;
  }
  const curRev = formatRevision(cur);
  if (input.expectedRev && curRev !== input.expectedRev) {
    const err = new Error("Destination was modified concurrently before replace") as NodeJS.ErrnoException;
    err.code = "REVISION_MISMATCH";
    throw err;
  }
  if (cur.isDirectory() && input.requireEmptyDir) {
    const preChildren = await readdir(input.destPath);
    if (preChildren.length > 0) {
      const err = new Error("Destination directory became non-empty before replace") as NodeJS.ErrnoException;
      err.code = "REVISION_MISMATCH";
      throw err;
    }
  }

  const backupPath = join(
    dirname(input.destPath),
    `.${basename(input.destPath)}.fileport-bak-${process.pid}-${randomCap().slice(0, 10)}`,
  );
  await rename(input.destPath, backupPath);

  // Post-displacement verification now that backupPath is isolated under an internal name!
  const bakSt = await statOptional(backupPath);
  let postMismatchReason: string | null = null;
  if (!bakSt || String(bakSt.dev) !== curIdentity.dev || String(bakSt.ino) !== curIdentity.ino) {
    postMismatchReason = "Displaced backup identity mismatch";
  } else if (input.expectedRev && formatRevision(bakSt) !== input.expectedRev && !bakSt.isDirectory()) {
    postMismatchReason = "Displaced file was modified in-place during displacement";
  } else if (bakSt.isDirectory() && input.requireEmptyDir) {
    const postChildren = await readdir(backupPath);
    if (postChildren.length > 0) {
      postMismatchReason = "Displaced directory gained new children during displacement";
    }
  }

  if (postMismatchReason) {
    await rollbackBackupSafe(backupPath, input.destPath, curIdentity);
    const err = new Error(postMismatchReason) as NodeJS.ErrnoException;
    err.code = "REVISION_MISMATCH";
    throw err;
  }

  return {
    backupPath,
    backupIdentity: curIdentity,
    expectedRev: formatRevision(bakSt!),
    kind: curKind,
  };
}

/**
 * Safely disposes a displaced backup AFTER replacement succeeded:
 * - For directories that were verified empty: uses kernel `rmdir` ONLY (guaranteed to fail with
 *   `ENOTEMPTY` instead of recursively wiping any unexpected children!).
 * - For regular files: re-verifies `(dev, ino)` AND exact `expectedRev` before unlinking (preserving
 *   any concurrently modified backup!).
 */
export async function disposeVerifiedBackup(backup: VerifiedBackupResult): Promise<{ disposed: boolean; reason?: string }> {
  const st = await statOptional(backup.backupPath);
  if (!st) return { disposed: true };
  if (String(st.dev) !== backup.backupIdentity.dev || String(st.ino) !== backup.backupIdentity.ino) {
    return { disposed: false, reason: "Backup identity changed before disposal; preserved on disk" };
  }
  if (st.isDirectory()) {
    try {
      await rmdir(backup.backupPath);
      return { disposed: true };
    } catch (error) {
      return {
        disposed: false,
        reason: `Backup directory is not empty or could not be removed safely: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
  }
  if (formatRevision(st) !== backup.expectedRev) {
    return { disposed: false, reason: "Backup file revision changed before disposal; preserved on disk" };
  }
  await unlinkIfOwned(backup.backupPath, BigInt(backup.backupIdentity.dev), BigInt(backup.backupIdentity.ino));
  return { disposed: true };
}

/**
 * Publishes an ALREADY-COPIED disposable staging directory `srcDir` into `destDir` WITHOUT EVER
 * overwriting a competing entry (including a competing empty directory).
 * Callers moving a LIVE user source directory MUST use `publishLiveDirectoryNoReplace` instead!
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
    // Only remove destDir via rmdir if ALL moved children returned safely (NEVER rm -rf a partially populated dir!).
    let allReturned = true;
    for (let i = movedChildren.length - 1; i >= 0; i -= 1) {
      const item = movedChildren[i];
      const srcChild = join(srcDir, item.name);
      const dstChild = join(destDir, item.name);
      if (!(await statOptional(srcChild))) {
        try {
          if (item.isDir) {
            await rename(dstChild, srcChild);
          } else {
            await publishFileNoReplace(dstChild, srcChild, { removeSource: true });
          }
        } catch {
          allReturned = false;
        }
      } else {
        allReturned = false;
      }
    }
    if (allReturned) {
      await rmdir(destDir).catch(() => {});
    }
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
      const competing = await statOptional(destPath);
      if (competing) {
        return { restored: false, retainedBackupPath: backupPath, reason: "destination_reappeared" };
      }
      await rename(backupPath, destPath);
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
 * - Computes SHA-256 incrementally while streaming so callers can verify published destination bytes!
 * - Preserves exact permissions fail-closed (verifies mode on descriptor before publishing!).
 * - Publishes via OS-atomic no-replace (`publishFileNoReplace`) unless `allowReplace: true`.
 * - On error, unlinks the temp file ONLY if `(dev, ino)` matches our created file.
 */
export async function copySingleFileAtomic(
  srcPath: string,
  destPath: string,
  mode = 0o644,
  options: { allowReplace?: boolean; expectedSrcStat?: BigIntStats } = {},
): Promise<{ sourcePreRev: string; sourcePostRev: string; size: number; sha256: string; destDev: bigint; destIno: bigint }> {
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

    const hash = createHash("sha256");
    const buf = Buffer.allocUnsafe(64 * 1024);
    let offset = 0;
    while (true) {
      const { bytesRead } = await reader.read(buf, 0, buf.byteLength, offset);
      if (bytesRead === 0) break;
      const chunk = buf.subarray(0, bytesRead);
      hash.update(chunk);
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
    const destDev = tmpIdentity.dev;
    const destIno = tmpIdentity.ino;
    tmpIdentity = null;
    return { sourcePreRev, sourcePostRev, size: offset, sha256: hash.digest("hex"), destDev, destIno };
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
