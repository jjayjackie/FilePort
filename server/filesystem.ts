import { execFile } from "node:child_process";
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
  readlink,
  realpath,
  rename,
  rmdir,
  stat,
  symlink,
  unlink,
  utimes,
} from "node:fs/promises";
import type { BigIntStats, Stats } from "node:fs";
import { basename, dirname, extname, isAbsolute, join, resolve } from "node:path";
import { promisify } from "node:util";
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
  hasUsableFileIdentity,
  isFilesystemRoot,
  isPathWithin,
  type RootManager,
  type SessionRecord,
  validateOsSegmentName,
} from "./roots";
import {
  checkIsMountpoint,
  readLinuxMountpoints,
  removeOwnedStageTree,
  safeRemoveTree,
  unlinkIfOwned,
} from "./safe-remove";
import {
  isInternalArtifactName,
  ISOLATE_PREFIX,
  KeyedMutex,
  randomCap,
  STAGING_PREFIX,
  syncDirectory,
} from "./storage";

const execFileAsync = promisify(execFile);

export { checkIsMountpoint, readLinuxMountpoints, removeOwnedStageTree, safeRemoveTree, unlinkIfOwned };

/**
 * Thrown when a live destination or source was already moved into a backup/isolation path
 * and could not be automatically verified or exclusively restored (e.g. a competing save
 * arrived or post-rename inspection failed). Callers MUST persist recovery evidence and
 * settle as `indeterminate` rather than reporting an ordinary conflict or clean failure.
 */
export class DisplacementUncertainError extends Error {
  readonly code = "DISPLACEMENT_UNCERTAIN";
  constructor(
    message: string,
    readonly backupPath: string,
    readonly actualIdentity?: ObjectIdentity,
  ) {
    super(message);
    this.name = "DisplacementUncertainError";
  }
}

/**
 * Probes whether the filesystem hosting `dirPath` supports atomic hard links (`link`) BEFORE
 * isolating or displacing any live user file, failing closed with `EOPNOTSUPP` on volumes
 * without hard-link support (e.g. FAT32/exFAT/certain FUSE mounts).
 */
export async function assertVolumeSupportsHardLinks(
  dirPath: string,
  linkImpl: (existingPath: string, newPath: string) => Promise<void> = link,
): Promise<void> {
  const probeDir = join(dirPath, `.fileport-hlprobe-${process.pid}-${randomCap().slice(0, 10)}`);
  const probeSrc = join(probeDir, "a");
  const probeDst = join(probeDir, "b");
  await mkdir(probeDir, { recursive: false, mode: 0o700 });
  let fd: Awaited<ReturnType<typeof open>> | null = null;
  try {
    fd = await open(probeSrc, "wx", 0o600);
    await fd.close();
    fd = null;
    await linkImpl(probeSrc, probeDst);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    if (code === "EPERM" || code === "ENOTSUP" || code === "ENOSYS" || code === "EOPNOTSUPP") {
      const unsupported = new Error(
        `Filesystem does not support hard links required for safe atomic no-replace file mutation: ${basename(dirPath)}`,
      ) as NodeJS.ErrnoException;
      unsupported.code = "EOPNOTSUPP";
      throw unsupported;
    }
    throw error;
  } finally {
    if (fd) await fd.close().catch(() => {});
    await unlink(probeDst).catch(() => {});
    await unlink(probeSrc).catch(() => {});
    await rmdir(probeDir).catch(() => {});
  }
}

/**
 * Checks whether a directory tree contains extended attributes or macOS resource forks that
 * a copy-based POSIX fallback rename cannot preserve losslessly.
 */
async function detectUnsupportedExtendedMetadata(rootDir: string): Promise<string | null> {
  if (process.platform !== "darwin") return null;
  try {
    const { stdout } = await execFileAsync("/usr/bin/xattr", ["-r", rootDir], {
      timeout: 5000,
    });
    const lines = stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => {
        if (!line) return false;
        // macOS 15+ may automatically stamp benign provenance metadata on temp files; flag user/Finder xattrs & resource forks.
        const idx = line.lastIndexOf(": ");
        const attrName = idx >= 0 ? line.slice(idx + 2).trim() : line;
        return attrName !== "com.apple.provenance";
      });
    if (lines.length > 0) {
      return `Directory contains extended attributes or macOS resource forks (${lines.length} attribute(s)) that cannot be preserved by copy-based POSIX rename; original directory preserved`;
    }
    return null;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT") return null;
    return `Unable to verify extended attributes before POSIX directory rename: ${error instanceof Error ? error.message : String(error)}`;
  }
}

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
  atime?: Date;
  mtime?: Date;
  copiedChildNames: string[];
}

export interface CopiedSymlinkRecord {
  relativePath: string;
  sourcePath: string;
  sourceDev: bigint;
  sourceIno: bigint;
  linkTarget: string;
}

export interface CopiedTreeManifest {
  rootKind: "file" | "directory";
  rootSourcePath: string;
  rootSourceDev: bigint;
  rootDirMode?: number;
  rootDirAtime?: Date;
  rootDirMtime?: Date;
  /** Directories in pre-order (root first; iterating in reverse visits children before parents). */
  directories: CopiedDirRecord[];
  files: CopiedFileRecord[];
  symlinks?: CopiedSymlinkRecord[];
}

export interface ManifestCleanupResult {
  fullyCleaned: boolean;
  preservedPaths: string[];
  errors: string[];
}

export interface PublishResult {
  sourceRemoved: boolean;
  sourceCleanupError?: string;
  partialDestinationLeft?: boolean;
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
    await this.roots.syncPersistedGrantsIfChanged();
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
    exactName?: string;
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

    // O(1) exact-child lookup for expired-session recovery (avoids enumerating huge directories or cap eviction).
    if (input.exactName) {
      const exactChildPath = join(targetDir, input.exactName);
      if (!this.roots.isExcludedInternalPath(exactChildPath, input.exactName)) {
        const childStat = await statOptional(exactChildPath).catch(() => null);
        if (childStat) {
          const built = await this.buildEntry(session, authorizingRoot.rootId, exactChildPath, childStat);
          return {
            directory,
            items: [built],
            nextCursor: null,
            totalVisible: 1,
            revision,
          };
        }
      }
      return {
        directory,
        items: [],
        nextCursor: null,
        totalVisible: 0,
        revision,
      };
    }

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

  /**
   * Reads a regular text file (up to 2 MiB) for FilePort's side editor & file compare views.
   * Works cleanly for both workspace files AND authorized parent-directory files.
   */
  async readEntryText(
    sessionId: string,
    entryCap: string,
    maxBytes = 1024 * 1024,
  ): Promise<{
    mode: "text" | "binary";
    content: string;
    revision: string;
    size: number;
    truncated: boolean;
    writable: boolean;
  }> {
    const { session, handle } = this.roots.requireHandle(sessionId, entryCap);
    await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: true });
    const st = await lstat(handle.lexicalPath, { bigint: true });
    let openPath = handle.lexicalPath;
    if (st.isSymbolicLink()) {
      const target = await realpath(handle.lexicalPath).catch(() => null);
      if (!target || !this.roots.findAuthorizingRoot(session, target)) {
        throw new Error("Symbolic link target is outside authorized roots");
      }
      openPath = target;
    } else if (!st.isFile()) {
      throw new Error("Only regular files can be opened in the text editor");
    }
    const { fd, fdStat } = await this.roots.openFileConfinedNoFollow(session, openPath);
    try {
      const totalSize = Number(fdStat.size);
      const capBytes = Math.max(4096, Math.min(maxBytes, 2 * 1024 * 1024));
      const toRead = Math.min(totalSize, capBytes);
      const buf = Buffer.allocUnsafe(toRead);
      let bytesRead = 0;
      while (bytesRead < toRead) {
        const res = await fd.read(buf, bytesRead, toRead - bytesRead, bytesRead);
        if (res.bytesRead === 0) break;
        bytesRead += res.bytesRead;
      }
      const slice = buf.subarray(0, bytesRead);
      const writable = !st.isSymbolicLink() && this.roots.hasWriteAccess(session, openPath);
      if (detectBinaryBuffer(slice)) {
        const hexSample = slice.subarray(0, Math.min(slice.byteLength, 8192));
        return {
          mode: "binary",
          content: formatHexDump(hexSample),
          revision: formatRevision(fdStat),
          size: totalSize,
          truncated: totalSize > hexSample.byteLength,
          writable: false,
        };
      }
      return {
        mode: "text",
        content: slice.toString("utf8"),
        revision: formatRevision(fdStat),
        size: totalSize,
        truncated: totalSize > bytesRead,
        writable,
      };
    } finally {
      await fd.close().catch(() => {});
    }
  }

  /**
   * Atomically writes UTF-8 text to an existing regular file with optimistic concurrency (`expectedRev`),
   * mode preservation, and non-clobbering write-ahead displacement.
   */
  async writeEntryText(input: {
    session: string;
    entry: string;
    content: string;
    expectedRev: string;
    op: string;
  }): Promise<OperationReceipt> {
    const { session, handle, root } = this.roots.requireHandle(input.session, input.entry);
    await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath, { allowFinalSymlink: false });
    const targetPath = handle.lexicalPath;
    const parentDir = dirname(targetPath);
    if (!this.roots.hasWriteAccess(session, targetPath) || !this.roots.hasWriteAccess(session, parentDir)) {
      return {
        op: input.op,
        status: "conflict",
        conflict: makeConflict({ code: "boundary_denied", message: "File is read-only" }),
        committedAt: new Date().toISOString(),
      };
    }

    return this.journal.executeIdempotent(
      input.op,
      "entry.write-text",
      { targetPath, expectedRev: input.expectedRev, size: Buffer.byteLength(input.content, "utf8") },
      async (updateEvidence, markPublished) =>
        this.targetMutex.run(`entry:${parentDir}:${basename(targetPath)}`, async () => {
          await this.roots.assertConfinedNoSymlinkAncestors(session, targetPath, { allowFinalSymlink: false });
          if (!this.roots.hasWriteAccess(session, targetPath)) {
            return {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({ code: "boundary_denied", message: "Write access revoked" }),
              committedAt: new Date().toISOString(),
            };
          }
          const cur = await statOptional(targetPath);
          if (!cur || !cur.isFile() || cur.isSymbolicLink()) {
            return {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({ code: "not_found", message: "Target file no longer exists or is not a regular file" }),
              committedAt: new Date().toISOString(),
            };
          }
          if (formatRevision(cur) !== input.expectedRev) {
            return {
              op: input.op,
              status: "conflict",
              conflict: makeConflict({
                code: "revision_mismatch",
                message: "File changed on disk since it was opened",
                existingEntry: await this.buildEntry(session, root.rootId, targetPath, cur),
              }),
              committedAt: new Date().toISOString(),
            };
          }

          const existingMode = Number(cur.mode) & 0o777;
          const tmpPath = join(parentDir, `${STAGING_PREFIX}edit-${process.pid}-${randomCap().slice(0, 10)}.tmp`);
          const bytes = Buffer.from(input.content, "utf8");
          const sha256 = createHash("sha256").update(bytes).digest("hex");
          let writer: Awaited<ReturnType<typeof open>> | null = null;
          let tmpId: { dev: bigint; ino: bigint } | null = null;
          let backup: VerifiedBackupResult | null = null;
          try {
            writer = await open(tmpPath, "wx", 0o600);
            const tmpSt = await writer.stat({ bigint: true });
            tmpId = { dev: tmpSt.dev, ino: tmpSt.ino };
            await writer.writeFile(bytes);
            if (process.platform !== "win32") {
              await writer.chmod(existingMode);
            }
            await writer.sync();
            await writer.close();
            writer = null;

            await assertVolumeSupportsHardLinks(parentDir);
            backup = await createDisplacedBackupVerified({
              destPath: targetPath,
              expectedIdentity: { dev: String(cur.dev), ino: String(cur.ino) },
              expectedRev: input.expectedRev,
              expectedKind: "file",
              onBeforeRename: async (plan) => {
                await updateEvidence({
                  phase: "backup_planned",
                  targetPath,
                  expectedSha256: sha256,
                  priorTargetRev: plan.expectedRev,
                  priorTargetIdentity: plan.backupIdentity,
                  backupPath: plan.backupPath,
                  backupIdentity: plan.backupIdentity,
                  backupKind: plan.backupKind,
                  backupExpectedRev: plan.expectedRev,
                  backupPlanned: true,
                  stagePath: tmpPath,
                  stageIdentity: { dev: String(tmpId!.dev), ino: String(tmpId!.ino) },
                  stageDisposable: true,
                  expectedFinalMode: existingMode,
                });
              },
            });

            await updateEvidence({
              phase: "publishing",
              targetPath,
              expectedSha256: sha256,
              backupPath: backup.backupPath,
              backupIdentity: backup.backupIdentity,
              backupKind: backup.backupKind,
              backupPlanned: false,
              stagePath: tmpPath,
              stageIdentity: { dev: String(tmpId.dev), ino: String(tmpId.ino) },
              stageDisposable: true,
              expectedFinalMode: existingMode,
            });

            const pub = await publishFileNoReplace(tmpPath, targetPath, { removeSource: true, mode: existingMode });
            markPublished(targetPath);
            if (!pub.sourceRemoved && tmpId) {
              await unlinkIfOwned(tmpPath, tmpId.dev, tmpId.ino);
            }
            tmpId = null;
            await disposeVerifiedBackup(backup);
            backup = null;
            const entry = await this.buildEntry(session, root.rootId, targetPath);
            return {
              op: input.op,
              status: "committed",
              entry,
              committedAt: new Date().toISOString(),
            };
          } catch (error) {
            if (writer) await writer.close().catch(() => {});
            if (tmpId) {
              await unlinkIfOwned(tmpPath, tmpId.dev, tmpId.ino);
            }
            if (backup) {
              await rollbackBackupSafe(backup.backupPath, targetPath, backup.backupIdentity);
            }
            const code = (error as NodeJS.ErrnoException)?.code;
            if (code === "REVISION_MISMATCH" || code === "EEXIST") {
              const raced = await statOptional(targetPath);
              return {
                op: input.op,
                status: "conflict",
                conflict: makeConflict({
                  code: "revision_mismatch",
                  message: error instanceof Error ? error.message : "File changed concurrently while saving",
                  existingEntry: raced ? await this.buildEntry(session, root.rootId, targetPath, raced) : undefined,
                }),
                committedAt: new Date().toISOString(),
              };
            }
            throw error;
          }
        }),
      { phase: "staging", targetPath, stageDisposable: true },
      { ownerWorkspaceRoot: session.workspaceGrant.canonicalPath },
    );
  }

  /**
   * Permanently deletes selected entries within writable authorized roots (for VS Code's "Delete Permanently"),
   * refusing protected workspace/grant roots and mountpoints, and using mount-aware `safeRemoveTree`/`unlinkIfOwned`.
   */
  async deleteEntriesPermanent(input: {
    session: string;
    entries: Array<{ entry: string; expectedRev: string }>;
    op: string;
  }): Promise<{ deletedCount: number; conflicts: MutationConflict[] }> {
    const session = this.roots.requireSession(input.session);
    const conflicts: MutationConflict[] = [];
    let deletedCount = 0;

    for (const req of input.entries) {
      let resolved: ReturnType<RootManager["requireHandle"]>;
      try {
        resolved = this.roots.requireHandle(input.session, req.entry);
        await this.roots.assertConfinedNoSymlinkAncestors(session, resolved.handle.lexicalPath, {
          allowFinalSymlink: true,
        });
      } catch (error) {
        conflicts.push(
          makeConflict({
            code: "boundary_denied",
            message: error instanceof Error ? error.message : "Invalid file handle",
          }),
        );
        continue;
      }

      const targetPath = resolved.handle.lexicalPath;
      const parentDir = dirname(targetPath);
      const name = basename(targetPath);
      if (this.roots.isProtectedFromDestruction(session, resolved.handle.canonicalPath)) {
        conflicts.push(
          makeConflict({
            code: "protected_path",
            message: `Protected root or ancestor directory cannot be deleted: ${name}`,
            affectedNames: [name],
            affectedCount: 1,
          }),
        );
        continue;
      }
      if (!this.roots.hasWriteAccess(session, parentDir) || !this.roots.hasWriteAccess(session, targetPath)) {
        conflicts.push(
          makeConflict({
            code: "boundary_denied",
            message: `Entry is read-only and cannot be deleted: ${name}`,
            affectedNames: [name],
            affectedCount: 1,
          }),
        );
        continue;
      }

      await this.targetMutex.run(`entry:${parentDir}:${name}`, async () => {
        const st = await statOptional(targetPath);
        if (!st) {
          conflicts.push(makeConflict({ code: "not_found", message: `Entry no longer exists: ${name}` }));
          return;
        }
        if (formatRevision(st) !== req.expectedRev) {
          conflicts.push(
            makeConflict({
              code: "revision_mismatch",
              message: `Entry changed on disk since last listed: ${name}`,
              existingEntry: await this.buildEntry(session, resolved.root.rootId, targetPath, st),
            }),
          );
          return;
        }
        if (!st.isSymbolicLink()) {
          const mountCheck = await checkIsMountpoint(targetPath);
          if (mountCheck.isMount) {
            conflicts.push(
              makeConflict({
                code: "protected_path",
                message: `Mounted filesystem root cannot be deleted: ${name}`,
                affectedNames: [name],
                affectedCount: 1,
              }),
            );
            return;
          }
        }
        try {
          if (st.isDirectory() && !st.isSymbolicLink()) {
            await safeRemoveTree(targetPath, st.dev, undefined, { dev: String(st.dev), ino: String(st.ino) });
          } else {
            const res = await unlinkIfOwned(targetPath, st.dev, st.ino);
            if (!res.unlinked) {
              conflicts.push(
                makeConflict({
                  code: "revision_mismatch",
                  message: res.reason ?? `Entry changed before deletion: ${name}`,
                }),
              );
              return;
            }
          }
          await syncDirectory(parentDir).catch(() => {});
          deletedCount += 1;
        } catch (error) {
          conflicts.push(
            makeConflict({
              code: "boundary_denied",
              message: error instanceof Error ? error.message : `Failed to delete ${name}`,
              affectedNames: [name],
              affectedCount: 1,
            }),
          );
        }
      });
    }

    return { deletedCount, conflicts };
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
      async (updateEvidence, markPublished) =>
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
            // Re-verify entire ancestor chain & pinned directory identity BEFORE creating any entry!
            await pinned.verifyStillPinned();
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
                await pinned.verifyStillPinned();
                await mkdir(pinnedTarget, { recursive: false });
                markPublished(targetPath);
                await this.roots.verifyAncestorChainUnchanged(pinned.root, pinned.ancestorIdentities);
              } else {
                await pinned.verifyStillPinned();
                const createFlags =
                  constants.O_CREAT |
                  constants.O_EXCL |
                  constants.O_WRONLY |
                  (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
                const fd = await open(pinnedTarget, createFlags, 0o666);
                markPublished(targetPath);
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
      undefined,
      { ownerWorkspaceRoot: session.workspaceGrant.canonicalPath },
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
      async (updateEvidence, markPublished) =>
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
          let partialOutcome = false;
          const checkLiveAuthority = () =>
            this.roots.hasWriteAccess(session, parentDir) &&
            this.roots.hasWriteAccess(session, sourcePath) &&
            this.roots.hasWriteAccess(session, destPath);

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
              sourcePath,
              targetPath: destPath,
              priorTargetRev: isCaseOnlySameObject ? formatRevision(existing!) : null,
              stagePath: sourcePath,
              stageIdentity: { dev: String(srcStat.dev), ino: String(srcStat.ino) },
              // Live user source is NEVER disposable during crash recovery!
              stageDisposable: false,
            });

            if (isCaseOnlySameObject) {
              await rename(sourcePath, destPath);
              markPublished(destPath);
            } else if (!srcStat.isDirectory()) {
              try {
                const pub = await moveFileSameVolumeIsolated(sourcePath, destPath, {
                  expectedSrcStat: srcStat,
                  expectedRev: input.expectedRev,
                  mode: Number(srcStat.mode) & 0o777,
                  checkAuthority: checkLiveAuthority,
                  onBeforeIsolate: async (isolatedPath, srcId) => {
                    await updateEvidence({
                      phase: "publishing",
                      sourcePath,
                      targetPath: destPath,
                      priorTargetRev: null,
                      stagePath: isolatedPath,
                      stageIdentity: srcId,
                      stageDisposable: false,
                    });
                  },
                  onUnrestoredDisplacement: async (info) => {
                    await updateEvidence({
                      phase: "publishing",
                      sourcePath,
                      targetPath: destPath,
                      stagePath: info.backupPath,
                      ...(info.actualIdentity ? { stageIdentity: info.actualIdentity } : {}),
                      stageDisposable: false,
                    }).catch(() => {});
                  },
                });
                markPublished(destPath);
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
                if (code === "REVISION_MISMATCH") {
                  const curSrc = await statOptional(sourcePath);
                  return {
                    op: input.op,
                    status: "conflict",
                    conflict: makeConflict({
                      code: "revision_mismatch",
                      message: error instanceof Error ? error.message : "Source changed concurrently before rename",
                      existingEntry: curSrc ? await this.buildEntry(session, root.rootId, sourcePath, curSrc) : undefined,
                    }),
                    committedAt: new Date().toISOString(),
                  };
                }
                if (code === "EACCES") {
                  return {
                    op: input.op,
                    status: "conflict",
                    conflict: makeConflict({
                      code: "boundary_denied",
                      message: error instanceof Error ? error.message : "Write access revoked before rename",
                    }),
                    committedAt: new Date().toISOString(),
                  };
                }
                if (error instanceof DisplacementUncertainError) {
                  const warn = makeConflict({
                    code: "partial_cleanup",
                    message: error.message,
                    affectedNames: [basename(error.backupPath)],
                    affectedCount: 1,
                  });
                  return {
                    op: input.op,
                    status: "indeterminate",
                    warnings: [warn],
                    message: error.message,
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
              // Directory rename:
              // - On Windows, `rename(srcDir, dstDir)` IS natively exclusive for directories (`MoveFileExW`
              //   never overwrites an existing file or empty/non-empty directory), preserving dir inode,
              //   hardlinks, and symlinks atomically in O(1)!
              // - On POSIX, use private staging (zero visible partial dest on read error/budget/revocation,
              //   symlink preservation without following, intra-tree hardlink preservation, full RO-policy
              //   descendant validation, live authority checks, unsupported extended metadata check, and
              //   isolated SHA-256 + revision source cleanup!).
              const settings = this.getHostSettings();
              if (process.platform === "win32") {
                try {
                  await this.assertDirectorySubtreeAllowedAtDest(sourcePath, destPath, settings.maxPathSegments, settings.maxRecursiveEntries);
                  if (!checkLiveAuthority()) {
                    return {
                      op: input.op,
                      status: "conflict",
                      conflict: makeConflict({
                        code: "boundary_denied",
                        message: "Write access was revoked before directory rename",
                      }),
                      committedAt: new Date().toISOString(),
                    };
                  }
                  await rename(sourcePath, destPath);
                  markPublished(destPath);
                } catch (error) {
                  const code = (error as NodeJS.ErrnoException)?.code;
                  if (code === "EEXIST" || code === "EPERM" || code === "EACCES") {
                    const raced = await statOptional(destPath);
                    if (raced) {
                      return {
                        op: input.op,
                        status: "conflict",
                        conflict: makeConflict({
                          code: "exists",
                          message: `Destination already exists: ${input.name}`,
                          existingEntry: await this.buildEntry(session, root.rootId, destPath, raced),
                        }),
                        committedAt: new Date().toISOString(),
                      };
                    }
                  }
                  throw error;
                }
              } else {
                try {
                  const srcDirIdentity: ObjectIdentity = { dev: String(srcStat.dev), ino: String(srcStat.ino) };
                  const parentStat = await lstat(parentDir, { bigint: true });
                  const destParentIdentity: ObjectIdentity = { dev: String(parentStat.dev), ino: String(parentStat.ino) };
                  const moved = await this.publishLiveDirectoryNoReplace({
                    session,
                    sourceDir: sourcePath,
                    destDir: destPath,
                    expectedSourceIdentity: srcDirIdentity,
                    expectedDestParentIdentity: destParentIdentity,
                    detectUnsupportedMetadata: true,
                    maxDepth: settings.maxPathSegments,
                    maxEntries: settings.maxRecursiveEntries,
                    checkAuthority: checkLiveAuthority,
                    preserveSymlinks: true,
                    onStageCreated: async (stageDir, stageId) => {
                      await updateEvidence({
                        phase: "staging",
                        sourcePath,
                        targetPath: destPath,
                        priorTargetRev: null,
                        stagePath: stageDir,
                        stageIdentity: stageId,
                        stageDisposable: true,
                      });
                    },
                    onBeforePublish: async () => {
                      await updateEvidence({
                        phase: "publishing",
                        targetPath: destPath,
                        publishedPath: destPath,
                      });
                    },
                  });
                  if (moved.partialOutcome) {
                    partialOutcome = true;
                    warnings.push(
                      makeConflict({
                        code: "partial_cleanup",
                        message: moved.partialReason ?? "Directory rename left a partial destination; original source preserved intact",
                      }),
                    );
                  } else {
                    markPublished(destPath);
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
                  }
                } catch (error) {
                  const code = (error as NodeJS.ErrnoException)?.code;
                  if (code === "EOPNOTSUPP" || code === "ENOTSUP") {
                    return {
                      op: input.op,
                      status: "conflict",
                      conflict: makeConflict({
                        code: "unsupported",
                        message:
                          error instanceof Error
                            ? error.message
                            : `Directory rename cannot preserve extended metadata on this filesystem: ${input.name}`,
                      }),
                      committedAt: new Date().toISOString(),
                    };
                  }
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
                  if (code === "EACCES" || (error instanceof Error && /read-only|revoked|boundary/i.test(error.message))) {
                    return {
                      op: input.op,
                      status: "conflict",
                      conflict: makeConflict({
                        code: "boundary_denied",
                        message: error instanceof Error ? error.message : "Destination path is restricted by read-only policy",
                      }),
                      committedAt: new Date().toISOString(),
                    };
                  }
                  throw error;
                }
              }
            }
          }
          if (partialOutcome) {
            return {
              op: input.op,
              status: "indeterminate",
              warnings,
              message: warnings[0]?.message ?? "Directory rename partially applied; verify destination and source",
              committedAt: new Date().toISOString(),
            };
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
      {
        sourcePath,
        targetPath: join(parentDir, input.name),
        phase: "staging",
        stagePath: sourcePath,
        stageDisposable: false,
      },
      { ownerWorkspaceRoot: session.workspaceGrant.canonicalPath },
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
   * Walks a source directory tree read-only to verify that moving/renaming it to `destRoot`
   * will not populate any configured or temporarily unavailable read-only policy path beneath `destRoot`.
   */
  async assertDirectorySubtreeAllowedAtDest(
    sourceDir: string,
    destRoot: string,
    maxDepth: number,
    maxEntries: number,
  ): Promise<void> {
    const resolvedDest = resolve(destRoot);
    if (this.roots.isBlockedByReadPolicyForCreate(resolvedDest, "directory")) {
      const err = new Error("Destination directory is blocked by a configured read-only host policy") as NodeJS.ErrnoException;
      err.code = "EACCES";
      throw err;
    }
    let seen = 0;
    const walkCheck = async (src: string, rel: string, depth: number): Promise<void> => {
      if (depth > maxDepth) throw new Error(`Directory exceeds maximum path depth (${maxDepth})`);
      seen += 1;
      if (seen > maxEntries) throw new Error(`Directory exceeds maximum entry budget (${maxEntries})`);
      const st = await lstat(src, { bigint: true });
      const kind: "file" | "directory" | "symlink" = st.isSymbolicLink()
        ? "symlink"
        : st.isDirectory()
          ? "directory"
          : "file";
      if (rel) {
        const mapped = join(resolvedDest, rel);
        if (this.roots.isBlockedByReadPolicyForCreate(mapped, kind)) {
          const err = new Error(
            `Tree path "${rel}" is blocked by a configured read-only host policy`,
          ) as NodeJS.ErrnoException;
          err.code = "EACCES";
          throw err;
        }
      }
      if (st.isDirectory() && !st.isSymbolicLink()) {
        const children = await readdir(src);
        for (const child of children) {
          await walkCheck(join(src, child), rel ? join(rel, child) : child, depth + 1);
        }
      }
    };
    await walkCheck(sourceDir, "", 0);
  }

  /**
   * Copies a file or directory tree into a fresh destination path safely:
   * - Never follows symlinks (optionally recreates them verbatim via `readlink`+`symlink` when `preserveSymlinks: true`)
   *   and never crosses mount boundaries (`st.dev !== rootDev` or Linux nested bind-mounts on dirs OR files).
   * - Pins BOTH source AND destination directory descriptors on POSIX (using `/proc/self/fd/<fd>/<child>` on Linux
   *   and verifying directory `(dev, ino)` before mutations on macOS/Windows), and applies `fchmod` through pinned fds.
   * - Validates every child's final policy path against `isBlockedByReadPolicyForCreate` when `policyDestRoot` is set.
   * - Preserves intra-tree hardlink relationships while keeping staged copies isolated from concurrent source edits.
   */
  async copyTreeSafe(input: {
    sourcePath: string;
    destPath: string;
    maxDepth: number;
    maxEntries: number;
    counter: { count: number };
    shouldCancel: () => boolean;
    strictComplete?: boolean;
    /** Recreate symlinks verbatim (via `readlink`+`symlink`, never following!) for Rename / Move / Trash Restore. */
    preserveSymlinks?: boolean;
    /** Final visible destination root to validate EVERY descendant against read-only host policy. */
    policyDestRoot?: string;
    /** Narrowly exempts a verified trash payload root prefix while still rejecting internal staging/meta files. */
    allowSourcePrefix?: string;
    /** Keep the top-level copied directory at 0o700 so caller can finalize mode after verification. */
    deferRootDirMode?: boolean;
    /** True when the caller already exclusively claimed `destPath` via `mkdir(..., { recursive: false })`. */
    destRootAlreadyCreated?: boolean;
    /** Authorized session + identities so copy starts strictly from the exact authorized source & pinned dest parent! */
    session?: SessionRecord;
    expectedSourceIdentity?: ObjectIdentity;
    expectedDestParentIdentity?: ObjectIdentity;
    /** Invoked IMMEDIATELY after creating the root stage object (BEFORE copying children) so callers own cleanup! */
    onStageRootCreated?: (stagePath: string, stageIdentity: ObjectIdentity) => Promise<void> | void;
  }): Promise<{ skippedCount: number; skippedReasons: string[]; manifest: CopiedTreeManifest }> {
    if (input.shouldCancel()) throw new Error("Operation cancelled");
    const srcStat = await lstat(input.sourcePath, { bigint: true });
    if (input.expectedSourceIdentity) {
      if (
        !hasUsableFileIdentity(input.expectedSourceIdentity) ||
        !hasUsableFileIdentity(srcStat) ||
        String(srcStat.dev) !== input.expectedSourceIdentity.dev ||
        String(srcStat.ino) !== input.expectedSourceIdentity.ino
      ) {
        throw new Error(`Authorized source object identity changed before copy: ${basename(input.sourcePath)}`);
      }
    }

    const pinnedDestParent = input.session
      ? await this.roots.openPinnedDirectory(input.session, dirname(input.destPath), input.expectedDestParentIdentity)
      : null;
    try {
      if (pinnedDestParent) {
        await pinnedDestParent.verifyStillPinned();
      }
      const rootDestOpenPath = pinnedDestParent ? pinnedDestParent.childPath(basename(input.destPath)) : input.destPath;

      if (srcStat.isSymbolicLink()) {
        if (input.preserveSymlinks) {
          const linkTarget = await readlink(input.sourcePath);
          if (input.policyDestRoot && this.roots.isBlockedByReadPolicyForCreate(input.policyDestRoot, "symlink")) {
            const err = new Error("Destination path is blocked by a configured read-only host policy") as NodeJS.ErrnoException;
            err.code = "EACCES";
            throw err;
          }
          if (pinnedDestParent) await pinnedDestParent.verifyStillPinned();
          await symlink(linkTarget, rootDestOpenPath);
          const createdLinkSt = await lstat(input.destPath, { bigint: true });
          if (input.onStageRootCreated && hasUsableFileIdentity(createdLinkSt)) {
            await input.onStageRootCreated(input.destPath, {
              dev: String(createdLinkSt.dev),
              ino: String(createdLinkSt.ino),
            });
          }
          return {
            skippedCount: 0,
            skippedReasons: [],
            manifest: {
              rootKind: "file",
              rootSourcePath: input.sourcePath,
              rootSourceDev: srcStat.dev,
              directories: [],
              files: [],
              symlinks: [
                {
                  relativePath: "",
                  sourcePath: input.sourcePath,
                  sourceDev: srcStat.dev,
                  sourceIno: srcStat.ino,
                  linkTarget,
                },
              ],
            },
          };
        }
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
      const policyDestRoot = input.policyDestRoot ? resolve(input.policyDestRoot) : null;
      let skippedCount = 0;
      const skippedReasons: string[] = [];
      const directories: CopiedDirRecord[] = [];
      const files: CopiedFileRecord[] = [];
      const symlinks: CopiedSymlinkRecord[] = [];
      /** Tracks intra-tree hardlink groups (`sourceDev:sourceIno` -> first copied destination record). */
      const copiedHardlinks = new Map<
        string,
        { destPath: string; sha256: string; size: number; destDev: bigint; destIno: bigint }
      >();

      const recordSkip = (reason: string) => {
        skippedCount += 1;
        if (skippedReasons.length < 10 && !skippedReasons.includes(reason)) {
          skippedReasons.push(reason);
        }
      };

      const isExcludedForCopy = (candidatePath: string, depth: number): boolean => {
        const name = basename(candidatePath);
        const resolved = resolve(candidatePath);
        // Exempt ONLY the verified isolation/trash root itself at depth 0 (identity-checked against srcStat below);
        // ALWAYS continue rejecting internal artifacts among descendants (depth > 0)!
        if (depth === 0 && allowedPrefix && resolved === allowedPrefix) {
          return false;
        }
        if (isInternalArtifactName(name)) return true;
        if (allowedPrefix && isPathWithin(allowedPrefix, resolved)) {
          return false;
        }
        return this.roots.isExcludedInternalPath(resolved, name);
      };

      const checkPolicyForRel = (relPath: string, kind: "file" | "directory" | "symlink") => {
        if (!policyDestRoot) return;
        const finalTarget = relPath ? join(policyDestRoot, relPath) : policyDestRoot;
        if (this.roots.isBlockedByReadPolicyForCreate(finalTarget, kind)) {
          const err = new Error(
            `Destination path "${relPath || basename(policyDestRoot)}" is blocked by a configured read-only host policy`,
          ) as NodeJS.ErrnoException;
          err.code = "EACCES";
          throw err;
        }
      };

      const walk = async (
        src: string,
        srcOpenPath: string,
        dst: string,
        dstOpenPath: string,
        relPath: string,
        depth: number,
      ): Promise<boolean> => {
        if (input.shouldCancel()) throw new Error("Operation cancelled");
        if (depth > input.maxDepth) throw new Error(`Copy exceeded maximum path depth (${input.maxDepth})`);
        if (isExcludedForCopy(src, depth)) {
          if (input.strictComplete) {
            throw new Error("Cannot move directory containing FilePort private plugin data");
          }
          recordSkip(`excluded:${basename(src)}`);
          return false;
        }
        const st = await lstat(srcOpenPath, { bigint: true });
        if (depth === 0 && (st.dev !== srcStat.dev || st.ino !== srcStat.ino)) {
          throw new Error(`Source root changed concurrently at start of copy: ${basename(src)}`);
        }
        if (st.isSymbolicLink()) {
          if (input.preserveSymlinks) {
            checkPolicyForRel(relPath, "symlink");
            input.counter.count += 1;
            if (input.counter.count > input.maxEntries) {
              throw new Error(`Copy exceeded maximum entry budget (${input.maxEntries})`);
            }
            const linkTarget = await readlink(srcOpenPath);
            await symlink(linkTarget, dstOpenPath);
            symlinks.push({
              relativePath: relPath,
              sourcePath: src,
              sourceDev: st.dev,
              sourceIno: st.ino,
              linkTarget,
            });
            return true;
          }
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
          checkPolicyForRel(relPath, "directory");
          const dirMode = Number(st.mode) & 0o7777;
          if (!(depth === 0 && input.destRootAlreadyCreated)) {
            if (depth === 0 && pinnedDestParent) {
              await pinnedDestParent.verifyStillPinned();
            }
            await mkdir(dstOpenPath, { recursive: false, mode: 0o700 });
          }
          const dstDirPre = await lstat(dstOpenPath, { bigint: true });
          if (dstDirPre.isSymbolicLink() || !dstDirPre.isDirectory()) {
            throw new Error(`Destination directory changed concurrently: ${basename(dst)}`);
          }
          if (depth === 0 && input.onStageRootCreated && hasUsableFileIdentity(dstDirPre)) {
            await input.onStageRootCreated(dst, { dev: String(dstDirPre.dev), ino: String(dstDirPre.ino) });
          }
          const dirRecord: CopiedDirRecord = {
            relativePath: relPath,
            sourcePath: src,
            sourceDev: st.dev,
            sourceIno: st.ino,
            mode: dirMode,
            atime: st.atime,
            mtime: st.mtime,
            copiedChildNames: [],
          };
          directories.push(dirRecord);

          // Pin BOTH source AND destination directory descriptors on POSIX!
          let pinnedSrcFd: Awaited<ReturnType<typeof open>> | null = null;
          let pinnedDstFd: Awaited<ReturnType<typeof open>> | null = null;
          if (process.platform !== "win32" && typeof constants.O_DIRECTORY === "number") {
            const dirFlags =
              constants.O_RDONLY |
              constants.O_DIRECTORY |
              (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
            pinnedSrcFd = await open(srcOpenPath, dirFlags);
            try {
              pinnedDstFd = await open(dstOpenPath, dirFlags);
            } catch (err) {
              await pinnedSrcFd.close().catch(() => {});
              throw err;
            }
          }
          try {
            let readDirTarget = srcOpenPath;
            let srcChildOpenBase: string | null = null;
            let dstChildOpenBase: string | null = null;
            if (pinnedSrcFd) {
              const fdSt = await pinnedSrcFd.stat({ bigint: true });
              if (!fdSt.isDirectory() || fdSt.dev !== st.dev || fdSt.ino !== st.ino) {
                throw new Error(`Source directory changed concurrently during copy: ${basename(src)}`);
              }
              if (process.platform === "linux" && typeof pinnedSrcFd.fd === "number" && pinnedSrcFd.fd >= 0) {
                readDirTarget = `/proc/self/fd/${pinnedSrcFd.fd}`;
                srcChildOpenBase = readDirTarget;
              }
            }
            if (pinnedDstFd) {
              const dstFdSt = await pinnedDstFd.stat({ bigint: true });
              if (!dstFdSt.isDirectory() || dstFdSt.dev !== dstDirPre.dev || dstFdSt.ino !== dstDirPre.ino) {
                throw new Error(`Destination directory identity changed concurrently: ${basename(dst)}`);
              }
              if (process.platform === "linux" && typeof pinnedDstFd.fd === "number" && pinnedDstFd.fd >= 0) {
                dstChildOpenBase = `/proc/self/fd/${pinnedDstFd.fd}`;
              }
            }
            const children = await readdir(readDirTarget);
            for (const child of children) {
              // On non-Linux, re-verify destination directory identity immediately before each child mutation!
              if (!dstChildOpenBase) {
                const curDst = await lstat(dst, { bigint: true });
                if (curDst.isSymbolicLink() || !curDst.isDirectory() || curDst.dev !== dstDirPre.dev || curDst.ino !== dstDirPre.ino) {
                  throw new Error(`Destination directory was substituted concurrently: ${basename(dst)}`);
                }
              }
              const childRel = relPath ? join(relPath, child) : child;
              const childSrc = join(src, child);
              const childDst = join(dst, child);
              const childSrcOpen = srcChildOpenBase ? `${srcChildOpenBase}/${child}` : childSrc;
              const childDstOpen = dstChildOpenBase ? `${dstChildOpenBase}/${child}` : childDst;
              const copiedChild = await walk(childSrc, childSrcOpen, childDst, childDstOpen, childRel, depth + 1);
              if (copiedChild) {
                dirRecord.copiedChildNames.push(child);
              }
            }
            if (process.platform !== "win32" && !(depth === 0 && input.deferRootDirMode)) {
              if (pinnedDstFd) {
                await pinnedDstFd.chmod(dirMode);
                const postDirStat = await pinnedDstFd.stat();
                if ((postDirStat.mode & 0o777) !== (dirMode & 0o777)) {
                  throw new Error(`Failed to preserve directory permissions on ${basename(dst)}`);
                }
              } else {
                await chmod(dst, dirMode);
                const postDirStat = await lstat(dst);
                if ((postDirStat.mode & 0o777) !== (dirMode & 0o777)) {
                  throw new Error(`Failed to preserve directory permissions on ${basename(dst)}`);
                }
              }
            }
            // Preserve directory timestamps AFTER child population!
            if (pinnedDstFd) {
              await pinnedDstFd.utimes(st.atime, st.mtime).catch(() => {});
            } else {
              await utimes(dst, st.atime, st.mtime).catch(() => {});
            }
          } finally {
            if (pinnedDstFd) await pinnedDstFd.close().catch(() => {});
            if (pinnedSrcFd) await pinnedSrcFd.close().catch(() => {});
          }
          return true;
        }
        if (st.isFile()) {
          checkPolicyForRel(relPath, "file");
          const fileMode = Number(st.mode) & 0o7777;
          const hardlinkKey = hasUsableFileIdentity(st) && st.nlink > 1n ? `${st.dev}:${st.ino}` : null;
          const priorHardlink = hardlinkKey ? copiedHardlinks.get(hardlinkKey) : undefined;
          if (priorHardlink) {
            // Preserve intra-tree hardlink relationship while keeping staged copy isolated from live source!
            try {
              await link(priorHardlink.destPath, dstOpenPath);
              files.push({
                relativePath: relPath,
                sourcePath: src,
                sourceDev: st.dev,
                sourceIno: st.ino,
                sourceRevision: formatRevision(st),
                destSize: priorHardlink.size,
                sha256: priorHardlink.sha256,
                destDev: priorHardlink.destDev,
                destIno: priorHardlink.destIno,
                mode: fileMode,
              });
              return true;
            } catch (linkErr) {
              const code = (linkErr as NodeJS.ErrnoException)?.code;
              if (code === "EEXIST") throw linkErr;
              // Fallback to independent atomic copy if hardlinks unsupported on destination fs.
            }
          }
          if (depth === 0 && pinnedDestParent) {
            await pinnedDestParent.verifyStillPinned();
          }
          const copied = await copySingleFileAtomic(srcOpenPath, dstOpenPath, fileMode, {
            allowReplace: false,
            expectedSrcStat: st,
          });
          if (depth === 0 && input.onStageRootCreated && copied.destIno !== 0n) {
            await input.onStageRootCreated(dst, { dev: String(copied.destDev), ino: String(copied.destIno) });
          }
          if (hardlinkKey) {
            copiedHardlinks.set(hardlinkKey, {
              destPath: dst,
              sha256: copied.sha256,
              size: copied.size,
              destDev: copied.destDev,
              destIno: copied.destIno,
            });
          }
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

      await walk(input.sourcePath, input.sourcePath, input.destPath, rootDestOpenPath, "", 0);
      return {
        skippedCount,
        skippedReasons,
        manifest: {
          rootKind: srcStat.isDirectory() ? "directory" : "file",
          rootSourcePath: input.sourcePath,
          rootSourceDev: rootDev,
          rootDirMode: srcStat.isDirectory() ? Number(srcStat.mode) & 0o7777 : undefined,
          rootDirAtime: srcStat.isDirectory() ? srcStat.atime : undefined,
          rootDirMtime: srcStat.isDirectory() ? srcStat.mtime : undefined,
          directories,
          files,
          symlinks,
        },
      };
    } finally {
      if (pinnedDestParent) await pinnedDestParent.close();
    }
  }

  /**
   * Moves a LIVE user directory to `destDir` using PRIVATE STAGING so a read error, cancellation,
   * budget limit, authority revocation, or read-only policy block NEVER leaves a partial visible `destDir`:
   * 1. Requires a live `checkAuthority()` callback (enforced before staging, per-entry, before publish, and per-cleanup!).
   * 2. Stages the full tree into a private `0700` sibling `.fileport-stage-<rand>` dir (preserving symlinks without
   *    following & intra-tree hardlinks, and validating every final path against read-only host policy).
   * 3. On ANY failure during staging, cleans ONLY the identity-verified private stage (`destDir` was NEVER created!).
   * 4. Re-validates live authority & ALL manifest final paths against current policy right before publishing.
   * 5. Exclusively claims `destDir` (`mkdir(..., { recursive: false })`) and moves staged top-level children in.
   *    If publishing is interrupted and rollback cannot empty `destDir`, returns `partialOutcome: true` and preserves `sourceDir`!
   * 6. Verifies ALL published files (full SHA-256) and symlink targets on `destDir`, restores `destDir` mode,
   *    then performs isolated SHA-256-verified source cleanup with live `checkAuthority()`.
   */
  async publishLiveDirectoryNoReplace(input: {
    session?: SessionRecord;
    sourceDir: string;
    destDir: string;
    expectedSourceIdentity?: ObjectIdentity;
    expectedDestParentIdentity?: ObjectIdentity;
    detectUnsupportedMetadata?: boolean;
    maxDepth: number;
    maxEntries: number;
    shouldCancel?: () => boolean;
    /** REQUIRED live write-authority callback checked continuously across staging, publish, and cleanup! */
    checkAuthority: () => boolean;
    preserveSymlinks?: boolean;
    allowSourcePrefix?: string;
    onStageCreated?: (stageDir: string, stageIdentity: ObjectIdentity) => Promise<void>;
    onBeforePublish?: () => Promise<void>;
    onManifestCopied?: (manifest: CopiedTreeManifest) => Promise<void>;
    onBeforeIsolateSourceFile?: (info: { sourcePath: string; isolatedPath: string; sourceIdentity: ObjectIdentity }) => Promise<void>;
  }): Promise<{
    manifest: CopiedTreeManifest;
    cleanup: ManifestCleanupResult;
    partialOutcome?: boolean;
    partialReason?: string;
  }> {
    const assertAuthorized = () => {
      if (input.shouldCancel?.()) throw new Error("Operation cancelled");
      if (!input.checkAuthority()) {
        const err = new Error("Write authority was revoked during directory move") as NodeJS.ErrnoException;
        err.code = "EACCES";
        throw err;
      }
    };
    assertAuthorized();

    const srcStat = await lstat(input.sourceDir, { bigint: true });
    if (srcStat.isSymbolicLink() || !srcStat.isDirectory()) {
      throw new Error(`Source is not a regular directory: ${basename(input.sourceDir)}`);
    }
    if (input.expectedSourceIdentity) {
      if (
        !hasUsableFileIdentity(input.expectedSourceIdentity) ||
        !hasUsableFileIdentity(srcStat) ||
        String(srcStat.dev) !== input.expectedSourceIdentity.dev ||
        String(srcStat.ino) !== input.expectedSourceIdentity.ino
      ) {
        throw new Error(`Authorized source directory identity changed before move: ${basename(input.sourceDir)}`);
      }
    }
    if (input.detectUnsupportedMetadata) {
      const unsupportedMeta = await detectUnsupportedExtendedMetadata(input.sourceDir);
      if (unsupportedMeta) {
        const err = new Error(unsupportedMeta) as NodeJS.ErrnoException;
        err.code = "EOPNOTSUPP";
        throw err;
      }
    }
    const targetMode = Number(srcStat.mode) & 0o7777;
    if (await statOptional(input.destDir)) {
      const existsErr = new Error(`Destination already exists: ${basename(input.destDir)}`) as NodeJS.ErrnoException;
      existsErr.code = "EEXIST";
      throw existsErr;
    }

    const stageDir = join(dirname(input.destDir), `${STAGING_PREFIX}${process.pid}-${randomCap().slice(0, 12)}`);
    await mkdir(stageDir, { recursive: false, mode: 0o700 });
    const stageSt = await lstat(stageDir, { bigint: true });
    const stageIdentity: ObjectIdentity = { dev: String(stageSt.dev), ino: String(stageSt.ino) };
    let stageOwnedActive = true;

    try {
      if (input.onStageCreated) {
        await input.onStageCreated(stageDir, stageIdentity);
      }

      const { manifest } = await this.copyTreeSafe({
        session: input.session,
        sourcePath: input.sourceDir,
        destPath: stageDir,
        expectedSourceIdentity: input.expectedSourceIdentity ?? { dev: String(srcStat.dev), ino: String(srcStat.ino) },
        expectedDestParentIdentity: input.expectedDestParentIdentity,
        maxDepth: input.maxDepth,
        maxEntries: input.maxEntries,
        counter: { count: 0 },
        shouldCancel: () => Boolean(input.shouldCancel?.() || !input.checkAuthority()),
        strictComplete: true,
        preserveSymlinks: input.preserveSymlinks ?? true,
        policyDestRoot: input.destDir,
        allowSourcePrefix: input.allowSourcePrefix,
        deferRootDirMode: true,
        destRootAlreadyCreated: true,
      });

      assertAuthorized();
      const policyEntries: Array<{ relPath: string; kind: "file" | "directory" | "symlink" }> = [
        ...manifest.directories.filter((d) => d.relativePath.length > 0).map((d) => ({ relPath: d.relativePath, kind: "directory" as const })),
        ...manifest.files.map((f) => ({ relPath: f.relativePath, kind: "file" as const })),
        ...(manifest.symlinks ?? []).map((s) => ({ relPath: s.relativePath, kind: "symlink" as const })),
      ];
      this.roots.assertTreePathsNotBlockedByReadPolicy(input.destDir, policyEntries);

      if (input.onManifestCopied) {
        await input.onManifestCopied(manifest);
      }
      if (input.onBeforePublish) {
        await input.onBeforePublish();
      }
      // Re-verify BOTH live root authority AND full descendant read-only policy IMMEDIATELY BEFORE publication!
      assertAuthorized();
      this.roots.assertTreePathsNotBlockedByReadPolicy(input.destDir, policyEntries);

      // Publish the complete private stage into `destDir` exclusively!
      const pub = await publishDirectoryNoReplace(stageDir, input.destDir, {
        finalMode: targetMode,
        expectedSrcStat: stageSt,
        preserveAtime: manifest.rootDirAtime ?? srcStat.atime,
        preserveMtime: manifest.rootDirMtime ?? srcStat.mtime,
      });
      stageOwnedActive = false;
      if (pub.partialDestinationLeft) {
        return {
          manifest,
          cleanup: {
            fullyCleaned: false,
            preservedPaths: [basename(input.sourceDir)],
            errors: [pub.sourceCleanupError ?? "Partial destination remained; original source preserved intact"],
          },
          partialOutcome: true,
          partialReason: pub.sourceCleanupError ?? "Interrupted while publishing staged directory; original source preserved",
        };
      }

      // Verify ALL published bytes (full SHA-256) and symlink targets on `destDir` BEFORE touching live source!
      await verifyPublishedTreeManifestOnDestination(manifest, input.destDir);

      // Cleanup source with continuous live authority checks, revision + SHA-256 verification, and pinned isolation!
      const cleanup = await removeVerifiedManifestSource(
        manifest,
        () => Boolean(input.shouldCancel?.() || !input.checkAuthority()),
        input.onBeforeIsolateSourceFile,
      );
      return { manifest, cleanup };
    } catch (error) {
      if (stageOwnedActive) {
        await removeOwnedStageTree(stageDir, stageIdentity).catch(() => {});
      }
      throw error;
    }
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
 * Verifies AFTER publishing and BEFORE deleting source that EVERY directory, regular file, and
 * preserved symlink in `manifest` is present at `publishedRootPath` with matching size, exact
 * SHA-256 content digest (`O_NOFOLLOW`), and exact symlink target (`readlink`)!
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
  for (const sym of manifest.symlinks ?? []) {
    const dstPath = sym.relativePath ? join(publishedRootPath, sym.relativePath) : publishedRootPath;
    const st = await statOptional(dstPath);
    if (!st || !st.isSymbolicLink()) {
      throw new Error(`Published destination symlink missing during verification: ${sym.relativePath || basename(publishedRootPath)}`);
    }
    const actualTarget = await readlink(dstPath);
    if (actualTarget !== sym.linkTarget) {
      throw new Error(`Published destination symlink target mismatch: ${sym.relativePath || basename(publishedRootPath)}`);
    }
  }
}

/**
 * Manifest-driven bottom-up source remover for moves/trash:
 * - NEVER enumerates and deletes arbitrary entries!
 * - Isolates EVERY candidate file into an exclusive private `0700` `.fileport-iso-*` directory
 *   before verifying BOTH `(dev, ino)` AND full byte-for-byte SHA-256 against `file.sha256`!
 *   (Defeats same-size, timestamp-preserving edits and source-name replacement races!)
 * - If verification fails, restores the isolated file back to `sourcePath` EXCLUSIVELY (`link`+`unlink`),
 *   or preserves it safely on disk if a competing file took over `sourcePath`.
 * - Removes ONLY manifest symlinks with matching `(dev, ino, linkTarget)` and ONLY manifest
 *   directories (deepest first) with matching `(dev, ino)` that are completely empty.
 */
export async function removeVerifiedManifestSource(
  manifest: CopiedTreeManifest,
  shouldAbort?: () => boolean,
  onBeforeIsolateFile?: (info: { sourcePath: string; isolatedPath: string; sourceIdentity: ObjectIdentity }) => Promise<void>,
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
      let isoParentOpBase = parentDir;
      if (process.platform !== "win32" && typeof constants.O_DIRECTORY === "number") {
        const dirFlags =
          constants.O_RDONLY |
          constants.O_DIRECTORY |
          (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
        parentFd = await open(parentDir, dirFlags);
        if (process.platform === "linux" && typeof parentFd.fd === "number" && parentFd.fd >= 0) {
          isoParentOpBase = `/proc/self/fd/${parentFd.fd}`;
          targetOpPath = `${isoParentOpBase}/${childName}`;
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
        Number(st.size) !== file.destSize ||
        formatRevision(st) !== file.sourceRevision
      ) {
        preservedPaths.push(label);
        continue;
      }

      // Isolate the candidate under a fresh exclusive private `0700` directory BEFORE computing
      // its SHA-256 and unlinking so concurrent writers/renamers cannot slip past verification!
      const isoDirName = `${ISOLATE_PREFIX}${process.pid}-${randomCap().slice(0, 10)}`;
      const isoDirOp = `${isoParentOpBase}/${isoDirName}`;
      const isoDirReal = join(parentDir, isoDirName);
      const isoItemOp = `${isoDirOp}/item`;
      const isoItemReal = join(isoDirReal, "item");
      await mkdir(isoDirOp, { recursive: false, mode: 0o700 });
      if (onBeforeIsolateFile) {
        try {
          await onBeforeIsolateFile({
            sourcePath: file.sourcePath,
            isolatedPath: isoItemReal,
            sourceIdentity: { dev: String(file.sourceDev), ino: String(file.sourceIno) },
          });
        } catch (cbErr) {
          await rmdir(isoDirOp).catch(() => {});
          throw cbErr;
        }
      }
      if (shouldAbort?.()) {
        await rmdir(isoDirOp).catch(() => {});
        errors.push("Cleanup aborted before isolating source file");
        break;
      }
      let movedToIso = false;
      try {
        await rename(targetOpPath, isoItemOp);
        movedToIso = true;
      } catch (renErr) {
        await rmdir(isoDirOp).catch(() => {});
        throw renErr;
      }

      if (movedToIso) {
        // Keep isolation directory pinned on Linux so verification and unlink operate on the pinned dirfd!
        let isoDirFd: Awaited<ReturnType<typeof open>> | null = null;
        let isoItemPinnedOp = isoItemReal;
        let verifiedMatch = false;
        try {
          if (process.platform === "linux" && typeof constants.O_DIRECTORY === "number") {
            const dirFlags =
              constants.O_RDONLY |
              constants.O_DIRECTORY |
              (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
            isoDirFd = await open(isoDirOp, dirFlags);
            if (typeof isoDirFd.fd === "number" && isoDirFd.fd >= 0) {
              isoItemPinnedOp = `/proc/self/fd/${isoDirFd.fd}/item`;
            }
          }
          const isoSt = await statOptional(isoItemPinnedOp);
          if (
            isoSt &&
            !isoSt.isSymbolicLink() &&
            isoSt.isFile() &&
            isoSt.dev === file.sourceDev &&
            isoSt.ino === file.sourceIno &&
            Number(isoSt.size) === file.destSize &&
            formatRevision(isoSt) === file.sourceRevision
          ) {
            const { sha256, stat: postHashStat } = await hashFileNoFollow(isoItemPinnedOp);
            if (
              postHashStat.dev === file.sourceDev &&
              postHashStat.ino === file.sourceIno &&
              Number(postHashStat.size) === file.destSize &&
              formatRevision(postHashStat) === file.sourceRevision &&
              sha256 === file.sha256
            ) {
              verifiedMatch = true;
            }
          }
        } catch {
          verifiedMatch = false;
        }

        // Recheck live authority/cancellation IMMEDIATELY BEFORE unlinking after hashing!
        const abortedBeforeUnlink = Boolean(shouldAbort?.());
        try {
          if (verifiedMatch && !abortedBeforeUnlink) {
            await unlink(isoItemPinnedOp);
            if (isoDirFd) {
              await isoDirFd.close().catch(() => {});
              isoDirFd = null;
            }
            await rmdir(isoDirOp).catch(() => rmdir(isoDirReal).catch(() => {}));
          } else {
            if (isoDirFd) {
              await isoDirFd.close().catch(() => {});
              isoDirFd = null;
            }
            // Content, revision, identity differed OR authority revoked during hash: restore exclusively!
            const restored = await rollbackBackupSafe(isoItemReal, file.sourcePath, {
              dev: String(file.sourceDev),
              ino: String(file.sourceIno),
            });
            if (restored.restored) {
              await rmdir(isoDirOp).catch(() => rmdir(isoDirReal).catch(() => {}));
            } else {
              errors.push(`${label}: Modified or unrevoked candidate preserved in ${isoDirName}`);
            }
            preservedPaths.push(label);
            if (abortedBeforeUnlink) {
              errors.push("Cleanup aborted after write authority changed during verification");
              break;
            }
          }
        } finally {
          if (isoDirFd) await isoDirFd.close().catch(() => {});
        }
      }
    } catch (error) {
      preservedPaths.push(label);
      errors.push(`${label}: ${error instanceof Error ? error.message : String(error)}`);
    } finally {
      if (parentFd) await parentFd.close().catch(() => {});
    }
  }

  for (const sym of manifest.symlinks ?? []) {
    if (shouldAbort?.()) {
      errors.push("Cleanup aborted before all source symlinks were removed");
      break;
    }
    const label = sym.relativePath || basename(sym.sourcePath);
    try {
      const st = await statOptional(sym.sourcePath);
      if (!st) continue;
      if (!st.isSymbolicLink() || st.dev !== sym.sourceDev || st.ino !== sym.sourceIno) {
        preservedPaths.push(label);
        continue;
      }
      const curTarget = await readlink(sym.sourcePath);
      if (curTarget !== sym.linkTarget) {
        preservedPaths.push(label);
        continue;
      }
      await unlink(sym.sourcePath);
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

/**
 * Publishes a staged symlink to `destPath` EXCLUSIVELY via OS-atomic `symlink(target, destPath)`
 * (throws `EEXIST` if any entry exists at `destPath`, NEVER overwriting a competing entry!).
 */
export async function publishSymlinkNoReplace(
  stagedSymlinkPath: string,
  destPath: string,
  options: { removeSource?: boolean } = {},
): Promise<PublishResult> {
  const removeSource = options.removeSource !== false;
  const target = await readlink(stagedSymlinkPath);
  await symlink(target, destPath);
  await syncDirectory(dirname(destPath)).catch(() => {});
  if (!removeSource) return { sourceRemoved: false };
  try {
    await unlink(stagedSymlinkPath);
    await syncDirectory(dirname(stagedSymlinkPath)).catch(() => {});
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
 * Moves a single regular file (or symlink) on the SAME volume WITHOUT EVER:
 * 1. Overwriting a competing entry at `destPath` (`link` is OS-atomic exclusive, `EEXIST` on conflict!),
 * 2. Isolating/hiding a live source file on a volume that lacks hard-link support (`assertVolumeSupportsHardLinks` runs first!), OR
 * 3. Unlinking a newly-saved competing file that took over `srcPath` between `link` and `unlink`!
 * Isolates `srcPath` inside an exclusive private `0700` `.fileport-iso-*` directory first (with optional
 * write-ahead journal callback BEFORE `rename`), verifies exact `(dev, ino)` & `expectedRev` inside isolation,
 * publishes exclusively to `destPath`, and cleans the isolated copy safely.
 */
export async function moveFileSameVolumeIsolated(
  srcPath: string,
  destPath: string,
  options: {
    expectedSrcStat?: BigIntStats;
    expectedRev?: string;
    mode?: number;
    checkAuthority?: () => boolean;
    onBeforeIsolate?: (isolatedPath: string, srcIdentity: ObjectIdentity) => Promise<void>;
    onUnrestoredDisplacement?: (info: {
      backupPath: string;
      actualIdentity?: ObjectIdentity;
      reason: string;
    }) => Promise<void>;
    linkImpl?: (existingPath: string, newPath: string) => Promise<void>;
  } = {},
): Promise<PublishResult> {
  if (options.checkAuthority && !options.checkAuthority()) {
    const err = new Error("Write access revoked before file move") as NodeJS.ErrnoException;
    err.code = "EACCES";
    throw err;
  }
  const preStat = options.expectedSrcStat ?? (await lstat(srcPath, { bigint: true }));
  const srcIdentity: ObjectIdentity = { dev: String(preStat.dev), ino: String(preStat.ino) };
  if (options.expectedRev && formatRevision(preStat) !== options.expectedRev) {
    const err = new Error("Source file changed concurrently before move") as NodeJS.ErrnoException;
    err.code = "REVISION_MISMATCH";
    throw err;
  }

  if (!preStat.isSymbolicLink()) {
    const destParentStat = await lstat(dirname(destPath), { bigint: true });
    if (preStat.dev !== destParentStat.dev) {
      const exdev = new Error("Cross-device link not permitted") as NodeJS.ErrnoException;
      exdev.code = "EXDEV";
      throw exdev;
    }
    // Fail closed BEFORE isolating/hiding the live source file if the volume does not support hard links!
    await assertVolumeSupportsHardLinks(dirname(destPath), options.linkImpl);
  }

  const isoDir = join(dirname(srcPath), `${ISOLATE_PREFIX}${process.pid}-${randomCap().slice(0, 10)}`);
  const isoItem = join(isoDir, "item");
  await mkdir(isoDir, { recursive: false, mode: 0o700 });
  let isolated = false;
  try {
    if (options.onBeforeIsolate) {
      await options.onBeforeIsolate(isoItem, srcIdentity);
    }
    if (options.checkAuthority && !options.checkAuthority()) {
      const err = new Error("Write access revoked before isolating source file") as NodeJS.ErrnoException;
      err.code = "EACCES";
      throw err;
    }
    await rename(srcPath, isoItem);
    isolated = true;
    await syncDirectory(dirname(srcPath)).catch(() => {});

    let isoStat: BigIntStats | null = null;
    let actualIsoIdentity: ObjectIdentity | undefined;
    let postInspectErr: string | null = null;
    try {
      isoStat = await statOptional(isoItem);
      if (isoStat && hasUsableFileIdentity(isoStat)) {
        actualIsoIdentity = { dev: String(isoStat.dev), ino: String(isoStat.ino) };
      }
    } catch (inspectErr) {
      postInspectErr = inspectErr instanceof Error ? inspectErr.message : String(inspectErr);
    }

    const identityMismatch =
      !isoStat || String(isoStat.dev) !== srcIdentity.dev || String(isoStat.ino) !== srcIdentity.ino;
    const revMismatch = Boolean(isoStat && options.expectedRev && formatRevision(isoStat) !== options.expectedRev);
    if (postInspectErr || identityMismatch || revMismatch) {
      const reason = postInspectErr
        ? `Post-isolation inspection failed: ${postInspectErr}`
        : "Source file changed concurrently during isolation";
      const rb = await rollbackBackupSafe(isoItem, srcPath, actualIsoIdentity, options.linkImpl);
      if (rb.restored) {
        await syncDirectory(dirname(srcPath)).catch(() => {});
        await rmdir(isoDir).catch(() => {});
        isolated = false;
        const err = new Error(reason) as NodeJS.ErrnoException;
        err.code = "REVISION_MISMATCH";
        throw err;
      }
      isolated = false;
      const fullReason = `${reason} (restore blocked: ${rb.reason ?? "source path occupied"})`;
      await options.onUnrestoredDisplacement?.({
        backupPath: isoItem,
        actualIdentity: actualIsoIdentity,
        reason: fullReason,
      });
      throw new DisplacementUncertainError(fullReason, isoItem, actualIsoIdentity);
    }

    if (options.checkAuthority && !options.checkAuthority()) {
      const rb = await rollbackBackupSafe(isoItem, srcPath, actualIsoIdentity, options.linkImpl);
      if (rb.restored) {
        await syncDirectory(dirname(srcPath)).catch(() => {});
        await rmdir(isoDir).catch(() => {});
        isolated = false;
        const err = new Error("Write access revoked before publishing moved file") as NodeJS.ErrnoException;
        err.code = "EACCES";
        throw err;
      }
      isolated = false;
      const fullReason = `Write access revoked before publishing moved file (restore blocked: ${rb.reason ?? "source path occupied"})`;
      await options.onUnrestoredDisplacement?.({
        backupPath: isoItem,
        actualIdentity: actualIsoIdentity,
        reason: fullReason,
      });
      throw new DisplacementUncertainError(fullReason, isoItem, actualIsoIdentity);
    }

    if (isoStat!.isSymbolicLink()) {
      const pubSym = await publishSymlinkNoReplace(isoItem, destPath, { removeSource: true });
      isolated = false;
      if (pubSym.sourceRemoved) {
        await rmdir(isoDir).catch(() => {});
      }
      return pubSym;
    }

    const pub = await publishFileNoReplace(isoItem, destPath, {
      removeSource: true,
      mode: options.mode ?? Number(isoStat!.mode) & 0o7777,
      linkImpl: options.linkImpl,
    });
    isolated = false;
    if (pub.sourceRemoved) {
      await rmdir(isoDir).catch(() => {});
    }
    return pub;
  } catch (error) {
    if (error instanceof DisplacementUncertainError) {
      throw error;
    }
    if (isolated) {
      const curIsoSt = await statOptional(isoItem);
      const curIsoId =
        curIsoSt && hasUsableFileIdentity(curIsoSt)
          ? { dev: String(curIsoSt.dev), ino: String(curIsoSt.ino) }
          : undefined;
      const restored = await rollbackBackupSafe(isoItem, srcPath, curIsoId, options.linkImpl);
      if (restored.restored) {
        await syncDirectory(dirname(srcPath)).catch(() => {});
        await rmdir(isoDir).catch(() => {});
        throw error;
      }
      const fullReason = `Failed to restore isolated source after error (${error instanceof Error ? error.message : String(error)}; restore blocked: ${restored.reason ?? "source path occupied"})`;
      await options.onUnrestoredDisplacement?.({
        backupPath: isoItem,
        actualIdentity: curIsoId,
        reason: fullReason,
      });
      throw new DisplacementUncertainError(fullReason, isoItem, curIsoId);
    } else {
      await rmdir(isoDir).catch(() => {});
    }
    throw error;
  }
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
  options: { removeSource?: boolean; mode?: number; linkImpl?: (existingPath: string, newPath: string) => Promise<void> } = {},
): Promise<PublishResult> {
  const removeSource = options.removeSource !== false;
  const doLink = options.linkImpl ?? link;
  try {
    await doLink(srcPath, destPath);
    await syncDirectory(dirname(destPath)).catch(() => {});
    if (!removeSource) return { sourceRemoved: false };
    try {
      await unlink(srcPath);
      await syncDirectory(dirname(srcPath)).catch(() => {});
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
  backupKind: "file" | "dir";
  originalMode?: number;
}

export interface PlannedBackup extends VerifiedBackupResult {
  destPath: string;
  requireEmptyDir: boolean;
}

/**
 * Step 1 of write-ahead verified displacement: validates the existing destination (`(dev, ino)`,
 * exact revision, entry kind, mountpoint/protection, and directory emptiness) and allocates the
 * unique hidden backup pathname BEFORE any filesystem rename occurs so callers can durably record it!
 */
export async function planDisplacedBackup(input: {
  destPath: string;
  expectedIdentity?: ObjectIdentity;
  expectedRev?: string;
  expectedKind: EntryKind;
  requireEmptyDir?: boolean;
  assertAllowed?: () => void;
}): Promise<PlannedBackup> {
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
  return {
    destPath: input.destPath,
    backupPath,
    backupIdentity: curIdentity,
    expectedRev: curRev,
    kind: curKind,
    backupKind: cur.isDirectory() ? "dir" : "file",
    originalMode: Number(cur.mode) & 0o777,
    requireEmptyDir: Boolean(input.requireEmptyDir),
  };
}

/**
 * Step 2 of write-ahead verified displacement: executes `rename(destPath, backupPath)` AFTER the
 * caller durably recorded `plan.backupPath` & `plan.backupIdentity`, taking IMMEDIATE rollback
 * responsibility from the successful rename onward!
 * - If a competing editor replaced `destPath` between planning and rename, restores the ACTUAL
 *   displaced object (by its actual `(dev, ino)` — never rejecting rollback on stale planned identity!).
 * - If restoration is blocked or post-rename inspection fails, invokes `onUnrestoredDisplacement`
 *   and throws `DisplacementUncertainError` so callers persist actual identity and return `indeterminate`.
 */
export async function executeDisplacedBackupVerified(
  plan: PlannedBackup,
  assertAllowed?: () => void,
  options: {
    onUnrestoredDisplacement?: (info: {
      backupPath: string;
      actualIdentity?: ObjectIdentity;
      reason: string;
    }) => Promise<void>;
    linkImpl?: (existingPath: string, newPath: string) => Promise<void>;
  } = {},
): Promise<VerifiedBackupResult> {
  assertAllowed?.();
  await rename(plan.destPath, plan.backupPath);
  await syncDirectory(dirname(plan.destPath)).catch(() => {});

  let actualBakSt: BigIntStats | null = null;
  let actualIdentity: ObjectIdentity | undefined;
  let postMismatchReason: string | null = null;
  try {
    actualBakSt = await statOptional(plan.backupPath);
    if (actualBakSt && hasUsableFileIdentity(actualBakSt)) {
      actualIdentity = { dev: String(actualBakSt.dev), ino: String(actualBakSt.ino) };
    }
    if (!actualBakSt || String(actualBakSt.dev) !== plan.backupIdentity.dev || String(actualBakSt.ino) !== plan.backupIdentity.ino) {
      postMismatchReason = "Displaced backup identity mismatch (destination replaced between plan and rename)";
    } else if (formatRevision(actualBakSt) !== plan.expectedRev && !actualBakSt.isDirectory()) {
      postMismatchReason = "Displaced file was modified in-place during displacement";
    } else if (actualBakSt.isDirectory() && plan.requireEmptyDir) {
      const postChildren = await readdir(plan.backupPath);
      if (postChildren.length > 0) {
        postMismatchReason = "Displaced directory gained new children during displacement";
      }
    }
  } catch (inspectErr) {
    postMismatchReason = `Post-displacement inspection failed: ${inspectErr instanceof Error ? inspectErr.message : String(inspectErr)}`;
  }

  if (postMismatchReason) {
    // Roll back using the ACTUAL displaced object's identity (so a competing editor's save is restored cleanly!).
    const rb = await rollbackBackupSafe(plan.backupPath, plan.destPath, actualIdentity, options.linkImpl);
    if (rb.restored) {
      await syncDirectory(dirname(plan.destPath)).catch(() => {});
      const err = new Error(postMismatchReason) as NodeJS.ErrnoException;
      err.code = "REVISION_MISMATCH";
      throw err;
    }
    await options.onUnrestoredDisplacement?.({
      backupPath: plan.backupPath,
      actualIdentity,
      reason: `${postMismatchReason} (rollback blocked: ${rb.reason ?? "destination occupied"})`,
    });
    throw new DisplacementUncertainError(
      `${postMismatchReason}; displaced object preserved at ${basename(plan.backupPath)}`,
      plan.backupPath,
      actualIdentity,
    );
  }

  return {
    backupPath: plan.backupPath,
    backupIdentity: plan.backupIdentity,
    expectedRev: formatRevision(actualBakSt!),
    kind: plan.kind,
    backupKind: plan.backupKind,
    originalMode: Number(actualBakSt!.mode) & 0o7777,
  };
}

/**
 * Write-ahead verified displacement helper: plans the backup, invokes `onBeforeRename(plan)` so
 * callers durably persist `backupPath`, `backupIdentity`, `backupExpectedRev`, and `backupKind`
 * BEFORE moving the original, then executes and post-verifies the displacement!
 */
export async function createDisplacedBackupVerified(input: {
  destPath: string;
  expectedIdentity?: ObjectIdentity;
  expectedRev?: string;
  expectedKind: EntryKind;
  requireEmptyDir?: boolean;
  assertAllowed?: () => void;
  onBeforeRename?: (plan: PlannedBackup) => Promise<void>;
  onUnrestoredDisplacement?: (info: {
    backupPath: string;
    actualIdentity?: ObjectIdentity;
    reason: string;
  }) => Promise<void>;
  linkImpl?: (existingPath: string, newPath: string) => Promise<void>;
}): Promise<VerifiedBackupResult> {
  const plan = await planDisplacedBackup(input);
  if (input.onBeforeRename) {
    await input.onBeforeRename(plan);
  }
  return executeDisplacedBackupVerified(plan, input.assertAllowed, {
    onUnrestoredDisplacement: input.onUnrestoredDisplacement,
    linkImpl: input.linkImpl,
  });
}

/**
 * Safely disposes a displaced backup AFTER replacement succeeded:
 * - For directories that were verified empty: uses kernel `rmdir` ONLY (guaranteed to fail with
 *   `ENOTEMPTY` instead of recursively wiping any unexpected children!).
 * - For regular files: re-verifies usable `(dev, ino)` AND exact `expectedRev` before unlinking (preserving
 *   any concurrently modified backup or zero-inode object!).
 */
export async function disposeVerifiedBackup(backup: VerifiedBackupResult): Promise<{ disposed: boolean; reason?: string }> {
  if (!hasUsableFileIdentity(backup.backupIdentity)) {
    return { disposed: false, reason: "Backup lacks usable non-zero file identity; preserved on disk" };
  }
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
  const res = await unlinkIfOwned(backup.backupPath, BigInt(backup.backupIdentity.dev), BigInt(backup.backupIdentity.ino));
  if (!res.unlinked) {
    return { disposed: false, reason: res.reason ?? "Backup file could not be safely unlinked; preserved on disk" };
  }
  return { disposed: true };
}

/**
 * Publishes an ALREADY-COPIED disposable staging directory `srcDir` into `destDir` WITHOUT EVER
 * overwriting a competing entry (file, symlink, OR empty directory) at the root OR any child:
 * - Regular files: exclusive `link` + `unlink` (records installed `(dev, ino)`).
 * - Symlinks: exclusive `readlink` + `symlink` + identity-verified `unlinkIfOwned` (records installed `(dev, ino)`).
 * - Subdirectories: native exclusive `rename` on Windows; recursive exclusive `publishDirectoryNoReplace` on POSIX!
 * - Rollback verifies EVERY installed child's exact `(dev, ino)` before returning it, leaving any competing
 *   replacement untouched and surfacing `partialDestinationLeft: true`!
 */
export async function publishDirectoryNoReplace(
  srcDir: string,
  destDir: string,
  options: {
    finalMode?: number;
    expectedSrcStat?: BigIntStats;
    preserveAtime?: Date;
    preserveMtime?: Date;
  } = {},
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

  const targetMode = typeof options.finalMode === "number" ? options.finalMode & 0o7777 : Number(srcStat.mode) & 0o7777;
  // OS-atomic exclusive directory creation — fails with EEXIST if ANY file, symlink, or empty dir exists!
  await mkdir(destDir, { recursive: false, mode: 0o700 });

  const installedChildren: Array<{ name: string; kind: "dir" | "symlink" | "file"; installedId: ObjectIdentity }> = [];
  const sourceCleanupErrors: string[] = [];

  try {
    const children = await readdir(srcDir);
    for (const child of children) {
      const srcChild = join(srcDir, child);
      const dstChild = join(destDir, child);
      const childStat = await lstat(srcChild, { bigint: true });
      if (childStat.isDirectory()) {
        if (process.platform === "win32") {
          // Windows MoveFileExW on directories is natively exclusive (never overwrites files or dirs).
          await rename(srcChild, dstChild);
          installedChildren.push({
            name: child,
            kind: "dir",
            installedId: { dev: String(childStat.dev), ino: String(childStat.ino) },
          });
        } else {
          const subPub = await publishDirectoryNoReplace(srcChild, dstChild, {
            finalMode: Number(childStat.mode) & 0o7777,
            expectedSrcStat: childStat,
            preserveAtime: childStat.atime,
            preserveMtime: childStat.mtime,
          });
          const dstSubSt = await lstat(dstChild, { bigint: true });
          installedChildren.push({
            name: child,
            kind: "dir",
            installedId: { dev: String(dstSubSt.dev), ino: String(dstSubSt.ino) },
          });
          if (subPub.partialDestinationLeft) {
            throw new Error(subPub.sourceCleanupError ?? `Partial subdirectory publish for ${child}`);
          }
          if (!subPub.sourceRemoved && subPub.sourceCleanupError) {
            sourceCleanupErrors.push(`${child}: ${subPub.sourceCleanupError}`);
          }
        }
      } else if (childStat.isSymbolicLink()) {
        // OS-atomic exclusive symlink creation (NEVER overwrite-capable rename on POSIX!).
        const pubSym = await publishSymlinkNoReplace(srcChild, dstChild);
        const dstSymSt = await lstat(dstChild, { bigint: true });
        installedChildren.push({
          name: child,
          kind: "symlink",
          installedId: { dev: String(dstSymSt.dev), ino: String(dstSymSt.ino) },
        });
        if (!pubSym.sourceRemoved && pubSym.sourceCleanupError) {
          sourceCleanupErrors.push(`${child}: ${pubSym.sourceCleanupError}`);
        }
      } else {
        const pub = await publishFileNoReplace(srcChild, dstChild, {
          removeSource: true,
          mode: Number(childStat.mode) & 0o7777,
        });
        installedChildren.push({
          name: child,
          kind: "file",
          installedId: { dev: String(childStat.dev), ino: String(childStat.ino) },
        });
        if (!pub.sourceRemoved && pub.sourceCleanupError) {
          sourceCleanupErrors.push(`${child}: ${pub.sourceCleanupError}`);
        }
      }
    }

    if (process.platform !== "win32") {
      await chmod(destDir, targetMode);
      const postModeStat = await lstat(destDir);
      if ((postModeStat.mode & 0o777) !== (targetMode & 0o777)) {
        throw new Error(`Failed to preserve directory permissions on ${basename(destDir)}`);
      }
    }
    if (options.preserveAtime && options.preserveMtime) {
      await utimes(destDir, options.preserveAtime, options.preserveMtime).catch(() => {});
    }
    await syncDirectory(destDir).catch(() => {});
    await syncDirectory(dirname(destDir)).catch(() => {});
  } catch (error) {
    // Identity-verified rollback: ONLY return a child if its current `(dev, ino)` STILL matches what
    // we installed (NEVER pull a competing replacement child into disposable staging!).
    let allReturned = true;
    const unreturned: string[] = [];
    for (let i = installedChildren.length - 1; i >= 0; i -= 1) {
      const item = installedChildren[i];
      const srcChild = join(srcDir, item.name);
      const dstChild = join(destDir, item.name);
      const curDst = await statOptional(dstChild);
      const curSrc = await statOptional(srcChild);
      if (
        !curDst ||
        curSrc ||
        !hasUsableFileIdentity(item.installedId) ||
        String(curDst.dev) !== item.installedId.dev ||
        String(curDst.ino) !== item.installedId.ino
      ) {
        allReturned = false;
        unreturned.push(item.name);
        continue;
      }
      try {
        if (item.kind === "file") {
          await publishFileNoReplace(dstChild, srcChild, { removeSource: true });
        } else if (item.kind === "symlink") {
          await publishSymlinkNoReplace(dstChild, srcChild);
        } else if (process.platform === "win32") {
          await rename(dstChild, srcChild);
        } else {
          // On POSIX, only return a subdirectory if it is still empty; leave populated/modified subdirs untouched!
          const subKids = await readdir(dstChild).catch(() => null);
          if (subKids && subKids.length === 0) {
            await mkdir(srcChild, { recursive: false, mode: 0o700 });
            await rmdir(dstChild);
          } else {
            allReturned = false;
            unreturned.push(item.name);
          }
        }
      } catch {
        allReturned = false;
        unreturned.push(item.name);
      }
    }
    if (allReturned) {
      const removed = await rmdir(destDir).then(() => true, () => false);
      if (removed) {
        throw error;
      }
    }
    const detail = unreturned.length > 0 ? ` (retained entries: ${unreturned.slice(0, 5).join(", ")})` : "";
    return {
      sourceRemoved: false,
      partialDestinationLeft: true,
      sourceCleanupError: `${error instanceof Error ? error.message : String(error)}${detail}`,
    };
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
 * Restores a displaced replace backup back to `destPath` EXCLUSIVELY without EVER clobbering a
 * competing entry (including a competing empty directory on POSIX!):
 * - Regular file: OS-atomic `link` + `unlink`.
 * - Empty directory: OS-atomic exclusive `mkdir(destPath, mode)` + `rmdir(backupPath)`.
 * - Non-empty directory: native exclusive `rename` on Windows; retained safely on POSIX instead of racing `rename`.
 */
export async function rollbackBackupSafe(
  backupPath: string,
  destPath: string,
  expectedBackupIdentity?: ObjectIdentity,
  linkImpl?: (existingPath: string, newPath: string) => Promise<void>,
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
      const children = await readdir(backupPath);
      if (children.length === 0) {
        await mkdir(destPath, { recursive: false, mode: Number(bakStat.mode) & 0o777 });
        try {
          await rmdir(backupPath);
          return { restored: true };
        } catch (rmdirErr) {
          // A file appeared inside backupPath concurrently — preserve backupPath and remove empty destPath!
          await rmdir(destPath).catch(() => {});
          return {
            restored: false,
            retainedBackupPath: backupPath,
            reason: rmdirErr instanceof Error ? rmdirErr.message : String(rmdirErr),
          };
        }
      }
      if (process.platform === "win32") {
        await rename(backupPath, destPath);
        return { restored: true };
      }
      // On POSIX, ordinary rename(nonEmptyDir, destPath) can overwrite a competing empty directory; retain backup!
      return { restored: false, retainedBackupPath: backupPath, reason: "posix_non_empty_dir_retained" };
    }
    if (bakStat.isSymbolicLink()) {
      const pubSym = await publishSymlinkNoReplace(backupPath, destPath);
      return pubSym.sourceRemoved
        ? { restored: true }
        : { restored: true, retainedBackupPath: backupPath, reason: pubSym.sourceCleanupError };
    }
    const pub = await publishFileNoReplace(backupPath, destPath, {
      removeSource: true,
      mode: Number(bakStat.mode) & 0o7777,
      linkImpl,
    });
    if (!pub.sourceRemoved && pub.sourceCleanupError) {
      return { restored: true, retainedBackupPath: backupPath, reason: pub.sourceCleanupError };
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
  options: { allowReplace?: boolean; expectedSrcStat?: BigIntStats; beforePublish?: () => void } = {},
): Promise<{ sourcePreRev: string; sourcePostRev: string; size: number; sha256: string; destDev: bigint; destIno: bigint }> {
  const effectiveMode = typeof mode === "number" ? mode & 0o7777 : 0o644;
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
      if ((postModeStat.mode & 0o777) !== (effectiveMode & 0o777)) {
        throw new Error(
          `Failed to preserve file permissions on ${basename(destPath)} (expected ${(effectiveMode & 0o777).toString(8)}, got ${(postModeStat.mode & 0o777).toString(8)})`,
        );
      }
    }
    await writer.utimes(postReaderStat.atime, postReaderStat.mtime).catch(() => {});
    await writer.sync();
    await writer.close();
    writer = null;

    // Revalidate live write authority / policy right before atomic publication!
    options.beforePublish?.();

    if (options.allowReplace) {
      await rename(tmpPath, destPath);
      await syncDirectory(dirname(destPath)).catch(() => {});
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
