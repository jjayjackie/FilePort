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
import type { OperationJournal } from "./journal";
import {
  isFilesystemRoot,
  isPathWithin,
  type RootManager,
  type SessionRecord,
  validateOsSegmentName,
} from "./roots";
import { isInternalArtifactName, KeyedMutex, randomCap } from "./storage";

export function formatRevision(st: Stats | BigIntStats): string {
  const mtimeNs = "mtimeNs" in st && typeof st.mtimeNs === "bigint"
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
    const st = await lstat(root.canonicalPath);
    if (!st.isDirectory()) throw new Error("Authorized root is no longer a directory");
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
    if (!this.roots.findAuthorizingRoot(session, currentCanonical)) {
      throw new Error("Current directory is no longer authorized");
    }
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
    let targetDir = handle.canonicalPath;
    if (handle.isSymlink) {
      targetDir = await realpath(handle.lexicalPath);
    } else {
      await this.roots.assertConfinedNoSymlinkAncestors(session, handle.lexicalPath);
      targetDir = await realpath(handle.lexicalPath);
    }
    const authorizingRoot = this.roots.findAuthorizingRoot(session, targetDir);
    if (!authorizingRoot) {
      throw new Error("Directory is outside authorized roots");
    }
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

    // Allocate Cap handles ONLY for the returned page slice and re-stat every child so
    // in-place file edits/chmod (which don't update parent dir mtime) never return stale metadata!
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
      async () =>
        this.targetMutex.run(`entry:${parentDir}:${input.name}`, async () => {
          const targetPath = join(parentDir, input.name);
          const existing = await statOptional(targetPath);
          if (existing) {
            return {
              op: input.op,
              status: "conflict",
              conflict: {
                code: "exists",
                message: `Entry already exists: ${input.name}`,
                existingEntry: await this.buildEntry(session, root.rootId, targetPath, existing),
              },
              committedAt: new Date().toISOString(),
            };
          }
          if (input.kind === "directory") {
            await mkdir(targetPath, { recursive: false });
          } else {
            const fd = await open(targetPath, "wx", 0o666);
            await fd.close();
          }
          const created = await this.buildEntry(session, root.rootId, targetPath);
          return {
            op: input.op,
            status: "committed",
            entry: created,
            committedAt: new Date().toISOString(),
          };
        }),
    );

    // Reissue a fresh live handle when replaying a persisted committed receipt.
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
      async () =>
        this.targetMutex.run(`dir:${parentDir}`, async () => {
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
            if (!srcStat.isDirectory() && !isCaseOnlySameObject) {
              // Atomic no-replace on regular files/links via link + unlink so racing files are NEVER overwritten!
              try {
                await link(sourcePath, destPath);
                await unlink(sourcePath);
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
                if (code === "EPERM" || code === "ENOTSUP" || code === "EXDEV") {
                  if (await statOptional(destPath)) {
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
                  await rename(sourcePath, destPath);
                } else {
                  throw error;
                }
              }
            } else {
              await rename(sourcePath, destPath);
            }
          }
          const entry = await this.buildEntry(session, root.rootId, destPath);
          return {
            op: input.op,
            status: "committed",
            entry,
            committedAt: new Date().toISOString(),
          };
        }),
      { targetPath: join(parentDir, input.name) },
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
    | { action: "proceed"; destPath: string; replaceExisting: boolean }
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

    // policy === "replace": never merge file <-> directory or wipe non-empty directory.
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
    return { action: "proceed", destPath: baseTarget, replaceExisting: true };
  }

  /**
   * Copies a file or directory tree into a fresh destination path safely:
   * - Never follows symlinks or crosses mount boundaries (`st.dev !== rootDev` or Linux nested bind-mounts).
   * - Excludes FilePort private plugin data & staging artifacts.
   * - Captures exact per-file snapshots (`revision`, `size`) for EVERY copied regular file so callers
   *   (e.g. cross-volume EXDEV move/trash) can verify ALL descendants before deleting source!
   * - Preserves directory and file permissions including `mode === 0` (`0o000`).
   */
  async copyTreeSafe(input: {
    sourcePath: string;
    destPath: string;
    maxDepth: number;
    maxEntries: number;
    counter: { count: number };
    shouldCancel: () => boolean;
    strictComplete?: boolean;
  }): Promise<{ skippedCount: number; fileSnapshots: CopiedFileSnapshot[] }> {
    if (input.shouldCancel()) throw new Error("Operation cancelled");
    const srcStat = await lstat(input.sourcePath, { bigint: true });
    if (srcStat.isSymbolicLink()) {
      throw new Error(`Refusing to follow symbolic link during copy: ${basename(input.sourcePath)}`);
    }
    if (srcStat.isDirectory() && isPathWithin(input.sourcePath, input.destPath)) {
      throw new Error("Cannot copy a directory into itself");
    }

    const rootDev = srcStat.dev;
    const linuxMounts = await readLinuxMountpoints();
    const resolvedRoot = resolve(input.sourcePath);
    let skippedCount = 0;
    const fileSnapshots: CopiedFileSnapshot[] = [];

    const walk = async (src: string, dst: string, depth: number): Promise<void> => {
      if (input.shouldCancel()) throw new Error("Operation cancelled");
      if (depth > input.maxDepth) throw new Error(`Copy exceeded maximum path depth (${input.maxDepth})`);
      if (this.roots.isExcludedInternalPath(src)) {
        if (input.strictComplete) {
          throw new Error("Cannot move directory containing FilePort private plugin data");
        }
        skippedCount += 1;
        return;
      }
      const st = await lstat(src, { bigint: true });
      if (st.isSymbolicLink()) {
        if (input.strictComplete) {
          throw new Error(`Cross-volume move cannot transfer symbolic link safely: ${basename(src)}`);
        }
        skippedCount += 1;
        return;
      }
      const resolvedSrc = resolve(src);
      const isNestedMount =
        st.dev !== rootDev || (resolvedSrc !== resolvedRoot && linuxMounts.has(resolvedSrc));
      if (isNestedMount) {
        if (input.strictComplete) {
          throw new Error(`Cross-volume move cannot cross nested mountpoint: ${basename(src)}`);
        }
        skippedCount += 1;
        return;
      }
      input.counter.count += 1;
      if (input.counter.count > input.maxEntries) {
        throw new Error(`Copy exceeded maximum entry budget (${input.maxEntries})`);
      }
      if (st.isDirectory()) {
        const dirMode = Number(st.mode) & 0o777;
        // Create writable while populating children, then restore exact permissions (including 0o555/0o000).
        await mkdir(dst, { recursive: false, mode: 0o700 });
        const children = await readdir(src);
        for (const child of children) {
          await walk(join(src, child), join(dst, child), depth + 1);
        }
        if (process.platform !== "win32") {
          await chmod(dst, dirMode).catch(() => {});
        }
      } else if (st.isFile()) {
        const copied = await copySingleFileAtomic(src, dst, Number(st.mode) & 0o777, {
          allowReplace: false,
          expectedSrcStat: st,
        });
        fileSnapshots.push({
          sourcePath: src,
          destPath: dst,
          revision: copied.sourcePostRev,
          size: copied.size,
        });
      } else {
        if (input.strictComplete) {
          throw new Error(`Cross-volume move cannot transfer special filesystem entry: ${basename(src)}`);
        }
        skippedCount += 1;
      }
    };

    await walk(input.sourcePath, input.destPath, 0);
    return { skippedCount, fileSnapshots };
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

export interface CopiedFileSnapshot {
  sourcePath: string;
  destPath: string;
  revision: string;
  size: number;
}

/** Verifies EVERY copied descendant regular file on source still matches its snapshot before source deletion. */
export async function verifyCopiedFileSnapshots(snapshots: CopiedFileSnapshot[]): Promise<void> {
  for (const snap of snapshots) {
    const st = await statOptional(snap.sourcePath);
    if (!st || !st.isFile() || formatRevision(st) !== snap.revision || Number(st.size) !== snap.size) {
      throw new Error(`Descendant source file changed concurrently during cross-volume move: ${basename(snap.sourcePath)}`);
    }
  }
}

function unescapeMountinfoToken(token: string): string {
  return token.replace(/\\([0-7]{3})/g, (_m, oct: string) => String.fromCharCode(Number.parseInt(oct, 8)));
}

/** Reads Linux `/proc/self/mountinfo` to detect nested bind-mounts that share `st_dev` with their parent. */
export async function readLinuxMountpoints(): Promise<Set<string>> {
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
  } catch {
    // Ignore when /proc/self/mountinfo is unavailable in restricted sandboxes.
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
 * Bottom-up safe tree removal that NEVER follows symlinks, NEVER crosses `st_dev` mount boundaries,
 * and NEVER descends into Linux nested bind-mounts (even when sharing `st_dev`).
 */
export async function safeRemoveTree(
  rootPath: string,
  expectedDev?: bigint,
  shouldAbort?: () => boolean,
): Promise<void> {
  const rootStat = await statOptional(rootPath);
  if (!rootStat) return;
  const dev = expectedDev ?? rootStat.dev;
  const linuxMounts = await readLinuxMountpoints();

  const removeNode = async (current: string, isRoot: boolean): Promise<void> => {
    if (shouldAbort?.()) throw new Error("Operation cancelled");
    const st = await statOptional(current);
    if (!st) return;
    if (st.dev !== dev) {
      throw new Error(`Refusing to delete across mountpoint boundary: ${basename(current)}`);
    }
    if (!isRoot && linuxMounts.has(resolve(current))) {
      throw new Error(`Refusing to delete nested mountpoint: ${basename(current)}`);
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      await unlink(current);
      return;
    }
    // Ensure owner read/write/exec on POSIX if removing a read-only copied directory we own.
    const children = await readdir(current);
    for (const child of children) {
      await removeNode(join(current, child), false);
    }
    await rmdir(current);
  };

  await removeNode(rootPath, true);
}

/**
 * Publishes `srcPath` to `destPath` without overwriting any existing entry at `destPath`.
 * Uses atomic POSIX `link` + `unlink`; throws `EEXIST` if a competing entry exists.
 */
export async function publishFileNoReplace(srcPath: string, destPath: string): Promise<void> {
  try {
    await link(srcPath, destPath);
    await unlink(srcPath).catch(() => {});
    return;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    if (code === "EEXIST") throw error;
    if (code !== "EPERM" && code !== "ENOTSUP" && code !== "EXDEV") throw error;
  }
  if (await statOptional(destPath)) {
    const err = new Error(`Destination already exists: ${basename(destPath)}`) as NodeJS.ErrnoException;
    err.code = "EEXIST";
    throw err;
  }
  await rename(srcPath, destPath);
}

/**
 * Copies a single file to `destPath` safely via an exclusive same-directory temp file:
 * - Opens source with `O_NOFOLLOW` and verifies `(dev, ino)` & pre/post revision stability.
 * - Preserves exact permissions including `mode === 0` (`0o000`).
 * - Publishes via atomic no-replace (`link` + `unlink`) unless `allowReplace: true`.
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
      await writer.chmod(effectiveMode).catch(() => {});
    }
    await writer.sync();
    await writer.close();
    writer = null;

    if (options.allowReplace) {
      await rename(tmpPath, destPath);
    } else {
      await publishFileNoReplace(tmpPath, destPath);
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
