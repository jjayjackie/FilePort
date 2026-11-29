import { access, constants, lstat, mkdir, open, readdir, readlink, realpath, rename, rm, stat } from "node:fs/promises";
import type { Stats } from "node:fs";
import { basename, dirname, extname, join, resolve } from "node:path";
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
import { isFilesystemRoot, isPathWithin, type RootManager, type SessionRecord, validateOsSegmentName } from "./roots";
import { KeyedMutex, randomCap } from "./storage";

export function formatRevision(st: Stats): string {
  const mtimeNs = typeof st.mtimeMs === "number" ? Math.trunc(st.mtimeMs) : 0;
  return `${mtimeNs}:${st.size}:${st.ino ?? 0}`;
}

export function formatPermissions(mode: number): string {
  const perms = mode & 0o777;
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

export function entryKindFromStats(st: Stats): EntryKind {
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

export async function statOptional(targetPath: string): Promise<Stats | null> {
  try {
    return await lstat(targetPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw error;
  }
}

export class FilesystemService {
  readonly targetMutex = new KeyedMutex();
  private readonly cursors = new Map<string, { dir: string; offset: number; revision: string; expiresAtMs: number }>();

  constructor(
    private readonly roots: RootManager,
    private readonly journal: OperationJournal,
    private readonly getHostSettings: () => HostSettings,
  ) {}

  async buildEntry(
    session: SessionRecord,
    rootId: string,
    fullPath: string,
    stInput?: Stats,
  ): Promise<FileEntry> {
    const st = stInput ?? (await lstat(fullPath));
    const kind = entryKindFromStats(st);
    const name = basename(fullPath) || fullPath;
    let linkTargetKind: LinkTargetKind | undefined;
    let capCanonical = fullPath;

    if (kind === "link") {
      try {
        const resolved = await realpath(fullPath);
        const targetStat = await stat(resolved);
        const authorized = Boolean(this.roots.findAuthorizingRoot(resolved));
        if (!authorized) {
          linkTargetKind = "outside";
        } else if (targetStat.isDirectory()) {
          linkTargetKind = "directory";
        } else if (targetStat.isFile()) {
          linkTargetKind = "file";
        } else {
          linkTargetKind = "other";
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
      this.roots.hasWriteAccess(dirname(fullPath)) &&
      (await access(fullPath, constants.W_OK)
        .then(() => true)
        .catch(() => false));

    const cap = this.roots.issueCap(session, rootId, capCanonical, fullPath, kind === "link");
    return {
      id: cap,
      name,
      kind,
      revision: formatRevision(st),
      size: st.isFile() ? st.size : 0,
      modifiedAt: st.mtime.toISOString(),
      permissions: formatPermissions(st.mode),
      hidden: name.startsWith("."),
      readable,
      writable,
      linkTargetKind,
      displayPath: fullPath,
    };
  }

  async openRoot(sessionId: string, rootId: string): Promise<DirectoryContext> {
    const session = this.roots.requireSession(sessionId);
    const root = this.roots.requireRoot(rootId);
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
    if (isFilesystemRoot(currentCanonical)) {
      return { status: "boundary", boundaryReason: "fs_root", proposedParentPath: null };
    }
    const parentPath = dirname(currentCanonical);
    const parentGrant = this.roots.findAuthorizingRoot(parentPath);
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
    const root = this.roots.requireRoot(rootId);
    const maxSegments = this.getHostSettings().maxPathSegments;
    if (segments.length > maxSegments) {
      return { status: "boundary", reason: `Path exceeds maximum segment depth (${maxSegments})` };
    }

    let currentPath = root.canonicalPath;
    for (const segment of segments) {
      validateOsSegmentName(segment);
      const nextLexical = join(currentPath, segment);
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
        const targetGrant = this.roots.findAuthorizingRoot(resolved);
        if (!targetGrant) {
          return {
            status: "boundary",
            proposedPath: resolved,
            reason: "Symbolic link target lies outside authorized roots",
          };
        }
        currentPath = resolved;
      } else {
        currentPath = nextLexical;
      }
    }

    const finalCanonical = await realpath(currentPath);
    const authorizingRoot = this.roots.findAuthorizingRoot(finalCanonical);
    if (!authorizingRoot) {
      return {
        status: "boundary",
        proposedPath: finalCanonical,
        reason: "Resolved path lies outside authorized roots",
      };
    }
    const finalStat = await lstat(finalCanonical);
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
    const abs = resolve(requestedPath);
    const canonical = await realpath(abs).catch(() => null);
    if (!canonical) {
      return { status: "not_found", reason: "Directory does not exist" };
    }
    const st = await lstat(canonical).catch(() => null);
    if (!st || !st.isDirectory()) {
      return { status: "not_found", reason: "Target is not a directory" };
    }
    const authorizingRoot = this.roots.findAuthorizingRoot(canonical);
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
    }
    const authorizingRoot = this.roots.findAuthorizingRoot(targetDir);
    if (!authorizingRoot) {
      throw new Error("Directory is outside authorized roots");
    }
    const dirStat = await lstat(targetDir);
    if (!dirStat.isDirectory()) {
      throw new Error("Target handle is not a directory");
    }
    const revision = formatRevision(dirStat);
    const directory = await this.roots.buildDirectoryContext(session, authorizingRoot, targetDir, targetDir);

    let startOffset = 0;
    if (input.cursor) {
      this.pruneCursors();
      const saved = this.cursors.get(input.cursor);
      if (!saved || saved.dir !== targetDir || saved.revision !== revision) {
        throw new Error("Directory listing cursor expired; please refresh");
      }
      startOffset = saved.offset;
    }

    const rawNames = await readdir(targetDir);
    const needle = input.filter?.trim().toLowerCase() ?? "";
    const entries: FileEntry[] = [];

    for (const name of rawNames) {
      if (!input.hidden && name.startsWith(".")) continue;
      if (needle && !name.toLowerCase().includes(needle)) continue;
      const childPath = join(targetDir, name);
      const childStat = await statOptional(childPath).catch(() => null);
      if (!childStat) continue;
      entries.push(await this.buildEntry(session, authorizingRoot.rootId, childPath, childStat));
    }

    const dirRank = (entry: FileEntry): number => {
      if (entry.kind === "directory") return 0;
      if (entry.kind === "link" && entry.linkTargetKind === "directory") return 0;
      return 1;
    };

    const mul = input.direction === "desc" ? -1 : 1;
    entries.sort((a, b) => {
      const rankDiff = dirRank(a) - dirRank(b);
      if (rankDiff !== 0) return rankDiff;
      if (input.sort === "modified") {
        const diff = a.modifiedAt.localeCompare(b.modifiedAt);
        return diff !== 0 ? diff * mul : a.name.localeCompare(b.name);
      }
      if (input.sort === "size") {
        const diff = a.size - b.size;
        return diff !== 0 ? diff * mul : a.name.localeCompare(b.name);
      }
      return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" }) * mul;
    });

    const pageItems = entries.slice(startOffset, startOffset + input.limit);
    let nextCursor: string | null = null;
    if (startOffset + input.limit < entries.length) {
      const token = randomCap().slice(0, 32);
      this.cursors.set(token, {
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
      totalVisible: entries.length,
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
  }> {
    const { session, handle, root } = this.roots.requireHandle(sessionId, entryCap);
    const st = await lstat(handle.lexicalPath);
    const entry = await this.buildEntry(session, root.rootId, handle.lexicalPath, st);
    const wsRel = this.roots.workspaceRelativePath(session, handle.canonicalPath);
    const linkTargetDisplay = st.isSymbolicLink() ? await readlink(handle.lexicalPath).catch(() => null) : null;
    const isRegular = st.isFile() || (st.isSymbolicLink() && entry.linkTargetKind === "file");
    return {
      entry,
      workspaceRelativePath: wsRel,
      canOpenInPaseo: Boolean(isRegular && wsRel !== null && wsRel !== "."),
      canPreview: isRegular,
      canWrite: this.roots.hasWriteAccess(dirname(handle.lexicalPath)),
      linkTargetDisplay,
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
    const { handle } = this.roots.requireHandle(sessionId, entryCap);
    const st = await lstat(handle.lexicalPath);
    if (st.isSymbolicLink()) {
      const target = await realpath(handle.lexicalPath).catch(() => null);
      if (!target || !this.roots.findAuthorizingRoot(target)) {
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
    }
    const resolvedStat = await stat(handle.lexicalPath);
    if (!resolvedStat.isFile()) {
      return {
        mode: "unsupported",
        content: "",
        truncated: false,
        bytesRead: 0,
        totalSize: 0,
        revision: formatRevision(resolvedStat),
        reason: "Preview is only supported for regular files",
      };
    }

    const maxBytes = this.getHostSettings().previewMaxBytes;
    const toRead = Math.min(resolvedStat.size, maxBytes);
    const buf = Buffer.allocUnsafe(toRead);
    const fd = await open(handle.lexicalPath, "r");
    let bytesRead = 0;
    try {
      while (bytesRead < toRead) {
        const res = await fd.read(buf, bytesRead, toRead - bytesRead, bytesRead);
        if (res.bytesRead === 0) break;
        bytesRead += res.bytesRead;
      }
    } finally {
      await fd.close();
    }
    const slice = buf.subarray(0, bytesRead);
    const truncated = resolvedStat.size > bytesRead;
    const isBinary = detectBinaryBuffer(slice);

    if (isBinary) {
      const hexSample = slice.subarray(0, Math.min(slice.byteLength, 2048));
      return {
        mode: "hex",
        content: formatHexDump(hexSample),
        truncated: resolvedStat.size > hexSample.byteLength,
        bytesRead: hexSample.byteLength,
        totalSize: resolvedStat.size,
        revision: formatRevision(resolvedStat),
      };
    }

    return {
      mode: "text",
      content: slice.toString("utf8"),
      truncated,
      bytesRead,
      totalSize: resolvedStat.size,
      revision: formatRevision(resolvedStat),
    };
  }

  async createEntry(input: {
    session: string;
    parent: string;
    kind: "file" | "directory";
    name: string;
    op: string;
  }): Promise<OperationReceipt> {
    validateOsSegmentName(input.name);
    const { session, handle, root } = this.roots.requireHandle(input.session, input.parent);
    const parentDir = await realpath(handle.canonicalPath);
    if (!this.roots.hasWriteAccess(parentDir)) {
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

    return this.journal.executeIdempotent(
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
            const fd = await open(targetPath, "wx", 0o644);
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
  }

  async renameEntry(input: {
    session: string;
    entry: string;
    expectedRev: string;
    name: string;
    op: string;
  }): Promise<OperationReceipt> {
    validateOsSegmentName(input.name);
    const { session, handle, root } = this.roots.requireHandle(input.session, input.entry);
    const sourcePath = handle.lexicalPath;
    const parentDir = dirname(sourcePath);

    if (this.roots.isProtectedPath(handle.canonicalPath)) {
      return {
        op: input.op,
        status: "conflict",
        conflict: { code: "protected_path", message: "Protected root or system directory cannot be renamed" },
        committedAt: new Date().toISOString(),
      };
    }
    if (!this.roots.hasWriteAccess(parentDir)) {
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
            if (existing) {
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
            await rename(sourcePath, destPath);
          }
          const entry = await this.buildEntry(session, root.rootId, destPath);
          return {
            op: input.op,
            status: "committed",
            entry,
            committedAt: new Date().toISOString(),
          };
        }),
    );
  }

  /**
   * Reserves a unique non-existing destination path inside `destDir` for `keepBoth` conflicts.
   */
  async resolveDestinationForPolicy(input: {
    session: SessionRecord;
    destRootId: string;
    destDir: string;
    desiredName: string;
    sourceKind: EntryKind;
    policy: ConflictPolicy;
  }): Promise<{ action: "proceed"; destPath: string; replaceExisting: boolean } | { action: "skip" } | { action: "conflict"; conflict: MutationConflict }> {
    const baseTarget = join(input.destDir, input.desiredName);
    const existing = await statOptional(baseTarget);
    if (!existing) {
      return { action: "proceed", destPath: baseTarget, replaceExisting: false };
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
    // policy === "replace": never merge file <-> directory or silently wipe a non-empty directory.
    const existingKind = entryKindFromStats(existing);
    if (existingKind !== input.sourceKind) {
      return {
        action: "conflict",
        conflict: {
          code: "type_mismatch",
          message: `Cannot replace ${existingKind} with ${input.sourceKind}: ${input.desiredName}`,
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
   * Copies a file or directory tree safely without ever following symlinks or copying into itself.
   */
  async copyTreeSafe(input: {
    sourcePath: string;
    destPath: string;
    maxDepth: number;
    maxEntries: number;
    counter: { count: number };
    shouldCancel: () => boolean;
  }): Promise<void> {
    if (input.shouldCancel()) throw new Error("Operation cancelled");
    const srcStat = await lstat(input.sourcePath);
    if (srcStat.isSymbolicLink()) {
      throw new Error(`Refusing to follow symbolic link during recursive copy: ${basename(input.sourcePath)}`);
    }
    if (srcStat.isDirectory() && isPathWithin(input.sourcePath, input.destPath)) {
      throw new Error("Cannot copy a directory into itself");
    }

    const walk = async (src: string, dst: string, depth: number): Promise<void> => {
      if (input.shouldCancel()) throw new Error("Operation cancelled");
      if (depth > input.maxDepth) throw new Error(`Copy exceeded maximum path depth (${input.maxDepth})`);
      const st = await lstat(src);
      if (st.isSymbolicLink()) return; // Never follow symlinks inside recursive copy
      input.counter.count += 1;
      if (input.counter.count > input.maxEntries) {
        throw new Error(`Copy exceeded maximum entry budget (${input.maxEntries})`);
      }
      if (st.isDirectory()) {
        await mkdir(dst, { recursive: false, mode: st.mode & 0o777 });
        const children = await readdir(src);
        for (const child of children) {
          await walk(join(src, child), join(dst, child), depth + 1);
        }
      } else if (st.isFile()) {
        await copySingleFileAtomic(src, dst, st.mode & 0o777);
      }
    };

    await walk(input.sourcePath, input.destPath, 0);
  }

  private pruneCursors(): void {
    const now = Date.now();
    for (const [key, value] of this.cursors) {
      if (value.expiresAtMs <= now) this.cursors.delete(key);
    }
  }
}

export async function copySingleFileAtomic(srcPath: string, destPath: string, mode = 0o644): Promise<void> {
  const tmpPath = join(dirname(destPath), `.fileport-copy-${process.pid}-${randomCap().slice(0, 12)}`);
  const reader = await open(srcPath, "r");
  let writer: Awaited<ReturnType<typeof open>> | null = null;
  try {
    writer = await open(tmpPath, "wx", mode || 0o644);
    const buf = Buffer.allocUnsafe(64 * 1024);
    let offset = 0;
    while (true) {
      const { bytesRead } = await reader.read(buf, 0, buf.byteLength, offset);
      if (bytesRead === 0) break;
      await writer.write(buf, 0, bytesRead, offset);
      offset += bytesRead;
    }
    await writer.sync();
    await writer.close();
    writer = null;
    await rename(tmpPath, destPath);
  } catch (error) {
    if (writer) await writer.close().catch(() => {});
    await rm(tmpPath, { force: true }).catch(() => {});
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
