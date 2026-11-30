import { access, constants, lstat, open, realpath } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";
import { z } from "zod";
import {
  isUnsafeWindowsNamespace,
  isValidSegmentName,
  isValidWindowsSegmentName,
} from "../shared/frames";
import type {
  BreadcrumbSegment,
  DirectoryContext,
  HostSettings,
  RootGrant,
  RootMode,
  RootOrigin,
} from "../shared/schemas";
import {
  ensurePrivateDir,
  isInternalArtifactName,
  KeyedMutex,
  randomCap,
  readPrivateJson,
  writePrivateJsonAtomic,
} from "./storage";

export interface StoredRootGrant {
  rootId: string;
  label: string;
  canonicalPath: string;
  mode: RootMode;
  origin: RootOrigin;
  removable: boolean;
  /** Recorded OS directory identity `(dev, ino)` to detect root swap across restarts. */
  identity?: { dev: string; ino: string };
}

export interface HandleTarget {
  cap: string;
  sessionId: string;
  rootId: string;
  grantGeneration: number;
  canonicalPath: string;
  lexicalPath: string;
  isSymlink: boolean;
  createdAtMs: number;
}

export interface SessionRecord {
  sessionId: string;
  workspaceId: string;
  /** Implicit workspace grant is strictly scoped to this session and never leaks to other sessions. */
  workspaceGrant: StoredRootGrant;
  createdAtMs: number;
  lastAccessMs: number;
}

const PersistedGrantSchema = z.strictObject({
  rootId: z.string().regex(/^[0-9a-f]{64}$/),
  label: z.string().min(1).max(256),
  canonicalPath: z.string().min(1).max(4096),
  mode: z.enum(["read", "write"]),
  identity: z
    .strictObject({
      dev: z.string(),
      ino: z.string(),
    })
    .optional(),
});

const PersistedGrantsFileSchema = z.strictObject({
  version: z.literal(1),
  grants: z.array(PersistedGrantSchema),
});

const MAX_SESSIONS = 128;
const MAX_CAPS = 20_000;

export function validateOsSegmentName(name: string, platform: NodeJS.Platform = process.platform): void {
  const valid = platform === "win32" ? isValidWindowsSegmentName(name) : isValidSegmentName(name);
  if (!valid) {
    throw new Error(`Invalid filename segment for ${platform}: ${name}`);
  }
}

export function isPathWithin(
  parentCanonical: string,
  childCanonical: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  const normParent = resolve(parentCanonical);
  const normChild = resolve(childCanonical);
  const rel =
    platform === "win32"
      ? relative(normParent.toLowerCase(), normChild.toLowerCase())
      : relative(normParent, normChild);
  if (rel === "") return true;
  if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return false;
  return true;
}

export function isFilesystemRoot(targetPath: string): boolean {
  const parsed = parse(resolve(targetPath));
  return resolve(targetPath) === parsed.root;
}

async function readDirIdentity(canonicalPath: string): Promise<{ dev: string; ino: string } | undefined> {
  try {
    const st = await lstat(canonicalPath, { bigint: true });
    return { dev: String(st.dev), ino: String(st.ino) };
  } catch {
    return undefined;
  }
}

export type RevocationListener = (info: { rootId: string; canonicalPath: string; generation: number }) => void;

export class RootManager {
  private readonly grantsFilePath: string;
  private readonly mutex = new KeyedMutex();
  private readonly sessions = new Map<string, SessionRecord>();
  /** Shared host-level grants (`granted` persisted + `configured` from host policy). */
  private readonly sharedRoots = new Map<string, StoredRootGrant>();
  private readonly caps = new Map<string, HandleTarget>();
  private readonly excludedDirs = new Set<string>();
  private readonly revokeListeners = new Set<RevocationListener>();
  private initPromise: Promise<void> | null = null;
  private generation = 1;
  private policyInvalidError: string | null = null;

  constructor(
    private readonly dataDir: string,
    private readonly getHostSettings: () => HostSettings,
  ) {
    this.grantsFilePath = join(dataDir, "root-grants.json");
    this.excludedDirs.add(resolve(dataDir));
  }

  getGrantGeneration(): number {
    return this.generation;
  }

  onRevoke(listener: RevocationListener): () => void {
    this.revokeListeners.add(listener);
    return () => this.revokeListeners.delete(listener);
  }

  setPolicyError(error: string | null): void {
    this.policyInvalidError = error;
  }

  addExcludedDirectory(dirPath: string): void {
    this.excludedDirs.add(resolve(dirPath));
  }

  /**
   * Single awaited initialization promise — prevents concurrent startup races and loads
   * persisted grants + configured policy roots cleanly before serving any RPC.
   */
  async ensureInitialized(): Promise<void> {
    if (this.policyInvalidError) {
      throw new Error(`Host policy configuration is invalid: ${this.policyInvalidError}`);
    }
    if (!this.initPromise) {
      this.initPromise = this.initializeInternal().catch((err) => {
        // Never cache a failed initialization promise so corrected policy recovers without restart!
        this.initPromise = null;
        throw err;
      });
    }
    await this.initPromise;
  }

  private async initializeInternal(): Promise<void> {
    // Ensure plugin data dir exists and exclude BOTH lexical and canonical (realpath) paths
    // so Windows 8.3 short paths (`RUNNER~1` vs `runneradmin`) and macOS `/var` -> `/private/var` never miss!
    await ensurePrivateDir(this.dataDir);
    const canonicalDataDir = await realpath(this.dataDir).catch(() => resolve(this.dataDir));
    this.excludedDirs.add(canonicalDataDir);

    const raw = await readPrivateJson<unknown>(this.grantsFilePath).catch(() => null);
    const parsed = PersistedGrantsFileSchema.safeParse(raw);
    if (parsed.success) {
      for (const item of parsed.data.grants) {
        if (!isAbsolute(item.canonicalPath) || isUnsafeWindowsNamespace(item.canonicalPath)) continue;
        const verified = await realpath(item.canonicalPath).catch(() => null);
        if (!verified || verified !== resolve(item.canonicalPath)) {
          // Persisted path changed symlink destination -> require renewed user consent.
          continue;
        }
        const currentId = await readDirIdentity(verified);
        if (item.identity && currentId && (item.identity.dev !== currentId.dev || item.identity.ino !== currentId.ino)) {
          // Directory identity changed across restart -> require renewed consent.
          continue;
        }
        this.sharedRoots.set(item.rootId, {
          rootId: item.rootId,
          label: item.label || basename(verified) || verified,
          canonicalPath: verified,
          mode: item.mode,
          origin: "granted",
          removable: true,
          identity: currentId,
        });
      }
    }
    await this.reconcileConfiguredRoots(this.getHostSettings());
  }

  /**
   * Reconciles `preconfiguredRoots` live whenever host settings load or change (serialized under mutex):
   * adds new configured roots, updates modes, and removes deleted roots (bumping generation & aborting
   * active jobs/leases on removals or write->read downgrades, including enclosing ancestors of open workspaces!).
   */
  async reconcileConfiguredRoots(settings: HostSettings): Promise<void> {
    return this.mutex.run("reconcile-policy", async () => {
      const desired = new Map<string, { label: string; mode: RootMode }>();
      for (const cfg of settings.preconfiguredRoots) {
        if (!isAbsolute(cfg.path) || isUnsafeWindowsNamespace(cfg.path)) continue;
        const verified = await realpath(cfg.path).catch(() => null);
        if (!verified) continue;
        desired.set(verified, { label: cfg.label, mode: cfg.mode });
      }

      let revokedAny = false;
      for (const [id, grant] of this.sharedRoots) {
        if (grant.origin !== "configured") continue;
        const match = desired.get(grant.canonicalPath);
        if (!match) {
          this.sharedRoots.delete(id);
          this.notifyRevoked(id, grant.canonicalPath);
          revokedAny = true;
        } else {
          if (grant.mode === "write" && match.mode === "read") {
            this.notifyRevoked(id, grant.canonicalPath);
            revokedAny = true;
          }
          grant.label = match.label;
          grant.mode = match.mode;
          desired.delete(grant.canonicalPath);
        }
      }

      for (const [canonicalPath, meta] of desired) {
        const rootId = randomCap();
        this.sharedRoots.set(rootId, {
          rootId,
          label: meta.label,
          canonicalPath,
          mode: meta.mode,
          origin: "configured",
          removable: false,
          identity: await readDirIdentity(canonicalPath),
        });
        // A newly added read-only configured root covering an already-open workspace MUST immediately
        // bump grantGeneration and abort active write transfers/jobs under it!
        if (meta.mode === "read") {
          this.notifyRevoked(rootId, canonicalPath);
          revokedAny = true;
        }
      }

      if (revokedAny) {
        this.pruneInvalidCaps();
      }
    });
  }

  private notifyRevoked(rootId: string, canonicalPath: string): void {
    this.generation += 1;
    for (const listener of this.revokeListeners) {
      try {
        listener({ rootId, canonicalPath, generation: this.generation });
      } catch {
        // Ignore individual listener errors during revocation fan-out.
      }
    }
  }

  private async savePersistedGrants(): Promise<void> {
    await this.mutex.run("save-grants", async () => {
      const persisted = [...this.sharedRoots.values()]
        .filter((grant) => grant.origin === "granted")
        .map((grant) => ({
          rootId: grant.rootId,
          label: grant.label,
          canonicalPath: grant.canonicalPath,
          mode: grant.mode,
          ...(grant.identity ? { identity: grant.identity } : {}),
        }));
      await writePrivateJsonAtomic(this.grantsFilePath, { version: 1, grants: persisted });
    });
  }

  /** Returns true if `targetPath` is inside FilePort's private plugin-data dir or is an internal staging artifact. */
  isExcludedInternalPath(targetPath: string, nameHint?: string): boolean {
    const name = nameHint ?? basename(targetPath);
    if (isInternalArtifactName(name)) return true;
    const resolved = resolve(targetPath);
    for (const excluded of this.excludedDirs) {
      if (isPathWithin(excluded, resolved)) return true;
    }
    return false;
  }

  /**
   * Checks whether moving/deleting/renaming `canonicalPath` is forbidden because it is:
   * - filesystem root,
   * - equal to ANY authorized/workspace grant root,
   * - an ancestor of ANY protected private data dir or workspace/grant root, or
   * - inside ANY excluded private data dir!
   */
  isProtectedFromDestruction(session: SessionRecord, canonicalPath: string): boolean {
    const normalized = resolve(canonicalPath);
    if (isFilesystemRoot(normalized)) return true;
    for (const excluded of this.excludedDirs) {
      if (isPathWithin(excluded, normalized) || isPathWithin(normalized, excluded)) {
        return true;
      }
    }
    for (const grant of this.allGrantsForSession(session)) {
      if (normalized === grant.canonicalPath || isPathWithin(normalized, grant.canonicalPath)) {
        return true;
      }
    }
    // Also protect ALL other live workspace roots across active sessions from destruction (without exposing them for browsing!).
    for (const liveSession of this.sessions.values()) {
      const wsPath = liveSession.workspaceGrant.canonicalPath;
      if (normalized === wsPath || isPathWithin(normalized, wsPath)) {
        return true;
      }
    }
    return false;
  }

  private allGrantsForSession(session: SessionRecord): StoredRootGrant[] {
    const out: StoredRootGrant[] = [session.workspaceGrant];
    for (const grant of this.sharedRoots.values()) {
      out.push(grant);
    }
    return out;
  }

  /** Deterministically selects the most specific enclosing `configured` host policy root. */
  private findMostSpecificConfiguredPolicy(canonicalPath: string): StoredRootGrant | null {
    let best: StoredRootGrant | null = null;
    for (const grant of this.sharedRoots.values()) {
      if (grant.origin !== "configured") continue;
      if (!isPathWithin(grant.canonicalPath, canonicalPath)) continue;
      if (!best || grant.canonicalPath.length > best.canonicalPath.length) {
        best = grant;
      }
    }
    return best;
  }

  /**
   * Finds the most specific grant covering `canonicalPath` for `session`.
   * Explicit configured policy takes precedence on exact path ties (never overwritten by workspace grant).
   */
  findAuthorizingRoot(session: SessionRecord, canonicalPath: string): StoredRootGrant | null {
    if (this.policyInvalidError) return null;
    if (this.isExcludedInternalPath(canonicalPath)) return null;
    let best: StoredRootGrant | null = null;
    for (const grant of this.allGrantsForSession(session)) {
      if (!isPathWithin(grant.canonicalPath, canonicalPath)) continue;
      if (!best) {
        best = grant;
        continue;
      }
      if (grant.canonicalPath.length > best.canonicalPath.length) {
        best = grant;
      } else if (grant.canonicalPath.length === best.canonicalPath.length) {
        // Precedence on identical path: configured host policy > persisted grant > implicit workspace.
        const rank = (g: StoredRootGrant) => (g.origin === "configured" ? 3 : g.origin === "granted" ? 2 : 1);
        if (rank(grant) > rank(best)) best = grant;
      }
    }
    return best;
  }

  /**
   * Computes effective mode dynamically at use time:
   * - Fails closed if host policy is invalid.
   * - Any enclosing `configured` host policy with mode `"read"` caps write access immediately
   *   even on an already-open workspace!
   */
  effectiveModeForPath(session: SessionRecord, canonicalPath: string): RootMode | null {
    const mostSpecific = this.findAuthorizingRoot(session, canonicalPath);
    if (!mostSpecific) return null;
    const configured = this.findMostSpecificConfiguredPolicy(canonicalPath);
    if (configured && configured.mode === "read") {
      return "read";
    }
    return mostSpecific.mode;
  }

  hasWriteAccess(session: SessionRecord, canonicalPath: string): boolean {
    return this.effectiveModeForPath(session, canonicalPath) === "write";
  }

  private async verifyRootIdentity(root: StoredRootGrant): Promise<void> {
    const bigSt = await lstat(root.canonicalPath, { bigint: true }).catch(() => null);
    if (!bigSt || bigSt.isSymbolicLink() || !bigSt.isDirectory()) {
      throw new Error("Authorized root directory is missing or was replaced by a symbolic link");
    }
    if (root.identity && (String(bigSt.dev) !== root.identity.dev || String(bigSt.ino) !== root.identity.ino)) {
      throw new Error("Authorized root directory identity changed on disk; renew consent");
    }
  }

  /**
   * Walks every segment from `authorizingRoot.canonicalPath` down to `targetPath` verifying:
   * - Policy is valid and target is not inside private plugin data
   * - The authorizing root itself still matches its recorded `(dev, ino)` identity (even for descendant operations!)
   * - No intermediate directory has been swapped with a symlink or Windows junction.
   */
  async assertConfinedNoSymlinkAncestors(
    session: SessionRecord,
    targetLexicalPath: string,
    options: { allowFinalSymlink?: boolean } = {},
  ): Promise<{ root: StoredRootGrant; canonicalParent: string; finalStat: Awaited<ReturnType<typeof lstat>> }> {
    if (this.policyInvalidError) {
      throw new Error(`Host policy configuration is invalid: ${this.policyInvalidError}`);
    }
    const resolvedLexical = resolve(targetLexicalPath);
    if (this.isExcludedInternalPath(resolvedLexical)) {
      throw new Error("Access to FilePort private plugin data is forbidden");
    }

    // Handle the exact authorized root directory itself (whose parent lies outside the grant).
    const initialStat = await lstat(resolvedLexical);
    if (!initialStat.isSymbolicLink()) {
      const canonicalSelf = await realpath(resolvedLexical);
      const exactRoot = this.findAuthorizingRoot(session, canonicalSelf);
      if (exactRoot && exactRoot.canonicalPath === canonicalSelf) {
        await this.verifyRootIdentity(exactRoot);
        return { root: exactRoot, canonicalParent: dirname(canonicalSelf), finalStat: initialStat };
      }
    }

    const parentPath = dirname(resolvedLexical);
    const canonicalParent = await realpath(parentPath);
    const parentRoot = this.findAuthorizingRoot(session, canonicalParent);
    if (!parentRoot) {
      throw new Error("Path lies outside authorized roots");
    }
    // Verify the authorizing root itself was NOT swapped with another directory before walking descendants!
    await this.verifyRootIdentity(parentRoot);

    const relFromRoot = relative(parentRoot.canonicalPath, resolvedLexical);
    if (relFromRoot === ".." || relFromRoot.startsWith(`..${sep}`) || isAbsolute(relFromRoot)) {
      throw new Error("Path escaped authorized root boundary");
    }
    const parts = relFromRoot ? relFromRoot.split(sep).filter(Boolean) : [];
    let cursor = parentRoot.canonicalPath;
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      const isLast = i === parts.length - 1;
      cursor = join(cursor, part);
      if (this.isExcludedInternalPath(cursor, part)) {
        throw new Error("Access to FilePort internal data or staging files is forbidden");
      }
      const st = await lstat(cursor);
      if (st.isSymbolicLink()) {
        if (!isLast || !options.allowFinalSymlink) {
          throw new Error(`Symbolic link or junction encountered in path: ${part}`);
        }
      }
    }

    const finalStat = initialStat;
    if (!finalStat.isSymbolicLink()) {
      const canonicalFinal = await realpath(resolvedLexical);
      const finalRoot = this.findAuthorizingRoot(session, canonicalFinal);
      if (!finalRoot) {
        throw new Error("Canonical path escaped authorized root boundary");
      }
      await this.verifyRootIdentity(finalRoot);
      return { root: finalRoot, canonicalParent, finalStat };
    }
    return { root: parentRoot, canonicalParent, finalStat };
  }

  /**
   * Opens a regular file confined beneath an authorized root using `O_NOFOLLOW` (on POSIX)
   * and verifies that the opened descriptor's `(dev, ino)` matches the validated `lstat` target.
   */
  async openFileConfinedNoFollow(
    session: SessionRecord,
    targetLexicalPath: string,
  ): Promise<{
    fd: FileHandle;
    fdStat: Awaited<ReturnType<FileHandle["stat"]>> & { dev: bigint; ino: bigint; size: bigint; mtimeNs: bigint; mode: bigint };
    root: StoredRootGrant;
    canonicalPath: string;
  }> {
    const resolvedLexical = resolve(targetLexicalPath);
    const { root } = await this.assertConfinedNoSymlinkAncestors(session, resolvedLexical, {
      allowFinalSymlink: false,
    });
    const preStat = await lstat(resolvedLexical, { bigint: true });
    if (preStat.isSymbolicLink() || !preStat.isFile()) {
      throw new Error("Target is not a regular file");
    }
    const flags = constants.O_RDONLY | (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
    const fd = await open(resolvedLexical, flags);
    try {
      const fdStat = await fd.stat({ bigint: true });
      if (!fdStat.isFile() || fdStat.dev !== preStat.dev || fdStat.ino !== preStat.ino) {
        throw new Error("Target file changed concurrently during open");
      }
      const canonicalPath = await realpath(resolvedLexical);
      const postRoot = this.findAuthorizingRoot(session, canonicalPath);
      if (!postRoot) {
        throw new Error("Opened file escaped authorized root boundary");
      }
      await this.verifyRootIdentity(postRoot);
      return {
        fd,
        fdStat: fdStat as Awaited<ReturnType<FileHandle["stat"]>> & {
          dev: bigint;
          ino: bigint;
          size: bigint;
          mtimeNs: bigint;
          mode: bigint;
        },
        root: postRoot,
        canonicalPath,
      };
    } catch (error) {
      await fd.close().catch(() => {});
      throw error;
    }
  }

  async openSession(workspaceId: string, workspaceDirectory: string): Promise<{
    session: SessionRecord;
    workspaceRoot: RootGrant;
    initialDir: DirectoryContext;
    roots: RootGrant[];
  }> {
    await this.ensureInitialized();
    if (!isAbsolute(workspaceDirectory) || isUnsafeWindowsNamespace(workspaceDirectory)) {
      throw new Error("Workspace directory must be a valid absolute path");
    }
    const canonicalWs = await realpath(workspaceDirectory);
    if (this.isExcludedInternalPath(canonicalWs)) {
      throw new Error("Workspace directory cannot overlap FilePort private plugin data");
    }
    const wsStat = await lstat(canonicalWs);
    if (!wsStat.isDirectory()) {
      throw new Error("Workspace directory is not an existing directory");
    }

    // Deterministically apply the most specific enclosing host policy (never upgrading read-only to write!).
    const enclosingPolicy = this.findMostSpecificConfiguredPolicy(canonicalWs);

    const wsRootId = randomCap();
    const workspaceGrant: StoredRootGrant = {
      rootId: wsRootId,
      label: basename(canonicalWs) || canonicalWs,
      canonicalPath: canonicalWs,
      mode: enclosingPolicy ? enclosingPolicy.mode : "write",
      origin: "workspace",
      removable: false,
      identity: await readDirIdentity(canonicalWs),
    };

    this.evictSessionsIfNeeded();
    const sessionId = randomCap();
    const now = Date.now();
    const session: SessionRecord = {
      sessionId,
      workspaceId,
      workspaceGrant,
      createdAtMs: now,
      lastAccessMs: now,
    };
    this.sessions.set(sessionId, session);

    const workspaceRoot = this.toPublicGrant(session, workspaceGrant);
    const initialDir = await this.buildDirectoryContext(session, workspaceGrant, canonicalWs, canonicalWs);
    const roots = this.listPublicGrants(session);
    return { session, workspaceRoot, initialDir, roots };
  }

  requireSession(sessionId: string): SessionRecord {
    if (this.policyInvalidError) {
      throw new Error(`Host policy configuration is invalid: ${this.policyInvalidError}`);
    }
    const session = this.sessions.get(sessionId);
    if (!session) throw new Error("Unknown or expired FilePort session; reload panel");
    session.lastAccessMs = Date.now();
    return session;
  }

  requireRootForSession(session: SessionRecord, rootId: string): StoredRootGrant {
    if (session.workspaceGrant.rootId === rootId) return session.workspaceGrant;
    const shared = this.sharedRoots.get(rootId);
    if (!shared) throw new Error("Authorized root is no longer available");
    return shared;
  }

  issueCap(
    session: SessionRecord,
    rootId: string,
    canonicalPath: string,
    lexicalPath = canonicalPath,
    isSymlink = false,
  ): string {
    if (this.caps.size >= MAX_CAPS) {
      const toDrop = Math.floor(MAX_CAPS * 0.25);
      let dropped = 0;
      for (const key of this.caps.keys()) {
        this.caps.delete(key);
        dropped += 1;
        if (dropped >= toDrop) break;
      }
    }
    const cap = randomCap();
    this.caps.set(cap, {
      cap,
      sessionId: session.sessionId,
      rootId,
      grantGeneration: this.generation,
      canonicalPath,
      lexicalPath,
      isSymlink,
      createdAtMs: Date.now(),
    });
    return cap;
  }

  requireHandle(
    sessionId: string,
    cap: string,
  ): { session: SessionRecord; handle: HandleTarget; root: StoredRootGrant } {
    const session = this.requireSession(sessionId);
    const handle = this.caps.get(cap);
    if (!handle || handle.sessionId !== sessionId) {
      throw new Error("Invalid, expired, or revoked file handle");
    }
    if (this.isExcludedInternalPath(handle.lexicalPath) || this.isExcludedInternalPath(handle.canonicalPath)) {
      this.caps.delete(cap);
      throw new Error("Access to FilePort private plugin data is forbidden");
    }
    const root =
      session.workspaceGrant.rootId === handle.rootId
        ? session.workspaceGrant
        : this.sharedRoots.get(handle.rootId);
    if (!root || !isPathWithin(root.canonicalPath, handle.canonicalPath)) {
      this.caps.delete(cap);
      throw new Error("Handle invalidated because its root grant was revoked");
    }
    const currentAuthorizer = this.findAuthorizingRoot(session, handle.canonicalPath);
    if (!currentAuthorizer) {
      this.caps.delete(cap);
      throw new Error("Handle invalidated because path is no longer authorized");
    }
    return { session, handle, root: currentAuthorizer };
  }

  toPublicGrant(session: SessionRecord, grant: StoredRootGrant): RootGrant {
    return {
      rootId: grant.rootId,
      label: grant.label,
      displayPath: grant.canonicalPath,
      mode: this.effectiveModeForPath(session, grant.canonicalPath) ?? grant.mode,
      origin: grant.origin,
      dirCap: this.issueCap(session, grant.rootId, grant.canonicalPath),
      removable: grant.removable && grant.rootId !== session.workspaceGrant.rootId,
    };
  }

  listPublicGrants(session: SessionRecord): RootGrant[] {
    const seen = new Map<string, StoredRootGrant>();
    seen.set(session.workspaceGrant.canonicalPath, session.workspaceGrant);
    for (const grant of this.sharedRoots.values()) {
      const existing = seen.get(grant.canonicalPath);
      if (!existing || grant.origin === "configured") {
        seen.set(grant.canonicalPath, grant);
      }
    }
    const grants = [...seen.values()];
    grants.sort((a, b) => {
      if (a.canonicalPath === session.workspaceGrant.canonicalPath) return -1;
      if (b.canonicalPath === session.workspaceGrant.canonicalPath) return 1;
      return a.canonicalPath.localeCompare(b.canonicalPath);
    });
    return grants.map((g) => this.toPublicGrant(session, g));
  }

  async grantRoot(
    sessionId: string,
    requestedPath: string,
    mode: RootMode,
    label?: string,
  ): Promise<{
    root: RootGrant;
    directory: DirectoryContext;
    roots: RootGrant[];
  }> {
    await this.ensureInitialized();
    const session = this.requireSession(sessionId);
    const settings = this.getHostSettings();
    if (!settings.allowWiderRootGrants) {
      throw new Error("Host policy disables granting wider filesystem roots");
    }
    const expanded = requestedPath.trim() === "~" ? homedir() : requestedPath.trim();
    if (!isAbsolute(expanded) || isUnsafeWindowsNamespace(expanded)) {
      throw new Error("Granted root path must be a valid absolute path");
    }
    const canonical = await realpath(expanded);
    if (this.isExcludedInternalPath(canonical)) {
      throw new Error("FilePort private plugin data directory cannot be granted");
    }
    const st = await lstat(canonical);
    if (!st.isDirectory()) {
      throw new Error("Granted root must be an existing directory");
    }
    await access(canonical, constants.R_OK);

    // Do not allow bypassing an enclosing read-only configured host policy.
    const enclosingPolicy = this.findMostSpecificConfiguredPolicy(canonical);
    if (enclosingPolicy && enclosingPolicy.mode === "read" && mode === "write") {
      throw new Error("Configured host policy restricts this directory to read-only access");
    }

    let grant: StoredRootGrant | null = null;
    for (const existing of this.sharedRoots.values()) {
      if (existing.canonicalPath === canonical && existing.origin === "granted") {
        grant = existing;
        break;
      }
    }

    if (grant) {
      if (grant.mode !== mode) {
        const wasWrite = grant.mode === "write";
        grant.mode = mode;
        await this.savePersistedGrants();
        if (wasWrite && mode === "read") {
          this.notifyRevoked(grant.rootId, grant.canonicalPath);
        }
      }
    } else {
      const rootId = randomCap();
      const homeCanonical = await realpath(homedir()).catch(() => homedir());
      grant = {
        rootId,
        label: label?.trim() || (canonical === homeCanonical ? "Home" : basename(canonical) || canonical),
        canonicalPath: canonical,
        mode,
        origin: "granted",
        removable: true,
        identity: await readDirIdentity(canonical),
      };
      this.sharedRoots.set(rootId, grant);
      await this.savePersistedGrants();
    }

    const directory = await this.buildDirectoryContext(session, grant, canonical, canonical);
    return {
      root: this.toPublicGrant(session, grant),
      directory,
      roots: this.listPublicGrants(session),
    };
  }

  async revokeRoot(sessionId: string, rootId: string): Promise<{ revoked: boolean; roots: RootGrant[] }> {
    await this.ensureInitialized();
    const session = this.requireSession(sessionId);
    if (rootId === session.workspaceGrant.rootId) {
      throw new Error("Workspace root cannot be revoked");
    }
    const grant = this.sharedRoots.get(rootId);
    if (!grant) {
      return { revoked: false, roots: this.listPublicGrants(session) };
    }
    if (!grant.removable) {
      throw new Error("Preconfigured host policy roots cannot be revoked from client");
    }
    this.sharedRoots.delete(rootId);
    this.notifyRevoked(rootId, grant.canonicalPath);
    this.pruneInvalidCaps();
    await this.savePersistedGrants();
    return { revoked: true, roots: this.listPublicGrants(session) };
  }

  private pruneInvalidCaps(): void {
    for (const [cap, target] of this.caps) {
      const session = this.sessions.get(target.sessionId);
      if (!session || !this.findAuthorizingRoot(session, target.canonicalPath)) {
        this.caps.delete(cap);
      }
    }
  }

  private evictSessionsIfNeeded(): void {
    if (this.sessions.size < MAX_SESSIONS) return;
    const oldest = [...this.sessions.values()].sort((a, b) => a.lastAccessMs - b.lastAccessMs)[0];
    if (!oldest) return;
    this.sessions.delete(oldest.sessionId);
    for (const [cap, target] of this.caps) {
      if (target.sessionId === oldest.sessionId) this.caps.delete(cap);
    }
  }

  workspaceRelativePath(session: SessionRecord, canonicalPath: string): string | null {
    if (!isPathWithin(session.workspaceGrant.canonicalPath, canonicalPath)) return null;
    const rel = relative(session.workspaceGrant.canonicalPath, canonicalPath);
    if (!rel) return ".";
    return rel.split(sep).join("/");
  }

  async buildDirectoryContext(
    session: SessionRecord,
    authorizingRoot: StoredRootGrant,
    canonicalDir: string,
    lexicalDir = canonicalDir,
  ): Promise<DirectoryContext> {
    const dirCap = this.issueCap(session, authorizingRoot.rootId, canonicalDir, lexicalDir, false);
    const mode: RootMode = this.hasWriteAccess(session, canonicalDir) ? "write" : "read";
    const atFsRoot = isFilesystemRoot(canonicalDir);

    let canGoUp = false;
    let upBoundaryReason: DirectoryContext["upBoundaryReason"] = null;
    let proposedParentPath: string | null = null;

    if (atFsRoot) {
      canGoUp = false;
      upBoundaryReason = "fs_root";
    } else {
      const parentPath = dirname(canonicalDir);
      const parentGrant = this.findAuthorizingRoot(session, parentPath);
      if (parentGrant) {
        const readable = await access(parentPath, constants.R_OK)
          .then(() => true)
          .catch(() => false);
        if (readable) {
          canGoUp = true;
        } else {
          canGoUp = false;
          upBoundaryReason = "permission_denied";
        }
      } else {
        canGoUp = false;
        upBoundaryReason = "grant_boundary";
        proposedParentPath = this.isExcludedInternalPath(parentPath) ? null : parentPath;
      }
    }

    const breadcrumbs = this.buildBreadcrumbs(session, canonicalDir);
    return {
      dir: dirCap,
      rootId: authorizingRoot.rootId,
      displayPath: canonicalDir,
      workspaceRelativePath: this.workspaceRelativePath(session, canonicalDir),
      mode,
      canGoUp,
      upBoundaryReason,
      proposedParentPath,
      breadcrumbs,
    };
  }

  private buildBreadcrumbs(session: SessionRecord, canonicalDir: string): BreadcrumbSegment[] {
    const chain: string[] = [];
    let cursor = resolve(canonicalDir);
    while (true) {
      chain.unshift(cursor);
      const parent = dirname(cursor);
      if (parent === cursor) break;
      cursor = parent;
    }
    return chain.map((segmentPath) => {
      const grant = this.findAuthorizingRoot(session, segmentPath);
      const parsed = parse(segmentPath);
      const label = segmentPath === parsed.root ? segmentPath : basename(segmentPath);
      return {
        label,
        displayPath: segmentPath,
        dirCap: grant ? this.issueCap(session, grant.rootId, segmentPath) : null,
        authorized: Boolean(grant),
      };
    });
  }

  dispose(): void {
    this.sessions.clear();
    this.caps.clear();
    this.revokeListeners.clear();
  }
}
