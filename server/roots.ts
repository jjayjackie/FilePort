import { access, constants, lstat, open, readlink, realpath } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, parse, posix as pathPosix, relative, resolve, sep, win32 as pathWin32 } from "node:path";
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
  getAllPluginDataExclusionDirs,
  isInternalArtifactName,
  KeyedMutex,
  randomCap,
  readPrivateJson,
  withPrivateFileLock,
  writePrivateJsonAtomic,
} from "./storage";

export interface StoredRootGrant {
  rootId: string;
  label: string;
  canonicalPath: string;
  /** Original configured lexical path (for configured roots so temporary unavailability keeps policy coverage). */
  rawConfiguredPath?: string;
  mode: RootMode;
  origin: RootOrigin;
  removable: boolean;
  /** Recorded OS directory identity `(dev, ino)` to detect root swap across restarts. */
  identity?: { dev: string; ino: string };
}

export interface AncestorIdentity {
  path: string;
  dev: string;
  ino: string;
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
const ACTIVE_ROOT_WORKERS = new Set<string>();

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
  const p = platform === "win32" ? pathWin32 : pathPosix;
  const normParent = p.resolve(parentCanonical);
  const normChild = p.resolve(childCanonical);
  const rel =
    platform === "win32"
      ? p.relative(normParent.toLowerCase(), normChild.toLowerCase())
      : p.relative(normParent, normChild);
  if (rel === "") return true;
  if (rel === ".." || rel.startsWith(`..${p.sep}`) || p.isAbsolute(rel)) return false;
  return true;
}

/**
 * Returns true only when a filesystem object identity carries a usable non-zero inode/file-ID.
 * Prevents filesystems reporting `ino === 0` (e.g. FAT32/exFAT or synthetic fixtures) from
 * falsely matching unrelated entries on the same device.
 */
export function hasUsableFileIdentity(
  id: { dev: string | number | bigint; ino: string | number | bigint } | null | undefined,
): boolean {
  if (!id) return false;
  const ino = String(id.ino);
  const dev = String(id.dev);
  return ino.length > 0 && ino !== "0" && dev.length > 0;
}

/**
 * Verifies actual filesystem object ancestry from `targetCanonical` up to `rootCanonical` using
 * kernel `(dev, ino)` identities. Prevents Windows case-sensitive NTFS sibling collisions
 * (where `C:\ws\Dir` and `C:\ws\dir` are distinct directories whose lowercased strings match).
 * Fails closed when `expectedRootIdentity` is explicitly requested with an unusable zero inode.
 */
export async function verifyPathDescendsFromRoot(
  rootCanonical: string,
  targetCanonical: string,
  expectedRootIdentity?: { dev: string; ino: string } | null,
): Promise<boolean> {
  const normRoot = resolve(rootCanonical);
  const normTarget = resolve(targetCanonical);
  if (expectedRootIdentity !== undefined && expectedRootIdentity !== null && !hasUsableFileIdentity(expectedRootIdentity)) {
    return false;
  }
  const rootIdentity = expectedRootIdentity ?? (await readDirIdentity(normRoot));
  const useIdentity = hasUsableFileIdentity(rootIdentity);

  let cursor = normTarget;
  for (let depth = 0; depth < 256; depth += 1) {
    const st = await lstat(cursor, { bigint: true }).catch(() => null);
    if (st && !st.isSymbolicLink()) {
      if (useIdentity && rootIdentity) {
        if (
          hasUsableFileIdentity(st) &&
          String(st.dev) === rootIdentity.dev &&
          String(st.ino) === rootIdentity.ino
        ) {
          return true;
        }
      } else if (!expectedRootIdentity && cursor === normRoot && st.isDirectory()) {
        return true;
      }
    }
    const parent = dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
  return false;
}

/**
 * Resolves the nearest existing ancestor of a not-yet-present path via `realpath` and re-appends
 * the remaining segments, so macOS `/var` -> `/private/var`, `/tmp` -> `/private/tmp`, and
 * Windows 8.3 short paths (`RUNNER~1` -> `runneradmin`) match once the offline directory returns.
 */
async function canonicalizeNearestExistingAncestor(rawPath: string): Promise<string> {
  const abs = resolve(rawPath);
  const tail: string[] = [];
  let cursor = abs;
  for (;;) {
    const real = await realpath(cursor).catch(() => null);
    if (real) {
      return tail.length > 0 ? join(real, ...tail.reverse()) : real;
    }
    const parent = dirname(cursor);
    if (parent === cursor) {
      return abs;
    }
    tail.push(basename(cursor));
    cursor = parent;
  }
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
  private readonly grantsLockPath: string;
  private readonly workerId = randomCap();
  private readonly mutex = new KeyedMutex();
  private readonly sessions = new Map<string, SessionRecord>();
  /** Shared host-level grants (`granted` persisted + `configured` from host policy). */
  private readonly sharedRoots = new Map<string, StoredRootGrant>();
  /**
   * Configured read-only prefixes whose path is currently unavailable (e.g. unmounted volume).
   * Retained strictly as restrictive `"read"` boundaries until explicitly removed from host settings
   * so a returning mount/directory can never fall back to a broader writable grant!
   */
  private readonly unavailableReadPolicies = new Map<string, { rawPath: string; label: string }>();
  private readonly caps = new Map<string, HandleTarget>();
  private readonly excludedDirs = new Set<string>();
  private readonly revokeListeners = new Set<RevocationListener>();
  /**
   * Grants already revoked in-memory whose durable removal from `root-grants.json` failed and
   * must be retried before acknowledging revocation as settled (prevents resurrection on restart).
   */
  private readonly pendingRevocations = new Map<string, { rootId: string; canonicalPath: string }>();
  /**
   * Persisted granted roots whose paths are temporarily unavailable (e.g. unmounted volume).
   * Excluded from live authorization while offline, yet retained on disk when unrelated roots are
   * granted or revoked so disconnected mounts are never permanently forgotten!
   */
  private readonly inactivePersistedGrants = new Map<string, z.infer<typeof PersistedGrantSchema>>();
  private lastInactiveRevalidateAtMs = 0;
  private initPromise: Promise<void> | null = null;
  private generation = 1;
  private policyInvalidError: string | null = null;
  private lastGrantsFileSig: string | null = null;

  constructor(
    private readonly dataDir: string,
    private readonly getHostSettings: () => HostSettings,
  ) {
    this.grantsFilePath = join(dataDir, "root-grants.json");
    this.grantsLockPath = join(dataDir, ".root-grants.lock");
    ACTIVE_ROOT_WORKERS.add(this.workerId);
    this.excludedDirs.add(resolve(dataDir));
    const paseoHome = process.env.PASEO_HOME?.trim() || join(homedir(), ".paseo");
    this.excludedDirs.add(resolve(join(paseoHome, "plugin-data", "folder")));
    this.excludedDirs.add(resolve(join(paseoHome, "plugin-data", "vela")));
    this.excludedDirs.add(resolve(join(paseoHome, "plugin-data", "file-port")));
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

  private async readGrantsFileSignature(): Promise<string> {
    const st = await lstat(this.grantsFilePath, { bigint: true }).catch(() => null);
    if (!st) return "enoent";
    return `${st.dev}:${st.ino}:${st.size}:${st.mtimeNs}`;
  }

  /**
   * Reloads persisted `granted` roots from disk (merging with live `configured` roots and honoring
   * any in-memory `pendingRevocations`), notifying revocation listeners and pruning stale capabilities
   * whenever another worker sharing `dataDir` revoked or downgraded a grant.
   */
  private async reloadPersistedGrantsFromDisk(): Promise<void> {
    const raw = await readPrivateJson<unknown>(this.grantsFilePath);
    const sig = await this.readGrantsFileSignature();
    const diskGranted = new Map<string, StoredRootGrant>();
    const nextInactive = new Map<string, z.infer<typeof PersistedGrantSchema>>();
    if (raw !== null) {
      const parsed = PersistedGrantsFileSchema.safeParse(raw);
      if (!parsed.success) {
        throw new Error(`Persisted root-grants.json is corrupted: ${parsed.error.message}`);
      }
      for (const item of parsed.data.grants) {
        if (this.pendingRevocations.has(item.rootId)) continue;
        if (!isAbsolute(item.canonicalPath) || isUnsafeWindowsNamespace(item.canonicalPath)) continue;
        const verified = await realpath(item.canonicalPath).catch(() => null);
        if (!verified) {
          const rawStat = await lstat(item.canonicalPath).catch(() => null);
          if (!rawStat) {
            // Path is temporarily unavailable (e.g. unmounted volume): keep excluded from live auth,
            // but preserve in persisted set until it reconnects or is explicitly revoked.
            nextInactive.set(item.rootId, item);
          }
          continue;
        }
        if (verified !== resolve(item.canonicalPath)) continue;
        const currentId = await readDirIdentity(verified);
        if (item.identity) {
          if (!currentId || item.identity.dev !== currentId.dev || item.identity.ino !== currentId.ino) {
            // Either identity lookup failed transiently or the mount-point directory is present with a
            // different (dev, ino) while the original volume is unmounted: keep inactive & preserved on disk
            // until the exact original identity is verified again or the grant is explicitly revoked.
            nextInactive.set(item.rootId, item);
            continue;
          }
        }
        diskGranted.set(item.rootId, {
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
    this.inactivePersistedGrants.clear();
    for (const [id, inactive] of nextInactive) {
      this.inactivePersistedGrants.set(id, inactive);
    }
    this.lastInactiveRevalidateAtMs = Date.now();

    let revokedAny = false;
    for (const [id, existing] of this.sharedRoots) {
      if (existing.origin !== "granted") continue;
      const updated = diskGranted.get(id);
      if (!updated) {
        this.sharedRoots.delete(id);
        this.notifyRevoked(id, existing.canonicalPath);
        revokedAny = true;
      } else if (existing.mode === "write" && updated.mode === "read") {
        this.sharedRoots.set(id, updated);
        this.notifyRevoked(id, existing.canonicalPath);
        revokedAny = true;
      } else {
        this.sharedRoots.set(id, updated);
      }
    }
    for (const [id, added] of diskGranted) {
      if (!this.sharedRoots.has(id)) {
        this.sharedRoots.set(id, added);
      }
    }
    this.lastGrantsFileSig = sig;
    if (revokedAny) {
      this.pruneInvalidCaps();
    }
  }

  /**
   * Lightweight revalidation of ONLY preserved offline/unmounted grants when `root-grants.json`
   * itself has not changed on disk (avoids rereading the file or statting active grants).
   * Before promoting any newly verified record, rechecks the grants-file signature under the
   * cross-worker file lock so a concurrent sibling-worker revocation can never be resurrected.
   */
  private async revalidateInactiveGrantsOnly(): Promise<void> {
    this.lastInactiveRevalidateAtMs = Date.now();
    const verifiedToPromote: Array<{ id: string; grant: StoredRootGrant }> = [];
    for (const [id, item] of [...this.inactivePersistedGrants.entries()]) {
      if (this.pendingRevocations.has(id)) {
        this.inactivePersistedGrants.delete(id);
        continue;
      }
      const verified = await realpath(item.canonicalPath).catch(() => null);
      if (!verified || verified !== resolve(item.canonicalPath)) continue;
      const currentId = await readDirIdentity(verified);
      if (item.identity && (!currentId || item.identity.dev !== currentId.dev || item.identity.ino !== currentId.ino)) {
        continue;
      }
      verifiedToPromote.push({
        id,
        grant: {
          rootId: item.rootId,
          label: item.label || basename(verified) || verified,
          canonicalPath: verified,
          mode: item.mode,
          origin: "granted",
          removable: true,
          identity: currentId,
        },
      });
    }
    if (verifiedToPromote.length === 0) {
      // Even when no offline grant reactivated, recheck `root-grants.json` after the scan so a
      // sibling-worker revocation that occurred during slow offline-mount I/O is never missed!
      const postSig = await this.readGrantsFileSignature();
      if (postSig !== this.lastGrantsFileSig) {
        await withPrivateFileLock(this.grantsLockPath, this.workerId, ACTIVE_ROOT_WORKERS, async () => {
          await this.reloadPersistedGrantsFromDisk();
        });
      }
      return;
    }

    await withPrivateFileLock(this.grantsLockPath, this.workerId, ACTIVE_ROOT_WORKERS, async () => {
      const lockedSig = await this.readGrantsFileSignature();
      if (lockedSig !== this.lastGrantsFileSig) {
        await this.reloadPersistedGrantsFromDisk();
        return;
      }
      for (const { id, grant } of verifiedToPromote) {
        if (this.pendingRevocations.has(id) || !this.inactivePersistedGrants.has(id)) continue;
        this.inactivePersistedGrants.delete(id);
        if (!this.sharedRoots.has(id)) {
          this.sharedRoots.set(id, grant);
        }
      }
    });
  }

  /**
   * Fast O(1) stat check synchronizing sibling worker grant revocations/downgrades before authorization,
   * plus bounded revalidation of preserved offline/unmounted grants so remounted volumes reactivate cleanly.
   */
  async syncPersistedGrantsIfChanged(forceInactiveRevalidate = false): Promise<void> {
    if (this.lastGrantsFileSig === null) return;
    const sig = await this.readGrantsFileSignature();
    const shouldRevalidateInactive =
      this.inactivePersistedGrants.size > 0 &&
      (forceInactiveRevalidate || Date.now() - this.lastInactiveRevalidateAtMs >= 2_000);
    if (sig === this.lastGrantsFileSig && !shouldRevalidateInactive) return;
    await this.mutex.run("grants", async () => {
      const recheck = await this.readGrantsFileSignature();
      if (recheck !== this.lastGrantsFileSig) {
        await withPrivateFileLock(this.grantsLockPath, this.workerId, ACTIVE_ROOT_WORKERS, async () => {
          await this.reloadPersistedGrantsFromDisk();
        });
        return;
      }
      const recheckInactive =
        this.inactivePersistedGrants.size > 0 &&
        (forceInactiveRevalidate || Date.now() - this.lastInactiveRevalidateAtMs >= 2_000);
      if (recheckInactive) {
        await this.revalidateInactiveGrantsOnly();
      }
    });
  }

  private async initializeInternal(): Promise<void> {
    // Ensure plugin data dir exists with strict owner-only permissions and exclude BOTH lexical
    // and canonical paths of active, default, and any legacy FilePort state directories!
    await ensurePrivateDir(this.dataDir);
    for (const dir of await getAllPluginDataExclusionDirs(this.dataDir)) {
      this.excludedDirs.add(dir);
    }

    // Fail closed on I/O or JSON corruption errors (readPrivateJson returns null ONLY on ENOENT).
    await withPrivateFileLock(this.grantsLockPath, this.workerId, ACTIVE_ROOT_WORKERS, async () => {
      await this.reloadPersistedGrantsFromDisk();
    });
    await this.reconcileConfiguredRoots(this.getHostSettings());
  }

  /**
   * Reconciles `preconfiguredRoots` live whenever host settings load or change (serialized under mutex):
   * - Adds new configured roots, updates modes, and removes deleted roots.
   * - Retains temporarily unavailable `mode === "read"` prefixes in `unavailableReadPolicies` so a
   *   returning mount or directory NEVER silently inherits write access from a broader grant!
   * - Bumps generation & notifies active transfers/jobs on removals or write->read downgrades.
   */
  async reconcileConfiguredRoots(settings: HostSettings): Promise<void> {
    return this.mutex.run("reconcile-policy", async () => {
      const desired = new Map<string, { label: string; mode: RootMode; rawPath: string }>();
      const nextUnavailableRead = new Map<string, { rawPath: string; label: string }>();

      // Build map of previous configured roots by rawConfiguredPath so we retain their canonicalPath if offline.
      const prevConfiguredByRaw = new Map<string, StoredRootGrant>();
      for (const grant of this.sharedRoots.values()) {
        if (grant.origin === "configured" && grant.rawConfiguredPath) {
          prevConfiguredByRaw.set(grant.rawConfiguredPath, grant);
        }
      }

      for (const cfg of settings.preconfiguredRoots) {
        if (!isAbsolute(cfg.path) || isUnsafeWindowsNamespace(cfg.path)) continue;
        const resolvedRaw = resolve(cfg.path);
        const verified = await realpath(cfg.path).catch(() => null);
        if (!verified) {
          if (cfg.mode === "read") {
            nextUnavailableRead.set(resolvedRaw, { rawPath: resolvedRaw, label: cfg.label });
            const ancestorCanonical = await canonicalizeNearestExistingAncestor(resolvedRaw);
            if (ancestorCanonical !== resolvedRaw) {
              nextUnavailableRead.set(ancestorCanonical, { rawPath: resolvedRaw, label: cfg.label });
            }
            const prev = prevConfiguredByRaw.get(resolvedRaw);
            if (prev && prev.canonicalPath !== resolvedRaw) {
              nextUnavailableRead.set(prev.canonicalPath, { rawPath: resolvedRaw, label: cfg.label });
            }
          }
          continue;
        }
        desired.set(verified, { label: cfg.label, mode: cfg.mode, rawPath: resolvedRaw });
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
          grant.rawConfiguredPath = match.rawPath;
          desired.delete(grant.canonicalPath);
        }
      }

      for (const [canonicalPath, meta] of desired) {
        const rootId = randomCap();
        this.sharedRoots.set(rootId, {
          rootId,
          label: meta.label,
          canonicalPath,
          rawConfiguredPath: meta.rawPath,
          mode: meta.mode,
          origin: "configured",
          removable: false,
          identity: await readDirIdentity(canonicalPath),
        });
        if (meta.mode === "read") {
          this.notifyRevoked(rootId, canonicalPath);
          revokedAny = true;
        }
      }

      // Check for newly-added unavailable read-only boundaries so active writers under them abort immediately.
      for (const [prefix] of nextUnavailableRead) {
        if (!this.unavailableReadPolicies.has(prefix)) {
          this.notifyRevoked(`offline-ro:${prefix}`, prefix);
          revokedAny = true;
        }
      }
      this.unavailableReadPolicies.clear();
      for (const [prefix, meta] of nextUnavailableRead) {
        this.unavailableReadPolicies.set(prefix, meta);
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

  private async saveGrantsSnapshot(grantsMap: Map<string, StoredRootGrant>): Promise<void> {
    const activeGranted = [...grantsMap.values()].filter((grant) => grant.origin === "granted");
    const activePaths = new Set(activeGranted.map((grant) => grant.canonicalPath));
    const persisted = activeGranted.map((grant) => ({
      rootId: grant.rootId,
      label: grant.label,
      canonicalPath: grant.canonicalPath,
      mode: grant.mode,
      ...(grant.identity ? { identity: grant.identity } : {}),
    }));
    for (const inactive of this.inactivePersistedGrants.values()) {
      if (
        grantsMap.has(inactive.rootId) ||
        this.pendingRevocations.has(inactive.rootId) ||
        activePaths.has(inactive.canonicalPath)
      ) {
        continue;
      }
      persisted.push({
        rootId: inactive.rootId,
        label: inactive.label,
        canonicalPath: inactive.canonicalPath,
        mode: inactive.mode,
        ...(inactive.identity ? { identity: inactive.identity } : {}),
      });
    }
    await writePrivateJsonAtomic(this.grantsFilePath, { version: 1, grants: persisted });
    this.lastGrantsFileSig = await this.readGrantsFileSignature();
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
   * Checks whether moving/deleting/renaming/replacing `canonicalPath` is forbidden because it is:
   * - filesystem root,
   * - equal to ANY authorized/workspace/configured grant root (including temporarily unavailable configured roots),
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
    for (const prefix of this.unavailableReadPolicies.keys()) {
      if (normalized === prefix || isPathWithin(normalized, prefix)) {
        return true;
      }
    }
    // Also protect ALL other live workspace roots across active sessions from destruction!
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

  /** Deterministically selects the most specific enclosing `configured` host policy root (including unavailable RO prefixes). */
  private findMostSpecificConfiguredPolicy(canonicalPath: string): { canonicalPath: string; mode: RootMode } | null {
    let best: { canonicalPath: string; mode: RootMode } | null = null;
    for (const grant of this.sharedRoots.values()) {
      if (grant.origin !== "configured") continue;
      if (!isPathWithin(grant.canonicalPath, canonicalPath)) continue;
      if (
        !best ||
        grant.canonicalPath.length > best.canonicalPath.length ||
        (grant.canonicalPath.length === best.canonicalPath.length && grant.mode === "read")
      ) {
        best = { canonicalPath: grant.canonicalPath, mode: grant.mode };
      }
    }
    for (const prefix of this.unavailableReadPolicies.keys()) {
      if (!isPathWithin(prefix, canonicalPath)) continue;
      if (!best || prefix.length >= best.canonicalPath.length) {
        best = { canonicalPath: prefix, mode: "read" };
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
        const rank = (g: StoredRootGrant) => (g.origin === "configured" ? 3 : g.origin === "granted" ? 2 : 1);
        if (rank(grant) > rank(best)) best = grant;
      }
    }
    return best;
  }

  /**
   * Computes effective mode dynamically at use time:
   * - Fails closed if host policy is invalid.
   * - Any enclosing `configured` host policy with mode `"read"` (including temporarily unavailable ones)
   *   caps write access immediately even on an already-open workspace!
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

  /**
   * Checks whether creating or publishing an entry at `proposedPath` would collide with a
   * configured or temporarily unavailable read-only policy prefix at or below `proposedPath`.
   */
  isBlockedByReadPolicyForCreate(
    proposedPath: string,
    kind: "file" | "directory" | "symlink" = "file",
  ): boolean {
    const resolvedTarget = resolve(proposedPath);
    const directPolicy = this.findMostSpecificConfiguredPolicy(resolvedTarget);
    if (directPolicy && directPolicy.mode === "read") {
      return true;
    }
    if (kind !== "directory") {
      for (const prefix of this.unavailableReadPolicies.keys()) {
        if (isPathWithin(resolvedTarget, prefix)) {
          return true;
        }
      }
      for (const grant of this.sharedRoots.values()) {
        if (grant.origin === "configured" && grant.mode === "read" && isPathWithin(resolvedTarget, grant.canonicalPath)) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * Validates that publishing a directory tree at `destRootCanonical` will not populate or block
   * any configured or temporarily unavailable read-only policy path at `destRootCanonical` or any
   * of its descendant paths. Re-call right before publication to catch live policy updates!
   */
  assertTreePathsNotBlockedByReadPolicy(
    destRootCanonical: string,
    descendants: ReadonlyArray<{ relPath: string; kind: "file" | "directory" | "symlink" }>,
  ): void {
    if (this.policyInvalidError) {
      throw new Error(`Host policy configuration is invalid: ${this.policyInvalidError}`);
    }
    const normRoot = resolve(destRootCanonical);
    if (this.isBlockedByReadPolicyForCreate(normRoot, "directory")) {
      throw new Error("Destination path is blocked by a configured read-only host policy");
    }
    for (const entry of descendants) {
      const candidatePath = join(normRoot, entry.relPath);
      if (this.isBlockedByReadPolicyForCreate(candidatePath, entry.kind)) {
        throw new Error(
          `Tree publication path "${entry.relPath}" is blocked by a configured read-only host policy`,
        );
      }
    }
  }

  /** Verifies that an authorized root directory still exists, is not a symlink, and retains its recorded `(dev, ino)`. */
  async verifyRootIdentity(root: StoredRootGrant): Promise<void> {
    const bigSt = await lstat(root.canonicalPath, { bigint: true }).catch(() => null);
    if (!bigSt || bigSt.isSymbolicLink() || !bigSt.isDirectory()) {
      throw new Error("Authorized root directory is missing or was replaced by a symbolic link");
    }
    if (root.identity && (String(bigSt.dev) !== root.identity.dev || String(bigSt.ino) !== root.identity.ino)) {
      throw new Error("Authorized root directory identity changed on disk; renew consent");
    }
  }

  /** Re-verifies that the authorizing root and every recorded ancestor directory kept their exact `(dev, ino)`. */
  async verifyAncestorChainUnchanged(root: StoredRootGrant, chain: AncestorIdentity[]): Promise<void> {
    await this.verifyRootIdentity(root);
    for (const item of chain) {
      const st = await lstat(item.path, { bigint: true }).catch(() => null);
      if (!st || st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`Ancestor directory changed or became a symlink: ${basename(item.path)}`);
      }
      if (String(st.dev) !== item.dev || String(st.ino) !== item.ino) {
        throw new Error(`Ancestor directory was substituted concurrently: ${basename(item.path)}`);
      }
    }
  }

  /**
   * Walks every segment from `authorizingRoot.canonicalPath` down to `targetLexicalPath` verifying:
   * - Policy is valid and target is not inside private plugin data.
   * - The authorizing root itself still matches its recorded `(dev, ino)` identity.
   * - No intermediate directory has been swapped with a symlink or Windows junction.
   * Returns the full `ancestorIdentities` chain so callers can re-verify confinement after open/create.
   */
  async assertConfinedNoSymlinkAncestors(
    session: SessionRecord,
    targetLexicalPath: string,
    options: { allowFinalSymlink?: boolean } = {},
  ): Promise<{
    root: StoredRootGrant;
    canonicalParent: string;
    finalStat: Awaited<ReturnType<typeof lstat>>;
    ancestorIdentities: AncestorIdentity[];
  }> {
    if (this.policyInvalidError) {
      throw new Error(`Host policy configuration is invalid: ${this.policyInvalidError}`);
    }
    await this.syncPersistedGrantsIfChanged();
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
        const rootBig = await lstat(canonicalSelf, { bigint: true });
        return {
          root: exactRoot,
          canonicalParent: dirname(canonicalSelf),
          finalStat: initialStat,
          ancestorIdentities: [{ path: canonicalSelf, dev: String(rootBig.dev), ino: String(rootBig.ino) }],
        };
      }
    }

    const parentPath = dirname(resolvedLexical);
    const canonicalParent = await realpath(parentPath);
    const parentRoot = this.findAuthorizingRoot(session, canonicalParent);
    if (!parentRoot) {
      throw new Error("Path lies outside authorized roots");
    }
    await this.verifyRootIdentity(parentRoot);
    if (!(await verifyPathDescendsFromRoot(parentRoot.canonicalPath, canonicalParent, parentRoot.identity))) {
      throw new Error("Parent path does not descend from the authorized root object identity");
    }

    const relFromRoot = relative(parentRoot.canonicalPath, resolvedLexical);
    if (relFromRoot === ".." || relFromRoot.startsWith(`..${sep}`) || isAbsolute(relFromRoot)) {
      throw new Error("Path escaped authorized root boundary");
    }
    const parts = relFromRoot ? relFromRoot.split(sep).filter(Boolean) : [];
    const rootBig = await lstat(parentRoot.canonicalPath, { bigint: true });
    const ancestorIdentities: AncestorIdentity[] = [
      { path: parentRoot.canonicalPath, dev: String(rootBig.dev), ino: String(rootBig.ino) },
    ];

    let cursor = parentRoot.canonicalPath;
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      const isLast = i === parts.length - 1;
      cursor = join(cursor, part);
      if (this.isExcludedInternalPath(cursor, part)) {
        throw new Error("Access to FilePort internal data or staging files is forbidden");
      }
      const st = await lstat(cursor, { bigint: true });
      if (st.isSymbolicLink()) {
        if (!isLast || !options.allowFinalSymlink) {
          throw new Error(`Symbolic link or junction encountered in path: ${part}`);
        }
      } else if (!isLast || st.isDirectory()) {
        if (!st.isDirectory()) {
          throw new Error(`Expected directory component in path: ${part}`);
        }
        ancestorIdentities.push({ path: cursor, dev: String(st.dev), ino: String(st.ino) });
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
      if (!(await verifyPathDescendsFromRoot(finalRoot.canonicalPath, canonicalFinal, finalRoot.identity))) {
        throw new Error("Canonical path does not descend from the authorized root object identity");
      }
      return { root: finalRoot, canonicalParent, finalStat, ancestorIdentities };
    }
    return { root: parentRoot, canonicalParent, finalStat, ancestorIdentities };
  }

  /**
   * Opens and pins a verified confined directory handle.
   * - Optionally validates `expectedDirIdentity` so background workers (such as tar archive jobs)
   *   verify they opened the exact directory object originally authorized by the caller.
   * - On Linux, returns a `/proc/self/fd/<dirFd>/<childName>` resolver so subsequent child syscalls
   *   (`open`, `mkdir`, `lstat`, `unlink`) operate strictly relative to the pinned directory inode
   *   without re-resolving ancestor paths (closing ancestor-swap TOCTOU races).
   * - Provides `verifyStillPinned()` so all platforms re-verify root/ancestor/dir identity before mutation.
   */
  async openPinnedDirectory(
    session: SessionRecord,
    dirLexicalPath: string,
    expectedDirIdentity?: { dev: string; ino: string } | null,
  ): Promise<{
    dirFd: FileHandle | null;
    canonicalDir: string;
    root: StoredRootGrant;
    ancestorIdentities: AncestorIdentity[];
    dirIdentity: { dev: string; ino: string };
    childPath: (childName: string) => string;
    verifyStillPinned: () => Promise<void>;
    close: () => Promise<void>;
  }> {
    const resolvedDir = resolve(dirLexicalPath);
    const { root, finalStat, ancestorIdentities } = await this.assertConfinedNoSymlinkAncestors(
      session,
      resolvedDir,
      { allowFinalSymlink: false },
    );
    if (!finalStat.isDirectory()) {
      throw new Error("Target directory is not a regular directory");
    }
    const canonicalDir = await realpath(resolvedDir);
    const preBig = await lstat(canonicalDir, { bigint: true });
    if (preBig.isSymbolicLink() || !preBig.isDirectory()) {
      throw new Error("Target directory changed concurrently into a non-directory");
    }
    if (expectedDirIdentity) {
      if (
        !hasUsableFileIdentity(expectedDirIdentity) ||
        !hasUsableFileIdentity(preBig) ||
        String(preBig.dev) !== expectedDirIdentity.dev ||
        String(preBig.ino) !== expectedDirIdentity.ino
      ) {
        throw new Error("Target directory object identity no longer matches the originally authorized directory");
      }
    }

    let dirFd: FileHandle | null = null;
    if (process.platform !== "win32" && typeof constants.O_DIRECTORY === "number") {
      const dirFlags =
        constants.O_RDONLY | constants.O_DIRECTORY | (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
      dirFd = await open(canonicalDir, dirFlags);
      try {
        const fdStat = await dirFd.stat({ bigint: true });
        if (!fdStat.isDirectory() || fdStat.dev !== preBig.dev || fdStat.ino !== preBig.ino) {
          throw new Error("Directory identity changed concurrently while pinning handle");
        }
        if (
          expectedDirIdentity &&
          (String(fdStat.dev) !== expectedDirIdentity.dev || String(fdStat.ino) !== expectedDirIdentity.ino)
        ) {
          throw new Error("Pinned directory descriptor identity diverged from authorized directory");
        }
        await this.verifyAncestorChainUnchanged(root, ancestorIdentities);
        if (process.platform === "linux" && typeof dirFd.fd === "number" && dirFd.fd >= 0) {
          const procPath = await readlink(`/proc/self/fd/${dirFd.fd}`).catch(() => null);
          if (procPath !== null && (procPath.endsWith(" (deleted)") || procPath !== canonicalDir)) {
            throw new Error("Pinned directory kernel path diverged from authorized canonical directory");
          }
        }
      } catch (error) {
        await dirFd.close().catch(() => {});
        throw error;
      }
    }

    const useProcFd = process.platform === "linux" && dirFd !== null && typeof dirFd.fd === "number" && dirFd.fd >= 0;
    const pinnedFdNum = useProcFd ? dirFd!.fd : -1;
    const dirIdentity = { dev: String(preBig.dev), ino: String(preBig.ino) };
    const verifyStillPinned = async () => {
      if (this.policyInvalidError) {
        throw new Error(`Host policy configuration is invalid: ${this.policyInvalidError}`);
      }
      await this.verifyAncestorChainUnchanged(root, ancestorIdentities);
      const curBig = await lstat(canonicalDir, { bigint: true }).catch(() => null);
      if (
        !curBig ||
        curBig.isSymbolicLink() ||
        !curBig.isDirectory() ||
        String(curBig.dev) !== dirIdentity.dev ||
        String(curBig.ino) !== dirIdentity.ino
      ) {
        throw new Error("Pinned directory was replaced or removed concurrently");
      }
      if (useProcFd && dirFd) {
        const procPath = await readlink(`/proc/self/fd/${pinnedFdNum}`).catch(() => null);
        if (procPath !== null && (procPath.endsWith(" (deleted)") || procPath !== canonicalDir)) {
          throw new Error("Pinned directory kernel path changed concurrently");
        }
      }
    };
    return {
      dirFd,
      canonicalDir,
      root,
      ancestorIdentities,
      dirIdentity,
      childPath: (childName: string) =>
        useProcFd ? `/proc/self/fd/${pinnedFdNum}/${childName}` : join(canonicalDir, childName),
      verifyStillPinned,
      close: async () => {
        if (dirFd) {
          await dirFd.close().catch(() => {});
          dirFd = null;
        }
      },
    };
  }

  /**
   * Verifies an already-opened regular-file descriptor `fd` is still confined beneath `expectedRoot`:
   * - Re-verifies every recorded ancestor `(dev, ino)` and root identity.
   * - Confirms `lstat(resolvedLexical)` STILL matches `(fdStat.dev, fdStat.ino)` and is not a symlink.
   * - On Linux, directly queries `/proc/self/fd/<fd>` to verify the kernel's true path of the open descriptor
   *   matches `canonicalPath` and lies within an authorized root (closing ancestor swap windows completely!).
   */
  async verifyOpenedFdConfinement(
    session: SessionRecord,
    fd: FileHandle,
    resolvedLexical: string,
    expectedRoot: StoredRootGrant,
    ancestorIdentities: AncestorIdentity[],
  ): Promise<{
    fdStat: Awaited<ReturnType<FileHandle["stat"]>> & {
      dev: bigint;
      ino: bigint;
      size: bigint;
      mtimeNs: bigint;
      mode: bigint;
    };
    root: StoredRootGrant;
    canonicalPath: string;
  }> {
    const fdStat = await fd.stat({ bigint: true });
    if (!fdStat.isFile()) {
      throw new Error("Opened descriptor is not a regular file");
    }

    await this.verifyAncestorChainUnchanged(expectedRoot, ancestorIdentities);

    const postStat = await lstat(resolvedLexical, { bigint: true });
    if (postStat.isSymbolicLink() || !postStat.isFile() || postStat.dev !== fdStat.dev || postStat.ino !== fdStat.ino) {
      throw new Error("Target file changed concurrently during open");
    }

    const canonicalPath = await realpath(resolvedLexical);
    if (this.isExcludedInternalPath(canonicalPath)) {
      throw new Error("Opened file overlaps FilePort private plugin data");
    }

    if (process.platform === "linux" && typeof fd.fd === "number" && fd.fd >= 0) {
      const procPath = await readlink(`/proc/self/fd/${fd.fd}`).catch(() => null);
      if (procPath !== null) {
        if (procPath.endsWith(" (deleted)")) {
          throw new Error("Opened file was unlinked concurrently during confinement check");
        }
        if (this.isExcludedInternalPath(procPath)) {
          throw new Error("Kernel descriptor path overlaps FilePort private plugin data");
        }
        const procRoot = this.findAuthorizingRoot(session, procPath);
        if (!procRoot || procPath !== canonicalPath) {
          throw new Error("Kernel descriptor path diverged from authorized canonical path");
        }
        await this.verifyRootIdentity(procRoot);
      }
    }

    const postRoot = this.findAuthorizingRoot(session, canonicalPath);
    if (!postRoot) {
      throw new Error("Opened file escaped authorized root boundary");
    }
    await this.verifyRootIdentity(postRoot);

    return {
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
  }

  /**
   * Opens a regular file confined beneath an authorized root using `O_NOFOLLOW`, pins the parent directory
   * descriptor when `O_DIRECTORY` is supported, and validates both pre-open and post-open descriptor confinement.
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
    const { root, canonicalParent, ancestorIdentities } = await this.assertConfinedNoSymlinkAncestors(
      session,
      resolvedLexical,
      { allowFinalSymlink: false },
    );
    const preStat = await lstat(resolvedLexical, { bigint: true });
    if (preStat.isSymbolicLink() || !preStat.isFile()) {
      throw new Error("Target is not a regular file");
    }

    let parentDirFd: FileHandle | null = null;
    const parentPath = dirname(resolvedLexical);
    const childName = basename(resolvedLexical);
    if (process.platform !== "win32" && typeof constants.O_DIRECTORY === "number") {
      const dirFlags =
        constants.O_RDONLY | constants.O_DIRECTORY | (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
      parentDirFd = await open(parentPath, dirFlags);
    }

    let fd: FileHandle | null = null;
    try {
      let openPath = resolvedLexical;
      if (parentDirFd) {
        const parentFdStat = await parentDirFd.stat({ bigint: true });
        const expectedParent = ancestorIdentities[ancestorIdentities.length - 1];
        if (
          expectedParent &&
          expectedParent.path === parentPath &&
          (String(parentFdStat.dev) !== expectedParent.dev || String(parentFdStat.ino) !== expectedParent.ino)
        ) {
          throw new Error("Parent directory changed concurrently before file open");
        }
        if (process.platform === "linux" && typeof parentDirFd.fd === "number" && parentDirFd.fd >= 0) {
          const procParent = await readlink(`/proc/self/fd/${parentDirFd.fd}`).catch(() => null);
          if (procParent !== null) {
            if (procParent.endsWith(" (deleted)") || procParent !== canonicalParent) {
              throw new Error("Pinned parent directory kernel path diverged before file open");
            }
            // Traverse directly from the pinned parent directory inode (kernel-equivalent to openat!).
            openPath = `/proc/self/fd/${parentDirFd.fd}/${childName}`;
          }
        }
      }

      const flags = constants.O_RDONLY | (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
      fd = await open(openPath, flags);

      const verified = await this.verifyOpenedFdConfinement(session, fd, resolvedLexical, root, ancestorIdentities);
      if (verified.fdStat.dev !== preStat.dev || verified.fdStat.ino !== preStat.ino) {
        throw new Error("Target file identity changed concurrently during open");
      }

      const openedFd = fd;
      fd = null;
      return {
        fd: openedFd,
        fdStat: verified.fdStat,
        root: verified.root,
        canonicalPath: verified.canonicalPath,
      };
    } catch (error) {
      if (fd) await fd.close().catch(() => {});
      throw error;
    } finally {
      if (parentDirFd) await parentDirFd.close().catch(() => {});
    }
  }

  async openSession(workspaceId: string, workspaceDirectory: string): Promise<{
    session: SessionRecord;
    workspaceRoot: RootGrant;
    initialDir: DirectoryContext;
    roots: RootGrant[];
  }> {
    await this.ensureInitialized();
    await this.syncPersistedGrantsIfChanged(true);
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
    // Promote actively accessed capabilities to MRU so active parent handles are never evicted by FIFO churn.
    this.caps.delete(cap);
    this.caps.set(cap, handle);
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
    // Preserve leading/trailing spaces in POSIX filesystem paths (never trim arbitrary pathnames).
    const expanded = requestedPath === "~" ? homedir() : requestedPath;
    if (!isAbsolute(expanded) || isUnsafeWindowsNamespace(expanded)) {
      throw new Error("Granted root path must be a valid absolute path");
    }
    const canonical = await realpath(expanded);
    if (this.isExcludedInternalPath(canonical)) {
      throw new Error("FilePort private plugin data directory cannot be granted");
    }
    const st = await lstat(canonical, { bigint: true });
    if (!st.isDirectory()) {
      throw new Error("Granted root must be an existing directory");
    }
    const preGrantIdentity = { dev: String(st.dev), ino: String(st.ino) };
    await access(canonical, constants.R_OK);

    // Do not allow bypassing an enclosing read-only configured host policy (even if previously unavailable).
    const enclosingPolicy = this.findMostSpecificConfiguredPolicy(canonical);
    if (enclosingPolicy && enclosingPolicy.mode === "read" && mode === "write") {
      throw new Error("Configured host policy restricts this directory to read-only access");
    }

    // Serialize & merge with latest persisted grants under cross-worker file lock BEFORE activating!
    const activeGrant = await this.mutex.run("grants", async () =>
      withPrivateFileLock(this.grantsLockPath, this.workerId, ACTIVE_ROOT_WORKERS, async () => {
        await this.reloadPersistedGrantsFromDisk();

        // Perform ALL awaited filesystem lookups BEFORE the final serialized policy check & persistence!
        const lockedCanonical = await realpath(expanded).catch(() => null);
        const lockedIdentity = lockedCanonical === canonical ? await readDirIdentity(lockedCanonical) : undefined;
        if (
          lockedCanonical !== canonical ||
          !lockedIdentity ||
          lockedIdentity.dev !== preGrantIdentity.dev ||
          lockedIdentity.ino !== preGrantIdentity.ino
        ) {
          throw new Error("Directory changed or remounted during grant authorization; retry");
        }
        const homeCanonical = await realpath(homedir()).catch(() => homedir());

        // Serialize live policy validation with persistence so concurrent policy updates cannot race!
        return this.mutex.run("reconcile-policy", async () => {
          const liveSettings = this.getHostSettings();
          if (!liveSettings.allowWiderRootGrants) {
            throw new Error("Host policy disables granting wider filesystem roots");
          }
          const liveEnclosingPolicy = this.findMostSpecificConfiguredPolicy(canonical);
          if (liveEnclosingPolicy && liveEnclosingPolicy.mode === "read" && mode === "write") {
            throw new Error("Configured host policy restricts this directory to read-only access");
          }

          let existingGrant: StoredRootGrant | null = null;
          for (const existing of this.sharedRoots.values()) {
            if (existing.canonicalPath === canonical && existing.origin === "granted") {
              existingGrant = existing;
              break;
            }
          }

          const candidateMap = new Map(this.sharedRoots);
          let nextGrant: StoredRootGrant;
          let downgradedWriteToRead = false;

          if (existingGrant) {
            if (existingGrant.mode === mode) {
              return existingGrant;
            }
            downgradedWriteToRead = existingGrant.mode === "write" && mode === "read";
            nextGrant = { ...existingGrant, mode };
            candidateMap.set(nextGrant.rootId, nextGrant);
          } else {
            const rootId = randomCap();
            nextGrant = {
              rootId,
              label: label?.trim() || (canonical === homeCanonical ? "Home" : basename(canonical) || canonical),
              canonicalPath: canonical,
              mode,
              origin: "granted",
              removable: true,
              identity: lockedIdentity,
            };
            candidateMap.set(rootId, nextGrant);
          }

          // Persist FIRST: if disk write fails, live `this.sharedRoots` remains completely unchanged!
          await this.saveGrantsSnapshot(candidateMap);
          for (const [inactiveId, inactive] of this.inactivePersistedGrants) {
            if (inactive.canonicalPath === canonical) {
              this.inactivePersistedGrants.delete(inactiveId);
            }
          }
          this.sharedRoots.set(nextGrant.rootId, nextGrant);
          // Saving succeeded cleanly, so any prior pending revocations are now also durably excluded.
          this.pendingRevocations.clear();
          if (downgradedWriteToRead) {
            this.notifyRevoked(nextGrant.rootId, nextGrant.canonicalPath);
          }
          return nextGrant;
        });
      }),
    );

    const directory = await this.buildDirectoryContext(session, activeGrant, canonical, canonical);
    return {
      root: this.toPublicGrant(session, activeGrant),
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
    return this.mutex.run("grants", async () =>
      withPrivateFileLock(this.grantsLockPath, this.workerId, ACTIVE_ROOT_WORKERS, async () => {
        await this.reloadPersistedGrantsFromDisk();
        const grant = this.sharedRoots.get(rootId);
        const inactive = this.inactivePersistedGrants.get(rootId);
        const pending = this.pendingRevocations.get(rootId);
        if (!grant && !inactive && !pending) {
          return { revoked: false, roots: this.listPublicGrants(session) };
        }
        if (grant && !grant.removable) {
          throw new Error("Preconfigured host policy roots cannot be revoked from client");
        }
        // Fail-closed: immediately deny in memory and track as a pending durable revocation until
        // `root-grants.json` excludes the grant. Retries repair disk state instead of returning false!
        if (grant) {
          this.sharedRoots.delete(rootId);
          this.pendingRevocations.set(rootId, { rootId, canonicalPath: grant.canonicalPath });
          this.notifyRevoked(rootId, grant.canonicalPath);
          this.pruneInvalidCaps();
        } else if (inactive) {
          this.inactivePersistedGrants.delete(rootId);
          this.pendingRevocations.set(rootId, { rootId, canonicalPath: inactive.canonicalPath });
        }
        await this.saveGrantsSnapshot(this.sharedRoots);
        this.pendingRevocations.clear();
        return { revoked: true, roots: this.listPublicGrants(session) };
      }),
    );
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
    ACTIVE_ROOT_WORKERS.delete(this.workerId);
    this.inactivePersistedGrants.clear();
    this.sessions.clear();
    this.caps.clear();
    this.revokeListeners.clear();
  }
}
