import { access, constants, lstat, realpath } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";
import { isValidSegmentName, isValidWindowsSegmentName } from "../shared/frames";
import type {
  BreadcrumbSegment,
  DirectoryContext,
  HostSettings,
  RootGrant,
  RootMode,
  RootOrigin,
} from "../shared/schemas";
import { KeyedMutex, randomCap, readPrivateJson, writePrivateJsonAtomic } from "./storage";

export interface StoredRootGrant {
  rootId: string;
  label: string;
  canonicalPath: string;
  mode: RootMode;
  origin: RootOrigin;
  removable: boolean;
}

export interface HandleTarget {
  cap: string;
  sessionId: string;
  rootId: string;
  canonicalPath: string;
  lexicalPath: string;
  isSymlink: boolean;
}

export interface SessionRecord {
  sessionId: string;
  workspaceId: string;
  workspaceRootId: string;
  workspaceCanonicalPath: string;
  createdAtMs: number;
}

interface PersistedGrantsFile {
  version: 1;
  grants: Array<{
    rootId: string;
    label: string;
    canonicalPath: string;
    mode: RootMode;
  }>;
}

export function validateOsSegmentName(name: string, platform: NodeJS.Platform = process.platform): void {
  const valid = platform === "win32" ? isValidWindowsSegmentName(name) : isValidSegmentName(name);
  if (!valid) {
    throw new Error(`Invalid filename segment for ${platform}: ${name}`);
  }
}

export function isWindowsDevicePath(candidate: string): boolean {
  return /^\\\\[.?]\\/.test(candidate);
}

/**
 * Checks strict whole-component containment (`child` is equal to or strictly inside `parent`).
 * Uses case-insensitive comparison on Windows/macOS only when requested, while always preventing
 * prefix confusion (`/srv/projects` vs `/srv/projects-old`).
 */
export function isPathWithin(parentCanonical: string, childCanonical: string, platform: NodeJS.Platform = process.platform): boolean {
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

export class RootManager {
  private readonly grantsFilePath: string;
  private readonly mutex = new KeyedMutex();
  private readonly sessions = new Map<string, SessionRecord>();
  private readonly roots = new Map<string, StoredRootGrant>();
  private readonly caps = new Map<string, HandleTarget>();
  private readonly protectedPaths = new Set<string>();
  private persistedLoaded = false;

  constructor(
    private readonly dataDir: string,
    private readonly getHostSettings: () => HostSettings,
  ) {
    this.grantsFilePath = join(dataDir, "root-grants.json");
    this.protectedPaths.add(resolve(dataDir));
  }

  addProtectedPath(pathStr: string): void {
    this.protectedPaths.add(resolve(pathStr));
  }

  private async ensurePersistedLoaded(): Promise<void> {
    if (this.persistedLoaded) return;
    this.persistedLoaded = true;
    const raw = await readPrivateJson<PersistedGrantsFile>(this.grantsFilePath).catch(() => null);
    if (raw && raw.version === 1 && Array.isArray(raw.grants)) {
      for (const item of raw.grants) {
        if (!item || typeof item.rootId !== "string" || typeof item.canonicalPath !== "string") continue;
        const verified = await realpath(item.canonicalPath).catch(() => null);
        if (!verified) continue;
        this.roots.set(item.rootId, {
          rootId: item.rootId,
          label: item.label || basename(verified) || verified,
          canonicalPath: verified,
          mode: item.mode === "write" ? "write" : "read",
          origin: "granted",
          removable: true,
        });
      }
    }
    const settings = this.getHostSettings();
    for (const configured of settings.preconfiguredRoots) {
      const verified = await realpath(configured.path).catch(() => null);
      if (!verified) continue;
      if (!this.findRootByCanonicalPath(verified)) {
        const rootId = randomCap();
        this.roots.set(rootId, {
          rootId,
          label: configured.label,
          canonicalPath: verified,
          mode: configured.mode,
          origin: "configured",
          removable: false,
        });
      }
    }
  }

  private findRootByCanonicalPath(canonicalPath: string): StoredRootGrant | null {
    for (const grant of this.roots.values()) {
      if (grant.canonicalPath === canonicalPath) return grant;
    }
    return null;
  }

  private async savePersistedGrants(): Promise<void> {
    await this.mutex.run("save-grants", async () => {
      const persisted = [...this.roots.values()]
        .filter((grant) => grant.origin === "granted")
        .map((grant) => ({
          rootId: grant.rootId,
          label: grant.label,
          canonicalPath: grant.canonicalPath,
          mode: grant.mode,
        }));
      await writePrivateJsonAtomic(this.grantsFilePath, { version: 1, grants: persisted } satisfies PersistedGrantsFile);
    });
  }

  async openSession(workspaceId: string, workspaceDirectory: string): Promise<{
    session: SessionRecord;
    workspaceRoot: RootGrant;
    initialDir: DirectoryContext;
    roots: RootGrant[];
  }> {
    await this.ensurePersistedLoaded();
    const canonicalWs = await realpath(workspaceDirectory);
    let wsGrant = this.findRootByCanonicalPath(canonicalWs);
    if (!wsGrant) {
      const rootId = randomCap();
      wsGrant = {
        rootId,
        label: basename(canonicalWs) || canonicalWs,
        canonicalPath: canonicalWs,
        mode: "write",
        origin: "workspace",
        removable: false,
      };
      this.roots.set(rootId, wsGrant);
    } else if (wsGrant.mode !== "write") {
      wsGrant.mode = "write";
    }

    const sessionId = randomCap();
    const session: SessionRecord = {
      sessionId,
      workspaceId,
      workspaceRootId: wsGrant.rootId,
      workspaceCanonicalPath: canonicalWs,
      createdAtMs: Date.now(),
    };
    this.sessions.set(sessionId, session);

    const workspaceRoot = this.toPublicGrant(session, wsGrant);
    const initialDir = await this.buildDirectoryContext(session, wsGrant, canonicalWs, canonicalWs);
    const roots = this.listPublicGrants(session);
    return { session, workspaceRoot, initialDir, roots };
  }

  requireSession(sessionId: string): SessionRecord {
    const session = this.sessions.get(sessionId);
    if (!session) throw new Error("Unknown or expired FilePort session; reload panel");
    return session;
  }

  requireRoot(rootId: string): StoredRootGrant {
    const root = this.roots.get(rootId);
    if (!root) throw new Error("Authorized root is no longer available");
    return root;
  }

  /** Finds the most specific authorized grant covering `canonicalPath`, preferring write grants on ties. */
  findAuthorizingRoot(canonicalPath: string): StoredRootGrant | null {
    let best: StoredRootGrant | null = null;
    for (const grant of this.roots.values()) {
      if (!isPathWithin(grant.canonicalPath, canonicalPath)) continue;
      if (!best) {
        best = grant;
        continue;
      }
      if (grant.canonicalPath.length > best.canonicalPath.length) {
        best = grant;
      } else if (grant.canonicalPath.length === best.canonicalPath.length && grant.mode === "write" && best.mode === "read") {
        best = grant;
      }
    }
    return best;
  }

  /** Checks whether ANY authorized grant permits write access to `canonicalPath`. */
  hasWriteAccess(canonicalPath: string): boolean {
    for (const grant of this.roots.values()) {
      if (grant.mode === "write" && isPathWithin(grant.canonicalPath, canonicalPath)) {
        return true;
      }
    }
    return false;
  }

  issueCap(session: SessionRecord, rootId: string, canonicalPath: string, lexicalPath = canonicalPath, isSymlink = false): string {
    const cap = randomCap();
    this.caps.set(cap, {
      cap,
      sessionId: session.sessionId,
      rootId,
      canonicalPath,
      lexicalPath,
      isSymlink,
    });
    return cap;
  }

  requireHandle(sessionId: string, cap: string): { session: SessionRecord; handle: HandleTarget; root: StoredRootGrant } {
    const session = this.requireSession(sessionId);
    const handle = this.caps.get(cap);
    if (!handle || handle.sessionId !== sessionId) {
      throw new Error("Invalid, expired, or revoked file handle");
    }
    const root = this.roots.get(handle.rootId);
    if (!root || !isPathWithin(root.canonicalPath, handle.canonicalPath)) {
      this.caps.delete(cap);
      throw new Error("Handle invalidated because its root grant was revoked");
    }
    return { session, handle, root };
  }

  toPublicGrant(session: SessionRecord, grant: StoredRootGrant): RootGrant {
    return {
      rootId: grant.rootId,
      label: grant.label,
      displayPath: grant.canonicalPath,
      mode: grant.mode,
      origin: grant.origin,
      dirCap: this.issueCap(session, grant.rootId, grant.canonicalPath),
      removable: grant.removable && grant.rootId !== session.workspaceRootId,
    };
  }

  listPublicGrants(session: SessionRecord): RootGrant[] {
    const grants = [...this.roots.values()];
    grants.sort((a, b) => {
      if (a.rootId === session.workspaceRootId) return -1;
      if (b.rootId === session.workspaceRootId) return 1;
      return a.canonicalPath.localeCompare(b.canonicalPath);
    });
    return grants.map((g) => this.toPublicGrant(session, g));
  }

  async grantRoot(sessionId: string, requestedPath: string, mode: RootMode, label?: string): Promise<{
    root: RootGrant;
    directory: DirectoryContext;
    roots: RootGrant[];
  }> {
    const session = this.requireSession(sessionId);
    const settings = this.getHostSettings();
    if (!settings.allowWiderRootGrants) {
      throw new Error("Host policy disables granting wider filesystem roots");
    }
    if (isWindowsDevicePath(requestedPath)) {
      throw new Error("Windows device paths cannot be granted as roots");
    }
    const resolvedTarget = requestedPath === "~" ? homedir() : resolve(requestedPath);
    const canonical = await realpath(resolvedTarget);
    const st = await lstat(canonical);
    if (!st.isDirectory()) {
      throw new Error("Granted root must be an existing directory");
    }
    await access(canonical, constants.R_OK);

    let grant = this.findRootByCanonicalPath(canonical);
    if (grant) {
      if (mode === "write" && grant.mode === "read") {
        grant.mode = "write";
        if (grant.origin === "granted") await this.savePersistedGrants();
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
        removable: canonical !== session.workspaceCanonicalPath,
      };
      this.roots.set(rootId, grant);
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
    const session = this.requireSession(sessionId);
    const grant = this.roots.get(rootId);
    if (!grant) {
      return { revoked: false, roots: this.listPublicGrants(session) };
    }
    if (!grant.removable || grant.rootId === session.workspaceRootId) {
      throw new Error("Workspace and preconfigured host roots cannot be revoked");
    }
    this.roots.delete(rootId);
    // Invalidate all caps tied directly to this root OR no longer covered by any remaining grant.
    for (const [cap, target] of this.caps) {
      if (target.rootId === rootId || !this.findAuthorizingRoot(target.canonicalPath)) {
        this.caps.delete(cap);
      }
    }
    await this.savePersistedGrants();
    return { revoked: true, roots: this.listPublicGrants(session) };
  }

  isProtectedPath(canonicalPath: string): boolean {
    const normalized = resolve(canonicalPath);
    if (isFilesystemRoot(normalized)) return true;
    for (const grant of this.roots.values()) {
      if (normalized === grant.canonicalPath) return true;
    }
    for (const p of this.protectedPaths) {
      if (normalized === p || isPathWithin(p, normalized)) return true;
    }
    return false;
  }

  workspaceRelativePath(session: SessionRecord, canonicalPath: string): string | null {
    if (!isPathWithin(session.workspaceCanonicalPath, canonicalPath)) return null;
    const rel = relative(session.workspaceCanonicalPath, canonicalPath);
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
    const mode: RootMode = this.hasWriteAccess(canonicalDir) ? "write" : authorizingRoot.mode;
    const atFsRoot = isFilesystemRoot(canonicalDir);

    let canGoUp = false;
    let upBoundaryReason: DirectoryContext["upBoundaryReason"] = null;
    let proposedParentPath: string | null = null;

    if (atFsRoot) {
      canGoUp = false;
      upBoundaryReason = "fs_root";
    } else {
      const parentPath = dirname(canonicalDir);
      const parentGrant = this.findAuthorizingRoot(parentPath);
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
        proposedParentPath = parentPath;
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
      const grant = this.findAuthorizingRoot(segmentPath);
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
  }
}
