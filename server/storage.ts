import { execFile } from "node:child_process";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { constants, type BigIntStats } from "node:fs";
import {
  chmod,
  lstat,
  mkdir,
  open,
  readdir,
  readlink,
  realpath,
  rename,
  rm,
  symlink,
  unlink,
  utimes,
} from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, resolve, basename } from "node:path";
import { promisify } from "node:util";
import { canonicalJson } from "../shared/frames";

const execFileAsync = promisify(execFile);

export const STAGING_PREFIX = ".fileport-stage-";
export const BACKUP_MARKER = ".fileport-bak-";
export const ISOLATE_PREFIX = ".fileport-iso-";

export class OwnerOnlyPermissionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OwnerOnlyPermissionError";
  }
}

export function randomCap(): string {
  return randomBytes(32).toString("hex");
}

export function randomNonce(): string {
  return randomBytes(16).toString("hex");
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function canonicalRequestHash(scope: string, payload: unknown): string {
  return sha256Hex(`${scope}:${canonicalJson(payload)}`);
}

export function hmacSha256Hex(secretHex: string, payload: string): string {
  return createHmac("sha256", Buffer.from(secretHex, "hex")).update(payload).digest("hex");
}

export function safeTruncate(text: string, maxLen: number): string {
  if (text.length <= maxLen) return text;
  if (maxLen <= 1) return text.slice(0, maxLen);
  return `${text.slice(0, maxLen - 1)}…`;
}

/** Identifies plugin-owned staging, isolation, or atomic-replace backup artifacts by basename. */
export function isInternalArtifactName(name: string): boolean {
  return (
    name.startsWith(STAGING_PREFIX) ||
    name.startsWith(ISOLATE_PREFIX) ||
    name.includes(BACKUP_MARKER) ||
    name.startsWith(".fileport-copy-")
  );
}

/** Checks whether a local OS PID appears alive without delivering a signal. */
export function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    // EPERM means the process exists under another user/context; ESRCH means gone.
    return (error as NodeJS.ErrnoException)?.code === "EPERM";
  }
}

/**
 * Resolves the stable private plugin data directory without relying on daemon `cwd` or `__dirname`
 * (Paseo v0.18.1's compiled plugin bundle factory passes only `require` and inherits daemon `cwd`):
 * 1. Explicit `overrideDir` (tests / callers)
 * 2. `PASEO_PLUGIN_DATA_DIR` environment variable (CI / multi-instance isolated store)
 * 3. `$PASEO_HOME/plugin-data/<pluginId>` where `<pluginId>` defaults to `"folder"`, preserving
 *    upgrade continuity across daemon restarts and working directory changes.
 */
export function resolvePluginDataDir(overrideDir?: string): string {
  if (overrideDir && overrideDir.trim()) return resolve(overrideDir.trim());
  const envDataDir = process.env.PASEO_PLUGIN_DATA_DIR?.trim();
  if (envDataDir) return resolve(envDataDir);

  const paseoHome = process.env.PASEO_HOME?.trim() || join(homedir(), ".paseo");
  const rawPluginId = process.env.PASEO_PLUGIN_ID?.trim();
  const pluginNamespace = rawPluginId && /^[a-z][a-z0-9._-]*$/.test(rawPluginId) ? rawPluginId : "folder";
  return join(paseoHome, "plugin-data", pluginNamespace);
}

/**
 * Returns the active plugin data directory plus the default and any legacy hashed
 * `$PASEO_HOME/plugin-data/{folder,vela,file-port}*` directories so RootManager always excludes
 * both current and legacy Folder / Vela / FilePort private state from browsing or mutation.
 */
export async function getAllPluginDataExclusionDirs(activeDataDir: string): Promise<string[]> {
  const dirs = new Set<string>();
  const addWithCanonical = async (p: string) => {
    const resolved = resolve(p);
    dirs.add(resolved);
    const canon = await realpath(resolved).catch(() => null);
    if (canon) dirs.add(canon);
  };

  await addWithCanonical(activeDataDir);

  const paseoHome = process.env.PASEO_HOME?.trim() || join(homedir(), ".paseo");
  const pluginDataRoot = join(paseoHome, "plugin-data");
  await addWithCanonical(join(pluginDataRoot, "folder"));
  await addWithCanonical(join(pluginDataRoot, "vela"));
  await addWithCanonical(join(pluginDataRoot, "file-port"));

  const entries = await readdir(pluginDataRoot, { withFileTypes: true }).catch(() => []);
  for (const entry of entries) {
    if (
      entry.name === "folder" ||
      entry.name === "vela" ||
      entry.name === "file-port" ||
      /^(?:folder|vela|file-port)-[0-9a-f]{12}$/.test(entry.name)
    ) {
      await addWithCanonical(join(pluginDataRoot, entry.name));
    }
  }
  return [...dirs];
}

interface WindowsIdentity {
  accountName: string;
  sid: string;
}

let cachedWindowsIdentity: WindowsIdentity | null = null;

/** Parses `whoami /user /fo csv /nh` stdout into `{ accountName, sid }`. */
export function parseWindowsWhoamiCsv(stdout: string): WindowsIdentity | null {
  const line = stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find(Boolean);
  if (!line) return null;
  const match = /^"([^"]+)","(S-1-[0-9-]+)"$/.exec(line);
  if (!match) return null;
  return { accountName: match[1], sid: match[2] };
}

/** Parses `icacls <path>` output into the list of ACE principals present on the object. */
export function parseWindowsIcaclsPrincipals(stdout: string, queriedPath: string): string[] {
  const lines = stdout.split(/\r?\n/);
  const principals: string[] = [];
  const prefixLower = queriedPath.toLowerCase();

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    if (rawLine.trim() === "") break;
    let body = rawLine;
    if (i === 0) {
      if (body.toLowerCase().startsWith(prefixLower)) {
        body = body.slice(queriedPath.length);
      } else {
        const trimmed = body.trim();
        const colonIdx = trimmed.indexOf(":(");
        if (colonIdx > 0) {
          const before = trimmed.slice(0, colonIdx);
          const lastGap = before.lastIndexOf("  ");
          if (lastGap >= 0) {
            body = trimmed.slice(lastGap);
          }
        }
      }
    }
    const trimmed = body.trim();
    const aceIdx = trimmed.indexOf(":(");
    if (aceIdx <= 0) continue;
    const principal = trimmed.slice(0, aceIdx).trim();
    if (principal) principals.push(principal);
  }
  return principals;
}

function isMatchingWindowsOwnerPrincipal(principal: string, identity: WindowsIdentity): boolean {
  const lower = principal.toLowerCase();
  const acctLower = identity.accountName.toLowerCase();
  const sidLower = identity.sid.toLowerCase();
  if (lower === acctLower || lower === sidLower || lower === `*${sidLower}`) return true;
  // Also handle localized/unqualified account match when domain matches the exact resolved account.
  return false;
}

async function resolveWindowsIdentity(systemRoot: string): Promise<WindowsIdentity> {
  if (cachedWindowsIdentity) return cachedWindowsIdentity;
  const whoamiExe = join(systemRoot, "System32", "whoami.exe");
  const { stdout } = await execFileAsync(whoamiExe, ["/user", "/fo", "csv", "/nh"], {
    cwd: systemRoot,
    timeout: 5000,
    windowsHide: true,
  });
  const parsed = parseWindowsWhoamiCsv(stdout);
  if (!parsed) {
    throw new OwnerOnlyPermissionError("Failed to resolve Windows account SID via whoami.exe");
  }
  cachedWindowsIdentity = parsed;
  return parsed;
}

const WINDOWS_BUILTIN_ADMIN_SID = "s-1-5-32-544";

/** Parses .NET `GetAccessControl(..., Owner).GetOwner(SecurityIdentifier).Value` output into a Windows SID. */
export function parseWindowsOwnerSid(stdout: string): string | null {
  const line = stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find(Boolean);
  if (!line) return null;
  return /^S-1-[0-9-]+$/i.test(line) ? line : null;
}

/** Parses `"<objectOwnerSid>|<processTokenOwnerSid>"` output into validated Windows SIDs. */
export function parseWindowsOwnerPair(stdout: string): { ownerSid: string | null; tokenOwnerSid: string | null } {
  const line = stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find(Boolean);
  if (!line) return { ownerSid: null, tokenOwnerSid: null };
  const [rawOwner, rawTokenOwner] = line.split("|");
  return {
    ownerSid: parseWindowsOwnerSid(rawOwner ?? ""),
    tokenOwnerSid: rawTokenOwner !== undefined ? parseWindowsOwnerSid(rawTokenOwner) : null,
  };
}

/**
 * Fails closed if a Windows security descriptor owner SID does not match the current daemon user's
 * SID (or, strictly when the current process token's kernel `TokenOwner` is `BUILTIN\Administrators`
 * `S-1-5-32-544` under an elevated administrator token, `S-1-5-32-544`).
 */
export function assertWindowsOwnerSidMatches(
  ownerSid: string | null,
  expectedSid: string,
  tokenOwnerSid?: string | null,
): void {
  if (!ownerSid) {
    throw new OwnerOnlyPermissionError("Unable to verify Windows security descriptor owner SID for private storage");
  }
  const ownerLower = ownerSid.toLowerCase();
  const expectedLower = expectedSid.toLowerCase();
  if (ownerLower === expectedLower) return;
  if (
    tokenOwnerSid &&
    tokenOwnerSid.toLowerCase() === WINDOWS_BUILTIN_ADMIN_SID &&
    ownerLower === WINDOWS_BUILTIN_ADMIN_SID
  ) {
    return;
  }
  throw new OwnerOnlyPermissionError(
    `Windows private storage is owned by a different security principal (${ownerSid}); expected ${expectedSid}`,
  );
}

async function queryWindowsOwnerAndTokenOwner(
  systemRoot: string,
  canonicalPath: string,
  isDirectory: boolean,
): Promise<{ ownerSid: string | null; tokenOwnerSid: string | null }> {
  const powershellExe = join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  // Use pure .NET BCL static methods (mscorlib) instead of Get-Acl so Windows PowerShell 5.1
  // does not depend on Microsoft.PowerShell.Security module autoloading when spawned from pwsh 7.
  const command = isDirectory
    ? "$p = $env:FILEPORT_ACL_TARGET; if (-not [System.IO.Directory]::Exists($p)) { exit 2 }; ([System.IO.Directory]::GetAccessControl($p, [System.Security.AccessControl.AccessControlSections]::Owner).GetOwner([System.Security.Principal.SecurityIdentifier]).Value + '|' + [System.Security.Principal.WindowsIdentity]::GetCurrent().Owner.Value)"
    : "$p = $env:FILEPORT_ACL_TARGET; if (-not [System.IO.File]::Exists($p)) { exit 2 }; ([System.IO.File]::GetAccessControl($p, [System.Security.AccessControl.AccessControlSections]::Owner).GetOwner([System.Security.Principal.SecurityIdentifier]).Value + '|' + [System.Security.Principal.WindowsIdentity]::GetCurrent().Owner.Value)";
  const childEnv: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!/^psmodulepath$/i.test(key) && value !== undefined) {
      childEnv[key] = value;
    }
  }
  childEnv.FILEPORT_ACL_TARGET = canonicalPath;
  const { stdout } = await execFileAsync(
    powershellExe,
    ["-NoProfile", "-NonInteractive", "-Command", command],
    {
      cwd: systemRoot,
      env: childEnv,
      timeout: 15000,
      windowsHide: true,
    },
  );
  return parseWindowsOwnerPair(stdout);
}

async function enforceAndVerifyWindowsOwnerOnlyAcl(
  targetPath: string,
  isDirectory: boolean,
  newlyCreatedExclusive = false,
): Promise<void> {
  if (process.platform !== "win32") return;
  const systemRoot = process.env.SystemRoot?.trim() || "C:\\Windows";
  const icaclsExe = join(systemRoot, "System32", "icacls.exe");
  let canonical: string;
  try {
    canonical = await realpath(targetPath);
  } catch (error) {
    throw new OwnerOnlyPermissionError(
      `Cannot canonicalize private path for ACL verification: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  let identity: WindowsIdentity;
  try {
    identity = await resolveWindowsIdentity(systemRoot);
  } catch (error) {
    if (error instanceof OwnerOnlyPermissionError) throw error;
    throw new OwnerOnlyPermissionError(
      `Unable to resolve owner SID for private storage: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  // Verify the actual security descriptor OWNER SID — an object owned by another account
  // can still rewrite its own DACL even if its ACE list currently names only the daemon user!
  // Only objects created atomically by the current process (`newlyCreatedExclusive === true`,
  // i.e. `open(..., "wx")` or `mkdir(..., { recursive: false })`) are kernel-guaranteed to be
  // owned by the current process token and can skip the redundant PowerShell owner query.
  if (!newlyCreatedExclusive) {
    try {
      const { ownerSid, tokenOwnerSid } = await queryWindowsOwnerAndTokenOwner(systemRoot, canonical, isDirectory);
      assertWindowsOwnerSidMatches(ownerSid, identity.sid, tokenOwnerSid);
    } catch (error) {
      if (error instanceof OwnerOnlyPermissionError) throw error;
      throw new OwnerOnlyPermissionError(
        `Failed to verify Windows security descriptor owner: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  const grantSpec = isDirectory ? `*${identity.sid}:(OI)(CI)F` : `*${identity.sid}:F`;
  try {
    await execFileAsync(icaclsExe, [canonical, "/inheritance:r", "/grant:r", grantSpec], {
      cwd: systemRoot,
      timeout: 5000,
      windowsHide: true,
    });

    const query1 = await execFileAsync(icaclsExe, [canonical], {
      cwd: systemRoot,
      timeout: 5000,
      windowsHide: true,
    });
    let principals = parseWindowsIcaclsPrincipals(query1.stdout, canonical);
    const foreign = [...new Set(principals.filter((p) => !isMatchingWindowsOwnerPrincipal(p, identity)))];
    if (foreign.length > 0) {
      for (const fp of foreign) {
        const removeArg = fp.startsWith("S-1-") ? `*${fp}` : fp;
        await execFileAsync(icaclsExe, [canonical, "/remove", removeArg], {
          cwd: systemRoot,
          timeout: 5000,
          windowsHide: true,
        });
      }
      const query2 = await execFileAsync(icaclsExe, [canonical], {
        cwd: systemRoot,
        timeout: 5000,
        windowsHide: true,
      });
      principals = parseWindowsIcaclsPrincipals(query2.stdout, canonical);
    }

    const hasOwner = principals.some((p) => isMatchingWindowsOwnerPrincipal(p, identity));
    const remainingForeign = principals.filter((p) => !isMatchingWindowsOwnerPrincipal(p, identity));
    if (!hasOwner || remainingForeign.length > 0) {
      throw new OwnerOnlyPermissionError(
        `Windows ACL verification failed for private path (foreign ACEs: ${remainingForeign.join(", ") || "none"})`,
      );
    }
  } catch (error) {
    if (error instanceof OwnerOnlyPermissionError) throw error;
    throw new OwnerOnlyPermissionError(
      `Failed to enforce Windows owner-only ACL: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

/**
 * Read-only verification of an EXISTING Windows private file or directory.
 * NEVER mutates permissions/ACLs (mutating an untrusted object would erase tampering evidence).
 * Fails closed (`OwnerOnlyPermissionError`) if owner SID mismatches or any foreign ACE exists.
 */
async function verifyExistingWindowsOwnerOnlyAcl(targetPath: string, isDirectory: boolean): Promise<void> {
  if (process.platform !== "win32") return;
  const systemRoot = process.env.SystemRoot?.trim() || "C:\\Windows";
  const icaclsExe = join(systemRoot, "System32", "icacls.exe");
  let canonical: string;
  try {
    canonical = await realpath(targetPath);
  } catch (error) {
    throw new OwnerOnlyPermissionError(
      `Cannot canonicalize existing private path for verification: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  let identity: WindowsIdentity;
  try {
    identity = await resolveWindowsIdentity(systemRoot);
  } catch (error) {
    if (error instanceof OwnerOnlyPermissionError) throw error;
    throw new OwnerOnlyPermissionError(
      `Unable to resolve owner SID for private storage: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  try {
    const { ownerSid, tokenOwnerSid } = await queryWindowsOwnerAndTokenOwner(systemRoot, canonical, isDirectory);
    assertWindowsOwnerSidMatches(ownerSid, identity.sid, tokenOwnerSid);
  } catch (error) {
    if (error instanceof OwnerOnlyPermissionError) throw error;
    throw new OwnerOnlyPermissionError(
      `Failed to verify existing Windows security descriptor owner: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  try {
    const query = await execFileAsync(icaclsExe, [canonical], {
      cwd: systemRoot,
      timeout: 5000,
      windowsHide: true,
    });
    const principals = parseWindowsIcaclsPrincipals(query.stdout, canonical);
    const hasOwner = principals.some((p) => isMatchingWindowsOwnerPrincipal(p, identity));
    const foreign = principals.filter((p) => !isMatchingWindowsOwnerPrincipal(p, identity));
    if (!hasOwner || foreign.length > 0) {
      throw new OwnerOnlyPermissionError(
        `Existing private storage file has unsafe Windows ACL (foreign ACEs: ${foreign.join(", ") || "none"})`,
      );
    }
  } catch (error) {
    if (error instanceof OwnerOnlyPermissionError) throw error;
    throw new OwnerOnlyPermissionError(
      `Failed to inspect Windows ACL for existing private path: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

async function enforceAndVerifyPosixOwnerOnly(
  targetPath: string,
  isDirectory: boolean,
  handle?: FileHandle,
): Promise<void> {
  if (process.platform === "win32") return;
  const expectedMode = isDirectory ? 0o700 : 0o600;
  try {
    if (handle) {
      await handle.chmod(expectedMode);
    } else {
      await chmod(targetPath, expectedMode);
    }
    const st = handle ? await handle.stat() : await lstat(targetPath);
    if (st.isSymbolicLink()) {
      throw new OwnerOnlyPermissionError("Private storage target must not be a symbolic link");
    }
    if (isDirectory ? !st.isDirectory() : !st.isFile()) {
      throw new OwnerOnlyPermissionError("Private storage target has unexpected filesystem type");
    }
    if ((st.mode & 0o077) !== 0) {
      throw new OwnerOnlyPermissionError(
        `Private storage permissions remain accessible to group/other (mode ${(st.mode & 0o777).toString(8)})`,
      );
    }
    if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
      throw new OwnerOnlyPermissionError("Private storage target is not owned by the current daemon user");
    }
  } catch (error) {
    if (error instanceof OwnerOnlyPermissionError) throw error;
    throw new OwnerOnlyPermissionError(
      `Failed to enforce owner-only permissions: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

/**
 * Flushes directory entry metadata to disk on POSIX so atomic renames and exclusive creations
 * survive host power loss in write-ahead order. Ignores only `EINVAL`/`ENOTSUP`/`EOPNOTSUPP`
 * on filesystems that do not support directory `fsync`.
 */
export async function syncDirectory(dirPath: string): Promise<void> {
  if (process.platform === "win32") return;
  let handle: FileHandle | null = null;
  try {
    const flags =
      constants.O_RDONLY | (typeof constants.O_DIRECTORY === "number" ? constants.O_DIRECTORY : 0);
    handle = await open(dirPath, flags);
    await handle.sync();
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    if (code === "EINVAL" || code === "ENOTSUP" || code === "EOPNOTSUPP" || code === "EBADF" || code === "EROFS") {
      return;
    }
    throw error;
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
}

/**
 * Acquires a cross-process + cross-worker exclusive lockfile inside a private owner-only directory,
 * breaking stale locks ONLY when the recorded `(pid, workerId)` owner is provably no longer alive.
 */
export async function withPrivateFileLock<T>(
  lockPath: string,
  ownerWorkerId: string,
  activeWorkerIds: ReadonlySet<string>,
  task: () => Promise<T>,
  timeoutMs = 15_000,
): Promise<T> {
  await ensurePrivateDir(dirname(lockPath));
  const deadline = Date.now() + timeoutMs;
  let lockIdentity: { dev: bigint; ino: bigint } | null = null;

  while (true) {
    let fd: FileHandle | null = null;
    try {
      fd = await open(lockPath, "wx", 0o600);
      const st = await fd.stat({ bigint: true });
      await fd.writeFile(
        JSON.stringify({ pid: process.pid, workerId: ownerWorkerId, createdAtMs: Date.now() }),
        "utf8",
      );
      await fd.sync();
      await fd.close();
      fd = null;
      lockIdentity = { dev: st.dev, ino: st.ino };
      break;
    } catch (error) {
      if (fd) await fd.close().catch(() => {});
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code !== "EEXIST") throw error;

      // Inspect lock owner liveness before considering stale recovery.
      let brokeStale = false;
      try {
        const st = await lstat(lockPath, { bigint: true });
        if (st.isFile() && !st.isSymbolicLink()) {
          const h = await open(lockPath, constants.O_RDONLY);
          let raw = "";
          try {
            raw = await h.readFile({ encoding: "utf8" });
          } finally {
            await h.close().catch(() => {});
          }
          let dead = false;
          try {
            const parsed = JSON.parse(raw) as { pid?: number; workerId?: string; createdAtMs?: number };
            if (typeof parsed.pid === "number") {
              if (parsed.pid === process.pid) {
                dead = typeof parsed.workerId === "string" && !activeWorkerIds.has(parsed.workerId);
              } else {
                dead = !isProcessAlive(parsed.pid);
              }
            }
          } catch {
            // Partially written lockfile: only treat as stale if aged > 2 seconds.
            dead = Date.now() - Number(st.mtimeMs) > 2000;
          }
          if (dead) {
            const cur = await lstat(lockPath, { bigint: true }).catch(() => null);
            if (cur && cur.dev === st.dev && cur.ino === st.ino) {
              await unlink(lockPath).catch(() => {});
              brokeStale = true;
            }
          }
        }
      } catch {
        // Lock disappeared concurrently; retry acquire immediately.
        brokeStale = true;
      }

      if (brokeStale) continue;
      if (Date.now() >= deadline) {
        throw new Error(`Timed out waiting for exclusive FilePort store lock: ${basename(lockPath)}`);
      }
      await new Promise((r) => setTimeout(r, 12 + Math.floor(Math.random() * 15)));
    }
  }

  try {
    return await task();
  } finally {
    if (lockIdentity) {
      const cur = await lstat(lockPath, { bigint: true }).catch(() => null);
      if (cur && cur.dev === lockIdentity.dev && cur.ino === lockIdentity.ino) {
        await unlink(lockPath).catch(() => {});
      }
    }
  }
}

/**
 * Creates (if absent) and verifies that `dirPath` is a non-symlink directory with strict owner-only
 * permissions (`0700` owned by current UID on POSIX; verified owner SID + SID-only DACL on Windows).
 * Returns the verified `(dev, ino)` identity unchanged across enforcement. Fails closed on error.
 */
export async function ensurePrivateDir(
  dirPath: string,
  trustedPrivateParent = false,
): Promise<{ dev: bigint; ino: bigint }> {
  await mkdir(dirPath, { recursive: true, mode: 0o700 });
  const preStat = await lstat(dirPath, { bigint: true });
  if (preStat.isSymbolicLink() || !preStat.isDirectory()) {
    throw new OwnerOnlyPermissionError("Private directory path is not a regular directory");
  }
  if (process.platform !== "win32") {
    await enforceAndVerifyPosixOwnerOnly(dirPath, true);
  } else {
    await enforceAndVerifyWindowsOwnerOnlyAcl(dirPath, true, trustedPrivateParent);
  }
  const postStat = await lstat(dirPath, { bigint: true });
  if (
    postStat.isSymbolicLink() ||
    !postStat.isDirectory() ||
    postStat.dev !== preStat.dev ||
    postStat.ino !== preStat.ino
  ) {
    throw new OwnerOnlyPermissionError("Private directory changed concurrently during permission verification");
  }
  return { dev: postStat.dev, ino: postStat.ino };
}

/**
 * Enforces and verifies owner-only permissions on a regular file (`0600` on POSIX, verified
 * owner-SID + SID-only DACL on Windows). Fails closed on symlinks or permission/ACL errors.
 */
export async function ensurePrivateFile(
  filePath: string,
  newlyCreatedExclusive = false,
  handle?: FileHandle,
): Promise<void> {
  const preStat = handle ? await handle.stat() : await lstat(filePath);
  if (preStat.isSymbolicLink() || !preStat.isFile()) {
    throw new OwnerOnlyPermissionError("Private file path is not a regular file");
  }
  if (process.platform !== "win32") {
    await enforceAndVerifyPosixOwnerOnly(filePath, false, handle);
  } else {
    await enforceAndVerifyWindowsOwnerOnlyAcl(filePath, false, newlyCreatedExclusive);
  }
}

/**
 * Determines the effective POSIX new-file creation mode respecting the daemon's active `umask`
 * without calling deprecated global `process.umask()`. Always probes inside an already-private
 * owner-only directory and unlinks the empty probe immediately.
 */
export async function getEffectiveNewFileMode(privateDir: string): Promise<number> {
  if (process.platform === "win32") return 0o600;
  await ensurePrivateDir(privateDir);
  const probePath = join(privateDir, `.umask-probe-${process.pid}-${randomBytes(6).toString("hex")}`);
  let handle: FileHandle | null = null;
  try {
    handle = await open(probePath, "wx", 0o666);
    const st = await handle.stat();
    return st.mode & 0o666;
  } finally {
    if (handle) await handle.close().catch(() => {});
    await unlink(probePath).catch(() => {});
  }
}

/**
 * Atomically writes owner-only UTF-8 text (verified 0600 on POSIX, verified SID-only ACL on Windows)
 * using exclusive temp creation + descriptor chmod/fsync + atomic rename. Fails closed on permission errors.
 */
export async function writePrivateTextAtomic(filePath: string, text: string): Promise<void> {
  const dir = dirname(filePath);
  await ensurePrivateDir(dir);
  const tmpPath = join(dir, `.tmp-${process.pid}-${randomBytes(8).toString("hex")}`);
  let handle: FileHandle | null = null;
  try {
    handle = await open(tmpPath, "wx", 0o600);
    await handle.writeFile(text, "utf8");
    if (process.platform !== "win32") {
      await enforceAndVerifyPosixOwnerOnly(tmpPath, false, handle);
    }
    await handle.sync();
    await handle.close();
    handle = null;
    if (process.platform === "win32") {
      await enforceAndVerifyWindowsOwnerOnlyAcl(tmpPath, false, true);
    }
    await rename(tmpPath, filePath);
    await syncDirectory(dir);
  } catch (error) {
    if (handle) await handle.close().catch(() => {});
    await rm(tmpPath, { force: true }).catch(() => {});
    throw error;
  }
}

/** Atomically writes owner-only JSON (verified 0600 on POSIX, verified SID-only ACL on Windows). */
export async function writePrivateJsonAtomic(filePath: string, value: unknown): Promise<void> {
  await writePrivateTextAtomic(filePath, `${JSON.stringify(value, null, 2)}\n`);
}

/**
 * Opens an existing private state file without following symbolic links, verifies the opened
 * handle's file type, owner, and strict owner-only permissions/ACL (read-only — never mutates
 * an untrusted file's permissions), and reads its UTF-8 content through that exact descriptor.
 * Returns `null` ONLY on `ENOENT`.
 */
export async function readPrivateText(filePath: string): Promise<string | null> {
  let handle: FileHandle | null = null;
  try {
    if (process.platform !== "win32") {
      const flags =
        constants.O_RDONLY |
        (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0) |
        (typeof constants.O_NONBLOCK === "number" ? constants.O_NONBLOCK : 0);
      try {
        handle = await open(filePath, flags);
      } catch (error) {
        const code = (error as NodeJS.ErrnoException)?.code;
        if (code === "ENOENT") return null;
        if (code === "ELOOP" || code === "EMLINK") {
          throw new OwnerOnlyPermissionError("Private storage file must not be a symbolic link");
        }
        throw error;
      }
      const st = await handle.stat();
      if (!st.isFile()) {
        throw new OwnerOnlyPermissionError("Private storage file is not a regular file");
      }
      if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
        throw new OwnerOnlyPermissionError("Private storage file is not owned by the current daemon user");
      }
      if ((st.mode & 0o077) !== 0) {
        throw new OwnerOnlyPermissionError(
          `Private storage file is accessible to group/other (mode ${(st.mode & 0o777).toString(8)})`,
        );
      }
      return await handle.readFile({ encoding: "utf8" });
    }

    // Windows: reject symlinks/reparse points, open handle, verify identity + read-only owner SID & DACL.
    let pre: BigIntStats;
    try {
      pre = await lstat(filePath, { bigint: true });
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return null;
      throw error;
    }
    if (pre.isSymbolicLink() || !pre.isFile()) {
      throw new OwnerOnlyPermissionError("Private storage file must be a regular non-symlink file");
    }
    handle = await open(filePath, constants.O_RDONLY);
    const fdStat = await handle.stat({ bigint: true });
    if (!fdStat.isFile() || fdStat.dev !== pre.dev || fdStat.ino !== pre.ino) {
      throw new OwnerOnlyPermissionError("Private storage file changed concurrently while opening");
    }
    await verifyExistingWindowsOwnerOnlyAcl(filePath, false);
    const postStat = await lstat(filePath, { bigint: true }).catch(() => null);
    if (!postStat || postStat.isSymbolicLink() || postStat.dev !== fdStat.dev || postStat.ino !== fdStat.ino) {
      throw new OwnerOnlyPermissionError("Private storage file changed concurrently during ACL verification");
    }
    return await handle.readFile({ encoding: "utf8" });
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
}

export async function readPrivateJson<T>(filePath: string): Promise<T | null> {
  const raw = await readPrivateText(filePath);
  if (raw === null) return null;
  return JSON.parse(raw) as T;
}

const MIGRATABLE_STATE_FILES = [
  "root-grants.json",
  "mount-mappings.json",
  "host-instance-id.json",
  "operation-journal.json",
] as const;

const MIGRATION_IN_PROGRESS_FILE = ".migration-in-progress.json";
const MIGRATION_STAGING_DIR = ".migration-staging";
const MIGRATION_TRASH_OWNER_FILE = ".fileport-migration-owner.json";

async function hasRecoverableTrashPayloads(dirPath: string): Promise<boolean> {
  const trashDir = join(dirPath, "trash");
  const idxSt = await lstat(join(trashDir, "index.json")).catch(() => null);
  if (idxSt) return true;
  const entries = await readdir(trashDir, { withFileTypes: true }).catch(() => []);
  for (const entry of entries) {
    if (entry.name.startsWith(".")) continue;
    if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
    const itemDir = join(trashDir, entry.name);
    const metaSt = await lstat(join(itemDir, "meta.json")).catch(() => null);
    const payloadSt = await lstat(join(itemDir, "payload")).catch(() => null);
    if (metaSt || payloadSt) return true;
  }
  return false;
}

async function hasExistingPluginState(dirPath: string): Promise<boolean> {
  const markers = [
    ...MIGRATABLE_STATE_FILES,
    "operation-journal.json",
    "desktop-pairing.json",
    "migrated-from.json",
  ];
  for (const rel of markers) {
    const st = await lstat(join(dirPath, rel)).catch(() => null);
    if (st) return true;
  }
  return hasRecoverableTrashPayloads(dirPath);
}

/**
 * Copies a trashed user payload (file, directory, or symlink) into a private staged trash item
 * directory while preserving symlinks WITHOUT following them, verifying copied file SHA-256,
 * and preserving original POSIX permissions & timestamps (isolated inside the 0700 item dir).
 */
async function copyTrashPayloadPreservingMetadata(srcPath: string, dstPath: string): Promise<void> {
  const st = await lstat(srcPath);
  if (st.isSymbolicLink()) {
    const target = await readlink(srcPath);
    await symlink(target, dstPath);
    const verifiedTarget = await readlink(dstPath);
    if (verifiedTarget !== target) {
      throw new Error("Migrated trash symlink target verification failed");
    }
    return;
  }
  if (st.isDirectory()) {
    await mkdir(dstPath, { mode: 0o700 });
    const entries = await readdir(srcPath, { withFileTypes: true });
    for (const entry of entries) {
      await copyTrashPayloadPreservingMetadata(join(srcPath, entry.name), join(dstPath, entry.name));
    }
    if (process.platform !== "win32") {
      await chmod(dstPath, st.mode & 0o7777);
    }
    await utimes(dstPath, st.atime, st.mtime).catch(() => {});
    return;
  }
  if (st.isFile()) {
    let srcHandle: FileHandle | null = null;
    let dstHandle: FileHandle | null = null;
    const srcHash = createHash("sha256");
    const dstHash = createHash("sha256");
    try {
      const readFlags = constants.O_RDONLY | (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
      srcHandle = await open(srcPath, readFlags);
      dstHandle = await open(dstPath, "wx+", 0o600);
      const buf = Buffer.allocUnsafe(64 * 1024);
      let pos = 0;
      for (;;) {
        const { bytesRead } = await srcHandle.read(buf, 0, buf.length, pos);
        if (bytesRead <= 0) break;
        const slice = buf.subarray(0, bytesRead);
        srcHash.update(slice);
        await dstHandle.write(slice, 0, bytesRead, pos);
        pos += bytesRead;
      }
      await dstHandle.sync();
      // Verify copied bytes on disk match source SHA-256 before applying final mode.
      let vpos = 0;
      for (;;) {
        const { bytesRead } = await dstHandle.read(buf, 0, buf.length, vpos);
        if (bytesRead <= 0) break;
        dstHash.update(buf.subarray(0, bytesRead));
        vpos += bytesRead;
      }
      if (srcHash.digest("hex") !== dstHash.digest("hex")) {
        throw new Error("Migrated trash payload SHA-256 verification failed");
      }
      if (process.platform !== "win32") {
        await dstHandle.chmod(st.mode & 0o7777);
      }
    } finally {
      if (srcHandle) await srcHandle.close().catch(() => {});
      if (dstHandle) await dstHandle.close().catch(() => {});
    }
    await utimes(dstPath, st.atime, st.mtime).catch(() => {});
    return;
  }
  throw new Error(`Unsupported special filesystem object in legacy trash payload: ${srcPath}`);
}

async function stageLegacyTrashStore(srcTrashDir: string, stagedTrashDir: string): Promise<void> {
  await ensurePrivateDir(stagedTrashDir);
  const rawIndex = await readPrivateText(join(srcTrashDir, "index.json"));
  if (rawIndex !== null) {
    await writePrivateTextAtomic(join(stagedTrashDir, "index.json"), rawIndex);
  }

  const entries = await readdir(srcTrashDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name === "index.json" || entry.name.startsWith(".tmp-") || entry.name.startsWith(".")) continue;
    const srcItemDir = join(srcTrashDir, entry.name);
    const dstItemDir = join(stagedTrashDir, entry.name);
    if (entry.isSymbolicLink() || !entry.isDirectory()) {
      throw new Error(`Unexpected non-directory entry in legacy trash store: ${entry.name}`);
    }
    await ensurePrivateDir(dstItemDir);
    const itemEntries = await readdir(srcItemDir, { withFileTypes: true });
    for (const child of itemEntries) {
      const srcChild = join(srcItemDir, child.name);
      const dstChild = join(dstItemDir, child.name);
      if (child.name === "meta.json") {
        const metaRaw = await readPrivateText(srcChild);
        if (metaRaw !== null) {
          await writePrivateTextAtomic(dstChild, metaRaw);
        }
      } else {
        // User payload ("payload" in v2 or originalName in legacy v1): preserve modes & symlinks!
        await copyTrashPayloadPreservingMetadata(srcChild, dstChild);
      }
    }
  }
}

/**
 * Discovers owner-verified legacy `file-port-<12hex>` directories containing recoverable FilePort state
 * (created by earlier builds that hashed install/cwd paths). Never mutates foreign-owned directories.
 */
export async function discoverLegacyPluginDataDirs(
  activeDataDir: string,
  pluginDataRootOverride?: string,
): Promise<string[]> {
  const paseoHome = process.env.PASEO_HOME?.trim() || join(homedir(), ".paseo");
  const pluginDataRoot = resolve(pluginDataRootOverride ?? join(paseoHome, "plugin-data"));
  const resolvedActive = resolve(activeDataDir);
  const entries = await readdir(pluginDataRoot, { withFileTypes: true }).catch(() => []);
  const verified: string[] = [];

  for (const entry of entries) {
    if (
      entry.name !== "file-port" &&
      entry.name !== "vela" &&
      !/^(?:file-port|vela|folder)-[0-9a-f]{12}$/.test(entry.name)
    ) {
      continue;
    }
    if (entry.isSymbolicLink() || !entry.isDirectory()) continue;
    const candidate = resolve(join(pluginDataRoot, entry.name));
    if (candidate === resolvedActive) continue;
    // Verify candidate directory is owned by the current daemon user with owner-only protections before trusting it.
    const ownerOk = await ensurePrivateDir(candidate).then(() => true, () => false);
    if (!ownerOk) continue;
    if (await hasExistingPluginState(candidate)) {
      verified.push(candidate);
    }
  }
  return verified.sort();
}

/**
 * Explicitly imports grants, mount mappings, host identity, and recoverable trash from a verified
 * legacy `file-port-<hash>` store into `activeDataDir`, staging and verifying the entire import
 * before activation so an interruption can always resume cleanly while leaving the legacy backup intact.
 */
export async function importLegacyPluginData(
  sourceDir: string,
  activeDataDir: string,
): Promise<{ importedFiles: string[]; importedTrash: boolean }> {
  await ensurePrivateDir(sourceDir);
  await ensurePrivateDir(activeDataDir);

  const inProgressPath = join(activeDataDir, MIGRATION_IN_PROGRESS_FILE);
  const stagingDir = join(activeDataDir, MIGRATION_STAGING_DIR);
  const resolvedSource = resolve(sourceDir);

  // Verify destination trash ownership BEFORE touching anything: refuse to overwrite unrelated active trash!
  const dstTrashCheck = join(activeDataDir, "trash");
  const existingTrashBefore = await lstat(dstTrashCheck).catch(() => null);
  if (existingTrashBefore) {
    const ownerMarker = await readPrivateJson<{ version?: number; sourceDir?: string }>(
      join(dstTrashCheck, MIGRATION_TRASH_OWNER_FILE),
    ).catch(() => null);
    const ownedByThisMigration =
      ownerMarker?.version === 1 &&
      typeof ownerMarker.sourceDir === "string" &&
      resolve(ownerMarker.sourceDir) === resolvedSource;
    if (!ownedByThisMigration && (await hasRecoverableTrashPayloads(activeDataDir))) {
      throw new Error(
        "Refusing to replace active recoverable trash directory that is not proven to belong to this legacy migration",
      );
    }
  }

  // Persist resumable migration manifest BEFORE touching any state file.
  await writePrivateJsonAtomic(inProgressPath, {
    version: 1,
    sourceDir: resolvedSource,
    startedAt: new Date().toISOString(),
  });

  // Clean any partial staging directory from a prior interrupted attempt and rebuild completely.
  await rm(stagingDir, { recursive: true, force: true }).catch(() => {});
  await ensurePrivateDir(stagingDir);

  const importedFiles: string[] = [];
  for (const rel of MIGRATABLE_STATE_FILES) {
    const src = join(sourceDir, rel);
    const raw = await readPrivateText(src);
    if (raw === null) continue;
    const expectedHash = sha256Hex(raw);
    const stagedFile = join(stagingDir, rel);
    await writePrivateTextAtomic(stagedFile, raw);
    const verifiedRaw = await readPrivateText(stagedFile);
    if (verifiedRaw === null || sha256Hex(verifiedRaw) !== expectedHash) {
      throw new Error(`Staged legacy state file failed integrity verification: ${rel}`);
    }
    importedFiles.push(rel);
  }

  let importedTrash = false;
  const srcTrashDir = join(sourceDir, "trash");
  if (await hasRecoverableTrashPayloads(sourceDir)) {
    const stagedTrashDir = join(stagingDir, "trash");
    await stageLegacyTrashStore(srcTrashDir, stagedTrashDir);
    // Stamp provenance marker inside staged trash so an interrupted promotion can prove ownership on resume!
    await writePrivateJsonAtomic(join(stagedTrashDir, MIGRATION_TRASH_OWNER_FILE), {
      version: 1,
      sourceDir: resolvedSource,
    });
    importedTrash = true;
  }

  // Promote verified stage into activeDataDir only after ALL files and trash payloads succeeded!
  for (const rel of importedFiles) {
    const stagedFile = join(stagingDir, rel);
    const dst = join(activeDataDir, rel);
    await rename(stagedFile, dst);
  }

  if (importedTrash) {
    const stagedTrash = join(stagingDir, "trash");
    const dstTrash = join(activeDataDir, "trash");
    const existingDstTrash = await lstat(dstTrash).catch(() => null);
    if (existingDstTrash) {
      const ownerMarker = await readPrivateJson<{ version?: number; sourceDir?: string }>(
        join(dstTrash, MIGRATION_TRASH_OWNER_FILE),
      ).catch(() => null);
      const ownedByThisMigration =
        ownerMarker?.version === 1 &&
        typeof ownerMarker.sourceDir === "string" &&
        resolve(ownerMarker.sourceDir) === resolvedSource;
      if (!ownedByThisMigration) {
        if (await hasRecoverableTrashPayloads(activeDataDir)) {
          throw new Error(
            "Refusing to delete active trash directory not proven to belong to this legacy migration",
          );
        }
      }
      await rm(dstTrash, { recursive: true, force: true });
    }
    await rename(stagedTrash, dstTrash);
    await syncDirectory(activeDataDir);
  }

  await writePrivateJsonAtomic(join(activeDataDir, "migrated-from.json"), {
    version: 1,
    sourceDir: resolvedSource,
    migratedAt: new Date().toISOString(),
    importedFiles,
    importedTrash,
  });

  if (importedTrash) {
    await rm(join(activeDataDir, "trash", MIGRATION_TRASH_OWNER_FILE), { force: true }).catch(() => {});
  }
  await rm(inProgressPath, { force: true }).catch(() => {});
  await rm(stagingDir, { recursive: true, force: true }).catch(() => {});
  await syncDirectory(activeDataDir);

  return { importedFiles, importedTrash };
}

export interface LegacyMigrationOutcome {
  status: "skipped_existing" | "none_found" | "migrated" | "multiple_preserved";
  sourceDir?: string;
  candidates?: string[];
}

/**
 * Automatically migrates state from a single unambiguous owner-verified legacy `file-port-<hash>`
 * store when initializing an empty default `file-port` store. When multiple legacy stores exist,
 * preserves all of them untouched and records `legacy-stores-notice.json` so no ambiguous import occurs.
 * When resuming an interrupted migration (`.migration-in-progress.json` present without `migrated-from.json`),
 * binds STRICTLY to the marker's recorded `sourceDir` rather than rediscovering a changed candidate set!
 */
export async function migrateLegacyPluginDataIfNeeded(
  activeDataDir: string,
  pluginDataRootOverride?: string,
): Promise<LegacyMigrationOutcome> {
  const paseoHome = process.env.PASEO_HOME?.trim() || join(homedir(), ".paseo");
  const pluginDataRoot = resolve(pluginDataRootOverride ?? join(paseoHome, "plugin-data"));
  const expectedDefaultDir = resolve(join(pluginDataRoot, "folder"));
  // Only auto-migrate when targeting the stable default store (or when caller explicitly supplies pluginDataRootOverride).
  if (!pluginDataRootOverride && resolve(activeDataDir) !== expectedDefaultDir) {
    return { status: "skipped_existing" };
  }
  await ensurePrivateDir(activeDataDir);

  const completedMarker = await lstat(join(activeDataDir, "migrated-from.json")).catch(() => null);
  const inProgressPath = join(activeDataDir, MIGRATION_IN_PROGRESS_FILE);
  const inProgressMarker = await lstat(inProgressPath).catch(() => null);
  if (inProgressMarker && !completedMarker) {
    // Resume ONLY from the exact verified legacy source recorded in the in-progress marker!
    const marker = await readPrivateJson<{ version?: number; sourceDir?: string }>(inProgressPath);
    if (!marker || marker.version !== 1 || typeof marker.sourceDir !== "string" || !marker.sourceDir.trim()) {
      throw new Error("Corrupted .migration-in-progress.json marker; refusing ambiguous legacy migration resume");
    }
    const recordedSource = resolve(marker.sourceDir);
    const sourceName = basename(recordedSource);
    if (
      dirname(recordedSource) !== pluginDataRoot ||
      (sourceName !== "file-port" &&
        sourceName !== "vela" &&
        !/^(?:file-port|vela|folder)-[0-9a-f]{12}$/.test(sourceName)) ||
      recordedSource === resolve(activeDataDir)
    ) {
      throw new Error(`Invalid legacy migration source recorded in marker: ${sourceName}`);
    }
    await ensurePrivateDir(recordedSource);
    await importLegacyPluginData(recordedSource, activeDataDir);
    return { status: "migrated", sourceDir: recordedSource };
  }

  if (await hasExistingPluginState(activeDataDir)) {
    return { status: "skipped_existing" };
  }

  const candidates = await discoverLegacyPluginDataDirs(activeDataDir, pluginDataRoot);
  if (candidates.length === 0) {
    return { status: "none_found" };
  }
  let effectiveCandidates = candidates;
  if (candidates.length > 1) {
    // Recognize verified migration lineage (e.g. `file-port-<hash>` -> `file-port` -> `vela` -> `folder`):
    // if candidate B has a verified `migrated-from.json` pointing to candidate A, A is superseded by B!
    const candidateSet = new Set(candidates);
    const superseded = new Set<string>();
    for (const dir of candidates) {
      const marker = await readPrivateJson<{ version?: number; sourceDir?: string }>(
        join(dir, "migrated-from.json"),
      ).catch(() => null);
      if (marker?.version === 1 && typeof marker.sourceDir === "string" && marker.sourceDir.trim()) {
        const pred = resolve(marker.sourceDir);
        if (pred !== dir && candidateSet.has(pred)) {
          superseded.add(pred);
        }
      }
    }
    const filtered = candidates.filter((dir) => !superseded.has(dir));
    if (filtered.length > 0) {
      effectiveCandidates = filtered;
    }
  }
  if (effectiveCandidates.length > 1) {
    await writePrivateJsonAtomic(join(activeDataDir, "legacy-stores-notice.json"), {
      version: 1,
      detectedAt: new Date().toISOString(),
      candidates: effectiveCandidates,
      note: "Multiple legacy Folder / Vela / FilePort stores exist; preserved untouched. Use importLegacyPluginData(sourceDir, activeDataDir) to import a specific store.",
    });
    return { status: "multiple_preserved", candidates: effectiveCandidates };
  }

  await importLegacyPluginData(effectiveCandidates[0], activeDataDir);
  return { status: "migrated", sourceDir: effectiveCandidates[0] };
}

/** Loads or generates the host installation's unique 64-hex `hostInstanceId`. Fails closed on read/parse error. */
export async function readHostInstanceIdReadOnly(dataDir: string): Promise<string | null> {
  const idPath = join(dataDir, "host-instance-id.json");
  const existing = await readPrivateJson<{ version: number; hostInstanceId: string }>(idPath);
  if (existing === null) return null;
  if (existing.version === 1 && typeof existing.hostInstanceId === "string" && /^[0-9a-f]{64}$/.test(existing.hostInstanceId)) {
    return existing.hostInstanceId;
  }
  throw new Error("Persisted host-instance-id.json is corrupted; refusing to overwrite host identity");
}

export async function loadOrCreateHostInstanceId(dataDir: string): Promise<string> {
  await ensurePrivateDir(dataDir);
  const idPath = join(dataDir, "host-instance-id.json");
  const existing = await readPrivateJson<{ version: number; hostInstanceId: string }>(idPath);
  if (existing !== null) {
    if (existing.version === 1 && typeof existing.hostInstanceId === "string" && /^[0-9a-f]{64}$/.test(existing.hostInstanceId)) {
      return existing.hostInstanceId;
    }
    throw new Error("Persisted host-instance-id.json is corrupted; refusing to overwrite host identity");
  }
  const hostInstanceId = randomCap();
  await writePrivateJsonAtomic(idPath, { version: 1, hostInstanceId });
  return hostInstanceId;
}

/** Per-key FIFO async mutex for serializing mutations on identical targets or files. */
export class KeyedMutex {
  private readonly chains = new Map<string, Promise<void>>();

  async run<T>(key: string, task: () => Promise<T>): Promise<T> {
    const previous = this.chains.get(key) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((resolveLock) => {
      release = resolveLock;
    });
    const tail = previous.then(() => current);
    this.chains.set(key, tail);
    await previous;
    try {
      return await task();
    } finally {
      release();
      if (this.chains.get(key) === tail) {
        this.chains.delete(key);
      }
    }
  }
}
