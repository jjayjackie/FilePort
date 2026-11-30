import { execFile } from "node:child_process";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { chmod, copyFile, lstat, mkdir, open, readdir, readFile, realpath, rename, rm } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { promisify } from "node:util";
import { canonicalJson } from "../shared/frames";

const execFileAsync = promisify(execFile);

export const STAGING_PREFIX = ".fileport-stage-";
export const BACKUP_MARKER = ".fileport-bak-";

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

/** Identifies plugin-owned staging or atomic-replace backup artifacts by basename. */
export function isInternalArtifactName(name: string): boolean {
  return name.startsWith(STAGING_PREFIX) || name.includes(BACKUP_MARKER) || name.startsWith(".fileport-copy-");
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
 * 3. `$PASEO_HOME/plugin-data/<pluginId>` where `<pluginId>` defaults to `"file-port"`, preserving
 *    upgrade continuity across daemon restarts and working directory changes.
 */
export function resolvePluginDataDir(overrideDir?: string): string {
  if (overrideDir && overrideDir.trim()) return resolve(overrideDir.trim());
  const envDataDir = process.env.PASEO_PLUGIN_DATA_DIR?.trim();
  if (envDataDir) return resolve(envDataDir);

  const paseoHome = process.env.PASEO_HOME?.trim() || join(homedir(), ".paseo");
  const rawPluginId = process.env.PASEO_PLUGIN_ID?.trim();
  const pluginNamespace = rawPluginId && /^[a-z][a-z0-9._-]*$/.test(rawPluginId) ? rawPluginId : "file-port";
  return join(paseoHome, "plugin-data", pluginNamespace);
}

/**
 * Returns the active plugin data directory plus the default and any legacy hashed
 * `$PASEO_HOME/plugin-data/file-port*` directories so RootManager always excludes
 * both current and legacy FilePort private state from browsing or mutation.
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
  await addWithCanonical(join(pluginDataRoot, "file-port"));

  const entries = await readdir(pluginDataRoot, { withFileTypes: true }).catch(() => []);
  for (const entry of entries) {
    if (entry.name === "file-port" || /^file-port-[0-9a-f]{12}$/.test(entry.name)) {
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
  if (isDirectory || !newlyCreatedExclusive) {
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
 * Creates (if absent) and verifies that `dirPath` is a non-symlink directory with strict owner-only
 * permissions (`0700` owned by current UID on POSIX; verified SID-only DACL on Windows).
 * Fails closed (`OwnerOnlyPermissionError`) whenever permissions cannot be established and verified.
 */
export async function ensurePrivateDir(dirPath: string): Promise<void> {
  await mkdir(dirPath, { recursive: true, mode: 0o700 });
  const preStat = await lstat(dirPath);
  if (preStat.isSymbolicLink() || !preStat.isDirectory()) {
    throw new OwnerOnlyPermissionError("Private directory path is not a regular directory");
  }
  if (process.platform !== "win32") {
    await enforceAndVerifyPosixOwnerOnly(dirPath, true);
  } else {
    await enforceAndVerifyWindowsOwnerOnlyAcl(dirPath, true);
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

export async function readPrivateJson<T>(filePath: string): Promise<T | null> {
  try {
    const raw = await readFile(filePath, "utf8");
    return JSON.parse(raw) as T;
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw error;
  }
}

const MIGRATABLE_STATE_FILES = [
  "root-grants.json",
  "mount-mappings.json",
  "host-instance-id.json",
] as const;

async function hasExistingPluginState(dirPath: string): Promise<boolean> {
  const markers = [
    ...MIGRATABLE_STATE_FILES,
    "operation-journal.json",
    "desktop-pairing.json",
    "migrated-from.json",
    join("trash", "index.json"),
  ];
  for (const rel of markers) {
    const st = await lstat(join(dirPath, rel)).catch(() => null);
    if (st) return true;
  }
  return false;
}

async function copyPrivateTreeNonDestructive(srcDir: string, dstDir: string): Promise<void> {
  await ensurePrivateDir(dstDir);
  const entries = await readdir(srcDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const srcPath = join(srcDir, entry.name);
    const dstPath = join(dstDir, entry.name);
    if (entry.isDirectory()) {
      await copyPrivateTreeNonDestructive(srcPath, dstPath);
    } else if (entry.isFile()) {
      const existingDst = await lstat(dstPath).catch(() => null);
      if (existingDst) continue;
      await copyFile(srcPath, dstPath);
      if (process.platform !== "win32") {
        await enforceAndVerifyPosixOwnerOnly(dstPath, false);
      } else {
        await enforceAndVerifyWindowsOwnerOnlyAcl(dstPath, false, true);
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
    if (!/^file-port-[0-9a-f]{12}$/.test(entry.name)) continue;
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
 * legacy `file-port-<hash>` store into `activeDataDir`, leaving the legacy directory intact as backup.
 */
export async function importLegacyPluginData(
  sourceDir: string,
  activeDataDir: string,
): Promise<{ importedFiles: string[]; importedTrash: boolean }> {
  await ensurePrivateDir(sourceDir);
  await ensurePrivateDir(activeDataDir);

  const importedFiles: string[] = [];
  for (const rel of MIGRATABLE_STATE_FILES) {
    const src = join(sourceDir, rel);
    const dst = join(activeDataDir, rel);
    const srcSt = await lstat(src).catch(() => null);
    if (!srcSt || srcSt.isSymbolicLink() || !srcSt.isFile()) continue;
    const dstSt = await lstat(dst).catch(() => null);
    if (dstSt) continue;
    const raw = await readFile(src, "utf8");
    await writePrivateTextAtomic(dst, raw);
    importedFiles.push(rel);
  }

  let importedTrash = false;
  const srcTrashDir = join(sourceDir, "trash");
  const srcTrashIndex = join(srcTrashDir, "index.json");
  const dstTrashIndex = join(activeDataDir, "trash", "index.json");
  const srcTrashSt = await lstat(srcTrashIndex).catch(() => null);
  const dstTrashSt = await lstat(dstTrashIndex).catch(() => null);
  if (srcTrashSt?.isFile() && !srcTrashSt.isSymbolicLink() && !dstTrashSt) {
    await copyPrivateTreeNonDestructive(srcTrashDir, join(activeDataDir, "trash"));
    importedTrash = true;
  }

  await writePrivateJsonAtomic(join(activeDataDir, "migrated-from.json"), {
    version: 1,
    sourceDir: resolve(sourceDir),
    migratedAt: new Date().toISOString(),
    importedFiles,
    importedTrash,
  });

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
 */
export async function migrateLegacyPluginDataIfNeeded(
  activeDataDir: string,
  pluginDataRootOverride?: string,
): Promise<LegacyMigrationOutcome> {
  const paseoHome = process.env.PASEO_HOME?.trim() || join(homedir(), ".paseo");
  const pluginDataRoot = resolve(pluginDataRootOverride ?? join(paseoHome, "plugin-data"));
  const expectedDefaultDir = resolve(join(pluginDataRoot, "file-port"));
  // Only auto-migrate when targeting the stable default store (or when caller explicitly supplies pluginDataRootOverride).
  if (!pluginDataRootOverride && resolve(activeDataDir) !== expectedDefaultDir) {
    return { status: "skipped_existing" };
  }
  await ensurePrivateDir(activeDataDir);
  if (await hasExistingPluginState(activeDataDir)) {
    return { status: "skipped_existing" };
  }

  const candidates = await discoverLegacyPluginDataDirs(activeDataDir, pluginDataRoot);
  if (candidates.length === 0) {
    return { status: "none_found" };
  }
  if (candidates.length > 1) {
    await writePrivateJsonAtomic(join(activeDataDir, "legacy-stores-notice.json"), {
      version: 1,
      detectedAt: new Date().toISOString(),
      candidates,
      note: "Multiple legacy FilePort stores exist; preserved untouched. Use importLegacyPluginData(sourceDir, activeDataDir) to import a specific store.",
    });
    return { status: "multiple_preserved", candidates };
  }

  await importLegacyPluginData(candidates[0], activeDataDir);
  return { status: "migrated", sourceDir: candidates[0] };
}

/** Loads or generates the host installation's unique 64-hex `hostInstanceId`. Fails closed on read/parse error. */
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
