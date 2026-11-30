import { execFile } from "node:child_process";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { chmod, mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { homedir, userInfo } from "node:os";
import { dirname, join, resolve } from "node:path";
import { promisify } from "node:util";
import { canonicalJson } from "../shared/frames";

const execFileAsync = promisify(execFile);

export const STAGING_PREFIX = ".fileport-stage-";
export const BACKUP_MARKER = ".fileport-bak-";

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
 * Resolves the private plugin data directory with deterministic per-installation isolation:
 * 1. Explicit `overrideDir` (tests / callers)
 * 2. `PASEO_PLUGIN_DATA_DIR` environment variable (CI / host-provided isolated store)
 * 3. `$PASEO_HOME/plugin-data/<namespace>` where `<namespace>` uses `PASEO_PLUGIN_ID` if set,
 *    or hashes the installation's own directory path so multiple copies never share secrets or stages.
 */
export function resolvePluginDataDir(overrideDir?: string): string {
  if (overrideDir && overrideDir.trim()) return resolve(overrideDir.trim());
  const envDataDir = process.env.PASEO_PLUGIN_DATA_DIR?.trim();
  if (envDataDir) return resolve(envDataDir);

  const paseoHome = process.env.PASEO_HOME?.trim() || join(homedir(), ".paseo");
  const rawPluginId = process.env.PASEO_PLUGIN_ID?.trim();
  if (rawPluginId && /^[a-z][a-z0-9._-]*$/.test(rawPluginId)) {
    return join(paseoHome, "plugin-data", rawPluginId);
  }
  // Derive deterministic installation fingerprint from module directory (CJS `__dirname`) or cwd.
  const installAnchor =
    typeof __dirname === "string" && __dirname.length > 0 ? resolve(__dirname) : resolve(process.cwd());
  const installHash = sha256Hex(installAnchor).slice(0, 12);
  return join(paseoHome, "plugin-data", `file-port-${installHash}`);
}

async function applyWindowsOwnerOnlyAcl(targetPath: string, isDirectory: boolean): Promise<void> {
  if (process.platform !== "win32") return;
  try {
    const username = userInfo().username;
    if (!username || /[\\/:*?"<>|]/.test(username)) return;
    const systemRoot = process.env.SystemRoot?.trim() || "C:\\Windows";
    const icaclsExe = join(systemRoot, "System32", "icacls.exe");
    const grantSpec = isDirectory ? `${username}:(OI)(CI)F` : `${username}:F`;
    await execFileAsync(icaclsExe, [targetPath, "/inheritance:r", "/grant:r", grantSpec], {
      cwd: systemRoot,
      timeout: 3000,
      windowsHide: true,
    });
  } catch {
    // Best-effort hardening when icacls or userInfo is restricted in constrained environments.
  }
}

export async function ensurePrivateDir(dirPath: string): Promise<void> {
  await mkdir(dirPath, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32") {
    await chmod(dirPath, 0o700).catch(() => {});
  } else {
    await applyWindowsOwnerOnlyAcl(dirPath, true);
  }
}

/** Atomically writes owner-only JSON (0600 on POSIX, owner-only ACL on Windows) using exclusive temp + fsync + rename. */
export async function writePrivateJsonAtomic(filePath: string, value: unknown): Promise<void> {
  const dir = dirname(filePath);
  await ensurePrivateDir(dir);
  const tmpPath = join(dir, `.tmp-${process.pid}-${randomBytes(8).toString("hex")}`);
  const payload = `${JSON.stringify(value, null, 2)}\n`;
  let handle: Awaited<ReturnType<typeof open>> | null = null;
  try {
    handle = await open(tmpPath, "wx", 0o600);
    await handle.writeFile(payload, "utf8");
    await handle.sync();
    await handle.close();
    handle = null;
    if (process.platform !== "win32") {
      await chmod(tmpPath, 0o600).catch(() => {});
    } else {
      await applyWindowsOwnerOnlyAcl(tmpPath, false);
    }
    await rename(tmpPath, filePath);
  } catch (error) {
    if (handle) await handle.close().catch(() => {});
    await rm(tmpPath, { force: true }).catch(() => {});
    throw error;
  }
}

export async function writePrivateTextAtomic(filePath: string, text: string): Promise<void> {
  const dir = dirname(filePath);
  await ensurePrivateDir(dir);
  const tmpPath = join(dir, `.tmp-${process.pid}-${randomBytes(8).toString("hex")}`);
  let handle: Awaited<ReturnType<typeof open>> | null = null;
  try {
    handle = await open(tmpPath, "wx", 0o600);
    await handle.writeFile(text, "utf8");
    await handle.sync();
    await handle.close();
    handle = null;
    if (process.platform !== "win32") {
      await chmod(tmpPath, 0o600).catch(() => {});
    } else {
      await applyWindowsOwnerOnlyAcl(tmpPath, false);
    }
    await rename(tmpPath, filePath);
  } catch (error) {
    if (handle) await handle.close().catch(() => {});
    await rm(tmpPath, { force: true }).catch(() => {});
    throw error;
  }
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

/** Loads or generates the host installation's unique 64-hex `hostInstanceId`. */
export async function loadOrCreateHostInstanceId(dataDir: string): Promise<string> {
  const idPath = join(dataDir, "host-instance-id.json");
  const existing = await readPrivateJson<{ version: number; hostInstanceId: string }>(idPath).catch(() => null);
  if (existing && existing.version === 1 && /^[0-9a-f]{64}$/.test(existing.hostInstanceId)) {
    return existing.hostInstanceId;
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
