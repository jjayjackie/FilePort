import { createHash, createHmac, randomBytes } from "node:crypto";
import { chmod, mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export function randomCap(): string {
  return randomBytes(32).toString("hex");
}

export function randomNonce(): string {
  return randomBytes(16).toString("hex");
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function hmacSha256Hex(secretHex: string, payload: string): string {
  return createHmac("sha256", Buffer.from(secretHex, "hex")).update(payload).digest("hex");
}

/** Resolves the private plugin data directory under `$PASEO_HOME/plugin-data/file-port`. */
export function resolvePluginDataDir(overrideDir?: string): string {
  if (overrideDir && overrideDir.trim()) return overrideDir.trim();
  const paseoHome = process.env.PASEO_HOME?.trim() || join(homedir(), ".paseo");
  return join(paseoHome, "plugin-data", "file-port");
}

export async function ensurePrivateDir(dirPath: string): Promise<void> {
  await mkdir(dirPath, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32") {
    await chmod(dirPath, 0o700).catch(() => {});
  }
}

/** Atomically writes owner-only JSON (0600 on POSIX) using temp + fsync + rename. */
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

/** Per-key FIFO async mutex for serializing mutations on identical targets or files. */
export class KeyedMutex {
  private readonly chains = new Map<string, Promise<void>>();

  async run<T>(key: string, task: () => Promise<T>): Promise<T> {
    const previous = this.chains.get(key) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((resolve) => {
      release = resolve;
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
