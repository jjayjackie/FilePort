import type { BigIntStats } from "node:fs";
import { lstat, readdir, readFile, rmdir, unlink } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { hasUsableFileIdentity } from "./roots";

export interface BasicObjectIdentity {
  dev: string;
  ino: string;
}

function unescapeMountinfoToken(value: string): string {
  return value.replace(/\\([0-7]{3})/g, (_match, oct: string) => String.fromCharCode(Number.parseInt(oct, 8)));
}

async function statOptionalLocal(targetPath: string): Promise<BigIntStats | null> {
  try {
    return await lstat(targetPath, { bigint: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw error;
  }
}

/**
 * Reads Linux `/proc/self/mountinfo` to detect nested bind-mounts (directories AND files) that share `st_dev`.
 * When `options.required === true` on Linux, fails closed if `/proc/self/mountinfo` cannot be read.
 */
export async function readLinuxMountpoints(options: { required?: boolean } = {}): Promise<Set<string>> {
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
  } catch (error) {
    if (options.required) {
      throw new Error(
        `Cannot determine Linux mount boundaries (/proc/self/mountinfo unreadable): ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }
  return result;
}

/**
 * Checks whether `targetPath` itself is a mounted filesystem root or Linux bind-mount (file or dir).
 * Fails closed on Linux if `/proc/self/mountinfo` cannot be read.
 */
export async function checkIsMountpoint(targetPath: string): Promise<{ isMount: boolean; reason?: string }> {
  const resolved = resolve(targetPath);
  const linuxMounts = await readLinuxMountpoints({ required: true });
  if (linuxMounts.has(resolved)) {
    return { isMount: true, reason: "Entry is an active Linux mountpoint or bind-mount" };
  }
  const st = await statOptionalLocal(resolved);
  if (!st || st.isSymbolicLink()) return { isMount: false };
  const parent = dirname(resolved);
  if (parent === resolved) {
    return { isMount: true, reason: "Filesystem root cannot be moved or removed" };
  }
  const parentSt = await statOptionalLocal(parent);
  if (parentSt && st.dev !== parentSt.dev) {
    return { isMount: true, reason: "Entry resides on a different mounted filesystem than its parent" };
  }
  return { isMount: false };
}

/**
 * Unlinks `targetPath` ONLY if its current OS identity `(dev, ino)` is usable (non-zero `ino`)
 * and matches the exact object created by this operation. Never falls back to deleting by filename!
 */
export async function unlinkIfOwned(
  targetPath: string,
  expectedDev: bigint,
  expectedIno: bigint,
): Promise<{ unlinked: boolean; reason?: string }> {
  if (expectedIno === 0n) {
    return {
      unlinked: false,
      reason: "Unusable zero-inode object identity; preserved on disk instead of unlinking by filename",
    };
  }
  try {
    const current = await lstat(targetPath, { bigint: true });
    if (current.ino === 0n || current.dev !== expectedDev || current.ino !== expectedIno) {
      return {
        unlinked: false,
        reason: "Target object identity no longer matches expected file; preserved on disk",
      };
    }
    await unlink(targetPath);
    return { unlinked: true };
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") {
      return { unlinked: true };
    }
    return {
      unlinked: false,
      reason: error instanceof Error ? error.message : String(error),
    };
  }
}

/**
 * Bottom-up safe tree removal for owned staging/trash directories that NEVER follows symlinks,
 * NEVER crosses `st_dev` mount boundaries, NEVER descends into Linux mountpoints or bind-mounts
 * (INCLUDING at the top-level stage root itself!), and optionally verifies `expectedRootIdentity`.
 */
export async function safeRemoveTree(
  rootPath: string,
  expectedDev?: bigint,
  shouldAbort?: () => boolean,
  expectedRootIdentity?: BasicObjectIdentity,
): Promise<void> {
  const rootStat = await statOptionalLocal(rootPath);
  if (!rootStat) return;
  if (expectedRootIdentity) {
    if (
      !hasUsableFileIdentity(expectedRootIdentity) ||
      !hasUsableFileIdentity(rootStat) ||
      String(rootStat.dev) !== expectedRootIdentity.dev ||
      String(rootStat.ino) !== expectedRootIdentity.ino
    ) {
      throw new Error(`Refusing to remove unowned or substituted staging object: ${basename(rootPath)}`);
    }
  }
  const rootMount = await checkIsMountpoint(rootPath);
  if (rootMount.isMount) {
    throw new Error(`Refusing to remove mountpoint at cleanup root: ${basename(rootPath)}`);
  }
  const dev = expectedDev ?? rootStat.dev;
  const linuxMounts = await readLinuxMountpoints({ required: true });

  const removeNode = async (current: string): Promise<void> => {
    if (shouldAbort?.()) throw new Error("Operation cancelled");
    const st = await statOptionalLocal(current);
    if (!st) return;
    if (st.dev !== dev) {
      throw new Error(`Refusing to delete across mountpoint boundary: ${basename(current)}`);
    }
    const resolvedCur = resolve(current);
    if (linuxMounts.has(resolvedCur)) {
      throw new Error(`Refusing to delete mountpoint: ${basename(current)}`);
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      await unlink(current);
      return;
    }
    const children = await readdir(current);
    for (const child of children) {
      await removeNode(join(current, child));
    }
    await rmdir(current);
  };

  await removeNode(rootPath);
}

/**
 * Ownership-verified recursive cleanup strictly for plugin-created temporary staging directories.
 * Refuses to delete unless `expectedIdentity` is usable and matches the live object on disk!
 */
export async function removeOwnedStageTree(
  stagePath: string,
  expectedIdentity: BasicObjectIdentity | undefined,
  shouldAbort?: () => boolean,
): Promise<void> {
  if (!hasUsableFileIdentity(expectedIdentity)) {
    throw new Error(`Refusing to remove staging path without captured identity: ${basename(stagePath)}`);
  }
  await safeRemoveTree(stagePath, BigInt(expectedIdentity!.dev), shouldAbort, expectedIdentity);
}
