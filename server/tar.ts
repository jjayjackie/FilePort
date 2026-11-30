import { createHash } from "node:crypto";
import { constants, lstat, open, readdir } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { join, posix, resolve } from "node:path";
import { readLinuxMountpoints, unlinkIfOwned } from "./filesystem";
import { hasUsableFileIdentity } from "./roots";

const BLOCK_SIZE = 512;

function writeOctal(buf: Buffer, offset: number, length: number, value: number): void {
  const octal = Math.max(0, Math.floor(value)).toString(8);
  const padded = octal.padStart(length - 1, "0").slice(-(length - 1));
  buf.write(padded, offset, length - 1, "ascii");
  buf[offset + length - 1] = 0;
}

function splitTarPath(relPath: string): { name: string; prefix: string } {
  const normalized = relPath.replace(/^\/+/, "");
  if (Buffer.byteLength(normalized, "utf8") <= 100) {
    return { name: normalized, prefix: "" };
  }
  const parts = normalized.split("/");
  for (let i = parts.length - 1; i > 0; i -= 1) {
    const prefix = parts.slice(0, i).join("/");
    const name = parts.slice(i).join("/");
    if (Buffer.byteLength(prefix, "utf8") <= 155 && Buffer.byteLength(name, "utf8") <= 100) {
      return { name, prefix };
    }
  }
  throw new Error(`Path too long for POSIX ustar archive: ${relPath}`);
}

function createUstarHeader(input: {
  relPath: string;
  size: number;
  mtimeSec: number;
  mode: number;
  typeFlag: "0" | "5";
}): Buffer {
  const header = Buffer.alloc(BLOCK_SIZE, 0);
  const { name, prefix } = splitTarPath(input.relPath);
  header.write(name, 0, 100, "utf8");
  writeOctal(header, 100, 8, input.mode & 0o777);
  writeOctal(header, 108, 8, 0);
  writeOctal(header, 116, 8, 0);
  writeOctal(header, 124, 12, input.size);
  writeOctal(header, 136, 12, input.mtimeSec);
  header.fill(0x20, 148, 156);
  header.write(input.typeFlag, 156, 1, "ascii");
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  if (prefix) {
    header.write(prefix, 345, 155, "utf8");
  }
  let checksum = 0;
  for (let i = 0; i < BLOCK_SIZE; i += 1) {
    checksum += header[i];
  }
  header.write(checksum.toString(8).padStart(6, "0"), 148, 6, "ascii");
  header[154] = 0;
  header[155] = 0x20;
  return header;
}

export interface TarArchiveResult {
  totalSize: number;
  sha256: string;
  entryCount: number;
  skippedSpecialCount: number;
}

async function writeFullBuffer(fd: FileHandle, chunk: Buffer, position: number): Promise<void> {
  let writtenTotal = 0;
  while (writtenTotal < chunk.byteLength) {
    const { bytesWritten } = await fd.write(
      chunk,
      writtenTotal,
      chunk.byteLength - writtenTotal,
      position + writtenTotal,
    );
    if (bytesWritten <= 0) {
      throw new Error("Short write while generating tar archive");
    }
    writtenTotal += bytesWritten;
  }
}

/**
 * Streams a directory into a POSIX ustar `.tar` file using explicit exclusive `FileHandle`
 * creation (`wx`, `0o600`):
 * - NEVER unlinks a pre-existing file at `outputPath` if `wx` creation fails (calls `onCreated` with `(dev, ino)`
 *   only after exclusive creation succeeds and cleans up exclusively via `unlinkIfOwned`).
 * - Charges live byte quotas via `onBytesWritten` as chunks are written.
 * - Uses `O_NOFOLLOW` + `(dev, ino)` verification on source files and enforces BOTH `st_dev` AND Linux
 *   `/proc/self/mountinfo` bind-mount boundaries on directories AND files!
 */
export async function createDirectoryTarArchive(input: {
  sourceDir: string;
  /** Authorized `(dev, ino)` captured by the caller at admission time; verified on the opened root dir fd! */
  expectedRootIdentity?: { dev: string; ino: string };
  verifyStillAuthorized?: () => Promise<void> | void;
  rootFolderName: string;
  outputPath: string;
  maxEntries: number;
  maxBytes: number;
  maxDepth: number;
  shouldExclude?: (absPath: string, name: string) => boolean;
  onCreated?: (identity: { dev: bigint; ino: bigint }) => Promise<void> | void;
  onBytesWritten?: (deltaBytes: number) => void;
  signal?: AbortSignal;
}): Promise<TarArchiveResult> {
  const checkCancelled = () => {
    if (input.signal?.aborted) {
      throw new Error("Archive preparation cancelled");
    }
  };

  checkCancelled();

  // Exclusively create the output file FIRST — record its exact (dev, ino) ONLY after creation succeeds,
  // and AWAIT durable ownership registration (`onCreated`) BEFORE writing any archive content!
  let outHandle: FileHandle | null = await open(input.outputPath, "wx", 0o600);
  const createdStat = await outHandle.stat({ bigint: true });
  const ownedIdentity = { dev: createdStat.dev, ino: createdStat.ino };

  const hash = createHash("sha256");
  let totalSize = 0;
  let entryCount = 0;
  let skippedSpecialCount = 0;

  async function writeChunk(chunk: Buffer): Promise<void> {
    checkCancelled();
    if (totalSize + chunk.byteLength > input.maxBytes) {
      throw new Error(`Archive exceeds staged transfer limit (${input.maxBytes} bytes)`);
    }
    input.onBytesWritten?.(chunk.byteLength);
    await writeFullBuffer(outHandle!, chunk, totalSize);
    hash.update(chunk);
    totalSize += chunk.byteLength;
  }

  async function writeDirectoryEntry(relPath: string, mtimeSec: number, mode: number): Promise<void> {
    const dirName = relPath.endsWith("/") ? relPath : `${relPath}/`;
    await writeChunk(
      createUstarHeader({
        relPath: dirName,
        size: 0,
        mtimeSec,
        mode,
        typeFlag: "5",
      }),
    );
  }

  async function writeFileEntry(
    absPath: string,
    relPath: string,
    expectedDev: bigint,
    expectedIno: bigint,
    mtimeSec: number,
    mode: number,
  ): Promise<void> {
    const flags = constants.O_RDONLY | (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
    const handle = await open(absPath, flags);
    try {
      const fdStat = await handle.stat({ bigint: true });
      if (!fdStat.isFile() || fdStat.dev !== expectedDev || fdStat.ino !== expectedIno) {
        skippedSpecialCount += 1;
        return;
      }
      const actualSize = Number(fdStat.size);
      await writeChunk(
        createUstarHeader({
          relPath,
          size: actualSize,
          mtimeSec,
          mode,
          typeFlag: "0",
        }),
      );
      const buf = Buffer.allocUnsafe(64 * 1024);
      let remaining = actualSize;
      let offset = 0;
      while (remaining > 0) {
        checkCancelled();
        const toRead = Math.min(buf.byteLength, remaining);
        const { bytesRead } = await handle.read(buf, 0, toRead, offset);
        if (bytesRead === 0) {
          throw new Error(`Source file shrank while archiving: ${relPath}`);
        }
        await writeChunk(buf.subarray(0, bytesRead));
        offset += bytesRead;
        remaining -= bytesRead;
      }
      const pad = (BLOCK_SIZE - (actualSize % BLOCK_SIZE)) % BLOCK_SIZE;
      if (pad > 0) {
        await writeChunk(Buffer.alloc(pad, 0));
      }
    } finally {
      await handle.close().catch(() => {});
    }
  }

  try {
    await input.onCreated?.(ownedIdentity);
    checkCancelled();
    await input.verifyStillAuthorized?.();

    const rootStat = await lstat(input.sourceDir, { bigint: true });
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
      throw new Error("Archive source must be a regular directory");
    }
    if (input.expectedRootIdentity) {
      if (
        !hasUsableFileIdentity(input.expectedRootIdentity) ||
        !hasUsableFileIdentity(rootStat) ||
        String(rootStat.dev) !== input.expectedRootIdentity.dev ||
        String(rootStat.ino) !== input.expectedRootIdentity.ino
      ) {
        throw new Error("Archive source directory identity no longer matches authorized directory");
      }
    }
    const rootDev = rootStat.dev;
    const resolvedRoot = resolve(input.sourceDir);
    // Fail closed on Linux if /proc/self/mountinfo cannot be read so bind mounts are never silently archived!
    const linuxMounts = await readLinuxMountpoints({ required: true });

    const walk = async (
      absDir: string,
      openDirPath: string,
      relDir: string,
      depth: number,
      expectedIdentity?: { dev: bigint; ino: bigint },
    ): Promise<void> => {
      checkCancelled();
      await input.verifyStillAuthorized?.();
      if (depth > input.maxDepth) {
        throw new Error(`Directory exceeds maximum archive depth (${input.maxDepth})`);
      }
      const dirStat = await lstat(openDirPath, { bigint: true });
      if (!dirStat.isDirectory() || dirStat.isSymbolicLink()) return;
      if (expectedIdentity && (dirStat.dev !== expectedIdentity.dev || dirStat.ino !== expectedIdentity.ino)) {
        throw new Error(`Directory object identity changed concurrently while archiving: ${relDir}`);
      }
      const resolvedDir = resolve(absDir);
      if (dirStat.dev !== rootDev || (resolvedDir !== resolvedRoot && linuxMounts.has(resolvedDir))) {
        skippedSpecialCount += 1;
        return;
      }
      entryCount += 1;
      if (entryCount > input.maxEntries) {
        throw new Error(`Directory exceeds maximum archive entry limit (${input.maxEntries})`);
      }
      await writeDirectoryEntry(
        relDir,
        Math.floor(Number(dirStat.mtimeMs) / 1000),
        Number(dirStat.mode) & 0o777,
      );

      let pinnedDirFd: Awaited<ReturnType<typeof open>> | null = null;
      if (process.platform !== "win32" && typeof constants.O_DIRECTORY === "number") {
        const dirFlags =
          constants.O_RDONLY |
          constants.O_DIRECTORY |
          (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
        pinnedDirFd = await open(openDirPath, dirFlags);
      }
      try {
        let readTarget = openDirPath;
        let childOpenBase: string | null = null;
        if (pinnedDirFd) {
          const fdSt = await pinnedDirFd.stat({ bigint: true });
          if (!fdSt.isDirectory() || fdSt.dev !== dirStat.dev || fdSt.ino !== dirStat.ino) {
            throw new Error(`Directory changed concurrently while archiving: ${relDir}`);
          }
          if (expectedIdentity && (fdSt.dev !== expectedIdentity.dev || fdSt.ino !== expectedIdentity.ino)) {
            throw new Error(`Pinned directory descriptor identity diverged while archiving: ${relDir}`);
          }
          if (process.platform === "linux" && typeof pinnedDirFd.fd === "number" && pinnedDirFd.fd >= 0) {
            readTarget = `/proc/self/fd/${pinnedDirFd.fd}`;
            childOpenBase = readTarget;
          }
        }
        const names = (await readdir(readTarget)).sort((a, b) => a.localeCompare(b));
        for (const name of names) {
          checkCancelled();
          if (!childOpenBase) {
            // On non-Linux, verify directory identity before traversing each child.
            const curDirSt = await lstat(absDir, { bigint: true });
            if (curDirSt.isSymbolicLink() || !curDirSt.isDirectory() || curDirSt.dev !== dirStat.dev || curDirSt.ino !== dirStat.ino) {
              throw new Error(`Directory substituted concurrently while archiving: ${relDir}`);
            }
          }
          const childAbs = join(absDir, name);
          if (input.shouldExclude?.(childAbs, name)) continue;
          const childOpen = childOpenBase ? `${childOpenBase}/${name}` : childAbs;
          const childRel = posix.join(relDir, name);
          const st = await lstat(childOpen, { bigint: true }).catch(() => null);
          if (!st) continue;
          if (st.isSymbolicLink()) {
            skippedSpecialCount += 1;
            continue;
          }
          const resolvedChild = resolve(childAbs);
          if (st.dev !== rootDev || (resolvedChild !== resolvedRoot && linuxMounts.has(resolvedChild))) {
            skippedSpecialCount += 1;
            continue;
          }
          if (st.isDirectory()) {
            await walk(childAbs, childOpen, childRel, depth + 1, { dev: st.dev, ino: st.ino });
          } else if (st.isFile()) {
            entryCount += 1;
            if (entryCount > input.maxEntries) {
              throw new Error(`Directory exceeds maximum archive entry limit (${input.maxEntries})`);
            }
            await writeFileEntry(
              childOpen,
              childRel,
              st.dev,
              st.ino,
              Math.floor(Number(st.mtimeMs) / 1000),
              Number(st.mode) & 0o777,
            );
          } else {
            skippedSpecialCount += 1;
          }
        }
      } finally {
        if (pinnedDirFd) await pinnedDirFd.close().catch(() => {});
      }
    };

    await walk(input.sourceDir, input.sourceDir, input.rootFolderName, 0, {
      dev: rootStat.dev,
      ino: rootStat.ino,
    });
    await writeChunk(Buffer.alloc(BLOCK_SIZE * 2, 0));
    await outHandle.sync();
    await outHandle.close();
    outHandle = null;

    return {
      totalSize,
      sha256: hash.digest("hex"),
      entryCount,
      skippedSpecialCount,
    };
  } catch (error) {
    if (outHandle) {
      await outHandle.close().catch(() => {});
      outHandle = null;
    }
    await unlinkIfOwned(input.outputPath, ownedIdentity.dev, ownedIdentity.ino);
    throw error;
  }
}
