import { createHash } from "node:crypto";
import { createWriteStream } from "node:fs";
import { lstat, open, readdir, rm } from "node:fs/promises";
import { join, posix } from "node:path";
import { finished } from "node:stream/promises";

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

/**
 * Streams a directory into a POSIX ustar `.tar` file with a single persistent stream-error
 * lifecycle, zero listener leaks, AbortSignal cancellation, mount-boundary respect,
 * and private-path exclusion. Never follows symlinks or writes special files.
 */
export async function createDirectoryTarArchive(input: {
  sourceDir: string;
  rootFolderName: string;
  outputPath: string;
  maxEntries: number;
  maxBytes: number;
  maxDepth: number;
  shouldExclude?: (absPath: string, name: string) => boolean;
  signal?: AbortSignal;
}): Promise<TarArchiveResult> {
  const hash = createHash("sha256");
  const out = createWriteStream(input.outputPath, { flags: "wx", mode: 0o600 });

  let streamError: Error | null = null;
  let drainReject: ((err: Error) => void) | null = null;
  const onError = (err: Error) => {
    streamError = err;
    if (drainReject) {
      const reject = drainReject;
      drainReject = null;
      reject(err);
    }
  };
  // Attach persistent error handler immediately upon stream creation to prevent unhandled errors.
  out.on("error", onError);
  const donePromise = finished(out).catch((err) => {
    streamError = err instanceof Error ? err : new Error(String(err));
  });

  let totalSize = 0;
  let entryCount = 0;
  let skippedSpecialCount = 0;

  function checkCancelledOrErrored(): void {
    if (streamError) throw streamError;
    if (input.signal?.aborted) throw new Error("Archive preparation cancelled");
  }

  async function writeChunk(chunk: Buffer): Promise<void> {
    checkCancelledOrErrored();
    totalSize += chunk.byteLength;
    if (totalSize > input.maxBytes) {
      throw new Error(`Archive exceeds staged transfer limit (${input.maxBytes} bytes)`);
    }
    hash.update(chunk);
    if (!out.write(chunk)) {
      await new Promise<void>((resolve, reject) => {
        if (streamError) {
          reject(streamError);
          return;
        }
        const onDrain = () => {
          drainReject = null;
          resolve();
        };
        drainReject = (err) => {
          out.removeListener("drain", onDrain);
          reject(err);
        };
        out.once("drain", onDrain);
      });
    }
    checkCancelledOrErrored();
  }

  async function writeDirectoryEntry(relPath: string, mtimeSec: number, mode: number): Promise<void> {
    const dirName = relPath.endsWith("/") ? relPath : `${relPath}/`;
    await writeChunk(
      createUstarHeader({
        relPath: dirName,
        size: 0,
        mtimeSec,
        mode: mode || 0o755,
        typeFlag: "5",
      }),
    );
  }

  async function writeFileEntry(absPath: string, relPath: string, size: number, mtimeSec: number, mode: number): Promise<void> {
    await writeChunk(
      createUstarHeader({
        relPath,
        size,
        mtimeSec,
        mode: mode || 0o644,
        typeFlag: "0",
      }),
    );
    const handle = await open(absPath, "r");
    try {
      const buf = Buffer.allocUnsafe(64 * 1024);
      let remaining = size;
      let offset = 0;
      while (remaining > 0) {
        checkCancelledOrErrored();
        const toRead = Math.min(buf.byteLength, remaining);
        const { bytesRead } = await handle.read(buf, 0, toRead, offset);
        if (bytesRead === 0) {
          throw new Error(`Source file shrank while archiving: ${relPath}`);
        }
        await writeChunk(buf.subarray(0, bytesRead));
        offset += bytesRead;
        remaining -= bytesRead;
      }
      const pad = (BLOCK_SIZE - (size % BLOCK_SIZE)) % BLOCK_SIZE;
      if (pad > 0) {
        await writeChunk(Buffer.alloc(pad, 0));
      }
    } finally {
      await handle.close().catch(() => {});
    }
  }

  const rootStat = await lstat(input.sourceDir);
  const rootDev = rootStat.dev;

  async function walk(absDir: string, relDir: string, depth: number): Promise<void> {
    checkCancelledOrErrored();
    if (depth > input.maxDepth) {
      throw new Error(`Directory exceeds maximum archive depth (${input.maxDepth})`);
    }
    const dirStat = await lstat(absDir);
    if (!dirStat.isDirectory() || dirStat.isSymbolicLink()) return;
    if (dirStat.dev !== rootDev) {
      skippedSpecialCount += 1;
      return;
    }
    entryCount += 1;
    if (entryCount > input.maxEntries) {
      throw new Error(`Directory exceeds maximum archive entry limit (${input.maxEntries})`);
    }
    await writeDirectoryEntry(relDir, Math.floor(dirStat.mtimeMs / 1000), dirStat.mode);

    const names = (await readdir(absDir)).sort((a, b) => a.localeCompare(b));
    for (const name of names) {
      checkCancelledOrErrored();
      const childAbs = join(absDir, name);
      if (input.shouldExclude?.(childAbs, name)) continue;
      const childRel = posix.join(relDir, name);
      const st = await lstat(childAbs);
      if (st.isSymbolicLink()) {
        skippedSpecialCount += 1;
        continue;
      }
      if (st.isDirectory()) {
        await walk(childAbs, childRel, depth + 1);
      } else if (st.isFile()) {
        entryCount += 1;
        if (entryCount > input.maxEntries) {
          throw new Error(`Directory exceeds maximum archive entry limit (${input.maxEntries})`);
        }
        await writeFileEntry(childAbs, childRel, st.size, Math.floor(st.mtimeMs / 1000), st.mode);
      } else {
        skippedSpecialCount += 1;
      }
    }
  }

  try {
    // Wait for stream open before walking so unwritable destination paths fail deterministically.
    await new Promise<void>((resolve, reject) => {
      if (streamError) {
        reject(streamError);
        return;
      }
      const onOpen = () => {
        drainReject = null;
        resolve();
      };
      drainReject = (err) => {
        out.removeListener("open", onOpen);
        reject(err);
      };
      out.once("open", onOpen);
    });

    await walk(input.sourceDir, input.rootFolderName, 0);
    await writeChunk(Buffer.alloc(BLOCK_SIZE * 2, 0));
    out.end();
    await donePromise;
    if (streamError) throw streamError;

    return {
      totalSize,
      sha256: hash.digest("hex"),
      entryCount,
      skippedSpecialCount,
    };
  } catch (error) {
    out.destroy();
    await donePromise;
    await rm(input.outputPath, { force: true }).catch(() => {});
    throw error;
  } finally {
    out.removeListener("error", onError);
  }
}
