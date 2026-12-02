/**
 * Runtime-neutral binary frame codec, canonical base64 codec, deterministic JSON canonicalizer,
 * path validation/matching (POSIX + Windows), POSIX quoting, Markdown escaping, and SSH URI helpers.
 * Zero Node or DOM dependencies.
 */

export const FRAME_VERSION = 1;
export const TRANSFER_ID_BYTES = 32;
export const FRAME_OFFSET_BYTES = 8;
export const FRAME_HEADER_BYTES = 1 + TRANSFER_ID_BYTES + FRAME_OFFSET_BYTES;

/** Conservative chunk sizes well beneath Android (16 MiB) and Relay (32 MiB) frame budgets. */
export const BINARY_CHUNK_BYTES = 256 * 1024;
export const BASE64_RAW_CHUNK_BYTES = 192 * 1024;
export const BASE64_MAX_CHARS = 262_144;
export const DOWNLOAD_BLOB_LIMIT_BYTES = 32 * 1024 * 1024;

export const DEFAULT_MAX_PATH_SEGMENTS = 64;
export const DEFAULT_MAX_RECURSIVE_ENTRIES = 10_000;
export const DEFAULT_TRANSFER_LEASE_MS = 15 * 60 * 1000;
export const DEFAULT_MAX_CONCURRENT_TRANSFERS = 2;
export const DEFAULT_MAX_STAGED_BYTES = 512 * 1024 * 1024;
export const DEFAULT_PREVIEW_MAX_BYTES = 128 * 1024;
export const MAX_REPLACE_MAPPING_IDS = 4096;

const HEX_64 = /^[0-9a-f]{64}$/;

/** Computes exact UTF-8 byte length without requiring DOM TextEncoder or Node Buffer. */
export function utf8ByteLength(value: string): number {
  let bytes = 0;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x7f) {
      bytes += 1;
    } else if (code <= 0x7ff) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < value.length) {
        const next = value.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          bytes += 4;
          i += 1;
          continue;
        }
      }
      bytes += 3;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

/** Deterministic sorted-key JSON serialization for canonical request & journal hashing. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

export function hexToBytes32(hex: string): Uint8Array {
  if (!HEX_64.test(hex)) {
    throw new Error("Invalid 64-character lowercase hex identifier");
  }
  const out = new Uint8Array(TRANSFER_ID_BYTES);
  for (let i = 0; i < TRANSFER_ID_BYTES; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytes32ToHex(bytes: Uint8Array, offset = 0): string {
  if (bytes.byteLength < offset + TRANSFER_ID_BYTES) {
    throw new Error("Buffer too short for 32-byte identifier");
  }
  let hex = "";
  for (let i = 0; i < TRANSFER_ID_BYTES; i += 1) {
    hex += bytes[offset + i].toString(16).padStart(2, "0");
  }
  return hex;
}

export interface DecodedUploadFrame {
  version: number;
  transfer: string;
  offset: number;
  data: Uint8Array;
}

/**
 * Encodes a binary upload chunk into a top-level Uint8Array:
 * `[version:u8][transfer:32 bytes][offset:u64be][data]`.
 */
export function encodeUploadFrame(transferHex: string, offset: number, chunk: Uint8Array): Uint8Array {
  if (!Number.isSafeInteger(offset) || offset < 0) {
    throw new Error("Upload offset must be a non-negative safe integer");
  }
  if (chunk.byteLength > BINARY_CHUNK_BYTES) {
    throw new Error(`Chunk exceeds maximum binary size (${BINARY_CHUNK_BYTES} bytes)`);
  }
  const idBytes = hexToBytes32(transferHex);
  const frame = new Uint8Array(FRAME_HEADER_BYTES + chunk.byteLength);
  frame[0] = FRAME_VERSION;
  frame.set(idBytes, 1);
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const hi = Math.floor(offset / 0x1_0000_0000);
  const lo = offset >>> 0;
  view.setUint32(1 + TRANSFER_ID_BYTES, hi, false);
  view.setUint32(1 + TRANSFER_ID_BYTES + 4, lo, false);
  frame.set(chunk, FRAME_HEADER_BYTES);
  return frame;
}

export function decodeUploadFrame(frame: Uint8Array): DecodedUploadFrame {
  if (frame.byteLength < FRAME_HEADER_BYTES) {
    throw new Error("Upload frame truncated before header end");
  }
  const version = frame[0];
  if (version !== FRAME_VERSION) {
    throw new Error(`Unsupported upload frame version: ${version}`);
  }
  const transfer = bytes32ToHex(frame, 1);
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const hi = view.getUint32(1 + TRANSFER_ID_BYTES, false);
  const lo = view.getUint32(1 + TRANSFER_ID_BYTES + 4, false);
  const offset = hi * 0x1_0000_0000 + lo;
  if (!Number.isSafeInteger(offset)) {
    throw new Error("Upload frame offset exceeds safe integer range");
  }
  const data = frame.subarray(FRAME_HEADER_BYTES);
  if (data.byteLength > BINARY_CHUNK_BYTES) {
    throw new Error("Upload frame payload exceeds maximum chunk size");
  }
  return { version, transfer, offset, data };
}

const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_LOOKUP = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64_ALPHABET.length; i += 1) {
    table[B64_ALPHABET.charCodeAt(i)] = i;
  }
  return table;
})();

/** Encodes raw bytes to canonical RFC 4648 base64 without whitespace. */
export function encodeBase64(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) return "";
  const chunks: string[] = [];
  for (let i = 0; i < bytes.byteLength; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.byteLength;
    const has2 = i + 2 < bytes.byteLength;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    chunks.push(
      B64_ALPHABET[(triple >>> 18) & 0x3f] +
        B64_ALPHABET[(triple >>> 12) & 0x3f] +
        (has1 ? B64_ALPHABET[(triple >>> 6) & 0x3f] : "=") +
        (has2 ? B64_ALPHABET[triple & 0x3f] : "="),
    );
  }
  return chunks.join("");
}

/** Encodes a JavaScript string to UTF-8 bytes without requiring DOM TextEncoder or Node Buffer. */
export function encodeUtf8Bytes(value: string): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < value.length; i += 1) {
    let cp = value.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < value.length) {
      const low = value.charCodeAt(i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
        i += 1;
      }
    }
    if (cp <= 0x7f) {
      bytes.push(cp);
    } else if (cp <= 0x7ff) {
      bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    } else if (cp <= 0xffff) {
      bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      bytes.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f),
      );
    }
  }
  return new Uint8Array(bytes);
}

/** Encodes a string as UTF-8 canonical RFC 4648 base64 without DOM or Node dependencies. */
export function encodeUtf8Base64(value: string): string {
  return encodeBase64(encodeUtf8Bytes(value));
}

/** Encodes a JavaScript string as UTF-16LE canonical RFC 4648 base64 (for PowerShell `-EncodedCommand`). */
export function encodeUtf16LeBase64(value: string): string {
  const bytes = new Uint8Array(value.length * 2);
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    bytes[i * 2] = code & 0xff;
    bytes[i * 2 + 1] = (code >>> 8) & 0xff;
  }
  return encodeBase64(bytes);
}

/**
 * Decodes canonical RFC 4648 base64 strictly: rejects whitespace, non-canonical trailing bits,
 * invalid padding, or oversized strings.
 */
export function decodeBase64(input: string, maxRawBytes = BASE64_RAW_CHUNK_BYTES): Uint8Array {
  if (input.length === 0) return new Uint8Array(0);
  if (input.length % 4 !== 0 || input.length > Math.ceil(maxRawBytes / 3) * 4) {
    throw new Error("Invalid or oversized base64 payload");
  }
  let pad = 0;
  if (input.endsWith("==")) pad = 2;
  else if (input.endsWith("=")) pad = 1;
  const outLen = (input.length / 4) * 3 - pad;
  if (outLen > maxRawBytes) {
    throw new Error("Decoded base64 payload exceeds limit");
  }
  const out = new Uint8Array(outLen);
  let outPos = 0;
  for (let i = 0; i < input.length; i += 4) {
    const c0 = input.charCodeAt(i);
    const c1 = input.charCodeAt(i + 1);
    const c2 = input.charCodeAt(i + 2);
    const c3 = input.charCodeAt(i + 3);
    const isLast = i + 4 === input.length;
    const v0 = c0 < 128 ? B64_LOOKUP[c0] : -1;
    const v1 = c1 < 128 ? B64_LOOKUP[c1] : -1;
    if (v0 < 0 || v1 < 0) throw new Error("Invalid base64 character");
    const isPad2 = isLast && c2 === 61 && c3 === 61;
    const isPad1 = isLast && c2 !== 61 && c3 === 61;
    if (isPad2) {
      if ((v1 & 0x0f) !== 0) throw new Error("Non-canonical base64 padding bits");
      out[outPos++] = (v0 << 2) | (v1 >>> 4);
    } else if (isPad1) {
      const v2 = c2 < 128 ? B64_LOOKUP[c2] : -1;
      if (v2 < 0) throw new Error("Invalid base64 character");
      if ((v2 & 0x03) !== 0) throw new Error("Non-canonical base64 padding bits");
      out[outPos++] = (v0 << 2) | (v1 >>> 4);
      out[outPos++] = ((v1 & 0x0f) << 4) | (v2 >>> 2);
    } else {
      const v2 = c2 < 128 ? B64_LOOKUP[c2] : -1;
      const v3 = c3 < 128 ? B64_LOOKUP[c3] : -1;
      if (v2 < 0 || v3 < 0) throw new Error("Invalid base64 character");
      out[outPos++] = (v0 << 2) | (v1 >>> 4);
      out[outPos++] = ((v1 & 0x0f) << 4) | (v2 >>> 2);
      out[outPos++] = ((v2 & 0x03) << 6) | v3;
    }
  }
  return out;
}

/** Validates a single filesystem segment name (portable baseline). */
export function isValidSegmentName(name: string): boolean {
  if (name.length === 0 || name === "." || name === "..") return false;
  if (utf8ByteLength(name) > 255) return false;
  if (name.includes("/") || name.includes("\\")) return false;
  for (let i = 0; i < name.length; i += 1) {
    const code = name.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return false;
  }
  return true;
}

const WINDOWS_RESERVED_BASENAMES = new Set([
  "CON",
  "PRN",
  "AUX",
  "NUL",
  "COM1",
  "COM2",
  "COM3",
  "COM4",
  "COM5",
  "COM6",
  "COM7",
  "COM8",
  "COM9",
  "COM\u00B9", // COM¹
  "COM\u00B2", // COM²
  "COM\u00B3", // COM³
  "LPT1",
  "LPT2",
  "LPT3",
  "LPT4",
  "LPT5",
  "LPT6",
  "LPT7",
  "LPT8",
  "LPT9",
  "LPT\u00B9", // LPT¹
  "LPT\u00B2", // LPT²
  "LPT\u00B3", // LPT³
]);

/**
 * Extra Windows-specific filename safety check per Microsoft naming rules:
 * rejects reserved names (including COM/LPT superscript variants), ADS colons,
 * invalid characters, and trailing dots/spaces.
 */
export function isValidWindowsSegmentName(name: string): boolean {
  if (!isValidSegmentName(name)) return false;
  if (/[<>:"|?*]/.test(name)) return false;
  if (name.endsWith(".") || name.endsWith(" ")) return false;
  const stem = (name.split(".")[0] ?? name).trim().toUpperCase();
  return !WINDOWS_RESERVED_BASENAMES.has(stem);
}

/** Rejects Windows device namespaces (`\\.\`, `\\?\`, `\??\`, `//./`, `//?/`) and drive-relative paths (`C:foo`). */
export function isUnsafeWindowsNamespace(candidate: string): boolean {
  const normalized = candidate.trim().replaceAll("/", "\\");
  if (/^\\\\[.?]\\/.test(normalized)) return true;
  if (/^\\\?\?\\/.test(normalized)) return true;
  if (/^[a-zA-Z]:(?!\\)/.test(normalized)) return true;
  return false;
}

export function isAbsolutePathForFlavor(candidate: string, flavor: "posix" | "win32"): boolean {
  if (!candidate) return false;
  if (flavor === "win32") {
    if (isUnsafeWindowsNamespace(candidate)) return false;
    const back = candidate.replaceAll("/", "\\");
    return /^[a-zA-Z]:\\/.test(back) || /^\\\\[^\\]+\\[^\\]+/.test(back);
  }
  return candidate.startsWith("/");
}

/** Computes the parent directory using the target host's path flavor (NOT the local runner's OS). */
export function dirnameForFlavor(targetPath: string, flavor: "posix" | "win32"): string {
  const norm = normalizePrefixPath(targetPath, flavor);
  if (flavor === "win32") {
    if (/^[a-zA-Z]:\\$/.test(norm)) return norm;
    if (norm.startsWith("\\\\")) {
      const parts = norm.slice(2).split("\\").filter(Boolean);
      if (parts.length <= 2) return `\\\\${parts.join("\\")}`;
      return `\\\\${parts.slice(0, -1).join("\\")}`;
    }
    const idx = norm.lastIndexOf("\\");
    if (idx <= 2) return `${norm.slice(0, 2)}\\`;
    return norm.slice(0, idx);
  }
  if (norm === "/") return "/";
  const idx = norm.lastIndexOf("/");
  if (idx <= 0) return "/";
  return norm.slice(0, idx);
}

/**
 * Normalizes POSIX or Windows path slashes for whole-segment prefix comparison
 * WITHOUT trimming significant leading/trailing spaces on real filesystem paths.
 */
export function normalizePrefixPath(raw: string, flavor: "posix" | "win32" = "posix"): string {
  if (!raw) return "";
  if (flavor === "win32") {
    if (isUnsafeWindowsNamespace(raw)) return "";
    const back = raw.replaceAll("/", "\\");
    if (back.startsWith("\\\\")) {
      const cleaned = back.replace(/^\\+/, "\\\\").replace(/\\+$/, "");
      return cleaned;
    }
    if (/^[a-zA-Z]:\\?$/.test(back)) {
      return `${back[0].toUpperCase()}:\\`;
    }
    return back.replace(/\\+$/, "");
  }
  const collapsed = raw.replace(/\/+/g, "/");
  if (collapsed === "/") return "/";
  return collapsed.replace(/\/+$/, "");
}

export interface PrefixMatchResult {
  matched: boolean;
  relativeSegments: string[];
  prefixDepth: number;
}

/**
 * Matches `targetPath` strictly at whole-segment boundaries beneath `prefixPath`, validating
 * every relative segment (including when `prefixPath` is `/`) against target-flavor segment rules.
 */
export function matchRemotePrefix(
  prefixPath: string,
  targetPath: string,
  flavor: "posix" | "win32" = "posix",
  destFlavor: "posix" | "win32" = flavor,
): PrefixMatchResult {
  const normPrefix = normalizePrefixPath(prefixPath, flavor);
  const normTarget = normalizePrefixPath(targetPath, flavor);
  if (!normPrefix || !normTarget) {
    return { matched: false, relativeSegments: [], prefixDepth: 0 };
  }
  if (!isAbsolutePathForFlavor(normPrefix, flavor) || !isAbsolutePathForFlavor(normTarget, flavor)) {
    return { matched: false, relativeSegments: [], prefixDepth: 0 };
  }

  const sep = flavor === "win32" ? "\\" : "/";
  const cmpPrefix = flavor === "win32" ? normPrefix.toLowerCase() : normPrefix;
  const cmpTarget = flavor === "win32" ? normTarget.toLowerCase() : normTarget;
  const checkSeg = (seg: string) =>
    isValidSegmentName(seg) && (destFlavor === "win32" ? isValidWindowsSegmentName(seg) : true);

  if (cmpTarget === cmpPrefix) {
    const depth = normPrefix === "/" ? 0 : normPrefix.split(sep).filter(Boolean).length;
    return { matched: true, relativeSegments: [], prefixDepth: depth };
  }
  if (flavor === "posix" && normPrefix === "/") {
    if (!normTarget.startsWith("/")) return { matched: false, relativeSegments: [], prefixDepth: 0 };
    const rest = normTarget.slice(1).split("/").filter(Boolean);
    if (rest.some((segment) => !checkSeg(segment))) {
      return { matched: false, relativeSegments: [], prefixDepth: 0 };
    }
    return { matched: true, relativeSegments: rest, prefixDepth: 0 };
  }
  const expectedPrefix = cmpPrefix.endsWith(sep) ? cmpPrefix : `${cmpPrefix}${sep}`;
  if (!cmpTarget.startsWith(expectedPrefix)) {
    return { matched: false, relativeSegments: [], prefixDepth: 0 };
  }
  const remainder = normTarget.slice(expectedPrefix.length);
  const segments = remainder.split(sep).filter(Boolean);
  if (segments.some((segment) => !checkSeg(segment))) {
    return { matched: false, relativeSegments: [], prefixDepth: 0 };
  }
  const depth = normPrefix.split(sep).filter(Boolean).length;
  return { matched: true, relativeSegments: segments, prefixDepth: depth };
}

/**
 * Compares two remote prefixes using the exact same normalization and case-sensitivity rules as
 * `matchRemotePrefix` (case-insensitive for `win32`, case-sensitive for `posix`).
 */
export function areRemotePrefixesEqual(
  prefixA: string,
  prefixB: string,
  flavor: "posix" | "win32" = "posix",
): boolean {
  const normA = normalizePrefixPath(prefixA, flavor);
  const normB = normalizePrefixPath(prefixB, flavor);
  if (!normA || !normB) return false;
  if (!isAbsolutePathForFlavor(normA, flavor) || !isAbsolutePathForFlavor(normB, flavor)) return false;
  return flavor === "win32" ? normA.toLowerCase() === normB.toLowerCase() : normA === normB;
}

/** Encodes a string as one literal POSIX shell word, safely escaping embedded apostrophes. */
export function quotePosixSingleArg(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

/** Escapes Markdown link label characters so filenames with `[`, `]`, `\`, etc. cannot break links. */
export function escapeMarkdownLinkLabel(label: string): string {
  return label.replace(/([\\[\]()*_`])/g, "\\$1");
}

/** Encodes each path segment individually so `#`, `?`, spaces, and parentheses remain literal in Markdown URLs. */
export function encodeRelativePathForMarkdown(relPath: string): string {
  return relPath
    .split("/")
    .map((seg) => encodeURIComponent(seg).replaceAll("(", "%28").replaceAll(")", "%29"))
    .join("/");
}

/**
 * Formats an absolute host file path (POSIX or Windows) as a Paseo-compatible `file://` Markdown link
 * so Paseo's `<Markdown>` file link resolver opens each file in its own native multi-tab file editor
 * (supporting both workspace files and parent-directory files, with spaces, `#`, `?`, `(`, `)`, and CJK).
 */
export function formatNativeFileMarkdownLink(
  absPath: string,
  flavor: "posix" | "win32" = "posix",
): string {
  const encodeSeg = (seg: string) =>
    encodeURIComponent(seg).replaceAll("(", "%28").replaceAll(")", "%29");

  if (flavor === "win32" || /^[a-zA-Z]:[\\/]/.test(absPath)) {
    const forward = absPath.replaceAll("\\", "/");
    if (forward.startsWith("//")) {
      const parts = forward.slice(2).split("/").filter(Boolean);
      const host = parts[0] ?? "";
      const rest = parts.slice(1).map(encodeSeg).join("/");
      return `[open](file://${host}/${rest})`;
    }
    const driveMatch = /^([a-zA-Z]:)\/?(.*)$/.exec(forward);
    if (driveMatch) {
      const drive = driveMatch[1];
      const rest = driveMatch[2]
        ? driveMatch[2]
            .split("/")
            .filter(Boolean)
            .map(encodeSeg)
            .join("/")
        : "";
      return `[open](file:///${drive}/${rest})`;
    }
  }

  const normalized = absPath.replaceAll("\\", "/").replace(/^\/+/, "");
  const encoded = normalized
    .split("/")
    .filter(Boolean)
    .map(encodeSeg)
    .join("/");
  return `[open](file:///${encoded})`;
}

/** Validates an SSH hostname or IPv6 literal (without brackets) and rejects leading dashes/control chars. */
export function isSafeSshHost(host: string): boolean {
  const trimmed = host.trim();
  if (!trimmed || trimmed.length > 253 || trimmed.startsWith("-")) return false;
  if (/[\s/\\'"`$;&|<>(){}[\]!*?~]/.test(trimmed)) return false;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return false;
  }
  return true;
}

export function isSafeSshUser(user: string): boolean {
  const trimmed = user.trim();
  if (!trimmed || trimmed.length > 64 || trimmed.startsWith("-")) return false;
  return /^[a-zA-Z0-9._-]+$/.test(trimmed);
}

/** Formats an `sftp://` or `ssh://` URI with proper IPv6 bracketing, port, and segment encoding. */
export function formatSshUri(input: {
  scheme?: "ssh" | "sftp";
  host: string;
  user?: string | null;
  port?: number | null;
  remotePath: string;
}): string {
  const scheme = input.scheme ?? "ssh";
  const host = input.host.trim();
  if (!isSafeSshHost(host)) {
    throw new Error("Invalid SSH host");
  }
  const hostPart = host.includes(":") ? `[${host}]` : host;
  const userPart = input.user && input.user.trim() ? `${encodeURIComponent(input.user.trim())}@` : "";
  const portPart = input.port && input.port !== 22 ? `:${input.port}` : "";
  const normalizedPath = normalizePrefixPath(input.remotePath, "posix");
  const encodedPath =
    normalizedPath === "/"
      ? "/"
      : `/${normalizedPath
          .replace(/^\/+/, "")
          .split("/")
          .map((seg) => encodeURIComponent(seg))
          .join("/")}`;
  return `${scheme}://${userPart}${hostPart}${portPart}${encodedPath}`;
}

/** Formats byte counts using compact binary units with tabular-friendly output. */
export function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value >= 100 ? value.toFixed(0) : value >= 10 ? value.toFixed(1) : value.toFixed(2)} ${units[unit]}`;
}
