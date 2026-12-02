/**
 * Runtime-neutral OS mount table & SSH config parsers shared between the Node daemon
 * (`server/desktop/`) and the zero-install local desktop client bridge (`client/local-desktop.ts`).
 * Zero `node:*`, DOM, React, or Paseo server/client runtime dependencies.
 */
import { isAbsolutePathForFlavor, isSafeSshHost, normalizePrefixPath } from "./frames";
import type { DiscoveredMount, MountProtocol, PlatformFlavor } from "./schemas";

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function utf8EncodePure(input: string): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i += 1) {
    let code = input.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < input.length) {
        const next = input.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
          i += 1;
        } else {
          code = 0xfffd;
        }
      } else {
        code = 0xfffd;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      code = 0xfffd;
    }

    if (code <= 0x7f) {
      bytes.push(code);
    } else if (code <= 0x7ff) {
      bytes.push(0xc0 | (code >>> 6), 0x80 | (code & 0x3f));
    } else if (code <= 0xffff) {
      bytes.push(0xe0 | (code >>> 12), 0x80 | ((code >>> 6) & 0x3f), 0x80 | (code & 0x3f));
    } else {
      bytes.push(
        0xf0 | (code >>> 18),
        0x80 | ((code >>> 12) & 0x3f),
        0x80 | ((code >>> 6) & 0x3f),
        0x80 | (code & 0x3f),
      );
    }
  }
  return new Uint8Array(bytes);
}

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

/** Pure-TypeScript FIPS 180-4 SHA-256 (UTF-8), matching `node:crypto` byte-for-byte. */
export function sha256HexPure(input: string): string {
  const msg = utf8EncodePure(input);
  const msgLen = msg.byteLength;
  const totalLen = Math.ceil((msgLen + 9) / 64) * 64;
  const padded = new Uint8Array(totalLen);
  padded.set(msg, 0);
  padded[msgLen] = 0x80;

  const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const bitLen = msgLen * 8;
  const hi = Math.floor(bitLen / 0x1_0000_0000);
  const lo = bitLen >>> 0;
  view.setUint32(totalLen - 8, hi, false);
  view.setUint32(totalLen - 4, lo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + SHA256_K[i] + w[i]) | 0;
      const s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) | 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) | 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) | 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7].map((v) => (v >>> 0).toString(16).padStart(8, "0")).join("");
}

/** Pure path join for POSIX or Windows without `node:path`. */
export function joinPathForFlavor(
  basePath: string,
  relativeSegments: readonly string[],
  flavor: PlatformFlavor,
): string {
  const normBase = normalizePrefixPath(basePath, flavor) || basePath;
  if (relativeSegments.length === 0) return normBase;
  if (flavor === "win32") {
    const cleanBase = normBase.replaceAll("/", "\\");
    const tail = relativeSegments.join("\\");
    if (cleanBase.endsWith("\\")) return `${cleanBase}${tail}`;
    return `${cleanBase}\\${tail}`;
  }
  const cleanBase = normBase === "/" ? "" : normBase.replace(/\/+$/, "");
  return `${cleanBase}/${relativeSegments.join("/")}`;
}

function safeDecodeUriComponent(value: string): string | null {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

// ============================================================================
// macOS (`/sbin/mount`) parsers
// ============================================================================

function parseMacSshfsSource(source: string): {
  user: string | null;
  host: string | null;
  port: number | null;
  remotePrefix: string | null;
  isHomeRelative: boolean;
} {
  const bracket = /^(?:([^@:/]+)@)?\[([^\]]+)\]:(.*)$/.exec(source);
  if (bracket) {
    const rawPath = bracket[3] ?? "";
    const isAbsoluteRemote = rawPath.startsWith("/");
    return {
      user: bracket[1] ?? null,
      host: bracket[2] ?? null,
      port: null,
      remotePrefix: isAbsoluteRemote ? rawPath : null,
      isHomeRelative: !isAbsoluteRemote,
    };
  }
  const simple = /^(?:([^@:/]+)@)?([^:/]+):(.*)$/.exec(source);
  if (simple) {
    const rawPath = simple[3] ?? "";
    const isAbsoluteRemote = rawPath.startsWith("/");
    return {
      user: simple[1] ?? null,
      host: simple[2] ?? null,
      port: null,
      remotePrefix: isAbsoluteRemote ? rawPath : null,
      isHomeRelative: !isAbsoluteRemote,
    };
  }
  return { user: null, host: null, port: null, remotePrefix: null, isHomeRelative: true };
}

function parseMacSmbSource(source: string): {
  user: string | null;
  host: string | null;
  remotePrefix: string | null;
} {
  // Always strip any password component from `//user:pass@host/share`.
  const cleaned = source.replace(/^\/\//, "");
  const slashIdx = cleaned.indexOf("/");
  const authority = slashIdx >= 0 ? cleaned.slice(0, slashIdx) : cleaned;
  const sharePath = slashIdx >= 0 ? cleaned.slice(slashIdx) : "/";
  const atIdx = authority.lastIndexOf("@");
  const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
  const userPart = atIdx >= 0 ? authority.slice(0, atIdx).split(":")[0] : null;
  const host = hostPort.replace(/:\d+$/, "").replace(/^\[|\]$/g, "") || null;
  return {
    user: userPart ? safeDecodeUriComponent(userPart) : null,
    host,
    remotePrefix: safeDecodeUriComponent(sharePath || "/") ?? "/",
  };
}

/**
 * Pure parser for macOS `/sbin/mount` lines:
 *   `<source> on <mountpoint> (<fstype>, opt1, opt2, ...)`
 */
export function parseDarwinMountOutput(output: string): DiscoveredMount[] {
  const mounts: DiscoveredMount[] = [];
  const lineRe = /^(.+?)\s+on\s+(\/.*?)\s+\(([^,)]+)/;

  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = lineRe.exec(line);
    if (!match) continue;
    const source = match[1].trim();
    const mountpoint = match[2].trim();
    const fsType = match[3].trim().toLowerCase();

    let protocol: MountProtocol | null = null;
    let remoteHost: string | null = null;
    let remoteUser: string | null = null;
    let remotePort: number | null = null;
    let remotePrefix: string | null = null;
    let requiresExplicitMapping = false;
    let note: string | null = null;

    if (
      fsType.includes("fuse-t") ||
      source.toLowerCase().includes("fuse-t") ||
      (fsType === "nfs" && /^localhost:|^127\.0\.0\.1:|^\[?::1\]?:/i.test(source))
    ) {
      protocol = "fuse-t";
      requiresExplicitMapping = true;
      note = "Fuse-T / loopback export cannot uniquely identify the original SSH host; bind an explicit mapping";
    } else if (fsType.includes("macfuse") || fsType.includes("osxfuse") || fsType.includes("sshfs")) {
      protocol = "sshfs";
      const parsed = parseMacSshfsSource(source);
      remoteHost = parsed.host;
      remoteUser = parsed.user;
      remotePort = parsed.port;
      remotePrefix = parsed.remotePrefix;
      if (!remoteHost || /^(localhost|127\.0\.0\.1|::1)$/i.test(remoteHost)) {
        requiresExplicitMapping = true;
        note = "SSHFS endpoint uses a loopback or unrecognized source; bind an explicit mapping";
      } else if (parsed.isHomeRelative || !remotePrefix) {
        requiresExplicitMapping = true;
        note = "Home-relative SSHFS mount requires confirming the absolute remote prefix";
      }
    } else if (fsType === "smbfs") {
      protocol = "smb";
      const parsed = parseMacSmbSource(source);
      remoteHost = parsed.host;
      remoteUser = parsed.user;
      remotePrefix = parsed.remotePrefix;
      requiresExplicitMapping = true;
      note = "SMB share requires confirming the remote filesystem prefix";
    } else if (fsType === "nfs") {
      protocol = "nfs";
      const parsed = parseMacSshfsSource(source);
      remoteHost = parsed.host;
      remotePrefix = parsed.remotePrefix;
      requiresExplicitMapping = true;
      note = "NFS export requires confirming the remote filesystem prefix";
    } else {
      continue;
    }

    const identityMaterial = `darwin|${fsType}|${mountpoint}|${remoteUser ?? ""}|${remoteHost ?? ""}|${remotePort ?? ""}|${remotePrefix ?? ""}`;
    mounts.push({
      mountId: sha256HexPure(identityMaterial).slice(0, 32),
      liveInstanceId: undefined,
      protocol,
      localMountpoint: mountpoint,
      remoteUri: null,
      remoteHost,
      remoteUser,
      remotePort,
      remotePrefix,
      mountRoot: "/",
      fsType,
      requiresExplicitMapping,
      supportsPosixCwd: true,
      note,
    });
  }
  return mounts;
}

export interface DarwinTopologyEntry {
  mountpoint: string;
  fsType: string;
  sourceSpec?: string;
}

/** Parses ALL macOS `/sbin/mount` entries (including local APFS/devfs/nullfs/nested mounts). */
export function parseAllDarwinMountpoints(output: string): DarwinTopologyEntry[] {
  const out: DarwinTopologyEntry[] = [];
  const lineRe = /^(.+?)\s+on\s+(\/.*?)\s+\(([^,)]+)/;
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = lineRe.exec(line);
    if (!match) continue;
    const sourceSpec = match[1].trim();
    const mountpoint = match[2].trim();
    const fsType = match[3].trim().toLowerCase();
    if (!mountpoint.startsWith("/")) continue;
    out.push({ mountpoint, fsType, sourceSpec });
  }
  return out;
}

// ============================================================================
// Linux (`/proc/self/mountinfo` & `gio mount -li`) parsers
// ============================================================================

/** Decodes octal escape sequences used in `/proc/self/mountinfo` (e.g. `\040` -> space). */
export function unescapeMountInfoField(value: string): string {
  return value.replace(/\\([0-7]{3})/g, (_, oct: string) => String.fromCharCode(Number.parseInt(oct, 8)));
}

function parseLinuxSshfsSource(source: string): {
  user: string | null;
  host: string | null;
  port: number | null;
  remotePrefix: string | null;
  isHomeRelative: boolean;
} {
  const cleaned = source.trim();
  if (cleaned.startsWith("ssh://") || cleaned.startsWith("sftp://")) {
    try {
      const parsed = new URL(cleaned);
      const user = parsed.username ? safeDecodeUriComponent(parsed.username) : null;
      const hasExplicitPath = parsed.pathname.length > 0;
      const remotePrefix = hasExplicitPath ? safeDecodeUriComponent(parsed.pathname) : null;
      if (parsed.username && user === null) {
        return { user: null, host: null, port: null, remotePrefix: null, isHomeRelative: true };
      }
      if (hasExplicitPath && remotePrefix === null) {
        return { user: null, host: null, port: null, remotePrefix: null, isHomeRelative: true };
      }
      return {
        user,
        host: parsed.hostname ? parsed.hostname.replace(/^\[|\]$/g, "") : null,
        port: parsed.port ? Number.parseInt(parsed.port, 10) : null,
        remotePrefix,
        isHomeRelative: !remotePrefix || !remotePrefix.startsWith("/"),
      };
    } catch {
      return { user: null, host: null, port: null, remotePrefix: null, isHomeRelative: true };
    }
  }
  const bracketMatch = /^(?:([^@:/]+)@)?\[([^\]]+)\]:(.*)$/.exec(cleaned);
  if (bracketMatch) {
    const rawPath = bracketMatch[3] ?? "";
    const isAbsoluteRemote = rawPath.startsWith("/");
    return {
      user: bracketMatch[1] ?? null,
      host: bracketMatch[2] ?? null,
      port: null,
      remotePrefix: isAbsoluteRemote ? rawPath : null,
      isHomeRelative: !isAbsoluteRemote,
    };
  }
  const simpleMatch = /^(?:([^@:/]+)@)?([^:/]+):(.*)$/.exec(cleaned);
  if (simpleMatch) {
    const rawPath = simpleMatch[3] ?? "";
    const isAbsoluteRemote = rawPath.startsWith("/");
    return {
      user: simpleMatch[1] ?? null,
      host: simpleMatch[2] ?? null,
      port: null,
      remotePrefix: isAbsoluteRemote ? rawPath : null,
      isHomeRelative: !isAbsoluteRemote,
    };
  }
  return { user: null, host: null, port: null, remotePrefix: null, isHomeRelative: true };
}

function parseLinuxSmbSource(source: string): { host: string | null; remotePrefix: string | null } {
  const match = /^\/\/([^/]+)(\/.*)?$/.exec(source.trim());
  if (!match) return { host: null, remotePrefix: null };
  return { host: match[1] ?? null, remotePrefix: match[2] || "/" };
}

function classifyLinuxFsType(fsType: string): MountProtocol | null {
  const lower = fsType.toLowerCase();
  if (lower === "fuse.sshfs" || lower === "sshfs") return "sshfs";
  if (lower === "cifs" || lower === "smb3" || lower === "smbfs") return "smb";
  if (lower === "nfs" || lower === "nfs4") return "nfs";
  if (lower === "fuse.gvfsd-fuse") return "sftp";
  return null;
}

/** Extracts `fuse.gvfsd-fuse` mountpoint roots (e.g. `/run/user/1000/gvfs`) from `/proc/self/mountinfo`. */
export function extractLinuxGvfsFuseRoots(content: string): string[] {
  const roots: string[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const tokens = line.split(" ");
    const sepIdx = tokens.indexOf("-");
    if (sepIdx < 6 || sepIdx + 1 >= tokens.length) continue;
    const fsType = unescapeMountInfoField(tokens[sepIdx + 1] ?? "").toLowerCase();
    if (fsType === "fuse.gvfsd-fuse") {
      const mountpoint = unescapeMountInfoField(tokens[4] ?? "");
      if (mountpoint && mountpoint.startsWith("/")) {
        roots.push(mountpoint);
      }
    }
  }
  return roots;
}

/** Pure parser for Linux `/proc/self/mountinfo`. */
export function parseLinuxMountInfo(content: string): DiscoveredMount[] {
  const mounts: DiscoveredMount[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const tokens = line.split(" ");
    const sepIdx = tokens.indexOf("-");
    if (sepIdx < 6 || sepIdx + 2 >= tokens.length) continue;

    const kernelMountId = tokens[0] ?? "";
    const mountRoot = unescapeMountInfoField(tokens[3] ?? "/");
    const mountpoint = unescapeMountInfoField(tokens[4] ?? "");
    const fsType = unescapeMountInfoField(tokens[sepIdx + 1] ?? "");
    const source = unescapeMountInfoField(tokens[sepIdx + 2] ?? "");
    const protocol = classifyLinuxFsType(fsType);
    if (!protocol || !mountpoint) continue;

    let remoteHost: string | null = null;
    let remoteUser: string | null = null;
    let remotePort: number | null = null;
    let remotePrefix: string | null = null;
    let requiresExplicitMapping = false;
    let note: string | null = null;

    if (protocol === "sshfs") {
      const parsed = parseLinuxSshfsSource(source);
      remoteHost = parsed.host;
      remoteUser = parsed.user;
      remotePort = parsed.port;
      remotePrefix = parsed.remotePrefix;
      if (parsed.isHomeRelative || !remotePrefix) {
        requiresExplicitMapping = true;
        note = "Home-relative SSHFS mount requires confirming the absolute remote prefix";
      }
    } else if (protocol === "smb") {
      const parsed = parseLinuxSmbSource(source);
      remoteHost = parsed.host;
      remotePrefix = parsed.remotePrefix;
      requiresExplicitMapping = true;
      note = "SMB share requires confirming the corresponding remote filesystem path";
    } else if (protocol === "nfs") {
      const parsed = parseLinuxSshfsSource(source);
      remoteHost = parsed.host;
      remotePrefix = parsed.remotePrefix;
      requiresExplicitMapping = true;
      note = "NFS export requires confirming the corresponding remote filesystem path";
    } else if (protocol === "sftp") {
      continue;
    }

    if (mountRoot && mountRoot !== "/") {
      const cleanRoot = mountRoot.startsWith("/") ? mountRoot : `/${mountRoot}`;
      if (remotePrefix) {
        remotePrefix =
          remotePrefix === "/"
            ? cleanRoot
            : `${remotePrefix.replace(/\/+$/, "")}${cleanRoot}`;
      }
      requiresExplicitMapping = true;
      note = `Subdirectory bind mount (root ${mountRoot}) requires confirming the effective remote prefix`;
    }

    if (remoteHost && /^(localhost|127\.0\.0\.1|::1)$/i.test(remoteHost)) {
      requiresExplicitMapping = true;
      note = "Loopback mount endpoint cannot uniquely identify a remote SSH host";
    }

    const identityMaterial = `linux|${fsType}|${mountRoot}|${mountpoint}|${remoteUser ?? ""}|${remoteHost ?? ""}|${remotePort ?? ""}|${remotePrefix ?? ""}`;
    mounts.push({
      mountId: sha256HexPure(identityMaterial).slice(0, 32),
      liveInstanceId: kernelMountId ? `linux-mnt-${kernelMountId}` : undefined,
      protocol,
      localMountpoint: mountpoint,
      remoteUri: null,
      remoteHost,
      remoteUser,
      remotePort,
      remotePrefix,
      mountRoot,
      fsType,
      requiresExplicitMapping,
      supportsPosixCwd: true,
      note,
    });
  }
  return mounts;
}

/** Sanitizes an `sftp://` URI by stripping credentials, query strings, and fragments. */
export function sanitizeSftpUri(rawUri: string): string | null {
  try {
    const parsed = new URL(rawUri);
    if (parsed.protocol !== "sftp:") return null;
    const host = parsed.hostname;
    if (!host) return null;
    const port = parsed.port ? `:${parsed.port}` : "";
    let user = "";
    if (parsed.username) {
      const decodedUser = safeDecodeUriComponent(parsed.username);
      if (decodedUser === null) return null;
      user = `${encodeURIComponent(decodedUser)}@`;
    }
    const cleanPath = parsed.pathname || "/";
    return `sftp://${user}${host}${port}${cleanPath}`;
  } catch {
    return null;
  }
}

export interface GioSftpMountHints {
  host: string;
  user: string | null;
  port: number | null;
  remotePrefix: string;
}

/** Pure parser for real `gio mount -li` output identifying GVFS `sftp://` mounts. */
export function parseGioMountList(
  output: string,
  resolveFusePath?: (hints: GioSftpMountHints) => string | null,
): DiscoveredMount[] {
  const mounts: DiscoveredMount[] = [];
  const blocks = output.split(/\r?\n(?=\s*Mount\(\d+\):)/);
  for (const block of blocks) {
    try {
      // Prefer the mount-root URI (`-> sftp://...`, `Mount root:`, `activation_root=`) over
      // `default_location=` (which GVFS SFTP typically sets to the remote user's home directory,
      // NOT the mounted FUSE root!) so path translation and FUSE verification use the exact same root.
      const uriMatch =
        /Mount\(\d+\):[^\r\n]*->\s*(sftp:\/\/[^\s]+)/i.exec(block) ??
        /Mount\s+root:\s*(sftp:\/\/[^\s]+)/i.exec(block) ??
        /activation_root=(sftp:\/\/[^\s]+)/i.exec(block) ??
        /default_location=(sftp:\/\/[^\s]+)/i.exec(block);
      if (!uriMatch) continue;

      const parsed = new URL(uriMatch[1]);
      const sanitizedUri = sanitizeSftpUri(uriMatch[1]);
      if (!sanitizedUri) continue;

      const host = parsed.hostname.replace(/^\[|\]$/g, "") || null;
      const port = parsed.port ? Number.parseInt(parsed.port, 10) : null;
      const user = parsed.username ? safeDecodeUriComponent(parsed.username) : null;
      const remotePrefix = safeDecodeUriComponent(parsed.pathname || "/");
      if ((parsed.username && user === null) || remotePrefix === null) continue;

      const localMatch =
        /local_path=(\/[^\r\n]+)/i.exec(block) ??
        /Mount\(\d+\):[^\r\n]*->\s*(\/run\/user\/[^\r\n]+)/i.exec(block);
      let localMountpoint = localMatch ? localMatch[1].trim() : null;
      if (!localMountpoint && host && resolveFusePath) {
        localMountpoint = resolveFusePath({ host, user, port, remotePrefix });
      }

      const supportsPosixCwd = Boolean(localMountpoint);
      const identityMaterial = `gvfs|${localMountpoint ?? ""}|${sanitizedUri}|${user ?? ""}|${host ?? ""}|${port ?? ""}|${remotePrefix}`;
      mounts.push({
        mountId: sha256HexPure(identityMaterial).slice(0, 32),
        liveInstanceId: undefined,
        protocol: "sftp",
        localMountpoint,
        remoteUri: sanitizedUri,
        remoteHost: host,
        remoteUser: user,
        remotePort: port,
        remotePrefix,
        mountRoot: "/",
        fsType: "gvfs-sftp",
        requiresExplicitMapping: !host || /^(localhost|127\.0\.0\.1|::1)$/i.test(host),
        supportsPosixCwd,
        note: supportsPosixCwd ? null : "GVFS URI supports file-manager reveal but not POSIX terminal working directory",
      });
    } catch {
      continue;
    }
  }
  return mounts;
}

export interface LinuxTopologyEntry {
  mountpoint: string;
  fsType: string;
  liveInstanceId?: string;
  sourceSpec?: string;
}

/** Parses ALL Linux `/proc/self/mountinfo` entries (including local/bind/tmpfs mounts). */
export function parseAllLinuxMountpoints(content: string): LinuxTopologyEntry[] {
  const out: LinuxTopologyEntry[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const tokens = line.split(" ");
    const sepIdx = tokens.indexOf("-");
    if (sepIdx < 6 || sepIdx + 1 >= tokens.length) continue;
    const kernelMountId = tokens[0] ?? "";
    const mountpoint = unescapeMountInfoField(tokens[4] ?? "");
    const fsType = unescapeMountInfoField(tokens[sepIdx + 1] ?? "");
    const sourceSpec = sepIdx + 2 < tokens.length ? unescapeMountInfoField(tokens[sepIdx + 2] ?? "") : "";
    if (!mountpoint || !mountpoint.startsWith("/")) continue;
    out.push({
      mountpoint,
      fsType,
      ...(kernelMountId ? { liveInstanceId: `linux-mnt-${kernelMountId}` } : {}),
      ...(sourceSpec ? { sourceSpec } : {}),
    });
  }
  return out;
}

// ============================================================================
// Windows (SSHFS-Win / `Get-SmbMapping` / `net use`) parsers
// ============================================================================

interface SmbMappingRecord {
  LocalPath?: string | null;
  RemotePath?: string | null;
  Status?: string | null;
}

/** Parses SSHFS-Win / WinFsp UNC syntax accurately per WinFsp documentation. */
export function parseSshfsWinUnc(remotePath: string): {
  protocol: MountProtocol;
  remoteHost: string | null;
  remoteUser: string | null;
  remotePort: number | null;
  remotePrefix: string | null;
  homeSubpath?: string | null;
  requiresExplicitMapping: boolean;
  note: string | null;
} {
  const sshfsMatch = /^\\\\(sshfs(?:\.[a-z0-9]+)?)\\([^\\]+)(?:\\(.*))?$/i.exec(remotePath.trim());
  if (sshfsMatch) {
    const provider = sshfsMatch[1].toLowerCase();
    const isRootRelative = provider === "sshfs.r" || provider === "sshfs.kr";
    const authority = sshfsMatch[2];
    const tail = sshfsMatch[3] ? `/${sshfsMatch[3].replaceAll("\\", "/")}` : "/";
    const portSplit = authority.split("!");
    const userHost = portSplit[0] ?? "";
    const port = portSplit[1] && /^\d+$/.test(portSplit[1]) ? Number.parseInt(portSplit[1], 10) : null;
    const atIdx = userHost.lastIndexOf("@");
    const user = atIdx >= 0 ? userHost.slice(0, atIdx) : null;
    const host = (atIdx >= 0 ? userHost.slice(atIdx + 1) : userHost).replace(/^\[|\]$/g, "") || null;
    const isLoopback = Boolean(host && /^(localhost|127\.0\.0\.1|::1)$/i.test(host));

    if (!isRootRelative) {
      return {
        protocol: "sshfs",
        remoteHost: host,
        remoteUser: user,
        remotePort: port,
        remotePrefix: null,
        homeSubpath: sshfsMatch[3] ? `/${sshfsMatch[3].replaceAll("\\", "/")}` : null,
        requiresExplicitMapping: true,
        note: `Home-relative SSHFS-Win share (${provider}) requires confirming the absolute remote prefix`,
      };
    }

    return {
      protocol: "sshfs",
      remoteHost: host,
      remoteUser: user,
      remotePort: port,
      remotePrefix: tail,
      requiresExplicitMapping: isLoopback || !host,
      note: isLoopback ? "Loopback SSHFS-Win mount requires explicit mapping" : null,
    };
  }

  const uncMatch = /^\\\\([^\\]+)\\([^\\]+)(?:\\(.*))?$/.exec(remotePath.trim());
  if (uncMatch) {
    const host = uncMatch[1];
    const share = uncMatch[2];
    const rest = uncMatch[3] ? `/${uncMatch[3].replaceAll("\\", "/")}` : "";
    return {
      protocol: "smb",
      remoteHost: host,
      remoteUser: null,
      remotePort: null,
      remotePrefix: `/${share}${rest}`,
      requiresExplicitMapping: true,
      note: "Windows SMB share requires confirming the remote filesystem prefix",
    };
  }

  return {
    protocol: "unknown",
    remoteHost: null,
    remoteUser: null,
    remotePort: null,
    remotePrefix: null,
    requiresExplicitMapping: true,
    note: "Unrecognized Windows network provider; bind as manual mapping",
  };
}

/** Canonical Windows mount identity shared identically by `Get-PSDrive`, `Get-SmbMapping`, and `net use`. */
export function computeWindowsMountId(
  localMountpoint: string,
  remotePath: string,
  info: { remoteUser: string | null; remoteHost: string | null; remotePort: number | null },
): string {
  const normLocal = (/^[a-zA-Z]:$/.test(localMountpoint.trim())
    ? `${localMountpoint.trim()}\\`
    : localMountpoint.trim()
  ).toLowerCase();
  const normRemote = remotePath.trim().replace(/\\+$/, "").toLowerCase();
  const identityMaterial = `win32|${normLocal}|${normRemote}|${info.remoteUser ?? ""}|${info.remoteHost ?? ""}|${info.remotePort ?? ""}`;
  return sha256HexPure(identityMaterial).slice(0, 32);
}

/**
 * Checks whether a live `DiscoveredMount` matches a persisted `expectedMountId`,
 * recognizing BOTH current canonical `win32|...` IDs and legacy `win32-netuse|...` IDs
 * saved before Windows mountId normalization so existing manual bindings keep working seamlessly.
 */
export function doesDiscoveredMountMatchIdentity(
  mount: DiscoveredMount,
  expectedMountId: string,
  rawRemotePath?: string | null,
): boolean {
  if (mount.mountId === expectedMountId) return true;
  const mp = mount.localMountpoint?.trim() ?? "";
  if (!mp || (!/^[a-zA-Z]:/.test(mp) && !mp.startsWith("\\\\"))) {
    return false;
  }
  const normLocal = (/^[a-zA-Z]:$/.test(mp) ? `${mp}\\` : mp).toLowerCase();
  const rawObserved = (rawRemotePath ?? mount.windowsUncSource ?? "").trim().toLowerCase();
  const strippedObserved = rawObserved.replace(/\\+$/, "");
  const candidateRemotes = new Set<string>();
  if (rawObserved) {
    // Keep BOTH the exact observed UNC spelling (including any trailing `\` hashed verbatim by old serializers)
    // AND the normalized trailing-backslash-stripped spelling (plus single trailing `\` form for cross-source matching).
    candidateRemotes.add(rawObserved);
    if (strippedObserved) {
      candidateRemotes.add(strippedObserved);
      candidateRemotes.add(`${strippedObserved}\\`);
    }
  } else if (mount.protocol === "smb" && mount.remoteHost && mount.remotePrefix) {
    // SMB shares have a single canonical UNC shape (`\\host\share`), unlike SSHFS-Win providers
    // (`sshfs` home-relative vs `sshfs.r` root-relative) which MUST NOT be guessed across providers!
    const shareTail = mount.remotePrefix.replaceAll("/", "\\").replace(/^\\+/, "").replace(/\\+$/, "");
    if (shareTail) {
      const baseUnc = `\\\\${mount.remoteHost}\\${shareTail}`.toLowerCase();
      candidateRemotes.add(baseUnc);
      candidateRemotes.add(`${baseUnc}\\`);
    }
  }
  const suffix = `|${mount.remoteUser ?? ""}|${mount.remoteHost ?? ""}|${mount.remotePort ?? ""}`;
  const candidateLocals = new Set<string>([normLocal]);
  if (mp.startsWith("\\\\")) {
    // Legacy direct-UNC serializers hashed the observed UNC verbatim as BOTH local and remote components;
    // test matching normalized and trailing-backslash spellings for direct UNC mounts too (#22).
    const strippedLocal = normLocal.replace(/\\+$/, "");
    if (strippedLocal) {
      candidateLocals.add(strippedLocal);
      candidateLocals.add(`${strippedLocal}\\`);
    }
    for (const rem of candidateRemotes) {
      candidateLocals.add(rem);
    }
  }
  for (const loc of candidateLocals) {
    for (const rem of candidateRemotes) {
      if (sha256HexPure(`win32-netuse|${loc}|${rem}${suffix}`).slice(0, 32) === expectedMountId) {
        return true;
      }
      if (sha256HexPure(`win32|${loc}|${rem}${suffix}`).slice(0, 32) === expectedMountId) {
        return true;
      }
    }
  }
  return false;
}

/** Pure parser for PowerShell `Get-SmbMapping | Select-Object LocalPath,RemotePath,Status | ConvertTo-Json`. */
export function parseWindowsSmbMappingsJson(jsonText: string): DiscoveredMount[] {
  const trimmed = jsonText.trim();
  if (!trimmed) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return [];
  }
  const items: SmbMappingRecord[] = Array.isArray(parsed)
    ? (parsed as SmbMappingRecord[])
    : parsed && typeof parsed === "object"
      ? [parsed as SmbMappingRecord]
      : [];

  const mounts: DiscoveredMount[] = [];
  for (const item of items) {
    const remotePath = typeof item.RemotePath === "string" ? item.RemotePath.trim() : "";
    const localPath = typeof item.LocalPath === "string" && item.LocalPath.trim() ? item.LocalPath.trim() : remotePath;
    if (!remotePath || !localPath) continue;
    const status = typeof item.Status === "string" ? item.Status.toLowerCase() : "ok";
    if (status === "unavailable" || status === "disconnected") continue;

    const info = parseSshfsWinUnc(remotePath);
    const localMountpoint = /^[a-zA-Z]:$/.test(localPath) ? `${localPath}\\` : localPath;
    mounts.push({
      mountId: computeWindowsMountId(localMountpoint, remotePath, info),
      liveInstanceId: undefined,
      windowsUncSource: remotePath,
      protocol: info.protocol,
      localMountpoint,
      remoteUri: null,
      remoteHost: info.remoteHost,
      remoteUser: info.remoteUser,
      remotePort: info.remotePort,
      remotePrefix: info.remotePrefix,
      mountRoot: info.homeSubpath ?? null,
      fsType: info.protocol === "sshfs" ? "sshfs-win" : "smb",
      requiresExplicitMapping: info.requiresExplicitMapping,
      supportsPosixCwd: true,
      note: info.note,
    });
  }
  return mounts;
}

const KNOWN_WINDOWS_NETWORK_PROVIDER_RE =
  /^(.*?)\s{2,}(Microsoft Windows Network|Web Client Network|WinFsp(?:\.Np)?|Dokan\S*|SSHFS-Win[^\r\n]*|VirtualBox Shared Folders|VMware Shared Folders|Plan 9 Network Provider)$/i;

/** Pure fallback parser for Windows `net use` output. */
export function parseWindowsNetUseOutput(output: string): DiscoveredMount[] {
  const mounts: DiscoveredMount[] = [];
  for (const rawLine of output.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    const statusLead = /^(OK|确定|Disconnected|Unavailable|已断开|不可用)\s+(?:([A-Z]:)\s+)?(\\\\.*)$/i.exec(trimmed);
    const blankStatusLead = statusLead ? null : /^(?:([A-Z]:)\s+)?(\\\\.*)$/i.exec(trimmed);
    if (!statusLead && !blankStatusLead) continue;
    if (statusLead) {
      const st = statusLead[1].toLowerCase();
      if (st !== "ok" && st !== "确定") continue;
    }
    const driveRaw = statusLead ? statusLead[2] : blankStatusLead![1];
    const drive = driveRaw ? `${driveRaw}\\` : null;
    const remainder = statusLead ? statusLead[3] : blankStatusLead![2];

    let remotePath: string | null = null;
    const knownProviderMatch = KNOWN_WINDOWS_NETWORK_PROVIDER_RE.exec(remainder);
    if (knownProviderMatch) {
      remotePath = knownProviderMatch[1];
    } else {
      const parts = remainder.split(/\s{2,}/);
      if (parts.length === 1) {
        if (/\s+(Microsoft Windows Network|WinFsp(?:\.Np)?|Web Client Network)$/i.test(parts[0])) {
          continue;
        }
        remotePath = parts[0];
      } else {
        continue;
      }
    }

    if (!remotePath || !/^\\\\[^\\]+\\[^\\]+/.test(remotePath)) continue;

    const localMountpoint = drive ?? remotePath;
    const info = parseSshfsWinUnc(remotePath);
    mounts.push({
      mountId: computeWindowsMountId(localMountpoint, remotePath, info),
      liveInstanceId: undefined,
      windowsUncSource: remotePath,
      protocol: info.protocol,
      localMountpoint,
      remoteUri: null,
      remoteHost: info.remoteHost,
      remoteUser: info.remoteUser,
      remotePort: info.remotePort,
      remotePrefix: info.remotePrefix,
      mountRoot: info.homeSubpath ?? null,
      fsType: info.protocol === "sshfs" ? "sshfs-win" : "smb",
      requiresExplicitMapping: info.requiresExplicitMapping,
      supportsPosixCwd: true,
      note: info.note,
    });
  }
  return mounts;
}

/** Extracts lowercase `localMountpoint -> remoteUncPath` mappings from Windows SMB/PSDrive JSON and `net use` output. */
export function extractWindowsShareTargets(smbJson: string, netUseOutput: string): Map<string, string> {
  const out = new Map<string, string>();
  const trimmedJson = smbJson.trim();
  if (trimmedJson) {
    try {
      const parsed = JSON.parse(trimmedJson) as unknown;
      const items: SmbMappingRecord[] = Array.isArray(parsed)
        ? (parsed as SmbMappingRecord[])
        : parsed && typeof parsed === "object"
          ? [parsed as SmbMappingRecord]
          : [];
      for (const item of items) {
        const remotePath = typeof item.RemotePath === "string" ? item.RemotePath.trim() : "";
        const localPath = typeof item.LocalPath === "string" && item.LocalPath.trim() ? item.LocalPath.trim() : remotePath;
        if (!remotePath || !localPath) continue;
        const status = typeof item.Status === "string" ? item.Status.toLowerCase() : "ok";
        if (status === "unavailable" || status === "disconnected") continue;
        const mp = /^[a-zA-Z]:$/.test(localPath) ? `${localPath}\\` : localPath;
        out.set(mp.toLowerCase(), remotePath);
      }
    } catch {
      // Fall through to net use parsing
    }
  }
  for (const rawLine of netUseOutput.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const statusLead = /^(OK|确定|Disconnected|Unavailable|已断开|不可用)\s+(?:([A-Z]:)\s+)?(\\\\.*)$/i.exec(trimmed);
    const blankStatusLead = statusLead ? null : /^(?:([A-Z]:)\s+)?(\\\\.*)$/i.exec(trimmed);
    if (!statusLead && !blankStatusLead) continue;
    if (statusLead) {
      const st = statusLead[1].toLowerCase();
      if (st !== "ok" && st !== "确定") continue;
    }
    const driveRaw = statusLead ? statusLead[2] : blankStatusLead![1];
    const drive = driveRaw ? `${driveRaw}\\` : null;
    const remainder = statusLead ? statusLead[3] : blankStatusLead![2];
    const knownProviderMatch = KNOWN_WINDOWS_NETWORK_PROVIDER_RE.exec(remainder);
    const remotePath = knownProviderMatch
      ? knownProviderMatch[1]
      : remainder.split(/\s{2,}/).length === 1 &&
          !/\s+(Microsoft Windows Network|WinFsp(?:\.Np)?|Web Client Network)$/i.test(remainder)
        ? remainder
        : null;
    if (!remotePath || !/^\\\\[^\\]+\\[^\\]+/.test(remotePath)) continue;
    const mp = (drive ?? remotePath).toLowerCase();
    if (!out.has(mp)) out.set(mp, remotePath);
  }
  return out;
}

// ============================================================================
// SSH config & target hint parsers
// ============================================================================

export interface SshConfigAliasEntry {
  alias: string;
  hostName?: string;
  user?: string;
  port?: number;
}

/**
 * Pure parser for `~/.ssh/config` host blocks (best-effort, read-only, ignores wildcard patterns)
 * so SSHFS mounts using a Host alias (`devbox`) match Paseo SSH targets using IP/HostName (`192.168.1.50`)
 * and vice versa without manual pairing or configuration.
 */
export function parseSshConfigAliases(raw: string): SshConfigAliasEntry[] {
  const entries: SshConfigAliasEntry[] = [];
  let currentAliases: SshConfigAliasEntry[] = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    const match = /^([A-Za-z][A-Za-z0-9_-]*)(?:\s*=\s*|\s+)(.+)$/.exec(line);
    if (!match) continue;
    const key = match[1].toLowerCase();
    const val = match[2].trim();
    if (key === "host") {
      currentAliases = [];
      for (const token of val.split(/\s+/)) {
        const clean = token.trim();
        if (!clean || clean.includes("*") || clean.includes("?") || clean.startsWith("!")) continue;
        const entry: SshConfigAliasEntry = { alias: clean };
        entries.push(entry);
        currentAliases.push(entry);
      }
      continue;
    }
    if (currentAliases.length === 0) continue;
    if (key === "hostname") {
      for (const item of currentAliases) item.hostName = val;
    } else if (key === "user") {
      for (const item of currentAliases) item.user = val;
    } else if (key === "port") {
      const parsedPort = Number.parseInt(val, 10);
      if (Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535) {
        for (const item of currentAliases) item.port = parsedPort;
      }
    }
  }
  return entries;
}

/** Parses Paseo's `HostSummary.targetDescription` (e.g. `ssh://alice@192.168.1.50:2222 (daemon port 6767)`). */
export function parseSshTargetHint(hint?: string | null): {
  host: string;
  user?: string;
  port?: number;
} | null {
  if (!hint) return null;
  const trimmed = hint.trim();
  const m = /^ssh:\/\/(?:([^@\s/:]+)@)?(\[[^\]]+\]|[^:\s/]+)(?::(\d{1,5}))?/i.exec(trimmed);
  if (!m) return null;
  const user = m[1]?.trim() || undefined;
  const rawHost = m[2].startsWith("[") && m[2].endsWith("]") ? m[2].slice(1, -1) : m[2];
  if (!isSafeSshHost(rawHost)) return null;
  const port = m[3] ? Number.parseInt(m[3], 10) : undefined;
  return {
    host: rawHost,
    ...(user ? { user } : {}),
    ...(port && Number.isInteger(port) && port >= 1 && port <= 65535 ? { port } : {}),
  };
}

/** Expands lowercased hostnames / IPs bidirectionally through `~/.ssh/config` aliases. */
export function expandCandidateSshHosts(
  seeds: Array<string | null | undefined>,
  aliases: readonly SshConfigAliasEntry[],
): Set<string> {
  const candidateHosts = new Set<string>();
  for (const seed of seeds) {
    const clean = seed?.trim().toLowerCase();
    if (clean) candidateHosts.add(clean);
  }
  let expanded = true;
  while (expanded) {
    expanded = false;
    for (const entry of aliases) {
      const a = entry.alias.toLowerCase();
      const hn = entry.hostName?.toLowerCase();
      if (hn && candidateHosts.has(a) && !candidateHosts.has(hn)) {
        candidateHosts.add(hn);
        expanded = true;
      } else if (hn && candidateHosts.has(hn) && !candidateHosts.has(a)) {
        candidateHosts.add(a);
        expanded = true;
      }
    }
  }
  return candidateHosts;
}

/**
 * Selects a single compatible SSH endpoint record (user + port together, never splicing fields
 * from separate mounts/aliases) for zero-config SSH terminal fallback.
 * Precedence:
 *   1. Exact `~/.ssh/config` Host alias matching `sshHost` (overrides inferred mount defaults).
 *   2. Single unambiguous compatible live SSH mount record (or a single compatible `HostName` alias
 *      record that agrees with and strictly encompasses that mount's known fields).
 *   3. Single unambiguous compatible `HostName` alias record when no informative SSH mount exists.
 */
export function resolveFallbackSshEndpoint(input: {
  sshHost: string;
  hintUser?: string | null;
  hintPort?: number | null;
  sshAliases: readonly SshConfigAliasEntry[];
  compatibleMounts: ReadonlyArray<{ remoteUser: string | null; remotePort: number | null }>;
}): { user: string | null; port: number | null } {
  const explicitUser = input.hintUser?.trim() || null;
  const explicitPort =
    typeof input.hintPort === "number" &&
    Number.isInteger(input.hintPort) &&
    input.hintPort >= 1 &&
    input.hintPort <= 65535
      ? input.hintPort
      : null;
  if (explicitUser !== null && explicitPort !== null) {
    return { user: explicitUser, port: explicitPort };
  }

  const normalizePort = (p: number | null | undefined): number | null =>
    typeof p === "number" && Number.isInteger(p) && p >= 1 && p <= 65535 ? p : null;
  const normalizeUser = (u: string | null | undefined): string | null => u?.trim() || null;
  const isAliasCompatible = (user: string | null, port: number | null): boolean => {
    if (explicitUser !== null && user !== null && user !== explicitUser) return false;
    if (explicitPort !== null && port !== null && port !== explicitPort) return false;
    return true;
  };

  const lowerHost = input.sshHost.trim().toLowerCase();

  // 1. Exact Host alias takes strict precedence over inferred mount/HostName defaults (no splicing with mounts!).
  const exactAlias = input.sshAliases.find((e) => e.alias.toLowerCase() === lowerHost);
  if (exactAlias) {
    const aliasUser = normalizeUser(exactAlias.user);
    const aliasPort = normalizePort(exactAlias.port);
    if (!isAliasCompatible(aliasUser, aliasPort)) {
      return { user: explicitUser, port: explicitPort };
    }
    return {
      user: explicitUser ?? aliasUser,
      port: explicitPort ?? aliasPort,
    };
  }

  // Deduplicate compatible HostName alias records that supply at least one parameter.
  const hostNameRecords = new Map<string, { user: string | null; port: number | null }>();
  for (const e of input.sshAliases) {
    if (e.hostName?.toLowerCase() !== lowerHost) continue;
    const u = normalizeUser(e.user);
    const p = normalizePort(e.port);
    if (!isAliasCompatible(u, p)) continue;
    if (u === null && p === null) continue;
    hostNameRecords.set(`${u ?? ""}\0${p ?? ""}`, { user: u, port: p });
  }
  const uniqueHostNameRecord = hostNameRecords.size === 1 ? [...hostNameRecords.values()][0] : null;

  // 2. Compatible live SSH mount records evaluated as whole (user, port) endpoint tuples.
  const mountRecords = new Map<string, { user: string | null; port: number | null }>();
  for (const m of input.compatibleMounts) {
    const u = normalizeUser(m.remoteUser);
    const p = normalizePort(m.remotePort);
    if (explicitUser !== null && u !== explicitUser) continue;
    if (explicitPort !== null && p !== explicitPort) continue;
    if (u === null && p === null) continue;
    mountRecords.set(`${u ?? ""}\0${p ?? ""}`, { user: u, port: p });
  }
  if (mountRecords.size > 1) {
    // Multiple conflicting/partial mount records: never splice user from one with port from another!
    return { user: explicitUser, port: explicitPort };
  }
  if (mountRecords.size === 1) {
    const onlyMount = [...mountRecords.values()][0];
    // If a single compatible HostName alias record itself owns ALL known mount fields AND fills a missing field
    // (e.g. macOS SSHFS mount has user without port, while the HostName alias owns both user & port), use that ONE record!
    if (
      uniqueHostNameRecord &&
      (onlyMount.user === null || uniqueHostNameRecord.user === onlyMount.user) &&
      (onlyMount.port === null || uniqueHostNameRecord.port === onlyMount.port) &&
      ((onlyMount.user === null && uniqueHostNameRecord.user !== null) ||
        (onlyMount.port === null && uniqueHostNameRecord.port !== null))
    ) {
      return {
        user: explicitUser ?? uniqueHostNameRecord.user,
        port: explicitPort ?? uniqueHostNameRecord.port,
      };
    }
    return {
      user: explicitUser ?? onlyMount.user,
      port: explicitPort ?? onlyMount.port,
    };
  }

  // 3. Unique compatible HostName alias record when no informative live SSH mount exists.
  if (uniqueHostNameRecord) {
    return {
      user: explicitUser ?? uniqueHostNameRecord.user,
      port: explicitPort ?? uniqueHostNameRecord.port,
    };
  }

  return { user: explicitUser, port: explicitPort };
}

export interface MountPrefixInferenceContext {
  remotePath?: string | null;
  workspaceRootPath?: string | null;
  remoteHomePath?: string | null;
  sshUser?: string | null;
  remoteFlavor?: PlatformFlavor;
}

export interface InferredPrefixCandidate {
  remotePrefix: string;
  confidence: "exact" | "fallback";
}

function normPosixPath(raw: string): string {
  const cleaned = raw.trim().replaceAll("\\", "/").replace(/\/+/g, "/");
  const stripped = cleaned.replace(/\/+$/, "");
  return stripped.length > 0 ? stripped : "/";
}

function splitPosixSegments(raw: string): string[] {
  return normPosixPath(raw).split("/").filter(Boolean);
}

function joinPosixParts(base: string, extra: readonly string[]): string {
  const baseParts = splitPosixSegments(base);
  const combined = [...baseParts, ...extra.filter(Boolean)];
  return combined.length > 0 ? `/${combined.join("/")}` : "/";
}

function posixAncestorsOutermostFirst(pathStr: string): string[] {
  const segs = splitPosixSegments(pathStr);
  const out: string[] = [];
  for (let i = 1; i <= segs.length; i += 1) {
    out.push(`/${segs.slice(0, i).join("/")}`);
  }
  return out;
}

function posixPrefixEncloses(prefix: string, target: string): boolean {
  const p = normPosixPath(prefix);
  const t = normPosixPath(target);
  if (p === "/") return t.startsWith("/");
  return t === p || t.startsWith(`${p}/`);
}

/**
 * Infers remote filesystem prefix candidates for a discovered local mount:
 * - Preserves strict authoritative exports (`sshfs`, `sftp`, `nfs`) without over-matching sibling paths.
 * - Maps SMB share names (e.g. `\\192.168.137.12\victel` -> `/Users/victel`, or `\Downloads` -> `/Users/victel/Downloads`)
 *   and home-relative SSHFS-Win subpaths (`\\sshfs\alice@host\projects` -> `/home/alice/projects`)
 *   to exact remote POSIX paths automatically with zero manual user input!
 */
export function inferMountRemotePrefixes(
  mount: DiscoveredMount,
  ctx: MountPrefixInferenceContext,
): InferredPrefixCandidate[] {
  const flavor: PlatformFlavor = ctx.remoteFlavor ?? "posix";
  const refPath = ctx.workspaceRootPath?.trim() || ctx.remotePath?.trim() || null;

  const isLoopbackHost = Boolean(
    mount.remoteHost && /^(localhost|127\.0\.0\.1|::1)$/i.test(mount.remoteHost.trim()),
  );

  // Rule A: Authoritative non-SMB export (root-relative SSHFS / SFTP / non-loopback NFS)
  if (
    mount.protocol !== "smb" &&
    mount.remotePrefix &&
    isAbsolutePathForFlavor(mount.remotePrefix, flavor) &&
    (!mount.requiresExplicitMapping || (mount.protocol === "nfs" && !isLoopbackHost))
  ) {
    return [
      {
        remotePrefix: flavor === "posix" ? normPosixPath(mount.remotePrefix) : mount.remotePrefix.trim(),
        confidence: "exact",
      },
    ];
  }

  const byKey = new Map<string, InferredPrefixCandidate>();
  const add = (rawPrefix: string | null | undefined, confidence: "exact" | "fallback") => {
    const trimmed = rawPrefix?.trim();
    if (!trimmed || !isAbsolutePathForFlavor(trimmed, flavor)) return;
    const normalized = flavor === "posix" ? normPosixPath(trimmed) : trimmed;
    const existing = byKey.get(normalized);
    if (!existing || (existing.confidence === "fallback" && confidence === "exact")) {
      byKey.set(normalized, { remotePrefix: normalized, confidence });
    }
  };

  const homePath =
    ctx.remoteHomePath && isAbsolutePathForFlavor(ctx.remoteHomePath, flavor)
      ? flavor === "posix"
        ? normPosixPath(ctx.remoteHomePath)
        : ctx.remoteHomePath.trim()
      : null;

  if (mount.protocol === "smb" && flavor === "posix") {
    const shareParts = splitPosixSegments(mount.remotePrefix ?? "");
    const shareName = shareParts[0] ?? "";
    const subParts = shareParts.slice(1);

    // 1. Ancestor suffix match against workspaceRootPath and remotePath
    if (shareParts.length > 0) {
      for (const probeRef of [ctx.workspaceRootPath, ctx.remotePath]) {
        if (!probeRef || !isAbsolutePathForFlavor(probeRef, "posix")) continue;
        const ancestors = posixAncestorsOutermostFirst(probeRef);
        for (const anc of ancestors) {
          const ancParts = splitPosixSegments(anc);
          if (ancParts.length < shareParts.length) continue;
          const tail = ancParts.slice(ancParts.length - shareParts.length);
          const matchesTail = tail.every((seg, idx) => seg.toLowerCase() === shareParts[idx].toLowerCase());
          if (matchesTail) {
            add(anc, "exact");
          }
        }
      }
    }

    // 2. Home share match (macOS File Sharing & Samba [homes]: \\host\victel -> /Users/victel)
    if (homePath && shareName) {
      const homeParts = splitPosixSegments(homePath);
      const homeBase = homeParts[homeParts.length - 1] ?? "";
      const sshUser = ctx.sshUser?.trim() || mount.remoteUser?.trim() || "";
      if (
        (homeBase && shareName.toLowerCase() === homeBase.toLowerCase()) ||
        (sshUser && shareName.toLowerCase() === sshUser.toLowerCase())
      ) {
        add(joinPosixParts(homePath, subParts), "exact");
      }
    }

    // 3. macOS startup volume default SMB share name ("Macintosh HD")
    if (shareName.toLowerCase() === "macintosh hd") {
      add(joinPosixParts("/", subParts), "exact");
    }

    // 4. Fallbacks (verified against local mount before launch/materialization)
    add(mount.remotePrefix, "fallback");
    add(homePath, "fallback");
    if (refPath && isAbsolutePathForFlavor(refPath, "posix")) {
      const refNorm = normPosixPath(refPath);
      for (const anc of posixAncestorsOutermostFirst(refNorm)) {
        if (anc !== refNorm) add(anc, "fallback");
      }
      add(refNorm, "fallback");
    }
    add("/", "fallback");
  } else {
    // Rule C: Home-relative SSHFS / SFTP / Fuse-T or non-authoritative mount
    if (homePath && !mount.remotePrefix && flavor === "posix") {
      const homeSub =
        mount.mountRoot && mount.mountRoot !== "/" ? splitPosixSegments(mount.mountRoot) : [];
      add(joinPosixParts(homePath, homeSub), "exact");
    }
    add(mount.remotePrefix, "fallback");
    add(homePath, "fallback");
    if (flavor === "posix" && refPath && isAbsolutePathForFlavor(refPath, "posix")) {
      const refNorm = normPosixPath(refPath);
      for (const anc of posixAncestorsOutermostFirst(refNorm)) {
        if (anc !== refNorm) add(anc, "fallback");
      }
      add(refNorm, "fallback");
    }
    add(flavor === "posix" ? "/" : null, "fallback");
  }

  const list = [...byKey.values()];
  list.sort((a, b) => {
    if (a.confidence !== b.confidence) {
      return a.confidence === "exact" ? -1 : 1;
    }
    if (flavor === "posix" && refPath && isAbsolutePathForFlavor(refPath, "posix")) {
      const aEnc = posixPrefixEncloses(a.remotePrefix, refPath);
      const bEnc = posixPrefixEncloses(b.remotePrefix, refPath);
      if (aEnc !== bEnc) return aEnc ? -1 : 1;
    }
    if (a.confidence === "exact") {
      return b.remotePrefix.length - a.remotePrefix.length;
    }
    return 0;
  });
  return list;
}

/** Returns the single highest-confidence auto-inferred remote prefix for a mount, or null if ambiguous/unknown. */
export function inferBestRemotePrefixForMount(
  mount: DiscoveredMount,
  ctx: MountPrefixInferenceContext,
): string | null {
  const candidates = inferMountRemotePrefixes(mount, ctx);
  const exact = candidates.find((c) => c.confidence === "exact");
  return exact ? exact.remotePrefix : null;
}

export function isSshMountProtocol(protocol: DiscoveredMount["protocol"]): boolean {
  return protocol === "sshfs" || protocol === "sftp" || protocol === "fuse-t";
}

/**
 * Resolves the effective SSH destination port for a host/alias when an explicit port may be omitted.
 * Falls back to exact `~/.ssh/config` `Host` alias `Port` before defaulting to `22`.
 */
export function resolveEffectiveSshPortForHost(
  host: string | null | undefined,
  explicitPort: number | null | undefined,
  sshAliases: readonly SshConfigAliasEntry[] = [],
): number {
  if (typeof explicitPort === "number" && Number.isInteger(explicitPort) && explicitPort >= 1 && explicitPort <= 65535) {
    return explicitPort;
  }
  const lower = host?.trim().toLowerCase() ?? "";
  if (lower) {
    const exactAlias = sshAliases.find((a) => a.alias.toLowerCase() === lower);
    if (
      exactAlias &&
      typeof exactAlias.port === "number" &&
      Number.isInteger(exactAlias.port) &&
      exactAlias.port >= 1 &&
      exactAlias.port <= 65535
    ) {
      return exactAlias.port;
    }
  }
  return 22;
}

export interface ParsedSshTargetHint {
  host: string;
  user?: string | null;
  port?: number | null;
}

/**
 * Enforces SSH endpoint port compatibility for SSH-backed mounts (`sshfs`, `sftp`, `fuse-t`):
 * rejects BOTH explicit port mismatches (`2222` vs `2223`) AND default-22 vs explicit non-22
 * mismatches (`22`/omitted vs `2223`, or `2222` vs `22`/omitted). Non-SSH mounts (SMB/NFS)
 * do not run over SSH ports and are unaffected.
 */
export function isSshMountPortCompatible(
  mount: Pick<DiscoveredMount, "protocol" | "remoteHost" | "remotePort">,
  parsedHint: ParsedSshTargetHint | null | undefined,
  sshAliases: readonly SshConfigAliasEntry[] = [],
): boolean {
  if (!isSshMountProtocol(mount.protocol)) return true;
  if (!parsedHint) return true;
  const expectedPort = resolveEffectiveSshPortForHost(parsedHint.host, parsedHint.port, sshAliases);
  const mountPort = resolveEffectiveSshPortForHost(mount.remoteHost, mount.remotePort, sshAliases);
  return expectedPort === mountPort;
}

function normalizeRemotePrefixForCompare(raw: string, flavor: PlatformFlavor): string {
  const cleaned = raw.trim().replaceAll("\\", "/").replace(/\/+/g, "/");
  const stripped = cleaned.replace(/\/+$/, "");
  const normalized = stripped.length > 0 ? stripped : "/";
  return flavor === "win32" ? normalized.toLowerCase() : normalized;
}

/**
 * Validates that a saved automatic mapping's `mappedRemotePrefix` obeys the same export rules
 * as direct automatic resolution (`cand.confidence === "exact" || !liveMount.remotePrefix`).
 */
export function isAutoMappingExportCompatible(
  liveMount: DiscoveredMount,
  mappedRemotePrefix: string,
  ctx: MountPrefixInferenceContext,
): boolean {
  const flavor: PlatformFlavor = ctx.remoteFlavor ?? "posix";
  const targetNorm = normalizeRemotePrefixForCompare(mappedRemotePrefix, flavor);
  const inferred = inferMountRemotePrefixes(liveMount, {
    ...ctx,
    workspaceRootPath: ctx.workspaceRootPath ?? mappedRemotePrefix,
  });
  const exactCandidates = inferred.filter((c) => c.confidence === "exact");
  if (!liveMount.remotePrefix) {
    if (exactCandidates.length > 0) {
      return exactCandidates.some((c) => normalizeRemotePrefixForCompare(c.remotePrefix, flavor) === targetNorm);
    }
    return isAbsolutePathForFlavor(mappedRemotePrefix, flavor);
  }
  return exactCandidates.some((c) => normalizeRemotePrefixForCompare(c.remotePrefix, flavor) === targetNorm);
}
