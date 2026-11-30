/**
 * Zero-Local-Plugin SSH Desktop Bridge:
 * When FilePort is installed ONLY on a remote SSH host `R` (with NO FilePort plugin installed
 * on the user's local PC/Mac `L` and zero pairing), this module uses Paseo's public SDK
 * (`getPaseoClient(localServerId)`) to:
 * 1. Auto-detect the local desktop Paseo daemon `L` connected to `R` (and read its SSH target hint).
 * 2. Run ONE fast background read-only mount + `~/.ssh/config` probe on `L` when the explorer mounts
 *    (so right-clicking a file resolves in `0ms` in memory without probing on click!).
 * 3. Launch local Finder / File Explorer / Files / Default App / External Terminal / SSH Terminal
 *    on `L` in 1 single localhost WebSocket call using pure argv / Base64-encoded parameters
 *    (zero shell string interpolation of paths or hostnames!).
 */
import { getPaseoClient, type PluginHostSummary } from "@getpaseo/plugin/client";
import {
  decodeBase64,
  dirnameForFlavor,
  encodeBase64,
  isAbsolutePathForFlavor,
  isSafeSshHost,
  isSafeSshUser,
  isUnsafeWindowsNamespace,
  matchRemotePrefix,
  quotePosixSingleArg,
} from "../shared/frames";
import {
  expandCandidateSshHosts,
  inferMountRemotePrefixes,
  joinPathForFlavor,
  parseDarwinMountOutput,
  parseGioMountList,
  parseLinuxMountInfo,
  parseSshConfigAliases,
  parseSshTargetHint,
  parseWindowsNetUseOutput,
  parseWindowsSmbMappingsJson,
  sanitizeSftpUri,
  type SshConfigAliasEntry,
} from "../shared/mount-parsers";
import type {
  DesktopCandidate,
  DesktopExecuteResult,
  DiscoveredMount,
  HostCapabilities,
  HostOs,
  MountMapping,
  PlatformFlavor,
  RemoteShellFlavor,
} from "../shared/schemas";
import {
  clearClientMappingsStore,
  clearSuppressedAutoMountsForHost,
  detectClientWindowsLike,
  isAutoMountSuppressed,
  listDesktopHostBridges,
  readClientMappingsStore,
  readHostCapabilitiesMeta,
  removeClientMappingLocal,
  saveClientMappingLocal,
  type BrowserFileLike,
  type DesktopExecuteRequest,
  type DesktopInfoSnapshot,
  type DroppedUploadItem,
  type RegisteredDesktopHostBridge,
} from "./web";

const PROBE_TTL_MS = 45_000;
const PROBE_STALE_REFRESH_MS = 20_000;
const PROBE_POLL_INTERVAL_MS = 30;
const PROBE_TIMEOUT_MS = 2_000;
const PATH_VERIFY_POLL_MS = 20;
const PATH_VERIFY_TIMEOUT_MS = 900;
const HOST_CACHE_TTL_MS = 30_000;
const BRIDGE_WORKSPACE_TITLE = "FilePort Desktop Bridge";
const BRIDGE_WORKSPACE_IDEMPOTENCY_KEY = "file-port-desktop-bridge-v1";

interface ZeroInstallLocalState {
  localServerId: string;
  label: string;
  workspaceId: string;
  cwd: string;
  os: HostOs;
  pathFlavor: PlatformFlavor;
  homePath: string | null;
  connectedHosts: DesktopInfoSnapshot["connectedHosts"];
  mounts: DiscoveredMount[];
  sshAliases: SshConfigAliasEntry[];
  verifiedPrefixes: Set<string>;
  scannedAtMs: number;
  bridge: RegisteredDesktopHostBridge;
}

const stateByLocalServerId = new Map<string, ZeroInstallLocalState>();
const inFlightByRemoteHost = new Map<string, Promise<RegisteredDesktopHostBridge | null>>();
const nonMatchingHostCache = new Map<string, { connectedServerIds: Set<string>; atMs: number }>();

export function clearZeroInstallDesktopCache(): void {
  stateByLocalServerId.clear();
  inFlightByRemoteHost.clear();
  nonMatchingHostCache.clear();
  clearClientMappingsStore();
}

/** Encodes a PowerShell script as UTF-16LE Base64 for `-EncodedCommand` (zero quoting hazards). */
export function encodePowerShellEncodedCommand(script: string): string {
  const bytes = new Uint8Array(script.length * 2);
  for (let i = 0; i < script.length; i += 1) {
    const code = script.charCodeAt(i);
    bytes[i * 2] = code & 0xff;
    bytes[i * 2 + 1] = (code >>> 8) & 0xff;
  }
  return encodeBase64(bytes);
}

function encodeUtf8Base64(value: string): string {
  const bytes: number[] = [];
  for (let i = 0; i < value.length; i += 1) {
    let code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < value.length) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        i += 1;
      }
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
  return encodeBase64(new Uint8Array(bytes));
}

function decodeUtf8Bytes(bytes: Uint8Array): string {
  const TD = (globalThis as unknown as { TextDecoder?: new (label?: string) => { decode(input: Uint8Array): string } })
    .TextDecoder;
  if (typeof TD === "function") {
    return new TD("utf-8").decode(bytes);
  }
  let out = "";
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i++];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
    } else if ((b0 & 0xe0) === 0xc0 && i < bytes.length) {
      const b1 = bytes[i++];
      out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
    } else if ((b0 & 0xf0) === 0xe0 && i + 1 < bytes.length) {
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      out += String.fromCharCode(((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f));
    } else if ((b0 & 0xf8) === 0xf0 && i + 2 < bytes.length) {
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      const b3 = bytes[i++];
      const cp = (((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f)) - 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    } else {
      out += "\ufffd";
    }
  }
  return out;
}

function delayMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

function isWindowsPathString(candidate?: string | null): boolean {
  if (!candidate) return false;
  return /^[a-zA-Z]:\\|^\\\\/.test(candidate.trim());
}

function posixPathToFileUri(absPosixPath: string): string {
  const encoded = absPosixPath
    .split("/")
    .map((seg, idx) => (idx === 0 ? "" : encodeURIComponent(seg)))
    .join("/");
  return `file://${encoded.startsWith("/") ? encoded : `/${encoded}`}`;
}

function buildCapabilitiesFromState(state: Omit<ZeroInstallLocalState, "bridge">): HostCapabilities {
  const fileManagerLabel: HostCapabilities["fileManagerLabel"] =
    state.os === "darwin"
      ? "finder"
      : state.os === "win32"
        ? "explorer"
        : state.os === "linux"
          ? "files"
          : "folder";
  const availableTerminals =
    state.os === "darwin"
      ? ["Terminal", "iTerm"]
      : state.os === "win32"
        ? ["wt", "powershell"]
        : state.os === "linux"
          ? ["gnome-terminal", "konsole", "kitty", "alacritty", "wezterm", "x-terminal-emulator"]
          : [];
  return {
    hostInstanceId: `zero-install-${state.localServerId}`,
    os: state.os,
    pathFlavor: state.pathFlavor,
    hostname: state.label || state.localServerId,
    homePath: state.homePath,
    allowWiderRootGrants: true,
    supportsNativeDesktopOpen: true,
    desktopOpenUnavailableReason: null,
    availableTerminals,
    fileManagerLabel,
  };
}

function buildSshArgvClient(input: {
  host: string;
  user?: string | null;
  port?: number | null;
  remoteDir: string;
  remoteFlavor?: PlatformFlavor;
  remoteShellFlavor?: RemoteShellFlavor;
  sshBin?: string;
}): { argv: string[]; displayPreview: string } {
  if (!isSafeSshHost(input.host)) {
    throw new Error("Invalid SSH host for remote terminal launch");
  }
  if (input.user && !isSafeSshUser(input.user)) {
    throw new Error("Invalid SSH username for remote terminal launch");
  }
  const dest = input.user ? `${input.user}@${input.host}` : input.host;
  const argv = [input.sshBin ?? "ssh", "-t"];
  if (input.port && Number.isInteger(input.port) && input.port >= 1 && input.port <= 65535 && input.port !== 22) {
    argv.push("-p", String(input.port));
  }
  argv.push(dest);
  const flavor = input.remoteFlavor ?? "posix";
  const shellFlavor = input.remoteShellFlavor ?? (flavor === "posix" ? "posix" : "unknown");
  if (flavor === "posix" && shellFlavor === "posix") {
    argv.push(`cd ${quotePosixSingleArg(input.remoteDir)} && exec "$SHELL" -l`);
  }
  return { argv, displayPreview: argv.join(" ") };
}

async function resolveSilentWorkspace(
  api: ReturnType<typeof getPaseoClient>,
): Promise<{ workspaceId: string; cwd: string; isWinHost: boolean } | null> {
  let entries: Array<{
    id: string;
    name?: string;
    title?: string | null;
    workspaceDirectory?: string;
    projectRootPath?: string;
  }> = [];
  try {
    const listed = await api.workspaces.list({ includeBackground: true, page: { limit: 50 } });
    entries = listed.entries ?? [];
  } catch {
    try {
      const listed = await api.workspaces.list({ page: { limit: 50 } });
      entries = listed.entries ?? [];
    } catch {
      entries = [];
    }
  }

  const existingBridge = entries.find(
    (w) => (w.name === BRIDGE_WORKSPACE_TITLE || w.title === BRIDGE_WORKSPACE_TITLE) && (w.workspaceDirectory || w.projectRootPath),
  );
  if (existingBridge) {
    const cwd = existingBridge.workspaceDirectory ?? existingBridge.projectRootPath ?? "/tmp";
    return { workspaceId: existingBridge.id, cwd, isWinHost: isWindowsPathString(cwd) };
  }

  const sampleDir = entries.find((w) => w.workspaceDirectory || w.projectRootPath);
  const samplePath = sampleDir?.workspaceDirectory ?? sampleDir?.projectRootPath ?? null;
  const guessedWin = samplePath ? isWindowsPathString(samplePath) : detectClientWindowsLike();

  const tryPaths = guessedWin ? ["C:\\Windows", "/tmp"] : ["/tmp", "C:\\Windows"];
  for (const dirPath of tryPaths) {
    try {
      const created = await api.workspaces.create({
        background: true,
        title: BRIDGE_WORKSPACE_TITLE,
        idempotencyKey: BRIDGE_WORKSPACE_IDEMPOTENCY_KEY,
        source: { kind: "directory", path: dirPath },
      });
      const resolvedCwd = created.directory ?? dirPath;
      return { workspaceId: created.id, cwd: resolvedCwd, isWinHost: isWindowsPathString(resolvedCwd) };
    } catch {
      // Try fallback path or existing workspace below.
    }
  }

  if (sampleDir && samplePath) {
    return { workspaceId: sampleDir.id, cwd: samplePath, isWinHost: isWindowsPathString(samplePath) };
  }
  return null;
}

function extractSection(text: string, marker: string, nextMarkers: string[]): string {
  const startIdx = text.indexOf(marker);
  if (startIdx < 0) return "";
  const bodyStart = startIdx + marker.length;
  let bodyEnd = text.length;
  for (const next of nextMarkers) {
    const idx = text.indexOf(next, bodyStart);
    if (idx >= 0 && idx < bodyEnd) bodyEnd = idx;
  }
  return text.slice(bodyStart, bodyEnd).trim();
}

async function runLocalHostProbe(
  api: ReturnType<typeof getPaseoClient>,
  workspaceId: string,
  cwd: string,
  isWinHost: boolean,
): Promise<{
  os: HostOs;
  pathFlavor: PlatformFlavor;
  homePath: string | null;
  mounts: DiscoveredMount[];
  sshAliases: SshConfigAliasEntry[];
}> {
  const posixProbe =
    'uname -s; printf "HOME=%s\\n" "$HOME"; echo "===FP_MNT==="; ' +
    'if [ -r /proc/self/mountinfo ]; then cat /proc/self/mountinfo 2>/dev/null; else /sbin/mount 2>/dev/null || mount 2>/dev/null; fi; ' +
    'echo "===FP_GIO==="; if command -v gio >/dev/null 2>&1; then gio mount -li 2>/dev/null; fi; ' +
    'echo "===FP_GVFS==="; for d in /run/user/*/gvfs/sftp:* "$HOME/.gvfs"/sftp:*; do [ -d "$d" ] && printf "%s\\n" "$d"; done 2>/dev/null; ' +
    'echo "===FP_SSH==="; cat "$HOME/.ssh/config" 2>/dev/null; echo "===FP_END==="; sleep 2';

  const winProbe =
    'Write-Output "WIN32"; Write-Output ("HOME=" + $HOME); Write-Output "===FP_SMB==="; ' +
    "$items = @(); " +
    "try { $items += @(Get-SmbMapping | Select-Object LocalPath,RemotePath,Status) } catch {}; " +
    "try { $items += @(Get-PSDrive -PSProvider FileSystem | Where-Object { $_.DisplayRoot } | Select-Object @{N='LocalPath';E={$_.Name + ':'}},@{N='RemotePath';E={$_.DisplayRoot}},@{N='Status';E={'OK'}}) } catch {}; " +
    "if ($items.Count -gt 0) { $items | ConvertTo-Json -Compress }; " +
    'Write-Output "===FP_NET==="; try { & "$env:SystemRoot\\System32\\net.exe" use } catch {}; ' +
    'Write-Output "===FP_SSH==="; $p = Join-Path $HOME ".ssh\\config"; if (Test-Path -LiteralPath $p) { Get-Content -LiteralPath $p -Raw }; ' +
    'Write-Output "===FP_END==="; Start-Sleep -Seconds 2';

  const handle = await api.terminals.create({
    workspaceId,
    cwd,
    name: "FilePort Probe",
    command: isWinHost ? "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" : "/bin/sh",
    args: isWinHost ? ["-NoProfile", "-NonInteractive", "-Command", winProbe] : ["-c", posixProbe],
    size: { rows: 80, cols: 1000 },
  });

  let capturedText = "";
  try {
    const deadline = Date.now() + PROBE_TIMEOUT_MS;
    while (Date.now() < deadline) {
      const cap = await handle.capture({ stripAnsi: true }).catch(() => null);
      if (cap && Array.isArray(cap.lines) && cap.lines.length > 0) {
        capturedText = cap.lines.join("\n");
        if (capturedText.includes("===FP_END===")) {
          break;
        }
      }
      await delayMs(PROBE_POLL_INTERVAL_MS);
    }
  } finally {
    void handle.kill().catch(() => {});
  }

  const normalized = capturedText.replace(/\r\n/g, "\n");
  const homeMatch = /^HOME=(.+)$/m.exec(normalized);
  const homePath = homeMatch ? homeMatch[1].trim() || null : null;

  if (isWinHost || /^\s*WIN32\b/m.test(normalized)) {
    const smbJson = extractSection(normalized, "===FP_SMB===", ["===FP_NET===", "===FP_SSH===", "===FP_END==="]);
    const netUse = extractSection(normalized, "===FP_NET===", ["===FP_SSH===", "===FP_END==="]);
    const sshRaw = extractSection(normalized, "===FP_SSH===", ["===FP_END==="]);

    const merged = new Map<string, DiscoveredMount>();
    for (const m of parseWindowsSmbMappingsJson(smbJson)) {
      if (m.localMountpoint) merged.set(m.localMountpoint.toLowerCase(), m);
    }
    for (const m of parseWindowsNetUseOutput(netUse)) {
      if (m.localMountpoint && !merged.has(m.localMountpoint.toLowerCase())) {
        merged.set(m.localMountpoint.toLowerCase(), m);
      }
    }
    return {
      os: "win32",
      pathFlavor: "win32",
      homePath,
      mounts: [...merged.values()],
      sshAliases: parseSshConfigAliases(sshRaw),
    };
  }

  const head = normalized.slice(0, Math.max(0, normalized.indexOf("===FP_MNT===")));
  const os: HostOs = /darwin/i.test(head) ? "darwin" : /linux/i.test(head) ? "linux" : "other";
  const mntRaw = extractSection(normalized, "===FP_MNT===", ["===FP_GIO===", "===FP_GVFS===", "===FP_SSH===", "===FP_END==="]);
  const gioRaw = extractSection(normalized, "===FP_GIO===", ["===FP_GVFS===", "===FP_SSH===", "===FP_END==="]);
  const gvfsRaw = extractSection(normalized, "===FP_GVFS===", ["===FP_SSH===", "===FP_END==="]);
  const sshRaw = extractSection(normalized, "===FP_SSH===", ["===FP_END==="]);

  const mounts: DiscoveredMount[] = [];
  if (os === "darwin") {
    mounts.push(...parseDarwinMountOutput(mntRaw));
  } else if (os === "linux") {
    mounts.push(...parseLinuxMountInfo(mntRaw));
    const gvfsDirs = gvfsRaw
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l.startsWith("/"));
    if (gioRaw) {
      mounts.push(
        ...parseGioMountList(gioRaw, (hints) => {
          const attrs = [`host=${hints.host}`];
          if (hints.port) attrs.push(`port=${hints.port}`);
          if (hints.user) attrs.push(`user=${hints.user}`);
          const suffix = `/sftp:${attrs.join(",")}`;
          return gvfsDirs.find((dir) => dir.endsWith(suffix)) ?? null;
        }),
      );
    }
  }

  return {
    os,
    pathFlavor: "posix",
    homePath,
    mounts,
    sshAliases: parseSshConfigAliases(sshRaw),
  };
}

function buildWindowsPowerShellLaunchTerminal(localDir: string, preferredTerminalId?: string): string {
  const dirB64 = encodeUtf8Base64(localDir);
  const preferPs = preferredTerminalId === "powershell" ? "$true" : "$false";
  return [
    `$d = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${dirB64}'));`,
    `$preferPs = ${preferPs};`,
    "if (-not $preferPs -and (Get-Command wt.exe -ErrorAction SilentlyContinue)) {",
    "  Start-Process -FilePath 'wt.exe' -ArgumentList @('new-tab', '-d', $d);",
    "} else {",
    "  Start-Process -FilePath 'powershell.exe' -WorkingDirectory $d -ArgumentList @('-NoExit');",
    "}",
  ].join(" ");
}

function buildWindowsPowerShellLaunchSsh(argv: string[]): string {
  const argsJsonB64 = encodeUtf8Base64(JSON.stringify(argv.slice(1)));
  return [
    `$a = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${argsJsonB64}')) | ConvertFrom-Json;`,
    "$ssh = (Get-Command ssh.exe -ErrorAction SilentlyContinue).Source;",
    "if (-not $ssh) { $ssh = Join-Path $env:SystemRoot 'System32\\OpenSSH\\ssh.exe'; }",
    "if (Get-Command wt.exe -ErrorAction SilentlyContinue) {",
    "  $wtArgs = @('new-tab', '--', $ssh) + ($a | ForEach-Object { $_.Replace(';', '\\;') });",
    "  Start-Process -FilePath 'wt.exe' -ArgumentList $wtArgs;",
    "} else {",
    "  Start-Process -FilePath $ssh -ArgumentList $a;",
    "}",
  ].join(" ");
}

const LINUX_REVEAL_SCRIPT =
  'if command -v gdbus >/dev/null 2>&1; then ' +
  'gdbus call --session --dest org.freedesktop.FileManager1 --object-path /org/freedesktop/FileManager1 ' +
  '--method org.freedesktop.FileManager1.ShowItems "$1" "" >/dev/null 2>&1 && exit 0; fi; ' +
  'if [ -n "$2" ] && command -v xdg-open >/dev/null 2>&1; then nohup xdg-open "$2" >/dev/null 2>&1 </dev/null & fi';

const LINUX_OPEN_DEFAULT_SCRIPT =
  'if command -v xdg-open >/dev/null 2>&1; then nohup xdg-open "$1" >/dev/null 2>&1 </dev/null & ' +
  'elif command -v gio >/dev/null 2>&1; then nohup gio open "$1" >/dev/null 2>&1 </dev/null & ' +
  'else exit 1; fi';

const LINUX_NATIVE_TERM_SCRIPT =
  'for t in gnome-terminal konsole kitty alacritty wezterm x-terminal-emulator; do ' +
  'if command -v "$t" >/dev/null 2>&1; then case "$t" in ' +
  'gnome-terminal) nohup gnome-terminal --working-directory="$1" >/dev/null 2>&1 </dev/null & ;; ' +
  'konsole) nohup konsole --workdir "$1" >/dev/null 2>&1 </dev/null & ;; ' +
  'kitty) nohup kitty --directory "$1" >/dev/null 2>&1 </dev/null & ;; ' +
  'alacritty) nohup alacritty --working-directory="$1" >/dev/null 2>&1 </dev/null & ;; ' +
  'wezterm) nohup wezterm start --cwd "$1" >/dev/null 2>&1 </dev/null & ;; ' +
  '*) nohup "$t" --working-directory="$1" >/dev/null 2>&1 </dev/null & ;; ' +
  'esac; exit 0; fi; done; exit 1';

const LINUX_SSH_TERM_SCRIPT =
  'for t in gnome-terminal konsole kitty alacritty wezterm x-terminal-emulator; do ' +
  'if command -v "$t" >/dev/null 2>&1; then case "$t" in ' +
  'gnome-terminal) nohup gnome-terminal -- "$@" >/dev/null 2>&1 </dev/null & ;; ' +
  'konsole) nohup konsole -e "$@" >/dev/null 2>&1 </dev/null & ;; ' +
  'kitty) nohup kitty "$@" >/dev/null 2>&1 </dev/null & ;; ' +
  'alacritty) nohup alacritty -e "$@" >/dev/null 2>&1 </dev/null & ;; ' +
  'wezterm) nohup wezterm start -- "$@" >/dev/null 2>&1 </dev/null & ;; ' +
  '*) nohup "$t" -e "$@" >/dev/null 2>&1 </dev/null & ;; ' +
  'esac; exit 0; fi; done; exit 1';

async function spawnOnLocalDaemon(
  api: ReturnType<typeof getPaseoClient>,
  state: ZeroInstallLocalState,
  spec: {
    action: DesktopExecuteRequest["action"];
    localPath: string | null;
    remoteUri: string | null;
    isDirectory: boolean;
    terminalId?: string;
    sshTarget?: {
      host: string;
      user?: string | null;
      port?: number | null;
      remoteDir: string;
      remoteFlavor: PlatformFlavor;
      remoteShellFlavor: RemoteShellFlavor;
    };
  },
): Promise<{ targetLabel: string; detail: string }> {
  if (spec.action === "open-ssh-terminal" && spec.sshTarget) {
    const built = buildSshArgvClient({
      host: spec.sshTarget.host,
      user: spec.sshTarget.user,
      port: spec.sshTarget.port,
      remoteDir: spec.sshTarget.remoteDir,
      remoteFlavor: spec.sshTarget.remoteFlavor,
      remoteShellFlavor: spec.sshTarget.remoteShellFlavor,
      sshBin: state.os === "darwin" ? "/usr/bin/ssh" : "ssh",
    });

    if (state.os === "darwin") {
      const app = spec.terminalId === "iTerm" ? "iTerm" : "Terminal";
      const script =
        app === "iTerm"
          ? 'on run argv\nset cmd to item 1 of argv\ntell application "iTerm" to create window with default profile command cmd\nend run'
          : 'on run argv\nset cmd to item 1 of argv\ntell application "Terminal"\nactivate\ndo script cmd\nend tell\nend run';
      const cmdLine = built.argv.map((tok) => quotePosixSingleArg(tok)).join(" ");
      await api.terminals.create({
        workspaceId: state.workspaceId,
        cwd: state.cwd,
        name: "FilePort SSH",
        command: "/usr/bin/osascript",
        args: ["-e", script, cmdLine],
      });
      return { targetLabel: `${app} (SSH)`, detail: built.displayPreview };
    }

    if (state.os === "win32") {
      const encoded = encodePowerShellEncodedCommand(buildWindowsPowerShellLaunchSsh(built.argv));
      await api.terminals.create({
        workspaceId: state.workspaceId,
        cwd: state.cwd,
        name: "FilePort SSH",
        command: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
      });
      return { targetLabel: "Windows Terminal (SSH)", detail: built.displayPreview };
    }

    await api.terminals.create({
      workspaceId: state.workspaceId,
      cwd: state.cwd,
      name: "FilePort SSH",
      command: "/bin/sh",
      args: ["-c", LINUX_SSH_TERM_SCRIPT, "fp", ...built.argv],
    });
    return { targetLabel: "Terminal (SSH)", detail: built.displayPreview };
  }

  if (state.os === "win32") {
    if (!spec.localPath || isUnsafeWindowsNamespace(spec.localPath)) {
      throw new Error("Unsafe or missing Windows target path");
    }
    const winPath = spec.localPath.replaceAll("/", "\\");
    if (spec.action === "reveal" || spec.action === "open-containing-folder") {
      await api.terminals.create({
        workspaceId: state.workspaceId,
        cwd: state.cwd,
        name: "FilePort Reveal",
        command: "C:\\Windows\\explorer.exe",
        args: spec.isDirectory ? [winPath] : [`/select,${winPath}`],
      });
      return { targetLabel: "File Explorer", detail: winPath };
    }
    if (spec.action === "open-default") {
      await api.terminals.create({
        workspaceId: state.workspaceId,
        cwd: state.cwd,
        name: "FilePort Open",
        command: "C:\\Windows\\explorer.exe",
        args: [winPath],
      });
      return { targetLabel: "Default App", detail: winPath };
    }
    const winDir = spec.isDirectory ? winPath : dirnameForFlavor(winPath, "win32");
    const encoded = encodePowerShellEncodedCommand(buildWindowsPowerShellLaunchTerminal(winDir, spec.terminalId));
    await api.terminals.create({
      workspaceId: state.workspaceId,
      cwd: state.cwd,
      name: "FilePort Terminal",
      command: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
    });
    return { targetLabel: "Windows Terminal", detail: winDir };
  }

  if (state.os === "darwin") {
    if (!spec.localPath) throw new Error("Missing macOS target path");
    if (spec.action === "reveal" || spec.action === "open-containing-folder") {
      await api.terminals.create({
        workspaceId: state.workspaceId,
        cwd: state.cwd,
        name: "FilePort Reveal",
        command: "/usr/bin/open",
        args: ["-R", spec.localPath],
      });
      return { targetLabel: "Finder", detail: spec.localPath };
    }
    if (spec.action === "open-default") {
      await api.terminals.create({
        workspaceId: state.workspaceId,
        cwd: state.cwd,
        name: "FilePort Open",
        command: "/usr/bin/open",
        args: ["--", spec.localPath],
      });
      return { targetLabel: "Default App", detail: spec.localPath };
    }
    const macDir = spec.isDirectory ? spec.localPath : dirnameForFlavor(spec.localPath, "posix");
    const app = spec.terminalId === "iTerm" ? "iTerm" : "Terminal";
    await api.terminals.create({
      workspaceId: state.workspaceId,
      cwd: state.cwd,
      name: "FilePort Terminal",
      command: "/usr/bin/open",
      args: ["-a", app, macDir],
    });
    return { targetLabel: app, detail: macDir };
  }

  // Linux desktop
  if (spec.action === "reveal" || spec.action === "open-containing-folder") {
    const uri = spec.remoteUri
      ? sanitizeSftpUri(spec.remoteUri)
      : spec.localPath
        ? posixPathToFileUri(spec.localPath)
        : null;
    if (!uri) throw new Error("Missing Linux target path or SFTP URI");
    const containingDir = spec.localPath
      ? spec.isDirectory
        ? spec.localPath
        : dirnameForFlavor(spec.localPath, "posix")
      : "";
    await api.terminals.create({
      workspaceId: state.workspaceId,
      cwd: state.cwd,
      name: "FilePort Reveal",
      command: "/bin/sh",
      args: ["-c", LINUX_REVEAL_SCRIPT, "fp", `[${JSON.stringify(uri)}]`, containingDir],
    });
    return { targetLabel: "Files", detail: spec.localPath ?? uri };
  }

  if (!spec.localPath) throw new Error("Missing local Linux target path");
  if (spec.action === "open-default") {
    await api.terminals.create({
      workspaceId: state.workspaceId,
      cwd: state.cwd,
      name: "FilePort Open",
      command: "/bin/sh",
      args: ["-c", LINUX_OPEN_DEFAULT_SCRIPT, "fp", spec.localPath],
    });
    return { targetLabel: "Default App", detail: spec.localPath };
  }
  const linuxDir = spec.isDirectory ? spec.localPath : dirnameForFlavor(spec.localPath, "posix");
  await api.terminals.create({
    workspaceId: state.workspaceId,
    cwd: state.cwd,
    name: "FilePort Terminal",
    command: "/bin/sh",
    args: ["-c", LINUX_NATIVE_TERM_SCRIPT, "fp", linuxDir],
  });
  return { targetLabel: "Terminal", detail: linuxDir };
}

async function verifyLocalPrefixOnDaemon(
  api: ReturnType<typeof getPaseoClient>,
  state: ZeroInstallLocalState,
  localPrefix: string,
): Promise<"ok" | "missing" | "unknown"> {
  let command: string;
  let args: string[];
  if (state.os === "win32") {
    const pathB64 = encodeUtf8Base64(localPrefix.replaceAll("/", "\\"));
    const script =
      `$p = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${pathB64}')); ` +
      "if (Test-Path -LiteralPath $p) { Write-Output '===FP_PATH_OK===' } else { Write-Output '===FP_PATH_MISSING===' }; " +
      "Start-Sleep -Milliseconds 400";
    command = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    args = ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShellEncodedCommand(script)];
  } else {
    command = "/bin/sh";
    args = [
      "-c",
      '[ -e "$1" ] && echo "===FP_PATH_OK===" || echo "===FP_PATH_MISSING==="; sleep 1',
      "fp",
      localPrefix,
    ];
  }

  let handle: Awaited<ReturnType<typeof api.terminals.create>>;
  try {
    handle = await api.terminals.create({
      workspaceId: state.workspaceId,
      cwd: state.cwd,
      name: "FilePort Verify",
      command,
      args,
      size: { rows: 16, cols: 240 },
    });
  } catch {
    return "unknown";
  }

  try {
    const deadline = Date.now() + PATH_VERIFY_TIMEOUT_MS;
    while (Date.now() < deadline) {
      const cap = await handle.capture({ stripAnsi: true }).catch(() => null);
      if (cap && Array.isArray(cap.lines) && cap.lines.length > 0) {
        const joined = cap.lines.join("\n");
        if (joined.includes("===FP_PATH_MISSING===")) return "missing";
        if (joined.includes("===FP_PATH_OK===")) return "ok";
      }
      await delayMs(PATH_VERIFY_POLL_MS);
    }
    return "unknown";
  } finally {
    void handle.kill().catch(() => {});
  }
}

function createZeroInstallBridge(
  state: Omit<ZeroInstallLocalState, "bridge">,
  refreshProbe: () => Promise<void>,
): ZeroInstallLocalState {
  const fullState = state as ZeroInstallLocalState;

  const buildSnapshot = (): DesktopInfoSnapshot => ({
    capabilities: buildCapabilitiesFromState(fullState),
    selfServerId: fullState.localServerId,
    connectedHosts: fullState.connectedHosts,
  });

  const resolveCandidatesSync = (req: DesktopExecuteRequest): {
    status: "matched" | "ambiguous" | "unbound" | "unavailable";
    localPath: string | null;
    remoteUri: string | null;
    matchedMapping?: MountMapping;
    sshTarget?: {
      host: string;
      user?: string | null;
      port?: number | null;
      remoteDir: string;
      remoteFlavor: PlatformFlavor;
      remoteShellFlavor: RemoteShellFlavor;
    };
    candidates: DesktopCandidate[];
    reason: string | null;
  } => {
    const remoteFlavor: PlatformFlavor = req.remoteFlavor ?? "posix";
    const remoteHostId = req.remoteHostId ?? "";
    const remotePath = req.remotePath ?? "";
    if (!remoteHostId || !remotePath || !isAbsolutePathForFlavor(remotePath, remoteFlavor)) {
      return {
        status: "unavailable",
        localPath: null,
        remoteUri: null,
        candidates: [],
        reason: "Remote host ID and valid absolute target path are required",
      };
    }

    const hostEntry = fullState.connectedHosts.find((h) => h.serverId === remoteHostId);
    const parsedHint = parseSshTargetHint(req.sshTargetHint ?? hostEntry?.targetDescription);
    const candidateHosts = expandCandidateSshHosts(
      [req.remoteHostName, parsedHint?.host],
      fullState.sshAliases,
    );

    // 1. Check client-saved custom mappings (`local-mappings:v1`) first (0ms in-memory).
    const mappings = readClientMappingsStore().mappings.filter(
      (m) => m.enabled && m.remoteHostId === remoteHostId,
    );
    const matchedMappings: Array<{ mapping: MountMapping; localPath: string; depth: number }> = [];
    for (const mapping of mappings) {
      if (req.preferredMappingId && mapping.id !== req.preferredMappingId) continue;
      const m = matchRemotePrefix(mapping.remotePrefix, remotePath, remoteFlavor, fullState.pathFlavor);
      if (!m.matched) continue;
      matchedMappings.push({
        mapping,
        localPath: joinPathForFlavor(mapping.localPrefix, m.relativeSegments, fullState.pathFlavor),
        depth: m.prefixDepth,
      });
    }

    if (matchedMappings.length > 0) {
      matchedMappings.sort((a, b) => b.depth - a.depth);
      const topDepth = matchedMappings[0].depth;
      const tied = matchedMappings.filter((item) => item.depth === topDepth);
      const toCandidates = (): DesktopCandidate[] =>
        tied.map((item) => ({
          source: "mapping",
          label: `${item.mapping.remoteHostLabel} (${item.mapping.localPrefix})`,
          localPath: item.localPath,
          protocol: item.mapping.protocol,
          mappingId: item.mapping.id,
        }));

      if (tied.length > 1 && !req.preferredLocalPath) {
        return {
          status: "ambiguous",
          localPath: null,
          remoteUri: null,
          candidates: toCandidates(),
          reason: "Multiple local mount mappings match this remote path; choose one",
        };
      }
      const chosen = req.preferredLocalPath
        ? tied.find((t) => t.localPath === req.preferredLocalPath)
        : tied[0];
      if (!chosen) {
        return {
          status: "ambiguous",
          localPath: null,
          remoteUri: null,
          candidates: toCandidates(),
          reason: "Selected mount candidate is no longer available",
        };
      }
      if (req.action === "open-ssh-terminal" && chosen.mapping.sshHost && isSafeSshHost(chosen.mapping.sshHost)) {
        const remoteDir =
          req.remoteParentDir && isAbsolutePathForFlavor(req.remoteParentDir, remoteFlavor)
            ? req.remoteParentDir
            : remotePath;
        return {
          status: "matched",
          localPath: null,
          remoteUri: null,
          sshTarget: {
            host: chosen.mapping.sshHost,
            user: chosen.mapping.sshUser,
            port: chosen.mapping.sshPort,
            remoteDir,
            remoteFlavor,
            remoteShellFlavor: chosen.mapping.remoteShellFlavor ?? "posix",
          },
          candidates: [],
          reason: null,
        };
      }
      return {
        status: "matched",
        localPath: chosen.localPath,
        remoteUri: null,
        matchedMapping: chosen.mapping,
        candidates: [],
        reason: null,
      };
    }

    // 2. Direct SSH terminal fallback (works even without any local SSHFS mount!).
    if (req.action === "open-ssh-terminal") {
      const matchingMount = fullState.mounts.find(
        (m) =>
          (m.protocol === "sshfs" || m.protocol === "sftp" || m.protocol === "fuse-t") &&
          m.remoteHost &&
          candidateHosts.has(m.remoteHost.toLowerCase()),
      );
      const sshHost =
        parsedHint?.host ??
        matchingMount?.remoteHost ??
        (req.remoteHostName && isSafeSshHost(req.remoteHostName) ? req.remoteHostName : null);
      if (sshHost && isSafeSshHost(sshHost)) {
        const aliasMeta = fullState.sshAliases.find(
          (e) =>
            e.alias.toLowerCase() === sshHost.toLowerCase() ||
            e.hostName?.toLowerCase() === sshHost.toLowerCase(),
        );
        const remoteDir =
          req.remoteParentDir && isAbsolutePathForFlavor(req.remoteParentDir, remoteFlavor)
            ? req.remoteParentDir
            : remotePath;
        return {
          status: "matched",
          localPath: null,
          remoteUri: null,
          sshTarget: {
            host: sshHost,
            user: parsedHint?.user ?? matchingMount?.remoteUser ?? aliasMeta?.user ?? null,
            port: parsedHint?.port ?? matchingMount?.remotePort ?? aliasMeta?.port ?? null,
            remoteDir,
            remoteFlavor,
            remoteShellFlavor: req.remoteShellFlavor ?? (remoteFlavor === "posix" ? "posix" : "unknown"),
          },
          candidates: [],
          reason: null,
        };
      }
      return {
        status: "unbound",
        localPath: null,
        remoteUri: null,
        candidates: [],
        reason: "No SSH host target found for this remote workspace",
      };
    }

    // 3. Zero-config automatic mount matching against pre-warmed local mounts.
    const autoMatches: Array<{
      candidate: DesktopCandidate;
      localPath: string | null;
      remoteUri: string | null;
      supportsPosixCwd: boolean;
      depth: number;
    }> = [];

    if (candidateHosts.size > 0) {
      for (const mount of fullState.mounts) {
        if (!mount.remoteHost || !candidateHosts.has(mount.remoteHost.toLowerCase())) continue;
        const inferred = inferMountRemotePrefixes(mount, {
          remotePath,
          remoteHomePath: req.remoteHomePath,
          sshUser: parsedHint?.user ?? mount.remoteUser,
          remoteFlavor,
        });
        const prefixesToTry = inferred.filter(
          (cand) => cand.confidence === "exact" || !mount.remotePrefix,
        );
        for (const cand of prefixesToTry) {
          const m = matchRemotePrefix(cand.remotePrefix, remotePath, remoteFlavor, fullState.pathFlavor);
          if (!m.matched) continue;
          if (mount.localMountpoint) {
            const localPath = joinPathForFlavor(mount.localMountpoint, m.relativeSegments, fullState.pathFlavor);
            autoMatches.push({
              candidate: {
                source: "auto-mount",
                label: `${mount.protocol.toUpperCase()} · ${mount.remoteUser ? `${mount.remoteUser}@` : ""}${mount.localMountpoint}`,
                localPath,
                protocol: mount.protocol,
                mappingId: null,
              },
              localPath,
              remoteUri: null,
              supportsPosixCwd: mount.supportsPosixCwd,
              depth: m.prefixDepth,
            });
            break;
          } else if (mount.remoteUri) {
            const baseClean = sanitizeSftpUri(mount.remoteUri);
            if (!baseClean) continue;
            const tail = m.relativeSegments.map(encodeURIComponent).join("/");
            const uriTarget = tail ? `${baseClean.replace(/\/+$/, "")}/${tail}` : baseClean;
            autoMatches.push({
              candidate: {
                source: "auto-mount",
                label: `${mount.protocol.toUpperCase()} · ${baseClean}`,
                localPath: uriTarget,
                protocol: mount.protocol,
                mappingId: null,
              },
              localPath: null,
              remoteUri: uriTarget,
              supportsPosixCwd: false,
              depth: m.prefixDepth,
            });
            break;
          }
        }
      }
    }

    if (autoMatches.length === 0) {
      return {
        status: "unbound",
        localPath: null,
        remoteUri: null,
        candidates: [],
        reason: "No active local mount matched this remote path. Mount via SSHFS/SMB/NFS or bind a local folder.",
      };
    }

    autoMatches.sort((a, b) => b.depth - a.depth);
    if (autoMatches.length > 1 && !req.preferredLocalPath) {
      return {
        status: "ambiguous",
        localPath: null,
        remoteUri: null,
        candidates: autoMatches.map((a) => a.candidate),
        reason: "Multiple local mounts match this remote path; select one",
      };
    }
    const chosen = req.preferredLocalPath
      ? autoMatches.find((a) => a.candidate.localPath === req.preferredLocalPath)
      : autoMatches[0];
    if (!chosen) {
      return {
        status: "ambiguous",
        localPath: null,
        remoteUri: null,
        candidates: autoMatches.map((a) => a.candidate),
        reason: "Selected local mount candidate is no longer available",
      };
    }
    if ((req.action === "open-native-terminal" || req.action === "open-default") && !chosen.localPath) {
      return {
        status: "unavailable",
        localPath: null,
        remoteUri: chosen.remoteUri,
        candidates: [chosen.candidate],
        reason: "GVFS URI mount supports file-manager reveal but not direct local filesystem launch",
      };
    }
    return {
      status: "matched",
      localPath: chosen.localPath,
      remoteUri: chosen.remoteUri,
      candidates: [],
      reason: null,
    };
  };

  const bridge: RegisteredDesktopHostBridge = {
    key: `zero-install:${fullState.localServerId}`,
    hostId: fullState.localServerId,
    label: fullState.label,
    cachedInfo: buildSnapshot(),
    async refreshInfo(): Promise<DesktopInfoSnapshot | null> {
      const api = getPaseoClient(fullState.localServerId);
      const dir = await api.hosts.list().catch(() => null);
      if (dir) {
        fullState.connectedHosts = dir.hosts
          .filter((h): h is typeof h & { serverId: string } => typeof h.serverId === "string" && h.serverId.length > 0)
          .map((h) => ({ serverId: h.serverId, label: h.label, targetDescription: h.targetDescription }));
      }
      bridge.cachedInfo = buildSnapshot();
      return bridge.cachedInfo;
    },
    async discoverMounts(forceRefresh = false) {
      if (forceRefresh || Date.now() - fullState.scannedAtMs >= PROBE_TTL_MS) {
        await refreshProbe();
      } else if (Date.now() - fullState.scannedAtMs >= PROBE_STALE_REFRESH_MS) {
        void refreshProbe().catch(() => {});
      }
      bridge.cachedInfo = buildSnapshot();
      return {
        mounts: fullState.mounts,
        scannedAt: new Date(fullState.scannedAtMs).toISOString(),
        capabilities: buildCapabilitiesFromState(fullState),
      };
    },
    async listMappings() {
      const store = readClientMappingsStore();
      return { revision: store.revision, mappings: store.mappings };
    },
    async saveMapping(expectedRevision, mapping) {
      const res = saveClientMappingLocal(expectedRevision, mapping, true);
      if (res.status === "saved") {
        fullState.verifiedPrefixes.clear();
      }
      return res;
    },
    async removeMapping(expectedRevision, mappingId) {
      const res = removeClientMappingLocal(expectedRevision, mappingId);
      if (res.status === "saved") {
        fullState.verifiedPrefixes.clear();
      }
      return res;
    },
    async executeDesktop(req: DesktopExecuteRequest): Promise<DesktopExecuteResult> {
      let resolved = resolveCandidatesSync(req);
      // If cached mounts yielded unbound and the probe is >2s old, refresh once so newly mounted shares work immediately.
      if (resolved.status === "unbound" && Date.now() - fullState.scannedAtMs > 2_000) {
        await refreshProbe().catch(() => {});
        resolved = resolveCandidatesSync(req);
      } else if (Date.now() - fullState.scannedAtMs >= PROBE_STALE_REFRESH_MS) {
        void refreshProbe().catch(() => {});
      }

      if (resolved.status !== "matched") {
        return {
          status: resolved.status,
          effectiveAction: null,
          targetLabel: null,
          resolvedLocalPath: resolved.localPath ?? resolved.remoteUri,
          detail: null,
          reason: resolved.reason,
          candidates: resolved.candidates,
        };
      }

      const api = getPaseoClient(fullState.localServerId);
      if (
        resolved.matchedMapping &&
        resolved.localPath &&
        !fullState.verifiedPrefixes.has(resolved.matchedMapping.localPrefix)
      ) {
        const verdict = await verifyLocalPrefixOnDaemon(api, fullState, resolved.matchedMapping.localPrefix);
        if (verdict === "missing") {
          return {
            status: "mount_offline",
            effectiveAction: null,
            targetLabel: null,
            resolvedLocalPath: resolved.localPath,
            detail: null,
            reason: resolved.matchedMapping.localPrefix,
            candidates: [],
          };
        }
        if (verdict === "ok") {
          fullState.verifiedPrefixes.add(resolved.matchedMapping.localPrefix);
        }
      }

      const isDirectory =
        req.targetKind === "directory" ||
        (req.targetKind === undefined && req.remotePath === req.remoteParentDir);
      const launched = await spawnOnLocalDaemon(api, fullState, {
        action: req.action,
        localPath: resolved.localPath,
        remoteUri: resolved.remoteUri,
        isDirectory,
        terminalId: req.terminalId,
        sshTarget: resolved.sshTarget,
      });

      return {
        status: "launched",
        effectiveAction: req.action,
        targetLabel: launched.targetLabel,
        resolvedLocalPath: resolved.localPath ?? resolved.remoteUri,
        detail: launched.detail,
        reason: null,
        candidates: [],
      };
    },
    async readLocalClipboardItems(inp) {
      if (fullState.os !== "win32" && fullState.os !== "darwin") {
        return { status: "unavailable", items: [], skippedCount: 0, reason: "unsupported_os" };
      }
      const api = getPaseoClient(fullState.localServerId);
      const echoB64 = inp.ignoreIfTextEquals ? encodeUtf8Base64(inp.ignoreIfTextEquals) : "";
      const MAX_ENTRIES = 150;
      const MAX_FILE_BYTES = 8 * 1024 * 1024;
      const MAX_TOTAL_BYTES = 24 * 1024 * 1024;
      const MAX_INLINE_FILE_BYTES = 128 * 1024;
      const MAX_INLINE_TOTAL_BYTES = 384 * 1024;
      const FALLBACK_WINDOW_BYTES = 512 * 1024;

      const extractMarkedPayload = (lines: readonly string[], startMarker: string, endMarker: string): string | null => {
        // Normalize wrapped PTY rows BEFORE searching so a marker split across two rows is still matched cleanly!
        const tail = lines.length > 2000 ? lines.slice(-2000) : lines;
        const compact = tail.join("").replace(/\s+/g, "");
        const sIdx = compact.indexOf(startMarker);
        if (sIdx < 0) return null;
        const eIdx = compact.indexOf(endMarker, sIdx + startMarker.length);
        if (eIdx <= sIdx) return null;
        return compact.slice(sIdx + startMarker.length, eIdx);
      };

      const runClipboardCommand = async (
        cmd: string,
        cmdArgs: string[],
        startMarker: string,
        endMarker: string,
        timeoutMs: number,
      ): Promise<string | null> => {
        let handle: Awaited<ReturnType<typeof api.terminals.create>>;
        try {
          handle = await api.terminals.create({
            workspaceId: fullState.workspaceId,
            cwd: fullState.cwd,
            name: "Folder ClipRead",
            command: cmd,
            args: cmdArgs,
            size: { rows: 64, cols: 512 },
          });
        } catch {
          return null;
        }
        try {
          const deadline = Date.now() + timeoutMs;
          while (Date.now() < deadline) {
            const cap = await handle.capture({ stripAnsi: true }).catch(() => null);
            if (cap && Array.isArray(cap.lines) && cap.lines.length > 0) {
              const found = extractMarkedPayload(cap.lines, startMarker, endMarker);
              if (found !== null) {
                return found;
              }
            }
            await delayMs(40);
          }
          return null;
        } finally {
          void handle.kill().catch(() => {});
        }
      };

      let manifestCmd: string;
      let manifestArgs: string[];
      if (fullState.os === "win32") {
        const ps = [
          "$ErrorActionPreference = 'SilentlyContinue';",
          "Add-Type -AssemblyName System.Windows.Forms;",
          `$echoB64 = '${echoB64}';`,
          "$files = [System.Windows.Forms.Clipboard]::GetFileDropList();",
          "$entries = New-Object System.Collections.ArrayList;",
          "$skipped = 0; $totalBytes = 0L; $inlineTotal = 0L;",
          "function Walk-ClipPath([string]$p, [string[]]$segs) {",
          `  if ($entries.Count -ge ${MAX_ENTRIES}) { $script:skipped++; return }`,
          "  $item = Get-Item -LiteralPath $p -Force;",
          "  if (-not $item -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { $script:skipped++; return }",
          "  if ($item.PSIsContainer) {",
          "    [void]$entries.Add(@{ kind='directory'; relativeSegments=$segs; localPath=$item.FullName; size=0; mtimeMs=0 });",
          "    foreach ($ch in (Get-ChildItem -LiteralPath $item.FullName -Force)) {",
          "      Walk-ClipPath $ch.FullName ($segs + @($ch.Name));",
          "    }",
          "  } else {",
          `    if ($item.Length -gt ${MAX_FILE_BYTES} -or ($script:totalBytes + $item.Length) -gt ${MAX_TOTAL_BYTES}) { $script:skipped++; return }`,
          "    $script:totalBytes += $item.Length;",
          "    $ms = [long]([DateTimeOffset]$item.LastWriteTimeUtc).ToUnixTimeMilliseconds();",
          "    $inB64 = $null;",
          `    if ($item.Length -le ${MAX_INLINE_FILE_BYTES} -and ($script:inlineTotal + $item.Length) -le ${MAX_INLINE_TOTAL_BYTES}) {`,
          "      $raw = [System.IO.File]::ReadAllBytes($item.FullName);",
          "      if ($raw.Length -eq $item.Length) { $inB64 = [System.Convert]::ToBase64String($raw); $script:inlineTotal += $item.Length }",
          "    }",
          "    [void]$entries.Add(@{ kind='file'; relativeSegments=$segs; localPath=$item.FullName; size=[long]$item.Length; mtimeMs=$ms; inlineB64=$inB64 });",
          "  }",
          "}",
          "$status = 'empty';",
          "if ($files -and $files.Count -gt 0) {",
          "  foreach ($f in $files) { if ($f) { Walk-ClipPath $f @((Split-Path -Leaf $f)) } }",
          "  if ($entries.Count -gt 0) { $status = 'staged' }",
          "} elseif ($echoB64) {",
          "  $txt = [System.Windows.Forms.Clipboard]::GetText();",
          "  $echo = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($echoB64));",
          "  if ($txt -eq $echo) { $status = 'unchanged_internal' }",
          "}",
          "$json = ConvertTo-Json @{ status=$status; entries=$entries; skippedCount=$skipped } -Depth 6 -Compress;",
          "$b64 = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($json));",
          "Write-Output ('===FP_CLIP_MANIFEST_START===' + $b64 + '===FP_CLIP_MANIFEST_END===');",
          // Keep process alive until reader captures output and kills the terminal!
          "Start-Sleep -Milliseconds 3000;",
        ].join(" ");
        manifestCmd = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
        manifestArgs = ["-NoProfile", "-NonInteractive", "-Sta", "-EncodedCommand", encodePowerShellEncodedCommand(ps)];
      } else {
        // Pure `/usr/bin/osascript` argv execution — ZERO `/bin/sh` wrapper, ZERO `$()` expansion,
        // inlines small files in 1 process, and stays alive 3 s so Paseo never tears down the terminal before capture()!
        const jxa = [
          "ObjC.import('AppKit'); ObjC.import('Foundation');",
          `var echoB64 = ${JSON.stringify(echoB64)};`,
          "var pb = $.NSPasteboard.generalPasteboard;",
          "var fm = $.NSFileManager.defaultManager;",
          "var urls = pb.readObjectsForClassesOptions($([$.NSURL]), $({NSPasteboardURLReadingFileURLsOnlyKey: true}));",
          "var entries = []; var skipped = 0; var totalBytes = 0; var inlineTotal = 0;",
          `var MAX_E = ${MAX_ENTRIES}, MAX_F = ${MAX_FILE_BYTES}, MAX_T = ${MAX_TOTAL_BYTES}, MAX_IF = ${MAX_INLINE_FILE_BYTES}, MAX_IT = ${MAX_INLINE_TOTAL_BYTES};`,
          "function walk(p, segs) {",
          "  if (entries.length >= MAX_E) { skipped++; return; }",
          "  var attr = fm.attributesOfItemAtPathError(p, null);",
          "  if (!attr) { skipped++; return; }",
          "  var ftype = ObjC.unwrap(attr.objectForKey($.NSFileType));",
          "  if (ftype === 'NSFileTypeSymbolicLink') { skipped++; return; }",
          "  if (ftype === 'NSFileTypeDirectory') {",
          "    entries.push({ kind: 'directory', relativeSegments: segs, localPath: p, size: 0, mtimeMs: 0 });",
          "    var kids = fm.contentsOfDirectoryAtPathError(p, null);",
          "    if (kids) {",
          "      for (var i = 0; i < Number(kids.count); i++) {",
          "        var nm = ObjC.unwrap(kids.objectAtIndex(i));",
          "        walk(p + '/' + nm, segs.concat([nm]));",
          "      }",
          "    }",
          "  } else if (ftype === 'NSFileTypeRegular') {",
          "    var sz = Number(attr.objectForKey($.NSFileSize));",
          "    if (sz > MAX_F || totalBytes + sz > MAX_T) { skipped++; return; }",
          "    totalBytes += sz;",
          "    var dt = attr.objectForKey($.NSFileModificationDate);",
          "    var ms = dt ? Math.round(Number(dt.timeIntervalSince1970) * 1000) : 0;",
          "    var inB64 = null;",
          "    if (sz <= MAX_IF && inlineTotal + sz <= MAX_IT) {",
          "      var raw = $.NSData.dataWithContentsOfFile(p);",
          "      if (raw && Number(raw.length) === sz) { inB64 = ObjC.unwrap(raw.base64EncodedStringWithOptions(0)); inlineTotal += sz; }",
          "    }",
          "    entries.push({ kind: 'file', relativeSegments: segs, localPath: p, size: sz, mtimeMs: ms, inlineB64: inB64 });",
          "  } else { skipped++; }",
          "}",
          "var status = 'empty';",
          "if (urls && Number(urls.count) > 0) {",
          "  for (var i = 0; i < Number(urls.count); i++) {",
          "    var u = urls.objectAtIndex(i);",
          "    if (u && u.isFileURL) {",
          "      var p = ObjC.unwrap(u.path);",
          "      var nm = p.split('/').filter(Boolean).pop();",
          "      if (nm) walk(p, [nm]);",
          "    }",
          "  }",
          "  if (entries.length > 0) status = 'staged';",
          "} else if (echoB64) {",
          "  var txt = pb.stringForType($.NSPasteboardTypeString);",
          "  var echoData = $.NSData.alloc.initWithBase64EncodedStringOptions(echoB64, 0);",
          "  var echoStr = echoData ? ObjC.unwrap($.NSString.alloc.initWithDataEncoding(echoData, $.NSUTF8StringEncoding)) : '';",
          "  if (txt && ObjC.unwrap(txt) === echoStr) status = 'unchanged_internal';",
          "}",
          "var json = JSON.stringify({ status: status, entries: entries, skippedCount: skipped });",
          "var data = $(json).dataUsingEncoding($.NSUTF8StringEncoding);",
          "var b64 = ObjC.unwrap(data.base64EncodedStringWithOptions(0));",
          "console.log('===FP_CLIP_MANIFEST_START===' + b64 + '===FP_CLIP_MANIFEST_END===');",
          "$.NSThread.sleepForTimeInterval(3.0);",
        ].join("\n");
        manifestCmd = "/usr/bin/osascript";
        manifestArgs = ["-l", "JavaScript", "-e", jxa];
      }

      const b64Manifest = await runClipboardCommand(
        manifestCmd,
        manifestArgs,
        "===FP_CLIP_MANIFEST_START===",
        "===FP_CLIP_MANIFEST_END===",
        6_000,
      );
      if (!b64Manifest) {
        return { status: "empty", items: [], skippedCount: 0 };
      }

      let parsed: {
        status?: string;
        entries?: Array<{
          kind: "file" | "directory";
          relativeSegments: string[];
          localPath: string;
          size: number;
          mtimeMs: number;
          inlineB64?: string | null;
        }>;
        skippedCount?: number;
      };
      try {
        const rawBytes = decodeBase64(b64Manifest, 2 * 1024 * 1024);
        parsed = JSON.parse(decodeUtf8Bytes(rawBytes));
      } catch {
        return { status: "empty", items: [], skippedCount: 0 };
      }

      if (parsed.status === "unchanged_internal") {
        return { status: "unchanged_internal", items: [], skippedCount: 0 };
      }
      if (parsed.status !== "staged" || !Array.isArray(parsed.entries) || parsed.entries.length === 0) {
        return { status: "empty", items: [], skippedCount: Number(parsed.skippedCount) || 0 };
      }

      const makeSliceBrowserFile = (ent: {
        relativeSegments: string[];
        localPath: string;
        size: number;
        mtimeMs: number;
        inlineB64?: string | null;
      }): BrowserFileLike => {
        const fileName = ent.relativeSegments[ent.relativeSegments.length - 1] ?? "clipboard.bin";
        const fileSize = Math.max(0, Number(ent.size) || 0);
        const expectedMtimeMs = Number(ent.mtimeMs) || 0;
        const pathB64 = encodeUtf8Base64(ent.localPath);

        // Fast path: small files already inlined in the single manifest process -> zero extra processes!
        let inlineBytes: Uint8Array | null = null;
        if (typeof ent.inlineB64 === "string") {
          try {
            const decoded = decodeBase64(ent.inlineB64, fileSize + 16);
            if (decoded.byteLength === fileSize) {
              inlineBytes = decoded;
            }
          } catch {
            inlineBytes = null;
          }
        }

        // Reusable single-file interactive reader (1 process per large file when PTY stdin is available)
        // with cached 512 KiB window fallback when stdin write/send is unavailable!
        let persistentHandle: Awaited<ReturnType<typeof api.terminals.create>> | null = null;
        let persistentSend: ((text: string) => Promise<void>) | null = null;
        let persistentUnavailable = false;
        let persistentSeq = 0;
        let cachedWindow: { start: number; bytes: Uint8Array } | null = null;

        const closePersistent = async () => {
          cachedWindow = null;
          inlineBytes = null;
          if (persistentHandle) {
            const h = persistentHandle;
            persistentHandle = null;
            persistentSend = null;
            await h.kill().catch(() => {});
          }
        };

        const ensurePersistentReader = async (): Promise<boolean> => {
          if (persistentUnavailable) return false;
          if (persistentHandle && persistentSend) return true;
          let cmd: string;
          let cmdArgs: string[];
          if (fullState.os === "win32") {
            const ps = [
              "$ErrorActionPreference = 'Stop';",
              `$p = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${pathB64}'));`,
              "$fi = [System.IO.FileInfo]::new($p);",
              `if (-not $fi.Exists -or $fi.Length -ne ${fileSize} -or ([long]([DateTimeOffset]$fi.LastWriteTimeUtc).ToUnixTimeMilliseconds()) -ne ${expectedMtimeMs}) { Write-Output '===FP_CLIP_READY_ERR==='; Start-Sleep -Milliseconds 2000; exit 1 }`,
              "$fs = [System.IO.File]::Open($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite);",
              "try {",
              "  Write-Output '===FP_CLIP_READY===';",
              "  while ($true) {",
              "    $line = [Console]::In.ReadLine();",
              "    if ($null -eq $line -or $line.Trim() -eq 'Q') { break }",
              "    $parts = $line.Trim().Split(' ');",
              "    if ($parts.Length -eq 4 -and $parts[0] -eq 'R') {",
              "      $seq = $parts[1]; $off = [long]$parts[2]; $len = [int]$parts[3];",
              "      $fi.Refresh();",
              `      if (-not $fi.Exists -or $fi.Length -ne ${fileSize} -or ([long]([DateTimeOffset]$fi.LastWriteTimeUtc).ToUnixTimeMilliseconds()) -ne ${expectedMtimeMs}) { Write-Output ('===FP_C_' + $seq + '_S===ERR===FP_C_' + $seq + '_E==='); break }`,
              "      [void]$fs.Seek($off, [System.IO.SeekOrigin]::Begin);",
              "      $buf = New-Object byte[] $len; $got = 0;",
              "      while ($got -lt $len) { $r = $fs.Read($buf, $got, $len - $got); if ($r -le 0) { break }; $got += $r }",
              "      if ($got -ne $len) { Write-Output ('===FP_C_' + $seq + '_S===ERR===FP_C_' + $seq + '_E==='); break }",
              "      $b64 = [System.Convert]::ToBase64String($buf);",
              "      [Console]::Write(([char]27) + '[2J' + ([char]27) + '[3J' + ([char]27) + '[H');",
              "      Write-Output ('===FP_C_' + $seq + '_S===' + $b64 + '===FP_C_' + $seq + '_E===');",
              "    }",
              "  }",
              "} finally { $fs.Close() }",
            ].join(" ");
            cmd = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
            cmdArgs = ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShellEncodedCommand(ps)];
          } else {
            const jxa = [
              "ObjC.import('Foundation');",
              `var pData = $.NSData.alloc.initWithBase64EncodedStringOptions(${JSON.stringify(pathB64)}, 0);`,
              "var p = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(pData, $.NSUTF8StringEncoding));",
              "var fm = $.NSFileManager.defaultManager;",
              "function checkMeta() {",
              "  var attr = fm.attributesOfItemAtPathError(p, null);",
              "  if (!attr) return false;",
              "  var sz = Number(attr.objectForKey($.NSFileSize));",
              "  var dt = attr.objectForKey($.NSFileModificationDate);",
              "  var ms = dt ? Math.round(Number(dt.timeIntervalSince1970) * 1000) : -1;",
              `  return sz === ${fileSize} && ms === ${expectedMtimeMs};`,
              "}",
              "var fh = checkMeta() ? $.NSFileHandle.fileHandleForReadingAtPath(p) : null;",
              "if (!fh) { console.log('===FP_CLIP_READY_ERR==='); $.NSThread.sleepForTimeInterval(2.0); } else {",
              "  console.log('===FP_CLIP_READY===');",
              "  var stdin = $.NSFileHandle.fileHandleWithStandardInput;",
              "  var bufStr = '';",
              "  while (true) {",
              "    var chunk = stdin.availableData;",
              "    if (!chunk || Number(chunk.length) === 0) break;",
              "    var s = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(chunk, $.NSUTF8StringEncoding));",
              "    if (!s) continue;",
              "    bufStr += s;",
              "    var nl;",
              "    while ((nl = bufStr.indexOf('\\n')) >= 0) {",
              "      var line = bufStr.slice(0, nl).trim();",
              "      bufStr = bufStr.slice(nl + 1);",
              "      if (line === 'Q') { fh.closeFile(); bufStr = ''; chunk = null; break; }",
              "      var parts = line.split(' ');",
              "      if (parts.length === 4 && parts[0] === 'R') {",
              "        var seq = parts[1], off = Number(parts[2]), len = Number(parts[3]);",
              "        if (!checkMeta()) { console.log('===FP_C_' + seq + '_S===ERR===FP_C_' + seq + '_E==='); fh.closeFile(); break; }",
              "        fh.seekToFileOffset(off);",
              "        var d = fh.readDataOfLength(len);",
              "        if (!d || Number(d.length) !== len) { console.log('===FP_C_' + seq + '_S===ERR===FP_C_' + seq + '_E==='); fh.closeFile(); break; }",
              "        console.log('\\x1b[2J\\x1b[3J\\x1b[H===FP_C_' + seq + '_S===' + ObjC.unwrap(d.base64EncodedStringWithOptions(0)) + '===FP_C_' + seq + '_E===');",
              "      }",
              "    }",
              "    if (!chunk) break;",
              "  }",
              "}",
            ].join("\n");
            cmd = "/usr/bin/osascript";
            cmdArgs = ["-l", "JavaScript", "-e", jxa];
          }
          try {
            const h = await api.terminals.create({
              workspaceId: fullState.workspaceId,
              cwd: fullState.cwd,
              name: "Folder ClipStream",
              command: cmd,
              args: cmdArgs,
              size: { rows: 64, cols: 512 },
            });
            const dyn = h as unknown as {
              write?: (data: string) => Promise<void> | void;
              send?: (data: string) => Promise<void> | void;
              sendInput?: (data: string) => Promise<void> | void;
            };
            const sender =
              typeof dyn.write === "function"
                ? (d: string) => Promise.resolve(dyn.write!(d))
                : typeof dyn.sendInput === "function"
                  ? (d: string) => Promise.resolve(dyn.sendInput!(d))
                  : typeof dyn.send === "function"
                    ? (d: string) => Promise.resolve(dyn.send!(d))
                    : null;
            if (!sender) {
              await h.kill().catch(() => {});
              persistentUnavailable = true;
              return false;
            }
            const deadline = Date.now() + 4_000;
            let ready = false;
            while (Date.now() < deadline) {
              const cap = await h.capture({ stripAnsi: true }).catch(() => null);
              const compact = (cap?.lines ?? []).slice(-64).join("").replace(/\s+/g, "");
              if (compact.includes("===FP_CLIP_READY_ERR===")) {
                await h.kill().catch(() => {});
                throw new Error("Local clipboard source file changed or became unreadable during upload");
              }
              if (compact.includes("===FP_CLIP_READY===")) {
                ready = true;
                break;
              }
              await delayMs(40);
            }
            if (!ready) {
              await h.kill().catch(() => {});
              persistentUnavailable = true;
              return false;
            }
            persistentHandle = h;
            persistentSend = sender;
            return true;
          } catch (err) {
            if (err instanceof Error && err.message.includes("Local clipboard source file")) {
              throw err;
            }
            persistentUnavailable = true;
            return false;
          }
        };

        const readFallbackWindow = async (winStart: number, winLen: number): Promise<Uint8Array> => {
          let cmd: string;
          let cmdArgs: string[];
          if (fullState.os === "win32") {
            const ps = [
              "$ErrorActionPreference = 'Stop';",
              `$p = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${pathB64}'));`,
              "$fi = [System.IO.FileInfo]::new($p);",
              `if (-not $fi.Exists -or $fi.Length -ne ${fileSize} -or ([long]([DateTimeOffset]$fi.LastWriteTimeUtc).ToUnixTimeMilliseconds()) -ne ${expectedMtimeMs}) { Write-Output '===FP_CLIP_CHUNK_START===ERR===FP_CLIP_CHUNK_END==='; Start-Sleep -Milliseconds 2000; exit 1 }`,
              "$fs = [System.IO.File]::Open($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite);",
              `try { [void]$fs.Seek(${winStart}, [System.IO.SeekOrigin]::Begin); $buf = New-Object byte[] ${winLen}; $got = 0; while ($got -lt ${winLen}) { $r = $fs.Read($buf, $got, ${winLen} - $got); if ($r -le 0) { break }; $got += $r }; if ($got -ne ${winLen}) { Write-Output '===FP_CLIP_CHUNK_START===ERR===FP_CLIP_CHUNK_END==='; Start-Sleep -Milliseconds 2000; exit 1 }; $b64 = [System.Convert]::ToBase64String($buf); Write-Output ('===FP_CLIP_CHUNK_START===' + $b64 + '===FP_CLIP_CHUNK_END===') } finally { $fs.Close() };`,
              "Start-Sleep -Milliseconds 3000;",
            ].join(" ");
            cmd = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
            cmdArgs = ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShellEncodedCommand(ps)];
          } else {
            const jxa = [
              "ObjC.import('Foundation');",
              `var pData = $.NSData.alloc.initWithBase64EncodedStringOptions(${JSON.stringify(pathB64)}, 0);`,
              "var p = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(pData, $.NSUTF8StringEncoding));",
              "var fm = $.NSFileManager.defaultManager;",
              "var attr = fm.attributesOfItemAtPathError(p, null);",
              "var sz = attr ? Number(attr.objectForKey($.NSFileSize)) : -1;",
              "var dt = attr ? attr.objectForKey($.NSFileModificationDate) : null;",
              "var ms = dt ? Math.round(Number(dt.timeIntervalSince1970) * 1000) : -1;",
              `if (!attr || sz !== ${fileSize} || ms !== ${expectedMtimeMs}) { console.log('===FP_CLIP_CHUNK_START===ERR===FP_CLIP_CHUNK_END==='); } else {`,
              "  var fh = $.NSFileHandle.fileHandleForReadingAtPath(p);",
              "  if (!fh) { console.log('===FP_CLIP_CHUNK_START===ERR===FP_CLIP_CHUNK_END==='); } else {",
              `    fh.seekToFileOffset(${winStart});`,
              `    var d = fh.readDataOfLength(${winLen});`,
              "    fh.closeFile();",
              `    if (!d || Number(d.length) !== ${winLen}) { console.log('===FP_CLIP_CHUNK_START===ERR===FP_CLIP_CHUNK_END==='); } else {`,
              "      console.log('===FP_CLIP_CHUNK_START===' + ObjC.unwrap(d.base64EncodedStringWithOptions(0)) + '===FP_CLIP_CHUNK_END===');",
              "    }",
              "  }",
              "}",
              "$.NSThread.sleepForTimeInterval(3.0);",
            ].join("\n");
            cmd = "/usr/bin/osascript";
            cmdArgs = ["-l", "JavaScript", "-e", jxa];
          }
          const chunkB64 = await runClipboardCommand(
            cmd,
            cmdArgs,
            "===FP_CLIP_CHUNK_START===",
            "===FP_CLIP_CHUNK_END===",
            8_000,
          );
          if (!chunkB64 || chunkB64 === "ERR") {
            throw new Error("Local clipboard source file changed or became unreadable during upload");
          }
          const bytes = decodeBase64(chunkB64, winLen + 16);
          if (bytes.byteLength !== winLen) {
            throw new Error("Local clipboard source file returned a short slice during upload");
          }
          return bytes;
        };

        return {
          name: fileName,
          size: fileSize,
          async close() {
            await closePersistent();
          },
          slice(start = 0, end = fileSize) {
            const clampedStart = Math.max(0, start);
            const clampedEnd = Math.min(fileSize, Math.max(clampedStart, end));
            const wanted = clampedEnd - clampedStart;
            return {
              arrayBuffer: async () => {
                if (wanted <= 0) return new ArrayBuffer(0);
                if (inlineBytes) {
                  const sub = inlineBytes.subarray(clampedStart, clampedEnd);
                  const copy = new Uint8Array(sub.byteLength);
                  copy.set(sub);
                  return copy.buffer;
                }
                if (
                  cachedWindow &&
                  clampedStart >= cachedWindow.start &&
                  clampedEnd <= cachedWindow.start + cachedWindow.bytes.byteLength
                ) {
                  const relStart = clampedStart - cachedWindow.start;
                  const sub = cachedWindow.bytes.subarray(relStart, relStart + wanted);
                  const copy = new Uint8Array(sub.byteLength);
                  copy.set(sub);
                  return copy.buffer;
                }
                if (await ensurePersistentReader()) {
                  const seq = ++persistentSeq;
                  const sMark = `===FP_C_${seq}_S===`;
                  const eMark = `===FP_C_${seq}_E===`;
                  await persistentSend!(`R ${seq} ${clampedStart} ${wanted}\n`);
                  const deadline = Date.now() + 8_000;
                  while (Date.now() < deadline && persistentHandle) {
                    const cap = await persistentHandle.capture({ stripAnsi: true }).catch(() => null);
                    if (cap && Array.isArray(cap.lines) && cap.lines.length > 0) {
                      const payloadB64 = extractMarkedPayload(cap.lines, sMark, eMark);
                      if (payloadB64 !== null) {
                        if (!payloadB64 || payloadB64 === "ERR") {
                          throw new Error("Local clipboard source file changed or became unreadable during upload");
                        }
                        const bytes = decodeBase64(payloadB64, wanted + 16);
                        if (bytes.byteLength !== wanted) {
                          throw new Error("Local clipboard source file returned a short slice during upload");
                        }
                        const copy = new Uint8Array(bytes.byteLength);
                        copy.set(bytes);
                        return copy.buffer;
                      }
                    }
                    await delayMs(35);
                  }
                  await closePersistent();
                  persistentUnavailable = true;
                }
                const winLen = Math.min(Math.max(wanted, FALLBACK_WINDOW_BYTES), fileSize - clampedStart);
                const winBytes = await readFallbackWindow(clampedStart, winLen);
                cachedWindow = { start: clampedStart, bytes: winBytes };
                const sub = winBytes.subarray(0, wanted);
                const copy = new Uint8Array(sub.byteLength);
                copy.set(sub);
                return copy.buffer;
              },
            };
          },
        };
      };

      const items: DroppedUploadItem[] = [];
      for (const ent of parsed.entries) {
        if (!Array.isArray(ent.relativeSegments) || ent.relativeSegments.length === 0) continue;
        if (ent.kind === "directory") {
          items.push({ kind: "directory", relativeSegments: ent.relativeSegments });
        } else {
          items.push({
            kind: "file",
            relativeSegments: ent.relativeSegments,
            file: makeSliceBrowserFile(ent),
          });
        }
      }
      return {
        status: items.length > 0 ? "staged" : "empty",
        items,
        skippedCount: Number(parsed.skippedCount) || 0,
      };
    },
  };

  fullState.bridge = bridge;
  return fullState;
}

/**
 * Discovers and pre-warms the local Paseo Desktop daemon `L` connected to remote SSH host `currentHostId`
 * WITHOUT requiring FilePort to be installed on `L` and WITHOUT any manual pairing.
 */
export async function warmZeroInstallLocalDesktop(input: {
  currentHostId: string;
  hosts: readonly PluginHostSummary[];
  preferredDesktopHostId?: string;
  forceRefresh?: boolean;
}): Promise<RegisteredDesktopHostBridge | null> {
  const pref = input.preferredDesktopHostId?.trim();
  const candidates = input.hosts
    .filter((h) => h.serverId !== input.currentHostId && h.status === "online")
    .sort((a, b) => {
      if (pref && a.serverId === pref) return -1;
      if (pref && b.serverId === pref) return 1;
      return 0;
    });
  if (candidates.length === 0) return null;

  // Fast 0ms cache hit if we already probed a matching local desktop daemon for this SSH host!
  if (!input.forceRefresh) {
    for (const candidate of candidates) {
      const existing = stateByLocalServerId.get(candidate.serverId);
      if (!existing) continue;
      const listsRemote = existing.connectedHosts.some((h) => h.serverId === input.currentHostId);
      if (listsRemote || (pref && candidate.serverId === pref)) {
        if (Date.now() - existing.scannedAtMs >= PROBE_STALE_REFRESH_MS) {
          void existing.bridge.discoverMounts(true).catch(() => {});
        }
        return existing.bridge;
      }
    }
  }

  const inflightKey = `${input.currentHostId}:${pref ?? ""}`;
  const existingInFlight = inFlightByRemoteHost.get(inflightKey);
  if (existingInFlight && !input.forceRefresh) {
    return existingInFlight;
  }

  const work = (async (): Promise<RegisteredDesktopHostBridge | null> => {
    for (const candidate of candidates) {
      if (!input.forceRefresh && !(pref && candidate.serverId === pref)) {
        const cachedNeg = nonMatchingHostCache.get(candidate.serverId);
        if (
          cachedNeg &&
          Date.now() - cachedNeg.atMs < HOST_CACHE_TTL_MS &&
          !cachedNeg.connectedServerIds.has(input.currentHostId)
        ) {
          continue;
        }
      }

      let api: ReturnType<typeof getPaseoClient>;
      try {
        api = getPaseoClient(candidate.serverId);
      } catch {
        continue;
      }

      const dir = await api.hosts.list().catch(() => null);
      if (!dir) continue;
      const connectedHosts: DesktopInfoSnapshot["connectedHosts"] = dir.hosts
        .filter((h): h is typeof h & { serverId: string } => typeof h.serverId === "string" && h.serverId.length > 0)
        .map((h) => ({ serverId: h.serverId, label: h.label, targetDescription: h.targetDescription }));
      const listsRemote = connectedHosts.some((h) => h.serverId === input.currentHostId);
      if (!listsRemote) {
        nonMatchingHostCache.set(candidate.serverId, {
          connectedServerIds: new Set(connectedHosts.map((h) => h.serverId)),
          atMs: Date.now(),
        });
      }
      if (!listsRemote && !(pref && candidate.serverId === pref)) {
        continue;
      }

      const ws = await resolveSilentWorkspace(api);
      if (!ws) continue;

      const probe = await runLocalHostProbe(api, ws.workspaceId, ws.cwd, ws.isWinHost).catch(() => null);
      if (!probe) continue;

      const existing = stateByLocalServerId.get(candidate.serverId);
      if (existing) {
        existing.workspaceId = ws.workspaceId;
        existing.cwd = ws.cwd;
        existing.os = probe.os;
        existing.pathFlavor = probe.pathFlavor;
        existing.homePath = probe.homePath;
        existing.connectedHosts = connectedHosts;
        existing.mounts = probe.mounts;
        existing.sshAliases = probe.sshAliases;
        existing.scannedAtMs = Date.now();
        existing.bridge.cachedInfo = {
          capabilities: buildCapabilitiesFromState(existing),
          selfServerId: existing.localServerId,
          connectedHosts,
        };
        return existing.bridge;
      }

      const refreshProbe = async () => {
        const live = stateByLocalServerId.get(candidate.serverId);
        if (!live) return;
        const freshApi = getPaseoClient(candidate.serverId);
        const freshProbe = await runLocalHostProbe(
          freshApi,
          live.workspaceId,
          live.cwd,
          live.os === "win32",
        );
        live.os = freshProbe.os;
        live.pathFlavor = freshProbe.pathFlavor;
        live.homePath = freshProbe.homePath;
        live.mounts = freshProbe.mounts;
        live.sshAliases = freshProbe.sshAliases;
        live.scannedAtMs = Date.now();
      };

      const created = createZeroInstallBridge(
        {
          localServerId: candidate.serverId,
          label: candidate.label,
          workspaceId: ws.workspaceId,
          cwd: ws.cwd,
          os: probe.os,
          pathFlavor: probe.pathFlavor,
          homePath: probe.homePath,
          connectedHosts,
          mounts: probe.mounts,
          sshAliases: probe.sshAliases,
          verifiedPrefixes: new Set<string>(),
          scannedAtMs: Date.now(),
        },
        refreshProbe,
      );
      stateByLocalServerId.set(candidate.serverId, created);
      return created.bridge;
    }
    return null;
  })();

  inFlightByRemoteHost.set(inflightKey, work);
  try {
    return await work;
  } finally {
    if (inFlightByRemoteHost.get(inflightKey) === work) {
      inFlightByRemoteHost.delete(inflightKey);
    }
  }
}

/**
 * Unified desktop bridge resolver shared by Explorer Sidebar (`panel.tsx`) AND Settings (`connections.tsx`):
 * Ensures both surfaces always resolve, read, and write the EXACT same local desktop host — including
 * when a Windows/macOS local PC without FilePort installed connects via SSH to a remote macOS/Linux host
 * that itself happens to have an active GUI session!
 */
export async function resolveUnifiedDesktopBridge(input: {
  currentHostId: string;
  hosts: readonly PluginHostSummary[];
  preferredDesktopHostId?: string;
  forceRefresh?: boolean;
}): Promise<{
  bridge: RegisteredDesktopHostBridge;
  isLocalSelf: boolean;
  sshTargetHint?: string;
} | null> {
  const bridges = listDesktopHostBridges();
  await Promise.all(
    bridges.map((b) => (b.cachedInfo ? Promise.resolve(b.cachedInfo) : b.refreshInfo().catch(() => null))),
  );
  const guiBridges = bridges.filter((b) => b.cachedInfo?.capabilities.supportsNativeDesktopOpen === true);
  const isSameHost = (b: RegisteredDesktopHostBridge, targetId: string) =>
    b.hostId === targetId || b.cachedInfo?.selfServerId === targetId;

  const pref = input.preferredDesktopHostId?.trim();
  if (pref) {
    const matchedPref = guiBridges.find((b) => isSameHost(b, pref));
    if (matchedPref) {
      const remoteEntry = matchedPref.cachedInfo?.connectedHosts.find((h) => h.serverId === input.currentHostId);
      return {
        bridge: matchedPref,
        isLocalSelf: isSameHost(matchedPref, input.currentHostId),
        sshTargetHint: remoteEntry?.targetDescription,
      };
    }
    if (pref !== input.currentHostId) {
      const zeroPref = await warmZeroInstallLocalDesktop({
        currentHostId: input.currentHostId,
        hosts: input.hosts,
        preferredDesktopHostId: pref,
        forceRefresh: input.forceRefresh,
      });
      if (zeroPref) {
        const remoteEntry = zeroPref.cachedInfo?.connectedHosts.find((h) => h.serverId === input.currentHostId);
        return {
          bridge: zeroPref,
          isLocalSelf: false,
          sshTargetHint: remoteEntry?.targetDescription,
        };
      }
    }
  }

  // Priority 1: Another online registered GUI desktop host listing `currentHostId` as a connected remote host
  for (const b of guiBridges) {
    if (isSameHost(b, input.currentHostId)) continue;
    const remoteEntry = b.cachedInfo?.connectedHosts.find((h) => h.serverId === input.currentHostId);
    if (remoteEntry) {
      return {
        bridge: b,
        isLocalSelf: false,
        sshTargetHint: remoteEntry.targetDescription,
      };
    }
  }

  // Priority 2: Another online Paseo Desktop daemon (zero local plugin installed) listing `currentHostId` in `hosts.list()`
  if (input.hosts.some((h) => h.serverId !== input.currentHostId && h.status === "online")) {
    const zeroBridge = await warmZeroInstallLocalDesktop({
      currentHostId: input.currentHostId,
      hosts: input.hosts,
      forceRefresh: input.forceRefresh,
    });
    if (zeroBridge) {
      const remoteEntry = zeroBridge.cachedInfo?.connectedHosts.find((h) => h.serverId === input.currentHostId);
      return {
        bridge: zeroBridge,
        isLocalSelf: false,
        sshTargetHint: remoteEntry?.targetDescription,
      };
    }
  }

  // Priority 3: Current host itself when genuinely browsing locally
  const selfGui = guiBridges.find((b) => isSameHost(b, input.currentHostId));
  if (selfGui) {
    return { bridge: selfGui, isLocalSelf: true };
  }

  // Never fall back to an unrelated GUI host without an explicit preferredDesktopHostId or verified host association.
  return null;
}

function normalizeLocalPrefixKey(raw: string): string {
  const cleaned = raw.trim().replaceAll("\\", "/").replace(/\/+$/, "");
  if (/^[a-zA-Z]:$/.test(cleaned)) return `${cleaned.toLowerCase()}/`;
  if (/^[a-zA-Z]:\//.test(cleaned)) return cleaned.toLowerCase();
  return cleaned.length > 0 ? cleaned : "/";
}

function stripMdnsSuffix(host: string): string {
  return host.replace(/\.(local|lan)$/i, "");
}

async function probeFirstExistingPrefixOnDaemon(
  state: ZeroInstallLocalState,
  candidates: ReadonlyArray<{ remotePrefix: string; localTestPath: string }>,
): Promise<string | null> {
  if (candidates.length === 0) return null;
  let api: ReturnType<typeof getPaseoClient>;
  try {
    api = getPaseoClient(state.localServerId);
  } catch {
    return null;
  }

  let command: string;
  let args: string[];
  if (state.os === "win32") {
    const jsonB64 = encodeUtf8Base64(JSON.stringify(candidates.map((c) => c.localTestPath.replaceAll("/", "\\"))));
    const script =
      `$paths = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${jsonB64}')) | ConvertFrom-Json; ` +
      "$hit = -1; " +
      "for ($i = 0; $i -lt $paths.Count; $i++) { if (Test-Path -LiteralPath $paths[$i]) { $hit = $i; break } }; " +
      "if ($hit -ge 0) { Write-Output ('===FP_MATCH_IDX=' + $hit + '===') } else { Write-Output '===FP_MATCH_NONE===' }; " +
      "Start-Sleep -Milliseconds 400";
    command = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    args = ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShellEncodedCommand(script)];
  } else {
    command = "/bin/sh";
    args = [
      "-c",
      'i=0; for p in "$@"; do if [ -e "$p" ]; then printf "===FP_MATCH_IDX=%s===\\n" "$i"; sleep 1; exit 0; fi; i=$((i+1)); done; echo "===FP_MATCH_NONE==="; sleep 1',
      "fp",
      ...candidates.map((c) => c.localTestPath),
    ];
  }

  let handle: Awaited<ReturnType<typeof api.terminals.create>>;
  try {
    handle = await api.terminals.create({
      workspaceId: state.workspaceId,
      cwd: state.cwd,
      name: "FilePort AutoMap",
      command,
      args,
      size: { rows: 16, cols: 240 },
    });
  } catch {
    return null;
  }

  try {
    const deadline = Date.now() + PATH_VERIFY_TIMEOUT_MS;
    while (Date.now() < deadline) {
      const cap = await handle.capture({ stripAnsi: true }).catch(() => null);
      if (cap && Array.isArray(cap.lines) && cap.lines.length > 0) {
        const joined = cap.lines.join("\n");
        const matchIdx = /===FP_MATCH_IDX=(\d+)===/.exec(joined);
        if (matchIdx) {
          const idx = Number.parseInt(matchIdx[1], 10);
          return candidates[idx]?.remotePrefix ?? null;
        }
        if (joined.includes("===FP_MATCH_NONE===")) {
          return null;
        }
      }
      await delayMs(PATH_VERIFY_POLL_MS);
    }
    return null;
  } finally {
    void handle.kill().catch(() => {});
  }
}

/**
 * Automatically infers and materializes local mount mappings (e.g. SMB `192.168.137.12:/victel` ->
 * `/Users/victel -> Z:\` or home-relative SSHFS) into Saved Mount Mappings so the user never has
 * to fill in remote/local paths manually — while honoring explicit removals until `clearSuppressed: true`.
 */
export async function autoMaterializeMountMappings(input: {
  bridge: RegisteredDesktopHostBridge;
  remoteHostId: string;
  remoteHostLabel: string;
  remoteHomePath?: string | null;
  workspaceRootPath?: string | null;
  sampleRemotePath?: string | null;
  remoteHostName?: string | null;
  sshTargetHint?: string | null;
  remoteFlavor?: PlatformFlavor;
  clearSuppressed?: boolean;
}): Promise<{ revision: string; mappings: MountMapping[]; addedCount: number }> {
  if (input.clearSuppressed) {
    clearSuppressedAutoMountsForHost(input.remoteHostId);
  }

  const cachedMeta = readHostCapabilitiesMeta(input.remoteHostId);
  const remoteHomePath = input.remoteHomePath ?? cachedMeta?.homePath ?? null;
  const workspaceRootPath = input.workspaceRootPath ?? cachedMeta?.workspaceRootPath ?? null;
  const sampleRemotePath = input.sampleRemotePath ?? workspaceRootPath;
  const remoteHostName = input.remoteHostName ?? cachedMeta?.hostname ?? null;
  const remoteFlavor: PlatformFlavor = input.remoteFlavor ?? cachedMeta?.pathFlavor ?? "posix";

  const [mountsRes, mapRes] = await Promise.all([
    input.bridge.discoverMounts(Boolean(input.clearSuppressed)).catch(() => ({ mounts: [] as DiscoveredMount[] })),
    input.bridge.listMappings().catch(() => ({ revision: "rev-0-empty", mappings: [] as MountMapping[] })),
  ]);

  let revision = mapRes.revision;
  let mappings = mapRes.mappings;
  let addedCount = 0;

  if (mountsRes.mounts.length === 0) {
    return { revision, mappings, addedCount };
  }

  const zeroState = input.bridge.hostId ? stateByLocalServerId.get(input.bridge.hostId) ?? null : null;
  const sshAliases = zeroState?.sshAliases ?? [];
  const connectedEntry = input.bridge.cachedInfo?.connectedHosts.find((h) => h.serverId === input.remoteHostId);
  const parsedHint = parseSshTargetHint(input.sshTargetHint ?? connectedEntry?.targetDescription);

  const seedHosts: Array<string | null | undefined> = [parsedHint?.host, remoteHostName];
  if (remoteHostName) {
    seedHosts.push(stripMdnsSuffix(remoteHostName));
  }
  if (isSafeSshHost(input.remoteHostLabel)) {
    seedHosts.push(input.remoteHostLabel, stripMdnsSuffix(input.remoteHostLabel));
  }
  const candidateHosts = expandCandidateSshHosts(seedHosts, sshAliases);

  const localFlavor: PlatformFlavor =
    input.bridge.cachedInfo?.capabilities.pathFlavor ?? (zeroState?.pathFlavor ?? "posix");

  const hostMatches = (mountHost: string | null): boolean => {
    if (!mountHost) return false;
    const lower = mountHost.trim().toLowerCase();
    return candidateHosts.has(lower) || candidateHosts.has(stripMdnsSuffix(lower));
  };

  for (const mount of mountsRes.mounts) {
    if (!mount.localMountpoint) continue;
    if (!hostMatches(mount.remoteHost)) continue;

    const normMountLocal = normalizeLocalPrefixKey(mount.localMountpoint);
    const alreadyMapped = mappings.some(
      (m) =>
        m.remoteHostId === input.remoteHostId &&
        (m.mountIdentity === mount.mountId || normalizeLocalPrefixKey(m.localPrefix) === normMountLocal),
    );
    if (alreadyMapped) continue;

    if (isAutoMountSuppressed(input.remoteHostId, mount.mountId, mount.localMountpoint)) {
      continue;
    }

    const candidates = inferMountRemotePrefixes(mount, {
      remotePath: sampleRemotePath,
      workspaceRootPath,
      remoteHomePath,
      sshUser: parsedHint?.user ?? mount.remoteUser,
      remoteFlavor,
    });

    let chosenPrefix: string | null = candidates.find((c) => c.confidence === "exact")?.remotePrefix ?? null;

    if (!chosenPrefix && zeroState && sampleRemotePath && isAbsolutePathForFlavor(sampleRemotePath, remoteFlavor)) {
      const probeItems: Array<{ remotePrefix: string; localTestPath: string }> = [];
      for (const cand of candidates) {
        if (cand.confidence !== "fallback") continue;
        const m = matchRemotePrefix(cand.remotePrefix, sampleRemotePath, remoteFlavor, localFlavor);
        if (!m.matched || m.relativeSegments.length === 0) continue;
        probeItems.push({
          remotePrefix: cand.remotePrefix,
          localTestPath: joinPathForFlavor(mount.localMountpoint, m.relativeSegments, localFlavor),
        });
      }
      if (probeItems.length > 0) {
        chosenPrefix = await probeFirstExistingPrefixOnDaemon(zeroState, probeItems);
      }
    }

    if (!chosenPrefix) continue;

    const isSshProto =
      mount.protocol === "sshfs" || mount.protocol === "sftp" || mount.protocol === "fuse-t";
    const autoMapping: MountMapping = {
      id: `map-auto-${mount.mountId.slice(0, 12)}`,
      desktopHostId: input.bridge.hostId ?? input.bridge.cachedInfo?.selfServerId ?? "local",
      remoteHostId: input.remoteHostId,
      remoteHostLabel: input.remoteHostLabel,
      remotePrefix: chosenPrefix,
      remoteFlavor,
      remoteShellFlavor: remoteFlavor === "posix" ? "posix" : "unknown",
      localPrefix: mount.localMountpoint,
      protocol: mount.protocol,
      mountIdentity: mount.mountId,
      sshHost: mount.remoteHost ?? parsedHint?.host ?? null,
      sshUser: mount.remoteUser ?? parsedHint?.user ?? null,
      sshPort: isSshProto ? (mount.remotePort ?? parsedHint?.port ?? 22) : null,
      enabled: true,
    };

    const saved = await input.bridge.saveMapping(revision, autoMapping).catch(() => null);
    if (saved && saved.status === "saved") {
      revision = saved.revision;
      mappings = saved.mappings;
      addedCount += 1;
    } else if (saved && saved.status === "conflict") {
      revision = saved.revision;
      mappings = saved.mappings;
    }
  }

  return { revision, mappings, addedCount };
}
