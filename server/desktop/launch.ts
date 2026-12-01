import { execFile, execFileSync, spawn } from "node:child_process";
import { access, constants, stat } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve, win32 as pathWin32 } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { isSafeSshHost, isSafeSshUser, quotePosixSingleArg } from "../../shared/frames";
import type { DesktopActionKind, EntryKind, PlatformFlavor, RemoteShellFlavor } from "../../shared/schemas";
import { isPathWithin } from "../roots";
import { safeTruncate } from "../storage";
import { sanitizeSftpUri } from "./mounts/linux";

const execFileAsync = promisify(execFile);

export interface ExecCommand {
  command: string;
  args: string[];
  /** Explicit OS-level working directory (avoids shell/PowerShell/WT command-line parsing of paths). */
  cwd?: string;
  /** True for interactive GUI apps launched detached without an exit-wait timeout. */
  detached?: boolean;
}

export type CommandExecutor = (cmd: ExecCommand) => Promise<void>;

export interface DesktopLaunchEnvironment {
  platform: NodeJS.Platform;
  hasGuiSession: () => boolean;
  isExecutableAvailable: (executable: string) => Promise<boolean>;
  /** Resolves a bare executable name to a verified absolute path independent of `forbiddenDir`. */
  resolveExecutablePath?: (executable: string, forbiddenDir?: string) => Promise<string | null>;
  exec: CommandExecutor;
}

function getTrustedWindowsSystemRoot(envVars: NodeJS.ProcessEnv = process.env): string {
  const raw = envVars.SystemRoot?.trim() || envVars.windir?.trim();
  if (raw && /^[a-zA-Z]:\\/.test(raw)) return raw;
  return "C:\\Windows";
}

/**
 * Returns the allowlist of trusted Windows installation roots from which executables may be resolved.
 * Rejects arbitrary writable user directories or PATH-injected locations.
 */
export function getTrustedWindowsInstallRoots(envVars: NodeJS.ProcessEnv = process.env): string[] {
  const roots: string[] = [];
  const pushValid = (p: string | undefined) => {
    const trimmed = p?.trim();
    if (trimmed && /^[a-zA-Z]:\\/.test(trimmed)) roots.push(trimmed);
  };
  const sysRoot = getTrustedWindowsSystemRoot(envVars);
  pushValid(sysRoot);
  pushValid(envVars.ProgramFiles);
  pushValid(envVars["ProgramFiles(x86)"]);
  const localAppData = envVars.LOCALAPPDATA?.trim();
  if (localAppData && /^[a-zA-Z]:\\/.test(localAppData)) {
    roots.push(pathWin32.join(localAppData, "Microsoft", "WindowsApps"));
  }
  return roots;
}

export function isTrustedWindowsInstallPath(
  candidatePath: string,
  envVars: NodeJS.ProcessEnv = process.env,
): boolean {
  if (!/^[a-zA-Z]:\\/.test(candidatePath)) return false;
  const trustedRoots = getTrustedWindowsInstallRoots(envVars);
  return trustedRoots.some((root) => isPathWithin(root, candidatePath, "win32"));
}

function defaultTrustedWindowsPath(executable: string): string {
  const lower = executable.toLowerCase();
  const sysRoot = getTrustedWindowsSystemRoot();
  if (lower === "explorer.exe") return `${sysRoot}\\explorer.exe`;
  if (lower === "powershell.exe") return `${sysRoot}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
  if (lower === "ssh.exe") return `${sysRoot}\\System32\\OpenSSH\\ssh.exe`;
  if (lower === "wt.exe") {
    const localAppData = process.env.LOCALAPPDATA?.trim();
    if (localAppData && /^[a-zA-Z]:\\/.test(localAppData)) {
      return `${localAppData}\\Microsoft\\WindowsApps\\wt.exe`;
    }
    return `${sysRoot}\\System32\\wt.exe`;
  }
  return `${sysRoot}\\System32\\${executable}`;
}

/**
 * Resolves a Windows executable to a verified absolute path inside trusted Windows install roots
 * WITHOUT searching untrusted `cwd` or accepting arbitrary writable PATH directories!
 */
export async function resolveTrustedWindowsExecutable(
  executable: string,
  forbiddenDir?: string,
  envVars: NodeJS.ProcessEnv = process.env,
): Promise<string | null> {
  const sysRoot = getTrustedWindowsSystemRoot(envVars);
  const programFiles = envVars.ProgramFiles?.trim();
  const lower = executable.toLowerCase();
  const directCandidates: string[] = [];

  if (lower === "explorer.exe") {
    directCandidates.push(
      pathWin32.join(sysRoot, "explorer.exe"),
      pathWin32.join(sysRoot, "System32", "explorer.exe"),
    );
  } else if (lower === "powershell.exe") {
    directCandidates.push(
      pathWin32.join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
    );
  } else if (lower === "ssh.exe") {
    directCandidates.push(pathWin32.join(sysRoot, "System32", "OpenSSH", "ssh.exe"));
    if (programFiles && /^[a-zA-Z]:\\/.test(programFiles)) {
      directCandidates.push(
        pathWin32.join(programFiles, "OpenSSH", "ssh.exe"),
        pathWin32.join(programFiles, "Git", "usr", "bin", "ssh.exe"),
      );
    }
  } else if (lower === "wt.exe") {
    const localAppData = envVars.LOCALAPPDATA?.trim();
    if (localAppData && /^[a-zA-Z]:\\/.test(localAppData)) {
      directCandidates.push(pathWin32.join(localAppData, "Microsoft", "WindowsApps", "wt.exe"));
    }
  } else if (/^[a-zA-Z]:\\/.test(executable) && isTrustedWindowsInstallPath(executable, envVars)) {
    directCandidates.push(executable);
  }

  for (const candidate of directCandidates) {
    if (forbiddenDir && isPathWithin(forbiddenDir, candidate, "win32")) continue;
    const ok = await access(candidate, constants.F_OK)
      .then(() => true)
      .catch(() => false);
    if (ok) return candidate;
  }

  // Fallback: run `System32\where.exe` with `cwd: sysRoot` and strictly accept ONLY candidates in trusted install roots!
  const whereExe = pathWin32.join(sysRoot, "System32", "where.exe");
  try {
    const { stdout } = await execFileAsync(whereExe, [executable], {
      cwd: sysRoot,
      timeout: 1500,
      maxBuffer: 64 * 1024,
      windowsHide: true,
    });
    for (const rawLine of stdout.split(/\r?\n/)) {
      const candidate = rawLine.trim();
      if (!candidate || !/^[a-zA-Z]:\\/.test(candidate)) continue;
      if (forbiddenDir && isPathWithin(forbiddenDir, candidate, "win32")) continue;
      if (!isTrustedWindowsInstallPath(candidate, envVars)) continue;
      return candidate;
    }
  } catch {
    // Executable not found on trusted PATH locations.
  }
  return null;
}

/**
 * Resolves a POSIX executable to a verified absolute path by scanning ONLY absolute `PATH` entries
 * (strictly ignoring empty entries, `"."`, or relative PATH entries, and rejecting `forbiddenDir`).
 */
export async function resolveTrustedPosixExecutable(
  executable: string,
  forbiddenDir?: string,
  pathEnv: string = process.env.PATH ?? "",
): Promise<string | null> {
  if (!executable || executable.includes("\0")) return null;
  if (isAbsolute(executable)) {
    if (forbiddenDir && isPathWithin(forbiddenDir, executable, "linux")) return null;
    const st = await stat(executable).catch(() => null);
    if (!st || !st.isFile()) return null;
    return access(executable, constants.X_OK)
      .then(() => executable)
      .catch(() => null);
  }
  if (executable.includes("/") || executable.includes("\\")) return null;

  const pathDirs = pathEnv.split(":");
  for (const rawDir of pathDirs) {
    // Strictly ignore empty entries (which POSIX shells treat as `.`) and any non-absolute entries!
    if (!rawDir || !rawDir.startsWith("/")) continue;
    const absDir = resolve(rawDir);
    if (forbiddenDir && isPathWithin(forbiddenDir, absDir, "linux")) continue;
    const candidate = join(absDir, executable);
    const st = await stat(candidate).catch(() => null);
    if (!st || !st.isFile()) continue;
    const ok = await access(candidate, constants.X_OK)
      .then(() => true)
      .catch(() => false);
    if (ok) return candidate;
  }
  return null;
}

async function resolveWindowsExecForEnv(
  env: DesktopLaunchEnvironment,
  executable: string,
  forbiddenDir?: string,
): Promise<string | null> {
  if (env.resolveExecutablePath) {
    const resolved = await env.resolveExecutablePath(executable, forbiddenDir);
    if (!resolved || !/^[a-zA-Z]:\\/.test(resolved)) return null;
    if (forbiddenDir && isPathWithin(forbiddenDir, resolved, "win32")) return null;
    return resolved;
  }
  if (await env.isExecutableAvailable(executable)) {
    return defaultTrustedWindowsPath(executable);
  }
  return null;
}

async function resolvePosixExecForEnv(
  env: DesktopLaunchEnvironment,
  executable: string,
  forbiddenDir?: string,
): Promise<string | null> {
  if (env.resolveExecutablePath) {
    const resolved = await env.resolveExecutablePath(executable, forbiddenDir);
    if (!resolved || !resolved.startsWith("/")) return null;
    if (forbiddenDir && isPathWithin(forbiddenDir, resolved, "linux")) return null;
    return resolved;
  }
  if (await env.isExecutableAvailable(executable)) {
    return executable.startsWith("/") ? executable : `/usr/bin/${executable}`;
  }
  return null;
}

const EXEC_CACHE_TTL_MS = 60_000;
const defaultExecPathCache = new Map<string, { resolved: string | null; atMs: number }>();
let cachedDefaultTerminals: { platform: NodeJS.Platform; terminals: string[]; atMs: number } | null = null;

async function defaultResolveExecutablePath(executable: string, forbiddenDir?: string): Promise<string | null> {
  const now = Date.now();
  const cacheKey = `${process.platform}:${executable}`;
  const cached = defaultExecPathCache.get(cacheKey);
  if (cached && now - cached.atMs < EXEC_CACHE_TTL_MS) {
    if (!cached.resolved) return null;
    if (!forbiddenDir || !isPathWithin(forbiddenDir, cached.resolved, process.platform === "win32" ? "win32" : "linux")) {
      return cached.resolved;
    }
  }
  const resolved =
    process.platform === "win32"
      ? await resolveTrustedWindowsExecutable(executable, forbiddenDir)
      : await resolveTrustedPosixExecutable(executable, forbiddenDir);
  if (!forbiddenDir) {
    defaultExecPathCache.set(cacheKey, { resolved, atMs: now });
  }
  return resolved;
}

async function defaultIsExecutableAvailable(executable: string): Promise<boolean> {
  const resolved = await defaultResolveExecutablePath(executable);
  return Boolean(resolved);
}

/**
 * Separates short-lived synchronous IPC probes (like `gdbus`) from interactive GUI spawns.
 * Always refuses bare non-absolute executable names on ALL platforms so verified paths match executed binaries.
 */
async function defaultExec(cmd: ExecCommand): Promise<void> {
  if (process.platform === "win32") {
    if (!/^[a-zA-Z]:\\/.test(cmd.command)) {
      throw new Error(`Refusing to execute non-absolute Windows command path: ${cmd.command}`);
    }
  } else if (!cmd.command.startsWith("/")) {
    throw new Error(`Refusing to execute non-absolute POSIX command path: ${cmd.command}`);
  }
  if (cmd.detached) {
    await new Promise<void>((resolveLaunch, rejectLaunch) => {
      const child = spawn(cmd.command, cmd.args, {
        cwd: cmd.cwd,
        detached: true,
        stdio: "ignore",
        windowsHide: false,
      });
      child.once("error", rejectLaunch);
      child.once("spawn", () => {
        child.unref();
        resolveLaunch();
      });
    });
    return;
  }
  await execFileAsync(cmd.command, cmd.args, {
    cwd: cmd.cwd,
    timeout: 8000,
    maxBuffer: 128 * 1024,
  });
}

let cachedDarwinManagerName: string | null | undefined;
let cachedWinInteractiveSession: { value: boolean | null; atMs: number } | null = null;
const WIN_INTERACTIVE_ERROR_RETRY_MS = 15_000;

function probeDarwinLaunchctlManagerName(): string | null {
  if (process.platform !== "darwin") return null;
  if (cachedDarwinManagerName !== undefined) return cachedDarwinManagerName;
  try {
    const out = execFileSync("/bin/launchctl", ["managername"], {
      timeout: 1000,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    cachedDarwinManagerName = out.trim() || null;
  } catch {
    cachedDarwinManagerName = null;
  }
  return cachedDarwinManagerName;
}

function probeWindowsInteractiveSession(): boolean | null {
  if (process.platform !== "win32") return null;
  if (cachedWinInteractiveSession !== null) {
    if (
      cachedWinInteractiveSession.value !== null ||
      Date.now() - cachedWinInteractiveSession.atMs < WIN_INTERACTIVE_ERROR_RETRY_MS
    ) {
      return cachedWinInteractiveSession.value;
    }
  }
  try {
    const psPath = join(
      process.env.SystemRoot || "C:\\Windows",
      "System32",
      "WindowsPowerShell",
      "v1.0",
      "powershell.exe",
    );
    const out = execFileSync(
      psPath,
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$sid = try { [System.Diagnostics.Process]::GetCurrentProcess().SessionId } catch { 0 }; $ui = try { [Environment]::UserInteractive } catch { $false }; if ($sid -gt 0 -and $ui) { Write-Output '1' } else { Write-Output '0' }",
      ],
      {
        timeout: 4000,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        windowsHide: true,
      },
    );
    const trimmed = out.trim();
    const parsed = trimmed === "1" ? true : trimmed === "0" ? false : null;
    cachedWinInteractiveSession = { value: parsed, atMs: Date.now() };
  } catch {
    cachedWinInteractiveSession = { value: null, atMs: Date.now() };
  }
  return cachedWinInteractiveSession.value;
}

/**
 * Strictly establishes whether an interactive desktop GUI session exists for the daemon process.
 * Fails closed (`false`) for background LaunchDaemons, SSH-only shells, Windows services, and headless containers!
 */
export function detectInteractiveGuiSession(
  platform: NodeJS.Platform,
  envVars: NodeJS.ProcessEnv = process.env,
  darwinManagerNameOverride?: string | null,
  winInteractiveOverride?: boolean | null,
): boolean {
  if (platform === "linux") {
    return Boolean(envVars.DISPLAY?.trim() || envVars.WAYLAND_DISPLAY?.trim());
  }
  if (platform === "darwin") {
    const managerName =
      darwinManagerNameOverride !== undefined
        ? darwinManagerNameOverride
        : envVars === process.env && process.platform === "darwin"
          ? probeDarwinLaunchctlManagerName()
          : undefined;
    if (managerName !== undefined) {
      if (managerName === null) return false;
      return managerName.trim() === "Aqua";
    }
    // Synthetic env fallback (unit tests on non-macOS hosts): fail closed unless an explicit Aqua/GUI indicator is set.
    if (envVars.SSH_CONNECTION && !envVars.TERM_PROGRAM && !envVars.Apple_PubSub_Socket_Render) {
      return false;
    }
    return Boolean(
      envVars.TERM_PROGRAM?.trim() ||
        envVars.Apple_PubSub_Socket_Render?.trim() ||
        envVars.SECURITYSESSIONID?.trim(),
    );
  }
  if (platform === "win32") {
    const sessionName = envVars.SESSIONNAME?.trim() ?? "";
    if (sessionName) {
      const lower = sessionName.toLowerCase();
      if (lower === "services") return false;
      return lower === "console" || lower.startsWith("rdp-tcp#");
    }
    const interactive =
      winInteractiveOverride !== undefined
        ? winInteractiveOverride
        : envVars === process.env && process.platform === "win32"
          ? probeWindowsInteractiveSession()
          : undefined;
    return interactive === true;
  }
  return false;
}

export function createDefaultLaunchEnv(): DesktopLaunchEnvironment {
  return {
    platform: process.platform,
    hasGuiSession: () => detectInteractiveGuiSession(process.platform),
    isExecutableAvailable: defaultIsExecutableAvailable,
    resolveExecutablePath: defaultResolveExecutablePath,
    exec: defaultExec,
  };
}

const LINUX_TERMINALS: Array<{
  id: string;
  label: string;
  bin: string;
  cwdArgs: (dir: string) => string[];
  execArgs: (argv: string[]) => string[];
}> = [
  {
    id: "gnome-terminal",
    label: "GNOME Terminal",
    bin: "gnome-terminal",
    cwdArgs: (dir) => [`--working-directory=${dir}`],
    execArgs: (argv) => ["--", ...argv],
  },
  {
    id: "konsole",
    label: "Konsole",
    bin: "konsole",
    cwdArgs: (dir) => ["--workdir", dir],
    execArgs: (argv) => ["-e", ...argv],
  },
  {
    id: "kitty",
    label: "kitty",
    bin: "kitty",
    cwdArgs: (dir) => ["--directory", dir],
    execArgs: (argv) => [...argv],
  },
  {
    id: "alacritty",
    label: "Alacritty",
    bin: "alacritty",
    cwdArgs: (dir) => ["--working-directory", dir],
    execArgs: (argv) => ["-e", ...argv],
  },
  {
    id: "wezterm",
    label: "WezTerm",
    bin: "wezterm",
    cwdArgs: (dir) => ["start", "--cwd", dir],
    execArgs: (argv) => ["start", "--", ...argv],
  },
  {
    id: "x-terminal-emulator",
    label: "System Terminal",
    bin: "x-terminal-emulator",
    cwdArgs: (dir) => ["--working-directory", dir],
    execArgs: (argv) => ["-e", ...argv],
  },
];

export async function detectAvailableTerminals(env: DesktopLaunchEnvironment): Promise<string[]> {
  if (!env.hasGuiSession()) return [];
  const isDefaultResolver = env.resolveExecutablePath === defaultResolveExecutablePath;
  const now = Date.now();
  if (
    isDefaultResolver &&
    cachedDefaultTerminals &&
    cachedDefaultTerminals.platform === env.platform &&
    now - cachedDefaultTerminals.atMs < EXEC_CACHE_TTL_MS
  ) {
    return cachedDefaultTerminals.terminals;
  }
  let out: string[] = [];
  if (env.platform === "darwin") {
    out = ["Terminal"];
    const hasIterm = await stat("/Applications/iTerm.app")
      .then((st) => st.isDirectory())
      .catch(() => false);
    if (hasIterm) out.push("iTerm");
  } else if (env.platform === "win32") {
    if (await resolveWindowsExecForEnv(env, "wt.exe")) out.push("wt");
    if (await resolveWindowsExecForEnv(env, "powershell.exe")) out.push("powershell");
  } else if (env.platform === "linux") {
    for (const term of LINUX_TERMINALS) {
      if (await resolvePosixExecForEnv(env, term.bin)) out.push(term.id);
    }
  }
  if (isDefaultResolver) {
    cachedDefaultTerminals = { platform: env.platform, terminals: out, atMs: now };
  }
  return out;
}

/** Escapes semicolons per Microsoft Windows Terminal subcommand delimiter rules (`;` -> `\;`). */
export function escapeWindowsTerminalArg(arg: string): string {
  return arg.replaceAll(";", "\\;");
}

/**
 * Builds the exact OpenSSH argv array for an interactive remote terminal.
 * Defaults missing `remoteShellFlavor` to `"unknown"` (plain interactive `ssh -t [user@]host`) and
 * ONLY emits POSIX `cd '...' && exec "$SHELL" -l` when the desktop owner's mapping explicitly confirmed
 * `remoteFlavor === "posix"` AND `remoteShellFlavor === "posix"`!
 */
export function buildSshArgv(input: {
  host: string;
  user?: string | null;
  port?: number | null;
  remoteDir: string;
  remoteFlavor?: PlatformFlavor;
  remoteShellFlavor?: RemoteShellFlavor;
  sshExecutable?: string;
}): { argv: string[]; displayPreview: string; autoCdApplied: boolean } {
  if (!isSafeSshHost(input.host)) {
    throw new Error("Invalid SSH host for remote terminal launch");
  }
  if (input.user && !isSafeSshUser(input.user)) {
    throw new Error("Invalid SSH username for remote terminal launch");
  }
  if (
    input.port !== undefined &&
    input.port !== null &&
    (!Number.isInteger(input.port) || input.port < 1 || input.port > 65535)
  ) {
    throw new Error("Invalid SSH port");
  }
  const dest = input.user ? `${input.user}@${input.host}` : input.host;
  const flavor = input.remoteFlavor ?? "posix";
  const shellFlavor: RemoteShellFlavor = input.remoteShellFlavor ?? "unknown";
  const canPosixAutoCd = flavor === "posix" && shellFlavor === "posix";

  const sshBin = input.sshExecutable ?? "ssh";
  const argv = [sshBin, "-t"];
  const previewArgv = ["ssh", "-t"];
  // Pass `-p` for EVERY explicit valid port (including 22) so `~/.ssh/config` cannot override the validated port!
  if (input.port !== undefined && input.port !== null) {
    argv.push("-p", String(input.port));
    previewArgv.push("-p", String(input.port));
  }
  argv.push(dest);
  previewArgv.push(dest);

  if (canPosixAutoCd) {
    const remoteCmd = `cd ${quotePosixSingleArg(input.remoteDir)} && exec "$SHELL" -l`;
    argv.push(remoteCmd);
    previewArgv.push(remoteCmd);
    const preview = previewArgv.map((arg, idx) => (idx === previewArgv.length - 1 ? quotePosixSingleArg(arg) : arg)).join(" ");
    return { argv, displayPreview: safeTruncate(preview, 1024), autoCdApplied: true };
  }

  const baseCmd = previewArgv.join(" ");
  return {
    argv,
    displayPreview: safeTruncate(`${baseCmd} (manual cd: ${input.remoteDir})`, 1024),
    autoCdApplied: false,
  };
}

/**
 * Reveals a verified local file/directory (or sanitized GVFS `sftp://` URI on Linux)
 * using verified absolute executable paths without EVER executing a selected file.
 */
export async function launchRevealInFileManager(
  env: DesktopLaunchEnvironment,
  target: { localPath: string | null; remoteUri: string | null },
  verifiedEntryKind: EntryKind,
): Promise<{ effectiveAction: DesktopActionKind; targetLabel: string }> {
  if (!env.hasGuiSession()) {
    throw new Error("No interactive desktop GUI session is available on this host");
  }

  if (!target.localPath && target.remoteUri) {
    const cleanUri = sanitizeSftpUri(target.remoteUri);
    if (!cleanUri) throw new Error("Invalid GVFS SFTP URI");
    if (env.platform !== "linux") {
      throw new Error("URI-only SFTP reveal is only supported on Linux GVFS");
    }
    const gdbusPath = await resolvePosixExecForEnv(env, "gdbus");
    if (gdbusPath) {
      await env.exec({
        command: gdbusPath,
        args: [
          "call",
          "--session",
          "--dest",
          "org.freedesktop.FileManager1",
          "--object-path",
          "/org/freedesktop/FileManager1",
          "--method",
          "org.freedesktop.FileManager1.ShowItems",
          `[${JSON.stringify(cleanUri)}]`,
          "",
        ],
        detached: false,
      });
      return { effectiveAction: "reveal", targetLabel: "Files" };
    }
    throw new Error("org.freedesktop.FileManager1 (gdbus) is required to reveal URI-only GVFS targets safely");
  }

  if (!target.localPath) {
    throw new Error("Missing local path for file manager reveal");
  }

  const absPath = env.platform === "win32" ? target.localPath : resolve(target.localPath);

  if (env.platform === "darwin") {
    await env.exec({ command: "/usr/bin/open", args: ["-R", absPath], detached: true });
    return { effectiveAction: "reveal", targetLabel: "Finder" };
  }

  if (env.platform === "win32") {
    const explorerPath =
      (await resolveWindowsExecForEnv(env, "explorer.exe", dirname(absPath))) ??
      defaultTrustedWindowsPath("explorer.exe");
    const args = verifiedEntryKind === "directory" ? [absPath] : [`/select,${absPath}`];
    await env.exec({ command: explorerPath, args, detached: true });
    return { effectiveAction: "reveal", targetLabel: "File Explorer" };
  }

  if (env.platform === "linux") {
    const fileUri = pathToFileURL(absPath).href;
    const containingDir = verifiedEntryKind === "directory" ? absPath : dirname(absPath);
    const gdbusPath = await resolvePosixExecForEnv(env, "gdbus", containingDir);
    if (gdbusPath) {
      try {
        await env.exec({
          command: gdbusPath,
          args: [
            "call",
            "--session",
            "--dest",
            "org.freedesktop.FileManager1",
            "--object-path",
            "/org/freedesktop/FileManager1",
            "--method",
            "org.freedesktop.FileManager1.ShowItems",
            `[${JSON.stringify(fileUri)}]`,
            "",
          ],
          detached: false,
        });
        return { effectiveAction: "reveal", targetLabel: "Files" };
      } catch {
        // Fall through to opening containing directory ONLY (never passing a file to xdg-open).
      }
    }
    const xdgOpenPath = await resolvePosixExecForEnv(env, "xdg-open", containingDir);
    if (!xdgOpenPath) {
      throw new Error("Neither gdbus nor xdg-open is available in trusted absolute PATH locations");
    }
    await env.exec({ command: xdgOpenPath, args: [containingDir], detached: true });
    return { effectiveAction: "open-containing-folder", targetLabel: "Open containing folder" };
  }

  throw new Error(`File manager reveal is not supported on platform: ${env.platform}`);
}

/**
 * Opens a verified local file or folder with the operating system's registered default application
 * using argv-only trusted absolute executable paths (zero shell interpretation).
 */
export async function launchOpenWithDefaultApp(
  env: DesktopLaunchEnvironment,
  localPath: string,
): Promise<{ targetLabel: string }> {
  if (!env.hasGuiSession()) {
    throw new Error("No interactive desktop GUI session is available on this host");
  }
  const absPath = env.platform === "win32" ? localPath : resolve(localPath);

  if (env.platform === "darwin") {
    await env.exec({ command: "/usr/bin/open", args: ["--", absPath], detached: true });
    return { targetLabel: "Default App" };
  }

  if (env.platform === "win32") {
    const explorerPath =
      (await resolveWindowsExecForEnv(env, "explorer.exe", dirname(absPath))) ??
      defaultTrustedWindowsPath("explorer.exe");
    await env.exec({ command: explorerPath, args: [absPath], detached: true });
    return { targetLabel: "Default App" };
  }

  if (env.platform === "linux") {
    const xdgOpenPath = await resolvePosixExecForEnv(env, "xdg-open", dirname(absPath));
    if (xdgOpenPath) {
      await env.exec({ command: xdgOpenPath, args: [absPath], detached: true });
      return { targetLabel: "Default App" };
    }
    const gioPath = await resolvePosixExecForEnv(env, "gio", dirname(absPath));
    if (gioPath) {
      await env.exec({ command: gioPath, args: ["open", absPath], detached: true });
      return { targetLabel: "Default App" };
    }
    throw new Error("Neither xdg-open nor gio is available in trusted absolute PATH locations");
  }

  throw new Error(`Default app open is not supported on platform: ${env.platform}`);
}

/**
 * Opens an allowlisted native OS terminal at the verified local directory,
 * always executing the exact verified absolute executable path outside `localDir`.
 */
export async function launchNativeTerminalAtDir(
  env: DesktopLaunchEnvironment,
  localDir: string,
  preferredTerminalId?: string,
): Promise<{ targetLabel: string }> {
  if (!env.hasGuiSession()) {
    throw new Error("No interactive desktop GUI session is available on this host");
  }
  const absDir = env.platform === "win32" ? localDir : resolve(localDir);

  if (env.platform === "darwin") {
    const app = preferredTerminalId === "iTerm" ? "iTerm" : "Terminal";
    await env.exec({ command: "/usr/bin/open", args: ["-a", app, absDir], detached: true });
    return { targetLabel: app };
  }

  if (env.platform === "win32") {
    if (preferredTerminalId !== "powershell") {
      const wtPath = await resolveWindowsExecForEnv(env, "wt.exe", absDir);
      if (wtPath) {
        await env.exec({ command: wtPath, args: ["new-tab", "-d", "."], cwd: absDir, detached: true });
        return { targetLabel: "Windows Terminal" };
      }
    }
    const psPath =
      (await resolveWindowsExecForEnv(env, "powershell.exe", absDir)) ??
      defaultTrustedWindowsPath("powershell.exe");
    await env.exec({ command: psPath, args: ["-NoExit"], cwd: absDir, detached: true });
    return { targetLabel: "PowerShell" };
  }

  if (env.platform === "linux") {
    const candidates =
      preferredTerminalId && preferredTerminalId !== "auto"
        ? LINUX_TERMINALS.filter((t) => t.id === preferredTerminalId)
        : LINUX_TERMINALS;
    for (const term of candidates) {
      const binPath = await resolvePosixExecForEnv(env, term.bin, absDir);
      if (binPath) {
        await env.exec({ command: binPath, args: term.cwdArgs(absDir), cwd: absDir, detached: true });
        return { targetLabel: term.label };
      }
    }
    throw new Error("No supported Linux terminal emulator found in trusted absolute PATH locations");
  }

  throw new Error(`Native terminal launch is not supported on platform: ${env.platform}`);
}

/**
 * Opens an allowlisted native OS terminal running OpenSSH into the remote host/directory,
 * resolving BOTH the terminal emulator AND the `ssh` binary to verified absolute trusted paths!
 */
export async function launchNativeSshTerminal(
  env: DesktopLaunchEnvironment,
  ssh: {
    host: string;
    user?: string | null;
    port?: number | null;
    remoteDir: string;
    remoteFlavor?: PlatformFlavor;
    remoteShellFlavor?: RemoteShellFlavor;
  },
  preferredTerminalId?: string,
): Promise<{ targetLabel: string; preview: string }> {
  if (!env.hasGuiSession()) {
    throw new Error("No interactive desktop GUI session is available on this host");
  }

  if (env.platform === "win32") {
    const wtPath = await resolveWindowsExecForEnv(env, "wt.exe");
    if (!wtPath) {
      throw new Error("Windows Terminal (wt.exe) is required to launch native SSH sessions safely");
    }
    const sshPath = await resolveWindowsExecForEnv(env, "ssh.exe");
    if (!sshPath) {
      throw new Error("Trusted OpenSSH client (ssh.exe) was not found in Windows installation directories");
    }
    const { argv, displayPreview } = buildSshArgv({ ...ssh, sshExecutable: sshPath });
    const wtSafeArgs = argv.map(escapeWindowsTerminalArg);
    await env.exec({
      command: wtPath,
      args: ["new-tab", "--", ...wtSafeArgs],
      cwd: getTrustedWindowsSystemRoot(),
      detached: true,
    });
    return { targetLabel: "Windows Terminal (SSH)", preview: displayPreview };
  }

  if (env.platform === "linux") {
    const sshPath = await resolvePosixExecForEnv(env, "ssh");
    if (!sshPath) {
      throw new Error("OpenSSH client (ssh) was not found in trusted absolute PATH locations");
    }
    const { argv, displayPreview } = buildSshArgv({ ...ssh, sshExecutable: sshPath });
    const candidates =
      preferredTerminalId && preferredTerminalId !== "auto"
        ? LINUX_TERMINALS.filter((t) => t.id === preferredTerminalId)
        : LINUX_TERMINALS;
    for (const term of candidates) {
      const binPath = await resolvePosixExecForEnv(env, term.bin);
      if (binPath) {
        await env.exec({ command: binPath, args: term.execArgs(argv), detached: true });
        return { targetLabel: `${term.label} (SSH)`, preview: displayPreview };
      }
    }
    throw new Error("No supported Linux terminal emulator found to run SSH");
  }

  if (env.platform === "darwin") {
    const sshPath = (await resolvePosixExecForEnv(env, "ssh")) ?? "/usr/bin/ssh";
    const { argv, displayPreview } = buildSshArgv({ ...ssh, sshExecutable: sshPath });
    const app = preferredTerminalId === "iTerm" ? "iTerm" : "Terminal";
    const script =
      app === "iTerm"
        ? 'on run argv\nset cmd to item 1 of argv\ntell application "iTerm" to create window with default profile command cmd\nend run'
        : 'on run argv\nset cmd to item 1 of argv\ntell application "Terminal"\nactivate\ndo script cmd\nend tell\nend run';
    const commandLine = argv.map((token) => quotePosixSingleArg(token)).join(" ");
    await env.exec({ command: "/usr/bin/osascript", args: ["-e", script, commandLine], detached: true });
    return { targetLabel: `${app} (SSH)`, preview: displayPreview };
  }

  throw new Error(`Native SSH terminal launch is not supported on platform: ${env.platform}`);
}
