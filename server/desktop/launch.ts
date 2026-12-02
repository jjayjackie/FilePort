import { execFile, execFileSync, spawn } from "node:child_process";
import { access, constants, readdir, readFile, stat } from "node:fs/promises";
import { isAbsolute, join, posix as pathPosix, win32 as pathWin32 } from "node:path";
import { pathToFileURL } from "node:url";

function posixPathToFileUrl(absPosixPath: string): string {
  if (process.platform !== "win32") {
    return pathToFileURL(absPosixPath).href;
  }
  const normalized = pathPosix.resolve(absPosixPath);
  return `file://${normalized.split("/").map((seg) => encodeURIComponent(seg)).join("/")}`;
}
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
  /** Optional UTF-8 stdin payload written to non-detached child processes (avoids CreateProcessW 32K arg limit). */
  stdin?: string;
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
  if (lower === "pwsh.exe") {
    const pf = process.env.ProgramFiles?.trim();
    return `${pf && /^[a-zA-Z]:\\/.test(pf) ? pf : "C:\\Program Files"}\\PowerShell\\7\\pwsh.exe`;
  }
  if (lower === "pwsh-preview.exe") {
    const pf = process.env.ProgramFiles?.trim();
    return `${pf && /^[a-zA-Z]:\\/.test(pf) ? pf : "C:\\Program Files"}\\PowerShell\\7-preview\\pwsh.exe`;
  }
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
  } else if (lower === "pwsh.exe" || lower === "pwsh-preview.exe") {
    const programFiles86 = envVars["ProgramFiles(x86)"]?.trim();
    const localAppData = envVars.LOCALAPPDATA?.trim();
    const pushUnique = (p: string) => {
      if (!directCandidates.some((c) => c.toLowerCase() === p.toLowerCase())) {
        directCandidates.push(p);
      }
    };
    const preferPreview = lower === "pwsh-preview.exe";
    if (programFiles && /^[a-zA-Z]:\\/.test(programFiles)) {
      if (preferPreview) {
        pushUnique(pathWin32.join(programFiles, "PowerShell", "7-preview", "pwsh.exe"));
      }
      pushUnique(pathWin32.join(programFiles, "PowerShell", "7", "pwsh.exe"));
      if (!preferPreview) {
        pushUnique(pathWin32.join(programFiles, "PowerShell", "7-preview", "pwsh.exe"));
      }
      try {
        const subdirs = await readdir(pathWin32.join(programFiles, "PowerShell"));
        // Prefer highest numeric/versioned PowerShell directory (e.g. 7.7.0 > 7.5 > 7)
        subdirs
          .sort((a, b) => b.localeCompare(a, undefined, { numeric: true, sensitivity: "base" }))
          .forEach((sub) => {
            if (sub && sub !== "." && sub !== "..") {
              pushUnique(pathWin32.join(programFiles, "PowerShell", sub, "pwsh.exe"));
            }
          });
      } catch {
        // PowerShell install root not present.
      }
    }
    if (localAppData && /^[a-zA-Z]:\\/.test(localAppData)) {
      if (preferPreview) {
        pushUnique(pathWin32.join(localAppData, "Microsoft", "WindowsApps", "pwsh-preview.exe"));
      }
      pushUnique(pathWin32.join(localAppData, "Microsoft", "WindowsApps", "pwsh.exe"));
      if (!preferPreview) {
        pushUnique(pathWin32.join(localAppData, "Microsoft", "WindowsApps", "pwsh-preview.exe"));
      }
    }
    if (programFiles86 && /^[a-zA-Z]:\\/.test(programFiles86)) {
      pushUnique(pathWin32.join(programFiles86, "PowerShell", "7", "pwsh.exe"));
      pushUnique(pathWin32.join(programFiles86, "PowerShell", "7-preview", "pwsh.exe"));
    }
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
    const absDir = pathPosix.resolve(rawDir);
    if (forbiddenDir && isPathWithin(forbiddenDir, absDir, "linux")) continue;
    const candidate = pathPosix.join(absDir, executable);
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
  const flavor = process.platform === "win32" ? "win32" : "linux";
  const cacheKey = `${process.platform}:${executable}`;
  const cached = defaultExecPathCache.get(cacheKey);
  if (cached && now - cached.atMs < EXEC_CACHE_TTL_MS) {
    if (!cached.resolved) return null;
    if (!forbiddenDir || !isPathWithin(forbiddenDir, cached.resolved, flavor)) {
      return cached.resolved;
    }
    return process.platform === "win32"
      ? resolveTrustedWindowsExecutable(executable, forbiddenDir)
      : resolveTrustedPosixExecutable(executable, forbiddenDir);
  }
  const unfiltered =
    process.platform === "win32"
      ? await resolveTrustedWindowsExecutable(executable)
      : await resolveTrustedPosixExecutable(executable);
  defaultExecPathCache.set(cacheKey, { resolved: unfiltered, atMs: now });
  if (!unfiltered) return null;
  if (!forbiddenDir || !isPathWithin(forbiddenDir, unfiltered, flavor)) {
    return unfiltered;
  }
  return process.platform === "win32"
    ? resolveTrustedWindowsExecutable(executable, forbiddenDir)
    : resolveTrustedPosixExecutable(executable, forbiddenDir);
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
  if (cmd.stdin !== undefined) {
    await new Promise<void>((resolveExec, rejectExec) => {
      const child = spawn(cmd.command, cmd.args, {
        cwd: cmd.cwd,
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
      });
      let settled = false;
      let errText = "";
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try {
          child.kill();
        } catch {
          // Ignore kill errors on already exited process.
        }
        const err = new Error(`Command timed out after 10000ms: ${cmd.command}`) as Error & { killed?: boolean };
        err.killed = true;
        rejectExec(err);
      }, 10_000);
      const finish = (err?: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (err) rejectExec(err);
        else resolveExec();
      };
      child.stdout?.resume();
      child.stderr?.on("data", (chunk: Buffer | string) => {
        if (errText.length < 4096) {
          errText += typeof chunk === "string" ? chunk : chunk.toString("utf8");
        }
      });
      child.once("error", (err) => finish(err));
      child.once("close", (code, signal) => {
        if (code === 0) {
          finish();
          return;
        }
        const err = new Error(
          errText.trim() || `Command exited with ${code !== null ? `code ${code}` : `signal ${signal ?? "unknown"}`}`,
        ) as Error & { code?: number | string | null; signal?: NodeJS.Signals | null };
        err.code = code ?? signal ?? 1;
        err.signal = signal;
        finish(err);
      });
      child.stdin?.on("error", () => {
        // Ignore EPIPE when child exits before consuming stdin.
      });
      child.stdin?.end(cmd.stdin, "utf8");
    });
    return;
  }
  await execFileAsync(cmd.command, cmd.args, {
    cwd: cmd.cwd,
    timeout: 10_000,
    maxBuffer: 128 * 1024,
    windowsHide: true,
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

function parseSftpUriScopeSrv(rawUri: string): { host: string; user: string; port: string; path: string } | null {
  const clean = sanitizeSftpUri(rawUri);
  if (!clean) return null;
  try {
    const u = new URL(clean);
    if (u.protocol !== "sftp:" || !u.hostname) return null;
    const decoded = decodeURIComponent(u.pathname || "/");
    const normPath = decoded.replace(/\/+/g, "/").replace(/\/+$/, "") || "/";
    return {
      host: u.hostname.toLowerCase(),
      user: u.username ? decodeURIComponent(u.username) : "",
      port: u.port || "22",
      path: normPath,
    };
  } catch {
    return null;
  }
}

function isSftpUriWithinRootSrv(candidateUri: string, rootUri: string): { within: boolean; atRoot: boolean } {
  const c = parseSftpUriScopeSrv(candidateUri);
  const r = parseSftpUriScopeSrv(rootUri);
  if (!c || !r) return { within: false, atRoot: false };
  if (c.host !== r.host || c.user !== r.user || c.port !== r.port) {
    return { within: false, atRoot: false };
  }
  if (c.path === r.path) return { within: true, atRoot: true };
  if (r.path === "/" ? c.path.startsWith("/") : c.path.startsWith(`${r.path}/`)) {
    return { within: true, atRoot: false };
  }
  return { within: false, atRoot: false };
}

function deriveParentSftpUriSrv(rawUri: string): string | null {
  try {
    const parsed = new URL(rawUri);
    const trimmed = parsed.pathname.replace(/\/+$/, "");
    const lastSlash = trimmed.lastIndexOf("/");
    const parentPath = lastSlash > 0 ? trimmed.slice(0, lastSlash) : "/";
    const auth = parsed.username ? `${parsed.username}@` : "";
    const hostPart =
      parsed.hostname.includes(":") && !parsed.hostname.startsWith("[")
        ? `[${parsed.hostname}]`
        : parsed.hostname;
    const portPart = parsed.port ? `:${parsed.port}` : "";
    return sanitizeSftpUri(`${parsed.protocol}//${auth}${hostPart}${portPart}${parentPath}`);
  } catch {
    return null;
  }
}

function normalizePathForFlavor(rawPath: string, flavor: PlatformFlavor): string {
  if (flavor === "win32") {
    const cleaned = rawPath.replaceAll("/", "\\").replace(/\\+$/, "").toLowerCase();
    return /^[a-z]:$/.test(cleaned) ? `${cleaned}\\` : cleaned;
  }
  const norm = rawPath.replace(/\/+/g, "/").replace(/\/+$/, "");
  return norm || "/";
}

function parentPathForFlavor(rawPath: string, flavor: PlatformFlavor): string {
  const norm = normalizePathForFlavor(rawPath, flavor);
  if (flavor === "win32") {
    if (/^[a-z]:\\$/.test(norm)) return norm;
    if (norm.startsWith("\\\\")) {
      const i = norm.indexOf("\\", 2);
      if (i < 3) return norm;
      const j = norm.indexOf("\\", i + 1);
      if (j < 0) return norm;
      const last = norm.lastIndexOf("\\");
      return last <= j ? norm.slice(0, j) : norm.slice(0, last);
    }
    const last = norm.lastIndexOf("\\");
    if (last < 0) return norm;
    return last === 2 && norm[1] === ":" ? norm.slice(0, 3) : norm.slice(0, last);
  }
  if (norm === "/") return "/";
  const last = norm.lastIndexOf("/");
  return last <= 0 ? "/" : norm.slice(0, last);
}

function isWithinRootForFlavor(root: string, candidate: string, flavor: PlatformFlavor): boolean {
  const r = normalizePathForFlavor(root, flavor);
  const c = normalizePathForFlavor(candidate, flavor);
  if (!r || !c) return false;
  if (c === r) return true;
  if (flavor === "win32") {
    return r.endsWith("\\") ? c.startsWith(r) : c.startsWith(`${r}\\`);
  }
  return r === "/" ? c.startsWith("/") : c.startsWith(`${r}/`);
}

function isRevealParentInScope(
  absPath: string,
  containmentRoots: readonly string[] | undefined,
  flavor: PlatformFlavor,
): boolean {
  const normTarget = normalizePathForFlavor(absPath, flavor);
  const parent = parentPathForFlavor(absPath, flavor);
  if (parent === normTarget) return false;
  if (!containmentRoots || containmentRoots.length === 0) return true;
  return containmentRoots.every((root) => !root || isWithinRootForFlavor(root, parent, flavor));
}

/**
 * Builds a compiler-free PowerShell `-EncodedCommand` payload that pins a deny-delete handle to
 * an overlong (`> 259` chars) canonical Windows path, verifies a short path (`GetShortPathNameW`)
 * or drive-letter alias matches exact `(volSerial, idxHi, idxLo)`, non-reparse, and live UNC share
 * (`WNetGetConnectionW`), and dispatches `explorer.exe` or `UseShellExecute` while holding the handle (#5).
 */
export function buildWindowsVerifiedExplorerAliasCommand(
  absPath: string,
  aliasPath: string | null | undefined,
  opts: { explorerPath: string; mode: "folder" | "open-default"; requireDir: boolean },
): string {
  const b64Path = Buffer.from(absPath, "utf8").toString("base64");
  const b64Alias = aliasPath ? Buffer.from(aliasPath, "utf8").toString("base64") : "";
  const b64Exp = Buffer.from(opts.explorerPath, "utf8").toString("base64");
  const script = [
    "$ErrorActionPreference='Stop'",
    "$O=[StringComparison]5;$Z=[IntPtr]::Zero;$H1=[IntPtr](-1)",
    `$sr=if($env:SystemRoot){$env:SystemRoot}else{'C:\\Windows'}`,
    `$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Path}')).Replace('/','\\')`,
    `$al=if('${b64Alias}'){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Alias}')).Replace('/','\\')}else{''}`,
    `$ex=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Exp}'))`,
    "function FpR([string]$x){if($x.Length -eq 2 -and $x[1] -eq ':'){$x+'\\'}else{$x}}",
    "function FpExt([string]$x){$r=FpR $x;if($r.StartsWith('\\\\?\\')){$r}elseif($r.StartsWith('\\\\')){'\\\\?\\UNC\\'+$r.Substring(2)}else{'\\\\?\\'+$r}}",
    "function FpQE([string]$x){$r=FpR $x;if($r.Length -eq 3 -and $r[1] -eq ':' -and $r[2] -eq '\\'){$r}else{'\"'+$r.TrimEnd('\\')+'\"'}}",
    "$da=[Runtime.InteropServices.DllImportAttribute];$ca=$da.GetConstructor([type[]]@([string]));$fi=[Reflection.FieldInfo[]]@($da.GetField('CharSet'),$da.GetField('SetLastError'))",
    "$tb=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly([Reflection.AssemblyName]'FpSrvExA',[Reflection.Emit.AssemblyBuilderAccess]::Run).DefineDynamicModule('M').DefineType('FpSrvEx',0x100181)",
    "$specs=@(@('kernel32','CreateFileW',[IntPtr],@([string],[uint32],[uint32],[IntPtr],[uint32],[uint32],[IntPtr]),$true),@('kernel32','GetFileInformationByHandle',[bool],@([IntPtr],[byte[]]),$true),@('kernel32','GetShortPathNameW',[uint32],@([string],[Text.StringBuilder],[uint32]),$true),@('kernel32','CloseHandle',[bool],@([IntPtr]),$false),@('mpr','WNetGetConnectionW',[uint32],@([string],[Text.StringBuilder],[uint32].MakeByRefType()),$false))",
    "foreach($s in $specs){$m=$tb.DefineMethod($s[1],0x2016,$s[2],[type[]]$s[3]);$m.SetImplementationFlags(128);$m.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ca,[object[]]@($s[0]),$fi,[object[]]@([Runtime.InteropServices.CharSet]3,[bool]$s[4])))}",
    "$nt=$tb.CreateType()",
    "function FpHI($h){$q=[byte[]]::new(52);if($nt::GetFileInformationByHandle($h,$q)){@([BitConverter]::ToUInt32($q,0),[BitConverter]::ToUInt32($q,28),[BitConverter]::ToUInt32($q,44),[BitConverter]::ToUInt32($q,48))}else{$null}}",
    "function FpShareOk($cand,$canon){if($cand.Length -lt 2 -or $cand[1] -ne ':' -or !$canon.StartsWith('\\\\')){return $true};$sb=[Text.StringBuilder]::new(1024);[uint32]$n=1024;$rc=$nt::WNetGetConnectionW($cand.Substring(0,2),$sb,[ref]$n);if($rc -ne 0 -or $sb.Length -eq 0){return $false};$sh=$sb.ToString().TrimEnd('\\');$canon.Equals($sh,$O) -or $canon.StartsWith($sh+'\\',$O)}",
    "function FpSame($cand,$vVol,$vHi,$vLo,$wantD){$ch=$nt::CreateFileW((FpExt $cand),0x00100080,7,$Z,3,0x02200000,$Z);if($ch -eq $Z -or $ch -eq $H1){return $false};try{$ci=FpHI $ch;if(!$ci -or ($ci[0] -band 1024) -ne 0 -or ((($ci[0] -band 16) -ne 0) -ne $wantD)){return $false};return ($ci[1] -eq $vVol -and $ci[2] -eq $vHi -and $ci[3] -eq $vLo)}finally{[void]$nt::CloseHandle($ch)}}",
    "$vh=$nt::CreateFileW((FpExt $p),0x00100080,7,$Z,3,0x02200000,$Z);if($vh -eq $Z -or $vh -eq $H1){exit 2}",
    `try{$vi=FpHI $vh;if(!$vi -or ($vi[0] -band 1024) -ne 0){exit 2};$isD=($vi[0] -band 16) -ne 0;${opts.requireDir ? "if(!$isD){exit 2};" : ""}$sel='';$rp=FpR $p;if($rp.Length -le 259){$sel=$rp}else{$sb=[Text.StringBuilder]::new(4096);$sl=$nt::GetShortPathNameW((FpExt $p),$sb,4096);if($sl -gt 0 -and $sl -lt 4096){$ss=$sb.ToString();if($ss.StartsWith('\\\\?\\UNC\\',$O)){$ss='\\\\'+$ss.Substring(8)}elseif($ss.StartsWith('\\\\?\\')){$ss=$ss.Substring(4)};$rss=FpR $ss;if($rss.Length -le 259 -and (FpSame $ss $vi[1] $vi[2] $vi[3] $isD)){$sel=$rss}};if(!$sel -and $al){$ral=FpR $al;if($ral.Length -le 259 -and (FpShareOk $al $p) -and (FpSame $al $vi[1] $vi[2] $vi[3] $isD)){$sel=$ral}}};if(!$sel){exit 4};${
      opts.mode === "folder"
        ? "$psi=[Diagnostics.ProcessStartInfo]::new($ex,(FpQE $sel));$psi.UseShellExecute=$false;$psi.WorkingDirectory=$sr;if(![Diagnostics.Process]::Start($psi)){exit 3}"
        : "$psi=[Diagnostics.ProcessStartInfo]::new($sel,'');$psi.UseShellExecute=$true;$psi.WorkingDirectory=$sr;[void][Diagnostics.Process]::Start($psi)"
    }}finally{[void]$nt::CloseHandle($vh)}`,
  ].join(";");
  return Buffer.from(script, "utf16le").toString("base64");
}

/**
 * Builds a compiler-free PowerShell `-EncodedCommand` payload that selects a Windows file
 * via Shell PIDL (`CoInitializeEx` + `ILCreateFromPathW` + `SHOpenFolderAndSelectItems` + `ILFree`)
 * using in-memory `Reflection.Emit` (zero `Add-Type`/`csc.exe`, safe for commas, quotes, and Unicode).
 * Pins a deny-delete handle on the canonical path and resolves a handle-verified short-path (`GetShortPathNameW`)
 * or live-share-verified drive-letter alias when canonical UNC expansion exceeds `MAX_PATH` (259 chars) (#9/#5).
 */
export function buildWindowsPidlRevealEncodedCommand(absPath: string, aliasPath?: string | null): string {
  const b64Path = Buffer.from(absPath, "utf8").toString("base64");
  const b64Alias = aliasPath ? Buffer.from(aliasPath, "utf8").toString("base64") : "";
  const script = [
    "$ErrorActionPreference='Stop'",
    "$O=[StringComparison]5;$Z=[IntPtr]::Zero;$H1=[IntPtr](-1)",
    `$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Path}')).Replace('/','\\')`,
    `$al=if('${b64Alias}'){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Alias}')).Replace('/','\\')}else{''}`,
    "function FpExt([string]$x){$r=if($x.Length -eq 2 -and $x[1] -eq ':'){$x+'\\'}else{$x};if($r.StartsWith('\\\\?\\')){$r}elseif($r.StartsWith('\\\\')){'\\\\?\\UNC\\'+$r.Substring(2)}else{'\\\\?\\'+$r}}",
    "$da=[Runtime.InteropServices.DllImportAttribute]",
    "$ca=$da.GetConstructor([type[]]@([string]))",
    "$fi=[Reflection.FieldInfo[]]@($da.GetField('CharSet'),$da.GetField('SetLastError'))",
    "$tb=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly([Reflection.AssemblyName]'FpSrvShA',[Reflection.Emit.AssemblyBuilderAccess]::Run).DefineDynamicModule('M').DefineType('FpSrvSh',0x100181)",
    "$specs=@(@('kernel32','CreateFileW',[IntPtr],@([string],[uint32],[uint32],[IntPtr],[uint32],[uint32],[IntPtr]),$true),@('kernel32','GetFileInformationByHandle',[bool],@([IntPtr],[byte[]]),$true),@('kernel32','GetShortPathNameW',[uint32],@([string],[Text.StringBuilder],[uint32]),$true),@('kernel32','CloseHandle',[bool],@([IntPtr]),$false),@('mpr','WNetGetConnectionW',[uint32],@([string],[Text.StringBuilder],[uint32].MakeByRefType()),$false),@('ole32','CoInitializeEx',[int],@([IntPtr],[uint32]),$false),@('ole32','CoUninitialize',[void],@(),$false),@('shell32','ILCreateFromPathW',[IntPtr],@([string]),$false),@('shell32','SHOpenFolderAndSelectItems',[int],@([IntPtr],[uint32],[IntPtr],[uint32]),$false),@('shell32','ILFree',[void],@([IntPtr]),$false))",
    "foreach($s in $specs){$m=$tb.DefineMethod($s[1],0x2016,$s[2],[type[]]$s[3]);$m.SetImplementationFlags(128);$m.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ca,[object[]]@($s[0]),$fi,[object[]]@([Runtime.InteropServices.CharSet]3,[bool]$s[4])))}",
    "$sh=$tb.CreateType()",
    "function FpHI($h){$q=[byte[]]::new(52);if($sh::GetFileInformationByHandle($h,$q)){@([BitConverter]::ToUInt32($q,0),[BitConverter]::ToUInt32($q,28),[BitConverter]::ToUInt32($q,44),[BitConverter]::ToUInt32($q,48))}else{$null}}",
    "function FpShareOk($cand,$canon){if($cand.Length -lt 2 -or $cand[1] -ne ':' -or !$canon.StartsWith('\\\\')){return $true};$sb=[Text.StringBuilder]::new(1024);[uint32]$n=1024;$rc=$sh::WNetGetConnectionW($cand.Substring(0,2),$sb,[ref]$n);if($rc -ne 0 -or $sb.Length -eq 0){return $false};$shN=$sb.ToString().TrimEnd('\\');$canon.Equals($shN,$O) -or $canon.StartsWith($shN+'\\',$O)}",
    "function FpSame($cand,$vVol,$vHi,$vLo){$ch=$sh::CreateFileW((FpExt $cand),0x00100080,7,$Z,3,0x02200000,$Z);if($ch -eq $Z -or $ch -eq $H1){return $false};try{$ci=FpHI $ch;if(!$ci -or ($ci[0] -band 1024) -ne 0 -or ($ci[0] -band 16) -ne 0){return $false};return ($ci[1] -eq $vVol -and $ci[2] -eq $vHi -and $ci[3] -eq $vLo)}finally{[void]$sh::CloseHandle($ch)}}",
    "function FpQW([string]$a){'\"'+(($a -replace '(\\\\*)\"','$1$1\\\"') -replace '(\\\\+)$','$1$1')+'\"'}",
    "$sr=if($env:SystemRoot){$env:SystemRoot}else{'C:\\Windows'};$ex=\"$sr\\explorer.exe\"",
    "$vh=$sh::CreateFileW((FpExt $p),0x00100080,7,$Z,3,0x02200000,$Z);if($vh -eq $Z -or $vh -eq $H1){exit 2}",
    "try{$vi=FpHI $vh;if(!$vi -or ($vi[0] -band 1024) -ne 0 -or ($vi[0] -band 16) -ne 0){exit 2};$sel='';if($al -and $al.Length -le 259 -and (FpShareOk $al $p) -and (FpSame $al $vi[1] $vi[2] $vi[3])){$sel=$al};if(!$sel -and $p.Length -le 259){$sel=$p};if(!$sel){$sb=[Text.StringBuilder]::new(4096);$sl=$sh::GetShortPathNameW((FpExt $p),$sb,4096);if($sl -gt 0 -and $sl -lt 4096){$ss=$sb.ToString();if($ss.StartsWith('\\\\?\\UNC\\',$O)){$ss='\\\\'+$ss.Substring(8)}elseif($ss.StartsWith('\\\\?\\')){$ss=$ss.Substring(4)};if($ss.Length -le 259 -and (FpSame $ss $vi[1] $vi[2] $vi[3])){$sel=$ss}}};if(!$sel){exit 4};if(!$sel.Contains(',')){$psi=[Diagnostics.ProcessStartInfo]::new($ex,'/select,'+(FpQW $sel));$psi.UseShellExecute=$false;$psi.WorkingDirectory=$sr;if(![Diagnostics.Process]::Start($psi)){exit 3}}else{$okSel=$false;$co=$sh::CoInitializeEx($Z,2);try{$pidl=$sh::ILCreateFromPathW($sel);if($pidl -ne $Z){try{if($sh::SHOpenFolderAndSelectItems($pidl,0,$Z,0) -ge 0){$okSel=$true}}finally{$sh::ILFree($pidl)}}}finally{if($co -ge 0){$sh::CoUninitialize()}};if(!$okSel){$par=Split-Path -Parent $sel;if($par){$psi=[Diagnostics.ProcessStartInfo]::new($ex,(FpQW $par));$psi.UseShellExecute=$false;$psi.WorkingDirectory=$sr;if(![Diagnostics.Process]::Start($psi)){exit 3}}else{exit 3}}}}finally{[void]$sh::CloseHandle($vh)}",
  ].join(";");
  return Buffer.from(script, "utf16le").toString("base64");
}

const WIN_SRV_TERM_CHILD_TPL = [
  "$fpEap=$ErrorActionPreference;$ErrorActionPreference='Stop';",
  "$c=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__CFG__'))|ConvertFrom-Json;",
  "$ok=$false;$go=$false;",
  "try{",
  "Set-Location -LiteralPath ([string]$c.d) -EA 1;",
  "$gp=(Get-Location).ProviderPath;",
  "[IO.Directory]::SetCurrentDirectory([string]$c.d);",
  "if($gp){",
  "$da=[Runtime.InteropServices.DllImportAttribute];$ca=$da.GetConstructor([type[]]@([string]));$fi=[Reflection.FieldInfo[]]@($da.GetField('CharSet'),$da.GetField('SetLastError'));",
  "$tb=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly([Reflection.AssemblyName]'FpSCA',[Reflection.Emit.AssemblyBuilderAccess]::Run).DefineDynamicModule('M').DefineType('FpSCN',0x100181);",
  "$sp=@(@('CreateFileW',[IntPtr],@([string],[uint32],[uint32],[IntPtr],[uint32],[uint32],[IntPtr])),@('GetFileInformationByHandle',[bool],@([IntPtr],[byte[]])),@('CloseHandle',[bool],@([IntPtr])));",
  "foreach($x in $sp){$m=$tb.DefineMethod($x[0],0x2016,$x[1],[type[]]$x[2]);$m.SetImplementationFlags(128);$m.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ca,[object[]]@('kernel32'),$fi,[object[]]@([Runtime.InteropServices.CharSet]3,$true)))};",
  "$cn=$tb.CreateType();",
  "function FpExtC([string]$x){$r=if($x.Length -eq 2 -and $x[1] -eq ':'){$x+'\\'}else{$x};if($r.StartsWith('\\\\?\\')){$r}elseif($r.StartsWith('\\\\')){'\\\\?\\UNC\\'+$r.Substring(2)}else{'\\\\?\\'+$r}};",
  "function FpChk([string]$p){$h=$cn::CreateFileW($p,0x00100080,7,[IntPtr]::Zero,3,0x02200000,[IntPtr]::Zero);if($h -eq [IntPtr]::Zero -or $h -eq [IntPtr](-1)){return $false};try{$q=[byte[]]::new(52);if(-not $cn::GetFileInformationByHandle($h,$q)){return $false};$a=[BitConverter]::ToUInt32($q,0);$v=[int64][BitConverter]::ToUInt32($q,28);$hi=[int64][BitConverter]::ToUInt32($q,44);$lo=[int64][BitConverter]::ToUInt32($q,48);return (($a -band 1024) -eq 0 -and ($a -band 16) -ne 0 -and $v -eq [int64]$c.v -and $hi -eq [int64]$c.h -and $lo -eq [int64]$c.l)}finally{[void]$cn::CloseHandle($h)}};",
  "if((FpChk '.') -and (FpChk (FpExtC $gp))){$ok=$true}",
  "}",
  "}catch{$ok=$false};",
  "try{",
  "$cl=New-Object IO.Pipes.NamedPipeClientStream('.',[string]$c.p,[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous);",
  "try{",
  "$cl.Connect(2500);",
  "$msg=if($ok){'OK:'+[string]$c.t}else{'BAD:'+[string]$c.t};",
  "$bt=[Text.Encoding]::UTF8.GetBytes($msg+\"`n\");",
  "$cl.Write($bt,0,$bt.Length);$cl.Flush();",
  "if($ok){$buf=[byte[]]::new(128);$got=New-Object Text.StringBuilder;$sw=[Diagnostics.Stopwatch]::StartNew();while($sw.ElapsedMilliseconds -lt 2500){$ar=$cl.BeginRead($buf,0,$buf.Length,$null,$null);$rem=[Math]::Max(1,2500-[int]$sw.ElapsedMilliseconds);if(-not $ar.AsyncWaitHandle.WaitOne($rem)){break};$nr=$cl.EndRead($ar);if($nr -le 0){break};[void]$got.Append([Text.Encoding]::UTF8.GetString($buf,0,$nr));if($got.ToString().IndexOf(\"`n\") -ge 0){break}};if($got.ToString().Trim() -eq ('GO:'+[string]$c.t)){$go=$true}}",
  "}finally{$cl.Dispose()}",
  "}catch{$go=$false};",
  "if(-not $ok -or -not $go){exit 77};$ErrorActionPreference=$fpEap",
].join("");

const WIN_SRV_TERM_CHILD_TPL_B64 = Buffer.from(WIN_SRV_TERM_CHILD_TPL, "utf8").toString("base64");

/**
 * Builds a compiler-free PowerShell `-EncodedCommand` launcher for registered Windows native terminal
 * dispatch with verified directory handle pinning, short/drive alias support, duplex current-user-ACL'd
 * `NamedPipeServerStream` bounded child ack (`OK:<tok>` <-> `GO:<tok>`), and distinct exit codes:
 * - `0`: child confirmed exact directory handle `(vol, hi, lo)`
 * - `79`: confirmed `wt.exe` launch failure (safe to fall back to PowerShell)
 * - `77`: directory identity mismatch (`BAD:<tok>` / reparse point)
 * - `78`: handoff unconfirmed timeout
 */
export function buildWindowsVerifiedTerminalEncodedCommand(
  absDir: string,
  opts: {
    aliasDir?: string | null;
    wtPath?: string | null;
    psPath: string;
    childShellPath?: string | null;
    preferPowerShell: boolean;
  },
): string {
  const b64Dir = Buffer.from(absDir, "utf8").toString("base64");
  const b64Alias = opts.aliasDir ? Buffer.from(opts.aliasDir, "utf8").toString("base64") : "";
  const b64Wt = opts.wtPath ? Buffer.from(opts.wtPath, "utf8").toString("base64") : "";
  const b64Ps = Buffer.from(opts.childShellPath || opts.psPath, "utf8").toString("base64");
  const useWt = !opts.preferPowerShell && Boolean(opts.wtPath);
  const script = [
    "$ErrorActionPreference='Stop'",
    "$O=[StringComparison]5;$Z=[IntPtr]::Zero;$H1=[IntPtr](-1)",
    "$sr=if($env:SystemRoot){$env:SystemRoot}else{'C:\\Windows'}",
    `$d=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Dir}')).Replace('/','\\')`,
    `$al=if('${b64Alias}'){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Alias}')).Replace('/','\\')}else{''}`,
    `$wt=if('${b64Wt}'){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Wt}'))}else{''}`,
    `$px=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Ps}'))`,
    "function FpR([string]$c){if($c.Length -eq 2 -and $c[1] -eq ':'){$c+'\\'}else{$c}}",
    "function FpExt([string]$x){$r=FpR $x;if($r.StartsWith('\\\\?\\')){$r}elseif($r.StartsWith('\\\\')){'\\\\?\\UNC\\'+$r.Substring(2)}else{'\\\\?\\'+$r}}",
    "function FpQW([string]$a){'\"'+(($a -replace '(\\\\*)\"','$1$1\\\"') -replace '(\\\\+)$','$1$1')+'\"'}",
    "$da=[Runtime.InteropServices.DllImportAttribute];$ca=$da.GetConstructor([type[]]@([string]));$fi=[Reflection.FieldInfo[]]@($da.GetField('CharSet'),$da.GetField('SetLastError'))",
    "$tb=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly([Reflection.AssemblyName]'FpSrvTA',[Reflection.Emit.AssemblyBuilderAccess]::Run).DefineDynamicModule('M').DefineType('FpSrvT',0x100181)",
    "$specs=@(@('CreateFileW',[IntPtr],@([string],[uint32],[uint32],[IntPtr],[uint32],[uint32],[IntPtr])),@('GetFileInformationByHandle',[bool],@([IntPtr],[byte[]])),@('GetShortPathNameW',[uint32],@([string],[Text.StringBuilder],[uint32])),@('CloseHandle',[bool],@([IntPtr])))",
    "foreach($s in $specs){$m=$tb.DefineMethod($s[0],0x2016,$s[1],[type[]]$s[2]);$m.SetImplementationFlags(128);$m.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ca,[object[]]@('kernel32'),$fi,[object[]]@([Runtime.InteropServices.CharSet]3,$true)))}",
    "$nt=$tb.CreateType()",
    "function FpHI($h){$q=[byte[]]::new(52);if($nt::GetFileInformationByHandle($h,$q)){@([BitConverter]::ToUInt32($q,0),[BitConverter]::ToUInt32($q,28),[BitConverter]::ToUInt32($q,44),[BitConverter]::ToUInt32($q,48))}else{$null}}",
    "function FpSameD($cand,$vVol,$vHi,$vLo){$ch=$nt::CreateFileW((FpExt $cand),0x00100080,7,$Z,3,0x02200000,$Z);if($ch -eq $Z -or $ch -eq $H1){return $false};try{$ci=FpHI $ch;if(!$ci -or ($ci[0] -band 1024) -ne 0 -or ($ci[0] -band 16) -eq 0){return $false};return ($ci[1] -eq $vVol -and $ci[2] -eq $vHi -and $ci[3] -eq $vLo)}finally{[void]$nt::CloseHandle($ch)}}",
    "function FpReadLine($srv,$remMs){$buf=[byte[]]::new(128);$got=New-Object Text.StringBuilder;$sw=[Diagnostics.Stopwatch]::StartNew();while($sw.ElapsedMilliseconds -lt $remMs){$ar=$srv.BeginRead($buf,0,$buf.Length,$null,$null);$w=[Math]::Max(1,$remMs-[int]$sw.ElapsedMilliseconds);if(-not $ar.AsyncWaitHandle.WaitOne($w)){return $null};$nr=$srv.EndRead($ar);if($nr -le 0){break};[void]$got.Append([Text.Encoding]::UTF8.GetString($buf,0,$nr));if($got.ToString().IndexOf(\"`n\") -ge 0){break}};$got.ToString().Trim()}",
    "$vh=$nt::CreateFileW((FpExt $d),0x00100080,7,$Z,3,0x02200000,$Z);if($vh -eq $Z -or $vh -eq $H1){exit 77}",
    "try{",
    "$vi=FpHI $vh;if(!$vi -or ($vi[0] -band 1024) -ne 0 -or ($vi[0] -band 16) -eq 0){exit 77}",
    "$w='';$rd=FpR $d;if($rd.Length -le 247){$w=$rd}else{$sb=[Text.StringBuilder]::new(4096);$sl=$nt::GetShortPathNameW((FpExt $d),$sb,4096);if($sl -gt 0 -and $sl -lt 4096){$ss=$sb.ToString();if($ss.StartsWith('\\\\?\\UNC\\',$O)){$ss='\\\\'+$ss.Substring(8)}elseif($ss.StartsWith('\\\\?\\')){$ss=$ss.Substring(4)};$rss=FpR $ss;if($rss.Length -le 247 -and (FpSameD $ss $vi[1] $vi[2] $vi[3])){$w=$rss}};if(!$w -and $al){$ral=FpR $al;if($ral.Length -le 247 -and (FpSameD $al $vi[1] $vi[2] $vi[3])){$w=$ral}}};if(!$w){exit 4}",
    "$pn='fp-'+[Guid]::NewGuid().ToString('N');$tk=[Guid]::NewGuid().ToString('N')",
    "$jb=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@{d=$w;v=[int64]$vi[1];h=[int64]$vi[2];l=[int64]$vi[3];p=$pn;t=$tk}|ConvertTo-Json -Compress)))",
    `$ct=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${WIN_SRV_TERM_CHILD_TPL_B64}'))`,
    "$ic=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ct.Replace('__CFG__',$jb)))",
    "$psSec=New-Object IO.Pipes.PipeSecurity;$psSec.SetAccessRuleProtection($true,$false);$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;$psSec.AddAccessRule((New-Object IO.Pipes.PipeAccessRule($sid,[IO.Pipes.PipeAccessRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow)))",
    "$srv=New-Object IO.Pipes.NamedPipeServerStream($pn,[IO.Pipes.PipeDirection]::InOut,1,[IO.Pipes.PipeTransmissionMode]::Byte,[IO.Pipes.PipeOptions]::Asynchronous,1024,1024,$psSec)",
    "try{",
    "$ar=$srv.BeginWaitForConnection($null,$null);$pw=if($w.StartsWith('\\\\')){$sr}else{$w};$proc=$null",
    useWt
      ? "$psi=[Diagnostics.ProcessStartInfo]::new($wt,'new-tab -d '+(FpQW($pw.Replace(';','\\;')))+' -- '+(FpQW $px)+' -NoExit -EncodedCommand '+$ic);$psi.UseShellExecute=$false;$psi.WorkingDirectory=$sr;try{$proc=[Diagnostics.Process]::Start($psi)}catch{exit 79};if(!$proc){exit 79}"
      : "$psi=[Diagnostics.ProcessStartInfo]::new($px,'-NoExit -EncodedCommand '+$ic);$psi.UseShellExecute=$true;$psi.WorkingDirectory=$pw;try{$proc=[Diagnostics.Process]::Start($psi)}catch{exit 78};if(!$proc){exit 78}",
    "$sw=[Diagnostics.Stopwatch]::StartNew();$waitMs=7000;$conn=$false",
    "while($sw.ElapsedMilliseconds -lt $waitMs){if($ar.AsyncWaitHandle.WaitOne(40)){$srv.EndWaitForConnection($ar);$conn=$true;break};" +
      (useWt
        ? "if($proc.HasExited -and $proc.ExitCode -ne 0){exit 79}"
        : "if($proc.HasExited){if($ar.AsyncWaitHandle.WaitOne(120)){$srv.EndWaitForConnection($ar);$conn=$true};break}") +
      "}",
    "if(!$conn){" + (useWt ? "" : "try{if(!$proc.HasExited){$proc.Kill()}}catch{};") + "exit 78}",
    "$rem=[Math]::Max(50,$waitMs-[int]$sw.ElapsedMilliseconds);$line=FpReadLine $srv $rem",
    "if($line -eq ('OK:'+$tk)){$gb=[Text.Encoding]::UTF8.GetBytes('GO:'+$tk+\"`n\");$srv.Write($gb,0,$gb.Length);$srv.Flush();exit 0}",
    "try{$nb=[Text.Encoding]::UTF8.GetBytes(\"NO`n\");$srv.Write($nb,0,$nb.Length);$srv.Flush()}catch{};exit 77",
    "}finally{try{$srv.Dispose()}catch{}}",
    "}finally{[void]$nt::CloseHandle($vh)}",
  ].join(";");
  return Buffer.from(script, "utf16le").toString("base64");
}

/**
 * Builds the fixed-size Base64 `-EncodedCommand` PowerShell launcher + UTF-8 stdin JSON payload
 * used by `launchNativeSshTerminal` on Windows. Carrying `{ wt, px, ssh, a }` over redirected stdin
 * keeps the outer `powershell.exe` command line strictly fixed-size (~9.8 KB, immune to Windows'
 * 32,767-unit `CreateProcessW` limit even for maximum-length POSIX paths with quotes/apostrophes!)
 * while authenticating child `Process::Start($p)` over a current-user-ACL'd duplex NamedPipe:
 * - `exit 0`: child confirmed `OK:<tk>` after `ssh.exe` started cleanly
 * - `exit 79`: confirmed pre-start failure or authenticated `FAIL:<tk>` (safe to fall back to direct `ssh.exe`)
 * - `exit 78`: `HANDOFF_UNCONFIRMED` after payload dispatch (NEVER fall back to avoid duplicate `ssh.exe`)
 * - `exit 77`: child started `ssh.exe` and it exited non-zero immediately (NEVER fall back)
 */
export function buildWindowsVerifiedSshTerminalEncodedCommand(opts: {
  wtPath: string;
  shellPath: string;
  sshPath: string;
  sshArgs: readonly string[];
  timeoutMs?: number;
}): { encodedCommand: string; stdin: string } {
  const budgetMs = Math.max(2000, Math.min(7000, Math.floor(opts.timeoutMs ?? 5500)));
  const stdin = `${JSON.stringify({
    wt: opts.wtPath,
    px: opts.shellPath,
    ssh: opts.sshPath,
    a: Array.from(opts.sshArgs),
  })}\n`;
  const script = [
    "$ErrorActionPreference='Stop'",
    "$sr=if($env:SystemRoot){$env:SystemRoot}else{'C:\\Windows'}",
    "$inRdr=[IO.StreamReader]::new([Console]::OpenStandardInput(65536),[Text.Encoding]::UTF8,$false,65536)",
    "$cfgJson=$inRdr.ReadToEnd().Trim();$inRdr.Dispose()",
    "if(-not $cfgJson){exit 79}",
    "$cfg=$cfgJson|ConvertFrom-Json",
    "$wt=[string]$cfg.wt;$px=[string]$cfg.px;$ssh=[string]$cfg.ssh",
    "$a=@($cfg.a|ForEach-Object{[string]$_})",
    "function FpWinArg([string]$s){if($s.Length -eq 0){return '\"\"'};if($s -notmatch '[\\s\"]'){return $s};'\"'+(($s -replace '(\\\\*)\"','$1$1\\\"') -replace '(\\\\*)$','$1$1')+'\"'}",
    "$pn='fp-ssh-'+[Guid]::NewGuid().ToString('N');$tk=[Guid]::NewGuid().ToString('N')",
    "$pSrv=$null;$dispatched=$false;$exitCode=79",
    `$dlMs=${budgetMs};$dlStartTick=[Diagnostics.Stopwatch]::GetTimestamp();$dlEndTick=$dlStartTick+[int64](([double]$dlMs/1000.0)*[Diagnostics.Stopwatch]::Frequency);$dlSw=[Diagnostics.Stopwatch]::StartNew()`,
    "try{",
    "$pSec=New-Object IO.Pipes.PipeSecurity;$pSec.SetAccessRuleProtection($true,$false)",
    "$pSec.AddAccessRule((New-Object IO.Pipes.PipeAccessRule([Security.Principal.WindowsIdentity]::GetCurrent().User,[IO.Pipes.PipeAccessRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow)))",
    "$pSrv=New-Object IO.Pipes.NamedPipeServerStream($pn,[IO.Pipes.PipeDirection]::InOut,1,[IO.Pipes.PipeTransmissionMode]::Byte,[IO.Pipes.PipeOptions]::Asynchronous,1024,65536,$pSec)",
    "$pAr=$pSrv.BeginWaitForConnection($null,$null)",
    "$connCap=[Math]::Max(500,[int]($dlMs*0.55))",
    "$pInner='function FpA([string]$s){if($s.Length -eq 0){return ''\"\"''};if($s -notmatch ''[\\s\"]''){return $s};''\"''+(($s -replace ''(\\\\*)\"'',''$1$1\\\"'') -replace ''(\\\\*)$'',''$1$1'')+''\"''};$cl=New-Object IO.Pipes.NamedPipeClientStream(''.'','''+$pn+''',[IO.Pipes.PipeDirection]::InOut);$pr=$null;try{$cl.Connect('+$connCap+');$rdr=New-Object IO.StreamReader($cl,[Text.Encoding]::UTF8,$false,4096,$true);$line=$rdr.ReadLine();if($null -eq $line){exit 78};$j=$line|ConvertFrom-Json;if($j.t -ne '''+$tk+'''){exit 77};$je=[int64]$j.e;$qRes=[int64](0.25*[Diagnostics.Stopwatch]::Frequency);if($je -gt 0 -and ([Diagnostics.Stopwatch]::GetTimestamp()+$qRes) -ge $je){exit 79};$a=@($j.a|ForEach-Object{[string]$_});$p=New-Object Diagnostics.ProcessStartInfo;$p.FileName=[string]$j.s;$p.Arguments=($a|ForEach-Object{FpA $_})-join'' '';$p.UseShellExecute=$false;if($je -gt 0 -and ([Diagnostics.Stopwatch]::GetTimestamp()+$qRes) -ge $je){exit 79};try{$pr=[Diagnostics.Process]::Start($p)}catch{$pr=$null};$st=if($null -eq $pr){''FAIL:''}elseif(-not $pr.WaitForExit(150) -or $pr.ExitCode -eq 0){''OK:''}else{''EXITED:''};$ack=[Text.Encoding]::UTF8.GetBytes($st+'''+$tk+'''+\"`n\");try{$cl.Write($ack,0,$ack.Length);$cl.Flush()}catch{}}finally{$cl.Dispose()};if($pr){$pr.WaitForExit();exit $pr.ExitCode}else{exit 78}'",
    "$pB64=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($pInner))",
    "$psi=[Diagnostics.ProcessStartInfo]::new($wt,'new-tab -- '+(FpWinArg $px)+' -NoProfile -EncodedCommand '+$pB64);$psi.UseShellExecute=$false;$psi.WorkingDirectory=$sr",
    "$pr=[Diagnostics.Process]::Start($psi)",
    "if($pr){",
    "$conn=$false",
    "while($dlSw.ElapsedMilliseconds -lt $connCap){if($pAr.AsyncWaitHandle.WaitOne(40)){try{$pSrv.EndWaitForConnection($pAr);$conn=$true}catch{};break};if($pr.HasExited -and $pr.ExitCode -ne 0){break}}",
    "if($conn){",
    "$bRem=$dlMs-[int]$dlSw.ElapsedMilliseconds",
    "if($bRem -ge 300){",
    "$dispatched=$true;$exitCode=78",
    "$pay=[Text.Encoding]::UTF8.GetBytes(((@{s=$ssh;a=$a;t=$tk;e=$dlEndTick}|ConvertTo-Json -Compress)+\"`n\"))",
    "$wrRem=[Math]::Min(1200,[Math]::Max(1,$dlMs-[int]$dlSw.ElapsedMilliseconds))",
    "$wrAr=$pSrv.BeginWrite($pay,0,$pay.Length,$null,$null)",
    "if($wrAr.AsyncWaitHandle.WaitOne($wrRem)){",
    "$pSrv.EndWrite($wrAr);$pSrv.Flush()",
    "$abuf=[byte[]]::new(128);$agot=[Text.StringBuilder]::new(128)",
    "while($dlSw.ElapsedMilliseconds -lt $dlMs){$rdAr=$pSrv.BeginRead($abuf,0,$abuf.Length,$null,$null);$arem=[Math]::Max(1,$dlMs-[int]$dlSw.ElapsedMilliseconds);if(-not $rdAr.AsyncWaitHandle.WaitOne($arem)){break};$anr=$pSrv.EndRead($rdAr);if($anr -le 0){break};[void]$agot.Append([Text.Encoding]::UTF8.GetString($abuf,0,$anr));if($agot.ToString().IndexOf(\"`n\") -ge 0){break}}",
    "$ackLine=$agot.ToString().Trim()",
    "if($ackLine -eq ('OK:'+$tk)){$exitCode=0}elseif($ackLine -eq ('FAIL:'+$tk)){$exitCode=79}elseif($ackLine -eq ('EXITED:'+$tk)){$exitCode=77}",
    "}",
    "}",
    "}",
    "}",
    "}catch{if($dispatched -and $exitCode -ne 79 -and $exitCode -ne 77){$exitCode=78}}finally{if($pSrv){try{$pSrv.Dispose()}catch{}}}",
    "exit $exitCode",
  ].join(";");
  return { encodedCommand: Buffer.from(script, "utf16le").toString("base64"), stdin };
}

/**
 * Builds the Base64 `-EncodedCommand` PowerShell wrapper used by Windows Terminal SSH launch
 * so arbitrary quotes, semicolons, spaces, and Unicode in SSH arguments bypass WT quote reconstruction (#7).
 */
export function buildWindowsEncodedSshLaunchScript(sshPath: string, sshArgs: readonly string[]): string {
  const sshB64 = Buffer.from(sshPath, "utf8").toString("base64");
  const argsB64 = Buffer.from(JSON.stringify(sshArgs), "utf8").toString("base64");
  const inner = [
    "function FpA([string]$s){if($s.Length -eq 0){return '\"\"'};if($s -notmatch '[\\s\"]'){return $s};'\"'+(($s -replace '(\\\\*)\"','$1$1\\\"') -replace '(\\\\*)$','$1$1')+'\"'}",
    `$raw=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${argsB64}'))|ConvertFrom-Json`,
    "$a=@($raw|ForEach-Object{[string]$_})",
    "$p=New-Object Diagnostics.ProcessStartInfo",
    `$p.FileName=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${sshB64}'))`,
    "$p.Arguments=($a|ForEach-Object{FpA $_}) -join ' '",
    "$p.UseShellExecute=$false",
    "$pr=[Diagnostics.Process]::Start($p)",
    "if($pr){$pr.WaitForExit();exit $pr.ExitCode}",
  ].join(";");
  return Buffer.from(inner, "utf16le").toString("base64");
}

/**
 * Opens a verified local directory (or sanitized GVFS `sftp://` directory URI on Linux)
 * directly in the native file manager without ever selecting or executing a file.
 */
export async function launchOpenContainingFolder(
  env: DesktopLaunchEnvironment,
  target: { localPath: string | null; aliasPath?: string | null; remoteUri: string | null },
): Promise<{ effectiveAction: DesktopActionKind; targetLabel: string }> {
  if (!env.hasGuiSession()) {
    throw new Error("No interactive desktop GUI session is available on this host");
  }

  if (!target.localPath && target.remoteUri) {
    const cleanUri = sanitizeSftpUri(target.remoteUri);
    if (!cleanUri) throw new Error("Invalid GVFS SFTP URI");
    if (env.platform !== "linux") {
      throw new Error("URI-only SFTP folder open is only supported on Linux GVFS");
    }
    const gdbusPath = await resolvePosixExecForEnv(env, "gdbus");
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
            "org.freedesktop.FileManager1.ShowFolders",
            `[${JSON.stringify(cleanUri)}]`,
            "",
          ],
          detached: false,
        });
        return { effectiveAction: "open-containing-folder", targetLabel: "Files" };
      } catch {
        // Fall through to `gio open` on the verified directory URI.
      }
    }
    const gioPath = await resolvePosixExecForEnv(env, "gio");
    if (gioPath) {
      await env.exec({ command: gioPath, args: ["open", cleanUri], detached: true });
      return { effectiveAction: "open-containing-folder", targetLabel: "Files" };
    }
    throw new Error("Neither org.freedesktop.FileManager1 (gdbus) nor gio is available to open the GVFS folder");
  }

  if (!target.localPath) {
    throw new Error("Missing local directory path for Open Containing Folder");
  }

  const absDir = env.platform === "win32" ? target.localPath : pathPosix.resolve(target.localPath);

  if (env.platform === "darwin") {
    await env.exec({ command: "/usr/bin/open", args: ["--", absDir], detached: true });
    return { effectiveAction: "open-containing-folder", targetLabel: "Finder" };
  }

  if (env.platform === "win32") {
    const explorerPath =
      (await resolveWindowsExecForEnv(env, "explorer.exe", absDir)) ?? defaultTrustedWindowsPath("explorer.exe");
    if (absDir.length > 259) {
      const psPath =
        (await resolveWindowsExecForEnv(env, "powershell.exe", absDir)) ??
        defaultTrustedWindowsPath("powershell.exe");
      await env.exec({
        command: psPath,
        args: [
          "-NoProfile",
          "-NonInteractive",
          "-EncodedCommand",
          buildWindowsVerifiedExplorerAliasCommand(absDir, target.aliasPath, {
            explorerPath,
            mode: "folder",
            requireDir: true,
          }),
        ],
        cwd: getTrustedWindowsSystemRoot(),
        detached: false,
      });
      return { effectiveAction: "open-containing-folder", targetLabel: "File Explorer" };
    }
    await env.exec({
      command: explorerPath,
      args: [absDir],
      cwd: getTrustedWindowsSystemRoot(),
      detached: true,
    });
    return { effectiveAction: "open-containing-folder", targetLabel: "File Explorer" };
  }

  if (env.platform === "linux") {
    const folderUri = posixPathToFileUrl(absDir);
    const gdbusPath = await resolvePosixExecForEnv(env, "gdbus", absDir);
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
            "org.freedesktop.FileManager1.ShowFolders",
            `[${JSON.stringify(folderUri)}]`,
            "",
          ],
          detached: false,
        });
        return { effectiveAction: "open-containing-folder", targetLabel: "Files" };
      } catch {
        // Fall through to gio / xdg-open on the verified directory.
      }
    }
    const gioPath = await resolvePosixExecForEnv(env, "gio", absDir);
    if (gioPath) {
      await env.exec({ command: gioPath, args: ["open", absDir], detached: true });
      return { effectiveAction: "open-containing-folder", targetLabel: "Files" };
    }
    const xdgOpenPath = await resolvePosixExecForEnv(env, "xdg-open", absDir);
    if (xdgOpenPath) {
      await env.exec({ command: xdgOpenPath, args: [absDir], detached: true });
      return { effectiveAction: "open-containing-folder", targetLabel: "Files" };
    }
    throw new Error("Neither gdbus, gio, nor xdg-open is available in trusted absolute PATH locations");
  }

  throw new Error(`Open containing folder is not supported on platform: ${env.platform}`);
}

/**
 * Reveals a verified local file/directory (or sanitized GVFS `sftp://` URI on Linux)
 * using verified absolute executable paths without EVER executing a selected file.
 */
export async function launchRevealInFileManager(
  env: DesktopLaunchEnvironment,
  target: {
    localPath: string | null;
    aliasPath?: string | null;
    remoteUri: string | null;
    remoteMountBaseUri?: string | null;
    containmentRoots?: readonly string[];
  },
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
    const baseUri = target.remoteMountBaseUri ? sanitizeSftpUri(target.remoteMountBaseUri) : null;
    let isAtExportRoot = false;
    if (baseUri) {
      const scope = isSftpUriWithinRootSrv(cleanUri, baseUri);
      if (!scope.within) {
        throw new Error("Target SFTP URI lies outside the verified GVFS mount export root");
      }
      isAtExportRoot = scope.atRoot;
    }
    if (isAtExportRoot && verifiedEntryKind !== "directory") {
      throw new Error("Refusing to reveal a file at the GVFS export root whose parent lies outside the mount");
    }
    let fallbackDirUri = cleanUri;
    if (!isAtExportRoot && verifiedEntryKind !== "directory") {
      const parentClean = deriveParentSftpUriSrv(cleanUri);
      if (!parentClean || (baseUri && !isSftpUriWithinRootSrv(parentClean, baseUri).within)) {
        throw new Error("Parent directory of GVFS reveal target lies outside the verified mount export root");
      }
      fallbackDirUri = parentClean;
    }
    const method = isAtExportRoot ? "org.freedesktop.FileManager1.ShowFolders" : "org.freedesktop.FileManager1.ShowItems";
    const gdbusPath = await resolvePosixExecForEnv(env, "gdbus");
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
            method,
            `[${JSON.stringify(cleanUri)}]`,
            "",
          ],
          detached: false,
        });
        return { effectiveAction: "reveal", targetLabel: "Files" };
      } catch {
        // Fall through to GIO on the verified in-scope directory URI (#13).
      }
    }
    const gioPath = await resolvePosixExecForEnv(env, "gio");
    if (gioPath) {
      await env.exec({ command: gioPath, args: ["open", fallbackDirUri], detached: true });
      return {
        effectiveAction: isAtExportRoot ? "reveal" : "open-containing-folder",
        targetLabel: "Files",
      };
    }
    throw new Error("Neither org.freedesktop.FileManager1 (gdbus) nor gio is available to reveal URI-only GVFS targets");
  }

  if (!target.localPath) {
    throw new Error("Missing local path for file manager reveal");
  }

  const absPath = env.platform === "win32" ? target.localPath : pathPosix.resolve(target.localPath);

  if (env.platform === "darwin") {
    const parentInScope = isRevealParentInScope(absPath, target.containmentRoots, "posix");
    if (!parentInScope) {
      if (verifiedEntryKind !== "directory") {
        throw new Error("Refusing to reveal a file whose parent lies outside the allowed mount or mapping root");
      }
      await env.exec({ command: "/usr/bin/open", args: ["--", absPath], detached: true });
      return { effectiveAction: "reveal", targetLabel: "Finder" };
    }
    await env.exec({ command: "/usr/bin/open", args: ["-R", absPath], detached: true });
    return { effectiveAction: "reveal", targetLabel: "Finder" };
  }

  if (env.platform === "win32") {
    if (verifiedEntryKind === "directory") {
      const explorerPath =
        (await resolveWindowsExecForEnv(env, "explorer.exe", pathWin32.dirname(absPath))) ??
        defaultTrustedWindowsPath("explorer.exe");
      if (absPath.length > 259) {
        const psPath =
          (await resolveWindowsExecForEnv(env, "powershell.exe", pathWin32.dirname(absPath))) ??
          defaultTrustedWindowsPath("powershell.exe");
        await env.exec({
          command: psPath,
          args: [
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            buildWindowsVerifiedExplorerAliasCommand(absPath, target.aliasPath, {
              explorerPath,
              mode: "folder",
              requireDir: true,
            }),
          ],
          cwd: getTrustedWindowsSystemRoot(),
          detached: false,
        });
        return { effectiveAction: "reveal", targetLabel: "File Explorer" };
      }
      await env.exec({
        command: explorerPath,
        args: [absPath],
        cwd: getTrustedWindowsSystemRoot(),
        detached: true,
      });
      return { effectiveAction: "reveal", targetLabel: "File Explorer" };
    }
    if (!isRevealParentInScope(absPath, target.containmentRoots, "win32")) {
      throw new Error("Refusing to reveal a file whose parent lies outside the allowed mount or mapping root");
    }
    const psPath =
      (await resolveWindowsExecForEnv(env, "powershell.exe", pathWin32.dirname(absPath))) ??
      defaultTrustedWindowsPath("powershell.exe");
    await env.exec({
      command: psPath,
      args: [
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        buildWindowsPidlRevealEncodedCommand(absPath, target.aliasPath),
      ],
      cwd: getTrustedWindowsSystemRoot(),
      detached: false,
    });
    return { effectiveAction: "reveal", targetLabel: "File Explorer" };
  }

  if (env.platform === "linux") {
    const parentInScope = isRevealParentInScope(absPath, target.containmentRoots, "posix");
    if (!parentInScope && verifiedEntryKind !== "directory") {
      throw new Error("Refusing to reveal a file whose parent lies outside the allowed mount or mapping root");
    }
    const revealSelfDir = verifiedEntryKind === "directory" && !parentInScope;
    const fileUri = posixPathToFileUrl(absPath);
    const containingDir = verifiedEntryKind === "directory" ? absPath : pathPosix.dirname(absPath);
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
            revealSelfDir ? "org.freedesktop.FileManager1.ShowFolders" : "org.freedesktop.FileManager1.ShowItems",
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
    return { effectiveAction: revealSelfDir ? "reveal" : "open-containing-folder", targetLabel: "Open containing folder" };
  }

  throw new Error(`File manager reveal is not supported on platform: ${env.platform}`);
}

/**
 * Opens a verified local file or folder with the operating system's registered default application
 * using argv-only trusted absolute executable paths (zero shell interpretation).
 */
export async function launchOpenWithDefaultApp(
  env: DesktopLaunchEnvironment,
  target:
    | string
    | { localPath: string | null; aliasPath?: string | null; remoteUri: string | null; remoteMountBaseUri?: string | null },
): Promise<{ targetLabel: string }> {
  if (!env.hasGuiSession()) {
    throw new Error("No interactive desktop GUI session is available on this host");
  }
  const localPath = typeof target === "string" ? target : target.localPath;
  const aliasPath = typeof target === "string" ? null : (target.aliasPath ?? null);
  const remoteUri = typeof target === "string" ? null : target.remoteUri;
  const remoteMountBaseUri = typeof target === "string" ? null : (target.remoteMountBaseUri ?? null);

  if (!localPath && remoteUri) {
    if (env.platform !== "linux") {
      throw new Error("URI-only SFTP default-app open is only supported on Linux GVFS");
    }
    const cleanUri = sanitizeSftpUri(remoteUri);
    if (!cleanUri) throw new Error("Invalid GVFS SFTP URI");
    if (remoteMountBaseUri) {
      const baseClean = sanitizeSftpUri(remoteMountBaseUri);
      if (!baseClean || !isSftpUriWithinRootSrv(cleanUri, baseClean).within) {
        throw new Error("Target SFTP URI lies outside the verified GVFS mount export root");
      }
    }
    const gioPath = await resolvePosixExecForEnv(env, "gio");
    if (!gioPath) {
      throw new Error("gio is required to open URI-only GVFS targets with the default application");
    }
    await env.exec({ command: gioPath, args: ["open", cleanUri], detached: true });
    return { targetLabel: "Default App" };
  }

  if (!localPath) {
    throw new Error("Default app open requires a verified local path or Linux GVFS URI");
  }

  const absPath = env.platform === "win32" ? localPath : pathPosix.resolve(localPath);

  if (env.platform === "darwin") {
    await env.exec({ command: "/usr/bin/open", args: ["--", absPath], detached: true });
    return { targetLabel: "Default App" };
  }

  if (env.platform === "win32") {
    const explorerPath =
      (await resolveWindowsExecForEnv(env, "explorer.exe", pathWin32.dirname(absPath))) ??
      defaultTrustedWindowsPath("explorer.exe");
    if (absPath.length > 259) {
      const psPath =
        (await resolveWindowsExecForEnv(env, "powershell.exe", pathWin32.dirname(absPath))) ??
        defaultTrustedWindowsPath("powershell.exe");
      await env.exec({
        command: psPath,
        args: [
          "-NoProfile",
          "-NonInteractive",
          "-EncodedCommand",
          buildWindowsVerifiedExplorerAliasCommand(absPath, aliasPath, {
            explorerPath,
            mode: "open-default",
            requireDir: false,
          }),
        ],
        cwd: getTrustedWindowsSystemRoot(),
        detached: false,
      });
      return { targetLabel: "Default App" };
    }
    await env.exec({ command: explorerPath, args: [absPath], cwd: getTrustedWindowsSystemRoot(), detached: true });
    return { targetLabel: "Default App" };
  }

  if (env.platform === "linux") {
    const gioPath = await resolvePosixExecForEnv(env, "gio", pathPosix.dirname(absPath));
    if (gioPath) {
      await env.exec({ command: gioPath, args: ["open", absPath], detached: true });
      return { targetLabel: "Default App" };
    }
    const xdgOpenPath = await resolvePosixExecForEnv(env, "xdg-open", pathPosix.dirname(absPath));
    if (xdgOpenPath) {
      await env.exec({ command: xdgOpenPath, args: [absPath], detached: true });
      return { targetLabel: "Default App" };
    }
    throw new Error("Neither gio nor xdg-open is available in trusted absolute PATH locations");
  }

  throw new Error(`Default app open is not supported on platform: ${env.platform}`);
}

export type WindowsTerminalDefaultShellPref =
  | { kind: "legacy_powershell" }
  | { kind: "explicit_pwsh"; executable: string }
  | { kind: "prefer_pwsh_preview" }
  | { kind: "prefer_pwsh" };

function expandWindowsEnvVars(raw: string, envVars: NodeJS.ProcessEnv): string {
  return raw.replace(/%([^%]+)%/g, (full, name: string) => {
    const key = Object.keys(envVars).find((k) => k.toLowerCase() === name.toLowerCase());
    return key && envVars[key] !== undefined ? envVars[key]! : full;
  });
}

/**
 * Inspects a Windows Terminal `settings.json` payload to honor the user's configured default PowerShell
 * profile (e.g., PowerShell 7.7.0 `pwsh.exe`, PowerShell Preview, or explicit Windows PowerShell 5.1).
 */
/**
 * Strips JSONC `//` line comments, `/* ... *\/` block comments, and trailing commas before `}` or `]`
 * while preserving all quoted JSON string contents verbatim (matching Windows Terminal's jsoncpp parser).
 */
export function stripJsonCommentsAndTrailingCommas(raw: string): string {
  const input = raw.startsWith("\uFEFF") ? raw.slice(1) : raw;
  // Pass 1: strip // and /* ... */ comments outside strings
  let noComments = "";
  let inString = false;
  let escaped = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inString) {
      noComments += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      noComments += ch;
      continue;
    }
    if (ch === "/" && i + 1 < input.length && input[i + 1] === "/") {
      i += 1;
      while (i + 1 < input.length && input[i + 1] !== "\n") {
        i += 1;
      }
      continue;
    }
    if (ch === "/" && i + 1 < input.length && input[i + 1] === "*") {
      i += 1;
      while (i + 1 < input.length) {
        i += 1;
        if (input[i] === "*" && i + 1 < input.length && input[i + 1] === "/") {
          i += 1;
          break;
        }
      }
      continue;
    }
    noComments += ch;
  }

  // Pass 2: strip trailing commas before `}` or `]` outside strings
  let out = "";
  inString = false;
  escaped = false;
  for (let i = 0; i < noComments.length; i += 1) {
    const ch = noComments[i];
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === ",") {
      let j = i + 1;
      while (j < noComments.length && /\s/.test(noComments[j])) {
        j += 1;
      }
      if (j < noComments.length && (noComments[j] === "}" || noComments[j] === "]")) {
        continue;
      }
    }
    out += ch;
  }
  return out;
}

export function parseWindowsTerminalDefaultShellPref(
  rawJson: string,
  envVars: NodeJS.ProcessEnv = process.env,
): WindowsTerminalDefaultShellPref {
  const withoutBom = rawJson.startsWith("\uFEFF") ? rawJson.slice(1) : rawJson;
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(withoutBom);
  } catch {
    try {
      parsed = JSON.parse(stripJsonCommentsAndTrailingCommas(withoutBom));
    } catch {
      return { kind: "prefer_pwsh" };
    }
  }
  if (!parsed || typeof parsed !== "object") return { kind: "prefer_pwsh" };
  const record = parsed as Record<string, unknown>;
  const defaultProfile = typeof record.defaultProfile === "string" ? record.defaultProfile.trim() : "";
  if (!defaultProfile) return { kind: "prefer_pwsh" };
  const dpLower = defaultProfile.toLowerCase();
  const LEGACY_PS_GUID = "{61c54bbd-c2c6-5271-96e7-009a87ff44bf}";
  const PWSH_PREVIEW_GUID = "{a3a2e83a-884a-5379-baa8-16f193a13b21}";

  const profilesObj =
    record.profiles && typeof record.profiles === "object"
      ? (record.profiles as Record<string, unknown>)
      : null;
  const list = Array.isArray(profilesObj?.list) ? profilesObj.list : [];
  let matchedProf: Record<string, unknown> | null = null;
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const prof = item as Record<string, unknown>;
    const guid = typeof prof.guid === "string" ? prof.guid.trim() : "";
    const name = typeof prof.name === "string" ? prof.name.trim() : "";
    if ((guid && guid.toLowerCase() === dpLower) || (name && name.toLowerCase() === dpLower)) {
      matchedProf = prof;
      break;
    }
  }
  if (matchedProf) {
    const rawCmd =
      typeof matchedProf.commandline === "string"
        ? matchedProf.commandline.trim()
        : typeof matchedProf.commandLine === "string"
          ? matchedProf.commandLine.trim()
          : "";
    if (rawCmd) {
      let exe = "";
      const quoted = /^"([^"]+)"/.exec(rawCmd);
      if (quoted) {
        exe = quoted[1];
      } else {
        const unquotedExe = /^(.+?\.exe)(?:\s|$)/i.exec(rawCmd);
        exe = unquotedExe ? unquotedExe[1] : rawCmd.split(/\s+/)[0] ?? "";
      }
      exe = expandWindowsEnvVars(exe, envVars).replaceAll("/", "\\");
      if (/(?:^|\\)powershell\.exe$/i.test(exe)) {
        if (!exe.includes("\\") || isTrustedWindowsInstallPath(exe, envVars)) {
          return { kind: "legacy_powershell" };
        }
      }
      if (/\\pwsh(?:-preview)?\.exe$/i.test(exe) && isTrustedWindowsInstallPath(exe, envVars)) {
        return { kind: "explicit_pwsh", executable: exe };
      }
    }
    const guid = typeof matchedProf.guid === "string" ? matchedProf.guid.trim().toLowerCase() : "";
    const name = typeof matchedProf.name === "string" ? matchedProf.name.trim() : "";
    if (guid === LEGACY_PS_GUID || name.toLowerCase() === "windows powershell") {
      return { kind: "legacy_powershell" };
    }
    if (guid === PWSH_PREVIEW_GUID || /preview/i.test(name)) {
      return { kind: "prefer_pwsh_preview" };
    }
    return { kind: "prefer_pwsh" };
  }
  if (dpLower === LEGACY_PS_GUID || dpLower === "windows powershell") {
    return { kind: "legacy_powershell" };
  }
  if (dpLower === PWSH_PREVIEW_GUID || dpLower === "powershell preview") {
    return { kind: "prefer_pwsh_preview" };
  }
  return { kind: "prefer_pwsh" };
}

async function resolvePreferredWindowsShellForEnv(
  env: DesktopLaunchEnvironment,
  preferredTerminalId: string | undefined,
  fallbackPsPath: string,
  forbiddenDir?: string,
  envVars: NodeJS.ProcessEnv = process.env,
): Promise<string> {
  if (preferredTerminalId === "powershell") {
    return fallbackPsPath;
  }
  const isDefaultResolver = env.resolveExecutablePath === defaultResolveExecutablePath;
  let pref: WindowsTerminalDefaultShellPref = { kind: "prefer_pwsh" };
  if (isDefaultResolver) {
    const localAppData = envVars.LOCALAPPDATA?.trim();
    if (localAppData && /^[a-zA-Z]:\\/.test(localAppData)) {
      const settingsCandidates = [
        pathWin32.join(localAppData, "Packages", "Microsoft.WindowsTerminal_8wekyb3d8bbwe", "LocalState", "settings.json"),
        pathWin32.join(localAppData, "Packages", "Microsoft.WindowsTerminalPreview_8wekyb3d8bbwe", "LocalState", "settings.json"),
        pathWin32.join(localAppData, "Microsoft", "Windows Terminal", "settings.json"),
      ];
      for (const settingsPath of settingsCandidates) {
        try {
          const raw = await readFile(settingsPath, "utf8");
          pref = parseWindowsTerminalDefaultShellPref(raw, envVars);
          break;
        } catch {
          // Try next Windows Terminal settings location.
        }
      }
    }
  }
  if (pref.kind === "legacy_powershell") {
    return fallbackPsPath;
  }
  if (pref.kind === "explicit_pwsh") {
    const ok = await access(pref.executable, constants.F_OK)
      .then(() => !forbiddenDir || !isPathWithin(forbiddenDir, pref.executable, "win32"))
      .catch(() => false);
    if (ok) return pref.executable;
  }
  if (pref.kind === "prefer_pwsh_preview") {
    const previewExe = await resolveWindowsExecForEnv(env, "pwsh-preview.exe", forbiddenDir);
    if (previewExe) return previewExe;
  }
  const pwshExe = await resolveWindowsExecForEnv(env, "pwsh.exe", forbiddenDir);
  return pwshExe ?? fallbackPsPath;
}

/**
 * Resolves the host's configured interactive shell for Paseo integrated terminal launches:
 * - On Windows: resolves the trusted UNC-capable PowerShell executable (`pwsh.exe` or `powershell.exe`,
 *   respecting Windows Terminal's defaultProfile) so direct UNC and out-of-workspace launches never fall
 *   back to `cmd.exe` rejecting UNC working directories.
 * - On POSIX: mirrors Paseo's `resolveDefaultTerminalShell()` (`$SHELL || /bin/sh`) so out-of-workspace
 *   launches preserve `basename(command) === "zsh"` and Paseo's `ZDOTDIR` zsh shell integration.
 */
export async function resolveHostIntegratedTerminalShell(
  env: DesktopLaunchEnvironment,
  envVars: NodeJS.ProcessEnv = process.env,
): Promise<string> {
  if (env.platform === "win32") {
    const fallbackPsPath =
      (await resolveWindowsExecForEnv(env, "powershell.exe")) ?? defaultTrustedWindowsPath("powershell.exe");
    return resolvePreferredWindowsShellForEnv(env, undefined, fallbackPsPath, undefined, envVars);
  }
  const rawShell = envVars.SHELL?.trim();
  if (rawShell && rawShell.startsWith("/") && !/[\0\r\n]/.test(rawShell)) {
    return rawShell;
  }
  return "/bin/sh";
}

/**
 * Opens an allowlisted native OS terminal at the verified local directory,
 * always executing the exact verified absolute executable path outside `localDir`.
 */
export async function launchNativeTerminalAtDir(
  env: DesktopLaunchEnvironment,
  localDir: string,
  preferredTerminalId?: string,
  aliasDir?: string | null,
): Promise<{ targetLabel: string }> {
  if (!env.hasGuiSession()) {
    throw new Error("No interactive desktop GUI session is available on this host");
  }
  const absDir = env.platform === "win32" ? localDir : pathPosix.resolve(localDir);

  if (env.platform === "darwin") {
    const app = preferredTerminalId === "iTerm" ? "iTerm" : "Terminal";
    await env.exec({ command: "/usr/bin/open", args: ["-a", app, absDir], detached: true });
    return { targetLabel: app };
  }

  if (env.platform === "win32") {
    const psPath =
      (await resolveWindowsExecForEnv(env, "powershell.exe", absDir)) ??
      defaultTrustedWindowsPath("powershell.exe");
    const childShellPath = await resolvePreferredWindowsShellForEnv(env, preferredTerminalId, psPath, absDir);
    const wtPath = preferredTerminalId !== "powershell" ? await resolveWindowsExecForEnv(env, "wt.exe", absDir) : null;
    if (wtPath) {
      const wtEncoded = buildWindowsVerifiedTerminalEncodedCommand(absDir, {
        aliasDir,
        wtPath,
        psPath,
        childShellPath,
        preferPowerShell: false,
      });
      try {
        await env.exec({
          command: psPath,
          args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", wtEncoded],
          cwd: getTrustedWindowsSystemRoot(),
          detached: false,
        });
        return { targetLabel: "Windows Terminal" };
      } catch (err) {
        const exitCode = (err as { code?: number | string } | null)?.code;
        // Only fall back to PowerShell on a confirmed Windows Terminal launch failure (exit 79),
        // NEVER on a directory identity mismatch (77) or unconfirmed handoff timeout (78)!
        if (exitCode !== 79 && exitCode !== "79") {
          throw err;
        }
      }
    }
    const psEncoded = buildWindowsVerifiedTerminalEncodedCommand(absDir, {
      aliasDir,
      wtPath: null,
      psPath,
      childShellPath,
      preferPowerShell: true,
    });
    await env.exec({
      command: psPath,
      args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", psEncoded],
      cwd: getTrustedWindowsSystemRoot(),
      detached: false,
    });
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
    const sshPath = await resolveWindowsExecForEnv(env, "ssh.exe");
    if (!sshPath) {
      throw new Error("Trusted OpenSSH client (ssh.exe) was not found in Windows installation directories");
    }
    const { argv, displayPreview } = buildSshArgv({ ...ssh, sshExecutable: sshPath });
    const wtPath = preferredTerminalId !== "powershell" ? await resolveWindowsExecForEnv(env, "wt.exe") : null;
    if (wtPath) {
      const psPath =
        (await resolveWindowsExecForEnv(env, "powershell.exe")) ?? defaultTrustedWindowsPath("powershell.exe");
      const shellPath = await resolvePreferredWindowsShellForEnv(env, preferredTerminalId, psPath);
      const wtSsh = buildWindowsVerifiedSshTerminalEncodedCommand({
        wtPath,
        shellPath,
        sshPath,
        sshArgs: argv.slice(1),
      });
      try {
        await env.exec({
          command: psPath,
          args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", wtSsh.encodedCommand],
          cwd: getTrustedWindowsSystemRoot(),
          detached: false,
          stdin: wtSsh.stdin,
        });
        return { targetLabel: "Windows Terminal (SSH)", preview: displayPreview };
      } catch (err) {
        const exitCode = (err as { code?: number | string } | null)?.code;
        // Only fall back to direct trusted ssh.exe on a confirmed pre-start or FAIL-acked WT launch failure (exit 79),
        // NEVER on a child-started ssh exit (exit 77) or unconfirmed handoff timeout (exit 78)!
        if (exitCode !== 79 && exitCode !== "79") {
          throw err;
        }
      }
    }
    await env.exec({
      command: sshPath,
      args: argv.slice(1),
      cwd: getTrustedWindowsSystemRoot(),
      detached: true,
    });
    return { targetLabel: "OpenSSH", preview: displayPreview };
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
