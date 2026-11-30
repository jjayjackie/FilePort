import { execFile, spawn } from "node:child_process";
import { access, constants, stat } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve } from "node:path";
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
  /** Resolves a bare executable name to a trusted absolute path independent of `forbiddenDir`. */
  resolveExecutablePath?: (executable: string, forbiddenDir?: string) => Promise<string | null>;
  exec: CommandExecutor;
}

function getTrustedWindowsSystemRoot(): string {
  const raw = process.env.SystemRoot?.trim() || process.env.windir?.trim();
  if (raw && /^[a-zA-Z]:\\/.test(raw)) return raw;
  return "C:\\Windows";
}

function defaultTrustedWindowsPath(executable: string): string {
  const lower = executable.toLowerCase();
  const sysRoot = getTrustedWindowsSystemRoot();
  if (lower === "explorer.exe") return `${sysRoot}\\explorer.exe`;
  if (lower === "powershell.exe") return `${sysRoot}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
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
 * Resolves a Windows executable to an absolute trusted path WITHOUT searching untrusted `cwd`
 * (mitigating Node/libuv Windows `CreateProcessW` `cwd`-first search behavior).
 */
export async function resolveTrustedWindowsExecutable(
  executable: string,
  forbiddenDir?: string,
): Promise<string | null> {
  const sysRoot = getTrustedWindowsSystemRoot();
  const lower = executable.toLowerCase();
  const directCandidates: string[] = [];

  if (lower === "explorer.exe") {
    directCandidates.push(join(sysRoot, "explorer.exe"), join(sysRoot, "System32", "explorer.exe"));
  } else if (lower === "powershell.exe") {
    directCandidates.push(join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"));
  } else if (lower === "wt.exe") {
    const localAppData = process.env.LOCALAPPDATA?.trim();
    if (localAppData && /^[a-zA-Z]:\\/.test(localAppData)) {
      directCandidates.push(join(localAppData, "Microsoft", "WindowsApps", "wt.exe"));
    }
  } else if (isAbsolute(executable)) {
    directCandidates.push(executable);
  }

  for (const candidate of directCandidates) {
    if (forbiddenDir && isPathWithin(forbiddenDir, candidate, "win32")) continue;
    const ok = await access(candidate, constants.F_OK)
      .then(() => true)
      .catch(() => false);
    if (ok) return candidate;
  }

  // Fallback: run `System32\where.exe` with `cwd: sysRoot` (NEVER untrusted user dir) and reject anything under forbiddenDir.
  const whereExe = join(sysRoot, "System32", "where.exe");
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
      return candidate;
    }
  } catch {
    // Executable not found on PATH.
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
    if (!resolved) return null;
    if (forbiddenDir && isPathWithin(forbiddenDir, resolved, "win32")) return null;
    return resolved;
  }
  if (await env.isExecutableAvailable(executable)) {
    return defaultTrustedWindowsPath(executable);
  }
  return null;
}

async function defaultResolveExecutablePath(executable: string, forbiddenDir?: string): Promise<string | null> {
  if (process.platform === "win32") {
    return resolveTrustedWindowsExecutable(executable, forbiddenDir);
  }
  if (isAbsolute(executable)) {
    return access(executable, constants.X_OK)
      .then(() => executable)
      .catch(() => null);
  }
  return execFileAsync("/usr/bin/which", [executable], { timeout: 1500, maxBuffer: 64 * 1024 })
    .then(({ stdout }) => stdout.trim().split(/\r?\n/)[0]?.trim() || null)
    .catch(() => null);
}

async function defaultIsExecutableAvailable(executable: string): Promise<boolean> {
  const resolved = await defaultResolveExecutablePath(executable);
  return Boolean(resolved);
}

/**
 * Separates short-lived synchronous IPC probes (like `gdbus`) from interactive GUI spawns.
 * Interactive GUI terminals and file managers launch detached (`unref()`) so they are NEVER
 * terminated by an 8-second RPC timeout.
 * On Windows, refuses to spawn a bare relative executable name when `cwd` is specified.
 */
async function defaultExec(cmd: ExecCommand): Promise<void> {
  if (process.platform === "win32" && !/^[a-zA-Z]:\\/.test(cmd.command)) {
    throw new Error(`Refusing to execute non-absolute Windows command path: ${cmd.command}`);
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

export function detectInteractiveGuiSession(
  platform: NodeJS.Platform,
  envVars: NodeJS.ProcessEnv = process.env,
): boolean {
  if (platform === "linux") {
    return Boolean(envVars.DISPLAY?.trim() || envVars.WAYLAND_DISPLAY?.trim());
  }
  if (platform === "darwin") {
    if (envVars.SSH_CONNECTION && !envVars.TERM_PROGRAM && !envVars.__CF_USER_TEXT_ENCODING) {
      return false;
    }
    return true;
  }
  if (platform === "win32") {
    const sessionName = envVars.SESSIONNAME?.trim().toLowerCase() ?? "";
    if (sessionName === "services") return false;
    const username = (envVars.USERNAME?.trim() ?? "").toUpperCase();
    if (
      !sessionName &&
      (username === "SYSTEM" ||
        username === "LOCAL SERVICE" ||
        username === "NETWORK SERVICE" ||
        username.endsWith("$"))
    ) {
      return false;
    }
    return true;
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
  if (env.platform === "darwin") {
    const out: string[] = ["Terminal"];
    const hasIterm = await stat("/Applications/iTerm.app")
      .then((st) => st.isDirectory())
      .catch(() => false);
    if (hasIterm) out.push("iTerm");
    return out;
  }
  if (env.platform === "win32") {
    const out: string[] = [];
    if (await resolveWindowsExecForEnv(env, "wt.exe")) out.push("wt");
    if (await resolveWindowsExecForEnv(env, "powershell.exe")) out.push("powershell");
    return out;
  }
  if (env.platform === "linux") {
    const out: string[] = [];
    for (const term of LINUX_TERMINALS) {
      if (await env.isExecutableAvailable(term.bin)) out.push(term.id);
    }
    return out;
  }
  return [];
}

/** Escapes semicolons per Microsoft Windows Terminal subcommand delimiter rules (`;` -> `\;`). */
export function escapeWindowsTerminalArg(arg: string): string {
  return arg.replaceAll(";", "\\;");
}

/**
 * Builds the exact OpenSSH argv array for an interactive remote terminal.
 * Strictly gates POSIX `cd '...' && exec "$SHELL" -l` on `remoteFlavor === "posix"` AND
 * `remoteShellFlavor === "posix"`. For Windows/cmd/PowerShell/unknown remote shells, launches
 * clean interactive `ssh -t [-p port] [user@]host` without injecting POSIX shell syntax!
 */
export function buildSshArgv(input: {
  host: string;
  user?: string | null;
  port?: number | null;
  remoteDir: string;
  remoteFlavor?: PlatformFlavor;
  remoteShellFlavor?: RemoteShellFlavor;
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
  const shellFlavor = input.remoteShellFlavor ?? (flavor === "posix" ? "posix" : "unknown");
  const canPosixAutoCd = flavor === "posix" && shellFlavor === "posix";

  const argv = ["ssh", "-t"];
  if (input.port && input.port !== 22) {
    argv.push("-p", String(input.port));
  }
  argv.push(dest);

  if (canPosixAutoCd) {
    const remoteCmd = `cd ${quotePosixSingleArg(input.remoteDir)} && exec "$SHELL" -l`;
    argv.push(remoteCmd);
    const preview = argv.map((arg, idx) => (idx === argv.length - 1 ? quotePosixSingleArg(arg) : arg)).join(" ");
    return { argv, displayPreview: safeTruncate(preview, 1024), autoCdApplied: true };
  }

  const baseCmd = argv.join(" ");
  return {
    argv,
    displayPreview: safeTruncate(`${baseCmd} (manual cd: ${input.remoteDir})`, 1024),
    autoCdApplied: false,
  };
}

/**
 * Reveals a verified local file/directory (or sanitized GVFS `sftp://` URI on Linux)
 * without EVER executing a selected file.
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
    if (await env.isExecutableAvailable("gdbus")) {
      await env.exec({
        command: "gdbus",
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
    await env.exec({ command: "/usr/bin/open", args: ["-R", absPath], detached: false });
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
    if (await env.isExecutableAvailable("gdbus")) {
      try {
        await env.exec({
          command: "gdbus",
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
    const containingDir = verifiedEntryKind === "directory" ? absPath : dirname(absPath);
    await env.exec({ command: "xdg-open", args: [containingDir], detached: true });
    return { effectiveAction: "open-containing-folder", targetLabel: "Open containing folder" };
  }

  throw new Error(`File manager reveal is not supported on platform: ${env.platform}`);
}

/**
 * Opens an allowlisted native OS terminal at the verified local directory.
 * On Windows, resolves the terminal executable to a trusted absolute path OUTSIDE `localDir`
 * before spawning with `cwd: absDir` (defeating Node/libuv's Windows `cwd`-first search!).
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
    await env.exec({ command: "/usr/bin/open", args: ["-a", app, absDir], detached: false });
    return { targetLabel: app };
  }

  if (env.platform === "win32") {
    if (preferredTerminalId !== "powershell") {
      const wtPath = await resolveWindowsExecForEnv(env, "wt.exe", absDir);
      if (wtPath) {
        // `-d .` inherits OS-set `cwd` while trusted absolute `wtPath` prevents `cwd` executable hijacking!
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
      if (await env.isExecutableAvailable(term.bin)) {
        await env.exec({ command: term.bin, args: term.cwdArgs(absDir), cwd: absDir, detached: true });
        return { targetLabel: term.label };
      }
    }
    throw new Error("No supported Linux terminal emulator found in PATH");
  }

  throw new Error(`Native terminal launch is not supported on platform: ${env.platform}`);
}

/**
 * Opens an allowlisted native OS terminal running OpenSSH into the remote host/directory.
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
  const { argv, displayPreview } = buildSshArgv(ssh);

  if (env.platform === "win32") {
    const wtPath = await resolveWindowsExecForEnv(env, "wt.exe");
    if (wtPath) {
      const wtSafeArgs = argv.map(escapeWindowsTerminalArg);
      await env.exec({
        command: wtPath,
        args: ["new-tab", "--", ...wtSafeArgs],
        cwd: getTrustedWindowsSystemRoot(),
        detached: true,
      });
      return { targetLabel: "Windows Terminal (SSH)", preview: displayPreview };
    }
    throw new Error("Windows Terminal (wt.exe) is required to launch native SSH sessions safely");
  }

  if (env.platform === "linux") {
    const candidates =
      preferredTerminalId && preferredTerminalId !== "auto"
        ? LINUX_TERMINALS.filter((t) => t.id === preferredTerminalId)
        : LINUX_TERMINALS;
    for (const term of candidates) {
      if (await env.isExecutableAvailable(term.bin)) {
        await env.exec({ command: term.bin, args: term.execArgs(argv), detached: true });
        return { targetLabel: `${term.label} (SSH)`, preview: displayPreview };
      }
    }
    throw new Error("No supported Linux terminal emulator found to run SSH");
  }

  if (env.platform === "darwin") {
    const app = preferredTerminalId === "iTerm" ? "iTerm" : "Terminal";
    const script =
      app === "iTerm"
        ? 'on run argv\nset cmd to item 1 of argv\ntell application "iTerm" to create window with default profile command cmd\nend run'
        : 'on run argv\nset cmd to item 1 of argv\ntell application "Terminal"\nactivate\ndo script cmd\nend tell\nend run';
    const commandLine = argv.map((token) => quotePosixSingleArg(token)).join(" ");
    await env.exec({ command: "/usr/bin/osascript", args: ["-e", script, commandLine], detached: false });
    return { targetLabel: `${app} (SSH)`, preview: displayPreview };
  }

  throw new Error(`Native SSH terminal launch is not supported on platform: ${env.platform}`);
}
