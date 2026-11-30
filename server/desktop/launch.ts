import { execFile, spawn } from "node:child_process";
import { access, constants, stat } from "node:fs/promises";
import { dirname, isAbsolute, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { isSafeSshHost, isSafeSshUser, quotePosixSingleArg } from "../../shared/frames";
import type { DesktopActionKind, EntryKind } from "../../shared/schemas";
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
  exec: CommandExecutor;
}

async function defaultIsExecutableAvailable(executable: string): Promise<boolean> {
  if (isAbsolute(executable)) {
    return access(executable, constants.X_OK)
      .then(() => true)
      .catch(() => false);
  }
  const checker = process.platform === "win32" ? "where.exe" : "/usr/bin/which";
  return execFileAsync(checker, [executable], { timeout: 1500, maxBuffer: 64 * 1024 })
    .then(() => true)
    .catch(() => false);
}

/**
 * Separates short-lived synchronous IPC probes (like `gdbus`) from interactive GUI spawns.
 * Interactive GUI terminals and file managers launch detached (`unref()`) so they are NEVER
 * terminated by an 8-second RPC timeout.
 */
async function defaultExec(cmd: ExecCommand): Promise<void> {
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

function detectInteractiveGuiSession(platform: NodeJS.Platform): boolean {
  if (platform === "linux") {
    return Boolean(process.env.DISPLAY?.trim() || process.env.WAYLAND_DISPLAY?.trim());
  }
  if (platform === "darwin") {
    // Reject obvious headless SSH-only daemon sessions with no Aqua GUI session indicators.
    if (process.env.SSH_CONNECTION && !process.env.TERM_PROGRAM && !process.env.__CF_USER_TEXT_ENCODING) {
      return false;
    }
    return true;
  }
  if (platform === "win32") {
    // Reject non-interactive Windows service sessions (Session 0 / SYSTEM).
    const sessionName = process.env.SESSIONNAME?.trim().toLowerCase() ?? "";
    if (sessionName === "services") return false;
    return true;
  }
  return false;
}

export function createDefaultLaunchEnv(): DesktopLaunchEnvironment {
  return {
    platform: process.platform,
    hasGuiSession: () => detectInteractiveGuiSession(process.platform),
    isExecutableAvailable: defaultIsExecutableAvailable,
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
    if (await env.isExecutableAvailable("wt.exe")) out.push("wt");
    if (await env.isExecutableAvailable("powershell.exe")) out.push("powershell");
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

/** Builds the exact OpenSSH argv array for an interactive remote terminal at `remoteDir`. */
export function buildSshArgv(input: {
  host: string;
  user?: string | null;
  port?: number | null;
  remoteDir: string;
}): { argv: string[]; displayPreview: string } {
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
  const remoteCmd = `cd ${quotePosixSingleArg(input.remoteDir)} && exec "$SHELL" -l`;
  const argv = ["ssh", "-t"];
  if (input.port && input.port !== 22) {
    argv.push("-p", String(input.port));
  }
  argv.push(dest, remoteCmd);
  const preview = argv.map((arg, idx) => (idx === argv.length - 1 ? quotePosixSingleArg(arg) : arg)).join(" ");
  return { argv, displayPreview: preview };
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

  // Handle sanitized URI-only GVFS targets on Linux WITHOUT calling path.resolve().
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
    const args = verifiedEntryKind === "directory" ? [absPath] : [`/select,${absPath}`];
    await env.exec({ command: "explorer.exe", args, detached: true });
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
 * On Windows, sets the working directory strictly via OS process `cwd` (NEVER passing
 * untrusted paths into PowerShell `-Command` or Windows Terminal's `;`-delimited CLI grammar!).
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
    if (preferredTerminalId !== "powershell" && (await env.isExecutableAvailable("wt.exe"))) {
      // `-d .` inherits the OS-set `cwd` so untrusted path characters (like `;`) NEVER enter wt.exe's parser!
      await env.exec({ command: "wt.exe", args: ["new-tab", "-d", "."], cwd: absDir, detached: true });
      return { targetLabel: "Windows Terminal" };
    }
    // Launch PowerShell directly with OS-set `cwd` and NO `-Command` argument at all!
    await env.exec({ command: "powershell.exe", args: ["-NoExit"], cwd: absDir, detached: true });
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
 * Opens an allowlisted native OS terminal running OpenSSH directly into `remoteDir`.
 */
export async function launchNativeSshTerminal(
  env: DesktopLaunchEnvironment,
  ssh: { host: string; user?: string | null; port?: number | null; remoteDir: string },
  preferredTerminalId?: string,
): Promise<{ targetLabel: string; preview: string }> {
  if (!env.hasGuiSession()) {
    throw new Error("No interactive desktop GUI session is available on this host");
  }
  const { argv, displayPreview } = buildSshArgv(ssh);

  if (env.platform === "win32") {
    if (await env.isExecutableAvailable("wt.exe")) {
      const wtSafeArgs = argv.map(escapeWindowsTerminalArg);
      await env.exec({ command: "wt.exe", args: ["new-tab", "--", ...wtSafeArgs], detached: true });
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
