import { execFile } from "node:child_process";
import { access, constants, stat } from "node:fs/promises";
import { dirname, isAbsolute, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { isSafeSshHost, isSafeSshUser, quotePosixSingleArg } from "../../shared/frames";
import type { DesktopActionKind, EntryKind } from "../../shared/schemas";

const execFileAsync = promisify(execFile);

export interface ExecCommand {
  command: string;
  args: string[];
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

async function defaultExec(cmd: ExecCommand): Promise<void> {
  await execFileAsync(cmd.command, cmd.args, {
    timeout: 8000,
    maxBuffer: 128 * 1024,
  });
}

export function createDefaultLaunchEnv(): DesktopLaunchEnvironment {
  return {
    platform: process.platform,
    hasGuiSession: () => {
      if (process.platform === "darwin" || process.platform === "win32") return true;
      return Boolean(process.env.DISPLAY?.trim() || process.env.WAYLAND_DISPLAY?.trim());
    },
    isExecutableAvailable: defaultIsExecutableAvailable,
    exec: defaultExec,
  };
}

export interface TerminalAdapterDescriptor {
  id: string;
  label: string;
}

const LINUX_TERMINALS: Array<{ id: string; label: string; bin: string; cwdArgs: (dir: string) => string[]; execArgs: (argv: string[]) => string[] }> = [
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
  if (input.port !== undefined && input.port !== null && (!Number.isInteger(input.port) || input.port < 1 || input.port > 65535)) {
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
 * Reveals a local file or directory in the OS file manager without ever executing the selected file.
 */
export async function launchRevealInFileManager(
  env: DesktopLaunchEnvironment,
  localPath: string,
  entryKind: EntryKind,
): Promise<{ effectiveAction: DesktopActionKind; targetLabel: string }> {
  if (!env.hasGuiSession()) {
    throw new Error("No interactive desktop GUI session is available on this host");
  }
  const absPath = env.platform === "win32" ? localPath : resolve(localPath);

  if (env.platform === "darwin") {
    await env.exec({ command: "/usr/bin/open", args: ["-R", absPath] });
    return { effectiveAction: "reveal", targetLabel: "Finder" };
  }

  if (env.platform === "win32") {
    const args = entryKind === "directory" ? [absPath] : [`/select,${absPath}`];
    await env.exec({ command: "explorer.exe", args });
    return { effectiveAction: "reveal", targetLabel: "File Explorer" };
  }

  if (env.platform === "linux") {
    const fileUri = absPath.startsWith("sftp://") ? absPath : pathToFileURL(absPath).href;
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
        });
        return { effectiveAction: "reveal", targetLabel: "Files" };
      } catch {
        // Fall through to opening containing directory only (never executing the file itself).
      }
    }
    const containingDir = entryKind === "directory" ? absPath : dirname(absPath);
    await env.exec({ command: "xdg-open", args: [containingDir] });
    return { effectiveAction: "open-containing-folder", targetLabel: "Open containing folder" };
  }

  throw new Error(`File manager reveal is not supported on platform: ${env.platform}`);
}

/**
 * Opens an allowlisted native OS terminal at the verified local directory, passing the path strictly as data.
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
    await env.exec({ command: "/usr/bin/open", args: ["-a", app, absDir] });
    return { targetLabel: app };
  }

  if (env.platform === "win32") {
    if (preferredTerminalId !== "powershell" && (await env.isExecutableAvailable("wt.exe"))) {
      await env.exec({ command: "wt.exe", args: ["new-tab", "--startingDirectory", absDir] });
      return { targetLabel: "Windows Terminal" };
    }
    await env.exec({
      command: "powershell.exe",
      args: ["-NoExit", "-Command", "Set-Location", "-LiteralPath", absDir],
    });
    return { targetLabel: "PowerShell" };
  }

  if (env.platform === "linux") {
    const candidates = preferredTerminalId && preferredTerminalId !== "auto"
      ? LINUX_TERMINALS.filter((t) => t.id === preferredTerminalId)
      : LINUX_TERMINALS;
    for (const term of candidates) {
      if (await env.isExecutableAvailable(term.bin)) {
        await env.exec({ command: term.bin, args: term.cwdArgs(absDir) });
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
      await env.exec({ command: "wt.exe", args: ["new-tab", "--", ...argv] });
      return { targetLabel: "Windows Terminal (SSH)", preview: displayPreview };
    }
    throw new Error("Windows Terminal (wt.exe) is required to launch native SSH sessions safely");
  }

  if (env.platform === "linux") {
    const candidates = preferredTerminalId && preferredTerminalId !== "auto"
      ? LINUX_TERMINALS.filter((t) => t.id === preferredTerminalId)
      : LINUX_TERMINALS;
    for (const term of candidates) {
      if (await env.isExecutableAvailable(term.bin)) {
        await env.exec({ command: term.bin, args: term.execArgs(argv) });
        return { targetLabel: `${term.label} (SSH)`, preview: displayPreview };
      }
    }
    throw new Error("No supported Linux terminal emulator found to run SSH");
  }

  if (env.platform === "darwin") {
    // Pass argv safely to osascript without string-interpolating untrusted shell code:
    // osascript reads argv via `on run argv`, concatenates already-validated tokens cleanly.
    const app = preferredTerminalId === "iTerm" ? "iTerm" : "Terminal";
    const script =
      app === "iTerm"
        ? 'on run argv\nset cmd to item 1 of argv\ntell application "iTerm" to create window with default profile command cmd\nend run'
        : 'on run argv\nset cmd to item 1 of argv\ntell application "Terminal"\nactivate\ndo script cmd\nend tell\nend run';
    const commandLine = argv.map((token) => quotePosixSingleArg(token)).join(" ");
    await env.exec({ command: "/usr/bin/osascript", args: ["-e", script, commandLine] });
    return { targetLabel: `${app} (SSH)`, preview: displayPreview };
  }

  throw new Error(`Native SSH terminal launch is not supported on platform: ${env.platform}`);
}
