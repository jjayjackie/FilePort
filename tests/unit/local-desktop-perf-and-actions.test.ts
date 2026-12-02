import { build } from "esbuild";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import * as zodMod from "zod";
import type { RegisteredDesktopHostBridge } from "../../client/web";
import {
  type DesktopLaunchEnvironment,
  type ExecCommand,
  launchNativeSshTerminal,
  launchNativeTerminalAtDir,
  launchOpenContainingFolder,
  launchOpenWithDefaultApp,
  launchRevealInFileManager,
  parseWindowsTerminalDefaultShellPref,
} from "../../server/desktop/launch";
import { MountMappingStore } from "../../server/desktop/mappings";
import { MountDiscoveryService } from "../../server/desktop/mounts/index";
import { verifySingleLinuxMountLive } from "../../server/desktop/mounts/linux";
import {
  discoverWindowsMounts,
  verifySingleWindowsMountLive,
  type WinMountExecRunner,
} from "../../server/desktop/mounts/win32";
import { DesktopActionResolver } from "../../server/desktop/resolve";
import { RootManager } from "../../server/roots";
import { FilePortService } from "../../server/service";
import {
  computeWindowsMountId,
  doesDiscoveredMountMatchIdentity,
  parseWindowsNetUseOutput,
  parseWindowsSmbMappingsJson,
} from "../../shared/mount-parsers";
import { type DiscoveredMount, type HostCapabilities, HostSettingsSchema, type MountMapping } from "../../shared/schemas";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url).href);

function normalizeRealm(value: unknown): unknown {
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (let i = 0; i < value.length; i += 1) {
      out.push(normalizeRealm(value[i]));
    }
    return out;
  }
  if (value !== null && typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto === null || proto === Object.prototype || Object.getPrototypeOf(proto) === null) {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = normalizeRealm(v);
      }
      return out;
    }
  }
  return value;
}

function assertDeepEqualPlain(actual: unknown, expected: unknown, message?: string): void {
  assert.deepEqual(normalizeRealm(actual), normalizeRealm(expected), message);
}

function makeCaps(os: "darwin" | "win32" | "linux", hostname: string, hasGui = true): HostCapabilities {
  return {
    hostInstanceId: "b".repeat(64),
    os,
    pathFlavor: os === "win32" ? "win32" : "posix",
    hostname,
    homePath: os === "win32" ? "C:\\Users\\alice" : "/Users/alice",
    allowWiderRootGrants: true,
    supportsNativeDesktopOpen: hasGui,
    desktopOpenUnavailableReason: hasGui ? null : "Headless host",
    supportedDesktopActions: hasGui
      ? ["reveal", "open-default", "open-containing-folder", "open-native-terminal", "open-ssh-terminal"]
      : [],
    availableTerminals: hasGui
      ? os === "win32"
        ? ["wt", "powershell"]
        : os === "linux"
          ? ["gnome-terminal", "konsole", "kitty", "alacritty", "wezterm", "foot", "xterm", "uxterm", "urxvt", "rxvt", "st", "x-terminal-emulator"]
          : ["Terminal", "iTerm"]
      : [],
    fileManagerLabel: os === "win32" ? "explorer" : os === "darwin" ? "finder" : "files",
  };
}

function decodeEncodedCommand(args: readonly string[] | undefined): string {
  const list = args ?? [];
  const idx = list.indexOf("-EncodedCommand");
  if (idx < 0 || typeof list[idx + 1] !== "string") return "";
  return Buffer.from(list[idx + 1], "base64").toString("utf16le");
}

function parseWinStdinPayload(buf: string): {
  action: string;
  isDirectory: boolean;
  terminalId: string;
  lexicalTarget: string;
  lexicalPrefix: string;
  lexicalMountpoint: string;
  expectedMountSource: string;
  fastScript: string;
  goSent: boolean;
} {
  const b64: Record<string, string> = {};
  let action = "";
  let isDirectory = false;
  let terminalId = "";
  let goSent = false;
  for (const raw of buf.replace(/\r\n/g, "\n").split("\n")) {
    const ln = raw.trim();
    if (ln === "GO") goSent = true;
    else if (ln.startsWith("ACT=")) action = ln.slice(4);
    else if (ln === "DIR=1") isDirectory = true;
    else if (ln.startsWith("TERM=")) terminalId = ln.slice(5);
    else if (ln === "PS=1") terminalId = "powershell";
    else if (ln.length > 3 && ln[2] === "+") {
      const k = ln.slice(0, 2);
      b64[k] = (b64[k] ?? "") + ln.slice(3);
    }
  }
  const dec = (k: string) => (b64[k] ? Buffer.from(b64[k], "base64").toString("utf8") : "");
  return {
    action,
    isDirectory,
    terminalId,
    lexicalTarget: dec("LT"),
    lexicalPrefix: dec("LP"),
    lexicalMountpoint: dec("LM"),
    expectedMountSource: dec("ES"),
    fastScript: dec("FS"),
    goSent,
  };
}

function makeWinLaunchStub(
  id: string,
  onFinished?: (payload: ReturnType<typeof parseWinStdinPayload>, chunks: number, script: string) => void,
  opts?: { args?: string[] },
  extraMarkers: readonly string[] = [],
  finalMarker = "===FP_LAUNCH_OK===",
) {
  let buf = "";
  let chunks = 0;
  const script = decodeEncodedCommand(opts?.args);
  const isStdinMode = script.includes("===FP_LAUNCH_READY===");
  let done = !isStdinMode;
  if (!isStdinMode && onFinished) {
    const m = /FromBase64String\('([A-Za-z0-9+/=]+)'\)/.exec(script);
    const parsed = m
      ? (JSON.parse(Buffer.from(m[1], "base64").toString("utf8")) as {
          act?: string;
          dir?: boolean;
          tm?: string;
          lt?: string;
          lp?: string;
          lm?: string;
          es?: string;
        })
      : {};
    onFinished(
      {
        action: parsed.act ?? "",
        isDirectory: Boolean(parsed.dir),
        terminalId: parsed.tm ?? "",
        lexicalTarget: parsed.lt ?? "",
        lexicalPrefix: parsed.lp ?? "",
        lexicalMountpoint: parsed.lm ?? "",
        expectedMountSource: parsed.es ?? "",
        fastScript: script,
        goSent: true,
      },
      0,
      script,
    );
  }
  return {
    id,
    write: async (chunk: string) => {
      chunks += 1;
      buf += chunk;
      if (/(?:^|\r?\n)GO(?:\r?\n|$)/.test(buf)) {
        done = true;
        onFinished?.(parseWinStdinPayload(buf), chunks, script);
      }
    },
    capture: async () => ({
      lines: done ? [...extraMarkers, finalMarker] : ["===FP_LAUNCH_READY==="],
      totalLines: done ? extraMarkers.length + 1 : 1,
    }),
    kill: async () => {},
  };
}

async function loadZeroInstallBundle(options: {
  paseoClients?: Map<string, unknown>;
  initialLocalStorage?: Record<string, string>;
  navigatorMock?: unknown;
} = {}) {
  const [webBuild, localDesktopBuild] = await Promise.all([
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["client/web.ts"],
      bundle: true,
      write: false,
      format: "cjs",
      platform: "neutral",
      target: "es2020",
      mainFields: ["module", "main"],
      external: ["react-native"],
    }),
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["client/local-desktop.ts"],
      bundle: true,
      write: false,
      format: "cjs",
      platform: "neutral",
      target: "es2020",
      mainFields: ["module", "main"],
      external: ["react", "react-native", "@getpaseo/plugin", "@getpaseo/plugin/client", "zod"],
    }),
  ]);

  const storageMap = new Map<string, string>(Object.entries(options.initialLocalStorage ?? {}));
  const sandbox: Record<string, unknown> = {
    console,
    Uint8Array,
    Uint32Array,
    Int16Array,
    DataView,
    ArrayBuffer,
    Map,
    Set,
    WeakMap,
    WeakSet,
    Date,
    Math,
    JSON,
    RegExp,
    Number,
    String,
    Boolean,
    Object,
    Array,
    Promise,
    Error,
    URL,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    crypto: globalThis.crypto,
    ...(options.navigatorMock ? { navigator: options.navigatorMock } : {}),
    localStorage: {
      get length() {
        return storageMap.size;
      },
      key: (idx: number) => [...storageMap.keys()][idx] ?? null,
      getItem: (k: string) => storageMap.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storageMap.set(k, String(v));
      },
      removeItem: (k: string) => {
        storageMap.delete(k);
      },
    },
  };
  sandbox.globalThis = sandbox;

  const evalMod = (code: string, filename: string) => {
    const mod = { exports: {} as Record<string, unknown> };
    const req = (spec: string) => {
      if (spec === "react-native") {
        return { Platform: { OS: "web" }, Pressable: "Pressable", Text: "Text", View: "View" };
      }
      if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client") {
        return {
          defineRpc: (d: unknown) => d,
          defineSettings: (d: unknown) => d,
          getPaseoClient: (serverId?: string) => {
            if (!serverId) return null;
            return options.paseoClients?.get(serverId) ?? null;
          },
        };
      }
      if (spec === "zod") return zodMod;
      throw new Error(`Unexpected require in perf-actions test: ${spec}`);
    };
    const fn = vm.runInNewContext(`(function(require, module, exports) {\n${code}\n})`, sandbox, { filename });
    fn(req, mod, mod.exports);
    return mod.exports;
  };

  const web = evalMod(webBuild.outputFiles[0].text, "web.cjs") as typeof import("../../client/web");
  const localDesktop = evalMod(localDesktopBuild.outputFiles[0].text, "local-desktop.cjs") as typeof import("../../client/local-desktop");
  return { web, localDesktop, storageMap, sandbox };
}

test("Bug #1 (Windows): zero-install restores all 5 desktop actions, uses zero-Add-Type fast path, and routes comma/long reveal to C# fallback", async () => {
  const winProbeLines = [
    "WIN32",
    "HOME=C:\\Users\\victel",
    "GUI=1",
    "===FP_SMB===",
    JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\victel", Status: "OK" }]),
    "===FP_NET===",
    "===FP_VOL_OK=1===",
    "===FP_VOL===",
    "===FP_SSH===",
    "===FP_END===",
  ];

  let verifySpawns = 0;
  let sshSpawns = 0;
  let nextTermMarker = "===FP_LAUNCH_TERM=WT===";
  let nextFinalMarker = "===FP_LAUNCH_OK===";
  const completedLaunches: Array<{
    payload: ReturnType<typeof parseWinStdinPayload>;
    chunks: number;
    script: string;
  }> = [];

  const env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_local",
          label: "DESKTOP-KIEL7HL",
          connections: [{ id: "pipe-local", type: "directPipe", path: "\\\\.\\pipe\\paseo-daemon" }],
        },
        {
          serverId: "srv_imac_remote",
          label: "victel的iMac",
          connections: [{ id: "ssh-imac", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_local",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_local", label: "DESKTOP-KIEL7HL" },
              hosts: [{ serverId: "srv_imac_remote", label: "victel的iMac" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_win_bridge", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_win_bridge", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                return { id: "probe-win", capture: async () => ({ lines: winProbeLines, totalLines: winProbeLines.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                verifySpawns += 1;
                throw new Error("Single-pass executeDesktop must never spawn FilePort Verify");
              }
              if (opts.name === "FilePort SSH") {
                sshSpawns += 1;
                let sshStdin = "";
                let sshDone = false;
                return {
                  id: `ssh-win-${sshSpawns}`,
                  write: async (chunk: string) => {
                    sshStdin += chunk;
                    if (/(?:^|\r?\n)GO(?:\r?\n|$)/.test(sshStdin)) sshDone = true;
                  },
                  capture: async () => ({
                    lines: sshDone ? ["===FP_LAUNCH_OK==="] : ["===FP_LAUNCH_READY==="],
                    totalLines: 1,
                  }),
                  kill: async () => {},
                };
              }
              const extra = opts.name === "FilePort Terminal" && nextFinalMarker === "===FP_LAUNCH_OK===" ? [nextTermMarker] : [];
              return makeWinLaunchStub(
                `launch-win-${completedLaunches.length + 1}`,
                (payload, chunks, script) => {
                  completedLaunches.push({ payload, chunks, script });
                },
                opts,
                extra,
                nextFinalMarker,
              );
            },
          },
        },
      ],
    ]),
  });

  const target = await env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_remote",
    hosts: [
      { serverId: "srv_win_local", label: "DESKTOP-KIEL7HL", status: "online" },
      { serverId: "srv_imac_remote", label: "victel的iMac", status: "online" },
    ],
  });
  assert.equal(target.kind, "remote_bridge");
  if (target.kind !== "remote_bridge") throw new Error("unreachable");

  // Capabilities advertise all 5 desktop actions and both Windows Terminal + PowerShell!
  assertDeepEqualPlain(target.bridge.cachedInfo?.capabilities.supportedDesktopActions, [
    "reveal",
    "open-default",
    "open-containing-folder",
    "open-native-terminal",
    "open-ssh-terminal",
  ]);
  assertDeepEqualPlain(target.bridge.cachedInfo?.capabilities.availableTerminals, ["wt", "powershell"]);

  const baseReq = {
    mode: "remote_mount" as const,
    remoteHostId: "srv_imac_remote",
    remoteHostName: "victel的iMac",
    remoteHomePath: "/Users/victel",
    remotePath: "/Users/victel/Downloads/File/README.md",
    remoteParentDir: "/Users/victel/Downloads/File",
    remoteFlavor: "posix" as const,
    remoteShellFlavor: "posix" as const,
    sshTargetHint: "ssh://victel@192.168.137.12:22",
  };

  // 1. Reveal file -> File Explorer via zero-Add-Type fast path
  const revFile = await target.bridge.executeDesktop({ ...baseReq, targetKind: "file", action: "reveal" });
  assert.equal(revFile.status, "launched");
  assert.equal(revFile.targetLabel, "File Explorer");
  assert.equal(revFile.resolvedLocalPath, "Z:\\Downloads\\File\\README.md");

  // 2. Reveal directory -> File Explorer via zero-Add-Type fast path
  const revDir = await target.bridge.executeDesktop({
    ...baseReq,
    remotePath: "/Users/victel/Downloads/File",
    targetKind: "directory",
    action: "reveal",
  });
  assert.equal(revDir.status, "launched");
  assert.equal(revDir.targetLabel, "File Explorer");

  // 3. Open Containing Folder -> File Explorer via zero-Add-Type fast path
  const openFolder = await target.bridge.executeDesktop({ ...baseReq, targetKind: "file", action: "open-containing-folder" });
  assert.equal(openFolder.status, "launched");
  assert.equal(openFolder.targetLabel, "File Explorer");

  // 4. Open With / Default App -> Default App via zero-Add-Type fast path
  const openDef = await target.bridge.executeDesktop({ ...baseReq, targetKind: "file", action: "open-default" });
  assert.equal(openDef.status, "launched");
  assert.equal(openDef.targetLabel, "Default App");

  // 5. Open External Terminal (Windows Terminal & PowerShell fallback label)
  nextTermMarker = "===FP_LAUNCH_TERM=WT===";
  const openWt = await target.bridge.executeDesktop({ ...baseReq, targetKind: "file", action: "open-native-terminal" });
  assert.equal(openWt.status, "launched");
  assert.equal(openWt.targetLabel, "Windows Terminal");

  nextTermMarker = "===FP_LAUNCH_TERM=PS===";
  const openPs = await target.bridge.executeDesktop({
    ...baseReq,
    targetKind: "file",
    action: "open-native-terminal",
    terminalId: "powershell",
  });
  assert.equal(openPs.status, "launched");
  assert.equal(openPs.targetLabel, "PowerShell");

  // 6. Open SSH Terminal -> still works cleanly
  const openSsh = await target.bridge.executeDesktop({ ...baseReq, targetKind: "directory", action: "open-ssh-terminal" });
  assert.equal(openSsh.status, "launched");
  assert.equal(sshSpawns, 1);

  assert.equal(verifySpawns, 0, "Zero FilePort Verify terminals should be spawned");
  assert.equal(completedLaunches.length, 6);
  for (const launch of completedLaunches) {
    assert.equal(launch.script.includes("Add-Type"), false, `Normal <248-char launch (${launch.payload.action}) MUST NOT invoke Add-Type`);
    assert.equal(launch.payload.fastScript.includes("Add-Type"), false, `Fast verifier (${launch.payload.action}) MUST NOT invoke Add-Type`);
    assert.equal(launch.chunks, 0, `Normal <248-char Windows launch (${launch.payload.action}) MUST run ZERO-STDIN direct -EncodedCommand (immune to ConPTY 254-char Console.In cap), got ${launch.chunks} chunks`);
    assert.equal(launch.payload.expectedMountSource, "\\\\192.168.137.12\\victel");
  }
  assert.equal(completedLaunches[5].payload.terminalId, "powershell");

  // 7. Normal <248-char Windows actions (including comma reveal!) run ZERO-STDIN direct -EncodedCommand (< 24K)
  //    via compiler-free Reflection.Emit; tight budgets fall back to ConPTY-safe <=180B stdin; >=248-char routes to C#!
  const fastCmd = env.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "reveal",
    isDirectory: false,
    lexicalTarget: "Z:\\Downloads\\File\\README.md",
    lexicalPrefix: "Z:\\",
    lexicalMountpoint: "Z:",
  });
  assert.equal(fastCmd.fastPath, true);
  assert.equal(fastCmd.mode, "direct", "Normal Windows reveal MUST run zero-stdin direct -EncodedCommand");
  assert.equal(fastCmd.stdinInput, "");
  assert.equal(fastCmd.script.includes("Add-Type"), false);
  assert.ok(fastCmd.cmdLength <= 24_000, `Fast direct command length ${fastCmd.cmdLength} must stay under budget 24000`);

  const fastStdinFallback = env.localDesktop.buildWindowsVerifiedLaunchCommand(
    {
      action: "reveal",
      isDirectory: false,
      lexicalTarget: "Z:\\Downloads\\File\\README.md",
      lexicalPrefix: "Z:\\",
      lexicalMountpoint: "Z:",
    },
    5_000,
  );
  assert.equal(fastStdinFallback.fastPath, true);
  assert.equal(fastStdinFallback.mode, "stdin");
  assert.ok(fastStdinFallback.cmdLength <= 5_000, `Fast stdin fallback command length ${fastStdinFallback.cmdLength} must stay <= 5000`);
  assert.ok(
    fastStdinFallback.stdinInput
      .split("\n")
      .every((ln) => ln.length <= 200),
    "Every Windows stdin chunk line MUST stay strictly < 254 bytes for Win32 ConPTY Console.In safety",
  );
  assert.ok(fastStdinFallback.script.includes("OpenStandardInput(16384)"), "Windows stdin bootstrap MUST expand Console.In buffer to 16KB");

  const commaCmd = env.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "reveal",
    isDirectory: false,
    lexicalTarget: "Z:\\Downloads\\a,b.txt",
    lexicalPrefix: "Z:\\",
    lexicalMountpoint: "Z:",
  });
  assert.equal(commaCmd.fastPath, true, "Short comma-containing filename reveal MUST use zero-Add-Type fast Reflection.Emit");
  assert.equal(commaCmd.mode, "direct");
  assert.equal(commaCmd.script.includes("Add-Type"), false, "Short comma reveal MUST NOT invoke Add-Type / csc.exe");
  assert.ok(commaCmd.script.includes("SHOpenFolderAndSelectItems") && commaCmd.script.includes("'/select,'+"), "Fast reveal script MUST dispatch /select, for non-comma files and SHOpenFolderAndSelectItems for comma files");

  const longCmd = env.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "reveal",
    isDirectory: false,
    lexicalTarget: `Z:\\${"deep\\".repeat(52)}a,b.txt`,
    lexicalPrefix: "Z:\\",
    lexicalMountpoint: "Z:",
  });
  assert.equal(longCmd.fastPath, false, ">=248-char path MUST route to C# extended-length Win32 fallback");
  assert.ok(longCmd.script.includes("$T::Rv("), "C# reveal script MUST invoke FpWinPath::Rv");
  assert.ok(longCmd.script.includes("$T::QE("), "C# fallback script MUST quote Explorer drive roots via FpWinPath::QE without trailing-backslash escape");
  const longCsB64 = longCmd.stdinInput
    .replace(/\r\n/g, "\n")
    .split("\n")
    .filter((ln) => ln.startsWith("CS+"))
    .map((ln) => ln.slice(3))
    .join("");
  const longCsSrc = Buffer.from(longCsB64, "base64").toString("utf8");
  assert.ok(
    longCsSrc.includes("SHOpenFolderAndSelectItems") && longCsSrc.includes("public static S QE(S r)"),
    "Decoded CS+ payload in long-path reveal MUST contain SHOpenFolderAndSelectItems and FpWinPath.QE",
  );

  // 8. LAUNCH_FAIL / UNSUPPORTED_ACTION map cleanly to unavailable (never launched!)
  nextFinalMarker = "===FP_LAUNCH_BLOCKED=LAUNCH_FAIL===";
  const failLaunch = await target.bridge.executeDesktop({ ...baseReq, targetKind: "file", action: "open-default" });
  assert.equal(failLaunch.status, "unavailable");
  nextFinalMarker = "===FP_LAUNCH_BLOCKED=UNSUPPORTED_ACTION===";
  const unsupLaunch = await target.bridge.executeDesktop({ ...baseReq, targetKind: "file", action: "open-default" });
  assert.equal(unsupLaunch.status, "unavailable");
});

test("Bug #1 (Linux): zero-install restores all 5 actions + 12 terminals, and real POSIX launcher executes gdbus/xdg-open/gnome-terminal IPC cleanly", async () => {
  const linuxProbeLines = [
    "Linux",
    "HOME=/home/alice",
    "GUI=1",
    "===FP_MNT_OK=1===",
    "===FP_MNT===",
    "21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
    "88 21 0:55 / /mnt/imac rw,nosuid,nodev shared:12 - fuse.sshfs alice@prod.internal:/srv/repo rw",
    "===FP_GIO===",
    "===FP_GVFS===",
    "===FP_SSH===",
    "===FP_END===",
  ];

  const launchedArgs: Array<string[]> = [];
  let verifySpawns = 0;
  const env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Linux x86_64", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_lin_local",
          label: "Ubuntu Workstation",
          connections: [{ id: "sock-lin", type: "directSocket", path: "/tmp/paseo-lin.sock" }],
        },
        {
          serverId: "srv_prod_rem",
          label: "Prod Box",
          connections: [{ id: "ssh-prod", type: "remoteSsh", host: "alice@prod.internal", daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_lin_local",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_lin_local", label: "Ubuntu Workstation" },
              hosts: [{ serverId: "srv_prod_rem", label: "Prod Box" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_lin", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
            }),
            create: async () => ({ id: "wks_lin", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                return { id: "probe-lin", capture: async () => ({ lines: linuxProbeLines, totalLines: linuxProbeLines.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                verifySpawns += 1;
                throw new Error("Single-pass Linux launch must not spawn FilePort Verify");
              }
              launchedArgs.push(opts.args ?? []);
              return { id: `launch-lin-${launchedArgs.length}`, capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });

  const target = await env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_prod_rem",
    hosts: [
      { serverId: "srv_lin_local", label: "Ubuntu Workstation", status: "online" },
      { serverId: "srv_prod_rem", label: "Prod Box", status: "online" },
    ],
  });
  assert.equal(target.kind, "remote_bridge");
  if (target.kind !== "remote_bridge") throw new Error("unreachable");

  assertDeepEqualPlain(target.bridge.cachedInfo?.capabilities.supportedDesktopActions, [
    "reveal",
    "open-default",
    "open-containing-folder",
    "open-native-terminal",
    "open-ssh-terminal",
  ]);
  assertDeepEqualPlain(target.bridge.cachedInfo?.capabilities.availableTerminals, [
    "gnome-terminal",
    "konsole",
    "kitty",
    "alacritty",
    "wezterm",
    "foot",
    "xterm",
    "uxterm",
    "urxvt",
    "rxvt",
    "st",
    "x-terminal-emulator",
  ]);

  const baseReq = {
    mode: "remote_mount" as const,
    remoteHostId: "srv_prod_rem",
    remoteHostName: "Prod Box",
    remotePath: "/srv/repo/src/main.ts",
    remoteParentDir: "/srv/repo/src",
    remoteFlavor: "posix" as const,
    remoteShellFlavor: "posix" as const,
    sshTargetHint: "alice@prod.internal",
  };
  const rReveal = await target.bridge.executeDesktop({ ...baseReq, targetKind: "file", action: "reveal" });
  const rFolder = await target.bridge.executeDesktop({ ...baseReq, targetKind: "file", action: "open-containing-folder" });
  const rDefault = await target.bridge.executeDesktop({ ...baseReq, targetKind: "file", action: "open-default" });
  const rTerm = await target.bridge.executeDesktop({
    ...baseReq,
    targetKind: "file",
    action: "open-native-terminal",
    terminalId: "gnome-terminal",
  });
  assert.equal(rReveal.status, "launched");
  assert.equal(rReveal.targetLabel, "Files");
  assert.equal(rFolder.status, "launched");
  assert.equal(rFolder.targetLabel, "Files");
  assert.equal(rDefault.status, "launched");
  assert.equal(rDefault.targetLabel, "Default App");
  assert.equal(rTerm.status, "launched");
  assert.equal(rTerm.targetLabel, "Terminal");
  assert.equal(verifySpawns, 0);
  assert.equal(launchedArgs.length, 4);
  assert.equal(launchedArgs[0][4], "reveal");
  assert.equal(launchedArgs[1][4], "open-containing-folder");
  assert.equal(launchedArgs[2][4], "open-default");
  assert.equal(launchedArgs[3][4], "open-native-terminal");
  assert.equal(launchedArgs[3][6], "gnome-terminal");

  // Real Linux CI execution of POSIX_VERIFIED_LAUNCH_SCRIPT across reveal (gdbus + xdg-open fallback),
  // open-containing-folder, open-default, gnome-terminal IPC (immediate exit 0), and symlink rejection!
  if (process.platform === "linux") {
    const tmpLin = realpathSync(mkdtempSync(join(tmpdir(), "fp-perf-lin-")));
    try {
      const mntDir = join(tmpLin, "share");
      const subDir = join(mntDir, "sub");
      mkdirSync(subDir, { recursive: true });
      const targetFile = join(subDir, "note.txt");
      writeFileSync(targetFile, "hello", "utf8");
      const symFile = join(subDir, "escape.txt");
      symlinkSync("/etc/hosts", symFile);

      const binDir = join(tmpLin, "bin");
      mkdirSync(binDir, { recursive: true });
      const logFile = join(tmpLin, "invocations.log");
      const shellProof = join(tmpLin, "shell-cwd.log");

      // Symlink python3 into isolated binDir
      const sysPy = execFileSync("/bin/sh", ["-c", "command -v python3"], { encoding: "utf8" }).trim();
      symlinkSync(sysPy, join(binDir, "python3"));

      // Stub gdbus (succeeds unless FAKE_GDBUS_FAIL=1)
      const stubGdbus = join(binDir, "gdbus");
      writeFileSync(
        stubGdbus,
        [
          "#!/bin/sh",
          'if [ "$FAKE_GDBUS_FAIL" = "1" ]; then exit 1; fi',
          `printf "GDBUS:%s\\n" "$*" >> ${JSON.stringify(logFile)}`,
          "exit 0",
        ].join("\n"),
        "utf8",
      );
      chmodSync(stubGdbus, 0o755);

      // Stub xdg-open
      const stubXdg = join(binDir, "xdg-open");
      writeFileSync(
        stubXdg,
        ["#!/bin/sh", `printf "XDG:%s\\n" "$*" >> ${JSON.stringify(logFile)}`, "exit 0"].join("\n"),
        "utf8",
      );
      chmodSync(stubXdg, 0o755);

      // Stub gnome-terminal simulating IPC client that launches child in --working-directory and immediately exits 0!
      const stubGnomeTerm = join(binDir, "gnome-terminal");
      writeFileSync(
        stubGnomeTerm,
        [
          "#!/bin/sh",
          'wd=""',
          'while [ "$#" -gt 0 ]; do',
          '  case "$1" in',
          '    --working-directory=*) wd=${1#--working-directory=}; shift ;;',
          '    --) shift; break ;;',
          '    *) shift ;;',
          "  esac",
          "done",
          '(cd "$wd" && exec "$@" >/dev/null 2>&1) &',
          "exit 0",
        ].join("\n"),
        "utf8",
      );
      chmodSync(stubGnomeTerm, 0o755);

      // Stub user shell proving os.execv landed in the verified directory
      const stubShell = join(binDir, "fake-shell");
      writeFileSync(
        stubShell,
        ["#!/bin/sh", `pwd > ${JSON.stringify(shellProof)}`, "exit 0"].join("\n"),
        "utf8",
      );
      chmodSync(stubShell, 0o755);

      const scriptFast = env.localDesktop.POSIX_VERIFIED_LAUNCH_SCRIPT.replace(/^_sleep1\(\).*$/m, "_sleep1() { :; }");
      const runLin = (action: string, isDir: "0" | "1", term: string, lt: string, extraEnv?: Record<string, string>) =>
        execFileSync(
          "/bin/sh",
          ["-c", scriptFast, "fp-launch", "linux", action, isDir, term, lt, "", mntDir, "", "", "", "", "", "", "", "", ""],
          {
            encoding: "utf8",
            env: { ...process.env, PATH: binDir, SHELL: stubShell, ...(extraEnv ?? {}) },
          },
        );

      // a) Reveal file via gdbus ShowItems
      const outGdbus = runLin("reveal", "0", "", targetFile);
      assert.ok(outGdbus.includes("===FP_LAUNCH_OK==="), `Expected gdbus reveal OK, got: ${outGdbus}`);

      // b) Reveal file falls back to xdg-open on containing dir when gdbus fails
      const outFallback = runLin("reveal", "0", "", targetFile, { FAKE_GDBUS_FAIL: "1" });
      assert.ok(outFallback.includes("===FP_LAUNCH_OK==="), `Expected xdg-open fallback OK, got: ${outFallback}`);

      // c) Open containing folder & open-default
      assert.ok(runLin("open-containing-folder", "0", "", targetFile).includes("===FP_LAUNCH_OK==="));
      assert.ok(runLin("open-default", "0", "", targetFile).includes("===FP_LAUNCH_OK==="));

      // d) gnome-terminal IPC (exits 0 while child handshakes OK/GO -> execv fake-shell in verified dir!)
      const outGnome = runLin("open-native-terminal", "0", "gnome-terminal", targetFile);
      assert.ok(outGnome.includes("===FP_LAUNCH_OK==="), `Expected gnome-terminal IPC handoff OK, got: ${outGnome}`);
      // Allow backgrounded fake-shell a moment to flush pwd
      await new Promise<void>((r) => setTimeout(r, 80));
      assert.equal(readFileSync(shellProof, "utf8").trim(), subDir, "gnome-terminal child shell MUST land in verified parent dir");

      // e) Symlink target is strictly blocked before any GUI tool runs!
      const outSym = runLin("open-default", "0", "", symFile);
      assert.ok(outSym.includes("===FP_LAUNCH_BLOCKED=TARGET_SYMLINK_OR_ESCAPE==="), `Symlink must fail closed, got: ${outSym}`);

      const logText = readFileSync(logFile, "utf8");
      assert.ok(logText.includes("GDBUS:") && logText.includes("ShowItems"), `Expected gdbus ShowItems invocation in log:\n${logText}`);
      assert.ok(logText.includes(`XDG:${subDir}`), `Expected xdg-open on containing dir in log:\n${logText}`);
      assert.ok(logText.includes(`XDG:${targetFile}`), `Expected xdg-open on target file in log:\n${logText}`);
    } finally {
      rmSync(tmpLin, { recursive: true, force: true });
    }
  }
});

test("Bug #1 (macOS): zero-install single-pass verified Finder / Default App / Terminal/iTerm + real macOS symlink/missing fail-closed checks", async () => {
  const macProbeLines = [
    "Darwin",
    "HOME=/Users/victel",
    "GUI=1",
    "===FP_MNT_OK=1===",
    "===FP_MNT===",
    "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)",
    "alice@devbox.internal:/srv/repo on /Volumes/devbox (macfuse, nodev, nosuid, synchronous)",
    "===FP_GIO===",
    "===FP_GVFS===",
    "===FP_SSH===",
    "===FP_END===",
  ];

  let verifySpawns = 0;
  const macCalls: Array<string[]> = [];
  const env = await loadZeroInstallBundle({
    navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_mac_local",
          label: "victel-iMac",
          connections: [{ id: "sock-mac", type: "directSocket", path: "/tmp/paseo-mac.sock" }],
        },
        {
          serverId: "srv_dev_rem",
          label: "DevBox",
          connections: [{ id: "ssh-dev", type: "remoteSsh", host: "alice@devbox.internal", daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_mac_local",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_mac_local", label: "victel-iMac" },
              hosts: [{ serverId: "srv_dev_rem", label: "DevBox" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_mac", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
            }),
            create: async () => ({ id: "wks_mac", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                return { id: "probe-mac", capture: async () => ({ lines: macProbeLines, totalLines: macProbeLines.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                verifySpawns += 1;
                throw new Error("Single-pass macOS launch must not spawn FilePort Verify");
              }
              macCalls.push(opts.args ?? []);
              return { id: `launch-mac-${macCalls.length}`, capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });

  const target = await env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_dev_rem",
    hosts: [
      { serverId: "srv_mac_local", label: "victel-iMac", status: "online" },
      { serverId: "srv_dev_rem", label: "DevBox", status: "online" },
    ],
  });
  assert.equal(target.kind, "remote_bridge");
  if (target.kind !== "remote_bridge") throw new Error("unreachable");

  assertDeepEqualPlain(target.bridge.cachedInfo?.capabilities.supportedDesktopActions, [
    "reveal",
    "open-default",
    "open-containing-folder",
    "open-native-terminal",
    "open-ssh-terminal",
  ]);
  const baseReq = {
    mode: "remote_mount" as const,
    remoteHostId: "srv_dev_rem",
    remoteHostName: "DevBox",
    remotePath: "/srv/repo/src/index.ts",
    remoteParentDir: "/srv/repo/src",
    remoteFlavor: "posix" as const,
    remoteShellFlavor: "posix" as const,
    sshTargetHint: "alice@devbox.internal",
  };
  assert.equal((await target.bridge.executeDesktop({ ...baseReq, targetKind: "file", action: "reveal" })).targetLabel, "Finder");
  assert.equal((await target.bridge.executeDesktop({ ...baseReq, targetKind: "file", action: "open-containing-folder" })).targetLabel, "Finder");
  assert.equal((await target.bridge.executeDesktop({ ...baseReq, targetKind: "file", action: "open-default" })).targetLabel, "Default App");
  assert.equal(
    (await target.bridge.executeDesktop({ ...baseReq, targetKind: "file", action: "open-native-terminal", terminalId: "iTerm" })).targetLabel,
    "iTerm",
  );
  assert.equal(verifySpawns, 0);
  assert.equal(macCalls.length, 4);
  assert.equal(macCalls[0][11], "/Volumes/devbox");
  assert.equal(macCalls[0][14], "alice@devbox.internal:/srv/repo");
  assert.equal(macCalls[0][15], "macfuse");

  // Real macOS fail-closed shell/JXA verification (no GUI windows spawned!)
  if (process.platform === "darwin") {
    const tmpMac = realpathSync(mkdtempSync(join(tmpdir(), "fp-perf-mac-")));
    try {
      const prefix = join(tmpMac, "mnt");
      mkdirSync(prefix, { recursive: true });
      const symTarget = join(prefix, "badlink");
      symlinkSync("/etc/hosts", symTarget);
      const symMount = join(tmpMac, "sym-mnt");
      symlinkSync(prefix, symMount);
      const scriptFast = env.localDesktop.POSIX_VERIFIED_LAUNCH_SCRIPT.replace(/^_sleep1\(\).*$/m, "_sleep1() { :; }");
      const outSym = execFileSync(
        "/bin/sh",
        ["-c", scriptFast, "fp-launch", "darwin", "reveal", "0", "", symTarget, "", prefix, "", "", "", "", "", "", "", "", ""],
        { encoding: "utf8" },
      );
      assert.ok(outSym.includes("===FP_LAUNCH_BLOCKED=TARGET_SYMLINK_OR_ESCAPE==="), `macOS symlink must fail closed: ${outSym}`);
      const outMissing = execFileSync(
        "/bin/sh",
        ["-c", scriptFast, "fp-launch", "darwin", "reveal", "0", "", join(prefix, "nope.txt"), "", prefix, "", "", "", "", "", "", "", "", ""],
        { encoding: "utf8" },
      );
      assert.ok(outMissing.includes("===FP_LAUNCH_BLOCKED=TARGET_MISSING==="), `macOS missing target must fail closed: ${outMissing}`);
      const outSymMnt = execFileSync(
        "/bin/sh",
        ["-c", scriptFast, "fp-launch", "darwin", "reveal", "0", "", join(symMount, "a.txt"), "", symMount, "", symMount, "", "", "", "", "", "", ""],
        { encoding: "utf8" },
      );
      assert.ok(outSymMnt.includes("===FP_LAUNCH_BLOCKED=MOUNT_SYMLINK==="), `macOS symlinked mount must fail closed: ${outSymMnt}`);
    } finally {
      rmSync(tmpMac, { recursive: true, force: true });
    }
  }
});

test("Bug #1 & #2 (Real Windows CI): WIN_FAST_VERIFY_LAUNCH_SCRIPT runs with ZERO Add-Type/csc.exe and enforces fail-closed security guards", async () => {
  const env = await loadZeroInstallBundle({});
  const fastSrc = env.localDesktop.WIN_FAST_VERIFY_LAUNCH_SCRIPT;

  // Static invariants on WIN_FAST_VERIFY_LAUNCH_SCRIPT (zero Add-Type, zero PS 5.1 alias collisions, Reflection.Emit deny-delete handle!)
  assert.equal(fastSrc.includes("Add-Type"), false, "WIN_FAST_VERIFY_LAUNCH_SCRIPT MUST NOT invoke Add-Type / csc.exe");
  assert.equal(/\bfunction\s+(?:R|MI|C|E|P|I|D|N|S|F|M|B)\s*\(/.test(fastSrc), false, "WIN_FAST_VERIFY_LAUNCH_SCRIPT MUST NOT define short functions colliding with PowerShell 5.1 aliases");
  assert.ok(
    fastSrc.includes("DefineDynamicAssembly") &&
      fastSrc.includes("CreateFileW") &&
      fastSrc.includes("CreateFileW((FpE $op),0x00100080,7") &&
      fastSrc.includes("GetFileInformationByHandle") &&
      fastSrc.includes("GetFinalPathNameByHandleW") &&
      fastSrc.includes("FpG $h $sb 8") &&
      fastSrc.includes("GetVolumePathNameW") &&
      fastSrc.includes("QueryDosDeviceW") &&
      fastSrc.includes("WNetGetConnectionW") &&
      fastSrc.includes("SHOpenFolderAndSelectItems") &&
      fastSrc.includes("'/select,'+") &&
      fastSrc.includes("CloseHandle"),
    "Windows fast launcher MUST use in-memory Reflection.Emit P/Invoke with open-file-safe share=7, SMB FILE_NAME_OPENED fallback, non-admin GetVolumePathNameW fallback, /select, and SHOpenFolderAndSelectItems",
  );
  assert.ok(fastSrc.includes("(\\\\\\\\[^\\r\\n]+)"), "Windows fast launcher MUST parse net.exe use UNC paths locale-independently");
  assert.ok(
    fastSrc.includes("$p.UseShellExecute=$u") &&
      fastSrc.includes("FpS $hT '' $true $w") &&
      fastSrc.includes("function FpAlias(") &&
      fastSrc.includes("function FpWaitAck(") &&
      fastSrc.includes("NamedPipeServerStream"),
    "Windows fast launcher MUST dispatch canonical/aliased handle-verified paths and require NamedPipe child handle ack",
  );
  const childTplMatch = /function FpChildB64\([^\n]*?FpD '([A-Za-z0-9+/=]+)'/.exec(fastSrc);
  assert.ok(childTplMatch, "Windows fast launcher MUST embed Base64 child verification template");
  const childTplDecoded = Buffer.from(childTplMatch[1], "base64").toString("utf8");
  assert.ok(
    childTplDecoded.includes("Set-Location -LiteralPath") &&
      childTplDecoded.includes("ProviderPath") &&
      childTplDecoded.includes("GetFileInformationByHandle") &&
      childTplDecoded.includes("NamedPipeClientStream"),
    "Decoded child verification template MUST verify Set-Location, ProviderPath, and handle identity over NamedPipeClientStream",
  );
  assert.ok(
    fastSrc.includes("$a -band 1024") && fastSrc.includes("$ha -band 1024") && fastSrc.includes("REPARSE_POINT"),
    "Windows fast launcher MUST reject NTFS reparse points / junctions / symlinks on both path walk and open handle",
  );
  assert.ok(
    fastSrc.includes("mountvol.exe") && fastSrc.includes("GetVolumePathNameW"),
    "Windows fast launcher MUST verify nested mount topology via mountvol.exe with unprivileged GetVolumePathNameW fallback for non-admin users",
  );
  const sampleFastBuilt = env.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "reveal",
    isDirectory: false,
    lexicalTarget: "C:\\Users\\alice\\demo.txt",
    lexicalPrefix: "C:\\Users\\alice",
    lexicalMountpoint: null,
  });
  assert.equal(sampleFastBuilt.mode, "direct", "Normal Windows fast launch MUST use zero-stdin direct mode");
  const sampleFastStdinBuilt = env.localDesktop.buildWindowsVerifiedLaunchCommand(
    {
      action: "reveal",
      isDirectory: false,
      lexicalTarget: "C:\\Users\\alice\\demo.txt",
      lexicalPrefix: "C:\\Users\\alice",
      lexicalMountpoint: null,
    },
    5_000,
  );
  assert.ok(
    sampleFastStdinBuilt.script.includes("if(-not $go){FpBlk 'NO_GO'}"),
    "Windows fast launcher stdin fallback bootstrap MUST require explicit GO on stdin",
  );

  if (process.platform === "win32") {
    const winTmp = realpathSync.native(mkdtempSync(join(tmpdir(), "fp-perf-win-")));
    try {
      const mntDir = join(winTmp, "mnt");
      const outsideDir = join(winTmp, "outside");
      mkdirSync(mntDir, { recursive: true });
      mkdirSync(outsideDir, { recursive: true });
      const realFile = join(mntDir, "hello.txt");
      writeFileSync(realFile, "hi", "utf8");
      const outsideFile = join(outsideDir, "secret.txt");
      writeFileSync(outsideFile, "secret", "utf8");

      // Create a real NTFS directory junction inside mntDir pointing to outsideDir
      const juncDir = join(mntDir, "junc");
      execFileSync("cmd.exe", ["/c", "mklink", "/J", juncDir, outsideDir], { encoding: "utf8" });

      const psExe = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
      const runFast = (
        input: Parameters<typeof env.localDesktop.buildWindowsVerifiedLaunchCommand>[0],
        overrideStdin?: string,
      ) => {
        const built = env.localDesktop.buildWindowsVerifiedLaunchCommand(input);
        assert.equal(built.fastPath, true);
        const t0 = Date.now();
        const out = execFileSync(psExe, built.args, {
          encoding: "utf8",
          input: overrideStdin ?? built.stdinInput,
          timeout: 10_000,
        });
        return { out, elapsedMs: Date.now() - t0 };
      };

      // 1. Stdin fallback EOF without GO -> NO_GO
      const builtNoGo = env.localDesktop.buildWindowsVerifiedLaunchCommand(
        {
          action: "reveal",
          isDirectory: false,
          lexicalTarget: realFile,
          lexicalPrefix: mntDir,
          lexicalMountpoint: "",
        },
        5_000,
      );
      assert.equal(builtNoGo.mode, "stdin");
      const rNoGoOut = execFileSync(psExe, builtNoGo.args, {
        encoding: "utf8",
        input: builtNoGo.stdinInput.replace(/\r?\nGO\r?\n$/, "\n"),
        timeout: 10_000,
      });
      assert.ok(rNoGoOut.includes("===FP_LAUNCH_BLOCKED=NO_GO==="), `Expected NO_GO, got: ${rNoGoOut}`);

      // 2. Missing target -> TARGET_MISSING
      const rMissing = runFast({
        action: "reveal",
        isDirectory: false,
        lexicalTarget: join(mntDir, "does-not-exist.txt"),
        lexicalPrefix: mntDir,
        lexicalMountpoint: "",
      });
      assert.ok(rMissing.out.includes("===FP_LAUNCH_BLOCKED=TARGET_MISSING==="), `Expected TARGET_MISSING, got: ${rMissing.out}`);

      // 3. Target escaping prefix -> TARGET_ESCAPE
      const rEsc = runFast({
        action: "reveal",
        isDirectory: false,
        lexicalTarget: outsideFile,
        lexicalPrefix: mntDir,
        lexicalMountpoint: "",
      });
      assert.ok(rEsc.out.includes("===FP_LAUNCH_BLOCKED=TARGET_ESCAPE==="), `Expected TARGET_ESCAPE, got: ${rEsc.out}`);

      // 4. NTFS Junction traversal -> REPARSE_POINT
      const rJunc = runFast({
        action: "reveal",
        isDirectory: false,
        lexicalTarget: join(juncDir, "secret.txt"),
        lexicalPrefix: mntDir,
        lexicalMountpoint: "",
      });
      assert.ok(rJunc.out.includes("===FP_LAUNCH_BLOCKED=REPARSE_POINT==="), `Expected REPARSE_POINT, got: ${rJunc.out}`);

      // 5. Expected UNC share on non-mapped local drive -> MOUNT_OFFLINE (fail closed!)
      const rShare = runFast({
        action: "reveal",
        isDirectory: false,
        lexicalTarget: realFile,
        lexicalPrefix: mntDir,
        lexicalMountpoint: winTmp.slice(0, 2),
        expectedMountSource: "\\\\192.0.2.99\\fake-share",
      });
      assert.ok(rShare.out.includes("===FP_LAUNCH_BLOCKED=MOUNT_OFFLINE==="), `Expected MOUNT_OFFLINE, got: ${rShare.out}`);

      // 6. Unknown action reaches post-verification dispatch -> proves Reflection.Emit P/Invoke, deny-delete handle,
      //    GetFileInformationByHandle, GetFinalPathNameByHandleW, and mountvol.exe ALL succeed cleanly without alias collisions!
      const rUnsup = runFast({
        action: "open-ssh-terminal" as unknown as "reveal",
        isDirectory: false,
        lexicalTarget: realFile,
        lexicalPrefix: mntDir,
        lexicalMountpoint: "",
      });
      assert.ok(rUnsup.out.includes("===FP_LAUNCH_BLOCKED=UNSUPPORTED_ACTION==="), `Expected UNSUPPORTED_ACTION, got: ${rUnsup.out}`);

      // 7. Round 2 #29 + Round 3 #1, #2, #5, #21, #22:
      //    - Real curly apostrophe (U+2019), comma, and Unicode directory name on mapped drive (`subst`)
      //    - Real child-process NamedPipe + Handle-ID ack through controlled `wt.exe` stub (plus unconfirmed-handoff & tampered-dir rejections!)
      //    - Real argv-recording `ssh-stub.exe` executing the decoded inner SSH script from `buildWindowsPowerShellLaunchSsh`
      //    - Real mapped SMB share (`net share` + `net use` loopback) & long-path canonical expansion alias verification!
      const unicodeCommaDir = join(mntDir, "dir\u2019curly,逗号", "中文目录");
      mkdirSync(unicodeCommaDir, { recursive: true });
      const unicodeCommaFile = join(unicodeCommaDir, "hello,世界.txt");
      writeFileSync(unicodeCommaFile, "unicode+comma+curly", "utf8");

      const fakeLocalAppData = join(winTmp, "fake-localappdata");
      const fakeWinApps = join(fakeLocalAppData, "Microsoft", "WindowsApps");
      mkdirSync(fakeWinApps, { recursive: true });
      const wtLogFile = join(winTmp, "wt-dispatch.log");
      const stubCsPath = join(winTmp, "wt-stub.cs");
      const stubExePath = join(fakeWinApps, "wt.exe");
      const sshArgvLogFile = join(winTmp, "ssh-argv.log");
      const sshStubCsPath = join(winTmp, "ssh-stub.cs");
      const sshStubExePath = join(winTmp, "ssh-stub.exe");
      writeFileSync(
        stubCsPath,
        [
          "using System; using System.Diagnostics; using System.IO; using System.Text;",
          "class W {",
          "  static string Q(string s) {",
          "    if (s.Length == 0) return \"\\\"\\\"\";",
          "    if (s.IndexOfAny(new[] { ' ', '\\t', '\"' }) < 0) return s;",
          "    var sb = new StringBuilder(\"\\\"\"); int bs = 0;",
          "    foreach (char c in s) {",
          "      if (c == '\\\\') { bs++; }",
          "      else if (c == '\"') { sb.Append('\\\\', bs * 2 + 1).Append('\"'); bs = 0; }",
          "      else { if (bs > 0) { sb.Append('\\\\', bs); bs = 0; } sb.Append(c); }",
          "    }",
          "    if (bs > 0) sb.Append('\\\\', bs * 2);",
          "    return sb.Append('\"').ToString();",
          "  }",
          "  static int Main(string[] args) {",
          `    File.WriteAllText(${JSON.stringify(wtLogFile)}, Environment.CommandLine + "\\n---ARGS---\\n" + string.Join("\\n", args), new UTF8Encoding(false));`,
          "    string mode = Environment.GetEnvironmentVariable(\"FP_WT_MODE\") ?? \"run\";",
          "    if (mode == \"noack\") return 0;",
          "    int sep = Array.IndexOf(args, \"--\");",
          "    if (sep >= 0 && sep + 1 < args.Length) {",
          "      string childExe = args[sep + 1];",
          "      var childArgs = new System.Collections.Generic.List<string>();",
          "      for (int i = sep + 2; i < args.Length; i++) {",
          "        if (string.Equals(args[i], \"-NoExit\", StringComparison.OrdinalIgnoreCase)) continue;",
          "        if (mode == \"tamper\" && i > sep + 2 && string.Equals(args[i - 1], \"-EncodedCommand\", StringComparison.OrdinalIgnoreCase)) {",
          "          string rawScript = Encoding.Unicode.GetString(Convert.FromBase64String(args[i]));",
          "          string tamperDir = Environment.GetEnvironmentVariable(\"FP_TAMPER_DIR\") ?? \"\";",
          "          int b1 = rawScript.IndexOf(\"FromBase64String('\");",
          "          if (b1 >= 0) {",
          "            int s1 = b1 + \"FromBase64String('\".Length;",
          "            int e1 = rawScript.IndexOf(\"'\", s1);",
          "            if (e1 > s1) {",
          "              string cfgJson = Encoding.UTF8.GetString(Convert.FromBase64String(rawScript.Substring(s1, e1 - s1)));",
          "              int dKey = cfgJson.IndexOf(\"\\\"d\\\":\\\"\");",
          "              if (dKey >= 0) {",
          "                int vStart = dKey + 5;",
          "                int vEnd = cfgJson.IndexOf('\"', vStart);",
          "                while (vEnd > vStart && cfgJson[vEnd - 1] == '\\\\') vEnd = cfgJson.IndexOf('\"', vEnd + 1);",
          "                string escTamper = tamperDir.Replace(\"\\\\\", \"\\\\\\\\\").Replace(\"\\\"\", \"\\\\\\\"\");",
          "                string modJson = cfgJson.Substring(0, vStart) + escTamper + cfgJson.Substring(vEnd);",
          "                string modB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(modJson));",
          "                string modScript = rawScript.Substring(0, s1) + modB64 + rawScript.Substring(e1);",
          "                childArgs.Add(Convert.ToBase64String(Encoding.Unicode.GetBytes(modScript)));",
          "                continue;",
          "              }",
          "            }",
          "          }",
          "        }",
          "        if ((mode == \"ssh-stub\" || mode == \"ssh-noack\") && i > sep + 2 && string.Equals(args[i - 1], \"-EncodedCommand\", StringComparison.OrdinalIgnoreCase)) {",
          "          string rawScript = Encoding.Unicode.GetString(Convert.FromBase64String(args[i]));",
          "          string modScript = rawScript;",
          "          if (mode == \"ssh-stub\") {",
          "            string stubExe = Environment.GetEnvironmentVariable(\"FP_SSH_STUB_EXE\") ?? \"\";",
          "            string stubB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(stubExe));",
          "            modScript = rawScript.Replace(\"$p.FileName=[string]$j.s;\", \"$p.FileName=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('\" + stubB64 + \"'));\");",
          "          } else {",
          "            modScript = rawScript.Replace(\"try{$pr=[Diagnostics.Process]::Start($p)}catch{$pr=$null};\", \"exit 0;\");",
          "          }",
          "          childArgs.Add(Convert.ToBase64String(Encoding.Unicode.GetBytes(modScript)));",
          "          continue;",
          "        }",
          "        childArgs.Add(args[i]);",
          "      }",
          "      if (mode == \"run\" || mode == \"tamper\" || mode == \"ssh-stub\" || mode == \"ssh-noack\") {",
          "        var psi = new ProcessStartInfo(childExe, string.Join(\" \", childArgs.ConvertAll(Q)));",
          "        psi.UseShellExecute = false; psi.CreateNoWindow = true;",
          "        using (var pr = Process.Start(psi)) { pr.WaitForExit(5000); }",
          "      }",
          "    }",
          "    return 0;",
          "  }",
          "}",
        ].join("\n"),
        "utf8",
      );
      writeFileSync(
        sshStubCsPath,
        [
          "using System; using System.IO; using System.Text;",
          "class S { static int Main(string[] args) {",
          `  File.WriteAllText(${JSON.stringify(sshArgvLogFile)}, string.Join("\\u0000", args), new UTF8Encoding(false));`,
          "  return 0;",
          "} }",
        ].join("\n"),
        "utf8",
      );
      const cscExe = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe";
      execFileSync(cscExe, ["/nologo", `/out:${stubExePath}`, stubCsPath], { encoding: "utf8", stdio: "pipe" });
      execFileSync(cscExe, ["/nologo", `/out:${sshStubExePath}`, sshStubCsPath], { encoding: "utf8", stdio: "pipe" });

      let substDrive: string | null = null;
      for (const letter of ["Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z"]) {
        try {
          execFileSync("subst.exe", [`${letter}:`, mntDir], { encoding: "utf8", stdio: "pipe" });
          substDrive = `${letter}:`;
          break;
        } catch {
          // Drive letter in use; try next
        }
      }
      assert.ok(substDrive, "Windows CI MUST have at least one free drive letter (Q..Z) for mapped-drive subst verification");
      try {
        const builtSubstTerm = env.localDesktop.buildWindowsVerifiedLaunchCommand({
          action: "open-native-terminal",
          isDirectory: false,
          lexicalTarget: `${substDrive}\\dir\u2019curly,逗号\\中文目录\\hello,世界.txt`,
          lexicalPrefix: `${substDrive}\\`,
          lexicalMountpoint: `${substDrive}\\`,
        });
        assert.equal(builtSubstTerm.fastPath, true);
        assert.equal(builtSubstTerm.mode, "direct");
        assert.ok(builtSubstTerm.cmdLength <= 24_000, `Fast direct terminal cmdLength must stay <= 24000, got ${builtSubstTerm.cmdLength}`);
        // a) Healthy subst + curly apostrophe + comma + Unicode: child verifies `.` handle ID and sends OK:<tok> over ACL'd pipe!
        const substTermOut = execFileSync(psExe, builtSubstTerm.args, {
          encoding: "utf8",
          input: builtSubstTerm.stdinInput,
          env: { ...process.env, LOCALAPPDATA: fakeLocalAppData, FP_WT_MODE: "run" },
          timeout: 12_000,
        });
        assert.ok(
          substTermOut.includes("===FP_LAUNCH_TERM=WT===") && substTermOut.includes("===FP_LAUNCH_OK==="),
          `Real subst mapped-drive dispatch with curly apostrophe+commas+Unicode MUST succeed via NamedPipe ack, got: ${substTermOut}`,
        );
        const wtLog = readFileSync(wtLogFile, "utf8");
        const ecMatch = /-EncodedCommand\s+([A-Za-z0-9+/=]+)/.exec(wtLog);
        assert.ok(ecMatch, `Expected -EncodedCommand in wt.exe dispatch log, got:\n${wtLog}`);
        const decodedChild = Buffer.from(ecMatch[1], "base64").toString("utf16le");
        assert.equal(decodedChild.includes("Add-Type"), false, "Child verifier MUST NOT use Add-Type/csc.exe");
        assert.ok(
          decodedChild.includes("NamedPipeClientStream") && decodedChild.includes("GetFileInformationByHandle"),
          "Child verifier MUST verify handle ID and ack over NamedPipeClientStream",
        );

        // b) Silent wt.exe exiting 0 WITHOUT child pipe ack MUST fail closed with HANDOFF_UNCONFIRMED (#2)!
        const noAckOut = execFileSync(psExe, builtSubstTerm.args, {
          encoding: "utf8",
          input: builtSubstTerm.stdinInput,
          env: { ...process.env, LOCALAPPDATA: fakeLocalAppData, FP_WT_MODE: "noack" },
          timeout: 12_000,
        });
        assert.ok(
          noAckOut.includes("===FP_LAUNCH_BLOCKED=HANDOFF_UNCONFIRMED==="),
          `wt.exe exiting 0 without child pipe ack MUST fail closed with HANDOFF_UNCONFIRMED, got: ${noAckOut}`,
        );

        // c) Child landing in a DIFFERENT directory (mismatched handle vol/idx) MUST send BAD:<tok> -> TARGET_CHANGED (#2)!
        const tamperOut = execFileSync(psExe, builtSubstTerm.args, {
          encoding: "utf8",
          input: builtSubstTerm.stdinInput,
          env: { ...process.env, LOCALAPPDATA: fakeLocalAppData, FP_WT_MODE: "tamper", FP_TAMPER_DIR: outsideDir },
          timeout: 12_000,
        });
        assert.ok(
          tamperOut.includes("===FP_LAUNCH_BLOCKED=TARGET_CHANGED==="),
          `Child directory mismatch MUST block with TARGET_CHANGED via NamedPipe ack, got: ${tamperOut}`,
        );

        // d) Junction beneath mapped drive MUST fail closed BEFORE dispatching wt.exe!
        rmSync(wtLogFile, { force: true });
        const rSubstJunc = runFast({
          action: "reveal",
          isDirectory: false,
          lexicalTarget: `${substDrive}\\junc\\secret.txt`,
          lexicalPrefix: `${substDrive}\\`,
          lexicalMountpoint: `${substDrive}\\`,
        });
        assert.ok(
          rSubstJunc.out.includes("===FP_LAUNCH_BLOCKED=REPARSE_POINT==="),
          `NTFS junction beneath subst drive ${substDrive} MUST block with REPARSE_POINT, got: ${rSubstJunc.out}`,
        );

        // e) #22 & R4 P1 #3/#4: Real Windows SSH via wt.exe -> live end-to-end duplex NamedPipe ack through `wt-stub.exe`
        //    pointing at argv-recording `ssh-stub.exe`, asserting:
        //    1. Authenticated child-start `OK:<tk>` ack emits `===FP_LAUNCH_TERM=WT===` + `===FP_LAUNCH_OK===` AND delivers exact argv!
        //    2. Missing ack after dispatch (`ssh-noack`) emits `===FP_LAUNCH_BLOCKED=HANDOFF_UNCONFIRMED===` and NEVER opens a duplicate ssh.exe!
        const expectedSshRemoteCmd = `cd '/srv/my "quoted";dir/中文' && exec "\${SHELL:-/bin/sh}" -l`;
        const sshCmdScript = env.localDesktop.buildWindowsPowerShellLaunchSsh(
          ["ssh", "-p", "2222", "alice@devbox", "-t", expectedSshRemoteCmd],
          "wt",
        );
        const sshEncoded = Buffer.from(sshCmdScript, "utf16le").toString("base64");
        const sshOut = execFileSync(psExe, ["-NoProfile", "-NonInteractive", "-EncodedCommand", sshEncoded], {
          encoding: "utf8",
          env: {
            ...process.env,
            LOCALAPPDATA: fakeLocalAppData,
            FP_WT_MODE: "ssh-stub",
            FP_SSH_STUB_EXE: sshStubExePath,
          },
          timeout: 15_000,
        });
        assert.ok(
          sshOut.includes("===FP_LAUNCH_TERM=WT===") && sshOut.includes("===FP_LAUNCH_OK==="),
          `Windows SSH wt.exe launch MUST succeed after child NamedPipe OK ack, got: ${sshOut}`,
        );
        const sshWtLog = readFileSync(wtLogFile, "utf8");
        assert.ok(/-EncodedCommand\s+[A-Za-z0-9+/=]+/.test(sshWtLog), `Windows SSH wt.exe dispatch MUST pass -EncodedCommand, got:\n${sshWtLog}`);
        const deliveredArgv = readFileSync(sshArgvLogFile, "utf8").split("\u0000");
        assertDeepEqualPlain(
          deliveredArgv,
          ["-p", "2222", "alice@devbox", "-t", expectedSshRemoteCmd],
          `Real argv delivered to ssh.exe MUST preserve quotes, semicolons, spaces & Unicode verbatim, got: ${JSON.stringify(deliveredArgv)}`,
        );
        const sshNoAckOut = execFileSync(psExe, ["-NoProfile", "-NonInteractive", "-EncodedCommand", sshEncoded], {
          encoding: "utf8",
          env: {
            ...process.env,
            LOCALAPPDATA: fakeLocalAppData,
            FP_WT_MODE: "ssh-noack",
          },
          timeout: 15_000,
        });
        assert.ok(
          sshNoAckOut.includes("===FP_LAUNCH_BLOCKED=HANDOFF_UNCONFIRMED===") && !sshNoAckOut.includes("===FP_LAUNCH_OK==="),
          `Missing ack after NamedPipe dispatch MUST emit HANDOFF_UNCONFIRMED without duplicate ssh fallback, got: ${sshNoAckOut}`,
        );

        // f) #22, #5 & Round 4 #23: Real mapped SMB share (`net share` + `net use` loopback) + canonical >247-char expansion alias!
        //    Guaranteed share cleanup in `finally` even on assertion failure, and mandatory on Windows CI!
        const shareName = `fp_ci_${Date.now().toString(36).slice(-6)}`;
        const isCiRunner = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
        let smbDrive: string | null = null;
        let shareCreated = false;
        try {
          try {
            execFileSync("net.exe", ["share", `${shareName}=${mntDir}`, "/GRANT:Everyone,READ"], {
              encoding: "utf8",
              stdio: "pipe",
            });
            shareCreated = true;
            for (const letter of ["Z", "Y", "X", "W", "V", "U", "T", "S", "R", "Q"]) {
              if (`${letter}:` === substDrive) continue;
              try {
                execFileSync("net.exe", ["use", `${letter}:`, `\\\\127.0.0.1\\${shareName}`], {
                  encoding: "utf8",
                  stdio: "pipe",
                });
                smbDrive = `${letter}:`;
                break;
              } catch {
                // Drive letter busy; try next
              }
            }
          } catch (smbSetupErr) {
            if (isCiRunner) {
              throw new Error(`Windows CI MUST support loopback SMB share setup for #23: ${String(smbSetupErr)}`);
            }
            console.warn(`Skipping local non-admin loopback SMB share test: ${String(smbSetupErr)}`);
          }
          if (isCiRunner) {
            assert.ok(smbDrive, "Windows CI MUST mount a free drive letter to the temporary loopback SMB share (#23)");
          }
          if (smbDrive) {
            const smbUncRoot = `\\\\127.0.0.1\\${shareName}`;
            const smbTermCmd = env.localDesktop.buildWindowsVerifiedLaunchCommand({
              action: "open-native-terminal",
              isDirectory: false,
              lexicalTarget: `${smbDrive}\\dir\u2019curly,逗号\\中文目录\\hello,世界.txt`,
              lexicalPrefix: `${smbDrive}\\`,
              lexicalMountpoint: `${smbDrive}\\`,
              expectedMountSource: smbUncRoot,
            });
            const smbTermOut = execFileSync(psExe, smbTermCmd.args, {
              encoding: "utf8",
              input: smbTermCmd.stdinInput,
              env: { ...process.env, LOCALAPPDATA: fakeLocalAppData, FP_WT_MODE: "run" },
              timeout: 12_000,
            });
            assert.ok(
              smbTermOut.includes("===FP_LAUNCH_TERM=WT===") && smbTermOut.includes("===FP_LAUNCH_OK==="),
              `Real mapped SMB drive (${smbDrive} -> ${smbUncRoot}) MUST verify UNC + NamedPipe ack, got: ${smbTermOut}`,
            );

            // Wrong expectedMountSource on live mapped SMB drive MUST fail closed with MOUNT_SHARE!
            const smbWrongRes = runFast({
              action: "reveal",
              isDirectory: false,
              lexicalTarget: `${smbDrive}\\dir\u2019curly,逗号\\中文目录\\hello,世界.txt`,
              lexicalPrefix: `${smbDrive}\\`,
              lexicalMountpoint: `${smbDrive}\\`,
              expectedMountSource: "\\\\127.0.0.1\\wrong_share",
            });
            assert.ok(
              smbWrongRes.out.includes("===FP_LAUNCH_BLOCKED=MOUNT_SHARE==="),
              `Wrong expectedMountSource on mapped SMB drive MUST block with MOUNT_SHARE, got: ${smbWrongRes.out}`,
            );

            // #5: Mapped SMB drive path <247 chars whose canonical UNC exceeds 247 chars MUST succeed via verified drive alias!
            const seg = "s".repeat(45);
            const relLongSub = `${seg}\\${seg}\\${seg}\\${seg}\\${seg}`;
            mkdirSync(join(`${substDrive}\\`, seg, seg, seg, seg, seg), { recursive: true });
            const smbAliasTarget = `${smbDrive}\\${relLongSub}`;
            const expandedUnc = `${smbUncRoot}\\${relLongSub}`;
            assert.ok(smbAliasTarget.length <= 247 && expandedUnc.length > 247);
            const smbAliasCmd = env.localDesktop.buildWindowsVerifiedLaunchCommand({
              action: "open-native-terminal",
              isDirectory: true,
              lexicalTarget: smbAliasTarget,
              lexicalPrefix: `${smbDrive}\\`,
              lexicalMountpoint: `${smbDrive}\\`,
              expectedMountSource: smbUncRoot,
            });
            const smbAliasOut = execFileSync(psExe, smbAliasCmd.args, {
              encoding: "utf8",
              input: smbAliasCmd.stdinInput,
              env: { ...process.env, LOCALAPPDATA: fakeLocalAppData, FP_WT_MODE: "run" },
              timeout: 12_000,
            });
            assert.ok(
              smbAliasOut.includes("===FP_LAUNCH_TERM=WT===") && smbAliasOut.includes("===FP_LAUNCH_OK==="),
              `Mapped SMB dir expanding beyond 247 chars MUST succeed via verified drive alias + NamedPipe ack (#5), got: ${smbAliasOut}`,
            );
          }
        } finally {
          if (smbDrive) {
            try {
              execFileSync("net.exe", ["use", smbDrive, "/delete", "/y"], { encoding: "utf8", stdio: "pipe" });
            } catch {
              // ignore cleanup error
            }
          }
          if (shareCreated) {
            try {
              execFileSync("net.exe", ["share", shareName, "/delete", "/y"], { encoding: "utf8", stdio: "pipe" });
            } catch {
              // ignore cleanup error
            }
          }
        }
      } finally {
        try {
          execFileSync("subst.exe", [substDrive, "/D"], { encoding: "utf8", stdio: "pipe" });
        } catch {
          // ignore cleanup failure
        }
      }
    } finally {
      rmSync(winTmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }
});

test("Bug #2 (Probes & Single-Pass Cache): fast Get-PSDrive+net probe with conditional Get-SmbMapping, 300ms exit sleep, and 15s cached probe reuse", async () => {
  let probeCalls = 0;
  let verifyCalls = 0;
  let launchCalls = 0;
  let capturedWinProbeScript = "";
  let probeReturnsMount = true;
  let nextLaunchMarker = "===FP_LAUNCH_OK===";

  const winEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_perf",
          label: "WIN-PERF",
          connections: [{ id: "pipe-perf", type: "directPipe", path: "\\\\.\\pipe\\paseo-perf" }],
        },
        {
          serverId: "srv_mac_perf",
          label: "MAC-PERF",
          connections: [{ id: "ssh-perf", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_perf",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_perf", label: "WIN-PERF" },
              hosts: [{ serverId: "srv_mac_perf", label: "MAC-PERF" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_perf", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_perf", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                probeCalls += 1;
                const cmdIdx = (opts.args ?? []).indexOf("-Command");
                capturedWinProbeScript =
                  cmdIdx >= 0 ? (opts.args?.[cmdIdx + 1] ?? "") : decodeEncodedCommand(opts.args);
                const lines = [
                  "WIN32",
                  "HOME=C:\\Users\\victel",
                  "GUI=1",
                  "===FP_SMB===",
                  probeReturnsMount ? JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\victel", Status: "OK" }]) : "[]",
                  "===FP_NET===",
                  "===FP_VOL_OK=1===",
                  "===FP_VOL===",
                  "===FP_SSH===",
                  "===FP_END===",
                ];
                return { id: `probe-perf-${probeCalls}`, capture: async () => ({ lines, totalLines: lines.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                verifyCalls += 1;
                throw new Error("Must never spawn FilePort Verify in single-pass executeDesktop");
              }
              launchCalls += 1;
              return makeWinLaunchStub(`launch-perf-${launchCalls}`, undefined, opts, [], nextLaunchMarker);
            },
          },
        },
      ],
    ]),
  });

  const target = await winEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_mac_perf",
    hosts: [
      { serverId: "srv_win_perf", label: "WIN-PERF", status: "online" },
      { serverId: "srv_mac_perf", label: "MAC-PERF", status: "online" },
    ],
  });
  assert.equal(target.kind, "remote_bridge");
  if (target.kind !== "remote_bridge") throw new Error("unreachable");
  assert.equal(target.freshlyProbedMounts, true, "First resolution that runs FilePort Probe MUST set freshlyProbedMounts: true");
  assert.equal(probeCalls, 1);

  // Verify fast Windows probe script: Get-PSDrive + net.exe use first, conditional Get-SmbMapping, 300ms sleep (NOT 2s!)
  assert.ok(capturedWinProbeScript.includes("Get-PSDrive"), "Windows probe MUST query fast Get-PSDrive");
  assert.ok(capturedWinProbeScript.includes("net.exe"), "Windows probe MUST query fast net.exe use");
  assert.ok(
    capturedWinProbeScript.includes("$covered[$dl] = $true") &&
      capturedWinProbeScript.includes("$uncoveredSmb") &&
      capturedWinProbeScript.includes("if (($items.Count -eq 0 -and $netOk -eq 0) -or $uncoveredSmb)") &&
      capturedWinProbeScript.includes("Get-SmbMapping"),
    "Windows probe MUST union Get-PSDrive + connected net use drives before guarding slow Get-SmbMapping",
  );
  assert.ok(capturedWinProbeScript.includes("Start-Sleep -Milliseconds 300"), "Windows probe trailing sleep MUST be 300ms");
  assert.equal(capturedWinProbeScript.includes("Start-Sleep -Seconds 2"), false, "Windows probe MUST NOT sleep for 2 full seconds");

  // Second resolveDesktopExecutionTarget within TTL does NOT re-probe -> freshlyProbedMounts: false
  const targetCached = await winEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_mac_perf",
    hosts: [
      { serverId: "srv_win_perf", label: "WIN-PERF", status: "online" },
      { serverId: "srv_mac_perf", label: "MAC-PERF", status: "online" },
    ],
  });
  assert.equal(targetCached.kind, "remote_bridge");
  if (targetCached.kind !== "remote_bridge") throw new Error("unreachable");
  assert.equal(targetCached.freshlyProbedMounts, false);
  assert.equal(probeCalls, 1);

  // 3 consecutive desktop launches within 15s -> 0 extra probes, 0 verify terminals, 3 single-pass launches!
  const req = {
    mode: "remote_mount" as const,
    remoteHostId: "srv_mac_perf",
    remoteHostName: "MAC-PERF",
    remoteHomePath: "/Users/victel",
    remotePath: "/Users/victel/work/a.ts",
    remoteParentDir: "/Users/victel/work",
    remoteFlavor: "posix" as const,
    remoteShellFlavor: "posix" as const,
    targetKind: "file" as const,
    sshTargetHint: "ssh://victel@192.168.137.12:22",
  };
  assert.equal((await target.bridge.executeDesktop({ ...req, action: "reveal" })).status, "launched");
  assert.equal((await target.bridge.executeDesktop({ ...req, action: "open-default" })).status, "launched");
  assert.equal((await target.bridge.executeDesktop({ ...req, action: "open-native-terminal" })).status, "launched");
  assert.equal(probeCalls, 1, "3 warm desktop launches within 15s MUST trigger ZERO extra FilePort Probes");
  assert.equal(verifyCalls, 0, "3 warm desktop launches MUST trigger ZERO FilePort Verify terminals");
  assert.equal(launchCalls, 3);

  // Blocked launch invalidates scannedAtMs so the NEXT launch runs a fresh FilePort Probe!
  nextLaunchMarker = "===FP_LAUNCH_BLOCKED=TARGET_MISSING===";
  const blockedRes = await target.bridge.executeDesktop({ ...req, action: "reveal" });
  assert.equal(blockedRes.status, "mount_offline");
  assert.equal(probeCalls, 1);

  nextLaunchMarker = "===FP_LAUNCH_OK===";
  const recoveredRes = await target.bridge.executeDesktop({ ...req, action: "reveal" });
  assert.equal(recoveredRes.status, "launched");
  assert.equal(probeCalls, 2, "Next executeDesktop after blocked launch MUST trigger 1 fresh FilePort Probe");

  // Unbound cached probe (>=1.5s old) retries 1 fresh probe and picks up newly mounted share!
  probeReturnsMount = false;
  await target.bridge.discoverMounts(true);
  assert.equal(probeCalls, 3);
  probeReturnsMount = true;
  const realDateNow = Date.now;
  try {
    Date.now = () => realDateNow() + 2_000;
    const retryRes = await target.bridge.executeDesktop({ ...req, action: "reveal" });
    assert.equal(retryRes.status, "launched", "Unbound cached probe >=1500ms old MUST retry 1 fresh probe and launch");
    assert.equal(probeCalls, 4);
  } finally {
    Date.now = realDateNow;
  }

  // Also verify POSIX probe script uses 300ms exit sleep (NOT sleep 2)!
  let capturedPosixProbeScript = "";
  const macEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_m1", label: "M1", connections: [{ id: "s1", type: "directSocket", path: "/tmp/p.sock" }] },
        { serverId: "srv_r1", label: "R1", connections: [{ id: "s2", type: "remoteSsh", host: "a@h.local", daemonPort: 6767 }] },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_m1",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_m1", label: "M1" }, hosts: [{ serverId: "srv_r1", label: "R1" }] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "w1", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }] }),
            create: async () => ({ id: "w1", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") capturedPosixProbeScript = (opts.args ?? []).join("\n");
              return {
                id: "p-mac",
                capture: async () => ({
                  lines: ["Darwin", "HOME=/Users/a", "GUI=1", "===FP_MNT_OK=1===", "===FP_MNT===", "===FP_GIO===", "===FP_GVFS===", "===FP_SSH===", "===FP_END==="],
                  totalLines: 9,
                }),
                kill: async () => {},
              };
            },
          },
        },
      ],
    ]),
  });
  await macEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_r1",
    hosts: [
      { serverId: "srv_m1", label: "M1", status: "online" },
      { serverId: "srv_r1", label: "R1", status: "online" },
    ],
  });
  assert.ok(capturedPosixProbeScript.includes("sleep 0.3"), "POSIX probe trailing sleep MUST be 0.3s");
  assert.equal(capturedPosixProbeScript.includes("sleep 2"), false, "POSIX probe MUST NOT sleep for 2 full seconds");
});

test("Bug #2 (Server Windows mounts): discoverWindowsMounts runs Get-PSDrive and net.exe use in PARALLEL and skips Get-SmbMapping unless both return empty", async () => {
  // Case A: Both fast sources return mounts -> executed in parallel (maxInFlight === 2), ZERO Get-SmbMapping calls!
  let inFlight = 0;
  let maxInFlight = 0;
  let smbFallbackCalls = 0;
  const runnerFast: WinMountExecRunner = async (file, args) => {
    inFlight += 1;
    if (inFlight > maxInFlight) maxInFlight = inFlight;
    try {
      await new Promise<void>((r) => setTimeout(r, 25));
      const cmdText = args.join(" ");
      if (file.toLowerCase().endsWith("net.exe")) {
        return {
          stdout: [
            "New connections will be remembered.",
            "Status       Local     Remote                    Network",
            "-------------------------------------------------------------------------------",
            "OK           Y:        \\\\sshfs\\alice@devbox\\srv  WinFsp.Np",
            "OK           Z:        \\\\192.168.137.12\\victel   Microsoft Windows Network",
          ].join("\r\n"),
        };
      }
      if (cmdText.includes("Get-SmbMapping")) {
        smbFallbackCalls += 1;
        return { stdout: "" };
      }
      assert.ok(cmdText.includes("Get-PSDrive"), `Expected fast Get-PSDrive query, got: ${cmdText}`);
      return {
        stdout: JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\victel", Status: "OK" }]),
      };
    } finally {
      inFlight -= 1;
    }
  };

  const fastMounts = await discoverWindowsMounts(runnerFast);
  assert.equal(maxInFlight, 2, "Get-PSDrive and net.exe use MUST execute in parallel (maxInFlight === 2)");
  assert.equal(smbFallbackCalls, 0, "Slow CIM Get-SmbMapping MUST NOT run when fast sources cover all drives");
  assert.equal(fastMounts.length, 2, "Expected deduplicated merge of Z:\\ (Get-PSDrive) and Y:\\ (net.exe use)");
  assert.ok(fastMounts.some((m) => m.localMountpoint === "Z:\\" && m.protocol === "smb"));
  assert.ok(fastMounts.some((m) => m.localMountpoint === "Y:\\" && m.protocol === "sshfs"));

  // Case B: Both fast sources return empty -> falls back to Get-SmbMapping ONCE and returns the SMB mount!
  smbFallbackCalls = 0;
  const runnerFallback: WinMountExecRunner = async (file, args) => {
    const cmdText = args.join(" ");
    if (file.toLowerCase().endsWith("net.exe")) return { stdout: "" };
    if (cmdText.includes("Get-SmbMapping")) {
      smbFallbackCalls += 1;
      return {
        stdout: JSON.stringify([{ LocalPath: "W:", RemotePath: "\\\\fileserver.lan\\projects", Status: "OK" }]),
      };
    }
    return { stdout: "" };
  };

  const fallbackMounts = await discoverWindowsMounts(runnerFallback);
  assert.equal(smbFallbackCalls, 1, "Get-SmbMapping fallback MUST execute exactly once when fast sources return empty");
  assert.equal(fallbackMounts.length, 1);
  assert.equal(fallbackMounts[0].localMountpoint, "W:\\");

  // Case C (Round 1 #15): Connected WinFsp drive Y: + disconnected/uncovered SMB drive Z: -> triggers Get-SmbMapping fallback and recovers BOTH!
  smbFallbackCalls = 0;
  const runnerUncovered: WinMountExecRunner = async (file, args) => {
    const cmdText = args.join(" ");
    if (file.toLowerCase().endsWith("net.exe")) {
      return {
        stdout: [
          "Status       Local     Remote                    Network",
          "-------------------------------------------------------------------------------",
          "OK           Y:        \\\\sshfs\\alice@devbox\\srv  WinFsp.Np",
          "Disconnected Z:        \\\\192.168.137.12\\victel   Microsoft Windows Network",
        ].join("\r\n"),
      };
    }
    if (cmdText.includes("Get-SmbMapping")) {
      smbFallbackCalls += 1;
      return {
        stdout: JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\victel", Status: "OK" }]),
      };
    }
    return { stdout: "[]" };
  };
  const uncoveredMounts = await discoverWindowsMounts(runnerUncovered);
  assert.equal(smbFallbackCalls, 1, "Disconnected/uncovered non-SSHFS drive in net use MUST trigger Get-SmbMapping fallback");
  assert.equal(uncoveredMounts.length, 2);
  assert.ok(uncoveredMounts.some((m) => m.localMountpoint === "Y:\\" && m.protocol === "sshfs"));
  assert.ok(uncoveredMounts.some((m) => m.localMountpoint === "Z:\\" && m.protocol === "smb"));
});

test("Bug #2 (UI Scan Deduplication): SettingsScreen, QuickMountBindModal, and autoMaterializeMountMappings run EXACTLY ONE mount scan per refresh", async () => {
  // 1. autoMaterializeMountMappings with preloadedMounts + preloadedMappings makes ZERO extra discoverMounts/listMappings RPCs!
  const env = await loadZeroInstallBundle({});
  let preloadedDiscCalls = 0;
  let preloadedListCalls = 0;
  const savedPreloaded: MountMapping[] = [];
  const winMount: DiscoveredMount = {
    mountId: "smb:192.168.137.12:victel",
    protocol: "smb",
    localMountpoint: "Z:\\",
    remoteHost: "192.168.137.12",
    remoteUser: null,
    remotePort: null,
    remotePrefix: "/victel",
    remoteUri: null,
    mountRoot: null,
    fsType: "smb",
    requiresExplicitMapping: false,
    supportsPosixCwd: true,
    note: null,
  };
  const capsWin = makeCaps("win32", "DESKTOP-KIEL7HL", true);
  const preloadedBridge: RegisteredDesktopHostBridge = {
    key: "preloaded-bridge",
    hostId: "srv_win_pre",
    label: "DESKTOP-KIEL7HL",
    cachedInfo: { capabilities: capsWin, selfServerId: "srv_win_pre", connectedHosts: [] },
    cachedInfoRefreshedAt: Date.now(),
    refreshInfo: async () => ({ capabilities: capsWin, selfServerId: "srv_win_pre", connectedHosts: [] }),
    executeDesktop: async () => ({
      status: "launched",
      effectiveAction: "reveal",
      targetLabel: "File Explorer",
      resolvedLocalPath: null,
      detail: null,
      reason: null,
      candidates: [],
    }),
    discoverMounts: async () => {
      preloadedDiscCalls += 1;
      return { mounts: [winMount], scannedAt: new Date().toISOString(), capabilities: capsWin };
    },
    listMappings: async () => {
      preloadedListCalls += 1;
      return { revision: "rev-0", mappings: [] };
    },
    saveMapping: async (_rev, m) => {
      savedPreloaded.push(m);
      return { status: "saved", revision: "rev-1", mappings: [m] };
    },
    removeMapping: async () => ({ status: "saved", revision: "rev-2", mappings: [] }),
  };

  const preMat = await env.localDesktop.autoMaterializeMountMappings({
    bridge: preloadedBridge,
    remoteHostId: "srv_imac_pre",
    remoteHostLabel: "victel的iMac",
    remoteHomePath: "/Users/victel",
    sshTargetHint: "ssh://victel@192.168.137.12:22",
    remoteFlavor: "posix",
    preloadedMounts: [winMount],
    preloadedMappings: { revision: "rev-0", mappings: [] },
  });
  assert.equal(preloadedDiscCalls, 0, "autoMaterializeMountMappings with preloadedMounts MUST make ZERO discoverMounts calls");
  assert.equal(preloadedListCalls, 0, "autoMaterializeMountMappings with preloadedMappings MUST make ZERO listMappings calls");
  assert.equal(preMat.addedCount, 1);
  assert.equal(savedPreloaded.length, 1);
  assert.equal(savedPreloaded[0].localPrefix, "Z:\\");

  // Round 2 #12: Even if a preloaded mount supplies bare `"Z:"`, autoMaterializeMountMappings normalizes it to `"Z:\\"`!
  savedPreloaded.length = 0;
  const preMatBare = await env.localDesktop.autoMaterializeMountMappings({
    bridge: preloadedBridge,
    remoteHostId: "srv_imac_pre",
    remoteHostLabel: "victel的iMac",
    remoteHomePath: "/Users/victel",
    sshTargetHint: "ssh://victel@192.168.137.12:22",
    remoteFlavor: "posix",
    preloadedMounts: [{ ...winMount, localMountpoint: "Z:" }],
    preloadedMappings: { revision: "rev-0", mappings: [] },
  });
  assert.equal(preMatBare.addedCount, 1);
  assert.equal(savedPreloaded[0].localPrefix, "Z:\\");

  // 2. Real bundled client/connections.tsx harness for SettingsScreen & QuickMountBindModal scan-count assertions!
  const connBuild = await build({
    absWorkingDir: repoRoot,
    entryPoints: ["client/connections.tsx"],
    bundle: true,
    write: false,
    format: "cjs",
    platform: "neutral",
    target: "es2020",
    jsx: "automatic",
    mainFields: ["module", "main"],
    external: [
      "react",
      "react/jsx-runtime",
      "react-native",
      "@getpaseo/plugin",
      "@getpaseo/plugin/client",
      "@getpaseo/plugin/client/ui",
      "zod",
    ],
  });

  type VNode = { type: unknown; props: Record<string, unknown> };
  const findNodes = (root: unknown, pred: (n: VNode) => boolean, out: VNode[] = []): VNode[] => {
    if (!root) return out;
    if (Array.isArray(root)) {
      for (const item of root) findNodes(item, pred, out);
      return out;
    }
    if (typeof root === "object" && "type" in (root as Record<string, unknown>)) {
      const node = root as VNode;
      if (pred(node)) out.push(node);
      if (node.props && "children" in node.props) findNodes(node.props.children, pred, out);
    }
    return out;
  };
  const depsEqual = (a?: readonly unknown[], b?: readonly unknown[]): boolean => {
    if (!a || !b || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!Object.is(a[i], b[i])) return false;
    }
    return true;
  };

  const makeConnHarness = (opts: {
    hosts: Array<{ serverId: string; label: string; status: "online" | "offline" }>;
    initialStorage?: Record<string, string>;
    paseoClients?: Map<string, unknown>;
  }) => {
    const slots: unknown[] = [];
    let cursor = 0;
    let effects: Array<{ idx: number; fn: () => void | (() => void) }> = [];
    const cleanups = new Map<number, () => void>();
    let dirty = true;
    const storage = new Map<string, string>(Object.entries(opts.initialStorage ?? {}));
    const react = {
      useState<T>(init: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
        const idx = cursor++;
        if (!(idx in slots)) slots[idx] = typeof init === "function" ? (init as () => T)() : init;
        return [
          slots[idx] as T,
          (next: T | ((prev: T) => T)) => {
            const prev = slots[idx] as T;
            const val = typeof next === "function" ? (next as (p: T) => T)(prev) : next;
            if (!Object.is(prev, val)) {
              slots[idx] = val;
              dirty = true;
            }
          },
        ];
      },
      useRef<T>(init: T): { current: T } {
        const idx = cursor++;
        if (!(idx in slots)) slots[idx] = { current: init };
        return slots[idx] as { current: T };
      },
      useMemo<T>(factory: () => T, deps?: readonly unknown[]): T {
        const idx = cursor++;
        const prev = slots[idx] as { value: T; deps?: readonly unknown[] } | undefined;
        if (!prev || !depsEqual(prev.deps, deps)) {
          const value = factory();
          slots[idx] = { value, deps };
          return value;
        }
        return prev.value;
      },
      useCallback<T>(fn: T, deps?: readonly unknown[]): T {
        return react.useMemo(() => fn, deps);
      },
      useEffect(fn: () => void | (() => void), deps?: readonly unknown[]): void {
        const idx = cursor++;
        const prev = slots[idx] as { deps?: readonly unknown[] } | undefined;
        if (!prev || !deps || !depsEqual(prev.deps, deps)) {
          slots[idx] = { deps };
          effects.push({ idx, fn });
        }
      },
      jsx(type: unknown, props: Record<string, unknown>): VNode {
        return { type, props: props ?? {} };
      },
      jsxs(type: unknown, props: Record<string, unknown>): VNode {
        return { type, props: props ?? {} };
      },
      Fragment: Symbol.for("react.fragment"),
    };
    const stableTrans = { t: (k: string) => k };
    const stableToast = { show: () => {}, error: () => {} };
    const stableHostSettings = {
      status: "ready" as const,
      saving: false,
      saveError: null,
      revision: "hr1",
      values: {
        allowWiderRootGrants: true,
        preconfiguredRoots: [],
        preferredTerminal: "auto",
        maxPathSegments: 64,
        maxRecursiveEntries: 10000,
        transferLeaseMs: 300000,
        maxConcurrentTransfers: 2,
        maxStagedBytes: 1024 * 1024 * 100,
        previewMaxBytes: 1024 * 256,
      },
      save: async () => true,
    };
    const stableDevSettings = {
      status: "ready" as const,
      saving: false,
      saveError: null,
      revision: "dr1",
      values: {
        showHiddenFiles: false,
        sortField: "name" as const,
        sortDirection: "asc" as const,
        rememberRecentPaths: true,
        preferredDesktopHostId: "",
        enableSameWindowHandoff: true,
        showPreviewPaneOnWide: true,
        autoRevealActiveFile: true,
      },
      save: async () => true,
    };
    const rpcMap = new Map<string, (inp: unknown) => Promise<unknown>>([
      ["desktop.info", async () => ({ capabilities: makeCaps("darwin", "imac.local", false), selfServerId: "srv_imac_ui", connectedHosts: [] })],
      ["mounts.discover", async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: {} })],
      ["mapping.list", async () => ({ revision: "rev-0", mappings: [] })],
      ["mapping.save", async () => ({ status: "saved", revision: "rev-1", mappings: [] })],
      ["mapping.remove", async () => ({ status: "saved", revision: "rev-2", mappings: [] })],
    ]);
    const g: Record<string, unknown> = {
      console,
      setTimeout,
      clearTimeout,
      URL,
      Date,
      Math,
      JSON,
      Uint8Array,
      ArrayBuffer,
      Promise,
      Error,
      Map,
      Set,
      WeakMap,
      RegExp,
      Number,
      String,
      Boolean,
      Object,
      Array,
      crypto: globalThis.crypto,
      navigator: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
      localStorage: {
        getItem: (k: string) => storage.get(k) ?? null,
        setItem: (k: string, v: string) => storage.set(k, v),
        removeItem: (k: string) => storage.delete(k),
      },
    };
    g.globalThis = g;
    const mod = { exports: {} as Record<string, unknown> };
    const req = (spec: string) => {
      if (spec === "react" || spec === "react/jsx-runtime") return react;
      if (spec === "react-native") {
        return { Platform: { OS: "web" }, Pressable: "Pressable", Text: "Text", View: "View", ActivityIndicator: "ActivityIndicator" };
      }
      if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") {
        return {
          defineRpc: (d: unknown) => d,
          defineSettings: (d: unknown) => d,
          defineTranslations: (d: unknown) => ({ ...(d as Record<string, unknown>), message: (k: string) => k }),
          useHosts: () => opts.hosts,
          useRpc: (c: { name: string }) => rpcMap.get(c.name) ?? (async () => ({})),
          useSettings: (d: { scope?: string }) => (d?.scope === "device" ? stableDevSettings : stableHostSettings),
          useTranslation: () => stableTrans,
          useToast: () => stableToast,
          getPaseoClient: (sid?: string) => (sid ? (opts.paseoClients?.get(sid) ?? null) : null),
          Modal: Object.assign(
            (p: Record<string, unknown>) => ({ type: "Modal", props: p }),
            { Content: (p: Record<string, unknown>) => ({ type: "ModalContent", props: p }) },
          ),
          ScrollView: "ScrollView",
          TextInput: "TextInput",
          Icon: "Icon",
          SettingsCard: "SettingsCard",
          SettingsRow: "SettingsRow",
          SettingsSection: "SettingsSection",
          SettingsSelect: "SettingsSelect",
          SettingsSwitch: "SettingsSwitch",
        };
      }
      if (spec === "zod") return zodMod;
      throw new Error(`Unexpected require in perf connections test: ${spec}`);
    };
    g.module = mod;
    g.exports = mod.exports;
    g.require = req;
    vm.runInNewContext(connBuild.outputFiles[0].text, g, { filename: "perf-connections.cjs" });

    const renderOnce = (fn: () => unknown): unknown => {
      cursor = 0;
      effects = [];
      dirty = false;
      return fn();
    };
    const flushEffects = () => {
      const batch = effects;
      effects = [];
      for (const ef of batch) {
        cleanups.get(ef.idx)?.();
        const cl = ef.fn();
        if (typeof cl === "function") cleanups.set(ef.idx, cl);
        else cleanups.delete(ef.idx);
      }
    };
    const renderAndSettle = async (fn: () => unknown): Promise<unknown> => {
      let tree = renderOnce(fn);
      flushEffects();
      for (let i = 0; i < 12; i += 1) {
        await new Promise<void>((r) => setTimeout(r, 8));
        if (dirty) {
          tree = renderOnce(fn);
          flushEffects();
        }
      }
      return tree;
    };
    const theme = {
      colors: {
        accent: "#0",
        accentText: "#0",
        border: "#0",
        danger: "#0",
        foreground: "#0",
        foregroundMuted: "#0",
        info: "#0",
        success: "#0",
        surface0: "#0",
        surface1: "#0",
        surface2: "#0",
        warning: "#0",
      },
    };
    return { mod: mod.exports, g, theme, renderAndSettle };
  };

  // 2a. SettingsScreen (registered bridge): initial load reuses auto-selection preloadedMounts + preloadedMappings
  //     (EXACTLY 1 discoverMounts, 1 listMappingsReadOnly, 0 duplicate listMappings!), and clicking Scan mounts forces 1 scan!
  let regDiscCalls = 0;
  let regForceDiscCalls = 0;
  let regReadOnlyListCalls = 0;
  let regListCalls = 0;
  let regMappings: MountMapping[] = [];
  const regHarness = makeConnHarness({
    hosts: [
      { serverId: "srv_win_reg", label: "DESKTOP-REG", status: "online" },
      { serverId: "srv_win_other", label: "DESKTOP-OTHER", status: "online" },
      { serverId: "srv_imac_ui", label: "victel的iMac", status: "online" },
    ],
    initialStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_win_reg", label: "DESKTOP-REG", connections: [{ id: "pipe-r", type: "directPipe", path: "\\\\.\\pipe\\paseo-r" }] },
        { serverId: "srv_win_other", label: "DESKTOP-OTHER", connections: [{ id: "pipe-o", type: "directPipe", path: "\\\\.\\pipe\\paseo-o" }] },
        { serverId: "srv_imac_ui", label: "victel的iMac", connections: [{ id: "ssh-r", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }] },
      ]),
    },
  });
  regHarness.g["__filePortDesktopBridgeV2__"] = {
    bridges: new Map<string, RegisteredDesktopHostBridge>([
      [
        "reg-perf-win",
        {
          key: "reg-perf-win",
          hostId: "srv_win_reg",
          label: "DESKTOP-REG",
          cachedInfo: { capabilities: capsWin, selfServerId: "srv_win_reg", connectedHosts: [] },
          cachedInfoRefreshedAt: Date.now(),
          refreshInfo: async () => ({ capabilities: capsWin, selfServerId: "srv_win_reg", connectedHosts: [] }),
          executeDesktop: async () => ({
            status: "launched",
            effectiveAction: "reveal",
            targetLabel: "File Explorer",
            resolvedLocalPath: null,
            detail: null,
            reason: null,
            candidates: [],
          }),
          discoverMounts: async (force?: boolean) => {
            regDiscCalls += 1;
            if (force) regForceDiscCalls += 1;
            return { mounts: [winMount], scannedAt: new Date().toISOString(), capabilities: capsWin };
          },
          listMappingsReadOnly: async () => {
            regReadOnlyListCalls += 1;
            return { revision: "rev-0", mappings: regMappings };
          },
          listMappings: async () => {
            regListCalls += 1;
            return { revision: "rev-0", mappings: regMappings };
          },
          saveMapping: async (_rev, m) => {
            regMappings = [m];
            return { status: "saved", revision: "rev-1", mappings: regMappings };
          },
          removeMapping: async () => {
            regMappings = [];
            return { status: "saved", revision: "rev-2", mappings: [] };
          },
        },
      ],
      [
        "reg-perf-other",
        {
          key: "reg-perf-other",
          hostId: "srv_win_other",
          label: "DESKTOP-OTHER",
          cachedInfo: { capabilities: capsWin, selfServerId: "srv_win_other", connectedHosts: [] },
          cachedInfoRefreshedAt: Date.now(),
          refreshInfo: async () => ({ capabilities: capsWin, selfServerId: "srv_win_other", connectedHosts: [] }),
          executeDesktop: async () => ({
            status: "unbound",
            effectiveAction: null,
            targetLabel: null,
            resolvedLocalPath: null,
            detail: null,
            reason: null,
            candidates: [],
          }),
          discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: capsWin }),
          listMappingsReadOnly: async () => ({ revision: "rev-o-0", mappings: [] }),
          listMappings: async () => ({ revision: "rev-o-0", mappings: [] }),
          saveMapping: async () => ({ status: "saved", revision: "rev-o-1", mappings: [] }),
          removeMapping: async () => ({ status: "saved", revision: "rev-o-2", mappings: [] }),
        },
      ],
    ]),
  };
  const SettingsScreenReg = regHarness.mod.SettingsScreen as (p: Record<string, unknown>) => unknown;
  const regProps = { theme: regHarness.theme, host: { id: "srv_imac_ui", label: "victel的iMac" } };
  const regTree = await regHarness.renderAndSettle(() => SettingsScreenReg(regProps));
  assert.equal(regDiscCalls, 1, `SettingsScreen initial load MUST run EXACTLY 1 discoverMounts, got ${regDiscCalls}`);
  assert.equal(regReadOnlyListCalls, 1, `Auto-selection MUST read listMappingsReadOnly once, got ${regReadOnlyListCalls}`);
  assert.equal(regListCalls, 0, `SettingsScreen initial !forceRefresh load MUST reuse preloadedMappings (0 duplicate listMappings), got ${regListCalls}`);

  const scanBtn = findNodes(regTree, (n) => n.props.label === "connections.discoverRefresh")[0];
  assert.ok(scanBtn && typeof scanBtn.props.onPress === "function", "Expected Scan mounts button in SettingsScreen");
  regDiscCalls = 0;
  regForceDiscCalls = 0;
  regReadOnlyListCalls = 0;
  regListCalls = 0;
  (scanBtn.props.onPress as () => void)();
  await regHarness.renderAndSettle(() => SettingsScreenReg(regProps));
  assert.equal(regDiscCalls, 1, `Clicking Scan mounts MUST run EXACTLY 1 discoverMounts (not 2!), got ${regDiscCalls}`);
  assert.equal(regForceDiscCalls, 1, "Clicking Scan mounts MUST run 1 forced mount scan");
  assert.equal(regReadOnlyListCalls, 1, `Auto-selection MUST read listMappingsReadOnly once on refresh, got ${regReadOnlyListCalls}`);
  assert.equal(regListCalls, 0, `Clicking Scan mounts MUST reuse preloadedMappings instead of repeating listMappings (#19), got ${regListCalls}`);

  // 2b. SettingsScreen (zero-install bridge): initial load = 1 FilePort Probe, clicking Scan mounts = 1 FilePort Probe!
  let zeroProbes = 0;
  const zeroProbeLines = [
    "WIN32",
    "HOME=C:\\Users\\victel",
    "GUI=1",
    "===FP_SMB===",
    JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\victel", Status: "OK" }]),
    "===FP_NET===",
    "===FP_VOL_OK=1===",
    "===FP_VOL===",
    "===FP_SSH===",
    "===FP_END===",
  ];
  const zeroHarness = makeConnHarness({
    hosts: [
      { serverId: "srv_win_zero_ui", label: "DESKTOP-ZERO", status: "online" },
      { serverId: "srv_imac_ui", label: "victel的iMac", status: "online" },
    ],
    initialStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_win_zero_ui", label: "DESKTOP-ZERO", connections: [{ id: "pipe-z", type: "directPipe", path: "\\\\.\\pipe\\paseo-z" }] },
        { serverId: "srv_imac_ui", label: "victel的iMac", connections: [{ id: "ssh-z", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }] },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_zero_ui",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_zero_ui", label: "DESKTOP-ZERO" },
              hosts: [{ serverId: "srv_imac_ui", label: "victel的iMac" }],
            }),
          },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_z_ui", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }] }),
            create: async () => ({ id: "wks_z_ui", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string }) => {
              if (opts.name === "FilePort Probe") {
                zeroProbes += 1;
                return { id: `probe-z-ui-${zeroProbes}`, capture: async () => ({ lines: zeroProbeLines, totalLines: zeroProbeLines.length }), kill: async () => {} };
              }
              return { id: "other", capture: async () => ({ lines: [], totalLines: 0 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });
  const SettingsScreenZero = zeroHarness.mod.SettingsScreen as (p: Record<string, unknown>) => unknown;
  const zeroProps = { theme: zeroHarness.theme, host: { id: "srv_imac_ui", label: "victel的iMac" } };
  const zeroTree = await zeroHarness.renderAndSettle(() => SettingsScreenZero(zeroProps));
  assert.equal(zeroProbes, 1, `Zero-install SettingsScreen initial load MUST run EXACTLY 1 FilePort Probe, got ${zeroProbes}`);

  const zeroScanBtn = findNodes(zeroTree, (n) => n.props.label === "connections.discoverRefresh")[0];
  assert.ok(zeroScanBtn && typeof zeroScanBtn.props.onPress === "function");
  zeroProbes = 0;
  (zeroScanBtn.props.onPress as () => void)();
  await zeroHarness.renderAndSettle(() => SettingsScreenZero(zeroProps));
  assert.equal(zeroProbes, 1, `Zero-install SettingsScreen Scan mounts click MUST run EXACTLY 1 FilePort Probe (not 3!), got ${zeroProbes}`);

  // 2c. QuickMountBindModal: 1 discoverMounts + 1 listMappings, AND skipInitialForceMountScan avoids forced scan!
  let qbDiscCalls = 0;
  let qbForceCalls = 0;
  let qbListCalls = 0;
  const qbBridge: RegisteredDesktopHostBridge = {
    key: "qb-perf-bridge",
    hostId: "srv_win_qb",
    label: "DESKTOP-QB",
    cachedInfo: { capabilities: capsWin, selfServerId: "srv_win_qb", connectedHosts: [] },
    cachedInfoRefreshedAt: Date.now(),
    refreshInfo: async () => ({ capabilities: capsWin, selfServerId: "srv_win_qb", connectedHosts: [] }),
    executeDesktop: async () => ({
      status: "launched",
      effectiveAction: "reveal",
      targetLabel: "File Explorer",
      resolvedLocalPath: null,
      detail: null,
      reason: null,
      candidates: [],
    }),
    discoverMounts: async (force?: boolean) => {
      qbDiscCalls += 1;
      if (force) qbForceCalls += 1;
      return { mounts: [winMount], scannedAt: new Date().toISOString(), capabilities: capsWin };
    },
    listMappings: async () => {
      qbListCalls += 1;
      return { revision: "rev-qb-0", mappings: [] };
    },
    saveMapping: async (_rev, m) => ({ status: "saved", revision: "rev-qb-1", mappings: [m] }),
    removeMapping: async () => ({ status: "saved", revision: "rev-qb-2", mappings: [] }),
  };

  const qbHarness1 = makeConnHarness({ hosts: [] });
  const QuickMountBindModal1 = qbHarness1.mod.QuickMountBindModal as (p: Record<string, unknown>) => unknown;
  await qbHarness1.renderAndSettle(() =>
    QuickMountBindModal1({
      theme: qbHarness1.theme,
      open: true,
      desktopBridge: qbBridge,
      modalInstanceId: 1,
      remoteHostId: "srv_imac_qb",
      remoteHostLabel: "victel的iMac",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteHomePath: "/Users/victel",
      sshTargetHint: "ssh://victel@192.168.137.12:22",
      skipInitialForceMountScan: false,
      onBound: () => {},
      onClose: () => {},
    }),
  );
  assert.equal(qbDiscCalls, 1, `QuickMountBindModal MUST run EXACTLY 1 discoverMounts, got ${qbDiscCalls}`);
  assert.equal(qbForceCalls, 1, "QuickMountBindModal without skipInitialForceMountScan MUST force-refresh once");
  assert.equal(qbListCalls, 1, `QuickMountBindModal MUST run EXACTLY 1 listMappings, got ${qbListCalls}`);

  qbDiscCalls = 0;
  qbForceCalls = 0;
  qbListCalls = 0;
  const qbHarness2 = makeConnHarness({ hosts: [] });
  const QuickMountBindModal2 = qbHarness2.mod.QuickMountBindModal as (p: Record<string, unknown>) => unknown;
  await qbHarness2.renderAndSettle(() =>
    QuickMountBindModal2({
      theme: qbHarness2.theme,
      open: true,
      desktopBridge: qbBridge,
      modalInstanceId: 2,
      remoteHostId: "srv_imac_qb",
      remoteHostLabel: "victel的iMac",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteHomePath: "/Users/victel",
      sshTargetHint: "ssh://victel@192.168.137.12:22",
      skipInitialForceMountScan: true,
      onBound: () => {},
      onClose: () => {},
    }),
  );
  assert.equal(qbDiscCalls, 1, `QuickMountBindModal with skipInitialForceMountScan MUST still read mounts once, got ${qbDiscCalls}`);
  assert.equal(qbForceCalls, 0, "QuickMountBindModal with skipInitialForceMountScan: true MUST NOT trigger a forced mount rescan");
  assert.equal(qbListCalls, 1);

  // 2d. Round 3 #18: QuickMountBindModal handleSave MUST use refreshed sshTargetHint returned by revalidateBridge!
  let savedQbMapping: MountMapping | null = null;
  let revalCount = 0;
  const qbBridge3: RegisteredDesktopHostBridge = {
    ...qbBridge,
    key: "qb-r3-reval",
    saveMapping: async (_rev, m) => {
      savedQbMapping = m;
      return { status: "saved", revision: "rev-qb-r3", mappings: [m] };
    },
  };
  const qbHarness3 = makeConnHarness({ hosts: [] });
  const QuickMountBindModal3 = qbHarness3.mod.QuickMountBindModal as (p: Record<string, unknown>) => unknown;
  const qbProps3 = {
    theme: qbHarness3.theme,
    open: true,
    desktopBridge: qbBridge3,
    modalInstanceId: 3,
    remoteHostId: "srv_imac_qb",
    remoteHostLabel: "victel的iMac",
    remotePrefix: "/Users/victel",
    remoteFlavor: "posix",
    remoteHomePath: "/Users/victel",
    sshTargetHint: "ssh://olduser@192.168.137.12:22",
    skipInitialForceMountScan: true,
    revalidateBridge: async () => {
      revalCount += 1;
      // On initial load return old hint; on save return refreshed endpoint!
      return revalCount === 1
        ? { ok: true, sshTargetHint: "ssh://olduser@192.168.137.12:22" }
        : { ok: true, sshTargetHint: "ssh://newuser@10.20.30.40:2222" };
    },
    onBound: () => {},
    onClose: () => {},
  };
  const qbTree3 = await qbHarness3.renderAndSettle(() => QuickMountBindModal3(qbProps3));
  const saveQbBtn = findNodes(qbTree3, (n) => n.props.label === "connections.saveAndOpen")[0];
  assert.ok(saveQbBtn && typeof saveQbBtn.props.onPress === "function", "Expected Save & Open button in QuickMountBindModal");
  (saveQbBtn.props.onPress as () => void)();
  await qbHarness3.renderAndSettle(() => QuickMountBindModal3(qbProps3));
  assert.ok(savedQbMapping, "Expected QuickMountBindModal saveMapping to be called");
  const savedQb = savedQbMapping as MountMapping;
  assert.equal(savedQb.sshHost, "10.20.30.40", "Quick Bind MUST use refreshed sshHost from revalidateBridge (#18)");
  assert.equal(savedQb.sshUser, "newuser", "Quick Bind MUST use refreshed sshUser from revalidateBridge (#18)");
  assert.equal(savedQb.sshPort, 2222, "Quick Bind MUST use refreshed sshPort from revalidateBridge (#18)");

  // 2e. Round 4 #21: QuickMountBindModal single-mount prefill MUST use refreshed effectiveSshHint (NOT stale prop sshTargetHint!)
  //     Use an SMB share named `/freshuser` on an unmatched host alias so autoMaterialize skips it and line 340's
  //     single-mount prefill calls `inferBestRemotePrefixForMount` with `sshUser = parseSshTargetHint(effectiveSshHint)?.user`:
  //     with refreshed `freshuser` -> matches `/freshuser` to `remoteHomePath` (`/home/sharedhome`);
  //     with stale `staleuser` -> fails to match and would stay `/var/tmp`!
  const singleSmbMount: DiscoveredMount = {
    mountId: "mnt-r4-21",
    liveInstanceId: undefined,
    protocol: "smb",
    localMountpoint: "Y:\\",
    remoteUri: null,
    remoteHost: "smb-alias.local",
    remoteUser: null,
    remotePort: null,
    remotePrefix: "/freshuser",
    mountRoot: null,
    fsType: "smb",
    requiresExplicitMapping: true,
    supportsPosixCwd: true,
    note: null,
  };
  const qbBridge4: RegisteredDesktopHostBridge = {
    ...qbBridge,
    key: "qb-r4-prefill",
    discoverMounts: async () => ({ mounts: [singleSmbMount], scannedAt: new Date().toISOString(), capabilities: capsWin }),
    listMappings: async () => ({ revision: "rev-0", mappings: [] }),
  };
  const qbHarness4 = makeConnHarness({ hosts: [] });
  const QuickMountBindModal4 = qbHarness4.mod.QuickMountBindModal as (p: Record<string, unknown>) => unknown;
  const qbTree4 = await qbHarness4.renderAndSettle(() =>
    QuickMountBindModal4({
      theme: qbHarness4.theme,
      open: true,
      desktopBridge: qbBridge4,
      modalInstanceId: 4,
      remoteHostId: "srv_imac_qb",
      remoteHostLabel: "Linux Box",
      remotePrefix: "/var/tmp",
      remoteFlavor: "posix",
      remoteHomePath: "/home/sharedhome",
      sshTargetHint: "ssh://staleuser@10.20.30.40:22",
      skipInitialForceMountScan: true,
      revalidateBridge: async () => ({ ok: true, sshTargetHint: "ssh://freshuser@10.20.30.40:22" }),
      onBound: () => {},
      onClose: () => {},
    }),
  );
  const textInputs4 = findNodes(qbTree4, (n) => n.type === "TextInput");
  const remotePrefixVal4 = textInputs4.map((n) => String(n.props.value ?? ""));
  assert.ok(
    remotePrefixVal4.includes("/home/sharedhome"),
    `Quick Bind single-mount prefill MUST use refreshed effectiveSshHint user (/home/sharedhome), got: ${JSON.stringify(remotePrefixVal4)}`,
  );
});

test("Round 1 Fixes (#3, #6, #8, #9, #11, #13, #14, #16, #17): panel menu + i18n, targeted Win live check, verified Win/macOS SSH, terminalId allowlist, GVFS parent folder, unified mountId, probe coalescing & originTag", async () => {
  // #3: All 5 desktop actions in client/panel.tsx floatingMenuItems + exact i18n leaf-key parity across en.json & zh-CN.json
  const enLocale = JSON.parse(readFileSync(join(repoRoot, "client/locales/en.json"), "utf8")) as Record<string, unknown>;
  const zhLocale = JSON.parse(readFileSync(join(repoRoot, "client/locales/zh-CN.json"), "utf8")) as Record<string, unknown>;
  const flattenKeys = (obj: Record<string, unknown>, prefix = ""): string[] => {
    const keys: string[] = [];
    for (const [k, v] of Object.entries(obj)) {
      const full = prefix ? `${prefix}.${k}` : k;
      if (v && typeof v === "object" && !Array.isArray(v)) {
        keys.push(...flattenKeys(v as Record<string, unknown>, full));
      } else {
        keys.push(full);
      }
    }
    return keys.sort();
  };
  assertDeepEqualPlain(flattenKeys(enLocale), flattenKeys(zhLocale), "en.json and zh-CN.json MUST have identical leaf keys");
  const enMenu = enLocale.menu as Record<string, string>;
  const zhMenu = zhLocale.menu as Record<string, string>;
  for (const key of ["showInFinder", "showInExplorer", "showInFiles", "openContainingFolder", "openSshTerminal"]) {
    assert.ok(typeof enMenu[key] === "string" && enMenu[key].length > 0, `en.json missing menu.${key}`);
    assert.ok(typeof zhMenu[key] === "string" && zhMenu[key].length > 0, `zh-CN.json missing menu.${key}`);
  }
  const panelSrc = readFileSync(join(repoRoot, "client/panel.tsx"), "utf8");
  for (const action of ["open-default", "reveal", "open-containing-folder", "open-native-terminal", "open-ssh-terminal"]) {
    assert.ok(panelSrc.includes(`"${action}"`), `client/panel.tsx context menu MUST wire ${action}`);
  }
  assert.ok(
    panelSrc.includes("menu.showInFiles") &&
      panelSrc.includes("menu.openContainingFolder") &&
      panelSrc.includes("menu.openSshTerminal"),
    "client/panel.tsx MUST localize Files / Open Containing Folder / Open SSH Terminal labels",
  );

  // #14: Unified Windows mountId across Get-PSDrive/Get-SmbMapping and net use + legacy win32-netuse| backward-compat
  const smbJsonMounts = parseWindowsSmbMappingsJson(
    JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\victel", Status: "OK" }]),
  );
  const netUseMounts = parseWindowsNetUseOutput(
    [
      "Status       Local     Remote                    Network",
      "-------------------------------------------------------------------------------",
      "OK           Z:        \\\\192.168.137.12\\victel   Microsoft Windows Network",
    ].join("\r\n"),
  );
  assert.equal(smbJsonMounts.length, 1);
  assert.equal(netUseMounts.length, 1);
  assert.equal(
    smbJsonMounts[0].mountId,
    netUseMounts[0].mountId,
    "Get-PSDrive/Get-SmbMapping and net use MUST produce identical canonical Windows mountId",
  );
  const expectedId = computeWindowsMountId("Z:", "\\\\192.168.137.12\\victel", {
    remoteUser: null,
    remoteHost: "192.168.137.12",
    remotePort: null,
  });
  assert.equal(smbJsonMounts[0].mountId, expectedId);
  const cryptoMod = await import("node:crypto");
  const legacyNetUseId = cryptoMod
    .createHash("sha256")
    .update("win32-netuse|z:\\|\\\\192.168.137.12\\victel||192.168.137.12|")
    .digest("hex")
    .slice(0, 32);
  assert.equal(
    doesDiscoveredMountMatchIdentity(smbJsonMounts[0], legacyNetUseId),
    true,
    "doesDiscoveredMountMatchIdentity MUST continue matching legacy win32-netuse| mountIds",
  );
  assert.equal(
    doesDiscoveredMountMatchIdentity(smbJsonMounts[0], "0".repeat(32)),
    false,
    "doesDiscoveredMountMatchIdentity MUST reject unrelated mountIds",
  );

  // #6, Round 3 #12 & Round 4 #18: verifySingleWindowsMountLive runs ONE combined UTF-8 PowerShell call (WNetGetConnectionW + mountvol, ZERO Get-SmbMapping, ZERO extra net.exe on definitive WNet!)
  let targetedSmbCalls = 0;
  let targetedNetCalls = 0;
  let targetedPsCalls = 0;
  const liveOkRunner: WinMountExecRunner = async (file, args) => {
    const cmd = args.join(" ");
    if (cmd.includes("Get-SmbMapping")) targetedSmbCalls += 1;
    if (file.toLowerCase().endsWith("net.exe")) {
      targetedNetCalls += 1;
      return {
        stdout: "Local name        Z:\r\nRemote name       \\\\192.168.137.12\\victel\r\nStatus            OK\r\n",
      };
    }
    if (file.toLowerCase().endsWith("powershell.exe")) {
      targetedPsCalls += 1;
      assert.ok(cmd.includes("WNetGetConnectionW") && cmd.includes("OutputEncoding"));
      return {
        stdout: JSON.stringify({
          LocalPath: "Z:",
          RemotePath: "\\\\192.168.137.12\\victel",
          WNetCode: 0,
          NetUse: null,
          MountVolOk: true,
          MountVol: [],
        }),
      };
    }
    throw new Error(`Unexpected command in liveOkRunner: ${file} ${cmd}`);
  };
  const winLiveOk = await verifySingleWindowsMountLive(smbJsonMounts[0], expectedId, liveOkRunner);
  assert.equal(winLiveOk.live, true);
  assert.equal(targetedSmbCalls, 0);
  assert.equal(targetedNetCalls, 0, "Definitive WNetCode 0 MUST NOT spawn redundant standalone net.exe (#18)");
  assert.equal(targetedPsCalls, 1, "Healthy targeted verify MUST complete in ONE combined PowerShell spawn (#18)");

  const swappedRunner: WinMountExecRunner = async (file) => {
    if (file.toLowerCase().endsWith("powershell.exe")) {
      return {
        stdout: JSON.stringify({
          LocalPath: "Z:",
          RemotePath: "\\\\192.168.137.99\\other",
          WNetCode: 0,
          NetUse: null,
          MountVolOk: true,
          MountVol: [],
        }),
      };
    }
    throw new Error(`Unexpected extra spawn in swappedRunner: ${file}`);
  };
  const winLiveSwapped = await verifySingleWindowsMountLive(smbJsonMounts[0], expectedId, swappedRunner);
  assert.equal(winLiveSwapped.live, false, "Swapped UNC share on Z: MUST fail targeted live verification");

  const disconnWnetRunner: WinMountExecRunner = async (file) => {
    if (file.toLowerCase().endsWith("powershell.exe")) {
      return {
        stdout: JSON.stringify({
          LocalPath: "Z:",
          RemotePath: null,
          WNetCode: 1201,
          NetUse: null,
          MountVolOk: true,
          MountVol: [],
        }),
      };
    }
    throw new Error(`Definitive WNetCode 1201 MUST fail closed without spawning extra ${file}`);
  };
  const winLiveDisconnWnet = await verifySingleWindowsMountLive(smbJsonMounts[0], expectedId, disconnWnetRunner);
  assert.equal(winLiveDisconnWnet.live, false, "Definitive WNetCode 1201 (ERROR_CONNECTION_UNAVAIL) MUST fail closed in 1 call (#18)");

  const disconnFallbackRunner: WinMountExecRunner = async (file) => {
    if (file.toLowerCase().endsWith("powershell.exe")) {
      return {
        stdout: JSON.stringify({
          LocalPath: "Z:",
          RemotePath: "\\\\192.168.137.12\\victel",
          WNetCode: -1,
          NetUse: "Local name        Z:\r\nRemote name       \\\\192.168.137.12\\victel\r\nStatus            Disconnected\r\n",
          MountVolOk: true,
          MountVol: [],
        }),
      };
    }
    throw new Error(`Combined PowerShell NetUse fallback MUST NOT spawn extra ${file}`);
  };
  const winLiveDisconn = await verifySingleWindowsMountLive(smbJsonMounts[0], expectedId, disconnFallbackRunner);
  assert.equal(winLiveDisconn.live, false, "Disconnected drive in combined NetUse fallback Status MUST fail closed even when Get-PSDrive returns a cached share path");

  // #8, #9, #11: Verified Windows SSH script + macOS/Windows SSH marker propagation + terminalId injection block
  const envBase = await loadZeroInstallBundle({});
  const winSshScript = envBase.localDesktop.buildWindowsPowerShellLaunchSsh(
    ["ssh", "-p", "2222", "alice@devbox", "-t", "cd '/a;b' && exec \"${SHELL:-/bin/sh}\" -l"],
    "wt",
  );
  assert.ok(winSshScript.includes("System32\\OpenSSH\\ssh.exe"), "Windows SSH MUST resolve ssh.exe from trusted absolute paths");
  assert.ok(winSshScript.includes("Microsoft\\WindowsApps\\wt.exe"), "Windows SSH MUST resolve wt.exe from trusted absolute path");
  assert.ok(
    winSshScript.includes("-NoProfile -EncodedCommand") && winSshScript.includes("function FpA([string]$s)"),
    "Windows SSH wt.exe launch MUST tunnel exact argv via Base64 -EncodedCommand + ProcessStartInfo without quote loss",
  );
  assert.ok(winSshScript.includes("function FpWinArg") && winSshScript.includes("WaitForExit(150)") && winSshScript.includes("HANDOFF_UNCONFIRMED"));
  assert.ok(winSshScript.includes("NO_SSH") && winSshScript.includes("SPAWN_FAIL") && winSshScript.includes("===FP_LAUNCH_OK==="));

  const injectedCmd = envBase.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "open-native-terminal",
    isDirectory: true,
    terminalId: "wt\nGO\nACT=open-default",
    lexicalTarget: "Z:\\repo",
    lexicalPrefix: "Z:\\",
    lexicalMountpoint: "Z:",
  });
  assert.equal(
    injectedCmd.stdinInput.includes("ACT=open-default"),
    false,
    "Injected newline records in terminalId MUST be stripped/rejected before writing stdin",
  );
  assert.equal(
    injectedCmd.stdinInput.includes("TERM=wt"),
    false,
    "Non-allowlisted terminalId value MUST NOT emit a TERM= record",
  );

  // End-to-end verified SSH marker propagation on Windows & macOS
  let winSshMarkers = ["===FP_LAUNCH_BLOCKED=NO_SSH==="];
  const winSshEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_wssh", label: "WIN-SSH", connections: [{ id: "p-ws", type: "directPipe", path: "\\\\.\\pipe\\paseo-ws" }] },
        { serverId: "srv_rssh", label: "REM-SSH", connections: [{ id: "s-rs", type: "remoteSsh", host: "alice@devbox", sshPort: 2222, daemonPort: 6767 }] },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_wssh",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_wssh", label: "WIN-SSH" }, hosts: [{ serverId: "srv_rssh", label: "REM-SSH" }] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_ws", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }] }),
            create: async () => ({ id: "wks_ws", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string }) => {
              if (opts.name === "FilePort Probe") {
                return {
                  id: "probe-ws",
                  capture: async () => ({
                    lines: ["WIN32", "HOME=C:\\Users\\alice", "GUI=1", "===FP_SMB===", "[]", "===FP_NET===", "===FP_VOL_OK=1===", "===FP_VOL===", "===FP_SSH===", "===FP_END==="],
                    totalLines: 10,
                  }),
                  kill: async () => {},
                };
              }
              let sshStdin = "";
              let sshDone = false;
              return {
                id: "ssh-ws",
                write: async (chunk: string) => {
                  sshStdin += chunk;
                  if (/(?:^|\r?\n)GO(?:\r?\n|$)/.test(sshStdin)) sshDone = true;
                },
                capture: async () => ({
                  lines: sshDone ? winSshMarkers : ["===FP_LAUNCH_READY==="],
                  totalLines: sshDone ? winSshMarkers.length : 1,
                }),
                kill: async () => {},
              };
            },
          },
        },
      ],
    ]),
  });
  const winSshTarget = await winSshEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rssh",
    hosts: [
      { serverId: "srv_wssh", label: "WIN-SSH", status: "online" },
      { serverId: "srv_rssh", label: "REM-SSH", status: "online" },
    ],
  });
  assert.equal(winSshTarget.kind, "remote_bridge");
  if (winSshTarget.kind !== "remote_bridge") throw new Error("unreachable");
  const winSshReq = {
    mode: "remote_mount" as const,
    remoteHostId: "srv_rssh",
    remoteHostName: "devbox",
    sshTargetHint: "ssh://alice@devbox:2222",
    remotePath: "/srv/app",
    remoteParentDir: "/srv/app",
    remoteFlavor: "posix" as const,
    targetKind: "directory" as const,
    action: "open-ssh-terminal" as const,
  };
  assert.equal((await winSshTarget.bridge.executeDesktop(winSshReq)).status, "unavailable", "Windows SSH NO_SSH MUST report unavailable");
  winSshMarkers = ["===FP_LAUNCH_TERM=WT===", "===FP_LAUNCH_OK==="];
  const winSshOk = await winSshTarget.bridge.executeDesktop(winSshReq);
  assert.equal(winSshOk.status, "launched");
  assert.equal(winSshOk.targetLabel, "Windows Terminal (SSH)");

  let macSshMarkers = ["===FP_LAUNCH_BLOCKED=SPAWN_FAIL==="];
  const macSshEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_mssh", label: "MAC-SSH", connections: [{ id: "s-ms", type: "directSocket", path: "/tmp/paseo-ms.sock" }] },
        { serverId: "srv_mrssh", label: "REM-MS", connections: [{ id: "s-mrs", type: "remoteSsh", host: "alice@devbox", sshPort: 2222, daemonPort: 6767 }] },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_mssh",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_mssh", label: "MAC-SSH" }, hosts: [{ serverId: "srv_mrssh", label: "REM-MS" }] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_ms", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }] }),
            create: async () => ({ id: "wks_ms", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string }) => {
              if (opts.name === "FilePort Probe") {
                return {
                  id: "probe-ms",
                  capture: async () => ({
                    lines: ["Darwin", "HOME=/Users/alice", "GUI=1", "===FP_MNT_OK=1===", "===FP_MNT===", "===FP_GIO===", "===FP_GVFS===", "===FP_SSH===", "===FP_END==="],
                    totalLines: 9,
                  }),
                  kill: async () => {},
                };
              }
              return { id: "ssh-ms", capture: async () => ({ lines: macSshMarkers, totalLines: macSshMarkers.length }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });
  const macSshTarget = await macSshEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_mrssh",
    hosts: [
      { serverId: "srv_mssh", label: "MAC-SSH", status: "online" },
      { serverId: "srv_mrssh", label: "REM-MS", status: "online" },
    ],
  });
  assert.equal(macSshTarget.kind, "remote_bridge");
  if (macSshTarget.kind !== "remote_bridge") throw new Error("unreachable");
  assert.equal(
    (await macSshTarget.bridge.executeDesktop({ ...winSshReq, remoteHostId: "srv_mrssh" })).status,
    "unavailable",
    "macOS SSH SPAWN_FAIL MUST report unavailable",
  );
  macSshMarkers = ["===FP_LAUNCH_TERM=ITERM===", "===FP_LAUNCH_OK==="];
  const macSshOk = await macSshTarget.bridge.executeDesktop({ ...winSshReq, remoteHostId: "srv_mrssh", terminalId: "iTerm" });
  assert.equal(macSshOk.status, "launched");
  assert.equal(macSshOk.targetLabel, "iTerm (SSH)");

  // #13 (Linux URI-only GVFS open-containing-folder dispatches ShowFolders on parent URI) & #16 (refreshProbe coalescing)
  let gvfsProbeCalls = 0;
  let releaseSecondProbe: (() => void) | null = null;
  const gvfsLaunchCalls: Array<string[]> = [];
  const gvfsEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Linux x86_64", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_lin_gvfs", label: "Lin GVFS", connections: [{ id: "s-lg", type: "directSocket", path: "/tmp/paseo-lg.sock" }] },
        { serverId: "srv_rem_gvfs", label: "Rem GVFS", connections: [{ id: "s-rg", type: "remoteSsh", host: "alice@hosta.internal", daemonPort: 6767 }] },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_lin_gvfs",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_lin_gvfs", label: "Lin GVFS" }, hosts: [{ serverId: "srv_rem_gvfs", label: "Rem GVFS" }] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_lg", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }] }),
            create: async () => ({ id: "wks_lg", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                gvfsProbeCalls += 1;
                if (gvfsProbeCalls === 2) {
                  await new Promise<void>((resolve) => {
                    releaseSecondProbe = resolve;
                  });
                }
                const lines = [
                  "Linux",
                  "HOME=/home/alice",
                  "GUI=1",
                  "===FP_MNT_OK=1===",
                  "===FP_MNT===",
                  "21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
                  "===FP_GIO===",
                  "Mount(0): sftp on hosta.internal -> sftp://alice@hosta.internal/srv/a",
                  "  Type: GDaemonMount",
                  "  default_location=sftp://alice@hosta.internal/srv/a",
                  "===FP_GVFS===",
                  "===FP_SSH===",
                  "===FP_END===",
                ];
                return { id: `probe-lg-${gvfsProbeCalls}`, capture: async () => ({ lines, totalLines: lines.length }), kill: async () => {} };
              }
              gvfsLaunchCalls.push(opts.args ?? []);
              return { id: `rev-lg-${gvfsLaunchCalls.length}`, capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });
  const gvfsTarget = await gvfsEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_gvfs",
    hosts: [
      { serverId: "srv_lin_gvfs", label: "Lin GVFS", status: "online" },
      { serverId: "srv_rem_gvfs", label: "Rem GVFS", status: "online" },
    ],
  });
  assert.equal(gvfsTarget.kind, "remote_bridge");
  if (gvfsTarget.kind !== "remote_bridge") throw new Error("unreachable");
  const gvfsReq = {
    mode: "remote_mount" as const,
    remoteHostId: "srv_rem_gvfs",
    remoteHostName: "hosta.internal",
    sshTargetHint: "alice@hosta.internal",
    remotePath: "/srv/a/sub/app.ts",
    remoteParentDir: "/srv/a/sub",
    remoteFlavor: "posix" as const,
    targetKind: "file" as const,
  };
  const gvfsRev = await gvfsTarget.bridge.executeDesktop({ ...gvfsReq, action: "reveal" });
  assert.equal(gvfsRev.status, "launched");
  const gvfsOpenFolder = await gvfsTarget.bridge.executeDesktop({ ...gvfsReq, action: "open-containing-folder" });
  assert.equal(gvfsOpenFolder.status, "launched");
  assert.equal(gvfsLaunchCalls.length, 2);
  assert.equal(gvfsLaunchCalls[0][3], "ShowItems", "URI-only GVFS reveal MUST dispatch FileManager1.ShowItems");
  assert.equal(gvfsLaunchCalls[0][4], '["sftp://alice@hosta.internal/srv/a/sub/app.ts"]');
  assert.equal(gvfsLaunchCalls[1][3], "ShowFolders", "URI-only GVFS open-containing-folder MUST dispatch FileManager1.ShowFolders");
  assert.equal(
    gvfsLaunchCalls[1][4],
    '["sftp://alice@hosta.internal/srv/a/sub"]',
    "URI-only GVFS open-containing-folder MUST target the parent directory URI, not the file URI",
  );
  assert.equal(gvfsOpenFolder.detail, "sftp://alice@hosta.internal/srv/a/sub");

  // #16: Concurrent non-forced refreshes on an expired (>45s) cache coalesce into 1 single FilePort Probe!
  const origNowCoalesce = Date.now;
  try {
    Date.now = () => origNowCoalesce() + 50_000;
    const p1 = gvfsTarget.bridge.discoverMounts(false);
    const p2 = gvfsTarget.bridge.discoverMounts(false);
    await new Promise<void>((r) => setTimeout(r, 20));
    assert.ok(releaseSecondProbe, "Expected single coalesced FilePort Probe to be in flight");
    const p3 = gvfsTarget.bridge.executeDesktop({ ...gvfsReq, action: "reveal" });
    (releaseSecondProbe as () => void)();
    const [, , p3Res] = await Promise.all([p1, p2, p3]);
    assert.equal(p3Res.status, "launched");
    assert.equal(gvfsProbeCalls, 2, `Concurrent refreshes MUST coalesce into 1 extra probe (total 2), got ${gvfsProbeCalls}`);
  } finally {
    Date.now = origNowCoalesce;
  }

  // #17: Scoped originTag notifications distinguish self-originated saves from concurrent external mapping edits
  const receivedTags: Array<string | undefined> = [];
  const unsub = envBase.web.subscribeDesktopMappingsChanged((tag?: string) => {
    receivedTags.push(tag);
  });
  try {
    envBase.web.notifyDesktopMappingsChanged("settings-surface-1");
    envBase.web.notifyDesktopMappingsChanged();
    envBase.web.notifyDesktopMappingsChanged("quickbind-surface-2");
  } finally {
    unsub();
  }
  assertDeepEqualPlain(receivedTags, ["settings-surface-1", undefined, "quickbind-surface-2"]);
});

test("Round 2 Fixes (#2, #5, #6, #7, #8, #9, #10, #14-#19, #25, #28): toolbar+dir open-default, long-path parent pin, portal Close/root-reveal/env, SSHFS provider isolation, share named Unavailable, URI-only open-default, dispatch-error cache preservation & batched AutoMap", async () => {
  const env = await loadZeroInstallBundle({});

  // #2: client/panel.tsx exposes all 5 desktop actions in toolbar menu, preview bar, and context menu (including dir open-default)
  const panelSrc = readFileSync(join(repoRoot, "client/panel.tsx"), "utf8");
  for (const id of ["tb-open-with", "tb-reveal", "tb-open-containing-folder", "tb-external-terminal", "tb-ssh-terminal"]) {
    assert.ok(panelSrc.includes(`id: "${id}"`), `client/panel.tsx toolbar MUST wire ${id}`);
  }
  assert.ok(panelSrc.includes("lastFullResolveAtMs"), "Quick Bind MUST track full-resolve freshness separately from locality checks (#21)");
  assert.ok(panelSrc.includes("getBridgeLastMountScanAtMs"), "Panel MUST check actual bridge mount-scan freshness before skipping Quick Bind scan (#20)");

  // #5: Long-path open-containing-folder passes $nd (true) to FpWinPath::G for parent containment & parent-handle pinning
  const longFolderCmd = env.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "open-containing-folder",
    isDirectory: false,
    lexicalTarget: `Z:\\${"deep\\".repeat(52)}file.txt`,
    lexicalPrefix: "Z:\\",
    lexicalMountpoint: "Z:",
  });
  assert.equal(longFolderCmd.fastPath, false);
  assert.ok(
    longFolderCmd.script.includes("$nd=$nt -or $q.act -eq 'open-containing-folder'") &&
      longFolderCmd.script.includes("$T::G($q.lt,$q.et,$q.lp,$q.ep,$q.lm,$q.em,$nd,$d,"),
    "Long-path open-containing-folder MUST verify and pin parent directory via $nd",
  );

  // #6, #7, #14, #15, #16 (updated in Round 3 #6/#7): Linux portal pending state (no double-open / no Close killing chooser),
  // mapped-root reveal_self_dir, safe_gui_env + cwd="/", gio open ahead of xdg-open via run_gui_opener
  const posixSrc = env.localDesktop.POSIX_VERIFIED_LAUNCH_SCRIPT;
  assert.ok(
    posixSrc.includes('return "pending"') && posixSrc.includes('print("===FP_LAUNCH_PENDING===")'),
    "Linux portal and live fallback pending states MUST emit explicit FP_LAUNCH_PENDING without double-opening (#6/#11)",
  );
  assert.ok(posixSrc.includes("reveal_self_dir = want_dir and not parent_in_scope") && posixSrc.includes("FileManager1.ShowFolders"), "Linux Reveal at mapped directory root MUST open verified dir itself instead of parent (#7)");
  assert.ok(posixSrc.includes('cwd="/", env=safe_gui_env()'), "Linux GUI children MUST spawn from neutral cwd='/' with sanitized absolute-only PATH (#15)");
  const gioOpenIdx = posixSrc.indexOf('run_gui_opener([gio_bin, "open", target_path]');
  const xdgOpenIdx = posixSrc.indexOf("run_gui_opener([xdg_bin, target_path]");
  assert.ok(
    gioOpenIdx >= 0 && xdgOpenIdx > gioOpenIdx,
    "Linux fallback MUST prefer definitive gio open ahead of xdg-open (#7/#16)",
  );

  // #10: Legacy Windows SSHFS-Win provider isolation (home-relative `\\sshfs\...` MUST NOT match root-relative `\\sshfs.r\...`)
  const homeRelMounts = parseWindowsSmbMappingsJson(
    JSON.stringify([{ LocalPath: "Y:", RemotePath: "\\\\sshfs\\alice@devbox\\srv", Status: "OK" }]),
  );
  const rootRelMounts = parseWindowsSmbMappingsJson(
    JSON.stringify([{ LocalPath: "Y:", RemotePath: "\\\\sshfs.r\\alice@devbox\\srv", Status: "OK" }]),
  );
  assert.equal(homeRelMounts.length, 1);
  assert.equal(rootRelMounts.length, 1);
  const cryptoMod = await import("node:crypto");
  const legacyRootRelId = cryptoMod
    .createHash("sha256")
    .update("win32-netuse|y:\\|\\\\sshfs.r\\alice@devbox\\srv|alice|devbox|")
    .digest("hex")
    .slice(0, 32);
  assert.equal(
    doesDiscoveredMountMatchIdentity(rootRelMounts[0], legacyRootRelId),
    true,
    "Exact observed sshfs.r provider MUST match its own legacy win32-netuse| ID",
  );
  assert.equal(
    doesDiscoveredMountMatchIdentity(homeRelMounts[0], legacyRootRelId),
    false,
    "Home-relative \\\\sshfs\\... MUST NOT match root-relative \\\\sshfs.r\\... legacy ID (#10)",
  );

  // #19 & #8: Live Windows share literally named `\\192.168.137.12\Unavailable` passes targeted live check,
  //           while a nested mountvol.exe volume shadowing `localTargetPath` fails closed!
  const unavailShareMount = parseWindowsSmbMappingsJson(
    JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\Unavailable", Status: "OK" }]),
  )[0];
  assert.ok(unavailShareMount);
  const unavailShareRunner: WinMountExecRunner = async (file) => {
    if (file.toLowerCase().endsWith("mountvol.exe")) {
      return { stdout: "    \\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\\r\n        C:\\\r\n" };
    }
    return {
      stdout: [
        "Local name        Z:",
        "Remote name       \\\\192.168.137.12\\Unavailable",
        "Resource type     Disk",
        "Status            OK",
      ].join("\r\n"),
    };
  };
  const liveNamedUnavail = await verifySingleWindowsMountLive(
    unavailShareMount,
    unavailShareMount.mountId,
    unavailShareRunner,
    "Z:\\repo\\app.ts",
  );
  assert.equal(liveNamedUnavail.live, true, "Live share literally named 'Unavailable' with Status OK MUST pass (#19)");

  const nestedVolRunner: WinMountExecRunner = async (file) => {
    if (file.toLowerCase().endsWith("mountvol.exe")) {
      return { stdout: "    \\\\?\\Volume{99999999-2222-3333-4444-555555555555}\\\r\n        Z:\\repo\\\r\n" };
    }
    return {
      stdout: "Local name        Z:\r\nRemote name       \\\\192.168.137.12\\Unavailable\r\nStatus            OK\r\n",
    };
  };
  const nestedBlocked = await verifySingleWindowsMountLive(
    unavailShareMount,
    unavailShareMount.mountId,
    nestedVolRunner,
    "Z:\\repo\\app.ts",
  );
  assert.equal(nestedBlocked.live, false, "Nested mountvol.exe volume shadowing final target path MUST fail closed (#8)");

  // #9 & #25: Linux server live verifier recognizes `gvfs-sftp` and uses single-read `discoverLinuxMountsAndTopology`
  const linuxMountsSrc = readFileSync(join(repoRoot, "server/desktop/mounts/linux.ts"), "utf8");
  assert.ok(linuxMountsSrc.includes('fsLower === "gvfs-sftp"') && linuxMountsSrc.includes("discoverLinuxMountsAndTopology"));

  // #17 (URI-only GVFS open-default via OpenUri, open-native-terminal -> unbound) & #18 (SPAWN_FAIL/NO_TERMINAL preserve healthy mount cache!)
  let r2ProbeCalls = 0;
  let r2NextMarker = "===FP_LAUNCH_OK===";
  const r2Calls: Array<{ name?: string; args?: string[] }> = [];
  const r2LinEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Linux x86_64", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_lin_r2", label: "Lin R2", connections: [{ id: "s-lr2", type: "directSocket", path: "/tmp/p-lr2.sock" }] },
        { serverId: "srv_rem_r2", label: "Rem R2", connections: [{ id: "s-rr2", type: "remoteSsh", host: "alice@r2box.internal", daemonPort: 6767 }] },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_lin_r2",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_lin_r2", label: "Lin R2" }, hosts: [{ serverId: "srv_rem_r2", label: "Rem R2" }] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_lr2", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }] }),
            create: async () => ({ id: "wks_lr2", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                r2ProbeCalls += 1;
                const lines = [
                  "Linux",
                  "HOME=/home/alice",
                  "GUI=1",
                  "===FP_MNT_OK=1===",
                  "===FP_MNT===",
                  "21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
                  "===FP_GIO===",
                  "Mount(0): sftp on r2box.internal -> sftp://alice@r2box.internal/srv/proj",
                  "  Type: GDaemonMount",
                  "  default_location=sftp://alice@r2box.internal/srv/proj",
                  "===FP_GVFS===",
                  "===FP_SSH===",
                  "===FP_END===",
                ];
                return { id: `probe-lr2-${r2ProbeCalls}`, capture: async () => ({ lines, totalLines: lines.length }), kill: async () => {} };
              }
              r2Calls.push(opts);
              return { id: `act-lr2-${r2Calls.length}`, capture: async () => ({ lines: [r2NextMarker], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });
  const r2Target = await r2LinEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_r2",
    hosts: [
      { serverId: "srv_lin_r2", label: "Lin R2", status: "online" },
      { serverId: "srv_rem_r2", label: "Rem R2", status: "online" },
    ],
  });
  assert.equal(r2Target.kind, "remote_bridge");
  if (r2Target.kind !== "remote_bridge") throw new Error("unreachable");
  assert.equal(r2ProbeCalls, 1);

  const r2Base = {
    mode: "remote_mount" as const,
    remoteHostId: "srv_rem_r2",
    remoteHostName: "r2box.internal",
    sshTargetHint: "alice@r2box.internal",
    remotePath: "/srv/proj/readme.md",
    remoteParentDir: "/srv/proj",
    remoteFlavor: "posix" as const,
    targetKind: "file" as const,
  };
  const r2OpenDef = await r2Target.bridge.executeDesktop({ ...r2Base, action: "open-default" });
  assert.equal(r2OpenDef.status, "launched", "Auto-detected URI-only GVFS share MUST support open-default via gio open (#17)");
  assert.equal(r2OpenDef.targetLabel, "Default App");
  assert.equal(r2Calls[0].args?.[3], "OpenUri");
  assert.equal(r2Calls[0].args?.[4], "sftp://alice@r2box.internal/srv/proj/readme.md");

  const r2NatTerm = await r2Target.bridge.executeDesktop({ ...r2Base, action: "open-native-terminal" });
  assert.equal(r2NatTerm.status, "unbound", "URI-only GVFS share MUST stay unbound for open-native-terminal so SSH fallback triggers (#17)");

  // #18: Dispatch errors (SPAWN_FAIL, NO_TERMINAL, SHELL_ERR, PORTAL_TIMEOUT) return `unavailable` AND keep mount cache warm!
  for (const errCode of ["SPAWN_FAIL", "NO_TERMINAL", "SHELL_ERR", "PORTAL_TIMEOUT"]) {
    r2NextMarker = `===FP_LAUNCH_BLOCKED=${errCode}===`;
    const errRes = await r2Target.bridge.executeDesktop({ ...r2Base, action: "open-default" });
    assert.equal(errRes.status, "unavailable", `${errCode} MUST map to unavailable, not mount_offline (#18)`);
  }
  r2NextMarker = "===FP_LAUNCH_OK===";
  const r2AfterErr = await r2Target.bridge.executeDesktop({ ...r2Base, action: "open-default" });
  assert.equal(r2AfterErr.status, "launched");
  assert.equal(r2ProbeCalls, 1, "Dispatch errors MUST NOT invalidate healthy mount probe cache (#18)");

  // #28: autoMaterializeMountMappings batches multiple unknown-export mounts into ONE single FilePort AutoMap daemon terminal!
  let batchAutoMapCalls = 0;
  let capturedAutoMapArgs: string[] = [];
  const batchEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_mac_bm", label: "Mac BM", connections: [{ id: "s-mbm", type: "directSocket", path: "/tmp/p-mbm.sock" }] },
        { serverId: "srv_rem_bm", label: "Rem BM", connections: [{ id: "s-rbm", type: "remoteSsh", host: "alice@bmbox.internal", daemonPort: 6767 }] },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_mac_bm",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_mac_bm", label: "Mac BM" }, hosts: [{ serverId: "srv_rem_bm", label: "Rem BM" }] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_bm", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }] }),
            create: async () => ({ id: "wks_bm", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                const lines = [
                  "Darwin",
                  "HOME=/Users/alice",
                  "GUI=1",
                  "===FP_MNT_OK=1===",
                  "===FP_MNT===",
                  "alice@bmbox.internal: on /Volumes/bm1 (macfuse, nodev, nosuid)",
                  "alice@bmbox.internal: on /Volumes/bm2 (macfuse, nodev, nosuid)",
                  "===FP_GIO===",
                  "===FP_GVFS===",
                  "===FP_SSH===",
                  "===FP_END===",
                ];
                return { id: "probe-bm", capture: async () => ({ lines, totalLines: lines.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort AutoMap") {
                batchAutoMapCalls += 1;
                capturedAutoMapArgs = opts.args ?? [];
                // Match index 0 (first candidate of bm1) and index 1+ (first candidate of bm2)
                const pathCount = Math.max(0, (opts.args?.length ?? 3) - 3);
                const hitCsv = pathCount >= 2 ? `0,${Math.floor(pathCount / 2)}` : "0";
                return {
                  id: `automap-bm-${batchAutoMapCalls}`,
                  capture: async () => ({ lines: [`===FP_MATCH_SET=${hitCsv}===`], totalLines: 1 }),
                  kill: async () => {},
                };
              }
              return { id: "other-bm", capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });
  const bmTarget = await batchEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_bm",
    hosts: [
      { serverId: "srv_mac_bm", label: "Mac BM", status: "online" },
      { serverId: "srv_rem_bm", label: "Rem BM", status: "online" },
    ],
  });
  assert.equal(bmTarget.kind, "remote_bridge");
  if (bmTarget.kind !== "remote_bridge") throw new Error("unreachable");
  const bmRes = await batchEnv.localDesktop.autoMaterializeMountMappings({
    bridge: bmTarget.bridge,
    remoteHostId: "srv_rem_bm",
    remoteHostLabel: "Rem BM",
    sampleRemotePath: "/home/alice/work/app.ts",
    remoteHomePath: null,
    sshTargetHint: "alice@bmbox.internal",
    remoteFlavor: "posix",
  });
  assert.equal(batchAutoMapCalls, 1, `Multiple unknown-export mounts MUST batch into EXACTLY 1 FilePort AutoMap probe, got ${batchAutoMapCalls}`);
  assert.ok(
    capturedAutoMapArgs.some((a) => a.startsWith("/Volumes/bm1/")) &&
      capturedAutoMapArgs.some((a) => a.startsWith("/Volumes/bm2/")),
    `Single batched AutoMap probe MUST include candidates from both mounts, got: ${JSON.stringify(capturedAutoMapArgs)}`,
  );
  assert.equal(bmRes.addedCount, 2, `Expected both batched unknown-export mounts to materialize, got ${bmRes.addedCount}`);
});

test("Round 3 Fixes (#1–#21): Win Base64/Pipe/Alias/LazySh, Linux re-walk/portal/pending/root-file/GVFS, Server OpenFolder+PIDL+mountvol+single-retry, Win status/UTF-8/legacy-UNC/probe, Streaming AutoMap & SSH-only gating", async () => {
  const env = await loadZeroInstallBundle({});

  // #1, #2, #5, #21: Windows fast launcher streams FS+ over stdin (tiny bootstrap << 24K), uses Base64 child JSON +
  //                  current-user ACL'd NamedPipe handle-ID ack, FpAlias (GetShortPathNameW + drive alias), and lazy FpSh!
  const winFastCmd = env.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "open-native-terminal",
    isDirectory: true,
    lexicalTarget: "C:\\Users\\alice\\dir\u2019curly,comma",
    lexicalPrefix: "C:\\Users\\alice",
    lexicalMountpoint: null,
  });
  assert.equal(winFastCmd.fastPath, true);
  assert.equal(winFastCmd.mode, "direct", "Normal Windows terminal launch MUST run zero-stdin direct -EncodedCommand");
  assert.ok(winFastCmd.cmdLength <= 24_000, `Direct Windows fast terminal launcher must stay <= 24000, got ${winFastCmd.cmdLength}`);
  assert.equal(winFastCmd.script.includes("Add-Type"), false);
  const panelDiagSrc = readFileSync(join(repoRoot, "client/panel.tsx"), "utf8").replace(/\r\n/g, "\n");
  assert.ok(
    panelDiagSrc.includes("detailReason ? `${baseMsg} (${detailReason})` : baseMsg"),
    "panel.tsx mount_offline toast MUST surface result.reason diagnostics instead of swallowing them",
  );
  const localDesktopRawSrc = readFileSync(join(repoRoot, "client/local-desktop.ts"), "utf8").replace(/\r\n/g, "\n");
  assert.ok(
    localDesktopRawSrc.includes("[IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -ne [IO.DriveType]::Network }"),
    "winProbe MUST fall back from non-admin mountvol.exe Access Denied to unprivileged non-network DriveInfo",
  );
  const win32MountRawSrc = readFileSync(join(repoRoot, "server/desktop/mounts/win32.ts"), "utf8").replace(/\r\n/g, "\n");
  assert.ok(
    win32MountRawSrc.includes("GetVolumePathNameW"),
    "verifySingleWindowsMountLive MUST fall back from non-admin mountvol.exe to unprivileged GetVolumePathNameW",
  );
  const fastSrc = env.localDesktop.WIN_FAST_VERIFY_LAUNCH_SCRIPT;
  assert.ok(fastSrc.includes("GetShortPathNameW") && fastSrc.includes("function FpAlias("), "Windows fast launcher MUST resolve verified short/drive aliases (#5)");
  assert.ok(fastSrc.includes("NamedPipeServerStream") && fastSrc.includes("PipeSecurity") && fastSrc.includes("function FpChildB64("), "Windows fast launcher MUST use current-user ACL'd NamedPipe + Base64 child ack (#1/#2)");
  assert.equal(fastSrc.includes("$ls=if($drv){FpSh $drv}"), false, "Ordinary drive-letter launches MUST defer FpSh lazily (#21)");

  // #3, #6, #7, #8: Linux Python launcher fresh `/` re-walk pre/post handoff, portal uncertain->pending + returned handle +
  //                 no Request.Close on interactive chooser, strict opener deadline + pending vs failed, root-prefix file Reveal block!
  const posixSrc = env.localDesktop.POSIX_VERIFIED_LAUNCH_SCRIPT;
  assert.ok(posixSrc.includes("def verify_live_pathname(") && posixSrc.includes("O_PATH"), "Linux launcher MUST re-walk pathname fresh from `/` with O_NOFOLLOW/O_PATH (#3)");
  assert.ok(posixSrc.includes('definite_unavail') && posixSrc.includes('return "pending"') && !posixSrc.includes('"Close"'), "Portal uncertain submission MUST return pending without closing interactive chooser (#6)");
  assert.ok(posixSrc.includes("def run_gui_opener(") && posixSrc.includes('print("===FP_LAUNCH_PENDING===")'), "Linux fallback MUST distinguish live pending vs failed under strict shared deadline (#7/#11)");
  assert.ok(posixSrc.includes('if not parent_in_scope and not want_dir: blk("DIR_MOUNT_ESCAPE")'), "Reveal MUST reject a file that is itself the mapped prefix (#8)");

  // Real Linux execution check for #7/#11 (slow `gio open` -> ===FP_LAUNCH_PENDING=== without starting `xdg-open`!) and #8 (file IS mapped prefix -> DIR_MOUNT_ESCAPE)!
  if (process.platform === "linux") {
    const tmpR3Lin = mkdtempSync(join(tmpdir(), "fp-r3-lin-"));
    try {
      const realTmp = realpathSync(tmpR3Lin);
      const binDir = join(realTmp, "bin");
      const mntDir = join(realTmp, "mnt");
      mkdirSync(binDir, { recursive: true });
      mkdirSync(mntDir, { recursive: true });
      const targetFile = join(mntDir, "single.txt");
      writeFileSync(targetFile, "r3-lin", "utf8");
      const xdgMarker = join(realTmp, "xdg-ran.txt");

      const slowGio = join(binDir, "gio");
      writeFileSync(slowGio, "#!/bin/sh\nsleep 4\nexit 0\n", "utf8");
      chmodSync(slowGio, 0o755);
      const xdgStub = join(binDir, "xdg-open");
      writeFileSync(xdgStub, `#!/bin/sh\necho RAN > ${JSON.stringify(xdgMarker)}\nexit 0\n`, "utf8");
      chmodSync(xdgStub, 0o755);

      const scriptFast = posixSrc.replace(/^_sleep1\(\).*$/m, "_sleep1() { :; }");
      // #8: File IS itself the mapped prefix `ep` -> MUST fail closed with DIR_MOUNT_ESCAPE!
      const outRootFile = execFileSync(
        "/bin/sh",
        ["-c", scriptFast, "fp-launch", "linux", "reveal", "0", "", targetFile, "", targetFile, "", "", "", "", "", "", "", "", ""],
        { encoding: "utf8", env: { ...process.env, PATH: binDir } },
      );
      assert.ok(outRootFile.includes("===FP_LAUNCH_BLOCKED=DIR_MOUNT_ESCAPE==="), `File as mapped prefix MUST block Reveal (#8), got: ${outRootFile}`);

      // #7/#11: Slow `gio open` still alive at wait cutoff MUST emit explicit ===FP_LAUNCH_PENDING=== and NEVER spawn `xdg-open`!
      const outSlowGio = execFileSync(
        "/bin/sh",
        ["-c", scriptFast, "fp-launch", "linux", "open-default", "0", "", targetFile, "", mntDir, "", "", "", "", "", "", "", "", ""],
        { encoding: "utf8", env: { ...process.env, PATH: binDir }, timeout: 8_000 },
      );
      assert.ok(outSlowGio.includes("===FP_LAUNCH_PENDING==="), `Slow gio open MUST emit explicit FP_LAUNCH_PENDING (#7/#11), got: ${outSlowGio}`);
      let xdgRan = false;
      try {
        readFileSync(xdgMarker, "utf8");
        xdgRan = true;
      } catch {
        xdgRan = false;
      }
      assert.equal(xdgRan, false, "xdg-open MUST NOT start while slow gio open is pending (#7)");
    } finally {
      rmSync(tmpR3Lin, { recursive: true, force: true });
    }
  }

  // #4 & #9: Real POSIX execution of LINUX_REVEAL_SCRIPT (runs on macOS AND Linux CI!) verifying:
  //          - Live GVFS mount check before dispatch (`gio mount -li` + `gio info`)
  //          - Offline/disappeared GVFS mount fails closed with GVFS_SHARE_OFFLINE without calling gdbus or gio open
  //          - Missing/failing FileManager1 (gdbus) falls back to `gio open <verifiedDirUri>` cleanly!
  if (process.platform === "linux" || process.platform === "darwin") {
    const tmpGvfs = mkdtempSync(join(tmpdir(), "fp-r3-gvfs-"));
    try {
      const binDir = join(tmpGvfs, "bin");
      mkdirSync(binDir, { recursive: true });
      const callLog = join(tmpGvfs, "gvfs-calls.log");
      const gioStub = join(binDir, "gio");
      writeFileSync(
        gioStub,
        [
          "#!/bin/sh",
          `printf "GIO:%s\\n" "$*" >> ${JSON.stringify(callLog)}`,
          'if [ "$1" = "mount" ]; then',
          '  if [ "$FAKE_MOUNT_LIVE" = "1" ]; then',
          '    printf "Mount(0): sftp on hosta -> sftp://alice@hosta.internal/srv/a\\n  Type: GDaemonMount\\n"',
          "  else",
          '    printf "Mount(0): sftp on other -> sftp://alice@other.internal/srv/other\\n  Type: GDaemonMount\\n"',
          "  fi",
          "  exit 0",
          "fi",
          'if [ "$1" = "info" ]; then',
          '  if [ "$FAKE_MOUNT_LIVE" = "1" ]; then printf "standard::type: 2\\n"; exit 0; fi',
          "  exit 1",
          "fi",
          'if [ "$1" = "open" ]; then exit 0; fi',
          "exit 1",
        ].join("\n"),
        "utf8",
      );
      chmodSync(gioStub, 0o755);
      const gdbusStub = join(binDir, "gdbus");
      writeFileSync(
        gdbusStub,
        [
          "#!/bin/sh",
          `printf "GDBUS:%s\\n" "$*" >> ${JSON.stringify(callLog)}`,
          'if [ "$FAKE_GDBUS_FAIL" = "1" ]; then exit 1; fi',
          "exit 0",
        ].join("\n"),
        "utf8",
      );
      chmodSync(gdbusStub, 0o755);
      const revScriptFast = env.localDesktop.LINUX_REVEAL_SCRIPT.replace(/^_sleep1\(\).*$/m, "_sleep1() { :; }");
      const runGvfs = (extraEnv: Record<string, string>) =>
        execFileSync(
          "/bin/sh",
          [
            "-c",
            revScriptFast,
            "fp",
            "ShowItems",
            '["sftp://alice@hosta.internal/srv/a/sub/app.ts"]',
            "sftp://alice@hosta.internal/srv/a",
            "sftp://alice@hosta.internal/srv/a/sub",
          ],
          { encoding: "utf8", env: { ...process.env, PATH: `${binDir}:/usr/bin:/bin`, ...extraEnv } },
        );

      // a) Offline/missing SFTP mount -> GVFS_SHARE_OFFLINE, ZERO gdbus or gio open calls!
      const outOffline = runGvfs({ FAKE_MOUNT_LIVE: "0" });
      assert.ok(outOffline.includes("===FP_LAUNCH_BLOCKED=GVFS_SHARE_OFFLINE==="), `Offline GVFS mount MUST fail closed (#4), got: ${outOffline}`);
      const logOffline = readFileSync(callLog, "utf8");
      assert.equal(logOffline.includes("GDBUS:") || logOffline.includes("GIO:open"), false, "Offline GVFS mount must never dispatch gdbus or gio open");

      // b) Live SFTP mount + failing FileManager1 (gdbus) -> falls back to `gio open` on verified dir URI (#9)!
      writeFileSync(callLog, "", "utf8");
      const outGioFallback = runGvfs({ FAKE_MOUNT_LIVE: "1", FAKE_GDBUS_FAIL: "1" });
      assert.ok(outGioFallback.includes("===FP_LAUNCH_OK==="), `Failing FileManager1 MUST fall back to gio open on verified folder URI (#9), got: ${outGioFallback}`);
      const logFallback = readFileSync(callLog, "utf8");
      assert.ok(
        logFallback.includes("GIO:open sftp://alice@hosta.internal/srv/a/sub"),
        `Expected gio open fallback on verified parent folder URI, got:\n${logFallback}`,
      );
    } finally {
      rmSync(tmpGvfs, { recursive: true, force: true });
    }
  }

  // #8 (URI-only GVFS export-root Reveal): file at export root is BLOCKED; dir at export root dispatches ShowFolders!
  const gvfsRootCalls: Array<string[]> = [];
  const gvfsRootEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Linux x86_64", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_lin_r3", label: "Lin R3", connections: [{ id: "s-r3", type: "directSocket", path: "/tmp/p-r3.sock" }] },
        { serverId: "srv_rem_r3", label: "Rem R3", connections: [{ id: "r-r3", type: "remoteSsh", host: "alice@r3box.internal", daemonPort: 6767 }] },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_lin_r3",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_lin_r3", label: "Lin R3" }, hosts: [{ serverId: "srv_rem_r3", label: "Rem R3" }] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_r3", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }] }),
            create: async () => ({ id: "wks_r3", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                const lines = [
                  "Linux",
                  "HOME=/home/alice",
                  "GUI=1",
                  "===FP_MNT_OK=1===",
                  "===FP_MNT===",
                  "22 1 8:1 / / rw - ext4 /dev/sda1 rw",
                  "===FP_GIO===",
                  "Mount(0): sftp on r3box -> sftp://alice@r3box.internal/srv/export",
                  "  Type: GDaemonMount",
                  "===FP_GVFS===",
                  "===FP_SSH===",
                  "===FP_END===",
                ];
                return { id: "probe-r3", capture: async () => ({ lines, totalLines: lines.length }), kill: async () => {} };
              }
              gvfsRootCalls.push(opts.args ?? []);
              return { id: `rev-r3-${gvfsRootCalls.length}`, capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });
  const gvfsRootTarget = await gvfsRootEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_r3",
    hosts: [
      { serverId: "srv_lin_r3", label: "Lin R3", status: "online" },
      { serverId: "srv_rem_r3", label: "Rem R3", status: "online" },
    ],
  });
  assert.equal(gvfsRootTarget.kind, "remote_bridge");
  if (gvfsRootTarget.kind !== "remote_bridge") throw new Error("unreachable");
  const rootFileRev = await gvfsRootTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_rem_r3",
    remotePath: "/srv/export",
    remoteParentDir: "/srv",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.notEqual(rootFileRev.status, "launched", "URI-only file at export root MUST refuse Reveal (#8)");
  assert.equal(gvfsRootCalls.length, 0, "Blocked export-root file Reveal must NOT dispatch launcher");
  const rootDirRev = await gvfsRootTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_rem_r3",
    remotePath: "/srv/export",
    remoteParentDir: "/srv",
    remoteFlavor: "posix",
    targetKind: "directory",
    action: "reveal",
  });
  assert.equal(rootDirRev.status, "launched");
  assert.equal(gvfsRootCalls.length, 1);
  assert.equal(gvfsRootCalls[0][3], "ShowFolders", "URI-only dir at export root MUST dispatch ShowFolders instead of ShowItems (#8)");
  assert.equal(gvfsRootCalls[0][5], "sftp://alice@r3box.internal/srv/export", "URI-only launcher MUST receive expected mount base URI (#4)");

  // #10: Dedicated server `launchOpenContainingFolder` (direct explorer.exe on dir, NO `/select,`) and
  //      Windows `launchRevealInFileManager` file selection via PIDL (`SHOpenFolderAndSelectItems`)!
  const winExecLog: ExecCommand[] = [];
  const winEnvMock: DesktopLaunchEnvironment = {
    platform: "win32",
    hasGuiSession: () => true,
    isExecutableAvailable: async () => true,
    resolveExecutablePath: async (exe) =>
      exe.toLowerCase() === "explorer.exe"
        ? "C:\\Windows\\explorer.exe"
        : "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    exec: async (cmd) => {
      winExecLog.push(cmd);
    },
  };
  await launchOpenContainingFolder(winEnvMock, { localPath: "Z:\\repo\\sub", remoteUri: null });
  assert.equal(winExecLog.length, 1);
  assert.equal(winExecLog[0].command, "C:\\Windows\\explorer.exe");
  assertDeepEqualPlain(winExecLog[0].args, ["Z:\\repo\\sub"], "Open Containing Folder MUST open directory directly without /select, (#10)");
  await launchRevealInFileManager(winEnvMock, { localPath: "Z:\\repo\\sub\\a,b.txt", remoteUri: null }, "file");
  assert.equal(winExecLog.length, 2);
  assert.match(winExecLog[1].command, /powershell\.exe$/i);
  const pidlEc = Buffer.from(winExecLog[1].args[winExecLog[1].args.indexOf("-EncodedCommand") + 1], "base64").toString("utf16le");
  assert.ok(
    pidlEc.includes("SHOpenFolderAndSelectItems") && pidlEc.includes("if(!$sel.Contains(','))"),
    "Windows server Reveal MUST gate /select, on non-comma paths and use PIDL SHOpenFolderAndSelectItems for comma files (#10)",
  );

  // #11 & #20: Windows 2-step `resolveAction` -> `openAction` (no reusableSnapshot) STILL runs `verifySelectedMountLive`
  //            with `localTargetPath` (mountvol check), and slow `executeAction` retry doesn't run redundant `discover(true)`!
  const tmpSrv = mkdtempSync(join(tmpdir(), "fp-r3-srv-"));
  try {
    const mountDir = realpathSync.native(tmpSrv);
    const fileA = join(mountDir, "a,b.txt");
    writeFileSync(fileA, "hello", "utf8");
    let targetedVerifyCalls = 0;
    let lastTargetedPath: string | undefined;
    const srvMount: DiscoveredMount = {
      mountId: "mnt_r3_win",
      liveInstanceId: undefined,
      protocol: "smb",
      localMountpoint: mountDir,
      remoteUri: null,
      remoteHost: "192.168.137.12",
      remoteUser: "victel",
      remotePort: null,
      remotePrefix: "/srv/repo",
      mountRoot: null,
      fsType: "smb",
      requiresExplicitMapping: false,
      supportsPosixCwd: true,
      note: null,
    };
    const discSvc = new MountDiscoveryService(
      async () => [srvMount],
      undefined,
      async (_m, _id, _inst, localTarget) => {
        targetedVerifyCalls += 1;
        lastTargetedPath = localTarget;
        return { live: true, reason: null };
      },
    );
    const hostSettings = HostSettingsSchema.parse({});
    const dataDir = join(mountDir, ".data-r3");
    mkdirSync(dataDir, { recursive: true });
    const mapStore = new MountMappingStore(dataDir, "win32");
    const roots = new RootManager(dataDir, () => hostSettings);
    try {
      const resolver = new DesktopActionResolver(discSvc, mapStore, winEnvMock, roots, () => hostSettings);
      const r2Step = await resolver.resolveAction({
        deviceId: "dev-r3",
        mode: "remote_handoff",
        remoteHostId: "srv_r3",
        remoteHostName: "192.168.137.12",
        remotePath: "/srv/repo/a,b.txt",
        remoteParentDir: "/srv/repo",
        remoteFlavor: "posix",
        action: "open-containing-folder",
      });
      assert.equal(r2Step.status, "matched");
      assert.ok(r2Step.actionToken);
      // Open token separately (WITHOUT reuseRecentSnapshot!) -> MUST still invoke verifySelectedMountLive on win32 (#11)
      // AND dispatch Open Containing Folder on verified parent directory (NOT /select,) (#10)!
      winExecLog.length = 0;
      const opened2Step = await resolver.openAction({ deviceId: "dev-r3", actionToken: r2Step.actionToken! });
      assert.equal(opened2Step.launched, true);
      assert.equal(opened2Step.effectiveAction, "open-containing-folder");
      assert.equal(targetedVerifyCalls, 1, "Windows 2-step openAction MUST run target-specific mountvol/live verification (#11)");
      assert.equal(lastTargetedPath, mountDir, "Open Containing Folder MUST verify & open parent directory (#10/#11)");
      assert.equal(winExecLog[0]?.command, "C:\\Windows\\explorer.exe");
      assertDeepEqualPlain(winExecLog[0]?.args, [mountDir]);
      const resolveSrc = readFileSync(join(repoRoot, "server/desktop/resolve.ts"), "utf8");
      assert.equal(resolveSrc.includes("await this.discovery.discover(true)"), false, "executeAction retry MUST NOT run duplicate discover(true) before second resolveAction (#20)");
    } finally {
      roots.dispose();
    }
  } finally {
    rmSync(tmpSrv, { recursive: true, force: true });
  }

  // #12 & Round 4 #18: verifySingleWindowsMountLive recognizes Chinese offline statuses (`已断开`/`不可用`/`重新连接` without `\b` bug!)
  // via code-page-aware combined PowerShell NetUse fallback, ignores `"Unavailable"` in non-Status fields, and verifies Unicode UNC via UTF-8 `WNetGetConnectionW`!
  const unicodeShareMount = parseWindowsSmbMappingsJson(
    JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\资料", Status: "OK" }]),
  )[0];
  for (const zhStatus of ["已断开", "不可用", "重新连接"]) {
    const zhOff = await verifySingleWindowsMountLive(
      unicodeShareMount,
      unicodeShareMount.mountId,
      async (file) => {
        if (file.toLowerCase().endsWith("powershell.exe")) {
          return {
            stdout: JSON.stringify({
              LocalPath: "Z:",
              RemotePath: "\\\\192.168.137.12\\资料",
              WNetCode: -1,
              NetUse: `本地名称          Z:\r\n远程名            \\\\192.168.137.12\\资料\r\n状态              ${zhStatus}\r\n`,
              MountVolOk: true,
              MountVol: [],
            }),
          };
        }
        throw new Error(`Unexpected extra spawn for Chinese offline status check: ${file}`);
      },
    );
    assert.equal(zhOff.live, false, `Chinese offline status '${zhStatus}' MUST fail closed (#12/#18)`);
  }
  const unicodeLive = await verifySingleWindowsMountLive(
    unicodeShareMount,
    unicodeShareMount.mountId,
    async (file) => {
      if (file.toLowerCase().endsWith("powershell.exe")) {
        return {
          stdout: JSON.stringify({
            LocalPath: "Z:",
            RemotePath: "\\\\192.168.137.12\\资料",
            WNetCode: -1,
            NetUse:
              "Local name        Z:\r\nRemote name       \\\\192.168.137.12\\??\r\nComment           Unavailable\r\nStatus            OK\r\n",
            MountVolOk: true,
            MountVol: [],
          }),
        };
      }
      throw new Error(`Unexpected extra spawn for Unicode share check: ${file}`);
    },
  );
  assert.equal(unicodeLive.live, true, "Unicode share verified via UTF-8 PowerShell MUST succeed even when OEM net use mangles share name & Comment contains 'Unavailable' (#12/#18)");

  // #13: winProbe matches parseWindowsNetUseOutput provider/status rules before setting $covered (so unparseable localized providers trigger CIM fallback!)
  const localDesktopSrc = readFileSync(join(repoRoot, "client/local-desktop.ts"), "utf8");
  assert.ok(
    localDesktopSrc.includes("$provRe =") && localDesktopSrc.includes("if ($parsedOk) { $netOk++; if ($dl) { $covered[$dl] = $true } }"),
    "Windows probe MUST base $covered on exact parseWindowsNetUseOutput acceptance (#13)",
  );

  // #14: doesDiscoveredMountMatchIdentity preserves verbatim trailing UNC backslash for legacy win32-netuse| & win32| hashes!
  const trailMounts = parseWindowsNetUseOutput("OK           Z:        \\\\192.168.137.12\\victel\\   Microsoft Windows Network\r\n");
  assert.equal(trailMounts.length, 1);
  const legacyTrailNetuse = createHash("sha256")
    .update("win32-netuse|z:\\|\\\\192.168.137.12\\victel\\||192.168.137.12|")
    .digest("hex")
    .slice(0, 32);
  const legacyTrailWin32 = createHash("sha256")
    .update("win32|z:\\|\\\\192.168.137.12\\victel\\||192.168.137.12|")
    .digest("hex")
    .slice(0, 32);
  assert.equal(doesDiscoveredMountMatchIdentity(trailMounts[0], legacyTrailNetuse), true, "Legacy trailing-backslash win32-netuse| ID MUST match (#14)");
  assert.equal(doesDiscoveredMountMatchIdentity(trailMounts[0], legacyTrailWin32), true, "Legacy trailing-backslash win32| ID MUST match (#14)");
  // Even when a live probe returns the normalized share without trailing `\`, legacy trailing-`\` ID still matches!
  const noTrailMounts = parseWindowsSmbMappingsJson(
    JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\victel", Status: "OK" }]),
  );
  assert.equal(doesDiscoveredMountMatchIdentity(noTrailMounts[0], legacyTrailWin32), true, "Live non-trailing UNC MUST also match legacy trailing-backslash ID (#14)");

  // #15 & #16: Windows AutoMap streams candidates via stdin on a fixed-size launcher (never exceeding cmd-line limit),
  //            parses wrapped PTY markers cleanly, and retains incremental `===FP_HIT=i===` hits if a later mount stalls!
  let winAmCmdLen = 0;
  let winAmStdin = "";
  let winAmPolls = 0;
  const winAmEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_win_am", label: "Win AM", connections: [{ id: "p-am", type: "directPipe", path: "\\\\.\\pipe\\p-am" }] },
        { serverId: "srv_rem_am", label: "Rem AM", connections: [{ id: "r-am", type: "remoteSsh", host: "alice@ambox.internal", daemonPort: 6767 }] },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_am",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_win_am", label: "Win AM" }, hosts: [{ serverId: "srv_rem_am", label: "Rem AM" }] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_am", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }] }),
            create: async () => ({ id: "wks_am", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                const lines = [
                  "WIN32",
                  "HOME=C:\\Users\\alice",
                  "GUI=1",
                  "===FP_SMB===",
                  JSON.stringify([
                    { LocalPath: "Y:", RemotePath: "\\\\sshfs\\alice@ambox.internal", Status: "OK" },
                    { LocalPath: "Z:", RemotePath: "\\\\sshfs\\alice@ambox.internal", Status: "OK" },
                  ]),
                  "===FP_NET===",
                  "===FP_VOL_OK=1===",
                  "===FP_VOL===",
                  "===FP_SSH===",
                  "===FP_END===",
                ];
                return { id: "probe-am", capture: async () => ({ lines, totalLines: lines.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort AutoMap") {
                winAmCmdLen = (opts.args ?? []).join(" ").length;
                let gotGo = false;
                return {
                  id: "automap-win-r3",
                  write: async (chunk: string) => {
                    winAmStdin += chunk;
                    if (/(?:^|\r?\n)GO(?:\r?\n|$)/.test(winAmStdin)) gotGo = true;
                  },
                  capture: async () => {
                    winAmPolls += 1;
                    if (!gotGo) {
                      return { lines: ["===FP_AM_READY==="], totalLines: 1 };
                    }
                    // Simulate PTY row wrap splitting `===FP_HIT=0===` across two lines, followed by a stalled mount (no FP_MATCH_DONE -> timeout!)
                    return { lines: ["===FP_HIT=", "0==="], totalLines: 2 };
                  },
                  kill: async () => {},
                };
              }
              return { id: "other-am", capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });
  const winAmTarget = await winAmEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_am",
    hosts: [
      { serverId: "srv_win_am", label: "Win AM", status: "online" },
      { serverId: "srv_rem_am", label: "Rem AM", status: "online" },
    ],
  });
  assert.equal(winAmTarget.kind, "remote_bridge");
  if (winAmTarget.kind !== "remote_bridge") throw new Error("unreachable");
  const longDeepRemote = `/home/alice/${"verylongsegment/".repeat(12)}file.ts`;
  const winAmRes = await winAmEnv.localDesktop.autoMaterializeMountMappings({
    bridge: winAmTarget.bridge,
    remoteHostId: "srv_rem_am",
    remoteHostLabel: "Rem AM",
    sampleRemotePath: longDeepRemote,
    remoteHomePath: null,
    sshTargetHint: "alice@ambox.internal",
    remoteFlavor: "posix",
  });
  assert.ok(winAmCmdLen > 0 && winAmCmdLen < 2_500, `Windows AutoMap command line MUST stay fixed-size (<2500), got ${winAmCmdLen} (#15)`);
  assert.ok(winAmStdin.includes("P+") && winAmStdin.includes("P!") && winAmStdin.includes("GO"), "Windows AutoMap MUST stream P+/P!/GO candidates over stdin (#15)");
  assert.ok(winAmPolls >= 2);
  assert.equal(winAmRes.addedCount, 1, "Wrapped ===FP_HIT=0=== emitted before stalled mount timeout MUST be retained and materialized (#16)");

  // #17: Native terminal action in client/panel.tsx MUST be gated strictly on `open-native-terminal` (NOT `open-ssh-terminal`!)
  const panelSrc = readFileSync(join(repoRoot, "client/panel.tsx"), "utf8").replace(/\r\n/g, "\n");
  assert.ok(
    panelSrc.includes('const supportsExternalTerminalAction =\n    !activeDesktopSupportedActions || activeDesktopSupportedActions.includes("open-native-terminal");'),
    "Native terminal action MUST gate strictly on open-native-terminal, keeping SSH independently available (#17)",
  );
  assert.ok(
    panelSrc.includes('const supportsSshTerminalAction =\n    Boolean(remoteDesktopBridge) &&\n    (!activeDesktopSupportedActions || activeDesktopSupportedActions.includes("open-ssh-terminal"));'),
    "SSH terminal action MUST stay independently gated on open-ssh-terminal (#17)",
  );
});

test("Round 4 Fixes (#1–#23): Windows mapped-drive UNC verify, C# alias/WT/EventWaitHandle, Linux detached portal & pre-exec verify, macOS scope, registered GVFS & perf concurrency", async () => {
  // #1: verifySingleWindowsMountLive accepts canonical UNC realpath when originalDrivePath matches same relative tail on live share,
  //     and REJECTS mismatched tail or nested mountvol on the original drive path!
  const mappedDriveMount = parseWindowsSmbMappingsJson(
    JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\victel", Status: "OK" }]),
  )[0];
  const winCombinedRunner: WinMountExecRunner = async (file) => {
    if (file.toLowerCase().endsWith("powershell.exe")) {
      return {
        stdout: JSON.stringify({
          LocalPath: "Z:",
          RemotePath: "\\\\192.168.137.12\\victel",
          WNetCode: 0,
          NetUse: null,
          MountVolOk: true,
          MountVol: [],
        }),
      };
    }
    throw new Error(`Expected single combined PowerShell call, got extra spawn: ${file}`);
  };
  const uncCanonicalOk = await verifySingleWindowsMountLive(
    mappedDriveMount,
    mappedDriveMount.mountId,
    winCombinedRunner,
    "\\\\192.168.137.12\\victel\\repo\\app.ts",
    "Z:\\repo\\app.ts",
  );
  assert.equal(uncCanonicalOk.live, true, "Mapped-drive canonical UNC target matching originalDrivePath tail MUST verify live (#1)");
  const uncTailMismatch = await verifySingleWindowsMountLive(
    mappedDriveMount,
    mappedDriveMount.mountId,
    winCombinedRunner,
    "\\\\192.168.137.12\\victel\\other\\app.ts",
    "Z:\\repo\\app.ts",
  );
  assert.equal(uncTailMismatch.live, false, "Mismatched canonical UNC tail vs originalDrivePath MUST fail closed (#1)");
  const uncNestedDriveBlocked = await verifySingleWindowsMountLive(
    mappedDriveMount,
    mappedDriveMount.mountId,
    async () => ({
      stdout: JSON.stringify({
        LocalPath: "Z:",
        RemotePath: "\\\\192.168.137.12\\victel",
        WNetCode: 0,
        NetUse: null,
        MountVolOk: true,
        MountVol: ["Z:\\repo\\"],
      }),
    }),
    "\\\\192.168.137.12\\victel\\repo\\app.ts",
    "Z:\\repo\\app.ts",
  );
  assert.equal(uncNestedDriveBlocked.live, false, "Nested mountvol on originalDrivePath MUST fail closed even when canonical path is UNC (#1)");

  // #22: Direct-UNC legacy mount identity matching handles trailing backslash on BOTH local & remote sides!
  const directUncMount = parseWindowsNetUseOutput("OK                     \\\\192.168.137.12\\victel\\   Microsoft Windows Network\r\n")[0];
  assert.ok(directUncMount, "Expected direct UNC mount parsed from net use");
  const legacyDirectBothTrail = createHash("sha256")
    .update("win32|\\\\192.168.137.12\\victel\\|\\\\192.168.137.12\\victel\\||192.168.137.12|")
    .digest("hex")
    .slice(0, 32);
  const legacyDirectNetuseMixed = createHash("sha256")
    .update("win32-netuse|\\\\192.168.137.12\\victel\\|\\\\192.168.137.12\\victel||192.168.137.12|")
    .digest("hex")
    .slice(0, 32);
  assert.equal(doesDiscoveredMountMatchIdentity(directUncMount, legacyDirectBothTrail), true, "Direct-UNC trailing-backslash both-side legacy ID MUST match (#22)");
  assert.equal(doesDiscoveredMountMatchIdentity(directUncMount, legacyDirectNetuseMixed), true, "Direct-UNC mixed trailing-backslash legacy ID MUST match (#22)");

  // #19: MountDiscoveryService.verifyLiveMount pre-filters unrelated slow/non-existent mounts before any lstat/realpath!
  const tmp19 = realpathSync(mkdtempSync(join(tmpdir(), "fp-r4-19-")));
  try {
    const activeMountDir = join(tmp19, "active-share");
    const targetFile19 = join(activeMountDir, "code.ts");
    mkdirSync(activeMountDir, { recursive: true });
    writeFileSync(targetFile19, "ok", "utf8");
    const slowUnrelatedPath = join(tmp19, "unrelated-stalled-mount");
    const activeMount19: DiscoveredMount = {
      mountId: "mnt-active-19",
      liveInstanceId: "inst-19",
      protocol: "sshfs",
      localMountpoint: activeMountDir,
      remoteUri: null,
      remoteHost: "box.internal",
      remoteUser: "alice",
      remotePort: 22,
      remotePrefix: "/srv",
      mountRoot: "/",
      fsType: "fuse.sshfs",
      requiresExplicitMapping: false,
      supportsPosixCwd: true,
      note: null,
    };
    const unrelatedMount19: DiscoveredMount = {
      ...activeMount19,
      mountId: "mnt-unrelated-19",
      liveInstanceId: "inst-other-19",
      localMountpoint: slowUnrelatedPath,
    };
    const svc19 = new MountDiscoveryService(async () => [unrelatedMount19, activeMount19]);
    const res19 = await svc19.verifyLiveMount(targetFile19, "mnt-active-19", "inst-19");
    assert.equal(res19.live, true, "verifyLiveMount MUST match active mount cleanly when unrelated mounts are present (#19)");
    assert.equal(res19.mount?.mountId, "mnt-active-19");

    // Equal-specificity multi-alias UNC tiebreak: when two distinct mountpoints share the same windowsUncSource
    // (e.g. Y:\ and Z:\ both mapping to \\server\share) and Y precedes Z, prefer expectedMountIdentity while still rejecting same-path overmounts!
    const aliasYDir = join(tmp19, "y");
    const aliasZDir = join(tmp19, "z");
    mkdirSync(aliasYDir, { recursive: true });
    mkdirSync(aliasZDir, { recursive: true });
    const aliasYMount: DiscoveredMount = {
      ...activeMount19,
      mountId: "mnt-alias-y",
      liveInstanceId: undefined,
      localMountpoint: aliasYDir,
      windowsUncSource: activeMountDir,
    };
    const aliasZMount: DiscoveredMount = {
      ...activeMount19,
      mountId: "mnt-alias-z",
      liveInstanceId: undefined,
      localMountpoint: aliasZDir,
      windowsUncSource: activeMountDir,
    };
    const svcAlias = new MountDiscoveryService(async () => [aliasYMount, aliasZMount]);
    const resAliasZ = await svcAlias.verifyLiveMount(targetFile19, "mnt-alias-z");
    assert.equal(resAliasZ.live, true, "Equal-specificity UNC alias tiebreak MUST select expectedMountIdentity (Z over Y)");
    assert.equal(resAliasZ.mount?.mountId, "mnt-alias-z");
    const svcOvermount = new MountDiscoveryService(async () => [
      { ...activeMount19, mountId: "mnt-over-1", liveInstanceId: undefined },
      { ...activeMount19, mountId: "mnt-over-2", liveInstanceId: undefined },
    ]);
    const resOvermount = await svcOvermount.verifyLiveMount(targetFile19, "mnt-over-2");
    assert.equal(resOvermount.live, false, "Same-canonicalMountpoint overmount MUST still fail closed");
  } finally {
    rmSync(tmp19, { recursive: true, force: true });
  }

  // #7, #8, #9: Registered Windows launchers (SSH powershell pref + Base64 argv + fallback, native terminal exit 79 fallback vs exit 77 fail-closed, PIDL alias)
  const winExec789: ExecCommand[] = [];
  let failTermCode: number | null = null;
  const winEnv789: DesktopLaunchEnvironment = {
    platform: "win32",
    hasGuiSession: () => true,
    isExecutableAvailable: async (bin) => bin === "wt.exe" || bin === "powershell.exe" || bin === "ssh.exe",
    resolveExecutablePath: async (bin) => {
      if (bin === "wt.exe") return "C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe";
      if (bin === "powershell.exe") return "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
      if (bin === "ssh.exe") return "C:\\Windows\\System32\\OpenSSH\\ssh.exe";
      return null;
    },
    exec: async (cmd) => {
      winExec789.push(cmd);
      if (failTermCode !== null && cmd.command.endsWith("powershell.exe") && winExec789.length === 1) {
        const err = new Error(`exit ${failTermCode}`) as Error & { code?: number };
        err.code = failTermCode;
        throw err;
      }
    },
  };
  // #7 & R5 P1 #3: Verified WT SSH launcher falls back to direct ssh.exe ONLY on exit 79 (confirmed pre-start / FAIL ack),
  // NEVER on exit 78 (HANDOFF_UNCONFIRMED) or exit 77 (child-started ssh exited non-zero)!
  winExec789.length = 0;
  failTermCode = 79;
  const sshFallback = await launchNativeSshTerminal(winEnv789, {
    host: "dev.internal",
    user: "alice",
    port: 2222,
    remoteDir: "/srv/a;b",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
  });
  assert.equal(sshFallback.targetLabel, "OpenSSH");
  assert.equal(winExec789.length, 2, "Confirmed WT SSH exit 79 MUST trigger direct ssh.exe fallback");
  assert.equal(winExec789.at(-1)?.command, "C:\\Windows\\System32\\OpenSSH\\ssh.exe");

  winExec789.length = 0;
  failTermCode = 78;
  await assert.rejects(
    () =>
      launchNativeSshTerminal(winEnv789, {
        host: "dev.internal",
        user: "alice",
        port: 2222,
        remoteDir: "/srv/a;b",
        remoteFlavor: "posix",
        remoteShellFlavor: "posix",
      }),
    /exit 78/,
    "Unconfirmed SSH handoff (exit 78) MUST fail closed and NEVER spawn a duplicate ssh.exe",
  );
  assert.equal(winExec789.length, 1);

  winExec789.length = 0;
  failTermCode = 77;
  await assert.rejects(
    () =>
      launchNativeSshTerminal(winEnv789, {
        host: "dev.internal",
        user: "alice",
        port: 2222,
        remoteDir: "/srv/a;b",
        remoteFlavor: "posix",
        remoteShellFlavor: "posix",
      }),
    /exit 77/,
    "Child-started ssh failure (exit 77) MUST fail closed and NEVER spawn a duplicate ssh.exe",
  );
  assert.equal(winExec789.length, 1);
  failTermCode = null;

  // #8: Exit 79 (confirmed WT failure) falls back to verified PowerShell; exit 77 (mismatch) fails closed!
  winExec789.length = 0;
  failTermCode = 79;
  const termFb = await launchNativeTerminalAtDir(winEnv789, "Z:\\repo", "wt", "Z:\\repo");
  assert.equal(termFb.targetLabel, "PowerShell");
  assert.equal(winExec789.length, 2, "Confirmed WT exit 79 MUST trigger verified PowerShell fallback (#8)");

  winExec789.length = 0;
  failTermCode = 77;
  await assert.rejects(
    () => launchNativeTerminalAtDir(winEnv789, "Z:\\repo", "wt", "Z:\\repo"),
    /exit 77/,
    "Directory identity mismatch (exit 77) MUST fail closed and NEVER fall back to PowerShell (#8)",
  );
  assert.equal(winExec789.length, 1);
  failTermCode = null;

  // #9: Windows registered PIDL reveal includes handle-verified GetShortPathNameW + aliasPath fallback!
  winExec789.length = 0;
  await launchRevealInFileManager(
    winEnv789,
    { localPath: `\\\\192.168.137.12\\victel\\${"deep\\".repeat(50)}a,b.txt`, aliasPath: "Z:\\short\\a,b.txt", remoteUri: null },
    "file",
  );
  const pidlDecoded = Buffer.from(winExec789[0]?.args[3] ?? "", "base64").toString("utf16le");
  assert.ok(
    pidlDecoded.includes("GetShortPathNameW") && pidlDecoded.includes("CreateFileW") && pidlDecoded.includes("ILCreateFromPathW"),
    "Registered Windows PIDL reveal MUST pin handle and verify short/alias path (#9)",
  );

  // #12 & #13: Registered Linux URI-only GVFS open-default (`gio open`), export-root dir Reveal (`ShowFolders` + `gio open` fallback),
  //            and export-root file Reveal refusal!
  const linExec1213: ExecCommand[] = [];
  let failGdbus13 = false;
  const linEnv1213: DesktopLaunchEnvironment = {
    platform: "linux",
    hasGuiSession: () => true,
    isExecutableAvailable: async (bin) => bin === "gdbus" || bin === "gio",
    resolveExecutablePath: async (bin) => (bin === "gdbus" ? "/usr/bin/gdbus" : bin === "gio" ? "/usr/bin/gio" : null),
    exec: async (cmd) => {
      linExec1213.push(cmd);
      if (failGdbus13 && cmd.command === "/usr/bin/gdbus") {
        throw new Error("FileManager1 unavailable");
      }
    },
  };
  const openDefGvfs = await launchOpenWithDefaultApp(linEnv1213, {
    localPath: null,
    remoteUri: "sftp://alice@host.internal/srv/export/doc.pdf",
    remoteMountBaseUri: "sftp://alice@host.internal/srv/export",
  });
  assert.equal(openDefGvfs.targetLabel, "Default App");
  assertDeepEqualPlain(linExec1213.at(-1)?.args, ["open", "sftp://alice@host.internal/srv/export/doc.pdf"]);

  await assert.rejects(
    () =>
      launchRevealInFileManager(
        linEnv1213,
        {
          localPath: null,
          remoteUri: "sftp://alice@host.internal/srv/export",
          remoteMountBaseUri: "sftp://alice@host.internal/srv/export",
        },
        "file",
      ),
    /export root/i,
    "Registered Linux URI-only file Reveal at GVFS export root MUST fail closed (#13)",
  );

  linExec1213.length = 0;
  await launchRevealInFileManager(
    linEnv1213,
    {
      localPath: null,
      remoteUri: "sftp://alice@host.internal/srv/export",
      remoteMountBaseUri: "sftp://alice@host.internal/srv/export",
    },
    "directory",
  );
  assert.ok(
    linExec1213[0]?.args.includes("org.freedesktop.FileManager1.ShowFolders"),
    "Registered Linux URI-only dir Reveal at GVFS export root MUST use ShowFolders (#13)",
  );

  linExec1213.length = 0;
  failGdbus13 = true;
  const gvfsFallback13 = await launchRevealInFileManager(
    linEnv1213,
    {
      localPath: null,
      remoteUri: "sftp://alice@host.internal/srv/export/sub/file.txt",
      remoteMountBaseUri: "sftp://alice@host.internal/srv/export",
    },
    "file",
  );
  assert.equal(gvfsFallback13.effectiveAction, "open-containing-folder");
  assertDeepEqualPlain(linExec1213.at(-1)?.args, ["open", "sftp://alice@host.internal/srv/export/sub"]);

  // #2, #3, #4, #6, #10, #11, #15: Static & runtime invariants on zero-install launchers
  const envR4 = await loadZeroInstallBundle({});
  const fastWin4 = envR4.localDesktop.WIN_FAST_VERIFY_LAUNCH_SCRIPT;
  const csWin4 = envR4.localDesktop.WIN_FP_CSHARP_SOURCE;
  const childCs4 = envR4.localDesktop.WIN_FP_CHILD_VERIFY_CSHARP_SOURCE;
  const posix4 = envR4.localDesktop.POSIX_VERIFIED_LAUNCH_SCRIPT;
  assert.ok(
    fastWin4.includes("PipeDirection]::InOut") && fastWin4.includes("FpReadP") && fastWin4.includes("GO:"),
    "Windows fast launcher MUST use duplex NamedPipe + bounded BeginRead + GO:<tok> ack (#6)",
  );
  assert.ok(
    fastWin4.includes("$needPar=$nd -or ($act -eq 'reveal' -and !$isD)") && fastWin4.includes("FpNoRep $dD"),
    "Windows fast launcher MUST enforce parent containment for file Reveal (#11)",
  );
  assert.ok(
    csWin4.includes("LiveShare") &&
      csWin4.includes("CanonHandle") &&
      csWin4.includes("Alias(") &&
      csWin4.includes("RevParOk(") &&
      csWin4.includes("WT(") &&
      !csWin4.includes("System.IO.Pipes") &&
      childCs4.includes("V2("),
    "Windows C# long-path fallback MUST include LiveShare/CanonHandle/Alias/RevParOk/WT with mscorlib-only duplex EventWaitHandle (#2/#6)",
  );
  assert.ok(
    posix4.includes("PORTAL_DETACHED_HELPER") &&
      posix4.includes("===FP_LAUNCH_PENDING===") &&
      posix4.includes("FALLBACK_PREEXEC_HELPER") &&
      posix4.includes("env=safe_gui_env()"),
    "Linux launcher MUST use detached portal owner + FP_LAUNCH_PENDING + pre-exec FD re-verification + sanitized terminal env (#3/#4/#15)",
  );
  assert.ok(
    posix4.includes('var ep = gv("FP_EP")') &&
      posix4.includes("var parentInScope =") &&
      posix4.includes('else if (act === "open-containing-folder")'),
    "macOS JXA launcher MUST enforce parentInScope for reveal and open verified parent folder for file open-containing-folder (#10)",
  );

  // #14: Real POSIX execution of LINUX_REVEAL_SCRIPT verifying deleted file target URI fails closed even when parent dir exists!
  if (process.platform !== "win32") {
    const tmp14 = mkdtempSync(join(tmpdir(), "fp-r4-14-"));
    try {
      const bin14 = join(tmp14, "bin");
      mkdirSync(bin14, { recursive: true });
      const log14 = join(tmp14, "calls.log");
      const gio14 = join(bin14, "gio");
      writeFileSync(
        gio14,
        [
          "#!/bin/sh",
          `printf "GIO:%s\\n" "$*" >> ${JSON.stringify(log14)}`,
          'if [ "$1" = "mount" ]; then',
          '  printf "Mount(0): sftp on hosta -> sftp://alice@hosta.internal/srv/a\\n  Type: GDaemonMount\\n"',
          "  exit 0",
          "fi",
          'if [ "$1" = "info" ]; then',
          '  case "$*" in',
          '    *"deleted.txt"*) exit 1 ;;',
          '    *) printf "standard::type: 2\\n"; exit 0 ;;',
          "  esac",
          "fi",
          "exit 0",
        ].join("\n"),
        "utf8",
      );
      chmodSync(gio14, 0o755);
      const revFast14 = envR4.localDesktop.LINUX_REVEAL_SCRIPT.replace(/^_sleep1\(\).*$/m, "_sleep1() { :; }");
      const outDel14 = execFileSync(
        "/bin/sh",
        [
          "-c",
          revFast14,
          "fp",
          "ShowItems",
          '["sftp://alice@hosta.internal/srv/a/sub/deleted.txt"]',
          "sftp://alice@hosta.internal/srv/a",
          "sftp://alice@hosta.internal/srv/a/sub",
          "sftp://alice@hosta.internal/srv/a/sub/deleted.txt",
        ],
        { encoding: "utf8", env: { ...process.env, PATH: `${bin14}:/usr/bin:/bin` } },
      );
      assert.ok(
        outDel14.includes("===FP_LAUNCH_BLOCKED=GVFS_SHARE_OFFLINE==="),
        `Deleted GVFS file reveal MUST fail closed via target URI gio info (#14), got: ${outDel14}`,
      );
    } finally {
      rmSync(tmp14, { recursive: true, force: true });
    }
  }

  // #3: Zero-install `===FP_LAUNCH_PENDING===` from detached Linux portal helper resolves as non-error accepted launch!
  const pendEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Linux x86_64", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_lin_p3", label: "Lin P3", connections: [{ id: "s-p3", type: "directSocket", path: "/tmp/p-p3.sock" }] },
        { serverId: "srv_rem_p3", label: "Rem P3", connections: [{ id: "r-p3", type: "remoteSsh", host: "alice@p3box.internal", daemonPort: 6767 }] },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_lin_p3",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_lin_p3", label: "Lin P3" }, hosts: [{ serverId: "srv_rem_p3", label: "Rem P3" }] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_p3", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }] }),
            create: async () => ({ id: "wks_p3", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string }) => {
              if (opts.name === "FilePort Probe") {
                const lines = [
                  "Linux",
                  "HOME=/home/alice",
                  "GUI=1",
                  "===FP_MNT_OK=1===",
                  "===FP_MNT===",
                  "22 1 8:1 / / rw - ext4 /dev/sda1 rw",
                  "55 22 0:45 / /mnt/p3 rw - fuse.sshfs alice@p3box.internal:/srv rw",
                  "===FP_GIO===",
                  "===FP_GVFS===",
                  "===FP_SSH===",
                  "===FP_END===",
                ];
                return { id: "probe-p3", capture: async () => ({ lines, totalLines: lines.length }), kill: async () => {} };
              }
              return { id: "launch-p3", capture: async () => ({ lines: ["===FP_LAUNCH_PENDING==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });
  const pendTarget = await pendEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_p3",
    hosts: [
      { serverId: "srv_lin_p3", label: "Lin P3", status: "online" },
      { serverId: "srv_rem_p3", label: "Rem P3", status: "online" },
    ],
  });
  assert.equal(pendTarget.kind, "remote_bridge");
  if (pendTarget.kind !== "remote_bridge") throw new Error("unreachable");
  const pendRes = await pendTarget.bridge.executeDesktop({
    action: "open-default",
    remoteHostId: "srv_rem_p3",
    remoteHostName: "p3box.internal",
    remotePath: "/srv/report.pdf",
    remoteParentDir: "/srv",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
  });
  assert.equal(pendRes.status, "pending", "Interactive portal pending marker MUST surface explicit non-error status='pending' (#3/#10)");
  assert.equal(pendRes.targetLabel, "Default App");

  // #17: Windows AutoMap harvests `===FP_HIT=0===` during chunked stdin writes AND retains it when a later stdin write times out!
  let am17Writes = 0;
  let am17EmittedHit = false;
  const am17Env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_win_17", label: "Win 17", connections: [{ id: "p-17", type: "directPipe", path: "\\\\.\\pipe\\p-17" }] },
        { serverId: "srv_rem_17", label: "Rem 17", connections: [{ id: "r-17", type: "remoteSsh", host: "alice@am17.internal", daemonPort: 6767 }] },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_17",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_win_17", label: "Win 17" }, hosts: [{ serverId: "srv_rem_17", label: "Rem 17" }] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_17", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }] }),
            create: async () => ({ id: "wks_17", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string }) => {
              if (opts.name === "FilePort Probe") {
                const lines = [
                  "WIN32",
                  "HOME=C:\\Users\\alice",
                  "GUI=1",
                  "===FP_SMB===",
                  JSON.stringify([
                    { LocalPath: "Y:", RemotePath: "\\\\sshfs\\alice@am17.internal", Status: "OK" },
                    { LocalPath: "Z:", RemotePath: "\\\\sshfs\\alice@am17.internal", Status: "OK" },
                  ]),
                  "===FP_NET===",
                  "===FP_VOL_OK=1===",
                  "===FP_VOL===",
                  "===FP_SSH===",
                  "===FP_END===",
                ];
                return { id: "probe-17", capture: async () => ({ lines, totalLines: lines.length }), kill: async () => {} };
              }
              return {
                id: "automap-17",
                write: async () => {
                  am17Writes += 1;
                  if (am17Writes === 1) {
                    am17EmittedHit = true;
                    return;
                  }
                  // Simulate stalled stdin backpressure on write 2 (never resolves until deadline!)
                  await new Promise(() => {});
                },
                capture: async () => ({
                  lines: am17EmittedHit ? ["===FP_AM_READY===", "===FP_HIT=0==="] : ["===FP_AM_READY==="],
                  totalLines: am17EmittedHit ? 2 : 1,
                }),
                kill: async () => {},
              };
            },
          },
        },
      ],
    ]),
  });
  const am17Target = await am17Env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_17",
    hosts: [
      { serverId: "srv_win_17", label: "Win 17", status: "online" },
      { serverId: "srv_rem_17", label: "Rem 17", status: "online" },
    ],
  });
  assert.equal(am17Target.kind, "remote_bridge");
  if (am17Target.kind !== "remote_bridge") throw new Error("unreachable");
  const am17Res = await am17Env.localDesktop.autoMaterializeMountMappings({
    bridge: am17Target.bridge,
    remoteHostId: "srv_rem_17",
    remoteHostLabel: "Rem 17",
    sampleRemotePath: `/home/alice/${"seg_long_name_17/".repeat(25)}file.ts`,
    remoteHomePath: null,
    sshTargetHint: "alice@am17.internal",
    remoteFlavor: "posix",
  });
  assert.equal(am17Res.addedCount, 1, "Windows AutoMap MUST harvest & retain FP_HIT=0 emitted before stdin write timeout (#17)");

  // #20: Tier 4 mount auto-detection scans multiple registered GUI bridges concurrently (not serially)!
  let activeDisc20 = 0;
  let maxConcurrentDisc20 = 0;
  const env20 = await loadZeroInstallBundle({
    navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_mac_a20", label: "Mac A", connections: [{ id: "sa", type: "directSocket", path: "/tmp/a.sock" }] },
        { serverId: "srv_mac_b20", label: "Mac B", connections: [{ id: "sb", type: "directSocket", path: "/tmp/b.sock" }] },
        { serverId: "srv_rem_20", label: "Rem 20", connections: [{ id: "sr", type: "remoteSsh", host: "alice@box20.internal", daemonPort: 6767 }] },
      ]),
    },
  });
  const mkReg20 = (id: string, matched: boolean): RegisteredDesktopHostBridge => {
    const caps20: HostCapabilities = {
      hostInstanceId: (matched ? "b" : "a").repeat(64),
      os: "darwin",
      pathFlavor: "posix",
      hostname: id,
      homePath: "/Users/alice",
      allowWiderRootGrants: false,
      supportsNativeDesktopOpen: true,
      desktopOpenUnavailableReason: null,
      availableTerminals: ["Terminal"],
      fileManagerLabel: "finder",
      supportedDesktopActions: [
        "reveal",
        "open-containing-folder",
        "open-default",
        "open-native-terminal",
        "open-ssh-terminal",
      ],
    };
    const info20 = {
      selfServerId: id,
      capabilities: caps20,
      connectedHosts: [],
    };
    return {
      key: id,
      hostId: id,
      label: id,
      cachedInfo: info20,
      refreshInfo: async () => info20,
      discoverMounts: async () => {
        activeDisc20 += 1;
        maxConcurrentDisc20 = Math.max(maxConcurrentDisc20, activeDisc20);
        await new Promise((r) => setTimeout(r, 40));
        activeDisc20 -= 1;
        return {
          scannedAt: new Date().toISOString(),
          capabilities: caps20,
          mounts: matched
            ? [
                {
                  mountId: "mnt-20-win",
                  liveInstanceId: undefined,
                  protocol: "sshfs",
                  localMountpoint: "/Volumes/box20",
                  remoteUri: null,
                  remoteHost: "box20.internal",
                  remoteUser: "alice",
                  remotePort: 22,
                  remotePrefix: "/srv",
                  mountRoot: "/",
                  fsType: "macfuse",
                  requiresExplicitMapping: false,
                  supportsPosixCwd: true,
                  note: null,
                },
              ]
            : [],
        };
      },
      listMappingsReadOnly: async () => ({ revision: "rev-0", mappings: [] }),
      listMappings: async () => ({ revision: "rev-0", mappings: [] }),
      saveMapping: async () => ({ status: "saved", revision: "rev-1", mappings: [] }),
      removeMapping: async () => ({ status: "saved", revision: "rev-1", mappings: [] }),
      executeDesktop: async () => ({
        status: "launched",
        effectiveAction: "reveal",
        targetLabel: "Finder",
        resolvedLocalPath: "/Volumes/box20/a.ts",
        detail: "/Volumes/box20/a.ts",
        reason: null,
        candidates: [],
      }),
      readLocalClipboardItems: async () => ({ status: "empty", items: [], skippedCount: 0 }),
    };
  };
  const unregA20 = env20.web.registerDesktopHostBridge(mkReg20("srv_mac_a20", false));
  const unregB20 = env20.web.registerDesktopHostBridge(mkReg20("srv_mac_b20", true));
  try {
    const t20 = await env20.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_rem_20",
      hosts: [
        { serverId: "srv_mac_a20", label: "Mac A", status: "online" },
        { serverId: "srv_mac_b20", label: "Mac B", status: "online" },
        { serverId: "srv_rem_20", label: "Rem 20", status: "online" },
      ],
      forceRefresh: true,
    });
    assert.equal(t20.kind, "remote_bridge");
    assert.equal(maxConcurrentDisc20, 2, `Tier 4 MUST scan registered GUI bridges concurrently (maxConcurrent=2), got ${maxConcurrentDisc20} (#20)`);
  } finally {
    unregA20();
    unregB20();
  }
});

test("Round 5 Final Fixes (#1–#13): multi-drive UNC alias, Windows alias verification & event race, macOS root Reveal, GVFS type/symlink checks, explicit pending UI, mountinfo dedup & parallel AutoMap capture", async () => {
  // #2: Two distinct Windows drive-letter aliases canonicalizing to the SAME SMB UNC MUST tiebreak by expectedMountIdentity
  //     and MUST NOT be falsely rejected as an overmount (while same-original-mountpoint duplicates still fail closed)!
  const tmpR5 = realpathSync(mkdtempSync(join(tmpdir(), "fp-r5-")));
  try {
    const shareDir = join(tmpR5, "shared-unc-root");
    const target5 = join(shareDir, "repo", "main.ts");
    mkdirSync(join(shareDir, "repo"), { recursive: true });
    writeFileSync(target5, "ok", "utf8");
    const drvY = join(tmpR5, "drvY");
    const drvZ = join(tmpR5, "drvZ");
    mkdirSync(drvY, { recursive: true });
    mkdirSync(drvZ, { recursive: true });
    const baseUncMount: DiscoveredMount = {
      mountId: "mnt-r5-y",
      liveInstanceId: undefined,
      protocol: "smb",
      localMountpoint: drvY,
      windowsUncSource: shareDir,
      remoteUri: null,
      remoteHost: "192.168.137.12",
      remoteUser: "alice",
      remotePort: null,
      remotePrefix: "/srv",
      mountRoot: null,
      fsType: "smb",
      requiresExplicitMapping: false,
      supportsPosixCwd: true,
      note: null,
    };
    const svcR5 = new MountDiscoveryService(async () => [
      baseUncMount,
      { ...baseUncMount, mountId: "mnt-r5-z", localMountpoint: drvZ },
    ]);
    const resR5Z = await svcR5.verifyLiveMount(target5, "mnt-r5-z");
    assert.equal(resR5Z.live, true, "Two distinct drive aliases sharing same UNC source MUST resolve expected alias (#2)");
    assert.equal(resR5Z.mount?.mountId, "mnt-r5-z");
    const svcR5Dup = new MountDiscoveryService(async () => [
      baseUncMount,
      { ...baseUncMount, mountId: "mnt-r5-y2", localMountpoint: drvY },
    ]);
    const resR5Dup = await svcR5Dup.verifyLiveMount(target5, "mnt-r5-y2");
    assert.equal(resR5Dup.live, false, "Two mounts occupying the SAME original mountpoint MUST still fail closed as overmount (#2)");
  } finally {
    rmSync(tmpR5, { recursive: true, force: true });
  }

  // #5: Registered Windows >259-char folder open, directory Reveal, and Open Default MUST verify alias via handle + WNetGetConnectionW
  //     instead of blindly passing raw aliasPath to explorer.exe!
  const winExecR5: ExecCommand[] = [];
  const winEnvR5: DesktopLaunchEnvironment = {
    platform: "win32",
    hasGuiSession: () => true,
    isExecutableAvailable: async (bin) => bin === "explorer.exe" || bin === "powershell.exe",
    resolveExecutablePath: async (bin) => {
      if (bin === "explorer.exe") return "C:\\Windows\\explorer.exe";
      if (bin === "powershell.exe") return "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
      return null;
    },
    exec: async (cmd) => {
      winExecR5.push(cmd);
    },
  };
  const longUncDir = `\\\\192.168.137.12\\victel\\${"segment_dir\\".repeat(25)}leaf`;
  assert.ok(longUncDir.length > 259);
  await launchOpenContainingFolder(winEnvR5, { localPath: longUncDir, aliasPath: "Z:\\short\\leaf", remoteUri: null });
  await launchRevealInFileManager(winEnvR5, { localPath: longUncDir, aliasPath: "Z:\\short\\leaf", remoteUri: null }, "directory");
  await launchOpenWithDefaultApp(winEnvR5, { localPath: `${longUncDir}\\doc.pdf`, aliasPath: "Z:\\short\\leaf\\doc.pdf", remoteUri: null });
  assert.equal(winExecR5.length, 3);
  for (const cmd of winExecR5) {
    assert.match(cmd.command, /powershell\.exe$/i, "Overlong >259 Windows registered launch MUST run handle-verified alias helper (#5)");
    const dec = Buffer.from(cmd.args[cmd.args.indexOf("-EncodedCommand") + 1] ?? "", "base64").toString("utf16le");
    assert.ok(
      dec.includes("CreateFileW") &&
        dec.includes("GetFileInformationByHandle") &&
        dec.includes("WNetGetConnectionW") &&
        dec.includes("GetShortPathNameW") &&
        !dec.includes("Add-Type"),
      "Overlong Windows alias helper MUST pin handle + verify WNetGetConnectionW without Add-Type (#5)",
    );
  }

  // #7: Registered macOS Reveal at mapped directory root opens directory itself (`open -- <dir>`), and rejects file at root!
  const macExecR5: ExecCommand[] = [];
  const macEnvR5: DesktopLaunchEnvironment = {
    platform: "darwin",
    hasGuiSession: () => true,
    isExecutableAvailable: async () => true,
    exec: async (cmd) => {
      macExecR5.push(cmd);
    },
  };
  await launchRevealInFileManager(
    macEnvR5,
    { localPath: "/Volumes/share", remoteUri: null, containmentRoots: ["/Volumes/share"] },
    "directory",
  );
  assertDeepEqualPlain(macExecR5[0]?.args, ["--", "/Volumes/share"], "macOS Reveal at mapped dir root MUST open dir itself, never -R (#7)");
  await assert.rejects(
    () =>
      launchRevealInFileManager(
        macEnvR5,
        { localPath: "/Volumes/share", remoteUri: null, containmentRoots: ["/Volumes/share"] },
        "file",
      ),
    /outside/i,
    "macOS Reveal of a file whose parent escapes containment root MUST fail closed (#7)",
  );
  await launchRevealInFileManager(
    macEnvR5,
    { localPath: "/Volumes/share/sub/app.ts", remoteUri: null, containmentRoots: ["/Volumes/share"] },
    "file",
  );
  assertDeepEqualPlain(macExecR5[1]?.args, ["-R", "/Volumes/share/sub/app.ts"], "macOS Reveal of in-scope child file still selects with -R (#7)");

  // #8: verifySingleLinuxMountLive checks selected target URI with `--nofollow-symlinks` and enforces `standard::type`!
  const gvfsUriMount: DiscoveredMount = {
    mountId: createHash("sha256").update("gvfs-sftp|sftp://alice@host.internal/srv/export").digest("hex").slice(0, 32),
    liveInstanceId: undefined,
    protocol: "sftp",
    localMountpoint: null,
    remoteUri: "sftp://alice@host.internal/srv/export",
    remoteHost: "host.internal",
    remoteUser: "alice",
    remotePort: 22,
    remotePrefix: "/srv/export",
    mountRoot: "/srv/export",
    fsType: "gvfs-sftp",
    requiresExplicitMapping: false,
    supportsPosixCwd: false,
    note: null,
  };
  const gioMountOut = "Mount(0): sftp on host -> sftp://alice@host.internal/srv/export\n  Type: GDaemonMount\n";
  const gvfsMissing = await verifySingleLinuxMountLive(
    gvfsUriMount,
    gvfsUriMount.mountId,
    null,
    undefined,
    { uri: "sftp://alice@host.internal/srv/export/deleted.txt", requiredKind: "file" },
    async (_f, args) => {
      if (args[0] === "mount") return { stdout: gioMountOut };
      assert.ok(args.includes("--nofollow-symlinks"), "GVFS gio info MUST pass --nofollow-symlinks (#8)");
      throw new Error("No such file");
    },
  );
  assert.equal(gvfsMissing.live, false, "Deleted GVFS target file MUST fail live verification (#8)");
  const gvfsSymlink = await verifySingleLinuxMountLive(
    gvfsUriMount,
    gvfsUriMount.mountId,
    null,
    undefined,
    { uri: "sftp://alice@host.internal/srv/export/link.txt", requiredKind: "file" },
    async (_f, args) => ({ stdout: args[0] === "mount" ? gioMountOut : "standard::type: symlink\n" }),
  );
  assert.equal(gvfsSymlink.live, false, "GVFS symlink target MUST fail closed (#8)");
  const gvfsWrongType = await verifySingleLinuxMountLive(
    gvfsUriMount,
    gvfsUriMount.mountId,
    null,
    undefined,
    { uri: "sftp://alice@host.internal/srv/export/now-a-file", requiredKind: "directory" },
    async (_f, args) => ({ stdout: args[0] === "mount" ? gioMountOut : "standard::type: 1\n" }),
  );
  assert.equal(gvfsWrongType.live, false, "Stale GVFS folder turned regular file MUST fail closed when directory is required (#8)");
  const resolveSrcR5 = readFileSync(join(repoRoot, "server/desktop/resolve.ts"), "utf8").replace(/\r\n/g, "\n");
  assert.ok(
    resolveSrcR5.includes("gvfsRequiredKind") && !resolveSrcR5.includes("if (reusableSnapshot) {\n          const targeted = await this.discovery.verifySelectedMountLive(\n            match,"),
    "URI-only GVFS openAction MUST run targeted target-URI check in BOTH fresh and aged/2-step paths (#8)",
  );

  // #9: Real POSIX execution of LINUX_REVEAL_SCRIPT rejects symlinks and stale folder-turned-file via `--nofollow-symlinks`!
  const envR5 = await loadZeroInstallBundle({});
  if (process.platform !== "win32") {
    const tmpR5Gvfs = mkdtempSync(join(tmpdir(), "fp-r5-gvfs-"));
    try {
      const binR5 = join(tmpR5Gvfs, "bin");
      mkdirSync(binR5, { recursive: true });
      const gioR5 = join(binR5, "gio");
      writeFileSync(
        gioR5,
        [
          "#!/bin/sh",
          'if [ "$1" = "mount" ]; then',
          '  printf "Mount(0): sftp on hosta -> sftp://alice@hosta.internal/srv/a\\n  Type: GDaemonMount\\n"',
          "  exit 0",
          "fi",
          'if [ "$1" = "info" ]; then',
          '  case "$*" in',
          '    *"--nofollow-symlinks"*) ;;',
          "    *) exit 9 ;;",
          "  esac",
          '  case "$*" in',
          '    *"sym.txt"*) printf "standard::type: 4\\n"; exit 0 ;;',
          '    *"stale-dir"*) printf "standard::type: 1\\n"; exit 0 ;;',
          '    *) printf "standard::type: 2\\n"; exit 0 ;;',
          "  esac",
          "fi",
          "exit 0",
        ].join("\n"),
        "utf8",
      );
      chmodSync(gioR5, 0o755);
      const revFastR5 = envR5.localDesktop.LINUX_REVEAL_SCRIPT.replace(/^_sleep1\(\).*$/m, "_sleep1() { :; }");
      const outSym = execFileSync(
        "/bin/sh",
        [
          "-c",
          revFastR5,
          "fp",
          "ShowItems",
          '["sftp://alice@hosta.internal/srv/a/sub/sym.txt"]',
          "sftp://alice@hosta.internal/srv/a",
          "sftp://alice@hosta.internal/srv/a/sub",
          "sftp://alice@hosta.internal/srv/a/sub/sym.txt",
        ],
        { encoding: "utf8", env: { ...process.env, PATH: `${binR5}:/usr/bin:/bin` } },
      );
      assert.ok(outSym.includes("===FP_LAUNCH_BLOCKED=GVFS_SHARE_OFFLINE==="), `GVFS symlink target MUST fail closed (#9), got: ${outSym}`);
      const outStaleDir = execFileSync(
        "/bin/sh",
        [
          "-c",
          revFastR5,
          "fp",
          "ShowFolders",
          '["sftp://alice@hosta.internal/srv/a/stale-dir"]',
          "sftp://alice@hosta.internal/srv/a",
          "sftp://alice@hosta.internal/srv/a/stale-dir",
          "sftp://alice@hosta.internal/srv/a/stale-dir",
        ],
        { encoding: "utf8", env: { ...process.env, PATH: `${binR5}:/usr/bin:/bin` } },
      );
      assert.ok(outStaleDir.includes("===FP_LAUNCH_BLOCKED=GVFS_SHARE_OFFLINE==="), `Stale GVFS folder turned regular file MUST fail closed (#9), got: ${outStaleDir}`);
    } finally {
      rmSync(tmpR5Gvfs, { recursive: true, force: true });
    }
  }

  // #3, #4, #6, #10, #11, #12, #13: Verify invariants across C# child event order, LT alias, Linux pre-exec FD retention & mountinfo dedup,
  //                                 explicit pending UI toast & locale keys, and non-blocking parallel AutoMap writer/capture!
  const csR5 = envR5.localDesktop.WIN_FP_CSHARP_SOURCE;
  const childCsR5 = envR5.localDesktop.WIN_FP_CHILD_VERIFY_CSHARP_SOURCE;
  const posixR5 = envR5.localDesktop.POSIX_VERIFIED_LAUNCH_SCRIPT;
  assert.ok(
    childCsR5.indexOf("OpenExisting(eg)") >= 0 && childCsR5.indexOf("OpenExisting(eg)") < childCsR5.indexOf("ev.Set()"),
    "Windows C# child MUST open GO event handle BEFORE signaling ready event (#4)",
  );
  assert.ok(
    csR5.includes("public static S LT(P vh,S ld,S px,S al)") && csR5.includes("public static S LT(P vh,S ld,S px){return LT(vh,ld,px,null);}"),
    "Windows C# LT MUST accept verified drive alias for PowerShell fallback (#6)",
  );
  assert.ok(
    posixR5.includes("os.set_inheritable(fdx,True)") &&
      posixR5.includes("mnts=read_mnts()") &&
      posixR5.includes("verify_reveal_live(all_entries)"),
    "Linux pre-exec helper MUST retain verified FDs and share single /proc/self/mountinfo read (#3/#13)",
  );
  const panelSrcR5 = readFileSync(join(repoRoot, "client/panel.tsx"), "utf8");
  assert.ok(
    panelSrcR5.includes('if (result.status === "pending")') && panelSrcR5.includes('t("menu.desktopPending"'),
    "Panel MUST render explicit informational toast for status='pending' instead of success (#10)",
  );
  const enR5 = JSON.parse(readFileSync(join(repoRoot, "client/locales/en.json"), "utf8")) as { menu: Record<string, string> };
  const zhR5 = JSON.parse(readFileSync(join(repoRoot, "client/locales/zh-CN.json"), "utf8")) as { menu: Record<string, string> };
  assert.ok(enR5.menu.desktopPending.includes("{{target}}") && zhR5.menu.desktopPending.includes("{{target}}"));
  const ldSrcR5 = readFileSync(join(repoRoot, "client/local-desktop.ts"), "utf8");
  assert.ok(
    ldSrcR5.includes("void writeChunkedStdinToTerminal(sender, stdinInput, true, deadline, authorize)"),
    "Windows AutoMap MUST stream stdin concurrently while polling PTY captures in parallel (#12)",
  );
});

test("Windows pwsh 7.x default shell detection, .NET Core AssemblyBuilder compat, deflated BMP14 direct launcher & clean panel menu UX", async () => {
  const env = await loadZeroInstallBundle({});

  // 1. Both FILE and TERM normal <248-char launches fit cleanly in zero-stdin direct -EncodedCommand (<= 24K) via BMP14+Deflate!
  const fileDirect = env.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "reveal",
    isDirectory: false,
    lexicalTarget: `Z:\\${"a".repeat(235)}`,
    lexicalPrefix: "Z:\\",
    lexicalMountpoint: "Z:\\",
    expectedMountSource: "\\\\192.168.137.12\\share",
  });
  const termDirect = env.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "open-native-terminal",
    isDirectory: true,
    lexicalTarget: `Z:\\${"a".repeat(235)}`,
    lexicalPrefix: "Z:\\",
    lexicalMountpoint: "Z:\\",
    expectedMountSource: "\\\\192.168.137.12\\share",
  });
  assert.equal(fileDirect.mode, "direct");
  assert.equal(fileDirect.stdinInput, "");
  assert.ok(fileDirect.cmdLength <= 24_000, `FILE direct cmdLength must be <= 24000, got ${fileDirect.cmdLength}`);
  assert.equal(termDirect.mode, "direct");
  assert.equal(termDirect.stdinInput, "");
  assert.ok(termDirect.cmdLength <= 24_000, `TERM direct cmdLength must be <= 24000, got ${termDirect.cmdLength}`);

  // 2. Reflection.Emit uses AssemblyBuilder::DefineDynamicAssembly (compatible with BOTH pwsh 7.x .NET Core AND PS 5.1 .NET 4.8)
  //    and saves/restores $ErrorActionPreference before handing the interactive shell to the user!
  assert.ok(
    termDirect.script.includes("[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly") &&
      !termDirect.script.includes("[AppDomain]::CurrentDomain.DefineDynamicAssembly") &&
      termDirect.script.includes("$ErrorActionPreference=$fpEap") &&
      termDirect.script.includes("function FpShell("),
    "Windows fast terminal launcher MUST be pwsh 7.x compatible and include FpShell default shell resolver",
  );
  assert.ok(
    env.localDesktop.WIN_FAST_VERIFY_LAUNCH_SCRIPT.includes("function FpShell(") &&
      env.localDesktop.WIN_FAST_VERIFY_LAUNCH_SCRIPT.includes("function FpRunT(") &&
      !env.localDesktop.WIN_FAST_VERIFY_LAUNCH_SCRIPT.includes("[AppDomain]::CurrentDomain.DefineDynamicAssembly"),
    "Windows stdin fallback fast verifier MUST also define FpShell, FpRunT, and AssemblyBuilder::DefineDynamicAssembly",
  );

  // 3. Server Windows Terminal settings.json defaultProfile parsing honors pwsh 7.7.0, Preview, and explicit legacy PowerShell 5.1
  const winEnvVars: NodeJS.ProcessEnv = {
    SystemRoot: "C:\\Windows",
    ProgramFiles: "C:\\Program Files",
    "ProgramFiles(x86)": "C:\\Program Files (x86)",
    LOCALAPPDATA: "C:\\Users\\alice\\AppData\\Local",
  };
  assertDeepEqualPlain(
    parseWindowsTerminalDefaultShellPref(
      `// user comments allowed\n{"defaultProfile":"{custom-pwsh7}","profiles":{"list":[{"guid":"{custom-pwsh7}","commandline":"\\"C:\\\\Program Files\\\\PowerShell\\\\7\\\\pwsh.exe\\" -NoLogo"}]}}`,
      winEnvVars,
    ),
    { kind: "explicit_pwsh", executable: "C:\\Program Files\\PowerShell\\7\\pwsh.exe" },
  );
  assertDeepEqualPlain(
    parseWindowsTerminalDefaultShellPref(
      JSON.stringify({
        defaultProfile: "{unquoted-pwsh7}",
        profiles: { list: [{ guid: "{unquoted-pwsh7}", commandline: "C:\\Program Files\\PowerShell\\7-preview\\pwsh.exe -NoLogo" }] },
      }),
      winEnvVars,
    ),
    { kind: "explicit_pwsh", executable: "C:\\Program Files\\PowerShell\\7-preview\\pwsh.exe" },
  );
  assertDeepEqualPlain(
    parseWindowsTerminalDefaultShellPref(
      JSON.stringify({
        defaultProfile: "{a3a2e83a-884a-5379-baa8-16f193a13b21}",
        profiles: { list: [{ guid: "{a3a2e83a-884a-5379-baa8-16f193a13b21}", name: "PowerShell Preview" }] },
      }),
      winEnvVars,
    ),
    { kind: "prefer_pwsh_preview" },
  );
  assertDeepEqualPlain(
    parseWindowsTerminalDefaultShellPref(
      JSON.stringify({
        defaultProfile: "{61c54bbd-c2c6-5271-96e7-009a87ff44bf}",
        profiles: { list: [{ guid: "{61c54bbd-c2c6-5271-96e7-009a87ff44bf}", name: "Windows PowerShell" }] },
      }),
      winEnvVars,
    ),
    { kind: "legacy_powershell" },
  );
  assertDeepEqualPlain(
    parseWindowsTerminalDefaultShellPref(
      JSON.stringify({
        defaultProfile: "{untrusted}",
        profiles: { list: [{ guid: "{untrusted}", commandline: "D:\\Untrusted\\pwsh.exe" }] },
      }),
      winEnvVars,
    ),
    { kind: "prefer_pwsh" },
    "Untrusted commandline path MUST NOT be accepted as explicit_pwsh",
  );

  // 4. Server launchNativeTerminalAtDir & launchNativeSshTerminal prefer trusted pwsh.exe inside Windows Terminal
  //    (and respect explicit preferredTerminalId='powershell')
  const launchedWin: ExecCommand[] = [];
  const pwshEnv: DesktopLaunchEnvironment = {
    platform: "win32",
    hasGuiSession: () => true,
    isExecutableAvailable: async (bin) =>
      bin === "wt.exe" || bin === "pwsh.exe" || bin === "powershell.exe" || bin === "ssh.exe",
    resolveExecutablePath: async (bin) => {
      if (bin === "wt.exe") return "C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe";
      if (bin === "pwsh.exe") return "C:\\Program Files\\PowerShell\\7\\pwsh.exe";
      if (bin === "powershell.exe") return "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
      if (bin === "ssh.exe") return "C:\\Windows\\System32\\OpenSSH\\ssh.exe";
      return null;
    },
    exec: async (cmd) => {
      launchedWin.push(cmd);
    },
  };
  await launchNativeTerminalAtDir(pwshEnv, "Z:\\project");
  await launchNativeTerminalAtDir(pwshEnv, "Z:\\project", "powershell");
  await launchNativeSshTerminal(pwshEnv, {
    host: "build.example.com",
    user: "dev",
    remoteDir: "/srv/app",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
  });
  assert.equal(launchedWin.length, 3);
  const autoTermScript = Buffer.from(launchedWin[0].args[3] ?? "", "base64").toString("utf16le");
  const explicitPsScript = Buffer.from(launchedWin[1].args[3] ?? "", "base64").toString("utf16le");
  const sshWtCfg = JSON.parse(launchedWin[2].stdin ?? "{}") as { px?: string };
  const extractPx = (ps: string) => {
    const m = /\$px=\[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([^']+)'\)\)/.exec(ps);
    return m ? Buffer.from(m[1], "base64").toString("utf8") : "";
  };
  assert.equal(extractPx(autoTermScript), "C:\\Program Files\\PowerShell\\7\\pwsh.exe", "Auto Windows terminal MUST launch pwsh.exe when installed");
  assert.equal(extractPx(explicitPsScript), "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "Explicit preferredTerminalId='powershell' MUST launch Windows PowerShell");
  assert.equal(sshWtCfg.px, "C:\\Program Files\\PowerShell\\7\\pwsh.exe", "Windows SSH terminal MUST launch inside pwsh.exe when installed");
  const sshClientPs = env.localDesktop.buildWindowsPowerShellLaunchSsh(["ssh", "-t", "dev@build.example.com"]);
  assert.ok(
    sshClientPs.includes("function FpShell(") && sshClientPs.includes("$psExe = FpShell $la $psFallback;"),
    "Client Windows SSH launcher MUST resolve default pwsh.exe via FpShell instead of hardcoding Windows PowerShell 5.1",
  );
  assert.ok(
    autoTermScript.includes("[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly") &&
      !autoTermScript.includes("[AppDomain]::CurrentDomain.DefineDynamicAssembly"),
    "Server Windows terminal verifier MUST use AssemblyBuilder::DefineDynamicAssembly for pwsh 7.x compat",
  );

  // 5. Panel UX invariants: deduplicate open-containing-folder when reveal is supported & hide configure-local-mount when already configured
  const panelSrc = readFileSync(join(repoRoot, "client/panel.tsx"), "utf8");
  assert.ok(
    panelSrc.includes("const showOpenContainingFolderAction = !supportsRevealAction && supportsOpenContainingFolderAction;") &&
      panelSrc.includes("if (remoteDesktopBridge && !isTargetMountConfigured)") &&
      panelSrc.includes("hasConfiguredMountForPath("),
    "Panel MUST deduplicate open-containing-folder when reveal is supported and hide configure-local-mount when target path is already mapped",
  );
  const actionsSrc = readFileSync(join(repoRoot, "client/actions.tsx"), "utf8");
  assert.ok(
    actionsSrc.includes("INTEGRATED_TERMINAL_SETTLE_FOCUS_DELAYS_MS") &&
      actionsSrc.includes("isDirWithinWorkspaceRoot(") &&
      actionsSrc.includes("buildIntegratedTerminalCdCommand(") &&
      actionsSrc.includes("installFocusRetryCancelGuard(") &&
      actionsSrc.includes("queueController.cancelAll()"),
    "Integrated terminal launcher MUST settle-refocus with user-interaction cancel guard, cancel pending launches on unmount/switch, and use safe out-of-workspace cd fallback",
  );
});

test("Codex Round 1 fixes: non-admin UNC fallback, Windows SSH 3K-path budget, WT profile name/builtin defaults, long-path pwsh/reveal, stale mappings guard, explicit SSH skip-discovery, exec cache, and launcher timeout status", async () => {
  const env = await loadZeroInstallBundle({});

  // 1. P1 #2 / R2 P1 #7 / R2 P2 #10: Direct UNC share skips mountvol.exe completely and runs targeted unprivileged
  //    GetVolumePathNameW + handle-level reparse/volume-serial boundary verification!
  const uncMount = parseWindowsSmbMappingsJson(
    JSON.stringify([{ LocalPath: "\\\\files.internal\\share", RemotePath: "\\\\files.internal\\share", Status: "OK" }]),
  )[0];
  assert.ok(uncMount);
  let uncMountVolCalls = 0;
  const nonAdminUncLiveRunner: WinMountExecRunner = async (file) => {
    if (file.toLowerCase().endsWith("mountvol.exe")) {
      uncMountVolCalls += 1;
      throw new Error("Access is denied.");
    }
    return {
      stdout: JSON.stringify({
        Ok: true,
        Volumes: ["\\\\files.internal\\share\\"],
        Reparse: false,
        CrossVolume: false,
      }),
    };
  };
  const uncLive = await verifySingleWindowsMountLive(
    uncMount,
    uncMount.mountId,
    nonAdminUncLiveRunner,
    "\\\\files.internal\\share\\proj\\app.ts",
  );
  assert.equal(uncLive.live, true, "Live direct UNC share MUST succeed for non-admin user via unprivileged check");
  assert.equal(uncMountVolCalls, 0, "Direct UNC share verification MUST skip predictably failing mountvol.exe");

  // Realistic Microsoft behavior: GetVolumePathNameW still returns share root for remote mounted folder,
  // but handle-level reparse/cross-volume check catches server-side mounted folders & volume crossings!
  const uncReparseRunner: WinMountExecRunner = async () => ({
    stdout: JSON.stringify({
      Ok: true,
      Volumes: ["\\\\files.internal\\share\\"],
      Reparse: true,
      CrossVolume: false,
    }),
  });
  const uncReparse = await verifySingleWindowsMountLive(
    uncMount,
    uncMount.mountId,
    uncReparseRunner,
    "\\\\files.internal\\share\\mounted_folder\\app.ts",
  );
  assert.equal(uncReparse.live, false, "Server-side mounted folder / junction on direct UNC share MUST fail closed via reparse check");

  const uncCrossVolRunner: WinMountExecRunner = async () => ({
    stdout: JSON.stringify({
      Ok: true,
      Volumes: ["\\\\files.internal\\share\\"],
      Reparse: false,
      CrossVolume: true,
    }),
  });
  const uncCrossVol = await verifySingleWindowsMountLive(
    uncMount,
    uncMount.mountId,
    uncCrossVolRunner,
    "\\\\files.internal\\share\\other_vol\\app.ts",
  );
  assert.equal(uncCrossVol.live, false, "Server-side volume boundary crossing inside direct UNC share MUST fail closed");

  const nonAdminUncFailRunner: WinMountExecRunner = async () => ({
    stdout: JSON.stringify({ Ok: false, Volumes: [], Reparse: false, CrossVolume: false }),
  });
  const uncQueryFailed = await verifySingleWindowsMountLive(
    uncMount,
    uncMount.mountId,
    nonAdminUncFailRunner,
    "\\\\files.internal\\share\\proj\\app.ts",
  );
  assert.equal(uncQueryFailed.live, false, "Failed unprivileged query on direct UNC share MUST fail closed");

  // 2. P1 #3: Windows SSH wrapper stays within CreateProcessW budget for BOTH 3,000-char (zero-stdin BMP14 direct)
  //    AND oversized 6,500+ char POSIX paths (fixed-size ConPTY-safe stdin fallback)!
  const shortSshCmd = env.localDesktop.buildWindowsSshLaunchCommand(["ssh", "-t", "dev@box", "cd '/srv/app' && exec sh"]);
  assert.equal(shortSshCmd.mode, "direct");
  assert.equal(shortSshCmd.stdinInput, "");
  assert.ok(shortSshCmd.cmdLength <= 24_000, `Short Windows SSH direct cmdLength must be <= 24000, got ${shortSshCmd.cmdLength}`);

  const longPosixDir = `/${Array.from({ length: 280 }, (_, idx) => `seg_${idx}_12345`).join("/")}`;
  assert.ok(longPosixDir.length > 3000);
  const long3kSshCmd = env.localDesktop.buildWindowsSshLaunchCommand(
    ["ssh", "-p", "22", "dev@box", "-t", `cd '${longPosixDir}' && exec "\${SHELL:-/bin/sh}" -l`],
    "wt",
  );
  assert.ok(long3kSshCmd.cmdLength <= 24_000, `3,000-char Windows SSH cmdLength must stay <= 24000, got ${long3kSshCmd.cmdLength}`);

  const hugePosixDir = `/${Array.from({ length: 620 }, (_, idx) => `seg_${idx}_12345`).join("/")}`;
  assert.ok(hugePosixDir.length > 6500);
  const longSshCmd = env.localDesktop.buildWindowsSshLaunchCommand(
    ["ssh", "-p", "22", "dev@box", "-t", `cd '${hugePosixDir}' && exec "\${SHELL:-/bin/sh}" -l`],
    "wt",
  );
  assert.equal(longSshCmd.mode, "stdin", "Oversized 6,500-char remote path MUST automatically switch to fixed-size Windows SSH stdin bootstrap");
  assert.ok(longSshCmd.cmdLength <= 24_000, `Windows SSH stdin cmdLength must be <= 24000, got ${longSshCmd.cmdLength}`);
  assert.ok(
    longSshCmd.stdinInput.includes("A+") &&
      !longSshCmd.stdinInput.includes("S+") &&
      longSshCmd.stdinInput.endsWith("\nGO\n"),
    "Windows SSH stdin payload MUST stream A+ chunks + GO while keeping FpShell embedded in deflated outer command",
  );
  for (const line of longSshCmd.stdinInput.trimEnd().split("\n")) {
    assert.ok(line.length <= 184, `Windows SSH stdin chunk must stay ConPTY-safe <= 184 chars, got ${line.length}`);
  }

  // 3. P1 #4: Windows Terminal defaultProfile matching by profile name AND built-in GUID with omitted profiles.list
  const winEnvVars: NodeJS.ProcessEnv = {
    SystemRoot: "C:\\Windows",
    ProgramFiles: "C:\\Program Files",
    "ProgramFiles(x86)": "C:\\Program Files (x86)",
    LOCALAPPDATA: "C:\\Users\\alice\\AppData\\Local",
  };
  assertDeepEqualPlain(
    parseWindowsTerminalDefaultShellPref(JSON.stringify({ defaultProfile: "Windows PowerShell" }), winEnvVars),
    { kind: "legacy_powershell" },
    "defaultProfile by name 'Windows PowerShell' with omitted profiles.list MUST resolve to legacy_powershell",
  );
  assertDeepEqualPlain(
    parseWindowsTerminalDefaultShellPref(
      JSON.stringify({ defaultProfile: "{61c54bbd-c2c6-5271-96e7-009a87ff44bf}" }),
      winEnvVars,
    ),
    { kind: "legacy_powershell" },
    "defaultProfile by built-in legacy GUID with omitted profiles.list MUST resolve to legacy_powershell",
  );
  assertDeepEqualPlain(
    parseWindowsTerminalDefaultShellPref(
      JSON.stringify({
        defaultProfile: "Work Pwsh 7.7",
        profiles: { list: [{ guid: "{work-77}", name: "Work Pwsh 7.7", commandline: "C:\\Program Files\\PowerShell\\7\\pwsh.exe" }] },
      }),
      winEnvVars,
    ),
    { kind: "explicit_pwsh", executable: "C:\\Program Files\\PowerShell\\7\\pwsh.exe" },
    "defaultProfile by custom profile name MUST match profiles.list by name",
  );
  assertDeepEqualPlain(
    parseWindowsTerminalDefaultShellPref(JSON.stringify({ defaultProfile: "PowerShell Preview" }), winEnvVars),
    { kind: "prefer_pwsh_preview" },
  );
  assert.ok(
    env.localDesktop.WIN_FAST_VERIFY_LAUNCH_SCRIPT.includes("$dp0.Equals('Windows PowerShell',$oc0)") &&
      env.localDesktop.WIN_FAST_VERIFY_LAUNCH_SCRIPT.includes("$n0.Equals($dp0,$oc0)"),
    "Client FpShell MUST match defaultProfile by name OR GUID and handle omitted profiles.list",
  );

  // 4. P1 #5, P1 #6, P2 #10: Extended-path (>=248 chars) launcher uses FpShell + ChildPsPwsh + 0x00100080/7 + /select,/parent fallback Reveal
  const longTermCmd = env.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "open-native-terminal",
    isDirectory: true,
    lexicalTarget: `Z:\\repo\\${"deep\\".repeat(52)}dir`,
    lexicalPrefix: "Z:\\repo",
    lexicalMountpoint: "Z:\\",
  });
  assert.equal(longTermCmd.fastPath, false);
  assert.ok(longTermCmd.cmdLength <= 10_000, `C# stdin cmdLength must stay <= 10000, got ${longTermCmd.cmdLength}`);
  assert.ok(longTermCmd.stdinInput.includes("SH+"), "Extended-path External Terminal MUST stream FpShell over stdin (SH+)");
  assert.ok(
    env.localDesktop.WIN_FP_CSHARP_SOURCE.includes("ChildPsPwsh(") &&
      env.localDesktop.WIN_FP_CSHARP_SOURCE.includes("[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly") &&
      env.localDesktop.WIN_FP_CSHARP_SOURCE.includes('"/select,"+QWt(tp)') &&
      env.localDesktop.WIN_FP_CSHARP_SOURCE.includes("Sp(ex,QE(hp),false,sr)"),
    "Extended-path C# launcher MUST support pwsh 7.x via ChildPsPwsh AND /select,/parent-fallback Reveal parity",
  );

  // 5. P1 #9: Panel stale-mappings guard binds state to bridge + selectionKey + monotonic generation
  const panelSrc = readFileSync(join(repoRoot, "client/panel.tsx"), "utf8");
  assert.ok(
    panelSrc.includes("mappingsRefreshGenRef") &&
      panelSrc.includes("activeRemoteDesktopRef.current?.bridge !== bridge") &&
      panelSrc.includes("remoteHostMappingsState.bridge !== remoteDesktopBridge"),
    "panel.tsx MUST bind mapping snapshots to active bridge + selectionKey + monotonic request generation",
  );

  // 6. P2 #11: Explicit complete SSH endpoint (host + user + port) skips unrelated mount discovery when no saved mapping exists
  const tmpDirSsh = mkdtempSync(join(tmpdir(), "fp-r1-ssh-skip-"));
  try {
    let discoverCalls = 0;
    const discSvc = new MountDiscoveryService(async () => {
      discoverCalls += 1;
      return [];
    });
    const hostSettings = HostSettingsSchema.parse({});
    const store = new MountMappingStore(tmpDirSsh, "win32");
    const roots = new RootManager(tmpDirSsh, () => hostSettings);
    const launchEnvMock: DesktopLaunchEnvironment = {
      platform: "win32",
      hasGuiSession: () => true,
      isExecutableAvailable: async () => true,
      exec: async () => {},
    };
    const resolver = new DesktopActionResolver(discSvc, store, launchEnvMock, roots, () => hostSettings);
    const sshResolved = await resolver.resolveAction({
      deviceId: "dev-r1",
      mode: "remote_handoff",
      action: "open-ssh-terminal",
      remoteHostId: "srv_remote_ssh_fast",
      remoteHostName: "build.internal",
      remotePath: "/srv/app/index.ts",
      remoteParentDir: "/srv/app",
      remoteFlavor: "posix",
      sshTargetHint: "ssh://alice@build.internal:2222",
    });
    assert.equal(sshResolved.status, "matched");
    assert.equal(sshResolved.effectiveAction, "open-ssh-terminal");
    assert.equal(discoverCalls, 0, "Complete explicit SSH endpoint MUST skip unrelated Windows mount discovery");
  } finally {
    rmSync(tmpDirSsh, { recursive: true, force: true });
  }

  // 7. P2 #12: Server executable resolver caches unfiltered lookup even when forbiddenDir is provided
  const launchSrc = readFileSync(join(repoRoot, "server/desktop/launch.ts"), "utf8");
  assert.ok(
    launchSrc.includes("defaultExecPathCache.set(cacheKey, { resolved: unfiltered, atMs: now });"),
    "defaultResolveExecutablePath MUST populate unfiltered cache even when called with forbiddenDir",
  );

  // 8. P2 #13: Launcher failure/timeout returns `unavailable` WITHOUT invalidating healthy mount cache!
  let timeoutProbeCalls = 0;
  let createReturnsNull = false;
  const timeoutEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_win_to", label: "WIN-TO", connections: [{ id: "s-wto", type: "directPipe", path: "\\\\.\\pipe\\p-wto" }] },
        { serverId: "srv_rem_to", label: "REM-TO", connections: [{ id: "s-rto", type: "remoteSsh", host: "alice@tobox.internal", daemonPort: 6767 }] },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_to",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_win_to", label: "WIN-TO" }, hosts: [{ serverId: "srv_rem_to", label: "REM-TO" }] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_wto", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Users\\alice" }] }),
            create: async () => ({ id: "wks_wto", directory: "C:\\Users\\alice" }),
          },
          terminals: {
            create: async (opts: { name?: string }) => {
              if (opts.name === "FilePort Probe") {
                timeoutProbeCalls += 1;
                const lines = [
                  "WIN32",
                  "HOME=C:\\Users\\alice",
                  "GUI=1",
                  "===FP_SMB===",
                  JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\tobox.internal\\share", Status: "OK" }]),
                  "===FP_NET===",
                  "===FP_VOL_OK=1===",
                  "===FP_VOL===",
                  "C:\\",
                  "===FP_SSH===",
                  "===FP_END===",
                ];
                return { id: `probe-wto-${timeoutProbeCalls}`, capture: async () => ({ lines, totalLines: lines.length }), kill: async () => {} };
              }
              if (createReturnsNull) return null;
              return { id: "launch-wto", capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });
  const toTarget = await timeoutEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_to",
    hosts: [
      { serverId: "srv_win_to", label: "WIN-TO", status: "online" },
      { serverId: "srv_rem_to", label: "REM-TO", status: "online" },
    ],
  });
  assert.equal(toTarget.kind, "remote_bridge");
  if (toTarget.kind !== "remote_bridge") throw new Error("unreachable");
  const listedTo = await toTarget.bridge.listMappings();
  await toTarget.bridge.saveMapping(listedTo.revision, {
    id: "map-r1-timeout",
    desktopHostId: "srv_win_to",
    remoteHostId: "srv_rem_to",
    remoteHostLabel: "REM-TO",
    remotePrefix: "/srv/share",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "Z:\\",
    protocol: "smb",
    mountIdentity: null,
    sshHost: null,
    sshUser: null,
    sshPort: null,
    enabled: true,
  });
  createReturnsNull = true;
  const failedStart = await toTarget.bridge.executeDesktop({
    mode: "remote_mount",
    action: "reveal",
    remoteHostId: "srv_rem_to",
    remoteHostName: "tobox.internal",
    remotePath: "/srv/share/app.ts",
    remoteParentDir: "/srv/share",
    remoteFlavor: "posix",
    targetKind: "file",
  });
  assert.equal(failedStart.status, "unavailable", "Launcher spawn/confirmation timeout MUST report unavailable (not mount_offline)");
  createReturnsNull = false;
  const afterStartFail = await toTarget.bridge.executeDesktop({
    mode: "remote_mount",
    action: "reveal",
    remoteHostId: "srv_rem_to",
    remoteHostName: "tobox.internal",
    remotePath: "/srv/share/app.ts",
    remoteParentDir: "/srv/share",
    remoteFlavor: "posix",
    targetKind: "file",
  });
  assert.equal(afterStartFail.status, "launched");
  assert.equal(timeoutProbeCalls, 1, "Launcher startup/timeout failure MUST preserve healthy mount probe cache");

  // 9. Round 2 security, JSONC, reveal boundary, and SSH saved-mapping fast-path checks
  // 9a. R2 P0 #1: Oversized Windows SSH NEVER passes raw args to wt.exe (which splits on ';'); uses ACL'd NamedPipe channel!
  const sshBodySrc = env.localDesktop.buildWindowsPowerShellLaunchSsh(["ssh", "dev@box"]);
  assert.equal(sshBodySrc.includes("$wtSshArgs"), false, "Oversized Windows SSH MUST NOT pass raw args to wt.exe");
  assert.ok(
    sshBodySrc.includes("NamedPipeServerStream($pn") &&
      sshBodySrc.includes("NamedPipeClientStream") &&
      sshBodySrc.includes("PipeSecurity"),
    "Oversized Windows SSH MUST tunnel arguments to wt.exe child PowerShell over a current-user-ACL'd NamedPipe",
  );

  // 9b. R2 P1 #3 & P1 #4: Integrated terminal tracks focus intent from enqueue (before create finishes) and uses startup args (no delayed handle.write)!
  const actionsR2Src = readFileSync(join(repoRoot, "client/actions.tsx"), "utf8");
  assert.ok(
    actionsR2Src.includes("armFocusCancelGuard(seq);") &&
      actionsR2Src.includes("focusIntentCancelledRef.current") &&
      actionsR2Src.includes("buildIntegratedTerminalCreateOptions(") &&
      !actionsR2Src.includes("handle.write("),
    "Integrated terminal MUST arm focus cancellation at enqueue and pass out-of-workspace dir via startup args (zero PTY handle.write)",
  );

  // 9c. R2 P1 #5: Windows Terminal JSONC inline // comments, /* */ block comments, trailing commas, and quoted URLs preserve Windows PowerShell 5.1 preference!
  const jsoncWtSettings = [
    "{",
    '  /* user default */ "defaultProfile": "Windows PowerShell", // keep legacy PS 5.1',
    '  "profiles": {',
    '    "list": [',
    '      { "guid": "{61c54bbd-c2c6-5271-96e7-009a87ff44bf}", "name": "Windows PowerShell", "icon": "https://example.com/ps.png", },',
    "    ],",
    "  },",
    "}",
  ].join("\n");
  assertDeepEqualPlain(
    parseWindowsTerminalDefaultShellPref(jsoncWtSettings, winEnvVars),
    { kind: "legacy_powershell" },
    "Server Windows Terminal JSONC parser MUST handle inline // comments, /* */ comments, trailing commas, and quoted URLs",
  );
  assert.ok(
    env.localDesktop.WIN_FAST_VERIFY_LAUNCH_SCRIPT.includes("function FpJsonC("),
    "Client FpShell MUST strip JSONC inline/block comments & trailing commas safely",
  );

  // 9d. R2 P1 #6: Panel validates bridge & selection BEFORE mutating mappingsRefreshGenRef!
  assert.ok(
    panelSrc.indexOf("(activeRemoteDesktopRef.current?.bridge ?? null) !== bridge") >= 0 &&
      panelSrc.indexOf("(activeRemoteDesktopRef.current?.bridge ?? null) !== bridge") <
        panelSrc.indexOf("const reqGen = ++mappingsRefreshGenRef.current;"),
    "panel.tsx MUST validate active bridge identity BEFORE incrementing mappingsRefreshGenRef or clearing state",
  );

  // 9e. R2 P2 #8: Extended-path Rv dispatches already-verified 259-char aliases directly (p.Length>259, not >=259)!
  assert.ok(
    env.localDesktop.WIN_FP_CSHARP_SOURCE.includes("var tp=p.Length>259?SP(p):p;"),
    "Extended-path Rv MUST dispatch verified 259-char aliases directly without requiring GetShortPathNameW",
  );

  // 9f. R2 P2 #9: Saved-mapping open-ssh-terminal with supplied targetKind='file' & remoteParentDir resolves without waiting on local lstat!
  const tmpDirSshSaved = mkdtempSync(join(tmpdir(), "fp-r2-ssh-saved-"));
  try {
    const discSvc2 = new MountDiscoveryService(async () => []);
    const hostSettings2 = HostSettingsSchema.parse({});
    const store2 = new MountMappingStore(tmpDirSshSaved, "linux");
    const roots2 = new RootManager(tmpDirSshSaved, () => hostSettings2);
    const listed2 = await store2.list();
    await store2.save(listed2.revision, {
      id: "map-r2-ssh-fast",
      desktopHostId: "desktop-local",
      remoteHostId: "srv_saved_ssh",
      remoteHostLabel: "Build Box",
      remotePrefix: "/srv/repo",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: "/nonexistent/offline-unmounted-smb",
      protocol: "smb",
      mountIdentity: null,
      sshHost: "build.internal",
      sshUser: "dev",
      sshPort: 2222,
      enabled: true,
    });
    const launchEnv2: DesktopLaunchEnvironment = {
      platform: "linux",
      hasGuiSession: () => true,
      isExecutableAvailable: async () => true,
      exec: async () => {},
    };
    const resolver2 = new DesktopActionResolver(discSvc2, store2, launchEnv2, roots2, () => hostSettings2);
    const sshSavedRes = await resolver2.resolveAction({
      deviceId: "dev-r2",
      mode: "remote_handoff",
      action: "open-ssh-terminal",
      remoteHostId: "srv_saved_ssh",
      remoteHostName: "build.internal",
      remotePath: "/srv/repo/src/index.ts",
      remoteParentDir: "/srv/repo/src",
      remoteFlavor: "posix",
      targetKind: "file",
    });
    assert.equal(sshSavedRes.status, "matched");
    assert.ok(sshSavedRes.sshCommandPreview?.includes("/srv/repo/src"), "Saved-mapping SSH MUST use supplied targetKind/remoteParentDir directly");
  } finally {
    rmSync(tmpDirSshSaved, { recursive: true, force: true });
  }

  // 9g. R3 P1 #1: Oversized Windows SSH NamedPipe uses duplex InOut + newline framing + post-Process::Start child ack!
  assert.ok(
    sshBodySrc.includes("NamedPipeServerStream($pn, [IO.Pipes.PipeDirection]::InOut") &&
      sshBodySrc.includes("[IO.Pipes.PipeDirection]::InOut);$pr=$null") &&
      sshBodySrc.includes("$line=$rdr.ReadLine()") &&
      sshBodySrc.includes("$ackLine -eq ('OK:' + $tk)") &&
      sshBodySrc.includes("$ackLine -eq ('EXITED:' + $tk)"),
    "Oversized Windows SSH NamedPipe MUST verify post-start child ack over duplex InOut pipe before reporting FP_LAUNCH_OK",
  );

  // 9h. R3 P1 #2: Direct UNC verification validates BOTH lexical originalDrivePath AND canonical localTargetPath in ONE invocation!
  let capturedUncTargets: string[] = [];
  let uncCallCount = 0;
  const uncDualPathRunner: WinMountExecRunner = async (_file, args) => {
    uncCallCount += 1;
    const cmd = args.join(" ");
    const b64Match = /FromBase64String\('([A-Za-z0-9+/=]+)'\)/.exec(cmd);
    assert.ok(b64Match, "Direct UNC verifier MUST pass Base64 JSON payload");
    const payload = JSON.parse(Buffer.from(b64Match[1], "base64").toString("utf8")) as {
      base: string;
      targets: string[];
    };
    capturedUncTargets = payload.targets;
    return {
      stdout: JSON.stringify({
        Ok: true,
        Volumes: payload.targets.map(() => "\\\\files.internal\\share\\"),
        Reparse: false,
        CrossVolume: false,
      }),
    };
  };
  const uncDualLive = await verifySingleWindowsMountLive(
    uncMount,
    uncMount.mountId,
    uncDualPathRunner,
    "\\\\files.internal\\share\\data\\app.ts",
    "\\\\files.internal\\share\\alias\\app.ts",
  );
  assert.equal(uncDualLive.live, true);
  assert.equal(uncCallCount, 1, "Direct UNC dual-path verification MUST run in ONE PowerShell invocation");
  assertDeepEqualPlain(
    capturedUncTargets,
    ["\\\\files.internal\\share\\alias\\app.ts", "\\\\files.internal\\share\\data\\app.ts"],
    "Direct UNC verifier MUST walk BOTH lexical originalDrivePath and canonical localTargetPath",
  );
  const uncLexicalEscape = await verifySingleWindowsMountLive(
    uncMount,
    uncMount.mountId,
    uncDualPathRunner,
    "\\\\files.internal\\share\\data\\app.ts",
    "\\\\files.internal\\other-share\\alias\\app.ts",
  );
  assert.equal(uncLexicalEscape.live, false, "Direct UNC verifier MUST reject lexical path outside share root");

  // 9i. R3/R4/R5 P1 #1/#2/#3/#4:
  //     - Out-of-workspace & nested-workspace integrated terminals keep parent workspace cwd + fail-closed startup (zsh -f / Set-Location -ErrorAction Stop)
  //     - Direct UNC integrated terminal on Windows uses UNC-capable PowerShell (never cmd.exe!)
  //     - ALL Windows Terminal SSH launches (short, oversized, AND server-side registered bridge) use unified duplex NamedPipe ack
  //       bounded by ONE shared monotonic deadline (`$dlSw` / `$dlMs`) derived from the caller's remaining deadline minus delivery reserve!
  assert.ok(
    actionsR2Src.includes("isDirOwnedByWorkspaceRoot(") &&
      actionsR2Src.includes("verifyWrappedIntegratedTerminalStartup(") &&
      actionsR2Src.includes("-ErrorAction Stop") &&
      actionsR2Src.includes('"-f",') &&
      !actionsR2Src.includes('exec "${SHELL:-/bin/sh}" -l') &&
      actionsR2Src.includes("terminal.workspace.id === workspaceId") &&
      actionsR2Src.includes('normTarget.startsWith("\\\\\\\\")'),
    "Integrated terminal MUST guard nested workspaces, fail closed on cd/Set-Location error, preserve zsh ZDOTDIR, and use UNC-capable PowerShell for Windows UNC targets",
  );
  assert.ok(
    !sshBodySrc.includes("WaitForExit(400)") &&
      sshBodySrc.includes("$dlSw = [Diagnostics.Stopwatch]::StartNew();") &&
      sshBodySrc.includes("$dispatched = $true;") &&
      sshBodySrc.includes("elseif ($ackLine -eq ('FAIL:' + $tk)) { $childNotStarted = $true }") &&
      sshBodySrc.includes("if (-not $launched -and $dispatched -and -not $childNotStarted) { FpBlk 'HANDOFF_UNCONFIRMED' }"),
    "ALL Windows Terminal SSH launches MUST verify child start over duplex NamedPipe with a shared monotonic deadline and allow fallback ONLY before dispatch or on authenticated FAIL ack",
  );
  const sshBudgetDirect = env.localDesktop.buildWindowsSshLaunchCommand(["ssh", "dev@box"], "wt", 24_000, 2400);
  assert.equal(sshBudgetDirect.mode, "direct");
  assert.ok(sshBudgetDirect.script.includes("$dlMs=2400;"), "Direct Windows SSH command MUST embed shared deadline budget $dlMs");
  const sshBudgetStdin = env.localDesktop.buildWindowsSshLaunchCommand(
    ["ssh", "-t", "dev@box", `cd '/${"a".repeat(7000)}' && exec sh`],
    "wt",
    24_000,
    2400,
  );
  assert.equal(sshBudgetStdin.mode, "stdin");
  assert.ok(sshBudgetStdin.stdinInput.includes("\nDL=2400\nGO\n"), "Stdin Windows SSH command MUST pass shared deadline budget via DL= record");
  // R6 P1 #5: Live stdin SSH path uses dynamic DL=__DYNAMIC_DL__ recomputed immediately before GO after final checkAuth!
  const sshDynamicStdin = env.localDesktop.buildWindowsSshLaunchCommand(
    ["ssh", "-t", "dev@box", `cd '/${"a".repeat(7000)}' && exec sh`],
    "wt",
    24_000,
    2400,
    true,
  );
  assert.equal(sshDynamicStdin.mode, "stdin");
  assert.ok(
    sshDynamicStdin.stdinInput.includes("\nDL=__DYNAMIC_DL__\nGO\n"),
    "Live stdin Windows SSH command MUST defer DL= calculation until immediately before GO",
  );
  // R6 P1 #4: Registered server Windows SSH launcher keeps outer -EncodedCommand fixed-size (< 14K) even for 3,650-byte apostrophe POSIX path!
  const oversizedApostropheDir = `/${Array.from({ length: 120 }, (_, i) => `seg${i}'quoted'dir'name`).join("/")}`;
  assert.ok(oversizedApostropheDir.length >= 2500);
  const srvOversizedExecs: ExecCommand[] = [];
  await launchNativeSshTerminal(
    {
      platform: "win32",
      hasGuiSession: () => true,
      isExecutableAvailable: async (bin) => bin === "wt.exe" || bin === "powershell.exe" || bin === "ssh.exe",
      resolveExecutablePath: async (bin) => {
        if (bin === "wt.exe") return "C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe";
        if (bin === "powershell.exe") return "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
        if (bin === "ssh.exe") return "C:\\Windows\\System32\\OpenSSH\\ssh.exe";
        return null;
      },
      exec: async (cmd) => {
        srvOversizedExecs.push(cmd);
      },
    },
    {
      host: "build.internal",
      user: "dev",
      port: 2222,
      remoteDir: oversizedApostropheDir,
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
    },
  );
  assert.equal(srvOversizedExecs.length, 1);
  assert.ok(
    (srvOversizedExecs[0].args[3]?.length ?? 0) < 14_000,
    `Server Windows SSH outer -EncodedCommand MUST stay fixed-size below 32K CreateProcessW limit even for 3650B apostrophe paths, got ${srvOversizedExecs[0].args[3]?.length}`,
  );
  const srvOversizedCfg = JSON.parse(srvOversizedExecs[0].stdin ?? "{}") as { a?: string[] };
  assert.ok(
    srvOversizedCfg.a?.some((tok) => tok.includes("seg119")),
    "Server Windows SSH stdin JSON payload MUST carry full oversized apostrophe argv verbatim",
  );

  // 9j. R3 P1 #4: UTF-8 BOM-prefixed Windows Terminal settings.json (strict JSON AND JSONC) preserves legacy Windows PowerShell 5.1 default!
  const bomStrictJson = `\uFEFF${JSON.stringify({
    defaultProfile: "{61c54bbd-c2c6-5271-96e7-009a87ff44bf}",
    profiles: { list: [{ guid: "{61c54bbd-c2c6-5271-96e7-009a87ff44bf}", name: "Windows PowerShell" }] },
  })}`;
  const bomJsonc = `\uFEFF${jsoncWtSettings}`;
  assertDeepEqualPlain(
    parseWindowsTerminalDefaultShellPref(bomStrictJson, winEnvVars),
    { kind: "legacy_powershell" },
    "Server WT settings parser MUST strip UTF-8 BOM before strict JSON.parse",
  );
  assertDeepEqualPlain(
    parseWindowsTerminalDefaultShellPref(bomJsonc, winEnvVars),
    { kind: "legacy_powershell" },
    "Server WT settings parser MUST strip UTF-8 BOM before JSONC parse",
  );
  assert.ok(
    env.localDesktop.WIN_FAST_VERIFY_LAUNCH_SCRIPT.includes("0xFEFF"),
    "Client FpShell MUST strip leading UTF-8 BOM before parsing settings.json",
  );

  // 10. Real Windows live verification of FpShell (JSONC + UTF-8 BOM + profile name + omitted profiles.list) on Windows CI!
  if (process.platform === "win32") {
    const tmpR1Win = mkdtempSync(join(tmpdir(), "fp-r1-win-"));
    try {
      const fakeLa = join(tmpR1Win, "LocalAppData");
      const wtSettingsDir = join(fakeLa, "Packages", "Microsoft.WindowsTerminal_8wekyb3d8bbwe", "LocalState");
      mkdirSync(wtSettingsDir, { recursive: true });
      const psExe = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
      // Write WT JSONC settings with UTF-8 BOM + inline // comment, /* */ block comment, trailing comma, quoted URL, and defaultProfile by name!
      writeFileSync(join(wtSettingsDir, "settings.json"), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(jsoncWtSettings, "utf8")]));
      const fpShellMatch = /function FpShell\(\$la0,\$px0\)\{[^\n]+\}/.exec(env.localDesktop.WIN_FAST_VERIFY_LAUNCH_SCRIPT);
      assert.ok(fpShellMatch);
      const testPs = [
        "$ErrorActionPreference='Stop';",
        fpShellMatch[0],
        `$r1 = FpShell '${fakeLa.replaceAll("'", "''")}' '${psExe}';`,
        "Write-Output ('R1=' + $r1);",
      ].join("\n");
      const outR1 = execFileSync(psExe, ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(testPs, "utf16le").toString("base64")], {
        encoding: "utf8",
        timeout: 10_000,
      });
      assert.ok(
        outR1.includes(`R1=${psExe}`),
        `Client FpShell with UTF-8 BOM + JSONC inline/block comments & trailing commas MUST return legacy powershell.exe, got: ${outR1}`,
      );
    } finally {
      rmSync(tmpR1Win, { recursive: true, force: true });
    }
  }
});

test("Round 7 P1 fixes (server & Windows SSH epoch deadline): private startup status RPCs are idempotent & fail-closed, and Windows SSH direct/stdin paths enforce absolute $dlAt deadline before spawning", async () => {
  // 1. Server prepareTerminalStartup + pollTerminalStartup lifecycle (pending -> OK + idempotent retry + cleanup, ERR, symlink rejection, wrong-session rejection)
  const tmpSvc = mkdtempSync(join(tmpdir(), "fp-r7-term-status-"));
  const wsDir = join(tmpSvc, "ws");
  const dataDir = join(tmpSvc, "data");
  mkdirSync(wsDir, { recursive: true });
  const svc = new FilePortService({
    dataDir,
    resolveWorkspaceDirectory: async () => wsDir,
  });
  try {
    await svc.init();
    const { session: sess1 } = await svc.roots.openSession("wks-r7-1", wsDir);
    const { session: sess2 } = await svc.roots.openSession("wks-r7-2", wsDir);

    // a) Pending -> partial write without newline stays pending -> complete OK\n resolves & unlinks file & remains idempotent until cleanup!
    const prepOk = await svc.prepareTerminalStartup(sess1.sessionId);
    assertDeepEqualPlain(await svc.pollTerminalStartup(sess1.sessionId, prepOk.token), { status: "pending" });
    writeFileSync(prepOk.statusPath, "OK", "utf8");
    assertDeepEqualPlain(await svc.pollTerminalStartup(sess1.sessionId, prepOk.token), { status: "pending" });
    writeFileSync(prepOk.statusPath, "OK\n", "utf8");
    assertDeepEqualPlain(await svc.pollTerminalStartup(sess1.sessionId, prepOk.token), { status: "ok" });
    assert.equal(existsSync(prepOk.statusPath), false, "Status file MUST be unlinked immediately once read");
    assertDeepEqualPlain(
      await svc.pollTerminalStartup(sess1.sessionId, prepOk.token),
      { status: "ok" },
      "Repeated poll before cleanup MUST remain idempotent across slow RPC retries",
    );
    // Cross-session access MUST be rejected!
    const wrongSess = await svc.pollTerminalStartup(sess2.sessionId, prepOk.token);
    assert.equal(wrongSess.status, "error");
    // Explicit cleanup frees the token!
    await svc.pollTerminalStartup(sess1.sessionId, prepOk.token, true);
    assert.equal((await svc.pollTerminalStartup(sess1.sessionId, prepOk.token)).status, "error");

    // b) Error response surfaces trimmed error detail and unlinks status file
    const prepErr = await svc.prepareTerminalStartup(sess1.sessionId);
    writeFileSync(prepErr.statusPath, "ERR:Cannot change directory: /nope\n", "utf8");
    assertDeepEqualPlain(await svc.pollTerminalStartup(sess1.sessionId, prepErr.token), {
      status: "error",
      error: "Cannot change directory: /nope",
    });
    assert.equal(existsSync(prepErr.statusPath), false);
    await svc.pollTerminalStartup(sess1.sessionId, prepErr.token, true);

    // c) Symlink planted at statusPath MUST be rejected and unlinked (POSIX)
    if (process.platform !== "win32") {
      const prepSym = await svc.prepareTerminalStartup(sess1.sessionId);
      const decoy = join(tmpSvc, "decoy.txt");
      writeFileSync(decoy, "OK\n", "utf8");
      symlinkSync(decoy, prepSym.statusPath);
      const symRes = await svc.pollTerminalStartup(sess1.sessionId, prepSym.token);
      assert.equal(symRes.status, "error");
      assert.match(symRes.error ?? "", /unsafe/i);
      assert.equal(existsSync(prepSym.statusPath), false);
      await svc.pollTerminalStartup(sess1.sessionId, prepSym.token, true);
    }

    // d) R8 P2 #2: Cancelled startup retains tombstone so late shell writes are swept on dispose / restart!
    const prepCancel = await svc.prepareTerminalStartup(sess1.sessionId);
    await svc.pollTerminalStartup(sess1.sessionId, prepCancel.token, true);
    assert.equal((await svc.pollTerminalStartup(sess1.sessionId, prepCancel.token)).status, "error");
    // Simulate late shell write arriving AFTER cleanup before kill landed:
    writeFileSync(prepCancel.statusPath, "OK\n", "utf8");
    assert.equal(existsSync(prepCancel.statusPath), true);

    // e) R8 P2 #3: Token cap (64) MUST reject excess concurrent prepares WITHOUT evicting active launches!
    const settledBatch = await Promise.allSettled(
      Array.from({ length: 70 }, () => svc.prepareTerminalStartup(sess1.sessionId)),
    );
    const activeBatch = settledBatch
      .filter((r): r is PromiseFulfilledResult<{ token: string; statusPath: string }> => r.status === "fulfilled")
      .map((r) => r.value);
    const rejectedCount = settledBatch.filter((r) => r.status === "rejected").length;
    assert.equal(activeBatch.length, 64, "Concurrent prepares MUST cap strictly at 64 active tokens");
    assert.equal(rejectedCount, 6, "Excess concurrent prepares above 64 MUST reject cleanly");
    await assert.rejects(() => svc.prepareTerminalStartup(sess1.sessionId), /Too many concurrent/i);
    // The very first active token MUST still be alive (never evicted by later prepares)!
    writeFileSync(activeBatch[0].statusPath, "OK\n", "utf8");
    assertDeepEqualPlain(await svc.pollTerminalStartup(sess1.sessionId, activeBatch[0].token), { status: "ok" });
    for (const item of activeBatch) {
      await svc.pollTerminalStartup(sess1.sessionId, item.token, true);
    }

    // Dispose MUST unlink late-written cancelled status file!
    await svc.dispose();
    assert.equal(existsSync(prepCancel.statusPath), false, "Late-written cancelled status file MUST be swept on dispose");

    // Restart sweep (R9 P2 #4 + R11 P2 #3 & #4):
    // - Stale *.txt files (> 60s old) MUST be swept on init()
    // - Fresh files belonging to another concurrent live worker MUST be preserved untouched
    // - Future-dated (+30d) files MUST NOT overflow Node's 32-bit timer cap or spin (bounded by untrackedStatusFirstSeen!)
    const stalePath = join(dataDir, "term-status", "stale-from-crash.txt");
    const freshLiveWorkerPath = join(dataDir, "term-status", "live-other-worker.txt");
    const futureDatedPath = join(dataDir, "term-status", "future-mtime.txt");
    writeFileSync(stalePath, "OK\n", "utf8");
    const oldTime = new Date(Date.now() - 120_000);
    utimesSync(stalePath, oldTime, oldTime);
    writeFileSync(freshLiveWorkerPath, "OK\n", "utf8");
    writeFileSync(futureDatedPath, "OK\n", "utf8");
    const futureTime = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
    utimesSync(futureDatedPath, futureTime, futureTime);
    const svcRestart = new FilePortService({
      dataDir,
      resolveWorkspaceDirectory: async () => wsDir,
    });
    try {
      await svcRestart.init();
      assert.equal(existsSync(stalePath), false, "Stale (>60s) term-status files MUST be swept on service init()");
      assert.equal(
        existsSync(freshLiveWorkerPath),
        true,
        "Fresh term-status files belonging to another live worker MUST NOT be deleted during init()",
      );
      assert.equal(
        existsSync(futureDatedPath),
        true,
        "Future-dated status file is tracked via observed age without overflowing setTimeout",
      );
    } finally {
      await svcRestart.dispose();
    }
  } finally {
    await svc.dispose();
    rmSync(tmpSvc, { recursive: true, force: true });
  }

  // R9/R10/R11/R12 source invariants: full owner-SID check, synchronous cancel mutation, observed-age sweep cap, persistent post-init horizon, and shared hardware QPC tick child deadline!
  const svcSrc = readFileSync(join(repoRoot, "server", "service.ts"), "utf8");
  assert.ok(
    svcSrc.includes("ensurePrivateDir(statusDir, false)") &&
      svcSrc.includes("entry.expiresAtMs = Date.now() + TERM_STARTUP_CANCEL_SWEEP_MS;") &&
      svcSrc.includes("untrackedStatusFirstSeen") &&
      svcSrc.includes("postInitSweepAtMs") &&
      svcSrc.includes("sweepStaleTermStatusFiles(true)") &&
      svcSrc.indexOf("entry.cleaned = true;") < svcSrc.indexOf("await unlink(statusPath).catch"),
    "Server term-status MUST verify child owner SID, bound future-dated sweeps via observed age, keep persistent post-init horizon, and update tombstone synchronously before unlink",
  );
  const srvLaunchSrc = readFileSync(join(repoRoot, "server", "desktop", "launch.ts"), "utf8");
  assert.ok(
    srvLaunchSrc.includes("[Diagnostics.Stopwatch]::GetTimestamp()") &&
      srvLaunchSrc.includes("([Diagnostics.Stopwatch]::GetTimestamp()+$qRes) -ge $je"),
    "Server Windows Terminal SSH child MUST enforce shared hardware QPC deadline tick $je before calling Process::Start",
  );

  // 2. R7/R8/R9/R10/R11/R12 Windows SSH monotonic deadline & READY->DL+RM->GO handshake + shared QPC child deadline:
  //    - Pure monotonic Stopwatch (`$dlSw` + `$readySw` + shared hardware QPC `$endTick`/`$je` across parent & child!)
  //    - Deflated outer stdin script (~11.5K) eliminates 6.6 KB `S+` PTY streaming (1 single ~200B PTY write on short launches!)
  const env = await loadZeroInstallBundle({});
  const directShort = env.localDesktop.buildWindowsSshLaunchCommand(["ssh", "dev@box"], "wt", 24_000, 4_000, false);
  assert.equal(directShort.mode, "direct");
  assert.ok(
    directShort.script.includes("$dlSw = [Diagnostics.Stopwatch]::StartNew();") &&
      directShort.script.includes("function FpRem") &&
      directShort.script.includes("FpBlk 'LAUNCH_TIMEOUT'") &&
      directShort.script.includes("([Diagnostics.Stopwatch]::GetTimestamp()+$qRes) -ge $je") &&
      !directShort.script.includes("ToUnixTimeMilliseconds"),
    "Windows SSH launcher & WT child MUST enforce shared hardware QPC deadline tick $je before spawning SSH",
  );
  // Live mode (`dynamicStdinDeadline = true`) ALWAYS forces compact deflated stdin READY -> DL+RM -> GO with ZERO `S+` lines!
  const liveShortStdin = env.localDesktop.buildWindowsSshLaunchCommand(["ssh", "dev@box"], "wt", 24_000, 4_000, true);
  assert.equal(liveShortStdin.mode, "stdin");
  assert.ok(liveShortStdin.cmdLength <= 14_000, `Deflated stdin outer command MUST stay compact (<=14K), got ${liveShortStdin.cmdLength}`);
  assert.equal(liveShortStdin.stdinInput.includes("S+"), false, "Deflated stdin launcher MUST NOT stream 6.6KB S+ over PTY");
  assert.ok(liveShortStdin.stdinInput.includes("\nDL=__DYNAMIC_DL__\nGO\n"));
  assert.ok(liveShortStdin.script.includes("$readySw=[Diagnostics.Stopwatch]::StartNew();Write-Output '===FP_LAUNCH_READY===';"));
  assert.equal(liveShortStdin.script.includes("===FP_NOW="), false);

  const localDesktopSrc = readFileSync(join(repoRoot, "client", "local-desktop.ts"), "utf8");
  assert.ok(
    localDesktopSrc.includes('if (code === "LAUNCH_TIMEOUT")') &&
      localDesktopSrc.includes("function monotonicNowMs()") &&
      localDesktopSrc.includes("const deadline = monotonicNowMs() + PREFIX_PROBE_TIMEOUT_MS;") &&
      localDesktopSrc.includes("MAX_SAFE_TIMER_MS") &&
      !localDesktopSrc.includes("clockOffsetMs") &&
      !localDesktopSrc.includes("===FP_NOW="),
    "Client Windows SSH & AutoMap MUST both use monotonicNowMs() with safe timer clamping and zero wall-clock offset state",
  );

  // End-to-end test: remote Windows desktop with `# ===FP_NOW=1===` in .ssh/config + delayed READY capture
  // sends ONE single compact PTY write (`A+` + `DL=` + `RM=` + `GO`, ZERO `S+`)!
  let capturedSshStdin = "";
  let sshWriteCount = 0;
  const monoWinEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_mono",
          label: "RemoteWinMono",
          connections: [{ id: "rel-win", type: "relay", url: "https://relay.example.test" }],
        },
        {
          serverId: "srv_dev_rem",
          label: "DevBox",
          connections: [{ id: "ssh-dev", type: "remoteSsh", host: "alice@devbox.internal", daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_mono",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_mono", label: "RemoteWinMono" },
              hosts: [{ serverId: "srv_dev_rem", label: "DevBox" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_win_mono", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Users\\alice" }],
            }),
            create: async () => ({ id: "wks_win_mono", directory: "C:\\Users\\alice" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                const probeLines = [
                  "WIN32",
                  "HOME=C:\\Users\\alice",
                  "GUI=1",
                  "===FP_SMB===",
                  "===FP_NET===",
                  "===FP_VOL_OK=1===",
                  "===FP_VOL===",
                  "C:\\",
                  "===FP_SSH===",
                  "# ===FP_NOW=1===",
                  "Host dev-alias",
                  "  HostName devbox.internal",
                  "  User alice",
                  "===FP_END===",
                ];
                return {
                  id: "probe-win-mono",
                  capture: async () => ({ lines: probeLines, totalLines: probeLines.length }),
                  kill: async () => {},
                };
              }
              let sshDone = false;
              let polls = 0;
              return {
                id: "launch-win-mono",
                write: async (chunk: string) => {
                  sshWriteCount += 1;
                  capturedSshStdin += chunk;
                  if (/(?:^|\r?\n)GO(?:\r?\n|$)/.test(capturedSshStdin)) sshDone = true;
                },
                capture: async () => {
                  polls += 1;
                  if (sshDone) {
                    return { lines: ["===FP_LAUNCH_TERM=WT===", "===FP_LAUNCH_OK==="], totalLines: 2 };
                  }
                  // Simulate delayed READY delivery over relay on first poll
                  return { lines: polls >= 2 ? ["===FP_LAUNCH_READY==="] : [], totalLines: polls >= 2 ? 1 : 0 };
                },
                kill: async () => {},
              };
            },
          },
        },
      ],
    ]),
  });
  const monoTarget = await monoWinEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_dev_rem",
    preferredDesktopHostId: "srv_win_mono",
    hosts: [
      { serverId: "srv_win_mono", label: "RemoteWinMono", status: "online" },
      { serverId: "srv_dev_rem", label: "DevBox", status: "online" },
    ],
  });
  assert.equal(monoTarget.kind, "remote_bridge");
  if (monoTarget.kind !== "remote_bridge") throw new Error("unreachable");
  const monoRes = await monoTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_dev_rem",
    remoteHostName: "DevBox",
    remotePath: "/srv/repo/src/index.ts",
    remoteParentDir: "/srv/repo/src",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@devbox.internal",
    targetKind: "file",
    action: "open-ssh-terminal",
  });
  assert.equal(monoRes.status, "launched");
  assert.equal(sshWriteCount, 1, "Short Windows SSH launch MUST stream in 1 single compact PTY write");
  assert.ok(capturedSshStdin.length < 512, `Short Windows SSH stdin MUST be <512B (no S+ payload), got ${capturedSshStdin.length}B`);
  const dlRmMatch = /(?:^|\r?\n)DL=(\d+)\r?\nRM=(\d+)\r?\nGO\r?\n/.exec(capturedSshStdin);
  assert.ok(dlRmMatch, `Live Windows SSH MUST send monotonic DL+RM+GO after READY, got: ${capturedSshStdin}`);
  const sentDl = Number(dlRmMatch[1]);
  const sentRm = Number(dlRmMatch[2]);
  assert.ok(sentDl >= 1_500 && sentDl <= 5_500, `Expected monotonic DL in [1500, 5500], got ${sentDl}`);
  assert.ok(sentRm >= 1_500 && sentRm <= 10_000, `Expected monotonic RM in [1500, 10000], got ${sentRm}`);
  assert.equal(capturedSshStdin.includes("AT="), false, "Live Windows SSH MUST NOT emit wall-clock AT= records");

  // Live Windows CI check: late-delivered GO whose RM budget (from READY) is exhausted aborts cleanly with LAUNCH_TIMEOUT
  // even when DL=2500 is fresh (proving R10 P1 #1 cannot spawn SSH after browser timeout)!
  if (process.platform === "win32") {
    const lateGoCmd = env.localDesktop.buildWindowsSshLaunchCommand(["ssh", "dev@box"], "wt", 24_000, 4_000, true);
    assert.equal(lateGoCmd.mode, "stdin");
    const lateGoStdin = lateGoCmd.stdinInput.replace("DL=__DYNAMIC_DL__", "DL=2500\nRM=400");
    const outTimeout = execFileSync(
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      lateGoCmd.args,
      { encoding: "utf8", input: lateGoStdin, timeout: 10_000 },
    );
    assert.ok(
      outTimeout.includes("===FP_LAUNCH_BLOCKED=LAUNCH_TIMEOUT==="),
      `Late GO whose RM budget from READY is exhausted MUST abort with LAUNCH_TIMEOUT even when DL=2500, got: ${outTimeout}`,
    );
  }
});
