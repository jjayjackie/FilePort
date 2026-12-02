import { build } from "esbuild";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import * as zodMod from "zod";
import type { RegisteredDesktopHostBridge } from "../../client/web";
import { MountMappingStore } from "../../server/desktop/mappings";
import { mappingRemove, mappingSave } from "../../shared/contracts";
import { areRemotePrefixesEqual, MAX_REPLACE_MAPPING_IDS } from "../../shared/frames";
import type { HostCapabilities, MountMapping } from "../../shared/schemas";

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

function makeDeferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

function makeCaps(os: "darwin" | "win32" | "linux", hostname: string): HostCapabilities {
  return {
    hostInstanceId: "a".repeat(64),
    os,
    pathFlavor: os === "win32" ? "win32" : "posix",
    hostname,
    homePath: os === "win32" ? "C:\\Users\\alice" : "/Users/alice",
    allowWiderRootGrants: true,
    supportsNativeDesktopOpen: true,
    desktopOpenUnavailableReason: null,
    availableTerminals: os === "win32" ? ["wt"] : ["Terminal"],
    fileManagerLabel: os === "win32" ? "explorer" : "finder",
  };
}

function extractVerifyReq(opts: { command?: string; args?: string[] }): {
  phase: "primary" | "batch" | "snapshot" | "path" | "stdin" | "stdin_batch";
  isBatch: boolean;
  target: string;
  prefix: string;
  mountpoint: string;
  checkMount?: boolean;
  extras: string[];
} | null {
  const args = opts.args ?? [];
  if (opts.command === "/bin/sh" && args.length >= 6 && args[2] === "fp") {
    return {
      phase: "primary",
      isBatch: false,
      target: args[3] ?? "",
      prefix: args[4] ?? "",
      mountpoint: args[5] ?? "",
      extras: args.slice(6),
    };
  }
  if (opts.command === "/bin/sh" && args.length >= 3 && args[2] === "fp-batch") {
    return {
      phase: "batch",
      isBatch: true,
      target: "",
      prefix: "",
      mountpoint: "",
      extras: args.slice(3),
    };
  }
  const encIdx = args.indexOf("-EncodedCommand");
  if (encIdx >= 0 && typeof args[encIdx + 1] === "string") {
    const script = Buffer.from(args[encIdx + 1], "base64").toString("utf16le");
    if (script.includes("===FP_VERIFY_READY===")) {
      const isBatch = script.includes("===FP_VERIFY_BATCH_OK===");
      return {
        phase: isBatch ? "stdin_batch" : "stdin",
        isBatch,
        target: "",
        prefix: "",
        mountpoint: "",
        extras: [],
      };
    }
    if (script.includes("===FP_VERIFY_SNAP_OK===")) {
      return { phase: "snapshot", isBatch: false, target: "", prefix: "", mountpoint: "", extras: [] };
    }
    const m = /FromBase64String\('([A-Za-z0-9+/=]+)'\)/.exec(script);
    if (m) {
      const parsed = JSON.parse(Buffer.from(m[1], "base64").toString("utf8")) as {
        t?: string;
        p?: string;
        m?: string;
        cm?: boolean;
        e?: string[];
      };
      if (script.includes("===FP_VERIFY_PATH_OK===")) {
        return {
          phase: "path",
          isBatch: false,
          target: parsed.p ?? "",
          prefix: "",
          mountpoint: "",
          checkMount: Boolean(parsed.cm),
          extras: [],
        };
      }
      const isBatch = script.includes("===FP_VERIFY_BATCH_OK===");
      return {
        phase: isBatch ? "batch" : "primary",
        isBatch,
        target: parsed.t ?? "",
        prefix: parsed.p ?? "",
        mountpoint: parsed.m ?? "",
        extras: Array.isArray(parsed.e) ? parsed.e : [],
      };
    }
  }
  return null;
}

const verifiedLaunchStdinByOpts = new WeakMap<object, string>();

function parseWindowsLaunchStdinReq(buf: string): {
  mode: "win-stdin";
  osKind: string;
  action: string;
  isDirectory: boolean;
  lexicalTarget: string;
  expectedCanonicalTarget: string;
  lexicalPrefix: string;
  expectedCanonicalPrefix: string;
  lexicalMountpoint: string;
  expectedCanonicalMountpoint: string;
  expectedKernelMountpoint: string;
  expectedGvfsUri: string;
  expectedLiveInstanceId: string;
  expectedMountSource: string;
  expectedMountFsType: string;
  expectedTargetDev: string;
  expectedTargetVolSerial: number;
  expectedTargetVolGuid: string;
} {
  const b64: Record<string, string> = {};
  let act = "";
  let isDirectory = false;
  let ev = 0;
  for (const raw of buf.replace(/\r\n/g, "\n").split("\n")) {
    const ln = raw.trim();
    if (ln.startsWith("ACT=")) act = ln.slice(4);
    else if (ln === "DIR=1") isDirectory = true;
    else if (ln.startsWith("EV=")) ev = Number.parseInt(ln.slice(3), 10) || 0;
    else if (ln.length > 3 && ln[2] === "+") {
      const k = ln.slice(0, 2);
      b64[k] = (b64[k] ?? "") + ln.slice(3);
    }
  }
  const dec = (k: string) => (b64[k] ? Buffer.from(b64[k], "base64").toString("utf8") : "");
  return {
    mode: "win-stdin",
    osKind: "win32",
    action: act,
    isDirectory,
    lexicalTarget: dec("LT"),
    expectedCanonicalTarget: dec("ET"),
    lexicalPrefix: dec("LP"),
    expectedCanonicalPrefix: dec("EP"),
    lexicalMountpoint: dec("LM"),
    expectedCanonicalMountpoint: dec("EM"),
    expectedKernelMountpoint: "",
    expectedGvfsUri: "",
    expectedLiveInstanceId: "",
    expectedMountSource: dec("ES"),
    expectedMountFsType: "",
    expectedTargetDev: "",
    expectedTargetVolSerial: ev,
    expectedTargetVolGuid: dec("EG"),
  };
}

function extractVerifiedLaunchReq(opts: { command?: string; args?: string[] }): {
  mode: "posix" | "win-inline" | "win-stdin";
  osKind: string;
  action: string;
  isDirectory: boolean;
  lexicalTarget: string;
  expectedCanonicalTarget: string;
  lexicalPrefix: string;
  expectedCanonicalPrefix: string;
  lexicalMountpoint: string;
  expectedCanonicalMountpoint: string;
  expectedKernelMountpoint: string;
  expectedGvfsUri: string;
  expectedLiveInstanceId: string;
  expectedMountSource: string;
  expectedMountFsType: string;
  expectedTargetDev: string;
  expectedTargetVolSerial: number;
  expectedTargetVolGuid: string;
} | null {
  const args = opts.args ?? [];
  if (opts.command === "/bin/sh" && args.length >= 13 && args[2] === "fp-launch") {
    return {
      mode: "posix",
      osKind: args[3] ?? "",
      action: args[4] ?? "",
      isDirectory: args[5] === "1",
      lexicalTarget: args[7] ?? "",
      expectedCanonicalTarget: args[8] ?? "",
      lexicalPrefix: args[9] ?? "",
      expectedCanonicalPrefix: args[10] ?? "",
      lexicalMountpoint: args[11] ?? "",
      expectedCanonicalMountpoint: args[12] ?? "",
      expectedLiveInstanceId: args[13] ?? "",
      expectedMountSource: args[14] ?? "",
      expectedMountFsType: args[15] ?? "",
      expectedTargetDev: args[16] ?? "",
      expectedKernelMountpoint: args[17] ?? "",
      expectedGvfsUri: args[18] ?? "",
      expectedTargetVolSerial: 0,
      expectedTargetVolGuid: "",
    };
  }
  const encIdx = args.indexOf("-EncodedCommand");
  if (encIdx >= 0 && typeof args[encIdx + 1] === "string") {
    const script = Buffer.from(args[encIdx + 1], "base64").toString("utf16le");
    if (script.includes("===FP_LAUNCH_READY===")) {
      const stdinBuf = verifiedLaunchStdinByOpts.get(opts);
      if (stdinBuf !== undefined) {
        return parseWindowsLaunchStdinReq(stdinBuf);
      }
      return {
        mode: "win-stdin",
        osKind: "win32",
        action: "",
        isDirectory: false,
        lexicalTarget: "",
        expectedCanonicalTarget: "",
        lexicalPrefix: "",
        expectedCanonicalPrefix: "",
        lexicalMountpoint: "",
        expectedCanonicalMountpoint: "",
        expectedKernelMountpoint: "",
        expectedGvfsUri: "",
        expectedLiveInstanceId: "",
        expectedMountSource: "",
        expectedMountFsType: "",
        expectedTargetDev: "",
        expectedTargetVolSerial: 0,
        expectedTargetVolGuid: "",
      };
    }
    if (!script.includes("===FP_LAUNCH_OK===")) return null;
    const m = /FromBase64String\('([A-Za-z0-9+/=]+)'\)/.exec(script);
    if (!m) return null;
    const parsed = JSON.parse(Buffer.from(m[1], "base64").toString("utf8")) as {
      lt?: string;
      et?: string;
      lp?: string;
      ep?: string;
      lm?: string;
      em?: string;
      ev?: number;
      eg?: string;
      es?: string;
      act?: string;
      dir?: boolean;
    };
    return {
      mode: "win-inline",
      osKind: "win32",
      action: parsed.act ?? "",
      isDirectory: Boolean(parsed.dir),
      lexicalTarget: parsed.lt ?? "",
      expectedCanonicalTarget: parsed.et ?? "",
      lexicalPrefix: parsed.lp ?? "",
      expectedCanonicalPrefix: parsed.ep ?? "",
      lexicalMountpoint: parsed.lm ?? "",
      expectedCanonicalMountpoint: parsed.em ?? "",
      expectedKernelMountpoint: "",
      expectedGvfsUri: "",
      expectedLiveInstanceId: "",
      expectedMountSource: parsed.es ?? "",
      expectedMountFsType: "",
      expectedTargetDev: "",
      expectedTargetVolSerial: typeof parsed.ev === "number" ? parsed.ev : 0,
      expectedTargetVolGuid: parsed.eg ?? "",
    };
  }
  return null;
}

function isVerifiedLaunchTerminal(opts: { name?: string; command?: string; args?: string[] }): boolean {
  if (opts.name === "FilePort SSH") return true;
  return (
    (opts.name === "FilePort Reveal" || opts.name === "FilePort Open" || opts.name === "FilePort Terminal") &&
    extractVerifiedLaunchReq(opts) !== null
  );
}

function makeVerifiedLaunchTerminalHandle(
  opts: { name?: string; command?: string; args?: string[] },
  id: string,
) {
  const req = extractVerifiedLaunchReq(opts);
  if (req?.mode === "win-stdin") {
    let stdinBuf = "";
    let done = false;
    return {
      id,
      write: async (chunk: string) => {
        stdinBuf += chunk;
        if (/(?:^|\r?\n)GO(?:\r?\n|$)/.test(stdinBuf)) {
          done = true;
          verifiedLaunchStdinByOpts.set(opts, stdinBuf);
        }
      },
      capture: async () => ({
        lines: done ? ["===FP_LAUNCH_OK==="] : ["===FP_LAUNCH_READY==="],
        totalLines: 1,
      }),
      kill: async () => {},
    };
  }
  return {
    id,
    capture: async () => ({ lines: isVerifiedLaunchTerminal(opts) ? ["===FP_LAUNCH_OK==="] : [], totalLines: 1 }),
    kill: async () => {},
  };
}

function extractProbeSectionLocal(text: string, marker: string, nextMarkers: string[]): string {
  const s = text.indexOf(marker);
  if (s < 0) return "";
  const bodyStart = s + marker.length;
  let bodyEnd = text.length;
  for (const next of nextMarkers) {
    const idx = text.indexOf(next, bodyStart);
    if (idx >= 0 && idx < bodyEnd) bodyEnd = idx;
  }
  return text.slice(bodyStart, bodyEnd).trim();
}

function buildVerifySnapshotTokensLocal(
  opts: { command?: string; args?: string[] },
  probeLines?: readonly string[],
): string[] {
  const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
  if (probeLines && probeLines.length > 0) {
    const norm = probeLines.join("\n").replace(/\r\n/g, "\n");
    if (/^\s*WIN32\b/m.test(norm)) {
      const ms = extractProbeSectionLocal(norm, "===FP_SMB===", ["===FP_NET===", "===FP_VOL_OK=", "===FP_VOL===", "===FP_SSH===", "===FP_END==="]);
      const mn = extractProbeSectionLocal(norm, "===FP_NET===", ["===FP_VOL_OK=", "===FP_VOL===", "===FP_SSH===", "===FP_END==="]);
      const mv = extractProbeSectionLocal(norm, "===FP_VOL===", ["===FP_SSH===", "===FP_END==="]);
      const mvOk = norm.includes("===FP_VOL_OK=0===") ? "0" : "1";
      return ["MO=win32", `MS=${b64(ms || "[]")}`, `MN=${b64(mn)}`, `MVOK=${mvOk}`, `MV=${b64(mv)}`];
    }
    const mtOk = norm.includes("===FP_MNT_OK=0===") ? "0" : "1";
    if (/^\s*linux\b/im.test(norm)) {
      const mt = extractProbeSectionLocal(norm, "===FP_MNT===", ["===FP_GIO===", "===FP_GVFS===", "===FP_SSH===", "===FP_END==="]);
      const mg = extractProbeSectionLocal(norm, "===FP_GIO===", ["===FP_GVFS===", "===FP_SSH===", "===FP_END==="]);
      const mv = extractProbeSectionLocal(norm, "===FP_GVFS===", ["===FP_SSH===", "===FP_END==="]);
      return ["MO=linux", `MTOK=${mtOk}`, `MT=${b64(mt)}`, `MG=${b64(mg)}`, `MV=${b64(mv)}`];
    }
    const mt = extractProbeSectionLocal(norm, "===FP_MNT===", ["===FP_GIO===", "===FP_GVFS===", "===FP_SSH===", "===FP_END==="]);
    return ["MO=darwin", `MTOK=${mtOk}`, `MT=${b64(mt)}`];
  }
  if (opts.command === "/bin/sh") {
    return ["MO=darwin", "MTOK=1", `MT=${b64("")}`];
  }
  return ["MO=win32", `MS=${b64("[]")}`, `MN=${b64("")}`, "MVOK=1", `MV=${b64("")}`];
}

function makeVerifyLines(
  opts: { command?: string; args?: string[] },
  resolver: (p: string) => string | null = (p) => p,
  symlinkedMountpoints: ReadonlySet<string> = new Set(),
  probeLines?: readonly string[],
  unresolvedAncestors?: ReadonlyMap<string, string>,
): string[] {
  const req = extractVerifyReq(opts);
  if (!req) return ["===FP_PATH_MISSING==="];
  const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
  const appendExtraTokens = (parts: string[]) => {
    for (const mp of req.extras) {
      if (symlinkedMountpoints.has(mp)) {
        parts.push(`X=${b64(mp)}`);
        continue;
      }
      const rmp = resolver(mp);
      if (rmp) {
        parts.push(`E=${b64(mp)}:${b64(rmp)}`);
      } else {
        const anc = unresolvedAncestors?.get(mp) ?? "";
        parts.push(`U=${b64(mp)}:${b64(anc)}`);
      }
    }
  };
  if (req.phase === "snapshot") {
    const snapParts = buildVerifySnapshotTokensLocal(opts, probeLines);
    return [`===FP_VERIFY_SNAP_OK===${snapParts.join("|")}===FP_VERIFY_SNAP_END===`];
  }
  if (req.phase === "path") {
    if (req.checkMount && symlinkedMountpoints.has(req.target)) {
      return ["===FP_MOUNT_SYMLINK==="];
    }
    const r = resolver(req.target);
    if (!r) return ["===FP_PATH_MISSING==="];
    return [`===FP_VERIFY_PATH_OK===R=${b64(r)}===FP_VERIFY_PATH_END===`];
  }
  if (req.isBatch) {
    const batchParts: string[] = [];
    appendExtraTokens(batchParts);
    return [`===FP_VERIFY_BATCH_OK===${batchParts.join("|")}===FP_VERIFY_BATCH_END===`];
  }
  if (req.mountpoint && symlinkedMountpoints.has(req.mountpoint)) {
    return ["===FP_MOUNT_SYMLINK==="];
  }
  const rt = resolver(req.target);
  const rp = resolver(req.prefix);
  if (!rt || !rp) return ["===FP_PATH_MISSING==="];
  const rm = req.mountpoint ? resolver(req.mountpoint) : "";
  if (req.mountpoint && !rm) return ["===FP_PATH_MISSING==="];
  const parts = [`T=${b64(rt)}`, `P=${b64(rp)}`, `M=${b64(rm ?? "")}`, ...buildVerifySnapshotTokensLocal(opts, probeLines)];
  appendExtraTokens(parts);
  return [`===FP_VERIFY_OK===${parts.join("|")}===FP_VERIFY_END===`];
}

async function loadZeroInstallBundle(options: {
  paseoClients?: Map<string, unknown>;
  initialLocalStorage?: Record<string, string>;
  navigatorMock?: unknown;
  paseoDesktopMock?: unknown;
  shouldFailStorageRead?: (key: string) => boolean;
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
    ...(options.paseoDesktopMock ? { paseoDesktop: options.paseoDesktopMock } : {}),
    localStorage: {
      get length() {
        return storageMap.size;
      },
      key: (idx: number) => [...storageMap.keys()][idx] ?? null,
      getItem: (k: string) => {
        if (options.shouldFailStorageRead?.(k)) {
          throw new Error(`Simulated unreadable storage key: ${k}`);
        }
        return storageMap.get(k) ?? null;
      },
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
      if (spec === "react" || spec === "react/jsx-runtime") {
        return {
          useSyncExternalStore: () => [],
          useCallback: (fn: unknown) => fn,
          useEffect: () => {},
          useMemo: (fn: () => unknown) => fn(),
          useRef: (v: unknown) => ({ current: v }),
          useState: (v: unknown) => [v, () => {}],
          jsx: () => null,
          jsxs: () => null,
          Fragment: null,
        };
      }
      if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client") {
        return {
          defineRpc: (d: unknown) => d,
          defineSettings: (d: unknown) => d,
          defineTranslations: (d: unknown) => d,
          getPaseoClient: (serverId: string) => {
            const client = options.paseoClients?.get(serverId);
            if (!client) throw new Error(`Unknown host: ${serverId}`);
            return client;
          },
        };
      }
      if (spec === "zod") return zodMod;
      throw new Error(`Unexpected require: ${spec}`);
    };
    sandbox.module = mod;
    sandbox.exports = mod.exports;
    sandbox.require = req;
    vm.runInNewContext(code, sandbox, { filename });
    return mod.exports;
  };
  const web = evalMod(webBuild.outputFiles[0].text, "web.cjs") as typeof import("../../client/web");
  const localDesktop = evalMod(
    localDesktopBuild.outputFiles[0].text,
    "local-desktop.cjs",
  ) as typeof import("../../client/local-desktop");
  return { web, localDesktop, storageMap, sandbox };
}

test("Round 7 #1: queued zero-install refresh rechecks locality before client acquisition, terminal creation, and state commit", async () => {
  const firstRefreshStarted = makeDeferred();
  const firstRefreshRelease = makeDeferred();
  let getClientCalls = 0;
  let probeTerminalCalls = 0;
  let blockNextProbe = false;

  const baseClients = new Map<string, unknown>([
    [
      "srv_win_r7q",
      {
        hosts: {
          list: async () => ({
            self: { serverId: "srv_win_r7q", label: "Win R7Q" },
            hosts: [{ serverId: "srv_imac_r7q", label: "iMac R7Q", targetDescription: "ssh://victel@192.168.137.12:22" }],
          }),
        },
        workspaces: {
          list: async () => ({
            entries: [{ id: "wks_r7q", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
          }),
          create: async () => ({ id: "wks_r7q", directory: "C:\\Windows" }),
        },
        terminals: {
          create: async (opts: { name?: string }) => {
            if (opts.name === "FilePort Probe") {
              probeTerminalCalls += 1;
              if (blockNextProbe) {
                blockNextProbe = false;
                firstRefreshStarted.resolve();
                await firstRefreshRelease.promise;
              }
              return {
                id: `probe-r7q-${probeTerminalCalls}`,
                capture: async () => ({
                  lines: [
                    "WIN32",
                    "HOME=C:\\Users\\victel",
                    "GUI=1",
                    "===FP_SMB===",
                    '[{"LocalPath":"Z:","RemotePath":"\\\\\\\\192.168.137.12\\\\victel","Status":"OK"}]',
                    "===FP_NET===",
                    "===FP_VOL_OK=1===",
                    "===FP_VOL===",
                    "===FP_SSH===",
                    "===FP_END===",
                  ],
                  totalLines: 8,
                }),
                kill: async () => {},
              };
            }
            return { id: "other", capture: async () => ({ lines: [], totalLines: 0 }), kill: async () => {} };
          },
        },
      },
    ],
  ]);

  const env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_r7q",
          label: "Win R7Q",
          connections: [{ id: "pipe-r7q", type: "directPipe", path: "\\\\.\\pipe\\paseo-r7q" }],
        },
        {
          serverId: "srv_imac_r7q",
          label: "iMac R7Q",
          connections: [{ id: "ssh-r7q", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Proxy(baseClients, {
      get(target, prop, receiver) {
        if (prop === "get") {
          return (id: string) => {
            if (id === "srv_win_r7q") getClientCalls += 1;
            return target.get(id);
          };
        }
        return Reflect.get(target, prop, receiver);
      },
    }) as Map<string, unknown>,
  });

  const resolved = await env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_r7q",
    hosts: [
      { serverId: "srv_win_r7q", label: "Win R7Q", status: "online" },
      { serverId: "srv_imac_r7q", label: "iMac R7Q", status: "online" },
    ],
  });
  assert.equal(resolved.kind, "remote_bridge");
  if (resolved.kind !== "remote_bridge") throw new Error("unreachable");

  // Hold the per-daemon queue with an active discoverMounts(true) refresh, then queue a second mount scan + desktop action + stale clipboard read
  let fakeNow = Date.now();
  const sandboxDate = env.sandbox.Date as typeof Date;
  const realDateNow = sandboxDate.now;
  sandboxDate.now = () => fakeNow;
  try {
    blockNextProbe = true;
    const pFirstRefresh = resolved.bridge.discoverMounts(true);
    await firstRefreshStarted.promise;

    // Advance virtual clock past PROBE_TTL_MS so readLocalClipboardItems ALSO queues a refreshProbe behind pFirstRefresh!
    fakeNow += 50_000;
    const pQueuedDiscover = resolved.bridge.discoverMounts(true).then(
      () => "ok",
      () => "rejected",
    );
    const pQueuedExec = resolved.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_imac_r7q",
      remoteHostName: "imac-r7q",
      remoteHomePath: "/Users/victel",
      remotePath: "/Users/victel/file.txt",
      remoteParentDir: "/Users/victel",
      remoteFlavor: "posix",
      targetKind: "file",
      action: "open-native-terminal",
    });
    const pQueuedClip = resolved.bridge.readLocalClipboardItems!({});

    // Let queued tasks enqueue behind pFirstRefresh, then flip srv_win_r7q from directPipe -> remoteSsh!
    await new Promise<void>((r) => setTimeout(r, 15));
    const clientsBeforeRelease = getClientCalls;
    const probesBeforeRelease = probeTerminalCalls;

    env.storageMap.set(
      "@paseo:daemon-registry",
      JSON.stringify([
        {
          serverId: "srv_win_r7q",
          label: "Win R7Q",
          connections: [{ id: "ssh-switched", type: "remoteSsh", host: "admin@10.99.99.99", sshPort: 22, daemonPort: 6767 }],
        },
        {
          serverId: "srv_imac_r7q",
          label: "iMac R7Q",
          connections: [{ id: "ssh-r7q", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    );
    firstRefreshRelease.resolve();

    const [firstOut, queuedDiscoverOut, queuedExecOut, queuedClipOut] = await Promise.all([
      pFirstRefresh.then(
        () => "ok",
        () => "rejected",
      ),
      pQueuedDiscover,
      pQueuedExec,
      pQueuedClip,
    ]);
    assert.equal(firstOut, "rejected", "In-flight refresh must reject state commit after locality is lost");
    assert.equal(queuedDiscoverOut, "rejected", "Queued mount scan must reject after locality switches to SSH");
    assert.equal(queuedExecOut.status, "unavailable", "Queued desktop action must fail closed after locality switches to SSH");
    assert.equal(queuedClipOut.status, "unavailable", "Queued clipboard read must fail closed after locality switches to SSH");
    assert.equal(
      getClientCalls,
      clientsBeforeRelease,
      "Queued zero-install refresh MUST NOT reacquire daemon client after locality switches to SSH",
    );
    assert.equal(
      probeTerminalCalls,
      probesBeforeRelease,
      "Queued zero-install refresh MUST NOT spawn probe terminals on the switched SSH host",
    );
  } finally {
    sandboxDate.now = realDateNow;
  }
});

test("Round 7 #2 & #7 (client): daemon canonical path resolution rejects symlink/junction escapes and launches verified canonical path, and SSH fallback enforces user/port compatibility + exact alias priority", async () => {
  const macSpawns: Array<{ command?: string; args?: string[]; name?: string }> = [];
  let verifyResolver: (p: string) => string | null = (p) => p;
  let symlinkedMounts = new Set<string>();

  const macEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_mac_r7",
          label: "Mac R7",
          connections: [{ id: "sock-r7", type: "directSocket", path: "/Users/alice/.paseo/daemon.sock" }],
        },
        {
          serverId: "srv_linux_r7",
          label: "Linux R7",
          connections: [{ id: "ssh-r7", type: "remoteSsh", host: "alice@10.20.30.40", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_mac_r7",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_mac_r7", label: "Mac R7" },
              hosts: [{ serverId: "srv_linux_r7", label: "Linux R7" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_mac_r7", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
            }),
            create: async () => ({ id: "wks_mac_r7", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { command?: string; args?: string[]; name?: string }) => {
              const macR7ProbeLines = [
                "Darwin",
                "HOME=/Users/alice",
                "GUI=1",
                "===FP_MNT_OK=1===",
                "===FP_MNT===",
                "/dev/disk3s1s1 on / (apfs, sealed, local, read-only)",
                "alice@10.20.30.40:/home/alice on /var/mnt/devbox (macfuse, nodev, nosuid)",
                "/dev/disk4s1 on /private/var/mnt/devbox/nested (apfs, local, nodev, nosuid)",
                "bob@10.20.30.40:/home/bob on /Volumes/bob (macfuse, nodev, nosuid)",
                "===FP_GIO===",
                "===FP_GVFS===",
                "===FP_SSH===",
                "Host ops-box",
                "  HostName 10.20.30.40",
                "  User ops",
                "  Port 2200",
                "Host dev-box",
                "  HostName 10.20.30.40",
                "  User dev",
                "  Port 2222",
                "===FP_END===",
              ];
              if (opts.name === "FilePort Probe") {
                return {
                  id: "probe-mac-r7",
                  capture: async () => ({
                    lines: macR7ProbeLines,
                    totalLines: 20,
                  }),
                  kill: async () => {},
                };
              }
              const req = extractVerifiedLaunchReq(opts);
              if (req?.mode === "posix") {
                if (req.lexicalMountpoint && symlinkedMounts.has(req.lexicalMountpoint)) {
                  return {
                    id: "launch-blocked-sym-mnt",
                    capture: async () => ({ lines: ["===FP_LAUNCH_BLOCKED=MOUNT_SYMLINK==="], totalLines: 1 }),
                    kill: async () => {},
                  };
                }
                const canonT = verifyResolver(req.lexicalTarget);
                const canonP = verifyResolver(req.lexicalPrefix);
                if (!canonT || !canonP || !(canonT === canonP || canonT.startsWith(`${canonP}/`))) {
                  return {
                    id: "launch-blocked-esc",
                    capture: async () => ({ lines: ["===FP_LAUNCH_BLOCKED=TARGET_SYMLINK_OR_ESCAPE==="], totalLines: 1 }),
                    kill: async () => {},
                  };
                }
                if (canonT.startsWith("/private/var/mnt/devbox/nested/")) {
                  return {
                    id: "launch-blocked-nested",
                    capture: async () => ({ lines: ["===FP_LAUNCH_BLOCKED=NESTED_MOUNT==="], totalLines: 1 }),
                    kill: async () => {},
                  };
                }
              }
              macSpawns.push(opts);
              return {
                id: `launch-${macSpawns.length}`,
                capture: async () => ({ lines: isVerifiedLaunchTerminal(opts) ? ["===FP_LAUNCH_OK==="] : [], totalLines: 1 }),
                kill: async () => {},
              };
            },
          },
        },
      ],
    ]),
  });

  const target = await macEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_linux_r7",
    hosts: [
      { serverId: "srv_mac_r7", label: "Mac R7", status: "online" },
      { serverId: "srv_linux_r7", label: "Linux R7", status: "online" },
    ],
  });
  assert.equal(target.kind, "remote_bridge");
  if (target.kind !== "remote_bridge") throw new Error("unreachable");

  // 2a: Symlink under /var/mnt/devbox escaping to /etc/passwd -> MUST return mount_offline with 0 Finder launches!
  verifyResolver = (p) => {
    if (p === "/var/mnt/devbox/escape.txt") return "/etc/passwd";
    return p.replace(/^\/var\//, "/private/var/");
  };
  const escapedRes = await target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_linux_r7",
    remoteHostName: "linux-r7",
    remoteHomePath: "/home/alice",
    remotePath: "/home/alice/escape.txt",
    remoteParentDir: "/home/alice",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(escapedRes.status, "mount_offline", "Symlink escaping mount MUST be rejected");
  assert.equal(macSpawns.length, 0);

  // 2b: Symlink under /var/mnt/devbox pointing INTO nested APFS mount /private/var/mnt/devbox/nested/secret -> MUST return mount_offline!
  verifyResolver = (p) => {
    if (p === "/var/mnt/devbox/link-to-nested") return "/private/var/mnt/devbox/nested/secret";
    return p.replace(/^\/var\//, "/private/var/");
  };
  const nestedLinkRes = await target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_linux_r7",
    remoteHostName: "linux-r7",
    remoteHomePath: "/home/alice",
    remotePath: "/home/alice/link-to-nested",
    remoteParentDir: "/home/alice",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(nestedLinkRes.status, "mount_offline", "Symlink redirecting into nested OS mount MUST be rejected");
  assert.equal(macSpawns.length, 0);

  // 2c: Symlinked mountpoint leaf -> MUST return mount_offline!
  symlinkedMounts = new Set(["/var/mnt/devbox"]);
  const symMountRes = await target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_linux_r7",
    remoteHostName: "linux-r7",
    remoteHomePath: "/home/alice",
    remotePath: "/home/alice/repo/app.ts",
    remoteParentDir: "/home/alice/repo",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(symMountRes.status, "mount_offline", "Symlinked mountpoint leaf MUST be rejected");
  assert.equal(macSpawns.length, 0);

  // 2d: Valid path under OS ancestor symlink (/var -> /private/var) launches the VERIFIED canonical path!
  symlinkedMounts = new Set();
  verifyResolver = (p) => p.replace(/^\/var\//, "/private/var/");
  const validCanonRes = await target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_linux_r7",
    remoteHostName: "linux-r7",
    remoteHomePath: "/home/alice",
    remotePath: "/home/alice/repo/app.ts",
    remoteParentDir: "/home/alice/repo",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(validCanonRes.status, "launched");
  assert.equal(validCanonRes.resolvedLocalPath, "/var/mnt/devbox/repo/app.ts");
  const validLaunchReq = extractVerifiedLaunchReq(macSpawns.at(-1) ?? {});
  assert.ok(validLaunchReq, "Launcher MUST run daemon-side verified launch script");
  assert.equal(validLaunchReq.action, "reveal");
  assert.equal(
    validLaunchReq.lexicalTarget,
    "/var/mnt/devbox/repo/app.ts",
    "Single-pass launcher MUST receive lexical target for daemon-side canonical verification",
  );

  // 2e: Windows NTFS junction under Z:\ redirecting to C:\Windows\System32\cmd.exe -> MUST return mount_offline!
  const winSpawns: Array<{ command?: string; args?: string[] }> = [];
  const winEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_junc",
          label: "Win Junc",
          connections: [{ id: "pipe-j", type: "directPipe", path: "\\\\.\\pipe\\paseo-j" }],
        },
        {
          serverId: "srv_imac_junc",
          label: "iMac Junc",
          connections: [{ id: "ssh-j", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_junc",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_junc", label: "Win Junc" },
              hosts: [{ serverId: "srv_imac_junc", label: "iMac Junc" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_wj", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_wj", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { command?: string; args?: string[]; name?: string }) => {
              const winWjProbeLines = [
                "WIN32",
                "HOME=C:\\Users\\victel",
                "GUI=1",
                "===FP_SMB===",
                '[{"LocalPath":"Z:","RemotePath":"\\\\\\\\192.168.137.12\\\\victel","Status":"OK"}]',
                "===FP_NET===",
                "===FP_VOL_OK=1===",
                "===FP_VOL===",
                "===FP_SSH===",
                "===FP_END===",
              ];
              if (opts.name === "FilePort Probe") {
                return {
                  id: "probe-wj",
                  capture: async () => ({
                    lines: winWjProbeLines,
                    totalLines: 8,
                  }),
                  kill: async () => {},
                };
              }
              const lReq = extractVerifiedLaunchReq(opts);
              if (lReq?.mode === "win-inline") {
                const blockedJunc = lReq.lexicalTarget.toLowerCase().includes("junc_escape");
                if (!blockedJunc) winSpawns.push(opts);
                return {
                  id: "launch-wj",
                  capture: async () => ({
                    lines: blockedJunc ? ["===FP_LAUNCH_BLOCKED=REPARSE_POINT==="] : ["===FP_LAUNCH_OK==="],
                    totalLines: 1,
                  }),
                  kill: async () => {},
                };
              }
              if (lReq?.mode === "win-stdin") {
                let sBuf = "";
                let sDone = false;
                let blockedJunc = false;
                return {
                  id: "launch-wj",
                  write: async (chunk: string) => {
                    sBuf += chunk;
                    if (/(?:^|\r?\n)GO(?:\r?\n|$)/.test(sBuf)) {
                      sDone = true;
                      verifiedLaunchStdinByOpts.set(opts, sBuf);
                      const parsed = parseWindowsLaunchStdinReq(sBuf);
                      blockedJunc = parsed.lexicalTarget.toLowerCase().includes("junc_escape");
                      if (!blockedJunc) winSpawns.push(opts);
                    }
                  },
                  capture: async () => ({
                    lines: !sDone
                      ? ["===FP_LAUNCH_READY==="]
                      : blockedJunc
                        ? ["===FP_LAUNCH_BLOCKED=REPARSE_POINT==="]
                        : ["===FP_LAUNCH_OK==="],
                    totalLines: 1,
                  }),
                  kill: async () => {},
                };
              }
              winSpawns.push(opts);
              return makeVerifiedLaunchTerminalHandle(opts, "launch-wj");
            },
          },
        },
      ],
    ]),
  });
  const wTarget = await winEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_junc",
    hosts: [
      { serverId: "srv_win_junc", label: "Win Junc", status: "online" },
      { serverId: "srv_imac_junc", label: "iMac Junc", status: "online" },
    ],
  });
  assert.equal(wTarget.kind, "remote_bridge");
  if (wTarget.kind !== "remote_bridge") throw new Error("unreachable");
  const juncRes = await wTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_junc",
    remoteHostName: "imac-junc",
    remoteHomePath: "/Users/victel",
    remotePath: "/Users/victel/junc_escape/cmd.exe",
    remoteParentDir: "/Users/victel/junc_escape",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(juncRes.status, "mount_offline", "Windows NTFS junction escaping Z:\\ MUST be rejected");
  assert.equal(winSpawns.length, 0);

  // 7 (client): SSH fallback with hint `alice@10.20.30.40` (no port) MUST NOT borrow ops's port 2200 from ~/.ssh/config;
  //             exact alias `dev-box` prefers `Host dev-box` (dev@dev-box port 2222) over earlier `Host ops-box` sharing 10.20.30.40!
  const sshAliceNoPort = await target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_linux_r7_unmapped",
    remoteHostName: "linux-r7",
    sshTargetHint: "ssh://alice@10.20.30.40",
    sshTargetAuthoritative: true,
    remotePath: "/home/alice/repo",
    remoteParentDir: "/home/alice/repo",
    remoteFlavor: "posix",
    targetKind: "directory",
    action: "open-ssh-terminal",
  });
  assert.equal(sshAliceNoPort.status, "launched");
  assert.ok(sshAliceNoPort.detail?.includes("alice@10.20.30.40"));
  assert.equal(
    sshAliceNoPort.detail?.includes("2200") || sshAliceNoPort.detail?.includes("2222"),
    false,
    `Explicit user alice@10.20.30.40 MUST NOT borrow port from ops-box or dev-box, got: ${sshAliceNoPort.detail}`,
  );

  const sshExactAlias = await target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_linux_r7_unmapped",
    remoteHostName: "linux-r7",
    sshTargetHint: "ssh://dev-box",
    sshTargetAuthoritative: true,
    remotePath: "/home/dev/repo",
    remoteParentDir: "/home/dev/repo",
    remoteFlavor: "posix",
    targetKind: "directory",
    action: "open-ssh-terminal",
  });
  assert.equal(sshExactAlias.status, "launched");
  assert.ok(
    sshExactAlias.detail?.includes("-p 2222 dev@dev-box"),
    `Exact SSH alias dev-box MUST win over ops-box sharing HostName 10.20.30.40, got: ${sshExactAlias.detail}`,
  );
});

test("Round 7 #3 & #10: real client store preserves requested new ID atomically on unchanged remotePrefix for subdirectory edits and remounts", async () => {
  let activeShareHost = "192.168.137.12";
  const env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_store",
          label: "Win Store",
          connections: [{ id: "pipe-st", type: "directPipe", path: "\\\\.\\pipe\\paseo-st" }],
        },
        {
          serverId: "srv_imac_store",
          label: "iMac Store",
          connections: [
            { id: "tcp-st", type: "directTcp", endpoint: "192.168.137.12:6767" },
            { id: "tcp-st2", type: "directTcp", endpoint: "192.168.137.99:6767" },
          ],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_store",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_store", label: "Win Store" },
              hosts: [{ serverId: "srv_imac_store", label: "iMac Store" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_st", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_st", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string }) => {
              if (opts.name === "FilePort Probe") {
                return {
                  id: "probe-st",
                  capture: async () => ({
                    lines: [
                      "WIN32",
                      "HOME=C:\\Users\\victel",
                      "GUI=1",
                      "===FP_SMB===",
                      JSON.stringify([{ LocalPath: "Z:", RemotePath: `\\\\${activeShareHost}\\victel`, Status: "OK" }]),
                      "===FP_NET===",
                      "===FP_VOL_OK=1===",
                      "===FP_VOL===",
                      "===FP_SSH===",
                      "===FP_END===",
                    ],
                    totalLines: 8,
                  }),
                  kill: async () => {},
                };
              }
              return { id: "other-st", capture: async () => ({ lines: [], totalLines: 0 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });

  const target = await env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_store",
    hosts: [
      { serverId: "srv_win_store", label: "Win Store", status: "online" },
      { serverId: "srv_imac_store", label: "iMac Store", status: "online" },
    ],
  });
  assert.equal(target.kind, "remote_bridge");
  if (target.kind !== "remote_bridge") throw new Error("unreachable");

  // 1. Materialize initial auto-mapping for Z:\ -> /Users/victel on REAL zero-install client store!
  const mat1 = await env.localDesktop.autoMaterializeMountMappings({
    bridge: target.bridge,
    remoteHostId: "srv_imac_store",
    remoteHostLabel: "iMac Store",
    remoteHomePath: "/Users/victel",
    remoteHostName: "imac-store",
    remoteFlavor: "posix",
  });
  assert.equal(mat1.addedCount, 1);
  assert.equal(mat1.mappings.length, 1);
  const origAutoId = mat1.mappings[0].id;
  const origMountId = mat1.mappings[0].mountIdentity;
  assert.ok(origAutoId.startsWith("map-auto-"));
  assert.equal(mat1.mappings[0].remotePrefix, "/Users/victel");

  // 2. Remount Z:\ to a DIFFERENT mountId (192.168.137.99) with UNCHANGED remotePrefix `/Users/victel`!
  activeShareHost = "192.168.137.99";
  await target.bridge.discoverMounts(true);
  const mat2 = await env.localDesktop.autoMaterializeMountMappings({
    bridge: target.bridge,
    remoteHostId: "srv_imac_store",
    remoteHostLabel: "iMac Store",
    remoteHomePath: "/Users/victel",
    remoteHostName: "imac-store",
    remoteFlavor: "posix",
  });
  assert.equal(mat2.addedCount, 1);
  assert.equal(mat2.mappings.length, 1, "Remount replacement on real client store must leave 1 active mapping, never delete it");
  assert.notEqual(mat2.mappings[0].id, origAutoId, "Real client store MUST preserve the new auto-mapping ID");
  assert.notEqual(mat2.mappings[0].mountIdentity, origMountId);
  assert.equal(mat2.mappings[0].remotePrefix, "/Users/victel");
  assert.equal(
    env.web.isAutoMountSuppressed("srv_imac_store", mat2.mappings[0].mountIdentity, "Z:\\", "srv_win_store"),
    false,
    "Remount replacement MUST NOT suppress Z:\\",
  );

  // 3. Subdirectory edit on REAL client store promoting `map-auto-*` -> `map-manual-sub` with UNCHANGED remotePrefix `/Users/victel`!
  const remountedAuto = mat2.mappings[0];
  const promoted = await target.bridge.saveMapping(
    mat2.revision,
    {
      ...remountedAuto,
      id: "map-manual-sub",
      localPrefix: "Z:\\subdir",
    },
    { replaceMappingIds: [remountedAuto.id] },
  );
  assert.equal(promoted.status, "saved");
  assert.equal(promoted.mappings.length, 1, "Promoted manual mapping on real client store must NOT be deleted or duplicated");
  assert.equal(promoted.mappings[0].id, "map-manual-sub", "Real client store MUST honor requested manual ID on same-prefix edit");
  assert.equal(promoted.mappings[0].localPrefix, "Z:\\subdir");
  assert.equal(promoted.mappings[0].remotePrefix, "/Users/victel");
});

test("Round 7 #4 & #9 (real index.client.tsx): atomic replaceMappingIds clears superseded pending edit, and superseded resolver refreshInfo never invalidates newer direct refresh", async () => {
  const idxBuild = await build({
    absWorkingDir: repoRoot,
    entryPoints: ["index.client.tsx"],
    bundle: true,
    write: false,
    format: "cjs",
    platform: "neutral",
    target: "es2020",
    jsx: "automatic",
    mainFields: ["module", "main"],
    loader: { ".svg": "text" },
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
  const localDesktopBuild = await build({
    absWorkingDir: repoRoot,
    entryPoints: ["client/local-desktop.ts"],
    bundle: true,
    write: false,
    format: "cjs",
    platform: "neutral",
    target: "es2020",
    mainFields: ["module", "main"],
    external: ["react", "react-native", "@getpaseo/plugin", "@getpaseo/plugin/client", "zod"],
  });

  const storeMap = new Map<string, string>([
    [
      "@paseo:daemon-registry",
      JSON.stringify([
        {
          serverId: "srv_win_r7idx",
          label: "Win R7Idx",
          connections: [{ id: "pipe-r7i", type: "directPipe", path: "\\\\.\\pipe\\paseo-r7i" }],
        },
      ]),
    ],
  ]);
  const sharedG: Record<string, unknown> = {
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
    WeakSet,
    RegExp,
    Number,
    String,
    Boolean,
    Object,
    Array,
    crypto: globalThis.crypto,
    navigator: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    localStorage: {
      getItem: (k: string) => storeMap.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storeMap.set(k, String(v));
      },
      removeItem: (k: string) => {
        storeMap.delete(k);
      },
    },
  };
  sharedG.globalThis = sharedG;
  const reqFn = (spec: string) => {
    if (spec === "react" || spec === "react/jsx-runtime") {
      return {
        useCallback: (fn: unknown) => fn,
        useEffect: () => {},
        useMemo: (fn: () => unknown) => fn(),
        useRef: (v: unknown) => ({ current: v }),
        useState: (v: unknown) => [v, () => {}],
        useSyncExternalStore: () => [],
        jsx: () => null,
        jsxs: () => null,
        Fragment: null,
      };
    }
    if (spec === "react-native") {
      return { Platform: { OS: "web" }, ActivityIndicator: "ActivityIndicator", Pressable: "Pressable", Text: "Text", View: "View" };
    }
    if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") {
      return {
        defineRpc: (d: unknown) => d,
        defineSettings: (d: unknown) => d,
        defineTranslations: (d: unknown) => ({ ...(d as Record<string, unknown>), message: (k: string) => k }),
        useHosts: () => [],
        useRpc: () => async () => ({}),
        useSettings: () => ({ status: "loading" }),
        useTabState: (_t: unknown, _s: unknown, d: unknown) => [d, () => {}],
        useTranslation: () => ({ t: (k: string) => k }),
        useToast: () => ({ show: () => {}, error: () => {} }),
        useWorkspace: () => "",
        useTerminals: () => [],
        usePaseo: () => ({}),
        getPaseoClient: () => {
          throw new Error("unused");
        },
        copyText: () => {},
        FlatList: "FlatList",
        Modal: Object.assign(() => null, { Content: () => null }),
        ScrollView: () => null,
        TextInput: () => null,
        Icon: () => null,
        Loading: () => null,
        Markdown: () => null,
        SettingsCard: () => null,
        SettingsRow: () => null,
        SettingsSection: () => null,
        SettingsSelect: () => null,
        SettingsSwitch: () => null,
      };
    }
    if (spec === "zod") return zodMod;
    throw new Error(`Unexpected require: ${spec}`);
  };
  const idxMod = { exports: {} as Record<string, unknown> };
  sharedG.module = idxMod;
  sharedG.exports = idxMod.exports;
  sharedG.require = reqFn;
  vm.runInNewContext(idxBuild.outputFiles[0].text, sharedG, { filename: "r7-index.client.cjs" });

  const ldMod = { exports: {} as Record<string, unknown> };
  sharedG.module = ldMod;
  sharedG.exports = ldMod.exports;
  sharedG.require = reqFn;
  vm.runInNewContext(localDesktopBuild.outputFiles[0].text, sharedG, { filename: "r7-local-desktop.cjs" });
  const localDesktop = ldMod.exports as typeof import("../../client/local-desktop");

  const caps = makeCaps("win32", "WIN-R7IDX");
  let infoCall = 0;
  const slowResolverInfoStarted = makeDeferred();
  const slowResolverInfoGate = makeDeferred();
  let daemonMappings: MountMapping[] = [];
  let revNum = 1;
  const saveRpcInputs: Array<{ mapping: MountMapping; replaceMappingIds?: string[] }> = [];
  let removeRpcCalls = 0;

  const contribute = idxMod.exports.default as (ctx: unknown) => () => Promise<void>;
  const dispose = contribute({
    rpc: async (contract: { name?: string }, inp: Record<string, unknown>) => {
      const name = contract.name ?? "";
      if (name === "desktop.info") {
        infoCall += 1;
        if (infoCall === 1) {
          return { capabilities: caps, selfServerId: "srv_win_r7idx", connectedHosts: [] };
        }
        if (infoCall === 2) {
          // Slow forced refresh triggered by resolveDesktopExecutionTarget
          slowResolverInfoStarted.resolve();
          await slowResolverInfoGate.promise;
          return {
            capabilities: caps,
            selfServerId: "srv_win_r7idx",
            connectedHosts: [{ serverId: "srv_imac_r9", label: "iMac", targetDescription: "ssh://old@10.1.1.1:22" }],
          };
        }
        // Newer direct refreshInfo() completes FIRST with fresh peer SSH hint!
        return {
          capabilities: caps,
          selfServerId: "srv_win_r7idx",
          connectedHosts: [{ serverId: "srv_imac_r9", label: "iMac", targetDescription: "ssh://fresh@10.2.2.2:2222" }],
        };
      }
      if (name === "mounts.discover") {
        return { mounts: [], scannedAt: new Date().toISOString(), capabilities: caps };
      }
      if (name === "mapping.list") {
        return { revision: `rev-${revNum}`, mappings: [...daemonMappings] };
      }
      if (name === "mapping.save") {
        const m = inp.mapping as MountMapping;
        const rep = Array.isArray(inp.replaceMappingIds) ? (inp.replaceMappingIds as string[]) : undefined;
        saveRpcInputs.push({ mapping: m, replaceMappingIds: rep });
        const repSet = new Set(rep ?? []);
        daemonMappings = [...daemonMappings.filter((x) => x.id !== m.id && !repSet.has(x.id)), m];
        revNum += 1;
        return { status: "saved", revision: `rev-${revNum}`, mappings: [...daemonMappings] };
      }
      if (name === "mapping.remove") {
        removeRpcCalls += 1;
        return { status: "saved", revision: `rev-${revNum}`, mappings: [...daemonMappings] };
      }
      return {};
    },
    addWorkspacePanel: () => () => {},
    addSettingsScreen: () => () => {},
    addCommandCenterItem: () => () => {},
    openPanel: () => {},
  });

  try {
    await new Promise<void>((r) => setTimeout(r, 10));
    const holder = sharedG["__filePortDesktopBridgeV2__"] as {
      bridges: Map<string, RegisteredDesktopHostBridge>;
    };
    const bridge = [...holder.bridges.values()][0];
    assert.ok(bridge);

    // Finding #9: Resolver starts forced refresh (#2); concurrent direct bridge.refreshInfo() (#3) finishes FIRST with fresh SSH hint;
    //             then slow resolver refresh (#2) resolves as superseded -> MUST NOT clear cachedInfoRefreshedAt or invalidate peer freshness!
    const hostsR9 = [
      { serverId: "srv_win_r7idx", label: "Win R7Idx", status: "online" as const },
      { serverId: "srv_imac_r9", label: "iMac", status: "online" as const },
    ];
    const pResolverForced = localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac_r9",
      hosts: hostsR9,
      forceRefresh: true,
    });
    await slowResolverInfoStarted.promise;
    const directFresh = await bridge.refreshInfo();
    assert.ok(directFresh);
    const tsAfterDirect = bridge.cachedInfoRefreshedAt ?? 0;
    assert.ok(tsAfterDirect > 0);

    slowResolverInfoGate.resolve();
    const resForced = await pResolverForced;
    assert.equal(resForced.kind, "remote_bridge");
    if (resForced.kind === "remote_bridge") {
      assert.equal(
        resForced.sshTargetHint,
        "ssh://fresh@10.2.2.2:2222",
        "Superseded resolver refresh MUST preserve newer direct refresh's peer SSH hint",
      );
    }
    assert.equal(
      bridge.cachedInfoRefreshedAt,
      tsAfterDirect,
      "Superseded resolver refresh MUST NOT zero cachedInfoRefreshedAt",
    );

    // Subsequent ordinary resolution sees bridge as STILL fresh (no extra RPC needed, fresh SSH hint preserved!)
    const callsBeforeOrdinary = infoCall;
    const resOrdinary = await localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac_r9",
      hosts: hostsR9,
      forceRefresh: false,
    });
    assert.equal(resOrdinary.kind, "remote_bridge");
    if (resOrdinary.kind === "remote_bridge") {
      assert.equal(resOrdinary.sshTargetHint, "ssh://fresh@10.2.2.2:2222");
    }
    assert.equal(infoCall, callsBeforeOrdinary, "Bridge owned freshness should avoid redundant RPC after direct refresh");

    // Finding #4: Atomic saveMapping with replaceMappingIds clears superseded pending client edit and makes 0 separate remove RPCs!
    const oldAuto: MountMapping = {
      id: "map-auto-pending-r4",
      desktopHostId: "srv_win_r7idx",
      remoteHostId: "srv_imac_r9",
      remoteHostLabel: "iMac",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: "Z:\\",
      protocol: "smb",
      mountIdentity: "smb-id-1",
      sshHost: null,
      sshUser: null,
      sshPort: null,
      enabled: true,
    };
    daemonMappings = [oldAuto];
    storeMap.set(
      "file-port:v1:local-mappings:v1",
      JSON.stringify({
        version: 1,
        mappings: [oldAuto],
        unsyncedIds: ["srv_win_r7idx::map-auto-pending-r4"],
      }),
    );
    const atomicSave = await bridge.saveMapping(
      `rev-${revNum}`,
      { ...oldAuto, id: "map-manual-atomic-r4", localPrefix: "Z:\\work" },
      { replaceMappingIds: ["map-auto-pending-r4"] },
    );
    assert.equal(atomicSave.status, "saved");
    assert.equal(atomicSave.mappings.length, 1);
    assert.equal(atomicSave.mappings[0].id, "map-manual-atomic-r4");
    assert.equal(saveRpcInputs.length, 1);
    assertDeepEqualPlain(saveRpcInputs[0].replaceMappingIds, ["map-auto-pending-r4"]);
    assert.equal(removeRpcCalls, 0);

    // Next listMappings() MUST NOT resurrect the superseded map-auto-pending-r4!
    const listedAfter = await bridge.listMappings();
    assert.equal(saveRpcInputs.length, 1, "Superseded pending auto-mapping MUST NOT resurrect on listMappings()");
    assert.equal(listedAfter.mappings.length, 1);
    assert.equal(listedAfter.mappings[0].id, "map-manual-atomic-r4");
  } finally {
    await dispose();
  }
});

test("Round 7 #5 & #6 (real client/connections.tsx): Settings enforces live locality on loads/saves/removals, and Quick Bind + Settings strip obsolete auto SSH settings on promotion while preserving manual SSH settings", async () => {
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

  const states: unknown[] = [];
  const refs: Array<{ current: unknown }> = [];
  const memos: Array<{ deps?: unknown[]; value: unknown }> = [];
  const effDeps: Array<unknown[] | undefined> = [];
  const cleanups = new Map<number, () => void>();
  let effects: Array<{ idx: number; fn: () => void | (() => void) }> = [];
  let cursor = 0;
  let dirty = false;
  const resetHooks = () => {
    for (const cl of cleanups.values()) cl();
    cleanups.clear();
    states.length = 0;
    refs.length = 0;
    memos.length = 0;
    effDeps.length = 0;
    effects = [];
    cursor = 0;
    dirty = false;
  };
  const depsEq = (a?: unknown[], b?: unknown[]) =>
    Boolean(a && b && a.length === b.length && a.every((v, i) => Object.is(v, b[i])));
  const makeEl = (type: unknown, props: Record<string, unknown>) => ({ type, props: props ?? {} });
  const reactShim = {
    useState: (init: unknown) => {
      const i = cursor++;
      if (!(i in states)) states[i] = typeof init === "function" ? (init as () => unknown)() : init;
      const set = (next: unknown) => {
        const prev = states[i];
        const val = typeof next === "function" ? (next as (p: unknown) => unknown)(prev) : next;
        if (!Object.is(val, prev)) {
          states[i] = val;
          dirty = true;
        }
      };
      return [states[i], set];
    },
    useRef: (init: unknown) => {
      const i = cursor++;
      if (!(i in refs)) refs[i] = { current: init };
      return refs[i];
    },
    useMemo: (fn: () => unknown, deps?: unknown[]) => {
      const i = cursor++;
      const prev = memos[i];
      if (!prev || !depsEq(prev.deps, deps)) memos[i] = { deps, value: fn() };
      return memos[i].value;
    },
    useCallback: (fn: unknown, deps?: unknown[]) => {
      const i = cursor++;
      const prev = memos[i];
      if (!prev || !depsEq(prev.deps, deps)) memos[i] = { deps, value: fn };
      return memos[i].value;
    },
    useEffect: (fn: () => void | (() => void), deps?: unknown[]) => {
      const i = cursor++;
      const prev = effDeps[i];
      if (prev === undefined || !depsEq(prev, deps)) {
        effDeps[i] = deps ?? [];
        effects.push({ idx: i, fn });
      }
    },
    Fragment: Symbol.for("react.fragment"),
    jsx: makeEl,
    jsxs: makeEl,
  };
  type VNode = { type: unknown; props: Record<string, unknown> };
  const findNodes = (node: unknown, pred: (n: VNode) => boolean, out: VNode[] = []): VNode[] => {
    if (!node || typeof node !== "object") return out;
    if (Array.isArray(node)) {
      for (const it of node) findNodes(it, pred, out);
      return out;
    }
    const el = node as VNode;
    if (pred(el)) out.push(el);
    if (el.props && "children" in el.props) findNodes(el.props.children, pred, out);
    return out;
  };
  const renderSettle = async (fn: () => unknown): Promise<unknown> => {
    const runPass = () => {
      cursor = 0;
      effects = [];
      dirty = false;
      const t = fn();
      const batch = effects;
      effects = [];
      for (const ef of batch) {
        cleanups.get(ef.idx)?.();
        const cl = ef.fn();
        if (typeof cl === "function") cleanups.set(ef.idx, cl);
        else cleanups.delete(ef.idx);
      }
      return t;
    };
    let tree = runPass();
    for (let i = 0; i < 12; i += 1) {
      await new Promise<void>((r) => setTimeout(r, 8));
      if (dirty) tree = runPass();
    }
    return tree;
  };

  const winCaps = makeCaps("win32", "WIN-R7-CONN");
  const obsoleteAutoSmb: MountMapping = {
    id: "map-auto-smb-obsolete-ssh",
    desktopHostId: "srv_win_r7c",
    remoteHostId: "srv_imac_r7c",
    remoteHostLabel: "iMac R7C",
    remotePrefix: "/Users/victel",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "Z:\\",
    protocol: "smb",
    mountIdentity: "smb-r7c-id",
    sshHost: "old-ssh.example.internal",
    sshUser: "staleuser",
    sshPort: 2299,
    enabled: true,
  };
  const explicitManualSmb: MountMapping = {
    id: "map-manual-ssh-keep",
    desktopHostId: "srv_win_r7c",
    remoteHostId: "srv_imac_r7c",
    remoteHostLabel: "iMac R7C",
    remotePrefix: "/Users/victel/manual",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "Y:\\",
    protocol: "smb",
    mountIdentity: "smb-r7c-manual",
    sshHost: "explicit-manual.internal",
    sshUser: "manualuser",
    sshPort: 2222,
    enabled: true,
  };
  let curMappings: MountMapping[] = [obsoleteAutoSmb, explicitManualSmb];
  let revN = 1;
  const savedLog: Array<{ mapping: MountMapping; replaceMappingIds?: readonly string[] }> = [];
  let removeCalls = 0;

  // Profile for srv_imac_r7c is directTcp (NO SSH endpoint!)
  const storageC = new Map<string, string>([
    [
      "@paseo:daemon-registry",
      JSON.stringify([
        {
          serverId: "srv_win_r7c",
          label: "Win R7C",
          connections: [{ id: "pipe-r7c", type: "directPipe", path: "\\\\.\\pipe\\paseo-r7c" }],
        },
        {
          serverId: "srv_imac_r7c",
          label: "iMac R7C",
          connections: [{ id: "tcp-r7c", type: "directTcp", endpoint: "192.168.137.12:6767" }],
        },
      ]),
    ],
  ]);

  const regBridge: RegisteredDesktopHostBridge = {
    key: "reg-win-r7c",
    hostId: "srv_win_r7c",
    label: "Win R7C",
    cachedInfo: { capabilities: winCaps, selfServerId: "srv_win_r7c", connectedHosts: [] },
    cachedInfoRefreshedAt: Date.now(),
    refreshInfo: async () => regBridge.cachedInfo,
    executeDesktop: async () => ({
      status: "launched",
      effectiveAction: "reveal",
      targetLabel: null,
      resolvedLocalPath: null,
      detail: null,
      reason: null,
      candidates: [],
    }),
    discoverMounts: async () => ({
      mounts: [
        {
          mountId: "smb-r7c-id",
          protocol: "smb",
          localMountpoint: "Z:\\",
          remoteUri: null,
          remoteHost: "192.168.137.12",
          remoteUser: null,
          remotePort: null,
          remotePrefix: "/victel",
          mountRoot: "/",
          fsType: "smbfs",
          requiresExplicitMapping: true,
          supportsPosixCwd: true,
          note: null,
        },
      ],
      scannedAt: new Date().toISOString(),
      capabilities: winCaps,
    }),
    listMappingsReadOnly: async () => ({ revision: `rev-${revN}`, mappings: [...curMappings] }),
    listMappings: async (opts) => {
      if (opts?.isStillValid && !opts.isStillValid()) {
        return { revision: `rev-${revN}`, mappings: [] };
      }
      return { revision: `rev-${revN}`, mappings: [...curMappings] };
    },
    saveMapping: async (_rev, m, opts) => {
      if (opts?.isStillValid && !opts.isStillValid()) {
        return { status: "conflict", revision: `rev-${revN}`, mappings: [], error: "Cancelled" };
      }
      savedLog.push({ mapping: m, replaceMappingIds: opts?.replaceMappingIds });
      const rep = new Set(opts?.replaceMappingIds ?? []);
      curMappings = [...curMappings.filter((x) => x.id !== m.id && !rep.has(x.id)), m];
      revN += 1;
      return { status: "saved", revision: `rev-${revN}`, mappings: [...curMappings] };
    },
    removeMapping: async (_rev, id, opts) => {
      if (opts?.isStillValid && !opts.isStillValid()) {
        return { status: "conflict", revision: `rev-${revN}`, mappings: [], error: "Cancelled" };
      }
      removeCalls += 1;
      curMappings = curMappings.filter((x) => x.id !== id);
      revN += 1;
      return { status: "saved", revision: `rev-${revN}`, mappings: [...curMappings] };
    },
  };

  const gC: Record<string, unknown> = {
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
    WeakSet,
    RegExp,
    Number,
    String,
    Boolean,
    Object,
    Array,
    crypto: globalThis.crypto,
    navigator: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    localStorage: {
      getItem: (k: string) => storageC.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storageC.set(k, String(v));
      },
      removeItem: (k: string) => {
        storageC.delete(k);
      },
    },
    __filePortDesktopBridgeV2__: {
      bridges: new Map<string, RegisteredDesktopHostBridge>([["reg-win-r7c", regBridge]]),
    },
  };
  gC.globalThis = gC;

  const stableHosts = [
    { serverId: "srv_win_r7c", label: "Win R7C", status: "online" as const },
    { serverId: "srv_imac_r7c", label: "iMac R7C", status: "online" as const },
  ];
  const stableHostSet = {
    status: "ready" as const,
    saving: false,
    saveError: null,
    revision: "h7",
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
  const stableDevSet = {
    status: "ready" as const,
    saving: false,
    saveError: null,
    revision: "d7",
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
    ["desktop.info", async () => ({ capabilities: makeCaps("darwin", "imac-r7c.local"), selfServerId: "srv_imac_r7c", connectedHosts: [] })],
    ["mounts.discover", async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: {} })],
    ["mapping.list", async () => ({ revision: "rev-0", mappings: [] })],
    ["mapping.save", async () => ({ status: "saved", revision: "rev-1", mappings: [] })],
    ["mapping.remove", async () => ({ status: "saved", revision: "rev-2", mappings: [] })],
  ]);

  const connMod = { exports: {} as Record<string, unknown> };
  gC.module = connMod;
  gC.exports = connMod.exports;
  gC.require = (spec: string) => {
    if (spec === "react" || spec === "react/jsx-runtime") return reactShim;
    if (spec === "react-native") {
      return { Platform: { OS: "web" }, Pressable: "Pressable", Text: "Text", View: "View", ActivityIndicator: "ActivityIndicator" };
    }
    if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") {
      return {
        defineRpc: (d: unknown) => d,
        defineSettings: (d: unknown) => d,
        defineTranslations: (d: unknown) => ({ ...(d as Record<string, unknown>), message: (k: string) => k }),
        useHosts: () => stableHosts,
        useRpc: (c: { name: string }) => rpcMap.get(c.name) ?? (async () => ({})),
        useSettings: (d: { scope?: string }) => (d?.scope === "device" ? stableDevSet : stableHostSet),
        useTranslation: () => ({ t: (k: string) => k }),
        useToast: () => ({ show: () => {}, error: () => {} }),
        getPaseoClient: () => {
          throw new Error("unused");
        },
        Modal: Object.assign((p: Record<string, unknown>) => ({ type: "Modal", props: p }), {
          Content: (p: Record<string, unknown>) => ({ type: "ModalContent", props: p }),
        }),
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
    throw new Error(`Unexpected require: ${spec}`);
  };
  vm.runInNewContext(connBuild.outputFiles[0].text, gC, { filename: "r7-connections.cjs" });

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
  const QuickMountBindModal = connMod.exports.QuickMountBindModal as (p: Record<string, unknown>) => unknown;
  const SettingsScreen = connMod.exports.SettingsScreen as (p: Record<string, unknown>) => unknown;

  // Finding #6a: QuickMountBindModal promoting map-auto-smb-obsolete-ssh on a directTcp host MUST NOT copy obsolete SSH settings!
  const qProps = {
    theme,
    open: true,
    desktopBridge: regBridge,
    modalInstanceId: 1,
    isBridgeValid: () => true,
    remoteHostId: "srv_imac_r7c",
    remoteHostLabel: "iMac R7C",
    remotePrefix: "/Users/victel",
    remoteFlavor: "posix",
    onBound: () => {},
    onClose: () => {},
  };
  const qTree1 = await renderSettle(() => QuickMountBindModal(qProps));
  const qLocInput = findNodes(qTree1, (n) => n.props.placeholder === "connections.localPrefix")[0];
  (qLocInput.props.onChangeText as (v: string) => void)("Z:\\sub");
  const qTree2 = await renderSettle(() => QuickMountBindModal(qProps));
  const qSaveBtn = findNodes(qTree2, (n) => n.props.label === "connections.saveAndOpen")[0];
  assert.ok(qSaveBtn && !qSaveBtn.props.disabled);
  (qSaveBtn.props.onPress as () => void)();
  await renderSettle(() => QuickMountBindModal(qProps));

  assert.equal(savedLog.length, 1);
  assert.equal(savedLog[0].mapping.id.startsWith("map-auto-"), false);
  assertDeepEqualPlain(savedLog[0].replaceMappingIds, ["map-auto-smb-obsolete-ssh"]);
  assert.equal(savedLog[0].mapping.sshHost, null, "Quick Bind promotion MUST NOT copy obsolete auto sshHost");
  assert.equal(savedLog[0].mapping.sshUser, null, "Quick Bind promotion MUST NOT copy obsolete auto sshUser");
  assert.equal(savedLog[0].mapping.sshPort, null, "Quick Bind promotion MUST NOT copy obsolete auto sshPort");
  assert.equal(removeCalls, 0, "Quick Bind promotion MUST be atomic (0 split-revision remove calls)");

  // Finding #6b: QuickMountBindModal editing an EXPLICIT MANUAL mapping preserves its configured SSH settings!
  // Note: after promoting obsoleteAutoSmb, explicitManualSmb is now at index 0 and the promoted mapping is at index 1!
  const qTree3 = await renderSettle(() => QuickMountBindModal(qProps));
  const qEditBtns = findNodes(qTree3, (n) => n.props.label === "connections.editMapping");
  assert.ok(qEditBtns.length >= 2);
  (qEditBtns[0].props.onPress as () => void)();
  const qTree4 = await renderSettle(() => QuickMountBindModal(qProps));
  const qSaveBtn4 = findNodes(qTree4, (n) => n.props.label === "connections.saveAndOpen")[0];
  (qSaveBtn4.props.onPress as () => void)();
  await renderSettle(() => QuickMountBindModal(qProps));
  assert.equal(savedLog.length, 2);
  assert.equal(savedLog[1].mapping.id, "map-manual-ssh-keep");
  assert.equal(savedLog[1].mapping.sshHost, "explicit-manual.internal", "Manual mapping sshHost MUST be preserved");
  assert.equal(savedLog[1].mapping.sshUser, "manualuser", "Manual mapping sshUser MUST be preserved");
  assert.equal(savedLog[1].mapping.sshPort, 2222, "Manual mapping sshPort MUST be preserved");

  // Finding #5 + #6c: Real SettingsScreen strips obsolete auto SSH settings on promotion AND blocks saves/removals if Auto desktop loses locality!
  resetHooks();
  curMappings = [obsoleteAutoSmb];
  savedLog.length = 0;
  removeCalls = 0;
  const sProps = { theme, host: { id: "srv_imac_r7c", label: "iMac R7C" } };
  const sTree1 = await renderSettle(() => SettingsScreen(sProps));
  const sEditBtn = findNodes(sTree1, (n) => n.props.label === "connections.editMapping")[0];
  assert.ok(sEditBtn && !sEditBtn.props.disabled);
  (sEditBtn.props.onPress as () => void)();
  const sTree2 = await renderSettle(() => SettingsScreen(sProps));
  const sUpdateBtn = findNodes(sTree2, (n) => n.props.label === "connections.updateMapping")[0];
  assert.ok(sUpdateBtn && !sUpdateBtn.props.disabled);
  (sUpdateBtn.props.onPress as () => void)();
  await renderSettle(() => SettingsScreen(sProps));
  assert.equal(savedLog.length, 1);
  assert.equal(savedLog[0].mapping.sshHost, null, "Settings promotion MUST NOT copy obsolete auto sshHost");
  assert.equal(savedLog[0].mapping.sshUser, null, "Settings promotion MUST NOT copy obsolete auto sshUser");
  assert.equal(savedLog[0].mapping.sshPort, null, "Settings promotion MUST NOT copy obsolete auto sshPort");

  // Flip srv_win_r7c from directPipe -> remoteSsh while Settings is open -> Save MUST fail closed!
  const sTree3 = await renderSettle(() => SettingsScreen(sProps));
  const sEditBtn3 = findNodes(sTree3, (n) => n.props.label === "connections.editMapping")[0];
  (sEditBtn3.props.onPress as () => void)();
  const sTree4 = await renderSettle(() => SettingsScreen(sProps));
  const sUpdateBtn4 = findNodes(sTree4, (n) => n.props.label === "connections.updateMapping")[0];
  assert.ok(sUpdateBtn4 && !sUpdateBtn4.props.disabled);

  storageC.set(
    "@paseo:daemon-registry",
    JSON.stringify([
      {
        serverId: "srv_win_r7c",
        label: "Win R7C",
        connections: [{ id: "ssh-lost", type: "remoteSsh", host: "admin@10.99.99.1", sshPort: 22, daemonPort: 6767 }],
      },
      {
        serverId: "srv_imac_r7c",
        label: "iMac R7C",
        connections: [{ id: "tcp-r7c", type: "directTcp", endpoint: "192.168.137.12:6767" }],
      },
    ]),
  );
  const savesBeforeLoss = savedLog.length;
  (sUpdateBtn4.props.onPress as () => void)();
  await renderSettle(() => SettingsScreen(sProps));
  assert.equal(savedLog.length, savesBeforeLoss, "Settings Save MUST fail closed after Auto desktop loses locality");

  // Independently verify Settings Remove ALSO fails closed when Auto desktop loses locality while committed!
  resetHooks();
  storageC.set(
    "@paseo:daemon-registry",
    JSON.stringify([
      {
        serverId: "srv_win_r7c",
        label: "Win R7C",
        connections: [{ id: "pipe-r7c", type: "directPipe", path: "\\\\.\\pipe\\paseo-r7c" }],
      },
      {
        serverId: "srv_imac_r7c",
        label: "iMac R7C",
        connections: [{ id: "tcp-r7c", type: "directTcp", endpoint: "192.168.137.12:6767" }],
      },
    ]),
  );
  const sTree5 = await renderSettle(() => SettingsScreen(sProps));
  const sRemoveBtn5 = findNodes(sTree5, (n) => n.props.label === "connections.removeMapping")[0];
  assert.ok(sRemoveBtn5 && !sRemoveBtn5.props.disabled);
  storageC.set(
    "@paseo:daemon-registry",
    JSON.stringify([
      {
        serverId: "srv_win_r7c",
        label: "Win R7C",
        connections: [{ id: "ssh-lost2", type: "remoteSsh", host: "admin@10.99.99.2", sshPort: 22, daemonPort: 6767 }],
      },
      {
        serverId: "srv_imac_r7c",
        label: "iMac R7C",
        connections: [{ id: "tcp-r7c", type: "directTcp", endpoint: "192.168.137.12:6767" }],
      },
    ]),
  );
  (sRemoveBtn5.props.onPress as () => void)();
  await renderSettle(() => SettingsScreen(sProps));
  assert.equal(removeCalls, 0, "Settings Remove MUST fail closed after Auto desktop loses locality");
});

test("Round 8 #1, #3, #11, #12: per-operation immutable bridge auth, manual mapping preservation across drives, single-record SSH fallback, and 128-char replacement IDs", async () => {
  // #12: `mappingSave.input` reuses MappingIdSchema (up to 128 chars, rejecting 129 chars).
  const id100 = `map-auto-${"x".repeat(91)}`;
  assert.equal(id100.length, 100);
  const validSaveInput = mappingSave.input.safeParse({
    expectedRevision: "rev-0-empty",
    mapping: {
      id: "map-manual-128",
      desktopHostId: "srv_win",
      remoteHostId: "srv_imac",
      remoteHostLabel: "iMac",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: "Z:\\",
      protocol: "smb",
      mountIdentity: "smb-1",
      sshHost: null,
      sshUser: null,
      sshPort: null,
      enabled: true,
    },
    replaceMappingIds: [id100],
  });
  assert.equal(validSaveInput.success, true, "mappingSave must accept replacement IDs up to 128 chars");
  const over128 = mappingSave.input.safeParse({
    expectedRevision: "rev-0-empty",
    mapping: {
      id: "map-manual-128",
      desktopHostId: "srv_win",
      remoteHostId: "srv_imac",
      remoteHostLabel: "iMac",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: "Z:\\",
      protocol: "smb",
      mountIdentity: "smb-1",
      sshHost: null,
      sshUser: null,
      sshPort: null,
      enabled: true,
    },
    replaceMappingIds: [`m${"a".repeat(128)}`],
  });
  assert.equal(over128.success, false, "mappingSave must reject replacement IDs longer than 128 chars");

  // #1: Concurrent Explicit resolution on cached bridge MUST NOT downgrade Auto's local-transport authorization!
  const gate1Started = makeDeferred();
  const gate1Release = makeDeferred();
  let holdNextProbe = false;
  let probeRuns = 0;
  let verifyRuns = 0;
  let launchRuns = 0;
  const winProbeLines = [
    "WIN32",
    "HOME=C:\\Users\\victel",
    "GUI=1",
    "===FP_SMB===",
    '[{"LocalPath":"Z:","RemotePath":"\\\\\\\\192.168.137.12\\\\victel","Status":"OK"}]',
    "===FP_NET===",
    "===FP_VOL_OK=1===",
    "===FP_VOL===",
    "===FP_SSH===",
    "===FP_END===",
  ];
  const env1 = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_auth8",
          label: "Win Auth8",
          connections: [{ id: "pipe-a8", type: "directPipe", path: "\\\\.\\pipe\\paseo-a8" }],
        },
        {
          serverId: "srv_imac_auth8",
          label: "iMac Auth8",
          connections: [{ id: "tcp-a8", type: "directTcp", endpoint: "192.168.137.12:6767" }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_auth8",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_auth8", label: "Win Auth8" },
              hosts: [{ serverId: "srv_imac_auth8", label: "iMac Auth8" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_a8", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_a8", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                probeRuns += 1;
                if (holdNextProbe) {
                  holdNextProbe = false;
                  gate1Started.resolve();
                  await gate1Release.promise;
                }
                return {
                  id: `probe-a8-${probeRuns}`,
                  capture: async () => ({ lines: winProbeLines, totalLines: winProbeLines.length }),
                  kill: async () => {},
                };
              }
              if (opts.name === "FilePort Verify") {
                verifyRuns += 1;
                return {
                  id: "verify-a8",
                  capture: async () => ({ lines: makeVerifyLines(opts, (p) => p, new Set(), winProbeLines), totalLines: 1 }),
                  kill: async () => {},
                };
              }
              launchRuns += 1;
              return makeVerifiedLaunchTerminalHandle(opts, "launch-a8");
            },
          },
        },
      ],
    ]),
  });
  const baseHosts = [
    { serverId: "srv_win_auth8", label: "Win Auth8", status: "online" as const },
    { serverId: "srv_imac_auth8", label: "iMac Auth8", status: "online" as const },
  ];
  const autoTarget = await env1.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_auth8",
    hosts: baseHosts,
  });
  assert.equal(autoTarget.kind, "remote_bridge");
  if (autoTarget.kind !== "remote_bridge") throw new Error("unreachable");

  // Resolve the SAME daemon via Explicit preference -> must return distinct explicit view and NOT downgrade Auto's bridge!
  const explicitTarget = await env1.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_auth8",
    hosts: baseHosts,
    preferredDesktopHostId: "srv_win_auth8",
  });
  assert.equal(explicitTarget.kind, "remote_bridge");
  if (explicitTarget.kind !== "remote_bridge") throw new Error("unreachable");
  assert.notEqual(
    autoTarget.bridge,
    explicitTarget.bridge,
    "Auto and Explicit resolutions MUST receive distinct immutable bridge views",
  );

  // Queue an Auto executeDesktop behind a held probe (advance Date.now past the 15s cached-probe TTL BEFORE starting
  // heldExplicitRefresh so the held probe's own 6s timeout stays intact while autoExecQueued enters enqueueDaemonProbe
  // as local), THEN flip srv_win_auth8 to remoteSsh while queued, and release!
  const realDateNow = Date.now;
  let probesWhileHeld = 0;
  let autoExecRes: Awaited<ReturnType<typeof autoTarget.bridge.executeDesktop>>;
  try {
    Date.now = () => realDateNow() + 20_000;
    holdNextProbe = true;
    const heldExplicitRefresh = explicitTarget.bridge.discoverMounts(true);
    await gate1Started.promise;
    probesWhileHeld = probeRuns;
    const autoExecQueued = autoTarget.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_imac_auth8",
      remoteHostName: "imac-auth8",
      remoteHomePath: "/Users/victel",
      remotePath: "/Users/victel/doc.txt",
      remoteParentDir: "/Users/victel",
      remoteFlavor: "posix",
      targetKind: "file",
      action: "open-native-terminal",
    });
    await new Promise((r) => setTimeout(r, 10));
    env1.storageMap.set(
      "@paseo:daemon-registry",
      JSON.stringify([
        {
          serverId: "srv_win_auth8",
          label: "Win Auth8",
          connections: [{ id: "ssh-downgrade", type: "remoteSsh", host: "admin@10.88.0.1", sshPort: 22, daemonPort: 6767 }],
        },
        {
          serverId: "srv_imac_auth8",
          label: "iMac Auth8",
          connections: [{ id: "tcp-a8", type: "directTcp", endpoint: "192.168.137.12:6767" }],
        },
      ]),
    );
    gate1Release.resolve();
    await heldExplicitRefresh;
    autoExecRes = await autoExecQueued;
  } finally {
    Date.now = realDateNow;
  }
  assert.equal(
    autoExecRes.status,
    "unavailable",
    "Auto bridge queued op MUST STILL fail closed after registry switches to remoteSsh despite concurrent Explicit resolution",
  );
  assert.equal(probeRuns, probesWhileHeld, "Auto queued op MUST NOT spawn a new probe terminal over SSH");
  assert.equal(verifyRuns, 0, "Auto queued op MUST NOT spawn verifier after locality loss");
  assert.equal(launchRuns, 0, "Auto queued op MUST NOT spawn launcher after locality loss");

  // #3: Zero-install saveClientMappingLocal & autoMaterializeMountMappings preserve user manual mapping on another drive!
  // Restore local transport for #3 verification.
  env1.storageMap.set(
    "@paseo:daemon-registry",
    JSON.stringify([
      {
        serverId: "srv_win_auth8",
        label: "Win Auth8",
        connections: [{ id: "pipe-a8", type: "directPipe", path: "\\\\.\\pipe\\paseo-a8" }],
      },
      {
        serverId: "srv_imac_auth8",
        label: "iMac Auth8",
        connections: [{ id: "tcp-a8", type: "directTcp", endpoint: "192.168.137.12:6767" }],
      },
    ]),
  );
  const sInit = env1.web.readClientMappingsForDesktop("srv_win_auth8");
  const manualY: MountMapping = {
    id: "map-user-manual-y",
    desktopHostId: "srv_win_auth8",
    remoteHostId: "srv_imac_auth8",
    remoteHostLabel: "iMac Auth8",
    remotePrefix: "/Users/victel",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "Y:\\",
    protocol: "smb",
    mountIdentity: "manual-y-identity",
    sshHost: null,
    sshUser: null,
    sshPort: null,
    enabled: true,
  };
  const savedManual = env1.web.saveClientMappingLocal(sInit.revision, manualY, true, "srv_win_auth8");
  assert.equal(savedManual.status, "saved");
  // Auto-discovery sees Z:\ -> \\192.168.137.12\victel (same export `/Users/victel` on a DIFFERENT drive Z:\!)
  const matPreserved = await env1.localDesktop.autoMaterializeMountMappings({
    bridge: autoTarget.bridge,
    remoteHostId: "srv_imac_auth8",
    remoteHostLabel: "iMac Auth8",
    remoteHomePath: "/Users/victel",
    remoteHostName: "imac-auth8",
    remoteFlavor: "posix",
  });
  assert.equal(matPreserved.addedCount, 0, "Auto-discovery must skip same remotePrefix when user already has a manual mapping");
  assert.equal(
    matPreserved.mappings.some((m) => m.id === "map-user-manual-y" && m.localPrefix === "Y:\\"),
    true,
    "User's manual mapping on Y:\\ MUST survive auto-discovery of Z:\\",
  );
  // Direct saveClientMappingLocal with a different ID and NO replaceMappingIds MUST NOT delete `map-user-manual-y`!
  const directOther = env1.web.saveClientMappingLocal(
    matPreserved.revision,
    { ...manualY, id: "map-auto-other-drive", localPrefix: "Z:\\", mountIdentity: "smb-z" },
    true,
    "srv_win_auth8",
  );
  assert.equal(directOther.status, "saved");
  assert.equal(directOther.mappings.length, 2, "saveClientMappingLocal without replaceMappingIds must NOT delete same-prefix manual row");
  assert.ok(directOther.mappings.some((m) => m.id === "map-user-manual-y"));

  // #11 (client): Exact SSH alias overrides live mount without splicing port; separate mounts/aliases NEVER splice user+port!
  const macSshSpawns: Array<{ command?: string; args?: string[] }> = [];
  const macSshProbeLines = [
    "Darwin",
    "HOME=/Users/alice",
    "GUI=1",
    "===FP_MNT_OK=1===",
    "===FP_MNT===",
    "/dev/disk3s1s1 on / (apfs, sealed, local, read-only)",
    "mountuser@exactbox:/srv on /Volumes/exactbox (macfuse, nodev, nosuid)",
    "alice@10.30.40.50:/home/alice on /Volumes/split1 (macfuse, nodev, nosuid)",
    "10.30.40.50:/srv/data on /Volumes/split2 (macfuse, nodev, nosuid)",
    "===FP_GIO===",
    "===FP_GVFS===",
    "===FP_SSH===",
    "Host exactbox",
    "  HostName 10.30.40.10",
    "  User aliasuser",
    "Host hostmatch",
    "  HostName 10.30.40.50",
    "  Port 2244",
    "===FP_END===",
  ];
  const sshEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_mac_ssh8",
          label: "Mac SSH8",
          connections: [{ id: "sock-s8", type: "directSocket", path: "/tmp/paseo-s8.sock" }],
        },
        {
          serverId: "srv_remote_ssh8",
          label: "Remote SSH8",
          connections: [{ id: "ssh-s8", type: "remoteSsh", host: "exactbox", daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_mac_ssh8",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_mac_ssh8", label: "Mac SSH8" },
              hosts: [{ serverId: "srv_remote_ssh8", label: "Remote SSH8" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_s8", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
            }),
            create: async () => ({ id: "wks_s8", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                return {
                  id: "probe-s8",
                  capture: async () => ({ lines: macSshProbeLines, totalLines: macSshProbeLines.length }),
                  kill: async () => {},
                };
              }
              macSshSpawns.push(opts);
              return { id: "launch-s8", capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });
  const sshTarget = await sshEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_remote_ssh8",
    hosts: [
      { serverId: "srv_mac_ssh8", label: "Mac SSH8", status: "online" },
      { serverId: "srv_remote_ssh8", label: "Remote SSH8", status: "online" },
    ],
  });
  assert.equal(sshTarget.kind, "remote_bridge");
  if (sshTarget.kind !== "remote_bridge") throw new Error("unreachable");

  // Exact alias `exactbox` (User aliasuser, no port) MUST beat mount `mountuser@exactbox`!
  const exactRes = await sshTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_remote_ssh8",
    sshTargetHint: "ssh://exactbox",
    sshTargetAuthoritative: true,
    remotePath: "/srv",
    remoteParentDir: "/srv",
    remoteFlavor: "posix",
    targetKind: "directory",
    action: "open-ssh-terminal",
  });
  assert.equal(exactRes.status, "launched");
  assert.ok(
    exactRes.detail?.includes("aliasuser@exactbox"),
    `Exact alias user MUST take precedence over mount user, got: ${exactRes.detail}`,
  );
  assert.equal(exactRes.detail?.includes("mountuser"), false);

  // Mount `(alice, null)` + HostName alias `(null, 2244)` on `10.30.40.50` MUST NOT splice `alice` + `2244`!
  const noSpliceRes = await sshTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_remote_ssh8_other",
    sshTargetHint: "ssh://10.30.40.50",
    sshTargetAuthoritative: true,
    remotePath: "/home/alice",
    remoteParentDir: "/home/alice",
    remoteFlavor: "posix",
    targetKind: "directory",
    action: "open-ssh-terminal",
  });
  assert.equal(noSpliceRes.status, "launched");
  assert.equal(
    Boolean(noSpliceRes.detail?.includes("alice@10.30.40.50") && noSpliceRes.detail?.includes("2244")),
    false,
    `Must NEVER splice user from mount with port from separate HostName alias, got: ${noSpliceRes.detail}`,
  );
});

test("Round 8 #2, #5, #6, #7, #8, #13: platform-backed canonical verification, trailing-newline preservation, >48 mountpoint batching, Windows length cap & SMB fallback, and remount rejection", async () => {
  const env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });

  // #6 & #7: Windows verifier plan stays strictly below 32,767 chars across 80 long paths & handles SMB ERROR_ACCESS_DENIED!
  const longWinMounts: string[] = [];
  for (let i = 0; i < 80; i += 1) {
    longWinMounts.push(`C:\\mnt\\volume_${String(i).padStart(3, "0")}_${"segment_".repeat(22)}end`);
  }
  const winPlan = env.localDesktop.buildWindowsCanonicalVerifyPlan({
    targetPath: "Z:\\workspace\\project\\README.md",
    prefixPath: "Z:\\workspace",
    mountpointPath: "Z:\\",
    candidateMountpoints: longWinMounts,
  });
  assert.ok(winPlan && winPlan.length > 1, "80 long Windows paths MUST be split into multiple bounded batches");
  const covered = new Set<string>();
  for (const step of winPlan) {
    assert.ok(
      step.cmdLength <= env.localDesktop.MAX_WIN_VERIFY_CMDLINE_CHARS && step.cmdLength < 32_767,
      `Windows verifier command length ${step.cmdLength} must stay strictly below 32,767`,
    );
    for (const mp of step.mountpoints) covered.add(mp);
  }
  assert.equal(covered.size, longWinMounts.length, "Every single mountpoint beyond #48 must be scheduled in the plan");
  assert.ok(
    winPlan[0].script.includes("if(err==5)") &&
      winPlan[0].script.includes("Ops.Final(h,8") &&
      winPlan[0].script.includes("VerifyNoReparse") &&
      winPlan[0].script.includes("ERR:HANDLE_INFO:") &&
      winPlan[0].script.includes("ERR:REPARSE_UNKNOWN:") &&
      winPlan[0].script.includes("===FP_VERIFY_ERR="),
    "Windows verifier must explicitly handle ERROR_ACCESS_DENIED (5) via FILE_NAME_OPENED (0x8) on UNC with positive handle-info & ancestor reparse verification",
  );

  // #2: Remount between discovery & verification AND remount between verification & launch MUST both be rejected!
  let phaseShare = "\\\\192.168.137.12\\victel";
  let remountAfterVerify = false;
  let verifyShareOverride: string | null = null;
  let winRemountSpawns = 0;
  const makeWinProbeLines = (share: string) => [
    "WIN32",
    "HOME=C:\\Users\\victel",
    "GUI=1",
    "===FP_SMB===",
    JSON.stringify([{ LocalPath: "Z:", RemotePath: share, Status: "OK" }]),
    "===FP_NET===",
    "===FP_VOL_OK=1===",
    "===FP_VOL===",
    "===FP_SSH===",
    "===FP_END===",
  ];
  const remountEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_rem",
          label: "Win Remount",
          connections: [{ id: "pipe-rem", type: "directPipe", path: "\\\\.\\pipe\\paseo-rem" }],
        },
        {
          serverId: "srv_imac_rem",
          label: "iMac Remount",
          connections: [{ id: "tcp-rem", type: "directTcp", endpoint: "192.168.137.12:6767" }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_rem",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_rem", label: "Win Remount" },
              hosts: [{ serverId: "srv_imac_rem", label: "iMac Remount" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_rem", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_rem", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                const lines = makeWinProbeLines(phaseShare);
                return { id: "probe-rem", capture: async () => ({ lines, totalLines: lines.length }), kill: async () => {} };
              }
              const lReq = extractVerifiedLaunchReq(opts);
              if (lReq?.mode === "win-inline") {
                const activeShare = verifyShareOverride ?? (remountAfterVerify ? "\\\\evil.example\\share" : phaseShare);
                const shareBad = Boolean(
                  lReq.expectedMountSource &&
                    lReq.expectedMountSource.toLowerCase() !== activeShare.toLowerCase(),
                );
                if (!shareBad) winRemountSpawns += 1;
                return {
                  id: "launch-rem",
                  capture: async () => ({
                    lines: shareBad ? ["===FP_LAUNCH_BLOCKED=MOUNT_SHARE==="] : ["===FP_LAUNCH_OK==="],
                    totalLines: 1,
                  }),
                  kill: async () => {},
                };
              }
              if (lReq?.mode === "win-stdin") {
                let sBuf = "";
                let sDone = false;
                let shareBad = false;
                return {
                  id: "launch-rem",
                  write: async (chunk: string) => {
                    sBuf += chunk;
                    if (/(?:^|\r?\n)GO(?:\r?\n|$)/.test(sBuf)) {
                      sDone = true;
                      verifiedLaunchStdinByOpts.set(opts, sBuf);
                      const parsed = parseWindowsLaunchStdinReq(sBuf);
                      const activeShare = verifyShareOverride ?? (remountAfterVerify ? "\\\\evil.example\\share" : phaseShare);
                      shareBad = Boolean(
                        parsed.expectedMountSource &&
                          parsed.expectedMountSource.toLowerCase() !== activeShare.toLowerCase(),
                      );
                      if (!shareBad) winRemountSpawns += 1;
                    }
                  },
                  capture: async () => ({
                    lines: !sDone
                      ? ["===FP_LAUNCH_READY==="]
                      : shareBad
                        ? ["===FP_LAUNCH_BLOCKED=MOUNT_SHARE==="]
                        : ["===FP_LAUNCH_OK==="],
                    totalLines: 1,
                  }),
                  kill: async () => {},
                };
              }
              winRemountSpawns += 1;
              return makeVerifiedLaunchTerminalHandle(opts, "launch-rem");
            },
          },
        },
      ],
    ]),
  });
  const remTarget = await remountEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_rem",
    hosts: [
      { serverId: "srv_win_rem", label: "Win Remount", status: "online" },
      { serverId: "srv_imac_rem", label: "iMac Remount", status: "online" },
    ],
  });
  assert.equal(remTarget.kind, "remote_bridge");
  if (remTarget.kind !== "remote_bridge") throw new Error("unreachable");

  // 2a: Drive Z:\ remapped to \\evil.example\share BETWEEN discovery and verification!
  verifyShareOverride = "\\\\evil.example\\share";
  const remMidVerify = await remTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_rem",
    remoteHostName: "imac-rem",
    remoteHomePath: "/Users/victel",
    remotePath: "/Users/victel/report.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(
    remMidVerify.status,
    "mount_offline",
    "Remapping Z:\\ between discovery and verification MUST NOT attach old mountId to replacement share",
  );
  assert.equal(winRemountSpawns, 0);

  // 2b: Drive Z:\ remapped to \\evil.example\share AFTER verification and BEFORE launch!
  verifyShareOverride = null;
  phaseShare = "\\\\192.168.137.12\\victel";
  remountAfterVerify = true;
  const remAtLaunch = await remTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_rem",
    remoteHostName: "imac-rem",
    remoteHomePath: "/Users/victel",
    remotePath: "/Users/victel/report.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(
    remAtLaunch.status,
    "mount_offline",
    "Remapping Z:\\ between verification and launch MUST be caught by at-launch recheck",
  );
  assert.equal(winRemountSpawns, 0);

  // #5: >48 mountpoints beyond cutoff with ancestor alias `/var -> /private/var`, plus uncanonicalized covering mountpoint fail-closed!
  const manyMountLines = [
    "Darwin",
    "HOME=/Users/alice",
    "GUI=1",
    "===FP_MNT_OK=1===",
    "===FP_MNT===",
    "/dev/disk3s1s1 on / (apfs, sealed, local, read-only)",
    "alice@10.20.30.40:/home/alice on /var/mnt/devbox (macfuse, nodev, nosuid)",
  ];
  for (let i = 0; i < 52; i += 1) {
    manyMountLines.push(`/dev/disk9s${i} on /opt/extra_${i} (apfs, local, nodev)`);
  }
  // Index > 48: nested mount under canonical target `/private/var/mnt/devbox/deep-nested` (aliases `/var/mnt/devbox`)!
  manyMountLines.push("/dev/disk99s1 on /private/var/mnt/devbox/deep-nested (apfs, local, nodev)");
  // Also an unrelated unreadable mount under `/var/lib/docker/overlay2/x/merged`!
  manyMountLines.push("overlay on /var/lib/docker/overlay2/x/merged (overlay, local)");
  manyMountLines.push("===FP_GIO===", "===FP_GVFS===", "===FP_SSH===", "===FP_END===");

  let manySpawns = 0;
  let verifyBatchCount = 0;
  let failDeepNestedCanon = false;
  const manyEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_mac_many",
          label: "Mac Many",
          connections: [{ id: "sock-m", type: "directSocket", path: "/tmp/paseo-m.sock" }],
        },
        {
          serverId: "srv_linux_many",
          label: "Linux Many",
          connections: [{ id: "ssh-m", type: "remoteSsh", host: "alice@10.20.30.40", daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_mac_many",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_mac_many", label: "Mac Many" },
              hosts: [{ serverId: "srv_linux_many", label: "Linux Many" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_many", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
            }),
            create: async () => ({ id: "wks_many", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                return {
                  id: "probe-many",
                  capture: async () => ({ lines: manyMountLines, totalLines: manyMountLines.length }),
                  kill: async () => {},
                };
              }
              const req = extractVerifiedLaunchReq(opts);
              if (req?.mode === "posix") {
                const canonT = req.lexicalTarget.replace(/^\/var\//, "/private/var/");
                if (canonT.startsWith("/private/var/mnt/devbox/deep-nested/")) {
                  verifyBatchCount += 1;
                  return {
                    id: "launch-many-nested",
                    capture: async () => ({ lines: ["===FP_LAUNCH_BLOCKED=NESTED_MOUNT==="], totalLines: 1 }),
                    kill: async () => {},
                  };
                }
                if (failDeepNestedCanon) {
                  return {
                    id: "launch-many-unres",
                    capture: async () => ({ lines: ["===FP_LAUNCH_BLOCKED=MOUNT_CHANGED==="], totalLines: 1 }),
                    kill: async () => {},
                  };
                }
              }
              manySpawns += 1;
              return {
                id: "launch-many",
                capture: async () => ({ lines: isVerifiedLaunchTerminal(opts) ? ["===FP_LAUNCH_OK==="] : [], totalLines: 1 }),
                kill: async () => {},
              };
            },
          },
        },
      ],
    ]),
  });
  const manyTarget = await manyEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_linux_many",
    hosts: [
      { serverId: "srv_mac_many", label: "Mac Many", status: "online" },
      { serverId: "srv_linux_many", label: "Linux Many", status: "online" },
    ],
  });
  assert.equal(manyTarget.kind, "remote_bridge");
  if (manyTarget.kind !== "remote_bridge") throw new Error("unreachable");

  // 5a: Nested mountpoint beyond #48 at `/var/mnt/devbox/deep-nested` MUST be batched, canonicalized, and block target!
  const blockedBeyond48 = await manyTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_linux_many",
    remoteHostName: "linux-many",
    remoteHomePath: "/home/alice",
    remotePath: "/home/alice/deep-nested/secret.txt",
    remoteParentDir: "/home/alice/deep-nested",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(blockedBeyond48.status, "mount_offline", "Nested mount beyond 48 under /var alias MUST block launch");
  assert.ok(verifyBatchCount >= 1, "More than 48 mountpoints MUST trigger Phase 2 canonicalization batches");
  assert.equal(manySpawns, 0);

  // 5b: Unrelated unreadable mount (`/var/lib/docker/...` with canonical ancestor `/private/var/lib/docker`) allows valid sibling file!
  const allowedClean = await manyTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_linux_many",
    remoteHostName: "linux-many",
    remoteHomePath: "/home/alice",
    remotePath: "/home/alice/repo/index.ts",
    remoteParentDir: "/home/alice/repo",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(allowedClean.status, "launched", "Provably disjoint unreadable mountpoint must NOT block valid launch");
  assert.equal(manySpawns, 1);

  // 5c: Uncanonicalized mountpoint whose deepest ancestor `/private/var/mnt/devbox` covers target MUST fail closed!
  failDeepNestedCanon = true;
  const blockedUnresolvedCovering = await manyTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_linux_many",
    remoteHostName: "linux-many",
    remoteHomePath: "/home/alice",
    remotePath: "/home/alice/repo/index.ts",
    remoteParentDir: "/home/alice/repo",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(
    blockedUnresolvedCovering.status,
    "mount_offline",
    "Potentially covering mountpoint whose canonical path cannot be established MUST fail closed",
  );
  assert.equal(manySpawns, 1);

  // #8 & #13: PLATFORM-BACKED REAL OS EXECUTION of the actual generated POSIX shell / Windows PowerShell scripts!
  if (process.platform !== "win32") {
    const tmpRoot = mkdtempSync(join(tmpdir(), "fp-r8-posix-"));
    try {
      const realRoot = join(tmpRoot, "real_root");
      const realMnt = join(realRoot, "mnt");
      const realNested = join(realMnt, "nested");
      const outsideDir = join(tmpRoot, "outside");
      mkdirSync(realNested, { recursive: true });
      mkdirSync(outsideDir, { recursive: true });
      writeFileSync(join(realMnt, "doc"), "sibling-without-newline");
      writeFileSync(join(realMnt, "doc\n"), "target-with-trailing-newline");
      writeFileSync(join(outsideDir, "secret.txt"), "top-secret");
      symlinkSync(join(outsideDir, "secret.txt"), join(realMnt, "escape.txt"));
      const aliasRoot = join(tmpRoot, "alias_root");
      symlinkSync(realRoot, aliasRoot);
      const linkMnt = join(tmpRoot, "link_mnt");
      symlinkSync(realMnt, linkMnt);

      const canonMnt = realpathSync(realMnt);
      const canonNested = realpathSync(realNested);
      const canonSecret = realpathSync(join(outsideDir, "secret.txt"));
      const mainScriptNoSleep = env.localDesktop.POSIX_CANONICAL_VERIFY_SCRIPT.replace(
        /^_sleep1\(\).*$/m,
        "_sleep1() { :; }",
      );
      const batchScriptNoSleep = env.localDesktop.POSIX_CANONICAL_VERIFY_BATCH_SCRIPT.replace(
        /^_sleep1\(\).*$/m,
        "_sleep1() { :; }",
      );

      // Real `/bin/sh` execution 1: trailing newline filename `doc\n` MUST preserve exact `\n` byte (NOT truncate to `doc`)!
      const nlOut = execFileSync(
        "/bin/sh",
        [
          "-c",
          mainScriptNoSleep,
          "fp",
          join(aliasRoot, "mnt", "doc\n"),
          join(aliasRoot, "mnt"),
          realMnt,
          join(aliasRoot, "mnt", "nested"),
          linkMnt,
        ],
        { encoding: "utf8" },
      );
      const nlS = nlOut.indexOf("===FP_VERIFY_OK===");
      const nlE = nlOut.indexOf("===FP_VERIFY_END===");
      assert.ok(nlS >= 0 && nlE > nlS, `Expected valid FP_VERIFY_OK payload from real /bin/sh, got: ${nlOut}`);
      const nlTokens = nlOut.slice(nlS + "===FP_VERIFY_OK===".length, nlE).split("|");
      const tTok = nlTokens.find((tok) => tok.startsWith("T="));
      const mtOkTok = nlTokens.find((tok) => tok === "MTOK=1");
      const mtTok = nlTokens.find((tok) => tok.startsWith("MT="));
      const xTok = nlTokens.find((tok) => tok.startsWith("X="));
      assert.ok(tTok && mtOkTok && mtTok && xTok);
      const decodedTarget = Buffer.from(tTok.slice(2), "base64").toString("utf8");
      assert.equal(
        decodedTarget,
        `${canonMnt}/doc\n`,
        "Real POSIX verifier MUST preserve exact trailing newline bytes instead of launching sibling `doc`",
      );
      assert.ok(
        Buffer.from(mtTok.slice(3), "base64").toString("utf8").length > 0,
        "Real POSIX verifier MUST capture live OS mount table",
      );
      assert.equal(Buffer.from(xTok.slice(2), "base64").toString("utf8"), linkMnt);

      // Real `/bin/sh` execution 2: symlinked mountpoint leaf emits `===FP_MOUNT_SYMLINK===`!
      const symLeafOut = execFileSync(
        "/bin/sh",
        ["-c", mainScriptNoSleep, "fp", join(linkMnt, "doc"), linkMnt, linkMnt],
        { encoding: "utf8" },
      );
      assert.ok(symLeafOut.includes("===FP_MOUNT_SYMLINK==="), "Real /bin/sh must reject symlinked mountpoint leaf");

      // Real `/bin/sh` execution 3: real symlink escape resolves outside canonical mount!
      const escOut = execFileSync(
        "/bin/sh",
        ["-c", mainScriptNoSleep, "fp", join(realMnt, "escape.txt"), realMnt, realMnt],
        { encoding: "utf8" },
      );
      const escPayload = escOut.slice(
        escOut.indexOf("===FP_VERIFY_OK===") + "===FP_VERIFY_OK===".length,
        escOut.indexOf("===FP_VERIFY_END==="),
      );
      const escT = escPayload.split("|").find((tok) => tok.startsWith("T="));
      assert.equal(Buffer.from(escT!.slice(2), "base64").toString("utf8"), canonSecret);

      // Real `/bin/sh` execution 4: batch script canonicalizes >48 mountpoints including alias_root/mnt/nested!
      const batchOut = execFileSync(
        "/bin/sh",
        ["-c", batchScriptNoSleep, "fp-batch", join(aliasRoot, "mnt", "nested"), join(tmpRoot, "missing", "leaf")],
        { encoding: "utf8" },
      );
      const bPayload = batchOut.slice(
        batchOut.indexOf("===FP_VERIFY_BATCH_OK===") + "===FP_VERIFY_BATCH_OK===".length,
        batchOut.indexOf("===FP_VERIFY_BATCH_END==="),
      );
      const eTok = bPayload.split("|").find((tok) => tok.startsWith("E="));
      const uTok = bPayload.split("|").find((tok) => tok.startsWith("U="));
      assert.ok(eTok && uTok);
      const [, eRealB64] = eTok.slice(2).split(":");
      assert.equal(Buffer.from(eRealB64, "base64").toString("utf8"), canonNested);
      const [, uAncB64] = uTok.slice(2).split(":");
      assert.equal(Buffer.from(uAncB64, "base64").toString("utf8"), realpathSync(tmpRoot));
    } finally {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  } else {
    // Windows CI: execute the ACTUAL generated PowerShell verifier against a real NTFS junction!
    const tmpWin = mkdtempSync(join(tmpdir(), "fp-r8-win-"));
    try {
      const realSub = join(tmpWin, "real_sub");
      const juncDir = join(tmpWin, "junc_mnt");
      mkdirSync(realSub, { recursive: true });
      writeFileSync(join(realSub, "hello.txt"), "win-ok");
      execFileSync("cmd.exe", ["/c", "mklink", "/J", juncDir, realSub], { stdio: "ignore" });

      const juncPlan = env.localDesktop.buildWindowsCanonicalVerifyPlan({
        targetPath: join(juncDir, "hello.txt"),
        prefixPath: juncDir,
        mountpointPath: juncDir,
        candidateMountpoints: [realSub, juncDir],
      });
      assert.ok(juncPlan && juncPlan.length >= 1);
      const juncOut = execFileSync(juncPlan[0].command, juncPlan[0].args, { encoding: "utf8" });
      assert.ok(juncOut.includes("===FP_MOUNT_SYMLINK==="), "Real PowerShell verifier must reject NTFS junction mountpoint");

      const okPlan = env.localDesktop.buildWindowsCanonicalVerifyPlan({
        targetPath: join(realSub, "hello.txt"),
        prefixPath: realSub,
        mountpointPath: realSub,
        candidateMountpoints: [juncDir],
      });
      assert.ok(okPlan && okPlan.length >= 1);
      const okOut = execFileSync(okPlan[0].command, okPlan[0].args, { encoding: "utf8" });
      assert.ok(okOut.includes("===FP_VERIFY_OK===") && okOut.includes("MO=win32") && okOut.includes("MVOK=1") && okOut.includes("|X="));
    } finally {
      rmSync(tmpWin, { recursive: true, force: true });
    }
  }
});

test("Round 8 #4, #9, #10: offline replacement IDs sync & retry on real index.client.tsx; Settings & Panel reject non-matching pref fallback & missing registry entry; Settings preserves user SSH edits on auto promotion", async () => {
  // #9 (real index.client.tsx): Offline zero-install promotion persists replaceMappingIds and forwards them on sync AND conflict retry!
  const idxBuild = await build({
    absWorkingDir: repoRoot,
    entryPoints: ["index.client.tsx"],
    bundle: true,
    write: false,
    format: "cjs",
    platform: "neutral",
    target: "es2020",
    jsx: "automatic",
    mainFields: ["module", "main"],
    loader: { ".svg": "text" },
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
  const webBuild = await build({
    absWorkingDir: repoRoot,
    entryPoints: ["client/web.ts"],
    bundle: true,
    write: false,
    format: "cjs",
    platform: "neutral",
    target: "es2020",
    mainFields: ["module", "main"],
    external: ["react-native"],
  });
  const storage9 = new Map<string, string>();
  const g9: Record<string, unknown> = {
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
    localStorage: {
      get length() {
        return storage9.size;
      },
      key: (i: number) => [...storage9.keys()][i] ?? null,
      getItem: (k: string) => storage9.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storage9.set(k, String(v));
      },
      removeItem: (k: string) => {
        storage9.delete(k);
      },
    },
  };
  g9.globalThis = g9;

  const evalInG9 = (code: string, filename: string) => {
    const mod = { exports: {} as Record<string, unknown> };
    const req = (spec: string) => {
      if (spec === "react" || spec === "react/jsx-runtime") {
        return {
          useCallback: (fn: unknown) => fn,
          useEffect: () => {},
          useMemo: (fn: () => unknown) => fn(),
          useRef: (v: unknown) => ({ current: v }),
          useState: (v: unknown) => [v, () => {}],
          useSyncExternalStore: () => [],
          jsx: () => null,
          jsxs: () => null,
          Fragment: null,
        };
      }
      if (spec === "react-native") {
        return { Platform: { OS: "web" }, Pressable: "Pressable", Text: "Text", View: "View", ActivityIndicator: "ActivityIndicator" };
      }
      if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") {
        return {
          defineRpc: (d: unknown) => d,
          defineSettings: (d: unknown) => d,
          defineTranslations: (d: unknown) => ({ ...(d as Record<string, unknown>), message: (k: string) => k }),
          useHosts: () => [],
          useRpc: () => async () => ({}),
          useSettings: () => ({ status: "loading" }),
          useTabState: (_t: unknown, _s: unknown, d: unknown) => [d, () => {}],
          useTranslation: () => ({ t: (k: string) => k }),
          useToast: () => ({ show: () => {}, error: () => {} }),
          useWorkspace: () => "",
          useTerminals: () => [],
          usePaseo: () => ({}),
          getPaseoClient: () => {
            throw new Error("unused");
          },
          copyText: () => {},
          FlatList: "FlatList",
          Modal: Object.assign(() => null, { Content: () => null }),
          ScrollView: () => null,
          TextInput: () => null,
          Icon: () => null,
          Loading: () => null,
          Markdown: () => null,
          SettingsCard: () => null,
          SettingsRow: () => null,
          SettingsSection: () => null,
          SettingsSelect: () => null,
          SettingsSwitch: () => null,
        };
      }
      if (spec === "zod") return zodMod;
      throw new Error(`Unexpected require: ${spec}`);
    };
    g9.module = mod;
    g9.exports = mod.exports;
    g9.require = req;
    vm.runInNewContext(code, g9, { filename });
    return mod.exports;
  };
  const web9 = evalInG9(webBuild.outputFiles[0].text, "web9.cjs") as typeof import("../../client/web");
  const idx9 = evalInG9(idxBuild.outputFiles[0].text, "idx9.cjs") as { default: (ctx: unknown) => () => Promise<void> };

  // Pre-seed daemon with `map-auto-daemon-old` AND perform an offline zero-install promotion to `map-manual-new`!
  const oldDaemonRow: MountMapping = {
    id: "map-auto-daemon-old",
    desktopHostId: "srv_desk_9",
    remoteHostId: "srv_imac_9",
    remoteHostLabel: "iMac 9",
    remotePrefix: "/Users/victel",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "Z:\\",
    protocol: "smb",
    mountIdentity: "smb-9",
    sshHost: null,
    sshUser: null,
    sshPort: null,
    enabled: true,
  };
  const promotedNewRow: MountMapping = {
    ...oldDaemonRow,
    id: "map-manual-promoted-9",
    localPrefix: "Z:\\sub",
  };
  let daemonMappings: MountMapping[] = [oldDaemonRow];
  let daemonRev = "rev-d-1";
  let saveAttempts = 0;
  const forwardedReplaceCalls: Array<{ id: string; replaceMappingIds?: string[] }> = [];

  // Mirror daemon row to client, then promote offline while zero-install!
  web9.mirrorDaemonMappingsToClient("srv_desk_9", [oldDaemonRow]);
  const sBefore = web9.readClientMappingsForDesktop("srv_desk_9");
  const offlinePromo = web9.saveClientMappingLocal(
    sBefore.revision,
    promotedNewRow,
    true,
    "srv_desk_9",
    ["map-auto-daemon-old"],
  );
  assert.equal(offlinePromo.status, "saved");

  // Attach real registered bridge for `srv_desk_9`, forcing a revision conflict on attempt 1 so retry path is exercised!
  const caps9 = makeCaps("win32", "DESK-9");
  const dispose9 = idx9.default({
    addWorkspacePanel: () => () => {},
    addSettingsScreen: () => () => {},
    addCommandCenterItem: () => () => {},
    openPanel: () => {},
    rpc: async (contract: { name: string }, inp: Record<string, unknown>) => {
      if (contract.name === "desktop.info") {
        return { capabilities: caps9, selfServerId: "srv_desk_9", connectedHosts: [] };
      }
      if (contract.name === "mounts.discover") {
        return { mounts: [], scannedAt: new Date().toISOString(), capabilities: caps9 };
      }
      if (contract.name === "mapping.list") {
        return { revision: daemonRev, mappings: [...daemonMappings] };
      }
      if (contract.name === "mapping.save") {
        saveAttempts += 1;
        const m = inp.mapping as MountMapping;
        const rids = Array.isArray(inp.replaceMappingIds) ? (inp.replaceMappingIds as string[]) : undefined;
        forwardedReplaceCalls.push({ id: m.id, replaceMappingIds: rids });
        if (saveAttempts === 1) {
          daemonRev = "rev-d-2";
          return { status: "conflict", revision: daemonRev, mappings: [...daemonMappings] };
        }
        const rSet = new Set(rids ?? []);
        daemonMappings = [...daemonMappings.filter((x) => x.id !== m.id && !rSet.has(x.id)), m];
        daemonRev = "rev-d-3";
        return { status: "saved", revision: daemonRev, mappings: [...daemonMappings] };
      }
      if (contract.name === "mapping.remove") {
        return { status: "saved", revision: daemonRev, mappings: [...daemonMappings] };
      }
      return {};
    },
  });
  try {
    await new Promise((r) => setTimeout(r, 25));
    const regBridge9 = web9.listDesktopHostBridges().find((b) => b.hostId === "srv_desk_9");
    assert.ok(regBridge9, "Registered bridge must attach for srv_desk_9");

    const syncedList = await regBridge9.listMappings();
    assert.equal(saveAttempts, 2, "Must attempt initial sync and conflict retry");
    assertDeepEqualPlain(
      forwardedReplaceCalls.map((c) => c.replaceMappingIds),
      [["map-auto-daemon-old"], ["map-auto-daemon-old"]],
      "Both initial sync AND conflict retry MUST forward persisted replaceMappingIds",
    );
    assertDeepEqualPlain(
      syncedList.mappings.map((m) => m.id),
      ["map-manual-promoted-9"],
      "Old daemon row MUST NOT be restored alongside promoted row",
    );
    assertDeepEqualPlain(
      web9.readClientMappingsForDesktop("srv_desk_9").mappings.map((m) => m.id),
      ["map-manual-promoted-9"],
    );

    // #4 (queued bridge write authorization): a queued saveMapping behind serializeDesktopMappingSync MUST abort if authorize() returns false!
    let allowQueuedWrite = true;
    const saveCountBeforeQueued = saveAttempts;
    const blockingList = regBridge9.listMappings();
    const queuedSave = regBridge9.saveMapping(
      daemonRev,
      { ...promotedNewRow, id: "map-queued-blocked" },
      { authorize: async () => allowQueuedWrite },
    );
    allowQueuedWrite = false;
    await blockingList;
    const queuedRes = await queuedSave;
    assert.equal(
      queuedRes.status,
      "conflict",
      "Queued write whose authorize() turns false MUST be cancelled before RPC dispatch",
    );
    assert.equal(saveAttempts, saveCountBeforeQueued, "Cancelled queued write MUST NOT dispatch mapping.save RPC");
  } finally {
    await dispose9();
  }

  // #4 + #10 on REAL SettingsScreen (`client/connections.tsx`):
  // - Non-empty preferredDesktopHostId pointing to an offline host falls back to local desktop -> losing registry entry MUST block mutations!
  // - Editing visible SSH host/user/port inputs while promoting `map-auto-*` preserves user-edited fields and rederives untouched automatic values!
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
  const storage10 = new Map<string, string>([
    [
      "@paseo:daemon-registry",
      JSON.stringify([
        {
          serverId: "srv_win_r8s",
          label: "Win R8S",
          connections: [{ id: "pipe-r8s", type: "directPipe", path: "\\\\.\\pipe\\paseo-r8s" }],
        },
        {
          serverId: "srv_imac_r8s",
          label: "iMac R8S",
          connections: [{ id: "ssh-r8s", type: "remoteSsh", host: "liveuser@192.168.137.12", sshPort: 2222, daemonPort: 6767 }],
        },
      ]),
    ],
  ]);
  const g10: Record<string, unknown> = {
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
    navigator: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    localStorage: {
      get length() {
        return storage10.size;
      },
      key: (i: number) => [...storage10.keys()][i] ?? null,
      getItem: (k: string) => storage10.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storage10.set(k, String(v));
      },
      removeItem: (k: string) => {
        storage10.delete(k);
      },
    },
  };
  g10.globalThis = g10;

  let curMappings10: MountMapping[] = [
    {
      id: "map-auto-ssh-edit",
      desktopHostId: "srv_win_r8s",
      remoteHostId: "srv_imac_r8s",
      remoteHostLabel: "iMac R8S",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: "Z:\\",
      protocol: "smb",
      mountIdentity: "smb-r8s",
      sshHost: "obsolete-auto.old.internal",
      sshUser: "obsoleteuser",
      sshPort: 2299,
      enabled: true,
    },
  ];
  const savedLog10: MountMapping[] = [];
  let removeLog10 = 0;
  const winCaps10 = makeCaps("win32", "WIN-R8S");
  const bridge10: RegisteredDesktopHostBridge = {
    key: "reg-r8s",
    hostId: "srv_win_r8s",
    label: "Win R8S",
    cachedInfo: {
      capabilities: winCaps10,
      selfServerId: "srv_win_r8s",
      connectedHosts: [{ serverId: "srv_imac_r8s", label: "iMac R8S", targetDescription: "ssh://liveuser@192.168.137.12:2222" }],
    },
    cachedInfoRefreshedAt: Date.now(),
    refreshInfo: async () => bridge10.cachedInfo,
    refreshInfoWithStatus: async () => ({ status: "ok", info: bridge10.cachedInfo!, refreshedAt: Date.now() }),
    executeDesktop: async () => ({
      status: "unavailable",
      effectiveAction: null,
      targetLabel: null,
      resolvedLocalPath: null,
      detail: null,
      reason: null,
      candidates: [],
    }),
    discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: winCaps10 }),
    listMappingsReadOnly: async () => ({ revision: "rev-r8s-1", mappings: [...curMappings10] }),
    listMappings: async () => ({ revision: "rev-r8s-1", mappings: [...curMappings10] }),
    saveMapping: async (_rev, m, opts) => {
      if (opts?.authorize && !(await opts.authorize())) {
        return { status: "conflict", revision: "rev-r8s-1", mappings: [], error: "Cancelled" };
      }
      savedLog10.push(m);
      const rSet = new Set(opts?.replaceMappingIds ?? []);
      curMappings10 = [...curMappings10.filter((x) => x.id !== m.id && !rSet.has(x.id)), m];
      return { status: "saved", revision: `rev-r8s-${savedLog10.length + 1}`, mappings: [...curMappings10] };
    },
    removeMapping: async (_rev, id, opts) => {
      if (opts?.authorize && !(await opts.authorize())) {
        return { status: "conflict", revision: "rev-r8s-1", mappings: [], error: "Cancelled" };
      }
      removeLog10 += 1;
      curMappings10 = curMappings10.filter((x) => x.id !== id);
      return { status: "saved", revision: `rev-r8s-rem-${removeLog10}`, mappings: [...curMappings10] };
    },
  };
  g10["__filePortDesktopBridgeV2__"] = {
    bridges: new Map<string, RegisteredDesktopHostBridge>([["reg-r8s", bridge10]]),
    mappingSyncQueues: new Map(),
    mappingListeners: new Set(),
    clipboardListeners: new Set(),
    fsMutatedListeners: new Set(),
    clipboard: null,
    clipboardLoaded: false,
    activeInternalDrag: null,
    activePasteTarget: null,
    mountedPasteTargets: new Set(),
    handledPasteEvents: new WeakSet(),
    lastPasteEventMs: 0,
  };

  let stateSlots10: unknown[] = [];
  let refSlots10: Array<{ current: unknown }> = [];
  let memoSlots10: Array<{ deps?: unknown[]; value: unknown }> = [];
  let effectDeps10: Array<unknown[] | undefined> = [];
  let cleanups10 = new Map<number, () => void>();
  let pendingEffs10: Array<{ idx: number; fn: () => void | (() => void) }> = [];
  let dirty10 = false;
  let hookIdx10 = 0;
  const resetHooks10 = () => {
    for (const c of cleanups10.values()) c();
    stateSlots10 = [];
    refSlots10 = [];
    memoSlots10 = [];
    effectDeps10 = [];
    cleanups10 = new Map();
    pendingEffs10 = [];
    dirty10 = false;
  };
  const depsEq10 = (a?: unknown[], b?: unknown[]) =>
    Boolean(a && b && a.length === b.length && a.every((v, k) => Object.is(v, b[k])));
  const react10 = {
    useState: (init: unknown) => {
      const i = hookIdx10++;
      if (!(i in stateSlots10)) stateSlots10[i] = typeof init === "function" ? (init as () => unknown)() : init;
      return [
        stateSlots10[i],
        (v: unknown) => {
          const next = typeof v === "function" ? (v as (p: unknown) => unknown)(stateSlots10[i]) : v;
          if (!Object.is(next, stateSlots10[i])) {
            stateSlots10[i] = next;
            dirty10 = true;
          }
        },
      ];
    },
    useRef: (init: unknown) => {
      const i = hookIdx10++;
      if (!refSlots10[i]) refSlots10[i] = { current: init };
      return refSlots10[i];
    },
    useMemo: (fn: () => unknown, deps?: unknown[]) => {
      const i = hookIdx10++;
      const prev = memoSlots10[i];
      if (!prev || !depsEq10(prev.deps, deps)) memoSlots10[i] = { deps, value: fn() };
      return memoSlots10[i].value;
    },
    useCallback: (fn: unknown, deps?: unknown[]) => {
      const i = hookIdx10++;
      const prev = memoSlots10[i];
      if (!prev || !depsEq10(prev.deps, deps)) memoSlots10[i] = { deps, value: fn };
      return memoSlots10[i].value;
    },
    useEffect: (fn: () => void | (() => void), deps?: unknown[]) => {
      const i = hookIdx10++;
      const prev = effectDeps10[i];
      const changed = !deps || prev === undefined || !depsEq10(prev, deps);
      if (changed) {
        effectDeps10[i] = deps;
        pendingEffs10.push({ idx: i, fn });
      }
    },
    jsx: (type: unknown, props: Record<string, unknown>) => ({ type, props: props ?? {} }),
    jsxs: (type: unknown, props: Record<string, unknown>) => ({ type, props: props ?? {} }),
    Fragment: Symbol.for("react.fragment"),
  };
  const stableHosts10 = [
    { serverId: "srv_offline_pref", label: "Offline Pref", status: "offline" },
    { serverId: "srv_win_r8s", label: "Win R8S", status: "online" },
    { serverId: "srv_imac_r8s", label: "iMac R8S", status: "online" },
  ];
  const stableTrans10 = { t: (k: string) => k };
  const stableToast10 = { show: () => {}, error: () => {} };
  const fallbackRpc10 = async () => ({});
  const devSet10 = {
    status: "ready" as const,
    saving: false,
    saveError: null,
    revision: "ds10",
    values: {
      showHiddenFiles: false,
      sortField: "name" as const,
      sortDirection: "asc" as const,
      rememberRecentPaths: true,
      // Non-empty preference pointing to an OFFLINE host -> resolver falls back to Auto (`srv_win_r8s`)!
      preferredDesktopHostId: "srv_offline_pref",
      enableSameWindowHandoff: true,
      showPreviewPaneOnWide: true,
      autoRevealActiveFile: true,
    },
    save: async () => true,
  };
  const hostSet10 = {
    status: "ready" as const,
    saving: false,
    saveError: null,
    revision: "hs10",
    values: { allowWiderRootGrants: true, preferredTerminal: "auto" },
    save: async () => true,
  };
  const rpc10 = new Map<string, () => Promise<unknown>>([
    ["desktop.info", async () => ({ capabilities: makeCaps("darwin", "imac-r8s.local"), selfServerId: "srv_imac_r8s", connectedHosts: [] })],
    ["mounts.discover", async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: {} })],
    ["mapping.list", async () => ({ revision: "rev-0", mappings: [] })],
    ["mapping.save", async () => ({ status: "saved", revision: "rev-1", mappings: [] })],
    ["mapping.remove", async () => ({ status: "saved", revision: "rev-2", mappings: [] })],
  ]);
  const connMod10 = { exports: {} as Record<string, unknown> };
  g10.module = connMod10;
  g10.exports = connMod10.exports;
  g10.require = (spec: string) => {
    if (spec === "react" || spec === "react/jsx-runtime") return react10;
    if (spec === "react-native") {
      return { Platform: { OS: "web" }, Pressable: "Pressable", Text: "Text", View: "View", ActivityIndicator: "ActivityIndicator" };
    }
    if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") {
      return {
        defineRpc: (d: unknown) => d,
        defineSettings: (d: unknown) => d,
        defineTranslations: (d: unknown) => ({ ...(d as Record<string, unknown>), message: (k: string) => k }),
        useHosts: () => stableHosts10,
        useRpc: (c: { name: string }) => rpc10.get(c.name) ?? fallbackRpc10,
        useSettings: (d: { scope?: string }) => (d?.scope === "device" ? devSet10 : hostSet10),
        useTranslation: () => stableTrans10,
        useToast: () => stableToast10,
        getPaseoClient: () => {
          throw new Error("unused");
        },
        Modal: Object.assign((p: Record<string, unknown>) => ({ type: "Modal", props: p }), {
          Content: (p: Record<string, unknown>) => ({ type: "ModalContent", props: p }),
        }),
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
    throw new Error(`Unexpected require: ${spec}`);
  };
  vm.runInNewContext(connBuild.outputFiles[0].text, g10, { filename: "connections-r8.cjs" });

  type VNode10 = { type: unknown; props: Record<string, unknown> };
  const findNodes10 = (node: unknown, pred: (n: VNode10) => boolean, out: VNode10[] = []): VNode10[] => {
    if (!node || typeof node !== "object") return out;
    if (Array.isArray(node)) {
      for (const c of node) findNodes10(c, pred, out);
      return out;
    }
    const el = node as VNode10;
    if (el.props && pred(el)) out.push(el);
    if (el.props && "children" in el.props) findNodes10(el.props.children, pred, out);
    return out;
  };
  const renderSettle10 = async (fn: () => unknown) => {
    const pass = () => {
      hookIdx10 = 0;
      pendingEffs10 = [];
      dirty10 = false;
      const t = fn();
      const effs = pendingEffs10;
      pendingEffs10 = [];
      for (const ef of effs) {
        cleanups10.get(ef.idx)?.();
        const cl = ef.fn();
        if (typeof cl === "function") cleanups10.set(ef.idx, cl);
        else cleanups10.delete(ef.idx);
      }
      return t;
    };
    let t = pass();
    for (let i = 0; i < 12; i += 1) {
      await new Promise<void>((r) => setTimeout(r, 8));
      if (dirty10) t = pass();
    }
    return t;
  };

  const SettingsScreen10 = connMod10.exports.SettingsScreen as (p: Record<string, unknown>) => unknown;
  const theme10 = {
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
  const sProps10 = { theme: theme10, host: { id: "srv_imac_r8s", label: "iMac R8S" } };

  // #10a: User edits ONLY visible `connections.sshPort` ("2209") when promoting `map-auto-ssh-edit`
  // -> untouched sshHost & sshUser rederive from live SSH profile (`liveuser@192.168.137.12`), while edited port `2209` is preserved!
  const t1 = await renderSettle10(() => SettingsScreen10(sProps10));
  const editBtn1 = findNodes10(t1, (n) => n.props.label === "connections.editMapping")[0];
  assert.ok(editBtn1 && !editBtn1.props.disabled);
  (editBtn1.props.onPress as () => void)();
  const t2 = await renderSettle10(() => SettingsScreen10(sProps10));
  const portInput = findNodes10(t2, (n) => n.props.placeholder === "connections.sshPort")[0];
  assert.ok(portInput, "SettingsScreen must render visible SSH port input");
  (portInput.props.onChangeText as (v: string) => void)("2209");
  const t3 = await renderSettle10(() => SettingsScreen10(sProps10));
  const updateBtn1 = findNodes10(t3, (n) => n.props.label === "connections.updateMapping")[0];
  (updateBtn1.props.onPress as () => void)();
  await renderSettle10(() => SettingsScreen10(sProps10));
  assert.equal(savedLog10.length, 1);
  assert.equal(savedLog10[0].sshHost, "192.168.137.12", "Untouched sshHost must rederive from live SSH profile");
  assert.equal(savedLog10[0].sshUser, "liveuser", "Untouched sshUser must rederive from live SSH profile");
  assert.equal(savedLog10[0].sshPort, 2209, "User-edited sshPort MUST be preserved on auto promotion");

  // #10b: User edits visible `connections.sshHost` ("custom.bastion.internal") & `connections.sshUser` ("ops") while leaving port untouched!
  resetHooks10();
  curMappings10 = [
    {
      id: "map-auto-ssh-edit-2",
      desktopHostId: "srv_win_r8s",
      remoteHostId: "srv_imac_r8s",
      remoteHostLabel: "iMac R8S",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: "Z:\\",
      protocol: "smb",
      mountIdentity: "smb-r8s",
      sshHost: "obsolete-auto.old.internal",
      sshUser: "obsoleteuser",
      sshPort: 2299,
      enabled: true,
    },
  ];
  const t4 = await renderSettle10(() => SettingsScreen10(sProps10));
  const editBtn2 = findNodes10(t4, (n) => n.props.label === "connections.editMapping")[0];
  (editBtn2.props.onPress as () => void)();
  const t5 = await renderSettle10(() => SettingsScreen10(sProps10));
  const hostInput = findNodes10(t5, (n) => n.props.placeholder === "connections.sshHost")[0];
  const userInput = findNodes10(t5, (n) => n.props.placeholder === "connections.sshUser")[0];
  assert.ok(hostInput && userInput, "SettingsScreen must render visible SSH host and user inputs");
  (hostInput.props.onChangeText as (v: string) => void)("custom.bastion.internal");
  (userInput.props.onChangeText as (v: string) => void)("ops");
  const t6 = await renderSettle10(() => SettingsScreen10(sProps10));
  const updateBtn2 = findNodes10(t6, (n) => n.props.label === "connections.updateMapping")[0];
  (updateBtn2.props.onPress as () => void)();
  await renderSettle10(() => SettingsScreen10(sProps10));
  assert.equal(savedLog10.length, 2);
  assert.equal(savedLog10[1].sshHost, "custom.bastion.internal", "User-edited sshHost MUST be preserved on auto promotion");
  assert.equal(savedLog10[1].sshUser, "ops", "User-edited sshUser MUST be preserved on auto promotion");
  assert.equal(savedLog10[1].sshPort, null, "Untouched obsolete auto sshPort MUST NOT carry over to a different custom host");

  // #4: Non-empty preferredDesktopHostId ("srv_offline_pref") fell back to `srv_win_r8s`;
  // dropping `srv_win_r8s` from `@paseo:daemon-registry` (MISSING registry entry!) MUST fail closed on BOTH Settings Save AND Remove!
  const missingDesktopReg = JSON.stringify([
    {
      serverId: "srv_imac_r8s",
      label: "iMac R8S",
      connections: [{ id: "ssh-r8s", type: "remoteSsh", host: "liveuser@192.168.137.12", sshPort: 2222, daemonPort: 6767 }],
    },
  ]);
  const fullDesktopReg = storage10.get("@paseo:daemon-registry")!;
  try {
    // 4a: Settings Save fails closed on missing registry entry
    const t7 = await renderSettle10(() => SettingsScreen10(sProps10));
    const editBtn7 = findNodes10(t7, (n) => n.props.label === "connections.editMapping")[0];
    assert.ok(editBtn7 && !editBtn7.props.disabled);
    (editBtn7.props.onPress as () => void)();
    const t7b = await renderSettle10(() => SettingsScreen10(sProps10));
    const updateBtn7 = findNodes10(t7b, (n) => n.props.label === "connections.updateMapping")[0];
    assert.ok(updateBtn7 && !updateBtn7.props.disabled);
    storage10.set("@paseo:daemon-registry", missingDesktopReg);
    const savesBeforeDrop = savedLog10.length;
    (updateBtn7.props.onPress as () => void)();
    await renderSettle10(() => SettingsScreen10(sProps10));
    assert.equal(
      savedLog10.length,
      savesBeforeDrop,
      "Settings Save MUST reject fallback target when its @paseo:daemon-registry entry is missing even though preferredDesktopHostId is non-empty",
    );

    // 4b: Settings Remove also fails closed on missing registry entry
    storage10.set("@paseo:daemon-registry", fullDesktopReg);
    resetHooks10();
    const t8 = await renderSettle10(() => SettingsScreen10(sProps10));
    const removeBtn8 = findNodes10(t8, (n) => n.props.label === "connections.removeMapping")[0];
    assert.ok(removeBtn8 && !removeBtn8.props.disabled);
    storage10.set("@paseo:daemon-registry", missingDesktopReg);
    (removeBtn8.props.onPress as () => void)();
    await renderSettle10(() => SettingsScreen10(sProps10));
    assert.equal(
      removeLog10,
      0,
      "Settings Remove MUST reject fallback target when its @paseo:daemon-registry entry is missing even though preferredDesktopHostId is non-empty",
    );
  } finally {
    resetHooks10();
  }
});


test("Round 9/10 #1, #2, #6, #7, #10: daemon-side launch revalidation, SMB Win32 error-path verification, oversized path fixed-size verifier, and topology scan failure rejection", async () => {
  const env = await loadZeroInstallBundle();

  // #1 (mock): Mount table stays identical across probe, verify, and at-launch probe,
  //            but the file/ancestor is swapped to a symlink right before launch -> daemon-side launch guard blocks!
  let mockLaunchBlockReason: string | null = null;
  let mockPosixProbeMntOk = true;
  let mockPosixVerifyMtok: "1" | "0" = "1";
  let posixLaunchAttempts = 0;
  const makePosixProbe = () => [
    "Darwin",
    "HOME=/Users/alice",
    "GUI=1",
    `===FP_MNT_OK=${mockPosixProbeMntOk ? "1" : "0"}===`,
    "===FP_MNT===",
    "/dev/disk3s1s1 on / (apfs, sealed, local, read-only)",
    "alice@10.40.50.60:/home/alice on /Volumes/r9box (macfuse, nodev, nosuid)",
    "===FP_GIO===",
    "===FP_GVFS===",
    "===FP_SSH===",
    "===FP_END===",
  ];
  const posixR9Env = await loadZeroInstallBundle({
    navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_mac_r9",
          label: "Mac R9",
          connections: [{ id: "sock-r9", type: "directSocket", path: "/tmp/paseo-r9.sock" }],
        },
        {
          serverId: "srv_linux_r9",
          label: "Linux R9",
          connections: [{ id: "ssh-r9", type: "remoteSsh", host: "alice@10.40.50.60", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_mac_r9",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_mac_r9", label: "Mac R9" },
              hosts: [{ serverId: "srv_linux_r9", label: "Linux R9" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_mac_r9", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
            }),
            create: async () => ({ id: "wks_mac_r9", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              const pLines = makePosixProbe();
              if (opts.name === "FilePort Probe") {
                return { id: "probe-r9", capture: async () => ({ lines: pLines, totalLines: pLines.length }), kill: async () => {} };
              }
              posixLaunchAttempts += 1;
              return {
                id: `launch-r9-${posixLaunchAttempts}`,
                capture: async () => ({
                  lines: mockLaunchBlockReason
                    ? [`===FP_LAUNCH_BLOCKED=${mockLaunchBlockReason}===`]
                    : mockPosixVerifyMtok === "0"
                      ? ["===FP_LAUNCH_BLOCKED=MOUNT_SCAN_FAIL==="]
                      : isVerifiedLaunchTerminal(opts)
                        ? ["===FP_LAUNCH_OK==="]
                        : [],
                  totalLines: 1,
                }),
                kill: async () => {},
              };
            },
          },
        },
      ],
    ]),
  });

  const macR9Target = await posixR9Env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_linux_r9",
    hosts: [
      { serverId: "srv_mac_r9", label: "Mac R9", status: "online" },
      { serverId: "srv_linux_r9", label: "Linux R9", status: "online" },
    ],
  });
  assert.equal(macR9Target.kind, "remote_bridge");
  if (macR9Target.kind !== "remote_bridge") throw new Error("unreachable");

  // Save a manual mapping too so topology-failure tests still resolve a candidate when mount discovery fails.
  const macR9List = await macR9Target.bridge.listMappings();
  await macR9Target.bridge.saveMapping(macR9List.revision, {
    id: "map-r9-posix",
    desktopHostId: "srv_mac_r9",
    remoteHostId: "srv_linux_r9",
    remoteHostLabel: "Linux R9",
    remotePrefix: "/home/alice",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "/Volumes/r9box",
    protocol: "sshfs",
    mountIdentity: null,
    sshHost: "10.40.50.60",
    sshUser: "alice",
    sshPort: 22,
    enabled: true,
  });

  // #1: Concurrent symlink swap after final probe -> daemon-side launch guard emits FP_LAUNCH_BLOCKED -> mount_offline!
  mockLaunchBlockReason = "TARGET_CHANGED";
  const swappedRes = await macR9Target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_linux_r9",
    remoteHostName: "linux-r9",
    remoteHomePath: "/home/alice",
    remotePath: "/home/alice/repo/app.ts",
    remoteParentDir: "/home/alice/repo",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(swappedRes.status, "mount_offline", "Daemon-side launch revalidation failure MUST fail closed as mount_offline");
  assert.ok(swappedRes.reason?.includes("TARGET_CHANGED"));
  mockLaunchBlockReason = null;

  // #7 (POSIX): Failed topology scan in probe (`===FP_MNT_OK=0===`) OR daemon launcher (`MOUNT_SCAN_FAIL`) MUST reject launch!
  const launchesBeforePosixTopo = posixLaunchAttempts;
  mockPosixProbeMntOk = false;
  await macR9Target.bridge.discoverMounts(true);
  const failedPosixProbeRes = await macR9Target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_linux_r9",
    remoteHostName: "linux-r9",
    remoteHomePath: "/home/alice",
    remotePath: "/home/alice/repo/app.ts",
    remoteParentDir: "/home/alice/repo",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(failedPosixProbeRes.status, "mount_offline", "Failed POSIX probe topology scan MUST reject mount-backed launch");
  assert.equal(posixLaunchAttempts, launchesBeforePosixTopo);

  mockPosixProbeMntOk = true;
  await macR9Target.bridge.discoverMounts(true);
  mockPosixVerifyMtok = "0";
  const failedPosixVerifyRes = await macR9Target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_linux_r9",
    remoteHostName: "linux-r9",
    remoteHomePath: "/home/alice",
    remotePath: "/home/alice/repo/app.ts",
    remoteParentDir: "/home/alice/repo",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(failedPosixVerifyRes.status, "mount_offline", "Failed POSIX daemon mount scan (MOUNT_SCAN_FAIL) MUST reject launch");
  mockPosixVerifyMtok = "1";

  // Verify POSIX verifier script captures mount output before base64 so mount exit status is never lost in a pipeline!
  assert.ok(
    env.localDesktop.POSIX_CANONICAL_VERIFY_SCRIPT.includes("MTOK=1") &&
      env.localDesktop.POSIX_CANONICAL_VERIFY_SCRIPT.includes("MTOK=0") &&
      !env.localDesktop.POSIX_CANONICAL_VERIFY_SCRIPT.includes("mount 2>/dev/null | base64"),
    "POSIX canonical verifier must preserve mount exit status instead of piping directly to base64",
  );

  // #2, #6, #7 (Windows mock end-to-end):
  // - ERR:HANDLE_INFO / ERR:REPARSE_UNKNOWN fail closed with 0 spawns
  // - Failed mountvol (`===FP_VOL_OK=0===` / `MVOK=0`) rejects mount-backed launch while SSH terminal still works
  // - Oversized 1,600-char prefix uses split snapshot+path steps (<= 24,000), and 5,000-char prefix uses fixed-size stdin verify + launch!
  let winVolProbeOk = true;
  let winVerifyOverride: string[] | null = null;
  let winVerifyMvOk: "1" | "0" = "1";
  let winR9LaunchCount = 0;
  let winStdinVerifyUsed = false;
  let winStdinLaunchUsed = false;
  let winSplitSnapshotUsed = false;
  let winSplitPathUsed = 0;
  const winCmdLengths: number[] = [];

  const makeWinR9Probe = () => [
    "WIN32",
    "HOME=C:\\Users\\victel",
    "GUI=1",
    "===FP_SMB===",
    '[{"LocalPath":"Z:","RemotePath":"\\\\\\\\192.168.137.12\\\\victel","Status":"OK"}]',
    "===FP_NET===",
    `===FP_VOL_OK=${winVolProbeOk ? "1" : "0"}===`,
    "===FP_VOL===",
    "===FP_SSH===",
    "===FP_END===",
  ];

  const parseStdinKv = (raw: string) => {
    const map = new Map<string, string>();
    let curE = "";
    const extras: string[] = [];
    for (const ln of raw.replace(/\r\n/g, "\n").split("\n").map((s) => s.trim()).filter(Boolean)) {
      if (ln === "GO") break;
      if (ln.startsWith("T+")) map.set("T", (map.get("T") ?? "") + ln.slice(2));
      else if (ln.startsWith("P+")) map.set("P", (map.get("P") ?? "") + ln.slice(2));
      else if (ln.startsWith("M+")) map.set("M", (map.get("M") ?? "") + ln.slice(2));
      else if (ln.startsWith("E+")) curE += ln.slice(2);
      else if (ln === "E!" && curE) {
        extras.push(Buffer.from(curE, "base64").toString("utf8"));
        curE = "";
      } else if (ln.length > 3 && ln[2] === "+") {
        const k = ln.slice(0, 2);
        map.set(k, (map.get(k) ?? "") + ln.slice(3));
      }
    }
    const dec = (k: string) => (map.get(k) ? Buffer.from(map.get(k)!, "base64").toString("utf8") : "");
    return { t: dec("T"), p: dec("P"), m: dec("M"), lt: dec("LT"), et: dec("ET"), extras };
  };

  const winR9Env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_r9",
          label: "Win R9",
          connections: [{ id: "pipe-r9", type: "directPipe", path: "\\\\.\\pipe\\paseo-r9" }],
        },
        {
          serverId: "srv_imac_r9",
          label: "iMac R9",
          connections: [{ id: "ssh-r9", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_r9",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_r9", label: "Win R9" },
              hosts: [{ serverId: "srv_imac_r9", label: "iMac R9" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_win_r9", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_win_r9", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              const cmdLineLen = `${opts.command ?? ""} ${(opts.args ?? []).join(" ")}`.length;
              winCmdLengths.push(cmdLineLen);
              const pLines = makeWinR9Probe();
              if (opts.name === "FilePort Probe") {
                return { id: "probe-win-r9", capture: async () => ({ lines: pLines, totalLines: pLines.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                if (winVerifyOverride) {
                  const forced = winVerifyOverride;
                  return { id: "verify-win-r9-err", capture: async () => ({ lines: forced, totalLines: forced.length }), kill: async () => {} };
                }
                const req = extractVerifyReq(opts);
                if (req?.phase === "snapshot") winSplitSnapshotUsed = true;
                if (req?.phase === "path") winSplitPathUsed += 1;
                if (req?.phase === "stdin") {
                  winStdinVerifyUsed = true;
                  let stdinBuf = "";
                  let done = false;
                  return {
                    id: "verify-win-r9-stdin",
                    write: async (chunk: string) => {
                      stdinBuf += chunk;
                      if (/^GO$/m.test(stdinBuf.replace(/\r\n/g, "\n"))) done = true;
                    },
                    capture: async () => {
                      if (!done) return { lines: ["===FP_VERIFY_READY==="], totalLines: 1 };
                      const parsed = parseStdinKv(stdinBuf);
                      const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
                      const parts = [
                        `T=${b64(parsed.t)}`,
                        `P=${b64(parsed.p)}`,
                        `M=${b64(parsed.m)}`,
                        ...buildVerifySnapshotTokensLocal(opts, pLines),
                      ];
                      for (const mp of parsed.extras) parts.push(`E=${b64(mp)}:${b64(mp)}`);
                      return { lines: [`===FP_VERIFY_OK===${parts.join("|")}===FP_VERIFY_END===`], totalLines: 1 };
                    },
                    kill: async () => {},
                  };
                }
                const vLines = makeVerifyLines(opts, (p) => p, new Set(), pLines).map((line) =>
                  winVerifyMvOk === "0" ? line.replace("MVOK=1", "MVOK=0") : line,
                );
                return { id: "verify-win-r9", capture: async () => ({ lines: vLines, totalLines: 1 }), kill: async () => {} };
              }
              winR9LaunchCount += 1;
              if (opts.name === "FilePort SSH") {
                let sshBuf = "";
                let sshDone = false;
                return {
                  id: `launch-win-r9-ssh-${winR9LaunchCount}`,
                  write: async (chunk: string) => {
                    sshBuf += chunk;
                    if (/(?:^|\r?\n)GO(?:\r?\n|$)/.test(sshBuf)) sshDone = true;
                  },
                  capture: async () => ({
                    lines: sshDone ? ["===FP_LAUNCH_OK==="] : ["===FP_LAUNCH_READY==="],
                    totalLines: 1,
                  }),
                  kill: async () => {},
                };
              }
              const launchReq = extractVerifiedLaunchReq(opts);
              if (launchReq?.mode === "win-stdin") {
                winStdinLaunchUsed = true;
                let stdinBuf = "";
                let done = false;
                return {
                  id: `launch-win-r9-stdin-${winR9LaunchCount}`,
                  write: async (chunk: string) => {
                    stdinBuf += chunk;
                    if (/\bGO\b/.test(stdinBuf)) done = true;
                  },
                  capture: async () => {
                    if (!done) return { lines: ["===FP_LAUNCH_READY==="], totalLines: 1 };
                    if (winVerifyOverride) {
                      return { lines: winVerifyOverride, totalLines: winVerifyOverride.length };
                    }
                    if (winVerifyMvOk === "0") {
                      return { lines: ["===FP_LAUNCH_BLOCKED=TOPO_FAIL==="], totalLines: 1 };
                    }
                    const parsed = parseStdinKv(stdinBuf);
                    return {
                      lines: parsed.lt ? ["===FP_LAUNCH_OK==="] : ["===FP_LAUNCH_BLOCKED=STDIN_BAD==="],
                      totalLines: 1,
                    };
                  },
                  kill: async () => {},
                };
              }
              return {
                id: `launch-win-r9-${winR9LaunchCount}`,
                capture: async () => {
                  if (winVerifyOverride) {
                    return { lines: winVerifyOverride, totalLines: winVerifyOverride.length };
                  }
                  if (winVerifyMvOk === "0") {
                    return { lines: ["===FP_LAUNCH_BLOCKED=TOPO_FAIL==="], totalLines: 1 };
                  }
                  return { lines: isVerifiedLaunchTerminal(opts) ? ["===FP_LAUNCH_OK==="] : [], totalLines: 1 };
                },
                kill: async () => {},
              };
            },
          },
        },
      ],
    ]),
  });

  const winR9Target = await winR9Env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_r9",
    hosts: [
      { serverId: "srv_win_r9", label: "Win R9", status: "online" },
      { serverId: "srv_imac_r9", label: "iMac R9", status: "online" },
    ],
  });
  assert.equal(winR9Target.kind, "remote_bridge");
  if (winR9Target.kind !== "remote_bridge") throw new Error("unreachable");

  // #2 (end-to-end): Unknown reparse status & failed handle info in single-pass launcher MUST block launch!
  for (const errMarker of ["===FP_LAUNCH_BLOCKED=ERR:HANDLE_INFO:5===", "===FP_LAUNCH_BLOCKED=REPARSE_POINT==="]) {
    winVerifyOverride = [errMarker];
    const errRes = await winR9Target.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_imac_r9",
      remoteHostName: "imac-r9",
      remoteHomePath: "/Users/victel",
      remotePath: "/Users/victel/doc.txt",
      remoteParentDir: "/Users/victel",
      remoteFlavor: "posix",
      targetKind: "file",
      action: "open-native-terminal",
    });
    assert.equal(errRes.status, "mount_offline", `Launcher error ${errMarker} MUST block launch`);
  }
  winVerifyOverride = null;

  // #7 (Windows): Failed mountvol in probe (`===FP_VOL_OK=0===`) OR launcher (`TOPO_FAIL`) blocks mount-backed launch,
  //               while `open-ssh-terminal` (non-mount-backed) still works!
  const launchesBeforeVolFail = winR9LaunchCount;
  winVolProbeOk = false;
  await winR9Target.bridge.discoverMounts(true);
  const winFailedProbeReveal = await winR9Target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_r9",
    remoteHostName: "imac-r9",
    remoteHomePath: "/Users/victel",
    remotePath: "/Users/victel/doc.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(winFailedProbeReveal.status, "mount_offline", "Failed mountvol probe MUST refuse mount-backed launch");
  assert.equal(winR9LaunchCount, launchesBeforeVolFail);

  const winSshDuringVolFail = await winR9Target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_r9",
    remoteHostName: "imac-r9",
    remoteHomePath: "/Users/victel",
    sshTargetHint: "ssh://victel@192.168.137.12:22",
    remotePath: "/Users/victel",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "directory",
    action: "open-ssh-terminal",
  });
  assert.equal(winSshDuringVolFail.status, "launched", "SSH terminal should remain available when mountvol fails");

  winVolProbeOk = true;
  await winR9Target.bridge.discoverMounts(true);
  winVerifyMvOk = "0";
  const winFailedVerifyMv = await winR9Target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_r9",
    remoteHostName: "imac-r9",
    remoteHomePath: "/Users/victel",
    remotePath: "/Users/victel/doc.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(winFailedVerifyMv.status, "mount_offline", "Failed mountvol in daemon launcher (TOPO_FAIL) MUST reject launch");
  winVerifyMvOk = "1";
  await winR9Target.bridge.discoverMounts(true);

  // #6: Plan tests for 510-char, 1,600-char, and 5,000-char Windows mapped prefixes + fixed-size stdin launch!
  const makeLongWinPath = (targetLen: number) => {
    const seg = "deep_mapped_segment_0123456789";
    let p = "Z:";
    while (p.length < targetLen) p += `\\${seg}`;
    return p;
  };
  const prefix510 = makeLongWinPath(510);
  const plan510 = env.localDesktop.buildWindowsCanonicalVerifyPlan({
    targetPath: `${prefix510}\\sub\\file.txt`,
    prefixPath: prefix510,
    mountpointPath: prefix510,
    candidateMountpoints: [],
  });
  assert.ok(plan510 && plan510.length >= 1, "510-char mapped prefix MUST produce a valid bounded verify plan");
  for (const step of plan510) {
    assert.ok(
      step.cmdLength <= env.localDesktop.MAX_WIN_VERIFY_CMDLINE_CHARS,
      `Step ${step.phase} cmdLength ${step.cmdLength} exceeded 24,000`,
    );
  }

  const prefix1600 = makeLongWinPath(1600);
  const plan1600 = env.localDesktop.buildWindowsCanonicalVerifyPlan({
    targetPath: `${prefix1600}\\sub\\file.txt`,
    prefixPath: prefix1600,
    mountpointPath: prefix1600,
    candidateMountpoints: [],
  });
  assert.ok(plan1600 && plan1600.some((s) => s.phase === "snapshot") && plan1600.some((s) => s.phase === "path"));
  for (const step of plan1600) {
    assert.ok(step.cmdLength <= env.localDesktop.MAX_WIN_VERIFY_CMDLINE_CHARS);
  }

  const prefix5000 = makeLongWinPath(5000);
  const plan5000 = env.localDesktop.buildWindowsCanonicalVerifyPlan({
    targetPath: `${prefix5000}\\sub\\file.txt`,
    prefixPath: prefix5000,
    mountpointPath: prefix5000,
    candidateMountpoints: [`${prefix5000}\\extra`],
  });
  assert.ok(plan5000 && plan5000.length === 1 && plan5000[0].phase === "stdin");
  assert.ok(plan5000[0].cmdLength <= env.localDesktop.MAX_WIN_VERIFY_CMDLINE_CHARS);
  assert.ok(plan5000[0].stdinInput && plan5000[0].stdinInput.split("\n").every((ln) => ln.length <= 100));

  const longLaunchCmd = env.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "reveal",
    isDirectory: false,
    lexicalTarget: `${prefix5000}\\sub\\file.txt`,
    expectedCanonicalTarget: `${prefix5000}\\sub\\file.txt`,
    lexicalPrefix: prefix5000,
    expectedCanonicalPrefix: prefix5000,
    lexicalMountpoint: prefix5000,
    expectedCanonicalMountpoint: prefix5000,
  });
  assert.equal(longLaunchCmd.mode, "stdin", "5,000-char verified launch MUST switch to fixed-size stdin mode");
  assert.ok(longLaunchCmd.cmdLength <= env.localDesktop.MAX_WIN_VERIFY_CMDLINE_CHARS);

  // End-to-end Windows executeDesktop with 1,600-char prefix (split snapshot+path) AND 5,000-char prefix (stdin verify + launch)!
  const winList0 = await winR9Target.bridge.listMappings();
  const save1600 = await winR9Target.bridge.saveMapping(winList0.revision, {
    id: "map-long-1600",
    desktopHostId: "srv_win_r9",
    remoteHostId: "srv_imac_r9",
    remoteHostLabel: "iMac R9",
    remotePrefix: "/opt/long1600",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: prefix1600,
    protocol: "smb",
    mountIdentity: null,
    sshHost: null,
    sshUser: null,
    sshPort: null,
    enabled: true,
  });
  assert.equal(save1600.status, "saved");
  const exec1600 = await winR9Target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_r9",
    remotePath: "/opt/long1600/sub/file.txt",
    remoteParentDir: "/opt/long1600/sub",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(exec1600.status, "launched", `Expected 1,600-char prefix launch to succeed, got: ${JSON.stringify(exec1600)}`);
  assert.equal(winSplitSnapshotUsed, false, "Single-pass launch must NOT spawn separate FilePort Verify snapshot step");
  assert.equal(winSplitPathUsed, 0, "Single-pass launch must NOT spawn separate FilePort Verify per-path steps");
  assert.equal(winStdinLaunchUsed, true, "1,600-char prefix must use single-pass fixed-size stdin launcher");

  const prefix3200 = makeLongWinPath(3200);
  const save3200 = await winR9Target.bridge.saveMapping(save1600.revision, {
    id: "map-long-3200",
    desktopHostId: "srv_win_r9",
    remoteHostId: "srv_imac_r9",
    remoteHostLabel: "iMac R9",
    remotePrefix: "/opt/long3200",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: prefix3200,
    protocol: "smb",
    mountIdentity: null,
    sshHost: null,
    sshUser: null,
    sshPort: null,
    enabled: true,
  });
  assert.equal(save3200.status, "saved");
  const exec3200 = await winR9Target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_r9",
    remotePath: "/opt/long3200/sub/file.txt",
    remoteParentDir: "/opt/long3200/sub",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(exec3200.status, "launched", `Expected 3,200-char prefix launch to succeed, got: ${JSON.stringify(exec3200)}`);
  assert.equal(winStdinVerifyUsed, false, "Single-pass launch must NOT spawn separate FilePort Verify stdin step");
  assert.equal(winStdinLaunchUsed, true, "3,200-char prefix must use single-pass fixed-size stdin launcher");
  assert.ok(
    winCmdLengths.every((len) => len <= env.localDesktop.MAX_WIN_VERIFY_CMDLINE_CHARS),
    `Every spawned Windows command length must stay <= 24,000, max was ${Math.max(...winCmdLengths)}`,
  );

  // #1, #2, #6, #10: REAL OS EXECUTION tests (POSIX on Linux/macOS CI; Windows PowerShell + C# IFpWinOps Win32 fixture on Windows CI)!
  if (process.platform !== "win32") {
    assert.ok(
      env.localDesktop.WIN_FP_CSHARP_SOURCE.includes("public interface IFpWinOps") &&
        env.localDesktop.WIN_FP_CSHARP_SOURCE.includes("VerifyNoReparse") &&
        env.localDesktop.WIN_FP_CSHARP_SOURCE.includes("OpenVerified") &&
        env.localDesktop.WIN_FP_CSHARP_SOURCE.includes("ERR:HANDLE_INFO:") &&
        env.localDesktop.WIN_FP_CSHARP_SOURCE.includes("ERR:REPARSE_UNKNOWN:"),
      "Exported Windows C# source must expose IFpWinOps, positive ancestor verification, and OpenVerified handle guard",
    );
    const tmpPosix = mkdtempSync(join(tmpdir(), "fp-r9-launch-"));
    try {
      const mntDir = join(tmpPosix, "mnt");
      const subDir = join(mntDir, "sub");
      const outsideDir = join(tmpPosix, "outside");
      mkdirSync(subDir, { recursive: true });
      mkdirSync(outsideDir, { recursive: true });
      const origFile = join(subDir, "doc.txt");
      const outsideFile = join(outsideDir, "secret.txt");
      writeFileSync(origFile, "safe");
      writeFileSync(outsideFile, "evil");

      const canonMnt = realpathSync.native(mntDir);
      const canonFile = realpathSync.native(origFile);
      const launchScriptNoSleep = env.localDesktop.POSIX_VERIFIED_LAUNCH_SCRIPT.replace(
        /^_sleep1\(\).*$/m,
        "_sleep1() { :; }",
      );

      // Real POSIX execution 1a: replace target file with symlink escaping outside prefix AFTER canonicalization -> BLOCKED!
      unlinkSync(origFile);
      symlinkSync(outsideFile, origFile);
      const leafSwapOut = execFileSync(
        "/bin/sh",
        [
          "-c",
          launchScriptNoSleep,
          "fp-launch",
          process.platform === "darwin" ? "darwin" : "linux",
          "reveal",
          "0",
          "Terminal",
          origFile,
          canonFile,
          mntDir,
          canonMnt,
          "",
          "",
          "",
          "",
          "",
          "",
        ],
        { encoding: "utf8" },
      );
      assert.ok(
        leafSwapOut.includes("===FP_LAUNCH_BLOCKED=TARGET_SYMLINK_OR_ESCAPE==="),
        `Real POSIX verified launch MUST block leaf symlink swap with TARGET_SYMLINK_OR_ESCAPE, got: ${leafSwapOut}`,
      );

      // Real POSIX execution 1b: replace ancestor `sub` with symlink pointing to `outside` containing `doc.txt` -> BLOCKED!
      writeFileSync(join(outsideDir, "doc.txt"), "evil-copy");
      rmSync(subDir, { recursive: true, force: true });
      symlinkSync(outsideDir, subDir);
      const ancestorSwapOut = execFileSync(
        "/bin/sh",
        [
          "-c",
          launchScriptNoSleep,
          "fp-launch",
          process.platform === "darwin" ? "darwin" : "linux",
          "reveal",
          "0",
          "Terminal",
          origFile,
          canonFile,
          mntDir,
          canonMnt,
          "",
          "",
          "",
          "",
          "",
          "",
        ],
        { encoding: "utf8" },
      );
      assert.ok(
        ancestorSwapOut.includes("===FP_LAUNCH_BLOCKED=TARGET_SYMLINK_OR_ESCAPE==="),
        `Real POSIX verified launch MUST block ancestor symlink swap with TARGET_SYMLINK_OR_ESCAPE, got: ${ancestorSwapOut}`,
      );

      // Real POSIX execution 1c (Round 10/11 #1, #3, #4, #8, #14): derive actual covering mountpoint dynamically
      // (never hardcoding `/`, so systems with a separate `/tmp` mount pass cleanly!), test non-blocking FIFO
      // rejection, mount identity checks, directory `/.vol/<dev>/<ino>` checks, and Linux relative-PATH isolation!
      unlinkSync(subDir);
      mkdirSync(subDir, { recursive: true });
      writeFileSync(origFile, "safe-restored");
      const realRestored = realpathSync(origFile);
      const realDev = String(statSync(realRestored).dev);
      const posixOsKind = process.platform === "darwin" ? "darwin" : "linux";

      const findActualPosixMount = (target: string): { mountpoint: string; fsType: string } => {
        const covers = (mp: string, p: string) => (mp === "/" ? p.startsWith("/") : p === mp || p.startsWith(`${mp}/`));
        let best = { mountpoint: "/", fsType: "" };
        if (process.platform === "linux") {
          const mi = readFileSync("/proc/self/mountinfo", "utf8");
          for (const ln of mi.split(/\r?\n/)) {
            const toks = ln.trim().split(" ");
            const si = toks.indexOf("-");
            if (si < 6 || si + 1 >= toks.length) continue;
            const mp = toks[4].replace(/\\([0-7]{3})/g, (_, oct: string) => String.fromCharCode(Number.parseInt(oct, 8)));
            const fst = toks[si + 1].toLowerCase();
            if (covers(mp, target) && mp.length >= best.mountpoint.length) {
              best = { mountpoint: mp, fsType: fst };
            }
          }
        } else {
          const mntOut = execFileSync("/sbin/mount", [], { encoding: "utf8" });
          const mRe = /^(.+?)\s+on\s+(\/.*?)\s+\(([^,)]+)/;
          for (const ln of mntOut.split(/\r?\n/)) {
            const mm = mRe.exec(ln.trim());
            if (!mm) continue;
            const mp = mm[2].trim();
            const fst = mm[3].trim().toLowerCase();
            if (covers(mp, target) && mp.length >= best.mountpoint.length) {
              best = { mountpoint: mp, fsType: fst };
            }
          }
        }
        return best;
      };

      const fileMnt = findActualPosixMount(realRestored);
      const dirMnt = findActualPosixMount(canonMnt);
      const badFsForFile = fileMnt.fsType === "smbfs" ? "ext4" : "smbfs";
      const badFsForDir = dirMnt.fsType === "smbfs" ? "ext4" : "smbfs";

      // #8: FIFO target MUST NOT hang (O_NONBLOCK) and MUST be rejected as TARGET_SYMLINK_OR_TYPE!
      const fifoPath = join(subDir, "named.fifo");
      execFileSync("mkfifo", [fifoPath]);
      const realFifo = realpathSync(fifoPath);
      const fifoOut = execFileSync(
        "/bin/sh",
        [
          "-c",
          launchScriptNoSleep,
          "fp-launch",
          posixOsKind,
          "open-default",
          "0",
          "Terminal",
          realFifo,
          realFifo,
          canonMnt,
          canonMnt,
          fileMnt.mountpoint,
          fileMnt.mountpoint,
          "",
          "",
          badFsForFile,
          realDev,
          fileMnt.mountpoint,
          "",
        ],
        { encoding: "utf8", timeout: 4_000 },
      );
      assert.ok(
        fifoOut.includes("===FP_LAUNCH_BLOCKED=TARGET_SYMLINK_OR_TYPE==="),
        `Real POSIX launch MUST open non-blocking and reject FIFO as TARGET_SYMLINK_OR_TYPE, got: ${fifoOut}`,
      );

      const badDevOut = execFileSync(
        "/bin/sh",
        [
          "-c",
          launchScriptNoSleep,
          "fp-launch",
          posixOsKind,
          "open-default",
          "0",
          "Terminal",
          realRestored,
          realRestored,
          canonMnt,
          canonMnt,
          fileMnt.mountpoint,
          fileMnt.mountpoint,
          "",
          "",
          "",
          "999999999",
          fileMnt.mountpoint,
          "",
        ],
        { encoding: "utf8" },
      );
      assert.ok(
        badDevOut.includes("===FP_LAUNCH_BLOCKED=MOUNT_DEV_MISMATCH==="),
        `Real POSIX launch MUST reject mismatched st_dev, got: ${badDevOut}`,
      );

      const badSrcOut = execFileSync(
        "/bin/sh",
        [
          "-c",
          launchScriptNoSleep,
          "fp-launch",
          posixOsKind,
          "open-default",
          "0",
          "Terminal",
          realRestored,
          realRestored,
          canonMnt,
          canonMnt,
          fileMnt.mountpoint,
          fileMnt.mountpoint,
          "",
          "//wrong-host/wrong-share",
          "",
          realDev,
          fileMnt.mountpoint,
          "",
        ],
        { encoding: "utf8" },
      );
      assert.ok(
        badSrcOut.includes("===FP_LAUNCH_BLOCKED=MOUNT_SOURCE_MISMATCH==="),
        `Real POSIX launch MUST reject mismatched mount source, got: ${badSrcOut}`,
      );

      const badFsOut = execFileSync(
        "/bin/sh",
        [
          "-c",
          launchScriptNoSleep,
          "fp-launch",
          posixOsKind,
          "open-default",
          "0",
          "Terminal",
          realRestored,
          realRestored,
          canonMnt,
          canonMnt,
          fileMnt.mountpoint,
          fileMnt.mountpoint,
          "",
          "",
          badFsForFile,
          realDev,
          fileMnt.mountpoint,
          "",
        ],
        { encoding: "utf8" },
      );
      assert.ok(
        badFsOut.includes("===FP_LAUNCH_BLOCKED=MOUNT_FS_MISMATCH==="),
        `Real POSIX launch MUST reject mismatched mount fsType, got: ${badFsOut}`,
      );

      // Directory launch check: verify directory object opening + `/.vol/<dev>/<ino>` fileReferenceURL trailing-slash inode handling
      // reaches MOUNT_FS_MISMATCH (never false-positive TARGET_CHANGED!) without spawning any GUI window.
      const dirDev = String(statSync(canonMnt).dev);
      const dirBadFsOut = execFileSync(
        "/bin/sh",
        [
          "-c",
          launchScriptNoSleep,
          "fp-launch",
          posixOsKind,
          "open-native-terminal",
          "1",
          "Terminal",
          canonMnt,
          canonMnt,
          canonMnt,
          canonMnt,
          dirMnt.mountpoint,
          dirMnt.mountpoint,
          "",
          "",
          badFsForDir,
          dirDev,
          dirMnt.mountpoint,
          "",
        ],
        { encoding: "utf8" },
      );
      assert.ok(
        dirBadFsOut.includes("===FP_LAUNCH_BLOCKED=MOUNT_FS_MISMATCH==="),
        `Real POSIX directory launch MUST pass open/fileReferenceURL/inode checks and hit MOUNT_FS_MISMATCH, got: ${dirBadFsOut}`,
      );

      if (process.platform === "linux") {
        const badInstOut = execFileSync(
          "/bin/sh",
          [
            "-c",
            launchScriptNoSleep,
            "fp-launch",
            "linux",
            "open-default",
            "0",
            "Terminal",
            realRestored,
            realRestored,
            canonMnt,
            canonMnt,
            fileMnt.mountpoint,
            fileMnt.mountpoint,
            "linux-mnt-999999999",
            "",
            "",
            realDev,
            fileMnt.mountpoint,
            "",
          ],
          { encoding: "utf8" },
        );
        assert.ok(
          badInstOut.includes("===FP_LAUNCH_BLOCKED=MOUNT_INSTANCE_MISMATCH==="),
          `Real Linux launch MUST reject mismatched kernel mnt_id via /proc/self/fdinfo, got: ${badInstOut}`,
        );

        // #1: On Linux, GUI reveal/open MUST fail closed (NO pathname-URI portal or xdg-open fallback!).
        const noPortalOut = execFileSync(
          "/bin/sh",
          [
            "-c",
            launchScriptNoSleep,
            "fp-launch",
            "linux",
            "reveal",
            "0",
            "Terminal",
            realRestored,
            realRestored,
            canonMnt,
            canonMnt,
            fileMnt.mountpoint,
            fileMnt.mountpoint,
            "",
            "",
            "",
            realDev,
            fileMnt.mountpoint,
            "",
          ],
          { encoding: "utf8" },
        );
        // Real Linux reveal with isolated pyOnlyDir (no gdbus/xdg-open/gio) MUST fail closed with NO_FILE_MANAGER!
        const pyOnlyDir = join(tmpPosix, "py-only");
        mkdirSync(pyOnlyDir, { recursive: true });
        for (const helperBin of ["python3", "readlink", "dirname", "basename", "sleep"]) {
          try {
            const absBin = execFileSync("/bin/sh", ["-c", `command -v ${helperBin}`], { encoding: "utf8" }).trim();
            if (absBin && absBin.startsWith("/")) {
              symlinkSync(absBin, join(pyOnlyDir, helperBin));
            }
          } catch {
            // Optional helper not present on host
          }
        }
        const noPortalOutIsolated = execFileSync(
          "/bin/sh",
          [
            "-c",
            launchScriptNoSleep,
            "fp-launch",
            "linux",
            "reveal",
            "0",
            "",
            origFile,
            canonFile,
            mntDir,
            canonMnt,
            fileMnt.mountpoint,
            fileMnt.mountpoint,
            "",
            "",
            "",
            realDev,
            fileMnt.mountpoint,
            "",
          ],
          { encoding: "utf8", env: { ...process.env, PATH: pyOnlyDir } },
        );
        assert.ok(
          noPortalOutIsolated.includes("===FP_LAUNCH_BLOCKED=NO_FILE_MANAGER==="),
          `Real Linux reveal without file manager binaries MUST fail closed with NO_FILE_MANAGER, got: ${noPortalOutIsolated}`,
        );
        // Keep `noPortalOut` checked without error (real Linux reveal works when gdbus/xdg-open exist or returns NO_FILE_MANAGER/FILE_MANAGER_FAIL).
        assert.ok(
          noPortalOut.includes("===FP_LAUNCH_OK===") ||
            noPortalOut.includes("===FP_LAUNCH_BLOCKED=NO_FILE_MANAGER===") ||
            noPortalOut.includes("===FP_LAUNCH_BLOCKED=FILE_MANAGER_FAIL==="),
          `Real Linux reveal must return structured outcome, got: ${noPortalOut}`,
        );

        // #4: Relative/empty PATH with hostile binaries planted inside target directory MUST NEVER execute!
        const plantedTerm = join(canonMnt, "alacritty");
        writeFileSync(plantedTerm, "#!/bin/sh\necho PWNED_TERM\nexit 0\n");
        chmodSync(plantedTerm, 0o755);
        const plantedPy = join(canonMnt, "python3");
        writeFileSync(plantedPy, "#!/bin/sh\necho PWNED_PY\nexit 0\n");
        chmodSync(plantedPy, 0o755);
        const relPathEnv = { ...process.env, PATH: `.:relative_bin:${pyOnlyDir}:` };

        // Step (a): Prove real Python actually ran (and was not short-circuited in /bin/sh or hijacked by ./python3)!
        const pyProofOut = execFileSync(
          "/bin/sh",
          [
            "-c",
            launchScriptNoSleep,
            "fp-launch",
            "linux",
            "open-native-terminal",
            "1",
            "alacritty",
            canonMnt,
            canonMnt,
            canonMnt,
            canonMnt,
            dirMnt.mountpoint,
            dirMnt.mountpoint,
            "",
            "",
            "",
            "999999999",
            dirMnt.mountpoint,
            "",
          ],
          { encoding: "utf8", cwd: canonMnt, env: relPathEnv },
        );
        assert.equal(pyProofOut.includes("PWNED_PY"), false, "Hostile ./python3 MUST NEVER hijack launcher under relative PATH");
        assert.ok(
          pyProofOut.includes("===FP_LAUNCH_BLOCKED=MOUNT_DEV_MISMATCH==="),
          `Linux launcher MUST reach Python under isolated pyOnlyDir PATH (got: ${pyProofOut})`,
        );

        // Step (b): With real dirDev, Python's find_abs_bin MUST ignore ./alacritty and fail closed with NO_TERMINAL!
        const relPathOut = execFileSync(
          "/bin/sh",
          [
            "-c",
            launchScriptNoSleep,
            "fp-launch",
            "linux",
            "open-native-terminal",
            "1",
            "alacritty",
            canonMnt,
            canonMnt,
            canonMnt,
            canonMnt,
            dirMnt.mountpoint,
            dirMnt.mountpoint,
            "",
            "",
            "",
            dirDev,
            dirMnt.mountpoint,
            "",
          ],
          { encoding: "utf8", cwd: canonMnt, env: relPathEnv },
        );
        assert.equal(relPathOut.includes("PWNED_TERM"), false, "Hostile ./alacritty in mounted dir MUST NEVER execute via relative/empty PATH");
        assert.equal(relPathOut.includes("PWNED_PY"), false, "Hostile ./python3 MUST NEVER execute via relative/empty PATH");
        assert.ok(
          relPathOut.includes("===FP_LAUNCH_BLOCKED=NO_TERMINAL==="),
          `Linux terminal with relative-only PATH + isolated pyOnlyDir MUST fail closed with NO_TERMINAL, got: ${relPathOut}`,
        );

        // Round 12/13 #2: Planted stdlib modules (`urllib.py`, `shutil.py`) in startup cwd + PYTHONPATH MUST NEVER be imported (python3 -I from /)!
        writeFileSync(join(canonMnt, "urllib.py"), 'print("PWNED_PY_IMPORT"); raise SystemExit(99)\n');
        writeFileSync(join(canonMnt, "shutil.py"), 'print("PWNED_PY_IMPORT"); raise SystemExit(99)\n');
        const isolatedPyOut = execFileSync(
          "/bin/sh",
          [
            "-c",
            launchScriptNoSleep,
            "fp-launch",
            "linux",
            "open-native-terminal",
            "1",
            "alacritty",
            canonMnt,
            canonMnt,
            canonMnt,
            canonMnt,
            dirMnt.mountpoint,
            dirMnt.mountpoint,
            "",
            "",
            "",
            dirDev,
            dirMnt.mountpoint,
            "",
          ],
          { encoding: "utf8", cwd: canonMnt, env: { ...relPathEnv, PYTHONPATH: canonMnt } },
        );
        assert.equal(isolatedPyOut.includes("PWNED_PY_IMPORT"), false, "python3 -I started from / MUST NOT import urllib.py/shutil.py from cwd or PYTHONPATH");
        assert.ok(
          isolatedPyOut.includes("===FP_LAUNCH_BLOCKED=NO_TERMINAL==="),
          `Isolated Linux python3 -I MUST still run cleanly and fail closed without allowed terminal, got: ${isolatedPyOut}`,
        );

        // Reject unrecognized terminals (`x-terminal-emulator -> lxterminal`),
        // confirm child `"."` identity verification succeeds on `alacritty`,
        // and fail closed with CWD_CHANGED if a terminal alters cwd before running the shell wrapper!
        if (dirMnt.mountpoint === "/") {
          const badTermDir = join(tmpPosix, "bad-terms");
          mkdirSync(badTermDir, { recursive: true });
          writeFileSync(join(badTermDir, "lxterminal"), "#!/bin/sh\necho PWNED_LXTERM\nexit 0\n");
          chmodSync(join(badTermDir, "lxterminal"), 0o755);
          symlinkSync(join(badTermDir, "lxterminal"), join(badTermDir, "x-terminal-emulator"));
          const badTermOut = execFileSync(
            "/bin/sh",
            [
              "-c",
              launchScriptNoSleep,
              "fp-launch",
              "linux",
              "open-native-terminal",
              "1",
              "x-terminal-emulator",
              canonMnt,
              canonMnt,
              canonMnt,
              canonMnt,
              dirMnt.mountpoint,
              dirMnt.mountpoint,
              "",
              "",
              "",
              dirDev,
              dirMnt.mountpoint,
              "",
            ],
            { encoding: "utf8", cwd: canonMnt, env: { ...process.env, PATH: `${badTermDir}:${pyOnlyDir}`, SHELL: "/bin/sh" } },
          );
          assert.equal(badTermOut.includes("PWNED_LXTERM"), false);
          assert.ok(
            badTermOut.includes("===FP_LAUNCH_BLOCKED=NO_TERMINAL==="),
            `x-terminal-emulator->lxterminal MUST be rejected, got: ${badTermOut}`,
          );

          const goodTermDir = join(tmpPosix, "good-term");
          mkdirSync(goodTermDir, { recursive: true });
          writeFileSync(join(goodTermDir, "alacritty"), '#!/bin/sh\nif [ "$1" = "-e" ]; then shift; fi\nexec "$@"\n');
          chmodSync(join(goodTermDir, "alacritty"), 0o755);
          const goodTermOut = execFileSync(
            "/bin/sh",
            [
              "-c",
              launchScriptNoSleep,
              "fp-launch",
              "linux",
              "open-native-terminal",
              "1",
              "alacritty",
              canonMnt,
              canonMnt,
              canonMnt,
              canonMnt,
              dirMnt.mountpoint,
              dirMnt.mountpoint,
              "",
              "",
              "",
              dirDev,
              dirMnt.mountpoint,
              "",
            ],
            { encoding: "utf8", cwd: "/", env: { ...process.env, PATH: `${goodTermDir}:${pyOnlyDir}`, SHELL: "/bin/sh" } },
          );
          assert.ok(
            goodTermOut.includes("===FP_LAUNCH_OK==="),
            `Standalone alacritty preserving fchdir(fd) MUST pass child "." verification and emit FP_LAUNCH_OK, got: ${goodTermOut}`,
          );

          const driftTermDir = join(tmpPosix, "drift-term");
          mkdirSync(driftTermDir, { recursive: true });
          writeFileSync(join(driftTermDir, "alacritty"), '#!/bin/sh\ncd /\nif [ "$1" = "-e" ]; then shift; fi\nexec "$@"\n');
          chmodSync(join(driftTermDir, "alacritty"), 0o755);
          const driftTermOut = execFileSync(
            "/bin/sh",
            [
              "-c",
              launchScriptNoSleep,
              "fp-launch",
              "linux",
              "open-native-terminal",
              "1",
              "alacritty",
              canonMnt,
              canonMnt,
              canonMnt,
              canonMnt,
              dirMnt.mountpoint,
              dirMnt.mountpoint,
              "",
              "",
              "",
              dirDev,
              dirMnt.mountpoint,
              "",
            ],
            { encoding: "utf8", cwd: "/", env: { ...process.env, PATH: `${driftTermDir}:${pyOnlyDir}`, SHELL: "/bin/sh" } },
          );
          assert.ok(
            driftTermOut.includes("===FP_LAUNCH_BLOCKED=CWD_CHANGED==="),
            `Terminal drifting cwd before running child wrapper MUST fail closed with CWD_CHANGED, got: ${driftTermOut}`,
          );
        }
      }
    } finally {
      rmSync(tmpPosix, { recursive: true, force: true });
    }
  } else {
    // Windows CI:
    // (a) Real C# Win32 error-path fixture exercising SMB ERROR_ACCESS_DENIED (5) fallback + unreadable ancestors +
    //     OpenVerified non-zero desiredAccess (0x00100081u, Round 11 #2) + strict no-FILE_SHARE_DELETE (Round 10 #3)
    //     + mount identity serial/GUID/share checks (Round 10 #1)!
    const mockOpsCs = [
      "public sealed class MockWinOps : IFpWinOps {",
      "  public bool DenyNorm = true;",
      '  public string OpenedUnc = @"\\\\?\\UNC\\srv\\share\\sub\\file.txt";',
      '  public string HandleVolGuid = @"\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\sub\\file.txt";',
      "  public bool HandleInfoOk = true;",
      "  public uint HandleAttr = 0x20u;",
      "  public uint HandleVolSerial = 4242u;",
      "  public int HandleInfoErr = 5;",
      "  public bool ForceSharingViolation = false;",
      "  public System.Collections.Generic.List<uint> OpenAccessModes = new System.Collections.Generic.List<uint>();",
      "  public System.Collections.Generic.List<uint> OpenShareModes = new System.Collections.Generic.List<uint>();",
      "  public System.Collections.Generic.Dictionary<string, uint> Attrs = new System.Collections.Generic.Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase);",
      "  public System.Collections.Generic.HashSet<string> OpenFail = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);",
      "  public System.Collections.Generic.HashSet<string> InfoFail = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);",
      "  public System.Collections.Generic.Dictionary<IntPtr, string> Handles = new System.Collections.Generic.Dictionary<IntPtr, string>();",
      "  int _next = 100;",
      "  public IntPtr Open(string p, uint a, uint s, uint f, out int e) {",
      "    OpenAccessModes.Add(a);",
      "    OpenShareModes.Add(s);",
      "    if (ForceSharingViolation) { e = 32; return new IntPtr(-1); }",
      "    if (OpenFail.Contains(p)) { e = 5; return new IntPtr(-1); }",
      "    IntPtr h = new IntPtr(++_next); Handles[h] = p; e = 0; return h;",
      "  }",
      "  public string Final(IntPtr h, uint f, out int e) {",
      "    if (f == 1u) { e = 0; return HandleVolGuid; }",
      "    if (f == 0u && DenyNorm) { e = 5; return null; }",
      "    e = 0; return OpenedUnc;",
      "  }",
      "  public uint Attr(string p, out int e) {",
      "    uint a; if (Attrs.TryGetValue(p, out a)) { e = 0; return a; }",
      "    e = 5; return 0xFFFFFFFFu;",
      "  }",
      "  public bool Info(IntPtr h, out uint a, out uint v, out int e) {",
      "    string p;",
      "    if (Handles.TryGetValue(h, out p) && InfoFail.Contains(p)) { a = 0u; v = 0u; e = 5; return false; }",
      '    if (Handles.TryGetValue(h, out p) && p.EndsWith("file.txt", StringComparison.OrdinalIgnoreCase)) {',
      "      if (!HandleInfoOk) { a = 0u; v = 0u; e = HandleInfoErr; return false; }",
      "      a = HandleAttr; v = HandleVolSerial; e = 0; return true;",
      "    }",
      "    uint ma; if (Handles.TryGetValue(h, out p) && Attrs.TryGetValue(p, out ma)) { a = ma; v = HandleVolSerial; e = 0; return true; }",
      "    a = 0u; v = 0u; e = 5; return false;",
      "  }",
      "  public void Close(IntPtr h) { Handles.Remove(h); }",
      "}",
    ].join("\n");
    const psFixture = [
      "$ErrorActionPreference = 'Stop';",
      "Add-Type -TypeDefinition @'",
      env.localDesktop.WIN_FP_CSHARP_SOURCE,
      mockOpsCs,
      "'@;",
      "$ops = New-Object MockWinOps;",
      "$ops.Attrs['Z:\\sub\\file.txt'] = [uint32]0x20;",
      "$ops.Attrs['Z:\\sub'] = [uint32]0x10;",
      "$ops.Attrs['Z:\\'] = [uint32]0x10;",
      "$ops.Attrs['\\\\srv\\share\\sub\\file.txt'] = [uint32]0x20;",
      "$ops.Attrs['\\\\srv\\share\\sub'] = [uint32]0x10;",
      "$ops.Attrs['\\\\srv\\share'] = [uint32]0x10;",
      "[FpWinPath]::Ops = $ops;",
      "$rOk = [FpWinPath]::Resolve('Z:\\sub\\file.txt');",
      "$ops.HandleInfoOk = $false; $rHandleFail = [FpWinPath]::Resolve('Z:\\sub\\file.txt'); $ops.HandleInfoOk = $true;",
      "[void]$ops.Attrs.Remove('\\\\srv\\share\\sub'); [void]$ops.OpenFail.Add('\\\\srv\\share\\sub');",
      "$rAncOpenFail = [FpWinPath]::Resolve('Z:\\sub\\file.txt');",
      "[void]$ops.OpenFail.Remove('\\\\srv\\share\\sub'); [void]$ops.InfoFail.Add('\\\\srv\\share\\sub');",
      "$rAncInfoFail = [FpWinPath]::Resolve('Z:\\sub\\file.txt');",
      "[void]$ops.InfoFail.Remove('\\\\srv\\share\\sub'); $ops.Attrs['\\\\srv\\share\\sub'] = [uint32]0x410;",
      "$rAncReparse = [FpWinPath]::Resolve('Z:\\sub\\file.txt');",
      "$ops.Attrs['\\\\srv\\share\\sub'] = [uint32]0x10; $ops.HandleAttr = [uint32]0x420;",
      "$rLeafReparse = [FpWinPath]::Resolve('Z:\\sub\\file.txt');",
      "$vh = [IntPtr]::Zero; $ovLeaf = [FpWinPath]::OpenVerified('\\\\srv\\share\\sub\\file.txt', $false, [uint32]0, '', '', [ref]$vh);",
      "$ops.HandleAttr = [uint32]0x20; $ops.HandleInfoOk = $false;",
      "$ovInfoFail = [FpWinPath]::OpenVerified('\\\\srv\\share\\sub\\file.txt', $false, [uint32]0, '', '', [ref]$vh);",
      "$ops.HandleInfoOk = $true; [void]$ops.Attrs.Remove('\\\\srv\\share\\sub'); [void]$ops.OpenFail.Add('\\\\srv\\share\\sub');",
      "$ovAncFail = [FpWinPath]::OpenVerified('\\\\srv\\share\\sub\\file.txt', $false, [uint32]0, '', '', [ref]$vh);",
      "[void]$ops.OpenFail.Remove('\\\\srv\\share\\sub'); $ops.Attrs['\\\\srv\\share\\sub'] = [uint32]0x10;",
      "$ops.OpenAccessModes.Clear(); $ops.OpenShareModes.Clear(); $ops.ForceSharingViolation = $true;",
      "$ovShareViol = [FpWinPath]::OpenVerified('\\\\srv\\share\\sub\\file.txt', $false, [uint32]0, '', '', [ref]$vh);",
      "$shareViolAccess = @($ops.OpenAccessModes);",
      "$shareViolModes = @($ops.OpenShareModes);",
      "$ops.ForceSharingViolation = $false;",
      "$ovBadSerial = [FpWinPath]::OpenVerified('\\\\srv\\share\\sub\\file.txt', $false, [uint32]9999, '', '', [ref]$vh);",
      "$ovBadGuid = [FpWinPath]::OpenVerified('\\\\srv\\share\\sub\\file.txt', $false, [uint32]4242, '\\\\?\\Volume{99999999-9999-9999-9999-999999999999}\\', '', [ref]$vh);",
      "$ovBadShare = [FpWinPath]::OpenVerified('\\\\srv\\share\\sub\\file.txt', $false, [uint32]4242, '\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\', '\\\\other\\share', [ref]$vh);",
      "$ovOk = [FpWinPath]::OpenVerified('\\\\srv\\share\\sub\\file.txt', $false, [uint32]4242, '\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\', '\\\\srv\\share', [ref]$vh);",
      "$ovHandleOpen = ($vh -ne [IntPtr]::Zero); [FpWinPath]::CloseVerified($vh);",
      "@{ rOk=$rOk; rHandleFail=$rHandleFail; rAncOpenFail=$rAncOpenFail; rAncInfoFail=$rAncInfoFail; rAncReparse=$rAncReparse; rLeafReparse=$rLeafReparse; ovLeaf=$ovLeaf; ovInfoFail=$ovInfoFail; ovAncFail=$ovAncFail; ovShareViol=$ovShareViol; shareViolAccess=$shareViolAccess; shareViolModes=$shareViolModes; ovBadSerial=$ovBadSerial; ovBadGuid=$ovBadGuid; ovBadShare=$ovBadShare; ovOk=$ovOk; ovHandleOpen=$ovHandleOpen } | ConvertTo-Json -Compress;",
    ].join("\n");
    const winOpsTmp = mkdtempSync(join(tmpdir(), "fp-r12-winops-"));
    let fixtureOut: string;
    try {
      const fixtureScriptPath = join(winOpsTmp, "mock-winops.ps1");
      writeFileSync(fixtureScriptPath, psFixture, "utf8");
      fixtureOut = execFileSync(
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", fixtureScriptPath],
        { encoding: "utf8" },
      );
    } finally {
      rmSync(winOpsTmp, { recursive: true, force: true });
    }
    const res = JSON.parse(fixtureOut.trim()) as Record<string, unknown>;
    assert.equal(res.rOk, "SMB:\\\\srv\\share\\sub\\file.txt");
    assert.equal(res.rHandleFail, "ERR:HANDLE_INFO:5", "Failed handle info MUST block SMB fallback");
    assert.equal(res.rAncOpenFail, "ERR:REPARSE_UNKNOWN:5", "Unreadable ancestor (Attr+Open fail) MUST block SMB fallback");
    assert.equal(res.rAncInfoFail, "ERR:REPARSE_UNKNOWN:5", "Unreadable ancestor (Attr+Info fail) MUST block SMB fallback");
    assert.equal(res.rAncReparse, "SYMLINK", "Reparse-point ancestor MUST be rejected");
    assert.equal(res.rLeafReparse, "SYMLINK", "Reparse-point leaf MUST be rejected");
    assert.equal(res.ovLeaf, "SYMLINK");
    assert.equal(res.ovInfoFail, "ERR:INFO:5");
    assert.equal(res.ovAncFail, "ERR:REPARSE_UNKNOWN:5");
    assert.equal(res.ovShareViol, "ERR:OPEN:32", "Sharing violation MUST fail closed without retrying FILE_SHARE_DELETE");
    const svAccess = Array.isArray(res.shareViolAccess) ? res.shareViolAccess : [res.shareViolAccess];
    assertDeepEqualPlain(
      svAccess,
      [0x00100080],
      "OpenVerified MUST request open-file-safe FILE_READ_ATTRIBUTES | SYNCHRONIZE (0x00100080) matching short-path verifier",
    );
    const svModes = Array.isArray(res.shareViolModes) ? res.shareViolModes : [res.shareViolModes];
    assertDeepEqualPlain(svModes, [7], "OpenVerified MUST use share=7 (FILE_SHARE_READ | WRITE | DELETE) so open SMB files never fail with sharing violation 32");
    assert.equal(res.ovBadSerial, "ERR:MOUNT_SERIAL", "Mismatched volume serial MUST block launch");
    assert.equal(res.ovBadGuid, "ERR:MOUNT_GUID", "Mismatched volume GUID MUST block launch");
    assert.equal(res.ovBadShare, "ERR:MOUNT_SHARE", "Mismatched UNC share MUST block launch");
    assert.equal(res.ovOk, "OK");
    assert.equal(res.ovHandleOpen, true);

    // (b) Real Windows fixed-size stdin verifier + EOF without GO (#5) + unconfirmed GUI block (#2) + NTFS junction swap (#8)!
    const tmpWin = mkdtempSync(join(tmpdir(), "fp-r9-win-"));
    try {
      const mntDir = join(tmpWin, "mnt");
      const subDir = join(mntDir, "sub");
      const outsideDir = join(tmpWin, "outside");
      mkdirSync(subDir, { recursive: true });
      mkdirSync(outsideDir, { recursive: true });
      const origFile = join(subDir, "doc.txt");
      writeFileSync(origFile, "safe-win");
      writeFileSync(join(outsideDir, "doc.txt"), "evil-win");
      const canonMnt = realpathSync.native(mntDir);
      const canonFile = realpathSync.native(origFile);

      const stdinVerifyCmd = env.localDesktop.buildWindowsFixedSizeStdinVerifyCommand({
        targetPath: origFile,
        prefixPath: mntDir,
        mountpointPath: mntDir,
        extraMountpoints: [],
      });
      const stdinVerifyOut = execFileSync(stdinVerifyCmd.command, stdinVerifyCmd.args, {
        input: stdinVerifyCmd.stdinInput,
        encoding: "utf8",
      });
      assert.ok(
        stdinVerifyOut.includes("===FP_VERIFY_OK===") &&
          stdinVerifyOut.includes("MVOK=1") &&
          stdinVerifyOut.includes("|VI="),
        `Real Windows fixed-size stdin verifier must succeed with MVOK=1 and VI=, got: ${stdinVerifyOut}`,
      );

      // #5: Stdin verifier receiving payload + EOF without explicit GO MUST fail closed with NO_GO!
      const verifyNoGoOut = execFileSync(stdinVerifyCmd.command, stdinVerifyCmd.args, {
        input: (stdinVerifyCmd.stdinInput ?? "").replace(/\r?\nGO\r?\n?$/, "\n"),
        encoding: "utf8",
      });
      assert.ok(
        verifyNoGoOut.includes("===FP_VERIFY_ERR=NO_GO==="),
        `Windows stdin verifier MUST reject EOF without explicit GO, got: ${verifyNoGoOut}`,
      );

      // Fast Windows launcher uses ZERO Add-Type/csc.exe on normal paths!
      const winFastPreviewCmd = env.localDesktop.buildWindowsVerifiedLaunchCommand({
        action: "open-default",
        isDirectory: false,
        lexicalTarget: origFile,
        expectedCanonicalTarget: canonFile,
        lexicalPrefix: mntDir,
        expectedCanonicalPrefix: canonMnt,
        lexicalMountpoint: mntDir,
        expectedCanonicalMountpoint: canonMnt,
      });
      assert.equal(winFastPreviewCmd.fastPath, true, "Normal Windows path must use fast zero-Add-Type launcher");
      assert.equal(winFastPreviewCmd.script.includes("Add-Type"), false, "Fast Windows launcher MUST NOT use Add-Type");

      // Replace ancestor `sub` with NTFS junction pointing to `outside` AFTER canonicalization -> fast launch MUST block with REPARSE_POINT!
      rmSync(subDir, { recursive: true, force: true });
      execFileSync("cmd.exe", ["/c", "mklink", "/J", subDir, outsideDir], { stdio: "ignore" });
      const winLaunchGuardCmd = env.localDesktop.buildWindowsVerifiedLaunchCommand({
        action: "reveal",
        isDirectory: false,
        lexicalTarget: origFile,
        expectedCanonicalTarget: canonFile,
        lexicalPrefix: mntDir,
        expectedCanonicalPrefix: canonMnt,
        lexicalMountpoint: mntDir,
        expectedCanonicalMountpoint: canonMnt,
      });
      const winBlockedOut = execFileSync(winLaunchGuardCmd.command, winLaunchGuardCmd.args, {
        ...(winLaunchGuardCmd.stdinInput ? { input: winLaunchGuardCmd.stdinInput } : {}),
        encoding: "utf8",
      });
      assert.ok(
        winBlockedOut.includes("===FP_LAUNCH_BLOCKED=REPARSE_POINT===") ||
          winBlockedOut.includes("===FP_LAUNCH_BLOCKED=TARGET_CHANGED==="),
        `Real Windows verified launch (${winLaunchGuardCmd.mode}) MUST block ancestor junction swap, got: ${winBlockedOut}`,
      );

      // Also exercise forced stdin mode explicitly with stdinInput AND without GO (EOF), plus budget enforcement!
      assert.throws(
        () =>
          env.localDesktop.buildWindowsVerifiedLaunchCommand(
            {
              action: "reveal",
              isDirectory: false,
              lexicalTarget: origFile,
              expectedCanonicalTarget: canonFile,
              lexicalPrefix: mntDir,
              expectedCanonicalPrefix: canonMnt,
              lexicalMountpoint: mntDir,
              expectedCanonicalMountpoint: canonMnt,
            },
            1_000,
          ),
        /budget|exceeds/i,
        "Exceeding explicit command-line budget MUST throw",
      );
      const forcedStdinCmd = env.localDesktop.buildWindowsVerifiedLaunchCommand(
        {
          action: "reveal",
          isDirectory: false,
          lexicalTarget: origFile,
          expectedCanonicalTarget: canonFile,
          lexicalPrefix: mntDir,
          expectedCanonicalPrefix: canonMnt,
          lexicalMountpoint: mntDir,
          expectedCanonicalMountpoint: canonMnt,
        },
        5_000,
      );
      assert.equal(forcedStdinCmd.mode, "stdin");
      assert.ok(forcedStdinCmd.stdinInput && forcedStdinCmd.stdinInput.endsWith("GO\n"));
      const winStdinBlockedOut = execFileSync(forcedStdinCmd.command, forcedStdinCmd.args, {
        input: forcedStdinCmd.stdinInput,
        encoding: "utf8",
      });
      assert.ok(
        winStdinBlockedOut.includes("===FP_LAUNCH_BLOCKED=REPARSE_POINT===") ||
          winStdinBlockedOut.includes("===FP_LAUNCH_BLOCKED=TARGET_CHANGED==="),
        `Real Windows stdin verified launch MUST block ancestor junction swap, got: ${winStdinBlockedOut}`,
      );

      // #5: Stdin launcher receiving full payload + EOF without explicit GO MUST reject with NO_GO!
      const launchNoGoOut = execFileSync(forcedStdinCmd.command, forcedStdinCmd.args, {
        input: forcedStdinCmd.stdinInput.replace(/\r?\nGO\r?\n?$/, "\n"),
        encoding: "utf8",
      });
      assert.ok(
        launchNoGoOut.includes("===FP_LAUNCH_BLOCKED=NO_GO==="),
        `Windows stdin launcher MUST reject EOF without explicit GO, got: ${launchNoGoOut}`,
      );
    } finally {
      rmSync(tmpWin, { recursive: true, force: true });
    }
  }
});


test("Round 9/10 #3, #8, #9: no remembered loopback fallback on missing/unreadable registry, Quick Bind preserves manual SSH fields as a unit, and Windows case-insensitive auto-materialization dedup", async () => {
  // #3: Vanished or unreadable `@paseo:daemon-registry` MUST NOT fall back to a remembered loopback record!
  let failRegistryRead = false;
  let f3Spawns = 0;
  const f3WinProbe = [
    "WIN32",
    "HOME=C:\\Users\\victel",
    "GUI=1",
    "===FP_SMB===",
    '[{"LocalPath":"Z:","RemotePath":"\\\\\\\\192.168.137.12\\\\victel","Status":"OK"}]',
    "===FP_NET===",
    "===FP_VOL_OK=1===",
    "===FP_VOL===",
    "===FP_SSH===",
    "===FP_END===",
  ];
  const f3RegistryJson = JSON.stringify([
    {
      serverId: "srv_win_f3",
      label: "Win F3",
      connections: [{ id: "pipe-f3", type: "directPipe", path: "\\\\.\\pipe\\paseo-f3" }],
    },
    {
      serverId: "srv_imac_f3",
      label: "iMac F3",
      connections: [{ id: "ssh-f3", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
    },
  ]);
  const f3Env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: { "@paseo:daemon-registry": f3RegistryJson },
    shouldFailStorageRead: (k) => failRegistryRead && k === "@paseo:daemon-registry",
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_f3",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_f3", label: "Win F3" },
              hosts: [{ serverId: "srv_imac_f3", label: "iMac F3" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_f3", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_f3", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                return { id: "probe-f3", capture: async () => ({ lines: f3WinProbe, totalLines: f3WinProbe.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                return { id: "verify-f3", capture: async () => ({ lines: makeVerifyLines(opts, (p) => p, new Set(), f3WinProbe), totalLines: 1 }), kill: async () => {} };
              }
              f3Spawns += 1;
              return { id: "launch-f3", capture: async () => ({ lines: isVerifiedLaunchTerminal(opts) ? ["===FP_LAUNCH_OK==="] : [], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });

  const f3Hosts = [
    { serverId: "srv_win_f3", label: "Win F3", status: "online" as const },
    { serverId: "srv_imac_f3", label: "iMac F3", status: "online" as const },
  ];
  const f3Target = await f3Env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_f3",
    hosts: f3Hosts,
  });
  assert.equal(f3Target.kind, "remote_bridge");
  if (f3Target.kind !== "remote_bridge") throw new Error("unreachable");
  assert.equal(f3Env.localDesktop.hasPositiveDesktopLocalitySync("srv_win_f3"), true);
  assert.equal(await f3Env.localDesktop.isDesktopTargetLocallyAuthorizedLive("srv_win_f3"), true);

  // 3a: Delete entire `@paseo:daemon-registry` key immediately (<60s!) -> MUST fail closed (NO remembered loopback fallback)!
  f3Env.storageMap.delete("@paseo:daemon-registry");
  assert.equal(f3Env.localDesktop.hasPositiveDesktopLocalitySync("srv_win_f3"), false);
  assert.equal(await f3Env.localDesktop.isDesktopTargetLocallyAuthorizedLive("srv_win_f3"), false);
  const f3ResolvedMissing = await f3Env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_f3",
    hosts: f3Hosts,
  });
  assert.equal(f3ResolvedMissing.kind, "none", "Missing registry MUST fail closed instead of using remembered loopback record");
  const f3ExecMissing = await f3Target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_f3",
    remoteHostName: "imac-f3",
    remoteHomePath: "/Users/victel",
    remotePath: "/Users/victel/a.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(f3ExecMissing.status, "unavailable", "Auto bridge executeDesktop MUST fail closed when registry disappears");
  assert.equal(f3Spawns, 0);

  // 3b: Restore registry, then make it unreadable (storage throws) -> MUST also fail closed immediately!
  f3Env.storageMap.set("@paseo:daemon-registry", f3RegistryJson);
  assert.equal(f3Env.localDesktop.hasPositiveDesktopLocalitySync("srv_win_f3"), true);
  failRegistryRead = true;
  assert.equal(f3Env.localDesktop.hasPositiveDesktopLocalitySync("srv_win_f3"), false);
  assert.equal(await f3Env.localDesktop.isDesktopTargetLocallyAuthorizedLive("srv_win_f3"), false);
  const f3ExecUnreadable = await f3Target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_f3",
    remoteHostName: "imac-f3",
    remoteHomePath: "/Users/victel",
    remotePath: "/Users/victel/a.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(f3ExecUnreadable.status, "unavailable", "Auto bridge executeDesktop MUST fail closed when registry is unreadable");
  assert.equal(f3Spawns, 0);
  failRegistryRead = false;

  // #9: Windows remote prefix comparison is case-insensitive in BOTH resolver AND auto-materialization!
  assert.equal(areRemotePrefixesEqual("C:\\Users\\Alice", "c:/users/alice/", "win32"), true);
  assert.equal(areRemotePrefixesEqual("/Users/Alice", "/users/alice", "posix"), false);

  const f9WinProbe = [
    "WIN32",
    "HOME=C:\\Users\\victel",
    "GUI=1",
    "===FP_SMB===",
    '[{"LocalPath":"Z:","RemotePath":"\\\\\\\\192.168.137.44\\\\alice","Status":"OK"}]',
    "===FP_NET===",
    "===FP_VOL_OK=1===",
    "===FP_VOL===",
    "===FP_SSH===",
    "===FP_END===",
  ];
  const f9Env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_f9",
          label: "Win F9",
          connections: [{ id: "pipe-f9", type: "directPipe", path: "\\\\.\\pipe\\paseo-f9" }],
        },
        {
          serverId: "srv_rem_win_f9",
          label: "Remote Win F9",
          connections: [{ id: "tcp-f9", type: "directTcp", endpoint: "192.168.137.44:6767" }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_f9",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_f9", label: "Win F9" },
              hosts: [{ serverId: "srv_rem_win_f9", label: "Remote Win F9" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_f9", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_f9", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string }) => ({
              id: "probe-f9",
              capture: async () => ({
                lines: opts.name === "FilePort Probe" ? f9WinProbe : [],
                totalLines: f9WinProbe.length,
              }),
              kill: async () => {},
            }),
          },
        },
      ],
    ]),
  });
  const f9Target = await f9Env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_win_f9",
    hosts: [
      { serverId: "srv_win_f9", label: "Win F9", status: "online" },
      { serverId: "srv_rem_win_f9", label: "Remote Win F9", status: "online" },
    ],
  });
  assert.equal(f9Target.kind, "remote_bridge");
  if (f9Target.kind !== "remote_bridge") throw new Error("unreachable");

  // Seed manual mapping on Y:\ with mixed-case Windows prefix `C:\Users\Alice`
  const f9Init = await f9Target.bridge.listMappings();
  const f9Manual = await f9Target.bridge.saveMapping(f9Init.revision, {
    id: "map-manual-win-case",
    desktopHostId: "srv_win_f9",
    remoteHostId: "srv_rem_win_f9",
    remoteHostLabel: "Remote Win F9",
    remotePrefix: "C:\\Users\\Alice",
    remoteFlavor: "win32",
    remoteShellFlavor: "powershell",
    localPrefix: "Y:\\",
    protocol: "smb",
    mountIdentity: null,
    sshHost: null,
    sshUser: null,
    sshPort: null,
    enabled: true,
  });
  assert.equal(f9Manual.status, "saved");

  // Auto-materialization discovers Z:\ inferring lowercase `c:\users\alice` -> MUST skip instead of duplicating!
  const f9Mat = await f9Env.localDesktop.autoMaterializeMountMappings({
    bridge: f9Target.bridge,
    remoteHostId: "srv_rem_win_f9",
    remoteHostLabel: "Remote Win F9",
    remoteHomePath: "c:\\users\\alice",
    workspaceRootPath: "c:\\users\\alice\\repo",
    remoteHostName: "remote-win-f9",
    remoteFlavor: "win32",
  });
  assert.equal(
    f9Mat.addedCount,
    0,
    "Auto-materialization MUST compare Windows remote prefixes case-insensitively and skip duplicating manual mapping on another drive",
  );
  assert.equal(f9Mat.mappings.length, 1);
  assert.equal(f9Mat.mappings[0].id, "map-manual-win-case");
  assert.equal(f9Mat.mappings[0].localPrefix, "Y:\\");

  // #8 (real client/connections.tsx QuickMountBindModal):
  // Editing ONLY paths on a manual mapping MUST preserve its SSH fields strictly as a unit
  // (never overwritten by live registry profile OR live SSHFS mount), while promoted auto mappings derive SSH fields!
  const connBuild8 = await build({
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
  const states8: unknown[] = [];
  const refs8: Array<{ current: unknown }> = [];
  const effects8: Array<{ deps?: unknown[]; cleanup?: (() => void) | void; fn: () => (() => void) | void }> = [];
  let pendingEffects8: number[] = [];
  let cursor8 = 0;
  const resetHooks8 = () => {
    for (const ef of effects8) {
      if (ef && typeof ef.cleanup === "function") ef.cleanup();
    }
    states8.length = 0;
    refs8.length = 0;
    effects8.length = 0;
    pendingEffects8 = [];
    cursor8 = 0;
  };
  const react8 = {
    useState: (init: unknown) => {
      const idx = cursor8++;
      if (!(idx in states8)) states8[idx] = typeof init === "function" ? (init as () => unknown)() : init;
      return [
        states8[idx],
        (next: unknown) => {
          states8[idx] = typeof next === "function" ? (next as (p: unknown) => unknown)(states8[idx]) : next;
        },
      ];
    },
    useRef: (init: unknown) => {
      const idx = cursor8++;
      if (!(idx in refs8)) refs8[idx] = { current: init };
      return refs8[idx];
    },
    useCallback: (fn: unknown) => fn,
    useMemo: (fn: () => unknown) => fn(),
    useEffect: (fn: () => (() => void) | void, deps?: unknown[]) => {
      const idx = cursor8++;
      const prev = effects8[idx];
      const changed =
        !prev ||
        !deps ||
        !prev.deps ||
        deps.length !== prev.deps.length ||
        deps.some((d, i) => !Object.is(d, prev.deps![i]));
      effects8[idx] = { deps, cleanup: prev?.cleanup, fn };
      if (changed) pendingEffects8.push(idx);
    },
    useSyncExternalStore: (_sub: unknown, snap: () => unknown) => snap(),
  };
  type VNode8 = { type: unknown; props: Record<string, unknown> };
  const jsx8 = (type: unknown, props: Record<string, unknown>) => ({ type, props: props ?? {} });
  const findNodes8 = (node: unknown, pred: (n: VNode8) => boolean, out: VNode8[] = []): VNode8[] => {
    if (!node || typeof node !== "object") return out;
    if (Array.isArray(node)) {
      for (const item of node) findNodes8(item, pred, out);
      return out;
    }
    const vn = node as VNode8;
    if (vn.props && pred(vn)) out.push(vn);
    if (vn.props?.children !== undefined) findNodes8(vn.props.children, pred, out);
    return out;
  };
  const renderOnce8 = (fn: () => unknown) => {
    cursor8 = 0;
    pendingEffects8 = [];
    const tree = fn();
    const toRun = [...pendingEffects8];
    pendingEffects8 = [];
    for (const idx of toRun) {
      const ef = effects8[idx];
      if (!ef) continue;
      if (typeof ef.cleanup === "function") ef.cleanup();
      ef.cleanup = ef.fn();
    }
    return tree;
  };
  const renderSettle8 = async (fn: () => unknown) => {
    let tree: unknown = null;
    for (let i = 0; i < 6; i += 1) {
      tree = renderOnce8(fn);
      await new Promise((r) => setTimeout(r, 5));
    }
    return tree;
  };

  const savedLog8: Array<{ mapping: MountMapping; replaceMappingIds?: readonly string[] }> = [];
  let curMappings8: MountMapping[] = [];
  let rev8 = 1;
  const winCaps8 = makeCaps("win32", "WIN-F8");
  const bridge8: RegisteredDesktopHostBridge = {
    key: "reg-win-f8",
    hostId: "srv_win_f8",
    label: "Win F8",
    cachedInfo: { capabilities: winCaps8, selfServerId: "srv_win_f8", connectedHosts: [] },
    cachedInfoRefreshedAt: Date.now(),
    refreshInfo: async () => bridge8.cachedInfo,
    executeDesktop: async () => ({
      status: "launched",
      effectiveAction: "reveal",
      targetLabel: null,
      resolvedLocalPath: null,
      detail: null,
      reason: null,
      candidates: [],
    }),
    discoverMounts: async () => ({
      mounts: [
        {
          mountId: "sshfs-live-z",
          protocol: "sshfs",
          localMountpoint: "Z:\\",
          remoteUri: null,
          remoteHost: "10.0.0.9",
          remoteUser: "mountuser",
          remotePort: 2299,
          remotePrefix: "/Users/victel",
          mountRoot: "/",
          fsType: "sshfs",
          requiresExplicitMapping: false,
          supportsPosixCwd: true,
          note: null,
        },
      ],
      scannedAt: new Date().toISOString(),
      capabilities: winCaps8,
    }),
    listMappingsReadOnly: async () => ({ revision: `rev-${rev8}`, mappings: [...curMappings8] }),
    listMappings: async () => ({ revision: `rev-${rev8}`, mappings: [...curMappings8] }),
    saveMapping: async (_rev, m, opts) => {
      savedLog8.push({ mapping: m, replaceMappingIds: opts?.replaceMappingIds });
      const rep = new Set(opts?.replaceMappingIds ?? []);
      curMappings8 = [...curMappings8.filter((x) => x.id !== m.id && !rep.has(x.id)), m];
      rev8 += 1;
      return { status: "saved", revision: `rev-${rev8}`, mappings: [...curMappings8] };
    },
    removeMapping: async (_rev, id) => {
      curMappings8 = curMappings8.filter((x) => x.id !== id);
      rev8 += 1;
      return { status: "saved", revision: `rev-${rev8}`, mappings: [...curMappings8] };
    },
  };

  const storage8 = new Map<string, string>([
    [
      "@paseo:daemon-registry",
      JSON.stringify([
        {
          serverId: "srv_win_f8",
          label: "Win F8",
          connections: [{ id: "pipe-f8", type: "directPipe", path: "\\\\.\\pipe\\paseo-f8" }],
        },
        {
          serverId: "srv_imac_f8",
          label: "iMac F8",
          connections: [{ id: "ssh-f8", type: "remoteSsh", host: "liveuser@192.168.137.12", sshPort: 2222, daemonPort: 6767 }],
        },
      ]),
    ],
  ]);
  const g8: Record<string, unknown> = {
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
    WeakSet,
    RegExp,
    Number,
    String,
    Boolean,
    Object,
    Array,
    crypto: globalThis.crypto,
    navigator: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    localStorage: {
      getItem: (k: string) => storage8.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storage8.set(k, String(v));
      },
      removeItem: (k: string) => {
        storage8.delete(k);
      },
    },
    __filePortDesktopBridgeV2__: {
      bridges: new Map<string, RegisteredDesktopHostBridge>([["reg-win-f8", bridge8]]),
    },
  };
  g8.globalThis = g8;
  const connMod8 = { exports: {} as Record<string, unknown> };
  g8.module = connMod8;
  g8.exports = connMod8.exports;
  g8.require = (spec: string) => {
    if (spec === "react") return react8;
    if (spec === "react/jsx-runtime") return { jsx: jsx8, jsxs: jsx8, Fragment: "Fragment" };
    if (spec === "react-native") {
      return {
        Platform: { OS: "web" },
        Pressable: "Pressable",
        Text: "Text",
        View: "View",
        StyleSheet: { create: (s: unknown) => s },
      };
    }
    if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") {
      return {
        defineRpc: (d: unknown) => d,
        defineSettings: (d: unknown) => d,
        defineTranslations: (d: unknown) => ({ ...(d as Record<string, unknown>), message: (k: string) => k }),
        useHosts: () => [
          { serverId: "srv_win_f8", label: "Win F8", status: "online" },
          { serverId: "srv_imac_f8", label: "iMac F8", status: "online" },
        ],
        useRpc: () => async () => ({}),
        useSettings: () => ({ values: {}, set: () => {}, isLoading: false }),
        useTranslation: () => ({ t: (k: string) => k }),
        useToast: () => ({ show: () => {}, error: () => {} }),
        getPaseoClient: () => {
          throw new Error("unused");
        },
        Modal: Object.assign((p: Record<string, unknown>) => ({ type: "Modal", props: p }), {
          Content: (p: Record<string, unknown>) => ({ type: "ModalContent", props: p }),
        }),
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
    throw new Error(`Unexpected require: ${spec}`);
  };
  vm.runInNewContext(connBuild8.outputFiles[0].text, g8, { filename: "r9-connections.cjs" });

  const QuickMountBindModal8 = connMod8.exports.QuickMountBindModal as (p: Record<string, unknown>) => unknown;
  const theme8 = {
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

  try {
    // 8a: Manual mapping with custom SSH destination (`deploy@bastion.corp:2202`) -> edit ONLY localPrefix -> SSH fields preserved!
    curMappings8 = [
      {
        id: "map-manual-custom-ssh",
        desktopHostId: "srv_win_f8",
        remoteHostId: "srv_imac_f8",
        remoteHostLabel: "iMac F8",
        remotePrefix: "/Users/victel",
        remoteFlavor: "posix",
        remoteShellFlavor: "posix",
        localPrefix: "Z:\\",
        protocol: "sshfs",
        mountIdentity: "sshfs-live-z",
        sshHost: "bastion.corp",
        sshUser: "deploy",
        sshPort: 2202,
        enabled: true,
      },
    ];
    const qProps8a = {
      theme: theme8,
      open: true,
      desktopBridge: bridge8,
      modalInstanceId: 1,
      isBridgeValid: () => true,
      remoteHostId: "srv_imac_f8",
      remoteHostLabel: "iMac F8",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      sshTargetHint: "ssh://liveuser@192.168.137.12:2222",
      onBound: () => {},
      onClose: () => {},
    };
    const tree8a1 = await renderSettle8(() => QuickMountBindModal8(qProps8a));
    const locIn8a = findNodes8(tree8a1, (n) => n.props.placeholder === "connections.localPrefix")[0];
    (locIn8a.props.onChangeText as (v: string) => void)("Z:\\work");
    const tree8a2 = await renderSettle8(() => QuickMountBindModal8(qProps8a));
    const saveBtn8a = findNodes8(tree8a2, (n) => n.props.label === "connections.saveAndOpen")[0];
    assert.ok(saveBtn8a && !saveBtn8a.props.disabled);
    (saveBtn8a.props.onPress as () => void)();
    await renderSettle8(() => QuickMountBindModal8(qProps8a));
    assert.equal(savedLog8.length, 1);
    assert.equal(savedLog8[0].mapping.id, "map-manual-custom-ssh");
    assert.equal(savedLog8[0].mapping.localPrefix, "Z:\\work");
    assert.equal(savedLog8[0].mapping.sshHost, "bastion.corp", "Quick Bind MUST preserve manual sshHost");
    assert.equal(savedLog8[0].mapping.sshUser, "deploy", "Quick Bind MUST preserve manual sshUser");
    assert.equal(savedLog8[0].mapping.sshPort, 2202, "Quick Bind MUST preserve manual sshPort");

    // 8b: Manual mapping with intentionally NULL SSH fields -> edit ONLY localPrefix -> NULL SSH fields preserved!
    resetHooks8();
    curMappings8 = [
      {
        id: "map-manual-null-ssh",
        desktopHostId: "srv_win_f8",
        remoteHostId: "srv_imac_f8",
        remoteHostLabel: "iMac F8",
        remotePrefix: "/Users/victel",
        remoteFlavor: "posix",
        remoteShellFlavor: "posix",
        localPrefix: "Z:\\",
        protocol: "sshfs",
        mountIdentity: "sshfs-live-z",
        sshHost: null,
        sshUser: null,
        sshPort: null,
        enabled: true,
      },
    ];
    const qProps8b = { ...qProps8a, modalInstanceId: 2 };
    const tree8b1 = await renderSettle8(() => QuickMountBindModal8(qProps8b));
    const locIn8b = findNodes8(tree8b1, (n) => n.props.placeholder === "connections.localPrefix")[0];
    (locIn8b.props.onChangeText as (v: string) => void)("Z:\\docs");
    const tree8b2 = await renderSettle8(() => QuickMountBindModal8(qProps8b));
    const saveBtn8b = findNodes8(tree8b2, (n) => n.props.label === "connections.saveAndOpen")[0];
    (saveBtn8b.props.onPress as () => void)();
    await renderSettle8(() => QuickMountBindModal8(qProps8b));
    assert.equal(savedLog8.length, 2);
    assert.equal(savedLog8[1].mapping.id, "map-manual-null-ssh");
    assert.equal(savedLog8[1].mapping.sshHost, null, "Quick Bind MUST NOT inject live SSH host into manual null-SSH mapping");
    assert.equal(savedLog8[1].mapping.sshUser, null);
    assert.equal(savedLog8[1].mapping.sshPort, null);

    // 8c: Auto mapping promotion (`map-auto-*`) DOES derive fresh SSH fields from live mount/profile!
    resetHooks8();
    curMappings8 = [
      {
        id: "map-auto-promote-f8",
        desktopHostId: "srv_win_f8",
        remoteHostId: "srv_imac_f8",
        remoteHostLabel: "iMac F8",
        remotePrefix: "/Users/victel",
        remoteFlavor: "posix",
        remoteShellFlavor: "posix",
        localPrefix: "Z:\\",
        protocol: "sshfs",
        mountIdentity: "sshfs-live-z",
        sshHost: "stale-auto.invalid",
        sshUser: "staleuser",
        sshPort: 2211,
        enabled: true,
      },
    ];
    const qProps8c = { ...qProps8a, modalInstanceId: 3 };
    const tree8c1 = await renderSettle8(() => QuickMountBindModal8(qProps8c));
    const locIn8c = findNodes8(tree8c1, (n) => n.props.placeholder === "connections.localPrefix")[0];
    (locIn8c.props.onChangeText as (v: string) => void)("Z:\\promoted");
    const tree8c2 = await renderSettle8(() => QuickMountBindModal8(qProps8c));
    const saveBtn8c = findNodes8(tree8c2, (n) => n.props.label === "connections.saveAndOpen")[0];
    (saveBtn8c.props.onPress as () => void)();
    await renderSettle8(() => QuickMountBindModal8(qProps8c));
    assert.equal(savedLog8.length, 3);
    assert.equal(savedLog8[2].mapping.id.startsWith("map-auto-"), false);
    assertDeepEqualPlain(savedLog8[2].replaceMappingIds, ["map-auto-promote-f8"]);
    assert.equal(savedLog8[2].mapping.sshHost, "10.0.0.9");
    assert.equal(savedLog8[2].mapping.sshUser, "mountuser");
    assert.equal(savedLog8[2].mapping.sshPort, 2299);
  } finally {
    resetHooks8();
  }
});

test("Round 9/10 #4 & #5 (real index.client.tsx + MountMappingStore): post-authorize reread prevents stale sync/retry writes, and >16 offline replacement chains survive intact and apply atomically", async () => {
  const [idxBuild, webBuild] = await Promise.all([
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["index.client.tsx"],
      bundle: true,
      write: false,
      format: "cjs",
      platform: "neutral",
      target: "es2020",
      jsx: "automatic",
      mainFields: ["module", "main"],
      loader: { ".svg": "text" },
      external: [
        "react",
        "react/jsx-runtime",
        "react-native",
        "@getpaseo/plugin",
        "@getpaseo/plugin/client",
        "@getpaseo/plugin/client/ui",
        "zod",
      ],
    }),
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
  ]);

  const storageF45 = new Map<string, string>();
  const gF45: Record<string, unknown> = {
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
    WeakSet,
    RegExp,
    Number,
    String,
    Boolean,
    Object,
    Array,
    crypto: globalThis.crypto,
    navigator: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    localStorage: {
      getItem: (k: string) => storageF45.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storageF45.set(k, String(v));
      },
      removeItem: (k: string) => {
        storageF45.delete(k);
      },
    },
  };
  gF45.globalThis = gF45;
  const evalF45 = (code: string, filename: string) => {
    const mod = { exports: {} as Record<string, unknown> };
    gF45.module = mod;
    gF45.exports = mod.exports;
    gF45.require = (spec: string) => {
      if (spec === "react" || spec === "react/jsx-runtime") {
        return {
          useCallback: (fn: unknown) => fn,
          useEffect: () => {},
          useMemo: (fn: () => unknown) => fn(),
          useRef: (v: unknown) => ({ current: v }),
          useState: (v: unknown) => [v, () => {}],
          useSyncExternalStore: (_s: unknown, g: () => unknown) => g(),
          jsx: () => null,
          jsxs: () => null,
          Fragment: null,
        };
      }
      if (spec === "react-native") {
        return { Platform: { OS: "web" }, Pressable: "Pressable", Text: "Text", View: "View", StyleSheet: { create: (s: unknown) => s } };
      }
      if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") {
        return {
          defineRpc: (d: unknown) => d,
          defineSettings: (d: unknown) => d,
          defineTranslations: (d: unknown) => ({ ...(d as Record<string, unknown>), message: (k: string) => k }),
          useHosts: () => [],
          useRpc: () => async () => ({}),
          useSettings: () => ({ values: {}, set: () => {}, isLoading: false }),
          useTranslation: () => ({ t: (k: string) => k }),
          useToast: () => ({ show: () => {}, error: () => {} }),
          getPaseoClient: () => {
            throw new Error("unused");
          },
          copyText: () => {},
          FlatList: "FlatList",
          Modal: Object.assign(() => null, { Content: () => null }),
          ScrollView: () => null,
          TextInput: () => null,
          Icon: () => null,
          Loading: () => null,
          Markdown: () => null,
          SettingsCard: () => null,
          SettingsRow: () => null,
          SettingsSection: () => null,
          SettingsSelect: () => null,
          SettingsSwitch: () => null,
        };
      }
      if (spec === "zod") return zodMod;
      throw new Error(`Unexpected require: ${spec}`);
    };
    vm.runInNewContext(code, gF45, { filename });
    return mod.exports;
  };
  const webF45 = evalF45(webBuild.outputFiles[0].text, "webF45.cjs") as typeof import("../../client/web");
  const idxF45 = evalF45(idxBuild.outputFiles[0].text, "idxF45.cjs") as { default: (ctx: unknown) => () => Promise<void> };

  // #4: Post-authorize reread on BOTH initial sync AND conflict retry!
  const capsF4 = makeCaps("win32", "DESK-F4");
  let daemonF4Rows: MountMapping[] = [];
  let daemonF4Rev = "rev-f4-0";
  let forceNextConflictIds = new Set<string>();
  const dispatchedF4Saves: Array<{ id: string; localPrefix: string; replaceMappingIds?: string[] }> = [];
  const disposeF4 = idxF45.default({
    addWorkspacePanel: () => () => {},
    addSettingsScreen: () => () => {},
    addCommandCenterItem: () => () => {},
    openPanel: () => {},
    rpc: async (contract: { name: string }, inp: Record<string, unknown>) => {
      if (contract.name === "desktop.info") {
        return { capabilities: capsF4, selfServerId: "srv_desk_f4", connectedHosts: [] };
      }
      if (contract.name === "mounts.discover") {
        return { mounts: [], scannedAt: new Date().toISOString(), capabilities: capsF4 };
      }
      if (contract.name === "mapping.list") {
        return { revision: daemonF4Rev, mappings: [...daemonF4Rows] };
      }
      if (contract.name === "mapping.save") {
        const m = inp.mapping as MountMapping;
        const rep = Array.isArray(inp.replaceMappingIds) ? (inp.replaceMappingIds as string[]) : undefined;
        dispatchedF4Saves.push({ id: m.id, localPrefix: m.localPrefix, replaceMappingIds: rep });
        if (forceNextConflictIds.has(m.id)) {
          forceNextConflictIds.delete(m.id);
          daemonF4Rev = `${daemonF4Rev}-c`;
          return { status: "conflict", revision: daemonF4Rev, mappings: [...daemonF4Rows], error: "Changed" };
        }
        const repSet = new Set(rep ?? []);
        daemonF4Rows = [...daemonF4Rows.filter((x) => x.id !== m.id && !repSet.has(x.id)), m];
        daemonF4Rev = `rev-f4-${dispatchedF4Saves.length}`;
        return { status: "saved", revision: daemonF4Rev, mappings: [...daemonF4Rows] };
      }
      throw new Error(`Unexpected RPC: ${contract.name}`);
    },
  });

  try {
    await new Promise((r) => setTimeout(r, 25));
    const bridgeF4 = webF45.listDesktopHostBridges().find((b) => b.hostId === "srv_desk_f4");
    assert.ok(bridgeF4, "Expected registered bridge for srv_desk_f4");

    const mkF4Row = (id: string, remotePrefix: string, localPrefix: string): MountMapping => ({
      id,
      desktopHostId: "srv_desk_f4",
      remoteHostId: "srv_imac_f4",
      remoteHostLabel: "iMac F4",
      remotePrefix,
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix,
      protocol: "smb",
      mountIdentity: null,
      sshHost: null,
      sshUser: null,
      sshPort: null,
      enabled: true,
    });

    // 4a: Initial sync — mutate `map-f4-edit` AND delete `map-f4-del` DURING the final pre-dispatch async authorize!
    const s0 = webF45.readClientMappingsForDesktop("srv_desk_f4");
    const sv1 = webF45.saveClientMappingLocal(s0.revision, mkF4Row("map-f4-edit", "/opt/a", "W:\\stale"), true, "srv_desk_f4");
    assert.equal(sv1.status, "saved");
    const sv2 = webF45.saveClientMappingLocal(sv1.revision, mkF4Row("map-f4-del", "/opt/b", "V:\\delete-me"), true, "srv_desk_f4");
    assert.equal(sv2.status, "saved");

    let authCalls4a = 0;
    await bridgeF4.listMappings({
      authorize: async () => {
        authCalls4a += 1;
        // Call #4 is the final async authorization immediately before dispatching `map-f4-edit`!
        if (authCalls4a === 4) {
          const cur = webF45.readClientMappingsForDesktop("srv_desk_f4");
          const upd = webF45.saveClientMappingLocal(
            cur.revision,
            mkF4Row("map-f4-edit", "/opt/a", "Z:\\fresh"),
            true,
            "srv_desk_f4",
          );
          assert.equal(upd.status, "saved");
          const rem = webF45.removeClientMappingLocal(upd.revision, "map-f4-del", "srv_desk_f4", false);
          assert.equal(rem.status, "saved");
        }
        return true;
      },
    });
    assert.equal(dispatchedF4Saves.length, 1, "Deleted pending mapping MUST NOT be dispatched on initial sync");
    assert.equal(dispatchedF4Saves[0].id, "map-f4-edit");
    assert.equal(
      dispatchedF4Saves[0].localPrefix,
      "Z:\\fresh",
      "Initial sync MUST reread pending mapping after final async authorize instead of sending stale pre-authorize state",
    );

    // 4b: Conflict retry — mutate `map-f4-retry-edit` AND delete `map-f4-retry-del` DURING the retry's final async authorize!
    dispatchedF4Saves.length = 0;
    const s1 = webF45.readClientMappingsForDesktop("srv_desk_f4");
    const sr1 = webF45.saveClientMappingLocal(s1.revision, mkF4Row("map-f4-retry-edit", "/opt/c", "W:\\v1"), true, "srv_desk_f4");
    assert.equal(sr1.status, "saved");
    const sr2 = webF45.saveClientMappingLocal(sr1.revision, mkF4Row("map-f4-retry-del", "/opt/d", "V:\\del-v1"), true, "srv_desk_f4");
    assert.equal(sr2.status, "saved");
    forceNextConflictIds = new Set(["map-f4-retry-edit", "map-f4-retry-del"]);

    let retryAuthStage = 0;
    await bridgeF4.listMappings({
      authorize: async () => {
        // After first conflict on `map-f4-retry-edit` (save #1), call #6 is retry pre-dispatch authorize.
        // After first conflict on `map-f4-retry-del` (save #3), call #9 is retry pre-dispatch authorize.
        retryAuthStage += 1;
        if (dispatchedF4Saves.length === 1 && retryAuthStage === 6) {
          const cur = webF45.readClientMappingsForDesktop("srv_desk_f4");
          const upd = webF45.saveClientMappingLocal(
            cur.revision,
            mkF4Row("map-f4-retry-edit", "/opt/c", "Z:\\v2"),
            true,
            "srv_desk_f4",
          );
          assert.equal(upd.status, "saved");
        }
        if (dispatchedF4Saves.length === 3 && retryAuthStage === 9) {
          const cur = webF45.readClientMappingsForDesktop("srv_desk_f4");
          const rem = webF45.removeClientMappingLocal(cur.revision, "map-f4-retry-del", "srv_desk_f4", false);
          assert.equal(rem.status, "saved");
        }
        return true;
      },
    });
    const retryEditCalls = dispatchedF4Saves.filter((c) => c.id === "map-f4-retry-edit");
    const retryDelCalls = dispatchedF4Saves.filter((c) => c.id === "map-f4-retry-del");
    assert.equal(retryEditCalls.length, 2, "Expected initial conflicted save + 1 fresh retry");
    assert.equal(retryEditCalls[0].localPrefix, "W:\\v1");
    assert.equal(
      retryEditCalls[1].localPrefix,
      "Z:\\v2",
      "Conflict retry MUST reread pending mapping after final async authorize instead of sending stale v1",
    );
    assert.equal(
      retryDelCalls.length,
      1,
      "Row deleted during conflict retry's final async authorize MUST NOT be retried",
    );
  } finally {
    await disposeF4();
  }

  // #5: Offline replacement chain > 16 (25 sequential promotions) retains ALL unacknowledged IDs
  //     and applies the full chain atomically on the REAL server MountMappingStore!
  assert.ok(MAX_REPLACE_MAPPING_IDS >= 4096);
  const storeDir5 = mkdtempSync(join(tmpdir(), "fp-r9-chain-"));
  const realStore5 = new MountMappingStore(storeDir5, "win32");
  let disposeF5: (() => Promise<void>) | null = null;
  try {
    const origDaemonRow: MountMapping = {
      id: "map-auto-orig-chain",
      desktopHostId: "srv_desk_f5",
      remoteHostId: "srv_imac_f5",
      remoteHostLabel: "iMac F5",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: "Z:\\",
      protocol: "smb",
      mountIdentity: "smb-f5-orig",
      sshHost: null,
      sshUser: null,
      sshPort: null,
      enabled: true,
    };
    const initList5 = await realStore5.list();
    const seed5 = await realStore5.save(initList5.revision, origDaemonRow);
    assert.equal(seed5.status, "saved");

    // Mirror original daemon row to client, then perform 25 sequential offline replacements!
    webF45.mirrorDaemonMappingsToClient("srv_desk_f5", [origDaemonRow]);
    let prevId = origDaemonRow.id;
    let latestRow = origDaemonRow;
    for (let i = 1; i <= 25; i += 1) {
      const curStore = webF45.readClientMappingsForDesktop("srv_desk_f5");
      const nextId = `map-chain-${i}`;
      latestRow = {
        ...origDaemonRow,
        id: nextId,
        localPrefix: `Z:\\step_${i}`,
      };
      const sv = webF45.saveClientMappingLocal(curStore.revision, latestRow, true, "srv_desk_f5", [prevId]);
      assert.equal(sv.status, "saved");
      prevId = nextId;
    }

    const pendingOps5 = webF45.listUnsyncedClientMappingOpsForDesktop("srv_desk_f5");
    assert.equal(pendingOps5.length, 1);
    assert.equal(pendingOps5[0].mapping.id, "map-chain-25");
    assert.equal(
      pendingOps5[0].replaceMappingIds.length,
      25,
      "All 25 unacknowledged replacement IDs MUST be retained (never silently truncated at 16)",
    );
    assert.ok(
      pendingOps5[0].replaceMappingIds.includes("map-auto-orig-chain"),
      "Oldest original daemon row ID MUST survive >16 offline replacements",
    );

    // Contract schema accepts the full 25-ID replacement chain!
    const contractCheck = mappingSave.input.safeParse({
      expectedRevision: seed5.revision,
      mapping: latestRow,
      replaceMappingIds: pendingOps5[0].replaceMappingIds,
    });
    assert.equal(contractCheck.success, true, "mappingSave contract MUST accept full >16 replacement chain");

    // Sync through real index.client.tsx directly into real MountMappingStore!
    const capsF5 = makeCaps("win32", "DESK-F5");
    const forwardedChainCalls: string[][] = [];
    disposeF5 = idxF45.default({
      addWorkspacePanel: () => () => {},
      addSettingsScreen: () => () => {},
      addCommandCenterItem: () => () => {},
      openPanel: () => {},
      rpc: async (contract: { name: string }, inp: Record<string, unknown>) => {
        if (contract.name === "desktop.info") {
          return { capabilities: capsF5, selfServerId: "srv_desk_f5", connectedHosts: [] };
        }
        if (contract.name === "mounts.discover") {
          return { mounts: [], scannedAt: new Date().toISOString(), capabilities: capsF5 };
        }
        if (contract.name === "mapping.list") {
          return realStore5.list();
        }
        if (contract.name === "mapping.save") {
          const parsed = mappingSave.input.parse(inp);
          forwardedChainCalls.push([...(parsed.replaceMappingIds ?? [])]);
          return realStore5.save(parsed.expectedRevision, parsed.mapping, {
            replaceMappingIds: parsed.replaceMappingIds,
          });
        }
        throw new Error(`Unexpected RPC: ${contract.name}`);
      },
    });
    await new Promise((r) => setTimeout(r, 25));
    const bridgeF5 = webF45.listDesktopHostBridges().find((b) => b.hostId === "srv_desk_f5");
    assert.ok(bridgeF5, "Expected registered bridge for srv_desk_f5");

    const synced5 = await bridgeF5.listMappings();
    assert.equal(forwardedChainCalls.length, 1, "Full replacement chain must sync atomically in ONE mapping.save RPC");
    assert.equal(forwardedChainCalls[0].length, 25);
    assert.ok(forwardedChainCalls[0].includes("map-auto-orig-chain"));
    assert.equal(synced5.mappings.length, 1, "Original daemon row MUST NOT survive sync beside latest row");
    assert.equal(synced5.mappings[0].id, "map-chain-25");
    assert.equal(synced5.mappings[0].localPrefix, "Z:\\step_25");
    const diskList5 = await realStore5.list();
    assert.equal(diskList5.mappings.length, 1);
    assert.equal(diskList5.mappings[0].id, "map-chain-25");
    assert.equal(
      webF45.listUnsyncedClientMappingOpsForDesktop("srv_desk_f5").length,
      0,
      "All pending replacement IDs must be acknowledged cleanly after atomic sync",
    );
  } finally {
    if (disposeF5) await disposeF5();
    realStore5.dispose();
    rmSync(storeDir5, { recursive: true, force: true });
  }
});

test("Round 10/11 #1-#5: mount identity plumbed to daemon-side launch helpers, object-backed POSIX handoff, strict Win32 handle/error guards, and bounded stdin writes with pre-GO authorization recheck", async () => {
  // #1a: Linux SSHFS auto-detect plumbs exact kernel liveInstanceId, sourceSpec, fsType, and verified st_dev into POSIX launch helper!
  const linuxMntInfo = [
    "21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
    "77 21 0:42 / /mnt/prod-repo rw,nosuid,nodev shared:12 - fuse.sshfs alice@prod.internal:/srv/repo rw",
  ].join("\n");
  const linuxProbeLines = [
    "Linux",
    "HOME=/home/alice",
    "GUI=1",
    "===FP_MNT_OK=1===",
    "===FP_MNT===",
    ...linuxMntInfo.split("\n"),
    "===FP_GIO===",
    "===FP_GVFS===",
    "===FP_SSH===",
    "===FP_END===",
  ];
  const linuxLaunches: Array<{ command?: string; args?: string[] }> = [];
  const linuxEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Linux x86_64", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_lin_r10",
          label: "Linux Desk R10",
          connections: [{ id: "sock-lin-r10", type: "directSocket", path: "/tmp/paseo-lin-r10.sock" }],
        },
        {
          serverId: "srv_rem_r10",
          label: "Prod R10",
          connections: [{ id: "ssh-lin-r10", type: "remoteSsh", host: "alice@prod.internal", daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_lin_r10",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_lin_r10", label: "Linux Desk R10" },
              hosts: [{ serverId: "srv_rem_r10", label: "Prod R10" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_lin_r10", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
            }),
            create: async () => ({ id: "wks_lin_r10", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                return { id: "probe-lin-r10", capture: async () => ({ lines: linuxProbeLines, totalLines: linuxProbeLines.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                const vLines = makeVerifyLines(opts, (p) => p, new Set(), linuxProbeLines).map((line) =>
                  line.replace("===FP_VERIFY_END===", "|TD=42===FP_VERIFY_END==="),
                );
                return { id: "verify-lin-r10", capture: async () => ({ lines: vLines, totalLines: 1 }), kill: async () => {} };
              }
              linuxLaunches.push(opts);
              return { id: "launch-lin-r10", capture: async () => ({ lines: isVerifiedLaunchTerminal(opts) ? ["===FP_LAUNCH_OK==="] : [], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });

  const linTarget = await linuxEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_r10",
    hosts: [
      { serverId: "srv_lin_r10", label: "Linux Desk R10", status: "online" },
      { serverId: "srv_rem_r10", label: "Prod R10", status: "online" },
    ],
  });
  assert.equal(linTarget.kind, "remote_bridge");
  if (linTarget.kind !== "remote_bridge") throw new Error("unreachable");
  const linRevealRes = await linTarget.bridge.executeDesktop({
    action: "reveal",
    remoteHostId: "srv_rem_r10",
    remoteHostName: "Prod R10",
    remotePath: "/srv/repo/src/app.ts",
    remoteParentDir: "/srv/repo/src",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@prod.internal",
  });
  assert.equal(linRevealRes.status, "launched", "Zero-install Linux mounted reveal MUST launch via verified file manager helper");
  assert.equal(linRevealRes.targetLabel, "Files");
  assert.equal(linuxLaunches.length, 1);

  const linRes = await linTarget.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_rem_r10",
    remoteHostName: "Prod R10",
    remotePath: "/srv/repo/src/app.ts",
    remoteParentDir: "/srv/repo/src",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@prod.internal",
  });
  assert.equal(linRes.status, "launched");
  assert.equal(linuxLaunches.length, 2);
  const linReq = extractVerifiedLaunchReq(linuxLaunches[1]);
  assert.ok(linReq && linReq.mode === "posix");
  assert.equal(linReq.lexicalMountpoint, "/mnt/prod-repo");
  assert.equal(linReq.expectedLiveInstanceId, "linux-mnt-77", "Linux launch helper MUST receive exact kernel mnt_id");
  assert.equal(linReq.expectedMountSource, "alice@prod.internal:/srv/repo", "Linux launch helper MUST receive mount sourceSpec");
  assert.equal(linReq.expectedMountFsType, "fuse.sshfs", "Linux launch helper MUST receive mount fsType");

  // #2: POSIX launch helper verifies kernel object identity in single pass:
  //     macOS `/.vol/<dev>/<ino>` -> fileReferenceURL + NSWorkspace;
  //     Linux `cd / && python3 -I`, `open_nofollow` + `/proc/self/fdinfo` + `mountinfo` + GVFS verify,
  //     full Linux terminal list with `fchdir(fd)` + child `.` identity verification before `os.execv`,
  //     and verified `FileManager1.ShowItems` / `xdg-open` / `gio open` for Reveal / Open Default / Open Folder!
  const posixLaunchScript = linuxEnv.localDesktop.POSIX_VERIFIED_LAUNCH_SCRIPT;
  assert.ok(posixLaunchScript.includes("/.vol/"), "macOS launcher MUST derive fileReferenceURL directly from /.vol/<dev>/<ino>");
  assert.ok(posixLaunchScript.includes("fileReferenceURL"), "macOS launcher MUST resolve kernel fileReferenceURL");
  assert.ok(posixLaunchScript.includes("NSFileSystemNumber"), "macOS launcher MUST verify both device and inode on volfs reference");
  assert.ok(posixLaunchScript.includes("NSURLVolumeURLKey"), "macOS launcher MUST verify NSURLVolumeURLKey");
  assert.ok(posixLaunchScript.includes("O_NONBLOCK"), "POSIX launcher MUST open non-blocking so FIFOs cannot hang");
  assert.ok(posixLaunchScript.includes("Regular File") && posixLaunchScript.includes("S_ISREG"), "POSIX launcher MUST require regular file for non-dir targets");
  assert.ok(posixLaunchScript.includes("activateFileViewerSelectingURLs"), "macOS reveal MUST hand fileReferenceURL to NSWorkspace");
  assert.ok(posixLaunchScript.includes('( cd / && "$_py" -I - )'), "Linux launcher MUST start python3 in isolated mode (-I) from /");
  assert.ok(posixLaunchScript.includes("os.fchdir(fd)"), "Linux terminal launcher MUST pin directory via fchdir(fd)");
  assert.ok(posixLaunchScript.includes("find_abs_bin"), "Linux launcher MUST resolve trusted absolute binaries from absolute-only PATH before fchdir");
  assert.ok(posixLaunchScript.includes("verify_gvfs_live") && posixLaunchScript.includes("norm_uri_path"), "Linux launcher MUST verify enclosing fuse.gvfsd-fuse mount and specific live GIO share URI path + local_path");
  assert.ok(
    posixLaunchScript.includes('"gnome-terminal"') &&
      posixLaunchScript.includes('"konsole"') &&
      posixLaunchScript.includes('"kitty"') &&
      posixLaunchScript.includes('"alacritty"') &&
      posixLaunchScript.includes('"wezterm"') &&
      posixLaunchScript.includes('"foot"') &&
      posixLaunchScript.includes('"x-terminal-emulator"') &&
      posixLaunchScript.includes("os.execv(sh,[sh])"),
    "Linux launcher MUST support major desktop terminals and verify child '.' identity before execv",
  );
  for (const disallowed of ["lxterminal", "terminator"]) {
    assert.equal(posixLaunchScript.includes(`"${disallowed}"`), false, `Linux launcher MUST NOT allow unverified terminal ${disallowed}`);
  }
  assert.ok(posixLaunchScript.includes("/proc/self/fdinfo/"), "Linux launcher MUST verify mnt_id directly on open fd");
  assert.ok(posixLaunchScript.includes("NO_OBJECT_HANDOFF"), "POSIX launcher MUST fail closed when object-backed handoff is unavailable");
  assert.ok(posixLaunchScript.includes("FileManager1.ShowItems"), "Linux verified reveal MUST invoke org.freedesktop.FileManager1.ShowItems after fd verification");
  assert.ok(posixLaunchScript.includes("xdg-open"), "Linux verified open-default/open-containing-folder MUST support trusted absolute xdg-open after fd verification");
  assert.ok(
    posixLaunchScript.includes("org.freedesktop.portal.OpenURI") &&
      posixLaunchScript.includes("UnixFDList") &&
      posixLaunchScript.includes("org.freedesktop.portal.Request"),
    "Linux launcher MUST prefer fd-backed org.freedesktop.portal.OpenURI handoff with Request.Response verification",
  );
  assert.equal(posixLaunchScript.includes("/usr/bin/open"), false, "macOS verified launcher MUST NOT fall back to path-only /usr/bin/open");
  assert.equal(posixLaunchScript.includes("nohup"), false, "POSIX verified launcher MUST NOT report success on detached nohup spawn");

  // #1b, #3, #4: Windows launch plumbs UNC share source + volume serial + volume GUID, never retries FILE_SHARE_DELETE (7u),
  //              and uses $ErrorActionPreference='Stop' + explicit Spawn/Shell/Topo error checking!
  const winR10Probe = [
    "WIN32",
    "HOME=C:\\Users\\alice",
    "GUI=1",
    "===FP_SMB===",
    '[{"LocalPath":"Z:","RemotePath":"\\\\\\\\192.168.137.12\\\\alice","Status":"OK"}]',
    "===FP_NET===",
    "===FP_VOL_OK=1===",
    "===FP_VOL===",
    "===FP_SSH===",
    "===FP_END===",
  ];
  const winLaunches: Array<{ command?: string; args?: string[] }> = [];
  const winVolB64 = Buffer.from(
    "98765432|\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\",
    "utf8",
  ).toString("base64");
  const winIdEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_r10",
          label: "Win Desk R10",
          connections: [{ id: "pipe-win-r10", type: "directPipe", path: "\\\\.\\pipe\\paseo-win-r10" }],
        },
        {
          serverId: "srv_imac_r10",
          label: "iMac R10",
          connections: [{ id: "ssh-win-r10", type: "remoteSsh", host: "alice@192.168.137.12", daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_r10",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_r10", label: "Win Desk R10" },
              hosts: [{ serverId: "srv_imac_r10", label: "iMac R10" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_win_r10", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_win_r10", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                return { id: "probe-win-r10", capture: async () => ({ lines: winR10Probe, totalLines: winR10Probe.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                const vLines = makeVerifyLines(opts, (p) => p, new Set(), winR10Probe).map((line) =>
                  line.replace("===FP_VERIFY_END===", `|VI=${winVolB64}===FP_VERIFY_END===`),
                );
                return { id: "verify-win-r10", capture: async () => ({ lines: vLines, totalLines: 1 }), kill: async () => {} };
              }
              winLaunches.push(opts);
              return makeVerifiedLaunchTerminalHandle(opts, "launch-win-r10");
            },
          },
        },
      ],
    ]),
  });

  const winTarget = await winIdEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_r10",
    hosts: [
      { serverId: "srv_win_r10", label: "Win Desk R10", status: "online" },
      { serverId: "srv_imac_r10", label: "iMac R10", status: "online" },
    ],
  });
  assert.equal(winTarget.kind, "remote_bridge");
  if (winTarget.kind !== "remote_bridge") throw new Error("unreachable");
  const winOpenRes = await winTarget.bridge.executeDesktop({
    action: "open-default",
    remoteHostId: "srv_imac_r10",
    remoteHostName: "iMac R10",
    remotePath: "/Users/alice/repo/index.ts",
    remoteParentDir: "/Users/alice/repo",
    remoteHomePath: "/Users/alice",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@192.168.137.12",
  });
  assert.equal(winOpenRes.status, "launched", "Zero-install Windows open-default MUST launch via verified fast helper");
  assert.equal(winOpenRes.targetLabel, "Default App");
  assert.equal(winLaunches.length, 1);

  const winRes = await winTarget.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_imac_r10",
    remoteHostName: "iMac R10",
    remotePath: "/Users/alice/repo/index.ts",
    remoteParentDir: "/Users/alice/repo",
    remoteHomePath: "/Users/alice",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@192.168.137.12",
  });
  assert.equal(winRes.status, "launched");
  assert.equal(winLaunches.length, 2);
  const winReq = extractVerifiedLaunchReq(winLaunches[1]);
  assert.ok(winReq && (winReq.mode === "win-inline" || winReq.mode === "win-stdin"));
  assert.equal(winReq.lexicalMountpoint, "Z:\\");
  assert.equal(winReq.expectedMountSource, "\\\\192.168.137.12\\alice", "Windows launch helper MUST receive expected UNC share source");

  // Static assertions for Windows fast pure-.NET launcher (ZERO Add-Type on hot path) AND Win32 C# fallback
  // (non-zero desiredAccess 0x00100081u, no FILE_SHARE_DELETE retry, SHOpenFolderAndSelectItems for comma/long reveal,
  // explicit CreateProcessW + EventWaitHandle + child '.' identity confirmation, zero Start-Process/saps, explicit GO!)
  const csSrc = winIdEnv.localDesktop.WIN_FP_CSHARP_SOURCE;
  const childCsSrc = winIdEnv.localDesktop.WIN_FP_CHILD_VERIFY_CSHARP_SOURCE;
  assert.ok(csSrc.includes("Ops.Open(exp,0x00100080u,7,0x2200000"), "OpenVerified MUST open with open-file-safe 0x00100080u and share=7");
  assert.equal(csSrc.includes("0x00100081u"), false, "Extended-path C# helper MUST NOT request FILE_READ_DATA (0x00100081u) or drop FILE_SHARE_DELETE");
  assert.ok(csSrc.includes("WNetGetConnectionW"), "Windows launch guard MUST verify live drive-letter UNC share via WNetGetConnectionW");
  assert.ok(
    csSrc.includes("CreateProcessW") && csSrc.includes("EventWaitHandle") && csSrc.includes("HANDOFF_UNCONFIRMED"),
    "Windows terminal launcher MUST use CreateProcessW + EventWaitHandle confirmation while holding OpenVerified handle",
  );
  assert.ok(
    childCsSrc.includes('CreateFileW(".",0x00100080u,7,P.Zero,3,0x2200000') &&
      childCsSrc.includes("GetFileInformationByHandle") &&
      childCsSrc.includes("GetFinalPathNameByHandleW") &&
      childCsSrc.includes("EventWaitHandle.OpenExisting"),
    "Windows child verifier MUST verify '.' directory identity + final path before signaling parent EventWaitHandle",
  );
  assert.ok(csSrc.includes("SHOpenFolderAndSelectItems"), "Windows C# fallback MUST support SHOpenFolderAndSelectItems for comma/long-path reveal");
  const sampleWinCmd = winIdEnv.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "open-native-terminal",
    isDirectory: true,
    lexicalTarget: "Z:\\repo",
    lexicalPrefix: "Z:\\repo",
    lexicalMountpoint: "Z:",
    expectedMountSource: "\\\\192.168.137.12\\alice",
  });
  assert.equal(sampleWinCmd.mode, "direct", "Normal <248-char Windows launch MUST use zero-stdin direct mode (immune to ConPTY 254-char Console.In cap)");
  assert.equal(sampleWinCmd.fastPath, true, "Normal <248-char Windows launch MUST use zero-Add-Type fast path");
  assert.equal(sampleWinCmd.script.includes("Add-Type"), false, "Fast Windows launch script MUST NOT invoke Add-Type / csc.exe");
  assert.ok(sampleWinCmd.cmdLength <= 24_000, `Fast Windows direct launcher cmdLength must stay <= 24000, got ${sampleWinCmd.cmdLength}`);
  assert.ok(sampleWinCmd.script.includes("$ErrorActionPreference='Stop'"), "Windows launch script MUST NOT suppress PowerShell errors");
  assert.equal(sampleWinCmd.script.includes("saps") || sampleWinCmd.script.includes("Start-Process"), false, "Windows verified launcher MUST NOT use Start-Process / saps");
  const sampleWinStdinFallback = winIdEnv.localDesktop.buildWindowsVerifiedLaunchCommand(
    {
      action: "open-native-terminal",
      isDirectory: true,
      lexicalTarget: "Z:\\repo",
      lexicalPrefix: "Z:\\repo",
      lexicalMountpoint: "Z:",
      expectedMountSource: "\\\\192.168.137.12\\alice",
    },
    5_000,
  );
  assert.equal(sampleWinStdinFallback.mode, "stdin", "Tight budget MUST fall back cleanly to fixed-size stdin bootstrap");
  assert.ok(sampleWinStdinFallback.script.includes("if(-not $go){FpBlk 'NO_GO'}"), "Windows stdin launcher MUST reject EOF without explicit GO");
  const sampleWinCommaCmd = winIdEnv.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "reveal",
    isDirectory: false,
    lexicalTarget: "Z:\\repo\\a,b.txt",
    lexicalPrefix: "Z:\\repo",
    lexicalMountpoint: "Z:",
  });
  assert.equal(sampleWinCommaCmd.mode, "direct");
  assert.equal(sampleWinCommaCmd.fastPath, true, "Short comma-containing Windows file reveal MUST use fast Reflection.Emit SHOpenFolderAndSelectItems without Add-Type");
  assert.equal(sampleWinCommaCmd.script.includes("Add-Type"), false);
  assert.ok(sampleWinCommaCmd.script.includes("SHOpenFolderAndSelectItems"));
  const sampleWinCsharpCmd = winIdEnv.localDesktop.buildWindowsVerifiedLaunchCommand({
    action: "reveal",
    isDirectory: false,
    lexicalTarget: `Z:\\repo\\${"deep\\".repeat(52)}a,b.txt`,
    lexicalPrefix: "Z:\\repo",
    lexicalMountpoint: "Z:",
  });
  assert.equal(sampleWinCsharpCmd.mode, "stdin");
  assert.equal(sampleWinCsharpCmd.fastPath, false, "Extended-length (>=248 chars) Windows file reveal MUST route to C# SHOpenFolderAndSelectItems fallback");
  assert.ok(sampleWinCsharpCmd.cmdLength <= 10_000, `C# Windows stdin launcher cmdLength must stay small, got ${sampleWinCsharpCmd.cmdLength}`);
  assert.ok(sampleWinCsharpCmd.script.includes("$T::LT($vh,$ld,") && sampleWinCsharpCmd.script.includes("$T::Rv("));
  assert.ok(sampleWinCsharpCmd.script.includes("if(-not $go){FpBlk 'NO_GO'}"), "Windows C# stdin launcher MUST reject EOF without explicit GO");

  // #5: Bounded stdin writes + revalidate authorization immediately before sending `GO` on single-pass launch!
  const hugeSub = "deep_seg_".repeat(360); // ~3,240 chars -> routes to chunked C# fixed-size stdin mode!
  const hugeLocalPrefix = `Z:\\${hugeSub}`;
  const hugeRemotePrefix = `/srv/${hugeSub}`;
  let revokeStage: "none" | "launch_before_go" | "hang_launch_write" = "none";
  let verifySpawnCount = 0;
  let launchStdinEntered = false;
  let launchGoSent = false;
  let registryPresent = true;
  const r10AuthRegistry = JSON.stringify([
    {
      serverId: "srv_win_s5",
      label: "Win S5",
      connections: [{ id: "pipe-s5", type: "directPipe", path: "\\\\.\\pipe\\paseo-s5" }],
    },
    {
      serverId: "srv_rem_s5",
      label: "Rem S5",
      connections: [{ id: "ssh-s5", type: "remoteSsh", host: "alice@192.168.137.12", daemonPort: 6767 }],
    },
  ]);
  const s5Env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: { "@paseo:daemon-registry": r10AuthRegistry },
    shouldFailStorageRead: (k) => !registryPresent && k === "@paseo:daemon-registry",
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_s5",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_s5", label: "Win S5" },
              hosts: [{ serverId: "srv_rem_s5", label: "Rem S5" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_s5", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_s5", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                return { id: "probe-s5", capture: async () => ({ lines: winR10Probe, totalLines: winR10Probe.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                verifySpawnCount += 1;
                return { id: "verify-s5", capture: async () => ({ lines: makeVerifyLines(opts, (p) => p, new Set(), winR10Probe), totalLines: 1 }), kill: async () => {} };
              }
              const lReq = extractVerifiedLaunchReq(opts);
              if (lReq?.mode === "win-stdin") {
                launchStdinEntered = true;
                let lBuf = "";
                let lDone = false;
                return {
                  id: "launch-s5-stdin",
                  write: async (chunk: string) => {
                    if (revokeStage === "hang_launch_write") {
                      // Simulate hung terminal write() that NEVER resolves!
                      await new Promise<void>(() => {});
                    }
                    lBuf += chunk;
                    if (/^GO$/m.test(lBuf.replace(/\r\n/g, "\n"))) {
                      launchGoSent = true;
                      lDone = true;
                    } else if (revokeStage === "launch_before_go") {
                      // Revoke desktop authorization AFTER `===FP_LAUNCH_READY===` / first chunk and BEFORE `GO`!
                      registryPresent = false;
                    }
                  },
                  capture: async () => {
                    if (!lDone) return { lines: ["===FP_LAUNCH_READY==="], totalLines: 1 };
                    return { lines: ["===FP_LAUNCH_OK==="], totalLines: 1 };
                  },
                  kill: async () => {},
                };
              }
              return { id: "launch-s5", capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });

  const s5Target = await s5Env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_s5",
    hosts: [
      { serverId: "srv_win_s5", label: "Win S5", status: "online" },
      { serverId: "srv_rem_s5", label: "Rem S5", status: "online" },
    ],
  });
  assert.equal(s5Target.kind, "remote_bridge");
  if (s5Target.kind !== "remote_bridge") throw new Error("unreachable");

  // Save oversized manual mapping so single-pass launch exercises chunked fixed-size stdin mode!
  const s5List = await s5Target.bridge.listMappings();
  const s5Save = await s5Target.bridge.saveMapping(s5List.revision, {
    id: "map-s5-huge",
    desktopHostId: "srv_win_s5",
    remoteHostId: "srv_rem_s5",
    remoteHostLabel: "Rem S5",
    remotePrefix: hugeRemotePrefix,
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: hugeLocalPrefix,
    protocol: "smb",
    mountIdentity: null,
    sshHost: null,
    sshUser: null,
    sshPort: null,
    enabled: true,
  });
  assert.equal(s5Save.status, "saved");

  // 5b: Authorization revoked before launch sends `GO` -> `GO` NEVER sent, returns `unavailable`!
  revokeStage = "launch_before_go";
  launchStdinEntered = false;
  launchGoSent = false;
  registryPresent = true;
  const r5b = await s5Target.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_rem_s5",
    remoteHostName: "Rem S5",
    remotePath: `${hugeRemotePrefix}/file.txt`,
    remoteParentDir: hugeRemotePrefix,
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
  });
  assert.equal(verifySpawnCount, 0, "Single-pass executeDesktop MUST NOT spawn separate FilePort Verify terminal");
  assert.equal(launchStdinEntered, true, "Oversized path MUST exercise fixed-size stdin launcher");
  assert.equal(r5b.status, "unavailable", "Revoking authorization before launch GO MUST return unavailable");
  assert.equal(launchGoSent, false, "Launcher MUST NOT send GO after authorization is revoked");

  // 5c: Hung stdin write() is bounded by deadline (does NOT hang forever)!
  revokeStage = "hang_launch_write";
  launchStdinEntered = false;
  registryPresent = true;
  const tStart = Date.now();
  const r5c = await s5Target.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_rem_s5",
    remoteHostName: "Rem S5",
    remotePath: `${hugeRemotePrefix}/file.txt`,
    remoteParentDir: hugeRemotePrefix,
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
  });
  assert.equal(verifySpawnCount, 0);
  assert.equal(launchStdinEntered, true);
  assert.equal(r5c.status, "unavailable", "Hung stdin write timeout MUST return unavailable (preserving healthy mount cache instead of falsely reporting mount_offline)");
  assert.ok(Date.now() - tStart < 15_000, "Hung stdin write MUST be bounded by the verification deadline");
});

test("Round 10/11 #6 & #7: offline promote-then-delete preserves pending deletions across reconnect, and >4096 replacement chains reject explicitly instead of silently skipping", async () => {
  const [webBuild, idxBuild] = await Promise.all([
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["client/web.ts"],
      bundle: true,
      platform: "neutral",
      format: "cjs",
      write: false,
      external: ["react-native"],
      target: "es2022",
    }),
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["index.client.tsx"],
      bundle: true,
      platform: "neutral",
      format: "cjs",
      write: false,
      jsx: "automatic",
      loader: { ".svg": "text" },
      external: [
        "react",
        "react/jsx-runtime",
        "react-native",
        "@getpaseo/plugin",
        "@getpaseo/plugin/client",
        "zod",
        "./client/web",
        "./client/connections",
        "./client/editor",
        "./client/panel",
        "./client/transfers",
        "./client/messages",
      ],
      target: "es2022",
    }),
  ]);

  const storage67 = new Map<string, string>();
  const win67 = {
    location: { protocol: "http:", hostname: "127.0.0.1", host: "127.0.0.1:6767", origin: "http://127.0.0.1:6767" },
    localStorage: {
      getItem: (k: string) => storage67.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storage67.set(k, v);
      },
      removeItem: (k: string) => {
        storage67.delete(k);
      },
    },
  };
  const eval67 = (code: string, filename: string, webMod?: unknown) => {
    const mod = { exports: {} as Record<string, unknown> };
    const ctx = {
      console,
      URL,
      URLSearchParams,
      TextEncoder,
      TextDecoder,
      Uint8Array,
      Uint32Array,
      ArrayBuffer,
      DataView,
      Date,
      Math,
      JSON,
      Map,
      Set,
      Promise,
      Error,
      TypeError,
      setTimeout,
      clearTimeout,
      atob: (s: string) => Buffer.from(s, "base64").toString("binary"),
      btoa: (s: string) => Buffer.from(s, "binary").toString("base64"),
      window: win67,
      localStorage: win67.localStorage,
      navigator: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
      module: mod,
      exports: mod.exports,
      require: (id: string) => {
        if (id === "react-native") return { Platform: { OS: "web" }, Linking: {} };
        if (id === "react") return { createElement: () => null, useCallback: (fn: unknown) => fn, useEffect: () => {} };
        if (id === "react/jsx-runtime") return { jsx: () => null, jsxs: () => null, Fragment: null };
        if (id === "zod") return zodMod;
        if (id === "@getpaseo/plugin") {
          return {
            defineRpc: (d: unknown) => d,
            defineSettings: (d: unknown) => d,
            definePlugin: (d: unknown) => d,
            defineContract: (c: unknown) => c,
          };
        }
        if (id === "@getpaseo/plugin/client") return {};
        if (id === "./client/web") return webMod;
        if (id === "./client/connections") return { SettingsScreen: () => null };
        if (id === "./client/editor") return { FolderComparePanel: () => null };
        if (id === "./client/panel") return { FilePortPanel: () => null };
        if (id === "./client/transfers") return { disposeHostTransferQueue: () => {} };
        if (id === "./client/messages") return { messages: { message: (k: string) => k } };
        throw new Error(`Unexpected require: ${id}`);
      },
    };
    vm.runInNewContext(code, ctx, { filename });
    return mod.exports;
  };
  const web67 = eval67(webBuild.outputFiles[0].text, "web67.cjs") as typeof import("../../client/web");
  const idx67 = eval67(idxBuild.outputFiles[0].text, "idx67.cjs", web67) as {
    default: (ctx: unknown) => () => Promise<void>;
  };

  // #6: Promote A -> B offline, then delete B offline -> A MUST stay tracked in pendingDeletes, NEVER resurrect
  //     when daemon rows are mirrored, and MUST be deleted on daemon upon reconnect!
  const storeDir6 = mkdtempSync(join(tmpdir(), "fp-r10-del-"));
  const realStore6 = new MountMappingStore(storeDir6, "win32");
  let dispose6: (() => Promise<void>) | null = null;
  try {
    const rowA: MountMapping = {
      id: "map-auto-A",
      desktopHostId: "srv_desk_f6",
      remoteHostId: "srv_imac_f6",
      remoteHostLabel: "iMac F6",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: "Z:\\",
      protocol: "smb",
      mountIdentity: "smb-f6-a",
      sshHost: null,
      sshUser: null,
      sshPort: null,
      enabled: true,
    };
    const rowB: MountMapping = {
      ...rowA,
      id: "map-manual-B",
      localPrefix: "Z:\\work",
    };

    // Seed real daemon store with A, mirror A to client
    const init6 = await realStore6.list();
    const seeded6 = await realStore6.save(init6.revision, rowA);
    assert.equal(seeded6.status, "saved");
    web67.mirrorDaemonMappingsToClient("srv_desk_f6", [rowA]);

    // Offline step 1: promote A -> B
    const st1 = web67.readClientMappingsForDesktop("srv_desk_f6");
    const prom = web67.saveClientMappingLocal(st1.revision, rowB, true, "srv_desk_f6", [rowA.id]);
    assert.equal(prom.status, "saved");
    assertDeepEqualPlain(web67.listUnsyncedClientMappingOpsForDesktop("srv_desk_f6")[0].replaceMappingIds, ["map-auto-A"]);

    // Offline step 2: delete B
    const remB = web67.removeClientMappingLocal(prom.revision, rowB.id, "srv_desk_f6", true);
    assert.equal(remB.status, "saved");
    assert.equal(remB.mappings.length, 0);
    const pendingDels = web67.listPendingClientDeletesForDesktop("srv_desk_f6");
    assert.ok(pendingDels.includes("map-auto-A"), "Deleting promoted row B MUST preserve pending deletion of superseded row A");
    assert.ok(pendingDels.includes("map-manual-B"), "Deleting row B MUST also track B until confirmed absent on daemon");

    // Mirroring daemon state containing stale A BEFORE sync MUST NOT resurrect A in client store!
    web67.mirrorDaemonMappingsToClient("srv_desk_f6", [rowA]);
    assert.equal(
      web67.readClientMappingsForDesktop("srv_desk_f6").mappings.length,
      0,
      "Mirroring daemon row A while deletion of A is pending MUST NOT resurrect A",
    );

    // Reconnect real index.client.tsx bridge backed by real MountMappingStore!
    const capsF6 = makeCaps("win32", "DESK-F6");
    const removedRpcIds: string[] = [];
    dispose6 = idx67.default({
      addWorkspacePanel: () => () => {},
      addSettingsScreen: () => () => {},
      addCommandCenterItem: () => () => {},
      openPanel: () => {},
      rpc: async (contract: { name: string }, inp: Record<string, unknown>) => {
        if (contract.name === "desktop.info") {
          return { capabilities: capsF6, selfServerId: "srv_desk_f6", connectedHosts: [] };
        }
        if (contract.name === "mounts.discover") {
          return { mounts: [], scannedAt: new Date().toISOString(), capabilities: capsF6 };
        }
        if (contract.name === "mapping.list") {
          return realStore6.list();
        }
        if (contract.name === "mapping.save") {
          const parsed = mappingSave.input.parse(inp);
          return realStore6.save(parsed.expectedRevision, parsed.mapping, {
            replaceMappingIds: parsed.replaceMappingIds,
          });
        }
        if (contract.name === "mapping.remove") {
          const parsed = mappingRemove.input.parse(inp);
          removedRpcIds.push(parsed.mappingId);
          return realStore6.remove(parsed.expectedRevision, parsed.mappingId);
        }
        throw new Error(`Unexpected RPC: ${contract.name}`);
      },
    });
    await new Promise((r) => setTimeout(r, 25));
    const bridge6 = web67.listDesktopHostBridges().find((b) => b.hostId === "srv_desk_f6");
    assert.ok(bridge6);

    const synced6 = await bridge6.listMappings();
    assertDeepEqualPlain(removedRpcIds, ["map-auto-A"], "Reconnect sync MUST dispatch mapping.remove for superseded row A");
    assert.equal(synced6.mappings.length, 0, "Row A MUST be deleted on daemon and not reappear");
    assert.equal((await realStore6.list()).mappings.length, 0, "Real MountMappingStore on disk MUST have 0 rows");
    assertDeepEqualPlain(
      web67.listPendingClientDeletesForDesktop("srv_desk_f6"),
      [],
      "Pending deletes MUST be cleared after daemon acknowledges deletion",
    );

    // #7a: saveClientMappingLocal MUST reject before persisting if replacement chain exceeds MAX_REPLACE_MAPPING_IDS!
    const overLimitIds = Array.from({ length: MAX_REPLACE_MAPPING_IDS + 1 }, (_, idx) => `map-old-${idx}`);
    const beforeOver = web67.readClientMappingsForDesktop("srv_desk_f6");
    const overSave = web67.saveClientMappingLocal(
      beforeOver.revision,
      { ...rowB, id: "map-over-limit" },
      true,
      "srv_desk_f6",
      overLimitIds,
    );
    assert.equal(overSave.status, "conflict", "saveClientMappingLocal MUST reject >MAX_REPLACE_MAPPING_IDS before persisting");
    assert.ok(
      overSave.error && overSave.error.includes(String(MAX_REPLACE_MAPPING_IDS)),
      `Expected explicit atomic limit error, got: ${overSave.error}`,
    );
    assert.equal(
      web67.readClientMappingsForDesktop("srv_desk_f6").mappings.length,
      0,
      "Rejected oversized replacement chain MUST NOT mutate client mapping store",
    );

    // #7b: bridge.saveMapping MUST throw explicitly if replaceMappingIds > MAX_REPLACE_MAPPING_IDS!
    await assert.rejects(
      () =>
        bridge6.saveMapping(synced6.revision, { ...rowB, id: "map-over-rpc" }, { replaceMappingIds: overLimitIds }),
      new RegExp(String(MAX_REPLACE_MAPPING_IDS)),
      "bridge.saveMapping MUST throw when replaceMappingIds exceeds MAX_REPLACE_MAPPING_IDS",
    );

    // #7c: If storage somehow contains >MAX_REPLACE_MAPPING_IDS live daemon replacement IDs, listMappings MUST throw explicitly (NEVER silently skip)!
    const liveIds7 = Array.from({ length: MAX_REPLACE_MAPPING_IDS + 1 }, (_, idx) => `map-live-dup-${idx}`);
    const liveDaemonRows7: MountMapping[] = liveIds7.map((id) => ({
      ...rowA,
      id,
      desktopHostId: "srv_desk_f7",
    }));
    const pendingRow7: MountMapping = { ...rowB, id: "map-pending-f7", desktopHostId: "srv_desk_f7" };
    // Persist row first with legal chain, then inject >4096 pendingReplacements in localStorage directly to test sync fail-closed guard!
    const st7Init = web67.readClientMappingsForDesktop("srv_desk_f7");
    const st7Seed = web67.saveClientMappingLocal(st7Init.revision, pendingRow7, true, "srv_desk_f7");
    assert.equal(st7Seed.status, "saved");
    const storeKey7 = [...storage67.keys()].find((k) => k.includes("mappings"));
    assert.ok(storeKey7, "Expected client mappings storage key");
    const rawBlob7 = JSON.parse(storage67.get(storeKey7) ?? "{}") as {
      pendingReplacements?: Record<string, string[]>;
    };
    rawBlob7.pendingReplacements = { ...(rawBlob7.pendingReplacements ?? {}), "map-pending-f7": liveIds7 };
    storage67.set(storeKey7, JSON.stringify(rawBlob7));

    const capsF7 = makeCaps("win32", "DESK-F7");
    const dispose7 = idx67.default({
      addWorkspacePanel: () => () => {},
      addSettingsScreen: () => () => {},
      addCommandCenterItem: () => () => {},
      openPanel: () => {},
      rpc: async (contract: { name: string }) => {
        if (contract.name === "desktop.info") {
          return { capabilities: capsF7, selfServerId: "srv_desk_f7", connectedHosts: [] };
        }
        if (contract.name === "mounts.discover") {
          return { mounts: [], scannedAt: new Date().toISOString(), capabilities: capsF7 };
        }
        if (contract.name === "mapping.list") {
          return { revision: "rev-f7-0", mappings: liveDaemonRows7 };
        }
        throw new Error(`Unexpected RPC: ${contract.name}`);
      },
    });
    try {
      await new Promise((r) => setTimeout(r, 25));
      const bridge7 = web67.listDesktopHostBridges().find((b) => b.hostId === "srv_desk_f7");
      assert.ok(bridge7);
      await assert.rejects(
        () => bridge7.listMappings(),
        /exceed atomic limit/i,
        "listMappings MUST throw explicitly (never silently skip) when >MAX_REPLACE_MAPPING_IDS live daemon IDs exist",
      );
    } finally {
      await dispose7();
    }
  } finally {
    if (dispose6) await dispose6();
    realStore6.dispose();
    rmSync(storeDir6, { recursive: true, force: true });
  }
});

test("Round 11/12 #6, #9, #10, #11, #12: Linux GVFS enclosing-FUSE + GIO split guard, aligned Linux terminal list, post-await live GUI state recheck, merged visible listMappings on failed delete replay, and generation-tagged tombstones", async () => {
  // #6 & #9: Linux GVFS SFTP mount passes enclosing kernel mountpoint (/run/user/1000/gvfs) separately from share dir,
  //          plus specific live GIO URI, and Linux capabilities advertise ONLY verified standalone cwd-preserving terminals!
  const gvfsMountDir = "/run/user/1000/gvfs/sftp:host=prod.internal,user=alice";
  const gvfsProbeLines = [
    "Linux",
    "HOME=/home/alice",
    "GUI=1",
    "===FP_MNT_OK=1===",
    "===FP_MNT===",
    "21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
    "91 21 0:52 / /run/user/1000/gvfs rw,nosuid,nodev shared:18 - fuse.gvfsd-fuse gvfsd-fuse rw",
    "===FP_GIO===",
    "Mount(0): sftp on prod.internal -> sftp://alice@prod.internal/",
    "  Type: GDaemonMount",
    "  default_location=sftp://alice@prod.internal/srv/repo",
    "===FP_GVFS===",
    gvfsMountDir,
    "===FP_SSH===",
    "===FP_END===",
  ];
  const gvfsLaunches: Array<{ command?: string; args?: string[] }> = [];
  let gvfsGuiOnline = true;
  const gvfsEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Linux x86_64", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_lin_gvfs",
          label: "Linux GVFS",
          connections: [{ id: "sock-gvfs", type: "directSocket", path: "/tmp/paseo-gvfs.sock" }],
        },
        {
          serverId: "srv_rem_gvfs",
          label: "Prod GVFS",
          connections: [{ id: "ssh-gvfs", type: "remoteSsh", host: "alice@prod.internal", daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_lin_gvfs",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_lin_gvfs", label: "Linux GVFS" },
              hosts: [{ serverId: "srv_rem_gvfs", label: "Prod GVFS" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_gvfs", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
            }),
            create: async () => ({ id: "wks_gvfs", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                const lines = gvfsProbeLines.map((l) => (l === "GUI=1" ? `GUI=${gvfsGuiOnline ? "1" : "0"}` : l));
                return { id: "probe-gvfs", capture: async () => ({ lines, totalLines: lines.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                const vLines = makeVerifyLines(opts, (p) => p, new Set(), gvfsProbeLines).map((line) =>
                  line.replace("===FP_VERIFY_END===", "|TD=52===FP_VERIFY_END==="),
                );
                return { id: "verify-gvfs", capture: async () => ({ lines: vLines, totalLines: 1 }), kill: async () => {} };
              }
              gvfsLaunches.push(opts);
              return { id: "launch-gvfs", capture: async () => ({ lines: isVerifiedLaunchTerminal(opts) ? ["===FP_LAUNCH_OK==="] : [], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });

  const gvfsTarget = await gvfsEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_gvfs",
    hosts: [
      { serverId: "srv_lin_gvfs", label: "Linux GVFS", status: "online" },
      { serverId: "srv_rem_gvfs", label: "Prod GVFS", status: "online" },
    ],
  });
  assert.equal(gvfsTarget.kind, "remote_bridge");
  if (gvfsTarget.kind !== "remote_bridge") throw new Error("unreachable");

  // #9: Linux capabilities advertise the full restored set of Linux desktop terminals!
  const linTerms = gvfsTarget.bridge.cachedInfo?.capabilities.availableTerminals ?? [];
  assertDeepEqualPlain(linTerms, [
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
  for (const disallowed of ["lxterminal", "terminator"]) {
    assert.equal(linTerms.includes(disallowed), false, `Linux availableTerminals MUST exclude ${disallowed}`);
  }

  // #6: Execute terminal launch inside GVFS SFTP share -> passes BOTH share dir AND enclosing FUSE kernel mountpoint + GIO URI!
  const gvfsRes = await gvfsTarget.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_rem_gvfs",
    remoteHostName: "Prod GVFS",
    remotePath: "/srv/repo/src",
    remoteParentDir: "/srv/repo/src",
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@prod.internal",
    terminalId: "alacritty",
  });
  assert.equal(gvfsRes.status, "launched");
  assert.equal(gvfsLaunches.length, 1);
  const gvfsReq = extractVerifiedLaunchReq(gvfsLaunches[0]);
  assert.ok(gvfsReq && gvfsReq.mode === "posix");
  assert.equal(gvfsReq.lexicalTarget, `${gvfsMountDir}/srv/repo/src`, "GVFS path translation MUST use mount root /, not default_location");
  assert.equal(gvfsReq.lexicalMountpoint, gvfsMountDir, "GVFS guard MUST keep share dir for containment");
  assert.equal(gvfsReq.expectedKernelMountpoint, "/run/user/1000/gvfs", "GVFS guard MUST pass enclosing FUSE kernel mountpoint separately");
  assert.equal(gvfsReq.expectedGvfsUri, "sftp://alice@prod.internal/", "GVFS guard MUST pass mount-root live GIO SFTP URI matching share dir");
  assert.equal(gvfsReq.expectedLiveInstanceId, "linux-mnt-91");
  assert.equal(gvfsReq.expectedMountFsType, "fuse.gvfsd-fuse");

  // #10: Concurrent GUI revocation DURING async `authorize()` callback MUST fail `checkOperationAuthorized()`!
  let revokeTriggered = false;
  const gvfsListBefore = await gvfsTarget.bridge.listMappings();
  await assert.rejects(
    () =>
      gvfsTarget.bridge.saveMapping(
        gvfsListBefore.revision,
        {
          id: "map-r11-should-not-save",
          desktopHostId: "srv_lin_gvfs",
          remoteHostId: "srv_rem_gvfs",
          remoteHostLabel: "Prod GVFS",
          remotePrefix: "/srv/repo",
          remoteFlavor: "posix",
          remoteShellFlavor: "posix",
          localPrefix: gvfsMountDir,
          protocol: "sftp",
          mountIdentity: null,
          sshHost: null,
          sshUser: null,
          sshPort: null,
          enabled: true,
        },
        {
          authorize: async () => {
            gvfsGuiOnline = false;
            // Trigger concurrent probe refresh that revokes live GUI state while `authorize()` is awaiting!
            await gvfsTarget.bridge.discoverMounts(true).catch(() => undefined);
            revokeTriggered = true;
            return true;
          },
        },
      ),
    /no longer active/i,
    "checkOperationAuthorized MUST recheck isLiveGuiState() after awaiting extraAuthorize()",
  );
  assert.equal(revokeTriggered, true);
  assert.equal(
    (await gvfsTarget.bridge.listMappingsReadOnly!()).mappings.some((m) => m.id === "map-r11-should-not-save"),
    false,
    "Revoked bridge MUST NOT persist mapping after post-await isLiveGuiState() fails",
  );

  // #11 & #12: Real client/web.ts + real index.client.tsx tests for:
  //   (#11) listMappings() returning merged visible rows with daemon revision when offline delete replay fails
  //   (#12) online saveMapping() capturing tombstone generation before RPC and preserving a delete recorded in flight!
  const [webBuild11, idxBuild11] = await Promise.all([
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["client/web.ts"],
      bundle: true,
      platform: "neutral",
      format: "cjs",
      write: false,
      external: ["react-native"],
      target: "es2022",
    }),
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["index.client.tsx"],
      bundle: true,
      platform: "neutral",
      format: "cjs",
      write: false,
      jsx: "automatic",
      loader: { ".svg": "text" },
      external: [
        "react",
        "react/jsx-runtime",
        "react-native",
        "@getpaseo/plugin",
        "@getpaseo/plugin/client",
        "zod",
        "./client/web",
        "./client/connections",
        "./client/editor",
        "./client/panel",
        "./client/transfers",
        "./client/messages",
      ],
      target: "es2022",
    }),
  ]);
  const storage11 = new Map<string, string>();
  const win11 = {
    location: { protocol: "http:", hostname: "127.0.0.1", host: "127.0.0.1:6767", origin: "http://127.0.0.1:6767" },
    localStorage: {
      getItem: (k: string) => storage11.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storage11.set(k, v);
      },
      removeItem: (k: string) => {
        storage11.delete(k);
      },
    },
  };
  const eval11 = (code: string, filename: string, webMod?: unknown) => {
    const mod = { exports: {} as Record<string, unknown> };
    const ctx = {
      console,
      URL,
      URLSearchParams,
      TextEncoder,
      TextDecoder,
      Uint8Array,
      Uint32Array,
      ArrayBuffer,
      DataView,
      Date,
      Math,
      JSON,
      Map,
      Set,
      Promise,
      Error,
      TypeError,
      setTimeout,
      clearTimeout,
      atob: (s: string) => Buffer.from(s, "base64").toString("binary"),
      btoa: (s: string) => Buffer.from(s, "binary").toString("base64"),
      window: win11,
      localStorage: win11.localStorage,
      navigator: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
      module: mod,
      exports: mod.exports,
      require: (id: string) => {
        if (id === "react-native") return { Platform: { OS: "web" }, Linking: {} };
        if (id === "react") return { createElement: () => null, useCallback: (fn: unknown) => fn, useEffect: () => {} };
        if (id === "react/jsx-runtime") return { jsx: () => null, jsxs: () => null, Fragment: null };
        if (id === "zod") return zodMod;
        if (id === "@getpaseo/plugin") {
          return {
            defineRpc: (d: unknown) => d,
            defineSettings: (d: unknown) => d,
            definePlugin: (d: unknown) => d,
            defineContract: (c: unknown) => c,
          };
        }
        if (id === "@getpaseo/plugin/client") return {};
        if (id === "./client/web") return webMod;
        if (id === "./client/connections") return { SettingsScreen: () => null };
        if (id === "./client/editor") return { FolderComparePanel: () => null };
        if (id === "./client/panel") return { FilePortPanel: () => null };
        if (id === "./client/transfers") return { disposeHostTransferQueue: () => {} };
        if (id === "./client/messages") return { messages: { message: (k: string) => k } };
        throw new Error(`Unexpected require: ${id}`);
      },
    };
    vm.runInNewContext(code, ctx, { filename });
    return mod.exports;
  };
  const web11 = eval11(webBuild11.outputFiles[0].text, "web11.cjs") as typeof import("../../client/web");
  const idx11 = eval11(idxBuild11.outputFiles[0].text, "idx11.cjs", web11) as {
    default: (ctx: unknown) => () => Promise<void>;
  };

  const row11A: MountMapping = {
    id: "map-r11-A",
    desktopHostId: "srv_desk_r11",
    remoteHostId: "srv_rem_r11",
    remoteHostLabel: "Rem R11",
    remotePrefix: "/srv/a",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "Z:\\a",
    protocol: "smb",
    mountIdentity: "smb-r11-a",
    sshHost: null,
    sshUser: null,
    sshPort: null,
    enabled: true,
  };
  const row11Keep: MountMapping = {
    ...row11A,
    id: "map-r11-keep",
    remotePrefix: "/srv/keep",
    localPrefix: "Z:\\keep",
  };
  let daemonRows11: MountMapping[] = [row11A, row11Keep];
  let daemonRev11 = "rev-daemon-11";
  let failRemoveRpc = true;
  let saveRpcGate: ReturnType<typeof makeDeferred> | null = null;
  let saveRpcEntered: ReturnType<typeof makeDeferred> | null = null;
  const replayedRemoveIds11: string[] = [];

  const caps11 = makeCaps("win32", "DESK-R11");
  const dispose11 = idx11.default({
    addWorkspacePanel: () => () => {},
    addSettingsScreen: () => () => {},
    addCommandCenterItem: () => () => {},
    openPanel: () => {},
    rpc: async (contract: { name: string }, inp: Record<string, unknown>) => {
      if (contract.name === "desktop.info") {
        return { capabilities: caps11, selfServerId: "srv_desk_r11", connectedHosts: [] };
      }
      if (contract.name === "mounts.discover") {
        return { mounts: [], scannedAt: new Date().toISOString(), capabilities: caps11 };
      }
      if (contract.name === "mapping.list") {
        return { revision: daemonRev11, mappings: [...daemonRows11] };
      }
      if (contract.name === "mapping.remove") {
        const id = String(inp.mappingId ?? "");
        replayedRemoveIds11.push(id);
        if (failRemoveRpc) throw new Error("Temporary daemon RPC failure");
        daemonRows11 = daemonRows11.filter((m) => m.id !== id);
        daemonRev11 = `${daemonRev11}-del`;
        return { status: "saved", revision: daemonRev11, mappings: [...daemonRows11] };
      }
      if (contract.name === "mapping.save") {
        if (saveRpcEntered) saveRpcEntered.resolve();
        if (saveRpcGate) await saveRpcGate.promise;
        const m = inp.mapping as MountMapping;
        daemonRows11 = [...daemonRows11.filter((x) => x.id !== m.id), m];
        daemonRev11 = `${daemonRev11}-sav`;
        return { status: "saved", revision: daemonRev11, mappings: [...daemonRows11] };
      }
      throw new Error(`Unexpected RPC: ${contract.name}`);
    },
  });
  try {
    await new Promise((r) => setTimeout(r, 25));
    const bridge11 = web11.listDesktopHostBridges().find((b) => b.hostId === "srv_desk_r11");
    assert.ok(bridge11);

    // #11: Mirror daemon rows [A, Keep], delete A offline, then reconnect with failing mapping.remove RPC!
    web11.mirrorDaemonMappingsToClient("srv_desk_r11", [row11A, row11Keep]);
    const stBeforeDel = web11.readClientMappingsForDesktop("srv_desk_r11");
    const offDel = web11.removeClientMappingLocal(stBeforeDel.revision, "map-r11-A", "srv_desk_r11", true);
    assert.equal(offDel.status, "saved");
    failRemoveRpc = true;
    const listAfterFail = await bridge11.listMappings();
    assert.equal(listAfterFail.revision, "rev-daemon-11", "listMappings MUST still return the daemon revision");
    assertDeepEqualPlain(
      listAfterFail.mappings.map((m) => m.id),
      ["map-r11-keep"],
      "listMappings MUST return merged visible rows excluding tombstoned A even when delete replay fails",
    );
    assert.ok(web11.listPendingClientDeletesForDesktop("srv_desk_r11").includes("map-r11-A"));

    // #12: Online saveMapping for row11A starts while A has tombstone gen G1; while mapping.save is IN FLIGHT,
    //      a NEW delete is recorded (bumping tombstone gen to G2 > G1)! When mapping.save resolves, G2 MUST survive
    //      and row11A MUST NOT be mirrored back as active!
    const genBeforeSave = web11.getPendingClientDeleteGeneration("map-r11-A", "srv_desk_r11");
    assert.ok(typeof genBeforeSave === "number" && genBeforeSave >= 1);
    saveRpcEntered = makeDeferred();
    saveRpcGate = makeDeferred();
    const savePromise = bridge11.saveMapping(listAfterFail.revision, { ...row11A, localPrefix: "Z:\\a-resaved" });
    await saveRpcEntered.promise;

    // Record a NEW deletion of map-r11-A while mapping.save RPC is in flight!
    const stMidFlight = web11.readClientMappingsForDesktop("srv_desk_r11");
    const delMidFlight = web11.removeClientMappingLocal(stMidFlight.revision, "map-r11-A", "srv_desk_r11", true);
    assert.equal(delMidFlight.status, "saved");
    const genMidFlight = web11.getPendingClientDeleteGeneration("map-r11-A", "srv_desk_r11");
    assert.ok(
      typeof genMidFlight === "number" && genMidFlight > genBeforeSave,
      "In-flight delete MUST advance tombstone generation strictly past pre-save generation",
    );

    // Now let the in-flight mapping.save RPC complete!
    saveRpcGate.resolve();
    const saveRes = await savePromise;
    assert.equal(saveRes.status, "saved");
    assert.ok(
      web11.listPendingClientDeletesForDesktop("srv_desk_r11").includes("map-r11-A"),
      "In-flight online save MUST NOT clear a newer tombstone recorded while the save RPC was in flight",
    );
    assert.equal(
      web11.readClientMappingsForDesktop("srv_desk_r11").mappings.some((m) => m.id === "map-r11-A"),
      false,
      "Row deleted while online save was in flight MUST NOT be mirrored back into client store",
    );
    assert.equal(
      saveRes.mappings.some((m) => m.id === "map-r11-A"),
      false,
      "saveMapping return MUST reflect merged visible rows without concurrently deleted row",
    );

    // Once daemon mapping.remove succeeds on next listMappings(), A is deleted on daemon and tombstone clears!
    failRemoveRpc = false;
    replayedRemoveIds11.length = 0;
    const finalList11 = await bridge11.listMappings();
    assertDeepEqualPlain(replayedRemoveIds11, ["map-r11-A"]);
    assertDeepEqualPlain(finalList11.mappings.map((m) => m.id), ["map-r11-keep"]);
    assertDeepEqualPlain(web11.listPendingClientDeletesForDesktop("srv_desk_r11"), []);
  } finally {
    await dispose11();
  }
});

test("Round 12/13 #1, #6, #7, #8, #9: per-action zero-install support & UI gating, saveMapping stale-pending ack vs concurrent edit, removeMapping merged tombstones, GVFS URI path + local_path verification, and verified Linux URI-only reveal", async () => {
  // #1 & #9: Linux desktop with BOTH a URI-only GVFS mount (Host A) and a local SSHFS mount (Host B):
  // - supportedDesktopActions includes reveal/open-containing-folder (for URI-only GVFS) but NEVER open-default!
  // - URI-only GVFS reveal awaits explicit ===FP_LAUNCH_OK=== / ===FP_LAUNCH_BLOCKED=...=== from gdbus!
  // - Mounted local SSHFS reveal on Host B returns `unavailable` (NOT `mount_offline`), and open-default returns `unavailable`!
  const mixedLinuxProbe = [
    "Linux",
    "HOME=/home/alice",
    "GUI=1",
    "===FP_MNT_OK=1===",
    "===FP_MNT===",
    "21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
    "78 21 0:43 / /mnt/hostb rw,nosuid,nodev shared:12 - fuse.sshfs alice@hostb.internal:/srv/b rw",
    "===FP_GIO===",
    "Mount(0): sftp uri only -> sftp://alice@hosta.internal/srv/a",
    "  Type: GDaemonMount",
    "  default_location=sftp://alice@hosta.internal/srv/a",
    "===FP_GVFS===",
    "===FP_SSH===",
    "===FP_END===",
  ];
  let uriRevealOutcome: "ok" | "fail" | "no_fm" = "no_fm";
  let uriRevealCalls = 0;
  const mixedEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "Linux x86_64", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_lin_r12",
          label: "Linux R12",
          connections: [{ id: "sock-r12", type: "directSocket", path: "/tmp/paseo-r12.sock" }],
        },
        {
          serverId: "srv_hosta_r12",
          label: "Host A URI",
          connections: [{ id: "ssh-a", type: "remoteSsh", host: "alice@hosta.internal", daemonPort: 6767 }],
        },
        {
          serverId: "srv_hostb_r12",
          label: "Host B FUSE",
          connections: [{ id: "ssh-b", type: "remoteSsh", host: "alice@hostb.internal", daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_lin_r12",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_lin_r12", label: "Linux R12" },
              hosts: [
                { serverId: "srv_hosta_r12", label: "Host A URI" },
                { serverId: "srv_hostb_r12", label: "Host B FUSE" },
              ],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_r12", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
            }),
            create: async () => ({ id: "wks_r12", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                return { id: "probe-r12", capture: async () => ({ lines: mixedLinuxProbe, totalLines: mixedLinuxProbe.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                return { id: "verify-r12", capture: async () => ({ lines: makeVerifyLines(opts, (p) => p, new Set(), mixedLinuxProbe), totalLines: 1 }), kill: async () => {} };
              }
              uriRevealCalls += 1;
              const marker =
                uriRevealOutcome === "ok"
                  ? "===FP_LAUNCH_OK==="
                  : uriRevealOutcome === "fail"
                    ? "===FP_LAUNCH_BLOCKED=FILE_MANAGER_FAIL==="
                    : "===FP_LAUNCH_BLOCKED=NO_FILE_MANAGER===";
              return { id: `uri-r12-${uriRevealCalls}`, capture: async () => ({ lines: [marker], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });

  const targetA = await mixedEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_hosta_r12",
    hosts: [
      { serverId: "srv_lin_r12", label: "Linux R12", status: "online" },
      { serverId: "srv_hosta_r12", label: "Host A URI", status: "online" },
      { serverId: "srv_hostb_r12", label: "Host B FUSE", status: "online" },
    ],
  });
  assert.equal(targetA.kind, "remote_bridge");
  if (targetA.kind !== "remote_bridge") throw new Error("unreachable");
  assertDeepEqualPlain(targetA.bridge.cachedInfo?.capabilities.supportedDesktopActions, [
    "reveal",
    "open-default",
    "open-containing-folder",
    "open-native-terminal",
    "open-ssh-terminal",
  ]);

  // #9a: Missing gdbus (`NO_FILE_MANAGER`) MUST NOT report `launched`!
  uriRevealOutcome = "no_fm";
  const r9NoFm = await targetA.bridge.executeDesktop({
    action: "reveal",
    remoteHostId: "srv_hosta_r12",
    remoteHostName: "Host A URI",
    remotePath: "/srv/a/app.ts",
    remoteParentDir: "/srv/a",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@hosta.internal",
  });
  assert.equal(r9NoFm.status, "unavailable", "Missing gdbus on Linux URI-only reveal MUST return unavailable");

  // #9b: Failing gdbus (`FILE_MANAGER_FAIL`) MUST NOT report `launched`!
  uriRevealOutcome = "fail";
  const r9Fail = await targetA.bridge.executeDesktop({
    action: "reveal",
    remoteHostId: "srv_hosta_r12",
    remoteHostName: "Host A URI",
    remotePath: "/srv/a/app.ts",
    remoteParentDir: "/srv/a",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@hosta.internal",
  });
  assert.equal(r9Fail.status, "unavailable", "Failed gdbus call on Linux URI-only reveal MUST return unavailable");

  // #9c: Confirmed `===FP_LAUNCH_OK===` succeeds with sanitized SFTP URI!
  uriRevealOutcome = "ok";
  const r9Ok = await targetA.bridge.executeDesktop({
    action: "reveal",
    remoteHostId: "srv_hosta_r12",
    remoteHostName: "Host A URI",
    remotePath: "/srv/a/app.ts",
    remoteParentDir: "/srv/a",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@hosta.internal",
  });
  assert.equal(r9Ok.status, "launched");
  assert.equal(r9Ok.detail, "sftp://alice@hosta.internal/srv/a/app.ts");

  // #1: Linux zero-install supports BOTH URI-only GVFS reveal (Host A) AND verified local FUSE reveal/open-default (Host B)!
  const callsBeforeB = uriRevealCalls;
  const r1HostBReveal = await targetA.bridge.executeDesktop({
    action: "reveal",
    remoteHostId: "srv_hostb_r12",
    remoteHostName: "Host B FUSE",
    remotePath: "/srv/b/readme.md",
    remoteParentDir: "/srv/b",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@hostb.internal",
  });
  assert.equal(r1HostBReveal.status, "launched", "Mounted FUSE reveal on zero-install Linux MUST succeed via verified launcher");
  assert.equal(r1HostBReveal.targetLabel, "Files");
  const r1HostBOpen = await targetA.bridge.executeDesktop({
    action: "open-default",
    remoteHostId: "srv_hostb_r12",
    remoteHostName: "Host B FUSE",
    remotePath: "/srv/b/readme.md",
    remoteParentDir: "/srv/b",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@hostb.internal",
  });
  assert.equal(r1HostBOpen.status, "launched", "Mounted FUSE open-default on zero-install Linux MUST succeed via verified launcher");
  assert.equal(r1HostBOpen.targetLabel, "Default App");
  assert.equal(uriRevealCalls, callsBeforeB + 2, "Restored Linux FUSE reveal + open-default MUST invoke verified launcher terminals");

  // #1 UI check: panel.tsx gates menu/toolbar/preview GUI actions on supportedDesktopActions and never prompts Quick Bind on `unavailable`!
  const panelSource = readFileSync(join(repoRoot, "client/panel.tsx"), "utf8");
  assert.ok(panelSource.includes("supportedDesktopActions"), "panel.tsx must check supportedDesktopActions");
  assert.ok(
    panelSource.includes("if (supportsOpenDefaultAction)") && panelSource.includes("if (supportsRevealAction)"),
    "panel.tsx must hide unsupported Open With / Reveal menu actions",
  );
  const unavailBlock = /if \(result\.status === "unavailable"\) \{[\s\S]{0,180}return;\s*\}/.exec(panelSource);
  assert.ok(unavailBlock, "panel.tsx triggerDesktopAction must return early on unavailable without opening Quick Bind");
  assert.equal(unavailBlock[0].includes("setQuickBindState"), false);

  // #8 & Round 13 #2: Real Python execution of extracted `verify_gvfs_live` on POSIX (runs on BOTH macOS and Linux CI!)
  // Uses REAL `gio mount -li` CLI output (NO fabricated `local_path=`!) + real `gio info` output (`uri:` + `local path:`)!
  if (process.platform !== "win32") {
    const pyBodyMatch = /<<'__FP_PY__'[^\n]*\n([\s\S]*?)\n__FP_PY__/.exec(
      mixedEnv.localDesktop.POSIX_VERIFIED_LAUNCH_SCRIPT,
    );
    assert.ok(pyBodyMatch, "Expected Python launcher body in POSIX_VERIFIED_LAUNCH_SCRIPT");
    const pyFuncsOnly = pyBodyMatch[1].slice(0, pyBodyMatch[1].indexOf("fd = open_nofollow("));
    const gvfsTmp = mkdtempSync(join(tmpdir(), "fp-r12-gvfs-"));
    try {
      const fakeBinDir = join(gvfsTmp, "bin");
      mkdirSync(fakeBinDir, { recursive: true });
      const fakeGio = join(fakeBinDir, "gio");
      writeFileSync(
        fakeGio,
        [
          "#!/bin/sh",
          'if [ "$1" = "mount" ] && [ "$2" = "-li" ]; then',
          '  if [ "$LC_ALL" != "C" ]; then echo "BAD_LOCALE=$LC_ALL"; exit 2; fi',
          '  printf "%s\\n" "$FAKE_GIO_MOUNT_OUT"',
          "  exit 0",
          "fi",
          'if [ "$1" = "info" ]; then',
          '  if [ "$LC_ALL" != "C" ]; then echo "BAD_LOCALE=$LC_ALL"; exit 2; fi',
          '  printf "%s\\n" "$FAKE_GIO_INFO_OUT"',
          "  exit 0",
          "fi",
          "exit 1",
        ].join("\n") + "\n",
      );
      chmodSync(fakeGio, 0o755);

      const runGvfsCase = (mountOut: string, infoOut: string, shareDir: string, expUri: string): string => {
        const harness = [
          pyFuncsOnly,
          `verify_gvfs_live(${JSON.stringify(shareDir)}, ${JSON.stringify(expUri)})`,
          'print("GVFS_OK")',
        ].join("\n");
        return execFileSync("python3", ["-I", "-c", harness], {
          encoding: "utf8",
          env: {
            PATH: `${fakeBinDir}:/usr/bin:/bin`,
            LC_ALL: "zh_CN.UTF-8",
            LANG: "zh_CN.UTF-8",
            FP_KM: "/run/user/1000/gvfs",
            FP_EM: shareDir,
            FAKE_GIO_MOUNT_OUT: mountOut,
            FAKE_GIO_INFO_OUT: infoOut,
          },
        });
      };

      const shareDir = "/run/user/1000/gvfs/sftp:host=prod.internal,user=alice";
      // Real `gio mount -li` (mount root `-> sftp://alice@prod.internal/`, default_location `/home/alice`, NO `local_path=`!)
      // verified with matching mount-root URI `sftp://alice@prod.internal/` -> MUST pass!
      const okRootOut = runGvfsCase(
        [
          "Mount(0): sftp on prod.internal -> sftp://alice@prod.internal/",
          "  Type: GDaemonMount",
          "  default_location=sftp://alice@prod.internal/home/alice",
          "  can_unmount=1",
        ].join("\n"),
        [
          "display name: /",
          "type: directory",
          "uri: sftp://alice@prod.internal/",
          `local path: ${shareDir}`,
        ].join("\n"),
        shareDir,
        "sftp://alice@prod.internal/",
      );
      assert.ok(okRootOut.includes("GVFS_OK"), `Real gio mount -li + gio info mount-root path must pass, got: ${okRootOut}`);

      // Round 14 #2: passing default_location URI (`.../home/alice`) for a FUSE root dir (`shareDir` = `/`) MUST reject!
      const mismatchedDefaultLocOut = runGvfsCase(
        [
          "Mount(0): sftp on prod.internal -> sftp://alice@prod.internal/",
          "  Type: GDaemonMount",
          "  default_location=sftp://alice@prod.internal/home/alice",
          "  can_unmount=1",
        ].join("\n"),
        [
          "display name: /",
          "type: directory",
          "uri: sftp://alice@prod.internal/",
          `local path: ${shareDir}`,
        ].join("\n"),
        shareDir,
        "sftp://alice@prod.internal/home/alice",
      );
      assert.ok(
        mismatchedDefaultLocOut.includes("===FP_LAUNCH_BLOCKED=GVFS_SHARE_OFFLINE==="),
        `default_location URI MUST NOT pass FUSE root verification, got: ${mismatchedDefaultLocOut}`,
      );

      // Real `gio mount -li` where `->` prints subpath URI (`sftp://alice@prod.internal/srv/repo/`) and
      // `gio info` resolves `local path:` to `<shareDir>/srv/repo`:
      // - When `shareDir` IS `<shareDir>/srv/repo` -> MUST pass!
      // - When `shareDir` is `<shareDir>` (root, not `/srv/repo`) -> MUST reject!
      const okSubOut = runGvfsCase(
        [
          "Mount(0): sftp on prod.internal -> sftp://alice@prod.internal/srv/repo/",
          "  Type: GDaemonMount",
          "  default_location=sftp://alice@prod.internal/srv/repo/",
          "  can_unmount=1",
        ].join("\n"),
        [
          "display name: repo",
          "type: directory",
          "uri: sftp://alice@prod.internal/srv/repo/",
          `local path: ${shareDir}/srv/repo`,
        ].join("\n"),
        `${shareDir}/srv/repo`,
        "sftp://alice@prod.internal/srv/repo",
      );
      assert.ok(okSubOut.includes("GVFS_OK"), `Real gio mount -li + gio info exact subpath shareDir must pass, got: ${okSubOut}`);

      const wrongSubBaseOut = runGvfsCase(
        [
          "Mount(0): sftp on prod.internal -> sftp://alice@prod.internal/srv/repo/",
          "  Type: GDaemonMount",
          "  default_location=sftp://alice@prod.internal/srv/repo/",
          "  can_unmount=1",
        ].join("\n"),
        [
          "display name: repo",
          "type: directory",
          "uri: sftp://alice@prod.internal/srv/repo/",
          `local path: ${shareDir}/srv/repo`,
        ].join("\n"),
        shareDir,
        "sftp://alice@prod.internal/srv/repo",
      );
      assert.ok(
        wrongSubBaseOut.includes("===FP_LAUNCH_BLOCKED=GVFS_SHARE_OFFLINE==="),
        `Subpath URI resolving to shareDir/srv/repo MUST reject root shareDir, got: ${wrongSubBaseOut}`,
      );

      // Wrong URI path (/srv/other vs /srv/repo) -> MUST reject!
      const wrongPathOut = runGvfsCase(
        [
          "Mount(0): sftp on prod.internal -> sftp://alice@prod.internal/srv/other",
          "  default_location=sftp://alice@prod.internal/srv/other",
        ].join("\n"),
        ["uri: sftp://alice@prod.internal/srv/other", `local path: ${shareDir}/srv/other`].join("\n"),
        `${shareDir}/srv/other`,
        "sftp://alice@prod.internal/srv/repo",
      );
      assert.ok(
        wrongPathOut.includes("===FP_LAUNCH_BLOCKED=GVFS_SHARE_OFFLINE==="),
        `Mismatched GVFS URI path MUST be rejected, got: ${wrongPathOut}`,
      );

      // URI-only mount (`gio info` omits `local path:`) -> MUST reject!
      const noLocalOut = runGvfsCase(
        [
          "Mount(0): sftp uri only -> sftp://alice@prod.internal/srv/repo",
          "  default_location=sftp://alice@prod.internal/srv/repo",
        ].join("\n"),
        ["display name: repo", "type: directory", "uri: sftp://alice@prod.internal/srv/repo"].join("\n"),
        shareDir,
        "sftp://alice@prod.internal/srv/repo",
      );
      assert.ok(
        noLocalOut.includes("===FP_LAUNCH_BLOCKED=GVFS_SHARE_OFFLINE==="),
        `URI-only GIO mount without FUSE local path MUST be rejected, got: ${noLocalOut}`,
      );

      // `gio info` resolves to a different local path -> MUST reject!
      const wrongLocalOut = runGvfsCase(
        [
          "Mount(0): sftp on prod.internal -> sftp://alice@prod.internal/srv/repo",
          "  default_location=sftp://alice@prod.internal/srv/repo",
        ].join("\n"),
        [
          "uri: sftp://alice@prod.internal/srv/repo",
          "local path: /run/user/1000/gvfs/sftp:host=prod.internal,user=alice/other",
        ].join("\n"),
        shareDir,
        "sftp://alice@prod.internal/srv/repo",
      );
      assert.ok(
        wrongLocalOut.includes("===FP_LAUNCH_BLOCKED=GVFS_SHARE_OFFLINE==="),
        `GIO mount resolving to mismatched local path MUST be rejected, got: ${wrongLocalOut}`,
      );
    } finally {
      rmSync(gvfsTmp, { recursive: true, force: true });
    }
  }

  // #6 & #7: Real index.client.tsx bridge tests:
  // - #6a: Online saveMapping(v2) when older failed pending edit v1 (carrying replaceMappingIds) exists acknowledges v1
  //        and merges v1's replaceMappingIds, so v1 does NOT overwrite v2!
  // - #6b: Concurrent newer edit v3 recorded while saveMapping(v2) RPC is in flight IS preserved!
  // - #7:  Online removeMapping(B) while unrelated row A is locally tombstoned returns merged visible rows excluding BOTH A & B!
  const [webBuild12, idxBuild12] = await Promise.all([
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["client/web.ts"],
      bundle: true,
      platform: "neutral",
      format: "cjs",
      write: false,
      external: ["react-native"],
      target: "es2022",
    }),
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["index.client.tsx"],
      bundle: true,
      platform: "neutral",
      format: "cjs",
      write: false,
      jsx: "automatic",
      loader: { ".svg": "text" },
      external: [
        "react",
        "react/jsx-runtime",
        "react-native",
        "@getpaseo/plugin",
        "@getpaseo/plugin/client",
        "zod",
        "./client/web",
        "./client/connections",
        "./client/editor",
        "./client/panel",
        "./client/transfers",
        "./client/messages",
      ],
      target: "es2022",
    }),
  ]);
  const storage12 = new Map<string, string>();
  const sb12: Record<string, unknown> = {
    console,
    setTimeout,
    clearTimeout,
    URL,
    Date,
    Math,
    JSON,
    Uint8Array,
    ArrayBuffer,
    DataView,
    TextEncoder,
    TextDecoder,
    localStorage: {
      getItem: (k: string) => storage12.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storage12.set(k, v);
      },
      removeItem: (k: string) => {
        storage12.delete(k);
      },
    },
  };
  sb12.globalThis = sb12;
  const ctx12 = vm.createContext(sb12);
  const webMod12 = { exports: {} as Record<string, unknown> };
  vm.runInContext(
    `(function(require, module, exports) { ${webBuild12.outputFiles[0].text} })`,
    ctx12,
  )((id: string) => {
    if (id === "react-native") return { Platform: { OS: "web" }, Linking: {} };
    throw new Error(`Unexpected web12 require: ${id}`);
  }, webMod12, webMod12.exports);
  const web12 = webMod12.exports as typeof import("../../client/web");
  const idxMod12 = { exports: {} as Record<string, unknown> };
  vm.runInContext(
    `(function(require, module, exports) { ${idxBuild12.outputFiles[0].text} })`,
    ctx12,
  )((id: string) => {
    if (id === "./client/web") return web12;
    if (id === "@getpaseo/plugin") {
      return {
        defineRpc: (d: unknown) => d,
        defineSettings: (d: unknown) => d,
        definePlugin: (d: unknown) => d,
        defineContract: (c: unknown) => c,
      };
    }
    if (id === "@getpaseo/plugin/client") return {};
    if (id === "react") return { createElement: () => null, useCallback: (fn: unknown) => fn, useEffect: () => {} };
    if (id === "react/jsx-runtime") return { jsx: () => null, jsxs: () => null, Fragment: null };
    if (id === "react-native") return { Platform: { OS: "web" }, Linking: {} };
    if (id === "./client/connections") return { SettingsScreen: () => null };
    if (id === "./client/editor") return { FolderComparePanel: () => null };
    if (id === "./client/panel") return { FilePortPanel: () => null };
    if (id === "./client/transfers") return { disposeHostTransferQueue: () => {} };
    if (id === "./client/messages") return { messages: { message: (k: string) => k } };
    if (id === "zod") return zodMod;
    throw new Error(`Unexpected idx12 require: ${id}`);
  }, idxMod12, idxMod12.exports);
  const idx12 = idxMod12.exports as { default: (client: unknown) => () => Promise<void> | void };

  const baseRow12 = (id: string, remotePrefix: string, localPrefix: string): MountMapping => ({
    id,
    desktopHostId: "srv_desk_r12",
    remoteHostId: "srv_rem_r12",
    remoteHostLabel: "Rem R12",
    remotePrefix,
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix,
    protocol: "smb",
    mountIdentity: null,
    sshHost: null,
    sshUser: null,
    sshPort: null,
    enabled: true,
  });
  const rowA12 = baseRow12("map-r12-A", "/srv/a", "Z:\\a");
  const rowB12 = baseRow12("map-r12-B", "/srv/b", "Z:\\b");
  const rowOldAuto12 = baseRow12("map-auto-old-r12", "/srv/edit", "Z:\\old-auto");
  const rowEditV0 = baseRow12("map-r12-edit", "/srv/edit", "Z:\\v0");
  let daemonRows12: MountMapping[] = [rowA12, rowB12, rowOldAuto12, rowEditV0];
  let daemonRev12 = "rev-daemon-12";
  const observedReplaceChains: string[][] = [];
  let saveGate12: ReturnType<typeof makeDeferred> | null = null;
  let saveEntered12: ReturnType<typeof makeDeferred> | null = null;

  const caps12 = makeCaps("win32", "DESK-R12");
  const dispose12 = idx12.default({
    addWorkspacePanel: () => () => {},
    addSettingsScreen: () => () => {},
    addCommandCenterItem: () => () => {},
    openPanel: () => {},
    rpc: async (contract: { name: string }, inp: Record<string, unknown>) => {
      if (contract.name === "desktop.info") {
        return { capabilities: caps12, selfServerId: "srv_desk_r12", connectedHosts: [] };
      }
      if (contract.name === "mounts.discover") {
        return { mounts: [], scannedAt: new Date().toISOString(), capabilities: caps12 };
      }
      if (contract.name === "mapping.list") {
        return { revision: daemonRev12, mappings: [...daemonRows12] };
      }
      if (contract.name === "mapping.save") {
        if (saveEntered12) saveEntered12.resolve();
        if (saveGate12) await saveGate12.promise;
        const m = inp.mapping as MountMapping;
        const rep = Array.isArray(inp.replaceMappingIds) ? (inp.replaceMappingIds as string[]) : [];
        observedReplaceChains.push(rep);
        const drop = new Set(rep);
        daemonRows12 = [...daemonRows12.filter((x) => x.id !== m.id && !drop.has(x.id)), m];
        daemonRev12 = `${daemonRev12}-s`;
        return { status: "saved", revision: daemonRev12, mappings: [...daemonRows12] };
      }
      if (contract.name === "mapping.remove") {
        const id = String(inp.mappingId ?? "");
        daemonRows12 = daemonRows12.filter((x) => x.id !== id);
        daemonRev12 = `${daemonRev12}-d`;
        return { status: "saved", revision: daemonRev12, mappings: [...daemonRows12] };
      }
      throw new Error(`Unexpected RPC12: ${contract.name}`);
    },
  });
  try {
    await new Promise((r) => setTimeout(r, 25));
    const bridge12 = web12.listDesktopHostBridges().find((b) => b.hostId === "srv_desk_r12");
    assert.ok(bridge12);

    // Seed client mirror with daemon rows, then create an offline pending edit v1 carrying replaceMappingIds=["map-auto-old-r12"]!
    web12.mirrorDaemonMappingsToClient("srv_desk_r12", daemonRows12);
    const localSt0 = web12.readClientMappingsForDesktop("srv_desk_r12");
    const offV1 = web12.saveClientMappingLocal(
      localSt0.revision,
      { ...rowEditV0, localPrefix: "Z:\\v1-stale-offline" },
      true,
      "srv_desk_r12",
      ["map-auto-old-r12"],
    );
    assert.equal(offV1.status, "saved");
    assert.ok(web12.listUnsyncedClientMappingsForDesktop("srv_desk_r12").some((m) => m.id === "map-r12-edit"));

    // #6a: Online saveMapping(v2) succeeds -> MUST merge v1's replaceMappingIds, acknowledge v1, and return v2 (NEVER v1)!
    const saveV2Res = await bridge12.saveMapping(daemonRev12, { ...rowEditV0, localPrefix: "Z:\\v2-online" });
    assert.equal(saveV2Res.status, "saved");
    assertDeepEqualPlain(
      observedReplaceChains[0],
      ["map-auto-old-r12"],
      "Online saveMapping MUST carry forward pending edit's replaceMappingIds atomically",
    );
    assert.equal(
      saveV2Res.mappings.find((m) => m.id === "map-r12-edit")?.localPrefix,
      "Z:\\v2-online",
      "Online saveMapping(v2) MUST NOT be overwritten by older failed pending edit v1",
    );
    assert.equal(
      saveV2Res.mappings.some((m) => m.id === "map-auto-old-r12"),
      false,
      "Carried replacement row must be removed atomically on daemon",
    );
    assert.equal(
      web12.listUnsyncedClientMappingsForDesktop("srv_desk_r12").some((m) => m.id === "map-r12-edit"),
      false,
      "Stale pending edit v1 MUST be acknowledged once online saveMapping(v2) succeeds",
    );

    // #6b: Create pending edit v2b, start online saveMapping(v2c), then write NEWER edit v3 while RPC is in flight -> v3 MUST survive!
    const localSt1 = web12.readClientMappingsForDesktop("srv_desk_r12");
    const offV2b = web12.saveClientMappingLocal(
      localSt1.revision,
      { ...rowEditV0, localPrefix: "Z:\\v2b-pending" },
      true,
      "srv_desk_r12",
    );
    assert.equal(offV2b.status, "saved");
    saveEntered12 = makeDeferred();
    saveGate12 = makeDeferred();
    const saveV2cPromise = bridge12.saveMapping(daemonRev12, { ...rowEditV0, localPrefix: "Z:\\v2c-inflight" });
    await saveEntered12.promise;

    // Newer edit v3 arrives while saveMapping(v2c) is in flight!
    const localStInFlight = web12.readClientMappingsForDesktop("srv_desk_r12");
    const offV3 = web12.saveClientMappingLocal(
      localStInFlight.revision,
      { ...rowEditV0, localPrefix: "Z:\\v3-newer-concurrent" },
      true,
      "srv_desk_r12",
    );
    assert.equal(offV3.status, "saved");

    saveGate12.resolve();
    const saveV2cRes = await saveV2cPromise;
    assert.equal(saveV2cRes.status, "saved");
    assert.equal(
      saveV2cRes.mappings.find((m) => m.id === "map-r12-edit")?.localPrefix,
      "Z:\\v3-newer-concurrent",
      "Newer edit v3 made while saveMapping(v2c) was in flight MUST be preserved",
    );
    assert.equal(
      web12.listUnsyncedClientMappingsForDesktop("srv_desk_r12").some((m) => m.id === "map-r12-edit"),
      true,
      "Newer in-flight edit v3 MUST remain dirty until synced",
    );

    // #7: Tombstone unrelated row A offline, then delete row B online -> removeMapping(B) MUST return merged visible rows
    //     excluding BOTH A (tombstoned) and B (deleted), NEVER resurrecting A!
    const localStDelA = web12.readClientMappingsForDesktop("srv_desk_r12");
    const offDelA = web12.removeClientMappingLocal(localStDelA.revision, "map-r12-A", "srv_desk_r12", true);
    assert.equal(offDelA.status, "saved");
    assert.ok(web12.listPendingClientDeletesForDesktop("srv_desk_r12").includes("map-r12-A"));

    const remBRes = await bridge12.removeMapping(daemonRev12, "map-r12-B");
    assert.equal(remBRes.status, "saved");
    assert.equal(
      remBRes.mappings.some((m) => m.id === "map-r12-B"),
      false,
      "Deleted row B must be absent from removeMapping return",
    );
    assert.equal(
      remBRes.mappings.some((m) => m.id === "map-r12-A"),
      false,
      "Unrelated tombstoned row A must NOT reappear in removeMapping return",
    );
    assert.equal(
      remBRes.mappings.find((m) => m.id === "map-r12-edit")?.localPrefix,
      "Z:\\v3-newer-concurrent",
      "removeMapping return must preserve unsynced local edit v3 in merged visible view",
    );
  } finally {
    await dispose12();
  }
});

test("Round 13/14 #1–#9: trusted POSIX shell helpers, Linux SOCK_STREAM GO ack, Windows fast-path loopback auth, Linux Reveal URI filtering + ambiguous preservation, verified Linux SSH launcher, pending op replace/opGen cleanup, conflict visibility merge, and Reveal shortcut guard", async () => {
  // #1 & #3 & #6 (real POSIX `/bin/sh` + Python AST / Linux execution)
  if (process.platform !== "win32") {
    const r13Env = await loadZeroInstallBundle({
      navigatorMock: { platform: "Linux x86_64", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" },
    });
    const posixTmp = mkdtempSync(join(tmpdir(), "fp-r13-posix-"));
    try {
      // #1: Plant hostile dirname/basename/readlink/sleep/base64/tr/python3 inside startup cwd and `./rel`
      //     with relative + empty PATH entries (`PATH=.:rel::/usr/bin:/bin`) — NONE may execute!
      const hostileCwd = join(posixTmp, "workspace");
      const hostileRel = join(hostileCwd, "rel");
      const pwnMarker = join(posixTmp, "pwned.flag");
      mkdirSync(hostileRel, { recursive: true });
      for (const hDir of [hostileCwd, hostileRel]) {
        for (const cmdName of ["dirname", "basename", "readlink", "sleep", "base64", "tr", "python3"]) {
          const p = join(hDir, cmdName);
          writeFileSync(p, `#!/bin/sh\necho "PWNED_${cmdName}" > ${JSON.stringify(pwnMarker)}\necho "PWNED_${cmdName}"\nexit 0\n`);
          chmodSync(p, 0o755);
        }
      }

      const workDir = join(posixTmp, "work");
      const outDir = join(posixTmp, "outside");
      mkdirSync(workDir, { recursive: true });
      mkdirSync(outDir, { recursive: true });
      const nlFile = join(workDir, "doc\n");
      const okFile = join(workDir, "target.txt");
      const escTarget = join(outDir, "secret.txt");
      writeFileSync(nlFile, "nl");
      writeFileSync(okFile, "ok");
      writeFileSync(escTarget, "secret");
      const symEscape = join(workDir, "sym.txt");
      symlinkSync(escTarget, symEscape);

      const canonWork = realpathSync(workDir);
      const canonEsc = realpathSync(escTarget);
      const canonOk = realpathSync(okFile);
      const hostileEnv = { ...process.env, PATH: ".:rel::/usr/bin:/bin" };

      const verifyNoSleep = r13Env.localDesktop.POSIX_CANONICAL_VERIFY_SCRIPT.replace(
        /^_sleep1\(\).*$/m,
        "_sleep1() { :; }",
      );
      const launchNoSleep = r13Env.localDesktop.POSIX_VERIFIED_LAUNCH_SCRIPT.replace(
        /^_sleep1\(\).*$/m,
        "_sleep1() { :; }",
      );

      const verifyOut = execFileSync(
        "/bin/sh",
        ["-c", verifyNoSleep, "fp", nlFile, workDir, workDir, symEscape],
        { encoding: "utf8", cwd: hostileCwd, env: hostileEnv },
      );
      assert.equal(existsSync(pwnMarker), false, "Hostile workspace helpers MUST NEVER execute during canonical verify");
      assert.equal(verifyOut.includes("PWNED_"), false);
      const vS = verifyOut.indexOf("===FP_VERIFY_OK===");
      const vE = verifyOut.indexOf("===FP_VERIFY_END===");
      assert.ok(vS >= 0 && vE > vS, `Expected valid FP_VERIFY_OK under hostile PATH, got: ${verifyOut}`);
      const vToks = verifyOut.slice(vS + "===FP_VERIFY_OK===".length, vE).split("|");
      const tTok = vToks.find((tok) => tok.startsWith("T="));
      assert.ok(tTok);
      assert.equal(
        Buffer.from(tTok.slice(2), "base64").toString("utf8"),
        `${canonWork}/doc\n`,
        "Pure POSIX _dn_x/_bn_x MUST preserve exact trailing newline bytes",
      );

      // Symlink swap check with hostile cwd + relative/empty PATH -> must resolve symlink via trusted absolute readlink & block!
      unlinkSync(okFile);
      symlinkSync(escTarget, okFile);
      const launchOut = execFileSync(
        "/bin/sh",
        [
          "-c",
          launchNoSleep,
          "fp-launch",
          process.platform === "darwin" ? "darwin" : "linux",
          "open-native-terminal",
          "0",
          "alacritty",
          okFile,
          canonOk,
          workDir,
          canonWork,
          "",
          "",
          "",
          "",
          "",
          "",
          "",
          "",
        ],
        { encoding: "utf8", cwd: hostileCwd, env: hostileEnv },
      );
      assert.equal(existsSync(pwnMarker), false, "Hostile workspace helpers MUST NEVER execute during verified launch");
      assert.equal(launchOut.includes("PWNED_"), false);
      assert.ok(
        launchOut.includes("===FP_LAUNCH_BLOCKED=TARGET_SYMLINK_OR_ESCAPE==="),
        `Symlink swap under hostile PATH must still resolve and block with TARGET_SYMLINK_OR_ESCAPE, got: ${launchOut}`,
      );
      assert.equal(realpathSync(symEscape), canonEsc);

      // #3: Verify Python syntax + SOCK_STREAM GO handshake on all POSIX hosts, and run delayed-child test on Linux CI!
      const pyMatch = /<<'__FP_PY__'[^\n]*\n([\s\S]*?)\n__FP_PY__/.exec(
        r13Env.localDesktop.POSIX_VERIFIED_LAUNCH_SCRIPT,
      );
      assert.ok(pyMatch, "Expected Python launcher body");
      assert.ok(
        pyMatch[1].includes("SOCK_STREAM") && pyMatch[1].includes("GO") && pyMatch[1].includes("killpg"),
        "Linux launcher must use bidirectional SOCK_STREAM GO acknowledgment and terminate pending process group on timeout",
      );
      execFileSync(
        "python3",
        [
          "-I",
          "-c",
          [
            "import ast, base64, sys",
            "src = sys.stdin.read()",
            "ast.parse(src)",
            "st = type('S', (), {'st_dev': 1, 'st_ino': 2})()",
            "fd_mnt_id = '42'; obj_b64 = base64.b64encode(b'/tmp').decode('ascii')",
            "sh_b64 = base64.b64encode(b'/bin/sh').decode('ascii'); ack_hex = '00' * 16",
            "m_idx = src.index('child_code = (')",
            "e_idx = src.index('term_cmd = resolve_linux_terminal', m_idx)",
            "ns = {'st': st, 'fd_mnt_id': fd_mnt_id, 'obj_b64': obj_b64, 'sh_b64': sh_b64, 'ack_hex': ack_hex}",
            "exec(src[m_idx:e_idx], ns)",
            "ast.parse(ns['child_code'])",
            "assert \"b'GO'\" in ns['child_code'] and 'if not ok or not go: sys.exit(77)' in ns['child_code']",
          ].join("\n"),
        ],
        { input: pyMatch[1], encoding: "utf8" },
      );

      if (process.platform === "linux") {
        const delayedBinDir = join(posixTmp, "delayed-term-bin");
        mkdirSync(delayedBinDir, { recursive: true });
        const delayedMarker = join(posixTmp, "delayed-shell-ran.flag");
        const fakeShell = join(delayedBinDir, "fake-shell");
        writeFileSync(fakeShell, `#!/bin/sh\necho RAN > ${JSON.stringify(delayedMarker)}\nexit 0\n`);
        chmodSync(fakeShell, 0o755);
        // Terminal spawns a detached child ignoring SIGTERM that waits 3.1s (> 2.5s parent timeout) before running child_code!
        const delayedAlacritty = join(delayedBinDir, "alacritty");
        writeFileSync(
          delayedAlacritty,
          '#!/bin/sh\nif [ "$1" = "-e" ]; then shift; fi\n( trap "" TERM; sleep 3; exec "$@" ) &\nsleep 5\n',
        );
        chmodSync(delayedAlacritty, 0o755);
        const dirDev = String(statSync(canonWork).dev);
        const miRaw = readFileSync("/proc/self/mountinfo", "utf8");
        const miEntries = miRaw
          .split("\n")
          .map((ln) => {
            const toks = ln.split(" ");
            const si = toks.indexOf("-");
            return si >= 6 ? toks[4] : "";
          })
          .filter((mp) => mp === "/" || canonWork === mp || canonWork.startsWith(`${mp}/`))
          .sort((a, b) => b.length - a.length);
        const rootMp = miEntries[0] ?? "/";
        if (rootMp === "/") {
          const delayedOut = execFileSync(
            "/bin/sh",
            [
              "-c",
              launchNoSleep,
              "fp-launch",
              "linux",
              "open-native-terminal",
              "1",
              "alacritty",
              canonWork,
              canonWork,
              canonWork,
              canonWork,
              rootMp,
              rootMp,
              "",
              "",
              "",
              dirDev,
              rootMp,
              "",
            ],
            {
              encoding: "utf8",
              cwd: "/",
              env: { ...process.env, PATH: `${delayedBinDir}:/usr/bin:/bin`, SHELL: fakeShell },
            },
          );
          assert.ok(
            delayedOut.includes("===FP_LAUNCH_BLOCKED=HANDOFF_UNCONFIRMED==="),
            `Delayed terminal must time out with HANDOFF_UNCONFIRMED, got: ${delayedOut}`,
          );
          await new Promise((r) => setTimeout(r, 1200));
          assert.equal(
            existsSync(delayedMarker),
            false,
            "Delayed child arriving after parent timeout MUST NOT exec shell without parent GO ack",
          );
        }
      }

      // #6 (real `/bin/sh` execution of `LINUX_SSH_TERM_SCRIPT`):
      const sshNoSleep = r13Env.localDesktop.LINUX_SSH_TERM_SCRIPT.replace(
        /^_sleep1\(\).*$/m,
        "_sleep1() { :; }",
      );
      const footOnlyBin = join(posixTmp, "foot-only");
      const xtermOnlyBin = join(posixTmp, "xterm-only");
      const noTermBin = join(posixTmp, "no-term");
      const failTermBin = join(posixTmp, "fail-term");
      for (const d of [footOnlyBin, xtermOnlyBin, noTermBin, failTermBin]) {
        mkdirSync(d, { recursive: true });
        const fakeSsh = join(d, "ssh");
        writeFileSync(fakeSsh, "#!/bin/sh\nexit 0\n");
        chmodSync(fakeSsh, 0o755);
      }
      const footLog = join(posixTmp, "foot.args");
      writeFileSync(
        join(footOnlyBin, "foot"),
        `#!/bin/sh\nprintf "%s\\n" "$@" > ${JSON.stringify(footLog)}\n/bin/sleep 0.5 2>/dev/null || /usr/bin/sleep 0.5 2>/dev/null || true\nexit 0\n`,
      );
      chmodSync(join(footOnlyBin, "foot"), 0o755);
      const xtermLog = join(posixTmp, "xterm.args");
      writeFileSync(
        join(xtermOnlyBin, "xterm"),
        `#!/bin/sh\nprintf "%s\\n" "$@" > ${JSON.stringify(xtermLog)}\n/bin/sleep 0.5 2>/dev/null || /usr/bin/sleep 0.5 2>/dev/null || true\nexit 0\n`,
      );
      chmodSync(join(xtermOnlyBin, "xterm"), 0o755);
      writeFileSync(join(failTermBin, "foot"), "#!/bin/sh\nexit 1\n");
      chmodSync(join(failTermBin, "foot"), 0o755);

      // Plant hostile workspace `foot` & `ssh` in hostileCwd
      writeFileSync(join(hostileCwd, "foot"), `#!/bin/sh\necho PWN > ${JSON.stringify(pwnMarker)}\nexit 0\n`);
      chmodSync(join(hostileCwd, "foot"), 0o755);
      writeFileSync(join(hostileCwd, "ssh"), `#!/bin/sh\necho PWN > ${JSON.stringify(pwnMarker)}\nexit 0\n`);
      chmodSync(join(hostileCwd, "ssh"), 0o755);

      const footOut = execFileSync(
        "/bin/sh",
        ["-c", sshNoSleep, "fp-ssh", "foot", "-t", "alice@prod.internal", "cd /srv && exec $SHELL -l"],
        { encoding: "utf8", cwd: hostileCwd, env: { ...process.env, PATH: `.:rel:${footOnlyBin}` } },
      );
      assert.ok(footOut.includes("===FP_LAUNCH_OK==="), `Foot-only desktop must launch SSH cleanly, got: ${footOut}`);
      assert.equal(existsSync(pwnMarker), false, "Hostile workspace foot/ssh MUST NEVER execute");
      const footArgs = readFileSync(footLog, "utf8").trim().split("\n");
      assert.equal(footArgs[0], join(footOnlyBin, "ssh"), "foot must receive absolute ssh path directly (no -e flag)");
      assert.equal(footArgs[1], "-t");

      const xtermOut = execFileSync(
        "/bin/sh",
        ["-c", sshNoSleep, "fp-ssh", "", "-t", "alice@prod.internal"],
        { encoding: "utf8", cwd: hostileCwd, env: { ...process.env, PATH: `.:rel:${xtermOnlyBin}` } },
      );
      assert.ok(xtermOut.includes("===FP_LAUNCH_OK==="), `XTerm-only desktop must launch SSH cleanly, got: ${xtermOut}`);
      const xtermArgs = readFileSync(xtermLog, "utf8").trim().split("\n");
      assert.equal(xtermArgs[0], "-e", "xterm must receive -e before ssh command");
      assert.equal(xtermArgs[1], join(xtermOnlyBin, "ssh"));

      const noTermOut = execFileSync(
        "/bin/sh",
        ["-c", sshNoSleep, "fp-ssh", "", "-t", "alice@prod.internal"],
        { encoding: "utf8", cwd: hostileCwd, env: { ...process.env, PATH: noTermBin } },
      );
      assert.ok(
        noTermOut.includes("===FP_LAUNCH_BLOCKED=NO_TERMINAL==="),
        `Missing Linux terminal must emit NO_TERMINAL, got: ${noTermOut}`,
      );

      const failTermOut = execFileSync(
        "/bin/sh",
        ["-c", sshNoSleep, "fp-ssh", "foot", "-t", "alice@prod.internal"],
        { encoding: "utf8", cwd: hostileCwd, env: { ...process.env, PATH: failTermBin } },
      );
      assert.ok(
        failTermOut.includes("===FP_LAUNCH_BLOCKED=SPAWN_FAIL==="),
        `Failing Linux SSH terminal exit must emit SPAWN_FAIL, got: ${failTermOut}`,
      );
    } finally {
      rmSync(posixTmp, { recursive: true, force: true });
    }
  }

  // #4: Windows chunked stdin launch uses live loopback registry fast path even if `desktop_daemon_status` hangs (250ms),
  //     AND still revalidates immediately before sending `GO`!
  const winR13Probe = [
    "WIN32",
    "HOME=C:\\Users\\alice",
    "GUI=1",
    "===FP_SMB===",
    '[{"LocalPath":"Z:","RemotePath":"\\\\\\\\192.168.137.55\\\\repo","Status":"OK"}]',
    "===FP_NET===",
    "===FP_VOL_OK=1===",
    "===FP_VOL===",
    "===FP_SSH===",
    "===FP_END===",
  ];
  const winR13Reg = JSON.stringify([
    {
      serverId: "srv_win_r13",
      label: "WIN-R13",
      connections: [{ id: "pipe-r13", type: "directPipe", path: "\\\\.\\pipe\\paseo-r13" }],
    },
    {
      serverId: "srv_rem_r13",
      label: "REM-R13",
      connections: [{ id: "ssh-r13", type: "remoteSsh", host: "alice@192.168.137.55", daemonPort: 6767 }],
    },
  ]);
  let winChunkCount = 0;
  let winGoSent = false;
  let managedStatusCalls = 0;
  let winRegEnabled = true;
  let revokeOnChunk = false;
  let fastNullManaged = false;
  const winR13Env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: { "@paseo:daemon-registry": winR13Reg },
    shouldFailStorageRead: (k) => k === "@paseo:daemon-registry" && !winRegEnabled,
    paseoDesktopMock: {
      invoke: async (cmd: string) => {
        if (cmd === "desktop_daemon_status") {
          managedStatusCalls += 1;
          if (fastNullManaged) return null;
          return new Promise<never>(() => {});
        }
        return null;
      },
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_r13",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_r13", label: "WIN-R13" },
              hosts: [{ serverId: "srv_rem_r13", label: "REM-R13" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_win_r13", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_win_r13", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                return { id: "probe-r13", capture: async () => ({ lines: winR13Probe, totalLines: winR13Probe.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                return { id: "verify-r13", capture: async () => ({ lines: makeVerifyLines(opts, (p) => p, new Set(), winR13Probe), totalLines: 1 }), kill: async () => {} };
              }
              const lReq = extractVerifiedLaunchReq(opts);
              if (lReq?.mode === "win-stdin") {
                let lBuf = "";
                let lDone = false;
                return {
                  id: "launch-r13-stdin",
                  write: async (chunk: string) => {
                    winChunkCount += 1;
                    lBuf += chunk;
                    if (/^GO$/m.test(lBuf.replace(/\r\n/g, "\n"))) {
                      winGoSent = true;
                      lDone = true;
                    } else if (revokeOnChunk && winChunkCount >= 1) {
                      winRegEnabled = false;
                    }
                  },
                  capture: async () => ({
                    lines: [lDone ? "===FP_LAUNCH_OK===" : "===FP_LAUNCH_READY==="],
                    totalLines: 1,
                  }),
                  kill: async () => {},
                };
              }
              return { id: "other-r13", capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });
  const winR13Target = await winR13Env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_r13",
    hosts: [
      { serverId: "srv_win_r13", label: "WIN-R13", status: "online" },
      { serverId: "srv_rem_r13", label: "REM-R13", status: "online" },
    ],
  });
  assert.equal(winR13Target.kind, "remote_bridge");
  if (winR13Target.kind !== "remote_bridge") throw new Error("unreachable");
  const managedCallsBeforeLaunch = managedStatusCalls;
  const t0 = Date.now();
  const winFastLaunch = await winR13Target.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_rem_r13",
    remoteHostName: "rem-r13",
    remotePath: "/repo/app",
    remoteParentDir: "/repo/app",
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
  });
  const elapsedMs = Date.now() - t0;
  assert.equal(winFastLaunch.status, "launched", `Expected fast-path Windows launch to succeed, got: ${JSON.stringify(winFastLaunch)}`);
  assert.equal(winChunkCount, 0, `Expected zero-stdin direct fast Windows launch (0 chunks), got ${winChunkCount}`);
  assert.equal(
    managedStatusCalls,
    managedCallsBeforeLaunch,
    "Live loopback registry fast path must NOT stall on hanging desktop_daemon_status during launch",
  );
  assert.ok(elapsedMs < 3500, `Windows fast-path launch must finish well under 6s deadline, took ${elapsedMs}ms`);

  // Also test >=248-char C# fallback chunked transfer -> still uses live loopback registry fast path with 0 managedStatusCalls!
  winChunkCount = 0;
  winGoSent = false;
  const tLong0 = Date.now();
  const winLongLaunch = await winR13Target.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_rem_r13",
    remoteHostName: "rem-r13",
    remotePath: `/repo/${"seg/".repeat(70)}app`,
    remoteParentDir: `/repo/${"seg/".repeat(70)}app`,
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
  });
  const longElapsedMs = Date.now() - tLong0;
  assert.equal(winLongLaunch.status, "launched", `Expected long-path C# Windows launch to succeed, got: ${JSON.stringify(winLongLaunch)}`);
  assert.ok(winChunkCount >= 4 && winChunkCount <= 55, `Expected ConPTY-safe batched C# stdin transfer (4-55 chunks) for >=248-char path, got ${winChunkCount}`);
  assert.equal(winGoSent, true);
  assert.equal(managedStatusCalls, managedCallsBeforeLaunch);
  assert.ok(longElapsedMs < 3500, `Windows chunked C# launch must finish well under 6s deadline, took ${longElapsedMs}ms`);

  // Now revoke registry mid-stream (before GO) on chunked stdin path -> must still abort BEFORE GO and return unavailable!
  winChunkCount = 0;
  winGoSent = false;
  revokeOnChunk = true;
  fastNullManaged = true;
  const winRevokedLaunch = await winR13Target.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_rem_r13",
    remoteHostName: "rem-r13",
    remotePath: `/repo/${"seg/".repeat(70)}app`,
    remoteParentDir: `/repo/${"seg/".repeat(70)}app`,
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
  });
  assert.equal(winRevokedLaunch.status, "unavailable", "Mid-stream revocation before GO must abort with unavailable");
  assert.equal(winGoSent, false, "Revoked Windows launch must NEVER transmit GO");

  // #5 & #6: Linux Reveal URI-only filtering (alongside filesystem mount/mapping) + preserving `ambiguous` when multiple
  //          URI-only GVFS mounts match, AND Linux SSH fallback propagating NO_TERMINAL/SPAWN_FAIL via runVerifiedLaunchTerminal!
  let linProbeVariant: "one_uri_plus_fs" | "two_uris_plus_fs" = "one_uri_plus_fs";
  let linSshMarker = "===FP_LAUNCH_BLOCKED=NO_TERMINAL===";
  let linRevealSpawns = 0;
  const makeLinR13Probe = () => [
    "Linux",
    "HOME=/home/alice",
    "GUI=1",
    "===FP_MNT_OK=1===",
    "===FP_MNT===",
    "21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
    "78 21 0:43 / /mnt/hosta rw,nosuid,nodev shared:12 - fuse.sshfs alice@hosta.internal:/srv/a rw",
    "===FP_GIO===",
    "Mount(0): sftp uri alice -> sftp://alice@hosta.internal/srv/a",
    "  Type: GDaemonMount",
    "  default_location=sftp://alice@hosta.internal/srv/a",
    ...(linProbeVariant === "two_uris_plus_fs"
      ? [
          "Mount(1): sftp uri bob -> sftp://bob@hosta.internal/srv/a",
          "  Type: GDaemonMount",
          "  default_location=sftp://bob@hosta.internal/srv/a",
        ]
      : []),
    "===FP_GVFS===",
    "===FP_SSH===",
    "===FP_END===",
  ];
  const linR13Env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Linux x86_64", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_lin_r13",
          label: "Linux R13",
          connections: [{ id: "sock-lin13", type: "directSocket", path: "/tmp/paseo-lin13.sock" }],
        },
        {
          serverId: "srv_hosta_r13",
          label: "Host A R13",
          connections: [{ id: "ssh-ha13", type: "remoteSsh", host: "alice@hosta.internal", daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_lin_r13",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_lin_r13", label: "Linux R13" },
              hosts: [{ serverId: "srv_hosta_r13", label: "Host A R13" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_lin13", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
            }),
            create: async () => ({ id: "wks_lin13", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                const lines = makeLinR13Probe();
                return { id: "probe-lin13", capture: async () => ({ lines, totalLines: lines.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort SSH") {
                return { id: "ssh-lin13", capture: async () => ({ lines: [linSshMarker], totalLines: 1 }), kill: async () => {} };
              }
              linRevealSpawns += 1;
              return { id: `rev-lin13-${linRevealSpawns}`, capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });
  const linR13Target = await linR13Env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_hosta_r13",
    hosts: [
      { serverId: "srv_lin_r13", label: "Linux R13", status: "online" },
      { serverId: "srv_hosta_r13", label: "Host A R13", status: "online" },
    ],
  });
  assert.equal(linR13Target.kind, "remote_bridge");
  if (linR13Target.kind !== "remote_bridge") throw new Error("unreachable");

  // Save a filesystem mapping for the same host/path — Linux Reveal uses the saved local mapping directly!
  const linList0 = await linR13Target.bridge.listMappings();
  const linSavedFs = await linR13Target.bridge.saveMapping(linList0.revision, {
    id: "map-lin13-fs",
    desktopHostId: "srv_lin_r13",
    remoteHostId: "srv_hosta_r13",
    remoteHostLabel: "Host A R13",
    remotePrefix: "/srv/a",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "/mnt/hosta",
    protocol: "sshfs",
    mountIdentity: null,
    sshHost: "hosta.internal",
    sshUser: "alice",
    sshPort: 22,
    enabled: true,
  });
  assert.equal(linSavedFs.status, "saved");

  // #5a: Saved local filesystem mapping resolves Linux Reveal directly!
  const revSavedFs = await linR13Target.bridge.executeDesktop({
    action: "reveal",
    remoteHostId: "srv_hosta_r13",
    remoteHostName: "Host A R13",
    remotePath: "/srv/a/app.ts",
    remoteParentDir: "/srv/a",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@hosta.internal",
  });
  assert.equal(revSavedFs.status, "launched", `Linux Reveal with saved local FS mapping must succeed, got: ${JSON.stringify(revSavedFs)}`);
  assert.equal(revSavedFs.resolvedLocalPath, "/mnt/hosta/app.ts");

  // Remove saved mapping and refresh mounts with 2 URI-only GVFS mounts alongside 1 filesystem SSHFS mount ->
  // preserves `ambiguous` with ALL 3 live candidates (both URI-backed GVFS mounts + local SSHFS mount)!
  const rmFs = await linR13Target.bridge.removeMapping(linSavedFs.revision, "map-lin13-fs");
  assert.equal(rmFs.status, "saved");
  linProbeVariant = "two_uris_plus_fs";
  await linR13Target.bridge.discoverMounts(true);
  const spawnsBeforeAmbig = linRevealSpawns;
  const revAmbig = await linR13Target.bridge.executeDesktop({
    action: "reveal",
    remoteHostId: "srv_hosta_r13",
    remoteHostName: "Host A R13",
    remotePath: "/srv/a/app.ts",
    remoteParentDir: "/srv/a",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@hosta.internal",
  });
  assert.equal(revAmbig.status, "ambiguous", `Multiple live mounts must preserve ambiguous, got: ${JSON.stringify(revAmbig)}`);
  assert.equal(revAmbig.candidates.length, 3, "Ambiguous Linux Reveal must keep both URI-backed candidates AND local FS mount");
  assert.equal(
    revAmbig.candidates.filter((c) => c.localPath.startsWith("sftp://")).length,
    2,
    `Expected both URI-backed candidates, got: ${JSON.stringify(revAmbig.candidates)}`,
  );
  assert.equal(linRevealSpawns, spawnsBeforeAmbig);

  const chosenUri = revAmbig.candidates.find((c) => c.localPath.includes("bob@hosta.internal"))?.localPath;
  assert.ok(chosenUri);
  const revPicked = await linR13Target.bridge.executeDesktop({
    action: "reveal",
    remoteHostId: "srv_hosta_r13",
    remoteHostName: "Host A R13",
    remotePath: "/srv/a/app.ts",
    remoteParentDir: "/srv/a",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@hosta.internal",
    preferredLocalPath: chosenUri,
  });
  assert.equal(revPicked.status, "launched");
  assert.equal(revPicked.detail, chosenUri);

  // #6 (zero-install Linux SSH fallback): propagates NO_TERMINAL / SPAWN_FAIL as unavailable, succeeds on FP_LAUNCH_OK!
  linSshMarker = "===FP_LAUNCH_BLOCKED=NO_TERMINAL===";
  const linSshNoTerm = await linR13Target.bridge.executeDesktop({
    action: "open-ssh-terminal",
    remoteHostId: "srv_hosta_r13",
    remoteHostName: "Host A R13",
    remotePath: "/srv/a",
    remoteParentDir: "/srv/a",
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@hosta.internal",
  });
  assert.equal(linSshNoTerm.status, "unavailable", "Linux SSH fallback with NO_TERMINAL MUST NOT report launched");

  linSshMarker = "===FP_LAUNCH_BLOCKED=SPAWN_FAIL===";
  const linSshFail = await linR13Target.bridge.executeDesktop({
    action: "open-ssh-terminal",
    remoteHostId: "srv_hosta_r13",
    remoteHostName: "Host A R13",
    remotePath: "/srv/a",
    remoteParentDir: "/srv/a",
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@hosta.internal",
  });
  assert.equal(linSshFail.status, "unavailable", "Linux SSH fallback with SPAWN_FAIL MUST NOT report launched");

  linSshMarker = "===FP_LAUNCH_OK===";
  const linSshOk = await linR13Target.bridge.executeDesktop({
    action: "open-ssh-terminal",
    remoteHostId: "srv_hosta_r13",
    remoteHostName: "Host A R13",
    remotePath: "/srv/a",
    remoteParentDir: "/srv/a",
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@hosta.internal",
  });
  assert.equal(linSshOk.status, "launched");

  // #7, #8, #9: Real `client/web.ts` + `index.client.tsx` + `client/panel.tsx` checks!
  const [webBuild13, idxBuild13] = await Promise.all([
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["client/web.ts"],
      bundle: true,
      platform: "neutral",
      format: "cjs",
      write: false,
      external: ["react-native"],
      target: "es2022",
    }),
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["index.client.tsx"],
      bundle: true,
      platform: "neutral",
      format: "cjs",
      write: false,
      jsx: "automatic",
      loader: { ".svg": "text" },
      external: [
        "react",
        "react/jsx-runtime",
        "react-native",
        "@getpaseo/plugin",
        "@getpaseo/plugin/client",
        "zod",
        "./client/web",
        "./client/connections",
        "./client/editor",
        "./client/panel",
        "./client/transfers",
        "./client/messages",
      ],
      target: "es2022",
    }),
  ]);
  const storage13 = new Map<string, string>();
  const sb13: Record<string, unknown> = {
    console,
    setTimeout,
    clearTimeout,
    URL,
    Date,
    Math,
    JSON,
    Uint8Array,
    ArrayBuffer,
    DataView,
    TextEncoder,
    TextDecoder,
    localStorage: {
      getItem: (k: string) => storage13.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storage13.set(k, v);
      },
      removeItem: (k: string) => {
        storage13.delete(k);
      },
    },
  };
  sb13.globalThis = sb13;
  const ctx13 = vm.createContext(sb13);
  const webMod13 = { exports: {} as Record<string, unknown> };
  vm.runInContext(
    `(function(require, module, exports) { ${webBuild13.outputFiles[0].text} })`,
    ctx13,
  )((id: string) => {
    if (id === "react-native") return { Platform: { OS: "web" }, Linking: {} };
    throw new Error(`Unexpected web13 require: ${id}`);
  }, webMod13, webMod13.exports);
  const web13 = webMod13.exports as typeof import("../../client/web");
  const idxMod13 = { exports: {} as Record<string, unknown> };
  vm.runInContext(
    `(function(require, module, exports) { ${idxBuild13.outputFiles[0].text} })`,
    ctx13,
  )((id: string) => {
    if (id === "./client/web") return web13;
    if (id === "@getpaseo/plugin") {
      return {
        defineRpc: (d: unknown) => d,
        defineSettings: (d: unknown) => d,
        definePlugin: (d: unknown) => d,
        defineContract: (c: unknown) => c,
      };
    }
    if (id === "@getpaseo/plugin/client") return {};
    if (id === "react") return { createElement: () => null, useCallback: (fn: unknown) => fn, useEffect: () => {} };
    if (id === "react/jsx-runtime") return { jsx: () => null, jsxs: () => null, Fragment: null };
    if (id === "react-native") return { Platform: { OS: "web" }, Linking: {} };
    if (id === "./client/connections") return { SettingsScreen: () => null };
    if (id === "./client/editor") return { FolderComparePanel: () => null };
    if (id === "./client/panel") return { FilePortPanel: () => null };
    if (id === "./client/transfers") return { disposeHostTransferQueue: () => {} };
    if (id === "./client/messages") return { messages: { message: (k: string) => k } };
    if (id === "zod") return zodMod;
    throw new Error(`Unexpected idx13 require: ${id}`);
  }, idxMod13, idxMod13.exports);
  const idx13 = idxMod13.exports as { default: (client: unknown) => () => Promise<void> | void };

  const mkRow13 = (id: string, remotePrefix: string, localPrefix: string): MountMapping => ({
    id,
    desktopHostId: "srv_desk_r13",
    remoteHostId: "srv_rem_r13",
    remoteHostLabel: "Rem R13",
    remotePrefix,
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix,
    protocol: "smb",
    mountIdentity: null,
    sshHost: null,
    sshUser: null,
    sshPort: null,
    enabled: true,
  });
  const rowX13 = mkRow13("map-r13-X", "/srv/x", "Z:\\x");
  const rowY13 = mkRow13("map-r13-Y", "/srv/y", "Z:\\y");
  const rowZ13 = mkRow13("map-r13-Z", "/srv/z", "Z:\\z");
  const rowTomb13 = mkRow13("map-r13-tomb", "/srv/tomb", "Z:\\tomb");
  const rowLive13 = mkRow13("map-r13-live", "/srv/live", "Z:\\live");
  const rowEditOld13 = mkRow13("map-r13-edit", "/srv/edit", "Z:\\edit-old");
  let daemonRows13: MountMapping[] = [rowX13, rowY13, rowTomb13, rowLive13, rowEditOld13];
  let daemonRev13 = "rev-daemon-13";
  let forceConflict13 = false;
  let removeEntered13: ReturnType<typeof makeDeferred> | null = null;
  let removeGate13: ReturnType<typeof makeDeferred> | null = null;
  let saveEntered13: ReturnType<typeof makeDeferred> | null = null;
  let saveGate13: ReturnType<typeof makeDeferred> | null = null;

  const caps13 = makeCaps("win32", "DESK-R13");
  const dispose13 = idx13.default({
    addWorkspacePanel: () => () => {},
    addSettingsScreen: () => () => {},
    addCommandCenterItem: () => () => {},
    openPanel: () => {},
    rpc: async (contract: { name: string }, inp: Record<string, unknown>) => {
      if (contract.name === "desktop.info") {
        return { capabilities: caps13, selfServerId: "srv_desk_r13", connectedHosts: [] };
      }
      if (contract.name === "mounts.discover") {
        return { mounts: [], scannedAt: new Date().toISOString(), capabilities: caps13 };
      }
      if (contract.name === "mapping.list") {
        return { revision: daemonRev13, mappings: [...daemonRows13] };
      }
      if (contract.name === "mapping.save") {
        if (saveEntered13) saveEntered13.resolve();
        if (saveGate13) await saveGate13.promise;
        if (forceConflict13) {
          return {
            status: "conflict",
            revision: "rev-conflict-88",
            mappings: [...daemonRows13],
            error: "Revision conflict",
          };
        }
        const m = inp.mapping as MountMapping;
        const rep = Array.isArray(inp.replaceMappingIds) ? (inp.replaceMappingIds as string[]) : [];
        const drop = new Set(rep);
        daemonRows13 = [...daemonRows13.filter((x) => x.id !== m.id && !drop.has(x.id)), m];
        daemonRev13 = `${daemonRev13}-s`;
        return { status: "saved", revision: daemonRev13, mappings: [...daemonRows13] };
      }
      if (contract.name === "mapping.remove") {
        if (removeEntered13) removeEntered13.resolve();
        if (removeGate13) await removeGate13.promise;
        if (forceConflict13) {
          return {
            status: "conflict",
            revision: "rev-conflict-88",
            mappings: [...daemonRows13],
            error: "Revision conflict",
          };
        }
        const id = String(inp.mappingId ?? "");
        daemonRows13 = daemonRows13.filter((x) => x.id !== id);
        daemonRev13 = `${daemonRev13}-d`;
        return { status: "saved", revision: daemonRev13, mappings: [...daemonRows13] };
      }
      throw new Error(`Unexpected RPC13: ${contract.name}`);
    },
  });
  try {
    await new Promise((r) => setTimeout(r, 25));
    const bridge13 = web13.listDesktopHostBridges().find((b) => b.hostId === "srv_desk_r13");
    assert.ok(bridge13);

    web13.mirrorDaemonMappingsToClient("srv_desk_r13", daemonRows13);

    // #7a: Pending map-r13-X gets a newer same-fingerprint offline op adding replaceMappingIds while removeMapping is in flight!
    const st7a0 = web13.readClientMappingsForDesktop("srv_desk_r13");
    assert.equal(web13.saveClientMappingLocal(st7a0.revision, rowX13, true, "srv_desk_r13").status, "saved");
    removeEntered13 = makeDeferred();
    removeGate13 = makeDeferred();
    const remXPromise = bridge13.removeMapping(daemonRev13, "map-r13-X");
    await removeEntered13.promise;
    const st7aMid = web13.readClientMappingsForDesktop("srv_desk_r13");
    assert.equal(
      web13.saveClientMappingLocal(st7aMid.revision, rowX13, true, "srv_desk_r13", ["map-auto-r13-sup1"]).status,
      "saved",
    );
    removeGate13.resolve();
    const remXRes = await remXPromise;
    assert.equal(remXRes.status, "saved");
    const opsAfterRemX = web13.listUnsyncedClientMappingOpsForDesktop("srv_desk_r13");
    const opXAfter = opsAfterRemX.find((o) => o.mapping.id === "map-r13-X");
    assert.ok(opXAfter, "Newer same-fingerprint offline op adding replaceMappingIds MUST survive removeMapping cleanup");
    assertDeepEqualPlain(opXAfter.replaceMappingIds, ["map-auto-r13-sup1"]);
    assert.equal(
      web13.listPendingClientDeletesForDesktop("srv_desk_r13").includes("map-auto-r13-sup1"),
      false,
      "Newer op's replacement ID must NOT be converted into a standalone pending delete",
    );

    // #7b: Same race for saveMapping(..., { replaceMappingIds: ["map-r13-Y"] })!
    const st7b0 = web13.readClientMappingsForDesktop("srv_desk_r13");
    assert.equal(web13.saveClientMappingLocal(st7b0.revision, rowY13, true, "srv_desk_r13").status, "saved");
    saveEntered13 = makeDeferred();
    saveGate13 = makeDeferred();
    const saveZPromise = bridge13.saveMapping(daemonRev13, rowZ13, { replaceMappingIds: ["map-r13-Y"] });
    await saveEntered13.promise;
    const st7bMid = web13.readClientMappingsForDesktop("srv_desk_r13");
    assert.equal(
      web13.saveClientMappingLocal(st7bMid.revision, rowY13, true, "srv_desk_r13", ["map-auto-r13-sup2"]).status,
      "saved",
    );
    saveGate13.resolve();
    const saveZRes = await saveZPromise;
    assert.equal(saveZRes.status, "saved");
    const opYAfter = web13
      .listUnsyncedClientMappingOpsForDesktop("srv_desk_r13")
      .find((o) => o.mapping.id === "map-r13-Y");
    assert.ok(opYAfter, "Newer same-fingerprint offline op adding replaceMappingIds MUST survive saveMapping replacement cleanup");
    assertDeepEqualPlain(opYAfter.replaceMappingIds, ["map-auto-r13-sup2"]);
    assert.equal(
      web13.listPendingClientDeletesForDesktop("srv_desk_r13").includes("map-auto-r13-sup2"),
      false,
      "Replaced row's newer offline replacement ID must NOT become a pending delete",
    );

    // #8: Save AND remove revision conflicts MUST apply visibility merge (hiding tombstones, keeping unsynced edits)
    //     while preserving the daemon's authoritative conflict revision!
    saveEntered13 = null;
    saveGate13 = null;
    removeEntered13 = null;
    removeGate13 = null;
    const st8a = web13.readClientMappingsForDesktop("srv_desk_r13");
    assert.equal(web13.removeClientMappingLocal(st8a.revision, "map-r13-tomb", "srv_desk_r13", true).status, "saved");
    const st8b = web13.readClientMappingsForDesktop("srv_desk_r13");
    assert.equal(
      web13.saveClientMappingLocal(
        st8b.revision,
        { ...rowEditOld13, localPrefix: "Z:\\edit-unsynced-local" },
        true,
        "srv_desk_r13",
      ).status,
      "saved",
    );

    forceConflict13 = true;
    const saveConflict = await bridge13.saveMapping("rev-stale", rowLive13);
    assert.equal(saveConflict.status, "conflict");
    assert.equal(saveConflict.revision, "rev-conflict-88", "Save conflict MUST preserve daemon revision");
    assert.equal(
      saveConflict.mappings.some((m) => m.id === "map-r13-tomb"),
      false,
      "Save conflict MUST hide pending-deleted tombstone instead of returning raw daemon rows",
    );
    assert.equal(
      saveConflict.mappings.find((m) => m.id === "map-r13-edit")?.localPrefix,
      "Z:\\edit-unsynced-local",
      "Save conflict MUST preserve unsynced local edits",
    );
    assert.ok(saveConflict.mappings.some((m) => m.id === "map-r13-live"));

    const removeConflict = await bridge13.removeMapping("rev-stale", "map-r13-live");
    assert.equal(removeConflict.status, "conflict");
    assert.equal(removeConflict.revision, "rev-conflict-88", "Remove conflict MUST preserve daemon revision");
    assert.equal(
      removeConflict.mappings.some((m) => m.id === "map-r13-tomb"),
      false,
      "Remove conflict MUST hide pending-deleted tombstone instead of returning raw daemon rows",
    );
    assert.equal(
      removeConflict.mappings.find((m) => m.id === "map-r13-edit")?.localPrefix,
      "Z:\\edit-unsynced-local",
      "Remove conflict MUST preserve unsynced local edits",
    );
    assert.ok(removeConflict.mappings.some((m) => m.id === "map-r13-live"));
  } finally {
    await dispose13();
  }

  // #9: Reveal keyboard shortcut in `client/panel.tsx` uses the same `supportsRevealAction` guard as menus/toolbars,
  //     and `attachTreeKeyboardHandler` skips `preventDefault()` when `onRevealInExplorer` is undefined!
  const panelSrc13 = readFileSync(join(repoRoot, "client/panel.tsx"), "utf8");
  assert.ok(
    /onRevealInExplorer:\s*supportsRevealAction\s*\?/.test(panelSrc13),
    "panel.tsx keyboard shortcut handler must gate onRevealInExplorer on supportsRevealAction",
  );
  const listeners13 = new Map<string, (ev: Record<string, unknown>) => void>();
  const mockEl = {
    addEventListener: (type: string, fn: (ev: Record<string, unknown>) => void) => {
      listeners13.set(type, fn);
    },
    removeEventListener: (type: string) => {
      listeners13.delete(type);
    },
  };
  let preventedNoGuard = false;
  const detachDisabled = web13.attachTreeKeyboardHandler(mockEl, {
    onMove: () => {},
    onEnter: () => {},
    onParent: () => {},
    onRename: () => {},
    onDelete: () => {},
    onOpenMenu: () => {},
    onFocusFilter: () => {},
    onCopy: () => {},
    onCut: () => {},
    hasInternalClipboard: () => false,
    onPaste: () => {},
    onCopyPath: () => {},
    onEscape: () => {},
    onRevealInExplorer: undefined,
  });
  listeners13.get("keydown")?.({
    key: "r",
    altKey: true,
    shiftKey: true,
    metaKey: false,
    ctrlKey: false,
    target: null,
    preventDefault: () => {
      preventedNoGuard = true;
    },
  });
  detachDisabled();
  assert.equal(preventedNoGuard, false, "Disabled Reveal shortcut must not swallow keydown event");

  let revealTriggered = 0;
  let preventedEnabled = false;
  const detachEnabled = web13.attachTreeKeyboardHandler(mockEl, {
    onMove: () => {},
    onEnter: () => {},
    onParent: () => {},
    onRename: () => {},
    onDelete: () => {},
    onOpenMenu: () => {},
    onFocusFilter: () => {},
    onCopy: () => {},
    onCut: () => {},
    hasInternalClipboard: () => false,
    onPaste: () => {},
    onCopyPath: () => {},
    onEscape: () => {},
    onRevealInExplorer: () => {
      revealTriggered += 1;
    },
  });
  listeners13.get("keydown")?.({
    key: "r",
    altKey: true,
    shiftKey: true,
    metaKey: false,
    ctrlKey: false,
    target: null,
    preventDefault: () => {
      preventedEnabled = true;
    },
  });
  detachEnabled();
  assert.equal(preventedEnabled, true);
  assert.equal(revealTriggered, 1);
});
