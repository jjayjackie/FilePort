import { build } from "esbuild";
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import test from "node:test";
import vm from "node:vm";
import * as zodMod from "zod";
import type { TransferRpcBindings } from "../../client/transfers";
import type { FileEntry } from "../../shared/schemas";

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

function extractVerifyPathsFromTerminalOpts(opts: { command?: string; args?: string[] }): {
  phase: "primary" | "batch" | "snapshot" | "path";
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

const mockVerifiedLaunchStdinByOpts = new WeakMap<object, string>();

function parseMockWindowsLaunchStdin(buf: string): {
  osKind: string;
  action: string;
  isDirectory: boolean;
  lexicalTarget: string;
  expectedCanonicalTarget: string;
  lexicalPrefix: string;
  expectedCanonicalPrefix: string;
  lexicalMountpoint: string;
  expectedCanonicalMountpoint: string;
} {
  const b64: Record<string, string> = {};
  let act = "";
  let isDirectory = false;
  for (const raw of buf.replace(/\r\n/g, "\n").split("\n")) {
    const ln = raw.trim();
    if (ln.startsWith("ACT=")) act = ln.slice(4);
    else if (ln === "DIR=1") isDirectory = true;
    else if (ln.length > 3 && ln[2] === "+") {
      const k = ln.slice(0, 2);
      b64[k] = (b64[k] ?? "") + ln.slice(3);
    }
  }
  const dec = (k: string) => (b64[k] ? Buffer.from(b64[k], "base64").toString("utf8") : "");
  return {
    osKind: "win32",
    action: act,
    isDirectory,
    lexicalTarget: dec("LT"),
    expectedCanonicalTarget: dec("ET"),
    lexicalPrefix: dec("LP"),
    expectedCanonicalPrefix: dec("EP"),
    lexicalMountpoint: dec("LM"),
    expectedCanonicalMountpoint: dec("EM"),
  };
}

function isMockWindowsStdinLaunch(opts: { command?: string; args?: string[] }): boolean {
  const args = opts.args ?? [];
  const encIdx = args.indexOf("-EncodedCommand");
  if (encIdx < 0 || typeof args[encIdx + 1] !== "string") return false;
  const script = Buffer.from(args[encIdx + 1], "base64").toString("utf16le");
  return script.includes("===FP_LAUNCH_READY===");
}

function extractVerifiedLaunchDetails(opts: { command?: string; args?: string[] }): {
  osKind: string;
  action: string;
  isDirectory: boolean;
  lexicalTarget: string;
  expectedCanonicalTarget: string;
  lexicalPrefix: string;
  expectedCanonicalPrefix: string;
  lexicalMountpoint: string;
  expectedCanonicalMountpoint: string;
  expectedMountSource?: string;
} | null {
  const args = opts.args ?? [];
  if (opts.command === "/bin/sh" && args.length >= 13 && args[2] === "fp-launch") {
    return {
      osKind: args[3] ?? "",
      action: args[4] ?? "",
      isDirectory: args[5] === "1",
      lexicalTarget: args[7] ?? "",
      expectedCanonicalTarget: args[8] ?? "",
      lexicalPrefix: args[9] ?? "",
      expectedCanonicalPrefix: args[10] ?? "",
      lexicalMountpoint: args[11] ?? "",
      expectedCanonicalMountpoint: args[12] ?? "",
    };
  }
  if (isMockWindowsStdinLaunch(opts)) {
    const stdinBuf = mockVerifiedLaunchStdinByOpts.get(opts);
    if (stdinBuf !== undefined) return parseMockWindowsLaunchStdin(stdinBuf);
    return {
      osKind: "win32",
      action: "",
      isDirectory: false,
      lexicalTarget: "",
      expectedCanonicalTarget: "",
      lexicalPrefix: "",
      expectedCanonicalPrefix: "",
      lexicalMountpoint: "",
      expectedCanonicalMountpoint: "",
    };
  }
  const encIdx = args.indexOf("-EncodedCommand");
  if (encIdx >= 0 && typeof args[encIdx + 1] === "string") {
    const script = Buffer.from(args[encIdx + 1], "base64").toString("utf16le");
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
      es?: string;
      act?: string;
      dir?: boolean;
    };
    return {
      osKind: "win32",
      action: parsed.act ?? "",
      isDirectory: Boolean(parsed.dir),
      lexicalTarget: parsed.lt ?? "",
      expectedCanonicalTarget: parsed.et ?? "",
      lexicalPrefix: parsed.lp ?? "",
      expectedCanonicalPrefix: parsed.ep ?? "",
      lexicalMountpoint: parsed.lm ?? "",
      expectedCanonicalMountpoint: parsed.em ?? "",
      expectedMountSource: parsed.es ?? "",
    };
  }
  return null;
}

function isMockVerifiedLaunchTerminal(opts: { name?: string; command?: string; args?: string[] }): boolean {
  if (opts.name === "FilePort SSH") return true;
  return (
    (opts.name === "FilePort Reveal" || opts.name === "FilePort Open" || opts.name === "FilePort Terminal") &&
    extractVerifiedLaunchDetails(opts) !== null
  );
}

function makeMockVerifiedLaunchHandle(
  opts: { name?: string; command?: string; args?: string[] },
  id: string,
  onWinStdinComplete?: (details: ReturnType<typeof parseMockWindowsLaunchStdin>) => void,
) {
  if (isMockWindowsStdinLaunch(opts)) {
    let stdinBuf = "";
    let done = false;
    return {
      id,
      write: async (chunk: string) => {
        stdinBuf += chunk;
        if (/(?:^|\r?\n)GO(?:\r?\n|$)/.test(stdinBuf)) {
          done = true;
          mockVerifiedLaunchStdinByOpts.set(opts, stdinBuf);
          onWinStdinComplete?.(parseMockWindowsLaunchStdin(stdinBuf));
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
    capture: async () => ({
      lines: isMockVerifiedLaunchTerminal(opts) ? ["===FP_LAUNCH_OK==="] : [],
      totalLines: 1,
    }),
    kill: async () => {},
  };
}

function extractProbeSectionForMock(text: string, marker: string, nextMarkers: string[]): string {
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

function buildMockVerifySnapshotTokens(
  opts: { command?: string; args?: string[] },
  probeLines?: readonly string[],
): string[] {
  const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
  if (probeLines && probeLines.length > 0) {
    const norm = probeLines.join("\n").replace(/\r\n/g, "\n");
    if (/^\s*WIN32\b/m.test(norm)) {
      const ms = extractProbeSectionForMock(norm, "===FP_SMB===", ["===FP_NET===", "===FP_VOL_OK=", "===FP_VOL===", "===FP_SSH===", "===FP_END==="]);
      const mn = extractProbeSectionForMock(norm, "===FP_NET===", ["===FP_VOL_OK=", "===FP_VOL===", "===FP_SSH===", "===FP_END==="]);
      const mv = extractProbeSectionForMock(norm, "===FP_VOL===", ["===FP_SSH===", "===FP_END==="]);
      const mvOk = norm.includes("===FP_VOL_OK=0===") ? "0" : "1";
      return ["MO=win32", `MS=${b64(ms || "[]")}`, `MN=${b64(mn)}`, `MVOK=${mvOk}`, `MV=${b64(mv)}`];
    }
    const mtOk = norm.includes("===FP_MNT_OK=0===") ? "0" : "1";
    if (/^\s*linux\b/im.test(norm)) {
      const mt = extractProbeSectionForMock(norm, "===FP_MNT===", ["===FP_GIO===", "===FP_GVFS===", "===FP_SSH===", "===FP_END==="]);
      const mg = extractProbeSectionForMock(norm, "===FP_GIO===", ["===FP_GVFS===", "===FP_SSH===", "===FP_END==="]);
      const mv = extractProbeSectionForMock(norm, "===FP_GVFS===", ["===FP_SSH===", "===FP_END==="]);
      return ["MO=linux", `MTOK=${mtOk}`, `MT=${b64(mt)}`, `MG=${b64(mg)}`, `MV=${b64(mv)}`];
    }
    const mt = extractProbeSectionForMock(norm, "===FP_MNT===", ["===FP_GIO===", "===FP_GVFS===", "===FP_SSH===", "===FP_END==="]);
    return ["MO=darwin", `MTOK=${mtOk}`, `MT=${b64(mt)}`];
  }
  if (opts.command === "/bin/sh") {
    return ["MO=darwin", "MTOK=1", `MT=${b64("")}`];
  }
  return ["MO=win32", `MS=${b64("[]")}`, `MN=${b64("")}`, "MVOK=1", `MV=${b64("")}`];
}

function buildMockCanonicalVerifyLines(
  opts: { command?: string; args?: string[] },
  resolvePath: (p: string) => string | null = (p) => p,
  probeLines?: readonly string[],
): string[] {
  const req = extractVerifyPathsFromTerminalOpts(opts);
  if (!req) return ["===FP_PATH_MISSING==="];
  const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
  if (req.phase === "snapshot") {
    const snapParts = buildMockVerifySnapshotTokens(opts, probeLines);
    return [`===FP_VERIFY_SNAP_OK===${snapParts.join("|")}===FP_VERIFY_SNAP_END===`];
  }
  if (req.phase === "path") {
    const r = resolvePath(req.target);
    if (!r) return ["===FP_PATH_MISSING==="];
    return [`===FP_VERIFY_PATH_OK===R=${b64(r)}===FP_VERIFY_PATH_END===`];
  }
  if (req.isBatch) {
    const batchParts: string[] = [];
    for (const mp of req.extras) {
      const rmp = resolvePath(mp);
      if (rmp) batchParts.push(`E=${b64(mp)}:${b64(rmp)}`);
    }
    return [`===FP_VERIFY_BATCH_OK===${batchParts.join("|")}===FP_VERIFY_BATCH_END===`];
  }
  const rt = resolvePath(req.target);
  const rp = resolvePath(req.prefix);
  if (!rt || !rp) return ["===FP_PATH_MISSING==="];
  const rm = req.mountpoint ? resolvePath(req.mountpoint) : "";
  if (req.mountpoint && !rm) return ["===FP_PATH_MISSING==="];
  const parts = [`T=${b64(rt)}`, `P=${b64(rp)}`, `M=${b64(rm ?? "")}`, ...buildMockVerifySnapshotTokens(opts, probeLines)];
  for (const mp of req.extras) {
    const rmp = resolvePath(mp);
    if (rmp) parts.push(`E=${b64(mp)}:${b64(rmp)}`);
  }
  return [`===FP_VERIFY_OK===${parts.join("|")}===FP_VERIFY_END===`];
}

/**
 * Compiles and evaluates client modules in Node using esbuild CJS output (matching Paseo's compiler)
 * with a lightweight `react-native` (`Platform.OS = "web"`) shim so we test the EXACT client code
 * across Ubuntu, macOS, and Windows CI without Flow/RN native runtime dependencies.
 */
async function loadClientModules(
  options: {
    paseoClients?: Map<string, unknown>;
    withLocalStorage?: boolean;
    initialLocalStorage?: Record<string, string>;
    documentMock?: unknown;
    navigatorMock?: unknown;
    paseoDesktopMock?: unknown;
    platformOs?: string;
  } = {},
) {
  const [webBuild, transfersBuild, actionsBuild, editorBuild, localDesktopBuild, parsersBuild] = await Promise.all([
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
      entryPoints: ["client/transfers.ts"],
      bundle: true,
      write: false,
      format: "cjs",
      platform: "neutral",
      target: "es2020",
      mainFields: ["module", "main"],
      external: ["react", "react-native", "@getpaseo/plugin", "zod"],
    }),
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["client/actions.tsx"],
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
    }),
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["client/editor.tsx"],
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
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["shared/mount-parsers.ts"],
      bundle: true,
      write: false,
      format: "cjs",
      platform: "neutral",
      target: "es2020",
      mainFields: ["module", "main"],
      external: ["zod"],
    }),
  ]);

  const storageMap = new Map<string, string>(Object.entries(options.initialLocalStorage ?? {}));
  const sharedGlobal: Record<string, unknown> = {
    Uint8Array,
    Uint32Array,
    Int16Array,
    DataView,
    ArrayBuffer,
    Map,
    Set,
    Date,
    Promise,
    Error,
    URL,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    crypto: globalThis.crypto,
    ...(options.documentMock ? { document: options.documentMock } : {}),
    ...(options.navigatorMock ? { navigator: options.navigatorMock } : {}),
    ...(options.paseoDesktopMock ? { paseoDesktop: options.paseoDesktopMock } : {}),
    ...(options.withLocalStorage || options.initialLocalStorage
      ? {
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
        }
      : {}),
  };
  sharedGlobal.globalThis = sharedGlobal;

  const evalMod = (code: string, filename: string) => {
    const mod = { exports: {} as Record<string, unknown> };
    const req = (spec: string) => {
      if (spec === "react-native") {
        return { Platform: { OS: options.platformOs ?? "web" }, Pressable: () => null, Text: () => null, View: () => null };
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
          Fragment: () => null,
        };
      }
      if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") {
        return {
          defineRpc: (d: unknown) => d,
          defineSettings: (d: unknown) => d,
          defineTranslations: (d: unknown) => d,
          usePaseo: () => ({}),
          useRpc: () => async () => ({}),
          useTerminals: () => [],
          useTranslation: () => ({ t: (k: string) => k }),
          useToast: () => ({ show: () => {}, error: () => {} }),
          useHosts: () => [],
          getPaseoClient: (serverId: string) => {
            const client = options.paseoClients?.get(serverId);
            if (!client) throw new Error(`Unknown host: ${serverId}`);
            return client;
          },
          useSettings: () => ({ status: "loading" }),
          useTabState: (_tab: unknown, _schema: unknown, def: unknown) => [def, () => {}],
          useWorkspace: () => "",
          SettingsCard: () => null,
          SettingsRow: () => null,
          SettingsSection: () => null,
          SettingsSelect: () => null,
          SettingsSwitch: () => null,
          Icon: () => null,
          FlatList: () => null,
          Loading: () => null,
          Markdown: () => null,
          Modal: Object.assign(() => null, { Content: () => null }),
          ScrollView: () => null,
          TextInput: () => null,
        };
      }
      if (spec === "zod") {
        return zodMod;
      }
      throw new Error(`Unexpected require in client test: ${spec}`);
    };
    vm.runInNewContext(
      code,
      { ...sharedGlobal, module: mod, exports: mod.exports, require: req },
      { filename },
    );
    return mod.exports;
  };

  const web = evalMod(webBuild.outputFiles[0].text, "web.cjs") as typeof import("../../client/web");
  const transfers = evalMod(
    transfersBuild.outputFiles[0].text,
    "transfers.cjs",
  ) as typeof import("../../client/transfers");
  const actions = evalMod(
    actionsBuild.outputFiles[0].text,
    "actions.cjs",
  ) as typeof import("../../client/actions");
  const editor = evalMod(
    editorBuild.outputFiles[0].text,
    "editor.cjs",
  ) as typeof import("../../client/editor");
  const localDesktop = evalMod(
    localDesktopBuild.outputFiles[0].text,
    "local-desktop.cjs",
  ) as typeof import("../../client/local-desktop");
  const parsers = evalMod(
    parsersBuild.outputFiles[0].text,
    "mount-parsers.cjs",
  ) as typeof import("../../shared/mount-parsers");
  return { web, transfers, actions, editor, localDesktop, parsers, storageMap };
}

function makeFakeFile(name: string, content: string) {
  const bytes = new TextEncoder().encode(content);
  return {
    name,
    size: bytes.byteLength,
    slice(start = 0, end = bytes.byteLength) {
      const sub = bytes.slice(start, end);
      return {
        async arrayBuffer() {
          return sub.buffer.slice(sub.byteOffset, sub.byteOffset + sub.byteLength);
        },
      };
    },
  };
}

test("resolveCapturedDropItems drains >100 webkit entries and preserves sibling items on per-item handle errors", async () => {
  const { web } = await loadClientModules();

  // Simulate a directory containing 105 files delivered in batches of 50, 50, 5 (Chromium >100 edge case)
  const dirChildren = Array.from({ length: 105 }, (_, i) => {
    const file = makeFakeFile(`f-${String(i + 1).padStart(3, "0")}.txt`, `body-${i + 1}`);
    return {
      isFile: true,
      isDirectory: false,
      name: file.name,
      file: (ok: (f: unknown) => void) => ok(file),
    };
  });
  let cursor = 0;
  const bigDirEntry = {
    isFile: false,
    isDirectory: true,
    name: "big-folder",
    createReader: () => ({
      readEntries: (ok: (batch: unknown[]) => void) => {
        if (cursor >= dirChildren.length) return ok([]);
        const slice = dirChildren.slice(cursor, cursor + 50);
        cursor += 50;
        ok(slice);
      },
    }),
  };

  const siblingFlat = makeFakeFile("sibling.txt", "keep-me");
  const result = await web.resolveCapturedDropItems([
    // Item 1: modern handle rejects -> MUST fall back per-item to webkitEntry (all 105 files + dir)
    {
      handlePromise: Promise.reject(new Error("Handle denied")),
      webkitEntry: bigDirEntry as never,
      flatFile: null,
    },
    // Item 2: modern handle resolves null, no webkitEntry -> MUST fall back per-item to flatFile
    {
      handlePromise: Promise.resolve(null),
      webkitEntry: null,
      flatFile: siblingFlat,
    },
    // Item 3: completely unreadable -> MUST increment skippedCount without failing siblings
    {
      handlePromise: Promise.resolve(null),
      webkitEntry: null,
      flatFile: null,
    },
  ]);

  assert.equal(result.skippedCount, 1);
  // 1 directory + 105 nested files + 1 sibling file = 107 items
  assert.equal(result.items.length, 107);
  assert.ok(result.items.some((i) => i.kind === "directory" && i.relativeSegments.join("/") === "big-folder"));
  assert.ok(result.items.some((i) => i.kind === "file" && i.relativeSegments.join("/") === "big-folder/f-105.txt"));
  assert.ok(result.items.some((i) => i.kind === "file" && i.relativeSegments.join("/") === "sibling.txt"));
});

test("floating context menu clamps cleanly, zero-pairing desktop bridge auto-routes SSH hosts, and computeLineDiff tracks changes", async () => {
  const { web, editor } = await loadClientModules();

  // 1. Floating context menu position clamper keeps popover inside narrow & wide panels
  const nearBottomRight = web.clampFloatingMenuPosition({
    anchorX: 290,
    anchorY: 580,
    menuWidth: 248,
    menuHeight: 340,
    containerWidth: 320,
    containerHeight: 600,
  });
  assert.ok(nearBottomRight.left >= 6 && nearBottomRight.left + 248 <= 320);
  assert.ok(nearBottomRight.top >= 6 && nearBottomRight.top + 340 <= 600);

  const normalPos = web.clampFloatingMenuPosition({
    anchorX: 40,
    anchorY: 60,
    menuWidth: 248,
    menuHeight: 300,
    containerWidth: 800,
    containerHeight: 700,
  });
  assert.equal(normalPos.left, 40);
  assert.equal(normalPos.top, 60);

  // 2. Zero-pairing Desktop RPC Bridge auto-matches local GUI host listing the SSH host!
  const unregLocal = web.registerDesktopHostBridge({
    key: "test-local-gui",
    hostId: "srv_local_L",
    label: "MacBook",
    cachedInfo: {
      capabilities: {
        hostInstanceId: "a".repeat(64),
        os: "darwin",
        pathFlavor: "posix",
        hostname: "macbook.local",
        homePath: "/Users/alice",
        allowWiderRootGrants: true,
        supportsNativeDesktopOpen: true,
        desktopOpenUnavailableReason: null,
        availableTerminals: ["Terminal"],
        fileManagerLabel: "finder",
      },
      selfServerId: "srv_local_L",
      connectedHosts: [
        {
          serverId: "srv_remote_R",
          label: "Build Box",
          targetDescription: "ssh://alice@build.example.com:2222 (daemon port 6767)",
        },
      ],
    },
    refreshInfo: async () => null,
    executeDesktop: async () => ({
      status: "launched",
      effectiveAction: "reveal",
      targetLabel: "Finder",
      resolvedLocalPath: "/Volumes/build/app.ts",
      detail: "/Volumes/build/app.ts",
      reason: null,
      candidates: [],
    }),
    discoverMounts: async () => ({
      mounts: [],
      scannedAt: new Date().toISOString(),
      capabilities: {
        hostInstanceId: "a".repeat(64),
        os: "darwin",
        pathFlavor: "posix",
        hostname: "macbook.local",
        homePath: "/Users/alice",
        allowWiderRootGrants: true,
        supportsNativeDesktopOpen: true,
        desktopOpenUnavailableReason: null,
        availableTerminals: ["Terminal"],
        fileManagerLabel: "finder",
      },
    }),
    listMappings: async () => ({ revision: "rev-0", mappings: [] }),
    saveMapping: async () => ({ status: "saved", revision: "rev-1", mappings: [] }),
    removeMapping: async () => ({ status: "saved", revision: "rev-2", mappings: [] }),
  });

  try {
    const forRemote = await web.findBestDesktopBridge("srv_remote_R");
    assert.ok(forRemote);
    assert.equal(forRemote.isLocalSelf, false);
    assert.equal(forRemote.bridge.hostId, "srv_local_L");
    assert.equal(forRemote.sshTargetHint, "ssh://alice@build.example.com:2222 (daemon port 6767)");

    const forLocal = await web.findBestDesktopBridge("srv_local_L");
    assert.ok(forLocal);
    assert.equal(forLocal.isLocalSelf, true);
    assert.equal(forLocal.bridge.hostId, "srv_local_L");
  } finally {
    unregLocal();
  }

  // 3. Direct side-editor unified line diff computes accurate context, removals, and additions
  const diff = editor.computeLineDiff("line1\nold2\nline3", "line1\nnew2a\nnew2b\nline3");
  assert.deepEqual(
    JSON.parse(JSON.stringify(diff.map((d) => [d.kind, d.text]))),
    [
      ["context", "line1"],
      ["del", "old2"],
      ["add", "new2a"],
      ["add", "new2b"],
      ["context", "line3"],
    ],
  );
});

test("TransferQueue blocks colliding subtrees without flattening, unblocks unrelated files on conflict, and reconciles ambiguous commits", async () => {
  const { transfers } = await loadClientModules();
  const queue = new transfers.TransferQueue();
  queue.setMaxConcurrent(1);

  const capA = "a".repeat(64);
  const capRoot = "0".repeat(64);
  const uploadedParents: Array<{ parent: string; name: string }> = [];
  const committedOps = new Map<string, { op: string; status: "committed"; committedAt: string }>();

  const mockRpc: TransferRpcBindings = {
    wireEcho: async (b) => b,
    entryCreate: async ({ name }) => {
      if (name === "blocked-dir") {
        // Collides with an existing regular file!
        return {
          op: randomUUID(),
          status: "conflict",
          conflict: {
            code: "exists",
            message: "File blocked-dir already exists",
            existingEntry: {
              id: "1".repeat(64),
              name: "blocked-dir",
              kind: "file",
              revision: "1:1:1",
              size: 10,
              modifiedAt: new Date().toISOString(),
              permissions: "0644",
              hidden: false,
              readable: true,
              writable: true,
              displayPath: "/ws/blocked-dir",
            },
          },
          committedAt: new Date().toISOString(),
        };
      }
      return {
        op: randomUUID(),
        status: "committed",
        entry: {
          id: capA,
          name,
          kind: "directory",
          revision: "1:1:1",
          size: 0,
          modifiedAt: new Date().toISOString(),
          permissions: "0755",
          hidden: false,
          readable: true,
          writable: true,
          displayPath: `/ws/${name}`,
        },
        committedAt: new Date().toISOString(),
      };
    },
    uploadBegin: async ({ parent, name, policy, op }) => {
      uploadedParents.push({ parent, name });
      if (name === "collide-ro.txt" && policy === "fail") {
        return {
          status: "conflict",
          conflict: {
            code: "exists",
            message: "Read-only file exists",
            existingEntry: {
              id: "2".repeat(64),
              name: "collide-ro.txt",
              kind: "file",
              revision: "2:2:2",
              size: 4,
              modifiedAt: new Date().toISOString(),
              permissions: "0444",
              hidden: false,
              readable: true,
              writable: false,
              displayPath: "/ws/collide-ro.txt",
            },
          },
        };
      }
      const transfer = createHash("sha256").update(op).digest("hex");
      return { status: "ready", transfer, nextOffset: 0 };
    },
    uploadPut: async (frame) => {
      const dataLen = frame.byteLength - 41;
      return { nextOffset: dataLen };
    },
    uploadPut64: async () => ({ nextOffset: 0 }),
    uploadFinish: async ({ op }) => {
      // Simulate server committing BEFORE transport drops!
      committedOps.set(op, { op, status: "committed", committedAt: new Date().toISOString() });
      throw new Error("Simulated transport disconnect after server commit");
    },
    transferStatus: async ({ transfer }) => ({
      transfer,
      direction: "upload",
      phase: "committed",
      acknowledgedOffset: 5,
      totalSize: 5,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    }),
    transferAbort: async () => {
      throw new Error("transferAbort MUST NOT be called after op.status reconciliation confirms commit");
    },
    downloadPrepare: async () => ({ jobId: "9".repeat(64) }),
    downloadRead: async () => new Uint8Array(0),
    downloadRead64: async () => ({ data: "", bytesRead: 0, eof: true }),
    downloadClose: async () => ({ closed: true }),
    jobStatus: async () => ({
      jobId: "9".repeat(64),
      kind: "tar",
      status: "running",
      scannedCount: 0,
      processedCount: 0,
      totalCount: null,
      truncated: false,
    }),
    jobCancel: async () => ({
      jobId: "9".repeat(64),
      kind: "tar",
      status: "cancelled",
      scannedCount: 0,
      processedCount: 0,
      totalCount: null,
      truncated: false,
    }),
    opStatus: async ({ op }) => {
      const rec = committedOps.get(op);
      return rec ? { found: true, receipt: rec } : { found: false };
    },
  };

  await queue.enqueueDroppedItems({
    rpc: mockRpc,
    session: "3".repeat(64),
    targetDirCap: capRoot,
    targetDisplayPath: "/ws",
    dropped: [
      { kind: "directory", relativeSegments: ["empty-dir"] },
      { kind: "directory", relativeSegments: ["blocked-dir"] },
      { kind: "file", relativeSegments: ["blocked-dir", "never-flatten.txt"], file: makeFakeFile("never-flatten.txt", "no") },
      { kind: "file", relativeSegments: ["collide-ro.txt"], file: makeFakeFile("collide-ro.txt", "hello") },
      { kind: "file", relativeSegments: ["reconciled.txt"], file: makeFakeFile("reconciled.txt", "hello") },
    ],
  });

  // Wait for async queue pump to settle
  for (let i = 0; i < 40; i += 1) {
    const snap = queue.getSnapshot();
    const rec = snap.find((it) => it.name === "reconciled.txt");
    const col = snap.find((it) => it.name === "collide-ro.txt");
    if (rec?.phase === "committed" && col?.phase === "conflict") break;
    await new Promise((r) => setTimeout(r, 15));
  }

  const snap = queue.getSnapshot();
  // 1. Blocked subtree child MUST fail and NEVER upload into capRoot!
  assert.equal(uploadedParents.some((u) => u.name === "never-flatten.txt"), false);
  assert.equal(snap.find((it) => it.name === "never-flatten.txt")?.phase, "failed");
  assert.equal(snap.find((it) => it.name === "empty-dir")?.phase, "committed");

  // 2. Even with maxConcurrent=1, conflicted file released its worker slot so `reconciled.txt` ran & reconciled!
  const reconciled = snap.find((it) => it.name === "reconciled.txt");
  assert.equal(reconciled?.phase, "committed");

  // 3. Read-only conflict MUST set canReplace: false, and skipping marks phase "skipped" (not "committed")!
  const conflicted = snap.find((it) => it.name === "collide-ro.txt");
  assert.equal(conflicted?.phase, "conflict");
  assert.equal(conflicted?.conflict?.canReplace, false);
  conflicted?.conflict?.resolve("skip");
  assert.equal(queue.getSnapshot().find((it) => it.name === "collide-ro.txt")?.phase, "skipped");

  // 4. Download with cancelled or unsupported pre-acquired saveTarget makes ZERO RPCs!
  let prepareCalled = false;
  const dlRpc: TransferRpcBindings = {
    ...mockRpc,
    downloadPrepare: async () => {
      prepareCalled = true;
      return { jobId: "9".repeat(64) };
    },
  };
  const fakeEntry: FileEntry = {
    id: "5".repeat(64),
    name: "big.bin",
    kind: "file",
    revision: "1:1:1",
    size: 100,
    modifiedAt: new Date().toISOString(),
    permissions: "0644",
    hidden: false,
    readable: true,
    writable: true,
    displayPath: "/ws/big.bin",
  };
  const cancelRes = await queue.downloadEntry({
    rpc: dlRpc,
    session: "3".repeat(64),
    entry: fakeEntry,
    format: "file",
    saveTarget: { status: "cancelled" },
  });
  assert.equal(cancelRes.ok, false);
  assert.equal(prepareCalled, false);

  // 5. Active download can be cancelled during preparation and triggers jobCancel cleanly!
  let prepareStarted = false;
  let jobCancelCalled = false;
  const cancellableDlRpc: TransferRpcBindings = {
    ...mockRpc,
    downloadPrepare: async () => {
      prepareStarted = true;
      return { jobId: "9".repeat(64) };
    },
    jobCancel: async () => {
      jobCancelCalled = true;
      return {
        jobId: "9".repeat(64),
        kind: "tar",
        status: "cancelled",
        scannedCount: 0,
        processedCount: 0,
        totalCount: null,
        truncated: false,
      };
    },
  };
  const dlPromise = queue.downloadEntry({
    rpc: cancellableDlRpc,
    session: "3".repeat(64),
    entry: fakeEntry,
    format: "tar",
    saveTarget: { status: "blob_fallback" },
  });
  for (let i = 0; i < 40; i += 1) {
    const dlItem = queue.getSnapshot().find((it) => it.direction === "download");
    if (dlItem && prepareStarted) {
      queue.cancel(dlItem.id);
      break;
    }
    await new Promise((r) => setTimeout(r, 10));
  }
  const cancelledDl = await dlPromise;
  assert.equal(cancelledDl.ok, false);
  assert.equal(cancelledDl.reason, "cancelled");
  assert.equal(jobCancelCalled, true);

  let notifiedAfterDispose = false;
  queue.subscribe(() => {
    notifiedAfterDispose = true;
  });
  queue.dispose();
  queue.clearCompleted();
  assert.equal(notifiedAfterDispose, false);
});

test("Round 2 client fixes: bubbling row-to-folder drop captures hovered target, transactional drop prevents duplicates, memory-only credentials scrub legacy storage, and boundary conflicts disable keepBoth", async () => {
  const { web, transfers } = await loadClientModules();

  // 1. Bubbling row -> container drop preserves hovered folder target!
  const listeners = (el: Record<string, Array<(ev: unknown) => void>>) => ({
    addEventListener(type: string, fn: (ev: unknown) => void) {
      (el[type] ??= []).push(fn);
    },
    removeEventListener(type: string, fn: (ev: unknown) => void) {
      el[type] = (el[type] ?? []).filter((f) => f !== fn);
    },
  });
  const containerMap: Record<string, Array<(ev: unknown) => void>> = {};
  const rowMap: Record<string, Array<(ev: unknown) => void>> = {};
  const containerNode = listeners(containerMap);
  const rowNode = listeners(rowMap);

  let hoveredTarget: { id: string; displayPath: string } | null = null;
  let capturedDropTarget: { id: string; displayPath: string } | null | undefined;
  let dropResolve!: () => void;
  const droppedPromise = new Promise<void>((r) => {
    dropResolve = r;
  });

  const detachContainer = web.attachDropAndPasteTarget<{ id: string; displayPath: string }>(containerNode, {
    getDropTarget: () => hoveredTarget,
    onDragActiveChange: (active) => {
      if (!active) hoveredTarget = null;
    },
    onDropItems: (res) => {
      capturedDropTarget = res.target;
      dropResolve();
    },
  });
  const detachRow = web.attachRowWebHandlers(rowNode, {
    onContextMenu: () => {},
    onDragHoverChange: (hovered) => {
      hoveredTarget = hovered ? { id: "dir-sub", displayPath: "/ws/sub" } : null;
    },
  });

  const droppedFile = makeFakeFile("hello.txt", "abc");
  const fakeEvent = {
    preventDefault() {},
    stopPropagation() {},
    dataTransfer: {
      types: ["Files"],
      files: [droppedFile],
      items: [{ kind: "file", getAsFile: () => droppedFile }],
    },
  };
  // Hover row, then dispatch bubbling drop (row listeners fire before container listeners!)
  for (const fn of rowMap.dragover ?? []) fn(fakeEvent);
  assert.deepEqual(hoveredTarget, { id: "dir-sub", displayPath: "/ws/sub" });
  for (const fn of rowMap.drop ?? []) fn(fakeEvent);
  for (const fn of containerMap.drop ?? []) fn(fakeEvent);
  await droppedPromise;
  assert.deepEqual(capturedDropTarget, { id: "dir-sub", displayPath: "/ws/sub" });
  detachRow();
  detachContainer();

  // 2. Transactional drop walk: failing handle mid-directory falls back to webkitEntry WITHOUT duplicating descendants,
  //    and invalid descendant names increment skippedCount!
  const goodFile = makeFakeFile("a.txt", "1");
  const halfFailingHandle = {
    kind: "directory" as const,
    name: "pkg",
    async *values() {
      yield { kind: "file" as const, name: "a.txt", getFile: async () => goodFile };
      throw new Error("Simulated handle read failure midway");
    },
  };
  const fallbackWebkitDir = {
    isFile: false,
    isDirectory: true,
    name: "pkg",
    createReader: () => {
      let done = false;
      return {
        readEntries: (ok: (batch: unknown[]) => void) => {
          if (done) return ok([]);
          done = true;
          ok([
            { isFile: true, isDirectory: false, name: "a.txt", file: (fOk: (f: unknown) => void) => fOk(goodFile) },
            { isFile: true, isDirectory: false, name: "../bad", file: (fOk: (f: unknown) => void) => fOk(goodFile) },
          ]);
        },
      };
    },
  };
  const txRes = await web.resolveCapturedDropItems([
    {
      handlePromise: Promise.resolve(halfFailingHandle as never),
      webkitEntry: fallbackWebkitDir as never,
      flatFile: null,
    },
  ]);
  assert.equal(txRes.items.length, 2, "Must have exactly 1 dir + 1 file with ZERO duplicates from partial handle walk");
  assert.equal(txRes.skippedCount, 1, "Invalid descendant name '../bad' must increment skippedCount");

  // 3. TransferQueue sets `canKeepBoth: false` for boundary_denied conflicts!
  const q2 = new transfers.TransferQueue();
  const deniedRpc: TransferRpcBindings = {
    wireEcho: async (b) => b,
    entryCreate: async () => ({ op: randomUUID(), status: "committed", committedAt: new Date().toISOString() }),
    uploadBegin: async () => ({
      status: "conflict",
      conflict: { code: "boundary_denied", message: "Destination is read-only" },
    }),
    uploadPut: async () => ({ nextOffset: 0 }),
    uploadPut64: async () => ({ nextOffset: 0 }),
    uploadFinish: async () => ({ op: randomUUID(), status: "committed", committedAt: new Date().toISOString() }),
    transferStatus: async () => ({
      transfer: "a".repeat(64),
      direction: "upload",
      phase: "conflict",
      acknowledgedOffset: 0,
      totalSize: 3,
      expiresAt: new Date().toISOString(),
    }),
    transferAbort: async () => ({
      transfer: "a".repeat(64),
      direction: "upload",
      phase: "aborted",
      acknowledgedOffset: 0,
      totalSize: 3,
      expiresAt: new Date().toISOString(),
    }),
    downloadPrepare: async () => ({ jobId: "9".repeat(64) }),
    downloadRead: async () => new Uint8Array(0),
    downloadRead64: async () => ({ data: "", bytesRead: 0, eof: true }),
    downloadClose: async () => ({ closed: true }),
    jobStatus: async () => ({
      jobId: "9".repeat(64),
      kind: "tar",
      status: "completed",
      scannedCount: 0,
      processedCount: 0,
      totalCount: null,
      truncated: false,
    }),
    jobCancel: async () => ({
      jobId: "9".repeat(64),
      kind: "tar",
      status: "cancelled",
      scannedCount: 0,
      processedCount: 0,
      totalCount: null,
      truncated: false,
    }),
    opStatus: async () => ({ found: false }),
  };
  await q2.enqueueDroppedItems({
    rpc: deniedRpc,
    session: "3".repeat(64),
    targetDirCap: "0".repeat(64),
    targetDisplayPath: "/ro",
    dropped: [{ kind: "file", relativeSegments: ["ro.txt"], file: makeFakeFile("ro.txt", "abc") }],
  });
  for (let i = 0; i < 30; i += 1) {
    if (q2.getSnapshot()[0]?.phase === "conflict") break;
    await new Promise((r) => setTimeout(r, 15));
  }
  const roConflict = q2.getSnapshot()[0]?.conflict;
  assert.ok(roConflict);
  assert.equal(roConflict.canKeepBoth, false);
  assert.equal(roConflict.canReplace, false);
  // Attempting disallowed replace sets localized errorCode instead of hardcoded English!
  roConflict.resolve("replace");
  assert.equal(q2.getSnapshot()[0]?.errorCode, "replaceDenied");
  assert.equal(q2.getSnapshot()[0]?.error, undefined);
  q2.dispose();

  // 5. Round 3: committing phase polling after uploadFinish timeout/indeterminate + abort race honoring committed + replayed committed beginUpload!
  const q3 = new transfers.TransferQueue();
  let statusPolls = 0;
  let abortCalledForCommit = false;
  const committingRpc: TransferRpcBindings = {
    ...deniedRpc,
    uploadBegin: async ({ name }) => {
      if (name === "replayed.txt") {
        return {
          status: "skipped",
          receipt: { op: randomUUID(), status: "committed", committedAt: new Date().toISOString() },
        };
      }
      return { status: "ready", transfer: "c".repeat(64), nextOffset: 0 };
    },
    uploadPut: async (frame) => ({ nextOffset: frame.byteLength - 41 }),
    uploadFinish: async ({ op }) => ({
      op,
      status: "indeterminate",
      message: "Still committing",
      committedAt: new Date().toISOString(),
    }),
    transferStatus: async ({ transfer }) => {
      statusPolls += 1;
      if (statusPolls === 1) {
        return {
          transfer,
          direction: "upload",
          phase: "committing",
          acknowledgedOffset: 4,
          totalSize: 4,
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        };
      }
      return {
        transfer,
        direction: "upload",
        phase: "committed",
        acknowledgedOffset: 4,
        totalSize: 4,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        finalReceipt: { op: randomUUID(), status: "committed", committedAt: new Date().toISOString() },
      };
    },
    transferAbort: async ({ transfer }) => {
      abortCalledForCommit = true;
      return {
        transfer,
        direction: "upload",
        phase: "committed",
        acknowledgedOffset: 4,
        totalSize: 4,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      };
    },
  };
  await q3.enqueueDroppedItems({
    rpc: committingRpc,
    session: "3".repeat(64),
    targetDirCap: "0".repeat(64),
    targetDisplayPath: "/ws",
    dropped: [
      { kind: "file", relativeSegments: ["replayed.txt"], file: makeFakeFile("replayed.txt", "done") },
      { kind: "file", relativeSegments: ["slow-mount.txt"], file: makeFakeFile("slow-mount.txt", "slow") },
    ],
  });
  for (let i = 0; i < 60; i += 1) {
    const snap3 = q3.getSnapshot();
    if (snap3.every((it) => it.phase === "committed")) break;
    await new Promise((r) => setTimeout(r, 25));
  }
  const snap3 = q3.getSnapshot();
  assert.equal(snap3.find((i) => i.name === "replayed.txt")?.phase, "committed");
  assert.equal(snap3.find((i) => i.name === "slow-mount.txt")?.phase, "committed");
  assert.ok(statusPolls >= 2, "Expected TransferQueue to poll committing phase until committed");
  assert.equal(abortCalledForCommit, false, "Must not abort while server is committing");
  q3.dispose();
});

test("Round 4 client resilience: transient commit disconnect reconciles with backoff without abort, failed terminal creation drains queued requests, and partial-outcome formatter shows affected names", async () => {
  const { transfers, actions } = await loadClientModules();

  // 1. MEDIUM #16: Transient disconnect during uploadFinish + first 2 transferStatus polls MUST NOT abort or fail!
  const q = new transfers.TransferQueue({ pollBaseMs: 5, pollMaxMs: 15 });
  let statusCalls = 0;
  let abortCalls = 0;
  const flakyCommitRpc: TransferRpcBindings = {
    wireEcho: async (b) => b,
    entryCreate: async ({ op }) => ({ op, status: "committed", committedAt: new Date().toISOString() }),
    uploadBegin: async () => ({ status: "ready", transfer: "d".repeat(64), nextOffset: 0 }),
    uploadPut: async (frame) => ({ nextOffset: frame.byteLength - 41 }),
    uploadPut64: async () => ({ nextOffset: 0 }),
    uploadFinish: async () => {
      throw new Error("Transient RPC timeout during commit");
    },
    transferStatus: async ({ transfer }) => {
      statusCalls += 1;
      if (statusCalls <= 2) {
        throw new Error("Temporary network disconnect");
      }
      return {
        transfer,
        direction: "upload",
        phase: "committed",
        acknowledgedOffset: 5,
        totalSize: 5,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        finalReceipt: { op: randomUUID(), status: "committed", committedAt: new Date().toISOString() },
      };
    },
    transferAbort: async ({ transfer }) => {
      abortCalls += 1;
      return {
        transfer,
        direction: "upload",
        phase: "aborted",
        acknowledgedOffset: 0,
        totalSize: 5,
        expiresAt: new Date().toISOString(),
      };
    },
    downloadPrepare: async () => ({ jobId: "0".repeat(64) }),
    downloadRead: async () => new Uint8Array(),
    downloadRead64: async () => ({ data: "", bytesRead: 0, eof: true }),
    downloadClose: async () => ({ closed: true }),
    jobStatus: async ({ jobId }) => ({
      jobId,
      kind: "tar",
      status: "completed",
      scannedCount: 0,
      processedCount: 0,
      totalCount: 0,
      truncated: false,
    }),
    jobCancel: async ({ jobId }) => ({
      jobId,
      kind: "tar",
      status: "cancelled",
      scannedCount: 0,
      processedCount: 0,
      totalCount: 0,
      truncated: false,
    }),
    opStatus: async () => ({ found: false }),
  };

  await q.enqueueDroppedItems({
    rpc: flakyCommitRpc,
    session: "4".repeat(64),
    targetDirCap: "0".repeat(64),
    targetDisplayPath: "/ws",
    dropped: [{ kind: "file", relativeSegments: ["flaky.txt"], file: makeFakeFile("flaky.txt", "hello") }],
  });
  for (let i = 0; i < 60; i += 1) {
    if (q.getSnapshot()[0]?.phase === "committed") break;
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(q.getSnapshot()[0]?.phase, "committed");
  assert.ok(statusCalls >= 3, "Must retry transferStatus across transient disconnects");
  assert.equal(abortCalls, 0, "Must NEVER send transferAbort on transient commit disconnect");
  q.dispose();

  // 2. MEDIUM #23: Failed terminal creation rejects ONLY that caller and continues draining queued requests!
  const createdCwds: string[] = [];
  const focusedIds: string[] = [];
  const termQueue = actions.createTerminalLaunchQueue(
    async (cwd: string) => {
      createdCwds.push(cwd);
      await new Promise((r) => setTimeout(r, 10));
      if (cwd === "/bad") throw new Error("spawn failed");
      return { id: `term:${cwd}` };
    },
    (handle) => {
      focusedIds.push(handle.id);
    },
  );
  const p1 = termQueue.enqueue("/bad");
  const p2 = termQueue.enqueue("/good-1");
  const p3 = termQueue.enqueue("/good-2");
  await assert.rejects(() => p1, /spawn failed/);
  const h2 = await p2;
  const h3 = await p3;
  assert.equal(h2.id, "term:/good-1");
  assert.equal(h3.id, "term:/good-2");
  assert.deepEqual(createdCwds, ["/bad", "/good-1", "/good-2"]);
  assert.deepEqual(focusedIds, ["term:/good-2"], "Only the newest queued terminal request should receive focus");

  // 3. MEDIUM #24: formatConflictForDisplay renders localized summary AND affected entry details!
  const formatted = actions.formatConflictForDisplay(
    {
      code: "partial_cleanup",
      message: "raw",
      affectedNames: ["keep-a.txt", "keep-b.txt"],
      affectedCount: 4,
    },
    (key, params) => {
      if (key === "conflict.partial_cleanup") return "Partial cleanup";
      if (key === "conflict.withDetails") return `${params?.summary} (${params?.details})`;
      return key;
    },
    "Fallback",
  );
  assert.equal(formatted, "Partial cleanup (keep-a.txt, keep-b.txt (+2))");

  // 4. Round 5 LOW #27: 6 affected names with affectedCount: 6 displays 3 names AND (+3) hidden!
  const formattedSix = actions.formatConflictForDisplay(
    {
      code: "skipped_entry",
      message: "raw",
      affectedNames: ["a", "b", "c", "d", "e", "f"],
      affectedCount: 6,
    },
    (key, params) => {
      if (key === "conflict.skipped_entry") return "Skipped";
      if (key === "conflict.withDetails") return `${params?.summary} (${params?.details})`;
      return key;
    },
    "Fallback",
  );
  assert.equal(formattedSix, "Skipped (a, b, c (+3))");
});

test("Round 5 client (#24): lost upload.finish retried when lease is transferring, and unknown post-restart outcome releases queue slot", async () => {
  const { transfers } = await loadClientModules();

  // 1. MEDIUM #24a: Lost upload.finish request (transfer.status returns `transferring` with all bytes acked) -> retries upload.finish and commits!
  const qLostFinish = new transfers.TransferQueue({ pollBaseMs: 5, pollMaxMs: 20 });
  let finishAttempts = 0;
  let lostAbortCalls = 0;
  const lostFinishRpc: TransferRpcBindings = {
    wireEcho: async (b) => b,
    entryCreate: async ({ op }) => ({ op, status: "committed", committedAt: new Date().toISOString() }),
    uploadBegin: async () => ({ status: "ready", transfer: "1".repeat(64), nextOffset: 0 }),
    uploadPut: async (frame) => ({ nextOffset: frame.byteLength - 41 }),
    uploadPut64: async () => ({ nextOffset: 0 }),
    uploadFinish: async ({ op }) => {
      finishAttempts += 1;
      if (finishAttempts === 1) throw new Error("Request dropped before reaching host");
      return { op, status: "committed", committedAt: new Date().toISOString() };
    },
    transferStatus: async ({ transfer }) => ({
      transfer,
      direction: "upload",
      phase: "transferring",
      acknowledgedOffset: 5,
      totalSize: 5,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    }),
    transferAbort: async ({ transfer }) => {
      lostAbortCalls += 1;
      return {
        transfer,
        direction: "upload",
        phase: "aborted",
        acknowledgedOffset: 0,
        totalSize: 5,
        expiresAt: new Date().toISOString(),
      };
    },
    downloadPrepare: async () => ({ jobId: "0".repeat(64) }),
    downloadRead: async () => new Uint8Array(),
    downloadRead64: async () => ({ data: "", bytesRead: 0, eof: true }),
    downloadClose: async () => ({ closed: true }),
    jobStatus: async ({ jobId }) => ({
      jobId,
      kind: "tar",
      status: "completed",
      scannedCount: 0,
      processedCount: 0,
      totalCount: 0,
      truncated: false,
    }),
    jobCancel: async ({ jobId }) => ({
      jobId,
      kind: "tar",
      status: "cancelled",
      scannedCount: 0,
      processedCount: 0,
      totalCount: 0,
      truncated: false,
    }),
    opStatus: async () => ({ found: false }),
  };

  await qLostFinish.enqueueDroppedItems({
    rpc: lostFinishRpc,
    session: "4".repeat(64),
    targetDirCap: "0".repeat(64),
    targetDisplayPath: "/ws",
    dropped: [{ kind: "file", relativeSegments: ["retry-finish.txt"], file: makeFakeFile("retry-finish.txt", "hello") }],
  });
  for (let i = 0; i < 60; i += 1) {
    if (qLostFinish.getSnapshot()[0]?.phase === "committed") break;
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(qLostFinish.getSnapshot()[0]?.phase, "committed");
  assert.equal(finishAttempts, 2, "Must retry upload.finish when host reports transferring with full bytes acknowledged");
  assert.equal(lostAbortCalls, 0);
  qLostFinish.dispose();

  // 3. MEDIUM #24b: Unknown lease + invalid session after daemon restart settles to `"indeterminate"` and RELEASES queue slot so next upload proceeds!
  const qSlotRelease = new transfers.TransferQueue({ pollBaseMs: 5, pollMaxMs: 10, maxUnknownPolls: 2 });
  qSlotRelease.setMaxConcurrent(1);
  let nextTransferIdx = 0;
  const slotRpc: TransferRpcBindings = {
    ...lostFinishRpc,
    uploadBegin: async () => {
      nextTransferIdx += 1;
      return { status: "ready", transfer: String(nextTransferIdx).repeat(64), nextOffset: 0 };
    },
    uploadFinish: async ({ transfer, op }) => {
      if (transfer === "1".repeat(64)) throw new Error("Daemon restarted mid-commit");
      return { op, status: "committed", committedAt: new Date().toISOString() };
    },
    transferStatus: async () => {
      throw new Error("Transfer not found");
    },
    opStatus: async () => {
      throw new Error("Invalid session");
    },
  };

  await qSlotRelease.enqueueDroppedItems({
    rpc: slotRpc,
    session: "5".repeat(64),
    targetDirCap: "0".repeat(64),
    targetDisplayPath: "/ws",
    dropped: [
      { kind: "file", relativeSegments: ["first-unknown.txt"], file: makeFakeFile("first-unknown.txt", "alpha") },
      { kind: "file", relativeSegments: ["second-queued.txt"], file: makeFakeFile("second-queued.txt", "bravo") },
    ],
  });
  for (let i = 0; i < 80; i += 1) {
    const snap = qSlotRelease.getSnapshot();
    const first = snap.find((it) => it.name === "first-unknown.txt");
    const second = snap.find((it) => it.name === "second-queued.txt");
    if (first?.phase === "indeterminate" && second?.phase === "committed") break;
    await new Promise((r) => setTimeout(r, 15));
  }
  const finalSnap = qSlotRelease.getSnapshot();
  assert.equal(finalSnap.find((it) => it.name === "first-unknown.txt")?.phase, "indeterminate");
  assert.equal(finalSnap.find((it) => it.name === "second-queued.txt")?.phase, "committed");
  qSlotRelease.dispose();
});

test("shared pure SHA-256 matches node:crypto and zero-install local desktop bridge reveals SSH files on macOS & Windows without local plugin", async () => {
  const macTerminalCalls: Array<{ command?: string; args?: string[]; cwd?: string }> = [];
  let macProbeKills = 0;
  const winTerminalCalls: Array<{ command?: string; args?: string[]; cwd?: string }> = [];
  let winProbeKills = 0;

  const mockClients = new Map<string, unknown>([
    [
      "srv_local_mac",
      {
        hosts: {
          list: async () => ({
            self: { serverId: "srv_local_mac", label: "MacBook Pro" },
            hosts: [
              {
                serverId: "srv_ssh_linux",
                label: "Ubuntu Dev",
                targetDescription: "ssh://alice@192.168.1.50:2222 (daemon port 6767)",
              },
            ],
          }),
        },
        workspaces: {
          list: async () => ({
            entries: [
              {
                id: "wks_bridge_mac",
                name: "FilePort Desktop Bridge",
                title: "FilePort Desktop Bridge",
                workspaceDirectory: "/tmp",
              },
            ],
          }),
          create: async () => ({ id: "wks_bridge_mac", directory: "/tmp" }),
        },
        terminals: {
          create: async (opts: { command?: string; args?: string[]; cwd?: string; name?: string }) => {
            macTerminalCalls.push(opts);
            const isProbe = opts.name === "FilePort Probe";
            const isVerify = opts.name === "FilePort Verify";
            const macProbeLines = [
              "Darwin",
              "HOME=/Users/alice",
              "GUI=1",
              "===FP_MNT_OK=1===",
              "===FP_MNT===",
              "alice@devbox: on /Volumes/devbox (macfuse, nodev, nosuid)",
              "===FP_GIO===",
              "===FP_GVFS===",
              "===FP_SSH===",
              "Host devbox",
              "  HostName 192.168.1.50",
              "  User alice",
              "  Port 2222",
              "===FP_END===",
            ];
            return {
              id: `term-mac-${macTerminalCalls.length}`,
              capture: async () => ({
                lines: isProbe
                  ? macProbeLines
                  : isVerify
                    ? buildMockCanonicalVerifyLines(opts, (p) => p, macProbeLines)
                    : isMockVerifiedLaunchTerminal(opts)
                      ? ["===FP_LAUNCH_OK==="]
                      : [],
                totalLines: 14,
              }),
              kill: async () => {
                if (isProbe) macProbeKills += 1;
              },
            };
          },
        },
      },
    ],
    [
      "srv_local_win",
      {
        hosts: {
          list: async () => ({
            self: { serverId: "srv_local_win", label: "Windows Desktop" },
            hosts: [
              {
                serverId: "srv_ssh_win_target",
                label: "Prod Linux",
                targetDescription: "ssh://bob@10.0.0.8:22 (daemon port 6767)",
              },
            ],
          }),
        },
        workspaces: {
          list: async () => ({
            entries: [
              {
                id: "wks_existing_win",
                name: "Main Project",
                workspaceDirectory: "C:\\Users\\bob\\code",
              },
            ],
          }),
          create: async () => ({ id: "wks_bridge_win", directory: "C:\\Windows" }),
        },
        terminals: {
          create: async (opts: { command?: string; args?: string[]; cwd?: string; name?: string }) => {
            winTerminalCalls.push(opts);
            const isProbe = opts.command?.toLowerCase().endsWith("powershell.exe") && opts.args?.includes("-Command");
            const isVerify = opts.name === "FilePort Verify";
            const winProbeLines = [
              "WIN32",
              "HOME=C:\\Users\\bob",
              "GUI=1",
              "===FP_SMB===",
              JSON.stringify([
                { LocalPath: "Z:", RemotePath: "\\\\sshfs.r\\bob@10.0.0.8\\srv\\repo", Status: "OK" },
              ]),
              "===FP_NET===",
              "===FP_VOL_OK=1===",
              "===FP_VOL===",
              "===FP_SSH===",
              "===FP_END===",
            ];
            if (!isProbe && !isVerify) {
              return makeMockVerifiedLaunchHandle(opts, `term-win-${winTerminalCalls.length}`);
            }
            return {
              id: `term-win-${winTerminalCalls.length}`,
              capture: async () => ({
                lines: isProbe
                  ? winProbeLines
                  : buildMockCanonicalVerifyLines(opts, (p) => p, winProbeLines),
                totalLines: 11,
              }),
              kill: async () => {
                if (isProbe) winProbeKills += 1;
              },
            };
          },
        },
      },
    ],
  ]);

  const { localDesktop, parsers } = await loadClientModules({
    paseoClients: mockClients,
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_local_mac",
          label: "MacBook Pro",
          connections: [{ id: "sock-mac", type: "directSocket", path: "/Users/alice/.paseo/daemon.sock" }],
        },
        {
          serverId: "srv_ssh_linux",
          label: "Ubuntu Dev",
          connections: [{ id: "ssh-linux", type: "remoteSsh", host: "alice@192.168.1.50", sshPort: 2222, daemonPort: 6767 }],
        },
        {
          serverId: "srv_local_win",
          label: "Windows Desktop",
          connections: [{ id: "pipe-win", type: "directPipe", path: "\\\\.\\pipe\\paseo-daemon" }],
        },
        {
          serverId: "srv_ssh_win_target",
          label: "Prod Linux",
          connections: [{ id: "ssh-prod", type: "remoteSsh", host: "bob@10.0.0.8", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
  });

  // 1. Pure SHA-256 matches Node crypto byte-for-byte across empty, ASCII, and CJK UTF-8 strings
  for (const sample of ["", "hello world", "darwin|macfuse|/Volumes/dev|alice|192.168.1.50||/srv", "文件管理器测试🚀"]) {
    const expected = createHash("sha256").update(sample, "utf8").digest("hex");
    assert.equal(parsers.sha256HexPure(sample), expected);
  }

  // 2. macOS Zero-Install Bridge: discovers local daemon L, expands ~/.ssh/config alias (`devbox` <-> `192.168.1.50`),
  //    matches home-relative SSHFS mount via `remoteHomePath`, kills probe immediately, and reveals in Finder!
  localDesktop.clearZeroInstallDesktopCache();
  const macBridge = await localDesktop.warmZeroInstallLocalDesktop({
    currentHostId: "srv_ssh_linux",
    hosts: [
      { serverId: "srv_local_mac", label: "MacBook Pro", status: "online" },
      { serverId: "srv_ssh_linux", label: "Ubuntu Dev", status: "online" },
    ],
  });
  assert.ok(macBridge, "Expected zero-install macOS bridge");
  assert.equal(macProbeKills, 1, "Background probe terminal must be killed immediately after ===FP_END===");
  assert.equal(macTerminalCalls.length, 1);

  const macReveal1 = await macBridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_ssh_linux",
    remoteHostName: "ubuntu-dev",
    remoteHomePath: "/home/alice",
    sshTargetHint: "ssh://alice@192.168.1.50:2222 (daemon port 6767)",
    remotePath: "/home/alice/repo/src/main.c",
    remoteParentDir: "/home/alice/repo/src",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(macReveal1.status, "launched");
  assert.equal(macReveal1.targetLabel, "Finder");
  const macOpenCalls1 = macTerminalCalls
    .map((c) => extractVerifiedLaunchDetails(c))
    .filter((d): d is NonNullable<typeof d> => d !== null);
  assert.equal(macOpenCalls1.length, 1);
  assert.equal(macOpenCalls1[0].action, "reveal");
  assert.equal(macOpenCalls1[0].lexicalTarget, "/Volumes/devbox/repo/src/main.c");

  // Second click reuses fresh cached probe and runs ONE single daemon verify-and-launch invocation!
  const macReveal2 = await macBridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_ssh_linux",
    remoteHostName: "ubuntu-dev",
    remoteHomePath: "/home/alice",
    remotePath: "/home/alice/repo/README.md",
    remoteParentDir: "/home/alice/repo",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(macReveal2.status, "launched");
  const macOpenCalls2 = macTerminalCalls
    .map((c) => extractVerifiedLaunchDetails(c))
    .filter((d): d is NonNullable<typeof d> => d !== null);
  assert.equal(macOpenCalls2.length, 2);
  assert.equal(macOpenCalls2[1].action, "reveal");
  assert.equal(macOpenCalls2[1].lexicalTarget, "/Volumes/devbox/repo/README.md");
  assert.equal(macProbeKills, 1, "Fresh cached probe must be reused across rapid launches without duplicate probes");

  // 3. Windows Zero-Install Bridge: discovers Z:\ SSHFS-Win share, supports ALL 5 desktop actions including File Explorer reveal!
  const winBridge = await localDesktop.warmZeroInstallLocalDesktop({
    currentHostId: "srv_ssh_win_target",
    hosts: [
      { serverId: "srv_local_win", label: "Windows Desktop", status: "online" },
      { serverId: "srv_ssh_win_target", label: "Prod Linux", status: "online" },
    ],
  });
  assert.ok(winBridge, "Expected zero-install Windows bridge");
  assert.equal(winProbeKills, 1);

  const winReveal = await winBridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_ssh_win_target",
    remoteHostName: "prod-box",
    remotePath: "/srv/repo/src/app.ts",
    remoteParentDir: "/srv/repo/src",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(winReveal.status, "launched");
  assert.equal(winReveal.targetLabel, "File Explorer");
  assertDeepEqualPlain(winBridge.cachedInfo?.capabilities.supportedDesktopActions, [
    "reveal",
    "open-default",
    "open-containing-folder",
    "open-native-terminal",
    "open-ssh-terminal",
  ]);
  const winRevealLaunch = extractVerifiedLaunchDetails(winTerminalCalls.at(-1) ?? {});
  assert.ok(winRevealLaunch, "Expected daemon-side fast Windows File Explorer launch");
  assert.equal(winRevealLaunch.action, "reveal");
  assert.equal(winRevealLaunch.lexicalTarget, "Z:\\src\\app.ts");

  const winTerm = await winBridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_ssh_win_target",
    remoteHostName: "prod-box",
    remotePath: "/srv/repo/src/app.ts",
    remoteParentDir: "/srv/repo/src",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(winTerm.status, "launched");
  assert.equal(winTerm.targetLabel, "Windows Terminal");
  const winLaunch1 = extractVerifiedLaunchDetails(winTerminalCalls.at(-1) ?? {});
  assert.ok(winLaunch1, "Expected daemon-side verified Windows launch");
  assert.equal(winLaunch1.action, "open-native-terminal");
  assert.equal(winLaunch1.lexicalTarget, "Z:\\src\\app.ts");

  // Custom saved mapping override (`saveMapping`) resolves immediately without local plugin!
  const listBefore = await winBridge.listMappings();
  const saved = await winBridge.saveMapping(listBefore.revision, {
    id: "map-custom-y",
    desktopHostId: "srv_local_win",
    remoteHostId: "srv_ssh_win_target",
    remoteHostLabel: "Prod Linux",
    remotePrefix: "/opt/custom",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "Y:\\custom",
    protocol: "sshfs",
    mountIdentity: null,
    sshHost: "10.0.0.8",
    sshUser: "bob",
    sshPort: 22,
    enabled: true,
  });
  assert.equal(saved.status, "saved");
  const customTerm = await winBridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_ssh_win_target",
    remotePath: "/opt/custom/data/config.json",
    remoteParentDir: "/opt/custom/data",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(customTerm.status, "launched");
  const winLaunch2 = extractVerifiedLaunchDetails(winTerminalCalls.at(-1) ?? {});
  assert.ok(winLaunch2, "Expected daemon-side verified Windows launch for custom mapping");
  assert.equal(winLaunch2.action, "open-native-terminal");
  assert.equal(winLaunch2.lexicalTarget, "Y:\\custom\\data\\config.json");
});

test("consecutive right-click suppresses native menu and retargets cleanly, and native multi-file anchor click opens multiple files", async () => {
  const { web } = await loadClientModules();

  // Lightweight DOM event bus for testing capture/bubble contextmenu + pointerdown behavior
  type Listener = (ev: unknown) => void;
  const docCapture = new Map<string, Set<Listener>>();
  const docMock = {
    addEventListener(type: string, fn: Listener, capture?: boolean | { capture?: boolean }) {
      const cap = typeof capture === "boolean" ? capture : Boolean(capture?.capture);
      if (!cap) return;
      let set = docCapture.get(type);
      if (!set) {
        set = new Set();
        docCapture.set(type, set);
      }
      set.add(fn);
    },
    removeEventListener(type: string, fn: Listener, capture?: boolean | { capture?: boolean }) {
      const cap = typeof capture === "boolean" ? capture : Boolean(capture?.capture);
      if (!cap) return;
      docCapture.get(type)?.delete(fn);
    },
  };
  const makeNode = (name: string) => {
    const bubble = new Map<string, Set<Listener>>();
    return {
      name,
      children: new Set<unknown>(),
      addEventListener(type: string, fn: Listener) {
        let set = bubble.get(type);
        if (!set) {
          set = new Set();
          bubble.set(type, set);
        }
        set.add(fn);
      },
      removeEventListener(type: string, fn: Listener) {
        bubble.get(type)?.delete(fn);
      },
      contains(other: unknown) {
        return other === this || this.children.has(other);
      },
      dispatch(type: string, ev: unknown) {
        for (const fn of [...(bubble.get(type) ?? [])]) fn(ev);
      },
    };
  };

  // Inject mock document onto the VM's globalThis via a helper wrapper test on web functions
  // Here we verify `attachPanelContextMenuGuard`, `attachRowWebHandlers`, and `triggerNativeFileAnchorClick` directly!
  const panelNode = makeNode("panel");
  const rowB = makeNode("rowB");
  const openedTargets: string[] = [];

  const unPanel = web.attachPanelContextMenuGuard(panelNode);
  const unRowB = web.attachRowWebHandlers(rowB, {
    onContextMenu: (coords) => openedTargets.push(`rowB:${coords.x},${coords.y}`),
  });

  // 1. Right-click on rowB calls preventDefault() + stopPropagation() and opens rowB menu
  let rowPrevented = false;
  let rowStopped = false;
  rowB.dispatch("contextmenu", {
    clientX: 44,
    clientY: 88,
    target: rowB,
    preventDefault: () => {
      rowPrevented = true;
    },
    stopPropagation: () => {
      rowStopped = true;
    },
  });
  assert.equal(rowPrevented, true);
  assert.equal(rowStopped, true);
  assert.deepEqual(openedTargets, ["rowB:44,88"]);

  // 2. Right-click on non-editable panel header/margin suppresses Electron native Copy/Paste/Select All menu!
  let headerPrevented = false;
  panelNode.dispatch("contextmenu", {
    clientX: 10,
    clientY: 10,
    target: panelNode,
    preventDefault: () => {
      headerPrevented = true;
    },
    stopPropagation: () => {},
  });
  assert.equal(headerPrevented, true, "Panel guard must suppress native context menu on non-editable areas");

  // 3. Right-click inside an <input> keeps native Copy/Paste working!
  let inputPrevented = false;
  panelNode.dispatch("contextmenu", {
    clientX: 12,
    clientY: 12,
    target: { tagName: "INPUT" },
    preventDefault: () => {
      inputPrevented = true;
    },
    stopPropagation: () => {},
  });
  assert.equal(inputPrevented, false, "Editable inputs must retain native clipboard menu");

  unRowB();
  unPanel();

  // 4. Native multi-file opener clicks each distinct rendered Markdown anchor sequentially without overwriting!
  const clickedHrefs: string[] = [];
  for (const href of ["file:///repo/a.ts", "file:///repo/b.ts", "file:///repo/c.ts"]) {
    const ok = web.triggerNativeFileAnchorClick({
      querySelector: (sel: string) =>
        sel.includes("a")
          ? {
              click: () => {
                clickedHrefs.push(href);
              },
            }
          : null,
    });
    assert.equal(ok, true);
  }
  assert.deepEqual(clickedHrefs, ["file:///repo/a.ts", "file:///repo/b.ts", "file:///repo/c.ts"]);
  // Verify docMock reference used cleanly
  assert.equal(typeof docMock.addEventListener, "function");
});

test("resolveUnifiedDesktopBridge routes GUI SSH host to local desktop, syncs sidebar & settings mappings, rejects missing paths, and supports in-place re-editing and removal", async () => {
  const winCalls: Array<{ command?: string; args?: string[]; name?: string }> = [];
  let verifyCount = 0;

  const mockClients = new Map<string, unknown>([
    [
      "srv_win_desktop",
      {
        hosts: {
          list: async () => ({
            self: { serverId: "srv_win_desktop", label: "DESKTOP-KIEL7HL" },
            hosts: [
              {
                serverId: "srv_imac_ssh",
                label: "victel的iMac",
                targetDescription: "ssh://victel@192.168.1.88:22 (daemon port 6767)",
              },
            ],
          }),
        },
        workspaces: {
          list: async () => ({
            entries: [
              {
                id: "wks_win_bridge",
                name: "FilePort Desktop Bridge",
                title: "FilePort Desktop Bridge",
                workspaceDirectory: "C:\\Windows",
              },
            ],
          }),
          create: async () => ({ id: "wks_win_bridge", directory: "C:\\Windows" }),
        },
        terminals: {
          create: async (opts: { command?: string; args?: string[]; name?: string }) => {
            winCalls.push(opts);
            const isProbe = opts.name === "FilePort Probe";
            if (!isProbe) {
              verifyCount += 1;
              if (!isMockWindowsStdinLaunch(opts)) {
                const parsed = extractVerifiedLaunchDetails(opts);
                const blockedDirect = !(parsed?.lexicalTarget ?? "").toLowerCase().startsWith("z:\\valid_mount");
                return {
                  id: `term-sync-${winCalls.length}`,
                  capture: async () => ({
                    lines: blockedDirect
                      ? ["===FP_LAUNCH_BLOCKED=TARGET_MISSING==="]
                      : ["===FP_LAUNCH_OK==="],
                    totalLines: 1,
                  }),
                  kill: async () => {},
                };
              }
              let stdinBuf = "";
              let done = false;
              let blocked = false;
              return {
                id: `term-sync-${winCalls.length}`,
                write: async (chunk: string) => {
                  stdinBuf += chunk;
                  if (/(?:^|\r?\n)GO(?:\r?\n|$)/.test(stdinBuf)) {
                    done = true;
                    mockVerifiedLaunchStdinByOpts.set(opts, stdinBuf);
                    const parsed = parseMockWindowsLaunchStdin(stdinBuf);
                    blocked = !parsed.lexicalTarget.toLowerCase().startsWith("z:\\valid_mount");
                  }
                },
                capture: async () => ({
                  lines: !done
                    ? ["===FP_LAUNCH_READY==="]
                    : blocked
                      ? ["===FP_LAUNCH_BLOCKED=TARGET_MISSING==="]
                      : ["===FP_LAUNCH_OK==="],
                  totalLines: 1,
                }),
                kill: async () => {},
              };
            }
            return {
              id: `term-sync-${winCalls.length}`,
              capture: async () => ({
                lines: [
                  "WIN32",
                  "HOME=C:\\Users\\victel",
                  "GUI=1",
                  "===FP_SMB===",
                  "===FP_NET===",
                  "===FP_VOL_OK=1===",
                  "===FP_VOL===",
                  "===FP_SSH===",
                  "===FP_END===",
                ],
                totalLines: 9,
              }),
              kill: async () => {},
            };
          },
        },
      },
    ],
  ]);

  const { web, localDesktop } = await loadClientModules({
    paseoClients: mockClients,
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_desktop",
          label: "DESKTOP-KIEL7HL",
          connections: [{ id: "pipe-w", type: "directPipe", path: "\\\\.\\pipe\\paseo-daemon" }],
        },
        {
          serverId: "srv_imac_ssh",
          label: "victel的iMac",
          connections: [{ id: "ssh-i", type: "remoteSsh", host: "victel@192.168.1.88", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
  });
  localDesktop.clearZeroInstallDesktopCache();

  // Remote macOS SSH host ALSO has an active local GUI session (`supportsNativeDesktopOpen: true`)!
  const unregRemoteMac = web.registerDesktopHostBridge({
    key: "remote-imac-gui",
    hostId: "srv_imac_ssh",
    label: "victel的iMac",
    cachedInfo: {
      capabilities: {
        hostInstanceId: "b".repeat(64),
        os: "darwin",
        pathFlavor: "posix",
        hostname: "victel-imac.local",
        homePath: "/Users/victel",
        allowWiderRootGrants: true,
        supportsNativeDesktopOpen: true,
        desktopOpenUnavailableReason: null,
        availableTerminals: ["Terminal"],
        fileManagerLabel: "finder",
      },
      selfServerId: "srv_imac_ssh",
      connectedHosts: [],
    },
    refreshInfo: async () => null,
    executeDesktop: async () => {
      throw new Error("Must NOT execute on remote iMac GUI when accessed from DESKTOP-KIEL7HL!");
    },
    discoverMounts: async () => ({
      mounts: [],
      scannedAt: new Date().toISOString(),
      capabilities: {
        hostInstanceId: "b".repeat(64),
        os: "darwin",
        pathFlavor: "posix",
        hostname: "victel-imac.local",
        homePath: "/Users/victel",
        allowWiderRootGrants: true,
        supportsNativeDesktopOpen: true,
        desktopOpenUnavailableReason: null,
        availableTerminals: ["Terminal"],
        fileManagerLabel: "finder",
      },
    }),
    listMappings: async () => ({ revision: "rev-mac-0", mappings: [] }),
    saveMapping: async () => ({ status: "saved", revision: "rev-mac-1", mappings: [] }),
    removeMapping: async () => ({ status: "saved", revision: "rev-mac-2", mappings: [] }),
  });

  let changeEvents = 0;
  const unsub = web.subscribeDesktopMappingsChanged(() => {
    changeEvents += 1;
  });

  try {
    const hosts = [
      { serverId: "srv_win_desktop", label: "DESKTOP-KIEL7HL", status: "online" as const },
      { serverId: "srv_imac_ssh", label: "victel的iMac", status: "online" as const },
    ];

    // 1. Unified resolver MUST route `srv_imac_ssh` to `srv_win_desktop` (`isLocalSelf: false`)!
    const resolved = await localDesktop.resolveUnifiedDesktopBridge({
      currentHostId: "srv_imac_ssh",
      hosts,
    });
    assert.ok(resolved);
    assert.equal(resolved.isLocalSelf, false);
    assert.equal(resolved.bridge.hostId, "srv_win_desktop");
    assert.equal(resolved.sshTargetHint, "ssh://victel@192.168.1.88:22");

    // 2. Sidebar saves a WRONG local path (`X:\wrong_folder`) -> notifies Settings & syncs listMappings!
    const list0 = await resolved.bridge.listMappings();
    const saveWrong = await resolved.bridge.saveMapping(list0.revision, {
      id: "map-first-wrong",
      desktopHostId: "srv_win_desktop",
      remoteHostId: "srv_imac_ssh",
      remoteHostLabel: "victel的iMac",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: "X:\\wrong_folder",
      protocol: "sshfs",
      mountIdentity: null,
      sshHost: null,
      sshUser: null,
      sshPort: 22,
      enabled: true,
    });
    assert.equal(saveWrong.status, "saved");
    assert.equal(changeEvents, 1);

    const settingsView = await resolved.bridge.listMappings();
    assert.equal(settingsView.mappings.length, 1);
    assert.equal(settingsView.mappings[0].localPrefix, "X:\\wrong_folder");

    // 3. Clicking Open External Terminal on the wrong mapping detects `TARGET_MISSING` in single-pass launch and returns `mount_offline`!
    const wrongReveal = await resolved.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_imac_ssh",
      remotePath: "/Users/victel/repo/app.ts",
      remoteParentDir: "/Users/victel/repo",
      remoteFlavor: "posix",
      targetKind: "file",
      action: "open-native-terminal",
    });
    assert.equal(wrongReveal.status, "mount_offline");

    // 4. User fixes the mapping in place (`Z:\valid_mount`, same remotePrefix) -> overwrites old broken mapping!
    const saveFixed = await resolved.bridge.saveMapping(
      settingsView.revision,
      {
        ...settingsView.mappings[0],
        id: "map-new-id-deduped",
        localPrefix: "Z:\\valid_mount",
      },
      { replaceMappingIds: [settingsView.mappings[0].id] },
    );
    assert.equal(saveFixed.status, "saved");
    assert.equal(saveFixed.mappings.length, 1, "Updating same host+prefix must overwrite instead of duplicating");
    assert.equal(saveFixed.mappings[0].localPrefix, "Z:\\valid_mount");
    assert.equal(changeEvents, 2);

    // 5. First launch verifies `Z:\valid_mount` in ONE single-pass daemon invocation; second verifies second target in ONE pass!
    const countBeforeFixed = verifyCount;
    const okReveal1 = await resolved.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_imac_ssh",
      remotePath: "/Users/victel/repo/app.ts",
      remoteParentDir: "/Users/victel/repo",
      remoteFlavor: "posix",
      targetKind: "file",
      action: "open-native-terminal",
    });
    assert.equal(okReveal1.status, "launched");
    assert.equal(verifyCount, countBeforeFixed + 1);
    const fixedLaunch = extractVerifiedLaunchDetails(winCalls.at(-1) ?? {});
    assert.ok(fixedLaunch, "Expected daemon-side verified launch");
    assert.equal(fixedLaunch.action, "open-native-terminal");
    assert.equal(fixedLaunch.lexicalTarget, "Z:\\valid_mount\\repo\\app.ts");

    const okReveal2 = await resolved.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_imac_ssh",
      remotePath: "/Users/victel/repo/index.ts",
      remoteParentDir: "/Users/victel/repo",
      remoteFlavor: "posix",
      targetKind: "file",
      action: "open-native-terminal",
    });
    assert.equal(okReveal2.status, "launched");
    assert.equal(verifyCount, countBeforeFixed + 2, "Every launch target path must be verified in one pass on daemon");

    // 6. Removing mapping deletes it and notifies subscribers
    const removed = await resolved.bridge.removeMapping(saveFixed.revision, saveFixed.mappings[0].id);
    assert.equal(removed.status, "saved");
    assert.equal(removed.mappings.length, 0);
    assert.equal(changeEvents, 3);
  } finally {
    unsub();
    unregRemoteMac();
  }
});

test("autoMaterializeMountMappings auto-saves SMB /Users/victel -> Z:\\, reveals immediately, and respects user deletion until rescan", async () => {
  const winCalls: Array<{ command?: string; args?: string[]; name?: string }> = [];
  const mockClients = new Map<string, unknown>([
    [
      "srv_win_auto",
      {
        hosts: {
          list: async () => ({
            self: { serverId: "srv_win_auto", label: "DESKTOP-KIEL7HL" },
            hosts: [
              {
                serverId: "srv_imac_auto",
                label: "victel的iMac",
                targetDescription: "ssh://victel@192.168.137.12:22 (daemon port 6767)",
              },
            ],
          }),
        },
        workspaces: {
          list: async () => ({
            entries: [
              {
                id: "wks_win_auto",
                name: "FilePort Desktop Bridge",
                title: "FilePort Desktop Bridge",
                workspaceDirectory: "C:\\Windows",
              },
            ],
          }),
          create: async () => ({ id: "wks_win_auto", directory: "C:\\Windows" }),
        },
        terminals: {
          create: async (opts: { command?: string; args?: string[]; name?: string }) => {
            winCalls.push(opts);
            const isProbe = opts.name === "FilePort Probe";
            const isVerify = opts.name === "FilePort Verify";
            const autoWinProbeLines = [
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
            if (!isProbe && !isVerify) {
              return makeMockVerifiedLaunchHandle(opts, `term-auto-${winCalls.length}`);
            }
            return {
              id: `term-auto-${winCalls.length}`,
              capture: async () => ({
                lines: isProbe
                  ? autoWinProbeLines
                  : buildMockCanonicalVerifyLines(opts, (p) => p, autoWinProbeLines),
                totalLines: 10,
              }),
              kill: async () => {},
            };
          },
        },
      },
    ],
  ]);

  const { localDesktop } = await loadClientModules({
    paseoClients: mockClients,
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_auto",
          label: "DESKTOP-KIEL7HL",
          connections: [{ id: "pipe-auto", type: "directPipe", path: "\\\\.\\pipe\\paseo-daemon" }],
        },
        {
          serverId: "srv_imac_auto",
          label: "victel的iMac",
          connections: [{ id: "ssh-auto", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
  });
  localDesktop.clearZeroInstallDesktopCache();

  const resolved = await localDesktop.resolveUnifiedDesktopBridge({
    currentHostId: "srv_imac_auto",
    hosts: [
      { serverId: "srv_win_auto", label: "DESKTOP-KIEL7HL", status: "online" },
      { serverId: "srv_imac_auto", label: "victel的iMac", status: "online" },
    ],
  });
  assert.ok(resolved);
  assert.equal(resolved.isLocalSelf, false);

  // 1. Auto-materialize creates `/Users/victel -> Z:\` with zero user typing!
  const mat1 = await localDesktop.autoMaterializeMountMappings({
    bridge: resolved.bridge,
    remoteHostId: "srv_imac_auto",
    remoteHostLabel: "victel的iMac",
    remoteHomePath: "/Users/victel",
    workspaceRootPath: "/Users/victel/Downloads/File",
    sampleRemotePath: "/Users/victel/Downloads/File/README.md",
    remoteHostName: "victel-imac.local",
    sshTargetHint: resolved.sshTargetHint,
    remoteFlavor: "posix",
  });
  assert.equal(mat1.addedCount, 1);
  assert.equal(mat1.mappings.length, 1);
  assert.equal(mat1.mappings[0].remotePrefix, "/Users/victel");
  assert.equal(mat1.mappings[0].localPrefix, "Z:\\");
  assert.equal(mat1.mappings[0].protocol, "smb");

  // 2. Immediate zero-click terminal launch resolves to `Z:\Downloads\File\README.md`!
  const rev = await resolved.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_auto",
    remoteHostName: "victel-imac.local",
    remoteHomePath: "/Users/victel",
    sshTargetHint: resolved.sshTargetHint,
    remotePath: "/Users/victel/Downloads/File/README.md",
    remoteParentDir: "/Users/victel/Downloads/File",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(rev.status, "launched");
  const autoWinLaunch = extractVerifiedLaunchDetails(winCalls.at(-1) ?? {});
  assert.ok(autoWinLaunch, "Expected daemon-side verified Windows launch");
  assert.equal(autoWinLaunch.action, "open-native-terminal");
  assert.equal(autoWinLaunch.lexicalTarget, "Z:\\Downloads\\File\\README.md");

  // 3. Explicit user deletion suppresses passive auto-recreation...
  const delRes = await resolved.bridge.removeMapping(mat1.revision, mat1.mappings[0].id);
  assert.equal(delRes.status, "saved");
  assert.equal(delRes.mappings.length, 0);

  const matSuppressed = await localDesktop.autoMaterializeMountMappings({
    bridge: resolved.bridge,
    remoteHostId: "srv_imac_auto",
    remoteHostLabel: "victel的iMac",
    remoteHomePath: "/Users/victel",
    sshTargetHint: resolved.sshTargetHint,
    remoteFlavor: "posix",
  });
  assert.equal(matSuppressed.addedCount, 0);
  assert.equal(matSuppressed.mappings.length, 0);

  // 4. ...until the user explicitly triggers "Scan mounts" (`clearSuppressed: true`)!
  const matRescan = await localDesktop.autoMaterializeMountMappings({
    bridge: resolved.bridge,
    remoteHostId: "srv_imac_auto",
    remoteHostLabel: "victel的iMac",
    remoteHomePath: "/Users/victel",
    sshTargetHint: resolved.sshTargetHint,
    remoteFlavor: "posix",
    clearSuppressed: true,
  });
  assert.equal(matRescan.addedCount, 1);
  assert.equal(matRescan.mappings.length, 1);
  assert.equal(matRescan.mappings[0].remotePrefix, "/Users/victel");
  assert.equal(matRescan.mappings[0].localPrefix, "Z:\\");
});

test("Shared cross-workspace clipboard and executeCrossHostEntryTransfer stream files and nested folders with SHA-256 verification and cut trashPut", async () => {
  const { web, transfers } = await loadClientModules({ withLocalStorage: true });

  // 1. Shared clipboard persists across panels & notifies subscribers
  let clipEvents = 0;
  const unsubClip = web.subscribeSharedFileClipboard(() => {
    clipEvents += 1;
  });

  const makeEntry = (id: string, name: string, kind: "file" | "directory", size: number, displayPath: string): FileEntry => ({
    id,
    name,
    kind,
    revision: `rev-${name}`,
    size,
    modifiedAt: new Date().toISOString(),
    permissions: kind === "directory" ? "0755" : "0644",
    hidden: false,
    readable: true,
    writable: true,
    displayPath,
  });

  const fileA = makeEntry("1".repeat(64), "alpha.txt", "file", 11, "/wsA/alpha.txt");
  const folderSub = makeEntry("2".repeat(64), "bundle", "directory", 0, "/wsA/bundle");
  const nestedFile = makeEntry("3".repeat(64), "inner.bin", "file", 14, "/wsA/bundle/inner.bin");

  web.setSharedFileClipboard({
    mode: "cut",
    hostId: "host_A",
    hostLabel: "Host A",
    sourceWorkspaceId: "wks_A",
    sourceSession: "a".repeat(64),
    sourceParentPath: "/wsA",
    entries: [fileA, folderSub],
    copiedAtMs: Date.now(),
  });
  assert.equal(clipEvents, 1);
  assert.equal(web.getSharedFileClipboard()?.hostId, "host_A");
  assert.equal(web.getSharedFileClipboard()?.entries.length, 2);
  unsubClip();

  // 2. Cross-host streaming cut of [alpha.txt, bundle/inner.bin] from Host A -> Host B
  const srcBytesById = new Map<string, Uint8Array>([
    [fileA.id, new TextEncoder().encode("hello-alpha")],
    [nestedFile.id, new TextEncoder().encode("nested-payload")],
  ]);
  const preparedByTransfer = new Map<string, Uint8Array>();
  const closedTransfers: string[] = [];
  const trashedEntries: Array<{ entry: string; expectedRev: string }> = [];

  const sourceRpc = {
    sessionOpen: async () => ({ session: "a".repeat(64), initialDir: { dir: "0".repeat(64), displayPath: "/wsA" } }),
    dirResolvePath: async (_sess: string, path: string) => ({
      status: "ok" as const,
      directory: { dir: "0".repeat(64), displayPath: path },
    }),
    dirList: async (_sess: string, dir: string) => {
      if (dir === folderSub.id) return { items: [nestedFile], nextCursor: null };
      return { items: [fileA, folderSub], nextCursor: null };
    },
    downloadPrepare: async (inp: { entry: string }) => {
      const bytes = srcBytesById.get(inp.entry);
      if (!bytes) throw new Error("Missing mock source file");
      const transferId = createHash("sha256").update(inp.entry).digest("hex");
      preparedByTransfer.set(transferId, bytes);
      return { jobId: `job-${transferId.slice(0, 16)}` };
    },
    jobStatus: async (_sess: string, jobId: string) => {
      const prefix = jobId.slice(4);
      const hit = [...preparedByTransfer.entries()].find(([tid]) => tid.startsWith(prefix))!;
      return {
        status: "completed" as const,
        preparedDownload: {
          transfer: hit[0],
          fileName: "streamed",
          mimeType: "application/octet-stream",
          totalSize: hit[1].byteLength,
          sha256: createHash("sha256").update(hit[1]).digest("hex"),
        },
      };
    },
    downloadRead: async (transfer: string, offset: number, length: number) => {
      const data = preparedByTransfer.get(transfer)!;
      return data.subarray(offset, Math.min(data.byteLength, offset + length));
    },
    downloadRead64: async () => ({ data: "", bytesRead: 0, eof: true }),
    downloadClose: async (transfer: string) => {
      closedTransfers.push(transfer);
    },
    trashPut: async (_sess: string, entries: Array<{ entry: string; expectedRev: string }>) => {
      trashedEntries.push(...entries);
      return { conflicts: [] };
    },
    opStatus: async () => ({ found: false }),
  };

  const createdDirs: string[] = [];
  const uploadsByTransfer = new Map<string, { name: string; parent: string; chunks: Uint8Array[] }>();
  const committedFiles = new Map<string, { text: string; sha256: string }>();

  const destRpc: TransferRpcBindings = {
    wireEcho: async (b) => b,
    entryCreate: async ({ name }) => {
      createdDirs.push(name);
      return {
        op: randomUUID(),
        status: "committed",
        entry: makeEntry("d".repeat(64), name, "directory", 0, `/wsB/${name}`),
        committedAt: new Date().toISOString(),
      };
    },
    uploadBegin: async ({ parent, name, op }) => {
      const transfer = createHash("sha256").update(`${parent}/${name}/${op}`).digest("hex");
      uploadsByTransfer.set(transfer, { name, parent, chunks: [] });
      return { status: "ready", transfer, nextOffset: 0 };
    },
    uploadPut: async (frame) => {
      const tid = Buffer.from(frame.subarray(1, 33)).toString("hex");
      const payload = new Uint8Array(frame.subarray(41));
      const slot = uploadsByTransfer.get(tid)!;
      slot.chunks.push(payload);
      const total = slot.chunks.reduce((sum, c) => sum + c.byteLength, 0);
      return { nextOffset: total };
    },
    uploadPut64: async () => ({ nextOffset: 0 }),
    uploadFinish: async ({ transfer, sha256, op }) => {
      const slot = uploadsByTransfer.get(transfer)!;
      const merged = Buffer.concat(slot.chunks.map((c) => Buffer.from(c)));
      const actualSha = createHash("sha256").update(merged).digest("hex");
      assert.equal(sha256, actualSha, `SHA-256 mismatch for ${slot.name}`);
      committedFiles.set(`${slot.parent}/${slot.name}`, { text: merged.toString("utf8"), sha256 });
      return { op, status: "committed", committedAt: new Date().toISOString() };
    },
    transferStatus: async ({ transfer }) => ({
      transfer,
      direction: "upload",
      phase: "committed",
      acknowledgedOffset: 0,
      totalSize: 0,
      expiresAt: new Date().toISOString(),
    }),
    transferAbort: async ({ transfer }) => ({
      transfer,
      direction: "upload",
      phase: "aborted",
      acknowledgedOffset: 0,
      totalSize: 0,
      expiresAt: new Date().toISOString(),
    }),
    downloadPrepare: async () => ({ jobId: "9".repeat(64) }),
    downloadRead: async () => new Uint8Array(0),
    downloadRead64: async () => ({ data: "", bytesRead: 0, eof: true }),
    downloadClose: async () => ({ closed: true }),
    jobStatus: async () => ({
      jobId: "9".repeat(64),
      kind: "tar",
      status: "completed",
      scannedCount: 0,
      processedCount: 0,
      totalCount: null,
      truncated: false,
    }),
    jobCancel: async () => ({
      jobId: "9".repeat(64),
      kind: "tar",
      status: "cancelled",
      scannedCount: 0,
      processedCount: 0,
      totalCount: null,
      truncated: false,
    }),
    opStatus: async () => ({ found: false }),
  };

  const destQueue = new transfers.TransferQueue();
  try {
    const res = await transfers.executeCrossHostEntryTransfer({
      sourceRpc,
      payload: {
        sourceWorkspaceId: "wks_A",
        sourceSession: "a".repeat(64),
        sourceParentPath: "/wsA",
        entries: [fileA, folderSub],
      },
      mode: "cut",
      destQueue,
      destRpc,
      destSession: "b".repeat(64),
      destDirCap: "e".repeat(64),
      destDisplayPath: "/wsB",
    });

    assert.equal(res.allCommitted, true);
    assert.equal(res.skippedCount, 0);
    assert.equal(res.transferredCount, 2);
    assert.equal(res.sourceCleaned, true);
    assert.deepEqual(createdDirs, ["bundle"]);
    assert.equal(committedFiles.get(`${"e".repeat(64)}/alpha.txt`)?.text, "hello-alpha");
    assert.equal(committedFiles.get(`${"d".repeat(64)}/inner.bin`)?.text, "nested-payload");
    assert.equal(closedTransfers.length, 2, "Every remote stream handle must close after transfer");
    assert.deepEqual(
      trashedEntries.map((t) => t.entry),
      [fileA.id, folderSub.id],
    );
  } finally {
    destQueue.dispose();
  }
});

test("Internal tree drag-and-drop, child relatedTarget dragleave guard, and canDropInternalPayload self/descendant/same-parent guards", async () => {
  const { web } = await loadClientModules({ withLocalStorage: true });

  const makeEl = () => {
    const handlers: Record<string, Array<(ev: unknown) => void>> = {};
    const children = new Set<unknown>();
    return {
      handlers,
      children,
      draggable: false,
      setAttribute: () => {},
      contains: (other: unknown) => children.has(other),
      addEventListener(type: string, fn: (ev: unknown) => void) {
        (handlers[type] ??= []).push(fn);
      },
      removeEventListener(type: string, fn: (ev: unknown) => void) {
        handlers[type] = (handlers[type] ?? []).filter((f) => f !== fn);
      },
    };
  };

  const srcEntry: FileEntry = {
    id: "1".repeat(64),
    name: "src-folder",
    kind: "directory",
    revision: "1:1:1",
    size: 0,
    modifiedAt: new Date().toISOString(),
    permissions: "0755",
    hidden: false,
    readable: true,
    writable: true,
    displayPath: "/ws/src-folder",
  };
  const payload = {
    sourceHostId: "host_1",
    sourceHostLabel: "Host 1",
    sourceWorkspaceId: "wks_1",
    sourceSession: "s".repeat(64),
    sourceParentPath: "/ws",
    entries: [srcEntry],
  };

  // 1. Pure drop guard checks
  assert.equal(web.canDropInternalPayload(payload, "host_1", "/ws"), false, "Same parent is a no-op");
  assert.equal(web.canDropInternalPayload(payload, "host_1", "/ws/src-folder"), false, "Cannot drop folder onto itself");
  assert.equal(web.canDropInternalPayload(payload, "host_1", "/ws/src-folder/nested"), false, "Cannot drop folder into descendant");
  assert.equal(web.canDropInternalPayload(payload, "host_1", "/ws/other-dir"), true, "Different folder on same host allowed");
  assert.equal(web.canDropInternalPayload(payload, "host_2", "/ws"), true, "Cross-host drop always allowed");

  // 2. End-to-end row dragstart -> folder dragover -> child dragleave (no flicker!) -> container onInternalDrop
  const containerEl = makeEl();
  const srcRowEl = makeEl();
  const destFolderEl = makeEl();
  const childLabelEl = { tagName: "SPAN" };
  destFolderEl.children.add(childLabelEl);

  let draggingState = false;
  let hoveredFolder: { id: string; displayPath: string } | null = null;
  let externalOverlayActive = false;
  const receivedInternalDrop: {
    current: {
      payload: { entries: FileEntry[] };
      target: { id: string; displayPath: string } | null;
      copyRequested: boolean;
      moveRequested: boolean;
    } | null;
  } = { current: null };

  const detachContainer = web.attachDropAndPasteTarget<{ id: string; displayPath: string }>(containerEl, {
    getDropTarget: () => hoveredFolder,
    onDragActiveChange: (active) => {
      externalOverlayActive = active;
    },
    onDropItems: () => {
      throw new Error("Internal drag MUST NOT trigger external onDropItems");
    },
    canAcceptInternalRootDrop: (p, target) =>
      web.canDropInternalPayload(p, "host_1", target?.displayPath ?? "/ws"),
    onInternalDrop: (info) => {
      receivedInternalDrop.current = info;
    },
  });

  const detachSrcRow = web.attachRowWebHandlers(srcRowEl, {
    getDragPayload: () => payload,
    onDragStateChange: (d) => {
      draggingState = d;
    },
  });

  const detachDestRow = web.attachRowWebHandlers(destFolderEl, {
    onDragHoverChange: (h) => {
      hoveredFolder = h ? { id: "dest-cap", displayPath: "/ws/dest" } : null;
    },
    canAcceptInternalDrop: (p) => web.canDropInternalPayload(p, "host_1", "/ws/dest"),
  });

  assert.equal(srcRowEl.draggable, true);

  const dtStore = new Map<string, string>();
  const sharedDt = {
    types: ["application/x-fileport-entries"],
    effectAllowed: "",
    dropEffect: "",
    setData: (k: string, v: string) => dtStore.set(k, v),
    getData: (k: string) => dtStore.get(k) ?? "",
  };

  for (const fn of srcRowEl.handlers.dragstart ?? []) {
    fn({ preventDefault() {}, stopPropagation() {}, dataTransfer: sharedDt });
  }
  assert.equal(draggingState, true);
  assert.ok(web.getActiveInternalDrag());

  // Hover destination folder
  let dragOverPrevented = false;
  for (const fn of destFolderEl.handlers.dragover ?? []) {
    fn({
      preventDefault() {
        dragOverPrevented = true;
      },
      stopPropagation() {},
      dataTransfer: sharedDt,
    });
  }
  assert.equal(dragOverPrevented, true);
  assert.deepEqual(hoveredFolder, { id: "dest-cap", displayPath: "/ws/dest" });
  assert.equal(externalOverlayActive, false, "Internal drag must keep tree visible without external upload overlay");

  // Moving pointer onto a child element fires dragleave with relatedTarget inside destFolderEl -> MUST NOT clear hover!
  for (const fn of destFolderEl.handlers.dragleave ?? []) {
    fn({ relatedTarget: childLabelEl, dataTransfer: sharedDt });
  }
  assert.deepEqual(hoveredFolder, { id: "dest-cap", displayPath: "/ws/dest" }, "Child relatedTarget must not clear hover");

  // Drop onto container with Alt held -> copyRequested: true!
  for (const fn of containerEl.handlers.drop ?? []) {
    fn({
      preventDefault() {},
      stopPropagation() {},
      altKey: true,
      ctrlKey: false,
      shiftKey: false,
      dataTransfer: sharedDt,
    });
  }
  assert.ok(receivedInternalDrop.current);
  assert.equal(receivedInternalDrop.current.target?.id, "dest-cap");
  assert.equal(receivedInternalDrop.current.payload.entries[0].id, srcEntry.id);
  assert.equal(receivedInternalDrop.current.copyRequested, true);
  assert.equal(web.getActiveInternalDrag(), null);

  for (const fn of srcRowEl.handlers.dragend ?? []) fn({});
  assert.equal(draggingState, false);

  detachDestRow();
  detachSrcRow();
  detachContainer();
});

test("Universal OS clipboard extraction (Win+V screenshots/HTML/text/JSON, macOS Finder icon detection) and document-level Win+V paste routing", async () => {
  const docHandlers: Record<string, Array<(ev: unknown) => void>> = {};
  const bodyEl = { tagName: "BODY" };
  const outsideEl = { tagName: "DIV" };
  const inputEl = { tagName: "INPUT" };
  const contentEditableChild = {
    tagName: "SPAN",
    parentElement: { tagName: "DIV", isContentEditable: true },
  };
  const docMock = {
    activeElement: bodyEl as unknown,
    addEventListener(type: string, fn: (ev: unknown) => void) {
      (docHandlers[type] ??= []).push(fn);
    },
    removeEventListener(type: string, fn: (ev: unknown) => void) {
      docHandlers[type] = (docHandlers[type] ?? []).filter((f) => f !== fn);
    },
  };

  const { web, transfers } = await loadClientModules({ withLocalStorage: true, documentMock: docMock });
  const fixedNow = new Date(2026, 10, 30, 11, 45, 9);

  // 1. Generic screenshot `image.png` (no plainText) -> timestamped `clipboard-20261130-114509.png`, NOT Finder icon!
  const shotFile = makeFakeFile("image.png", "PNGDATA");
  const shotPayload = await web.extractBrowserClipboardEvent(
    {
      preventDefault() {},
      clipboardData: {
        items: [{ kind: "file", type: "image/png", getAsFile: () => shotFile }],
        getData: () => "",
      },
    },
    fixedNow,
  );
  assert.equal(shotPayload.items.length, 1);
  assert.equal(shotPayload.items[0].relativeSegments[0], "clipboard-20261130-114509.png");
  assert.equal(shotPayload.hasOnlyGenericImage, false);

  // 2. macOS Finder `Cmd+C` of a folder/PDF exposes `image.png` (icon) + plainText filename -> `hasOnlyGenericImage === true`!
  const finderIconPayload = await web.extractBrowserClipboardEvent(
    {
      preventDefault() {},
      clipboardData: {
        items: [{ kind: "file", type: "image/png", getAsFile: () => shotFile }],
        getData: (mime: string) => (mime === "text/plain" ? "my-folder" : ""),
      },
    },
    fixedNow,
  );
  assert.equal(finderIconPayload.hasOnlyGenericImage, true);
  assert.equal(finderIconPayload.plainText, "my-folder");

  // 3. Rich HTML `<img src="data:image/png;base64,...">` extraction (Word/Feishu/Browser)
  const tinyPngB64 = Buffer.from("hello-img").toString("base64");
  const htmlImgPayload = await web.extractBrowserClipboardEvent(
    {
      preventDefault() {},
      clipboardData: {
        items: [],
        getData: (mime: string) =>
          mime === "text/html" ? `<p><img src="data:image/png;base64,${tinyPngB64}"></p>` : "",
      },
    },
    fixedNow,
  );
  assert.equal(htmlImgPayload.items.length, 1);
  assert.equal(htmlImgPayload.items[0].relativeSegments[0], "clipboard-20261130-114509.png");
  const decodedImgBuf = await htmlImgPayload.items[0].file!.slice().arrayBuffer();
  assert.equal(Buffer.from(decodedImgBuf).toString("utf8"), "hello-img");

  // 4. Text & JSON clipboard item creation (`Win+V` text history / macOS Notes)
  const txtItem = web.makeTextClipboardUploadItem("hello from win+v", fixedNow);
  assert.equal(txtItem.relativeSegments[0], "clipboard-20261130-114509.txt");
  assert.equal(Buffer.from(await txtItem.file!.slice().arrayBuffer()).toString("utf8"), "hello from win+v");

  const jsonItem = web.makeTextClipboardUploadItem('{"ok":true}', fixedNow);
  assert.equal(jsonItem.relativeSegments[0], "clipboard-20261130-114509.json");

  // 5. Document-level `Win+V` paste routing when focus is on `document.body`, cleared on outside click, skipped in inputs!
  const panelHandlers: Record<string, Array<(ev: unknown) => void>> = {};
  const panelEl = {
    contains: () => false,
    setAttribute: () => {},
    addEventListener(type: string, fn: (ev: unknown) => void) {
      (panelHandlers[type] ??= []).push(fn);
    },
    removeEventListener(type: string, fn: (ev: unknown) => void) {
      panelHandlers[type] = (panelHandlers[type] ?? []).filter((f) => f !== fn);
    },
  };
  const pastedPayloads: Array<{ plainText: string }> = [];
  const detach = web.attachDropAndPasteTarget(panelEl, {
    onDragActiveChange: () => {},
    onDropItems: () => {},
    onSystemPaste: (p) => {
      pastedPayloads.push({ plainText: p.plainText });
    },
  });

  // Panel is active -> Win+V dispatches `paste` to document with target=body -> MUST route to FilePort!
  const winVPasteEv = {
    target: bodyEl,
    preventDefault() {},
    clipboardData: { items: [], getData: (m: string) => (m === "text/plain" ? "win-v-snippet" : "") },
  };
  for (const fn of docHandlers.paste ?? []) fn(winVPasteEv);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(pastedPayloads.length, 1);
  assert.equal(pastedPayloads[0].plainText, "win-v-snippet");

  // Focus inside an <input> or nested contentEditable -> MUST NOT intercept!
  docMock.activeElement = inputEl;
  for (const fn of docHandlers.paste ?? []) {
    fn({
      target: inputEl,
      preventDefault() {},
      clipboardData: { items: [], getData: () => "ignored-input" },
    });
  }
  docMock.activeElement = contentEditableChild;
  for (const fn of docHandlers.paste ?? []) {
    fn({
      target: contentEditableChild,
      preventDefault() {},
      clipboardData: { items: [], getData: () => "ignored-ce" },
    });
  }
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(pastedPayloads.length, 1);

  // Clicking outside FilePort clears activePasteTarget -> subsequent paste on body MUST NOT intercept!
  docMock.activeElement = bodyEl;
  for (const fn of docHandlers.pointerdown ?? []) fn({ target: outsideEl });
  for (const fn of docHandlers.paste ?? []) {
    fn({
      target: bodyEl,
      preventDefault() {},
      clipboardData: { items: [], getData: () => "ignored-outside" },
    });
  }
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(pastedPayloads.length, 1);
  detach();

  // 6. StagedClipboardBrowserFile streams bytes, keeps lease open across retries, and closes explicitly on close()
  let closedId = "";
  const stagedData = new TextEncoder().encode("staged-bytes-123");
  const stagedFile = new transfers.StagedClipboardBrowserFile(
    {
      sessionOpen: async () => ({ session: "", initialDir: { dir: "", displayPath: "" } }),
      dirResolvePath: async () => ({ status: "not_found" }),
      dirList: async () => ({ items: [], nextCursor: null }),
      downloadPrepare: async () => ({ jobId: "" }),
      jobStatus: async () => ({ status: "completed" }),
      downloadRead: async (_t, off, len) => stagedData.subarray(off, Math.min(stagedData.byteLength, off + len)),
      downloadRead64: async () => ({ data: "", bytesRead: 0, eof: true }),
      downloadClose: async (t) => {
        closedId = t;
      },
      trashPut: async () => ({ conflicts: [] }),
      opStatus: async () => ({ found: false }),
    },
    "f".repeat(64),
    "clip.bin",
    stagedData.byteLength,
  );
  const readBuf = await stagedFile.slice(0, stagedData.byteLength).arrayBuffer();
  assert.equal(Buffer.from(readBuf).toString("utf8"), "staged-bytes-123");
  // Lease stays open after final slice so final-chunk / Keep Both conflict retries succeed!
  assert.equal(closedId, "");
  await stagedFile.close();
  assert.equal(closedId, "f".repeat(64));
});

test("resolveEntryVisual provides distinct extension/folder icons & Paseo-safe SVGs across themes", async () => {
  const { web } = await loadClientModules();

  const samples: Array<{
    name: string;
    kind: "file" | "directory" | "link";
    expectedKind: string;
    linkTargetKind?: "file" | "directory";
  }> = [
    { name: "client", kind: "directory", expectedKind: "dir-src" },
    { name: "server", kind: "directory", expectedKind: "dir-server" },
    { name: "shared", kind: "directory", expectedKind: "dir-shared" },
    { name: "tests", kind: "directory", expectedKind: "dir-test" },
    { name: "docs", kind: "directory", expectedKind: "dir-docs" },
    { name: "scripts", kind: "directory", expectedKind: "dir-config" },
    { name: "assets", kind: "directory", expectedKind: "dir-assets" },
    { name: "index.server.ts", kind: "file", expectedKind: "ts" },
    { name: "index.client.tsx", kind: "file", expectedKind: "tsx" },
    { name: "eslint.config.mjs", kind: "file", expectedKind: "lint-config" },
    { name: "package.json", kind: "file", expectedKind: "package-json" },
    { name: "package-lock.json", kind: "file", expectedKind: "lock" },
    { name: "tsconfig.json", kind: "file", expectedKind: "tsconfig" },
    { name: "paseo-plugin.json", kind: "file", expectedKind: "plugin-json" },
    { name: "README.zh-CN.md", kind: "file", expectedKind: "markdown" },
    { name: "LICENSE", kind: "file", expectedKind: "license" },
    { name: "config.yaml", kind: "file", expectedKind: "yaml" },
    { name: "banner.png", kind: "file", expectedKind: "image" },
    { name: "deploy.sh", kind: "file", expectedKind: "shell" },
    { name: "main.py", kind: "file", expectedKind: "python" },
    { name: "lib.rs", kind: "file", expectedKind: "rust" },
    { name: "server.go", kind: "file", expectedKind: "go" },
    { name: "archive.tar.gz", kind: "file", expectedKind: "archive" },
    { name: "alias-dir", kind: "link", linkTargetKind: "directory", expectedKind: "dir-symlink" },
  ];

  const distinctDarkColors = new Set<string>();
  const distinctSvgs = new Set<string>();
  for (const sample of samples) {
    assert.equal(web.classifyEntryIconKind(sample), sample.expectedKind);
    const darkVis = web.resolveEntryVisual(sample, false, "#0d0f12");
    const lightVis = web.resolveEntryVisual(sample, false, "#ffffff");
    assert.equal(darkVis.kindKey, sample.expectedKind);
    assert.notEqual(darkVis.color, lightVis.color, `Expected theme-adapted color for ${sample.name}`);
    assert.ok(darkVis.icon.svg.startsWith("<svg "));
    assert.equal(/<(script|style|foreignObject)/i.test(darkVis.icon.svg), false);
    assert.equal(/\son[a-z]+\s*=|javascript:/i.test(darkVis.icon.svg), false);
    distinctDarkColors.add(darkVis.color);
    distinctSvgs.add(darkVis.icon.svg);
  }
  assert.ok(distinctDarkColors.size >= 10, "Expected rich multi-color differentiation across entry types");
  assert.ok(distinctSvgs.size >= 18, "Expected distinct vector glyphs across entry types");

  // Expanded folder SVG differs visually from collapsed folder SVG
  const closedFolder = web.resolveEntryVisual({ name: "client", kind: "directory" }, false, "#0d0f12");
  const openFolder = web.resolveEntryVisual({ name: "client", kind: "directory" }, true, "#0d0f12");
  assert.notEqual(closedFolder.icon.svg, openFolder.icon.svg);

  // Prototype-property folder names must NEVER crash or leak Object.prototype methods!
  for (const protoName of ["constructor", "__proto__", "toString", "valueOf"]) {
    const visual = web.resolveEntryVisual({ name: protoName, kind: "directory" }, false, "#0d0f12");
    assert.equal(visual.kindKey, "dir-default");
    assert.ok(visual.icon.svg.startsWith("<svg "));
  }

  // Diff palette adapts cleanly between dark and light themes
  const darkDiff = web.resolveDiffPalette("#0d0f12");
  const lightDiff = web.resolveDiffPalette("#ffffff");
  assert.notEqual(darkDiff.addRowBg, lightDiff.addRowBg);
});

test("computeVisibleBreadcrumbs keeps current directory visible and collapses middle ancestors into ellipsis", async () => {
  const { web } = await loadClientModules();
  const segs = [
    { label: "/", displayPath: "/", authorized: false },
    { label: "Users", displayPath: "/Users", authorized: false },
    { label: "victel", displayPath: "/Users/victel", authorized: false },
    { label: "Downloads", displayPath: "/Users/victel/Downloads", authorized: true },
    { label: "File", displayPath: "/Users/victel/Downloads/File", authorized: true },
  ];

  // Wide bar shows every segment without ellipsis
  const wide = web.computeVisibleBreadcrumbs(segs, 600);
  assert.equal(wide.length, 5);
  assert.equal(wide.some((item) => item.kind === "ellipsis"), false);
  const wideLast = wide[wide.length - 1];
  assert.equal(wideLast.kind, "segment");
  assert.equal(wideLast.segment.label, "File");

  // Narrow sidebar bar collapses middle segments while keeping `File` ALWAYS visible!
  const narrow = web.computeVisibleBreadcrumbs(segs, 165);
  const ellipsis = narrow.find((item) => item.kind === "ellipsis");
  assert.ok(ellipsis && ellipsis.kind === "ellipsis", "Expected middle ellipsis on narrow width");
  assert.ok(ellipsis.hiddenSegments.length >= 1);
  const last = narrow[narrow.length - 1];
  assert.equal(last.kind, "segment");
  assert.equal(last.segment.label, "File");
  assert.equal(last.isCurrent, true);

  // Ultra-narrow bar still keeps `…` + current directory cleanly
  const tiny = web.computeVisibleBreadcrumbs(segs, 85);
  const tinyLast = tiny[tiny.length - 1];
  assert.equal(tinyLast.kind, "segment");
  assert.equal(tinyLast.segment.label, "File");
});

test("extractActiveFileFromWorkspaceLayoutJson and subscribeActiveWorkspaceFile track Paseo editor tabs accurately", async () => {
  const docHandlers: Record<string, Array<(ev: unknown) => void>> = {};
  const docMock = {
    addEventListener(type: string, fn: (ev: unknown) => void) {
      (docHandlers[type] ??= []).push(fn);
    },
    removeEventListener(type: string, fn: (ev: unknown) => void) {
      docHandlers[type] = (docHandlers[type] ?? []).filter((f) => f !== fn);
    },
  };
  const { web } = await loadClientModules({ withLocalStorage: true, documentMock: docMock });

  assert.equal(
    web.resolveWorkspaceTabFilePath("client/panel.tsx#L42", "/Users/victel/Downloads/File", "posix"),
    "/Users/victel/Downloads/File/client/panel.tsx",
  );
  assert.equal(
    web.resolveWorkspaceTabFilePath("docs/report#final.md", "/Users/victel/Downloads/File", "posix"),
    "/Users/victel/Downloads/File/docs/report#final.md",
  );
  assert.equal(
    web.resolveWorkspaceTabFilePath("docs/report#final.md#L12-L24", "/Users/victel/Downloads/File", "posix"),
    "/Users/victel/Downloads/File/docs/report#final.md",
  );
  assert.equal(
    web.resolveWorkspaceTabFilePath("/Users/victel/Downloads/File/README.zh-CN.md", "/Users/victel/Downloads/File", "posix"),
    "/Users/victel/Downloads/File/README.zh-CN.md",
  );
  assert.equal(
    web.resolveWorkspaceTabFilePath("src/index.ts", "C:\\Users\\alice\\repo", "win32"),
    "C:\\Users\\alice\\repo\\src\\index.ts",
  );

  const makeLayout = (focusedPaneId: string, mainFocusedTabId: string) =>
    JSON.stringify({
      state: {
        explorerSidebarPaneIdByWorkspace: { "srv_local:wks_1": "pane_explorer" },
        layoutByWorkspace: {
          "srv_local:wks_1": {
            focusedPaneId,
            root: {
              kind: "group",
              group: {
                id: "g_root",
                direction: "horizontal",
                sizes: [0.25, 0.75],
                children: [
                  {
                    kind: "pane",
                    pane: {
                      id: "pane_explorer",
                      tabIds: ["tab_folder"],
                      focusedTabId: "tab_folder",
                      tabs: [
                        {
                          tabId: "tab_folder",
                          target: { kind: "plugin", pluginId: "folder", panelId: "browser", context: "workspace" },
                        },
                      ],
                    },
                  },
                  {
                    kind: "pane",
                    pane: {
                      id: "pane_main",
                      tabIds: ["tab_1", "tab_2", "tab_chat"],
                      focusedTabId: mainFocusedTabId,
                      tabs: [
                        { tabId: "tab_1", target: { kind: "file", path: "tsconfig.json" } },
                        { tabId: "tab_2", target: { kind: "file", path: "README.zh-CN.md" } },
                        { tabId: "tab_chat", target: { kind: "agent", agentId: "agt_1" } },
                      ],
                    },
                  },
                ],
              },
            },
          },
        },
      },
      version: 1,
    });

  // Direct parsing: active editor tab `README.zh-CN.md`
  const snap1 = web.extractActiveFileFromWorkspaceLayoutJson(makeLayout("pane_main", "tab_2"), "srv_local", "wks_1");
  assert.equal(snap1.filePath, "README.zh-CN.md");
  assert.equal(snap1.editorFocused, true);

  // Explorer sidebar focused: still resolves the open editor pane's focused file tab with editorFocused=false
  const snap2 = web.extractActiveFileFromWorkspaceLayoutJson(makeLayout("pane_explorer", "tab_2"), "srv_local", "wks_1");
  assert.equal(snap2.filePath, "README.zh-CN.md");
  assert.equal(snap2.editorFocused, false);

  // Non-file tab focused in main pane -> returns null
  const snap3 = web.extractActiveFileFromWorkspaceLayoutJson(makeLayout("pane_main", "tab_chat"), "srv_local", "wks_1");
  assert.equal(snap3.filePath, null);
});

test("buildAlignedDiffRows pairs modifications side-by-side, computes inline spans, and collapses unchanged blocks", async () => {
  const { editor } = await loadClientModules();

  const span = editor.computeInlineChangeSpan("const version = '0.1.0';", "const version = '0.2.0';");
  assert.ok(span);
  assert.equal("const version = '0.1.0';".slice(span.prefixLen, span.leftChangeEnd), "1");
  assert.equal("const version = '0.2.0';".slice(span.prefixLen, span.rightChangeEnd), "2");

  const leftLines = Array.from({ length: 25 }, (_, i) => `line ${i + 1}`);
  const rightLines = [...leftLines];
  rightLines[2] = "line 3 UPDATED";
  rightLines[22] = "line 23 CHANGED";

  const diff = editor.computeLineDiff(leftLines.join("\n"), rightLines.join("\n"));
  const collapsed = editor.buildAlignedDiffRows(diff, { collapseUnchanged: true, contextLines: 2 });
  assert.equal(collapsed.hunkCount, 2);
  assert.equal(collapsed.added, 2);
  assert.equal(collapsed.removed, 2);
  const collapsedRow = collapsed.rows.find((r) => r.kind === "collapsed");
  assert.ok(collapsedRow && collapsedRow.kind === "collapsed");
  assert.ok(collapsedRow.hiddenCount >= 10);

  // Expanding that specific collapsed block reveals its hidden lines
  const expanded = editor.buildAlignedDiffRows(diff, {
    collapseUnchanged: true,
    contextLines: 2,
    expandedBlocks: new Set([collapsedRow.blockId]),
  });
  assert.equal(
    expanded.rows.some((r) => r.kind === "collapsed" && r.blockId === collapsedRow.blockId),
    false,
  );
  const changeRows = expanded.rows.filter((r) => r.kind === "change");
  assert.equal(changeRows.length, 2);
  assert.ok(changeRows[0].kind === "change" && changeRows[0].left && changeRows[0].right && changeRows[0].inlineSpan);
});

test("detectClientOs classifies Windows/macOS/Linux desktops and excludes mobile and ChromeOS clients", async () => {
  const winPlat = await loadClientModules({
    navigatorMock: {
      platform: "Win32",
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Electron/31.0.0",
    },
  });
  assert.equal(winPlat.web.detectClientOs(), "win32");
  assert.equal(winPlat.web.detectClientWindowsLike(), true);
  assert.equal(winPlat.web.detectClientMacLike(), false);

  const winUad = await loadClientModules({
    navigatorMock: { userAgentData: { platform: "Windows", mobile: false } },
  });
  assert.equal(winUad.web.detectClientOs(), "win32");

  const macPlat = await loadClientModules({
    navigatorMock: {
      platform: "MacIntel",
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    },
  });
  assert.equal(macPlat.web.detectClientOs(), "darwin");
  assert.equal(macPlat.web.detectClientMacLike(), true);
  assert.equal(macPlat.web.detectClientWindowsLike(), false);

  const macUad = await loadClientModules({
    navigatorMock: { userAgentData: { platform: "macOS", mobile: false } },
  });
  assert.equal(macUad.web.detectClientOs(), "darwin");

  const linuxPlat = await loadClientModules({
    navigatorMock: {
      platform: "Linux x86_64",
      userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    },
  });
  assert.equal(linuxPlat.web.detectClientOs(), "linux");

  // iPhone / iPad UAs contain "Mac OS X" and MUST NOT be misclassified as macOS desktop!
  const iphone = await loadClientModules({
    navigatorMock: {
      platform: "iPhone",
      userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15",
    },
  });
  assert.equal(iphone.web.detectClientOs(), null);
  assert.equal(iphone.web.detectClientMacLike(), false);

  const ipad = await loadClientModules({
    navigatorMock: {
      platform: "iPad",
      userAgent: "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15",
    },
  });
  assert.equal(ipad.web.detectClientOs(), null);

  // iPadOS Safari in Desktop Mode reports `MacIntel` + Macintosh UA, distinguished by `maxTouchPoints > 1`!
  const ipadDesktopMode = await loadClientModules({
    navigatorMock: {
      platform: "MacIntel",
      maxTouchPoints: 5,
      userAgent:
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    },
  });
  assert.equal(ipadDesktopMode.web.detectClientOs(), null);
  assert.equal(ipadDesktopMode.web.detectClientMacLike(), false);

  // Windows touchscreen laptops have `maxTouchPoints > 1` and MUST still classify as `win32`!
  const winTouch = await loadClientModules({
    navigatorMock: {
      platform: "Win32",
      maxTouchPoints: 10,
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Electron/31.0.0",
    },
  });
  assert.equal(winTouch.web.detectClientOs(), "win32");

  // Android UA contains "Linux" and MUST return null!
  const android = await loadClientModules({
    navigatorMock: {
      platform: "Linux armv8l",
      userAgent: "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Mobile Safari/537.36",
    },
  });
  assert.equal(android.web.detectClientOs(), null);

  const mobileHint = await loadClientModules({
    navigatorMock: { userAgentData: { platform: "Windows", mobile: true } },
  });
  assert.equal(mobileHint.web.detectClientOs(), null);

  const chromeOs = await loadClientModules({
    navigatorMock: {
      platform: "Linux x86_64",
      userAgent: "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36",
    },
  });
  assert.equal(chromeOs.web.detectClientOs(), null);

  const rnIos = await loadClientModules({ platformOs: "ios" });
  assert.equal(rnIos.web.detectClientOs(), null);

  const rnAndroid = await loadClientModules({ platformOs: "android" });
  assert.equal(rnAndroid.web.detectClientOs(), null);

  const noNav = await loadClientModules();
  assert.equal(noNav.web.detectClientOs(), null);
});

test("resolveUnifiedDesktopBridge requires positive locality evidence, supports loopback/SMB without peers, and keeps unverified discovery read-only", async () => {
  const makeCaps = (os: "win32" | "darwin" | "linux", hostname: string, hasGui: boolean) => ({
    hostInstanceId: (os === "win32" ? "a" : os === "darwin" ? "b" : "c").repeat(64),
    os,
    pathFlavor: (os === "win32" ? "win32" : "posix") as "win32" | "posix",
    hostname,
    homePath: os === "win32" ? "C:\\Users\\victel" : os === "darwin" ? "/Users/victel" : "/home/ubuntu",
    allowWiderRootGrants: true,
    supportsNativeDesktopOpen: hasGui,
    desktopOpenUnavailableReason: hasGui ? null : "Headless session",
    availableTerminals: os === "win32" ? ["wt"] : ["Terminal"],
    fileManagerLabel: (os === "win32" ? "explorer" : os === "darwin" ? "finder" : "files") as
      | "explorer"
      | "finder"
      | "files",
  });

  const makeBridge = (opts: {
    key: string;
    hostId: string;
    label?: string;
    os: "win32" | "darwin" | "linux";
    hostname: string;
    hasGui: boolean;
    connectedHosts?: Array<{ serverId: string; label: string | null; targetDescription: string }>;
    mounts?: Array<{
      mountId: string;
      protocol: "smb" | "sshfs";
      localMountpoint: string;
      remoteUri: null;
      remoteHost: string;
      remoteUser: string | null;
      remotePort: number | null;
      remotePrefix: string | null;
      mountRoot: string | null;
      fsType: string;
      requiresExplicitMapping: boolean;
      supportsPosixCwd: boolean;
      note: string | null;
    }>;
    readOnlyMappings?: Array<import("../../shared/schemas").MountMapping>;
    throwOnMutatingListMappings?: boolean;
    onRefresh?: () => void;
  }) => {
    const caps = makeCaps(opts.os, opts.hostname, opts.hasGui);
    const info = {
      capabilities: caps,
      selfServerId: opts.hostId,
      connectedHosts: opts.connectedHosts ?? [],
    };
    return {
      key: opts.key,
      hostId: opts.hostId,
      label: opts.label,
      cachedInfo: info,
      refreshInfo: async () => {
        opts.onRefresh?.();
        return info;
      },
      executeDesktop: async () => ({
        status: "launched" as const,
        effectiveAction: "reveal" as const,
        targetLabel: opts.os === "win32" ? "File Explorer" : "Finder",
        resolvedLocalPath: null,
        detail: null,
        reason: null,
        candidates: [],
      }),
      discoverMounts: async () => ({
        mounts: opts.mounts ?? [],
        scannedAt: new Date().toISOString(),
        capabilities: caps,
      }),
      listMappingsReadOnly: async () => ({ revision: "rev-ro-0", mappings: opts.readOnlyMappings ?? [] }),
      listMappings: async () => {
        if (opts.throwOnMutatingListMappings) {
          throw new Error("Must NOT invoke mutating listMappings() during candidate selection");
        }
        return { revision: "rev-0", mappings: opts.readOnlyMappings ?? [] };
      },
      saveMapping: async () => ({ status: "saved" as const, revision: "rev-1", mappings: [] }),
      removeMapping: async () => ({ status: "saved" as const, revision: "rev-2", mappings: [] }),
    };
  };

  let winProbeCount = 0;
  let winLaunchCalls: Array<{ command?: string; args?: string[] }> = [];
  let linuxVpsCreateCount = 0;
  let emptyLinuxCreateCount = 0;
  let failWinHostsList = false;

  const mockClients = new Map<string, unknown>([
    [
      "srv_EOyeh9sHz3wP",
      {
        hosts: {
          list: async () => {
            if (failWinHostsList) throw new Error("hosts.list unavailable");
            return {
              self: { serverId: "srv_EOyeh9sHz3wP", label: "DESKTOP-KIEL7HL" },
              hosts: [],
            };
          },
        },
        workspaces: {
          list: async () => ({
            entries: [
              {
                id: "wks_win_user",
                name: "Local Project",
                workspaceDirectory: "C:\\Users\\victel\\Code",
              },
            ],
          }),
          create: async () => ({ id: "wks_win_bridge", directory: "C:\\Windows" }),
        },
        terminals: {
          create: async (opts: { name?: string; command?: string; args?: string[] }) => {
            const winDesktopProbeLines = [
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
              winProbeCount += 1;
              return {
                id: `term-win-${winProbeCount}`,
                capture: async () => ({
                  lines: winDesktopProbeLines,
                  totalLines: 10,
                }),
                kill: async () => {},
              };
            }
            if (opts.name === "FilePort Verify") {
              return {
                id: `term-win-verify-${winLaunchCalls.length}`,
                capture: async () => ({
                  lines: buildMockCanonicalVerifyLines(opts, (p) => p, winDesktopProbeLines),
                  totalLines: 1,
                }),
                kill: async () => {},
              };
            }
            winLaunchCalls.push(opts);
            return makeMockVerifiedLaunchHandle(opts, `term-win-launch-${winLaunchCalls.length}`);
          },
        },
      },
    ],
    [
      "srv_ubuntu_vps",
      {
        hosts: {
          list: async () => ({
            self: { serverId: "srv_ubuntu_vps", label: "Ubuntu VPS" },
            hosts: [],
          }),
        },
        workspaces: {
          list: async () => ({
            entries: [{ id: "wks_linux_1", name: "Backend", workspaceDirectory: "/home/ubuntu/backend" }],
          }),
          create: async () => {
            linuxVpsCreateCount += 1;
            return { id: "wks_linux_bad", directory: "/tmp" };
          },
        },
        terminals: {
          create: async () => {
            throw new Error("Must NOT spawn probe terminal on unverified Linux VPS");
          },
        },
      },
    ],
    [
      "srv_empty_linux",
      {
        hosts: {
          list: async () => ({
            self: { serverId: "srv_empty_linux", label: "Empty Linux" },
            hosts: [],
          }),
        },
        workspaces: {
          list: async () => ({ entries: [] }),
          create: async () => {
            emptyLinuxCreateCount += 1;
            return { id: "wks_empty_bad", directory: "/tmp" };
          },
        },
        terminals: {
          create: async () => {
            throw new Error("Must NOT spawn probe terminal on unverified 0-workspace Linux host");
          },
        },
      },
    ],
  ]);

  // Seed real Paseo v0.18.1 `@paseo:daemon-registry` host profiles (local Windows directPipe + relay,
  // remoteSsh macOS with user@host + sshPort, remote directTcp Windows).
  const paseoProfilesJson = JSON.stringify([
    {
      serverId: "srv_EOyeh9sHz3wP",
      label: "DESKTOP-KIEL7HL",
      connections: [
        { id: "conn-pipe", type: "directPipe", path: "\\\\.\\pipe\\paseo-daemon" },
        { id: "conn-relay", type: "relay", relayEndpoint: "wss://relay.paseo.sh", daemonPublicKeyB64: "abc" },
      ],
      preferredConnectionId: "conn-pipe",
    },
    {
      serverId: "srv_imac",
      label: "victel的iMac",
      connections: [
        { id: "conn-ssh", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 2222, daemonPort: 6767 },
      ],
      preferredConnectionId: "conn-ssh",
    },
    {
      serverId: "srv_remote_win",
      label: "Remote Win",
      connections: [
        { id: "conn-tcp", type: "directTcp", endpoint: "10.0.0.99:6767" },
      ],
      preferredConnectionId: "conn-tcp",
    },
  ]);

  const { web, localDesktop, storageMap } = await loadClientModules({
    paseoClients: mockClients,
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": paseoProfilesJson,
      "unrelated-app-state": JSON.stringify([
        { serverId: "srv_remote_win", connections: [{ id: "spoof", type: "directPipe", path: "\\\\.\\pipe\\fake" }] },
      ]),
    },
    navigatorMock: {
      platform: "Win32",
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Electron/31.0.0",
    },
  });

  // Verify real Paseo v0.18.1 registry parser:
  // - directPipe + secondary relay -> isLoopback: true
  // - directSocket + secondary relay -> isLoopback: true
  // - remoteSsh (`user@host` + `sshPort`) -> isLoopback: false + real sshTargetHint + address
  // - remoteSsh targeting 127.0.0.1 + loopback directTcp tunnel -> STILL isLoopback: false!
  // - relay-only & routed -> isLoopback: false
  // - unrelated localStorage keys are completely ignored!
  const registryParsed = web.parsePaseoDaemonRegistryJson(
    JSON.stringify([
      {
        serverId: "srv_mac_local",
        connections: [
          { id: "sock", type: "directSocket", path: "/Users/alice/.paseo/daemon.sock" },
          { id: "rel", type: "relay", relayEndpoint: "wss://relay.paseo.sh", daemonPublicKeyB64: "xyz" },
        ],
      },
      {
        serverId: "srv_tunnel_imac",
        connections: [
          { id: "tun-ssh", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 2222, daemonPort: 6767 },
          { id: "tun-tcp", type: "directTcp", endpoint: "127.0.0.1:54321" },
        ],
      },
      {
        serverId: "srv_loopback_ssh",
        connections: [{ id: "l-ssh", type: "remoteSsh", host: "alice@127.0.0.1", sshPort: 2200, daemonPort: 6767 }],
      },
      {
        serverId: "srv_relay_only",
        connections: [{ id: "r1", type: "relay", relayEndpoint: "wss://relay.paseo.sh", daemonPublicKeyB64: "k" }],
      },
      {
        serverId: "srv_routed",
        connections: [{ id: "rt1", type: "routed", viaServerId: "srv_mac_local" }],
      },
    ]),
  );
  assert.equal(registryParsed.get("srv_mac_local")?.isLoopback, true);
  assert.equal(registryParsed.get("srv_tunnel_imac")?.isLoopback, false);
  assertDeepEqualPlain(registryParsed.get("srv_tunnel_imac")?.addresses, ["192.168.137.12"]);
  assert.equal(registryParsed.get("srv_tunnel_imac")?.sshTargetHint, "ssh://victel@192.168.137.12:2222");
  assert.equal(registryParsed.get("srv_loopback_ssh")?.isLoopback, false);
  assertDeepEqualPlain(registryParsed.get("srv_loopback_ssh")?.addresses, []);
  assert.equal(registryParsed.get("srv_loopback_ssh")?.sshTargetHint, "ssh://alice@127.0.0.1:2200");
  assert.equal(registryParsed.get("srv_relay_only")?.isLoopback, false);
  assert.equal(registryParsed.get("srv_routed")?.isLoopback, false);
  assert.equal(web.readPaseoHostEndpoints().get("srv_remote_win")?.isLoopback, false, "Unrelated localStorage keys must be ignored");

  const unregImac = web.registerDesktopHostBridge(
    makeBridge({
      key: "imac-gui",
      hostId: "srv_imac",
      label: "victel的iMac",
      os: "darwin",
      hostname: "victel-imac.local",
      hasGui: true,
    }),
  );

  try {
    // 1. User's exact zero-install scenario (+ registered REMOTE Windows daemon MUST NOT preempt loopback local PC!):
    localDesktop.clearZeroInstallDesktopCache();
    winLaunchCalls = [];
    const unregRemoteWin = web.registerDesktopHostBridge(
      makeBridge({
        key: "remote-win-gui",
        hostId: "srv_remote_win",
        label: "Remote Win",
        os: "win32",
        hostname: "REMOTE-WIN",
        hasGui: true,
      }),
    );
    try {
      const multiHosts = [
        { serverId: "srv_ubuntu_vps", label: "Ubuntu VPS", status: "online" as const },
        { serverId: "srv_empty_linux", label: "Empty Linux", status: "online" as const },
        { serverId: "srv_remote_win", label: "Remote Win", status: "online" as const },
        { serverId: "srv_EOyeh9sHz3wP", label: "DESKTOP-KIEL7HL", status: "online" as const },
        { serverId: "srv_imac", label: "victel的iMac", status: "online" as const },
      ];
      const autoWin = await localDesktop.resolveUnifiedDesktopBridge({
        currentHostId: "srv_imac",
        hosts: multiHosts,
        currentHostOs: "darwin",
        currentHostHasGui: true,
      });
      assert.ok(autoWin, "Expected loopback Windows local desktop to win over unverified remote Windows daemon");
      assert.equal(autoWin.isLocalSelf, false);
      assert.equal(autoWin.bridge.hostId, "srv_EOyeh9sHz3wP");
      assert.equal(autoWin.bridge.label, "DESKTOP-KIEL7HL");
      assert.equal(linuxVpsCreateCount, 0, "Must NEVER create workspace on unverified Linux VPS");
      assert.equal(emptyLinuxCreateCount, 0, "Must NEVER create workspace on unverified 0-workspace Linux host");

      // Finding #10: SMB share `\\192.168.137.12\victel` resolves against `srv_imac` even with `victel-imac.local` hostname & no peer hint!
      const execRes = await autoWin.bridge.executeDesktop({
        mode: "remote_mount",
        remoteHostId: "srv_imac",
        remoteHostName: "victel-imac.local",
        remoteHomePath: "/Users/victel",
        sshTargetHint: autoWin.sshTargetHint,
        remotePath: "/Users/victel/Downloads/File/README.md",
        remoteParentDir: "/Users/victel/Downloads/File",
        remoteFlavor: "posix",
        targetKind: "file",
        action: "open-native-terminal",
      });
      assert.equal(execRes.status, "launched", `Expected SMB Z:\\ terminal to launch, got: ${JSON.stringify(execRes)}`);
      assert.equal(execRes.resolvedLocalPath, "Z:\\Downloads\\File\\README.md");
      assert.ok(
        winLaunchCalls.some((c) => {
          const d = extractVerifiedLaunchDetails(c);
          return d !== null && d.action === "open-native-terminal" && d.lexicalTarget === "Z:\\Downloads\\File\\README.md";
        }),
        "Expected daemon-side verified Windows terminal launch for Z:\\Downloads\\File\\README.md",
      );

      // Auto-materialize also discovers & saves `/Users/victel -> Z:\` via host endpoint address `192.168.137.12`!
      const matRes = await localDesktop.autoMaterializeMountMappings({
        bridge: autoWin.bridge,
        remoteHostId: "srv_imac",
        remoteHostLabel: "victel的iMac",
        remoteHomePath: "/Users/victel",
        remoteHostName: "victel-imac.local",
        sshTargetHint: autoWin.sshTargetHint,
        remoteFlavor: "posix",
      });
      assert.equal(matRes.addedCount, 1);
      assert.equal(matRes.mappings[0]?.localPrefix, "Z:\\");
      assert.equal(matRes.mappings[0]?.remotePrefix, "/Users/victel");
    } finally {
      unregRemoteWin();
    }

    // 2. Without positive locality evidence (no loopback metadata, no peer link, no saved mapping, no matching mount),
    //    auto-detect MUST fail closed (null) for BOTH registered remote Windows daemons AND zero-install hosts!
    storageMap.delete("@paseo:daemon-registry");
    localDesktop.clearZeroInstallDesktopCache();
    const unregUnverifiedWin = web.registerDesktopHostBridge(
      makeBridge({
        key: "unverified-remote-win",
        hostId: "srv_remote_win",
        label: "Remote Win",
        os: "win32",
        hostname: "REMOTE-WIN",
        hasGui: true,
      }),
    );
    try {
      const probesBeforeFailClosed = winProbeCount;
      const failClosed = await localDesktop.resolveUnifiedDesktopBridge({
        currentHostId: "srv_imac",
        hosts: [
          { serverId: "srv_remote_win", label: "Remote Win", status: "online" },
          { serverId: "srv_EOyeh9sHz3wP", label: "DESKTOP-KIEL7HL", status: "online" },
          { serverId: "srv_imac", label: "victel的iMac", status: "online" },
        ],
        currentHostOs: "darwin",
        currentHostHasGui: true,
      });
      assert.equal(failClosed, null, "Must fail closed when no host has positive locality/peer/mapping/mount proof");
      assert.equal(winProbeCount, probesBeforeFailClosed, "Must NOT spawn zero-install probes on unverified hosts");
      assert.equal(emptyLinuxCreateCount, 0);
    } finally {
      unregUnverifiedWin();
    }

    // Restore Paseo loopback profile for dual-install, local-self, offline, and non-GUI tests!
    storageMap.set("@paseo:daemon-registry", paseoProfilesJson);

    // 3. Dual-install scenario (loopback registered GUI Windows bridge): 0 zero-install probes, backfills label, respects forceRefresh!
    localDesktop.clearZeroInstallDesktopCache();
    const probesBeforeDual = winProbeCount;
    let winRefreshCalls = 0;
    const unregWinGui = web.registerDesktopHostBridge(
      makeBridge({
        key: "win-gui",
        hostId: "srv_EOyeh9sHz3wP",
        os: "win32",
        hostname: "DESKTOP-KIEL7HL",
        hasGui: true,
        onRefresh: () => {
          winRefreshCalls += 1;
        },
      }),
    );
    try {
      const dual = await localDesktop.resolveUnifiedDesktopBridge({
        currentHostId: "srv_imac",
        hosts: [
          { serverId: "srv_EOyeh9sHz3wP", label: "DESKTOP-KIEL7HL", status: "online" },
          { serverId: "srv_imac", label: "victel的iMac", status: "online" },
        ],
        forceRefresh: true,
        currentHostOs: "darwin",
        currentHostHasGui: true,
      });
      assert.ok(dual);
      assert.equal(dual.isLocalSelf, false);
      assert.equal(dual.bridge.key, "win-gui");
      assert.equal(dual.bridge.label, "DESKTOP-KIEL7HL");
      assert.equal(winProbeCount, probesBeforeDual, "Registered loopback GUI bridge must resolve with 0 zero-install probes");
      assert.equal(winRefreshCalls, 1, "forceRefresh=true must refresh registered bridge info");

      // 4. Browsing local Windows host itself -> isLocalSelf: true with 0 probes!
      const localSelf = await localDesktop.resolveUnifiedDesktopBridge({
        currentHostId: "srv_EOyeh9sHz3wP",
        hosts: [
          { serverId: "srv_EOyeh9sHz3wP", label: "DESKTOP-KIEL7HL", status: "online" },
          { serverId: "srv_imac", label: "victel的iMac", status: "online" },
        ],
        currentHostOs: "win32",
        currentHostHasGui: true,
      });
      assert.ok(localSelf);
      assert.equal(localSelf.isLocalSelf, true);
      assert.equal(localSelf.bridge.hostId, "srv_EOyeh9sHz3wP");

      // 5. Offline Windows host -> never falls back to remote macOS as isLocalSelf!
      const whenOffline = await localDesktop.resolveUnifiedDesktopBridge({
        currentHostId: "srv_imac",
        hosts: [
          { serverId: "srv_EOyeh9sHz3wP", label: "DESKTOP-KIEL7HL", status: "offline" },
          { serverId: "srv_imac", label: "victel的iMac", status: "online" },
        ],
        currentHostOs: "darwin",
        currentHostHasGui: true,
      });
      assert.equal(whenOffline, null, "Must return null when local Windows host is offline");
    } finally {
      unregWinGui();
    }

    // 6. Finding #5: Registered Windows service reporting `supportsNativeDesktopOpen: false` MUST NOT be bypassed by zero-install!
    localDesktop.clearZeroInstallDesktopCache();
    const probesBeforeNoGui = winProbeCount;
    const unregWinService = web.registerDesktopHostBridge(
      makeBridge({
        key: "win-service-no-gui",
        hostId: "srv_EOyeh9sHz3wP",
        label: "DESKTOP-KIEL7HL",
        os: "win32",
        hostname: "DESKTOP-KIEL7HL",
        hasGui: false,
      }),
    );
    try {
      const noBypass = await localDesktop.resolveUnifiedDesktopBridge({
        currentHostId: "srv_imac",
        hosts: [
          { serverId: "srv_EOyeh9sHz3wP", label: "DESKTOP-KIEL7HL", status: "online" },
          { serverId: "srv_imac", label: "victel的iMac", status: "online" },
        ],
        currentHostOs: "darwin",
        currentHostHasGui: true,
      });
      assert.equal(noBypass, null, "Must NOT bypass registered daemon supportsNativeDesktopOpen=false via zero-install");
      assert.equal(winProbeCount, probesBeforeNoGui, "Must NOT spawn probe terminal on non-GUI registered service");
    } finally {
      unregWinService();
    }

    // 7. Finding #3: Read-only mapping selection uses `listMappingsReadOnly()` and NEVER calls mutating `listMappings()`!
    //    Seed TWO local directPipe Windows bridges so Tier 1 is ambiguous and Tier 3 read-only mapping uniquely tie-breaks to WIN-B!
    storageMap.set(
      "@paseo:daemon-registry",
      JSON.stringify([
        {
          serverId: "srv_win_a",
          label: "WIN-A",
          connections: [{ id: "pipe-a", type: "directPipe", path: "\\\\.\\pipe\\paseo-a" }],
        },
        {
          serverId: "srv_win_b",
          label: "WIN-B",
          connections: [{ id: "pipe-b", type: "directPipe", path: "\\\\.\\pipe\\paseo-b" }],
        },
        {
          serverId: "srv_imac",
          label: "victel的iMac",
          connections: [{ id: "ssh-imac", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    );
    localDesktop.clearZeroInstallDesktopCache();
    const unregWinA = web.registerDesktopHostBridge(
      makeBridge({
        key: "win-reg-a",
        hostId: "srv_win_a",
        label: "WIN-A",
        os: "win32",
        hostname: "WIN-A",
        hasGui: true,
        readOnlyMappings: [],
        throwOnMutatingListMappings: true,
      }),
    );
    const unregWinB = web.registerDesktopHostBridge(
      makeBridge({
        key: "win-reg-b",
        hostId: "srv_win_b",
        label: "WIN-B",
        os: "win32",
        hostname: "WIN-B",
        hasGui: true,
        readOnlyMappings: [
          {
            id: "map-ro-b",
            desktopHostId: "srv_win_b",
            remoteHostId: "srv_imac",
            remoteHostLabel: "victel的iMac",
            remotePrefix: "/Users/victel",
            remoteFlavor: "posix",
            remoteShellFlavor: "posix",
            localPrefix: "Z:\\",
            protocol: "smb",
            mountIdentity: null,
            sshHost: "192.168.137.12",
            sshUser: "victel",
            sshPort: null,
            enabled: true,
          },
        ],
        throwOnMutatingListMappings: true,
      }),
    );
    try {
      const viaReadOnlyMap = await localDesktop.resolveUnifiedDesktopBridge({
        currentHostId: "srv_imac",
        hosts: [
          { serverId: "srv_win_a", label: "WIN-A", status: "online" },
          { serverId: "srv_win_b", label: "WIN-B", status: "online" },
          { serverId: "srv_imac", label: "victel的iMac", status: "online" },
        ],
        currentHostOs: "darwin",
        currentHostHasGui: true,
      });
      assert.ok(viaReadOnlyMap, "Expected unique saved mapping on registered bridge to select WIN-B via read-only lookup");
      assert.equal(viaReadOnlyMap.bridge.hostId, "srv_win_b");
    } finally {
      unregWinA();
      unregWinB();
    }

    // 8. Resilience when `api.hosts.list()` fails for loopback host and explicit preferredDesktopHostId:
    storageMap.set("@paseo:daemon-registry", paseoProfilesJson);
    localDesktop.clearZeroInstallDesktopCache();
    failWinHostsList = true;
    const afterOnline = await localDesktop.resolveUnifiedDesktopBridge({
      currentHostId: "srv_imac",
      hosts: [
        { serverId: "srv_EOyeh9sHz3wP", label: "DESKTOP-KIEL7HL", status: "online" },
        { serverId: "srv_imac", label: "victel的iMac", status: "online" },
      ],
      currentHostOs: "darwin",
      currentHostHasGui: true,
    });
    assert.ok(afterOnline, "Loopback host must still auto-detect even if api.hosts.list() fails");
    assert.equal(afterOnline.bridge.hostId, "srv_EOyeh9sHz3wP");

    storageMap.delete("@paseo:daemon-registry");
    localDesktop.clearZeroInstallDesktopCache();
    const manualWhenHostsListFails = await localDesktop.resolveUnifiedDesktopBridge({
      currentHostId: "srv_imac",
      hosts: [
        { serverId: "srv_EOyeh9sHz3wP", label: "DESKTOP-KIEL7HL", status: "online" },
        { serverId: "srv_imac", label: "victel的iMac", status: "online" },
      ],
      preferredDesktopHostId: "srv_EOyeh9sHz3wP",
      currentHostOs: "darwin",
      currentHostHasGui: true,
    });
    assert.ok(manualWhenHostsListFails, "Explicit preferredDesktopHostId must work even if api.hosts.list() fails");
    assert.equal(manualWhenHostsListFails.bridge.hostId, "srv_EOyeh9sHz3wP");
  } finally {
    failWinHostsList = false;
    unregImac();
  }
});

test("zero-install discovery validates GUI sessions, probe completion, OS-guarded pref fallback, peer TTL expiry, overlapping probes, and per-desktop mapping scoping", async () => {
  // A. Mac client browsing remote Linux host with 0-workspace Linux daemon MUST NEVER create /tmp workspace (Finding #2)!
  let macLinuxCreateCalls = 0;
  let macLinuxTermCalls = 0;
  const macEnvNoMutate = await loadClientModules({
    paseoClients: new Map<string, unknown>([
      [
        "srv_empty_linux",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_empty_linux", label: "Linux" }, hosts: [] }) },
          workspaces: {
            list: async () => ({ entries: [] }),
            create: async () => {
              macLinuxCreateCalls += 1;
              return { id: "wks_bad", directory: "/tmp" };
            },
          },
          terminals: {
            create: async () => {
              macLinuxTermCalls += 1;
              return { id: "t", capture: async () => ({ lines: [], totalLines: 0 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
    withLocalStorage: true,
    navigatorMock: {
      platform: "MacIntel",
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    },
  });
  macEnvNoMutate.localDesktop.clearZeroInstallDesktopCache();
  const macRes = await macEnvNoMutate.localDesktop.resolveUnifiedDesktopBridge({
    currentHostId: "srv_remote_linux",
    hosts: [
      { serverId: "srv_empty_linux", label: "Empty Linux", status: "online" },
      { serverId: "srv_remote_linux", label: "Remote Linux", status: "online" },
    ],
    currentHostOs: "linux",
    currentHostHasGui: false,
  });
  assert.equal(macRes, null);
  assert.equal(macLinuxCreateCalls, 0, "Mac client MUST NOT create /tmp workspace on unverified 0-workspace Linux host");
  assert.equal(macLinuxTermCalls, 0, "Mac client MUST NOT spawn terminal on unverified 0-workspace Linux host");

  // B. Finding #5 (GUI=0 rejected) + Finding #6 (incomplete/timed-out probe rejected without poisoning cache)!
  let winProbeMode: "timeout" | "no_gui" | "ok" = "timeout";
  let macProbeMode: "timeout" | "ok" = "timeout";
  const origDateNow = Date.now;
  let nowMs = origDateNow();
  Date.now = () => nowMs;
  try {
    const probeGuardEnv = await loadClientModules({
      paseoClients: new Map<string, unknown>([
        [
          "srv_win_guard",
          {
            hosts: {
              list: async () => ({
                self: { serverId: "srv_win_guard", label: "Win Guard" },
                hosts: [{ serverId: "srv_imac", label: "iMac", targetDescription: "ssh://victel@192.168.137.12" }],
              }),
            },
            workspaces: {
              list: async () => ({
                entries: [{ id: "wks_w", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
              }),
              create: async () => ({ id: "wks_w", directory: "C:\\Windows" }),
            },
            terminals: {
              create: async () => ({
                id: "term-wg",
                capture: async () => {
                  if (winProbeMode === "timeout") {
                    nowMs += 5_000;
                    return { lines: [], totalLines: 0 };
                  }
                  return {
                    lines: [
                      "WIN32",
                      "HOME=C:\\Users\\victel",
                      winProbeMode === "no_gui" ? "GUI=0" : "GUI=1",
                      "===FP_SMB===",
                      "===FP_NET===",
                      "===FP_VOL_OK=1===",
                      "===FP_VOL===",
                      "===FP_SSH===",
                      "===FP_END===",
                    ],
                    totalLines: 7,
                  };
                },
                kill: async () => {},
              }),
            },
          },
        ],
        [
          "srv_mac_guard",
          {
            hosts: {
              list: async () => ({
                self: { serverId: "srv_mac_guard", label: "Mac Guard" },
                hosts: [{ serverId: "srv_linux", label: "Linux", targetDescription: "ssh://alice@10.0.0.2" }],
              }),
            },
            workspaces: {
              list: async () => ({
                entries: [{ id: "wks_m", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
              }),
              create: async () => ({ id: "wks_m", directory: "/tmp" }),
            },
            terminals: {
              create: async () => ({
                id: "term-mg",
                capture: async () => {
                  if (macProbeMode === "timeout") {
                    nowMs += 5_000;
                    return { lines: ["partial output without end marker"], totalLines: 1 };
                  }
                  return {
                    lines: [
                      "Darwin",
                      "HOME=/Users/alice",
                      "GUI=1",
                      "===FP_MNT_OK=1===",
                      "===FP_MNT===",
                      "===FP_GIO===",
                      "===FP_GVFS===",
                      "===FP_SSH===",
                      "===FP_END===",
                    ],
                    totalLines: 8,
                  };
                },
                kill: async () => {},
              }),
            },
          },
        ],
      ]),
      withLocalStorage: true,
      initialLocalStorage: {
        "@paseo:daemon-registry": JSON.stringify([
          {
            serverId: "srv_win_guard",
            label: "Win Guard",
            connections: [{ id: "pipe-wg", type: "directPipe", path: "\\\\.\\pipe\\paseo-daemon" }],
          },
          {
            serverId: "srv_imac",
            label: "iMac",
            connections: [{ id: "ssh-im", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
          },
        ]),
      },
      navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    });
    probeGuardEnv.localDesktop.clearZeroInstallDesktopCache();

    // Windows timed-out probe -> MUST return null (never assume win32 from workspace path!)
    const winTimedOut = await probeGuardEnv.localDesktop.warmZeroInstallLocalDesktop({
      currentHostId: "srv_imac",
      hosts: [
        { serverId: "srv_win_guard", label: "Win Guard", status: "online" },
        { serverId: "srv_imac", label: "iMac", status: "online" },
      ],
    });
    assert.equal(winTimedOut, null, "Timed-out Windows probe without ===FP_END=== must return null");

    // Windows Session 0 service (`GUI=0`) -> MUST return null!
    winProbeMode = "no_gui";
    const winNoGui = await probeGuardEnv.localDesktop.warmZeroInstallLocalDesktop({
      currentHostId: "srv_imac",
      hosts: [
        { serverId: "srv_win_guard", label: "Win Guard", status: "online" },
        { serverId: "srv_imac", label: "iMac", status: "online" },
      ],
      forceRefresh: true,
    });
    assert.equal(winNoGui, null, "Windows probe with GUI=0 (Session 0 service) must return null");

    // Once Windows returns GUI=1 -> succeeds cleanly!
    winProbeMode = "ok";
    const winOk = await probeGuardEnv.localDesktop.warmZeroInstallLocalDesktop({
      currentHostId: "srv_imac",
      hosts: [
        { serverId: "srv_win_guard", label: "Win Guard", status: "online" },
        { serverId: "srv_imac", label: "iMac", status: "online" },
      ],
      forceRefresh: true,
    });
    assert.ok(winOk);
    assert.equal(winOk.cachedInfo?.capabilities.supportsNativeDesktopOpen, true);

    // POSIX timed-out probe -> MUST NOT persist "other" or poison subsequent retries!
    const macTimedOut = await probeGuardEnv.localDesktop.warmZeroInstallLocalDesktop({
      currentHostId: "srv_linux",
      hosts: [
        { serverId: "srv_mac_guard", label: "Mac Guard", status: "online" },
        { serverId: "srv_linux", label: "Linux", status: "online" },
      ],
      preferredDesktopHostId: "srv_mac_guard",
    });
    assert.equal(macTimedOut, null, "Timed-out POSIX probe must return null");
    assert.equal(probeGuardEnv.web.readHostCapabilitiesMeta("srv_mac_guard"), null, "Timed-out POSIX probe must NOT cache os='other'");

    macProbeMode = "ok";
    const macRecovered = await probeGuardEnv.localDesktop.warmZeroInstallLocalDesktop({
      currentHostId: "srv_linux",
      hosts: [
        { serverId: "srv_mac_guard", label: "Mac Guard", status: "online" },
        { serverId: "srv_linux", label: "Linux", status: "online" },
      ],
      preferredDesktopHostId: "srv_mac_guard",
    });
    assert.ok(macRecovered, "Subsequent probe after timeout must recover without cache poisoning");
    assert.equal(macRecovered.cachedInfo?.capabilities.os, "darwin");

    // C. Finding #7: Offline preferredDesktopHostId MUST NOT disable clientOs guard for cross-OS fallback peer!
    const crossOsFallback = await probeGuardEnv.localDesktop.warmZeroInstallLocalDesktop({
      currentHostId: "srv_linux",
      hosts: [
        { serverId: "srv_offline_pref", label: "Offline Pref", status: "offline" },
        { serverId: "srv_mac_guard", label: "Mac Guard", status: "online" },
        { serverId: "srv_linux", label: "Linux", status: "online" },
      ],
      preferredDesktopHostId: "srv_offline_pref",
    });
    assert.equal(crossOsFallback, null, "Offline preferred host must NEVER disable clientOs guard for cross-OS fallback peer");
  } finally {
    Date.now = origDateNow;
  }

  // D. Finding #8 & #18: Peer removal after HOST_CACHE_TTL_MS invalidates Tier 2 peer-link cache hit!
  let peerStillAttached = true;
  let peerListCalls = 0;
  nowMs = origDateNow();
  Date.now = () => nowMs;
  try {
    const peerTtlEnv = await loadClientModules({
      paseoClients: new Map<string, unknown>([
        [
          "srv_win_ttl",
          {
            hosts: {
              list: async () => {
                peerListCalls += 1;
                return {
                  self: { serverId: "srv_win_ttl", label: "WIN-TTL" },
                  hosts: peerStillAttached
                    ? [{ serverId: "srv_imac_ttl", label: "iMac", targetDescription: "ssh://victel@192.168.137.12" }]
                    : [],
                };
              },
            },
            workspaces: {
              list: async () => ({
                entries: [{ id: "wks_ttl", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
              }),
              create: async () => ({ id: "wks_ttl", directory: "C:\\Windows" }),
            },
            terminals: {
              create: async () => ({
                id: "term-ttl",
                capture: async () => ({
                  lines: ["WIN32", "HOME=C:\\Users\\victel", "GUI=1", "===FP_SMB===", "===FP_NET===", "===FP_VOL_OK=1===", "===FP_VOL===", "===FP_SSH===", "===FP_END==="],
                  totalLines: 7,
                }),
                kill: async () => {},
              }),
            },
          },
        ],
      ]),
      withLocalStorage: true,
      initialLocalStorage: {
        "@paseo:daemon-registry": JSON.stringify([
          {
            serverId: "srv_win_ttl",
            label: "WIN-TTL",
            connections: [{ id: "pipe-ttl", type: "directPipe", path: "\\\\.\\pipe\\paseo-daemon" }],
          },
          {
            serverId: "srv_imac_ttl",
            label: "iMac",
            connections: [{ id: "ssh-ttl", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
          },
        ]),
      },
      navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    });
    peerTtlEnv.localDesktop.clearZeroInstallDesktopCache();

    const ttlHosts = [
      { serverId: "srv_win_ttl", label: "WIN-TTL", status: "online" as const },
      { serverId: "srv_imac_ttl", label: "iMac", status: "online" as const },
    ];
    const hit1 = await peerTtlEnv.localDesktop.warmZeroInstallLocalDesktop({
      currentHostId: "srv_imac_ttl",
      hosts: ttlHosts,
    });
    assert.ok(hit1);
    assert.equal(peerListCalls, 1);

    // Within TTL (5s later): 0ms cache hit without extra hosts.list() call
    nowMs += 5_000;
    const hit2 = await peerTtlEnv.localDesktop.warmZeroInstallLocalDesktop({
      currentHostId: "srv_imac_ttl",
      hosts: ttlHosts,
    });
    assert.ok(hit2);
    assert.equal(peerListCalls, 1);

    // Peer is removed & TTL (35s) expires -> MUST re-query hosts.list() and return null!
    peerStillAttached = false;
    nowMs += 35_000;
    const afterRemoval = await peerTtlEnv.localDesktop.warmZeroInstallLocalDesktop({
      currentHostId: "srv_imac_ttl",
      hosts: ttlHosts,
    });
    assert.equal(afterRemoval, null, "Removed SSH peer must stop winning after peer TTL expires");
    assert.equal(peerListCalls, 2);
  } finally {
    Date.now = origDateNow;
  }

  // E. Finding #9 & #18: Deferred overlapping normal + forced probes serialize per daemon and never commit stale mounts!
  const makeDeferred = () => {
    let resolveFn!: () => void;
    const promise = new Promise<void>((resolve) => {
      resolveFn = resolve;
    });
    return { promise, resolve: resolveFn };
  };
  let concurrentProbes = 0;
  let maxConcurrentProbes = 0;
  let probeSeq = 0;
  const firstProbeStarted = makeDeferred();
  const firstGate = makeDeferred();

  const overlapEnv = await loadClientModules({
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_overlap",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_overlap", label: "WIN-OVERLAP" },
              hosts: [{ serverId: "srv_imac", label: "iMac", targetDescription: "ssh://victel@192.168.137.12" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_ov", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_ov", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async () => {
              const mySeq = ++probeSeq;
              concurrentProbes += 1;
              if (concurrentProbes > maxConcurrentProbes) maxConcurrentProbes = concurrentProbes;
              return {
                id: `term-ov-${mySeq}`,
                capture: async () => {
                  if (mySeq === 1) {
                    firstProbeStarted.resolve();
                    await firstGate.promise;
                  }
                  const smb =
                    mySeq === 1
                      ? '[{"LocalPath":"X:","RemotePath":"\\\\\\\\192.168.137.12\\\\old","Status":"OK"}]'
                      : '[{"LocalPath":"Z:","RemotePath":"\\\\\\\\192.168.137.12\\\\victel","Status":"OK"}]';
                  return {
                    lines: ["WIN32", "HOME=C:\\Users\\victel", "GUI=1", "===FP_SMB===", smb, "===FP_NET===", "===FP_VOL_OK=1===", "===FP_VOL===", "===FP_SSH===", "===FP_END==="],
                    totalLines: 8,
                  };
                },
                kill: async () => {
                  concurrentProbes = Math.max(0, concurrentProbes - 1);
                },
              };
            },
          },
        },
      ],
    ]),
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_overlap",
          label: "WIN-OVERLAP",
          connections: [{ id: "pipe-ov", type: "directPipe", path: "\\\\.\\pipe\\paseo-daemon" }],
        },
        {
          serverId: "srv_imac",
          label: "iMac",
          connections: [{ id: "ssh-ov", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });
  overlapEnv.localDesktop.clearZeroInstallDesktopCache();

  const overlapHosts = [
    { serverId: "srv_win_overlap", label: "WIN-OVERLAP", status: "online" as const },
    { serverId: "srv_imac", label: "iMac", status: "online" as const },
  ];
  const pNormal = overlapEnv.localDesktop.warmZeroInstallLocalDesktop({
    currentHostId: "srv_imac",
    hosts: overlapHosts,
  });
  await firstProbeStarted.promise;
  const pForced = overlapEnv.localDesktop.warmZeroInstallLocalDesktop({
    currentHostId: "srv_imac",
    hosts: overlapHosts,
    forceRefresh: true,
  });
  // Yield a tick so pForced queues behind pNormal before releasing pNormal
  await new Promise<void>((resolve) => setTimeout(resolve, 10));
  firstGate.resolve();
  const [bNormal, bForced] = await Promise.all([pNormal, pForced]);
  assert.ok(bNormal && bForced);
  assert.equal(maxConcurrentProbes, 1, "Overlapping normal + forced probes must be strictly serialized per daemon");
  const finalMounts = await bForced.discoverMounts(false);
  assert.equal(finalMounts.mounts.length, 1);
  assert.equal(finalMounts.mounts[0]?.localMountpoint, "Z:\\", "Newer forced probe mount Z:\\ must win over stale X:\\");

  // F. Finding #4: Per-desktop mapping scoping & explicit legacy `"local"` migration!
  const makeScopeWinClient = (id: string, launches: string[]) => ({
    hosts: { list: async () => ({ self: { serverId: id, label: id }, hosts: [] }) },
    workspaces: {
      list: async () => ({ entries: [{ id: `wks_${id}`, name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }] }),
      create: async () => ({ id: `wks_${id}`, directory: "C:\\Windows" }),
    },
    terminals: {
      create: async (opts: { name?: string; command?: string; args?: string[] }) => {
        if (opts.name === "FilePort Probe") {
          return {
            id: `probe_${id}`,
            capture: async () => ({
              lines: ["WIN32", "HOME=C:\\Users\\victel", "GUI=1", "===FP_SMB===", "===FP_NET===", "===FP_VOL_OK=1===", "===FP_VOL===", "===FP_SSH===", "===FP_END==="],
              totalLines: 9,
            }),
            kill: async () => {},
          };
        }
        if (opts.name === "FilePort Verify") {
          return { id: `ver_${id}`, capture: async () => ({ lines: buildMockCanonicalVerifyLines(opts), totalLines: 1 }), kill: async () => {} };
        }
        if (isMockWindowsStdinLaunch(opts)) {
          return makeMockVerifiedLaunchHandle(opts, `run_${id}`, (d) => {
            launches.push(`${d.action}:${d.lexicalTarget}`);
          });
        }
        const launchDetails = extractVerifiedLaunchDetails(opts);
        launches.push(launchDetails ? `${launchDetails.action}:${launchDetails.lexicalTarget}` : (opts.args ?? []).join(" "));
        return makeMockVerifiedLaunchHandle(opts, `run_${id}`);
      },
    },
  });
  const launchesA: string[] = [];
  const launchesB: string[] = [];
  const scopeEnv = await loadClientModules({
    paseoClients: new Map<string, unknown>([
      ["srv_win_a", makeScopeWinClient("srv_win_a", launchesA)],
      ["srv_win_b", makeScopeWinClient("srv_win_b", launchesB)],
    ]),
    withLocalStorage: true,
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });
  scopeEnv.localDesktop.clearZeroInstallDesktopCache();

  // Seed legacy `"local"` mapping before warming either desktop
  const initStore = scopeEnv.web.readClientMappingsStore();
  scopeEnv.web.saveClientMappingLocal(initStore.revision, {
    id: "map-legacy",
    desktopHostId: "local",
    remoteHostId: "srv_imac",
    remoteHostLabel: "iMac",
    remotePrefix: "/Users/victel",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "W:\\",
    protocol: "smb",
    mountIdentity: null,
    sshHost: "192.168.137.12",
    sshUser: "victel",
    sshPort: null,
    enabled: true,
  });

  const scopeHosts = [
    { serverId: "srv_win_a", label: "WIN-A", status: "online" as const },
    { serverId: "srv_win_b", label: "WIN-B", status: "online" as const },
    { serverId: "srv_imac", label: "iMac", status: "online" as const },
  ];
  const bridgeA = await scopeEnv.localDesktop.warmZeroInstallLocalDesktop({
    currentHostId: "srv_imac",
    hosts: scopeHosts,
    preferredDesktopHostId: "srv_win_a",
  });
  const bridgeB = await scopeEnv.localDesktop.warmZeroInstallLocalDesktop({
    currentHostId: "srv_imac",
    hosts: scopeHosts,
    preferredDesktopHostId: "srv_win_b",
  });
  assert.ok(bridgeA && bridgeB);

  // Updating on Desktop A migrates legacy `"local"` entry to `srv_win_a` (`Z:\`)
  const listA0 = await bridgeA.listMappings();
  assert.equal(listA0.mappings.length, 1);
  assert.equal(listA0.mappings[0]?.localPrefix, "W:\\");
  const saveA = await bridgeA.saveMapping(listA0.revision, { ...listA0.mappings[0], localPrefix: "Z:\\" });
  assert.equal(saveA.status, "saved");
  assert.equal(saveA.mappings[0]?.desktopHostId, "srv_win_a");

  // Saving Desktop B's own mapping for the SAME remoteHostId + remotePrefix (`Y:\`) MUST NOT clobber Desktop A!
  const listB0 = await bridgeB.listMappings();
  assert.equal(listB0.mappings.length, 0, "Desktop B must NOT see Desktop A's scoped mapping");
  const saveB = await bridgeB.saveMapping(listB0.revision, {
    id: "map-b",
    desktopHostId: "srv_win_b",
    remoteHostId: "srv_imac",
    remoteHostLabel: "iMac",
    remotePrefix: "/Users/victel",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "Y:\\",
    protocol: "smb",
    mountIdentity: null,
    sshHost: "192.168.137.12",
    sshUser: "victel",
    sshPort: null,
    enabled: true,
  });
  assert.equal(saveB.status, "saved");

  // Both desktops execute with strictly their OWN local paths!
  const execA = await bridgeA.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac",
    remotePath: "/Users/victel/a.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  const execB = await bridgeB.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac",
    remotePath: "/Users/victel/b.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(execA.resolvedLocalPath, "Z:\\a.txt");
  assert.equal(execB.resolvedLocalPath, "Y:\\b.txt");
  assert.deepEqual(launchesA, ["open-native-terminal:Z:\\a.txt"]);
  assert.deepEqual(launchesB, ["open-native-terminal:Y:\\b.txt"]);
});

test("resolveUnifiedDesktopBridge resolves same-OS remote via saved mapping, tie-breaks via read-only mounts, and never lets cross-OS peer hijack local Mac", async () => {
  // 1. Same-OS remote (macOS MacBook -> macOS Mac Studio with connectedHosts: []) resolves via Tier 3 saved mapping!
  const macClients = new Map<string, unknown>([
    [
      "srv_macbook",
      {
        hosts: { list: async () => ({ self: { serverId: "srv_macbook", label: "MacBook" }, hosts: [] }) },
        workspaces: {
          list: async () => ({
            entries: [{ id: "wks_mb", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
          }),
          create: async () => ({ id: "wks_mb", directory: "/tmp" }),
        },
        terminals: {
          create: async () => ({
            id: "term-mb",
            capture: async () => ({
              lines: [
                "Darwin",
                "HOME=/Users/alice",
                "GUI=1",
                "===FP_MNT_OK=1===",
                "===FP_MNT===",
                "===FP_GIO===",
                "===FP_GVFS===",
                "===FP_SSH===",
                "===FP_END===",
              ],
              totalLines: 8,
            }),
            kill: async () => {},
          }),
        },
      },
    ],
  ]);
  const macEnv = await loadClientModules({
    paseoClients: macClients,
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_macbook",
          label: "MacBook",
          connections: [{ id: "sock-mb", type: "directSocket", path: "/Users/alice/.paseo/daemon.sock" }],
        },
        {
          serverId: "srv_mac_mini",
          label: "Mac Mini",
          connections: [{ id: "sock-mm", type: "directSocket", path: "/Users/alice/.paseo/daemon2.sock" }],
        },
        {
          serverId: "srv_mac_studio",
          label: "Mac Studio",
          connections: [{ id: "ssh-ms", type: "remoteSsh", host: "alice@mac-studio.local", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    navigatorMock: {
      platform: "MacIntel",
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    },
  });
  macEnv.localDesktop.clearZeroInstallDesktopCache();

  const savedStore = macEnv.web.readClientMappingsStore();
  macEnv.web.saveClientMappingLocal(savedStore.revision, {
    id: "map-mac-studio",
    desktopHostId: "srv_macbook",
    remoteHostId: "srv_mac_studio",
    remoteHostLabel: "Mac Studio",
    remotePrefix: "/Users/alice",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "/Volumes/studio",
    protocol: "smb",
    mountIdentity: null,
    sshHost: "mac-studio.local",
    sshUser: "alice",
    sshPort: null,
    enabled: true,
  });

  const macResolved = await macEnv.localDesktop.resolveUnifiedDesktopBridge({
    currentHostId: "srv_mac_studio",
    hosts: [
      { serverId: "srv_macbook", label: "MacBook", status: "online" },
      { serverId: "srv_mac_mini", label: "Mac Mini", status: "online" },
      { serverId: "srv_mac_studio", label: "Mac Studio", status: "online" },
    ],
    currentHostOs: "darwin",
    currentHostHasGui: true,
  });
  assert.ok(macResolved, "Expected Tier 3 saved mapping to auto-detect same-OS local MacBook");
  assert.equal(macResolved.isLocalSelf, false);
  assert.equal(macResolved.bridge.hostId, "srv_macbook");

  // 2. Multiple registered Windows hosts online: ambiguous fails closed (null), while unique live mount tie-breaks via read-only discoverMounts!
  const makeWinBridgeWithMounts = (id: string, label: string, mountHost: string) => {
    const caps = {
      hostInstanceId: "f".repeat(64),
      os: "win32" as const,
      pathFlavor: "win32" as const,
      hostname: label,
      homePath: "C:\\Users\\victel",
      allowWiderRootGrants: true,
      supportsNativeDesktopOpen: true,
      desktopOpenUnavailableReason: null,
      availableTerminals: ["wt"],
      fileManagerLabel: "explorer" as const,
    };
    const info = { capabilities: caps, selfServerId: id, connectedHosts: [] };
    return {
      key: `reg-${id}`,
      hostId: id,
      label,
      cachedInfo: info,
      refreshInfo: async () => info,
      executeDesktop: async () => ({
        status: "launched" as const,
        effectiveAction: "reveal" as const,
        targetLabel: "File Explorer",
        resolvedLocalPath: null,
        detail: null,
        reason: null,
        candidates: [],
      }),
      discoverMounts: async () => ({
        mounts: [
          {
            mountId: `m-${id}`,
            protocol: "smb" as const,
            localMountpoint: "Z:\\",
            remoteUri: null,
            remoteHost: mountHost,
            remoteUser: null,
            remotePort: null,
            remotePrefix: "/victel",
            mountRoot: null,
            fsType: "smb",
            requiresExplicitMapping: true,
            supportsPosixCwd: true,
            note: null,
          },
        ],
        scannedAt: new Date().toISOString(),
        capabilities: caps,
      }),
      listMappingsReadOnly: async () => ({ revision: "rev-0", mappings: [] }),
      listMappings: async () => ({ revision: "rev-0", mappings: [] }),
      saveMapping: async () => ({ status: "saved" as const, revision: "rev-1", mappings: [] }),
      removeMapping: async () => ({ status: "saved" as const, revision: "rev-2", mappings: [] }),
    };
  };

  let winBMountHost = "wsl.localhost";
  const multiWinEnv = await loadClientModules({
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_a",
          label: "WIN-A",
          connections: [{ id: "pipe-a", type: "directPipe", path: "\\\\.\\pipe\\paseo-a" }],
        },
        {
          serverId: "srv_win_b",
          label: "WIN-B",
          connections: [{ id: "pipe-b", type: "directPipe", path: "\\\\.\\pipe\\paseo-b" }],
        },
        {
          serverId: "srv_imac",
          label: "victel的iMac",
          connections: [{ id: "ssh-imac", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    navigatorMock: {
      platform: "Win32",
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    },
  });
  multiWinEnv.localDesktop.clearZeroInstallDesktopCache();
  multiWinEnv.web.rememberHostCapabilitiesMeta({
    hostId: "srv_imac",
    label: "victel的iMac",
    homePath: "/Users/victel",
    hostname: "victel-imac.local",
    os: "darwin",
    pathFlavor: "posix",
  });

  const unregA = multiWinEnv.web.registerDesktopHostBridge(makeWinBridgeWithMounts("srv_win_a", "WIN-A", "wsl.localhost"));
  const bBridge = makeWinBridgeWithMounts("srv_win_b", "WIN-B", "wsl.localhost");
  bBridge.discoverMounts = async () => ({
    mounts: [
      {
        mountId: "m-srv_win_b",
        protocol: "smb" as const,
        localMountpoint: "Z:\\",
        remoteUri: null,
        remoteHost: winBMountHost,
        remoteUser: null,
        remotePort: null,
        remotePrefix: "/victel",
        mountRoot: null,
        fsType: "smb",
        requiresExplicitMapping: true,
        supportsPosixCwd: true,
        note: null,
      },
    ],
    scannedAt: new Date().toISOString(),
    capabilities: bBridge.cachedInfo.capabilities,
  });
  const unregB = multiWinEnv.web.registerDesktopHostBridge(bBridge);
  try {
    const hostsTwoWin = [
      { serverId: "srv_win_a", label: "WIN-A", status: "online" as const },
      { serverId: "srv_win_b", label: "WIN-B", status: "online" as const },
      { serverId: "srv_imac", label: "victel的iMac", status: "online" as const },
    ];
    const ambiguous = await multiWinEnv.localDesktop.resolveUnifiedDesktopBridge({
      currentHostId: "srv_imac",
      hosts: hostsTwoWin,
      currentHostOs: "darwin",
      currentHostHasGui: true,
    });
    assert.equal(ambiguous, null, "Must fail closed when neither Windows desktop mounts the remote host");

    winBMountHost = "victel-imac.local";
    const tieBroken = await multiWinEnv.localDesktop.resolveUnifiedDesktopBridge({
      currentHostId: "srv_imac",
      hosts: hostsTwoWin,
      currentHostOs: "darwin",
      currentHostHasGui: true,
    });
    assert.ok(tieBroken, "Expected unique live mount matching remote hostname to resolve WIN-B");
    assert.equal(tieBroken.isLocalSelf, false);
    assert.equal(tieBroken.bridge.hostId, "srv_win_b");
  } finally {
    unregA();
    unregB();
  }

  // 3. Sitting directly on macOS (`clientOs === "darwin"`) browsing local `srv_imac_local` MUST resolve `isLocalSelf: true`
  //    even when an online Windows peer (zero-install OR registered GUI bridge) lists `srv_imac_local` in `connectedHosts`!
  let winProbeOnMacClient = 0;
  const macLocalWithWinPeerClients = new Map<string, unknown>([
    [
      "srv_win_peer",
      {
        hosts: {
          list: async () => ({
            self: { serverId: "srv_win_peer", label: "DESKTOP-KIEL7HL" },
            hosts: [
              {
                serverId: "srv_imac_local",
                label: "victel的iMac",
                targetDescription: "ssh://victel@192.168.137.12:22 (daemon port 6767)",
              },
            ],
          }),
        },
        workspaces: {
          list: async () => ({
            entries: [{ id: "wks_win_p", name: "Proj", workspaceDirectory: "C:\\Users\\victel\\proj" }],
          }),
          create: async () => ({ id: "wks_win_p2", directory: "C:\\Windows" }),
        },
        terminals: {
          create: async () => {
            winProbeOnMacClient += 1;
            return {
              id: `term-win-peer-${winProbeOnMacClient}`,
              capture: async () => ({
                lines: ["WIN32", "HOME=C:\\Users\\victel", "GUI=1", "===FP_SMB===", "===FP_NET===", "===FP_VOL_OK=1===", "===FP_VOL===", "===FP_SSH===", "===FP_END==="],
                totalLines: 7,
              }),
              kill: async () => {},
            };
          },
        },
      },
    ],
  ]);

  const macSittingEnv = await loadClientModules({
    paseoClients: macLocalWithWinPeerClients,
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_imac_local",
          label: "victel的iMac",
          connections: [{ id: "sock-imac", type: "directSocket", path: "/Users/victel/.paseo/daemon.sock" }],
        },
        {
          serverId: "srv_win_peer",
          label: "DESKTOP-KIEL7HL",
          connections: [{ id: "tcp-win-peer", type: "directTcp", endpoint: "192.168.137.1:6767" }],
        },
      ]),
    },
    navigatorMock: {
      platform: "MacIntel",
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    },
  });
  macSittingEnv.localDesktop.clearZeroInstallDesktopCache();

  const makeSimpleBridge = (
    key: string,
    hostId: string,
    label: string,
    os: "darwin" | "win32",
    connectedHosts: Array<{ serverId: string; label: string | null; targetDescription: string }>,
  ) => {
    const caps = {
      hostInstanceId: (os === "darwin" ? "d" : "e").repeat(64),
      os,
      pathFlavor: (os === "win32" ? "win32" : "posix") as "win32" | "posix",
      hostname: label,
      homePath: os === "win32" ? "C:\\Users\\victel" : "/Users/victel",
      allowWiderRootGrants: true,
      supportsNativeDesktopOpen: true,
      desktopOpenUnavailableReason: null,
      availableTerminals: os === "win32" ? ["wt"] : ["Terminal"],
      fileManagerLabel: (os === "win32" ? "explorer" : "finder") as "explorer" | "finder",
    };
    const info = { capabilities: caps, selfServerId: hostId, connectedHosts };
    return {
      key,
      hostId,
      label,
      cachedInfo: info,
      refreshInfo: async () => info,
      executeDesktop: async () => ({
        status: "launched" as const,
        effectiveAction: "reveal" as const,
        targetLabel: os === "win32" ? "File Explorer" : "Finder",
        resolvedLocalPath: null,
        detail: null,
        reason: null,
        candidates: [],
      }),
      discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: caps }),
      listMappingsReadOnly: async () => ({ revision: "rev-0", mappings: [] }),
      listMappings: async () => ({ revision: "rev-0", mappings: [] }),
      saveMapping: async () => ({ status: "saved" as const, revision: "rev-1", mappings: [] }),
      removeMapping: async () => ({ status: "saved" as const, revision: "rev-2", mappings: [] }),
    };
  };

  const unregLocalImac = macSittingEnv.web.registerDesktopHostBridge(
    makeSimpleBridge("local-imac-self", "srv_imac_local", "victel的iMac", "darwin", []),
  );
  try {
    const hostsOnMac = [
      { serverId: "srv_win_peer", label: "DESKTOP-KIEL7HL", status: "online" as const },
      { serverId: "srv_imac_local", label: "victel的iMac", status: "online" as const },
    ];

    const onMacZeroPeer = await macSittingEnv.localDesktop.resolveUnifiedDesktopBridge({
      currentHostId: "srv_imac_local",
      hosts: hostsOnMac,
      currentHostOs: "darwin",
      currentHostHasGui: true,
    });
    assert.ok(onMacZeroPeer);
    assert.equal(onMacZeroPeer.isLocalSelf, true);
    assert.equal(onMacZeroPeer.bridge.hostId, "srv_imac_local");
    assert.equal(winProbeOnMacClient, 0, "Cross-OS Windows peer must be rejected without spawning probe terminal");

    const unregWinPeer = macSittingEnv.web.registerDesktopHostBridge(
      makeSimpleBridge("remote-win-peer", "srv_win_peer", "DESKTOP-KIEL7HL", "win32", [
        {
          serverId: "srv_imac_local",
          label: "victel的iMac",
          targetDescription: "ssh://victel@192.168.137.12:22 (daemon port 6767)",
        },
      ]),
    );
    try {
      const onMacRegPeer = await macSittingEnv.localDesktop.resolveUnifiedDesktopBridge({
        currentHostId: "srv_imac_local",
        hosts: hostsOnMac,
        currentHostOs: "darwin",
        currentHostHasGui: true,
      });
      assert.ok(onMacRegPeer);
      assert.equal(onMacRegPeer.isLocalSelf, true);
      assert.equal(onMacRegPeer.bridge.hostId, "srv_imac_local");
    } finally {
      unregWinPeer();
    }
  } finally {
    unregLocalImac();
  }
});

test("SettingsScreen saves Auto pill immediately, preserves suppressed mounts on host switch, surfaces first save errors, transitions atomically, and rejects cross-OS fallback on desktopInfo failure", async () => {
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
      if (node.props && "children" in node.props) {
        findNodes(node.props.children, pred, out);
      }
    }
    return out;
  };

  let desktopInfoShouldFail = false;
  let selfMountsDiscoverCalls = 0;
  let selfMappingListCalls = 0;
  let failNextDeviceSave = false;
  const toastErrors: string[] = [];
  const toastShows: string[] = [];
  const savedDevicePrefsCalls: Array<Record<string, unknown>> = [];

  let winBProbeStarted = false;
  let winBProbeGate: { promise: Promise<void>; resolve: () => void } | null = null;

  const paseoClients = new Map<string, unknown>([
    [
      "srv_EOyeh9sHz3wP",
      {
        hosts: {
          list: async () => ({ self: { serverId: "srv_EOyeh9sHz3wP", label: "DESKTOP-KIEL7HL" }, hosts: [] }),
        },
        workspaces: {
          list: async () => ({
            entries: [{ id: "wks_win_a", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
          }),
          create: async () => ({ id: "wks_win_a", directory: "C:\\Windows" }),
        },
        terminals: {
          create: async () => ({
            id: "term-settings-win-a",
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
          }),
        },
      },
    ],
    [
      "srv_win_b",
      {
        hosts: {
          list: async () => ({ self: { serverId: "srv_win_b", label: "WIN-B" }, hosts: [] }),
        },
        workspaces: {
          list: async () => ({
            entries: [{ id: "wks_win_b", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
          }),
          create: async () => ({ id: "wks_win_b", directory: "C:\\Windows" }),
        },
        terminals: {
          create: async () => ({
            id: "term-settings-win-b",
            capture: async () => {
              if (winBProbeGate) {
                winBProbeStarted = true;
                await winBProbeGate.promise;
              }
              return {
                lines: ["WIN32", "HOME=C:\\Users\\victel", "GUI=1", "===FP_SMB===", "===FP_NET===", "===FP_VOL_OK=1===", "===FP_VOL===", "===FP_SSH===", "===FP_END==="],
                totalLines: 7,
              };
            },
            kill: async () => {},
          }),
        },
      },
    ],
  ]);

  const storageMap = new Map<string, string>([
    [
      "@paseo:daemon-registry",
      JSON.stringify([
        {
          serverId: "srv_EOyeh9sHz3wP",
          label: "DESKTOP-KIEL7HL",
          connections: [{ id: "pipe-a", type: "directPipe", path: "\\\\.\\pipe\\paseo-daemon" }],
          preferredConnectionId: "pipe-a",
        },
        {
          serverId: "srv_imac",
          label: "victel的iMac",
          connections: [{ id: "ssh-imac", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
          preferredConnectionId: "ssh-imac",
        },
        {
          serverId: "srv_win_b",
          label: "WIN-B",
          connections: [{ id: "tcp-b", type: "directTcp", endpoint: "10.0.0.88:6767" }],
          preferredConnectionId: "tcp-b",
        },
      ]),
    ],
  ]);

  let currentHosts = [
    { serverId: "srv_EOyeh9sHz3wP", label: "DESKTOP-KIEL7HL", status: "online" as const },
    { serverId: "srv_win_b", label: "WIN-B", status: "online" as const },
    { serverId: "srv_win_broken", label: "WIN-BROKEN", status: "online" as const },
    { serverId: "srv_imac", label: "victel的iMac", status: "online" as const },
  ];

  const hookSlots: unknown[] = [];
  let hookCursor = 0;
  let pendingEffects: Array<{ slotIdx: number; fn: () => void | (() => void) }> = [];
  const effectCleanups = new Map<number, () => void>();
  let dirty = true;
  let lastTree: unknown = null;

  const depsEqual = (a?: readonly unknown[], b?: readonly unknown[]): boolean => {
    if (!a || !b || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!Object.is(a[i], b[i])) return false;
    }
    return true;
  };

  let deviceRevisionNum = 1;
  let deviceSettingsState = {
    status: "ready" as const,
    saving: false,
    saveError: null as string | null,
    revision: "dev-rev-1",
    values: {
      showHiddenFiles: false,
      sortField: "name" as const,
      sortDirection: "asc" as const,
      rememberRecentPaths: true,
      preferredDesktopHostId: "srv_EOyeh9sHz3wP",
      enableSameWindowHandoff: true,
      showPreviewPaneOnWide: true,
      autoRevealActiveFile: true,
    },
    save: async (next: Record<string, unknown>) => {
      savedDevicePrefsCalls.push(next);
      if (failNextDeviceSave) {
        failNextDeviceSave = false;
        // First failure: render snapshot that initiated save had saveError === null!
        deviceSettingsState = { ...deviceSettingsState, saveError: "Disk full" };
        dirty = true;
        return false;
      }
      deviceRevisionNum += 1;
      deviceSettingsState = {
        ...deviceSettingsState,
        saveError: null,
        revision: `dev-rev-${deviceRevisionNum}`,
        values: next as typeof deviceSettingsState.values,
      };
      dirty = true;
      return true;
    },
  };

  const hostSettingsState = {
    status: "ready" as const,
    saving: false,
    saveError: null as string | null,
    revision: "host-rev-1",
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

  const stableT = (key: string, params?: Record<string, unknown>) =>
    params
      ? `${key}:${Object.entries(params)
          .map(([k, v]) => `${k}=${String(v)}`)
          .join(",")}`
      : key;
  const stableTranslation = { t: stableT };
  const stableToast = {
    show: (msg: string) => toastShows.push(msg),
    error: (msg: string) => toastErrors.push(msg),
  };

  const rpcFns = new Map<string, (inp: unknown) => Promise<unknown>>([
    [
      "desktop.info",
      async () => {
        if (desktopInfoShouldFail) throw new Error("RPC desktop.info failed");
        return {
          capabilities: {
            hostInstanceId: "b".repeat(64),
            os: "darwin",
            pathFlavor: "posix",
            hostname: "victel-imac.local",
            homePath: "/Users/victel",
            allowWiderRootGrants: true,
            supportsNativeDesktopOpen: true,
            desktopOpenUnavailableReason: null,
            availableTerminals: ["Terminal"],
            fileManagerLabel: "finder",
          },
          selfServerId: "srv_imac",
          connectedHosts: [],
        };
      },
    ],
    [
      "mounts.discover",
      async () => {
        selfMountsDiscoverCalls += 1;
        return { mounts: [], scannedAt: new Date().toISOString(), capabilities: {} };
      },
    ],
    [
      "mapping.list",
      async () => {
        selfMappingListCalls += 1;
        return { revision: "rev-self-0", mappings: [] };
      },
    ],
    ["mapping.save", async () => ({ status: "saved", revision: "rev-self-1", mappings: [] })],
    ["mapping.remove", async () => ({ status: "saved", revision: "rev-self-2", mappings: [] })],
  ]);

  const reactMock = {
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = hookCursor++;
      if (!(idx in hookSlots)) {
        hookSlots[idx] = typeof initial === "function" ? (initial as () => T)() : initial;
      }
      const setState = (next: T | ((prev: T) => T)) => {
        const prev = hookSlots[idx] as T;
        const resolved = typeof next === "function" ? (next as (p: T) => T)(prev) : next;
        if (!Object.is(prev, resolved)) {
          hookSlots[idx] = resolved;
          dirty = true;
        }
      };
      return [hookSlots[idx] as T, setState];
    },
    useRef<T>(initial: T): { current: T } {
      const idx = hookCursor++;
      if (!(idx in hookSlots)) {
        hookSlots[idx] = { current: initial };
      }
      return hookSlots[idx] as { current: T };
    },
    useMemo<T>(factory: () => T, deps?: readonly unknown[]): T {
      const idx = hookCursor++;
      const prev = hookSlots[idx] as { value: T; deps?: readonly unknown[] } | undefined;
      if (!prev || !depsEqual(prev.deps, deps)) {
        const value = factory();
        hookSlots[idx] = { value, deps };
        return value;
      }
      return prev.value;
    },
    useCallback<T>(fn: T, deps?: readonly unknown[]): T {
      return reactMock.useMemo(() => fn, deps);
    },
    useEffect(fn: () => void | (() => void), deps?: readonly unknown[]): void {
      const idx = hookCursor++;
      const prev = hookSlots[idx] as { deps?: readonly unknown[] } | undefined;
      if (!prev || !deps || !depsEqual(prev.deps, deps)) {
        hookSlots[idx] = { deps };
        pendingEffects.push({ slotIdx: idx, fn });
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

  const sharedGlobal: Record<string, unknown> = {
    Uint8Array,
    Uint32Array,
    Int16Array,
    DataView,
    ArrayBuffer,
    Map,
    Set,
    Date,
    Promise,
    Error,
    URL,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    crypto: globalThis.crypto,
    navigator: {
      platform: "Win32",
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Electron/31.0.0",
    },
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
  sharedGlobal.globalThis = sharedGlobal;

  const mod = { exports: {} as Record<string, unknown> };
  const req = (spec: string) => {
    if (spec === "react" || spec === "react/jsx-runtime") return reactMock;
    if (spec === "react-native") {
      return {
        Platform: { OS: "web" },
        ActivityIndicator: "ActivityIndicator",
        Pressable: "Pressable",
        Text: "Text",
        View: "View",
      };
    }
    if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") {
      return {
        defineRpc: (d: unknown) => d,
        defineSettings: (d: unknown) => d,
        defineTranslations: (d: unknown) => d,
        useHosts: () => currentHosts,
        useSettings: (def: { scope?: string }) => (def?.scope === "device" ? deviceSettingsState : hostSettingsState),
        useRpc: (contract: { name?: string }) => rpcFns.get(contract?.name ?? "") ?? (async () => ({})),
        useTranslation: () => stableTranslation,
        useToast: () => stableToast,
        getPaseoClient: (serverId: string) => {
          const client = paseoClients.get(serverId);
          if (!client) throw new Error(`Unknown host: ${serverId}`);
          return client;
        },
        SettingsCard: "SettingsCard",
        SettingsRow: "SettingsRow",
        SettingsSection: "SettingsSection",
        SettingsSelect: "SettingsSelect",
        SettingsSwitch: "SettingsSwitch",
        Icon: "Icon",
        Modal: Object.assign(() => null, { Content: "Modal.Content" }),
        ScrollView: "ScrollView",
        TextInput: "TextInput",
      };
    }
    if (spec === "zod") return zodMod;
    throw new Error(`Unexpected require in SettingsScreen test: ${spec}`);
  };

  vm.runInNewContext(connBuild.outputFiles[0].text, { ...sharedGlobal, module: mod, exports: mod.exports, require: req }, { filename: "connections.cjs" });
  const { SettingsScreen, QuickMountBindModal } = mod.exports as unknown as {
    SettingsScreen: (props: unknown) => unknown;
    QuickMountBindModal: (props: unknown) => unknown;
  };

  const fakeTheme = {
    colors: {
      foreground: "fg",
      foregroundMuted: "muted",
      surface0: "s0",
      surface1: "s1",
      surface2: "s2",
      border: "border",
      accent: "accent",
      statusSuccess: "ok",
      statusWarning: "warn",
      statusDanger: "danger",
    },
  };
  const screenProps = {
    theme: fakeTheme,
    host: { id: "srv_imac", label: "victel的iMac" },
  };

  const renderOnce = () => {
    hookCursor = 0;
    pendingEffects = [];
    dirty = false;
    lastTree = SettingsScreen(screenProps);
    const toRun = pendingEffects;
    pendingEffects = [];
    for (const eff of toRun) {
      const prevCleanup = effectCleanups.get(eff.slotIdx);
      if (prevCleanup) {
        effectCleanups.delete(eff.slotIdx);
        prevCleanup();
      }
      const cleanup = eff.fn();
      if (typeof cleanup === "function") {
        effectCleanups.set(eff.slotIdx, cleanup);
      }
    }
  };
  const flush = async (ticks = 30) => {
    for (let i = 0; i < ticks; i += 1) {
      if (dirty || lastTree === null) renderOnce();
      await new Promise<void>((resolve) => setTimeout(resolve, 4));
      if (!dirty) break;
    }
    if (dirty) renderOnce();
  };

  const findButton = (label: string) =>
    findNodes(lastTree, (n) => n.props.label === label && typeof n.props.onPress === "function")[0] ?? null;
  const findActiveBadges = () =>
    findNodes(
      lastTree,
      (n) => typeof n.props.label === "string" && n.props.label.startsWith("connections.activeDesktopHost:"),
    ).map((n) => String(n.props.label));

  try {
    // 1. Initial mount with saved manual host `srv_EOyeh9sHz3wP`: resolves DESKTOP-KIEL7HL & auto-materializes Z:\
    await flush();
    assert.ok(findActiveBadges().includes("connections.activeDesktopHost:host=DESKTOP-KIEL7HL"));
    assert.ok(findButton("connections.removeMapping"), "Expected auto-materialized SMB Z:\\ mapping row");

    // 2. Click `[自动检测本机桌面]` pill -> immediately persists preferredDesktopHostId: "" AND keeps active badge DESKTOP-KIEL7HL!
    const autoBtn = findButton("settings.autoDetectDesktop");
    assert.ok(autoBtn);
    assert.equal(autoBtn.props.variant, "secondary");
    (autoBtn.props.onPress as () => void)();
    await flush();
    assert.equal(savedDevicePrefsCalls.length, 1);
    assert.equal(savedDevicePrefsCalls[0]?.preferredDesktopHostId, "");
    assert.ok(toastShows.includes("settings.saved"));
    assert.equal(findButton("settings.autoDetectDesktop")?.props.variant, "primary");
    assert.ok(findActiveBadges().includes("connections.activeDesktopHost:host=DESKTOP-KIEL7HL"));

    // 3. Finding #12: Delete auto-mapping, then click host pill -> deleted auto-mount MUST stay suppressed!
    const removeBtn = findButton("connections.removeMapping");
    assert.ok(removeBtn);
    (removeBtn.props.onPress as () => void)();
    await flush();
    assert.equal(findButton("connections.removeMapping"), null, "Mapping should be removed");

    const desktopPill = findButton("DESKTOP-KIEL7HL");
    assert.ok(desktopPill);
    (desktopPill.props.onPress as () => void)();
    await flush();
    assert.equal(
      findButton("connections.removeMapping"),
      null,
      "Switching preferred host pill must NOT clear auto-mount suppression",
    );

    // Explicit "Scan mounts" button DOES clear suppression and re-discovers Z:\!
    const scanBtn = findButton("connections.discoverRefresh");
    assert.ok(scanBtn);
    (scanBtn.props.onPress as () => void)();
    await flush();
    assert.ok(findButton("connections.removeMapping"), "Explicit Scan mounts button must clear suppression and restore Z:\\");

    // 4. Finding #16: First save failure (where render snapshot had saveError === null) MUST toast error and revert pill!
    failNextDeviceSave = true;
    const autoBtnBeforeFail = findButton("settings.autoDetectDesktop");
    assert.ok(autoBtnBeforeFail);
    (autoBtnBeforeFail.props.onPress as () => void)();
    await flush();
    assert.ok(toastErrors.includes("settings.saveError"), "First save failure must show error toast instead of silently reverting");
    assert.equal(findButton("DESKTOP-KIEL7HL")?.props.variant, "primary", "Failed save must revert pill back to persisted host");

    // 5. Finding #14: Selection change immediately clears stale desktop A snapshot & edit draft, disables mutations while B loads,
    //    and keeps mutations disabled if the target desktop fails to load!
    const editBtnBeforeSwitch = findButton("connections.editMapping");
    assert.ok(editBtnBeforeSwitch, "Expected Edit button on DESKTOP-KIEL7HL auto-mapping");
    (editBtnBeforeSwitch.props.onPress as () => void)();
    await flush();
    assert.ok(findButton("connections.cancelEdit"), "Expected edit draft to be open before switching desktop");

    let resolveWinB!: () => void;
    const winBPromise = new Promise<void>((resolve) => {
      resolveWinB = resolve;
    });
    winBProbeStarted = false;
    winBProbeGate = { promise: winBPromise, resolve: resolveWinB };
    const winBPill = findButton("WIN-B");
    assert.ok(winBPill);
    (winBPill.props.onPress as () => void)();
    for (let i = 0; i < 15 && !winBProbeStarted; i += 1) {
      if (dirty) renderOnce();
      await new Promise<void>((resolve) => setTimeout(resolve, 4));
    }
    if (dirty) renderOnce();
    assert.equal(winBProbeStarted, true, "Expected WIN-B probe to be in flight");
    assert.deepEqual(
      findActiveBadges(),
      [],
      "Stale DESKTOP-KIEL7HL badge must be cleared immediately when selection switches to WIN-B",
    );
    assert.equal(
      findButton("connections.removeMapping"),
      null,
      "Stale DESKTOP-KIEL7HL mapping rows must be cleared while WIN-B is loading",
    );
    assert.equal(
      findButton("connections.cancelEdit"),
      null,
      "Mapping edit draft from DESKTOP-KIEL7HL must reset when selection switches to WIN-B",
    );
    assert.equal(
      findButton("connections.saveMapping")?.props.disabled,
      true,
      "Save button must stay disabled while WIN-B snapshot is uncommitted",
    );
    winBProbeGate.resolve();
    winBProbeGate = null;
    await flush();
    assert.ok(
      findActiveBadges().includes("connections.activeDesktopHost:host=WIN-B"),
      "Active badge must commit WIN-B once its snapshot arrives",
    );

    // 6. Finding #14 (error path): Switching from WIN-B to WIN-BROKEN whose listMappings() throws MUST clear WIN-B's snapshot
    //    and keep mutations disabled even after mountBusy returns to false!
    const regHolder = sharedGlobal["__filePortDesktopBridgeV2__"] as { bridges: Map<string, unknown> } | undefined;
    assert.ok(regHolder?.bridges instanceof Map);
    const brokenCaps = {
      hostInstanceId: "9".repeat(64),
      os: "win32" as const,
      pathFlavor: "win32" as const,
      hostname: "WIN-BROKEN",
      homePath: "C:\\Users\\victel",
      allowWiderRootGrants: true,
      supportsNativeDesktopOpen: true,
      desktopOpenUnavailableReason: null,
      availableTerminals: ["wt"],
      fileManagerLabel: "explorer" as const,
    };
    const brokenInfo = { capabilities: brokenCaps, selfServerId: "srv_win_broken", connectedHosts: [] };
    regHolder.bridges.set("reg-win-broken", {
      key: "reg-win-broken",
      hostId: "srv_win_broken",
      label: "WIN-BROKEN",
      cachedInfo: brokenInfo,
      refreshInfo: async () => brokenInfo,
      executeDesktop: async () => ({
        status: "unavailable" as const,
        effectiveAction: null,
        targetLabel: null,
        resolvedLocalPath: null,
        detail: null,
        reason: "broken",
        candidates: [],
      }),
      discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: brokenCaps }),
      listMappingsReadOnly: async () => ({ revision: "rev-0", mappings: [] }),
      listMappings: async () => {
        throw new Error("RPC mapping.list failed on WIN-BROKEN");
      },
      saveMapping: async () => ({ status: "saved" as const, revision: "rev-1", mappings: [] }),
      removeMapping: async () => ({ status: "saved" as const, revision: "rev-2", mappings: [] }),
    });
    const brokenPill = findButton("WIN-BROKEN");
    assert.ok(brokenPill);
    (brokenPill.props.onPress as () => void)();
    await flush();
    assert.deepEqual(
      findActiveBadges(),
      [],
      "Failed WIN-BROKEN load must NOT retain WIN-B's active desktop badge",
    );
    assert.equal(
      findButton("connections.saveMapping")?.props.disabled,
      true,
      "Failed WIN-BROKEN load must keep Save disabled so mutations cannot target prior desktop WIN-B",
    );
    regHolder.bridges.delete("reg-win-broken");

    // 7. Finding #13: Failed desktopInfo RPC with cached cross-OS metadata must NOT label remote macOS as active desktop!
    desktopInfoShouldFail = true;
    currentHosts = [{ serverId: "srv_imac", label: "victel的iMac", status: "online" as const }];
    dirty = true;
    await flush();
    const rescanAfterFail = findButton("connections.discoverRefresh");
    assert.ok(rescanAfterFail);
    (rescanAfterFail.props.onPress as () => void)();
    await flush();
    assert.deepEqual(
      findActiveBadges(),
      [],
      "Failed desktopInfo with cached darwin OS under win32 client must clear active desktop label",
    );
    assert.equal(selfMountsDiscoverCalls, 0, "Must NOT run mounts.discover on cross-OS current host when desktopInfo fails");
    assert.equal(selfMappingListCalls, 0, "Must NOT run mapping.list on cross-OS current host when desktopInfo fails");

    // 8. Round 2 #15 & Round 3 #12: QuickMountBindModal aborts in-flight Save on bridge invalidation AND on close/reopen same bridge with new modalInstanceId!
    hookSlots.length = 0;
    for (const cleanup of effectCleanups.values()) cleanup();
    effectCleanups.clear();
    let bridgeStillValid = true;
    let currentModalInstanceId = 1;
    let modalSaveCalled = 0;
    let modalBoundCalled = 0;
    let releaseModalList!: () => void;
    let modalListStarted = false;
    let gateNextModalList = false;
    let modalListGate = new Promise<void>((resolve) => {
      releaseModalList = resolve;
    });
    const modalBridge = {
      key: "modal-bridge-a",
      hostId: "srv_win_modal",
      label: "WIN-MODAL",
      cachedInfo: brokenInfo,
      refreshInfo: async () => brokenInfo,
      executeDesktop: async () => ({
        status: "launched" as const,
        effectiveAction: "reveal" as const,
        targetLabel: "File Explorer",
        resolvedLocalPath: null,
        detail: null,
        reason: null,
        candidates: [],
      }),
      discoverMounts: async () => ({
        mounts: [
          {
            mountId: "mnt-z",
            protocol: "smb" as const,
            localMountpoint: "Z:\\",
            remoteUri: null,
            remoteHost: "10.99.99.99",
            remoteUser: null,
            remotePort: null,
            remotePrefix: "/victel",
            mountRoot: null,
            fsType: "smb",
            requiresExplicitMapping: true,
            supportsPosixCwd: true,
            note: null,
          },
        ],
        scannedAt: new Date().toISOString(),
        capabilities: brokenCaps,
      }),
      listMappingsReadOnly: async () => ({ revision: "rev-0", mappings: [] }),
      listMappings: async () => {
        if (gateNextModalList) {
          gateNextModalList = false;
          modalListStarted = true;
          await modalListGate;
        }
        return { revision: "rev-0", mappings: [] };
      },
      saveMapping: async () => {
        modalSaveCalled += 1;
        return { status: "saved" as const, revision: "rev-1", mappings: [] };
      },
      removeMapping: async () => ({ status: "saved" as const, revision: "rev-2", mappings: [] }),
    };
    const renderModalOnce = () => {
      hookCursor = 0;
      pendingEffects = [];
      dirty = false;
      lastTree = QuickMountBindModal({
        theme: fakeTheme,
        open: true,
        desktopBridge: modalBridge,
        modalInstanceId: currentModalInstanceId,
        isBridgeValid: () => bridgeStillValid,
        remoteHostId: "srv_imac",
        remoteHostLabel: "victel的iMac",
        remotePrefix: "/Users/victel",
        remoteFlavor: "posix",
        remoteHomePath: "/Users/victel",
        onBound: () => {
          modalBoundCalled += 1;
        },
        onClose: () => {},
      });
      const toRun = pendingEffects;
      pendingEffects = [];
      for (const eff of toRun) {
        const prevCleanup = effectCleanups.get(eff.slotIdx);
        if (prevCleanup) {
          effectCleanups.delete(eff.slotIdx);
          prevCleanup();
        }
        const cleanup = eff.fn();
        if (typeof cleanup === "function") {
          effectCleanups.set(eff.slotIdx, cleanup);
        }
      }
    };
    const flushModal = async (ticks = 20) => {
      for (let i = 0; i < ticks; i += 1) {
        if (dirty || lastTree === null) renderModalOnce();
        await new Promise<void>((resolve) => setTimeout(resolve, 4));
        if (!dirty) break;
      }
      if (dirty) renderModalOnce();
    };
    lastTree = null;
    dirty = true;
    await flushModal();
    const saveAndOpenBtn = findButton("connections.saveAndOpen");
    assert.ok(saveAndOpenBtn, "Expected Save & Open button prefilled from single Z:\\ mount");
    modalSaveCalled = 0;
    gateNextModalList = true;
    (saveAndOpenBtn.props.onPress as () => void)();
    for (let i = 0; i < 15 && !modalListStarted; i += 1) {
      await new Promise<void>((resolve) => setTimeout(resolve, 4));
    }
    assert.equal(modalListStarted, true, "Expected modal handleSave listMappings() to be in flight");
    // Close & reopen on the SAME bridge with a new modalInstanceId (bridgeStillValid stays true!):
    currentModalInstanceId = 2;
    dirty = true;
    renderModalOnce();
    releaseModalList();
    await flushModal();
    assert.equal(modalSaveCalled, 0, "Stale modalInstanceId #1 must NOT call saveMapping after modal reopened on same bridge");
    assert.equal(modalBoundCalled, 0, "Stale modalInstanceId #1 must NOT invoke onBound on reopened modal instance #2");

    // Now test bridge invalidation on instance #2:
    modalListStarted = false;
    modalListGate = new Promise<void>((resolve) => {
      releaseModalList = resolve;
    });
    gateNextModalList = true;
    const saveAndOpenBtn2 = findButton("connections.saveAndOpen");
    assert.ok(saveAndOpenBtn2);
    (saveAndOpenBtn2.props.onPress as () => void)();
    for (let i = 0; i < 15 && !modalListStarted; i += 1) {
      await new Promise<void>((resolve) => setTimeout(resolve, 4));
    }
    assert.equal(modalListStarted, true);
    bridgeStillValid = false;
    releaseModalList();
    await flushModal();
    assert.equal(modalSaveCalled, 0, "Stale QuickMountBindModal must NOT call saveMapping after bridge invalidation");
    assert.equal(modalBoundCalled, 0, "Stale QuickMountBindModal must NOT invoke onBound after bridge invalidation");
  } finally {
    for (const cleanup of effectCleanups.values()) {
      cleanup();
    }
    effectCleanups.clear();
  }
});

test("Round 2 desktop hardening: managed daemon, known-remote exclusion, directTcp/SSH separation, peer freshness/races, unified ambiguity, endpoint replacement, revoked bridge, bounded timeouts, and per-desktop sync/suppression", async () => {
  const expectRemoteBridge = (
    target: import("../../client/local-desktop").ResolvedDesktopTarget,
    msg?: string,
  ): Extract<import("../../client/local-desktop").ResolvedDesktopTarget, { kind: "remote_bridge" }> => {
    if (target.kind !== "remote_bridge") {
      throw new Error(msg ?? `Expected remote_bridge, got ${target.kind}`);
    }
    return target;
  };
  const makeDeferred = () => {
    let resolveFn!: () => void;
    const promise = new Promise<void>((resolve) => {
      resolveFn = resolve;
    });
    return { promise, resolve: resolveFn };
  };

  const makeCaps = (os: "win32" | "darwin", hostname: string, hasGui = true) => ({
    hostInstanceId: (os === "win32" ? "a" : "b").repeat(64),
    os,
    pathFlavor: (os === "win32" ? "win32" : "posix") as "win32" | "posix",
    hostname,
    homePath: os === "win32" ? "C:\\Users\\victel" : "/Users/victel",
    allowWiderRootGrants: true,
    supportsNativeDesktopOpen: hasGui,
    desktopOpenUnavailableReason: hasGui ? null : "Headless",
    availableTerminals: os === "win32" ? ["wt"] : ["Terminal"],
    fileManagerLabel: (os === "win32" ? "explorer" : "finder") as "explorer" | "finder",
  });

  // 1. Finding #4: Managed Electron desktop daemon (`desktop_daemon_status`) resolves local desktop even without storage registry,
  //    and blocks same-OS non-managed remote host from being treated as `local_self`!
  const managedClients = new Map<string, unknown>([
    [
      "srv_managed_win",
      {
        hosts: { list: async () => ({ self: { serverId: "srv_managed_win", label: "MANAGED-WIN" }, hosts: [] }) },
        workspaces: {
          list: async () => ({ entries: [{ id: "wks_mw", name: "Proj", workspaceDirectory: "C:\\Users\\victel\\Proj" }] }),
          create: async () => ({ id: "wks_mw", directory: "C:\\Windows" }),
        },
        terminals: {
          create: async () => ({
            id: "term-mw",
            capture: async () => ({
              lines: ["WIN32", "HOME=C:\\Users\\victel", "GUI=1", "===FP_SMB===", "===FP_NET===", "===FP_VOL_OK=1===", "===FP_VOL===", "===FP_SSH===", "===FP_END==="],
              totalLines: 7,
            }),
            kill: async () => {},
          }),
        },
      },
    ],
  ]);
  const managedEnv = await loadClientModules({
    paseoClients: managedClients,
    withLocalStorage: true,
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    paseoDesktopMock: {
      invoke: async (cmd: string) =>
        cmd === "desktop_daemon_status" ? { serverId: "srv_managed_win", status: "running" } : null,
    },
  });
  managedEnv.localDesktop.clearZeroInstallDesktopCache();
  const managedTarget = expectRemoteBridge(
    await managedEnv.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac",
      hosts: [
        { serverId: "srv_managed_win", label: "MANAGED-WIN", status: "online" },
        { serverId: "srv_imac", label: "victel的iMac", status: "online" },
      ],
      currentHostOs: "darwin",
      currentHostHasGui: true,
    }),
  );
  assert.equal(managedTarget.bridge.hostId, "srv_managed_win");

  const nonManagedSelfBlocked = await managedEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_other_win",
    hosts: [
      { serverId: "srv_managed_win", label: "MANAGED-WIN", status: "offline" },
      { serverId: "srv_other_win", label: "OTHER-WIN", status: "online" },
    ],
    currentHostOs: "win32",
    currentHostHasGui: true,
  });
  assert.equal(
    nonManagedSelfBlocked.kind,
    "none",
    "Must NOT treat another Windows host as local_self when managed daemon is a different serverId",
  );

  // 2. Findings #2 & #3: Known remote same-OS host is excluded from ALL auto tiers (peer, mapping, mount, self),
  //    and ONLY explicit preferredDesktopHostId (Tier 0) can select it!
  const remoteMacRegistry = JSON.stringify([
    {
      serverId: "srv_remote_mac_a",
      label: "Remote Mac A",
      connections: [{ id: "c-a", type: "remoteSsh", host: "alice@10.0.1.5", sshPort: 22, daemonPort: 6767 }],
    },
    {
      serverId: "srv_remote_mac_b",
      label: "Remote Mac B",
      connections: [{ id: "c-b", type: "directTcp", endpoint: "10.0.1.6:6767" }],
    },
  ]);
  const macExcludeEnv = await loadClientModules({
    withLocalStorage: true,
    initialLocalStorage: { "@paseo:daemon-registry": remoteMacRegistry },
    navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" },
  });
  macExcludeEnv.localDesktop.clearZeroInstallDesktopCache();
  const macACaps = makeCaps("darwin", "remote-mac-a.local", true);
  const macAInfo = {
    capabilities: macACaps,
    selfServerId: "srv_remote_mac_a",
    connectedHosts: [{ serverId: "srv_remote_mac_b", label: "Remote Mac B", targetDescription: "ssh://alice@10.0.1.6:22" }],
  };
  const unregMacA = macExcludeEnv.web.registerDesktopHostBridge({
    key: "reg-remote-mac-a",
    hostId: "srv_remote_mac_a",
    label: "Remote Mac A",
    cachedInfo: macAInfo,
    refreshInfo: async () => macAInfo,
    executeDesktop: async () => ({
      status: "launched",
      effectiveAction: "reveal",
      targetLabel: "Finder",
      resolvedLocalPath: null,
      detail: null,
      reason: null,
      candidates: [],
    }),
    discoverMounts: async () => ({
      mounts: [
        {
          mountId: "m-mac-b",
          protocol: "smb",
          localMountpoint: "/Volumes/mac-b",
          remoteUri: null,
          remoteHost: "10.0.1.6",
          remoteUser: "alice",
          remotePort: null,
          remotePrefix: "/alice",
          mountRoot: null,
          fsType: "smbfs",
          requiresExplicitMapping: true,
          supportsPosixCwd: true,
          note: null,
        },
      ],
      scannedAt: new Date().toISOString(),
      capabilities: macACaps,
    }),
    listMappingsReadOnly: async () => ({
      revision: "rev-1",
      mappings: [
        {
          id: "map-a-to-b",
          desktopHostId: "srv_remote_mac_a",
          remoteHostId: "srv_remote_mac_b",
          remoteHostLabel: "Remote Mac B",
          remotePrefix: "/Users/alice",
          remoteFlavor: "posix",
          remoteShellFlavor: "posix",
          localPrefix: "/Volumes/mac-b",
          protocol: "smb",
          mountIdentity: "m-mac-b",
          sshHost: null,
          sshUser: null,
          sshPort: null,
          enabled: true,
        },
      ],
    }),
    listMappings: async () => ({ revision: "rev-1", mappings: [] }),
    saveMapping: async () => ({ status: "saved", revision: "rev-2", mappings: [] }),
    removeMapping: async () => ({ status: "saved", revision: "rev-3", mappings: [] }),
  });
  try {
    const macHosts = [
      { serverId: "srv_remote_mac_a", label: "Remote Mac A", status: "online" as const },
      { serverId: "srv_remote_mac_b", label: "Remote Mac B", status: "online" as const },
    ];
    const autoRejected = await macExcludeEnv.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_remote_mac_b",
      hosts: macHosts,
      currentHostOs: "darwin",
      currentHostHasGui: true,
    });
    assert.equal(
      autoRejected.kind,
      "none",
      "Known remote same-OS hosts must NEVER win peer, mapping, mount, or local_self automatic tiers",
    );

    const explicitOverride = expectRemoteBridge(
      await macExcludeEnv.localDesktop.resolveDesktopExecutionTarget({
        currentHostId: "srv_remote_mac_b",
        hosts: macHosts,
        preferredDesktopHostId: "srv_remote_mac_a",
        currentHostOs: "darwin",
        currentHostHasGui: true,
      }),
    );
    assert.equal(explicitOverride.bridge.hostId, "srv_remote_mac_a");
  } finally {
    unregMacA();
  }

  // 3. Findings #5 & #7: Direct-TCP remoteAddresses matches SMB mount WITHOUT fabricating SSH target,
  //    non-SSH peer targetDescription never masks real remoteSsh hint, and endpoint updates replace/invalidate history!
  const sepLaunches: Array<{ command?: string; args?: string[] }> = [];
  const sepClients = new Map<string, unknown>([
    [
      "srv_win_sep",
      {
        hosts: {
          list: async () => ({
            self: { serverId: "srv_win_sep", label: "WIN-SEP" },
            hosts: [
              { serverId: "srv_imac_ssh", label: "iMac SSH", targetDescription: "direct://192.168.137.13:6767" },
            ],
          }),
        },
        workspaces: {
          list: async () => ({ entries: [{ id: "wks_sep", name: "Proj", workspaceDirectory: "C:\\Users\\victel\\Proj" }] }),
          create: async () => ({ id: "wks_sep", directory: "C:\\Windows" }),
        },
        terminals: {
          create: async (opts: { name?: string; command?: string; args?: string[] }) => {
            const sepProbeLines = [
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
                id: "term-sep-probe",
                capture: async () => ({
                  lines: sepProbeLines,
                  totalLines: 10,
                }),
                kill: async () => {},
              };
            }
            if (opts.name === "FilePort Verify") {
              return {
                id: "term-sep-verify",
                capture: async () => ({
                  lines: buildMockCanonicalVerifyLines(opts, (p) => p, sepProbeLines),
                  totalLines: 1,
                }),
                kill: async () => {},
              };
            }
            sepLaunches.push(opts);
            return makeMockVerifiedLaunchHandle(opts, "term-sep-run");
          },
        },
      },
    ],
  ]);
  const sepEnv = await loadClientModules({
    paseoClients: sepClients,
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_sep",
          label: "WIN-SEP",
          connections: [{ id: "p", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
        },
        {
          serverId: "srv_imac_direct",
          label: "iMac Direct",
          connections: [{ id: "d", type: "directTcp", endpoint: "192.168.137.12:6767" }],
        },
        {
          serverId: "srv_imac_ssh",
          label: "iMac SSH",
          connections: [{ id: "s", type: "remoteSsh", host: "victel@192.168.137.13", sshPort: 2222, daemonPort: 6767 }],
        },
      ]),
    },
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });
  sepEnv.localDesktop.clearZeroInstallDesktopCache();

  const sepHosts = [
    { serverId: "srv_win_sep", label: "WIN-SEP", status: "online" as const },
    { serverId: "srv_imac_direct", label: "iMac Direct", status: "online" as const },
    { serverId: "srv_imac_ssh", label: "iMac SSH", status: "online" as const },
  ];
  const directTarget = expectRemoteBridge(
    await sepEnv.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac_direct",
      hosts: sepHosts,
      currentHostOs: "darwin",
      currentHostHasGui: true,
    }),
  );
  assert.equal(directTarget.sshTargetHint, undefined, "directTcp must NOT fabricate sshTargetHint");
  assertDeepEqualPlain(directTarget.remoteAddresses, ["192.168.137.12"]);

  const directReveal = await directTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_direct",
    remoteHostName: "victel的iMac",
    remoteHomePath: "/Users/victel",
    remoteAddresses: directTarget.remoteAddresses,
    remotePath: "/Users/victel/a.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(directReveal.status, "launched");
  assert.equal(directReveal.resolvedLocalPath, "Z:\\a.txt");

  const directSsh = await directTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_direct",
    remoteHostName: "victel的iMac",
    remoteHomePath: "/Users/victel",
    remoteAddresses: directTarget.remoteAddresses,
    remotePath: "/Users/victel",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "directory",
    action: "open-ssh-terminal",
  });
  assert.equal(directSsh.status, "unbound", "directTcp address must NOT feed open-ssh-terminal");
  assert.equal(sepLaunches.length, 1, "Only open-native-terminal should launch; open-ssh-terminal must not spawn");

  const sshHintTarget = expectRemoteBridge(
    await sepEnv.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac_ssh",
      hosts: sepHosts,
      currentHostOs: "darwin",
      currentHostHasGui: true,
    }),
  );
  assert.equal(
    sshHintTarget.sshTargetHint,
    "ssh://victel@192.168.137.13:2222",
    "Non-SSH peer targetDescription must NOT mask real remoteSsh hint from daemon registry",
  );

  // Endpoint replacement & removal invalidation (Finding #7):
  sepEnv.storageMap.set(
    "@paseo:daemon-registry",
    JSON.stringify([
      {
        serverId: "srv_win_sep",
        label: "WIN-SEP",
        connections: [{ id: "p", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
      },
      {
        serverId: "srv_imac_direct",
        label: "iMac Direct",
        connections: [{ id: "d2", type: "directTcp", endpoint: "10.20.30.40:6767" }],
      },
    ]),
  );
  const updatedTarget = expectRemoteBridge(
    await sepEnv.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac_direct",
      hosts: sepHosts,
      currentHostOs: "darwin",
      currentHostHasGui: true,
    }),
  );
  assertDeepEqualPlain(updatedTarget.remoteAddresses, ["10.20.30.40"], "Authoritative registry update must replace old IP");
  const staleReveal = await updatedTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_direct",
    remoteHostName: "victel的iMac",
    remoteHomePath: "/Users/victel",
    remoteAddresses: updatedTarget.remoteAddresses,
    remotePath: "/Users/victel/a.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(staleReveal.status, "unbound", "Stale IP 192.168.137.12 must no longer match after endpoint replacement");

  sepEnv.storageMap.set(
    "@paseo:daemon-registry",
    JSON.stringify([
      {
        serverId: "srv_win_sep",
        label: "WIN-SEP",
        connections: [{ id: "p", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
      },
    ]),
  );
  const removedEndpointTarget = expectRemoteBridge(
    await sepEnv.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac_direct",
      hosts: sepHosts,
      currentHostOs: "darwin",
      currentHostHasGui: true,
    }),
  );
  assert.equal(removedEndpointTarget.remoteAddresses, undefined, "Removing host from registry must invalidate cached endpoint");

  // 4. Finding #6: Registered peer TTL freshness AND out-of-order zero-install hosts.list() rejection!
  const origDateNow = Date.now;
  let fakeNow = origDateNow();
  Date.now = () => fakeNow;
  try {
    let regHasPeer = true;
    const regFreshCaps = makeCaps("win32", "WIN-FRESH", true);
    const regFreshEnv = await loadClientModules({
      withLocalStorage: true,
      initialLocalStorage: {
        "@paseo:daemon-registry": JSON.stringify([
          {
            serverId: "srv_win_fresh",
            label: "WIN-FRESH",
            connections: [{ id: "pipe-f", type: "directPipe", path: "\\\\.\\pipe\\paseo-f" }],
          },
          {
            serverId: "srv_win_other",
            label: "WIN-OTHER",
            connections: [{ id: "pipe-o", type: "directPipe", path: "\\\\.\\pipe\\paseo-o" }],
          },
          {
            serverId: "srv_imac",
            label: "iMac",
            connections: [{ id: "ssh-imac", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
          },
        ]),
      },
      navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    });
    regFreshEnv.localDesktop.clearZeroInstallDesktopCache();
    const regFreshBridge: import("../../client/web").RegisteredDesktopHostBridge = {
      key: "reg-win-fresh",
      hostId: "srv_win_fresh",
      label: "WIN-FRESH",
      cachedInfo: {
        capabilities: regFreshCaps,
        selfServerId: "srv_win_fresh",
        connectedHosts: [{ serverId: "srv_imac", label: "iMac", targetDescription: "ssh://victel@192.168.137.12:22" }],
      },
      refreshInfo: async () => {
        const nextInfo = {
          capabilities: regFreshCaps,
          selfServerId: "srv_win_fresh",
          connectedHosts: regHasPeer
            ? [{ serverId: "srv_imac", label: "iMac", targetDescription: "ssh://victel@192.168.137.12:22" }]
            : [],
        };
        regFreshBridge.cachedInfo = nextInfo;
        return nextInfo;
      },
      executeDesktop: async () => ({
        status: "launched" as const,
        effectiveAction: "reveal" as const,
        targetLabel: "File Explorer",
        resolvedLocalPath: null,
        detail: null,
        reason: null,
        candidates: [],
      }),
      discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: regFreshCaps }),
      listMappingsReadOnly: async () => ({ revision: "rev-0", mappings: [] }),
      listMappings: async () => ({ revision: "rev-0", mappings: [] }),
      saveMapping: async () => ({ status: "saved" as const, revision: "rev-1", mappings: [] }),
      removeMapping: async () => ({ status: "saved" as const, revision: "rev-2", mappings: [] }),
    };
    const unregFresh = regFreshEnv.web.registerDesktopHostBridge(regFreshBridge);
    try {
      const freshHosts = [
        { serverId: "srv_win_fresh", label: "WIN-FRESH", status: "online" as const },
        { serverId: "srv_win_other", label: "WIN-OTHER", status: "online" as const },
        { serverId: "srv_imac", label: "iMac", status: "online" as const },
      ];
      const beforeExpire = await regFreshEnv.localDesktop.resolveDesktopExecutionTarget({
        currentHostId: "srv_imac",
        hosts: freshHosts,
        currentHostOs: "darwin",
        currentHostHasGui: true,
      });
      assert.equal(beforeExpire.kind, "remote_bridge");

      regHasPeer = false;
      fakeNow += 35_000;
      const afterExpire = await regFreshEnv.localDesktop.resolveDesktopExecutionTarget({
        currentHostId: "srv_imac",
        hosts: freshHosts,
        currentHostOs: "darwin",
        currentHostHasGui: true,
      });
      assert.equal(afterExpire.kind, "none", "Stale registered peer link must expire and stop winning after HOST_CACHE_TTL_MS");
    } finally {
      unregFresh();
    }

    // Out-of-order zero-install hosts.list(): slow older response returning peer MUST NOT overwrite newer empty response!
    let listCallNum = 0;
    const slowFirstStarted = makeDeferred();
    const slowFirstGate = makeDeferred();
    const raceEnv = await loadClientModules({
      paseoClients: new Map<string, unknown>([
        [
          "srv_win_race",
          {
            hosts: {
              list: async () => {
                const n = ++listCallNum;
                if (n === 1) {
                  slowFirstStarted.resolve();
                  await slowFirstGate.promise;
                  return {
                    self: { serverId: "srv_win_race", label: "WIN-RACE" },
                    hosts: [{ serverId: "srv_imac", label: "iMac", targetDescription: "ssh://victel@192.168.137.12:22" }],
                  };
                }
                return { self: { serverId: "srv_win_race", label: "WIN-RACE" }, hosts: [] };
              },
            },
            workspaces: {
              list: async () => ({ entries: [{ id: "wks_r", name: "Proj", workspaceDirectory: "C:\\Windows" }] }),
              create: async () => ({ id: "wks_r", directory: "C:\\Windows" }),
            },
            terminals: {
              create: async () => ({
                id: "term-r",
                capture: async () => ({
                  lines: ["WIN32", "HOME=C:\\Users\\victel", "GUI=1", "===FP_SMB===", "===FP_NET===", "===FP_VOL_OK=1===", "===FP_VOL===", "===FP_SSH===", "===FP_END==="],
                  totalLines: 7,
                }),
                kill: async () => {},
              }),
            },
          },
        ],
      ]),
      withLocalStorage: true,
      initialLocalStorage: {
        "@paseo:daemon-registry": JSON.stringify([
          {
            serverId: "srv_win_race",
            label: "WIN-RACE",
            connections: [{ id: "pipe-race", type: "directPipe", path: "\\\\.\\pipe\\paseo-daemon" }],
          },
          {
            serverId: "srv_imac",
            label: "iMac",
            connections: [{ id: "ssh-race", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
          },
        ]),
      },
      navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    });
    raceEnv.localDesktop.clearZeroInstallDesktopCache();
    const raceHosts = [
      { serverId: "srv_win_race", label: "WIN-RACE", status: "online" as const },
      { serverId: "srv_imac", label: "iMac", status: "online" as const },
    ];
    const pSlow = raceEnv.localDesktop.warmZeroInstallLocalDesktop({
      currentHostId: "srv_imac",
      hosts: raceHosts,
    });
    await slowFirstStarted.promise;
    const pNewer = raceEnv.localDesktop.warmZeroInstallLocalDesktop({
      currentHostId: "srv_imac",
      hosts: raceHosts,
      forceRefresh: true,
    });
    assert.equal(await pNewer, null);
    slowFirstGate.resolve();
    assert.equal(await pSlow, null, "Out-of-order older hosts.list() must NOT restore removed peer");
    const afterRace = await raceEnv.localDesktop.warmZeroInstallLocalDesktop({
      currentHostId: "srv_imac",
      hosts: raceHosts,
    });
    assert.equal(afterRace, null, "Cached peer state must stay empty after rejected out-of-order response");
  } finally {
    Date.now = origDateNow;
  }

  // 5. Finding #8: Unified peer ambiguity across registered + zero-install fails closed BEFORE spawning zero-install probes!
  let zeroAmbigProbeCount = 0;
  const ambigEnv = await loadClientModules({
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_zero_peer",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_zero_peer", label: "WIN-ZERO" },
              hosts: [{ serverId: "srv_imac", label: "iMac", targetDescription: "ssh://victel@192.168.137.12:22" }],
            }),
          },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_zp", name: "Proj", workspaceDirectory: "C:\\Windows" }] }),
            create: async () => ({ id: "wks_zp", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async () => {
              zeroAmbigProbeCount += 1;
              return {
                id: "term-zp",
                capture: async () => ({
                  lines: ["WIN32", "HOME=C:\\Users\\victel", "GUI=1", "===FP_SMB===", "===FP_NET===", "===FP_VOL_OK=1===", "===FP_VOL===", "===FP_SSH===", "===FP_END==="],
                  totalLines: 7,
                }),
                kill: async () => {},
              };
            },
          },
        },
      ],
    ]),
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_reg_peer",
          label: "WIN-REG",
          connections: [{ id: "pipe-reg", type: "directPipe", path: "\\\\.\\pipe\\paseo-reg" }],
        },
        {
          serverId: "srv_win_zero_peer",
          label: "WIN-ZERO",
          connections: [{ id: "pipe-zero", type: "directPipe", path: "\\\\.\\pipe\\paseo-zero" }],
        },
        {
          serverId: "srv_imac",
          label: "iMac",
          connections: [{ id: "ssh-ambig", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });
  ambigEnv.localDesktop.clearZeroInstallDesktopCache();
  const regPeerCaps = makeCaps("win32", "WIN-REG", true);
  const regPeerInfo = {
    capabilities: regPeerCaps,
    selfServerId: "srv_win_reg_peer",
    connectedHosts: [{ serverId: "srv_imac", label: "iMac", targetDescription: "ssh://victel@192.168.137.12:22" }],
  };
  const unregPeer = ambigEnv.web.registerDesktopHostBridge({
    key: "reg-win-peer",
    hostId: "srv_win_reg_peer",
    label: "WIN-REG",
    cachedInfo: regPeerInfo,
    refreshInfo: async () => regPeerInfo,
    executeDesktop: async () => ({
      status: "launched",
      effectiveAction: "reveal",
      targetLabel: "File Explorer",
      resolvedLocalPath: null,
      detail: null,
      reason: null,
      candidates: [],
    }),
    discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: regPeerCaps }),
    listMappingsReadOnly: async () => ({ revision: "rev-0", mappings: [] }),
    listMappings: async () => ({ revision: "rev-0", mappings: [] }),
    saveMapping: async () => ({ status: "saved", revision: "rev-1", mappings: [] }),
    removeMapping: async () => ({ status: "saved", revision: "rev-2", mappings: [] }),
  });
  try {
    const ambigRes = await ambigEnv.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac",
      hosts: [
        { serverId: "srv_win_reg_peer", label: "WIN-REG", status: "online" },
        { serverId: "srv_win_zero_peer", label: "WIN-ZERO", status: "online" },
        { serverId: "srv_imac", label: "iMac", status: "online" },
      ],
      currentHostOs: "darwin",
      currentHostHasGui: true,
    });
    assert.equal(ambigRes.kind, "none", "Two peer candidates across registered + zero-install must fail closed");
    assert.equal(zeroAmbigProbeCount, 0, "Must resolve peer ambiguity BEFORE spawning zero-install probe terminals");
  } finally {
    unregPeer();
  }

  // 6. Finding #10: Revoked / headless zero-install bridge refuses executeDesktop AND readLocalClipboardItems!
  let revokeGuiFlag = 1;
  let revokeActionSpawns = 0;
  const revokeEnv = await loadClientModules({
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_revoke",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_win_revoke", label: "WIN-REV" }, hosts: [] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_rev", name: "Proj", workspaceDirectory: "C:\\Windows" }] }),
            create: async () => ({ id: "wks_rev", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string }) => {
              if (opts.name === "FilePort Probe") {
                return {
                  id: "term-rev-probe",
                  capture: async () => ({
                    lines: [
                      "WIN32",
                      "HOME=C:\\Users\\victel",
                      `GUI=${revokeGuiFlag}`,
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
              revokeActionSpawns += 1;
              return { id: "term-rev-act", capture: async () => ({ lines: [], totalLines: 0 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_revoke",
          label: "WIN-REV",
          connections: [{ id: "p", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
        },
        {
          serverId: "srv_imac",
          label: "iMac",
          connections: [{ id: "s", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });
  revokeEnv.localDesktop.clearZeroInstallDesktopCache();
  const revokeHosts = [
    { serverId: "srv_win_revoke", label: "WIN-REV", status: "online" as const },
    { serverId: "srv_imac", label: "iMac", status: "online" as const },
  ];
  const liveTarget = expectRemoteBridge(
    await revokeEnv.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac",
      hosts: revokeHosts,
      currentHostOs: "darwin",
      currentHostHasGui: true,
    }),
  );
  const retainedBridge = liveTarget.bridge;

  // Forced refresh reports GUI=0 -> revokes old bridge object!
  revokeGuiFlag = 0;
  const afterLoss = await revokeEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac",
    hosts: revokeHosts,
    forceRefresh: true,
    currentHostOs: "darwin",
    currentHostHasGui: true,
  });
  assert.equal(afterLoss.kind, "none");

  const execAfterRevoke = await retainedBridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac",
    remoteHostName: "victel-imac.local",
    remoteHomePath: "/Users/victel",
    sshTargetHint: "ssh://victel@192.168.137.12:22",
    remotePath: "/Users/victel/file.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(execAfterRevoke.status, "unavailable");
  const clipAfterRevoke = await retainedBridge.readLocalClipboardItems?.({});
  assert.equal(clipAfterRevoke?.status, "unavailable");
  assert.equal(revokeActionSpawns, 0, "Revoked bridge must NOT spawn desktop action or clipboard terminals");

  // 7. Finding #11: Stalled capture() and kill() are bounded by timeout and release the daemon FIFO for the next probe!
  let stallSeq = 0;
  const stallEnv = await loadClientModules({
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_stall",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_win_stall", label: "WIN-STALL" }, hosts: [] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_st", name: "Proj", workspaceDirectory: "C:\\Windows" }] }),
            create: async () => ({ id: "wks_st", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async () => {
              const my = ++stallSeq;
              if (my === 1) {
                return {
                  id: "term-stall-1",
                  capture: () => new Promise<never>(() => {}),
                  kill: () => new Promise<never>(() => {}),
                };
              }
              return {
                id: "term-stall-2",
                capture: async () => ({
                  lines: ["WIN32", "HOME=C:\\Users\\victel", "GUI=1", "===FP_SMB===", "===FP_NET===", "===FP_VOL_OK=1===", "===FP_VOL===", "===FP_SSH===", "===FP_END==="],
                  totalLines: 7,
                }),
                kill: async () => {},
              };
            },
          },
        },
      ],
    ]),
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_stall",
          label: "WIN-STALL",
          connections: [{ id: "p", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
        },
      ]),
    },
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });
  stallEnv.localDesktop.clearZeroInstallDesktopCache();
  const stallHosts = [
    { serverId: "srv_win_stall", label: "WIN-STALL", status: "online" as const },
    { serverId: "srv_imac", label: "iMac", status: "online" as const },
  ];
  const stalledAttempt = await stallEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac",
    hosts: stallHosts,
    currentHostOs: "darwin",
    currentHostHasGui: true,
  });
  assert.equal(stalledAttempt.kind, "none", "Stalled capture/kill probe must time out cleanly without hanging");
  const recoveredAttempt = expectRemoteBridge(
    await stallEnv.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac",
      hosts: stallHosts,
      forceRefresh: true,
      currentHostOs: "darwin",
      currentHostHasGui: true,
    }),
    "Daemon FIFO must be released so subsequent probe recovers",
  );
  assert.equal(recoveredAttempt.bridge.hostId, "srv_win_stall");

  // 8. Findings #13 & #16: Per-desktop pending sync key isolation & per-desktop auto-mount suppression isolation!
  const isoEnv = await loadClientModules({ withLocalStorage: true });
  const sharedAutoId = "map-auto-shared123456";
  const mappingDesktopA = {
    id: sharedAutoId,
    desktopHostId: "srv_win_a",
    remoteHostId: "srv_imac",
    remoteHostLabel: "iMac",
    remotePrefix: "/Users/victel",
    remoteFlavor: "posix" as const,
    remoteShellFlavor: "posix" as const,
    localPrefix: "Z:\\",
    protocol: "smb" as const,
    mountIdentity: "mnt-same",
    sshHost: "192.168.137.12",
    sshUser: "victel",
    sshPort: null,
    enabled: true,
  };
  const mappingDesktopB = {
    ...mappingDesktopA,
    desktopHostId: "srv_win_b",
    localPrefix: "Y:\\",
  };
  const s0 = isoEnv.web.readClientMappingsForDesktop("srv_win_a");
  const savedA = isoEnv.web.saveClientMappingLocal(s0.revision, mappingDesktopA, true, "srv_win_a");
  assert.equal(savedA.status, "saved");
  const s1 = isoEnv.web.readClientMappingsForDesktop("srv_win_b");
  const savedB = isoEnv.web.saveClientMappingLocal(s1.revision, mappingDesktopB, true, "srv_win_b");
  assert.equal(savedB.status, "saved");

  assert.equal(isoEnv.web.listUnsyncedClientMappingsForDesktop("srv_win_a").length, 1);
  assert.equal(isoEnv.web.listUnsyncedClientMappingsForDesktop("srv_win_b").length, 1);

  // Acknowledging & mirroring Desktop A MUST NOT clear Desktop B's pending sync for the same mapping ID!
  isoEnv.web.acknowledgeSyncedClientMappings(
    [{ id: sharedAutoId, fingerprint: isoEnv.web.mountMappingFingerprint(mappingDesktopA) }],
    "srv_win_a",
  );
  isoEnv.web.mirrorDaemonMappingsToClient("srv_win_a", [mappingDesktopA]);
  assert.equal(isoEnv.web.listUnsyncedClientMappingsForDesktop("srv_win_a").length, 0);
  assert.equal(
    isoEnv.web.listUnsyncedClientMappingsForDesktop("srv_win_b").length,
    1,
    "Acknowledging sync on Desktop A must NOT clear Desktop B's pending sync for identical mapping ID",
  );

  // Removing Desktop A's mapping suppresses ONLY Desktop A; explicit rescan on Desktop B must NOT clear Desktop A!
  const curA = isoEnv.web.readClientMappingsForDesktop("srv_win_a");
  const remA = isoEnv.web.removeClientMappingLocal(curA.revision, sharedAutoId, "srv_win_a");
  assert.equal(remA.status, "saved");
  assert.equal(isoEnv.web.isAutoMountSuppressed("srv_imac", "mnt-same", "Z:\\", "srv_win_a"), true);
  assert.equal(
    isoEnv.web.isAutoMountSuppressed("srv_imac", "mnt-same", "Z:\\", "srv_win_b"),
    false,
    "Auto-mount suppression on Desktop A must NOT suppress Desktop B",
  );
  isoEnv.web.clearSuppressedAutoMountsForHost("srv_imac", "srv_win_b");
  assert.equal(
    isoEnv.web.isAutoMountSuppressed("srv_imac", "mnt-same", "Z:\\", "srv_win_a"),
    true,
    "Clearing suppression on Desktop B must NOT clear Desktop A's suppression",
  );
  isoEnv.web.clearSuppressedAutoMountsForHost("srv_imac", "srv_win_a");
  assert.equal(isoEnv.web.isAutoMountSuppressed("srv_imac", "mnt-same", "Z:\\", "srv_win_a"), false);
});

test("Round 3 desktop hardening: Tier 5 locality, unverified zero-install gating, concurrent registered refresh, post-probe peer recheck, stale auto-mapping revalidation, late terminal kill, expired GUI refresh, cancelable auto-materialize, and legacy suppression preservation", async () => {
  const makeDeferred = () => {
    let resolveFn!: () => void;
    const promise = new Promise<void>((resolve) => {
      resolveFn = resolve;
    });
    return { promise, resolve: resolveFn };
  };

  // 1. Round 3 #1: Tier 5 requires positive locality (fails closed when registry absent & managed daemon timed out),
  //    AND remembered remote classifications stay excluded until TTL!
  const noLocEnv = await loadClientModules({
    withLocalStorage: true,
    navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" },
    paseoDesktopMock: {
      invoke: () => new Promise<never>(() => {}),
    },
  });
  noLocEnv.localDesktop.clearZeroInstallDesktopCache();
  const tier5Unverified = await noLocEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_unknown_mac",
    hosts: [{ serverId: "srv_unknown_mac", label: "Unknown Mac", status: "online" }],
    currentHostOs: "darwin",
    currentHostHasGui: true,
  });
  assert.equal(
    tier5Unverified.kind,
    "none",
    "Tier 5 must NOT return local_self without positive locality evidence when registry is absent and managed daemon times out",
  );

  // Remembered remote classification persists when registry momentarily disappears (before TTL)!
  const origNow = Date.now;
  let fakeNow = origNow();
  Date.now = () => fakeNow;
  try {
    const remEnv = await loadClientModules({
      withLocalStorage: true,
      initialLocalStorage: {
        "@paseo:daemon-registry": JSON.stringify([
          {
            serverId: "srv_rem_mac",
            label: "Remote Mac",
            connections: [{ id: "ssh-rm", type: "remoteSsh", host: "alice@10.0.1.9", sshPort: 22, daemonPort: 6767 }],
          },
        ]),
      },
      navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" },
    });
    remEnv.localDesktop.clearZeroInstallDesktopCache();
    const remCaps = {
      hostInstanceId: "c".repeat(64),
      os: "darwin" as const,
      pathFlavor: "posix" as const,
      hostname: "rem-mac.local",
      homePath: "/Users/alice",
      allowWiderRootGrants: true,
      supportsNativeDesktopOpen: true,
      desktopOpenUnavailableReason: null,
      availableTerminals: ["Terminal"],
      fileManagerLabel: "finder" as const,
    };
    const remInfo = {
      capabilities: remCaps,
      selfServerId: "srv_rem_mac",
      connectedHosts: [{ serverId: "srv_other_mac", label: "Other Mac", targetDescription: "ssh://alice@10.0.1.10:22" }],
    };
    const unregRem = remEnv.web.registerDesktopHostBridge({
      key: "reg-rem-mac",
      hostId: "srv_rem_mac",
      label: "Remote Mac",
      cachedInfo: remInfo,
      refreshInfo: async () => remInfo,
      executeDesktop: async () => ({
        status: "launched",
        effectiveAction: "reveal",
        targetLabel: "Finder",
        resolvedLocalPath: null,
        detail: null,
        reason: null,
        candidates: [],
      }),
      discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: remCaps }),
      listMappingsReadOnly: async () => ({ revision: "rev-0", mappings: [] }),
      listMappings: async () => ({ revision: "rev-0", mappings: [] }),
      saveMapping: async () => ({ status: "saved", revision: "rev-1", mappings: [] }),
      removeMapping: async () => ({ status: "saved", revision: "rev-2", mappings: [] }),
    });
    try {
      const twoMacs = [
        { serverId: "srv_rem_mac", label: "Remote Mac", status: "online" as const },
        { serverId: "srv_other_mac", label: "Other Mac", status: "online" as const },
      ];
      const r1 = await remEnv.localDesktop.resolveDesktopExecutionTarget({
        currentHostId: "srv_other_mac",
        hosts: twoMacs,
        currentHostOs: "darwin",
        currentHostHasGui: true,
      });
      assert.equal(r1.kind, "none");
      // Registry momentarily absent before 60s fallback TTL -> remembered remote exclusion STILL blocks srv_rem_mac!
      remEnv.storageMap.delete("@paseo:daemon-registry");
      fakeNow += 5_000;
      const r2 = await remEnv.localDesktop.resolveDesktopExecutionTarget({
        currentHostId: "srv_other_mac",
        hosts: twoMacs,
        currentHostOs: "darwin",
        currentHostHasGui: true,
      });
      assert.equal(r2.kind, "none", "Remembered remote classification must keep excluding host until TTL expiry");
    } finally {
      unregRem();
    }
  } finally {
    Date.now = origNow;
  }

  // 2. Round 3 #2: Host with unknown locality listing remote in hosts.list() MUST NOT receive zero-install workspace or terminal probe!
  let unverifiedWsCreate = 0;
  let unverifiedTermCreate = 0;
  const unverifiedPeerEnv = await loadClientModules({
    paseoClients: new Map<string, unknown>([
      [
        "srv_unknown_peer_win",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_unknown_peer_win", label: "Unknown Win" },
              hosts: [{ serverId: "srv_imac", label: "iMac", targetDescription: "ssh://victel@192.168.137.12:22" }],
            }),
          },
          workspaces: {
            list: async () => ({ entries: [] }),
            create: async () => {
              unverifiedWsCreate += 1;
              return { id: "wks_bad", directory: "C:\\Windows" };
            },
          },
          terminals: {
            create: async () => {
              unverifiedTermCreate += 1;
              return { id: "t_bad", capture: async () => ({ lines: [], totalLines: 0 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
    withLocalStorage: true,
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });
  unverifiedPeerEnv.localDesktop.clearZeroInstallDesktopCache();
  const unverifiedRes = await unverifiedPeerEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac",
    hosts: [
      { serverId: "srv_unknown_peer_win", label: "Unknown Win", status: "online" },
      { serverId: "srv_imac", label: "iMac", status: "online" },
    ],
    currentHostOs: "darwin",
    currentHostHasGui: true,
  });
  assert.equal(unverifiedRes.kind, "none", "Unknown-locality peer must NOT provision zero-install bridge");
  assert.equal(unverifiedWsCreate, 0);
  assert.equal(unverifiedTermCreate, 0);

  // 3. Round 3 #5: Real index.client.tsx bridge rejects out-of-order concurrent refreshInfo() & failed refresh does not renew freshness!
  const clientBuild = await build({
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
  const firstRefreshStarted = makeDeferred();
  const firstRefreshGate = makeDeferred();
  let rpcDesktopInfoCall = 0;
  let failNextDesktopInfoRpc = false;
  const mockCapsV1 = {
    hostInstanceId: "a".repeat(64),
    os: "win32" as const,
    pathFlavor: "win32" as const,
    hostname: "DESKTOP-KIEL7HL",
    homePath: "C:\\Users\\victel",
    allowWiderRootGrants: true,
    supportsNativeDesktopOpen: true,
    desktopOpenUnavailableReason: null,
    availableTerminals: ["wt"],
    fileManagerLabel: "explorer" as const,
  };
  const sharedClientGlobal: Record<string, unknown> = {
    Uint8Array,
    Uint32Array,
    Int16Array,
    DataView,
    ArrayBuffer,
    Map,
    Set,
    WeakSet,
    Date,
    Promise,
    Error,
    URL,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    crypto: globalThis.crypto,
  };
  sharedClientGlobal.globalThis = sharedClientGlobal;
  const clientMod = { exports: {} as Record<string, unknown> };
  const clientReq = (spec: string) => {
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
      return {
        Platform: { OS: "web" },
        ActivityIndicator: "ActivityIndicator",
        Pressable: "Pressable",
        Text: "Text",
        View: "View",
      };
    }
    if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") {
      return {
        defineRpc: (d: unknown) => d,
        defineSettings: (d: unknown) => d,
        defineTranslations: (d: unknown) => ({
          ...(d as Record<string, unknown>),
          message: (k: string) => k,
        }),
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
    throw new Error(`Unexpected require in index.client test: ${spec}`);
  };
  sharedClientGlobal.module = clientMod;
  sharedClientGlobal.exports = clientMod.exports;
  sharedClientGlobal.require = clientReq;
  vm.runInNewContext(
    clientBuild.outputFiles[0].text,
    sharedClientGlobal,
    { filename: "index.client.cjs" },
  );
  const contributeClient = clientMod.exports.default as (ctx: unknown) => () => Promise<void>;
  const disposeClient = contributeClient({
    rpc: async (contract: { name?: string }) => {
      if (contract.name === "desktop.info") {
        if (failNextDesktopInfoRpc) {
          failNextDesktopInfoRpc = false;
          throw new Error("Transient RPC timeout");
        }
        const n = ++rpcDesktopInfoCall;
        if (n === 1) {
          return { capabilities: mockCapsV1, selfServerId: "srv_win_idx", connectedHosts: [] };
        }
        if (n === 2) {
          firstRefreshStarted.resolve();
          await firstRefreshGate.promise;
          return {
            capabilities: mockCapsV1,
            selfServerId: "srv_win_idx",
            connectedHosts: [{ serverId: "srv_stale_peer", label: "Stale", targetDescription: "ssh://a@1.2.3.4:22" }],
          };
        }
        return { capabilities: mockCapsV1, selfServerId: "srv_win_idx", connectedHosts: [] };
      }
      return { mounts: [], scannedAt: new Date().toISOString(), capabilities: mockCapsV1 };
    },
    addWorkspacePanel: () => () => {},
    addSettingsScreen: () => () => {},
    addCommandCenterItem: () => () => {},
    openPanel: () => {},
  });
  try {
    await new Promise<void>((r) => setTimeout(r, 10));
    const holder = sharedClientGlobal["__filePortDesktopBridgeV2__"] as {
      bridges: Map<string, import("../../client/web").RegisteredDesktopHostBridge>;
    };
    const idxBridge = [...holder.bridges.values()][0];
    assert.ok(idxBridge);
    const pSlowRefresh = idxBridge.refreshInfo();
    await firstRefreshStarted.promise;
    const fastRes = await idxBridge.refreshInfo();
    assert.ok(fastRes);
    const refreshedAtAfterFast = idxBridge.cachedInfoRefreshedAt ?? 0;
    assert.ok(refreshedAtAfterFast > 0, "Successful fast refreshInfo() must record positive freshness timestamp");
    firstRefreshGate.resolve();
    const slowRes = await pSlowRefresh;
    assert.equal(slowRes, null, "Superseded older refreshInfo() must return null");
    assertDeepEqualPlain(
      idxBridge.cachedInfo?.connectedHosts,
      [],
      "Slow older refreshInfo() must NOT overwrite newer empty connectedHosts",
    );
    // Failed refreshInfo() must return null and invalidate cachedInfoRefreshedAt!
    failNextDesktopInfoRpc = true;
    await new Promise<void>((r) => setTimeout(r, 10));
    const failedRes = await idxBridge.refreshInfo();
    assert.equal(failedRes, null, "Failed refreshInfo() must return null instead of stale cachedInfo");
    assert.equal(idxBridge.cachedInfoRefreshedAt, 0, "Failed refreshInfo() must invalidate freshness");
  } finally {
    await disposeClient();
  }

  // 4. Round 3 #6: Peer removed WHILE zero-install probe is running -> post-probe peer recheck rejects bridge!
  const probeInFlightStarted = makeDeferred();
  const probeInFlightGate = makeDeferred();
  let peerStillListed = true;
  const midProbeEnv = await loadClientModules({
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_mid",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_mid", label: "WIN-MID" },
              hosts: peerStillListed
                ? [{ serverId: "srv_imac_mid", label: "iMac", targetDescription: "ssh://victel@192.168.137.12:22" }]
                : [],
            }),
          },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_m", name: "Proj", workspaceDirectory: "C:\\Windows" }] }),
            create: async () => ({ id: "wks_m", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async () => ({
              id: "term-mid",
              capture: async () => {
                probeInFlightStarted.resolve();
                await probeInFlightGate.promise;
                return {
                  lines: ["WIN32", "HOME=C:\\Users\\victel", "GUI=1", "===FP_SMB===", "===FP_NET===", "===FP_VOL_OK=1===", "===FP_VOL===", "===FP_SSH===", "===FP_END==="],
                  totalLines: 7,
                };
              },
              kill: async () => {},
            }),
          },
        },
      ],
    ]),
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_mid",
          label: "WIN-MID",
          connections: [{ id: "pipe-m", type: "directPipe", path: "\\\\.\\pipe\\paseo-mid" }],
        },
      ]),
    },
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });
  midProbeEnv.localDesktop.clearZeroInstallDesktopCache();
  const midHosts = [
    { serverId: "srv_win_mid", label: "WIN-MID", status: "online" as const },
    { serverId: "srv_imac_mid", label: "iMac", status: "online" as const },
  ];
  const pMidWarm = midProbeEnv.localDesktop.warmZeroInstallLocalDesktop({
    currentHostId: "srv_imac_mid",
    hosts: midHosts,
  });
  await probeInFlightStarted.promise;
  // Remove peer and force-refresh peer list while probe is still paused!
  peerStillListed = false;
  const concurrentEmpty = await midProbeEnv.localDesktop.warmZeroInstallLocalDesktop({
    currentHostId: "srv_imac_mid",
    hosts: midHosts,
    forceRefresh: true,
  });
  assert.equal(concurrentEmpty, null);
  probeInFlightGate.resolve();
  assert.equal(
    await pMidWarm,
    null,
    "Post-probe peer recheck must reject bridge when peer was removed while probe was in flight",
  );

  // 5. Round 3 #7 & #11: Stale `map-auto-*` mapping invalidated after endpoint replacement, AND cancelable autoMaterializeMountMappings!
  const staleAutoEnv = await loadClientModules({
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_stale_auto",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_win_stale_auto", label: "WIN-AUTO" }, hosts: [] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_sa", name: "Proj", workspaceDirectory: "C:\\Windows" }] }),
            create: async () => ({ id: "wks_sa", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              const saProbeLines = [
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
                  id: "term-sa-probe",
                  capture: async () => ({
                    lines: saProbeLines,
                    totalLines: 10,
                  }),
                  kill: async () => {},
                };
              }
              if (opts.name === "FilePort Verify") {
                return {
                  id: "term-sa-verify",
                  capture: async () => ({
                    lines: buildMockCanonicalVerifyLines(opts, (p) => p, saProbeLines),
                    totalLines: 1,
                  }),
                  kill: async () => {},
                };
              }
              return makeMockVerifiedLaunchHandle(opts, "term-sa-act");
            },
          },
        },
      ],
    ]),
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_stale_auto",
          label: "WIN-AUTO",
          connections: [{ id: "p", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
        },
        {
          serverId: "srv_imac_sa",
          label: "iMac SA",
          connections: [{ id: "s", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });
  staleAutoEnv.localDesktop.clearZeroInstallDesktopCache();
  const saHosts = [
    { serverId: "srv_win_stale_auto", label: "WIN-AUTO", status: "online" as const },
    { serverId: "srv_imac_sa", label: "iMac SA", status: "online" as const },
  ];
  const saTarget = await staleAutoEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_sa",
    hosts: saHosts,
    currentHostOs: "darwin",
    currentHostHasGui: true,
  });
  assert.equal(saTarget.kind, "remote_bridge");
  if (saTarget.kind !== "remote_bridge") throw new Error("Expected remote_bridge");

  // Finding #11: isStillValid returning false aborts autoMaterializeMountMappings with 0 saved mappings!
  const abortedMat = await staleAutoEnv.localDesktop.autoMaterializeMountMappings({
    bridge: saTarget.bridge,
    remoteHostId: "srv_imac_sa",
    remoteHostLabel: "iMac SA",
    remoteHomePath: "/Users/victel",
    sshTargetHint: saTarget.sshTargetHint,
    remoteFlavor: "posix",
    isStillValid: () => false,
  });
  assert.equal(abortedMat.addedCount, 0);
  assert.equal((await saTarget.bridge.listMappings()).mappings.length, 0);

  // Now materialize legitimately (`map-auto-*` saved for 192.168.137.12 -> Z:\)
  const realMat = await staleAutoEnv.localDesktop.autoMaterializeMountMappings({
    bridge: saTarget.bridge,
    remoteHostId: "srv_imac_sa",
    remoteHostLabel: "iMac SA",
    remoteHomePath: "/Users/victel",
    sshTargetHint: saTarget.sshTargetHint,
    remoteFlavor: "posix",
  });
  assert.equal(realMat.addedCount, 1);

  // Replace srv_imac_sa's endpoint to 10.20.30.40 while Z:\ still points to old 192.168.137.12 -> stale map-auto-* MUST be rejected!
  staleAutoEnv.storageMap.set(
    "@paseo:daemon-registry",
    JSON.stringify([
      {
        serverId: "srv_win_stale_auto",
        label: "WIN-AUTO",
        connections: [{ id: "p", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
      },
      {
        serverId: "srv_imac_sa",
        label: "iMac SA",
        connections: [{ id: "s2", type: "remoteSsh", host: "victel@10.20.30.40", sshPort: 22, daemonPort: 6767 }],
      },
    ]),
  );
  const replacedSaTarget = await staleAutoEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_sa",
    hosts: saHosts,
    currentHostOs: "darwin",
    currentHostHasGui: true,
  });
  assert.equal(replacedSaTarget.kind, "remote_bridge");
  if (replacedSaTarget.kind !== "remote_bridge") throw new Error("Expected remote_bridge");
  const staleAutoExec = await replacedSaTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_sa",
    remoteHostName: "iMac SA",
    remoteHomePath: "/Users/victel",
    sshTargetHint: replacedSaTarget.sshTargetHint,
    remoteAddresses: replacedSaTarget.remoteAddresses,
    remotePath: "/Users/victel/a.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(
    staleAutoExec.status,
    "unbound",
    "Stale map-auto-* mapping for old SMB IP 192.168.137.12 must NOT match after endpoint changed to 10.20.30.40",
  );

  // 6. Round 3 #8 & #9: Late-resolving terminals.create() after timeout kills orphaned handle, AND expired GUI snapshot fails closed when refresh fails!
  let lateHandleKilled = 0;
  let refreshMode: "ok" | "hang_create" | "throw_create" = "ok";
  let expiredActionSpawns = 0;
  const lateCreateGate = makeDeferred();
  const origDateNow2 = Date.now;
  let fakeOffset2 = 0;
  Date.now = () => origDateNow2() + fakeOffset2;
  try {
    const expEnv = await loadClientModules({
      paseoClients: new Map<string, unknown>([
        [
          "srv_win_exp",
          {
            hosts: { list: async () => ({ self: { serverId: "srv_win_exp", label: "WIN-EXP" }, hosts: [] }) },
            workspaces: {
              list: async () => ({ entries: [{ id: "wks_exp", name: "Proj", workspaceDirectory: "C:\\Windows" }] }),
              create: async () => ({ id: "wks_exp", directory: "C:\\Windows" }),
            },
            terminals: {
              create: async (opts: { name?: string }) => {
                if (opts.name === "FilePort Probe") {
                  if (refreshMode === "hang_create") {
                    await lateCreateGate.promise;
                    return {
                      id: "term-late-orphan",
                      capture: async () => ({ lines: [], totalLines: 0 }),
                      kill: async () => {
                        lateHandleKilled += 1;
                      },
                    };
                  }
                  if (refreshMode === "throw_create") {
                    throw new Error("Transient probe spawn error");
                  }
                  return {
                    id: "term-exp-probe",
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
                expiredActionSpawns += 1;
                return { id: "term-exp-act", capture: async () => ({ lines: [], totalLines: 0 }), kill: async () => {} };
              },
            },
          },
        ],
      ]),
      withLocalStorage: true,
      initialLocalStorage: {
        "@paseo:daemon-registry": JSON.stringify([
          {
            serverId: "srv_win_exp",
            label: "WIN-EXP",
            connections: [{ id: "p", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
          },
          {
            serverId: "srv_imac_exp",
            label: "iMac EXP",
            connections: [{ id: "s", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
          },
        ]),
      },
      navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    });
    expEnv.localDesktop.clearZeroInstallDesktopCache();
    const expTarget = await expEnv.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac_exp",
      hosts: [
        { serverId: "srv_win_exp", label: "WIN-EXP", status: "online" },
        { serverId: "srv_imac_exp", label: "iMac EXP", status: "online" },
      ],
      currentHostOs: "darwin",
      currentHostHasGui: true,
    });
    assert.equal(expTarget.kind, "remote_bridge");
    if (expTarget.kind !== "remote_bridge") throw new Error("Expected remote_bridge");

    // Expire probe TTL (>45s) and make refresh terminals.create() hang past timeout -> BOTH executeDesktop AND readLocalClipboardItems must fail closed!
    fakeOffset2 += 50_000;
    refreshMode = "hang_create";
    const execExpired = await expTarget.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_imac_exp",
      remoteHostName: "victel-imac.local",
      remoteHomePath: "/Users/victel",
      sshTargetHint: expTarget.sshTargetHint,
      remotePath: "/Users/victel/a.txt",
      remoteParentDir: "/Users/victel",
      remoteFlavor: "posix",
      targetKind: "file",
      action: "reveal",
    });
    assert.equal(execExpired.status, "unavailable", "Expired GUI probe whose refresh fails must refuse executeDesktop");
    // Now resolve the late terminals.create() promise and verify orphaned handle is immediately killed (Finding #8)!
    lateCreateGate.resolve();
    await new Promise<void>((r) => setTimeout(r, 15));
    assert.equal(lateHandleKilled, 1, "Late-resolving terminals.create() after timeout must kill orphaned handle");
    assert.equal(expiredActionSpawns, 0, "Failed expired GUI refresh must not spawn desktop launcher");

    // Clipboard read on expired snapshot with failing refresh must also fail closed!
    refreshMode = "throw_create";
    const clipExpired = await expTarget.bridge.readLocalClipboardItems?.({});
    assert.equal(clipExpired?.status, "unavailable", "Expired GUI probe whose refresh fails must refuse clipboard read");
    assert.equal(expiredActionSpawns, 0);
  } finally {
    Date.now = origDateNow2;
  }

  // 7. Round 3 #14: Per-desktop explicit rescan must NOT delete shared legacy unscoped suppression keys for other desktops!
  const legEnv = await loadClientModules({ withLocalStorage: true });
  // Seed a legacy unscoped suppression key (from an older Folder version):
  legEnv.web.suppressAutoMountKey("srv_imac_leg::mnt-legacy");
  assert.equal(legEnv.web.isAutoMountSuppressed("srv_imac_leg", "mnt-legacy", "Z:\\", "srv_win_a"), true);
  assert.equal(legEnv.web.isAutoMountSuppressed("srv_imac_leg", "mnt-legacy", "Z:\\", "srv_win_b"), true);

  // Desktop B runs explicit rescan -> Desktop B is unsuppressed, while Desktop A KEEPS its legacy suppression!
  legEnv.web.clearSuppressedAutoMountsForHost("srv_imac_leg", "srv_win_b");
  assert.equal(legEnv.web.isAutoMountSuppressed("srv_imac_leg", "mnt-legacy", "Z:\\", "srv_win_b"), false);
  assert.equal(
    legEnv.web.isAutoMountSuppressed("srv_imac_leg", "mnt-legacy", "Z:\\", "srv_win_a"),
    true,
    "Rescanning Desktop B must NOT delete shared legacy suppression key consulted by Desktop A",
  );
  // If Desktop B later deletes its mapping again, Desktop B's scoped suppression takes precedence cleanly!
  legEnv.web.suppressAutoMountKey(legEnv.web.makeAutoMountSuppressKey("srv_imac_leg", "mnt-legacy", "Z:\\", "srv_win_b"));
  assert.equal(legEnv.web.isAutoMountSuppressed("srv_imac_leg", "mnt-legacy", "Z:\\", "srv_win_b"), true);
});

test("Round 4 client hardening: positive locality in all auto tiers, mountIdentity+mountpoint matching, SSH skip on non-SSH mappings, registry-first hints/addresses, read-only cold RPCs, cancellable sync, modal instance gating, revoked/disposed guards, SMB sshPort preservation, and address cap", async () => {
  const makeCaps = (os: "win32" | "darwin" | "linux", hostname: string, hasGui: boolean) => ({
    hostInstanceId: "d".repeat(64),
    os,
    pathFlavor: os === "win32" ? ("win32" as const) : ("posix" as const),
    hostname,
    homePath: os === "win32" ? "C:\\Users\\victel" : "/Users/victel",
    allowWiderRootGrants: true,
    supportsNativeDesktopOpen: hasGui,
    desktopOpenUnavailableReason: hasGui ? null : "no_gui",
    availableTerminals: os === "win32" ? ["wt"] : ["Terminal"],
    fileManagerLabel: os === "win32" ? ("explorer" as const) : ("finder" as const),
  });
  const makeDeferred = () => {
    let resolve!: () => void;
    const promise = new Promise<void>((r) => {
      resolve = r;
    });
    return { promise, resolve };
  };

  // 1. Findings #1 & #6: Unverified registered bridge (unknown locality) fails closed in ALL auto tiers (Tiers 1–5)
  //    AND is NOT refreshed during Auto; AND manually warmed unverified zero-install bridge (Tier 0) is NOT reused in Tier 4!
  let unverifiedRegRefreshCount = 0;
  let knownRemoteRefreshCount = 0;
  const r4LocEnv = await loadClientModules({
    paseoClients: new Map<string, unknown>([
      [
        "srv_unverified_zero",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_unverified_zero", label: "Unverified Zero Win" },
              hosts: [{ serverId: "srv_imac_r4", label: "iMac R4", targetDescription: "ssh://victel@192.168.137.12:22" }],
            }),
          },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_uz", name: "Proj", workspaceDirectory: "C:\\Windows" }] }),
            create: async () => ({ id: "wks_uz", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async () => ({
              id: "term-uz",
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
            }),
          },
        },
      ],
    ]),
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_imac_r4",
          label: "iMac R4",
          connections: [{ id: "s1", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });
  r4LocEnv.localDesktop.clearZeroInstallDesktopCache();

  const unverifiedCaps = makeCaps("win32", "UNVERIFIED-WIN", true);
  const unverifiedInfo = {
    capabilities: unverifiedCaps,
    selfServerId: "srv_unverified_reg",
    connectedHosts: [{ serverId: "srv_imac_r4", label: "iMac R4", targetDescription: "ssh://victel@192.168.137.12:22" }],
  };
  const remoteImacCaps = makeCaps("darwin", "imac-r4.local", true);
  const remoteImacInfo = {
    capabilities: remoteImacCaps,
    selfServerId: "srv_imac_r4",
    connectedHosts: [],
  };
  const unregUnverified = r4LocEnv.web.registerDesktopHostBridge({
    key: "reg-unverified-win",
    hostId: "srv_unverified_reg",
    label: "Unverified Reg Win",
    cachedInfo: unverifiedInfo,
    refreshInfo: async () => {
      unverifiedRegRefreshCount += 1;
      return unverifiedInfo;
    },
    executeDesktop: async () => ({
      status: "launched",
      effectiveAction: "reveal",
      targetLabel: "File Explorer",
      resolvedLocalPath: null,
      detail: null,
      reason: null,
      candidates: [],
    }),
    discoverMounts: async () => ({
      mounts: [
        {
          mountId: "smb-unv",
          protocol: "smb",
          localMountpoint: "Z:\\",
          remoteUri: null,
          remoteHost: "192.168.137.12",
          remoteUser: null,
          remotePort: null,
          remotePrefix: "/victel",
          mountRoot: null,
          fsType: "smb",
          requiresExplicitMapping: true,
          supportsPosixCwd: true,
          note: null,
        },
      ],
      scannedAt: new Date().toISOString(),
      capabilities: unverifiedCaps,
    }),
    listMappingsReadOnly: async () => ({
      revision: "rev-1",
      mappings: [
        {
          id: "map-unv",
          desktopHostId: "srv_unverified_reg",
          remoteHostId: "srv_imac_r4",
          remoteHostLabel: "iMac R4",
          remotePrefix: "/Users/victel",
          remoteFlavor: "posix",
          remoteShellFlavor: "posix",
          localPrefix: "Z:\\",
          protocol: "smb",
          mountIdentity: "smb-unv",
          sshHost: "192.168.137.12",
          sshUser: "victel",
          sshPort: 22,
          enabled: true,
        },
      ],
    }),
    listMappings: async () => ({ revision: "rev-1", mappings: [] }),
    saveMapping: async () => ({ status: "saved", revision: "rev-2", mappings: [] }),
    removeMapping: async () => ({ status: "saved", revision: "rev-3", mappings: [] }),
  });
  const unregRemoteImac = r4LocEnv.web.registerDesktopHostBridge({
    key: "reg-imac-r4",
    hostId: "srv_imac_r4",
    label: "iMac R4",
    cachedInfo: remoteImacInfo,
    refreshInfo: async () => {
      knownRemoteRefreshCount += 1;
      return remoteImacInfo;
    },
    executeDesktop: async () => ({
      status: "unavailable",
      effectiveAction: null,
      targetLabel: null,
      resolvedLocalPath: null,
      detail: null,
      reason: null,
      candidates: [],
    }),
    discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: remoteImacCaps }),
    listMappingsReadOnly: async () => ({ revision: "rev-0", mappings: [] }),
    listMappings: async () => ({ revision: "rev-0", mappings: [] }),
    saveMapping: async () => ({ status: "saved", revision: "rev-1", mappings: [] }),
    removeMapping: async () => ({ status: "saved", revision: "rev-2", mappings: [] }),
  });
  try {
    const locHosts = [
      { serverId: "srv_unverified_reg", label: "Unverified Reg Win", status: "online" as const },
      { serverId: "srv_unverified_zero", label: "Unverified Zero Win", status: "online" as const },
      { serverId: "srv_imac_r4", label: "iMac R4", status: "online" as const },
    ];
    // Auto must fail closed AND must NOT refresh unverified or known-remote registered bridges!
    const autoNoLoc = await r4LocEnv.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac_r4",
      hosts: locHosts,
      forceRefresh: true,
      currentHostOs: "darwin",
      currentHostHasGui: true,
    });
    assert.equal(autoNoLoc.kind, "none", "Unverified registered bridge with peer/mapping/mount must STILL fail closed in Auto");
    assert.equal(unverifiedRegRefreshCount, 0, "Unverified registered bridge must NOT be refreshed during Auto");
    assert.equal(knownRemoteRefreshCount, 0, "Known-remote registered bridge must NOT be refreshed during Auto");

    // Tier 0 explicit manual selection warms unverified zero-install bridge:
    const manualWarm = await r4LocEnv.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac_r4",
      hosts: locHosts,
      preferredDesktopHostId: "srv_unverified_zero",
      currentHostOs: "darwin",
      currentHostHasGui: true,
    });
    assert.equal(manualWarm.kind, "remote_bridge", "Explicit Tier 0 preference must still allow manual override");

    // Switching back to Auto MUST NOT reuse the manually-warmed unverified zero-install bridge in Tier 4!
    const autoAfterManual = await r4LocEnv.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac_r4",
      hosts: locHosts,
      currentHostOs: "darwin",
      currentHostHasGui: true,
    });
    assert.equal(
      autoAfterManual.kind,
      "none",
      "Tier 4 must NOT reuse an unverified zero-install bridge warmed by a previous manual selection",
    );
  } finally {
    unregUnverified();
    unregRemoteImac();
  }

  // 2. Findings #3, #4, #5, #10, #13 on zero-install bridge:
  let smbShareName = "victel";
  let probeShouldFail = false;
  let zeroGuiFlag = 1;
  let peerListShouldFail = false;
  const zeroSpawns: Array<{ name?: string; command: string; args: string[] }> = [];
  const zEnv = await loadClientModules({
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_z4",
        {
          hosts: {
            list: async () => {
              if (peerListShouldFail) throw new Error("hosts.list failed");
              return {
                self: { serverId: "srv_win_z4", label: "WIN-Z4" },
                hosts: [
                  {
                    serverId: "srv_imac_z4",
                    label: "iMac Z4",
                    targetDescription: "ssh://staleuser@192.168.137.12:22",
                  },
                ],
              };
            },
          },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_z4", name: "Proj", workspaceDirectory: "C:\\Windows" }] }),
            create: async () => ({ id: "wks_z4", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string; command: string; args: string[] }) => {
              const z4ProbeLines = [
                "WIN32",
                "HOME=C:\\Users\\victel",
                `GUI=${zeroGuiFlag}`,
                "===FP_SMB===",
                `[{"LocalPath":"Z:","RemotePath":"\\\\\\\\192.168.137.12\\\\${smbShareName}","Status":"OK"}]`,
                "===FP_NET===",
                "===FP_VOL_OK=1===",
                "===FP_VOL===",
                "===FP_SSH===",
                "===FP_END===",
              ];
              if (opts.name === "FilePort Probe") {
                if (probeShouldFail) throw new Error("Probe refresh error");
                return {
                  id: `term-z4-probe-${smbShareName}`,
                  capture: async () => ({
                    lines: z4ProbeLines,
                    totalLines: 10,
                  }),
                  kill: async () => {},
                };
              }
              if (opts.name === "FilePort Verify") {
                return {
                  id: "term-z4-verify",
                  capture: async () => ({
                    lines: buildMockCanonicalVerifyLines(opts, (p) => p, z4ProbeLines),
                    totalLines: 1,
                  }),
                  kill: async () => {},
                };
              }
              zeroSpawns.push(opts);
              if (!isMockWindowsStdinLaunch(opts)) {
                const parsed = extractVerifiedLaunchDetails(opts) as { expectedMountSource?: string } | null;
                const expectedShare = parsed?.expectedMountSource ?? "";
                const liveShare = `\\\\192.168.137.12\\${smbShareName}`;
                const shareMismatch = Boolean(expectedShare && expectedShare.toLowerCase() !== liveShare.toLowerCase());
                return {
                  id: "term-z4-action",
                  capture: async () => ({
                    lines: shareMismatch ? ["===FP_LAUNCH_BLOCKED=MOUNT_SHARE==="] : ["===FP_LAUNCH_OK==="],
                    totalLines: 1,
                  }),
                  kill: async () => {},
                };
              }
              if (isMockWindowsStdinLaunch(opts)) {
                let stdinBuf = "";
                let done = false;
                let shareMismatch = false;
                return {
                  id: "term-z4-action",
                  write: async (chunk: string) => {
                    stdinBuf += chunk;
                    if (/(?:^|\r?\n)GO(?:\r?\n|$)/.test(stdinBuf)) {
                      done = true;
                      mockVerifiedLaunchStdinByOpts.set(opts, stdinBuf);
                      const esChunks = stdinBuf
                        .replace(/\r\n/g, "\n")
                        .split("\n")
                        .filter((l) => l.startsWith("ES+"))
                        .map((l) => l.slice(3))
                        .join("");
                      const expectedShare = esChunks ? Buffer.from(esChunks, "base64").toString("utf8") : "";
                      const liveShare = `\\\\192.168.137.12\\${smbShareName}`;
                      shareMismatch = Boolean(expectedShare && expectedShare.toLowerCase() !== liveShare.toLowerCase());
                    }
                  },
                  capture: async () => ({
                    lines: !done
                      ? ["===FP_LAUNCH_READY==="]
                      : shareMismatch
                        ? ["===FP_LAUNCH_BLOCKED=MOUNT_SHARE==="]
                        : ["===FP_LAUNCH_OK==="],
                    totalLines: 1,
                  }),
                  kill: async () => {},
                };
              }
              return makeMockVerifiedLaunchHandle(opts, "term-z4-action");
            },
          },
        },
      ],
    ]),
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_z4",
          label: "WIN-Z4",
          connections: [{ id: "p-z4", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
        },
        {
          serverId: "srv_imac_z4",
          label: "iMac Z4",
          connections: [
            { id: "s-z4", type: "remoteSsh", host: "alice@10.20.30.40", sshPort: 2222, daemonPort: 6767 },
            ...Array.from({ length: 20 }, (_, i) => ({
              id: `tcp-${i}`,
              type: "directTcp",
              endpoint: `10.0.0.${i + 1}:6767`,
            })),
          ],
        },
      ]),
    },
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });
  zEnv.localDesktop.clearZeroInstallDesktopCache();

  const zHosts = [
    { serverId: "srv_win_z4", label: "WIN-Z4", status: "online" as const },
    { serverId: "srv_imac_z4", label: "iMac Z4", status: "online" as const },
  ];
  // Finding #5 & #13: Registry sshTargetHint overrides peer targetDescription (`staleuser@192.168.137.12`), AND remoteAddresses capped to 16!
  const zTarget = await zEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_z4",
    hosts: zHosts,
    currentHostOs: "darwin",
    currentHostHasGui: true,
  });
  assert.equal(zTarget.kind, "remote_bridge");
  if (zTarget.kind !== "remote_bridge") throw new Error("Expected remote_bridge");
  assert.equal(
    zTarget.sshTargetHint,
    "ssh://alice@10.20.30.40:2222",
    "Authoritative registry sshTargetHint must take precedence over peer targetDescription",
  );
  assert.ok(zTarget.remoteAddresses);
  assert.equal(zTarget.remoteAddresses.length, 16, "Forwarded remoteAddresses must be capped at 16");
  assert.equal(zTarget.remoteAddresses[0], "10.20.30.40");
  assert.equal(zTarget.remoteAddresses[15], "10.0.0.15");

  // Finding #5 (no unioning stale req.remoteAddresses with live registry addresses):
  // Registry has 10.20.30.40 + 10.0.0.1..15 (NOT 192.168.137.12). Passing stale captured req.remoteAddresses=["192.168.137.12"]
  // MUST NOT match the Z:\ SMB share on 192.168.137.12!
  const staleAddrReveal = await zTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_z4",
    remoteHostName: "iMac Z4",
    remoteHomePath: "/Users/victel",
    remoteAddresses: ["192.168.137.12"],
    remotePath: "/Users/victel/a.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(
    staleAddrReveal.status,
    "unbound",
    "Live authoritative registry must NOT be unioned with stale req.remoteAddresses",
  );

  // Finding #3: Remounting Z:\ to a DIFFERENT share (`other-share`) on the SAME server invalidates `map-auto-*`!
  zEnv.storageMap.set(
    "@paseo:daemon-registry",
    JSON.stringify([
      {
        serverId: "srv_win_z4",
        label: "WIN-Z4",
        connections: [{ id: "p-z4", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
      },
      {
        serverId: "srv_imac_z4",
        label: "iMac Z4",
        connections: [{ id: "d-z4", type: "directTcp", endpoint: "192.168.137.12:6767" }],
      },
    ]),
  );
  const matZ4 = await zEnv.localDesktop.autoMaterializeMountMappings({
    bridge: zTarget.bridge,
    remoteHostId: "srv_imac_z4",
    remoteHostLabel: "iMac Z4",
    remoteHomePath: "/Users/victel",
    remoteFlavor: "posix",
  });
  assert.equal(matZ4.addedCount, 1);
  // Finding #2 & #3: Remounting Z:\ to a different share (`other-share`) on the same 192.168.137.12 server
  // MUST be caught immediately by single-pass daemon live share check (`MOUNT_SHARE` -> `mount_offline`),
  // invalidating cached mounts so subsequent calls re-probe and reject `map-auto-*` as `unbound`!
  smbShareName = "other-share";
  const remountedZeroReveal = await zTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_z4",
    remoteHostName: "iMac Z4",
    remoteHomePath: "/Users/victel",
    remotePath: "/Users/victel/a.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(
    remountedZeroReveal.status,
    "mount_offline",
    "Remounting Z:\\ to another share on the same server must fail closed immediately via daemon live share check",
  );
  const remountedAfterInvalidation = await zTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_z4",
    remoteHostName: "iMac Z4",
    remoteHomePath: "/Users/victel",
    remotePath: "/Users/victel/a.txt",
    remoteParentDir: "/Users/victel",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "open-native-terminal",
  });
  assert.equal(
    remountedAfterInvalidation.status,
    "unbound",
    "After live share mismatch invalidates probe cache, map-auto-* must re-probe and reject as unbound",
  );

  // Finding #4 & #5: Zero-install `open-ssh-terminal` skips SMB mapping without `sshHost` (NEVER launches local terminal!)
  // AND an authoritative directTcp profile with NO SSH endpoint is treated as explicit absence even if stale sshTargetHint is passed!
  const listZ4 = await zTarget.bridge.listMappings();
  const savedSmbNoSsh = await zTarget.bridge.saveMapping(listZ4.revision, {
    id: "map-smb-only-z4",
    desktopHostId: "srv_win_z4",
    remoteHostId: "srv_imac_z4",
    remoteHostLabel: "iMac Z4",
    remotePrefix: "/Users/victel",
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
  assert.equal(savedSmbNoSsh.status, "saved");
  // While registry profile is directTcp (no SSH endpoint), even passing a stale req.sshTargetHint MUST return unbound!
  peerListShouldFail = true;
  await zTarget.bridge.refreshInfo();
  zeroSpawns.length = 0;
  const sshBlockedByDirectProfile = await zTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_z4",
    remoteHostName: "iMac Z4",
    remoteHomePath: "/Users/victel",
    sshTargetHint: "ssh://stale@192.168.137.12:22",
    remotePath: "/Users/victel/work",
    remoteParentDir: "/Users/victel/work",
    remoteFlavor: "posix",
    targetKind: "directory",
    action: "open-ssh-terminal",
  });
  assert.equal(
    sshBlockedByDirectProfile.status,
    "unbound",
    "Authoritative directTcp registry profile with no SSH endpoint must reject stale req.sshTargetHint and never launch local terminal",
  );
  assert.equal(zeroSpawns.length, 0, "Must NOT fall through to local terminal launch on SMB mapping");

  // Once registry profile has a real remoteSsh endpoint -> skips SMB mapping without sshHost and launches SSH terminal to 10.20.30.40:2222!
  zEnv.storageMap.set(
    "@paseo:daemon-registry",
    JSON.stringify([
      {
        serverId: "srv_win_z4",
        label: "WIN-Z4",
        connections: [{ id: "p-z4", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
      },
      {
        serverId: "srv_imac_z4",
        label: "iMac Z4",
        connections: [{ id: "s-z4-new", type: "remoteSsh", host: "alice@10.20.30.40", sshPort: 2222, daemonPort: 6767 }],
      },
    ]),
  );
  const sshWithHint = await zTarget.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_z4",
    remoteHostName: "iMac Z4",
    remoteHomePath: "/Users/victel",
    sshTargetHint: "ssh://alice@10.20.30.40:2222",
    remotePath: "/Users/victel/work",
    remoteParentDir: "/Users/victel/work",
    remoteFlavor: "posix",
    targetKind: "directory",
    action: "open-ssh-terminal",
  });
  assert.equal(sshWithHint.status, "launched");
  assert.equal(sshWithHint.effectiveAction, "open-ssh-terminal");
  assert.ok(sshWithHint.detail?.includes("alice@10.20.30.40"));

  // Finding #10 (zero-install): discoverMounts(true) rejects on refresh failure instead of returning stale mounts,
  // and revoked zero-install bridge rejects saveMapping & removeMapping!
  probeShouldFail = true;
  await assert.rejects(
    () => zTarget.bridge.discoverMounts(true),
    /refresh failed|no longer active/i,
    "discoverMounts(true) must reject when forced probe refresh fails",
  );
  probeShouldFail = false;
  zeroGuiFlag = 0;
  await zEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_z4",
    hosts: zHosts,
    forceRefresh: true,
    currentHostOs: "darwin",
    currentHostHasGui: true,
  });
  const revForRevoked = (await zTarget.bridge.listMappings()).revision;
  await assert.rejects(
    () =>
      zTarget.bridge.saveMapping(revForRevoked, {
        id: "map-after-revoke",
        desktopHostId: "srv_win_z4",
        remoteHostId: "srv_imac_z4",
        remoteHostLabel: "iMac Z4",
        remotePrefix: "/Users/victel",
        remoteFlavor: "posix",
        remoteShellFlavor: "posix",
        localPrefix: "Z:\\",
        protocol: "smb",
        mountIdentity: null,
        sshHost: null,
        sshUser: null,
        sshPort: null,
        enabled: true,
      }),
    /no longer active/i,
    "Revoked zero-install bridge must reject saveMapping",
  );
  await assert.rejects(
    () => zTarget.bridge.removeMapping(revForRevoked, "map-smb-only-z4"),
    /no longer active/i,
    "Revoked zero-install bridge must reject removeMapping",
  );

  // 3. Findings #6, #7, #10, #13 on real `index.client.tsx`:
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
  const idxStorage = new Map<string, string>();
  const idxGlobal: Record<string, unknown> = {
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
    localStorage: {
      getItem: (k: string) => idxStorage.get(k) ?? null,
      setItem: (k: string, v: string) => idxStorage.set(k, v),
      removeItem: (k: string) => idxStorage.delete(k),
    },
  };
  idxGlobal.globalThis = idxGlobal;
  const idxMod = { exports: {} as Record<string, unknown> };
  const zodModR4 = zodMod;
  const idxReq = (spec: string) => {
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
    if (spec === "zod") return zodModR4;
    throw new Error(`Unexpected require in r4 index.client test: ${spec}`);
  };
  idxGlobal.module = idxMod;
  idxGlobal.exports = idxMod.exports;
  idxGlobal.require = idxReq;
  vm.runInNewContext(
    idxBuild.outputFiles[0].text,
    idxGlobal,
    { filename: "r4-index.client.cjs" },
  );

  const idxRpcCalls: Array<{ name: string; input: Record<string, unknown> }> = [];
  const idxCaps = makeCaps("win32", "WIN-IDX-R4", true);
  let callerStillValid = true;
  const listMappingsGate = makeDeferred();
  const listMappingsStarted = makeDeferred();
  const contributeR4 = idxMod.exports.default as (ctx: unknown) => () => Promise<void>;
  const disposeIdxR4 = contributeR4({
    rpc: async (contract: { name?: string }, inp: Record<string, unknown>) => {
      const name = contract.name ?? "";
      idxRpcCalls.push({ name, input: inp ?? {} });
      if (name === "desktop.info") {
        return { capabilities: idxCaps, selfServerId: "srv_win_idx_r4", connectedHosts: [] };
      }
      if (name === "mounts.discover") {
        return { mounts: [], scannedAt: new Date().toISOString(), capabilities: idxCaps };
      }
      if (name === "mapping.list") {
        listMappingsStarted.resolve();
        await listMappingsGate.promise;
        return { revision: "rev-0-empty", mappings: [] };
      }
      if (name === "mapping.save") {
        return { status: "saved", revision: "rev-1", mappings: [inp.mapping] };
      }
      if (name === "desktop.execute") {
        return {
          status: "launched",
          effectiveAction: "reveal",
          targetLabel: "File Explorer",
          resolvedLocalPath: "Z:\\a.txt",
          detail: null,
          reason: null,
          candidates: [],
        };
      }
      return {};
    },
    addWorkspacePanel: () => () => {},
    addSettingsScreen: () => () => {},
    addCommandCenterItem: () => () => {},
    openPanel: () => {},
  });

  await new Promise<void>((r) => setTimeout(r, 10));
  const idxHolder = idxGlobal["__filePortDesktopBridgeV2__"] as {
    bridges: Map<string, import("../../client/web").RegisteredDesktopHostBridge>;
  };
  const r4Bridge = [...idxHolder.bridges.values()][0];
  assert.ok(r4Bridge);

  // Finding #6: initial refreshInfo & background discoverMounts must pass readOnly: true!
  const infoCall = idxRpcCalls.find((c) => c.name === "desktop.info");
  const mountCall = idxRpcCalls.find((c) => c.name === "mounts.discover");
  assert.equal(infoCall?.input.readOnly, true, "refreshInfo must pass readOnly: true to desktop.info");
  assert.equal(mountCall?.input.readOnly, true, "discoverMounts must pass readOnly: true to mounts.discover");

  // Finding #13: executeDesktop caps remoteAddresses to 16!
  await r4Bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_imac_r4",
    remoteAddresses: Array.from({ length: 20 }, (_, i) => `10.0.1.${i + 1}`),
    remotePath: "/Users/victel/a.txt",
    action: "reveal",
  });
  const execCall = idxRpcCalls.find((c) => c.name === "desktop.execute");
  assert.equal((execCall?.input.remoteAddresses as string[]).length, 16, "executeDesktop must cap remoteAddresses to 16");

  // Finding #7: seed unsynced client mapping, start listMappings({ isStillValid }), flip callerStillValid = false while reading -> 0 mapping.save calls!
  idxStorage.set(
    "file-port:v1:local-mappings:v1",
    JSON.stringify({
      version: 1,
      mappings: [
        {
          id: "map-pending-cancel",
          desktopHostId: "srv_win_idx_r4",
          remoteHostId: "srv_imac_r4",
          remoteHostLabel: "iMac R4",
          remotePrefix: "/Users/victel",
          remoteFlavor: "posix",
          remoteShellFlavor: "posix",
          localPrefix: "Z:\\",
          protocol: "smb",
          mountIdentity: null,
          sshHost: null,
          sshUser: null,
          sshPort: null,
          enabled: true,
        },
      ],
      unsyncedIds: ["srv_win_idx_r4::map-pending-cancel"],
    }),
  );
  const pCancelList = r4Bridge.listMappings({ isStillValid: () => callerStillValid });
  await listMappingsStarted.promise;
  callerStillValid = false;
  listMappingsGate.resolve();
  await pCancelList;
  assert.equal(
    idxRpcCalls.filter((c) => c.name === "mapping.save").length,
    0,
    "Cancelled listMappings({ isStillValid }) must NOT issue pending mapping.save RPCs",
  );

  // Finding #10 (registered disposed bridge): after dispose, discoverMounts/saveMapping/removeMapping must reject!
  await disposeIdxR4();
  await assert.rejects(() => r4Bridge.discoverMounts(false), /disposed/i);
  await assert.rejects(
    () =>
      r4Bridge.saveMapping("rev-0", {
        id: "map-disposed",
        desktopHostId: "srv_win_idx_r4",
        remoteHostId: "srv_imac_r4",
        remoteHostLabel: "iMac",
        remotePrefix: "/Users/victel",
        remoteFlavor: "posix",
        remoteShellFlavor: "posix",
        localPrefix: "Z:\\",
        protocol: "smb",
        mountIdentity: null,
        sshHost: null,
        sshUser: null,
        sshPort: null,
        enabled: true,
      }),
    /disposed/i,
  );
  await assert.rejects(() => r4Bridge.removeMapping("rev-0", "map-disposed"), /disposed/i);

  // 4. Findings #8 & #11 on real `client/connections.tsx` (`QuickMountBindModal` & `SettingsScreen`):
  const connBuildR4 = await build({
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
  type VNodeR4 = { type: unknown; props: Record<string, unknown> };
  const findNodesR4 = (root: unknown, pred: (n: VNodeR4) => boolean, out: VNodeR4[] = []): VNodeR4[] => {
    if (!root) return out;
    if (Array.isArray(root)) {
      for (const item of root) findNodesR4(item, pred, out);
      return out;
    }
    if (typeof root === "object" && "type" in (root as Record<string, unknown>)) {
      const node = root as VNodeR4;
      if (pred(node)) out.push(node);
      if (node.props && "children" in node.props) findNodesR4(node.props.children, pred, out);
    }
    return out;
  };
  const depsEqualR4 = (a?: readonly unknown[], b?: readonly unknown[]): boolean => {
    if (!a || !b || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!Object.is(a[i], b[i])) return false;
    }
    return true;
  };

  const makeReactHarness = (opts: {
    hosts: Array<{ serverId: string; label: string; status: "online" | "offline" }>;
    initialStorage?: Record<string, string>;
    desktopInfoRes?: unknown;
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
        if (!prev || !depsEqualR4(prev.deps, deps)) {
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
        if (!prev || !deps || !depsEqualR4(prev.deps, deps)) {
          slots[idx] = { deps };
          effects.push({ idx, fn });
        }
      },
      jsx(type: unknown, props: Record<string, unknown>): VNodeR4 {
        return { type, props: props ?? {} };
      },
      jsxs(type: unknown, props: Record<string, unknown>): VNodeR4 {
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
      ["desktop.info", async () => opts.desktopInfoRes ?? { capabilities: makeCaps("darwin", "imac.local", true), selfServerId: "srv_imac_r4", connectedHosts: [] }],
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
          getPaseoClient: () => {
            throw new Error("unused");
          },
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
      if (spec === "zod") return zodModR4;
      throw new Error(`Unexpected require in connections r4 test: ${spec}`);
    };
    g.module = mod;
    g.exports = mod.exports;
    g.require = req;
    vm.runInNewContext(
      connBuildR4.outputFiles[0].text,
      g,
      { filename: "r4-connections.cjs" },
    );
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
    return { mod: mod.exports, g, theme, renderOnce, flushEffects, renderAndSettle };
  };

  // 4a. Finding #8: Reopening QuickMountBindModal with a new modalInstanceId immediately disables Save & clears old draft!
  const qmHarness = makeReactHarness({ hosts: [] });
  const QuickMountBindModalComp = qmHarness.mod.QuickMountBindModal as (p: Record<string, unknown>) => unknown;
  const bridgeASaves: unknown[] = [];
  const bridgeBSaves: unknown[] = [];
  const bridgeBGate = makeDeferred();
  const bridgeACaps = makeCaps("win32", "WIN-A", true);
  const bridgeBCaps = makeCaps("win32", "WIN-B", true);
  const mockBridgeA: import("../../client/web").RegisteredDesktopHostBridge = {
    key: "qm-bridge-a",
    hostId: "srv_win_a",
    label: "WIN-A",
    cachedInfo: { capabilities: bridgeACaps, selfServerId: "srv_win_a", connectedHosts: [] },
    refreshInfo: async () => mockBridgeA.cachedInfo,
    executeDesktop: async () => ({ status: "launched", effectiveAction: "reveal", targetLabel: null, resolvedLocalPath: null, detail: null, reason: null, candidates: [] }),
    discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: bridgeACaps }),
    listMappings: async () => ({
      revision: "rev-a-1",
      mappings: [
        {
          id: "map-a-1",
          desktopHostId: "srv_win_a",
          remoteHostId: "srv_imac_r4",
          remoteHostLabel: "iMac R4",
          remotePrefix: "/Users/victel",
          remoteFlavor: "posix",
          remoteShellFlavor: "posix",
          localPrefix: "Z:\\",
          protocol: "smb",
          mountIdentity: null,
          sshHost: null,
          sshUser: null,
          sshPort: null,
          enabled: true,
        },
      ],
    }),
    saveMapping: async (_rev, m) => {
      bridgeASaves.push(m);
      return { status: "saved", revision: "rev-a-2", mappings: [m] };
    },
    removeMapping: async () => ({ status: "saved", revision: "rev-a-3", mappings: [] }),
  };
  const mockBridgeB: import("../../client/web").RegisteredDesktopHostBridge = {
    key: "qm-bridge-b",
    hostId: "srv_win_b",
    label: "WIN-B",
    cachedInfo: { capabilities: bridgeBCaps, selfServerId: "srv_win_b", connectedHosts: [] },
    refreshInfo: async () => mockBridgeB.cachedInfo,
    executeDesktop: async () => ({ status: "launched", effectiveAction: "reveal", targetLabel: null, resolvedLocalPath: null, detail: null, reason: null, candidates: [] }),
    discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: bridgeBCaps }),
    listMappings: async () => {
      await bridgeBGate.promise;
      return { revision: "rev-b-0", mappings: [] };
    },
    saveMapping: async (_rev, m) => {
      bridgeBSaves.push(m);
      return { status: "saved", revision: "rev-b-1", mappings: [m] };
    },
    removeMapping: async () => ({ status: "saved", revision: "rev-b-2", mappings: [] }),
  };

  let qmProps: Record<string, unknown> = {
    theme: qmHarness.theme,
    open: true,
    modalInstanceId: 1,
    desktopBridge: mockBridgeA,
    remoteHostId: "srv_imac_r4",
    remoteHostLabel: "iMac R4",
    remotePrefix: "/Users/victel",
    remoteFlavor: "posix",
    onBound: () => {},
    onClose: () => {},
  };
  const treeInst1 = await qmHarness.renderAndSettle(() => QuickMountBindModalComp(qmProps));
  const saveBtn1 = findNodesR4(treeInst1, (n) => n.props.label === "connections.saveAndOpen")[0];
  assert.ok(saveBtn1 && !saveBtn1.props.disabled, "Instance 1 Save button must be enabled once snapshot loads");

  // Reopen immediately with modalInstanceId=2 and Bridge B (load still pending!):
  qmProps = { ...qmProps, modalInstanceId: 2, desktopBridge: mockBridgeB };
  const treeInst2FirstRender = qmHarness.renderOnce(() => QuickMountBindModalComp(qmProps));
  const saveBtn2Render0 = findNodesR4(treeInst2FirstRender, (n) => n.props.label === "connections.saveAndOpen")[0];
  assert.equal(saveBtn2Render0?.props.disabled, true, "Save MUST be immediately disabled on render 0 of new modalInstanceId");
  // Even calling onPress programmatically before snapshot loads must save NOTHING!
  (saveBtn2Render0?.props.onPress as () => void)();
  await new Promise<void>((r) => setTimeout(r, 15));
  assert.equal(bridgeASaves.length, 0);
  assert.equal(bridgeBSaves.length, 0);

  // Flush effects while Bridge B load is still pending -> draft inputs must be cleared (no old Z:\)!
  qmHarness.flushEffects();
  const treeInst2Pending = qmHarness.renderOnce(() => QuickMountBindModalComp(qmProps));
  const inputsPending = findNodesR4(treeInst2Pending, (n) => n.type === "TextInput");
  assert.equal(
    inputsPending.some((n) => n.props.value === "Z:\\"),
    false,
    "Old Bridge A localPrefix draft Z:\\ must be cleared immediately on modalInstanceId change",
  );
  // Release Bridge B load and verify Save becomes enabled only after entering paths:
  bridgeBGate.resolve();
  await qmHarness.renderAndSettle(() => QuickMountBindModalComp(qmProps));

  // 4b. Finding #11: SettingsScreen preserves sshPort: 2222 when editing and saving an SMB mapping with sshHost!
  const smbCaps = makeCaps("win32", "DESKTOP-SMB", true);
  const savedFromSettings: import("../../shared/schemas").MountMapping[] = [];
  const smbMappingExisting: import("../../shared/schemas").MountMapping = {
    id: "map-smb-port2222",
    desktopHostId: "srv_win_smb",
    remoteHostId: "srv_imac_r4",
    remoteHostLabel: "iMac R4",
    remotePrefix: "/Users/victel",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "Z:\\",
    protocol: "smb",
    mountIdentity: "smb-id-1",
    sshHost: "192.168.137.12",
    sshUser: "victel",
    sshPort: 2222,
    enabled: true,
  };
  const setHarness = makeReactHarness({
    hosts: [
      { serverId: "srv_win_smb", label: "DESKTOP-SMB", status: "online" },
      { serverId: "srv_imac_r4", label: "iMac R4", status: "online" },
    ],
    initialStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_smb",
          label: "DESKTOP-SMB",
          connections: [{ id: "pipe-s", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
        },
        {
          serverId: "srv_imac_r4",
          label: "iMac R4",
          connections: [{ id: "ssh-s", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 2222, daemonPort: 6767 }],
        },
      ]),
    },
  });
  const regHolder = {
    bridges: new Map<string, import("../../client/web").RegisteredDesktopHostBridge>([
      [
        "reg-smb-port",
        {
          key: "reg-smb-port",
          hostId: "srv_win_smb",
          label: "DESKTOP-SMB",
          cachedInfo: { capabilities: smbCaps, selfServerId: "srv_win_smb", connectedHosts: [] },
          cachedInfoRefreshedAt: Date.now(),
          refreshInfo: async () => ({ capabilities: smbCaps, selfServerId: "srv_win_smb", connectedHosts: [] }),
          executeDesktop: async () => ({
            status: "launched",
            effectiveAction: "reveal",
            targetLabel: null,
            resolvedLocalPath: null,
            detail: null,
            reason: null,
            candidates: [],
          }),
          discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: smbCaps }),
          listMappingsReadOnly: async () => ({ revision: "rev-smb-1", mappings: [smbMappingExisting] }),
          listMappings: async () => ({ revision: "rev-smb-1", mappings: [smbMappingExisting] }),
          saveMapping: async (_rev, m) => {
            savedFromSettings.push(m);
            return { status: "saved", revision: "rev-smb-2", mappings: [m] };
          },
          removeMapping: async () => ({ status: "saved", revision: "rev-smb-3", mappings: [] }),
        },
      ],
    ]),
  };
  setHarness.g["__filePortDesktopBridgeV2__"] = regHolder;
  const SettingsScreenComp = setHarness.mod.SettingsScreen as (p: Record<string, unknown>) => unknown;
  const settingsProps = {
    theme: setHarness.theme,
    host: { id: "srv_imac_r4", label: "iMac R4" },
  };
  const setTree1 = await setHarness.renderAndSettle(() => SettingsScreenComp(settingsProps));
  const editBtn = findNodesR4(setTree1, (n) => n.props.label === "connections.editMapping")[0];
  assert.ok(editBtn && !editBtn.props.disabled, "Expected Edit button on saved SMB mapping");
  (editBtn.props.onPress as () => void)();
  const setTree2 = await setHarness.renderAndSettle(() => SettingsScreenComp(settingsProps));
  const updateBtn = findNodesR4(setTree2, (n) => n.props.label === "connections.updateMapping")[0];
  assert.ok(updateBtn && !updateBtn.props.disabled, "Expected Update button to be enabled after clicking Edit");
  (updateBtn.props.onPress as () => void)();
  await setHarness.renderAndSettle(() => SettingsScreenComp(settingsProps));
  assert.equal(savedFromSettings.length, 1);
  assert.equal(savedFromSettings[0].protocol, "smb");
  assert.equal(savedFromSettings[0].sshHost, "192.168.137.12");
  assert.equal(
    savedFromSettings[0].sshPort,
    2222,
    "Editing and saving an SMB mapping with sshHost must preserve sshPort: 2222",
  );
});

test("Round 5 client hardening: live locality revalidation before provisioning, serialized sync conflict re-read, cancellable removeMapping, zero-install sshUser:null validation, host-scoped auto-mapping IDs, and Settings remoteFlavor preservation", async () => {
  const makeCapsR5 = (os: "win32" | "darwin" | "linux", hostname: string) => ({
    hostInstanceId: "e".repeat(64),
    os,
    pathFlavor: os === "win32" ? ("win32" as const) : ("posix" as const),
    hostname,
    homePath: os === "win32" ? "C:\\Users\\victel" : "/Users/victel",
    allowWiderRootGrants: true,
    supportsNativeDesktopOpen: true,
    desktopOpenUnavailableReason: null,
    availableTerminals: os === "win32" ? ["wt"] : ["Terminal"],
    fileManagerLabel: os === "win32" ? ("explorer" as const) : ("finder" as const),
  });
  const makeDeferredR5 = () => {
    let resolve!: () => void;
    const promise = new Promise<void>((r) => {
      resolve = r;
    });
    return { promise, resolve };
  };

  // 1. Finding #3: Registry switches candidate from directPipe -> remoteSsh WHILE hosts.list() is awaiting ->
  //    Auto MUST revalidate locality before provisioning (0 workspaces.create / terminals.create) and return `none`!
  let midSwitchWsCreates = 0;
  let midSwitchTermCreates = 0;
  const hostsListStarted = makeDeferredR5();
  const hostsListGate = makeDeferredR5();
  const switchEnv = await loadClientModules({
    paseoClients: new Map<string, unknown>([
      [
        "srv_switching_win",
        {
          hosts: {
            list: async () => {
              hostsListStarted.resolve();
              await hostsListGate.promise;
              return {
                self: { serverId: "srv_switching_win", label: "Switching Win" },
                hosts: [{ serverId: "srv_imac_r5", label: "iMac R5", targetDescription: "ssh://victel@192.168.137.12:22" }],
              };
            },
          },
          workspaces: {
            list: async () => ({ entries: [] }),
            create: async () => {
              midSwitchWsCreates += 1;
              return { id: "wks_bad", directory: "C:\\Windows" };
            },
          },
          terminals: {
            create: async () => {
              midSwitchTermCreates += 1;
              return { id: "term_bad", capture: async () => ({ lines: [], totalLines: 0 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_switching_win",
          label: "Switching Win",
          connections: [{ id: "p-sw", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
        },
        {
          serverId: "srv_imac_r5",
          label: "iMac R5",
          connections: [{ id: "s-r5", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    },
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });
  switchEnv.localDesktop.clearZeroInstallDesktopCache();
  const pResolveSwitch = switchEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_imac_r5",
    hosts: [
      { serverId: "srv_switching_win", label: "Switching Win", status: "online" },
      { serverId: "srv_imac_r5", label: "iMac R5", status: "online" },
    ],
    currentHostOs: "darwin",
    currentHostHasGui: true,
  });
  await hostsListStarted.promise;
  // Switch srv_switching_win from local directPipe to remoteSsh BEFORE hosts.list() completes!
  switchEnv.storageMap.set(
    "@paseo:daemon-registry",
    JSON.stringify([
      {
        serverId: "srv_switching_win",
        label: "Switching Win",
        connections: [{ id: "ssh-sw", type: "remoteSsh", host: "admin@10.50.60.70", sshPort: 22, daemonPort: 6767 }],
      },
      {
        serverId: "srv_imac_r5",
        label: "iMac R5",
        connections: [{ id: "s-r5", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
      },
    ]),
  );
  hostsListGate.resolve();
  const switchedRes = await pResolveSwitch;
  assert.equal(switchedRes.kind, "none", "Candidate switched from local IPC to SSH mid-resolution must fail closed");
  assert.equal(midSwitchWsCreates, 0, "Must NOT create workspace after candidate switched to SSH");
  assert.equal(midSwitchTermCreates, 0, "Must NOT spawn probe terminal after candidate switched to SSH");

  // 2. Findings #6 & #9 on zero-install bridge:
  //    - #9: Two remote profiles sharing one SMB export (`192.168.137.12:/victel` -> `Z:\`) get distinct `map-auto-*` IDs!
  //    - #6: `map-auto-*` with `sshUser: null` is rejected when current `sshTargetHint` specifies `alice@10.20.30.40:2222`,
  //      so SSH launch preserves `alice@10.20.30.40`!
  const multiProfEnv = await loadClientModules({
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_r5",
        {
          hosts: { list: async () => ({ self: { serverId: "srv_win_r5", label: "WIN-R5" }, hosts: [] }) },
          workspaces: {
            list: async () => ({ entries: [{ id: "wks_r5", name: "Proj", workspaceDirectory: "C:\\Windows" }] }),
            create: async () => ({ id: "wks_r5", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string }) => {
              if (opts.name === "FilePort Probe") {
                return {
                  id: "term-r5-probe",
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
              let sshBuf = "";
              let sshDone = false;
              return {
                id: "term-r5-ssh",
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
            },
          },
        },
      ],
    ]),
    withLocalStorage: true,
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_r5",
          label: "WIN-R5",
          connections: [{ id: "p-r5", type: "directPipe", path: "\\\\.\\pipe\\paseo" }],
        },
        {
          serverId: "srv_profile_a",
          label: "iMac Profile A",
          connections: [{ id: "s-a", type: "remoteSsh", host: "alice@192.168.137.12", sshPort: 2222, daemonPort: 6767 }],
        },
        {
          serverId: "srv_profile_b",
          label: "iMac Profile B",
          connections: [{ id: "d-b", type: "directTcp", endpoint: "192.168.137.12:6767" }],
        },
      ]),
    },
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
  });
  multiProfEnv.localDesktop.clearZeroInstallDesktopCache();
  const r5Target = await multiProfEnv.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_profile_a",
    hosts: [
      { serverId: "srv_win_r5", label: "WIN-R5", status: "online" },
      { serverId: "srv_profile_a", label: "iMac Profile A", status: "online" },
      { serverId: "srv_profile_b", label: "iMac Profile B", status: "online" },
    ],
    currentHostOs: "darwin",
    currentHostHasGui: true,
  });
  assert.equal(r5Target.kind, "remote_bridge");
  if (r5Target.kind !== "remote_bridge") throw new Error("Expected remote_bridge");

  const matA = await multiProfEnv.localDesktop.autoMaterializeMountMappings({
    bridge: r5Target.bridge,
    remoteHostId: "srv_profile_a",
    remoteHostLabel: "iMac Profile A",
    remoteHomePath: "/Users/victel",
    remoteFlavor: "posix",
  });
  const matB = await multiProfEnv.localDesktop.autoMaterializeMountMappings({
    bridge: r5Target.bridge,
    remoteHostId: "srv_profile_b",
    remoteHostLabel: "iMac Profile B",
    remoteHomePath: "/Users/victel",
    remoteFlavor: "posix",
  });
  assert.equal(matA.addedCount, 1);
  assert.equal(matB.addedCount, 1);
  const allMats = (await r5Target.bridge.listMappings()).mappings;
  assert.equal(allMats.length, 2, "Two Paseo profiles sharing the same SMB export must NOT overwrite each other's auto-mappings");
  assert.notEqual(allMats[0].id, allMats[1].id);
  assert.ok(allMats.some((m) => m.remoteHostId === "srv_profile_a"));
  assert.ok(allMats.some((m) => m.remoteHostId === "srv_profile_b"));

  // Finding #6 (zero-install): auto-mapping with sshUser: null must NOT strip alice@ from sshTargetHint!
  const listForNullUser = await r5Target.bridge.listMappings();
  const saveNullU = await r5Target.bridge.saveMapping(listForNullUser.revision, {
    ...allMats.find((m) => m.remoteHostId === "srv_profile_a")!,
    sshHost: "192.168.137.12",
    sshUser: null,
    sshPort: 2222,
  });
  assert.equal(saveNullU.status, "saved");
  const sshNullUserRes = await r5Target.bridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_profile_a",
    remoteHostName: "imac-a",
    remoteHomePath: "/Users/victel",
    sshTargetHint: "ssh://alice@192.168.137.12:2222",
    remotePath: "/Users/victel/work",
    remoteParentDir: "/Users/victel/work",
    remoteFlavor: "posix",
    targetKind: "directory",
    action: "open-ssh-terminal",
  });
  assert.equal(sshNullUserRes.status, "launched");
  assert.ok(
    sshNullUserRes.detail?.includes("alice@192.168.137.12"),
    `Expected SSH detail to keep alice@ when auto-mapping had sshUser: null, got: ${sshNullUserRes.detail}`,
  );

  // 3. Findings #4 & #7 on real `index.client.tsx`:
  //    - #4: Conflict retry in `listMappings()` re-reads latest pending edit instead of replaying stale captured edit!
  //    - #7: `removeMapping(rev, id, { isStillValid })` aborts before `mapping.remove` if `isStillValid` flips false during pre-delete `mapping.list`!
  const idxBuildR5 = await build({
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
  const idxStoreR5 = new Map<string, string>();
  const idxGlobalR5: Record<string, unknown> = {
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
    localStorage: {
      getItem: (k: string) => idxStoreR5.get(k) ?? null,
      setItem: (k: string, v: string) => idxStoreR5.set(k, v),
      removeItem: (k: string) => idxStoreR5.delete(k),
    },
  };
  idxGlobalR5.globalThis = idxGlobalR5;
  const idxModR5 = { exports: {} as Record<string, unknown> };
  const zodR5 = zodMod;
  const idxReqR5 = (spec: string) => {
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
    if (spec === "zod") return zodR5;
    throw new Error(`Unexpected require in r5 index.client test: ${spec}`);
  };
  idxGlobalR5.module = idxModR5;
  idxGlobalR5.exports = idxModR5.exports;
  idxGlobalR5.require = idxReqR5;
  vm.runInNewContext(idxBuildR5.outputFiles[0].text, idxGlobalR5, { filename: "r5-index.client.cjs" });

  const r5Caps = makeCapsR5("win32", "WIN-IDX-R5");
  let saveCallIndex = 0;
  const savedPayloads: Array<{ localPrefix: string }> = [];
  let removeRpcCalls = 0;
  const preDeleteReadStarted = makeDeferredR5();
  const preDeleteReadGate = makeDeferredR5();
  let gateReadOnlyList = false;

  const contributeR5 = idxModR5.exports.default as (ctx: unknown) => () => Promise<void>;
  const disposeIdxR5 = contributeR5({
    rpc: async (contract: { name?: string }, inp: Record<string, unknown>) => {
      const name = contract.name ?? "";
      if (name === "desktop.info") {
        return { capabilities: r5Caps, selfServerId: "srv_win_idx_r5", connectedHosts: [] };
      }
      if (name === "mounts.discover") {
        return { mounts: [], scannedAt: new Date().toISOString(), capabilities: r5Caps };
      }
      if (name === "mapping.list") {
        if (inp?.readOnly && gateReadOnlyList) {
          preDeleteReadStarted.resolve();
          await preDeleteReadGate.promise;
        }
        return { revision: saveCallIndex > 0 ? "rev-2" : "rev-1", mappings: [] };
      }
      if (name === "mapping.save") {
        saveCallIndex += 1;
        const m = inp.mapping as { localPrefix: string };
        savedPayloads.push({ localPrefix: m.localPrefix });
        if (saveCallIndex === 1) {
          // Simulate a newer local edit (v2: Y:\) landing before conflict retry!
          idxStoreR5.set(
            "file-port:v1:local-mappings:v1",
            JSON.stringify({
              version: 2,
              mappings: [{ ...(inp.mapping as Record<string, unknown>), localPrefix: "Y:\\" }],
              unsyncedIds: ["srv_win_idx_r5::map-conflict-r5"],
            }),
          );
          return { status: "conflict", revision: "rev-2", mappings: [] };
        }
        return { status: "saved", revision: "rev-3", mappings: [inp.mapping] };
      }
      if (name === "mapping.remove") {
        removeRpcCalls += 1;
        return { status: "saved", revision: "rev-4", mappings: [] };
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
    const holderR5 = idxGlobalR5["__filePortDesktopBridgeV2__"] as {
      bridges: Map<string, import("../../client/web").RegisteredDesktopHostBridge>;
    };
    const bridgeR5 = [...holderR5.bridges.values()][0];
    assert.ok(bridgeR5);

    // Seed v1 pending edit (`Z:\`), trigger listMappings() -> first save conflicts while local edit becomes `Y:\` -> retry MUST save `Y:\` (NOT stale `Z:\`)!
    idxStoreR5.set(
      "file-port:v1:local-mappings:v1",
      JSON.stringify({
        version: 1,
        mappings: [
          {
            id: "map-conflict-r5",
            desktopHostId: "srv_win_idx_r5",
            remoteHostId: "srv_imac_r5",
            remoteHostLabel: "iMac R5",
            remotePrefix: "/Users/victel",
            remoteFlavor: "posix",
            remoteShellFlavor: "posix",
            localPrefix: "Z:\\",
            protocol: "smb",
            mountIdentity: null,
            sshHost: null,
            sshUser: null,
            sshPort: null,
            enabled: true,
          },
        ],
        unsyncedIds: ["srv_win_idx_r5::map-conflict-r5"],
      }),
    );
    const syncedRes = await bridgeR5.listMappings();
    assert.equal(savedPayloads.length, 2);
    assert.equal(savedPayloads[0].localPrefix, "Z:\\");
    assert.equal(
      savedPayloads[1].localPrefix,
      "Y:\\",
      "Conflict retry must re-read latest pending edit (Y:\\) instead of replaying stale v1 (Z:\\)",
    );
    assert.equal(syncedRes.mappings[0]?.localPrefix, "Y:\\");

    // Finding #7: removeMapping({ isStillValid }) cancels cleanly before dispatching `mapping.remove` when validity flips false during pre-delete read!
    let removeStillValid = true;
    gateReadOnlyList = true;
    const pRemove = bridgeR5.removeMapping("rev-3", "map-conflict-r5", { isStillValid: () => removeStillValid });
    await preDeleteReadStarted.promise;
    removeStillValid = false;
    preDeleteReadGate.resolve();
    const removeRes = await pRemove;
    assert.equal(removeRes.status, "conflict");
    assert.equal(removeRpcCalls, 0, "Cancelled removeMapping must NOT dispatch mapping.remove RPC after pre-delete read");
  } finally {
    await disposeIdxR5();
  }

  // 4. Finding #10 on real `client/connections.tsx`: SettingsScreen preserves `remoteFlavor: "win32"` when editing a Windows remote mapping!
  const connBuildR5 = await build({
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
  type VNodeR5 = { type: unknown; props: Record<string, unknown> };
  const findNodesR5 = (root: unknown, pred: (n: VNodeR5) => boolean, out: VNodeR5[] = []): VNodeR5[] => {
    if (!root) return out;
    if (Array.isArray(root)) {
      for (const item of root) findNodesR5(item, pred, out);
      return out;
    }
    if (typeof root === "object" && "type" in (root as Record<string, unknown>)) {
      const node = root as VNodeR5;
      if (pred(node)) out.push(node);
      if (node.props && "children" in node.props) findNodesR5(node.props.children, pred, out);
    }
    return out;
  };
  const depsEqualR5 = (a?: readonly unknown[], b?: readonly unknown[]): boolean => {
    if (!a || !b || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!Object.is(a[i], b[i])) return false;
    }
    return true;
  };
  const slotsR5: unknown[] = [];
  let cursorR5 = 0;
  let effectsR5: Array<{ idx: number; fn: () => void | (() => void) }> = [];
  const cleanupsR5 = new Map<number, () => void>();
  let dirtyR5 = true;
  const reactR5 = {
    useState<T>(init: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = cursorR5++;
      if (!(idx in slotsR5)) slotsR5[idx] = typeof init === "function" ? (init as () => T)() : init;
      return [
        slotsR5[idx] as T,
        (next: T | ((prev: T) => T)) => {
          const prev = slotsR5[idx] as T;
          const val = typeof next === "function" ? (next as (p: T) => T)(prev) : next;
          if (!Object.is(prev, val)) {
            slotsR5[idx] = val;
            dirtyR5 = true;
          }
        },
      ];
    },
    useRef<T>(init: T): { current: T } {
      const idx = cursorR5++;
      if (!(idx in slotsR5)) slotsR5[idx] = { current: init };
      return slotsR5[idx] as { current: T };
    },
    useMemo<T>(factory: () => T, deps?: readonly unknown[]): T {
      const idx = cursorR5++;
      const prev = slotsR5[idx] as { value: T; deps?: readonly unknown[] } | undefined;
      if (!prev || !depsEqualR5(prev.deps, deps)) {
        const value = factory();
        slotsR5[idx] = { value, deps };
        return value;
      }
      return prev.value;
    },
    useCallback<T>(fn: T, deps?: readonly unknown[]): T {
      return reactR5.useMemo(() => fn, deps);
    },
    useEffect(fn: () => void | (() => void), deps?: readonly unknown[]): void {
      const idx = cursorR5++;
      const prev = slotsR5[idx] as { deps?: readonly unknown[] } | undefined;
      if (!prev || !deps || !depsEqualR5(prev.deps, deps)) {
        slotsR5[idx] = { deps };
        effectsR5.push({ idx, fn });
      }
    },
    jsx(type: unknown, props: Record<string, unknown>): VNodeR5 {
      return { type, props: props ?? {} };
    },
    jsxs(type: unknown, props: Record<string, unknown>): VNodeR5 {
      return { type, props: props ?? {} };
    },
    Fragment: Symbol.for("react.fragment"),
  };
  const winRemoteSaved: import("../../shared/schemas").MountMapping[] = [];
  const winRemoteExisting: import("../../shared/schemas").MountMapping = {
    id: "map-win-remote-r5",
    desktopHostId: "srv_mac_desk",
    remoteHostId: "srv_win_remote",
    remoteHostLabel: "Remote Win Box",
    remotePrefix: "C:\\Users\\alice",
    remoteFlavor: "win32",
    remoteShellFlavor: "powershell",
    localPrefix: "/Volumes/alice-win",
    protocol: "smb",
    mountIdentity: "smb-win-remote-1",
    sshHost: "10.0.0.50",
    sshUser: "alice",
    sshPort: 2222,
    enabled: true,
  };
  const macDeskCaps = makeCapsR5("darwin", "macbook.local");
  const storageR5 = new Map<string, string>([
    [
      "@paseo:daemon-registry",
      JSON.stringify([
        {
          serverId: "srv_mac_desk",
          label: "MacBook",
          connections: [{ id: "sock-mb", type: "directSocket", path: "/Users/alice/.paseo/daemon.sock" }],
        },
        {
          serverId: "srv_win_remote",
          label: "Remote Win Box",
          connections: [{ id: "ssh-win", type: "remoteSsh", host: "alice@10.0.0.50", sshPort: 2222, daemonPort: 6767 }],
        },
      ]),
    ],
  ]);
  const gR5: Record<string, unknown> = {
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
    navigator: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" },
    localStorage: {
      getItem: (k: string) => storageR5.get(k) ?? null,
      setItem: (k: string, v: string) => storageR5.set(k, v),
      removeItem: (k: string) => storageR5.delete(k),
    },
    __filePortDesktopBridgeV2__: {
      bridges: new Map<string, import("../../client/web").RegisteredDesktopHostBridge>([
        [
          "reg-mac-desk",
          {
            key: "reg-mac-desk",
            hostId: "srv_mac_desk",
            label: "MacBook",
            cachedInfo: { capabilities: macDeskCaps, selfServerId: "srv_mac_desk", connectedHosts: [] },
            cachedInfoRefreshedAt: Date.now(),
            refreshInfo: async () => ({ capabilities: macDeskCaps, selfServerId: "srv_mac_desk", connectedHosts: [] }),
            executeDesktop: async () => ({
              status: "launched",
              effectiveAction: "reveal",
              targetLabel: null,
              resolvedLocalPath: null,
              detail: null,
              reason: null,
              candidates: [],
            }),
            discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: macDeskCaps }),
            listMappingsReadOnly: async () => ({ revision: "rev-w1", mappings: [winRemoteExisting] }),
            listMappings: async () => ({ revision: "rev-w1", mappings: [winRemoteExisting] }),
            saveMapping: async (_rev, m) => {
              winRemoteSaved.push(m);
              return { status: "saved", revision: "rev-w2", mappings: [m] };
            },
            removeMapping: async () => ({ status: "saved", revision: "rev-w3", mappings: [] }),
          },
        ],
      ]),
    },
  };
  gR5.globalThis = gR5;
  const connModR5 = { exports: {} as Record<string, unknown> };
  const stableHostsR5 = [
    { serverId: "srv_mac_desk", label: "MacBook", status: "online" as const },
    { serverId: "srv_win_remote", label: "Remote Win Box", status: "online" as const },
  ];
  const stableTransR5 = { t: (k: string) => k };
  const stableToastR5 = { show: () => {}, error: () => {} };
  const stableHostSetR5 = {
    status: "ready" as const,
    saving: false,
    saveError: null,
    revision: "hr5",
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
  const stableDevSetR5 = {
    status: "ready" as const,
    saving: false,
    saveError: null,
    revision: "dr5",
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
  const rpcR5 = new Map<string, (inp: unknown) => Promise<unknown>>([
    ["desktop.info", async () => ({ capabilities: makeCapsR5("win32", "WIN-REMOTE"), selfServerId: "srv_win_remote", connectedHosts: [] })],
    ["mounts.discover", async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: {} })],
    ["mapping.list", async () => ({ revision: "rev-0", mappings: [] })],
    ["mapping.save", async () => ({ status: "saved", revision: "rev-1", mappings: [] })],
    ["mapping.remove", async () => ({ status: "saved", revision: "rev-2", mappings: [] })],
  ]);
  const connReqR5 = (spec: string) => {
    if (spec === "react" || spec === "react/jsx-runtime") return reactR5;
    if (spec === "react-native") {
      return { Platform: { OS: "web" }, Pressable: "Pressable", Text: "Text", View: "View", ActivityIndicator: "ActivityIndicator" };
    }
    if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") {
      return {
        defineRpc: (d: unknown) => d,
        defineSettings: (d: unknown) => d,
        defineTranslations: (d: unknown) => ({ ...(d as Record<string, unknown>), message: (k: string) => k }),
        useHosts: () => stableHostsR5,
        useRpc: (c: { name: string }) => rpcR5.get(c.name) ?? (async () => ({})),
        useSettings: (d: { scope?: string }) => (d?.scope === "device" ? stableDevSetR5 : stableHostSetR5),
        useTranslation: () => stableTransR5,
        useToast: () => stableToastR5,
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
    if (spec === "zod") return zodR5;
    throw new Error(`Unexpected require in r5 connections test: ${spec}`);
  };
  gR5.module = connModR5;
  gR5.exports = connModR5.exports;
  gR5.require = connReqR5;
  vm.runInNewContext(connBuildR5.outputFiles[0].text, gR5, { filename: "r5-connections.cjs" });
  const renderSettleR5 = async (fn: () => unknown): Promise<unknown> => {
    const runPass = () => {
      cursorR5 = 0;
      effectsR5 = [];
      dirtyR5 = false;
      const t = fn();
      const batch = effectsR5;
      effectsR5 = [];
      for (const ef of batch) {
        cleanupsR5.get(ef.idx)?.();
        const cl = ef.fn();
        if (typeof cl === "function") cleanupsR5.set(ef.idx, cl);
        else cleanupsR5.delete(ef.idx);
      }
      return t;
    };
    let tree = runPass();
    for (let i = 0; i < 12; i += 1) {
      await new Promise<void>((r) => setTimeout(r, 8));
      if (dirtyR5) tree = runPass();
    }
    return tree;
  };
  const SettingsCompR5 = connModR5.exports.SettingsScreen as (p: Record<string, unknown>) => unknown;
  const themeR5 = {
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
  const sPropsR5 = { theme: themeR5, host: { id: "srv_win_remote", label: "Remote Win Box" } };
  const sTree1 = await renderSettleR5(() => SettingsCompR5(sPropsR5));
  const editWinBtn = findNodesR5(sTree1, (n) => n.props.label === "connections.editMapping")[0];
  assert.ok(editWinBtn && !editWinBtn.props.disabled);
  (editWinBtn.props.onPress as () => void)();
  const sTree2 = await renderSettleR5(() => SettingsCompR5(sPropsR5));
  const updateWinBtn = findNodesR5(sTree2, (n) => n.props.label === "connections.updateMapping")[0];
  assert.ok(updateWinBtn && !updateWinBtn.props.disabled);
  (updateWinBtn.props.onPress as () => void)();
  await renderSettleR5(() => SettingsCompR5(sPropsR5));
  assert.equal(winRemoteSaved.length, 1);
  assert.equal(
    winRemoteSaved[0].remoteFlavor,
    "win32",
    "SettingsScreen must preserve remoteFlavor='win32' when editing a Windows remote mapping",
  );
  assert.equal(winRemoteSaved[0].remotePrefix, "C:\\Users\\alice");
  assert.equal(winRemoteSaved[0].sshPort, 2222);
});

test("Round 6 client regressions: queued locality recheck, nested-mount target verification, SSH corroboration & no cross-host param borrow, explicit -p 22, delete clears pending edit, stale auto-mapping replacement, peer freshness invalidation, auto-mapping edit promotion, QuickMountBindModal revalidation, and UNC flavor inference", async () => {
  const makeDeferredR6 = () => {
    let resolve!: () => void;
    const promise = new Promise<void>((r) => {
      resolve = r;
    });
    return { promise, resolve };
  };
  const makeCapsR6 = (os: "darwin" | "win32" | "linux", hostname: string) => ({
    hostInstanceId: "a".repeat(64),
    os,
    pathFlavor: os === "win32" ? ("win32" as const) : ("posix" as const),
    hostname,
    homePath: os === "win32" ? "C:\\Users\\alice" : "/Users/alice",
    allowWiderRootGrants: true,
    supportsNativeDesktopOpen: true,
    desktopOpenUnavailableReason: null,
    availableTerminals: os === "win32" ? ["wt"] : ["Terminal"],
    fileManagerLabel: os === "win32" ? ("explorer" as const) : ("finder" as const),
  });

  // 1. Finding #1: Recheck locality INSIDE probe queue (before getPaseoClient, before workspaces.create, before terminals.create)
  {
    const probe1Started = makeDeferredR6();
    const probe1Release = makeDeferredR6();
    let getClientCalls = 0;
    let wsCreateCalls = 0;
    let termCreateCalls = 0;
    const initialRegJson = JSON.stringify([
      {
        serverId: "srv_win_q",
        label: "Win Queue",
        connections: [{ id: "pipe-q", type: "directPipe", path: "\\\\.\\pipe\\paseo-q" }],
      },
      {
        serverId: "srv_imac_q",
        label: "iMac Q",
        connections: [{ id: "ssh-q", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
      },
    ]);
    let blockFirstProbe = true;
    const queuedClients = new Map<string, unknown>([
      [
        "srv_win_q",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_q", label: "Win Queue" },
              hosts: [{ serverId: "srv_imac_q", label: "iMac Q", targetDescription: "ssh://victel@192.168.137.12:22" }],
            }),
          },
          workspaces: {
            list: async () => ({ entries: [] }),
            create: async () => {
              wsCreateCalls += 1;
              return { id: "wks_q", directory: "C:\\Windows" };
            },
          },
          terminals: {
            create: async () => {
              termCreateCalls += 1;
              if (blockFirstProbe) {
                blockFirstProbe = false;
                probe1Started.resolve();
                await probe1Release.promise;
              }
              return {
                id: `term-q-${termCreateCalls}`,
                capture: async () => ({
                  lines: ["WIN32", "HOME=C:\\Users\\alice", "GUI=1", "===FP_SMB===", "===FP_NET===", "===FP_VOL_OK=1===", "===FP_VOL===", "===FP_SSH===", "===FP_END==="],
                  totalLines: 7,
                }),
                kill: async () => {},
              };
            },
          },
        },
      ],
    ]);
    const loadedQ = await loadClientModules({
      withLocalStorage: true,
      navigatorMock: { userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", platform: "Win32" },
      initialLocalStorage: { "@paseo:daemon-registry": initialRegJson },
      paseoClients: new Proxy(queuedClients, {
        get(target, prop, receiver) {
          if (prop === "get") {
            return (id: string) => {
              if (id === "srv_win_q") getClientCalls += 1;
              return target.get(id);
            };
          }
          return Reflect.get(target, prop, receiver);
        },
      }) as Map<string, unknown>,
    });
    const setRegQ = (next: string) => {
      loadedQ.storageMap.set("@paseo:daemon-registry", next);
    };
    const hostsQ = [
      { serverId: "srv_win_q", label: "Win Queue", status: "online" as const },
      { serverId: "srv_imac_q", label: "iMac Q", status: "online" as const },
    ];
    // Start an explicit-preferred probe that occupies srv_win_q's serialized probe queue
    const pHolder = loadedQ.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac_q",
      hosts: hostsQ,
      preferredDesktopHostId: "srv_win_q",
      forceRefresh: true,
    });
    await probe1Started.promise;
    const callsBeforeQueuedAuto = { getClientCalls, wsCreateCalls, termCreateCalls };

    // Enqueue an AUTOMATIC forced probe behind pHolder while transport is still directPipe
    const pAutoQueued = loadedQ.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac_q",
      hosts: hostsQ,
      forceRefresh: true,
    });
    // Wait until pAutoQueued finishes hosts.list() and enters the serialized probe queue
    await new Promise<void>((r) => setTimeout(r, 15));
    const callsAfterHostsList = getClientCalls;

    // Flip srv_win_q from directPipe -> remoteSsh WHILE pAutoQueued is waiting in the probe queue!
    setRegQ(
      JSON.stringify([
        {
          serverId: "srv_win_q",
          label: "Win Queue",
          connections: [{ id: "ssh-switched", type: "remoteSsh", host: "admin@10.77.88.99", sshPort: 22, daemonPort: 6767 }],
        },
        {
          serverId: "srv_imac_q",
          label: "iMac Q",
          connections: [{ id: "ssh-q", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
        },
      ]),
    );
    probe1Release.resolve();
    const [holderRes, autoQueuedRes] = await Promise.all([pHolder, pAutoQueued]);
    assert.equal(holderRes.kind, "remote_bridge");
    assert.equal(autoQueuedRes.kind, "none", "Auto probe queued before transport switch MUST fail closed");
    assert.equal(
      getClientCalls,
      callsAfterHostsList,
      "Queued auto probe MUST recheck locality inside queue BEFORE calling getPaseoClient",
    );
    assert.equal(wsCreateCalls, callsBeforeQueuedAuto.wsCreateCalls, "Queued auto probe MUST NOT call workspaces.create");
    assert.equal(termCreateCalls, callsBeforeQueuedAuto.termCreateCalls, "Queued auto probe MUST NOT call terminals.create");

    // Also test switching transport DURING workspaces.list() right before workspaces.create()
    let ws2CreateCalls = 0;
    let term2CreateCalls = 0;
    const loadedQ2 = await loadClientModules({
      withLocalStorage: true,
      navigatorMock: { userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", platform: "Win32" },
      initialLocalStorage: {
        "@paseo:daemon-registry": JSON.stringify([
          {
            serverId: "srv_win_q2",
            label: "Win Q2",
            connections: [{ id: "pipe-q2", type: "directPipe", path: "\\\\.\\pipe\\paseo-q2" }],
          },
          {
            serverId: "srv_imac_q2",
            label: "iMac Q2",
            connections: [{ id: "ssh-q2", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
          },
        ]),
      },
      paseoClients: new Map<string, unknown>([
        [
          "srv_win_q2",
          {
            hosts: {
              list: async () => ({
                self: { serverId: "srv_win_q2", label: "Win Q2" },
                hosts: [{ serverId: "srv_imac_q2", label: "iMac Q2" }],
              }),
            },
            workspaces: {
              list: async () => {
                // Switch transport to remoteSsh mid-workspaces.list() right before workspaces.create!
                loadedQ2.storageMap.set(
                  "@paseo:daemon-registry",
                  JSON.stringify([
                    {
                      serverId: "srv_win_q2",
                      label: "Win Q2",
                      connections: [{ id: "ssh-now", type: "remoteSsh", host: "admin@10.88.88.88", sshPort: 22, daemonPort: 6767 }],
                    },
                    {
                      serverId: "srv_imac_q2",
                      label: "iMac Q2",
                      connections: [{ id: "ssh-q2", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
                    },
                  ]),
                );
                return { entries: [] };
              },
              create: async () => {
                ws2CreateCalls += 1;
                return { id: "wks_q2", directory: "C:\\Windows" };
              },
            },
            terminals: {
              create: async () => {
                term2CreateCalls += 1;
                return { id: "t-q2", capture: async () => ({ lines: [], totalLines: 0 }), kill: async () => {} };
              },
            },
          },
        ],
      ]),
    });
    const midWsRes = await loadedQ2.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_imac_q2",
      hosts: [
        { serverId: "srv_win_q2", label: "Win Q2", status: "online" },
        { serverId: "srv_imac_q2", label: "iMac Q2", status: "online" },
      ],
    });
    assert.equal(midWsRes.kind, "none");
    assert.equal(ws2CreateCalls, 0, "Transport switch during workspaces.list() MUST block workspaces.create");
    assert.equal(term2CreateCalls, 0, "Transport switch during workspaces.list() MUST block terminals.create");
  }

  // 2. Findings #2, #3, #4, #10 (zero-install): nested mount on final target (saved + directly inferred),
  //    SSH corroboration for map-auto SMB, no cross-host SSH parameter borrow, and explicit `-p 22`!
  {
    const macLaunchCalls: Array<{ command?: string; args?: string[]; name?: string }> = [];
    const probeLinesNested = [
      "Darwin",
      "HOME=/Users/alice",
      "GUI=1",
      "===FP_MNT_OK=1===",
      "===FP_MNT===",
      "/dev/disk3s1s1 on / (apfs, sealed, local, read-only)",
      "alice@192.168.1.50:/home/alice on /Volumes/devbox (macfuse, nodev, nosuid)",
      "/dev/disk4s1 on /Volumes/devbox/nested (apfs, local, nodev, nosuid)",
      "//192.168.137.12/victel on /Volumes/smbshare (smbfs, nodev, nosuid)",
      "bob@legacy-box.local:/home/bob on /Volumes/legacy (macfuse, nodev, nosuid)",
      "===FP_GIO===",
      "===FP_GVFS===",
      "===FP_SSH===",
      "Host legacy-box",
      "  HostName legacy-box.local",
      "  User wronguser",
      "  Port 2299",
      "===FP_END===",
    ];
    const loadedZ = await loadClientModules({
      withLocalStorage: true,
      navigatorMock: { userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", platform: "MacIntel" },
      initialLocalStorage: {
        "@paseo:daemon-registry": JSON.stringify([
          {
            serverId: "srv_mac_z",
            label: "Mac Z",
            connections: [{ id: "sock-z", type: "directSocket", path: "/Users/alice/.paseo/daemon.sock" }],
          },
          {
            serverId: "srv_linux_z",
            label: "Linux Z",
            connections: [{ id: "ssh-z", type: "remoteSsh", host: "alice@192.168.1.50", sshPort: 22, daemonPort: 6767 }],
          },
          {
            serverId: "srv_direct_z",
            label: "Direct SMB Box",
            connections: [{ id: "tcp-z", type: "directTcp", endpoint: "192.168.137.12:6767" }],
          },
          {
            serverId: "srv_hint_z",
            label: "Hint Target",
            connections: [{ id: "ssh-hint-z", type: "remoteSsh", host: "10.20.30.40", sshPort: 22, daemonPort: 6767 }],
          },
        ]),
      },
      paseoClients: new Map<string, unknown>([
        [
          "srv_mac_z",
          {
            hosts: {
              list: async () => ({
                self: { serverId: "srv_mac_z", label: "Mac Z" },
                hosts: [
                  { serverId: "srv_linux_z", label: "Linux Z" },
                  { serverId: "srv_direct_z", label: "Direct SMB Box" },
                  { serverId: "srv_hint_z", label: "Hint Target" },
                ],
              }),
            },
            workspaces: {
              list: async () => ({
                entries: [{ id: "wks_mac_z", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
              }),
              create: async () => ({ id: "wks_mac_z", directory: "/tmp" }),
            },
            terminals: {
              create: async (opts: { command?: string; args?: string[]; name?: string }) => {
                if (opts.name !== "FilePort Probe" && opts.name !== "FilePort Verify") {
                  macLaunchCalls.push(opts);
                }
                return {
                  id: `t-z-${macLaunchCalls.length}`,
                  capture: async () => ({
                    lines:
                      opts.name === "FilePort Probe"
                        ? probeLinesNested
                        : opts.name === "FilePort Verify"
                          ? buildMockCanonicalVerifyLines(opts, (p) => p, probeLinesNested)
                          : isMockVerifiedLaunchTerminal(opts)
                            ? ["===FP_LAUNCH_OK==="]
                            : [],
                    totalLines: probeLinesNested.length,
                  }),
                  kill: async () => {},
                };
              },
            },
          },
        ],
      ]),
    });
    const zTarget = await loadedZ.localDesktop.resolveDesktopExecutionTarget({
      currentHostId: "srv_linux_z",
      hosts: [
        { serverId: "srv_mac_z", label: "Mac Z", status: "online" },
        { serverId: "srv_linux_z", label: "Linux Z", status: "online" },
      ],
    });
    assert.equal(zTarget.kind, "remote_bridge");
    if (zTarget.kind !== "remote_bridge") throw new Error("unreachable");

    // Finding #2a: Directly inferred mount allows normal path under /Volumes/devbox, REJECTS path under nested APFS mount /Volumes/devbox/nested!
    const okInferred = await zTarget.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_linux_z",
      remoteHostName: "linux-z",
      remoteHomePath: "/home/alice",
      remotePath: "/home/alice/repo/app.ts",
      remoteParentDir: "/home/alice/repo",
      remoteFlavor: "posix",
      targetKind: "file",
      action: "reveal",
    });
    assert.equal(okInferred.status, "launched");
    const launchesBeforeNested = macLaunchCalls.length;
    const nestedInferred = await zTarget.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_linux_z",
      remoteHostName: "linux-z",
      remoteHomePath: "/home/alice",
      remotePath: "/home/alice/nested/secret.key",
      remoteParentDir: "/home/alice/nested",
      remoteFlavor: "posix",
      targetKind: "file",
      action: "reveal",
    });
    assert.equal(
      nestedInferred.status,
      "mount_offline",
      `Directly inferred mount MUST reject nested OS mount at final launch target, got: ${JSON.stringify(nestedInferred)}`,
    );
    assert.equal(macLaunchCalls.length, launchesBeforeNested, "Nested mount target must NEVER spawn Finder");

    // Finding #2b: Saved mapping (WITH mountIdentity) ALSO rejects final target under nested APFS mount!
    const discoveredZ = await zTarget.bridge.discoverMounts(false);
    const devboxMount = discoveredZ.mounts.find((m) => m.localMountpoint === "/Volumes/devbox");
    assert.ok(devboxMount);
    const listZ0 = await zTarget.bridge.listMappings();
    const savedZ1 = await zTarget.bridge.saveMapping(listZ0.revision, {
      id: "map-manual-devbox",
      desktopHostId: "srv_mac_z",
      remoteHostId: "srv_linux_z",
      remoteHostLabel: "Linux Z",
      remotePrefix: "/home/alice",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: "/Volumes/devbox",
      protocol: "sshfs",
      mountIdentity: devboxMount.mountId,
      sshHost: "192.168.1.50",
      sshUser: "alice",
      sshPort: 22,
      enabled: true,
    });
    assert.equal(savedZ1.status, "saved");
    const nestedSaved = await zTarget.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_linux_z",
      remoteHostName: "linux-z",
      remotePath: "/home/alice/nested/secret.key",
      remoteParentDir: "/home/alice/nested",
      remoteFlavor: "posix",
      targetKind: "file",
      action: "reveal",
    });
    assert.equal(nestedSaved.status, "mount_offline", "Saved mapping MUST reject nested OS mount on final launch target");
    assert.equal(macLaunchCalls.length, launchesBeforeNested);

    // Finding #10 (zero-install): Explicit port 22 MUST pass `-p 22`!
    const sshPort22 = await zTarget.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_linux_z",
      remoteHostName: "linux-z",
      remotePath: "/home/alice/repo",
      remoteParentDir: "/home/alice/repo",
      remoteFlavor: "posix",
      targetKind: "directory",
      action: "open-ssh-terminal",
    });
    assert.equal(sshPort22.status, "launched");
    assert.ok(
      sshPort22.detail?.includes("-p 22 alice@192.168.1.50"),
      `Zero-install SSH launcher MUST explicitly include -p 22, got: ${sshPort22.detail}`,
    );

    // Finding #3 (zero-install): Saved map-auto-* SMB mapping with stale sshHost MUST NOT open SSH on directTcp profile!
    const smbShareMount = discoveredZ.mounts.find((m) => m.localMountpoint === "/Volumes/smbshare");
    assert.ok(smbShareMount);
    const savedSmbAuto = await zTarget.bridge.saveMapping(savedZ1.revision, {
      id: "map-auto-smb-stale-ssh",
      desktopHostId: "srv_mac_z",
      remoteHostId: "srv_direct_z",
      remoteHostLabel: "Direct SMB Box",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: "/Volumes/smbshare",
      protocol: "smb",
      mountIdentity: smbShareMount.mountId,
      sshHost: "direct-smb.local",
      sshUser: "victel",
      sshPort: 22,
      enabled: true,
    });
    assert.equal(savedSmbAuto.status, "saved");
    const smbNoSshRes = await zTarget.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_direct_z",
      remoteHostName: "direct-smb.local",
      remoteAddresses: ["192.168.137.12"],
      sshTargetAuthoritative: true,
      remotePath: "/Users/victel/work",
      remoteParentDir: "/Users/victel/work",
      remoteFlavor: "posix",
      targetKind: "directory",
      action: "open-ssh-terminal",
    });
    assert.equal(
      smbNoSshRes.status,
      "unbound",
      `Zero-install SMB map-auto-* MUST NOT corroborate stale SSH destination without SSH hint, got: ${JSON.stringify(smbNoSshRes)}`,
    );

    // Finding #4 (zero-install): SSH fallback with hint `10.20.30.40` MUST NOT borrow `bob` or `2299` from unrelated mount matching remoteHostName!
    const hintNoBorrow = await zTarget.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_hint_z",
      remoteHostName: "legacy-box.local",
      sshTargetHint: "10.20.30.40",
      remotePath: "/home/dev/work",
      remoteParentDir: "/home/dev/work",
      remoteFlavor: "posix",
      targetKind: "directory",
      action: "open-ssh-terminal",
    });
    assert.equal(hintNoBorrow.status, "launched");
    assert.ok(hintNoBorrow.detail?.includes("10.20.30.40"));
    assert.equal(
      hintNoBorrow.detail?.includes("bob") || hintNoBorrow.detail?.includes("wronguser") || hintNoBorrow.detail?.includes("2299"),
      false,
      `Zero-install SSH fallback MUST NOT borrow user/port from unrelated mount, got: ${hintNoBorrow.detail}`,
    );
  }

  // 3. Finding #5 (real index.client.tsx): Deleting a daemon mapping clears matching pre-delete pending edit without wiping newer edits!
  {
    const idxBuildR6 = await build({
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
    const idxStoreR6 = new Map<string, string>();
    const idxGlobalR6: Record<string, unknown> = {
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
      localStorage: {
        getItem: (k: string) => idxStoreR6.get(k) ?? null,
        setItem: (k: string, v: string) => idxStoreR6.set(k, v),
        removeItem: (k: string) => idxStoreR6.delete(k),
      },
    };
    idxGlobalR6.globalThis = idxGlobalR6;
    const idxModR6 = { exports: {} as Record<string, unknown> };
    const zodR6 = zodMod;
    const idxReqR6 = (spec: string) => {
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
      if (spec === "zod") return zodR6;
      throw new Error(`Unexpected require in r6 index.client test: ${spec}`);
    };
    idxGlobalR6.module = idxModR6;
    idxGlobalR6.exports = idxModR6.exports;
    idxGlobalR6.require = idxReqR6;
    vm.runInNewContext(idxBuildR6.outputFiles[0].text, idxGlobalR6, { filename: "r6-index.client.cjs" });

    const r6Caps = makeCapsR6("win32", "WIN-IDX-R6");
    let daemonMappings: Array<Record<string, unknown>> = [];
    let daemonRevCounter = 1;
    const savedOnDaemon: Array<Record<string, unknown>> = [];
    let injectNewerEditDuringRemove: (() => void) | null = null;
    const contributeR6 = idxModR6.exports.default as (ctx: unknown) => () => Promise<void>;
    const disposeIdxR6 = contributeR6({
      rpc: async (contract: { name?: string }, inp: Record<string, unknown>) => {
        const name = contract.name ?? "";
        if (name === "desktop.info") {
          return { capabilities: r6Caps, selfServerId: "srv_win_idx_r6", connectedHosts: [] };
        }
        if (name === "mounts.discover") {
          return { mounts: [], scannedAt: new Date().toISOString(), capabilities: r6Caps };
        }
        if (name === "mapping.list") {
          return { revision: `rev-${daemonRevCounter}`, mappings: [...daemonMappings] };
        }
        if (name === "mapping.save") {
          const m = inp.mapping as Record<string, unknown>;
          savedOnDaemon.push(m);
          daemonMappings = [...daemonMappings.filter((x) => x.id !== m.id), m];
          daemonRevCounter += 1;
          return { status: "saved", revision: `rev-${daemonRevCounter}`, mappings: [...daemonMappings] };
        }
        if (name === "mapping.remove") {
          if (injectNewerEditDuringRemove) {
            const fn = injectNewerEditDuringRemove;
            injectNewerEditDuringRemove = null;
            fn();
          }
          daemonMappings = daemonMappings.filter((x) => x.id !== inp.mappingId);
          daemonRevCounter += 1;
          return { status: "saved", revision: `rev-${daemonRevCounter}`, mappings: [...daemonMappings] };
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
      const holderR6 = idxGlobalR6["__filePortDesktopBridgeV2__"] as {
        bridges: Map<string, import("../../client/web").RegisteredDesktopHostBridge>;
      };
      const bridgeR6 = [...holderR6.bridges.values()][0];
      assert.ok(bridgeR6);

      const basePending = {
        id: "map-del-r6",
        desktopHostId: "srv_win_idx_r6",
        remoteHostId: "srv_imac_r6",
        remoteHostLabel: "iMac R6",
        remotePrefix: "/Users/victel",
        remoteFlavor: "posix",
        remoteShellFlavor: "posix",
        localPrefix: "Z:\\",
        protocol: "smb",
        mountIdentity: null,
        sshHost: null,
        sshUser: null,
        sshPort: null,
        enabled: true,
      };
      daemonMappings = [basePending];
      idxStoreR6.set(
        "file-port:v1:local-mappings:v1",
        JSON.stringify({
          version: 1,
          mappings: [basePending],
          unsyncedIds: ["srv_win_idx_r6::map-del-r6"],
        }),
      );

      // Case A: Delete on daemon -> clears matching pre-delete pending edit so next listMappings() does NOT resurrect it!
      const delA = await bridgeR6.removeMapping(`rev-${daemonRevCounter}`, "map-del-r6");
      assert.equal(delA.status, "saved");
      assert.equal(delA.mappings.length, 0);
      const afterDelA = await bridgeR6.listMappings();
      assert.equal(savedOnDaemon.length, 0, "Deleted mapping's pre-delete pending edit MUST NOT resurrect on next listMappings()");
      assert.equal(afterDelA.mappings.length, 0);

      // Case B: Newer edit made while mapping.remove is in flight MUST be preserved and synced on next listMappings()!
      const raceMapping = { ...basePending, id: "map-del-race-r6", localPrefix: "Z:\\" };
      daemonMappings = [raceMapping];
      idxStoreR6.set(
        "file-port:v1:local-mappings:v1",
        JSON.stringify({
          version: 2,
          mappings: [raceMapping],
          unsyncedIds: ["srv_win_idx_r6::map-del-race-r6"],
        }),
      );
      injectNewerEditDuringRemove = () => {
        idxStoreR6.set(
          "file-port:v1:local-mappings:v1",
          JSON.stringify({
            version: 3,
            mappings: [{ ...raceMapping, localPrefix: "Y:\\newer" }],
            unsyncedIds: ["srv_win_idx_r6::map-del-race-r6"],
          }),
        );
      };
      const delB = await bridgeR6.removeMapping(`rev-${daemonRevCounter}`, "map-del-race-r6");
      assert.equal(delB.status, "saved");
      const afterDelB = await bridgeR6.listMappings();
      assert.equal(savedOnDaemon.length, 1, "Newer client edit made during deletion MUST be preserved and synced");
      assert.equal(savedOnDaemon[0].localPrefix, "Y:\\newer");
      assert.equal(afterDelB.mappings[0]?.localPrefix, "Y:\\newer");
    } finally {
      await disposeIdxR6();
    }
  }

  // 4. Finding #6: autoMaterializeMountMappings replaces stale map-auto-* at same drive when mountId differs & exact export exists, while preserving manual bindings!
  {
    const loadedAuto = await loadClientModules({
      withLocalStorage: true,
      navigatorMock: { userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", platform: "Win32" },
    });
    const newMount = {
      mountId: "smb-new-mount-id-999",
      protocol: "smb" as const,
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
    };
    const makeMemBridge = (initial: import("../../shared/schemas").MountMapping[]) => {
      let cur = [...initial];
      let revN = 1;
      const removeOpts: Array<{ id: string; suppressAutoMount?: boolean }> = [];
      const replacedBySave: string[][] = [];
      const b: import("../../client/web").RegisteredDesktopHostBridge = {
        key: "mem-r6-auto",
        hostId: "srv_win_r6_auto",
        label: "Win Auto",
        cachedInfo: { capabilities: makeCapsR6("win32", "WIN-AUTO"), selfServerId: "srv_win_r6_auto", connectedHosts: [] },
        cachedInfoRefreshedAt: Date.now(),
        refreshInfo: async () => b.cachedInfo,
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
          mounts: [newMount],
          scannedAt: new Date().toISOString(),
          capabilities: makeCapsR6("win32", "WIN-AUTO"),
        }),
        listMappings: async () => ({ revision: `rev-${revN}`, mappings: [...cur] }),
        saveMapping: async (_rev, m, opts) => {
          const rep = new Set(opts?.replaceMappingIds ?? []);
          if (rep.size > 0) replacedBySave.push([...rep]);
          cur = [...cur.filter((x) => x.id !== m.id && !rep.has(x.id)), m];
          revN += 1;
          return { status: "saved", revision: `rev-${revN}`, mappings: [...cur] };
        },
        removeMapping: async (_rev, id, opts) => {
          removeOpts.push({ id, suppressAutoMount: opts?.suppressAutoMount });
          cur = cur.filter((x) => x.id !== id);
          revN += 1;
          return { status: "saved", revision: `rev-${revN}`, mappings: [...cur] };
        },
      };
      return { bridge: b, removeOpts, replacedBySave };
    };

    // Case A: Stale map-auto-* at Z:\ with old mountId -> replaced atomically in ONE save without suppressing Z:\!
    const staleAuto: import("../../shared/schemas").MountMapping = {
      id: "map-auto-stale-z",
      desktopHostId: "srv_win_r6_auto",
      remoteHostId: "srv_imac_r6_auto",
      remoteHostLabel: "iMac Auto",
      remotePrefix: "/Users/victel/old-export",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: "Z:\\",
      protocol: "smb",
      mountIdentity: "smb-old-mount-id-111",
      sshHost: null,
      sshUser: null,
      sshPort: null,
      enabled: true,
    };
    const { bridge: bridgeA, removeOpts: removeOptsA, replacedBySave: replacedA } = makeMemBridge([staleAuto]);
    const resA = await loadedAuto.localDesktop.autoMaterializeMountMappings({
      bridge: bridgeA,
      remoteHostId: "srv_imac_r6_auto",
      remoteHostLabel: "iMac Auto",
      remoteHomePath: "/Users/victel",
      remoteHostName: "192.168.137.12",
      remoteFlavor: "posix",
    });
    assert.equal(resA.addedCount, 1);
    assert.equal(resA.mappings.length, 1, "Stale map-auto-* at Z:\\ must be replaced, not left alongside");
    assert.equal(resA.mappings[0].mountIdentity, "smb-new-mount-id-999");
    assert.equal(resA.mappings[0].remotePrefix, "/Users/victel");
    assertDeepEqualPlain(replacedA, [["map-auto-stale-z"]], "Stale auto-mapping must be replaced atomically via replaceMappingIds");
    assert.equal(removeOptsA.length, 0, "Atomic replacement must NOT dispatch a separate removeMapping call");

    // Case B: Manual binding at Z:\ -> MUST be preserved untouched!
    const manualAtZ: import("../../shared/schemas").MountMapping = {
      ...staleAuto,
      id: "map-manual-user-z",
    };
    const { bridge: bridgeB, removeOpts: removeOptsB } = makeMemBridge([manualAtZ]);
    const resB = await loadedAuto.localDesktop.autoMaterializeMountMappings({
      bridge: bridgeB,
      remoteHostId: "srv_imac_r6_auto",
      remoteHostLabel: "iMac Auto",
      remoteHomePath: "/Users/victel",
      remoteHostName: "192.168.137.12",
      remoteFlavor: "posix",
    });
    assert.equal(resB.addedCount, 0);
    assert.equal(resB.mappings.length, 1);
    assert.equal(resB.mappings[0].id, "map-manual-user-z", "Manual binding at Z:\\ MUST be preserved");
    assert.equal(removeOptsB.length, 0);
  }

  // 5. Finding #9: Failed forced refresh on registered bridge invalidates peer freshness so next ordinary resolution does NOT reuse stale SSH hint!
  {
    const loadedFresh = await loadClientModules({
      withLocalStorage: true,
      navigatorMock: { userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", platform: "Win32" },
      initialLocalStorage: {
        "@paseo:daemon-registry": JSON.stringify([
          {
            serverId: "srv_win_r9",
            label: "Win R9",
            connections: [{ id: "pipe-r9", type: "directPipe", path: "\\\\.\\pipe\\paseo-r9" }],
          },
        ]),
      },
    });
    let refreshMode: "fail" | "ok" = "fail";
    const winCapsR9 = makeCapsR6("win32", "WIN-R9");
    const unregR9 = loadedFresh.web.registerDesktopHostBridge({
      key: "reg-win-r9",
      hostId: "srv_win_r9",
      label: "Win R9",
      cachedInfo: {
        capabilities: winCapsR9,
        selfServerId: "srv_win_r9",
        connectedHosts: [
          { serverId: "srv_imac_r9", label: "iMac R9", targetDescription: "ssh://stale@10.9.9.9:2222" },
        ],
      },
      cachedInfoRefreshedAt: Date.now(),
      refreshInfo: async () => {
        if (refreshMode === "fail") return null;
        return {
          capabilities: winCapsR9,
          selfServerId: "srv_win_r9",
          connectedHosts: [
            { serverId: "srv_imac_r9", label: "iMac R9", targetDescription: "ssh://fresh@10.8.8.8:2200" },
          ],
        };
      },
      executeDesktop: async () => ({
        status: "launched",
        effectiveAction: "reveal",
        targetLabel: null,
        resolvedLocalPath: null,
        detail: null,
        reason: null,
        candidates: [],
      }),
      discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: winCapsR9 }),
      listMappings: async () => ({ revision: "rev-0", mappings: [] }),
      saveMapping: async () => ({ status: "saved", revision: "rev-1", mappings: [] }),
      removeMapping: async () => ({ status: "saved", revision: "rev-2", mappings: [] }),
    });
    try {
      const hostsR9 = [
        { serverId: "srv_win_r9", label: "Win R9", status: "online" as const },
        { serverId: "srv_imac_r9", label: "iMac R9", status: "online" as const },
      ];
      // Forced refresh fails -> invalidates previous freshness timestamp!
      const failedForced = await loadedFresh.localDesktop.resolveDesktopExecutionTarget({
        currentHostId: "srv_imac_r9",
        hosts: hostsR9,
        forceRefresh: true,
      });
      assert.equal(failedForced.kind, "remote_bridge");
      if (failedForced.kind === "remote_bridge") {
        assert.equal(failedForced.sshTargetHint, undefined, "Failed forced refresh must NOT reuse stale peer SSH hint");
      }
      // Next ordinary resolution (forceRefresh: false) while refresh still fails MUST NOT treat old timestamp as fresh!
      const ordinaryAfterFail = await loadedFresh.localDesktop.resolveDesktopExecutionTarget({
        currentHostId: "srv_imac_r9",
        hosts: hostsR9,
        forceRefresh: false,
      });
      assert.equal(ordinaryAfterFail.kind, "remote_bridge");
      if (ordinaryAfterFail.kind === "remote_bridge") {
        assert.equal(
          ordinaryAfterFail.sshTargetHint,
          undefined,
          "Ordinary resolution after failed forced refresh must NOT reuse stale peer SSH hint",
        );
      }
      // Once refresh recovers, peer freshness and updated SSH hint are restored!
      refreshMode = "ok";
      const recovered = await loadedFresh.localDesktop.resolveDesktopExecutionTarget({
        currentHostId: "srv_imac_r9",
        hosts: hostsR9,
        forceRefresh: false,
      });
      assert.equal(recovered.kind, "remote_bridge");
      if (recovered.kind === "remote_bridge") {
        assert.equal(recovered.sshTargetHint, "ssh://fresh@10.8.8.8:2200");
      }
    } finally {
      unregR9();
    }
  }

  // 6. Findings #7, #8, #11 on real `client/connections.tsx` (`SettingsScreen` + `QuickMountBindModal`):
  //    - #7: Editing a `map-auto-*` mapping promotes it to a manual `map-...` ID and removes old `map-auto-*` with `suppressAutoMount: false`
  //    - #11: Switching host pills resets stale win32 flavor, and UNC prefix (`\\fileserver\share\work`) infers `remoteFlavor: "win32"` via `isAbsolutePathForFlavor`
  //    - #8: `QuickMountBindModal` with `revalidateBridge` returning `false` blocks both save and remove mutations!
  {
    const connBuildR6 = await build({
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
    const statesR6: unknown[] = [];
    const refsR6: Array<{ current: unknown }> = [];
    const memosR6: Array<{ deps?: unknown[]; value: unknown }> = [];
    const effDepsR6: Array<unknown[] | undefined> = [];
    const cleanupsR6 = new Map<number, () => void>();
    let effectsR6: Array<{ idx: number; fn: () => void | (() => void) }> = [];
    let cursorR6 = 0;
    let dirtyR6 = false;
    const depsEqR6 = (a?: unknown[], b?: unknown[]) =>
      Boolean(a && b && a.length === b.length && a.every((v, i) => Object.is(v, b[i])));
    const makeElR6 = (type: unknown, props: Record<string, unknown>) => ({ type, props: props ?? {} });
    const reactR6 = {
      useState: (init: unknown) => {
        const i = cursorR6++;
        if (!(i in statesR6)) statesR6[i] = typeof init === "function" ? (init as () => unknown)() : init;
        const set = (next: unknown) => {
          const prev = statesR6[i];
          const val = typeof next === "function" ? (next as (p: unknown) => unknown)(prev) : next;
          if (!Object.is(val, prev)) {
            statesR6[i] = val;
            dirtyR6 = true;
          }
        };
        return [statesR6[i], set];
      },
      useRef: (init: unknown) => {
        const i = cursorR6++;
        if (!(i in refsR6)) refsR6[i] = { current: init };
        return refsR6[i];
      },
      useMemo: (fn: () => unknown, deps?: unknown[]) => {
        const i = cursorR6++;
        const prev = memosR6[i];
        if (!prev || !depsEqR6(prev.deps, deps)) {
          memosR6[i] = { deps, value: fn() };
        }
        return memosR6[i].value;
      },
      useCallback: (fn: unknown, deps?: unknown[]) => {
        const i = cursorR6++;
        const prev = memosR6[i];
        if (!prev || !depsEqR6(prev.deps, deps)) {
          memosR6[i] = { deps, value: fn };
        }
        return memosR6[i].value;
      },
      useEffect: (fn: () => void | (() => void), deps?: unknown[]) => {
        const i = cursorR6++;
        const prev = effDepsR6[i];
        if (prev === undefined || !depsEqR6(prev, deps)) {
          effDepsR6[i] = deps ?? [];
          effectsR6.push({ idx: i, fn });
        }
      },
      Fragment: Symbol.for("react.fragment"),
      jsx: makeElR6,
      jsxs: makeElR6,
    };
    type VNodeR6 = { type: unknown; props: Record<string, unknown> };
    const findNodesR6 = (node: unknown, pred: (n: VNodeR6) => boolean, out: VNodeR6[] = []): VNodeR6[] => {
      if (!node || typeof node !== "object") return out;
      if (Array.isArray(node)) {
        for (const it of node) findNodesR6(it, pred, out);
        return out;
      }
      const el = node as VNodeR6;
      if (pred(el)) out.push(el);
      if (el.props && "children" in el.props) findNodesR6(el.props.children, pred, out);
      return out;
    };

    let currentSettingsMappings: import("../../shared/schemas").MountMapping[] = [
      {
        id: "map-auto-orig-edit",
        desktopHostId: "srv_win_s6",
        remoteHostId: "srv_imac_s6",
        remoteHostLabel: "iMac S6",
        remotePrefix: "/Users/victel",
        remoteFlavor: "posix",
        remoteShellFlavor: "posix",
        localPrefix: "Z:\\",
        protocol: "smb",
        mountIdentity: "smb-z-orig-id",
        sshHost: "192.168.137.12",
        sshUser: "victel",
        sshPort: 22,
        enabled: true,
      },
    ];
    let s6Rev = 1;
    const savedCallsR6: import("../../shared/schemas").MountMapping[] = [];
    const replacedCallsR6: string[][] = [];
    const removedCallsR6: Array<{ id: string; suppressAutoMount?: boolean }> = [];
    const winDeskCapsR6 = makeCapsR6("win32", "WIN-DESK-S6");
    const discoveredS6 = [
      {
        mountId: "smb-z-orig-id",
        protocol: "smb" as const,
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
    ];
    const storageS6 = new Map<string, string>([
      [
        "@paseo:daemon-registry",
        JSON.stringify([
          {
            serverId: "srv_win_s6",
            label: "Win Desk S6",
            connections: [{ id: "pipe-s6", type: "directPipe", path: "\\\\.\\pipe\\paseo-s6" }],
          },
          {
            serverId: "srv_imac_s6",
            label: "iMac S6",
            connections: [{ id: "ssh-s6", type: "remoteSsh", host: "victel@192.168.137.12", sshPort: 22, daemonPort: 6767 }],
          },
        ]),
      ],
      [
        "file-port:v1:host-meta:v1",
        JSON.stringify({
          srv_known_win_s6: {
            hostId: "srv_known_win_s6",
            label: "Known Win S6",
            homePath: "C:\\Users\\bob",
            hostname: "WIN-KNOWN",
            os: "win32",
            pathFlavor: "win32",
          },
        }),
      ],
    ]);
    const gS6: Record<string, unknown> = {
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
        getItem: (k: string) => storageS6.get(k) ?? null,
        setItem: (k: string, v: string) => storageS6.set(k, v),
        removeItem: (k: string) => storageS6.delete(k),
      },
      __filePortDesktopBridgeV2__: {
        bridges: new Map<string, import("../../client/web").RegisteredDesktopHostBridge>([
          [
            "reg-win-s6",
            {
              key: "reg-win-s6",
              hostId: "srv_win_s6",
              label: "Win Desk S6",
              cachedInfo: { capabilities: winDeskCapsR6, selfServerId: "srv_win_s6", connectedHosts: [] },
              cachedInfoRefreshedAt: Date.now(),
              refreshInfo: async () => ({ capabilities: winDeskCapsR6, selfServerId: "srv_win_s6", connectedHosts: [] }),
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
                mounts: discoveredS6,
                scannedAt: new Date().toISOString(),
                capabilities: winDeskCapsR6,
              }),
              listMappingsReadOnly: async () => ({ revision: `rev-${s6Rev}`, mappings: [...currentSettingsMappings] }),
              listMappings: async () => ({ revision: `rev-${s6Rev}`, mappings: [...currentSettingsMappings] }),
              saveMapping: async (_rev, m, opts) => {
                savedCallsR6.push(m);
                const rep = new Set(opts?.replaceMappingIds ?? []);
                if (rep.size > 0) replacedCallsR6.push([...rep]);
                currentSettingsMappings = [...currentSettingsMappings.filter((x) => x.id !== m.id && !rep.has(x.id)), m];
                s6Rev += 1;
                return { status: "saved", revision: `rev-${s6Rev}`, mappings: [...currentSettingsMappings] };
              },
              removeMapping: async (_rev, id, opts) => {
                removedCallsR6.push({ id, suppressAutoMount: opts?.suppressAutoMount });
                currentSettingsMappings = currentSettingsMappings.filter((x) => x.id !== id);
                s6Rev += 1;
                return { status: "saved", revision: `rev-${s6Rev}`, mappings: [...currentSettingsMappings] };
              },
            },
          ],
        ]),
      },
    };
    gS6.globalThis = gS6;
    const connModR6 = { exports: {} as Record<string, unknown> };
    const stableHostsS6 = [
      { serverId: "srv_win_s6", label: "Win Desk S6", status: "online" as const },
      { serverId: "srv_imac_s6", label: "iMac S6", status: "online" as const },
      { serverId: "srv_known_win_s6", label: "Known Win S6", status: "online" as const },
      { serverId: "srv_unknown_s6", label: "Unknown Host S6", status: "online" as const },
    ];
    const stableTransS6 = { t: (k: string) => k };
    const stableToastS6 = { show: () => {}, error: () => {} };
    const stableHostSetS6 = {
      status: "ready" as const,
      saving: false,
      saveError: null,
      revision: "hs6",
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
    const stableDevSetS6 = {
      status: "ready" as const,
      saving: false,
      saveError: null,
      revision: "ds6",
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
    const rpcS6 = new Map<string, (inp: unknown) => Promise<unknown>>([
      ["desktop.info", async () => ({ capabilities: makeCapsR6("darwin", "imac-s6.local"), selfServerId: "srv_imac_s6", connectedHosts: [] })],
      ["mounts.discover", async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: {} })],
      ["mapping.list", async () => ({ revision: "rev-0", mappings: [] })],
      ["mapping.save", async () => ({ status: "saved", revision: "rev-1", mappings: [] })],
      ["mapping.remove", async () => ({ status: "saved", revision: "rev-2", mappings: [] })],
    ]);
    const zodS6 = zodMod;
    const connReqR6 = (spec: string) => {
      if (spec === "react" || spec === "react/jsx-runtime") return reactR6;
      if (spec === "react-native") {
        return { Platform: { OS: "web" }, Pressable: "Pressable", Text: "Text", View: "View", ActivityIndicator: "ActivityIndicator" };
      }
      if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") {
        return {
          defineRpc: (d: unknown) => d,
          defineSettings: (d: unknown) => d,
          defineTranslations: (d: unknown) => ({ ...(d as Record<string, unknown>), message: (k: string) => k }),
          useHosts: () => stableHostsS6,
          useRpc: (c: { name: string }) => rpcS6.get(c.name) ?? (async () => ({})),
          useSettings: (d: { scope?: string }) => (d?.scope === "device" ? stableDevSetS6 : stableHostSetS6),
          useTranslation: () => stableTransS6,
          useToast: () => stableToastS6,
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
      if (spec === "zod") return zodS6;
      throw new Error(`Unexpected require in r6 connections test: ${spec}`);
    };
    gS6.module = connModR6;
    gS6.exports = connModR6.exports;
    gS6.require = connReqR6;
    vm.runInNewContext(connBuildR6.outputFiles[0].text, gS6, { filename: "r6-connections.cjs" });

    const renderSettleR6 = async (fn: () => unknown): Promise<unknown> => {
      const runPass = () => {
        cursorR6 = 0;
        effectsR6 = [];
        dirtyR6 = false;
        const t = fn();
        const batch = effectsR6;
        effectsR6 = [];
        for (const ef of batch) {
          cleanupsR6.get(ef.idx)?.();
          const cl = ef.fn();
          if (typeof cl === "function") cleanupsR6.set(ef.idx, cl);
          else cleanupsR6.delete(ef.idx);
        }
        return t;
      };
      let tree = runPass();
      for (let i = 0; i < 12; i += 1) {
        await new Promise<void>((r) => setTimeout(r, 8));
        if (dirtyR6) tree = runPass();
      }
      return tree;
    };

    const SettingsCompR6 = connModR6.exports.SettingsScreen as (p: Record<string, unknown>) => unknown;
    const themeR6 = {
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
    const sPropsR6 = { theme: themeR6, host: { id: "srv_imac_s6", label: "iMac S6" } };

    // Finding #7: Edit map-auto-orig-edit to subdirectory Z:\work -> promoted to manual `map-...` ID + removes `map-auto-orig-edit` with suppressAutoMount: false!
    const tree1 = await renderSettleR6(() => SettingsCompR6(sPropsR6));
    const editBtn = findNodesR6(tree1, (n) => n.props.label === "connections.editMapping")[0];
    assert.ok(editBtn && !editBtn.props.disabled);
    (editBtn.props.onPress as () => void)();
    const tree2 = await renderSettleR6(() => SettingsCompR6(sPropsR6));
    const localInput = findNodesR6(tree2, (n) => n.props.placeholder === "connections.localPrefix")[0];
    assert.ok(localInput);
    (localInput.props.onChangeText as (v: string) => void)("Z:\\work");
    const tree3 = await renderSettleR6(() => SettingsCompR6(sPropsR6));
    const updateBtn = findNodesR6(tree3, (n) => n.props.label === "connections.updateMapping")[0];
    assert.ok(updateBtn && !updateBtn.props.disabled);
    (updateBtn.props.onPress as () => void)();
    await renderSettleR6(() => SettingsCompR6(sPropsR6));

    assert.equal(savedCallsR6.length, 1);
    assert.equal(
      savedCallsR6[0].id.startsWith("map-auto-"),
      false,
      `Editing auto-mapping MUST promote to manual ID, got: ${savedCallsR6[0].id}`,
    );
    assert.equal(savedCallsR6[0].localPrefix, "Z:\\work");
    assert.equal(savedCallsR6[0].mountIdentity, "smb-z-orig-id");
    assertDeepEqualPlain(
      replacedCallsR6,
      [["map-auto-orig-edit"]],
      "Promoting auto-mapping MUST atomically replace map-auto-orig-edit in one revision-checked save",
    );
    assert.equal(removedCallsR6.length, 0, "Atomic promotion MUST NOT issue a second split-revision removeMapping call");

    // Finding #11: Switch to Known Win S6 (`win32`), then switch to Unknown Host S6 (no cached caps):
    //   a) Windows UNC prefix `\\fileserver\share\work` MUST save as `remoteFlavor: "win32"`!
    //   b) POSIX prefix `/srv/work` on Unknown Host S6 MUST save as `remoteFlavor: "posix"` (stale win32 flavor reset)!
    const tree4 = await renderSettleR6(() => SettingsCompR6(sPropsR6));
    const knownWinPill = findNodesR6(tree4, (n) => n.props.label === "Known Win S6").at(-1);
    const unknownPill = findNodesR6(tree4, (n) => n.props.label === "Unknown Host S6").at(-1);
    assert.ok(knownWinPill && unknownPill);
    (knownWinPill.props.onPress as () => void)();
    await renderSettleR6(() => SettingsCompR6(sPropsR6));
    (unknownPill.props.onPress as () => void)();
    const tree5 = await renderSettleR6(() => SettingsCompR6(sPropsR6));
    const remInput5 = findNodesR6(tree5, (n) => n.props.placeholder === "connections.remotePrefix")[0];
    const locInput5 = findNodesR6(tree5, (n) => n.props.placeholder === "connections.localPrefix")[0];
    (remInput5.props.onChangeText as (v: string) => void)("\\\\fileserver\\share\\work");
    (locInput5.props.onChangeText as (v: string) => void)("Y:\\share");
    const tree6 = await renderSettleR6(() => SettingsCompR6(sPropsR6));
    const saveBtn6 = findNodesR6(tree6, (n) => n.props.label === "connections.saveMapping")[0];
    assert.ok(saveBtn6 && !saveBtn6.props.disabled);
    (saveBtn6.props.onPress as () => void)();
    await renderSettleR6(() => SettingsCompR6(sPropsR6));
    assert.equal(savedCallsR6.length, 2);
    assert.equal(
      savedCallsR6[1].remoteFlavor,
      "win32",
      "Windows UNC remote prefix on host with unknown capabilities MUST save with remoteFlavor='win32'",
    );

    const tree7 = await renderSettleR6(() => SettingsCompR6(sPropsR6));
    const knownWinPill7 = findNodesR6(tree7, (n) => n.props.label === "Known Win S6").at(-1);
    const unknownPill7 = findNodesR6(tree7, (n) => n.props.label === "Unknown Host S6").at(-1);
    assert.ok(knownWinPill7 && unknownPill7);
    (knownWinPill7.props.onPress as () => void)();
    await renderSettleR6(() => SettingsCompR6(sPropsR6));
    (unknownPill7.props.onPress as () => void)();
    const tree8 = await renderSettleR6(() => SettingsCompR6(sPropsR6));
    const remInput8 = findNodesR6(tree8, (n) => n.props.placeholder === "connections.remotePrefix")[0];
    const locInput8 = findNodesR6(tree8, (n) => n.props.placeholder === "connections.localPrefix")[0];
    (remInput8.props.onChangeText as (v: string) => void)("/srv/work");
    (locInput8.props.onChangeText as (v: string) => void)("W:\\work");
    const tree9 = await renderSettleR6(() => SettingsCompR6(sPropsR6));
    const saveBtn9 = findNodesR6(tree9, (n) => n.props.label === "connections.saveMapping")[0];
    (saveBtn9.props.onPress as () => void)();
    await renderSettleR6(() => SettingsCompR6(sPropsR6));
    assert.equal(savedCallsR6.length, 3);
    assert.equal(
      savedCallsR6[2].remoteFlavor,
      "posix",
      "Switching from win32 host to unknown-capability host MUST reset stale win32 draft flavor",
    );

    // Finding #8: QuickMountBindModal revalidates live connection via `revalidateBridge` before mutating!
    statesR6.length = 0;
    refsR6.length = 0;
    memosR6.length = 0;
    effDepsR6.length = 0;
    cleanupsR6.clear();
    let modalRevalidateAllowed = true;
    let modalSaves = 0;
    let modalRemoves = 0;
    const modalBridge: import("../../client/web").RegisteredDesktopHostBridge = {
      key: "modal-r8-bridge",
      hostId: "srv_win_s6",
      label: "Win Desk S6",
      cachedInfo: { capabilities: winDeskCapsR6, selfServerId: "srv_win_s6", connectedHosts: [] },
      cachedInfoRefreshedAt: Date.now(),
      refreshInfo: async () => modalBridge.cachedInfo,
      executeDesktop: async () => ({
        status: "launched",
        effectiveAction: "reveal",
        targetLabel: null,
        resolvedLocalPath: null,
        detail: null,
        reason: null,
        candidates: [],
      }),
      discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: winDeskCapsR6 }),
      listMappings: async () => ({
        revision: "rev-m1",
        mappings: [
          {
            id: "map-m1",
            desktopHostId: "srv_win_s6",
            remoteHostId: "srv_imac_s6",
            remoteHostLabel: "iMac S6",
            remotePrefix: "/Users/victel",
            remoteFlavor: "posix",
            remoteShellFlavor: "posix",
            localPrefix: "Z:\\",
            protocol: "smb",
            mountIdentity: null,
            sshHost: null,
            sshUser: null,
            sshPort: null,
            enabled: true,
          },
        ],
      }),
      saveMapping: async () => {
        modalSaves += 1;
        return { status: "saved", revision: "rev-m2", mappings: [] };
      },
      removeMapping: async () => {
        modalRemoves += 1;
        return { status: "saved", revision: "rev-m3", mappings: [] };
      },
    };
    const QuickBindCompR6 = connModR6.exports.QuickMountBindModal as (p: Record<string, unknown>) => unknown;
    const qPropsR6 = {
      theme: themeR6,
      open: true,
      desktopBridge: modalBridge,
      modalInstanceId: 1,
      isBridgeValid: () => true,
      revalidateBridge: async () => modalRevalidateAllowed,
      remoteHostId: "srv_imac_s6",
      remoteHostLabel: "iMac S6",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      onBound: () => {},
      onClose: () => {},
    };
    const qTree1 = await renderSettleR6(() => QuickBindCompR6(qPropsR6));
    // Transport flips to remoteSsh while modal is open -> revalidateBridge returns false!
    modalRevalidateAllowed = false;
    const qSaveBtn = findNodesR6(qTree1, (n) => n.props.label === "connections.saveAndOpen")[0];
    const qRemBtn = findNodesR6(qTree1, (n) => n.props.label === "connections.removeMapping")[0];
    assert.ok(qSaveBtn && !qSaveBtn.props.disabled, "QuickMountBindModal Save button must be enabled once loaded");
    assert.ok(qRemBtn && !qRemBtn.props.disabled, "QuickMountBindModal Remove button must be enabled once loaded");
    (qSaveBtn.props.onPress as () => void)();
    await renderSettleR6(() => QuickBindCompR6(qPropsR6));
    (qRemBtn.props.onPress as () => void)();
    await renderSettleR6(() => QuickBindCompR6(qPropsR6));
    assert.equal(modalSaves, 0, "QuickMountBindModal MUST NOT save when revalidateBridge returns false");
    assert.equal(modalRemoves, 0, "QuickMountBindModal MUST NOT remove when revalidateBridge returns false");
  }
});

test("Integrated terminal workspace containment & out-of-workspace cd command helpers", async () => {
  const { actions } = await loadClientModules();
  assert.equal(actions.isDirWithinWorkspaceRoot("/Users/alice/repo", "/Users/alice/repo", "posix"), true);
  assert.equal(actions.isDirWithinWorkspaceRoot("/Users/alice/repo", "/Users/alice/repo/src/client", "posix"), true);
  assert.equal(actions.isDirWithinWorkspaceRoot("/Users/alice/repo", "/Users/alice/repo-other", "posix"), false);
  assert.equal(actions.isDirWithinWorkspaceRoot("/Users/alice/repo", "/Users/alice", "posix"), false);
  assert.equal(actions.isDirWithinWorkspaceRoot("C:\\Work\\App", "c:\\work\\app\\sub", "win32"), true);
  assert.equal(actions.isDirWithinWorkspaceRoot("C:\\Work\\App", "C:\\Work", "win32"), false);

  assert.equal(
    actions.buildIntegratedTerminalCdCommand("/Users/alice/my dir/o'neil", "/Users/alice/repo", "posix"),
    "cd -- '/Users/alice/my dir/o'\\''neil'\r",
  );
  const winCdParent = actions.buildIntegratedTerminalCdCommand("C:\\Work\\Parent", "C:\\Work\\App", "win32");
  assert.equal(
    winCdParent,
    `Set-Location -LiteralPath ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${Buffer.from("C:\\Work\\Parent", "utf8").toString("base64")}')))\r`,
  );
  const winCdOtherDrive = actions.buildIntegratedTerminalCdCommand("D:\\Other\\Dir", "C:\\Work\\App", "win32");
  assert.equal(
    winCdOtherDrive,
    `Set-Location -LiteralPath ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${Buffer.from("D:\\Other\\Dir", "utf8").toString("base64")}')))\r`,
  );
  // P0 security check: PowerShell expandable directory names like `$(calc)` or backticks MUST be passed strictly as Base64 data, NEVER double-quoted!
  const evilWinPath = "C:\\Work\\$(calc)\\`tick\\O'Neil\\[1]";
  const winCdEvil = actions.buildIntegratedTerminalCdCommand(evilWinPath, "C:\\Work\\App", "win32");
  assert.ok(winCdEvil && winCdEvil.startsWith("Set-Location -LiteralPath ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"));
  assert.equal(winCdEvil.includes("$(calc)"), false, "Windows cd command MUST NEVER interpolate raw $() expressions");
  assert.equal(winCdEvil.includes('cd "'), false, "Windows cd command MUST NEVER use double-quoted cd");
  const evilB64Match = /FromBase64String\('([A-Za-z0-9+/=]+)'\)/.exec(winCdEvil);
  assert.ok(evilB64Match);
  assert.equal(Buffer.from(evilB64Match[1], "base64").toString("utf8"), evilWinPath);
  assert.equal(actions.buildIntegratedTerminalCdCommand("/bad\nrm -rf /", "/Users/alice/repo", "posix"), null);
  assert.equal(actions.buildIntegratedTerminalCdCommand("/bad\x15rm -rf /", "/Users/alice/repo", "posix"), null, "POSIX cd helper MUST reject Ctrl-U / Readline control characters");
  assert.equal(actions.buildIntegratedTerminalCdCommand("/bad\x1b[31m", "/Users/alice/repo", "posix"), null, "POSIX cd helper MUST reject ESC control characters");
  assert.equal(actions.buildIntegratedTerminalCdCommand("/bad\x7fdir", "/Users/alice/repo", "posix"), null, "POSIX cd helper MUST reject DEL control characters");
  assert.equal(actions.buildIntegratedTerminalCdCommand('C:\\bad"dir', "C:\\Work", "win32"), null);

  // P0/P1 startup options:
  // - Inside workspace (POSIX or Windows drive-letter): direct `{ workspaceId, cwd: normTarget }` (zero wrappers!)
  // - Out-of-workspace on POSIX: keeps `cwd: workspaceDir` so Paseo v0.18.1 tab reconciliation never drops the tab,
  //   using `command: hostShell` (`basename === "zsh"`) + `-f -c 'builtin cd -- "$1" && exec "$0"'` for zsh (preserving
  //   Paseo's `ZDOTDIR` zsh integration and avoiding `-l` `.zprofile` overrides!), and non-login `exec` for other shells.
  // - Windows direct UNC or out-of-workspace: uses trusted UNC-capable PowerShell (`pwsh.exe` or `powershell.exe`, never `cmd.exe`!)
  //   with Base64 `Set-Location -LiteralPath` while retaining workspace `cwd` for out-of-tree launches.
  assertDeepEqualPlain(
    actions.buildIntegratedTerminalCreateOptions("wks-1", "/Users/alice/repo/src", "/Users/alice/repo", "posix", "/bin/zsh"),
    { workspaceId: "wks-1", cwd: "/Users/alice/repo/src" },
  );
  const posixZshOutOpts = actions.buildIntegratedTerminalCreateOptions(
    "wks-1",
    "/Users/alice/dir\x15name",
    "/Users/alice/repo",
    "posix",
    "/bin/zsh",
    null,
    { startupToken: "tok12345" },
  );
  assertDeepEqualPlain(posixZshOutOpts, {
    workspaceId: "wks-1",
    cwd: "/Users/alice/repo",
    command: "/bin/zsh",
    args: [
      "-f",
      "-c",
      'builtin cd -- "$1" || { printf "===FP_TERM_CD_ERR===Cannot change directory: %s\\n" "$1" >&2; exit 1; }; printf "===FP_TERM_CD_OK:%s===\\n" "$2"; exec "$0"',
      "/bin/zsh",
      "/Users/alice/dir\x15name",
      "tok12345",
    ],
    startupStatusMode: "marker",
  });
  const posixBashOutOpts = actions.buildIntegratedTerminalCreateOptions(
    "wks-1",
    "/Users/alice/other",
    "/Users/alice/repo",
    "posix",
    "/bin/bash",
    null,
    { startupToken: "tok12345" },
  );
  assertDeepEqualPlain(posixBashOutOpts, {
    workspaceId: "wks-1",
    cwd: "/Users/alice/repo",
    command: "/bin/sh",
    args: [
      "-c",
      'cd -- "$1" || { printf "===FP_TERM_CD_ERR===Cannot change directory: %s\\n" "$1" >&2; exit 1; }; printf "===FP_TERM_CD_OK:%s===\\n" "$2"; exec "$3"',
      "fp-cd",
      "/Users/alice/other",
      "tok12345",
      "/bin/bash",
    ],
    startupStatusMode: "marker",
  });
  assert.equal(actions.buildIntegratedTerminalCreateOptions("wks-1", "/bad\0dir", "/Users/alice/repo", "posix", "/bin/zsh"), null);

  // R6 P1 #1: collectOtherWorkspaceDirsOnHost reads Paseo's `workspaceDirectory` across cursor pages and flags incomplete lookups!
  const pagedRes = await actions.collectOtherWorkspaceDirsOnHost(
    async ({ page }) => {
      if (!page?.cursor) {
        return {
          entries: [
            { id: "wks-parent", workspaceDirectory: "/repo" },
            { id: "wks-sub1", workspaceDirectory: "/repo/sub1" },
          ],
          pageInfo: { nextCursor: "cur-2", hasMore: true },
        };
      }
      return {
        entries: [{ id: "wks-sub2", workspaceDirectory: "/repo/sub2" }],
        pageInfo: { nextCursor: null, hasMore: false },
      };
    },
    "wks-parent",
  );
  assertDeepEqualPlain(pagedRes, { complete: true, dirs: ["/repo/sub1", "/repo/sub2"] });
  const incompleteRes = await actions.collectOtherWorkspaceDirsOnHost(
    async () => ({
      entries: [{ id: "wks-sub1", workspaceDirectory: "/repo/sub1" }],
      pageInfo: { nextCursor: "stuck", hasMore: true },
    }),
    "wks-parent",
    { maxPages: 1 },
  );
  assert.equal(incompleteRes.complete, false, "Truncated workspace pagination MUST report complete=false");
  // When workspace listing is incomplete, subdirectories use the workspace-root wrapper while the exact root still uses direct cwd
  const incompleteSubOpts = actions.buildIntegratedTerminalCreateOptions(
    "wks-parent",
    "/repo/pkg/src",
    "/repo",
    "posix",
    "/bin/zsh",
    [],
    { workspaceLookupComplete: false, startupToken: "tok9999" },
  );
  assert.ok(incompleteSubOpts && incompleteSubOpts.cwd === "/repo" && incompleteSubOpts.command === "/bin/zsh");
  assertDeepEqualPlain(
    actions.buildIntegratedTerminalCreateOptions("wks-parent", "/repo", "/repo", "posix", "/bin/zsh", [], {
      workspaceLookupComplete: false,
    }),
    { workspaceId: "wks-parent", cwd: "/repo" },
  );

  // R5 P1 #2: Nested active workspace ownership — target inside deeper active nested workspace uses parent's cwd + shell-aware startup!
  assert.equal(actions.isDirOwnedByWorkspaceRoot("/repo", "/repo/pkg/src", ["/repo/subproject"], "posix"), true);
  assert.equal(actions.isDirOwnedByWorkspaceRoot("/repo", "/repo/subproject/src", ["/repo/subproject"], "posix"), false);
  const nestedZshOpts = actions.buildIntegratedTerminalCreateOptions(
    "wks-parent",
    "/repo/subproject/src",
    "/repo",
    "posix",
    "/bin/zsh",
    ["/repo/subproject"],
  );
  assert.ok(
    nestedZshOpts &&
      nestedZshOpts.cwd === "/repo" &&
      nestedZshOpts.command === "/bin/zsh" &&
      nestedZshOpts.args?.[0] === "-f" &&
      nestedZshOpts.args?.[4] === "/repo/subproject/src",
    "Target inside deeper active nested workspace MUST retain parent workspace cwd + zsh -f wrapper",
  );

  // Windows drive-letter path inside workspace keeps native shell startup
  assertDeepEqualPlain(
    actions.buildIntegratedTerminalCreateOptions("wks-1", "C:\\Work\\App\\sub", "C:\\Work\\App", "win32", "C:\\Program Files\\PowerShell\\7\\pwsh.exe"),
    { workspaceId: "wks-1", cwd: "C:\\Work\\App\\sub" },
  );
  // Windows nested active workspace falls back to parent cwd + PowerShell fail-closed startup
  const winNestedOpts = actions.buildIntegratedTerminalCreateOptions(
    "wks-parent",
    "C:\\Work\\App\\Sub\\src",
    "C:\\Work\\App",
    "win32",
    "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
    ["C:\\Work\\App\\Sub"],
  );
  assert.ok(winNestedOpts && winNestedOpts.cwd === "C:\\Work\\App" && winNestedOpts.command === "C:\\Program Files\\PowerShell\\7\\pwsh.exe");
  // Windows direct UNC path inside UNC workspace uses trusted UNC-capable PowerShell (never cmd.exe!)
  const winUncInOpts = actions.buildIntegratedTerminalCreateOptions(
    "wks-1",
    "\\\\files.internal\\share\\project",
    "\\\\files.internal\\share",
    "win32",
    "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
  );
  assert.ok(
    winUncInOpts &&
      winUncInOpts.cwd === "\\\\files.internal\\share\\project" &&
      winUncInOpts.command === "C:\\Program Files\\PowerShell\\7\\pwsh.exe" &&
      winUncInOpts.args?.[0] === "-NoExit" &&
      winUncInOpts.args?.[1] === "-EncodedCommand",
  );
  // R5 P1 #1 & R6 P1 #2: Windows out-of-workspace path keeps workspace cwd + fail-closed Set-Location -ErrorAction Stop + per-launch OK marker!
  const winOutOpts = actions.buildIntegratedTerminalCreateOptions("wks-1", evilWinPath, "C:\\Work\\App", "win32", null, null, {
    startupToken: "wintok42",
  });
  assert.ok(winOutOpts && winOutOpts.cwd === "C:\\Work\\App" && winOutOpts.command?.endsWith("powershell.exe"));
  assert.equal(winOutOpts.args?.[0], "-NoExit");
  assert.equal(winOutOpts.args?.[1], "-EncodedCommand");
  const decodedWinStartup = Buffer.from(winOutOpts.args?.[2] ?? "", "base64").toString("utf16le");
  assert.ok(
    decodedWinStartup.includes("-ErrorAction Stop") &&
      decodedWinStartup.includes("===FP_TERM_CD_OK:wintok42===") &&
      decodedWinStartup.includes("===FP_TERM_CD_ERR===") &&
      decodedWinStartup.includes("exit 1") &&
      decodedWinStartup.includes("$ErrorActionPreference=$fpEap"),
    `Windows wrapped startup MUST fail closed on Set-Location error and emit per-launch OK marker, got: ${decodedWinStartup}`,
  );
  assert.equal(decodedWinStartup.includes("$(calc)"), false);
  const winStartupB64 = /FromBase64String\('([A-Za-z0-9+/=]+)'\)/.exec(decodedWinStartup);
  assert.ok(winStartupB64 && Buffer.from(winStartupB64[1], "base64").toString("utf8") === evilWinPath);
  assert.equal(actions.buildIntegratedTerminalCreateOptions("wks-1", "C:\\bad\x1bdir", "C:\\Work\\App", "win32"), null);
  assert.equal(actions.buildIntegratedTerminalCreateOptions("wks-1", 'C:\\bad"dir', "C:\\Work\\App", "win32"), null);

  // R5 P1 #1 & R6 P1 #2: verifyWrappedIntegratedTerminalStartup requires per-launch OK marker, stays pending on slow SMB, kills on error/timeout!
  let killedBadTerm = 0;
  let slowPollCount = 0;
  await assert.rejects(
    () =>
      actions.verifyWrappedIntegratedTerminalStartup(
        {
          capture: async () => {
            slowPollCount += 1;
            // First 2 polls are silent (slow SMB Set-Location), 3rd poll fails!
            return { lines: slowPollCount >= 3 ? ["===FP_TERM_CD_ERR===Cannot find path 'Z:\\offline'"] : [] };
          },
          refresh: async () => ({ id: "t-bad" }),
          kill: async () => {
            killedBadTerm += 1;
          },
        },
        "Z:\\offline",
        { startupToken: "slowtok1", deadlineMs: 400, pollIntervalMs: 5, captureTimeoutMs: 50 },
      ),
    /Cannot find path 'Z:\\offline'/,
  );
  assert.equal(killedBadTerm, 1, "Failed slow-SMB wrapped terminal MUST be killed before throwing");
  assert.ok(slowPollCount >= 3, "Verifier MUST NOT resolve before seeing per-launch OK marker");
  let killedTimedOut = 0;
  await assert.rejects(
    () =>
      actions.verifyWrappedIntegratedTerminalStartup(
        {
          capture: async () => ({ lines: ["PS C:\\Work> "] }),
          refresh: async () => ({ id: "t-hung" }),
          kill: async () => {
            killedTimedOut += 1;
          },
        },
        "Z:\\hung",
        { startupToken: "hungtok1", deadlineMs: 35, pollIntervalMs: 5, captureTimeoutMs: 25 },
      ),
    /Timed out confirming directory change/,
  );
  assert.equal(killedTimedOut, 1, "Timed-out wrapped terminal without OK marker MUST be killed");
  await assert.rejects(
    () =>
      actions.verifyWrappedIntegratedTerminalStartup(
        {
          capture: async () => ({ lines: [] }),
          refresh: async () => null,
        },
        "/missing/dir",
        { startupToken: "exittok1", deadlineMs: 200, pollIntervalMs: 5, captureTimeoutMs: 50 },
      ),
    /exited immediately/,
  );
  await actions.verifyWrappedIntegratedTerminalStartup(
    {
      capture: async () => ({ lines: ["===FP_TERM_CD_OK:goodtok1===", "PS Z:\\repo> "] }),
      refresh: async () => ({ id: "t-ok" }),
    },
    "Z:\\repo",
    { startupToken: "goodtok1", deadlineMs: 200, pollIntervalMs: 5, captureTimeoutMs: 50 },
  );

  // R6 P1 #3: createTerminalLaunchQueue exposes live isCancelled() to createFn so switching workspaces during workspaces.list() skips terminals.create()!
  let resolveLookup!: () => void;
  let spawnedAfterCancel = false;
  const cancelMidLookupQ = actions.createTerminalLaunchQueue<{ id: string }>(
    async (_cwd, isCancelled) => {
      await new Promise<void>((r) => {
        resolveLookup = r;
      });
      if (isCancelled()) {
        throw new actions.TerminalLaunchCancelledError();
      }
      spawnedAfterCancel = true;
      return { id: "should-not-spawn" };
    },
    () => undefined,
  );
  const midCancelPromise = cancelMidLookupQ.enqueue("/repo/sub");
  cancelMidLookupQ.cancelAll();
  resolveLookup();
  await assert.rejects(midCancelPromise, (err: unknown) => err instanceof actions.TerminalLaunchCancelledError);
  assert.equal(spawnedAfterCancel, false, "Cancelling while workspace lookup is pending MUST prevent terminals.create()");

  // P1 queue cancellation: cancelAll() aborts queued creates AND suppresses late in-flight onCreatedLatest!
  let resolveFirst!: (h: { id: string }) => void;
  const createdCwds: string[] = [];
  const focusedIds: string[] = [];
  const q = actions.createTerminalLaunchQueue<{ id: string }>(
    (cwd) => {
      createdCwds.push(cwd);
      return new Promise((resolve) => {
        resolveFirst = resolve;
      });
    },
    (handle) => {
      focusedIds.push(handle.id);
    },
  );
  const p1 = q.enqueue("/a");
  const p2 = q.enqueue("/b");
  q.cancelAll();
  await assert.rejects(p2, (err: unknown) => err instanceof actions.TerminalLaunchCancelledError);
  resolveFirst({ id: "term-1" });
  await assert.rejects(p1, (err: unknown) => err instanceof actions.TerminalLaunchCancelledError);
  assertDeepEqualPlain(createdCwds, ["/a"], "Queued second launch MUST NOT execute after cancelAll()");
  assertDeepEqualPlain(focusedIds, [], "In-flight launch finishing after cancelAll() MUST NOT focus");

  // P1 focus-steal cancellation guard: first user pointerdown/keydown cancels settle retries once and detaches listeners
  const listeners = new Map<string, Set<() => void>>();
  const fakeWindow = {
    addEventListener(type: string, fn: () => void) {
      const set = listeners.get(type) ?? new Set<() => void>();
      set.add(fn);
      listeners.set(type, set);
    },
    removeEventListener(type: string, fn: () => void) {
      listeners.get(type)?.delete(fn);
    },
  };
  let cancelCount = 0;
  const detachGuard = actions.installFocusRetryCancelGuard(() => {
    cancelCount += 1;
  }, fakeWindow);
  assert.equal(listeners.get("pointerdown")?.size, 1);
  assert.equal(listeners.get("keydown")?.size, 1);
  for (const fn of [...(listeners.get("pointerdown") ?? [])]) fn();
  assert.equal(cancelCount, 1);
  assert.equal(listeners.get("pointerdown")?.size, 0, "All capture listeners MUST be removed after first interaction");
  assert.equal(listeners.get("keydown")?.size, 0);
  detachGuard();
  assert.equal(cancelCount, 1);
});

test("Round 7 P1 fixes: private startup status channel immune to shell clear, cancellation during final capture/poll kills handle, and nested workspace paths preserve significant spaces", async () => {
  const { actions } = await loadClientModules();

  // R7 P1 #1a: buildIntegratedTerminalCreateOptions with statusFilePath emits ZERO stdout OK markers and writes to private status file
  const zshStatusOpts = actions.buildIntegratedTerminalCreateOptions(
    "wks-1",
    "/Users/alice",
    "/Users/alice/repo",
    "posix",
    "/bin/zsh",
    null,
    { statusFilePath: "/tmp/fp-term-status/tok1.txt" },
  );
  assert.ok(zshStatusOpts && zshStatusOpts.command === "/bin/zsh");
  assert.equal(zshStatusOpts.args?.[0], "-f");
  assert.equal(zshStatusOpts.args?.[1], "-c");
  assert.ok(
    zshStatusOpts.args?.[2]?.includes('printf "OK\\n" > "$2"') &&
      !zshStatusOpts.args?.[2]?.includes("===FP_TERM_CD_OK:") &&
      zshStatusOpts.args?.[5] === "/tmp/fp-term-status/tok1.txt",
    `POSIX zsh status-file wrapper MUST write OK\\n to $2 without stdout marker noise, got: ${JSON.stringify(zshStatusOpts.args)}`,
  );

  const shStatusOpts = actions.buildIntegratedTerminalCreateOptions(
    "wks-1",
    "/srv/other",
    "/srv/repo",
    "posix",
    "/bin/bash",
    null,
    { statusFilePath: "/tmp/fp-term-status/tok2.txt" },
  );
  assert.ok(shStatusOpts && shStatusOpts.command === "/bin/sh");
  assert.ok(
    shStatusOpts.args?.[1]?.includes('printf "OK\\n" > "$2"') &&
      !shStatusOpts.args?.[1]?.includes("===FP_TERM_CD_OK:") &&
      shStatusOpts.args?.[4] === "/tmp/fp-term-status/tok2.txt" &&
      shStatusOpts.args?.[5] === "/bin/bash",
  );

  const winStatusOpts = actions.buildIntegratedTerminalCreateOptions(
    "wks-1",
    "Z:\\repo",
    "C:\\Work\\App",
    "win32",
    null,
    null,
    { statusFilePath: "C:\\Users\\alice\\.paseo\\plugin-data\\folder\\term-status\\tok3.txt" },
  );
  assert.ok(winStatusOpts && winStatusOpts.args?.[1] === "-EncodedCommand");
  const decodedWinStatus = Buffer.from(winStatusOpts.args?.[2] ?? "", "base64").toString("utf16le");
  assert.ok(
    decodedWinStatus.includes("[IO.File]::WriteAllText") &&
      decodedWinStatus.includes("'OK'+[char]10") &&
      decodedWinStatus.includes("'ERR:'+$m+[char]10") &&
      !decodedWinStatus.includes("===FP_TERM_CD_OK:") &&
      !decodedWinStatus.includes("`"),
    `Windows status-file wrapper MUST write OK/ERR via [IO.File]::WriteAllText with zero backticks or stdout markers, got: ${decodedWinStatus}`,
  );

  // R7 P1 #1b: verifyWrappedIntegratedTerminalStartup with pollStatus succeeds even when terminal screen is cleared/empty!
  let pollStep = 0;
  let cleanupCalls = 0;
  let killCalls = 0;
  await actions.verifyWrappedIntegratedTerminalStartup(
    {
      capture: async () => ({ lines: [] }),
      refresh: async () => ({ id: "t-cleared" }),
      kill: async () => {
        killCalls += 1;
      },
    },
    "/Users/alice",
    {
      pollStatus: async () => {
        pollStep += 1;
        return pollStep >= 2 ? { status: "ok" } : { status: "pending" };
      },
      cleanupStatus: () => {
        cleanupCalls += 1;
      },
      deadlineMs: 300,
      pollIntervalMs: 5,
      captureTimeoutMs: 50,
    },
  );
  assert.equal(killCalls, 0, "Healthy terminal whose screen was cleared MUST NOT be killed");
  assert.equal(cleanupCalls, 1, "Status channel cleanup MUST run exactly once after success");

  // R7 P1 #1c: pollStatus error immediately kills handle, cleans up, and propagates exact error message
  let errKillCalls = 0;
  let errCleanupCalls = 0;
  await assert.rejects(
    () =>
      actions.verifyWrappedIntegratedTerminalStartup(
        {
          capture: async () => ({ lines: [] }),
          refresh: async () => ({ id: "t-err" }),
          kill: async () => {
            errKillCalls += 1;
          },
        },
        "/missing",
        {
          pollStatus: async () => ({ status: "error", error: "Cannot change directory: /missing" }),
          cleanupStatus: () => {
            errCleanupCalls += 1;
          },
          deadlineMs: 300,
          pollIntervalMs: 5,
          captureTimeoutMs: 50,
        },
      ),
    /Cannot change directory: \/missing/,
  );
  assert.equal(errKillCalls, 1);
  assert.equal(errCleanupCalls, 1);

  // R7 P1 #2a: Cancellation DURING the final post-deadline capture MUST kill the handle and throw TerminalLaunchCancelledError!
  let cancelledDuringFinal = false;
  let finalCancelKills = 0;
  await assert.rejects(
    () =>
      actions.verifyWrappedIntegratedTerminalStartup(
        {
          capture: async () => {
            // Delay past deadlineMs (10ms) and flip cancelled BEFORE returning OK marker!
            await new Promise<void>((r) => setTimeout(r, 25));
            cancelledDuringFinal = true;
            return { lines: ["===FP_TERM_CD_OK:lateok==="] };
          },
          refresh: async () => ({ id: "t-late-cancel" }),
          kill: async () => {
            finalCancelKills += 1;
          },
        },
        "/outside",
        {
          startupToken: "lateok",
          deadlineMs: 10,
          pollIntervalMs: 5,
          captureTimeoutMs: 80,
          isCancelled: () => cancelledDuringFinal,
        },
      ),
    (err: unknown) => err instanceof actions.TerminalLaunchCancelledError,
  );
  assert.equal(finalCancelKills, 1, "Terminal cancelled during final capture MUST be killed (never leaked!)");

  // R7 P1 #2b: createTerminalLaunchQueue kills a newly created handle if cancelAll() raced with createFn resolution!
  let resolveSlowCreate!: (h: { id: string; kill: () => Promise<void> }) => void;
  let lateCreateKilled = 0;
  const killOnCancelQ = actions.createTerminalLaunchQueue<{ id: string; kill: () => Promise<void> }>(
    () =>
      new Promise((resolve) => {
        resolveSlowCreate = resolve;
      }),
    () => undefined,
  );
  const lateCancelP = killOnCancelQ.enqueue("/repo/a");
  killOnCancelQ.cancelAll();
  resolveSlowCreate({
    id: "term-late",
    kill: async () => {
      lateCreateKilled += 1;
    },
  });
  await assert.rejects(lateCancelP, (err: unknown) => err instanceof actions.TerminalLaunchCancelledError);
  assert.equal(lateCreateKilled, 1, "Queue MUST kill handles whose createFn resolved after cancelAll()");

  // R7 P1 #3: collectOtherWorkspaceDirsOnHost MUST preserve significant trailing/leading spaces on POSIX workspace paths!
  const spacedWsScan = await actions.collectOtherWorkspaceDirsOnHost(
    async () => ({
      entries: [
        { id: "wks-cur", workspaceDirectory: "/repo" },
        { id: "wks-spaced", workspaceDirectory: "/repo/subproject " },
        { id: "wks-lead", directory: "/repo/ leading" },
      ],
      pageInfo: { nextCursor: null, hasMore: false },
    }),
    "wks-cur",
  );
  assert.equal(spacedWsScan.complete, true);
  assertDeepEqualPlain(spacedWsScan.dirs, ["/repo/subproject ", "/repo/ leading"]);
  assert.equal(
    actions.isDirOwnedByWorkspaceRoot("/repo", "/repo/subproject /src", spacedWsScan.dirs, "posix"),
    false,
    "Subdirectory beneath nested workspace '/repo/subproject ' MUST be recognized as owned by the nested workspace!",
  );
  assert.equal(
    actions.isDirOwnedByWorkspaceRoot("/repo", "/repo/subproject/src", spacedWsScan.dirs, "posix"),
    true,
    "Unrelated sibling '/repo/subproject/src' (without trailing space) MUST still belong to '/repo'",
  );

  // R8 P2 #1: POSIX statusFilePath with embedded tab is accepted in status-file mode, explicit startupStatusMode
  // is returned on both status-file and marker fallbacks, and POSIX status-file write failure fails closed!
  const posixTabStatusOpts = actions.buildIntegratedTerminalCreateOptions(
    "wks-1",
    "/Users/alice",
    "/Users/alice/repo",
    "posix",
    "/bin/zsh",
    null,
    { statusFilePath: "/tmp/paseo\tdata/term-status/tok.txt" },
  );
  assert.ok(posixTabStatusOpts && posixTabStatusOpts.startupStatusMode === "status-file");
  assert.equal(posixTabStatusOpts.args?.[5], "/tmp/paseo\tdata/term-status/tok.txt");
  assert.ok(
    posixTabStatusOpts.args?.[2]?.includes("Failed to record terminal startup status") &&
      !posixTabStatusOpts.args?.[2]?.includes('printf "OK\\n" > "$2" 2>/dev/null || true'),
    "POSIX status-file wrapper MUST fail closed instead of swallowing status-file write failures",
  );
  const winTabFallbackOpts = actions.buildIntegratedTerminalCreateOptions(
    "wks-1",
    "Z:\\repo",
    "C:\\Work\\App",
    "win32",
    null,
    null,
    { startupToken: "wintab1", statusFilePath: "C:\\bad\tpath\\tok.txt" },
  );
  assert.ok(winTabFallbackOpts && winTabFallbackOpts.startupStatusMode === "marker");
});
