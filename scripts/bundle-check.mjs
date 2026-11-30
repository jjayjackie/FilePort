// Mirrors Paseo v0.18.1's actual plugin compiler (packages/server/src/server/plugins/compiler-build.ts):
// CJS format, neutral/es2020 + async-await lowering for client (Hermes compat), node/node20 for server,
// SVG text loader, host externals, shared-module boundary verification, AND live runtime evaluation
// of BOTH compiled bundles with the pinned `@getpaseo/plugin` + `zod` packages (including a real
// `session.open` + `dir.list` round trip on a temp workspace).
//
// Usage: node scripts/bundle-check.mjs [pluginDir]
import { build } from "esbuild";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const targetDir = process.argv[2] ? resolve(process.argv[2]) : repoRoot;

const client = await build({
  absWorkingDir: targetDir,
  entryPoints: ["index.client.tsx"],
  bundle: true,
  write: false,
  metafile: true,
  format: "cjs",
  jsx: "automatic",
  platform: "neutral",
  target: "es2020",
  mainFields: ["module", "main"],
  supported: { "async-await": false },
  loader: { ".json": "json", ".svg": "text" },
  external: [
    "react",
    "react/jsx-runtime",
    "react-native",
    "@tanstack/react-query",
    "zod",
    "@getpaseo/plugin",
    "@getpaseo/plugin/*",
  ],
  logLevel: "warning",
});

const server = await build({
  absWorkingDir: targetDir,
  entryPoints: ["index.server.ts"],
  bundle: true,
  write: false,
  metafile: true,
  format: "cjs",
  platform: "node",
  target: "node20",
  loader: { ".json": "json" },
  external: [
    "zod",
    "@getpaseo/plugin",
    "@getpaseo/plugin/*",
    "@getpaseo/client",
    "@getpaseo/protocol",
  ],
  logLevel: "warning",
});

const size = (result) => result.outputFiles.reduce((sum, file) => sum + file.contents.length, 0);
const clientCode = client.outputFiles.map((file) => file.text).join("\n");
const serverCode = server.outputFiles.map((file) => file.text).join("\n");

if (/require\(["']node:|from\s*["']node:/.test(clientCode)) {
  console.error("Client bundle references a Node builtin module.");
  process.exit(1);
}

for (const [inputFile, info] of Object.entries(client.metafile.inputs)) {
  if (inputFile.startsWith("server/")) {
    console.error(`Client bundle transitively imported server module: ${inputFile}`);
    process.exit(1);
  }
  if (inputFile.startsWith("shared/")) {
    for (const imp of info.imports) {
      if (imp.path.startsWith("client/") || imp.path.startsWith("server/")) {
        console.error(`Shared module ${inputFile} imported runtime module ${imp.path}`);
        process.exit(1);
      }
    }
  }
}

for (const inputFile of Object.keys(server.metafile.inputs)) {
  if (inputFile.startsWith("client/")) {
    console.error(`Server bundle transitively imported client module: ${inputFile}`);
    process.exit(1);
  }
}

// --- Evaluate BOTH compiled CJS bundles against the pinned @getpaseo/plugin + zod SDK ---
const nodeRequire = createRequire(import.meta.url);
const paseoPlugin = await import("@getpaseo/plugin");
const paseoClient = await import("@getpaseo/plugin/client");
const zodMod = await import("zod");
const reactMod = await import("react");
const reactJsxMod = await import("react/jsx-runtime");

function evaluateCjsBundle(code, filename, resolveModule, options = {}) {
  const mod = { exports: {} };
  const sandbox = {
    module: mod,
    exports: mod.exports,
    require: resolveModule,
    ...(options.omitDirname ? {} : { __filename: filename, __dirname: targetDir }),
    process,
    Buffer,
    console,
    setTimeout: globalThis.setTimeout,
    clearTimeout: globalThis.clearTimeout,
    setInterval: globalThis.setInterval,
    clearInterval: globalThis.clearInterval,
    URL,
    TextEncoder: globalThis.TextEncoder,
    TextDecoder: globalThis.TextDecoder,
    Uint8Array,
    DataView,
    ArrayBuffer,
    Map,
    Set,
    AbortController: globalThis.AbortController,
    AbortSignal: globalThis.AbortSignal,
    crypto: globalThis.crypto,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename });
  return { exports: mod.exports, sandbox };
}

// 1. Evaluate compiled SERVER bundle mirroring Paseo v0.18.1's `require`-only bundle factory
//    (NO `__dirname` injected and NO `PASEO_PLUGIN_DATA_DIR` override — uses `$PASEO_HOME/plugin-data/file-port`!).
const { exports: serverExports } = evaluateCjsBundle(
  serverCode,
  "index.server.cjs",
  (spec) => {
    if (spec === "@getpaseo/plugin") return paseoPlugin;
    if (spec === "zod") return zodMod;
    return nodeRequire(spec);
  },
  { omitDirname: true },
);
const serverContribute = serverExports.default ?? serverExports;
assert.equal(typeof serverContribute, "function", "Server bundle must export default contribute()");

const registeredHandlers = new Map();
const tempRoot = await mkdtemp(join(tmpdir(), "fileport-bundle-eval-"));
const tempWorkspace = join(tempRoot, "workspace");
const tempPaseoHome = join(tempRoot, "paseo-home");
await mkdir(tempWorkspace, { recursive: true });
await mkdir(tempPaseoHome, { recursive: true });
await writeFile(join(tempWorkspace, "hello.txt"), "bundle-eval-ok\n", "utf8");

const prevDataDir = process.env.PASEO_PLUGIN_DATA_DIR;
const prevPaseoHome = process.env.PASEO_HOME;
const prevPluginId = process.env.PASEO_PLUGIN_ID;
delete process.env.PASEO_PLUGIN_DATA_DIR;
delete process.env.PASEO_PLUGIN_ID;
process.env.PASEO_HOME = tempPaseoHome;

let serverDispose = null;
try {
  serverDispose = serverContribute({
    registerSettings(def) {
      const defaults = def.schema.parse({});
      return {
        read: async () => ({ status: "ready", revision: "rev-1", values: defaults }),
        subscribe: () => () => {},
      };
    },
    handle(rpc, handler) {
      assert.equal(typeof rpc?.name, "string", "RPC definition must have string name");
      assert.match(rpc.name, /^[a-z][a-z0-9._-]*$/, `Invalid Paseo RPC name: ${rpc.name}`);
      registeredHandlers.set(rpc.name, { rpc, handler });
    },
  });

  // Confirm critical handlers registered
  for (const name of [
    "wire.echo",
    "session.open",
    "dir.list",
    "dir.parent",
    "dir.resolve-path",
    "trash.preview-purge",
    "download.prepare",
    "desktop.pair.begin",
    "desktop.resolve",
    "desktop.open",
  ]) {
    assert.ok(registeredHandlers.has(name), `Expected RPC handler ${name} to be registered`);
  }

  const callRpc = async (name, rawInput) => {
    const entry = registeredHandlers.get(name);
    assert.ok(entry, `Missing handler ${name}`);
    const parsedInput = entry.rpc.input.parse(rawInput);
    const rawOutput = await entry.handler(parsedInput, {
      paseo: {
        workspaces: {
          ref: () => ({
            refresh: async () => ({ workspaceDirectory: tempWorkspace }),
          }),
        },
      },
    });
    return entry.rpc.output.parse(rawOutput);
  };

  // Round-trip wire.echo
  const echoed = await callRpc("wire.echo", new Uint8Array([0x5a]));
  assert.deepEqual(Array.from(echoed), [0x5a]);

  // Round-trip session.open + dir.list
  const opened = await callRpc("session.open", { workspaceId: "wks_eval", protocol: 1 });
  assert.ok(opened.session);
  assert.equal(opened.initialDir.workspaceRelativePath, ".");

  const listed = await callRpc("dir.list", {
    session: opened.session,
    dir: opened.initialDir.dir,
    limit: 50,
    hidden: false,
    sort: "name",
    direction: "asc",
  });
  assert.ok(listed.items.some((item) => item.name === "hello.txt"), "Expected hello.txt in dir.list");

  // Round-trip dir.resolve-path
  const resolved = await callRpc("dir.resolve-path", {
    session: opened.session,
    path: tempWorkspace,
  });
  assert.equal(resolved.status, "ok");

  // Confirm Paseo v0.18.1 `require`-only bundle factory used stable `$PASEO_HOME/plugin-data/file-port`!
  const { stat } = await import("node:fs/promises");
  const expectedStableDataDir = join(tempPaseoHome, "plugin-data", "file-port");
  const stableStat = await stat(expectedStableDataDir);
  assert.equal(stableStat.isDirectory(), true, "Expected stable $PASEO_HOME/plugin-data/file-port store");
} finally {
  if (typeof serverDispose === "function") {
    await serverDispose();
  }
  if (prevDataDir === undefined) delete process.env.PASEO_PLUGIN_DATA_DIR;
  else process.env.PASEO_PLUGIN_DATA_DIR = prevDataDir;
  if (prevPaseoHome === undefined) delete process.env.PASEO_HOME;
  else process.env.PASEO_HOME = prevPaseoHome;
  if (prevPluginId === undefined) delete process.env.PASEO_PLUGIN_ID;
  else process.env.PASEO_PLUGIN_ID = prevPluginId;
  await rm(tempRoot, { recursive: true, force: true });
}

// 2. Evaluate compiled CLIENT bundle, verify all UI/command registrations, AND test the REAL
// registered same-window desktop handoff receiver (fail-closed, expiry rejection, prompt-only)!
const noopComponent = () => null;
const mockModal = Object.assign(noopComponent, { Content: noopComponent });
let mockHandoffPref = {
  status: "ready",
  revision: "rev-1",
  values: { enableSameWindowHandoff: false },
  saving: false,
  saveError: null,
  save: async () => false,
};
const { exports: clientExports, sandbox: clientSandbox } = evaluateCjsBundle(
  clientCode,
  "index.client.cjs",
  (spec) => {
    if (spec === "@getpaseo/plugin") return paseoPlugin;
    if (spec === "@getpaseo/plugin/client") {
      return {
        ...paseoClient,
        useSettings: () => mockHandoffPref,
        useHosts: () => [],
        useWorkspace: () => "",
        useTerminals: () => [],
      };
    }
    if (spec === "@getpaseo/plugin/client/ui") {
      return {
        SidebarRow: noopComponent,
        Icon: noopComponent,
        Modal: mockModal,
        ScrollView: noopComponent,
        FlatList: noopComponent,
        Loading: noopComponent,
        Markdown: noopComponent,
        TextInput: noopComponent,
        SettingsCard: noopComponent,
        SettingsInput: noopComponent,
        SettingsRow: noopComponent,
        SettingsSection: noopComponent,
        SettingsSelect: noopComponent,
        SettingsSwitch: noopComponent,
        useToast: () => ({ show: () => {}, error: () => {} }),
        copyText: async () => {},
      };
    }
    if (spec === "zod") return zodMod;
    if (spec === "react") {
      return {
        ...reactMod,
        useEffect: (effect) => {
          effect();
        },
      };
    }
    if (spec === "react/jsx-runtime") return reactJsxMod;
    if (spec === "react-native") {
      return {
        Platform: { OS: "web" },
        ActivityIndicator: noopComponent,
        Pressable: noopComponent,
        Text: noopComponent,
        View: noopComponent,
      };
    }
    throw new Error(`Unexpected client external import during bundle evaluation: ${spec}`);
  },
);

const clientContribute = clientExports.default ?? clientExports;
assert.equal(typeof clientContribute, "function", "Client bundle must export default contribute()");
assert.ok(clientExports.FILE_PORT_ICON?.svg?.trimStart().startsWith("<svg"), "FILE_PORT_ICON SVG must load cleanly");

const registeredPanels = [];
const registeredScreens = [];
const registeredSidebarItems = [];
const registeredSettings = [];
const registeredCommands = [];
const openedScreens = [];

const clientDispose = clientContribute({
  openScreen: (input) => {
    openedScreens.push(input);
  },
  addWorkspacePanel(spec) {
    registeredPanels.push(spec);
    return () => {};
  },
  addScreen(spec) {
    registeredScreens.push(spec);
    return () => {};
  },
  addSidebarHeaderItem(spec) {
    registeredSidebarItems.push(spec);
    return () => {};
  },
  addSettingsScreen(spec) {
    registeredSettings.push(spec);
    return () => {};
  },
  addCommandCenterItem(spec) {
    registeredCommands.push(spec);
    return () => {};
  },
});

assert.equal(registeredPanels.length, 1);
assert.equal(registeredPanels[0].id, "browser");
assert.deepEqual(Array.from(registeredPanels[0].locations), ["explorer", "workspace"]);
assert.equal(registeredScreens.length, 1);
assert.equal(registeredScreens[0].id, "connections");
assert.equal(registeredSidebarItems.length, 1);
assert.equal(registeredSidebarItems[0].id, "file-port-connections");
assert.equal(registeredSettings.length, 1);
assert.equal(registeredSettings[0].id, "settings");
assert.equal(registeredCommands.length, 2);

// Exercise the REAL registered same-window receiver from index.client.tsx!
const SidebarComp = registeredSidebarItems[0].Component;
SidebarComp({ host: { id: "srv_local_eval", label: "Local" }, currentScreen: null, openScreen: () => {} });
const handoffBus = clientSandbox.__filePortDesktopHandoffBusV1__;
assert.ok(handoffBus && typeof handoffBus.receivers?.get === "function", "Expected handoff bus to be initialized");
const realReceiver = handoffBus.receivers.get("srv_local_eval");
assert.equal(typeof realReceiver, "function", "Expected SidebarItem to register real desktop receiver");

const pendingReq = {
  requestId: "req-eval-01",
  desktopHostId: "srv_local_eval",
  remoteHostId: "srv_remote_eval",
  remoteHostName: "build.example.com",
  remotePath: "/srv/projects/app.ts",
  remoteFlavor: "posix",
  entryKind: "file",
  action: "reveal",
  createdAtMs: Date.now(),
  expiresAtMs: Date.now() + 60_000,
};
handoffBus.pendingRequests.set(pendingReq.requestId, pendingReq);

// 1) Disabled preference -> receiver MUST fail closed and NOT open any screen!
const rejectedDisabled = await realReceiver(pendingReq);
assert.equal(rejectedDisabled.accepted, false);
assert.equal(rejectedDisabled.status, "rejected");
assert.equal(openedScreens.length, 0);

// 2) Enable preference, test expired request -> MUST reject!
mockHandoffPref = {
  ...mockHandoffPref,
  values: { enableSameWindowHandoff: true },
};
SidebarComp({ host: { id: "srv_local_eval", label: "Local" }, currentScreen: null, openScreen: () => {} });
const expiredReq = { ...pendingReq, requestId: "req-eval-expired", expiresAtMs: Date.now() - 1000 };
handoffBus.pendingRequests.set(expiredReq.requestId, expiredReq);
const rejectedExpired = await realReceiver(expiredReq);
assert.equal(rejectedExpired.accepted, false);
assert.equal(rejectedExpired.status, "rejected");
assert.equal(openedScreens.length, 0);

// 3) Valid unexpired request with handoff enabled -> prompt-only Connections screen!
const prompted = await realReceiver(pendingReq);
assert.equal(prompted.accepted, true);
assert.equal(prompted.status, "prompted");
assert.equal(openedScreens.length, 1);
assert.equal(openedScreens[0].screenId, "connections");
assert.equal(openedScreens[0].params.req, pendingReq.requestId);

if (typeof clientDispose === "function") {
  await clientDispose();
}
assert.equal(handoffBus.receivers.has("srv_local_eval"), false, "Dispose must unregister desktop receiver");

console.log(
  `Paseo-compatible CJS bundles OK & evaluated (${targetDir}): client ${size(client)} bytes, server ${size(server)} bytes, ${registeredHandlers.size} RPCs verified.`,
);
