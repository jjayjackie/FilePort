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

  // Confirm critical handlers registered (zero-pairing + direct editor & permanent delete)
  for (const name of [
    "wire.echo",
    "session.open",
    "dir.list",
    "dir.parent",
    "dir.resolve-path",
    "entry.read-text",
    "entry.write-text",
    "entry.delete",
    "trash.preview-purge",
    "download.prepare",
    "desktop.info",
    "desktop.resolve",
    "desktop.open",
    "desktop.execute",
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
        hosts: {
          list: async () => ({
            self: { serverId: "srv_eval", label: "Local" },
            hosts: [
              {
                serverId: "srv_ssh",
                label: "SSH Box",
                targetDescription: "ssh://alice@build.example.com:2222 (daemon port 6767)",
              },
            ],
          }),
        },
      },
    });
    return entry.rpc.output.parse(rawOutput);
  };

  // Round-trip wire.echo
  const echoed = await callRpc("wire.echo", new Uint8Array([0x5a]));
  assert.deepEqual(Array.from(echoed), [0x5a]);

  // Round-trip desktop.info
  const dInfo = await callRpc("desktop.info", {});
  assert.equal(dInfo.selfServerId, "srv_eval");
  assert.equal(dInfo.connectedHosts.length, 1);

  // Round-trip session.open + dir.list + entry.read-text + entry.write-text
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
  const helloEntry = listed.items.find((item) => item.name === "hello.txt");
  assert.ok(helloEntry, "Expected hello.txt in dir.list");

  const readRes = await callRpc("entry.read-text", {
    session: opened.session,
    entry: helloEntry.id,
  });
  assert.equal(readRes.mode, "text");
  assert.equal(readRes.content, "bundle-eval-ok\n");

  const writeRes = await callRpc("entry.write-text", {
    session: opened.session,
    entry: helloEntry.id,
    content: "bundle-eval-updated\n",
    expectedRev: readRes.revision,
    op: "00000000-0000-4000-8000-000000000001",
  });
  assert.equal(writeRes.status, "committed");

  // Round-trip dir.resolve-path
  const resolved = await callRpc("dir.resolve-path", {
    session: opened.session,
    path: tempWorkspace,
  });
  assert.equal(resolved.status, "ok");

  // Confirm Paseo v0.18.1 `require`-only bundle factory used stable `$PASEO_HOME/plugin-data/folder`!
  const { stat } = await import("node:fs/promises");
  const expectedStableDataDir = join(tempPaseoHome, "plugin-data", "folder");
  const stableStat = await stat(expectedStableDataDir);
  assert.equal(stableStat.isDirectory(), true, "Expected stable $PASEO_HOME/plugin-data/folder store");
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
// registered zero-pairing Desktop RPC Bridge (`__filePortDesktopBridgeV2__`) with zero screen jumps!
const noopComponent = () => null;
const mockModal = Object.assign(noopComponent, { Content: noopComponent });
const { exports: clientExports, sandbox: clientSandbox } = evaluateCjsBundle(
  clientCode,
  "index.client.cjs",
  (spec) => {
    if (spec === "@getpaseo/plugin") return paseoPlugin;
    if (spec === "@getpaseo/plugin/client") {
      return {
        ...paseoClient,
        useSettings: () => ({ status: "loading" }),
        useHosts: () => [],
        getPaseoClient: () => {
          throw new Error("No host connected in static bundle check");
        },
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
const openedPanels = [];
const clientRpcCalls = [];

const clientDispose = clientContribute({
  openScreen: (input) => {
    openedScreens.push(input);
  },
  openPanel: (id, opts) => {
    openedPanels.push({ id, opts });
  },
  rpc: async (rpcDef, input) => {
    clientRpcCalls.push({ name: rpcDef.name, input });
    if (rpcDef.name === "desktop.info") {
      return {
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
        selfServerId: "srv_local_eval",
        connectedHosts: [
          {
            serverId: "srv_ssh",
            label: "SSH Box",
            targetDescription: "ssh://alice@build.example.com:2222 (daemon port 6767)",
          },
        ],
      };
    }
    if (rpcDef.name === "desktop.execute") {
      return {
        status: "launched",
        effectiveAction: input.action,
        targetLabel: "Finder",
        resolvedLocalPath: "/Volumes/build/app.ts",
        detail: "/Volumes/build/app.ts",
        reason: null,
        candidates: [],
      };
    }
    return {};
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

assert.equal(
  registeredPanels.length,
  2,
  "Folder Explorer panel and full-tab Folder Compare panel should be registered (native Paseo editor still opens regular files)",
);
assert.equal(registeredPanels[0].id, "browser");
assert.deepEqual(Array.from(registeredPanels[0].locations), ["explorer", "workspace"]);
assert.equal(registeredPanels[1].id, "compare");
assert.deepEqual(Array.from(registeredPanels[1].locations), ["workspace"]);
assert.equal(registeredScreens.length, 0, "Zero standalone plugin screens (no pairing/Connections jump!)");
assert.equal(registeredSidebarItems.length, 0, "Zero global sidebar items");
assert.equal(registeredSettings.length, 1);
assert.equal(registeredSettings[0].id, "settings");
assert.equal(registeredCommands.length, 1);
assert.equal(registeredCommands[0].id, "open-folder-explorer");

// Exercise the REAL registered zero-pairing Desktop RPC Bridge from index.client.tsx!
const desktopRegistry = clientSandbox.__filePortDesktopBridgeV2__;
assert.ok(desktopRegistry && desktopRegistry.bridges instanceof Map, "Expected __filePortDesktopBridgeV2__ registry");
assert.equal(desktopRegistry.bridges.size, 1, "Expected 1 live desktop host bridge registered");
const [liveBridge] = [...desktopRegistry.bridges.values()];
const warmedInfo = await liveBridge.refreshInfo();
assert.equal(warmedInfo?.selfServerId, "srv_local_eval");
const execRes = await liveBridge.executeDesktop({
  mode: "remote_mount",
  remoteHostId: "srv_ssh",
  remotePath: "/srv/app.ts",
  action: "reveal",
});
assert.equal(execRes.status, "launched");
assert.equal(execRes.targetLabel, "Finder");
assert.equal(openedScreens.length, 0, "Zero screen switches during direct desktop execution!");

if (typeof clientDispose === "function") {
  await clientDispose();
}
assert.equal(desktopRegistry.bridges.size, 0, "Dispose must unregister desktop bridge");

console.log(
  `Paseo-compatible CJS bundles OK & evaluated (${targetDir}): client ${size(client)} bytes, server ${size(server)} bytes, ${registeredHandlers.size} RPCs verified.`,
);
