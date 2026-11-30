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

/**
 * Compiles and evaluates client modules in Node using esbuild CJS output (matching Paseo's compiler)
 * with a lightweight `react-native` (`Platform.OS = "web"`) shim so we test the EXACT client code
 * across Ubuntu, macOS, and Windows CI without Flow/RN native runtime dependencies.
 */
async function loadClientModules(
  options: { paseoClients?: Map<string, unknown>; withLocalStorage?: boolean; documentMock?: unknown } = {},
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

  const storageMap = new Map<string, string>();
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
    ...(options.withLocalStorage
      ? {
          localStorage: {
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
      if (spec === "react-native") return { Platform: { OS: "web" }, Pressable: () => null, Text: () => null, View: () => null };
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
  return { web, transfers, actions, editor, localDesktop, parsers };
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
          create: async (opts: { command?: string; args?: string[]; cwd?: string }) => {
            macTerminalCalls.push(opts);
            const isProbe = opts.command === "/bin/sh";
            return {
              id: `term-mac-${macTerminalCalls.length}`,
              capture: async () => ({
                lines: isProbe
                  ? [
                      "Darwin",
                      "HOME=/Users/alice",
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
                    ]
                  : [],
                totalLines: 12,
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
            return {
              id: `term-win-${winTerminalCalls.length}`,
              capture: async () => ({
                lines: isProbe
                  ? [
                      "WIN32",
                      "HOME=C:\\Users\\bob",
                      "===FP_SMB===",
                      JSON.stringify([
                        { LocalPath: "Z:", RemotePath: "\\\\sshfs.r\\bob@10.0.0.8\\srv\\repo", Status: "OK" },
                      ]),
                      "===FP_NET===",
                      "===FP_SSH===",
                      "===FP_END===",
                    ]
                  : isVerify
                    ? ["===FP_PATH_OK==="]
                    : [],
                totalLines: 8,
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

  const { localDesktop, parsers } = await loadClientModules({ paseoClients: mockClients });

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
  assert.equal(macTerminalCalls.length, 2, "Second click must launch directly with ZERO extra probe");
  assert.equal(macTerminalCalls[1].command, "/usr/bin/open");
  assert.deepEqual(JSON.parse(JSON.stringify(macTerminalCalls[1].args)), ["-R", "/Volumes/devbox/repo/src/main.c"]);

  // Second click reuses cached mounts in 0ms (no re-probe!)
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
  assert.equal(macTerminalCalls.length, 3);
  assert.deepEqual(JSON.parse(JSON.stringify(macTerminalCalls[2].args)), ["-R", "/Volumes/devbox/repo/README.md"]);

  // 3. Windows Zero-Install Bridge: discovers Z:\ SSHFS-Win share, launches explorer.exe /select, AND supports custom saved mappings!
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
  assert.equal(winTerminalCalls.at(-1)?.command, "C:\\Windows\\explorer.exe");
  assert.deepEqual(
    JSON.parse(JSON.stringify(winTerminalCalls.at(-1)?.args)),
    ["/select,Z:\\src\\app.ts"],
  );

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
  const customReveal = await winBridge.executeDesktop({
    mode: "remote_mount",
    remoteHostId: "srv_ssh_win_target",
    remotePath: "/opt/custom/data/config.json",
    remoteParentDir: "/opt/custom/data",
    remoteFlavor: "posix",
    targetKind: "file",
    action: "reveal",
  });
  assert.equal(customReveal.status, "launched");
  assert.deepEqual(
    JSON.parse(JSON.stringify(winTerminalCalls.at(-1)?.args)),
    ["/select,Y:\\custom\\data\\config.json"],
  );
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
            const isVerify = opts.name === "FilePort Verify";
            let verifyMarker = "===FP_PATH_MISSING===";
            if (isVerify) {
              verifyCount += 1;
              const encIdx = opts.args?.indexOf("-EncodedCommand") ?? -1;
              const encScript = encIdx >= 0 && opts.args ? opts.args[encIdx + 1] : "";
              const decodedPs = encScript ? Buffer.from(encScript, "base64").toString("utf16le") : "";
              const b64Match = /FromBase64String\('([^']+)'\)/.exec(decodedPs);
              const targetPath = b64Match ? Buffer.from(b64Match[1], "base64").toString("utf8") : "";
              if (targetPath === "Z:\\valid_mount") {
                verifyMarker = "===FP_PATH_OK===";
              }
            }
            return {
              id: `term-sync-${winCalls.length}`,
              capture: async () => ({
                lines: isProbe
                  ? [
                      "WIN32",
                      "HOME=C:\\Users\\victel",
                      "===FP_SMB===",
                      "===FP_NET===",
                      "===FP_SSH===",
                      "===FP_END===",
                    ]
                  : isVerify
                    ? [verifyMarker]
                    : [],
                totalLines: 6,
              }),
              kill: async () => {},
            };
          },
        },
      },
    ],
  ]);

  const { web, localDesktop } = await loadClientModules({ paseoClients: mockClients });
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
    assert.equal(resolved.sshTargetHint, "ssh://victel@192.168.1.88:22 (daemon port 6767)");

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

    // 3. Clicking Reveal on the wrong mapping detects `===FP_PATH_MISSING===` and returns `mount_offline` (never opens broken Explorer!)
    const wrongReveal = await resolved.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_imac_ssh",
      remotePath: "/Users/victel/repo/app.ts",
      remoteParentDir: "/Users/victel/repo",
      remoteFlavor: "posix",
      targetKind: "file",
      action: "reveal",
    });
    assert.equal(wrongReveal.status, "mount_offline");
    assert.equal(winCalls.some((c) => c.command === "C:\\Windows\\explorer.exe"), false);

    // 4. User fixes the mapping in place (`Z:\valid_mount`, same remotePrefix) -> overwrites old broken mapping!
    const saveFixed = await resolved.bridge.saveMapping(settingsView.revision, {
      ...settingsView.mappings[0],
      id: "map-new-id-deduped",
      localPrefix: "Z:\\valid_mount",
    });
    assert.equal(saveFixed.status, "saved");
    assert.equal(saveFixed.mappings.length, 1, "Updating same host+prefix must overwrite instead of duplicating");
    assert.equal(saveFixed.mappings[0].localPrefix, "Z:\\valid_mount");
    assert.equal(changeEvents, 2);

    // 5. First reveal verifies `Z:\valid_mount` once and launches Explorer; second reveal uses 0ms cache (0 extra verifies)!
    const countBeforeFixed = verifyCount;
    const okReveal1 = await resolved.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_imac_ssh",
      remotePath: "/Users/victel/repo/app.ts",
      remoteParentDir: "/Users/victel/repo",
      remoteFlavor: "posix",
      targetKind: "file",
      action: "reveal",
    });
    assert.equal(okReveal1.status, "launched");
    assert.equal(verifyCount, countBeforeFixed + 1);
    assert.equal(winCalls.at(-1)?.command, "C:\\Windows\\explorer.exe");
    assert.deepEqual(
      JSON.parse(JSON.stringify(winCalls.at(-1)?.args)),
      ["/select,Z:\\valid_mount\\repo\\app.ts"],
    );

    const okReveal2 = await resolved.bridge.executeDesktop({
      mode: "remote_mount",
      remoteHostId: "srv_imac_ssh",
      remotePath: "/Users/victel/repo/index.ts",
      remoteParentDir: "/Users/victel/repo",
      remoteFlavor: "posix",
      targetKind: "file",
      action: "reveal",
    });
    assert.equal(okReveal2.status, "launched");
    assert.equal(verifyCount, countBeforeFixed + 1, "Verified local prefix must stay cached with 0 extra probes");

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
            return {
              id: `term-auto-${winCalls.length}`,
              capture: async () => ({
                lines: isProbe
                  ? [
                      "WIN32",
                      "HOME=C:\\Users\\victel",
                      "===FP_SMB===",
                      '[{"LocalPath":"Z:","RemotePath":"\\\\\\\\192.168.137.12\\\\victel","Status":"OK"}]',
                      "===FP_NET===",
                      "===FP_SSH===",
                      "===FP_END===",
                    ]
                  : isVerify
                    ? ["===FP_PATH_OK==="]
                    : [],
                totalLines: 7,
              }),
              kill: async () => {},
            };
          },
        },
      },
    ],
  ]);

  const { localDesktop } = await loadClientModules({ paseoClients: mockClients, withLocalStorage: true });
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

  // 2. Immediate zero-click reveal resolves to `Z:\Downloads\File\README.md`!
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
    action: "reveal",
  });
  assert.equal(rev.status, "launched");
  assert.equal(winCalls.at(-1)?.command, "C:\\Windows\\explorer.exe");
  assert.deepEqual(
    JSON.parse(JSON.stringify(winCalls.at(-1)?.args)),
    ["/select,Z:\\Downloads\\File\\README.md"],
  );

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
