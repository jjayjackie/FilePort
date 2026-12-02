import { build } from "esbuild";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import * as zodMod from "zod";
import type { RegisteredDesktopHostBridge } from "../../client/web";
import { parseGioMountList } from "../../shared/mount-parsers";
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

function makeCaps(os: "darwin" | "win32" | "linux", hostname: string, hasGui = true): HostCapabilities {
  return {
    hostInstanceId: "a".repeat(64),
    os,
    pathFlavor: os === "win32" ? "win32" : "posix",
    hostname,
    homePath: os === "win32" ? "C:\\Users\\alice" : "/Users/alice",
    allowWiderRootGrants: true,
    supportsNativeDesktopOpen: hasGui,
    desktopOpenUnavailableReason: hasGui ? null : "headless",
    availableTerminals: hasGui ? (os === "win32" ? ["wt"] : os === "linux" ? ["alacritty"] : ["Terminal"]) : [],
    fileManagerLabel: os === "win32" ? "explorer" : os === "linux" ? "files" : "finder",
  };
}

function makeVerifyLines(
  opts: { command?: string; args?: string[] },
  probeLines: readonly string[],
): string[] {
  const args = opts.args ?? [];
  const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
  const target = args[3] ?? "";
  const prefix = args[4] ?? "";
  const mountpoint = args[5] ?? "";
  const extras = args.slice(6);
  const parts = [`T=${b64(target)}`, `P=${b64(prefix)}`, `M=${b64(mountpoint)}`, "TD=52"];
  for (const mp of extras) {
    if (mp) parts.push(`E=${b64(mp)}:${b64(mp)}`);
  }
  const mntIdx = probeLines.indexOf("===FP_MNT===");
  const gioIdx = probeLines.indexOf("===FP_GIO===");
  const gvfsIdx = probeLines.indexOf("===FP_GVFS===");
  const sshIdx = probeLines.indexOf("===FP_SSH===");
  if (mntIdx >= 0) {
    const mntEnd = gioIdx >= 0 ? gioIdx : probeLines.length;
    const mntText = probeLines.slice(mntIdx + 1, mntEnd).join("\n");
    const gioText = gioIdx >= 0 ? probeLines.slice(gioIdx + 1, gvfsIdx >= 0 ? gvfsIdx : probeLines.length).join("\n") : "";
    const gvfsText = gvfsIdx >= 0 ? probeLines.slice(gvfsIdx + 1, sshIdx >= 0 ? sshIdx : probeLines.length).join("\n") : "";
    parts.push("MO=linux", "MTOK=1", `MT=${b64(mntText)}`, `MG=${b64(gioText)}`, `MV=${b64(gvfsText)}`);
  }
  return [`===FP_VERIFY_OK===${parts.join("|")}===FP_VERIFY_END===`];
}

function extractPosixLaunchReq(opts: { command?: string; args?: string[] }): {
  action: string;
  lexicalTarget: string;
  expectedCanonicalTarget: string;
  lexicalMountpoint: string;
  expectedCanonicalMountpoint: string;
  expectedGvfsUri: string;
} | null {
  const args = opts.args ?? [];
  if (opts.command !== "/bin/sh" || args[2] !== "fp-launch") return null;
  return {
    action: args[4] ?? "",
    lexicalTarget: args[7] ?? "",
    expectedCanonicalTarget: args[8] ?? "",
    lexicalMountpoint: args[11] ?? "",
    expectedCanonicalMountpoint: args[12] ?? "",
    expectedGvfsUri: args[18] ?? "",
  };
}

async function loadZeroInstallBundle(options: {
  navigatorMock?: { platform?: string; userAgent?: string };
  initialLocalStorage?: Record<string, string>;
  paseoClients?: Map<string, unknown>;
  paseoDesktop?: { invoke: (command: string, args?: Record<string, unknown>) => Promise<unknown> };
}) {
  const [webBuild, localBuild] = await Promise.all([
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["client/web.ts"],
      bundle: true,
      write: false,
      format: "cjs",
      platform: "neutral",
      target: "es2020",
      mainFields: ["module", "main"],
      external: ["react-native", "@getpaseo/plugin", "@getpaseo/plugin/client", "zod"],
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
      external: ["react-native", "@getpaseo/plugin", "@getpaseo/plugin/client", "zod", "./web"],
    }),
  ]);

  const storageMap = new Map<string, string>(Object.entries(options.initialLocalStorage ?? {}));
  const localStorageMock = {
    getItem: (k: string) => storageMap.get(k) ?? null,
    setItem: (k: string, v: string) => {
      storageMap.set(k, String(v));
    },
    removeItem: (k: string) => {
      storageMap.delete(k);
    },
  };

  const sandbox: Record<string, unknown> = {
    console,
    Buffer,
    URL,
    URLSearchParams,
    TextEncoder,
    TextDecoder,
    crypto: globalThis.crypto,
    setTimeout,
    clearTimeout,
    Promise,
    Uint8Array,
    Map,
    Set,
    WeakMap,
    navigator: options.navigatorMock ?? { platform: "Linux x86_64", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" },
    localStorage: localStorageMock,
    btoa: (s: string) => Buffer.from(s, "binary").toString("base64"),
    atob: (s: string) => Buffer.from(s, "base64").toString("binary"),
    ...(options.paseoDesktop ? { paseoDesktop: options.paseoDesktop } : {}),
  };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;

  const paseoClientMod = {
    getPaseoClient: (serverId: string) => {
      const c = options.paseoClients?.get(serverId);
      if (!c) throw new Error(`No mock Paseo client for ${serverId}`);
      return c;
    },
    defineRpc: (d: unknown) => d,
    defineSettings: (d: unknown) => d,
    defineTranslations: (d: unknown) => d,
  };

  const webModObj = { exports: {} as Record<string, unknown> };
  const runModule = (code: string, filename: string, extraRequire?: (spec: string) => unknown) => {
    const modObj = { exports: {} as Record<string, unknown> };
    const req = (spec: string) => {
      if (extraRequire) {
        const hit = extraRequire(spec);
        if (hit !== undefined) return hit;
      }
      if (spec === "react-native") return { Platform: { OS: "web" }, Linking: {} };
      if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client") return paseoClientMod;
      if (spec === "zod") return zodMod;
      throw new Error(`Unexpected require(${spec}) in ${filename}`);
    };
    const fn = vm.runInNewContext(`(function(require, module, exports){${code}\n})`, sandbox, { filename });
    fn(req, modObj, modObj.exports);
    return modObj.exports;
  };

  webModObj.exports = runModule(webBuild.outputFiles[0].text, "r14-web.cjs");
  const localExports = runModule(localBuild.outputFiles[0].text, "r14-local.cjs", (spec) =>
    spec === "./web" ? webModObj.exports : undefined,
  );

  return {
    web: webModObj.exports as typeof import("../../client/web"),
    localDesktop: localExports as typeof import("../../client/local-desktop"),
    storageMap,
  };
}

test("Round 14 #1: autoMaterializeMountMappings and map-auto-* revalidation enforce exact export rules when mount.remotePrefix is known", async () => {
  let probeExistCalls = 0;
  let launchCalls = 0;
  let winProbeLines = [
    "WIN32",
    "HOME=C:\\Users\\alice",
    "GUI=1",
    "===FP_SMB===",
    JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\wrong-share", Status: "OK" }]),
    "===FP_NET===",
    "===FP_VOL_OK=1===",
    "===FP_VOL===",
    "===FP_SSH===",
    "===FP_END===",
  ];

  const env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_r14_1",
          label: "Win R14-1",
          connections: [{ id: "pipe-1", type: "directPipe", path: "\\\\.\\pipe\\paseo-r14-1" }],
        },
        {
          serverId: "srv_rem_r14_1",
          label: "Remote R14-1",
          connections: [{ id: "tcp-1", type: "directTcp", endpoint: "192.168.137.12:6767" }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_r14_1",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_r14_1", label: "Win R14-1" },
              hosts: [{ serverId: "srv_rem_r14_1", label: "Remote R14-1" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_r14_1", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_r14_1", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string }) => {
              if (opts.name === "FilePort Probe") {
                return { id: "probe", capture: async () => ({ lines: winProbeLines, totalLines: winProbeLines.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort AutoMap") {
                probeExistCalls += 1;
                return {
                  id: "prefix-probe",
                  capture: async () => ({ lines: ["===FP_MATCH_IDX=0==="], totalLines: 1 }),
                  kill: async () => {},
                };
              }
              launchCalls += 1;
              return { id: "launch", capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });

  const target = await env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_r14_1",
    hosts: [
      { serverId: "srv_win_r14_1", label: "Win R14-1", status: "online" },
      { serverId: "srv_rem_r14_1", label: "Remote R14-1", status: "online" },
    ],
  });
  assert.equal(target.kind, "remote_bridge");
  if (target.kind !== "remote_bridge") throw new Error("unreachable");

  // 1a. SMB mount has known nonmatching export `/wrong-share` for `/Users/alice/repo/README.md`:
  //     autoMaterializeMountMappings MUST NOT probe or save a guessed prefix!
  const matNonMatching = await env.localDesktop.autoMaterializeMountMappings({
    bridge: target.bridge,
    remoteHostId: "srv_rem_r14_1",
    remoteHostLabel: "Remote R14-1",
    remoteHomePath: "/Users/alice",
    workspaceRootPath: "/Users/alice/repo",
    sampleRemotePath: "/Users/alice/repo/README.md",
    remoteFlavor: "posix",
  });
  assert.equal(matNonMatching.addedCount, 0, "Known nonmatching export MUST NOT auto-materialize a guessed prefix");
  assert.equal(probeExistCalls, 0, "Known nonmatching export MUST NOT run fallback existence probe");

  // 1b. Pre-existing tampered/stale `map-auto-*` pointing Z:\ (`\wrong-share`) to `/Users/alice/repo`:
  //     direct resolver MUST revalidate against the live mount's export and refuse to use it!
  const disc = await target.bridge.discoverMounts(false);
  const wrongMount = disc.mounts[0]!;
  const initList = await target.bridge.listMappings();
  const seeded = await target.bridge.saveMapping(initList.revision, {
    id: "map-auto-guessed-bad",
    desktopHostId: "srv_win_r14_1",
    remoteHostId: "srv_rem_r14_1",
    remoteHostLabel: "Remote R14-1",
    remotePrefix: "/Users/alice/repo",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "Z:\\",
    protocol: "smb",
    mountIdentity: wrongMount.mountId,
    sshHost: null,
    sshUser: null,
    sshPort: null,
    enabled: true,
  });
  assert.equal(seeded.status, "saved");
  const blockedExec = await target.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_rem_r14_1",
    remoteHostName: "Remote R14-1",
    remoteHomePath: "/Users/alice",
    remotePath: "/Users/alice/repo/README.md",
    remoteParentDir: "/Users/alice/repo",
    targetKind: "file",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
  });
  assert.equal(
    blockedExec.status,
    "unbound",
    `Saved map-auto-* with nonmatching export MUST be rejected during revalidation, got: ${JSON.stringify(blockedExec)}`,
  );
  assert.equal(launchCalls, 0);

  // 1c. Home-relative SSHFS-Win mount with `!mount.remotePrefix` (`\\sshfs\alice@192.168.137.12`)
  //     and no `remoteHomePath` STILL allows fallback probing!
  winProbeLines = [
    "WIN32",
    "HOME=C:\\Users\\alice",
    "GUI=1",
    "===FP_SMB===",
    JSON.stringify([{ LocalPath: "Y:", RemotePath: "\\\\sshfs\\alice@192.168.137.12", Status: "OK" }]),
    "===FP_NET===",
    "===FP_VOL_OK=1===",
    "===FP_VOL===",
    "===FP_SSH===",
    "===FP_END===",
  ];
  await target.bridge.discoverMounts(true);
  const matUnknownExport = await env.localDesktop.autoMaterializeMountMappings({
    bridge: target.bridge,
    remoteHostId: "srv_rem_r14_1",
    remoteHostLabel: "Remote R14-1",
    sampleRemotePath: "/home/alice/repo/README.md",
    remoteFlavor: "posix",
  });
  assert.equal(probeExistCalls, 1, "Mount with !mount.remotePrefix should still run fallback existence probe");
  assert.equal(matUnknownExport.addedCount, 1);
});

test("Round 14 #2: GVFS mount-root URI is used consistently across parseGioMountList, path translation, and FUSE verification", async () => {
  const realGioSample = [
    "Mount(0): sftp on prod.internal -> sftp://alice@prod.internal/",
    "  Type: GDaemonMount",
    "  default_location=sftp://alice@prod.internal/home/alice",
    "  can_unmount=1",
  ].join("\n");
  const shareDir = "/run/user/1000/gvfs/sftp:host=prod.internal,user=alice";
  const parsed = parseGioMountList(realGioSample, () => shareDir);
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].remotePrefix, "/", "Mount root / must take precedence over default_location /home/alice");
  assert.equal(parsed[0].remoteUri, "sftp://alice@prod.internal/");
  assert.equal(parsed[0].localMountpoint, shareDir);

  const probeLines = [
    "Linux",
    "HOME=/home/alice",
    "GUI=1",
    "===FP_MNT_OK=1===",
    "===FP_MNT===",
    "21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
    "91 21 0:52 / /run/user/1000/gvfs rw,nosuid,nodev shared:18 - fuse.gvfsd-fuse gvfsd-fuse rw",
    "===FP_GIO===",
    realGioSample,
    "===FP_GVFS===",
    shareDir,
    "===FP_SSH===",
    "===FP_END===",
  ];

  const launchOpts: Array<{ command?: string; args?: string[] }> = [];
  const env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Linux x86_64", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_lin_r14_2",
          label: "Linux R14-2",
          connections: [{ id: "sock-2", type: "directSocket", path: "/tmp/paseo-r14-2.sock" }],
        },
        {
          serverId: "srv_prod_r14_2",
          label: "Prod R14-2",
          connections: [{ id: "ssh-2", type: "remoteSsh", host: "alice@prod.internal", daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_lin_r14_2",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_lin_r14_2", label: "Linux R14-2" },
              hosts: [{ serverId: "srv_prod_r14_2", label: "Prod R14-2" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_2", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
            }),
            create: async () => ({ id: "wks_2", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              if (opts.name === "FilePort Probe") {
                return { id: "probe-2", capture: async () => ({ lines: probeLines, totalLines: probeLines.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                const v = makeVerifyLines(opts, probeLines);
                return { id: "verify-2", capture: async () => ({ lines: v, totalLines: v.length }), kill: async () => {} };
              }
              launchOpts.push(opts);
              return { id: "launch-2", capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });

  const target = await env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_prod_r14_2",
    hosts: [
      { serverId: "srv_lin_r14_2", label: "Linux R14-2", status: "online" },
      { serverId: "srv_prod_r14_2", label: "Prod R14-2", status: "online" },
    ],
  });
  assert.equal(target.kind, "remote_bridge");
  if (target.kind !== "remote_bridge") throw new Error("unreachable");

  // With mount root `/` and default_location `/home/alice`, `/home/alice/project` MUST map to
  // `<shareDir>/home/alice/project` (NEVER `<shareDir>/project`!) and verify against `sftp://alice@prod.internal/`!
  const res = await target.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_prod_r14_2",
    remoteHostName: "prod.internal",
    remoteHomePath: "/home/alice",
    remotePath: "/home/alice/project",
    remoteParentDir: "/home/alice/project",
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "alice@prod.internal",
    terminalId: "alacritty",
  });
  assert.equal(res.status, "launched");
  assert.equal(res.resolvedLocalPath, `${shareDir}/home/alice/project`);
  assert.equal(launchOpts.length, 1);
  const req = extractPosixLaunchReq(launchOpts[0]);
  assert.ok(req);
  assert.equal(req.lexicalTarget, `${shareDir}/home/alice/project`);
  assert.equal(req.lexicalMountpoint, shareDir);
  assert.equal(req.expectedGvfsUri, "sftp://alice@prod.internal/");
});

test("Round 14 #4: directPipe strictly requires local Windows pipe namespace and classifies remote UNC pipes as remote", async () => {
  let remoteWorkspaceCreates = 0;
  const env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_remote_pipe",
          label: "Remote Pipe Host",
          connections: [{ id: "p-rem", type: "directPipe", path: "\\\\remotehost\\pipe\\paseo" }],
        },
        {
          serverId: "srv_cur_4",
          label: "Current Host",
          connections: [{ id: "ssh-4", type: "remoteSsh", host: "alice@prod.internal", daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_remote_pipe",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_remote_pipe", label: "Remote Pipe Host" },
              hosts: [{ serverId: "srv_cur_4", label: "Current Host" }],
            }),
          },
          workspaces: {
            list: async () => ({ entries: [] }),
            create: async () => {
              remoteWorkspaceCreates += 1;
              return { id: "wks_should_not_create", directory: "C:\\Windows" };
            },
          },
          terminals: { create: async () => { throw new Error("must not spawn"); } },
        },
      ],
    ]),
  });

  const parsed = env.web.parsePaseoDaemonRegistryJson(
    JSON.stringify([
      { serverId: "local-dot", connections: [{ id: "1", type: "directPipe", path: "\\\\.\\pipe\\paseo" }] },
      { serverId: "local-q", connections: [{ id: "2", type: "directPipe", path: "\\\\?\\pipe\\paseo-2" }] },
      { serverId: "local-fwd-dot", connections: [{ id: "3", type: "directPipe", path: "//./pipe/paseo-3" }] },
      { serverId: "local-fwd-q", connections: [{ id: "4", type: "directPipe", path: "//?/PIPE/paseo-4" }] },
      { serverId: "remote-unc", connections: [{ id: "5", type: "directPipe", path: "\\\\remotehost\\pipe\\paseo" }] },
      { serverId: "remote-fwd", connections: [{ id: "6", type: "directPipe", path: "//10.20.30.40/pipe/paseo" }] },
      { serverId: "remote-loopname", connections: [{ id: "7", type: "directPipe", path: "\\\\localhost\\pipe\\paseo" }] },
      { serverId: "bad-empty-name", connections: [{ id: "8", type: "directPipe", path: "\\\\.\\pipe\\" }] },
      { serverId: "bad-relative", connections: [{ id: "9", type: "directPipe", path: "paseo-pipe" }] },
    ]),
  );

  assert.equal(parsed.get("local-dot")?.isLoopback, true);
  assert.equal(parsed.get("local-q")?.isLoopback, true);
  assert.equal(parsed.get("local-fwd-dot")?.isLoopback, true);
  assert.equal(parsed.get("local-fwd-q")?.isLoopback, true);
  assert.equal(parsed.get("remote-unc")?.isLoopback, false);
  assertDeepEqualPlain(parsed.get("remote-unc")?.addresses, ["remotehost"]);
  assert.equal(parsed.get("remote-fwd")?.isLoopback, false);
  assertDeepEqualPlain(parsed.get("remote-fwd")?.addresses, ["10.20.30.40"]);
  assert.equal(parsed.get("remote-loopname")?.isLoopback, false);
  assert.equal(parsed.get("bad-empty-name"), undefined);
  assert.equal(parsed.get("bad-relative"), undefined);

  // Remote directPipe MUST NEVER authorize automatic zero-install desktop detection or workspace creation!
  const resolved = await env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_cur_4",
    hosts: [
      { serverId: "srv_remote_pipe", label: "Remote Pipe Host", status: "online" },
      { serverId: "srv_cur_4", label: "Current Host", status: "online" },
    ],
  });
  assert.equal(resolved.kind, "none", "Remote directPipe host must NOT be selected as local desktop");
  assert.equal(remoteWorkspaceCreates, 0, "Remote directPipe host must NEVER trigger automatic workspace creation");
});

test("Round 14 #5 & #8: client SSH port compatibility (explicit & default-22) and URI-only GVFS exclusion before native-terminal ranking", async () => {
  const gvfsShare2223 = "/run/user/1000/gvfs/sftp:host=portbox.internal,port=2223,user=alice";
  let probeVariant: "port2223" | "uri_plus_local" | "uri_only" = "port2223";
  const makeProbe = (): string[] => {
    if (probeVariant === "port2223") {
      return [
        "Linux",
        "HOME=/home/alice",
        "GUI=1",
        "===FP_MNT_OK=1===",
        "===FP_MNT===",
        "21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
        "91 21 0:52 / /run/user/1000/gvfs rw,nosuid,nodev shared:18 - fuse.gvfsd-fuse gvfsd-fuse rw",
        "===FP_GIO===",
        "Mount(0): sftp on portbox.internal -> sftp://alice@portbox.internal:2223/",
        "  Type: GDaemonMount",
        "===FP_GVFS===",
        gvfsShare2223,
        "===FP_SSH===",
        "===FP_END===",
      ];
    }
    return [
      "Linux",
      "HOME=/home/alice",
      "GUI=1",
      "===FP_MNT_OK=1===",
      "===FP_MNT===",
      "21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
      ...(probeVariant === "uri_plus_local"
        ? ["78 21 0:43 / /mnt/uribox rw,nosuid,nodev shared:12 - fuse.sshfs alice@uribox.internal:/srv/repo rw"]
        : []),
      "===FP_GIO===",
      "Mount(0): sftp uri only -> sftp://alice@uribox.internal/srv/repo",
      "  Type: GDaemonMount",
      "===FP_GVFS===",
      "===FP_SSH===",
      "===FP_END===",
    ];
  };

  let launches = 0;
  const env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Linux x86_64", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_lin_58",
          label: "Linux 58",
          connections: [{ id: "sock-58", type: "directSocket", path: "/tmp/paseo-58.sock" }],
        },
        {
          serverId: "srv_p2222",
          label: "Port 2222",
          connections: [{ id: "ssh-2222", type: "remoteSsh", host: "alice@portbox.internal", sshPort: 2222, daemonPort: 6767 }],
        },
        {
          serverId: "srv_p22",
          label: "Port 22",
          connections: [{ id: "ssh-22", type: "remoteSsh", host: "alice@portbox.internal", daemonPort: 6767 }],
        },
        {
          serverId: "srv_p2223",
          label: "Port 2223",
          connections: [{ id: "ssh-2223", type: "remoteSsh", host: "alice@portbox.internal", sshPort: 2223, daemonPort: 6767 }],
        },
        {
          serverId: "srv_uribox",
          label: "UriBox",
          connections: [{ id: "ssh-uri", type: "remoteSsh", host: "alice@uribox.internal", daemonPort: 6767 }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_lin_58",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_lin_58", label: "Linux 58" },
              hosts: [
                { serverId: "srv_p2222", label: "Port 2222" },
                { serverId: "srv_p22", label: "Port 22" },
                { serverId: "srv_p2223", label: "Port 2223" },
                { serverId: "srv_uribox", label: "UriBox" },
              ],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_58", name: "FilePort Desktop Bridge", workspaceDirectory: "/tmp" }],
            }),
            create: async () => ({ id: "wks_58", directory: "/tmp" }),
          },
          terminals: {
            create: async (opts: { name?: string; command?: string; args?: string[] }) => {
              const p = makeProbe();
              if (opts.name === "FilePort Probe") {
                return { id: "probe-58", capture: async () => ({ lines: p, totalLines: p.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                const v = makeVerifyLines(opts, p);
                return { id: "verify-58", capture: async () => ({ lines: v, totalLines: v.length }), kill: async () => {} };
              }
              launches += 1;
              return { id: `launch-58-${launches}`, capture: async () => ({ lines: ["===FP_LAUNCH_OK==="], totalLines: 1 }), kill: async () => {} };
            },
          },
        },
      ],
    ]),
  });

  const hosts = [
    { serverId: "srv_lin_58", label: "Linux 58", status: "online" as const },
    { serverId: "srv_p2222", label: "Port 2222", status: "online" as const },
    { serverId: "srv_p22", label: "Port 22", status: "online" as const },
    { serverId: "srv_p2223", label: "Port 2223", status: "online" as const },
    { serverId: "srv_uribox", label: "UriBox", status: "online" as const },
  ];
  const target = await env.localDesktop.resolveDesktopExecutionTarget({ currentHostId: "srv_p2222", hosts });
  assert.equal(target.kind, "remote_bridge");
  if (target.kind !== "remote_bridge") throw new Error("unreachable");

  // #5a: Mount on port 2223 MUST NOT satisfy port-2222 or default-22 profiles (direct OR auto-materialize)!
  const exec2222 = await target.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_p2222",
    remoteHostName: "portbox.internal",
    remotePath: "/srv/repo",
    remoteParentDir: "/srv/repo",
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "ssh://alice@portbox.internal:2222",
  });
  assert.equal(exec2222.status, "unbound", "Port 2223 mount MUST NOT satisfy port 2222 profile");

  const exec22 = await target.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_p22",
    remoteHostName: "portbox.internal",
    remotePath: "/srv/repo",
    remoteParentDir: "/srv/repo",
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "ssh://alice@portbox.internal",
  });
  assert.equal(exec22.status, "unbound", "Port 2223 mount MUST NOT satisfy default-22 profile");

  const mat2222 = await env.localDesktop.autoMaterializeMountMappings({
    bridge: target.bridge,
    remoteHostId: "srv_p2222",
    remoteHostLabel: "Port 2222",
    remoteHostName: "portbox.internal",
    sshTargetHint: "ssh://alice@portbox.internal:2222",
    remoteFlavor: "posix",
  });
  assert.equal(mat2222.addedCount, 0, "autoMaterializeMountMappings MUST skip port-mismatched SSH mount");

  // #5b: Matching port 2223 materializes and launches cleanly!
  const mat2223 = await env.localDesktop.autoMaterializeMountMappings({
    bridge: target.bridge,
    remoteHostId: "srv_p2223",
    remoteHostLabel: "Port 2223",
    remoteHostName: "portbox.internal",
    sshTargetHint: "ssh://alice@portbox.internal:2223",
    remoteFlavor: "posix",
  });
  assert.equal(mat2223.addedCount, 1);
  const exec2223 = await target.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_p2223",
    remoteHostName: "portbox.internal",
    remotePath: "/srv/repo",
    remoteParentDir: "/srv/repo",
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "ssh://alice@portbox.internal:2223",
  });
  assert.equal(exec2223.status, "launched");

  // #8a: URI-only GVFS mount alongside usable local SSHFS mount -> open-native-terminal picks local without ambiguity!
  probeVariant = "uri_plus_local";
  await target.bridge.discoverMounts(true);
  const mixedRes = await target.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_uribox",
    remoteHostName: "uribox.internal",
    remotePath: "/srv/repo/src",
    remoteParentDir: "/srv/repo/src",
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "ssh://alice@uribox.internal",
  });
  assert.equal(mixedRes.status, "launched", "Local SSHFS mount must win over URI-only GVFS with zero ambiguity");
  assert.equal(mixedRes.resolvedLocalPath, "/mnt/uribox/src");

  // #8b: ONLY URI-only GVFS mount -> open-native-terminal returns `unbound` (NOT `unavailable`) so panel falls back to SSH!
  probeVariant = "uri_only";
  await target.bridge.discoverMounts(true);
  const uriOnlyRes = await target.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_uribox",
    remoteHostName: "uribox.internal",
    remotePath: "/srv/repo/src",
    remoteParentDir: "/srv/repo/src",
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    sshTargetHint: "ssh://alice@uribox.internal",
  });
  assert.equal(
    uriOnlyRes.status,
    "unbound",
    `URI-only GVFS mount alone MUST return unbound for open-native-terminal so panel tries SSH, got: ${JSON.stringify(uriOnlyRes)}`,
  );
});

test("Round 14 #6: registered Tier 2 rechecks live peer membership & freshness after final await and builds SSH hint from that snapshot", async () => {
  let invokeHook: (() => void) | null = null;
  let statusStep = 0;
  const stepEnv = await loadZeroInstallBundle({
    navigatorMock: { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        { serverId: "srv_mac_t2", connections: [{ id: "s1", type: "directSocket", path: "/tmp/t2-a.sock" }] },
        { serverId: "srv_mac_other", connections: [{ id: "s2", type: "directSocket", path: "/tmp/t2-b.sock" }] },
      ]),
    },
    paseoDesktop: {
      invoke: async (cmd: string) => {
        if (cmd !== "desktop_daemon_status") return null;
        statusStep += 1;
        // Calls 1 & 2 are initial + post-refresh reads (return null so Tier 1 sees 2 loopback candidates and falls through to Tier 2).
        // Call 3 is Tier 2's final locality await inside `returnAutomaticRemote`: fire concurrent refresh hook and confirm locality!
        if (statusStep === 3) {
          invokeHook?.();
          return { serverId: "srv_mac_t2", status: "running" };
        }
        return null;
      },
    },
  });

  const makeRegisteredPeerBridge = (initialDesc: string) => {
    const b: RegisteredDesktopHostBridge = {
      key: "reg-mac-t2",
      hostId: "srv_mac_t2",
      label: "Mac T2",
      cachedInfo: {
        capabilities: makeCaps("darwin", "MAC-T2"),
        selfServerId: "srv_mac_t2",
        connectedHosts: [{ serverId: "srv_rem_t2", label: "Rem T2", targetDescription: initialDesc }],
      },
      cachedInfoRefreshedAt: Date.now(),
      refreshInfoWithStatus: async () => ({
        status: "ok" as const,
        info: b.cachedInfo!,
        refreshedAt: b.cachedInfoRefreshedAt ?? Date.now(),
      }),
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
        mounts: [],
        scannedAt: new Date().toISOString(),
        capabilities: makeCaps("darwin", "MAC-T2"),
      }),
      listMappings: async () => ({ revision: "rev-1", mappings: [] }),
      saveMapping: async () => ({ status: "saved", revision: "rev-2", mappings: [] }),
      removeMapping: async () => ({ status: "saved", revision: "rev-2", mappings: [] }),
    };
    return b;
  };

  const hostsTwo = [
    { serverId: "srv_mac_t2", label: "Mac T2", status: "online" as const },
    { serverId: "srv_mac_other", label: "Mac Other", status: "online" as const },
    { serverId: "srv_rem_t2", label: "Rem T2", status: "online" as const },
  ];

  const runTier2Case = async (onFinalAwait: (b: RegisteredDesktopHostBridge) => void) => {
    statusStep = 0;
    stepEnv.localDesktop.clearZeroInstallDesktopCache();
    stepEnv.storageMap.set(
      "@paseo:daemon-registry",
      JSON.stringify([
        { serverId: "srv_mac_t2", connections: [{ id: "s1", type: "directSocket", path: "/tmp/t2-a.sock" }] },
        { serverId: "srv_mac_other", connections: [{ id: "s2", type: "directSocket", path: "/tmp/t2-b.sock" }] },
      ]),
    );
    const b1 = makeRegisteredPeerBridge("ssh://old@10.1.1.1:2222");
    const b2: RegisteredDesktopHostBridge = {
      ...makeRegisteredPeerBridge("ssh://unused@10.0.0.1"),
      key: "reg-mac-other-s",
      hostId: "srv_mac_other",
      label: "Mac Other",
      cachedInfo: {
        capabilities: makeCaps("darwin", "MAC-OTHER"),
        selfServerId: "srv_mac_other",
        connectedHosts: [],
      },
      cachedInfoRefreshedAt: Date.now(),
    };
    let peerReads = 0;
    const origHosts = b1.cachedInfo!.connectedHosts;
    Object.defineProperty(b1.cachedInfo!, "connectedHosts", {
      configurable: true,
      enumerable: true,
      get: () => {
        peerReads += 1;
        if (peerReads === 1) {
          // Tier 2 just collected `b1`; drop registry so `returnAutomaticRemote` awaits `desktop_daemon_status`!
          stepEnv.storageMap.delete("@paseo:daemon-registry");
        }
        return origHosts;
      },
    });
    invokeHook = () => onFinalAwait(b1);
    const u1 = stepEnv.web.registerDesktopHostBridge(b1);
    const u2 = stepEnv.web.registerDesktopHostBridge(b2);
    try {
      return await stepEnv.localDesktop.resolveDesktopExecutionTarget({
        currentHostId: "srv_rem_t2",
        hosts: hostsTwo,
        forceRefresh: true,
      });
    } finally {
      u1();
      u2();
    }
  };

  // 6a: Concurrent refresh removes `srv_rem_t2` from `connectedHosts` during Tier 2's final await -> MUST NOT return bridge!
  const removedPeerRes = await runTier2Case((b) => {
    b.cachedInfo = {
      capabilities: makeCaps("darwin", "MAC-T2"),
      selfServerId: "srv_mac_t2",
      connectedHosts: [],
    };
    b.cachedInfoRefreshedAt = Date.now();
  });
  assert.equal(removedPeerRes.kind, "none", "Tier 2 MUST reject registered bridge when concurrent refresh removes peer");

  // 6b: Concurrent refresh fails and invalidates freshness (`cachedInfoRefreshedAt = 0`) -> MUST NOT return bridge!
  const staleFreshRes = await runTier2Case((b) => {
    b.cachedInfoRefreshedAt = 0;
  });
  assert.equal(staleFreshRes.kind, "none", "Tier 2 MUST reject registered bridge when concurrent refresh invalidates freshness");

  // 6c: Concurrent refresh updates `targetDescription` -> MUST build `sshTargetHint` from THAT updated snapshot!
  const updatedHintRes = await runTier2Case((b) => {
    b.cachedInfo = {
      capabilities: makeCaps("darwin", "MAC-T2"),
      selfServerId: "srv_mac_t2",
      connectedHosts: [{ serverId: "srv_rem_t2", label: "Rem T2", targetDescription: "ssh://fresh@10.2.2.2:2299" }],
    };
    b.cachedInfoRefreshedAt = Date.now();
  });
  assert.equal(updatedHintRes.kind, "remote_bridge");
  if (updatedHintRes.kind === "remote_bridge") {
    assert.equal(
      updatedHintRes.sshTargetHint,
      "ssh://fresh@10.2.2.2:2299",
      "Tier 2 MUST construct sshTargetHint from the post-await live snapshot, not the earlier snapshot",
    );
  }
});

test("Round 14 #7: Windows MAX_PATH working-directory handoff verifies short path or returns PATH_TOO_LONG -> unavailable", async () => {
  const winProbeLines = [
    "WIN32",
    "HOME=C:\\Users\\alice",
    "GUI=1",
    "===FP_SMB===",
    JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\alice", Status: "OK" }]),
    "===FP_NET===",
    "===FP_VOL_OK=1===",
    "===FP_VOL===",
    "===FP_SSH===",
    "===FP_END===",
  ];

  const env = await loadZeroInstallBundle({
    navigatorMock: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    initialLocalStorage: {
      "@paseo:daemon-registry": JSON.stringify([
        {
          serverId: "srv_win_r14_7",
          label: "Win R14-7",
          connections: [{ id: "pipe-7", type: "directPipe", path: "\\\\.\\pipe\\paseo-r14-7" }],
        },
        {
          serverId: "srv_rem_r14_7",
          label: "Rem R14-7",
          connections: [{ id: "tcp-7", type: "directTcp", endpoint: "192.168.137.12:6767" }],
        },
      ]),
    },
    paseoClients: new Map<string, unknown>([
      [
        "srv_win_r14_7",
        {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_win_r14_7", label: "Win R14-7" },
              hosts: [{ serverId: "srv_rem_r14_7", label: "Rem R14-7" }],
            }),
          },
          workspaces: {
            list: async () => ({
              entries: [{ id: "wks_7", name: "FilePort Desktop Bridge", workspaceDirectory: "C:\\Windows" }],
            }),
            create: async () => ({ id: "wks_7", directory: "C:\\Windows" }),
          },
          terminals: {
            create: async (opts: { name?: string }) => {
              if (opts.name === "FilePort Probe") {
                return { id: "probe-7", capture: async () => ({ lines: winProbeLines, totalLines: winProbeLines.length }), kill: async () => {} };
              }
              if (opts.name === "FilePort Verify") {
                const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
                const longWinTarget = `Z:\\${"seg\\".repeat(75)}leaf`;
                const smbJson = JSON.stringify([{ LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\alice", Status: "OK" }]);
                const line = `===FP_VERIFY_OK===T=${b64(longWinTarget)}|P=${b64("Z:\\")}|M=${b64("Z:\\")}|VI=${b64("1234|")}|MO=win32|MS=${b64(smbJson)}|MN=|MVOK=1|MV=|E=${b64("Z:\\")}:${b64("Z:\\")}===FP_VERIFY_END===`;
                return {
                  id: "verify-7",
                  capture: async () => ({ lines: [line], totalLines: 1 }),
                  write: async () => {},
                  kill: async () => {},
                };
              }
              // Launch terminal emits PATH_TOO_LONG -> executeDesktop MUST classify as `unavailable` (NOT `mount_offline`)!
              let goSeen = false;
              return {
                id: "launch-7",
                capture: async () => ({
                  lines: [goSeen ? "===FP_LAUNCH_BLOCKED=PATH_TOO_LONG===" : "===FP_LAUNCH_READY==="],
                  totalLines: 1,
                }),
                write: async (data: string) => {
                  if (data.includes("GO")) goSeen = true;
                },
                kill: async () => {},
              };
            },
          },
        },
      ],
    ]),
  });

  // 7a. Verify C# source contains GetShortPathNameW, EX extended-length helper, PD parent helper, and PATH_TOO_LONG!
  assert.ok(env.localDesktop.WIN_FP_CSHARP_SOURCE.includes("GetShortPathNameW"));
  assert.ok(env.localDesktop.WIN_FP_CSHARP_SOURCE.includes("PATH_TOO_LONG"));
  assert.equal(env.localDesktop.WIN_FP_CSHARP_SOURCE.includes("Path.GetDirectoryName"), false);

  // 7b. Verify `PATH_TOO_LONG` maps to `status: "unavailable"` (NOT `"mount_offline"`)!
  const target = await env.localDesktop.resolveDesktopExecutionTarget({
    currentHostId: "srv_rem_r14_7",
    hosts: [
      { serverId: "srv_win_r14_7", label: "Win R14-7", status: "online" },
      { serverId: "srv_rem_r14_7", label: "Rem R14-7", status: "online" },
    ],
  });
  assert.equal(target.kind, "remote_bridge");
  if (target.kind !== "remote_bridge") throw new Error("unreachable");

  const longExec = await target.bridge.executeDesktop({
    action: "open-native-terminal",
    remoteHostId: "srv_rem_r14_7",
    remoteHostName: "Rem R14-7",
    remoteHomePath: "/Users/alice",
    remotePath: `/Users/alice/${"seg/".repeat(75)}leaf`,
    remoteParentDir: `/Users/alice/${"seg/".repeat(75)}leaf`,
    targetKind: "directory",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
  });
  assert.equal(
    longExec.status,
    "unavailable",
    `Windows PATH_TOO_LONG MUST return unavailable (not mount_offline), got: ${JSON.stringify(longExec)}`,
  );
  assert.ok(longExec.reason?.includes("PATH_TOO_LONG"));

  // 7c. Real Windows CI test: actually compile & run `WIN_FP_CSHARP_SOURCE` `OpenVerified` + `LT` on REAL >260-char dirs!
  if (process.platform === "win32") {
    const winTmp = realpathSync.native(mkdtempSync(join(tmpdir(), "fp-r14-lp-")));
    try {
      // Uncompressible >260-char directory: 50 short 5-char segments (`d0001\d0002\...`) so even 8.3 short path > 258 chars!
      let deepUncomp = winTmp;
      for (let i = 1; i <= 50; i += 1) {
        deepUncomp = join(deepUncomp, `d${String(i).padStart(4, "0")}`);
      }
      mkdirSync(`\\\\?\\${deepUncomp}`, { recursive: true });
      assert.ok(deepUncomp.length > 280, `Expected >280 chars, got ${deepUncomp.length}`);

      // Compressible >265-char directory: 6 long segments (`very-long-directory-segment-01\...`) so 8.3 short path shrinks <= 258 chars when 8.3 is enabled!
      let deepComp = winTmp;
      for (let i = 1; i <= 6; i += 1) {
        deepComp = join(deepComp, `very-long-directory-segment-name-test-${String(i).padStart(2, "0")}`);
      }
      mkdirSync(`\\\\?\\${deepComp}`, { recursive: true });
      assert.ok(deepComp.length > 265, `Expected >265 chars, got ${deepComp.length}`);

      const psQuote = (s: string) => `'${s.replaceAll("'", "''")}'`;
      const psScript = [
        "$ErrorActionPreference = 'Stop';",
        "Add-Type -TypeDefinition @'",
        env.localDesktop.WIN_FP_CSHARP_SOURCE,
        "'@;",
        "Add-Type -TypeDefinition @'",
        env.localDesktop.WIN_FP_CHILD_VERIFY_CSHARP_SOURCE,
        "'@;",
        `$psExe = "$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";`,
        `$shortDir = ${psQuote(winTmp)};`,
        `$uncomp = ${psQuote(deepUncomp)};`,
        `$comp = ${psQuote(deepComp)};`,
        "$parentOk = ([FpWinPath]::Parent($uncomp + '\\file.txt') -eq $uncomp);",
        "$vh0 = [IntPtr]::Zero;",
        "$ov0 = [FpWinPath]::OpenVerified($shortDir, $true, [uint32]0, '', '', [ref]$vh0);",
        "$lt0 = if ($ov0 -eq 'OK') { [FpWinPath]::LT($vh0, $shortDir, $psExe) } else { 'OV0:' + $ov0 };",
        "[FpWinPath]::CloseVerified($vh0);",
        "$vh1 = [IntPtr]::Zero;",
        "$ov1 = [FpWinPath]::OpenVerified($uncomp, $true, [uint32]0, '', '', [ref]$vh1);",
        "$lt1 = if ($ov1 -eq 'OK') { [FpWinPath]::LT($vh1, $uncomp, $psExe) } else { 'OV1:' + $ov1 };",
        "[FpWinPath]::CloseVerified($vh1);",
        "$vh2 = [IntPtr]::Zero;",
        "$ov2 = [FpWinPath]::OpenVerified($comp, $true, [uint32]0, '', '', [ref]$vh2);",
        "$lt2 = if ($ov2 -eq 'OK') { [FpWinPath]::LT($vh2, $comp, $psExe) } else { 'OV2:' + $ov2 };",
        "[FpWinPath]::CloseVerified($vh2);",
        // Clean up any child PowerShell spawned by LT during the real handoff test!
        "try { Get-CimInstance Win32_Process -Filter \"ParentProcessId=$PID\" | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } } catch {}",
        "Start-Sleep -Milliseconds 250;",
        "@{ parentOk=$parentOk; ov0=$ov0; lt0=$lt0; ov1=$ov1; lt1=$lt1; ov2=$ov2; lt2=$lt2 } | ConvertTo-Json -Compress;",
      ].join("\n");

      const scriptFile = join(winTmp, "test-r14-longpath.ps1");
      writeFileSync(scriptFile, psScript, "utf8");
      const rawOut = execFileSync(
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptFile],
        { encoding: "utf8" },
      );
      const out = JSON.parse(rawOut.trim()) as {
        parentOk: boolean;
        ov0: string;
        lt0: string;
        ov1: string;
        lt1: string;
        ov2: string;
        lt2: string;
      };
      assert.equal(out.parentOk, true, "Pure Parent() helper must handle >280-char paths without PathTooLongException");
      assert.equal(out.ov0, "OK", `OpenVerified must open normal dir, got: ${out.ov0}`);
      assert.equal(out.lt0, "OK", `Normal short dir LT handoff MUST succeed with OK, got: ${out.lt0}`);
      assert.equal(out.ov1, "OK", `OpenVerified must open >280-char dir via \\\\?\\ prefix, got: ${out.ov1}`);
      assert.equal(out.lt1, "PATH_TOO_LONG", `Uncompressible >280-char dir MUST return PATH_TOO_LONG, got: ${out.lt1}`);
      assert.equal(out.ov2, "OK", `OpenVerified must open compressible >265-char dir, got: ${out.ov2}`);
      assert.ok(
        out.lt2 === "OK" || out.lt2 === "PATH_TOO_LONG",
        `Compressible >265-char dir MUST succeed via verified 8.3 short path ("OK") or fail cleanly with "PATH_TOO_LONG", got: ${out.lt2}`,
      );
    } finally {
      rmSync(`\\\\?\\${winTmp}`, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }
});

test("Round 14 #9: pending-operation storage in client/web.ts safely handles constructor, toString, valueOf, and __proto__ IDs", async () => {
  const env = await loadZeroInstallBundle({});
  const hostileIds = ["constructor", "toString", "valueOf", "__proto__"];

  const makeRow = (id: string, desktopHostId: string, localPrefix: string): MountMapping => ({
    id,
    desktopHostId,
    remoteHostId: "srv_rem_9",
    remoteHostLabel: "Rem 9",
    remotePrefix: `/srv/${id}`,
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix,
    protocol: "sshfs",
    mountIdentity: null,
    sshHost: "box.internal",
    sshUser: "alice",
    sshPort: 22,
    enabled: true,
  });

  // Also test a hostile desktop scope name ("constructor") and bare legacy unsynced keys!
  for (const scope of ["srv_desk_9", "constructor"]) {
    for (const id of hostileIds) {
      const st = env.web.readClientMappingsForDesktop(scope);
      const saved = env.web.saveClientMappingLocal(st.revision, makeRow(id, scope, `/mnt/${id}`), true, scope, [
        `old-${id}`,
      ]);
      assert.equal(saved.status, "saved", `saveClientMappingLocal must succeed for id=${id} scope=${scope}`);
    }

    const ops = env.web.listUnsyncedClientMappingOpsForDesktop(scope);
    assert.equal(ops.length, hostileIds.length);
    for (const id of hostileIds) {
      const op = ops.find((o) => o.mapping.id === id);
      assert.ok(op, `Expected pending op for id=${id} in scope=${scope}`);
      assertDeepEqualPlain(op.replaceMappingIds, [`old-${id}`]);
      assert.ok(op.opGen >= 1);
    }

    // Read-only visibility merge + daemon mirror + acknowledge MUST work without throwing or prototype pollution!
    const merged = env.web.mergeDaemonMappingsWithClientVisibility(scope, [makeRow("old-constructor", scope, "/mnt/old")]);
    assert.equal(merged.some((m) => m.id === "old-constructor"), false);
    assert.equal(merged.some((m) => m.id === "constructor"), true);

    env.web.mirrorDaemonMappingsToClient(scope, [makeRow("old-toString", scope, "/mnt/old-ts")]);
    const opsAfterMirror = env.web.listUnsyncedClientMappingOpsForDesktop(scope);
    assert.equal(opsAfterMirror.length, hostileIds.length);

    // Acknowledge "constructor", then delete "toString" and "__proto__" and verify delete generations + visibility!
    const ctorOp = opsAfterMirror.find((o) => o.mapping.id === "constructor")!;
    env.web.acknowledgeSyncedClientMappings(
      [
        {
          id: "constructor",
          fingerprint: env.web.mountMappingFingerprint(ctorOp.mapping),
          replaceMappingIds: ctorOp.replaceMappingIds,
          opGen: ctorOp.opGen,
        },
      ],
      scope,
    );
    assert.equal(
      env.web.listUnsyncedClientMappingOpsForDesktop(scope).some((o) => o.mapping.id === "constructor"),
      false,
    );

    const stDel = env.web.readClientMappingsForDesktop(scope);
    assert.equal(env.web.removeClientMappingLocal(stDel.revision, "toString", scope, true).status, "saved");
    const stDel2 = env.web.readClientMappingsForDesktop(scope);
    assert.equal(env.web.removeClientMappingLocal(stDel2.revision, "__proto__", scope, true).status, "saved");

    const delGenTs = env.web.getPendingClientDeleteGeneration("toString", scope);
    const delGenProto = env.web.getPendingClientDeleteGeneration("__proto__", scope);
    assert.ok(typeof delGenTs === "number" && delGenTs >= 1);
    assert.ok(typeof delGenProto === "number" && delGenProto >= 1);
    assert.ok(env.web.listPendingClientDeletesForDesktop(scope).includes("toString"));
    assert.ok(env.web.listPendingClientDeletesForDesktop(scope).includes("__proto__"));

    // Verify clearRemovedClientMappingIfMatches handles "valueOf" safely!
    const valOp = env.web.listUnsyncedClientMappingOpsForDesktop(scope).find((o) => o.mapping.id === "valueOf")!;
    env.web.clearRemovedClientMappingIfMatches(
      scope,
      "valueOf",
      env.web.mountMappingFingerprint(valOp.mapping),
      { replaceMappingIds: valOp.replaceMappingIds, opGen: valOp.opGen },
    );
    assert.equal(
      env.web.readClientMappingsForDesktop(scope).mappings.some((m) => m.id === "valueOf"),
      false,
    );

    env.web.acknowledgeSyncedClientDeletes(["toString", "__proto__"], scope, new Map([
      ["toString", delGenTs],
      ["__proto__", delGenProto],
    ]));
    assert.equal(env.web.listPendingClientDeletesForDesktop(scope).includes("toString"), false);
    assert.equal(env.web.listPendingClientDeletesForDesktop(scope).includes("__proto__"), false);
  }

  // Ensure Object.prototype was NEVER polluted!
  assert.equal(({} as Record<string, unknown>).oldProto, undefined);
  assert.equal(Object.prototype.hasOwnProperty.call(Object.prototype, "srv_desk_9"), false);
});

test("Round 14 #10: index.client.tsx early auth-loss return in listMappings applies visibility merge without mutating storage", async () => {
  const [webBuild, idxBuild] = await Promise.all([
    build({
      absWorkingDir: repoRoot,
      entryPoints: ["client/web.ts"],
      bundle: true,
      write: false,
      format: "cjs",
      platform: "neutral",
      target: "es2020",
      mainFields: ["module", "main"],
      external: ["react-native", "@getpaseo/plugin", "@getpaseo/plugin/client", "zod"],
    }),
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
        "./client/web",
        "./client/connections",
        "./client/editor",
        "./client/panel",
        "./client/transfers",
        "./client/messages",
      ],
    }),
  ]);

  const storage = new Map<string, string>();
  let storageWrites = 0;
  const win10 = {
    location: { protocol: "http:", hostname: "127.0.0.1", host: "127.0.0.1:6767", origin: "http://127.0.0.1:6767" },
    localStorage: {
      getItem: (k: string) => storage.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storageWrites += 1;
        storage.set(k, String(v));
      },
      removeItem: (k: string) => {
        storage.delete(k);
      },
    },
  };

  const runCjs = (code: string, filename: string, webMod?: unknown) => {
    const mod = { exports: {} as Record<string, unknown> };
    const ctx: Record<string, unknown> = {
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
      WeakMap,
      Promise,
      Error,
      TypeError,
      setTimeout,
      clearTimeout,
      btoa: (s: string) => Buffer.from(s, "binary").toString("base64"),
      atob: (s: string) => Buffer.from(s, "base64").toString("binary"),
      window: win10,
      localStorage: win10.localStorage,
      navigator: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
      module: mod,
      exports: mod.exports,
      require: (spec: string) => {
        if (spec === "zod") return zodMod;
        if (spec === "react") return { createElement: () => null, useCallback: (f: unknown) => f, useEffect: () => {} };
        if (spec === "react/jsx-runtime") return { jsx: () => null, jsxs: () => null, Fragment: null };
        if (spec === "react-native") return { Platform: { OS: "web" }, Linking: {} };
        if (spec === "@getpaseo/plugin") {
          return {
            defineRpc: (d: unknown) => d,
            defineSettings: (d: unknown) => d,
            definePlugin: (d: unknown) => d,
            defineContract: (c: unknown) => c,
          };
        }
        if (spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") return {};
        if (spec === "./client/web") return webMod;
        if (spec === "./client/connections") return { SettingsScreen: () => null };
        if (spec === "./client/editor") return { FolderComparePanel: () => null };
        if (spec === "./client/panel") return { FilePortPanel: () => null };
        if (spec === "./client/transfers") return { disposeHostTransferQueue: () => {} };
        if (spec === "./client/messages") return { messages: { message: (k: string) => k } };
        throw new Error(`Unexpected require: ${spec}`);
      },
    };
    ctx.globalThis = ctx;
    vm.runInNewContext(code, ctx, { filename });
    return mod.exports;
  };

  const webMod = runCjs(webBuild.outputFiles[0].text, "r14-10-web.cjs") as typeof import("../../client/web");
  const idxMod = runCjs(idxBuild.outputFiles[0].text, "r14-10-idx.cjs", webMod) as {
    default: (ctx: unknown) => () => Promise<void> | void;
  };

  const rowTomb: MountMapping = {
    id: "map-r14-tomb",
    desktopHostId: "srv_desk_10",
    remoteHostId: "srv_rem_10",
    remoteHostLabel: "Rem 10",
    remotePrefix: "/srv/tomb",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
    localPrefix: "Z:\\tomb",
    protocol: "smb",
    mountIdentity: null,
    sshHost: null,
    sshUser: null,
    sshPort: null,
    enabled: true,
  };
  const rowEditDaemon: MountMapping = { ...rowTomb, id: "map-r14-edit", remotePrefix: "/srv/edit", localPrefix: "Z:\\old" };
  const rowLive: MountMapping = { ...rowTomb, id: "map-r14-live", remotePrefix: "/srv/live", localPrefix: "Z:\\live" };

  // Seed local pending tombstone for `map-r14-tomb` and unsynced local edit for `map-r14-edit`!
  const st0 = webMod.readClientMappingsForDesktop("srv_desk_10");
  assert.equal(webMod.removeClientMappingLocal(st0.revision, "map-r14-tomb", "srv_desk_10", true).status, "saved");
  const st1 = webMod.readClientMappingsForDesktop("srv_desk_10");
  assert.equal(
    webMod.saveClientMappingLocal(st1.revision, { ...rowEditDaemon, localPrefix: "Z:\\local-unsynced" }, true, "srv_desk_10").status,
    "saved",
  );

  let authorized = true;
  const caps10 = makeCaps("win32", "DESK-10");
  const dispose = idxMod.default({
    addWorkspacePanel: () => () => {},
    addSettingsScreen: () => () => {},
    addCommandCenterItem: () => () => {},
    openPanel: () => {},
    rpc: async (contract: { name: string }) => {
      if (contract.name === "desktop.info") {
        return {
          capabilities: caps10,
          selfServerId: "srv_desk_10",
          connectedHosts: [],
        };
      }
      if (contract.name === "mounts.discover") {
        return { mounts: [], scannedAt: new Date().toISOString(), capabilities: caps10 };
      }
      if (contract.name === "mapping.list") {
        // Lose authorization right during the initial `mapping.list` RPC!
        authorized = false;
        return { revision: "rev-daemon-42", mappings: [rowTomb, rowEditDaemon, rowLive] };
      }
      throw new Error(`Unexpected RPC after auth loss: ${contract.name}`);
    },
  });

  try {
    await new Promise((r) => setTimeout(r, 25));
    const bridge = webMod.listDesktopHostBridges().find((b) => b.hostId === "srv_desk_10");
    assert.ok(bridge, "Expected registered bridge for srv_desk_10");
    const writesBefore = storageWrites;
    const res = await bridge.listMappings({ authorize: async () => authorized });
    assert.equal(res.revision, "rev-daemon-42", "Early auth-loss return must preserve daemon revision");
    assert.equal(
      res.mappings.some((m) => m.id === "map-r14-tomb"),
      false,
      "Early auth-loss return MUST hide locally tombstoned mapping",
    );
    assert.equal(
      res.mappings.find((m) => m.id === "map-r14-edit")?.localPrefix,
      "Z:\\local-unsynced",
      "Early auth-loss return MUST preserve unsynced local edit",
    );
    assert.ok(res.mappings.some((m) => m.id === "map-r14-live"));
    assert.equal(storageWrites, writesBefore, "Early auth-loss return MUST remain 100% read-only (zero storage writes)");
  } finally {
    await dispose();
  }
});

test("Round 14 #11: SettingsScreen rejects invalid nonempty SSH port before saving and reserves null for blank field", async () => {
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

  const depsEqual = (a?: readonly unknown[], b?: readonly unknown[]): boolean => {
    if (!a || !b || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!Object.is(a[i], b[i])) return false;
    }
    return true;
  };

  const slots: unknown[] = [];
  const effects: Array<{ deps?: readonly unknown[]; cleanup?: (() => void) | void; fn: () => (() => void) | void }> = [];
  let pendingEffects: number[] = [];
  let cursor = 0;

  const reactShim = {
    useState: <T,>(init: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] => {
      const idx = cursor++;
      if (!(idx in slots)) slots[idx] = typeof init === "function" ? (init as () => T)() : init;
      return [
        slots[idx] as T,
        (next: T | ((prev: T) => T)) => {
          const prev = slots[idx] as T;
          slots[idx] = typeof next === "function" ? (next as (p: T) => T)(prev) : next;
        },
      ];
    },
    useRef: <T,>(init: T): { current: T } => {
      const idx = cursor++;
      if (!(idx in slots)) slots[idx] = { current: init };
      return slots[idx] as { current: T };
    },
    useMemo: <T,>(factory: () => T, deps?: readonly unknown[]): T => {
      const idx = cursor++;
      const prev = slots[idx] as { value: T; deps?: readonly unknown[] } | undefined;
      if (!prev || !depsEqual(prev.deps, deps)) {
        const value = factory();
        slots[idx] = { value, deps };
        return value;
      }
      return prev.value;
    },
    useCallback: <T,>(fn: T, deps?: readonly unknown[]): T => reactShim.useMemo(() => fn, deps),
    useEffect: (fn: () => (() => void) | void, deps?: readonly unknown[]) => {
      const idx = cursor++;
      const prev = effects[idx];
      const changed = !prev || !deps || !prev.deps || !depsEqual(prev.deps, deps);
      effects[idx] = { deps, cleanup: prev?.cleanup, fn };
      if (changed) pendingEffects.push(idx);
    },
    useSyncExternalStore: (_sub: unknown, snap: () => unknown) => snap(),
  };

  type VNode = { type: unknown; props: Record<string, unknown> };
  const jsxShim = (type: unknown, props: Record<string, unknown>) => ({ type, props: props ?? {} });
  const findNodes = (node: unknown, pred: (n: VNode) => boolean, out: VNode[] = []): VNode[] => {
    if (!node || typeof node !== "object") return out;
    if (Array.isArray(node)) {
      for (const item of node) findNodes(item, pred, out);
      return out;
    }
    const vn = node as VNode;
    if (vn.props && pred(vn)) out.push(vn);
    if (vn.props?.children !== undefined) findNodes(vn.props.children, pred, out);
    return out;
  };
  const renderOnce = (fn: () => unknown) => {
    cursor = 0;
    pendingEffects = [];
    const tree = fn();
    const toRun = [...pendingEffects];
    pendingEffects = [];
    for (const idx of toRun) {
      const ef = effects[idx];
      if (!ef) continue;
      if (typeof ef.cleanup === "function") ef.cleanup();
      ef.cleanup = ef.fn();
    }
    return tree;
  };
  const renderSettle = async (fn: () => unknown) => {
    let tree: unknown = null;
    for (let i = 0; i < 6; i += 1) {
      tree = renderOnce(fn);
      await new Promise((r) => setTimeout(r, 5));
    }
    return tree;
  };

  const savedLog: MountMapping[] = [];
  const toastErrors: string[] = [];
  let rev = 1;
  const winCaps = makeCaps("win32", "WIN-11");
  const bridge: RegisteredDesktopHostBridge = {
    key: "reg-win-11",
    hostId: "srv_win_11",
    label: "Win 11",
    cachedInfo: { capabilities: winCaps, selfServerId: "srv_win_11", connectedHosts: [] },
    cachedInfoRefreshedAt: Date.now(),
    refreshInfoWithStatus: async () => ({
      status: "ok" as const,
      info: bridge.cachedInfo!,
      refreshedAt: Date.now(),
    }),
    refreshInfo: async () => bridge.cachedInfo,
    executeDesktop: async () => ({
      status: "launched",
      effectiveAction: "reveal",
      targetLabel: null,
      resolvedLocalPath: null,
      detail: null,
      reason: null,
      candidates: [],
    }),
    discoverMounts: async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: winCaps }),
    listMappings: async () => ({ revision: `rev-${rev}`, mappings: [...savedLog] }),
    saveMapping: async (_r, mapping) => {
      savedLog.push(mapping);
      rev += 1;
      return { status: "saved", revision: `rev-${rev}`, mappings: [...savedLog] };
    },
    removeMapping: async () => ({ status: "saved", revision: `rev-${rev}`, mappings: [...savedLog] }),
  };

  const stableHosts = [
    { serverId: "srv_win_11", label: "Win 11", status: "online" as const },
    { serverId: "srv_rem_11", label: "Rem 11", status: "online" as const },
  ];
  const stableTrans = { t: (k: string) => k };
  const stableToast = {
    show: () => {},
    error: (msg: string) => {
      toastErrors.push(msg);
    },
  };
  const stableHostSettings = {
    status: "ready" as const,
    saving: false,
    saveError: null,
    revision: "hr11",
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
    revision: "dr11",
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
  const rpcCache = new Map<string, (inp?: unknown) => Promise<unknown>>([
    [
      "desktop.info",
      async () => ({
        capabilities: makeCaps("linux", "REM-11", false),
        selfServerId: "srv_rem_11",
        connectedHosts: [],
      }),
    ],
    ["mounts.discover", async () => ({ mounts: [], scannedAt: new Date().toISOString(), capabilities: winCaps })],
    ["mapping.list", async () => ({ revision: "rev-0", mappings: [] })],
    ["mapping.save", async () => ({ status: "saved", revision: "rev-1", mappings: [] })],
    ["mapping.remove", async () => ({ status: "saved", revision: "rev-2", mappings: [] })],
  ]);

  const storage = new Map<string, string>([
    [
      "@paseo:daemon-registry",
      JSON.stringify([
        { serverId: "srv_win_11", connections: [{ id: "p-11", type: "directPipe", path: "\\\\.\\pipe\\paseo-11" }] },
        { serverId: "srv_rem_11", connections: [{ id: "s-11", type: "remoteSsh", host: "alice@box.internal", daemonPort: 6767 }] },
      ]),
    ],
  ]);

  const g: Record<string, unknown> = {
    console,
    Buffer,
    URL,
    URLSearchParams,
    Date,
    Math,
    JSON,
    RegExp,
    Number,
    String,
    Boolean,
    Object,
    Array,
    Error,
    crypto: globalThis.crypto,
    setTimeout,
    clearTimeout,
    Promise,
    Uint8Array,
    ArrayBuffer,
    Map,
    Set,
    WeakMap,
    navigator: { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" },
    localStorage: {
      getItem: (k: string) => storage.get(k) ?? null,
      setItem: (k: string, v: string) => { storage.set(k, String(v)); },
      removeItem: (k: string) => { storage.delete(k); },
    },
    __filePortDesktopBridgeV2__: {
      bridges: new Map<string, RegisteredDesktopHostBridge>([["reg-win-11", bridge]]),
      listeners: new Set<() => void>(),
      mappingListeners: new Set<() => void>(),
      mappingSyncQueues: new Map<string, Promise<unknown>>(),
      activeInternalDrag: null,
    },
  };
  g.globalThis = g;
  g.window = g;
  const connMod = { exports: {} as Record<string, unknown> };
  g.module = connMod;
  g.exports = connMod.exports;
  g.require = (spec: string) => {
    if (spec === "react") return reactShim;
    if (spec === "react/jsx-runtime") return { jsx: jsxShim, jsxs: jsxShim, Fragment: "Fragment" };
    if (spec === "react-native") {
      return {
        Platform: { OS: "web" },
        Pressable: "Pressable",
        Text: "Text",
        View: "View",
        ActivityIndicator: "ActivityIndicator",
        StyleSheet: { create: (s: unknown) => s },
      };
    }
    if (spec === "@getpaseo/plugin" || spec === "@getpaseo/plugin/client" || spec === "@getpaseo/plugin/client/ui") {
      return {
        defineRpc: (d: unknown) => d,
        defineSettings: (d: unknown) => d,
        defineTranslations: (d: unknown) => ({ ...(d as Record<string, unknown>), message: (k: string) => k }),
        useHosts: () => stableHosts,
        useRpc: (c: { name: string }) => {
          let fn = rpcCache.get(c.name);
          if (!fn) {
            fn = async () => ({});
            rpcCache.set(c.name, fn);
          }
          return fn;
        },
        useSettings: (d?: { scope?: string }) => (d?.scope === "device" ? stableDevSettings : stableHostSettings),
        useTranslation: () => stableTrans,
        useToast: () => stableToast,
        getPaseoClient: () => { throw new Error("unused"); },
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
  vm.runInNewContext(connBuild.outputFiles[0].text, g, { filename: "r14-connections.cjs" });

  const SettingsScreen = connMod.exports.SettingsScreen as (p: Record<string, unknown>) => unknown;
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
  const props = { theme, host: { id: "srv_rem_11", label: "Rem 11" } };
  let tree = await renderSettle(() => SettingsScreen(props));

  const setInputByPlaceholder = async (placeholder: string, value: string) => {
    const input = findNodes(tree, (n) => n.props.placeholder === placeholder)[0];
    assert.ok(input, `Expected TextInput with placeholder ${placeholder}`);
    (input.props.onChangeText as (v: string) => void)(value);
    tree = await renderSettle(() => SettingsScreen(props));
  };

  const selectRemoteHostPill = async () => {
    const remPills = findNodes(tree, (n) => n.props.label === "Rem 11" && typeof n.props.onPress === "function");
    const pill = remPills.at(-1);
    assert.ok(pill, "Expected remote host pill 'Rem 11' in SettingsScreen");
    (pill.props.onPress as () => void)();
    tree = await renderSettle(() => SettingsScreen(props));
  };

  await selectRemoteHostPill();
  await setInputByPlaceholder("connections.remotePrefix", "/srv/project");
  await setInputByPlaceholder("connections.localPrefix", "Z:\\project");
  await setInputByPlaceholder("connections.sshHost", "box.internal");

  // Every invalid nonempty SSH port MUST reject before saving and show `connections.invalidSshPort`!
  for (const badPort of ["65536", "0", "-1", "abc", "22.5", "999999"]) {
    toastErrors.length = 0;
    await setInputByPlaceholder("connections.sshPort", badPort);
    const saveBtn = findNodes(tree, (n) => n.props.label === "connections.saveMapping")[0];
    assert.ok(saveBtn && !saveBtn.props.disabled, `Save button should be clickable to test invalid port ${badPort}`);
    (saveBtn.props.onPress as () => void)();
    tree = await renderSettle(() => SettingsScreen(props));
    assert.equal(savedLog.length, 0, `Invalid SSH port "${badPort}" MUST NOT save`);
    assertDeepEqualPlain(toastErrors, ["connections.invalidSshPort"], `Invalid SSH port "${badPort}" must toast error`);
  }

  // Blank SSH port saves cleanly with `sshPort: null`!
  toastErrors.length = 0;
  await setInputByPlaceholder("connections.sshPort", "   ");
  const saveBlankBtn = findNodes(tree, (n) => n.props.label === "connections.saveMapping")[0];
  (saveBlankBtn.props.onPress as () => void)();
  tree = await renderSettle(() => SettingsScreen(props));
  assert.equal(toastErrors.length, 0);
  assert.equal(savedLog.length, 1);
  assert.equal(savedLog[0].sshPort, null, "Blank SSH port field must save as null");

  // Valid SSH port saves cleanly with numeric `sshPort`!
  await selectRemoteHostPill();
  await setInputByPlaceholder("connections.remotePrefix", "/srv/project2");
  await setInputByPlaceholder("connections.localPrefix", "Z:\\project2");
  await setInputByPlaceholder("connections.sshHost", "box.internal");
  await setInputByPlaceholder("connections.sshPort", "2222");
  const saveValidBtn = findNodes(tree, (n) => n.props.label === "connections.saveMapping")[0];
  assert.ok(saveValidBtn && !saveValidBtn.props.disabled, "Save button must be enabled for valid port 2222");
  (saveValidBtn.props.onPress as () => void)();
  await renderSettle(() => SettingsScreen(props));
  assert.equal(savedLog.length, 2);
  assert.equal(savedLog[1].sshPort, 2222, "Valid SSH port 2222 must save as 2222");
});
