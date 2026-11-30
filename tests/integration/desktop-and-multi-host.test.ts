import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { canonicalRequestHashClient, hmacSha256HexClient } from "../../client/crypto";
import { HostSettingsSchema, type DesktopProof, type DiscoveredMount } from "../../shared/schemas";
import {
  buildSshArgv,
  launchNativeSshTerminal,
  launchNativeTerminalAtDir,
  type DesktopLaunchEnvironment,
  type ExecCommand,
} from "../../server/desktop/launch";
import { FilePortService } from "../../server/service";

function makeBoundProof(input: {
  deviceId: string;
  secretHex: string;
  hostInstanceId: string;
  epoch: number;
  scope: string;
  requestPayload: unknown;
}): DesktopProof {
  const timestamp = Date.now();
  const nonce = randomBytes(16).toString("hex");
  const requestHash = canonicalRequestHashClient(input.scope, input.requestPayload);
  const signingInput = `${input.hostInstanceId}:${input.epoch}:${input.scope}:${requestHash}:${input.deviceId}:${timestamp}:${nonce}`;
  const signature = hmacSha256HexClient(input.secretHex, signingInput);
  return {
    deviceId: input.deviceId,
    hostInstanceId: input.hostInstanceId,
    epoch: input.epoch,
    timestamp,
    nonce,
    requestHash,
    signature,
  };
}

async function readPairingCodeFromFile(filePath: string): Promise<string> {
  const text = await readFile(filePath, "utf8");
  const m = text.match(/Code:\s*([A-Z0-9]{6})/);
  assert.ok(m, `Expected 6-char pairing code in ${filePath}`);
  return m[1];
}

test("two-daemon scenario: out-of-band file pairing, request-bound proofs, remount/revision revalidation at open time, and OS openers", async () => {
  const root = await mkdtemp(join(tmpdir(), "fileport-desktop-test-"));
  const remoteWsDir = join(root, "remote-srv", "projects", "demo");
  const localMountDir = join(root, "local-volumes", "build-projects");
  const localMountDir2 = join(root, "local-volumes", "build-projects-mirror");
  const outsideLocalDir = join(root, "outside-local-secret");
  const remoteDataDir = join(root, "remote-data");
  const localDataDir = join(root, "local-data");

  await mkdir(remoteWsDir, { recursive: true });
  await mkdir(join(localMountDir, "demo"), { recursive: true });
  await mkdir(join(localMountDir2, "demo"), { recursive: true });
  await mkdir(outsideLocalDir, { recursive: true });
  await writeFile(join(localMountDir, "demo", "o'malley; $bad -file.ts"), "export const x = 1;\n", "utf8");
  await writeFile(join(outsideLocalDir, "secret.txt"), "outside", "utf8");
  // Symlink / junction inside mount escaping outside the mount
  await symlink(outsideLocalDir, join(localMountDir, "demo", "escape-mount"), process.platform === "win32" ? "junction" : "dir");

  let mountOnline = true;
  let currentMountId = "mnt_build_1";
  const executedCommands: ExecCommand[] = [];
  const simulatedPlatform: NodeJS.Platform = process.platform === "win32" ? "win32" : "darwin";

  const mockEnv: DesktopLaunchEnvironment = {
    platform: simulatedPlatform,
    hasGuiSession: () => true,
    isExecutableAvailable: async () => true,
    exec: async (cmd) => {
      executedCommands.push(cmd);
    },
  };

  const discoverMounts = async (): Promise<DiscoveredMount[]> =>
    mountOnline
      ? [
          {
            mountId: currentMountId,
            protocol: "sshfs",
            localMountpoint: localMountDir,
            remoteUri: null,
            remoteHost: "build.example.com",
            remoteUser: "alice",
            remotePort: 2222,
            remotePrefix: "/srv/projects",
            mountRoot: "/",
            fsType: simulatedPlatform === "win32" ? "WinFsp.Np" : "macfuse",
            requiresExplicitMapping: false,
            supportsPosixCwd: true,
            note: null,
          },
        ]
      : [];

  const desktopSettings = HostSettingsSchema.parse({
    preferredTerminal: simulatedPlatform === "win32" ? "wt" : "iTerm",
  });
  const desktopService = new FilePortService({
    dataDir: localDataDir,
    getHostSettings: () => desktopSettings,
    resolveWorkspaceDirectory: async () => localMountDir,
    mountDiscover: discoverMounts,
    launchEnv: mockEnv,
  });
  const remoteService = new FilePortService({
    dataDir: remoteDataDir,
    resolveWorkspaceDirectory: async () => remoteWsDir,
    launchEnv: {
      platform: "linux",
      hasGuiSession: () => false,
      isExecutableAvailable: async () => false,
      exec: async () => {},
    },
  });

  try {
    await desktopService.init();
    await remoteService.init();

    const deviceId = "dev-desktop-e2e-001";
    const deviceSecret = randomBytes(32).toString("hex");

    // 0. Headless remote host REFUSES desktop pairing!
    await assert.rejects(
      () => remoteService.pairing.begin(deviceId, "MacBook Pro"),
      /headless|GUI/i,
    );

    // 1. Out-of-band file pairing: RPC response MUST NOT include challengeCode!
    const challenge = await desktopService.pairing.begin(deviceId, "MacBook Pro");
    assert.equal("challengeCode" in challenge, false, "Challenge code must never be returned over RPC");
    const realCode = await readPairingCodeFromFile(challenge.challengeFilePath);

    await assert.rejects(
      () =>
        desktopService.pairing.finish({
          challengeId: challenge.challengeId,
          challengeCode: "ZZZZZZ",
          deviceId,
          deviceLabel: "MacBook Pro",
          deviceSecret,
          replaceExisting: false,
        }),
      /Invalid pairing challenge code/,
    );
    const paired = await desktopService.pairing.finish({
      challengeId: challenge.challengeId,
      challengeCode: realCode,
      deviceId,
      deviceLabel: "MacBook Pro",
      deviceSecret,
      replaceExisting: false,
    });
    assert.equal(paired.paired, true);

    // Existing paired device cannot be silently overwritten when replaceExisting=false
    const challenge2 = await desktopService.pairing.begin(deviceId, "Attacker");
    const code2 = await readPairingCodeFromFile(challenge2.challengeFilePath);
    await assert.rejects(
      () =>
        desktopService.pairing.finish({
          challengeId: challenge2.challengeId,
          challengeCode: code2,
          deviceId,
          deviceLabel: "Attacker",
          deviceSecret: randomBytes(32).toString("hex"),
          replaceExisting: false,
        }),
      /already paired|replaceExisting/i,
    );

    // Proof binds hostInstanceId, epoch, scope, and exact canonical request arguments (and rejects replays!)
    const proof1 = makeBoundProof({
      deviceId,
      secretHex: deviceSecret,
      hostInstanceId: paired.hostInstanceId,
      epoch: paired.epoch,
      scope: "mapping.list",
      requestPayload: {},
    });
    await desktopService.pairing.verifyProof(proof1, "mapping.list", {});
    await assert.rejects(
      () => desktopService.pairing.verifyProof(proof1, "mapping.list", {}),
      /replay rejected/i,
    );

    // Tampering request arguments invalidates requestHash!
    const proofTampered = makeBoundProof({
      deviceId,
      secretHex: deviceSecret,
      hostInstanceId: paired.hostInstanceId,
      epoch: paired.epoch,
      scope: "desktop.open",
      requestPayload: { actionToken: "a".repeat(64) },
    });
    await assert.rejects(
      () => desktopService.pairing.verifyProof(proofTampered, "desktop.open", { actionToken: "b".repeat(64) }),
      /does not match/i,
    );

    // 2. Save explicit mount mapping with revision guard
    const initialList = await desktopService.mappings.list();
    const saved = await desktopService.mappings.save(initialList.revision, {
      id: "map-build-1",
      desktopHostId: "srv_local_mac",
      remoteHostId: "srv_remote_ssh",
      remoteHostLabel: "Build Box",
      remotePrefix: "/srv/projects",
      remoteFlavor: "posix",
      localPrefix: localMountDir,
      protocol: "sshfs",
      mountIdentity: "mnt_build_1",
      sshHost: "build.example.com",
      sshUser: "alice",
      sshPort: 2222,
      enabled: true,
    });
    assert.equal(saved.status, "saved");

    // Stale revision conflicts cleanly
    const staleSave = await desktopService.mappings.save(initialList.revision, {
      id: "map-stale",
      desktopHostId: "srv_local_mac",
      remoteHostId: "srv_remote_ssh",
      remoteHostLabel: "Stale",
      remotePrefix: "/other",
      remoteFlavor: "posix",
      localPrefix: localMountDir,
      protocol: "sshfs",
      mountIdentity: null,
      sshHost: null,
      sshUser: null,
      sshPort: null,
      enabled: true,
    });
    assert.equal(staleSave.status, "conflict");

    // 3. Sibling prefix `/srv/projects-old` MUST NOT match `/srv/projects`
    const siblingRes = await desktopService.desktopResolver.resolveAction({
      deviceId,
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: "/srv/projects-old/secret.txt",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(siblingRes.status, "unbound");

    // 4. Symlink inside mounted directory escaping outside the mount MUST be rejected!
    const escapeRes = await desktopService.desktopResolver.resolveAction({
      deviceId,
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: "/srv/projects/demo/escape-mount/secret.txt",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(escapeRes.status, "unavailable");
    assert.equal(escapeRes.actionToken, null);

    // 5. Matched file with hostile characters reveals via exact argv (Finder `/usr/bin/open -R`)
    const hostileName = "o'malley; $bad -file.ts";
    const resolvedReveal = await desktopService.desktopResolver.resolveAction({
      deviceId,
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: `/srv/projects/demo/${hostileName}`,
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(resolvedReveal.status, "matched");
    assert.ok(resolvedReveal.actionToken);

    const openedReveal = await desktopService.desktopResolver.openAction({
      deviceId,
      actionToken: resolvedReveal.actionToken!,
    });
    assert.equal(openedReveal.launched, true);
    if (simulatedPlatform === "win32") {
      assert.equal(openedReveal.targetLabel, "File Explorer");
      assert.equal(executedCommands.at(-1)?.command, "explorer.exe");
      assert.ok(executedCommands.at(-1)?.args[0].startsWith("/select,"));
    } else {
      assert.equal(openedReveal.targetLabel, "Finder");
      assert.equal(executedCommands.at(-1)?.command, "/usr/bin/open");
      assert.equal(executedCommands.at(-1)?.args[0], "-R");
    }

    // Single-use actionToken cannot be replayed
    await assert.rejects(
      () => desktopService.desktopResolver.openAction({ deviceId, actionToken: resolvedReveal.actionToken! }),
      /invalid|expired|consumed/i,
    );

    // 6. Remount (changed mountId) BETWEEN resolve and open MUST be rejected at open time!
    const tokBeforeRemount = await desktopService.desktopResolver.resolveAction({
      deviceId,
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: `/srv/projects/demo/${hostileName}`,
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(tokBeforeRemount.status, "matched");
    currentMountId = "mnt_replaced_share_999";
    await assert.rejects(
      () => desktopService.desktopResolver.openAction({ deviceId, actionToken: tokBeforeRemount.actionToken! }),
      /offline|replaced|mount/i,
    );
    currentMountId = "mnt_build_1";

    // 7. Native terminal uses saved hostSettings.preferredTerminal ("iTerm" / "wt") automatically!
    const resolvedTerm = await desktopService.desktopResolver.resolveAction({
      deviceId,
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: `/srv/projects/demo/${hostileName}`,
      remoteFlavor: "posix",
      action: "open-native-terminal",
    });
    assert.equal(resolvedTerm.status, "matched");
    await desktopService.desktopResolver.openAction({
      deviceId,
      actionToken: resolvedTerm.actionToken!,
    });
    if (simulatedPlatform === "win32") {
      assert.equal(executedCommands.at(-1)?.command, "wt.exe");
      assert.deepEqual(executedCommands.at(-1)?.args, ["new-tab", "-d", "."]);
    } else {
      assert.equal(executedCommands.at(-1)?.command, "/usr/bin/open");
      assert.equal(executedCommands.at(-1)?.args[1], "iTerm");
    }

    // 8. Disabling/editing mapping BETWEEN resolve and open invalidates the issued actionToken!
    const tokBeforeEdit = await desktopService.desktopResolver.resolveAction({
      deviceId,
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: `/srv/projects/demo/${hostileName}`,
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(tokBeforeEdit.status, "matched");
    const edited = await desktopService.mappings.save(saved.revision, {
      ...saved.mappings[0],
      enabled: false,
    });
    assert.equal(edited.status, "saved");
    await assert.rejects(
      () => desktopService.desktopResolver.openAction({ deviceId, actionToken: tokBeforeEdit.actionToken! }),
      /mappings? changed|disabled/i,
    );
    const reenabled = await desktopService.mappings.save(edited.revision, {
      ...edited.mappings[0],
      enabled: true,
    });

    // 9. Offline mount refuses reveal, while SSH terminal still works cleanly
    mountOnline = false;
    const offlineRes = await desktopService.desktopResolver.resolveAction({
      deviceId,
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: "/srv/projects/demo/a.ts",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(offlineRes.status, "mount_offline");
    assert.equal(offlineRes.actionToken, null);

    const sshRes = await desktopService.desktopResolver.resolveAction({
      deviceId,
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: "/srv/projects/o'malley; $bad",
      remoteFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(sshRes.status, "matched");
    assert.equal(sshRes.effectiveAction, "open-ssh-terminal");
    const directArgv = buildSshArgv({
      host: "build.example.com",
      user: "alice",
      port: 2222,
      remoteDir: "/srv/projects/o'malley; $bad",
    });
    assert.equal(
      directArgv.argv[directArgv.argv.length - 1],
      "cd '/srv/projects/o'\\''malley; $bad' && exec \"$SHELL\" -l",
    );
    await desktopService.desktopResolver.openAction({
      deviceId,
      actionToken: sshRes.actionToken!,
      terminalId: simulatedPlatform === "win32" ? "wt" : "Terminal",
    });
    assert.equal(
      executedCommands.at(-1)?.command,
      simulatedPlatform === "win32" ? "wt.exe" : "/usr/bin/osascript",
    );

    // 10. Tied mappings return status "ambiguous"
    mountOnline = true;
    await desktopService.mappings.save(reenabled.revision, {
      id: "map-build-2",
      desktopHostId: "srv_local_mac",
      remoteHostId: "srv_remote_ssh",
      remoteHostLabel: "Build Box Mirror",
      remotePrefix: "/srv/projects",
      remoteFlavor: "posix",
      localPrefix: localMountDir2,
      protocol: "sshfs",
      mountIdentity: null,
      sshHost: null,
      sshUser: null,
      sshPort: null,
      enabled: true,
    });
    const ambigRes = await desktopService.desktopResolver.resolveAction({
      deviceId,
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: "/srv/projects/demo/a.ts",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(ambigRes.status, "ambiguous");
    assert.equal(ambigRes.candidates.length, 2);

    // 11. Unauthenticated revoke is DENIED; authenticated proof revoke succeeds & bumps epoch!
    await assert.rejects(() => desktopService.pairing.revoke({ deviceId }), /requires a valid proof/i);
    const revokeProof = makeBoundProof({
      deviceId,
      secretHex: deviceSecret,
      hostInstanceId: paired.hostInstanceId,
      epoch: paired.epoch,
      scope: "desktop.pair.revoke",
      requestPayload: { deviceId },
    });
    const rev = await desktopService.pairing.revoke({ deviceId, proof: revokeProof });
    assert.equal(rev.revoked, true);
    assert.ok(rev.epoch > paired.epoch);
    await assert.rejects(
      () =>
        desktopService.pairing.verifyProof(
          makeBoundProof({
            deviceId,
            secretHex: deviceSecret,
            hostInstanceId: paired.hostInstanceId,
            epoch: rev.epoch,
            scope: "desktop.open",
            requestPayload: { actionToken: "a".repeat(64) },
          }),
          "desktop.open",
          { actionToken: "a".repeat(64) },
        ),
      /not paired/i,
    );
  } finally {
    await desktopService.dispose();
    await remoteService.dispose();
    await rm(root, { recursive: true, force: true });
  }
});

test("Windows terminal adapters isolate hostile metacharacters via process cwd (zero PowerShell -Command or wt ; injection)", async () => {
  const executed: ExecCommand[] = [];
  const hostileWinDir = "C:\\mnt\\o'malley; $(calc.exe) & whoami";

  const wtEnv: DesktopLaunchEnvironment = {
    platform: "win32",
    hasGuiSession: () => true,
    isExecutableAvailable: async (bin) => bin === "wt.exe",
    exec: async (cmd) => {
      executed.push(cmd);
    },
  };
  await launchNativeTerminalAtDir(wtEnv, hostileWinDir);
  assert.deepEqual(executed[0], {
    command: "wt.exe",
    args: ["new-tab", "-d", "."],
    cwd: hostileWinDir,
    detached: true,
  });

  // PowerShell fallback uses `-NoExit` + OS `cwd` with ZERO `-Command` argument!
  const psEnv: DesktopLaunchEnvironment = {
    platform: "win32",
    hasGuiSession: () => true,
    isExecutableAvailable: async () => false,
    exec: async (cmd) => {
      executed.push(cmd);
    },
  };
  await launchNativeTerminalAtDir(psEnv, hostileWinDir);
  assert.deepEqual(executed[1], {
    command: "powershell.exe",
    args: ["-NoExit"],
    cwd: hostileWinDir,
    detached: true,
  });

  // Windows Terminal SSH escapes `;` -> `\;` so wt.exe's command delimiter cannot split the SSH command!
  await launchNativeSshTerminal(wtEnv, {
    host: "build.example.com",
    user: "alice",
    port: 2222,
    remoteDir: "/srv/a; new-tab calc",
  });
  const sshCmd = executed[2];
  assert.equal(sshCmd.command, "wt.exe");
  assert.equal(sshCmd.args[0], "new-tab");
  assert.equal(sshCmd.args[1], "--");
  const lastArg = sshCmd.args[sshCmd.args.length - 1];
  assert.ok(lastArg.includes("\\;"), `Expected escaped semicolon in wt.exe SSH arg, got: ${lastArg}`);
});

test("Linux reveal checks actual on-disk file kind and passes ONLY verified parent directory to xdg-open", async () => {
  if (process.platform === "win32") return; // POSIX local path test runs on Linux & macOS runners; Windows paths tested above
  const root = await realpath(await mkdtemp(join(tmpdir(), "fileport-linux-launch-")));
  const filePath = join(root, "run-me.sh");
  await writeFile(filePath, "#!/bin/sh\necho nope\n", "utf8");
  const executed: ExecCommand[] = [];
  const linuxEnv: DesktopLaunchEnvironment = {
    platform: "linux",
    hasGuiSession: () => true,
    isExecutableAvailable: async (bin) => bin === "xdg-open" || bin === "kitty",
    exec: async (cmd) => {
      executed.push(cmd);
    },
  };
  const svc = new FilePortService({
    dataDir: join(root, "data"),
    resolveWorkspaceDirectory: async () => root,
    launchEnv: linuxEnv,
  });

  try {
    await svc.init();
    const hostInstanceId = await svc.getHostInstanceId();
    const res = await svc.desktopResolver.resolveAction({
      deviceId: "dev-linux-1",
      remoteHostId: "srv_linux",
      remoteHostInstanceId: hostInstanceId,
      remotePath: filePath,
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(res.status, "matched");
    const opened = await svc.desktopResolver.openAction({
      deviceId: "dev-linux-1",
      actionToken: res.actionToken!,
    });
    assert.equal(opened.effectiveAction, "open-containing-folder");
    // Must open the parent directory, NEVER `run-me.sh` itself!
    assert.equal(executed[0].command, "xdg-open");
    assert.deepEqual(executed[0].args, [root]);

    // Linux terminal launch uses kitty --directory detached
    const termRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-linux-1",
      remoteHostId: "srv_linux",
      remoteHostInstanceId: hostInstanceId,
      remotePath: filePath,
      remoteFlavor: "posix",
      action: "open-native-terminal",
    });
    await svc.desktopResolver.openAction({
      deviceId: "dev-linux-1",
      actionToken: termRes.actionToken!,
      terminalId: "kitty",
    });
    assert.equal(executed[1].command, "kitty");
    assert.deepEqual(executed[1].args, ["--directory", root]);
    assert.equal(executed[1].detached, true);

    const openedSession = await svc.openSession("wks_linux");
    const lookup = await svc.journal.lookup(randomUUID());
    assert.equal(lookup, null);
    assert.ok(openedSession.session);
  } finally {
    await svc.dispose();
    await rm(root, { recursive: true, force: true });
  }
});
