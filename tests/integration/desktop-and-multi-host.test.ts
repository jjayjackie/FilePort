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
  detectInteractiveGuiSession,
  isTrustedWindowsInstallPath,
  launchNativeSshTerminal,
  launchNativeTerminalAtDir,
  resolveTrustedPosixExecutable,
  type DesktopLaunchEnvironment,
  type ExecCommand,
} from "../../server/desktop/launch";
import { desktopOpen } from "../../shared/contracts";
import { FilePortService } from "../../server/service";
import {
  parseWindowsIcaclsPrincipals,
  parseWindowsWhoamiCsv,
  writePrivateJsonAtomic,
  writePrivateTextAtomic,
} from "../../server/storage";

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
  let currentLiveInstanceId = "linux-mnt-101";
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
            liveInstanceId: currentLiveInstanceId,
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
      remoteShellFlavor: "posix",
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
      remoteShellFlavor: "posix",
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
      assert.match(executedCommands.at(-1)?.command ?? "", /^[a-zA-Z]:\\.*\\explorer\.exe$/i);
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

    // 6. Remount (changed mountId OR changed ephemeral liveInstanceId) BETWEEN resolve and open MUST be rejected!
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
      /offline|replaced|remounted|mount/i,
    );
    currentMountId = "mnt_build_1";

    // Same persistent mountId, DIFFERENT ephemeral liveInstanceId (unmounted & remounted!) MUST ALSO fail!
    const tokBeforeLiveChange = await desktopService.desktopResolver.resolveAction({
      deviceId,
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: `/srv/projects/demo/${hostileName}`,
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(tokBeforeLiveChange.status, "matched");
    currentLiveInstanceId = "linux-mnt-202";
    await assert.rejects(
      () => desktopService.desktopResolver.openAction({ deviceId, actionToken: tokBeforeLiveChange.actionToken! }),
      /offline|replaced|remounted|mount/i,
    );
    currentLiveInstanceId = "linux-mnt-101";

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
      assert.match(executedCommands.at(-1)?.command ?? "", /^[a-zA-Z]:\\.*\\wt\.exe$/i);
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
      remoteShellFlavor: "posix",
    });
    assert.equal(
      directArgv.argv[directArgv.argv.length - 1],
      "cd '/srv/projects/o'\\''malley; $bad' && exec \"$SHELL\" -l",
    );
    // Omitting remoteShellFlavor MUST default to "unknown" (plain interactive ssh -t, no auto-cd)!
    const defaultShellArgv = buildSshArgv({
      host: "build.example.com",
      user: "alice",
      port: 2222,
      remoteDir: "/srv/projects/o'malley; $bad",
    });
    assert.equal(defaultShellArgv.autoCdApplied, false);
    assert.deepEqual(defaultShellArgv.argv, ["ssh", "-t", "-p", "2222", "alice@build.example.com"]);
    await desktopService.desktopResolver.openAction({
      deviceId,
      actionToken: sshRes.actionToken!,
      terminalId: simulatedPlatform === "win32" ? "wt" : "Terminal",
    });
    if (simulatedPlatform === "win32") {
      assert.match(executedCommands.at(-1)?.command ?? "", /^[a-zA-Z]:\\.*\\wt\.exe$/i);
    } else {
      assert.equal(executedCommands.at(-1)?.command, "/usr/bin/osascript");
    }

    // 10. Tied mappings return status "ambiguous"
    mountOnline = true;
    await desktopService.mappings.save(reenabled.revision, {
      id: "map-build-2",
      desktopHostId: "srv_local_mac",
      remoteHostId: "srv_remote_ssh",
      remoteHostLabel: "Build Box Mirror",
      remotePrefix: "/srv/projects",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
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

test("Windows terminal adapters use absolute trusted executables (defeating cwd hijack) and gate POSIX SSH cd by remote shell flavor", async () => {
  const executed: ExecCommand[] = [];
  const hostileWinDir = "C:\\mnt\\o'malley; $(calc.exe) & whoami";

  const wtEnv: DesktopLaunchEnvironment = {
    platform: "win32",
    hasGuiSession: () => true,
    isExecutableAvailable: async (bin) => bin === "wt.exe",
    resolveExecutablePath: async (bin, forbiddenDir) => {
      // Simulate attacker planting wt.exe inside hostileWinDir — must NEVER be chosen!
      if (bin === "wt.exe") {
        assert.equal(forbiddenDir, hostileWinDir);
        return "C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe";
      }
      return null;
    },
    exec: async (cmd) => {
      executed.push(cmd);
    },
  };
  await launchNativeTerminalAtDir(wtEnv, hostileWinDir);
  assert.deepEqual(executed[0], {
    command: "C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe",
    args: ["new-tab", "-d", "."],
    cwd: hostileWinDir,
    detached: true,
  });

  // PowerShell fallback uses absolute System32 path + `-NoExit` + OS `cwd` with ZERO `-Command` argument!
  const psEnv: DesktopLaunchEnvironment = {
    platform: "win32",
    hasGuiSession: () => true,
    isExecutableAvailable: async () => false,
    resolveExecutablePath: async (bin) =>
      bin === "powershell.exe" ? "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" : null,
    exec: async (cmd) => {
      executed.push(cmd);
    },
  };
  await launchNativeTerminalAtDir(psEnv, hostileWinDir);
  assert.deepEqual(executed[1], {
    command: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    args: ["-NoExit"],
    cwd: hostileWinDir,
    detached: true,
  });

  // Windows Terminal SSH escapes `;` -> `\;` for POSIX remote shells and uses trusted absolute ssh.exe!
  const wtSshEnv: DesktopLaunchEnvironment = {
    platform: "win32",
    hasGuiSession: () => true,
    isExecutableAvailable: async (bin) => bin === "wt.exe" || bin === "ssh.exe",
    resolveExecutablePath: async (bin) => {
      if (bin === "wt.exe") return "C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe";
      if (bin === "ssh.exe") return "C:\\Windows\\System32\\OpenSSH\\ssh.exe";
      return null;
    },
    exec: async (cmd) => {
      executed.push(cmd);
    },
  };
  await launchNativeSshTerminal(wtSshEnv, {
    host: "build.example.com",
    user: "alice",
    port: 2222,
    remoteDir: "/srv/a; new-tab calc",
    remoteFlavor: "posix",
    remoteShellFlavor: "posix",
  });
  const sshCmd = executed[2];
  assert.equal(sshCmd.command, "C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe");
  assert.equal(sshCmd.args[0], "new-tab");
  assert.equal(sshCmd.args[1], "--");
  assert.equal(sshCmd.args[2], "C:\\Windows\\System32\\OpenSSH\\ssh.exe");
  const lastArg = sshCmd.args[sshCmd.args.length - 1];
  assert.ok(lastArg.includes("\\;"), `Expected escaped semicolon in wt.exe SSH arg, got: ${lastArg}`);

  // Non-POSIX remote shells (Windows cmd/PowerShell/unknown) MUST NOT receive POSIX `cd '...' && exec "$SHELL" -l`!
  const winCmdSsh = buildSshArgv({
    host: "winbox.internal",
    user: "admin",
    remoteDir: "C:\\Users\\admin\\repo",
    remoteFlavor: "win32",
    remoteShellFlavor: "cmd",
  });
  assert.equal(winCmdSsh.autoCdApplied, false);
  assert.deepEqual(winCmdSsh.argv, ["ssh", "-t", "admin@winbox.internal"]);
  assert.equal(winCmdSsh.argv.some((a) => a.includes("$SHELL")), false);

  const psRemoteSsh = buildSshArgv({
    host: "winbox.internal",
    remoteDir: "C:\\work",
    remoteFlavor: "win32",
    remoteShellFlavor: "powershell",
  });
  assert.equal(psRemoteSsh.autoCdApplied, false);
  assert.deepEqual(psRemoteSsh.argv, ["ssh", "-t", "winbox.internal"]);
});

test("Linux local_workspace authenticates via RootManager cap, rejects unmapped remote bypass, and bounds long openAction detail", async () => {
  if (process.platform === "win32") return;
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
    const openedSession = await svc.openSession("wks_linux");
    const listed = await svc.fs.listDirectory({
      session: openedSession.session,
      dir: openedSession.initialDir.dir,
      limit: 50,
      hidden: false,
      sort: "name",
      direction: "asc",
    });
    const runMeEntry = listed.items.find((i) => i.name === "run-me.sh")!;

    // Remote handoff without mapping MUST NOT bypass into local files!
    const unmapped = await svc.desktopResolver.resolveAction({
      deviceId: "dev-linux-1",
      mode: "remote_handoff",
      remoteHostId: "srv_linux",
      remotePath: filePath,
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(unmapped.status, "unbound");

    // Authenticated local_workspace uses live session + capability handle!
    const res = await svc.desktopResolver.resolveAction({
      deviceId: "dev-linux-1",
      mode: "local_workspace",
      localSession: openedSession.session,
      localTargetCap: runMeEntry.id,
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(res.status, "matched");
    const opened = await svc.desktopResolver.openAction({
      deviceId: "dev-linux-1",
      actionToken: res.actionToken!,
    });
    assert.equal(opened.effectiveAction, "open-containing-folder");
    assert.equal(executed[0].command, "/usr/bin/xdg-open");
    assert.deepEqual(executed[0].args, [root]);

    // Linux terminal launch uses verified absolute /usr/bin/kitty --directory detached
    const termRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-linux-1",
      mode: "local_workspace",
      localSession: openedSession.session,
      localTargetCap: runMeEntry.id,
      remoteFlavor: "posix",
      action: "open-native-terminal",
    });
    const termOpen = await svc.desktopResolver.openAction({
      deviceId: "dev-linux-1",
      actionToken: termRes.actionToken!,
      terminalId: "kitty",
    });
    assert.equal(executed[1].command, "/usr/bin/kitty");
    assert.deepEqual(executed[1].args, ["--directory", root]);
    assert.equal(executed[1].detached, true);
    // Validate output strictly against desktopOpen.output schema (detail <= 512 chars!)
    desktopOpen.output.parse(termOpen);

    // Long >600 char nested directory path still passes desktopOpen.output Zod validation!
    let deepDir = root;
    for (let i = 0; i < 8; i += 1) {
      deepDir = join(deepDir, `segment-${String(i).padStart(2, "0")}-${"a".repeat(70)}`);
    }
    await mkdir(deepDir, { recursive: true });
    const deepResolved = await svc.fs.resolvePath(openedSession.session, deepDir);
    assert.equal(deepResolved.status, "ok");
    const longRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-linux-1",
      mode: "local_workspace",
      localSession: openedSession.session,
      localTargetCap: deepResolved.directory!.dir,
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(longRes.status, "matched");
    const longOpened = await svc.desktopResolver.openAction({
      deviceId: "dev-linux-1",
      actionToken: longRes.actionToken!,
    });
    assert.ok((longOpened.detail?.length ?? 0) <= 512, "openAction detail must be bounded <= 512 chars");
    desktopOpen.output.parse(longOpened);

    const lookup = await svc.journal.lookup(randomUUID());
    assert.equal(lookup, null);
  } finally {
    await svc.dispose();
    await rm(root, { recursive: true, force: true });
  }
});

test("pairing v2 serializes concurrent verifyProof + revoke across restart and invalidates legacy v1 stores", async () => {
  const root = await mkdtemp(join(tmpdir(), "fileport-pair-v2-"));
  const dataDir = join(root, "data");
  await mkdir(dataDir, { recursive: true });

  try {
    // 1. Legacy v1 desktop-pairing.json is explicitly invalidated with legacyRePairRequired: true!
    const legacyDeviceId = "dev-legacy-v1-001";
    const legacySecret = randomBytes(32).toString("hex");
    await writePrivateJsonAtomic(join(dataDir, "desktop-pairing.json"), {
      version: 1,
      epoch: 3,
      devices: [
        {
          deviceId: legacyDeviceId,
          deviceLabel: "Old Client",
          deviceSecret: legacySecret,
          pairedAt: new Date().toISOString(),
        },
      ],
      recentNonces: [],
    });

    const guiEnv: DesktopLaunchEnvironment = {
      platform: "darwin",
      hasGuiSession: () => true,
      isExecutableAvailable: async () => true,
      exec: async () => {},
    };
    const svc1 = new FilePortService({
      dataDir,
      resolveWorkspaceDirectory: async () => root,
      launchEnv: guiEnv,
    });
    await svc1.init();
    const legacyStatus = await svc1.pairing.getStatus(legacyDeviceId);
    assert.equal(legacyStatus.paired, false);
    assert.equal(legacyStatus.legacyRePairRequired, true);
    assert.ok(legacyStatus.epoch > 3);

    // 2. Concurrent pairing challenges write distinct files without clobbering each other!
    const chA = await svc1.pairing.begin("dev-concurrent-A", "Device A");
    const chB = await svc1.pairing.begin("dev-concurrent-B", "Device B");
    assert.notEqual(chA.challengeFilePath, chB.challengeFilePath);
    const codeA = await readPairingCodeFromFile(chA.challengeFilePath);
    const codeB = await readPairingCodeFromFile(chB.challengeFilePath);
    const secretA = randomBytes(32).toString("hex");
    const secretB = randomBytes(32).toString("hex");
    const pairedA = await svc1.pairing.finish({
      challengeId: chA.challengeId,
      challengeCode: codeA,
      deviceId: "dev-concurrent-A",
      deviceLabel: "Device A",
      deviceSecret: secretA,
      replaceExisting: false,
    });
    await svc1.pairing.finish({
      challengeId: chB.challengeId,
      challengeCode: codeB,
      deviceId: "dev-concurrent-B",
      deviceLabel: "Device B",
      deviceSecret: secretB,
      replaceExisting: false,
    });

    // 3. Concurrent verifyProof + revoke NEVER resurrects revoked device on restart!
    const verifyProof = makeBoundProof({
      deviceId: "dev-concurrent-A",
      secretHex: secretA,
      hostInstanceId: pairedA.hostInstanceId,
      epoch: pairedA.epoch,
      scope: "mapping.list",
      requestPayload: {},
    });
    const revokeProof = makeBoundProof({
      deviceId: "dev-concurrent-A",
      secretHex: secretA,
      hostInstanceId: pairedA.hostInstanceId,
      epoch: pairedA.epoch,
      scope: "desktop.pair.revoke",
      requestPayload: { deviceId: "dev-concurrent-A" },
    });
    await Promise.allSettled([
      svc1.pairing.verifyProof(verifyProof, "mapping.list", {}),
      svc1.pairing.revoke({ deviceId: "dev-concurrent-A", proof: revokeProof }),
    ]);
    await svc1.dispose();

    // Restart from disk: Device A MUST stay revoked, Device B MUST stay paired!
    const svc2 = new FilePortService({
      dataDir,
      resolveWorkspaceDirectory: async () => root,
      launchEnv: guiEnv,
    });
    await svc2.init();
    assert.equal((await svc2.pairing.getStatus("dev-concurrent-A")).paired, false);
    assert.equal((await svc2.pairing.getStatus("dev-concurrent-B")).paired, true);
    await svc2.dispose();
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("Round 3 desktop hardening: mapping controls SSH shell, nested mount detection on final target, stale candidate re-prompts, strict headless detection, trusted executable resolution, and fail-closed corrupt stores", async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), "fileport-r3-desktop-")));
  const mountRoot = join(root, "mnt-a");
  const nestedMount = join(mountRoot, "nested");
  const dataDir = join(root, "data");
  await mkdir(nestedMount, { recursive: true });
  await writeFile(join(mountRoot, "top.txt"), "top", "utf8");
  await writeFile(join(nestedMount, "inner.txt"), "inner", "utf8");

  let includeNestedMount = true;
  let outerLiveInstanceId: string | undefined = "linux-mnt-500";
  const discoverMounts = async (): Promise<DiscoveredMount[]> => {
    const list: DiscoveredMount[] = [
      {
        mountId: "mnt_outer",
        liveInstanceId: outerLiveInstanceId,
        protocol: "sshfs",
        localMountpoint: mountRoot,
        remoteUri: null,
        remoteHost: "srv.example.com",
        remoteUser: "alice",
        remotePort: 22,
        remotePrefix: "/srv",
        mountRoot: "/",
        fsType: "fuse.sshfs",
        requiresExplicitMapping: false,
        supportsPosixCwd: true,
        note: null,
      },
    ];
    if (includeNestedMount) {
      list.push({
        mountId: "mnt_nested_other",
        liveInstanceId: "linux-mnt-999",
        protocol: "sshfs",
        localMountpoint: nestedMount,
        remoteUri: null,
        remoteHost: "other.example.com",
        remoteUser: "bob",
        remotePort: 22,
        remotePrefix: "/other",
        mountRoot: "/",
        fsType: "fuse.sshfs",
        requiresExplicitMapping: false,
        supportsPosixCwd: true,
        note: null,
      });
    }
    return list;
  };

  const svc = new FilePortService({
    dataDir,
    resolveWorkspaceDirectory: async () => mountRoot,
    mountDiscover: discoverMounts,
    launchEnv: {
      platform: process.platform === "win32" ? "win32" : "linux",
      hasGuiSession: () => true,
      isExecutableAvailable: async () => true,
      exec: async () => {},
    },
  });

  try {
    await svc.init();
    const list0 = await svc.mappings.list();
    await svc.mappings.save(list0.revision, {
      id: "map-outer",
      desktopHostId: "srv_L",
      remoteHostId: "srv_R",
      remoteHostLabel: "Remote R",
      remotePrefix: "/srv",
      remoteFlavor: "posix",
      remoteShellFlavor: "unknown",
      localPrefix: mountRoot,
      protocol: "sshfs",
      mountIdentity: "mnt_outer",
      sshHost: "srv.example.com",
      sshUser: "alice",
      sshPort: 22,
      enabled: true,
    });

    // 1. HIGH #13: Remote handoff requesting `remoteShellFlavor: "posix"` CANNOT override L's saved `"unknown"` mapping!
    const sshRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r3",
      remoteHostId: "srv_R",
      remoteHostName: "srv.example.com",
      remotePath: "/srv/top.txt",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(sshRes.status, "matched");
    assert.equal(sshRes.sshCommandPreview?.includes("$SHELL"), false);

    // 2. HIGH #14: Nested mount covering final file inside mapping prefix MUST reject as mount_offline!
    const nestedRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r3",
      remoteHostId: "srv_R",
      remoteHostName: "srv.example.com",
      remotePath: "/srv/nested/inner.txt",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(nestedRes.status, "mount_offline");

    // Missing liveInstanceId when token captured expectedLiveInstanceId MUST fail at open time!
    includeNestedMount = false;
    const okRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r3",
      remoteHostId: "srv_R",
      remoteHostName: "srv.example.com",
      remotePath: "/srv/top.txt",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(okRes.status, "matched");
    outerLiveInstanceId = undefined;
    await assert.rejects(
      () => svc.desktopResolver.openAction({ deviceId: "dev-r3", actionToken: okRes.actionToken! }),
      /instance|remounted|mount/i,
    );
    outerLiveInstanceId = "linux-mnt-500";

    // 3. MEDIUM #23: Stale preferredLocalPath MUST return `ambiguous` instead of silently picking `[0]`!
    const stalePref = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r3",
      remoteHostId: "srv_R",
      remoteHostName: "srv.example.com",
      remotePath: "/srv/top.txt",
      remoteFlavor: "posix",
      action: "reveal",
      preferredLocalPath: join(root, "does-not-match"),
    });
    assert.equal(stalePref.status, "ambiguous");

    // 4. MEDIUM #24: Strict headless detection fails closed on macOS Background/empty env and Windows empty SESSIONNAME!
    assert.equal(detectInteractiveGuiSession("darwin", {}, "Background"), false);
    assert.equal(detectInteractiveGuiSession("darwin", {}, "Aqua"), true);
    assert.equal(detectInteractiveGuiSession("darwin", {}), false);
    assert.equal(detectInteractiveGuiSession("win32", { USERNAME: "alice" }), false);
    assert.equal(detectInteractiveGuiSession("win32", { SESSIONNAME: "Services", USERNAME: "alice" }), false);
    assert.equal(detectInteractiveGuiSession("win32", { SESSIONNAME: "Console", USERNAME: "alice" }), true);
    assert.equal(detectInteractiveGuiSession("win32", { SESSIONNAME: "RDP-Tcp#3", USERNAME: "alice" }), true);

    // 5. HIGH #16 & #29: Production executable resolvers ignore relative PATH entries & reject untrusted Windows dirs!
    const fakeEnvWin = {
      SystemRoot: "C:\\Windows",
      ProgramFiles: "C:\\Program Files",
      "ProgramFiles(x86)": "C:\\Program Files (x86)",
      LOCALAPPDATA: "C:\\Users\\alice\\AppData\\Local",
    };
    assert.equal(isTrustedWindowsInstallPath("C:\\Windows\\System32\\OpenSSH\\ssh.exe", fakeEnvWin), true);
    assert.equal(isTrustedWindowsInstallPath("C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe", fakeEnvWin), true);
    assert.equal(isTrustedWindowsInstallPath("C:\\Temp\\evil-wt.exe", fakeEnvWin), false);
    assert.equal(isTrustedWindowsInstallPath("C:\\Users\\alice\\Downloads\\ssh.exe", fakeEnvWin), false);

    if (process.platform !== "win32") {
      // Relative "." and empty PATH entries MUST NEVER resolve an executable!
      const resolvedRel = await resolveTrustedPosixExecutable("sh", undefined, ".:relative/bin:");
      assert.equal(resolvedRel, null);
      const resolvedAbs = await resolveTrustedPosixExecutable("sh", undefined, ".:/bin:/usr/bin");
      assert.ok(resolvedAbs && resolvedAbs.startsWith("/"));
    }

    // 6. HIGH #12: Windows whoami/icacls parsers accurately identify foreign ACEs!
    const parsedId = parseWindowsWhoamiCsv('"HOST\\alice","S-1-5-21-100-200-300-1001"\r\n');
    assert.deepEqual(parsedId, { accountName: "HOST\\alice", sid: "S-1-5-21-100-200-300-1001" });
    const principals = parseWindowsIcaclsPrincipals(
      "C:\\data\\secret HOST\\alice:(OI)(CI)(F)\r\n               BUILTIN\\Users:(RX)\r\n\r\nSuccessfully processed 1 files\r\n",
      "C:\\data\\secret",
    );
    assert.deepEqual(principals, ["HOST\\alice", "BUILTIN\\Users"]);

    // 7. MEDIUM #22: Corrupted mount-mappings.json fails closed instead of silently loading an empty store!
    await svc.dispose();
    await writePrivateTextAtomic(join(dataDir, "mount-mappings.json"), "{corrupt-json");
    const brokenSvc = new FilePortService({
      dataDir,
      resolveWorkspaceDirectory: async () => mountRoot,
    });
    await assert.rejects(() => brokenSvc.mappings.list(), /JSON|corrupt/i);
    await brokenSvc.dispose();
  } finally {
    await svc.dispose().catch(() => {});
    await rm(root, { recursive: true, force: true });
  }
});

test("Round 4 desktop: full OS mount topology detects nested local mount beneath SSHFS, unbound manual mapping rejected, and legacy v1 posix mapping downgrades to unknown", async () => {
  const root = await mkdtemp(join(tmpdir(), "fileport-r4-desktop-"));
  const dataDir = join(root, "data");
  const mountRoot = join(root, "sshfs-mnt");
  const nestedLocalMount = join(mountRoot, "local-bind");
  await mkdir(nestedLocalMount, { recursive: true });
  await writeFile(join(mountRoot, "outer.txt"), "outer", "utf8");
  await writeFile(join(nestedLocalMount, "shadowed.txt"), "shadowed", "utf8");

  // 1. MEDIUM #21: Write a legacy v1 `mount-mappings.json` where v1 client had prefilled `remoteShellFlavor: "posix"`.
  await mkdir(dataDir, { recursive: true, mode: 0o700 });
  await writePrivateJsonAtomic(join(dataDir, "mount-mappings.json"), {
    version: 1,
    counter: 1,
    revision: "rev-1-legacy",
    mappings: [
      {
        id: "map-legacy-v1",
        desktopHostId: "srv_L",
        remoteHostId: "srv_R",
        remoteHostLabel: "Remote R",
        remotePrefix: "/srv",
        remoteFlavor: "posix",
        remoteShellFlavor: "posix",
        localPrefix: mountRoot,
        protocol: "sshfs",
        mountIdentity: "mnt_outer",
        sshHost: "srv.example.com",
        sshUser: "alice",
        sshPort: 22,
        enabled: true,
      },
      {
        id: "map-manual-unbound",
        desktopHostId: "srv_L",
        remoteHostId: "srv_R2",
        remoteHostLabel: "Manual R2",
        remotePrefix: "/srv",
        remoteFlavor: "posix",
        remoteShellFlavor: "unknown",
        localPrefix: mountRoot,
        protocol: "sshfs",
        mountIdentity: null,
        sshHost: "other-host.example.com",
        sshUser: null,
        sshPort: null,
        enabled: true,
      },
    ],
  });

  const svc = new FilePortService({
    dataDir,
    resolveWorkspaceDirectory: async () => mountRoot,
    mountDiscover: async () => [
      {
        mountId: "mnt_outer",
        liveInstanceId: "linux-mnt-700",
        protocol: "sshfs",
        localMountpoint: mountRoot,
        remoteUri: null,
        remoteHost: "srv.example.com",
        remoteUser: "alice",
        remotePort: 22,
        remotePrefix: "/srv",
        mountRoot: "/",
        fsType: "fuse.sshfs",
        requiresExplicitMapping: false,
        supportsPosixCwd: true,
        note: null,
      },
    ],
    // Full OS topology reveals an unrecognized local `tmpfs` mount underneath `mountRoot/local-bind`!
    mountTopology: async () => [
      { mountpoint: mountRoot, fsType: "fuse.sshfs", liveInstanceId: "linux-mnt-700" },
      { mountpoint: nestedLocalMount, fsType: "tmpfs", liveInstanceId: "linux-mnt-701" },
    ],
    launchEnv: {
      platform: "linux",
      hasGuiSession: () => true,
      isExecutableAvailable: async () => true,
      exec: async () => {},
    },
  });

  try {
    await svc.init();
    const loaded = await svc.mappings.list();
    const migrated = loaded.mappings.find((m) => m.id === "map-legacy-v1");
    assert.equal(migrated?.remoteShellFlavor, "unknown", "Legacy v1 posix mapping must migrate to unconfirmed unknown");

    // SSH terminal uses plain `ssh -t` (no `$SHELL` injection) until explicitly confirmed in v2!
    const sshPreview = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r4",
      remoteHostId: "srv_R",
      remoteHostName: "srv.example.com",
      remotePath: "/srv/outer.txt",
      remoteFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(sshPreview.status, "matched");
    assert.equal(sshPreview.sshCommandPreview?.includes("$SHELL"), false);

    // 2. HIGH #13a: Full OS mount topology detects nested local `tmpfs` mount shadowing `/srv/local-bind/shadowed.txt`!
    const shadowedRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r4",
      remoteHostId: "srv_R",
      remoteHostName: "srv.example.com",
      remotePath: "/srv/local-bind/shadowed.txt",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(shadowedRes.status, "mount_offline");

    // 3. HIGH #13b: Manual mapping with `mountIdentity: null` and mismatched `sshHost` MUST be rejected!
    const unboundRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r4",
      remoteHostId: "srv_R2",
      remoteHostName: "other-host.example.com",
      remotePath: "/srv/outer.txt",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(unboundRes.status, "unavailable");
  } finally {
    await svc.dispose().catch(() => {});
    await rm(root, { recursive: true, force: true });
  }
});

test("Round 5 desktop: unbound manual mapping verifies protocol/host/port/user/export AND Darwin same-mountpoint overmount fails closed", async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), "fileport-r5-desktop-")));
  const dataDir = join(root, "data");
  const mountRoot = join(root, "Volumes-devbox");
  await mkdir(mountRoot, { recursive: true });
  await writeFile(join(mountRoot, "app.ts"), "export const ok = true;\n", "utf8");

  let simulateOvermount = false;
  const svc = new FilePortService({
    dataDir,
    resolveWorkspaceDirectory: async () => mountRoot,
    mountDiscover: async () => [
      {
        mountId: "mnt_devbox",
        liveInstanceId: undefined,
        protocol: "sshfs",
        localMountpoint: mountRoot,
        remoteUri: null,
        remoteHost: "srv.example.com",
        remoteUser: "alice",
        remotePort: 22,
        remotePrefix: "/srv/app",
        mountRoot: "/",
        fsType: "osxfuse",
        requiresExplicitMapping: false,
        supportsPosixCwd: true,
        note: null,
      },
    ],
    mountTopology: async () =>
      simulateOvermount
        ? [
            { mountpoint: mountRoot, fsType: "osxfuse" },
            { mountpoint: mountRoot, fsType: "apfs" },
          ]
        : [{ mountpoint: mountRoot, fsType: "osxfuse" }],
    launchEnv: {
      platform: process.platform === "win32" ? "win32" : "darwin",
      hasGuiSession: () => true,
      isExecutableAvailable: async () => true,
      exec: async () => {},
    },
  });

  try {
    await svc.init();
    const saveMapping = async (
      overrides: Partial<{
        id: string;
        remoteHostId: string;
        remotePrefix: string;
        protocol: "sshfs" | "unknown";
        mountIdentity: string | null;
        sshHost: string | null;
        sshUser: string | null;
        sshPort: number | null;
      }>,
    ) => {
      const cur = await svc.mappings.list();
      await svc.mappings.save(cur.revision, {
        id: overrides.id ?? "map-test",
        desktopHostId: "srv_L",
        remoteHostId: overrides.remoteHostId ?? "srv_R",
        remoteHostLabel: "Devbox",
        remotePrefix: overrides.remotePrefix ?? "/srv/app",
        remoteFlavor: "posix",
        remoteShellFlavor: "unknown",
        localPrefix: mountRoot,
        protocol: overrides.protocol ?? "sshfs",
        mountIdentity: overrides.mountIdentity !== undefined ? overrides.mountIdentity : null,
        sshHost: overrides.sshHost !== undefined ? overrides.sshHost : "srv.example.com",
        sshUser: overrides.sshUser !== undefined ? overrides.sshUser : "alice",
        sshPort: overrides.sshPort !== undefined ? overrides.sshPort : 22,
        enabled: true,
      });
    };

    // 1. protocol: "unknown" unbound mapping -> MUST be rejected!
    await saveMapping({ id: "m-proto", remoteHostId: "srv_proto", protocol: "unknown" });
    assert.equal(
      (
        await svc.desktopResolver.resolveAction({
          deviceId: "dev-r5",
          remoteHostId: "srv_proto",
          remoteHostName: "srv.example.com",
          remotePath: "/srv/app/app.ts",
          remoteFlavor: "posix",
          action: "reveal",
        })
      ).status,
      "unavailable",
    );

    // 2. Mismatched port (2222 vs 22) -> MUST be rejected!
    await saveMapping({ id: "m-port", remoteHostId: "srv_port", sshPort: 2222 });
    assert.equal(
      (
        await svc.desktopResolver.resolveAction({
          deviceId: "dev-r5",
          remoteHostId: "srv_port",
          remoteHostName: "srv.example.com",
          remotePath: "/srv/app/app.ts",
          remoteFlavor: "posix",
          action: "reveal",
        })
      ).status,
      "unavailable",
    );

    // 3. Mismatched user (bob vs alice) -> MUST be rejected!
    await saveMapping({ id: "m-user", remoteHostId: "srv_user", sshUser: "bob" });
    assert.equal(
      (
        await svc.desktopResolver.resolveAction({
          deviceId: "dev-r5",
          remoteHostId: "srv_user",
          remoteHostName: "srv.example.com",
          remotePath: "/srv/app/app.ts",
          remoteFlavor: "posix",
          action: "reveal",
        })
      ).status,
      "unavailable",
    );

    // 4. Mismatched remotePrefix export (/srv/other vs /srv/app) -> MUST be rejected!
    await saveMapping({ id: "m-export", remoteHostId: "srv_export", remotePrefix: "/srv/other" });
    assert.equal(
      (
        await svc.desktopResolver.resolveAction({
          deviceId: "dev-r5",
          remoteHostId: "srv_export",
          remoteHostName: "srv.example.com",
          remotePath: "/srv/other/app.ts",
          remoteFlavor: "posix",
          action: "reveal",
        })
      ).status,
      "unavailable",
    );

    // 5. Exact matching unbound manual mapping -> SUCCEEDS!
    await saveMapping({ id: "m-exact", remoteHostId: "srv_exact" });
    assert.equal(
      (
        await svc.desktopResolver.resolveAction({
          deviceId: "dev-r5",
          remoteHostId: "srv_exact",
          remoteHostName: "srv.example.com",
          remotePath: "/srv/app/app.ts",
          remoteFlavor: "posix",
          action: "reveal",
        })
      ).status,
      "matched",
    );

    // 6. Darwin same-mountpoint overmount (2 mounts stacked at exact same mountpoint) -> MUST reject as mount_offline!
    simulateOvermount = true;
    await saveMapping({ id: "m-bound", remoteHostId: "srv_overmount", mountIdentity: "mnt_devbox" });
    assert.equal(
      (
        await svc.desktopResolver.resolveAction({
          deviceId: "dev-r5",
          remoteHostId: "srv_overmount",
          remoteHostName: "srv.example.com",
          remotePath: "/srv/app/app.ts",
          remoteFlavor: "posix",
          action: "reveal",
        })
      ).status,
      "mount_offline",
    );
  } finally {
    await svc.dispose().catch(() => {});
    await rm(root, { recursive: true, force: true });
  }
});
