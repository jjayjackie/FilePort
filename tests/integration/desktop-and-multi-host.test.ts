import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { hmacSha256HexClient } from "../../client/crypto";
import type { DesktopProof, DiscoveredMount } from "../../shared/schemas";
import { buildSshArgv, type DesktopLaunchEnvironment, type ExecCommand } from "../../server/desktop/launch";
import { FilePortService } from "../../server/service";

function makeProof(deviceId: string, secretHex: string, scope: string): DesktopProof {
  const timestamp = Date.now();
  const nonce = randomBytes(16).toString("hex");
  const signature = hmacSha256HexClient(secretHex, `${scope}:${deviceId}:${timestamp}:${nonce}`);
  return { deviceId, timestamp, nonce, signature };
}

test("two-daemon scenario: pairing, mount mapping precedence, offline-mount safety, and argv-safe OS openers", async () => {
  const root = await mkdtemp(join(tmpdir(), "fileport-desktop-test-"));
  const remoteWsDir = join(root, "remote-srv", "projects", "demo");
  const localMountDir = join(root, "local-volumes", "build-projects");
  const localMountDir2 = join(root, "local-volumes", "build-projects-mirror");
  const remoteDataDir = join(root, "remote-data");
  const localDataDir = join(root, "local-data");

  await mkdir(remoteWsDir, { recursive: true });
  await mkdir(join(localMountDir, "demo"), { recursive: true });
  await mkdir(join(localMountDir2, "demo"), { recursive: true });
  await writeFile(join(localMountDir, "demo", "o'malley; $bad -file.ts"), "export const x = 1;\n", "utf8");

  let mountOnline = true;
  const executedCommands: ExecCommand[] = [];

  const mockEnv: DesktopLaunchEnvironment = {
    platform: "darwin",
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
            mountId: "mnt_build_1",
            protocol: "sshfs",
            localMountpoint: localMountDir,
            remoteHost: "build.example.com",
            remoteUser: "alice",
            remotePort: 2222,
            remotePrefix: "/srv/projects",
            fsType: "macfuse",
            requiresExplicitMapping: false,
            supportsPosixCwd: true,
            note: null,
          },
        ]
      : [];

  const desktopService = new FilePortService({
    dataDir: localDataDir,
    resolveWorkspaceDirectory: async () => localMountDir,
    mountDiscover: discoverMounts,
    launchEnv: mockEnv,
  });
  const remoteService = new FilePortService({
    dataDir: remoteDataDir,
    resolveWorkspaceDirectory: async () => remoteWsDir,
  });

  try {
    await desktopService.init();
    await remoteService.init();

    const deviceId = "dev-desktop-e2e-001";
    const deviceSecret = randomBytes(32).toString("hex");

    // 1. Pairing challenge rejects wrong code, accepts right code, and rejects replay nonces
    const challenge = await desktopService.pairing.begin(deviceId, "MacBook Pro");
    await assert.rejects(
      () =>
        desktopService.pairing.finish({
          challengeId: challenge.challengeId,
          challengeCode: "ZZZZZZ",
          deviceId,
          deviceLabel: "MacBook Pro",
          deviceSecret,
        }),
      /Invalid pairing challenge code/,
    );
    const paired = await desktopService.pairing.finish({
      challengeId: challenge.challengeId,
      challengeCode: challenge.challengeCode,
      deviceId,
      deviceLabel: "MacBook Pro",
      deviceSecret,
    });
    assert.equal(paired.paired, true);

    const proof1 = makeProof(deviceId, deviceSecret, "mapping.list");
    await desktopService.pairing.verifyProof(proof1, "mapping.list");
    await assert.rejects(
      () => desktopService.pairing.verifyProof(proof1, "mapping.list"),
      /replay rejected/i,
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
      desktopHostId: "srv_local_mac",
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: "/srv/projects-old/secret.txt",
      remoteFlavor: "posix",
      entryKind: "file",
      action: "reveal",
    });
    assert.equal(siblingRes.status, "unbound");

    // 4. Matched file with hostile characters reveals via exact argv (Finder `/usr/bin/open -R`)
    const hostileName = "o'malley; $bad -file.ts";
    const resolvedReveal = await desktopService.desktopResolver.resolveAction({
      deviceId,
      desktopHostId: "srv_local_mac",
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: `/srv/projects/demo/${hostileName}`,
      remoteFlavor: "posix",
      entryKind: "file",
      action: "reveal",
    });
    assert.equal(resolvedReveal.status, "matched");
    assert.equal(resolvedReveal.resolvedLocalPath, join(localMountDir, "demo", hostileName));
    assert.ok(resolvedReveal.actionToken);

    const openedReveal = await desktopService.desktopResolver.openAction({
      deviceId,
      actionToken: resolvedReveal.actionToken!,
    });
    assert.equal(openedReveal.launched, true);
    assert.equal(openedReveal.targetLabel, "Finder");
    assert.deepEqual(executedCommands.at(-1), {
      command: "/usr/bin/open",
      args: ["-R", join(localMountDir, "demo", hostileName)],
    });

    // Single-use actionToken cannot be replayed
    await assert.rejects(
      () => desktopService.desktopResolver.openAction({ deviceId, actionToken: resolvedReveal.actionToken! }),
      /invalid|expired|consumed/i,
    );

    // 5. Native terminal on a file opens its parent mounted directory
    const resolvedTerm = await desktopService.desktopResolver.resolveAction({
      deviceId,
      desktopHostId: "srv_local_mac",
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: `/srv/projects/demo/${hostileName}`,
      remoteFlavor: "posix",
      entryKind: "file",
      action: "open-native-terminal",
    });
    assert.equal(resolvedTerm.status, "matched");
    assert.equal(resolvedTerm.resolvedLocalPath, join(localMountDir, "demo"));
    await desktopService.desktopResolver.openAction({
      deviceId,
      actionToken: resolvedTerm.actionToken!,
      terminalId: "Terminal",
    });
    assert.deepEqual(executedCommands.at(-1), {
      command: "/usr/bin/open",
      args: ["-a", "Terminal", join(localMountDir, "demo")],
    });

    // 6. Unmounted / offline mount refuses opening the underlying empty directory
    mountOnline = false;
    const offlineRes = await desktopService.desktopResolver.resolveAction({
      deviceId,
      desktopHostId: "srv_local_mac",
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: "/srv/projects/demo/a.ts",
      remoteFlavor: "posix",
      entryKind: "file",
      action: "reveal",
    });
    assert.equal(offlineRes.status, "mount_offline");
    assert.equal(offlineRes.actionToken, null);

    // 7. Native SSH terminal still works cleanly when mount is offline, quoting hostile remote dir safely
    const sshRes = await desktopService.desktopResolver.resolveAction({
      deviceId,
      desktopHostId: "srv_local_mac",
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: "/srv/projects/o'malley; $bad",
      remoteFlavor: "posix",
      entryKind: "directory",
      action: "open-ssh-terminal",
    });
    assert.equal(sshRes.status, "matched");
    assert.equal(sshRes.effectiveAction, "open-ssh-terminal");
    assert.ok(sshRes.sshCommandPreview?.includes("ssh -t -p 2222 alice@build.example.com"));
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
      terminalId: "Terminal",
    });
    assert.equal(executedCommands.at(-1)?.command, "/usr/bin/osascript");

    // 8. Tied mappings return status "ambiguous" with both candidates
    mountOnline = true;
    await desktopService.mappings.save(saved.revision, {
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
      desktopHostId: "srv_local_mac",
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: "/srv/projects/demo/a.ts",
      remoteFlavor: "posix",
      entryKind: "file",
      action: "reveal",
    });
    assert.equal(ambigRes.status, "ambiguous");
    assert.equal(ambigRes.candidates.length, 2);

    // 9. Revoking pairing blocks future proof checks
    const rev = await desktopService.pairing.revoke(deviceId);
    assert.equal(rev.revoked, true);
    await assert.rejects(
      () => desktopService.pairing.verifyProof(makeProof(deviceId, deviceSecret, "desktop.open"), "desktop.open"),
      /not paired/i,
    );
  } finally {
    await desktopService.dispose();
    await remoteService.dispose();
    await rm(root, { recursive: true, force: true });
  }
});

test("Linux reveal falls back safely to open-containing-folder (xdg-open parent) and never executes selected file", async () => {
  const root = await mkdtemp(join(tmpdir(), "fileport-linux-launch-"));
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
    const res = await svc.desktopResolver.resolveAction({
      deviceId: "dev-linux-1",
      desktopHostId: "srv_linux",
      remoteHostId: "srv_linux",
      remotePath: filePath,
      remoteFlavor: "posix",
      entryKind: "file",
      action: "reveal",
    });
    assert.equal(res.status, "matched");
    const opened = await svc.desktopResolver.openAction({
      deviceId: "dev-linux-1",
      actionToken: res.actionToken!,
    });
    assert.equal(opened.effectiveAction, "open-containing-folder");
    // Must open the parent directory, NEVER `run-me.sh` itself!
    assert.deepEqual(executed[0], { command: "xdg-open", args: [root] });

    // Linux terminal launch uses kitty --directory
    const termRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-linux-1",
      desktopHostId: "srv_linux",
      remoteHostId: "srv_linux",
      remotePath: filePath,
      remoteFlavor: "posix",
      entryKind: "file",
      action: "open-native-terminal",
    });
    await svc.desktopResolver.openAction({
      deviceId: "dev-linux-1",
      actionToken: termRes.actionToken!,
      terminalId: "kitty",
    });
    assert.deepEqual(executed[1], { command: "kitty", args: ["--directory", root] });

    // Also verify unrelated op lookup still returns false cleanly
    const openedSession = await svc.openSession("wks_linux");
    const lookup = await svc.journal.lookup(randomUUID());
    assert.equal(lookup, null);
    assert.ok(openedSession.session);
  } finally {
    await svc.dispose();
    await rm(root, { recursive: true, force: true });
  }
});
