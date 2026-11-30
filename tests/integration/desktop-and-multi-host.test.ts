import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { HostSettingsSchema, type DiscoveredMount } from "../../shared/schemas";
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
import { desktopExecute, desktopOpen } from "../../shared/contracts";
import { FilePortService } from "../../server/service";
import {
  parseWindowsIcaclsPrincipals,
  parseWindowsWhoamiCsv,
  writePrivateJsonAtomic,
  writePrivateTextAtomic,
} from "../../server/storage";

test("two-daemon zero-pairing scenario: direct executeAction, auto-matched SSH mounts, remount/revision revalidation, and OS openers", async () => {
  const root = await mkdtemp(join(tmpdir(), "fileport-desktop-test-"));
  const remoteWsDir = join(root, "remote-srv", "projects", "demo");
  const localMountDir = join(root, "local-volumes", "build-projects");
  const localMountDir2 = join(root, "local-volumes", "build-projects-mirror");
  const localHomeMountDir = join(root, "local-volumes", "home-mount");
  const outsideLocalDir = join(root, "outside-local-secret");
  const remoteDataDir = join(root, "remote-data");
  const localDataDir = join(root, "local-data");

  await mkdir(remoteWsDir, { recursive: true });
  await mkdir(join(localMountDir, "demo"), { recursive: true });
  await mkdir(join(localMountDir2, "demo"), { recursive: true });
  await mkdir(join(localHomeMountDir, "work"), { recursive: true });
  await mkdir(outsideLocalDir, { recursive: true });
  await writeFile(join(localMountDir, "demo", "o'malley; $bad -file.ts"), "export const x = 1;\n", "utf8");
  await writeFile(join(localHomeMountDir, "work", "notes.md"), "# Home-relative mount\n", "utf8");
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
          {
            mountId: "mnt_home_rel",
            liveInstanceId: "linux-mnt-109",
            protocol: "sshfs",
            localMountpoint: localHomeMountDir,
            remoteUri: null,
            remoteHost: "homebox.example.com",
            remoteUser: "alice",
            remotePort: 22,
            remotePrefix: null,
            mountRoot: "/",
            fsType: simulatedPlatform === "win32" ? "WinFsp.Np" : "macfuse",
            requiresExplicitMapping: true,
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

    const deviceId = "direct";
    const hostileName = "o'malley; $bad -file.ts";

    // 0. Zero-pairing, zero-mapping 1-click executeAction auto-matches SSHFS mount via sshTargetHint!
    const autoReveal = await desktopService.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_remote_ssh",
      sshTargetHint: "ssh://alice@build.example.com:2222 (daemon port 6767)",
      remotePath: `/srv/projects/demo/${hostileName}`,
      remoteFlavor: "posix",
      action: "reveal",
    });
    desktopExecute.output.parse(autoReveal);
    assert.equal(autoReveal.status, "launched");

    // 0b. Zero-pairing 1-click "Open With..." (`open-default`) works directly!
    const autoOpenDefault = await desktopService.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_remote_ssh",
      sshTargetHint: "ssh://alice@build.example.com:2222 (daemon port 6767)",
      remotePath: `/srv/projects/demo/${hostileName}`,
      remoteFlavor: "posix",
      action: "open-default",
    });
    desktopExecute.output.parse(autoOpenDefault);
    assert.equal(autoOpenDefault.status, "launched");
    assert.equal(autoOpenDefault.effectiveAction, "open-default");

    // 0c. Zero-mapping auto-match for home-relative SSHFS mount (`remotePrefix: null` + `remoteHomePath`)!
    const homeAutoReveal = await desktopService.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_home_ssh",
      remoteHostName: "homebox.example.com",
      remoteHomePath: "/home/alice",
      remotePath: "/home/alice/work/notes.md",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(homeAutoReveal.status, "launched");

    // 1. Save explicit mount mapping with revision guard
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

    // 2. Sibling prefix `/srv/projects-old` MUST NOT match `/srv/projects`
    const siblingRes = await desktopService.desktopResolver.resolveAction({
      deviceId,
      remoteHostId: "srv_remote_ssh",
      remoteHostName: "build.example.com",
      remotePath: "/srv/projects-old/secret.txt",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(siblingRes.status, "unbound");

    // 3. Symlink inside mounted directory escaping outside the mount MUST be rejected!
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

    // 4. Matched file with hostile characters reveals via exact argv (Finder `/usr/bin/open -R`)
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

    // 5. Remount (changed mountId OR changed ephemeral liveInstanceId) BETWEEN resolve and open MUST be rejected!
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

    // 6. Native terminal uses saved hostSettings.preferredTerminal ("iTerm" / "wt") automatically!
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

    // 7. Disabling/editing mapping BETWEEN resolve and open invalidates the issued actionToken!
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

    // 8. Offline mount refuses reveal, while SSH terminal still works cleanly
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

    // 9. Tied mappings return status "ambiguous"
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

test("executeAction fast single-pass reveal skips terminal detection and double mount verification", async () => {
  const root = await mkdtemp(join(tmpdir(), "fileport-fast-reveal-"));
  const wsDir = join(root, "ws");
  const dataDir = join(root, "data");
  await mkdir(wsDir, { recursive: true });
  await writeFile(join(wsDir, "fast.ts"), "export const fast = true;\n", "utf8");

  const simPlatform: NodeJS.Platform = process.platform === "win32" ? "win32" : "darwin";
  let execProbeCount = 0;
  const executed: ExecCommand[] = [];
  const svc = new FilePortService({
    dataDir,
    resolveWorkspaceDirectory: async () => wsDir,
    launchEnv: {
      platform: simPlatform,
      hasGuiSession: () => true,
      isExecutableAvailable: async () => {
        execProbeCount += 1;
        return true;
      },
      exec: async (cmd) => {
        executed.push(cmd);
      },
    },
  });

  try {
    await svc.init();
    const sess = await svc.openSession("wks_fast");
    const listed = await svc.fs.listDirectory({
      session: sess.session,
      dir: sess.initialDir.dir,
      limit: 20,
      hidden: false,
      sort: "name",
      direction: "asc",
    });
    const entry = listed.items.find((i) => i.name === "fast.ts")!;
    execProbeCount = 0;

    const res = await svc.desktopResolver.executeAction({
      mode: "local_workspace",
      localSession: sess.session,
      localTargetCap: entry.id,
      remoteFlavor: simPlatform === "win32" ? "win32" : "posix",
      action: "reveal",
    });
    assert.equal(res.status, "launched");
    assert.equal(executed.length, 1);
    assert.equal(executed[0].detached, true, "Desktop reveal must launch detached for instant response");
    if (simPlatform === "win32") {
      assert.equal(res.targetLabel, "File Explorer");
      assert.match(executed[0].command, /explorer\.exe$/i);
    } else {
      assert.equal(res.targetLabel, "Finder");
      assert.equal(execProbeCount, 0, "Fast reveal must NOT probe terminal executables");
      assert.equal(executed[0].command, "/usr/bin/open");
    }
  } finally {
    await svc.dispose().catch(() => {});
    await rm(root, { recursive: true, force: true });
  }
});

test("DesktopActionResolver auto-resolves SMB home share with zero manual mapping", async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), "fileport-smb-auto-")));
  const dataDir = join(root, "data");
  const mountRoot = join(root, "smb-alice");
  const repoDir = join(mountRoot, "Downloads", "File");
  const readmePath = join(repoDir, "README.md");
  await mkdir(repoDir, { recursive: true });
  await writeFile(readmePath, "# hello smb\n", "utf8");

  const simPlatform: NodeJS.Platform = process.platform === "win32" ? "win32" : "darwin";
  const executed: ExecCommand[] = [];
  const svc = new FilePortService({
    dataDir,
    resolveWorkspaceDirectory: async () => root,
    launchEnv: {
      platform: simPlatform,
      hasGuiSession: () => true,
      isExecutableAvailable: async () => true,
      exec: async (cmd) => {
        executed.push(cmd);
      },
    },
    mountDiscover: async () => [
      {
        mountId: "smb-home-1",
        liveInstanceId: "smb-live-1",
        protocol: "smb",
        localMountpoint: mountRoot,
        remoteUri: null,
        remoteHost: "192.168.137.12",
        remoteUser: null,
        remotePort: null,
        remotePrefix: "/alice",
        mountRoot: "/",
        fsType: "smbfs",
        requiresExplicitMapping: true,
        supportsPosixCwd: true,
        note: null,
      },
    ],
  });

  try {
    await svc.init();
    const res = await svc.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_imac_smb",
      remoteHostName: "alice-imac.local",
      remoteHomePath: "/Users/alice",
      sshTargetHint: "ssh://alice@192.168.137.12:22 (daemon port 6767)",
      remotePath: "/Users/alice/Downloads/File/README.md",
      remoteParentDir: "/Users/alice/Downloads/File",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(res.status, "launched");
    assert.equal(executed.length, 1);
    assert.ok(
      executed[0].args.some((a) => a.includes("README.md")),
      `Expected revealed path to include README.md, got: ${JSON.stringify(executed[0].args)}`,
    );
  } finally {
    await svc.dispose().catch(() => {});
    await rm(root, { recursive: true, force: true });
  }
});

test("DesktopClipboardService pastes OS files/folders (with keepBoth), images, text, detects unchanged internal marker, and stages leases for remote upload", async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), "fileport-os-clip-")));
  const wsDir = join(root, "workspace");
  const externalDir = join(root, "external-src");
  const dataDir = join(root, "data");
  await mkdir(wsDir, { recursive: true });
  await mkdir(join(externalDir, "copied-folder", "sub"), { recursive: true });
  await writeFile(join(externalDir, "hello.txt"), "from-os-file", "utf8");
  await writeFile(join(externalDir, "copied-folder", "sub", "deep.txt"), "from-os-folder", "utf8");

  let nextSnap:
    | { kind: "files"; paths: string[] }
    | { kind: "image"; tempPngPath: string }
    | { kind: "text"; text: string }
    | { kind: "empty" } = {
    kind: "files",
    paths: [join(externalDir, "hello.txt"), join(externalDir, "copied-folder")],
  };

  const svc = new FilePortService({
    dataDir,
    resolveWorkspaceDirectory: async () => wsDir,
    clipboardReader: async (stagingDir) => {
      if (nextSnap.kind === "image") {
        const tmpImg = join(stagingDir, `mock-shot-${randomUUID()}.png`);
        await writeFile(tmpImg, Buffer.from("MOCK_PNG_BYTES"));
        return { kind: "image", tempPngPath: tmpImg };
      }
      return nextSnap;
    },
  });

  try {
    await svc.init();
    const sess = await svc.openSession("wks_clip");

    // 1. Paste OS files + nested folder into workspace
    const paste1 = await svc.desktopClipboard.pasteIntoSession({
      session: sess.session,
      destination: sess.initialDir.dir,
      policy: "keepBoth",
      allowText: true,
      op: randomUUID(),
    });
    assert.equal(paste1.status, "committed");
    assert.equal(paste1.count, 2);
    assert.equal(await readFile(join(wsDir, "hello.txt"), "utf8"), "from-os-file");
    assert.equal(await readFile(join(wsDir, "copied-folder", "sub", "deep.txt"), "utf8"), "from-os-folder");

    // 2. Pasting again uses keepBoth collision naming without overwriting existing file!
    const paste2 = await svc.desktopClipboard.pasteIntoSession({
      session: sess.session,
      destination: sess.initialDir.dir,
      policy: "keepBoth",
      allowText: true,
      op: randomUUID(),
    });
    assert.equal(paste2.status, "committed");
    assert.equal(paste2.count, 2);
    assert.notEqual(paste2.createdNames[0], "hello.txt");

    // 3. Paste OS screenshot image -> creates timestamped PNG!
    nextSnap = { kind: "image", tempPngPath: "" };
    const pasteImg = await svc.desktopClipboard.pasteIntoSession({
      session: sess.session,
      destination: sess.initialDir.dir,
      policy: "keepBoth",
      allowText: true,
      op: randomUUID(),
    });
    assert.equal(pasteImg.status, "committed");
    assert.equal(pasteImg.count, 1);
    assert.match(pasteImg.createdNames[0], /^clipboard-\d{8}-\d{6}.*\.png$/);
    assert.equal(await readFile(join(wsDir, pasteImg.createdNames[0]), "utf8"), "MOCK_PNG_BYTES");

    // 4. Unchanged internal clipboard marker returns `unchanged_internal`
    nextSnap = { kind: "text", text: "/workspace/foo.ts" };
    const unchanged = await svc.desktopClipboard.pasteIntoSession({
      session: sess.session,
      destination: sess.initialDir.dir,
      policy: "keepBoth",
      ignoreIfTextEquals: "/workspace/foo.ts",
      allowText: true,
      op: randomUUID(),
    });
    assert.equal(unchanged.status, "unchanged_internal");

    // 5. External JSON text snippet creates `.json` file!
    nextSnap = { kind: "text", text: '{"from":"win+v"}' };
    const pasteJson = await svc.desktopClipboard.pasteIntoSession({
      session: sess.session,
      destination: sess.initialDir.dir,
      policy: "keepBoth",
      ignoreIfTextEquals: "/workspace/foo.ts",
      allowText: true,
      op: randomUUID(),
    });
    assert.equal(pasteJson.status, "committed");
    assert.match(pasteJson.createdNames[0], /^clipboard-\d{8}-\d{6}.*\.json$/);
    assert.equal(await readFile(join(wsDir, pasteJson.createdNames[0]), "utf8"), '{"from":"win+v"}');

    // 6. Stage OS files for remote SSH upload & stream via `readDownloadBinary` + `closeDownload`
    nextSnap = {
      kind: "files",
      paths: [join(externalDir, "hello.txt"), join(externalDir, "copied-folder")],
    };
    const staged = await svc.desktopClipboard.stageForRemoteUpload({ allowText: false });
    assert.equal(staged.status, "staged");
    const fileItems = staged.items.filter((it) => it.kind === "file");
    assert.equal(fileItems.length, 2);
    const helloItem = fileItems.find((it) => it.relativeSegments.join("/") === "hello.txt")!;
    assert.ok(helloItem?.transfer);
    const bytes = await svc.transfers.readDownloadBinary({
      transfer: helloItem.transfer!,
      offset: 0,
      length: helloItem.size,
    });
    assert.equal(Buffer.from(bytes).toString("utf8"), "from-os-file");
    for (const it of fileItems) {
      if (it.transfer) await svc.transfers.closeDownload(it.transfer);
    }
  } finally {
    await svc.dispose().catch(() => {});
    await rm(root, { recursive: true, force: true });
  }
});
