import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readdir, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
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
import { desktopExecute, desktopInfo, desktopOpen, desktopResolve, mappingList, mountsDiscover } from "../../shared/contracts";
import contributeServer from "../../index.server";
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
      const lastCmd = executedCommands.at(-1);
      assert.match(lastCmd?.command ?? "", /^[a-zA-Z]:\\.*\\powershell\.exe$/i);
      const ecIdx = lastCmd?.args.indexOf("-EncodedCommand") ?? -1;
      assert.ok(ecIdx >= 0 && lastCmd?.args[ecIdx + 1], "Windows file Reveal MUST pass -EncodedCommand PIDL selection");
      const decodedPs = Buffer.from(lastCmd!.args[ecIdx + 1], "base64").toString("utf16le");
      assert.ok(
        decodedPs.includes("ILCreateFromPathW") &&
          decodedPs.includes("SHOpenFolderAndSelectItems") &&
          decodedPs.includes("if(!$sel.Contains(','))"),
        "Windows file Reveal MUST gate /select, to non-comma files and use PIDL selection (SHOpenFolderAndSelectItems) for comma files",
      );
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
      assert.match(executedCommands.at(-1)?.command ?? "", /powershell\.exe$/i);
      const termArgs = executedCommands.at(-1)?.args ?? [];
      assert.equal(termArgs[0], "-NoProfile");
      assert.equal(termArgs[2], "-EncodedCommand");
      const decodedTerm = Buffer.from(termArgs[3] ?? "", "base64").toString("utf16le");
      assert.ok(
        decodedTerm.includes("NamedPipeServerStream") &&
          decodedTerm.includes("GetFileInformationByHandle") &&
          decodedTerm.includes("GO:"),
        "Windows registered native terminal MUST use handle-verified duplex NamedPipe child ack",
      );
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
      const lastWinSshCmd = executedCommands.at(-1);
      assert.match(lastWinSshCmd?.command ?? "", /^[a-zA-Z]:\\.*\\powershell\.exe$/i);
      const decodedWinSshPs = Buffer.from(lastWinSshCmd?.args[3] ?? "", "base64").toString("utf16le");
      const lastWtMatch = /\$wt=\[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([^']+)'\)\)/.exec(decodedWinSshPs);
      assert.match(
        lastWtMatch ? Buffer.from(lastWtMatch[1], "base64").toString("utf8") : "",
        /^[a-zA-Z]:\\.*\\wt\.exe$/i,
      );
      assert.ok(decodedWinSshPs.includes("NamedPipeServerStream"));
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
    isExecutableAvailable: async (bin) => bin === "wt.exe" || bin === "powershell.exe",
    resolveExecutablePath: async (bin, forbiddenDir) => {
      // Simulate attacker planting wt.exe inside hostileWinDir — must NEVER be chosen!
      if (bin === "wt.exe") {
        assert.equal(forbiddenDir, hostileWinDir);
        return "C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe";
      }
      if (bin === "powershell.exe") {
        return "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
      }
      return null;
    },
    exec: async (cmd) => {
      executed.push(cmd);
    },
  };
  await launchNativeTerminalAtDir(wtEnv, hostileWinDir);
  assert.equal(executed[0].command, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  assert.equal(executed[0].args[0], "-NoProfile");
  assert.equal(executed[0].args[1], "-NonInteractive");
  assert.equal(executed[0].args[2], "-EncodedCommand");
  const wtTermDecoded = Buffer.from(executed[0].args[3] ?? "", "base64").toString("utf16le");
  assert.ok(
    wtTermDecoded.includes("NamedPipeServerStream") &&
      wtTermDecoded.includes("GetFileInformationByHandle") &&
      wtTermDecoded.includes("GO:") &&
      wtTermDecoded.includes("exit 79"),
    "Windows registered terminal verifier MUST pin handle, verify child over duplex pipe, and signal exit 79 on wt failure",
  );
  assert.equal(wtTermDecoded.includes(hostileWinDir), false, "Hostile directory path MUST be Base64-encoded, never interpolated raw");
  const wtB64Match = /\$wt=(?:if\('[^']*'\)\{)?\[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([^']+)'\)\)/.exec(wtTermDecoded);
  assert.equal(
    wtB64Match ? Buffer.from(wtB64Match[1], "base64").toString("utf8") : "",
    "C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe",
  );

  // PowerShell fallback (when wt.exe unavailable OR preferredTerminalId === "powershell") also verifies child CWD over duplex pipe!
  const psEnv: DesktopLaunchEnvironment = {
    platform: "win32",
    hasGuiSession: () => true,
    isExecutableAvailable: async (bin) => bin === "powershell.exe",
    resolveExecutablePath: async (bin) =>
      bin === "powershell.exe" ? "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" : null,
    exec: async (cmd) => {
      executed.push(cmd);
    },
  };
  await launchNativeTerminalAtDir(psEnv, hostileWinDir);
  assert.equal(executed[1].command, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  assert.equal(executed[1].args[2], "-EncodedCommand");
  const psTermDecoded = Buffer.from(executed[1].args[3] ?? "", "base64").toString("utf16le");
  assert.ok(
    psTermDecoded.includes("ProcessStartInfo]::new($px,'-NoExit -EncodedCommand '+$ic)") &&
      psTermDecoded.includes("NamedPipeServerStream") &&
      !psTermDecoded.includes("new-tab -d"),
    "PowerShell terminal fallback MUST launch powershell.exe directly with duplex NamedPipe child ack",
  );

  // Windows Terminal SSH tunnels exact argv via Base64 PowerShell wrapper (immune to wt.exe `;` splitting) and uses trusted absolute ssh.exe!
  const wtSshEnv: DesktopLaunchEnvironment = {
    platform: "win32",
    hasGuiSession: () => true,
    isExecutableAvailable: async (bin) => bin === "wt.exe" || bin === "ssh.exe" || bin === "powershell.exe",
    resolveExecutablePath: async (bin) => {
      if (bin === "wt.exe") return "C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe";
      if (bin === "ssh.exe") return "C:\\Windows\\System32\\OpenSSH\\ssh.exe";
      if (bin === "powershell.exe") return "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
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
  assert.equal(sshCmd.command, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  assert.equal(sshCmd.args[0], "-NoProfile");
  assert.equal(sshCmd.args[1], "-NonInteractive");
  assert.equal(sshCmd.args[2], "-EncodedCommand");
  const decodedSshWrap = Buffer.from(sshCmd.args[3] ?? "", "base64").toString("utf16le");
  const sshWtB64Match = /\$wt=\[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([^']+)'\)\)/.exec(decodedSshWrap);
  assert.equal(
    sshWtB64Match ? Buffer.from(sshWtB64Match[1], "base64").toString("utf8") : "",
    "C:\\Users\\alice\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe",
  );
  const sshPxB64Match = /\$px=\[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([^']+)'\)\)/.exec(decodedSshWrap);
  assert.equal(
    sshPxB64Match ? Buffer.from(sshPxB64Match[1], "base64").toString("utf8") : "",
    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  );
  const sshExeB64Match = /\$ssh=\[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([^']+)'\)\)/.exec(decodedSshWrap);
  assert.equal(
    sshExeB64Match ? Buffer.from(sshExeB64Match[1], "base64").toString("utf8") : "",
    "C:\\Windows\\System32\\OpenSSH\\ssh.exe",
  );
  const sshArgsB64Match = /\$raw=\[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([^']+)'\)\)\|ConvertFrom-Json/.exec(decodedSshWrap);
  const parsedSshArgs = sshArgsB64Match
    ? (JSON.parse(Buffer.from(sshArgsB64Match[1], "base64").toString("utf8")) as string[])
    : [];
  assert.equal(parsedSshArgs[0], "-t");
  assert.equal(parsedSshArgs[1], "-p");
  assert.equal(parsedSshArgs[2], "2222");
  assert.ok(
    parsedSshArgs[parsedSshArgs.length - 1]?.includes("/srv/a; new-tab calc"),
    `Expected exact unmangled semicolon path in Base64 SSH argv, got: ${JSON.stringify(parsedSshArgs)}`,
  );
  assert.ok(
    decodedSshWrap.includes("NamedPipeServerStream($pn,[IO.Pipes.PipeDirection]::InOut") &&
      decodedSshWrap.includes("PipeSecurity") &&
      decodedSshWrap.includes("if($ackLine -eq ('OK:'+$tk)){$exitCode=0}elseif($ackLine -eq ('FAIL:'+$tk)){$exitCode=79}elseif($ackLine -eq ('EXITED:'+$tk)){$exitCode=77}"),
    "Server Windows SSH launcher MUST authenticate child Process::Start over a current-user-ACL'd duplex NamedPipe",
  );

  // Preferred terminalId === "powershell" skips wt.exe and launches direct trusted ssh.exe!
  await launchNativeSshTerminal(
    wtSshEnv,
    {
      host: "build.example.com",
      user: "alice",
      port: 2222,
      remoteDir: "/srv/a; new-tab calc",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
    },
    "powershell",
  );
  assert.equal(executed[3].command, "C:\\Windows\\System32\\OpenSSH\\ssh.exe");
  assert.equal(executed[3].args[0], "-t");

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
    if (simPlatform === "win32") {
      assert.equal(res.targetLabel, "File Explorer");
      assert.match(executed[0].command, /powershell\.exe$/i);
      const ecIdx = executed[0].args.indexOf("-EncodedCommand");
      assert.ok(ecIdx >= 0 && executed[0].args[ecIdx + 1], "Windows file reveal MUST use verified PIDL -EncodedCommand");
      const decodedPs = Buffer.from(executed[0].args[ecIdx + 1], "base64").toString("utf16le");
      assert.ok(decodedPs.includes("SHOpenFolderAndSelectItems"), "Windows file reveal MUST use SHOpenFolderAndSelectItems");
      const pMatch = /\$p=\[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([^']+)'\)\)/.exec(decodedPs);
      const revealedPath = pMatch ? Buffer.from(pMatch[1], "base64").toString("utf8") : "";
      assert.ok(revealedPath.includes("fast.ts"), `Expected PIDL revealed path to include fast.ts, got: ${revealedPath}`);
    } else {
      assert.equal(executed[0].detached, true, "Desktop reveal must launch detached for instant response");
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
    if (simPlatform === "win32") {
      const ecIdx = executed[0].args.indexOf("-EncodedCommand");
      assert.ok(ecIdx >= 0 && executed[0].args[ecIdx + 1], "Windows SMB file reveal MUST use -EncodedCommand PIDL selection");
      const decodedPs = Buffer.from(executed[0].args[ecIdx + 1], "base64").toString("utf16le");
      assert.ok(decodedPs.includes("SHOpenFolderAndSelectItems"), "Windows SMB file reveal MUST use SHOpenFolderAndSelectItems");
      const pMatch = /\$p=\[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([^']+)'\)\)/.exec(decodedPs);
      const revealedPath = pMatch ? Buffer.from(pMatch[1], "base64").toString("utf8") : "";
      assert.ok(
        revealedPath.includes("README.md"),
        `Expected decoded Windows PIDL revealed path to include README.md, got: ${revealedPath}`,
      );
    } else {
      assert.ok(
        executed[0].args.some((a) => a.includes("README.md")),
        `Expected revealed path to include README.md, got: ${JSON.stringify(executed[0].args)}`,
      );
    }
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

test("Round 2 server hardening: listReadOnly avoids disk writes/locks, Windows unset SESSIONNAME supports interactive session parity, and remoteAddresses never fabricates SSH target", async () => {
  // 1. Finding #12: Windows interactive session detection parity when SESSIONNAME is unset while preserving Services fail-closed!
  assert.equal(detectInteractiveGuiSession("win32", { USERNAME: "alice" }), false);
  assert.equal(detectInteractiveGuiSession("win32", { USERNAME: "alice" }, undefined, true), true);
  assert.equal(detectInteractiveGuiSession("win32", { USERNAME: "alice" }, undefined, false), false);
  assert.equal(detectInteractiveGuiSession("win32", { SESSIONNAME: "Services", USERNAME: "alice" }, undefined, true), false);
  assert.equal(detectInteractiveGuiSession("win32", { SESSIONNAME: "Console", USERNAME: "alice" }, undefined, false), true);

  // 2. Finding #9: listReadOnly() reads legacy v1 file without acquiring lock or rewriting to v2, then list() migrates cleanly!
  const root = await realpath(await mkdtemp(join(tmpdir(), "fileport-r2-hardening-")));
  const dataDir = join(root, "data");
  const missingDataDir = join(root, "never-created-data");
  const mountRoot = join(root, "smb-victel");
  const repoDir = join(mountRoot, "Downloads", "File");
  await mkdir(repoDir, { recursive: true });
  await writeFile(join(repoDir, "README.md"), "# direct tcp mount test\n", "utf8");
  await mkdir(dataDir, { recursive: true, mode: 0o700 });

  const v1FilePath = join(dataDir, "mount-mappings.json");
  await writePrivateJsonAtomic(v1FilePath, {
    version: 1,
    counter: 2,
    revision: "rev-2-v1",
    mappings: [
      {
        id: "map-v1-ro",
        desktopHostId: "srv_local",
        remoteHostId: "srv_remote",
        remoteHostLabel: "Remote Host",
        remotePrefix: "/Users/victel",
        remoteFlavor: "posix",
        remoteShellFlavor: "posix",
        localPrefix: mountRoot,
        protocol: "sshfs",
        mountIdentity: "mnt-1",
        sshHost: "192.168.137.12",
        sshUser: "victel",
        sshPort: 22,
        enabled: true,
      },
    ],
  });
  const rawBefore = await readFile(v1FilePath, "utf8");

  const executed: ExecCommand[] = [];
  const simPlatform: NodeJS.Platform = process.platform === "win32" ? "win32" : "darwin";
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
        mountId: "smb-direct-1",
        liveInstanceId: "smb-direct-live-1",
        protocol: "smb",
        localMountpoint: mountRoot,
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
  });
  const emptySvc = new FilePortService({
    dataDir: missingDataDir,
    resolveWorkspaceDirectory: async () => root,
  });

  try {
    // Reading non-existent dataDir via listReadOnly() must NOT create dataDir or any lock file!
    const emptyRo = await emptySvc.mappings.listReadOnly();
    assert.deepEqual(emptyRo, { revision: "rev-0-empty", mappings: [] });
    const rootNames = await readdir(root);
    assert.equal(rootNames.includes("never-created-data"), false, "listReadOnly() must not create dataDir");

    // Finding #4: Actual `mappingList` RPC handler from `index.server.ts` with `readOnly: true` on a cold
    // plugin instance MUST NOT invoke `service.init()`, create `dataDir`, create `.lock`, or migrate v1 -> v2!
    const prevPluginDataDir = process.env.PASEO_PLUGIN_DATA_DIR;
    try {
      const rpcHandlers = new Map<string, (input: unknown, ctx: unknown) => Promise<unknown>>();
      const mockPluginServer = {
        registerSettings: () => ({
          read: async () => ({ status: "ready", values: HostSettingsSchema.parse({}), revision: "r1" }),
          subscribe: () => () => {},
        }),
        handle: (contract: { name: string }, handler: (input: unknown, ctx: unknown) => Promise<unknown>) => {
          rpcHandlers.set(contract.name, handler);
        },
      };

      // 4a. Cold RPC handler on missing directory creates ZERO files/dirs:
      const coldMissingDir = join(root, "rpc-cold-missing");
      process.env.PASEO_PLUGIN_DATA_DIR = coldMissingDir;
      const disposeColdMissing = contributeServer(mockPluginServer as never);
      try {
        const listHandler = rpcHandlers.get(mappingList.name);
        assert.ok(listHandler, "Expected mapping.list RPC handler to be registered");
        const coldEmptyRes = (await listHandler({ readOnly: true }, {})) as {
          revision: string;
          mappings: unknown[];
        };
        assert.deepEqual(coldEmptyRes, { revision: "rev-0-empty", mappings: [] });
        assert.equal((await readdir(root)).includes("rpc-cold-missing"), false, "Cold readOnly RPC must not create dataDir");
      } finally {
        await disposeColdMissing();
      }

      // 4b. Cold RPC handler on legacy v1 `mount-mappings.json` downgrades in-memory WITHOUT migrating or writing locks/host-instance-id:
      rpcHandlers.clear();
      process.env.PASEO_PLUGIN_DATA_DIR = dataDir;
      const disposeColdV1 = contributeServer(mockPluginServer as never);
      try {
        const listHandler = rpcHandlers.get(mappingList.name);
        assert.ok(listHandler);
        const coldV1Res = (await listHandler({ readOnly: true }, {})) as {
          revision: string;
          mappings: Array<{ remoteShellFlavor?: string }>;
        };
        assert.equal(coldV1Res.mappings.length, 1);
        assert.equal(coldV1Res.mappings[0]?.remoteShellFlavor, "unknown");
        assert.equal(await readFile(v1FilePath, "utf8"), rawBefore, "Cold readOnly RPC must NOT rewrite v1 file");
        const entriesAfterRpc = await readdir(dataDir);
        assert.equal(
          entriesAfterRpc.some((name) => name.includes(".lock") || name.includes("host-instance-id")),
          false,
          `Cold readOnly RPC must NOT run service.init() side effects, found: ${entriesAfterRpc.join(", ")}`,
        );
      } finally {
        await disposeColdV1();
      }
    } finally {
      if (prevPluginDataDir === undefined) {
        delete process.env.PASEO_PLUGIN_DATA_DIR;
      } else {
        process.env.PASEO_PLUGIN_DATA_DIR = prevPluginDataDir;
      }
    }

    // Reading legacy v1 via listReadOnly() returns downgraded remoteShellFlavor='unknown' WITHOUT rewriting v1 or creating .lock!
    const roRes = await svc.mappings.listReadOnly();
    assert.equal(roRes.mappings.length, 1);
    assert.equal(roRes.mappings[0]?.remoteShellFlavor, "unknown");
    const rawAfterRo = await readFile(v1FilePath, "utf8");
    assert.equal(rawAfterRo, rawBefore, "listReadOnly() must NOT rewrite legacy v1 mount-mappings.json on disk");
    const dataDirEntriesAfterRo = await readdir(dataDir);
    assert.equal(
      dataDirEntriesAfterRo.some((name) => name.includes(".lock")),
      false,
      "listReadOnly() must NOT create .mount-mappings.lock",
    );

    // Mutating/standard list() still performs v1 -> v2 migration as before!
    const migrated = await svc.mappings.list();
    assert.equal(migrated.mappings[0]?.remoteShellFlavor, "unknown");
    const rawAfterMigrate = JSON.parse(await readFile(v1FilePath, "utf8")) as { version: number };
    assert.equal(rawAfterMigrate.version, 2);

    // 3. Finding #5: Direct-TCP `remoteAddresses` resolves SMB mount on reveal WITHOUT feeding into `open-ssh-terminal`!
    await svc.init();
    const revealRes = await svc.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_imac_direct",
      remoteHostName: "victel的iMac",
      remoteHomePath: "/Users/victel",
      remoteAddresses: ["192.168.137.12"],
      remotePath: "/Users/victel/Downloads/File/README.md",
      remoteParentDir: "/Users/victel/Downloads/File",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(revealRes.status, "launched", `Expected SMB reveal via remoteAddresses to launch: ${JSON.stringify(revealRes)}`);
    assert.equal(executed.length, 1);

    const sshRes = await svc.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_imac_direct",
      remoteHostName: "victel的iMac",
      remoteHomePath: "/Users/victel",
      remoteAddresses: ["192.168.137.12"],
      remotePath: "/Users/victel/Downloads/File",
      remoteParentDir: "/Users/victel/Downloads/File",
      remoteFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(
      sshRes.status,
      "unbound",
      `Direct-TCP remoteAddresses must NOT fabricate SSH destination, got: ${JSON.stringify(sshRes)}`,
    );
    assert.equal(executed.length, 1);
  } finally {
    await emptySvc.dispose().catch(() => {});
    await svc.dispose().catch(() => {});
    await rm(root, { recursive: true, force: true });
  }
});

test("Round 4 server hardening: registered auto-mapping endpoint/mountId revalidation, non-SSH mapping skip for SSH terminal, and cold read-only desktopInfo/mountsDiscover RPCs", async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), "fileport-r4-server-")));
  const dataDir = join(root, "data");
  const mountRoot = join(root, "smb-victel");
  const targetDir = join(mountRoot, "Downloads", "File");
  const targetFile = join(targetDir, "README.md");
  await mkdir(targetDir, { recursive: true });
  await writeFile(targetFile, "# r4 test\n", "utf8");

  const simPlatform: NodeJS.Platform = process.platform === "win32" ? "win32" : "darwin";
  let currentMountId = "smb-old-share-id";
  let currentMountHost = "192.168.137.12";
  let currentMountPrefix = "/victel";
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
        mountId: currentMountId,
        liveInstanceId: `live-${currentMountId}`,
        protocol: "smb",
        localMountpoint: mountRoot,
        remoteUri: null,
        remoteHost: currentMountHost,
        remoteUser: null,
        remotePort: null,
        remotePrefix: currentMountPrefix,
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
    // Save an auto-generated mapping (`map-auto-*`) for 192.168.137.12 -> mountRoot
    const list0 = await svc.mappings.list();
    const saveAuto = await svc.mappings.save(list0.revision, {
      id: "map-auto-smb123456",
      desktopHostId: "srv_local_desktop",
      remoteHostId: "srv_imac_r4",
      remoteHostLabel: "victel的iMac",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: mountRoot,
      protocol: "smb",
      mountIdentity: "smb-old-share-id",
      sshHost: "192.168.137.12",
      sshUser: "victel",
      sshPort: 22,
      enabled: true,
    });
    assert.equal(saveAuto.status, "saved");

    // 1. Sanity check: matching current endpoint & mountId succeeds!
    const okReveal = await svc.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_imac_r4",
      remoteHostName: "victel的iMac",
      remoteHomePath: "/Users/victel",
      remoteAddresses: ["192.168.137.12"],
      sshTargetHint: "ssh://victel@192.168.137.12:22",
      remotePath: "/Users/victel/Downloads/File/README.md",
      remoteParentDir: "/Users/victel/Downloads/File",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(okReveal.status, "launched");
    assert.equal(executed.length, 1);

    // 2. Finding #2: Endpoint changes from 192.168.137.12 to 10.20.30.40:2222 while old SMB share stays mounted!
    //    - Reveal MUST reject stale map-auto-* and return unbound (NOT open old share!)
    const replacedReveal = await svc.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_imac_r4",
      remoteHostName: "victel的iMac",
      remoteHomePath: "/Users/victel",
      remoteAddresses: ["10.20.30.40"],
      sshTargetHint: "ssh://victel@10.20.30.40:2222",
      remotePath: "/Users/victel/Downloads/File/README.md",
      remoteParentDir: "/Users/victel/Downloads/File",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(
      replacedReveal.status,
      "unbound",
      `Replaced endpoint must NOT reveal stale map-auto-* share, got: ${JSON.stringify(replacedReveal)}`,
    );
    assert.equal(executed.length, 1);

    //    - open-ssh-terminal MUST skip stale map-auto-* (192.168.137.12:22) and launch new sshTargetHint (10.20.30.40:2222)!
    const replacedSsh = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r4",
      remoteHostId: "srv_imac_r4",
      remoteHostName: "victel的iMac",
      remoteHomePath: "/Users/victel",
      remoteAddresses: ["10.20.30.40"],
      sshTargetHint: "ssh://victel@10.20.30.40:2222",
      remotePath: "/Users/victel/Downloads/File",
      remoteParentDir: "/Users/victel/Downloads/File",
      remoteFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(replacedSsh.status, "matched");
    assert.ok(
      replacedSsh.sshCommandPreview?.includes("10.20.30.40") && replacedSsh.sshCommandPreview?.includes("2222"),
      `Expected SSH preview for new endpoint 10.20.30.40:2222, got: ${replacedSsh.sshCommandPreview}`,
    );
    assert.equal(
      replacedSsh.sshCommandPreview?.includes("192.168.137.12"),
      false,
      `Must NOT keep stale auto-mapping SSH host, got: ${replacedSsh.sshCommandPreview}`,
    );

    // 3. Finding #3 (server): Same mountpoint remounted to a DIFFERENT share (`mountId` & `/other-share`) on the same server rejects map-auto-*!
    currentMountId = "smb-remounted-other-share";
    currentMountHost = "192.168.137.12";
    currentMountPrefix = "/other-share";
    const remountedReveal = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r4",
      remoteHostId: "srv_imac_r4",
      remoteHostName: "victel的iMac",
      remoteHomePath: "/Users/victel",
      remoteAddresses: ["192.168.137.12"],
      sshTargetHint: "ssh://victel@192.168.137.12:22",
      remotePath: "/Users/victel/Downloads/File/README.md",
      remoteParentDir: "/Users/victel/Downloads/File",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(
      remountedReveal.status,
      "unbound",
      `Remounted different share on same mountpoint must reject map-auto-*, got: ${JSON.stringify(remountedReveal)}`,
    );

    // 4. Finding #4 (server): Explicit SMB mapping WITHOUT sshHost is skipped for open-ssh-terminal so valid sshTargetHint succeeds!
    const list1 = await svc.mappings.list();
    const saveSmbNoSsh = await svc.mappings.save(list1.revision, {
      id: "map-manual-smb-no-ssh",
      desktopHostId: "srv_local_desktop",
      remoteHostId: "srv_imac_nossh",
      remoteHostLabel: "iMac SMB Only",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: mountRoot,
      protocol: "smb",
      mountIdentity: "smb-remounted-other-share",
      sshHost: null,
      sshUser: null,
      sshPort: null,
      enabled: true,
    });
    assert.equal(saveSmbNoSsh.status, "saved");
    const sshPastSmb = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r4",
      remoteHostId: "srv_imac_nossh",
      remoteHostName: "victel的iMac",
      remoteHomePath: "/Users/victel",
      sshTargetHint: "ssh://victel@10.20.30.40:2222",
      remotePath: "/Users/victel/Downloads/File",
      remoteParentDir: "/Users/victel/Downloads/File",
      remoteFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(sshPastSmb.status, "matched", `Expected open-ssh-terminal to skip SMB mapping without sshHost and use sshTargetHint, got: ${JSON.stringify(sshPastSmb)}`);
    assert.ok(sshPastSmb.sshCommandPreview?.includes("10.20.30.40"));

    // 5. Finding #6: Cold `desktopInfo({ readOnly: true })` and `mountsDiscover({ forceRefresh: false, readOnly: true })`
    //    must NOT run service.init(), create dataDir/host-instance-id.json/.lock, or migrate legacy v1 mappings!
    const prevPluginDataDir = process.env.PASEO_PLUGIN_DATA_DIR;
    try {
      const rpcHandlers = new Map<string, (input: unknown, ctx: unknown) => Promise<unknown>>();
      const mockPluginServer = {
        registerSettings: () => ({
          read: async () => ({ status: "ready", values: HostSettingsSchema.parse({}), revision: "r1" }),
          subscribe: () => () => {},
        }),
        handle: (contract: { name: string }, handler: (input: unknown, ctx: unknown) => Promise<unknown>) => {
          rpcHandlers.set(contract.name, handler);
        },
      };

      const stubPaseoCtx = {
        paseo: {
          hosts: {
            list: async () => ({
              self: { serverId: "srv_local_desktop", label: "Local Desktop" },
              hosts: [
                {
                  serverId: "srv_direct_no_ssh",
                  label: "Direct TCP Host",
                  targetDescription: "ssh://stale@192.168.137.12:22",
                },
              ],
            }),
          },
        },
      };

      const coldMissingDir = join(root, "r4-cold-missing");
      process.env.PASEO_PLUGIN_DATA_DIR = coldMissingDir;
      const disposeMissing = contributeServer(mockPluginServer as never);
      try {
        const infoHandler = rpcHandlers.get(desktopInfo.name);
        const mountsHandler = rpcHandlers.get(mountsDiscover.name);
        assert.ok(infoHandler && mountsHandler);
        const infoRes = (await infoHandler({ readOnly: true }, stubPaseoCtx)) as {
          capabilities: { hostInstanceId: string };
          selfServerId: string | null;
        };
        assert.ok(infoRes.capabilities.hostInstanceId.length >= 16);
        assert.equal(infoRes.selfServerId, "srv_local_desktop");
        const mountsRes = (await mountsHandler({ forceRefresh: false, readOnly: true }, stubPaseoCtx)) as {
          mounts: unknown[];
          capabilities: { hostInstanceId: string };
        };
        assert.ok(Array.isArray(mountsRes.mounts));
        assert.equal(
          (await readdir(root)).includes("r4-cold-missing"),
          false,
          "Cold readOnly desktopInfo/mountsDiscover must NOT create dataDir",
        );
      } finally {
        await disposeMissing();
      }

      const coldV1Dir = join(root, "r4-cold-v1");
      const v1Path = join(coldV1Dir, "mount-mappings.json");
      await writePrivateJsonAtomic(v1Path, {
        version: 1,
        counter: 1,
        revision: "rev-1-legacy",
        mappings: [
          {
            id: "map-v1-cold",
            desktopHostId: "srv_local_desktop",
            remoteHostId: "srv_imac_r4",
            remoteHostLabel: "iMac",
            remotePrefix: "/Users/victel",
            remoteFlavor: "posix",
            remoteShellFlavor: "posix",
            localPrefix: mountRoot,
            protocol: "smb",
            mountIdentity: null,
            sshHost: null,
            sshUser: null,
            sshPort: null,
            enabled: true,
          },
        ],
      });
      const v1RawBefore = await readFile(v1Path, "utf8");
      rpcHandlers.clear();
      process.env.PASEO_PLUGIN_DATA_DIR = coldV1Dir;
      const prevDisplay = process.env.DISPLAY;
      if (process.platform === "linux" && !process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) {
        process.env.DISPLAY = ":99";
      }
      const disposeColdV1 = contributeServer(mockPluginServer as never);
      try {
        const infoHandler = rpcHandlers.get(desktopInfo.name);
        const mountsHandler = rpcHandlers.get(mountsDiscover.name);
        const resolveHandler = rpcHandlers.get(desktopResolve.name);
        const executeHandler = rpcHandlers.get(desktopExecute.name);
        assert.ok(infoHandler && mountsHandler && resolveHandler && executeHandler);
        await infoHandler({ readOnly: true }, stubPaseoCtx);
        await mountsHandler({ forceRefresh: false, readOnly: true }, stubPaseoCtx);
        assert.equal(await readFile(v1Path, "utf8"), v1RawBefore, "Cold readOnly desktopInfo/mountsDiscover must NOT migrate legacy v1 mappings");
        const coldEntries = await readdir(coldV1Dir);
        assert.equal(
          coldEntries.some((n) => n.includes("host-instance-id") || n.includes(".lock")),
          false,
          `Cold readOnly RPCs must NOT write host-instance-id or lock files, found: ${coldEntries.join(", ")}`,
        );

        // Round 5 #5: When client sends `sshTargetAuthoritative: true` with no `sshTargetHint` (e.g. directTcp profile),
        // registered desktop.resolve & desktop.execute MUST NOT fall back to stale `paseo.hosts.list()` SSH target!
        const authResolve = (await resolveHandler(
          {
            mode: "remote_handoff",
            remoteHostId: "srv_direct_no_ssh",
            remoteHostName: "Direct TCP Host",
            remotePath: "/Users/victel/work",
            remoteParentDir: "/Users/victel/work",
            remoteFlavor: "posix",
            sshTargetAuthoritative: true,
            action: "open-ssh-terminal",
          },
          stubPaseoCtx,
        )) as { status: string };
        assert.equal(authResolve.status, "unbound", "Authoritative absence of SSH endpoint must suppress paseo.hosts.list() fallback on desktop.resolve");
        const authExec = (await executeHandler(
          {
            mode: "remote_mount",
            remoteHostId: "srv_direct_no_ssh",
            remoteHostName: "Direct TCP Host",
            remotePath: "/Users/victel/work",
            remoteParentDir: "/Users/victel/work",
            remoteFlavor: "posix",
            sshTargetAuthoritative: true,
            action: "open-ssh-terminal",
          },
          stubPaseoCtx,
        )) as { status: string };
        assert.equal(authExec.status, "unbound", "Authoritative absence of SSH endpoint must suppress paseo.hosts.list() fallback on desktop.execute");
      } finally {
        await disposeColdV1();
        if (prevDisplay === undefined) {
          delete process.env.DISPLAY;
        } else {
          process.env.DISPLAY = prevDisplay;
        }
      }
    } finally {
      if (prevPluginDataDir === undefined) {
        delete process.env.PASEO_PLUGIN_DATA_DIR;
      } else {
        process.env.PASEO_PLUGIN_DATA_DIR = prevPluginDataDir;
      }
    }

    // 6. Round 5 #6 (server): Auto-mapping with `sshUser: null` MUST NOT drop `alice@` when `sshTargetHint` specifies user `alice`!
    const list2 = await svc.mappings.list();
    const saveNullUserAuto = await svc.mappings.save(list2.revision, {
      id: "map-auto-nulluser123",
      desktopHostId: "srv_local_desktop",
      remoteHostId: "srv_imac_nulluser",
      remoteHostLabel: "iMac Null User",
      remotePrefix: "/Users/alice",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: mountRoot,
      protocol: "smb",
      mountIdentity: "smb-remounted-other-share",
      sshHost: "10.20.30.40",
      sshUser: null,
      sshPort: 2222,
      enabled: true,
    });
    assert.equal(saveNullUserAuto.status, "saved");
    const sshWithUserHint = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r5",
      remoteHostId: "srv_imac_nulluser",
      remoteHostName: "imac-nulluser",
      remoteHomePath: "/Users/alice",
      sshTargetHint: "ssh://alice@10.20.30.40:2222",
      remotePath: "/Users/alice/work",
      remoteParentDir: "/Users/alice/work",
      remoteFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(sshWithUserHint.status, "matched");
    assert.ok(
      sshWithUserHint.sshCommandPreview?.includes("alice@10.20.30.40"),
      `Expected SSH preview to preserve alice@ user from sshTargetHint, got: ${sshWithUserHint.sshCommandPreview}`,
    );

    // 7. Round 5 #12 (server): Saved `map-auto-*` mount past the 128-entry UI discovery cap STILL resolves via unbounded verification!
    const manyDataDir = join(root, "data-many-mounts");
    const manyExec: ExecCommand[] = [];
    const manySvc = new FilePortService({
      dataDir: manyDataDir,
      resolveWorkspaceDirectory: async () => root,
      launchEnv: {
        platform: simPlatform,
        hasGuiSession: () => true,
        isExecutableAvailable: async () => true,
        exec: async (cmd) => {
          manyExec.push(cmd);
        },
      },
      mountDiscover: async () => {
        const list: DiscoveredMount[] = [];
        for (let i = 0; i < 135; i += 1) {
          list.push({
            mountId: `dummy-mnt-${i}`,
            liveInstanceId: `live-dummy-${i}`,
            protocol: "smb",
            localMountpoint: join(root, `dummy-mnt-${i}`),
            remoteUri: null,
            remoteHost: "10.99.99.99",
            remoteUser: null,
            remotePort: null,
            remotePrefix: `/dummy${i}`,
            mountRoot: "/",
            fsType: "smbfs",
            requiresExplicitMapping: true,
            supportsPosixCwd: true,
            note: null,
          });
        }
        list.push({
          mountId: "smb-past-128-id",
          liveInstanceId: "live-past-128",
          protocol: "smb",
          localMountpoint: mountRoot,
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
        });
        return list;
      },
    });
    try {
      await manySvc.init();
      const ml0 = await manySvc.mappings.list();
      const savedMany = await manySvc.mappings.save(ml0.revision, {
        id: "map-auto-past128cap",
        desktopHostId: "srv_local_desktop",
        remoteHostId: "srv_imac_128",
        remoteHostLabel: "iMac 128+",
        remotePrefix: "/Users/victel",
        remoteFlavor: "posix",
        remoteShellFlavor: "posix",
        localPrefix: mountRoot,
        protocol: "smb",
        mountIdentity: "smb-past-128-id",
        sshHost: "192.168.137.12",
        sshUser: "victel",
        sshPort: 22,
        enabled: true,
      });
      assert.equal(savedMany.status, "saved");
      const past128Res = await manySvc.desktopResolver.executeAction({
        mode: "remote_mount",
        remoteHostId: "srv_imac_128",
        remoteHostName: "victel的iMac",
        remoteHomePath: "/Users/victel",
        remoteAddresses: ["192.168.137.12"],
        remotePath: "/Users/victel/Downloads/File/README.md",
        remoteParentDir: "/Users/victel/Downloads/File",
        remoteFlavor: "posix",
        action: "reveal",
      });
      assert.equal(
        past128Res.status,
        "launched",
        `Saved map-auto-* mount past 128 UI cap must still verify unbounded, got: ${JSON.stringify(past128Res)}`,
      );
      assert.equal(manyExec.length, 1);
    } finally {
      await manySvc.dispose().catch(() => {});
    }
  } finally {
    await svc.dispose().catch(() => {});
    await rm(root, { recursive: true, force: true });
  }
});

test("Round 6 server regressions: explicit -p 22, SSH corroboration for map-auto SMB, no cross-host SSH mount parameter borrowing, and single-snapshot prefix-first auto-mapping scan", async () => {
  // 1. Finding #10 (server): buildSshArgv MUST pass `-p 22` for explicit port 22 (preventing ~/.ssh/config port override)
  const port22Argv = buildSshArgv({
    host: "10.20.30.40",
    user: "alice",
    port: 22,
    remoteDir: "/srv/app",
    remoteFlavor: "posix",
    remoteShellFlavor: "unknown",
  });
  assert.deepEqual(port22Argv.argv, ["ssh", "-t", "-p", "22", "alice@10.20.30.40"]);
  const omitPortArgv = buildSshArgv({
    host: "10.20.30.40",
    user: "alice",
    port: null,
    remoteDir: "/srv/app",
    remoteFlavor: "posix",
    remoteShellFlavor: "unknown",
  });
  assert.deepEqual(omitPortArgv.argv, ["ssh", "-t", "alice@10.20.30.40"]);

  const root = await realpath(await mkdtemp(join(tmpdir(), "fileport-r6-server-")));
  const dataDir = join(root, "data");
  const mountA = join(root, "mnt-a");
  const mountB = join(root, "mnt-b");
  const subFileA = join(mountA, "repo", "main.ts");
  const subFileB = join(mountB, "repo", "main.ts");
  await mkdir(join(mountA, "repo"), { recursive: true });
  await mkdir(join(mountB, "repo"), { recursive: true });
  await writeFile(subFileA, "export const a = 1;\n");
  await writeFile(subFileB, "export const b = 2;\n");
  await writeFile(join(mountB, "main.ts"), "export const bRoot = 2;\n");

  const simPlatform: NodeJS.Platform = process.platform === "win32" ? "win32" : "darwin";
  let discoverCalls = 0;
  let currentMounts: DiscoveredMount[] = [];
  const svc = new FilePortService({
    dataDir,
    resolveWorkspaceDirectory: async () => root,
    launchEnv: {
      platform: simPlatform,
      hasGuiSession: () => true,
      isExecutableAvailable: async () => true,
      exec: async () => {},
    },
    mountDiscover: async () => {
      discoverCalls += 1;
      return currentMounts;
    },
  });

  try {
    await svc.init();

    // 2. Finding #3 (server): map-auto-* SMB mapping with stale sshHost MUST NOT open SSH terminal when profile switched to directTcp (no SSH hint)
    currentMounts = [
      {
        mountId: "smb-r6-corrob",
        liveInstanceId: "live-smb-r6",
        protocol: "smb",
        localMountpoint: mountA,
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
    let list = await svc.mappings.list();
    let saved = await svc.mappings.save(list.revision, {
      id: "map-auto-r6-smb-ssh",
      desktopHostId: "srv_local_desktop",
      remoteHostId: "srv_r6_direct",
      remoteHostLabel: "iMac Direct",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: mountA,
      protocol: "smb",
      mountIdentity: "smb-r6-corrob",
      sshHost: "imac-direct.local",
      sshUser: "victel",
      sshPort: 22,
      enabled: true,
    });
    assert.equal(saved.status, "saved");

    const smbOnlySsh = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r6",
      remoteHostId: "srv_r6_direct",
      remoteHostName: "imac-direct.local",
      remoteHomePath: "/Users/victel",
      remoteAddresses: ["192.168.137.12"],
      remotePath: "/Users/victel/repo/main.ts",
      remoteParentDir: "/Users/victel/repo",
      remoteFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(
      smbOnlySsh.status,
      "unbound",
      `Live SMB mount MUST NOT corroborate stale map-auto SSH destination without SSH hint, got: ${JSON.stringify(smbOnlySsh)}`,
    );

    // Adding a matching live SSHFS mount DOES corroborate the SSH destination
    currentMounts = [
      ...currentMounts,
      {
        mountId: "sshfs-r6-corrob",
        liveInstanceId: "live-sshfs-r6",
        protocol: "sshfs",
        localMountpoint: mountB,
        remoteUri: null,
        remoteHost: "imac-direct.local",
        remoteUser: "victel",
        remotePort: 22,
        remotePrefix: "/Users/victel",
        mountRoot: "/",
        fsType: "macfuse",
        requiresExplicitMapping: false,
        supportsPosixCwd: true,
        note: null,
      },
    ];
    const corroboratedSsh = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r6",
      remoteHostId: "srv_r6_direct",
      remoteHostName: "imac-direct.local",
      remoteHomePath: "/Users/victel",
      remoteAddresses: ["192.168.137.12"],
      remotePath: "/Users/victel/repo/main.ts",
      remoteParentDir: "/Users/victel/repo",
      remoteFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(corroboratedSsh.status, "matched");
    assert.ok(corroboratedSsh.sshCommandPreview?.includes("-p 22 victel@imac-direct.local"));

    // 3. Finding #4 (server): SSH fallback MUST NOT borrow user/port from a mount matched only via remoteHostName when hint chooses a different SSH host!
    currentMounts = [
      {
        mountId: "sshfs-other-host",
        liveInstanceId: "live-sshfs-other",
        protocol: "sshfs",
        localMountpoint: mountB,
        remoteUri: null,
        remoteHost: "legacy-box.local",
        remoteUser: "wronguser",
        remotePort: 2299,
        remotePrefix: "/home/wronguser",
        mountRoot: "/",
        fsType: "macfuse",
        requiresExplicitMapping: false,
        supportsPosixCwd: true,
        note: null,
      },
    ];
    const hintDifferentHost = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r6",
      remoteHostId: "srv_r6_unmapped",
      remoteHostName: "legacy-box.local",
      remoteHomePath: "/home/dev",
      sshTargetHint: "ssh://10.20.30.40",
      remotePath: "/home/dev/app",
      remoteParentDir: "/home/dev/app",
      remoteFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(hintDifferentHost.status, "matched");
    assert.ok(
      hintDifferentHost.sshCommandPreview?.includes("10.20.30.40"),
      `Expected chosen hint host 10.20.30.40, got: ${hintDifferentHost.sshCommandPreview}`,
    );
    assert.equal(
      hintDifferentHost.sshCommandPreview?.includes("wronguser"),
      false,
      `Must NOT borrow user from unrelated mount, got: ${hintDifferentHost.sshCommandPreview}`,
    );
    assert.equal(
      hintDifferentHost.sshCommandPreview?.includes("2299"),
      false,
      `Must NOT borrow port from unrelated mount, got: ${hintDifferentHost.sshCommandPreview}`,
    );

    // 4. Finding #12 (server): Non-matching map-auto-* entries trigger 0 mount scans; multiple matching entries reuse ONE fresh unbounded scan!
    currentMounts = [
      {
        mountId: "smb-r6-a",
        liveInstanceId: "live-a",
        protocol: "smb",
        localMountpoint: mountA,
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
      {
        mountId: "smb-r6-b",
        liveInstanceId: "live-b",
        protocol: "smb",
        localMountpoint: mountB,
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
    list = await svc.mappings.list();
    for (const [id, remotePrefix, localPrefix, mountIdentity] of [
      ["map-auto-nonmatch-1", "/srv/other-one", mountA, "smb-r6-a"],
      ["map-auto-nonmatch-2", "/srv/other-two", mountB, "smb-r6-b"],
      ["map-auto-match-a", "/Users/victel", mountA, "smb-r6-a"],
      ["map-auto-match-b", "/Users/victel/repo", mountB, "smb-r6-b"],
    ] as const) {
      saved = await svc.mappings.save(list.revision, {
        id,
        desktopHostId: "srv_local_desktop",
        remoteHostId: "srv_r6_scan_budget",
        remoteHostLabel: "iMac Budget",
        remotePrefix,
        remoteFlavor: "posix",
        remoteShellFlavor: "posix",
        localPrefix,
        protocol: "smb",
        mountIdentity,
        sshHost: null,
        sshUser: null,
        sshPort: null,
        enabled: true,
      });
      assert.equal(saved.status, "saved");
      list = { revision: saved.revision, mappings: saved.mappings };
    }

    discoverCalls = 0;
    const singleScanRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r6",
      remoteHostId: "srv_r6_scan_budget",
      remoteHostName: "imac-budget",
      remoteHomePath: "/Users/victel",
      remoteAddresses: ["192.168.137.12"],
      remotePath: "/Users/victel/repo/main.ts",
      remoteParentDir: "/Users/victel/repo",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(singleScanRes.status, "matched");
    assert.equal(
      discoverCalls,
      1,
      `Expected ONE fresh unbounded mount scan reused across all matching map-auto-* + verify checks, got ${discoverCalls}`,
    );
  } finally {
    await svc.dispose().catch(() => {});
    await rm(root, { recursive: true, force: true });
  }
});

test("Round 7 server regressions: atomic replaceMappingIds promotion, SSH mount user/port compatibility, and failed topology scan fails closed", async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), "fileport-r7-server-")));
  const dataDir = join(root, "data");
  const mountDir = join(root, "mnt-r7");
  const subDir = join(mountDir, "sub");
  await mkdir(subDir, { recursive: true });
  await writeFile(join(subDir, "app.ts"), "export const ok = true;\n");

  const simPlatform: NodeJS.Platform = process.platform === "win32" ? "win32" : "darwin";
  let currentMounts: DiscoveredMount[] = [];
  let topologyShouldFail = false;

  const svc = new FilePortService({
    dataDir,
    resolveWorkspaceDirectory: async () => root,
    launchEnv: {
      platform: simPlatform,
      hasGuiSession: () => true,
      isExecutableAvailable: async () => true,
      exec: async () => {},
    },
    mountDiscover: async () => currentMounts,
    mountTopology: async () => {
      if (topologyShouldFail) {
        throw new Error("Simulated /sbin/mount execution failure");
      }
      return currentMounts
        .filter((m) => Boolean(m.localMountpoint))
        .map((m) => ({
          mountpoint: m.localMountpoint!,
          fsType: m.fsType ?? "smbfs",
          liveInstanceId: m.liveInstanceId,
        }));
    },
  });

  try {
    await svc.init();

    // 1. Finding #4 (server): Atomic `replaceMappingIds` replaces map-auto-* with a manual ID in ONE revision-checked save; conflict leaves old row untouched!
    const list0 = await svc.mappings.list();
    const autoSaved = await svc.mappings.save(list0.revision, {
      id: "map-auto-r7-orig",
      desktopHostId: "srv_local_desktop",
      remoteHostId: "srv_r7_promo",
      remoteHostLabel: "iMac R7",
      remotePrefix: "/Users/victel",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: mountDir,
      protocol: "smb",
      mountIdentity: "smb-r7-id",
      sshHost: null,
      sshUser: null,
      sshPort: null,
      enabled: true,
    });
    assert.equal(autoSaved.status, "saved");

    // Stale revision conflict must leave ONLY map-auto-r7-orig intact (zero duplicate rows!)
    const conflictRes = await svc.mappings.save(
      "rev-stale-mismatch",
      {
        ...autoSaved.mappings[0],
        id: "map-manual-r7-promoted",
        localPrefix: subDir,
      },
      { replaceMappingIds: ["map-auto-r7-orig"] },
    );
    assert.equal(conflictRes.status, "conflict");
    assert.equal(conflictRes.mappings.length, 1);
    assert.equal(conflictRes.mappings[0].id, "map-auto-r7-orig");

    // Matching revision atomically swaps map-auto-r7-orig -> map-manual-r7-promoted in ONE revision!
    const promotedRes = await svc.mappings.save(
      autoSaved.revision,
      {
        ...autoSaved.mappings[0],
        id: "map-manual-r7-promoted",
        localPrefix: subDir,
      },
      { replaceMappingIds: ["map-auto-r7-orig"] },
    );
    assert.equal(promotedRes.status, "saved");
    assert.equal(promotedRes.mappings.length, 1);
    assert.equal(promotedRes.mappings[0].id, "map-manual-r7-promoted");
    assert.equal(promotedRes.mappings[0].localPrefix, subDir);

    // 2. Finding #7 (server): SSH fallback MUST require mount user/port compatibility before borrowing parameters!
    currentMounts = [
      {
        mountId: "sshfs-bob-2299",
        liveInstanceId: "live-bob",
        protocol: "sshfs",
        localMountpoint: mountDir,
        remoteUri: null,
        remoteHost: "10.20.30.40",
        remoteUser: "bob",
        remotePort: 2299,
        remotePrefix: "/home/bob",
        mountRoot: "/",
        fsType: "macfuse",
        requiresExplicitMapping: false,
        supportsPosixCwd: true,
        note: null,
      },
    ];
    // Explicit hint user `alice` (no port) MUST NOT borrow port `2299` from `bob`'s mount on the same host!
    const userOnlyRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r7",
      remoteHostId: "srv_r7_ssh_unmapped",
      remoteHostName: "dev-r7",
      remoteHomePath: "/home/alice",
      sshTargetHint: "ssh://alice@10.20.30.40",
      remotePath: "/home/alice/app",
      remoteParentDir: "/home/alice/app",
      remoteFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(userOnlyRes.status, "matched");
    assert.ok(userOnlyRes.sshCommandPreview?.includes("alice@10.20.30.40"));
    assert.equal(
      userOnlyRes.sshCommandPreview?.includes("2299"),
      false,
      `Hint with explicit user alice must NOT borrow port 2299 from bob's mount, got: ${userOnlyRes.sshCommandPreview}`,
    );

    // Explicit hint port `2222` (no user) MUST NOT borrow user `bob` from port `2299` mount!
    const portOnlyRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r7",
      remoteHostId: "srv_r7_ssh_unmapped",
      remoteHostName: "dev-r7",
      remoteHomePath: "/home/alice",
      sshTargetHint: "ssh://10.20.30.40:2222",
      remotePath: "/home/alice/app",
      remoteParentDir: "/home/alice/app",
      remoteFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(portOnlyRes.status, "matched");
    assert.ok(portOnlyRes.sshCommandPreview?.includes("-p 2222 10.20.30.40"));
    assert.equal(
      portOnlyRes.sshCommandPreview?.includes("bob"),
      false,
      `Hint with explicit port 2222 must NOT borrow user bob from port 2299 mount, got: ${portOnlyRes.sshCommandPreview}`,
    );

    // Matching user (`alice@10.20.30.40:2222`) DOES allow borrowing port `2222` for hint `ssh://alice@10.20.30.40`!
    currentMounts = [
      ...currentMounts,
      {
        mountId: "sshfs-alice-2222",
        liveInstanceId: "live-alice",
        protocol: "sshfs",
        localMountpoint: subDir,
        remoteUri: null,
        remoteHost: "10.20.30.40",
        remoteUser: "alice",
        remotePort: 2222,
        remotePrefix: "/home/alice",
        mountRoot: "/",
        fsType: "macfuse",
        requiresExplicitMapping: false,
        supportsPosixCwd: true,
        note: null,
      },
    ];
    const matchedUserRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r7",
      remoteHostId: "srv_r7_ssh_unmapped",
      remoteHostName: "dev-r7",
      remoteHomePath: "/home/alice",
      sshTargetHint: "ssh://alice@10.20.30.40",
      remotePath: "/home/alice/app",
      remoteParentDir: "/home/alice/app",
      remoteFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(matchedUserRes.status, "matched");
    assert.ok(
      matchedUserRes.sshCommandPreview?.includes("-p 2222 alice@10.20.30.40"),
      `Compatible alice mount should supply port 2222, got: ${matchedUserRes.sshCommandPreview}`,
    );

    // 3. Finding #8 (server): Failed OS topology scan MUST fail closed (NOT silently skip nested/overmount verification)!
    currentMounts = [
      {
        mountId: "smb-r7-id",
        liveInstanceId: "live-smb-r7",
        protocol: "smb",
        localMountpoint: mountDir,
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
    topologyShouldFail = true;
    const failedTopoRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r7",
      remoteHostId: "srv_r7_promo",
      remoteHostName: "imac-r7",
      remoteHomePath: "/Users/victel",
      remoteAddresses: ["192.168.137.12"],
      remotePath: "/Users/victel/app.ts",
      remoteParentDir: "/Users/victel",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(
      failedTopoRes.status,
      "mount_offline",
      `Failed OS topology scan MUST reject mount-backed authorization, got: ${JSON.stringify(failedTopoRes)}`,
    );

    // Once topology scan succeeds again, the promoted manual subdirectory mapping launches cleanly!
    topologyShouldFail = false;
    const okTopoRes = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r7",
      remoteHostId: "srv_r7_promo",
      remoteHostName: "imac-r7",
      remoteHomePath: "/Users/victel",
      remoteAddresses: ["192.168.137.12"],
      remotePath: "/Users/victel/app.ts",
      remoteParentDir: "/Users/victel",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(okTopoRes.status, "matched");

    // 4. Round 8 #11 (server): SSH fallback selects ONE compatible endpoint record — NEVER splices user from one mount with port from another!
    currentMounts = [
      {
        mountId: "sshfs-user-only",
        liveInstanceId: "live-u",
        protocol: "sshfs",
        localMountpoint: mountDir,
        remoteUri: null,
        remoteHost: "10.44.55.66",
        remoteUser: "alice",
        remotePort: null,
        remotePrefix: "/home/alice",
        mountRoot: "/",
        fsType: "macfuse",
        requiresExplicitMapping: false,
        supportsPosixCwd: true,
        note: null,
      },
      {
        mountId: "sshfs-port-only",
        liveInstanceId: "live-p",
        protocol: "sshfs",
        localMountpoint: subDir,
        remoteUri: null,
        remoteHost: "10.44.55.66",
        remoteUser: null,
        remotePort: 2288,
        remotePrefix: "/srv/shared",
        mountRoot: "/",
        fsType: "macfuse",
        requiresExplicitMapping: false,
        supportsPosixCwd: true,
        note: null,
      },
    ];
    const splitMountSsh = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r7",
      remoteHostId: "srv_r8_split_ssh",
      remoteHostName: "split-r8",
      remoteHomePath: "/home/alice",
      sshTargetHint: "ssh://10.44.55.66",
      remotePath: "/home/alice/app",
      remoteParentDir: "/home/alice/app",
      remoteFlavor: "posix",
      action: "open-ssh-terminal",
    });
    assert.equal(splitMountSsh.status, "matched");
    assert.equal(
      Boolean(splitMountSsh.sshCommandPreview?.includes("alice@") || splitMountSsh.sshCommandPreview?.includes("2288")),
      false,
      `Separate mount records (alice, null) and (null, 2288) must NOT splice together, got: ${splitMountSsh.sshCommandPreview}`,
    );

    // 5. Round 8 #12 (server): MountMappingStore.save accepts replacement IDs up to 128 chars!
    const longAutoId = `map-auto-${"z".repeat(100)}`;
    const listBeforeLong = await svc.mappings.list();
    const saveLong = await svc.mappings.save(listBeforeLong.revision, {
      id: longAutoId,
      desktopHostId: "local",
      remoteHostId: "srv_r8_long",
      remoteHostLabel: "Long R8",
      remotePrefix: "/srv/long",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: mountDir,
      protocol: "smb",
      mountIdentity: "smb-r7-id",
      sshHost: null,
      sshUser: null,
      sshPort: null,
      enabled: true,
    });
    assert.equal(saveLong.status, "saved");
    const replaceLong = await svc.mappings.save(
      saveLong.revision,
      {
        ...saveLong.mappings.find((m) => m.id === longAutoId)!,
        id: "map-manual-replaced-long",
      },
      { replaceMappingIds: [longAutoId] },
    );
    assert.equal(replaceLong.status, "saved");
    assert.equal(replaceLong.mappings.some((m) => m.id === longAutoId), false);
    assert.equal(replaceLong.mappings.some((m) => m.id === "map-manual-replaced-long"), true);
  } finally {
    await svc.dispose().catch(() => {});
    await rm(root, { recursive: true, force: true });
  }
});

test("Round 14 server #3, #5, #8: executeAction launch-time mount/revision revalidation, SSH port compatibility, and URI-only native-terminal exclusion", async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), "fileport-r14-srv-")));
  const dataDir = join(root, "data");
  const mountDir = join(root, "mnt-port");
  const targetDir = join(mountDir, "app");
  const targetFile = join(targetDir, "main.ts");
  await mkdir(targetDir, { recursive: true });
  await writeFile(targetFile, "export const r14 = true;\n", "utf8");

  const simPlatform: NodeJS.Platform = process.platform === "win32" ? "win32" : "darwin";
  const executed: ExecCommand[] = [];
  let discoverCallCount = 0;
  let flipMountOnSecondDiscover = false;
  let targetedVerifyCalls = 0;
  let targetedVerifyFail = false;
  let currentMounts: DiscoveredMount[] = [
    {
      mountId: "sshfs-2222-id",
      liveInstanceId: "live-2222-v1",
      protocol: "sshfs",
      localMountpoint: mountDir,
      remoteUri: null,
      remoteHost: "portbox.internal",
      remoteUser: "alice",
      remotePort: 2222,
      remotePrefix: "/srv/repo",
      mountRoot: "/",
      fsType: simPlatform === "win32" ? "WinFsp.Np" : "macfuse",
      requiresExplicitMapping: false,
      supportsPosixCwd: true,
      note: null,
    },
  ];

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
    mountDiscover: async () => {
      discoverCallCount += 1;
      if (flipMountOnSecondDiscover && discoverCallCount >= 2) {
        return currentMounts.map((m) => ({
          ...m,
          mountId: "sshfs-replaced-evil-share",
          liveInstanceId: "live-replaced-v2",
        }));
      }
      return currentMounts;
    },
    mountTargetedVerify: async () => {
      targetedVerifyCalls += 1;
      if (targetedVerifyFail) {
        return { live: false, reason: "Targeted live check detected share swap before dispatch" };
      }
      return { live: true, reason: null };
    },
  });

  try {
    await svc.init();

    // #3a-1: Direct 2-step resolveAction + openAction MUST perform a fresh launch-time mount scan and catch share swap!
    discoverCallCount = 0;
    flipMountOnSecondDiscover = true;
    const resolvedStep = await svc.desktopResolver.resolveAction({
      mode: "remote_handoff",
      remoteHostId: "srv_r14_port",
      remoteHostName: "portbox.internal",
      sshTargetHint: "ssh://alice@portbox.internal:2222",
      remotePath: "/srv/repo/app/main.ts",
      remoteParentDir: "/srv/repo/app",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(resolvedStep.status, "matched");
    assert.ok(resolvedStep.actionToken);
    await assert.rejects(
      () =>
        svc.desktopResolver.openAction({
          actionToken: resolvedStep.actionToken!,
        }),
      (err: unknown) =>
        err instanceof Error &&
        err.name === "DesktopRevalidationError" &&
        (err as { executeStatus?: string }).executeStatus === "mount_offline",
      "2-step resolveAction+openAction MUST catch share replacement at launch time with DesktopRevalidationError(mount_offline)",
    );
    assert.equal(executed.length, 0, "Replaced share MUST NEVER be launched");
    assert.ok(discoverCallCount >= 2, "2-step resolveAction+openAction MUST perform fresh launch-time mount discovery");

    // #3a-2: 1-step executeAction reuses the <1500ms fresh mount snapshot (1 scan instead of 2) AND runs targeted live verification!
    discoverCallCount = 0;
    targetedVerifyCalls = 0;
    targetedVerifyFail = false;
    flipMountOnSecondDiscover = false;
    const fastExecRes = await svc.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_r14_port",
      remoteHostName: "portbox.internal",
      sshTargetHint: "ssh://alice@portbox.internal:2222",
      remotePath: "/srv/repo/app/main.ts",
      remoteParentDir: "/srv/repo/app",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(fastExecRes.status, "launched", `Expected 1-step executeAction to succeed, got: ${JSON.stringify(fastExecRes)}`);
    assert.equal(discoverCallCount, 1, "1-step executeAction MUST reuse its <1500ms fresh snapshot (exactly 1 mount scan)");
    assert.equal(targetedVerifyCalls, 1, "1-step executeAction MUST still perform targeted live mount check right before dispatch");
    assert.equal(executed.length, 1);
    executed.length = 0;

    // #3a-2b (Round 1 #6): Even with a <1500ms snapshot, targeted live verification failing MUST block launch with mount_offline!
    discoverCallCount = 0;
    targetedVerifyCalls = 0;
    targetedVerifyFail = true;
    const targetedFailRes = await svc.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_r14_port",
      remoteHostName: "portbox.internal",
      sshTargetHint: "ssh://alice@portbox.internal:2222",
      remotePath: "/srv/repo/app/main.ts",
      remoteParentDir: "/srv/repo/app",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(targetedFailRes.status, "mount_offline", "Failed targeted live check MUST block launch even on fresh snapshot");
    assert.equal(discoverCallCount, 1);
    assert.equal(targetedVerifyCalls, 1);
    assert.equal(executed.length, 0);
    targetedVerifyFail = false;

    // #3a-2c (Round 1 #19): FreshMountTopologySnapshot caches canonical mountpoint realpaths across verifyLiveMount calls!
    const cachedSnap = await svc.mountDiscovery.captureFreshSnapshot();
    assert.equal(cachedSnap.canonicalMountpointCache.size, 0);
    const liveWithSnap = await svc.mountDiscovery.verifyLiveMount(targetFile, "sshfs-2222-id", "live-2222-v1", {
      snapshot: cachedSnap,
    });
    assert.equal(liveWithSnap.live, true);
    assert.ok(cachedSnap.canonicalMountpointCache.has(mountDir), "verifyLiveMount MUST populate snapshot canonicalMountpointCache");

    // #3a-3 (Round 1 #20): 1-step executeAction MUST re-scan mounts if the resolve snapshot aged >= 1500ms before openAction!
    discoverCallCount = 0;
    flipMountOnSecondDiscover = true;
    const origDateNow = Date.now;
    const origCapture = svc.mountDiscovery.captureFreshSnapshot.bind(svc.mountDiscovery);
    let clockOffsetMs = 0;
    let advancedAfterFirstCapture = false;
    try {
      Date.now = () => origDateNow() + clockOffsetMs;
      svc.mountDiscovery.captureFreshSnapshot = async () => {
        const snap = await origCapture();
        if (!advancedAfterFirstCapture) {
          advancedAfterFirstCapture = true;
          // Deterministically advance clock AFTER captureFreshSnapshot records snap.capturedAtMs!
          clockOffsetMs = 2_000;
        }
        return snap;
      };
      const agedSwapRes = await svc.desktopResolver.executeAction({
        mode: "remote_mount",
        remoteHostId: "srv_r14_port",
        remoteHostName: "portbox.internal",
        sshTargetHint: "ssh://alice@portbox.internal:2222",
        remotePath: "/srv/repo/app/main.ts",
        remoteParentDir: "/srv/repo/app",
        remoteFlavor: "posix",
        action: "reveal",
      });
      assert.equal(
        agedSwapRes.status,
        "mount_offline",
        `executeAction with >=1500ms aged snapshot MUST re-scan mounts and catch share swap, got: ${JSON.stringify(agedSwapRes)}`,
      );
      assert.equal(executed.length, 0);
      assert.ok(discoverCallCount >= 2, "Aged executeAction snapshot MUST trigger fresh launch-time mount discovery");
    } finally {
      svc.mountDiscovery.captureFreshSnapshot = origCapture;
      Date.now = origDateNow;
    }

    // #3b: Mapping-backed executeAction catches concurrent mapping revision change before launch!
    flipMountOnSecondDiscover = false;
    const initList = await svc.mappings.list();
    const savedMap = await svc.mappings.save(initList.revision, {
      id: "map-r14-revcheck",
      desktopHostId: "local",
      remoteHostId: "srv_r14_rev",
      remoteHostLabel: "PortBox Rev",
      remotePrefix: "/srv/repo",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: mountDir,
      protocol: "sshfs",
      mountIdentity: "sshfs-2222-id",
      sshHost: "portbox.internal",
      sshUser: "alice",
      sshPort: 2222,
      enabled: true,
    });
    assert.equal(savedMap.status, "saved");
    const origList = svc.mappings.list.bind(svc.mappings);
    let mutatedDuringResolve = false;
    svc.mappings.list = async () => {
      const res = await origList();
      if (!mutatedDuringResolve) {
        mutatedDuringResolve = true;
        // Simulate concurrent mapping revision bump right after resolution read mappings!
        await svc.mappings.save(res.revision, {
          ...res.mappings[0]!,
          enabled: false,
        });
      }
      return res;
    };
    try {
      const revChangedRes = await svc.desktopResolver.executeAction({
        mode: "remote_mount",
        remoteHostId: "srv_r14_rev",
        remoteHostName: "portbox.internal",
        sshTargetHint: "ssh://alice@portbox.internal:2222",
        remotePath: "/srv/repo/app/main.ts",
        remoteParentDir: "/srv/repo/app",
        remoteFlavor: "posix",
        action: "reveal",
      });
      assert.equal(
        revChangedRes.status,
        "mount_offline",
        `executeAction MUST reject mapping revision change before launch, got: ${JSON.stringify(revChangedRes)}`,
      );
      assert.equal(executed.length, 0);
    } finally {
      svc.mappings.list = origList;
    }

    // #5: Server SSH port compatibility on direct mount selection AND saved map-auto-* validation!
    // Mount is on port 2223; profile hints on 2222 AND default-22 MUST NOT match; 2223 MUST match!
    currentMounts = [
      {
        mountId: "sshfs-2223-id",
        liveInstanceId: "live-2223-v1",
        protocol: "sshfs",
        localMountpoint: mountDir,
        remoteUri: null,
        remoteHost: "portbox.internal",
        remoteUser: "alice",
        remotePort: 2223,
        remotePrefix: "/srv/repo",
        mountRoot: "/",
        fsType: simPlatform === "win32" ? "WinFsp.Np" : "macfuse",
        requiresExplicitMapping: false,
        supportsPosixCwd: true,
        note: null,
      },
    ];
    const portMismatchExplicit = await svc.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_r14_port_only",
      remoteHostName: "portbox.internal",
      sshTargetHint: "ssh://alice@portbox.internal:2222",
      remotePath: "/srv/repo/app/main.ts",
      remoteParentDir: "/srv/repo/app",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(portMismatchExplicit.status, "unbound", "Port 2223 mount MUST NOT satisfy port 2222 profile");

    const portMismatchDefault = await svc.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_r14_port_only",
      remoteHostName: "portbox.internal",
      sshTargetHint: "ssh://alice@portbox.internal",
      remotePath: "/srv/repo/app/main.ts",
      remoteParentDir: "/srv/repo/app",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(portMismatchDefault.status, "unbound", "Port 2223 mount MUST NOT satisfy default-22 profile");

    // Saved map-auto-* bound to port 2223 mount MUST also reject port 2222 profile AND nonmatching export!
    const curList = await svc.mappings.list();
    const saveAutoPort = await svc.mappings.save(curList.revision, {
      id: "map-auto-r14-port",
      desktopHostId: "local",
      remoteHostId: "srv_r14_port_only",
      remoteHostLabel: "PortBox",
      remotePrefix: "/srv/repo",
      remoteFlavor: "posix",
      remoteShellFlavor: "posix",
      localPrefix: mountDir,
      protocol: "sshfs",
      mountIdentity: "sshfs-2223-id",
      sshHost: "portbox.internal",
      sshUser: "alice",
      sshPort: 2223,
      enabled: true,
    });
    assert.equal(saveAutoPort.status, "saved");
    const autoPortMismatch = await svc.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_r14_port_only",
      remoteHostName: "portbox.internal",
      sshTargetHint: "ssh://alice@portbox.internal:2222",
      remotePath: "/srv/repo/app/main.ts",
      remoteParentDir: "/srv/repo/app",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(autoPortMismatch.status, "unbound", "Saved map-auto-* on port 2223 MUST reject port 2222 profile");

    // Matching port 2223 launches cleanly!
    const portMatchOk = await svc.desktopResolver.executeAction({
      mode: "remote_mount",
      remoteHostId: "srv_r14_port_only",
      remoteHostName: "portbox.internal",
      sshTargetHint: "ssh://alice@portbox.internal:2223",
      remotePath: "/srv/repo/app/main.ts",
      remoteParentDir: "/srv/repo/app",
      remoteFlavor: "posix",
      action: "reveal",
    });
    assert.equal(portMatchOk.status, "launched");
    assert.equal(executed.length, 1);

    // #8: URI-only GVFS mount excluded before open-native-terminal ranking (local wins cleanly; URI-only returns unbound)!
    const uriOnlyMount: DiscoveredMount = {
      mountId: "gvfs-uri-only-r14",
      liveInstanceId: undefined,
      protocol: "sftp",
      localMountpoint: null,
      remoteUri: "sftp://alice@uribox.internal/srv/repo",
      remoteHost: "uribox.internal",
      remoteUser: "alice",
      remotePort: null,
      remotePrefix: "/srv/repo",
      mountRoot: "/",
      fsType: "gvfs-sftp",
      requiresExplicitMapping: false,
      supportsPosixCwd: false,
      note: "URI only",
    };
    const localUriPeerMount: DiscoveredMount = {
      mountId: "sshfs-uribox-local",
      liveInstanceId: "live-uribox-local",
      protocol: "sshfs",
      localMountpoint: mountDir,
      remoteUri: null,
      remoteHost: "uribox.internal",
      remoteUser: "alice",
      remotePort: null,
      remotePrefix: "/srv/repo",
      mountRoot: "/",
      fsType: simPlatform === "win32" ? "WinFsp.Np" : "macfuse",
      requiresExplicitMapping: false,
      supportsPosixCwd: true,
      note: null,
    };
    // Both URI-only + local mount: open-native-terminal MUST pick local mount without ambiguity!
    currentMounts = [uriOnlyMount, localUriPeerMount];
    const mixedNativeTerm = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r14",
      remoteHostId: "srv_r14_uri",
      remoteHostName: "uribox.internal",
      sshTargetHint: "ssh://alice@uribox.internal",
      remotePath: "/srv/repo/app",
      remoteParentDir: "/srv/repo/app",
      remoteFlavor: "posix",
      action: "open-native-terminal",
    });
    assert.equal(mixedNativeTerm.status, "matched", "Usable local mount MUST beat URI-only GVFS without ambiguity");

    // URI-only mount alone: open-native-terminal MUST return unbound (not unavailable) so panel falls back to SSH!
    currentMounts = [uriOnlyMount];
    const uriOnlyNativeTerm = await svc.desktopResolver.resolveAction({
      deviceId: "dev-r14",
      remoteHostId: "srv_r14_uri",
      remoteHostName: "uribox.internal",
      sshTargetHint: "ssh://alice@uribox.internal",
      remotePath: "/srv/repo/app",
      remoteParentDir: "/srv/repo/app",
      remoteFlavor: "posix",
      action: "open-native-terminal",
    });
    assert.equal(uriOnlyNativeTerm.status, "unbound", "URI-only GVFS alone MUST return unbound for open-native-terminal");
  } finally {
    await svc.dispose().catch(() => {});
    await rm(root, { recursive: true, force: true });
  }
});
