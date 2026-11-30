import assert from "node:assert/strict";
import test from "node:test";
import { parseDarwinMountOutput } from "../../server/desktop/mounts/darwin";
import { parseGioMountList, parseLinuxMountInfo, unescapeMountInfoField } from "../../server/desktop/mounts/linux";
import { parseSshfsWinUnc, parseWindowsNetUseOutput, parseWindowsSmbMappingsJson } from "../../server/desktop/mounts/win32";
import { parseSshConfigAliases, parseSshTargetHint } from "../../server/desktop/resolve";
import { inferBestRemotePrefixForMount, inferMountRemotePrefixes } from "../../shared/mount-parsers";

test("Linux /proc/self/mountinfo parser parses mountRoot, escaped spaces, IPv6 SSHFS, and strips credentials", () => {
  assert.equal(unescapeMountInfoField("/mnt/my\\040build\\040box"), "/mnt/my build box");

  const sample = [
    "24 1 0:22 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
    "112 24 0:45 / /mnt/my\\040build\\040box rw,nosuid shared:55 - fuse.sshfs alice@build.example.com:/srv/projects rw,user_id=1000,password=SECRET_DO_NOT_LEAK",
    "113 24 0:46 / /mnt/ipv6-dev rw shared:56 - fuse.sshfs dev@[2001:db8::42]:/var/work rw",
    "114 24 0:47 / /mnt/loopback-ssh rw shared:57 - fuse.sshfs alice@127.0.0.1:/srv/app rw",
    "115 24 0:48 / /mnt/team-smb rw shared:58 - cifs //nas.local/projects rw,username=bob,password=TOPSECRET",
    "116 24 0:49 / /mnt/nfs-share rw shared:59 - nfs4 storage.local:/exports/code rw",
    "117 24 0:50 /sub/pkg /mnt/bind-ssh rw shared:60 - fuse.sshfs alice@build.example.com:/srv/projects rw",
    "118 24 0:51 / /mnt/home-ssh rw shared:61 - fuse.sshfs alice@build.example.com: rw",
  ].join("\n");

  const mounts = parseLinuxMountInfo(sample);
  assert.equal(mounts.length, 7);

  const sshfs = mounts.find((m) => m.localMountpoint === "/mnt/my build box");
  assert.ok(sshfs);
  assert.equal(sshfs.liveInstanceId, "linux-mnt-112");
  assert.equal(sshfs.protocol, "sshfs");
  assert.equal(sshfs.remoteHost, "build.example.com");
  assert.equal(sshfs.remoteUser, "alice");
  assert.equal(sshfs.remotePrefix, "/srv/projects");
  assert.equal(sshfs.mountRoot, "/");
  assert.equal(sshfs.requiresExplicitMapping, false);
  assert.equal(JSON.stringify(mounts).includes("SECRET_DO_NOT_LEAK"), false);
  assert.equal(JSON.stringify(mounts).includes("TOPSECRET"), false);

  const bindMount = mounts.find((m) => m.localMountpoint === "/mnt/bind-ssh");
  assert.ok(bindMount);
  assert.equal(bindMount.mountRoot, "/sub/pkg");
  assert.equal(bindMount.remotePrefix, "/srv/projects/sub/pkg");
  assert.equal(bindMount.requiresExplicitMapping, true);

  const ipv6 = mounts.find((m) => m.localMountpoint === "/mnt/ipv6-dev");
  assert.equal(ipv6?.remoteHost, "2001:db8::42");
  assert.equal(ipv6?.remoteUser, "dev");

  const loopback = mounts.find((m) => m.localMountpoint === "/mnt/loopback-ssh");
  assert.equal(loopback?.requiresExplicitMapping, true);

  const smb = mounts.find((m) => m.localMountpoint === "/mnt/team-smb");
  assert.equal(smb?.protocol, "smb");
  assert.equal(smb?.requiresExplicitMapping, true);

  // Home-relative `alice@build.example.com:` MUST NOT assume remotePrefix "/"!
  const homeSsh = mounts.find((m) => m.localMountpoint === "/mnt/home-ssh");
  assert.ok(homeSsh);
  assert.equal(homeSsh.remotePrefix, null);
  assert.equal(homeSsh.requiresExplicitMapping, true);
});

test("Linux GIO parser separates remoteUri from localMountpoint and strips URI passwords/query/fragment", () => {
  const sample = `
Mount(0): sftp on prod.internal -> sftp://deploy:SUPERSECRET@prod.internal:2222/opt/app?foo=1#frag
  Type=GDaemonMount
  default_location=sftp://deploy:SUPERSECRET@prod.internal:2222/opt/app?foo=1#frag
  local_path=/run/user/1000/gvfs/sftp:host=prod.internal,port=2222,user=deploy/opt/app
Mount(1): sftp URI only -> sftp://alice:TOP_PASS@staging.internal/srv?token=bad#anchor
  default_location=sftp://alice:TOP_PASS@staging.internal/srv?token=bad#anchor
`;
  const mounts = parseGioMountList(sample);
  assert.equal(mounts.length, 2);
  assert.equal(JSON.stringify(mounts).includes("SUPERSECRET"), false);
  assert.equal(JSON.stringify(mounts).includes("TOP_PASS"), false);
  assert.equal(JSON.stringify(mounts).includes("token=bad"), false);

  assert.equal(mounts[0].protocol, "sftp");
  assert.equal(mounts[0].remoteHost, "prod.internal");
  assert.equal(mounts[0].remotePort, 2222);
  assert.equal(mounts[0].supportsPosixCwd, true);
  assert.equal(mounts[0].localMountpoint, "/run/user/1000/gvfs/sftp:host=prod.internal,port=2222,user=deploy/opt/app");
  assert.equal(mounts[0].remoteUri, "sftp://deploy@prod.internal:2222/opt/app");

  // URI-only mount MUST have localMountpoint: null, sanitized remoteUri, and NO fake kernel liveInstanceId
  assert.equal(mounts[1].localMountpoint, null);
  assert.equal(mounts[1].remoteUri, "sftp://alice@staging.internal/srv");
  assert.equal(mounts[1].supportsPosixCwd, false);
  assert.equal(mounts[1].liveInstanceId, undefined);

  // Real indented `gio mount -li` output with malformed `%ZZ` in one block must isolate error & parse valid sibling!
  const realGio = `
  Mount(0): broken escape -> sftp://bad@broken.internal/%ZZinvalid
    Mount root: sftp://bad@broken.internal/%ZZinvalid
  Mount(1): valid mount -> sftp://ops@real.internal:2202/var/www
    Type: GDaemonMount
    Mount root: sftp://ops@real.internal:2202/var/www
`;
  const parsedReal = parseGioMountList(realGio, ({ host, port, user }) =>
    `/run/user/1000/gvfs/sftp:host=${host},port=${port ?? 22},user=${user ?? ""}`,
  );
  assert.equal(parsedReal.length, 1);
  assert.equal(parsedReal[0].remoteHost, "real.internal");
  assert.equal(parsedReal[0].remotePort, 2202);
  assert.equal(parsedReal[0].localMountpoint, "/run/user/1000/gvfs/sftp:host=real.internal,port=2202,user=ops");
  assert.equal(parsedReal[0].supportsPosixCwd, true);
});

test("macOS /sbin/mount parser recognizes macFUSE SSHFS, strips SMB passwords, and flags Fuse-T loopback", () => {
  const sample = [
    "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)",
    "alice@build.example.com:/srv/projects on /Volumes/build-projects (macfuse, nodev, nosuid, synchronous)",
    "alice@build.example.com: on /Volumes/build-home (macfuse, nodev, nosuid, synchronous)",
    "localhost:/fuse-t-export on /Volumes/my-ssh-box (nfs, nodev, nosuid, mounted by alice)",
    "//alice:SuperSecretPass@nas.local/CodeShare on /Volumes/CodeShare (smbfs, nodev, nosuid, mounted by alice)",
  ].join("\n");

  const mounts = parseDarwinMountOutput(sample);
  assert.equal(mounts.length, 4);
  assert.equal(JSON.stringify(mounts).includes("SuperSecretPass"), false);

  const macfuse = mounts.find((m) => m.localMountpoint === "/Volumes/build-projects");
  assert.equal(macfuse?.protocol, "sshfs");
  assert.equal(macfuse?.remoteHost, "build.example.com");
  assert.equal(macfuse?.remotePrefix, "/srv/projects");
  assert.equal(macfuse?.requiresExplicitMapping, false);
  assert.equal(macfuse?.liveInstanceId, undefined);

  const macHome = mounts.find((m) => m.localMountpoint === "/Volumes/build-home");
  assert.equal(macHome?.remotePrefix, null);
  assert.equal(macHome?.requiresExplicitMapping, true);

  const fuseT = mounts.find((m) => m.localMountpoint === "/Volumes/my-ssh-box");
  assert.equal(fuseT?.protocol, "fuse-t");
  assert.equal(fuseT?.requiresExplicitMapping, true);

  const smb = mounts.find((m) => m.localMountpoint === "/Volumes/CodeShare");
  assert.equal(smb?.protocol, "smb");
  assert.equal(smb?.remoteUser, "alice");
  assert.equal(smb?.requiresExplicitMapping, true);
});

test("Windows SSHFS-Win parser distinguishes home-relative sshfs from root-relative sshfs.r/sshfs.kr", () => {
  // Home-relative `\\sshfs\...` MUST require explicit mapping (remote home path is unknown to L!)
  const homeRel = parseSshfsWinUnc("\\\\sshfs\\alice@build.example.com!2222\\projects");
  assert.equal(homeRel.protocol, "sshfs");
  assert.equal(homeRel.remoteUser, "alice");
  assert.equal(homeRel.remoteHost, "build.example.com");
  assert.equal(homeRel.remotePort, 2222);
  assert.equal(homeRel.remotePrefix, null);
  assert.equal(homeRel.requiresExplicitMapping, true);

  // Key-auth home-relative `\\sshfs.k\...` also requires explicit mapping
  const keyHome = parseSshfsWinUnc("\\\\sshfs.k\\alice@build.example.com\\work");
  assert.equal(keyHome.requiresExplicitMapping, true);
  assert.equal(keyHome.remotePrefix, null);

  // Root-relative `\\sshfs.r\...` and `\\sshfs.kr\...` expose exact absolute remote paths
  const rootRel = parseSshfsWinUnc("\\\\sshfs.r\\alice@build.example.com!2222\\srv\\projects");
  assert.equal(rootRel.protocol, "sshfs");
  assert.equal(rootRel.remotePrefix, "/srv/projects");
  assert.equal(rootRel.requiresExplicitMapping, false);

  const keyRoot = parseSshfsWinUnc("\\\\sshfs.kr\\bob@dev.internal\\opt\\app");
  assert.equal(keyRoot.remotePrefix, "/opt/app");
  assert.equal(keyRoot.requiresExplicitMapping, false);

  const jsonMounts = parseWindowsSmbMappingsJson(
    JSON.stringify([
      { LocalPath: "Z:", RemotePath: "\\\\sshfs.r\\alice@build.example.com!2222\\srv\\projects", Status: "OK" },
      { LocalPath: "Y:", RemotePath: "\\\\nas.local\\workspace", Status: "OK" },
      { LocalPath: "X:", RemotePath: "\\\\old.local\\dead", Status: "Unavailable" },
    ]),
  );
  assert.equal(jsonMounts.length, 2);
  assert.equal(jsonMounts[0].localMountpoint, "Z:\\");
  assert.equal(jsonMounts[0].protocol, "sshfs");
  assert.equal(jsonMounts[0].remotePrefix, "/srv/projects");
  assert.equal(jsonMounts[0].requiresExplicitMapping, false);
  assert.equal(jsonMounts[1].protocol, "smb");
  assert.equal(jsonMounts[1].requiresExplicitMapping, true);

  const netUse = parseWindowsNetUseOutput(`
Status       Local     Remote                    Network
-------------------------------------------------------------------------------
OK           S:        \\\\sshfs.r\\bob@dev.internal\\home\\bob  WinFsp.Np
OK           M:        \\\\files.corp\\My Shared Projects  Microsoft Windows Network
OK           R:        \\\\files.corp\\My  Double  Space  Share    Microsoft Windows Network
OK           N:        \\\\ambig\\Share Microsoft Windows Network
OK           Q:        \\\\files.corp\\My  Share  Unknown Extra Provider
Disconnected T:        \\\\offline\\share          Microsoft Windows Network
`);
  assert.equal(netUse.length, 3);
  assert.equal(netUse[0].localMountpoint, "S:\\");
  assert.equal(netUse[0].remoteHost, "dev.internal");
  assert.equal(netUse[0].remoteUser, "bob");
  assert.equal(netUse[0].remotePrefix, "/home/bob");
  assert.equal(netUse[0].requiresExplicitMapping, false);
  // LOW #27 + Round 5 #29: UNC shares containing single OR repeated spaces are preserved completely,
  // while ambiguous single-space merges and ambiguous multi-column unknown providers are rejected!
  assert.equal(netUse[1].localMountpoint, "M:\\");
  assert.equal(netUse[1].remoteHost, "files.corp");
  assert.equal(netUse[1].remotePrefix, "/My Shared Projects");
  assert.equal(netUse[2].localMountpoint, "R:\\");
  assert.equal(netUse[2].remoteHost, "files.corp");
  assert.equal(netUse[2].remotePrefix, "/My  Double  Space  Share");

  // WinFsp blank-status lines and Simplified Chinese Windows `net use` statuses (`确定` / `已断开`)
  const winfspAndZh = parseWindowsNetUseOutput(`
状态         本地      远程                      网络
-------------------------------------------------------------------------------
             Z:        \\\\sshfs.r\\victel@192.168.1.88\\Users\\victel  WinFsp.Np
确定         W:        \\\\192.168.1.88\\Share     Microsoft Windows Network
已断开       V:        \\\\192.168.1.88\\Offline   Microsoft Windows Network
`);
  assert.equal(winfspAndZh.length, 2);
  assert.equal(winfspAndZh[0].localMountpoint, "Z:\\");
  assert.equal(winfspAndZh[0].protocol, "sshfs");
  assert.equal(winfspAndZh[0].remoteHost, "192.168.1.88");
  assert.equal(winfspAndZh[0].remotePrefix, "/Users/victel");
  assert.equal(winfspAndZh[1].localMountpoint, "W:\\");
  assert.equal(winfspAndZh[1].protocol, "smb");
  assert.equal(winfspAndZh[1].remoteHost, "192.168.1.88");
});

test("parseSshConfigAliases and parseSshTargetHint resolve Host aliases and Paseo SSH target descriptions", () => {
  const aliases = parseSshConfigAliases(`
# Global defaults must be skipped
Host *
  ServerAliveInterval 60

Host devbox build-alias
  HostName 192.168.1.50
  User alice
  Port 2222

Host gpu-node
  HostName=gpu.internal.example
  User=mlops
`);
  assert.equal(aliases.length, 3);
  assert.deepEqual(aliases[0], { alias: "devbox", hostName: "192.168.1.50", user: "alice", port: 2222 });
  assert.deepEqual(aliases[1], { alias: "build-alias", hostName: "192.168.1.50", user: "alice", port: 2222 });
  assert.deepEqual(aliases[2], { alias: "gpu-node", hostName: "gpu.internal.example", user: "mlops" });

  assert.deepEqual(parseSshTargetHint("ssh://alice@192.168.1.50:2222 (daemon port 6767)"), {
    host: "192.168.1.50",
    user: "alice",
    port: 2222,
  });
  assert.deepEqual(parseSshTargetHint("ssh://[2001:db8::10]:2200 (daemon port 6767)"), {
    host: "2001:db8::10",
    port: 2200,
  });
  assert.equal(parseSshTargetHint("http://127.0.0.1:6767"), null);
  assert.equal(parseSshTargetHint("ssh://-oProxyCommand=bad"), null);
});

test("inferMountRemotePrefixes and inferBestRemotePrefixForMount infer SMB home/subfolder shares, SSHFS-Win home subpaths, and preserve strict root-relative SSHFS", () => {
  // 1. SMB home share (`\\192.168.137.12\victel`) -> `/Users/victel` (exact!)
  const smbHomeMounts = parseWindowsSmbMappingsJson(
    JSON.stringify([
      { LocalPath: "Z:", RemotePath: "\\\\192.168.137.12\\victel", Status: "OK" },
    ]),
  );
  assert.equal(smbHomeMounts.length, 1);
  const homeCandidates = inferMountRemotePrefixes(smbHomeMounts[0], {
    remoteHomePath: "/Users/victel",
    workspaceRootPath: "/Users/victel/Downloads/File",
    remotePath: "/Users/victel/Downloads/File/README.md",
    sshUser: "victel",
    remoteFlavor: "posix",
  });
  assert.equal(homeCandidates[0]?.remotePrefix, "/Users/victel");
  assert.equal(homeCandidates[0]?.confidence, "exact");
  assert.equal(
    inferBestRemotePrefixForMount(smbHomeMounts[0], {
      remoteHomePath: "/Users/victel",
      workspaceRootPath: "/Users/victel/Downloads/File",
      remoteFlavor: "posix",
    }),
    "/Users/victel",
  );

  // 2. SMB subfolder share (`\\192.168.137.12\Downloads`) matching workspace ancestor -> `/Users/victel/Downloads`
  const smbDownloads = parseWindowsSmbMappingsJson(
    JSON.stringify([
      { LocalPath: "Y:", RemotePath: "\\\\192.168.137.12\\Downloads", Status: "OK" },
    ]),
  );
  assert.equal(
    inferBestRemotePrefixForMount(smbDownloads[0], {
      remoteHomePath: "/Users/victel",
      workspaceRootPath: "/Users/victel/Downloads/File",
      remoteFlavor: "posix",
    }),
    "/Users/victel/Downloads",
  );

  // 3. SSHFS-Win home-relative subpath (`\\sshfs\alice@host\projects`) -> `/home/alice/projects`
  const sshfsHomeSub = parseWindowsNetUseOutput(`
Status       Local     Remote                                Network
-------------------------------------------------------------------------------
OK           Q:        \\\\sshfs\\alice@dev.local\\projects  WinFsp.Np
`);
  assert.equal(sshfsHomeSub.length, 1);
  assert.equal(sshfsHomeSub[0].requiresExplicitMapping, true);
  assert.equal(sshfsHomeSub[0].mountRoot, "/projects");
  assert.equal(
    inferBestRemotePrefixForMount(sshfsHomeSub[0], {
      remoteHomePath: "/home/alice",
      remoteFlavor: "posix",
    }),
    "/home/alice/projects",
  );

  // 4. Root-relative SSHFS (`\\sshfs.r\alice@host\srv\projects`) MUST stay strictly `["/srv/projects"]`
  const sshfsRoot = parseWindowsNetUseOutput(`
Status       Local     Remote                                      Network
-------------------------------------------------------------------------------
OK           R:        \\\\sshfs.r\\alice@dev.local\\srv\\projects  WinFsp.Np
`);
  assert.equal(sshfsRoot.length, 1);
  assert.deepEqual(
    inferMountRemotePrefixes(sshfsRoot[0], {
      remoteHomePath: "/home/alice",
      workspaceRootPath: "/home/alice/other",
      remoteFlavor: "posix",
    }).map((c) => c.remotePrefix),
    ["/srv/projects"],
  );
});
