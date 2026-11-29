import assert from "node:assert/strict";
import test from "node:test";
import { parseDarwinMountOutput } from "../../server/desktop/mounts/darwin";
import { parseGioMountList, parseLinuxMountInfo, unescapeMountInfoField } from "../../server/desktop/mounts/linux";
import { parseSshfsWinUnc, parseWindowsNetUseOutput, parseWindowsSmbMappingsJson } from "../../server/desktop/mounts/win32";

test("Linux /proc/self/mountinfo parser handles escaped spaces, IPv6 SSHFS, SMB credential stripping, and loopback", () => {
  assert.equal(unescapeMountInfoField("/mnt/my\\040build\\040box"), "/mnt/my build box");

  const sample = [
    "24 1 0:22 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
    "112 24 0:45 / /mnt/my\\040build\\040box rw,nosuid shared:55 - fuse.sshfs alice@build.example.com:/srv/projects rw,user_id=1000,password=SECRET_DO_NOT_LEAK",
    "113 24 0:46 / /mnt/ipv6-dev rw shared:56 - fuse.sshfs dev@[2001:db8::42]:/var/work rw",
    "114 24 0:47 / /mnt/loopback-ssh rw shared:57 - fuse.sshfs alice@127.0.0.1:/srv/app rw",
    "115 24 0:48 / /mnt/team-smb rw shared:58 - cifs //nas.local/projects rw,username=bob,password=TOPSECRET",
    "116 24 0:49 / /mnt/nfs-share rw shared:59 - nfs4 storage.local:/exports/code rw",
  ].join("\n");

  const mounts = parseLinuxMountInfo(sample);
  assert.equal(mounts.length, 5);

  const sshfs = mounts.find((m) => m.localMountpoint === "/mnt/my build box");
  assert.ok(sshfs);
  assert.equal(sshfs.protocol, "sshfs");
  assert.equal(sshfs.remoteHost, "build.example.com");
  assert.equal(sshfs.remoteUser, "alice");
  assert.equal(sshfs.remotePrefix, "/srv/projects");
  assert.equal(sshfs.requiresExplicitMapping, false);
  assert.equal(JSON.stringify(mounts).includes("SECRET_DO_NOT_LEAK"), false);
  assert.equal(JSON.stringify(mounts).includes("TOPSECRET"), false);

  const ipv6 = mounts.find((m) => m.localMountpoint === "/mnt/ipv6-dev");
  assert.equal(ipv6?.remoteHost, "2001:db8::42");
  assert.equal(ipv6?.remoteUser, "dev");

  const loopback = mounts.find((m) => m.localMountpoint === "/mnt/loopback-ssh");
  assert.equal(loopback?.requiresExplicitMapping, true);

  const smb = mounts.find((m) => m.localMountpoint === "/mnt/team-smb");
  assert.equal(smb?.protocol, "smb");
  assert.equal(smb?.requiresExplicitMapping, true);
});

test("Linux GIO parser handles GVFS sftp:// mounts with and without local FUSE paths", () => {
  const sample = `
Mount(0): sftp on prod.internal -> sftp://deploy@prod.internal:2222/opt/app
  Type=GDaemonMount
  default_location=sftp://deploy@prod.internal:2222/opt/app
  local_path=/run/user/1000/gvfs/sftp:host=prod.internal,port=2222,user=deploy/opt/app
Mount(1): sftp URI only -> sftp://staging.internal/srv
  default_location=sftp://staging.internal/srv
`;
  const mounts = parseGioMountList(sample);
  assert.equal(mounts.length, 2);
  assert.equal(mounts[0].protocol, "sftp");
  assert.equal(mounts[0].remoteHost, "prod.internal");
  assert.equal(mounts[0].remotePort, 2222);
  assert.equal(mounts[0].supportsPosixCwd, true);
  assert.equal(mounts[1].supportsPosixCwd, false);
});

test("macOS /sbin/mount parser recognizes macFUSE SSHFS, strips SMB passwords, and flags Fuse-T loopback", () => {
  const sample = [
    "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)",
    "alice@build.example.com:/srv/projects on /Volumes/build-projects (macfuse, nodev, nosuid, synchronous)",
    "localhost:/fuse-t-export on /Volumes/my-ssh-box (nfs, nodev, nosuid, mounted by alice)",
    "//alice:SuperSecretPass@nas.local/CodeShare on /Volumes/CodeShare (smbfs, nodev, nosuid, mounted by alice)",
  ].join("\n");

  const mounts = parseDarwinMountOutput(sample);
  assert.equal(mounts.length, 3);
  assert.equal(JSON.stringify(mounts).includes("SuperSecretPass"), false);

  const macfuse = mounts.find((m) => m.localMountpoint === "/Volumes/build-projects");
  assert.equal(macfuse?.protocol, "sshfs");
  assert.equal(macfuse?.remoteHost, "build.example.com");
  assert.equal(macfuse?.remotePrefix, "/srv/projects");
  assert.equal(macfuse?.requiresExplicitMapping, false);

  const fuseT = mounts.find((m) => m.localMountpoint === "/Volumes/my-ssh-box");
  assert.equal(fuseT?.protocol, "fuse-t");
  assert.equal(fuseT?.requiresExplicitMapping, true);

  const smb = mounts.find((m) => m.localMountpoint === "/Volumes/CodeShare");
  assert.equal(smb?.protocol, "smb");
  assert.equal(smb?.remoteUser, "alice");
  assert.equal(smb?.requiresExplicitMapping, true);
});

test("Windows SMB and SSHFS-Win parsers preserve UNC boundaries and parse host/user/port", () => {
  const parsed = parseSshfsWinUnc("\\\\sshfs\\alice@build.example.com!2222\\srv\\projects");
  assert.equal(parsed.protocol, "sshfs");
  assert.equal(parsed.remoteUser, "alice");
  assert.equal(parsed.remoteHost, "build.example.com");
  assert.equal(parsed.remotePort, 2222);
  assert.equal(parsed.remotePrefix, "/srv/projects");
  assert.equal(parsed.requiresExplicitMapping, false);

  const jsonMounts = parseWindowsSmbMappingsJson(
    JSON.stringify([
      { LocalPath: "Z:", RemotePath: "\\\\sshfs\\alice@build.example.com!2222\\srv\\projects", Status: "OK" },
      { LocalPath: "Y:", RemotePath: "\\\\nas.local\\workspace", Status: "OK" },
      { LocalPath: "X:", RemotePath: "\\\\old.local\\dead", Status: "Unavailable" },
    ]),
  );
  assert.equal(jsonMounts.length, 2);
  assert.equal(jsonMounts[0].localMountpoint, "Z:\\");
  assert.equal(jsonMounts[0].protocol, "sshfs");
  assert.equal(jsonMounts[1].protocol, "smb");
  assert.equal(jsonMounts[1].requiresExplicitMapping, true);

  const netUse = parseWindowsNetUseOutput(`
Status       Local     Remote                    Network
-------------------------------------------------------------------------------
OK           S:        \\\\sshfs.r\\bob@dev.internal\\home\\bob  WinFsp.Np
Disconnected T:        \\\\offline\\share          Microsoft Windows Network
`);
  assert.equal(netUse.length, 1);
  assert.equal(netUse[0].localMountpoint, "S:\\");
  assert.equal(netUse[0].remoteHost, "dev.internal");
  assert.equal(netUse[0].remoteUser, "bob");
});
