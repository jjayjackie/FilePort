import { execFile } from "node:child_process";
import { join } from "node:path";
import { promisify } from "node:util";
import {
  computeWindowsMountId,
  doesDiscoveredMountMatchIdentity,
  parseSshfsWinUnc,
  parseWindowsNetUseOutput,
  parseWindowsSmbMappingsJson,
} from "../../../shared/mount-parsers";
import type { DiscoveredMount } from "../../../shared/schemas";

export { parseSshfsWinUnc, parseWindowsNetUseOutput, parseWindowsSmbMappingsJson };

const execFileAsync = promisify(execFile);

export type WinMountExecRunner = (
  file: string,
  args: string[],
  options: { cwd: string; timeout: number; maxBuffer: number; windowsHide: boolean },
) => Promise<{ stdout: string }>;

const defaultWinExec: WinMountExecRunner = (file, args, options) => execFileAsync(file, args, options);

function findUncoveredNonSshfsDrives(netOut: string, coveredKeys: Pick<ReadonlySet<string>, "has">): boolean {
  for (const rawLine of netOut.split(/\r?\n/)) {
    const m = /(?:^|\s)([A-Za-z]:)\s+(\\\\[^\s]+)/.exec(rawLine);
    if (!m) continue;
    const driveKey = `${m[1].toLowerCase()}\\`;
    const remote = m[2];
    const isNonSshfs = !/^\\\\sshfs(?:\.[a-z0-9]+)?\\/i.test(remote);
    if (!coveredKeys.has(driveKey) && isNonSshfs) {
      return true;
    }
  }
  return false;
}

export async function discoverWindowsMounts(execRunner: WinMountExecRunner = defaultWinExec): Promise<DiscoveredMount[]> {
  const sysRoot = process.env.SystemRoot?.trim() || "C:\\Windows";
  const psExe = join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const netExe = join(sysRoot, "System32", "net.exe");

  // Fast path: run `net.exe use` and pure built-in `Get-PSDrive` in PARALLEL (zero CIM `SmbShare` module load!).
  const fastPsScript =
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;" +
    "$items = @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue | Where-Object { $_.DisplayRoot } | " +
    "Select-Object @{N='LocalPath';E={$_.Name + ':'}},@{N='RemotePath';E={$_.DisplayRoot}},@{N='Status';E={'OK'}}); " +
    "if ($items.Count -gt 0) { $items | ConvertTo-Json -Compress }";

  const [psOut, netOut] = await Promise.all([
    execRunner(psExe, ["-NoProfile", "-NonInteractive", "-Command", fastPsScript], {
      cwd: sysRoot,
      timeout: 5000,
      maxBuffer: 256 * 1024,
      windowsHide: true,
    })
      .then((res) => res.stdout)
      .catch(() => ""),
    execRunner(netExe, ["use"], {
      cwd: sysRoot,
      timeout: 3000,
      maxBuffer: 256 * 1024,
      windowsHide: true,
    })
      .then((res) => res.stdout)
      .catch(() => ""),
  ]);

  const discovered = new Map<string, DiscoveredMount>();
  for (const mount of parseWindowsSmbMappingsJson(psOut)) {
    if (mount.localMountpoint) discovered.set(mount.localMountpoint.toLowerCase(), mount);
  }
  for (const mount of parseWindowsNetUseOutput(netOut)) {
    if (!mount.localMountpoint) continue;
    const key = mount.localMountpoint.toLowerCase();
    if (!discovered.has(key)) {
      discovered.set(key, mount);
    }
  }

  // Fallback to slow CIM `Get-SmbMapping` ONLY when fast sources found zero mounts OR left a non-SSHFS drive uncovered!
  if (discovered.size === 0 || findUncoveredNonSshfsDrives(netOut, discovered)) {
    const smbScript =
      "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;" +
      "$items = @(Get-SmbMapping -ErrorAction SilentlyContinue | Select-Object LocalPath,RemotePath,Status); " +
      "if ($items.Count -gt 0) { $items | ConvertTo-Json -Compress }";
    const smbOut = await execRunner(psExe, ["-NoProfile", "-NonInteractive", "-Command", smbScript], {
      cwd: sysRoot,
      timeout: 5000,
      maxBuffer: 256 * 1024,
      windowsHide: true,
    })
      .then((res) => res.stdout)
      .catch(() => "");
    for (const mount of parseWindowsSmbMappingsJson(smbOut)) {
      if (!mount.localMountpoint) continue;
      const key = mount.localMountpoint.toLowerCase();
      if (!discovered.has(key)) {
        discovered.set(key, mount);
      }
    }
  }

  return [...discovered.values()];
}

/**
 * Lightweight targeted live verification for ONE Windows mapped drive or UNC share at launch time.
 * Runs ONE combined UTF-8 PowerShell query (`WNetGetConnectionW` via in-memory `Reflection.Emit` +
 * optional `mountvol.exe` + code-page-aware `net.exe use X:` fallback ONLY when WNet is inconclusive —
 * zero CIM `Get-SmbMapping`, zero `Add-Type`/`csc.exe`!).
 * Verifies BOTH `localTargetPath` (canonical UNC or drive path) AND optional `originalDrivePath`
 * against the verified live share and nested `mountvol.exe` volumes (#1, #18).
 */
export async function verifySingleWindowsMountLive(
  mount: DiscoveredMount,
  expectedMountId: string,
  execRunner: WinMountExecRunner = defaultWinExec,
  localTargetPath?: string,
  originalDrivePath?: string,
): Promise<{ live: boolean; reason: string | null }> {
  const mp = mount.localMountpoint?.trim() ?? "";
  if (!mp) {
    return { live: false, reason: "Windows mount is missing a local mountpoint" };
  }
  const sysRoot = process.env.SystemRoot?.trim() || "C:\\Windows";
  const normalizeWinSlash = (p: string) => p.replaceAll("/", "\\").replace(/\\+$/, "");
  const isWinWithin = (root: string, candidate: string) => {
    const r = normalizeWinSlash(root).toLowerCase();
    const c = normalizeWinSlash(candidate).toLowerCase();
    return Boolean(r && c && (c === r || c.startsWith(`${r}\\`)));
  };
  const winRelativeTail = (root: string, candidate: string): string | null => {
    const r = normalizeWinSlash(root);
    const c = normalizeWinSlash(candidate);
    if (!r || !c) return null;
    if (c.toLowerCase() === r.toLowerCase()) return "";
    if (c.toLowerCase().startsWith(`${r.toLowerCase()}\\`)) {
      return c.slice(r.length).toLowerCase();
    }
    return null;
  };
  const stripWinExtendedPrefix = (p: string) => {
    const trimmed = p.trim();
    if (/^\\\\\?\\UNC\\/i.test(trimmed)) return `\\\\${trimmed.slice(8)}`;
    if (trimmed.startsWith("\\\\?\\")) return trimmed.slice(4);
    return trimmed;
  };
  const checkNestedMountVolLines = (
    mvLines: readonly string[],
    baseRoot: string,
    pathsToCheck: readonly string[],
  ): { ok: boolean; reason: string | null } => {
    const normBase = normalizeWinSlash(stripWinExtendedPrefix(baseRoot));
    const baseLen = normBase.length;
    const baseIsUnc = normBase.startsWith("\\\\");
    for (const rawLine of mvLines) {
      const mt = stripWinExtendedPrefix(rawLine);
      const isDrive = /^[A-Za-z]:\\/.test(mt);
      const isUnc = /^\\\\[^\\]+\\[^\\]+/.test(mt);
      if ((baseIsUnc && isUnc) || (!baseIsUnc && isDrive)) {
        const mc = normalizeWinSlash(mt);
        if (mc.length > baseLen && pathsToCheck.some((p) => isWinWithin(mc, p))) {
          return { ok: false, reason: `Target path is shadowed by nested Windows volume mount (${mt})` };
        }
      }
    }
    return { ok: true, reason: null };
  };
  const psExe = join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const runStandaloneMountVol = async (
    baseRoot: string,
    pathsToCheck: readonly string[],
  ): Promise<{ ok: boolean; reason: string | null }> => {
    if (pathsToCheck.length === 0) return { ok: true, reason: null };
    const mvExe = join(sysRoot, "System32", "mountvol.exe");
    const mvOut = await execRunner(mvExe, [], {
      cwd: sysRoot,
      timeout: 2000,
      maxBuffer: 128 * 1024,
      windowsHide: true,
    })
      .then((res) => res.stdout)
      .catch(() => null);
    if (mvOut !== null) {
      return checkNestedMountVolLines(mvOut.split(/\r?\n/), baseRoot, pathsToCheck);
    }
    // Non-admin fallback when `mountvol.exe` returns Access Denied: query targeted unprivileged `GetVolumePathNameW`.
    const cleanCheckPaths = pathsToCheck
      .map((p) => p.replaceAll("/", "\\").trim())
      .filter((p) => p.length > 0);
    if (cleanCheckPaths.length === 0) return { ok: true, reason: null };
    const b64Paths = Buffer.from(JSON.stringify(cleanCheckPaths), "utf8").toString("base64");
    const gvpPs =
      "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;" +
      "$ok=$false;$vols=@();" +
      "try{" +
      "$da=[Runtime.InteropServices.DllImportAttribute];" +
      "$tb=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly([Reflection.AssemblyName]'FpGvp',[Reflection.Emit.AssemblyBuilderAccess]::Run).DefineDynamicModule('M').DefineType('FpK32',0x100181);" +
      "$fn=$tb.DefineMethod('GetVolumePathNameW',0x2016,[bool],[type[]]@([string],[Text.StringBuilder],[uint32]));" +
      "$fn.SetImplementationFlags(128);" +
      "$fn.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($da.GetConstructor([type[]]@([string])),[object[]]@('kernel32'),[Reflection.FieldInfo[]]@($da.GetField('CharSet')),[object[]]@([Runtime.InteropServices.CharSet]3)));" +
      "$kt=$tb.CreateType();" +
      `$cps=@([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Paths}'))|ConvertFrom-Json);` +
      "$allOk=($cps.Count -gt 0);" +
      "foreach($cp in $cps){$vsb=[Text.StringBuilder]::new(1024);if($cp -and $kt::GetVolumePathNameW(([string]$cp).Replace('/','\\'),$vsb,1024)){$vp=$vsb.ToString().Trim();if($vp){$vols+=$vp}else{$allOk=$false}}else{$allOk=$false}};" +
      "$ok=$allOk" +
      "}catch{$ok=$false};" +
      "@{Ok=$ok;Volumes=$vols} | ConvertTo-Json -Compress";
    const gvpOut = await execRunner(psExe, ["-NoProfile", "-NonInteractive", "-Command", gvpPs], {
      cwd: sysRoot,
      timeout: 3000,
      maxBuffer: 64 * 1024,
      windowsHide: true,
    })
      .then((res) => res.stdout)
      .catch(() => "");
    let parsedOk = false;
    let volumes: string[] = [];
    const trimmed = gvpOut.trim();
    if (trimmed.startsWith("{")) {
      try {
        const obj = JSON.parse(trimmed) as { Ok?: unknown; Volumes?: unknown };
        if (obj && obj.Ok === true) {
          parsedOk = true;
          if (Array.isArray(obj.Volumes)) {
            volumes = obj.Volumes.filter((v): v is string => typeof v === "string" && v.trim().length > 0);
          } else if (typeof obj.Volumes === "string" && obj.Volumes.trim()) {
            volumes = [obj.Volumes];
          }
        }
      } catch {
        parsedOk = false;
      }
    }
    if (!parsedOk || volumes.length === 0) {
      return { ok: false, reason: "Windows mountvol.exe topology check failed before launch" };
    }
    const normBase = normalizeWinSlash(stripWinExtendedPrefix(baseRoot));
    if (normBase.startsWith("\\\\")) {
      for (const vol of volumes) {
        const cleanVol = normalizeWinSlash(stripWinExtendedPrefix(vol));
        if (!isWinWithin(normBase, cleanVol)) {
          return { ok: false, reason: `Windows UNC volume root (${vol}) does not match expected share` };
        }
      }
    }
    return checkNestedMountVolLines(volumes, baseRoot, pathsToCheck);
  };

  const verifyWindowsUncTargetUnprivileged = async (
    baseRoot: string,
    targetPaths: string[],
  ): Promise<{ ok: boolean; reason: string | null }> => {
    const normBase = normalizeWinSlash(stripWinExtendedPrefix(baseRoot));
    const normTargets: string[] = [];
    for (const rawTarget of targetPaths) {
      const nt = normalizeWinSlash(stripWinExtendedPrefix(rawTarget));
      if (!nt) continue;
      if (!normTargets.some((existing) => existing.toLowerCase() === nt.toLowerCase())) {
        normTargets.push(nt);
      }
    }
    if (!normBase.startsWith("\\\\") || normTargets.length === 0) {
      return { ok: false, reason: "Invalid Windows UNC share path" };
    }
    for (const nt of normTargets) {
      if (!isWinWithin(normBase, nt)) {
        return { ok: false, reason: "Target path escaped expected Windows UNC share" };
      }
    }
    const b64Req = Buffer.from(JSON.stringify({ base: normBase, targets: normTargets }), "utf8").toString("base64");
    // Unprivileged direct UNC check (NO mountvol.exe — mountvol only lists local drive-letter volumes and
    // always fails with Access Denied for standard Windows 11 users!).
    // Verifies ALL distinct components of both lexical and canonical paths in ONE invocation:
    // 1. Live share root via `GetVolumePathNameW(tp)` for every target path.
    // 2. Authoritative handle-level boundary checks walking from each target up to `baseRoot` via
    //    open-file-safe `CreateFileW(0x00100080, 7, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)`
    //    + `GetFileInformationByHandle` (catching traversed reparse aliases / NTFS mounted folders via
    //    `FILE_ATTRIBUTE_REPARSE_POINT` AND cross-volume boundaries via `dwVolumeSerialNumber`!).
    const uncPs =
      "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;" +
      "$ok=$false;$vols=@();$reparse=$false;$crossVol=$false;" +
      "try{" +
      "$da=[Runtime.InteropServices.DllImportAttribute];" +
      "$ca=$da.GetConstructor([type[]]@([string]));" +
      "$fi=[Reflection.FieldInfo[]]@($da.GetField('CharSet'),$da.GetField('SetLastError'));" +
      "$tb=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly([Reflection.AssemblyName]'FpUnc',[Reflection.AssemblyBuilderAccess]::Run).DefineDynamicModule('M').DefineType('FpU32',0x100181);" +
      "$sp=@(" +
      "@('GetVolumePathNameW',[bool],@([string],[Text.StringBuilder],[uint32]))," +
      "@('CreateFileW',[IntPtr],@([string],[uint32],[uint32],[IntPtr],[uint32],[uint32],[IntPtr]))," +
      "@('GetFileInformationByHandle',[bool],@([IntPtr],[byte[]]))," +
      "@('CloseHandle',[bool],@([IntPtr]))" +
      ");" +
      "foreach($x in $sp){$m=$tb.DefineMethod($x[0],0x2016,$x[1],[type[]]$x[2]);$m.SetImplementationFlags(128);$m.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ca,[object[]]@('kernel32'),$fi,[object[]]@([Runtime.InteropServices.CharSet]3,$true)))};" +
      "$kt=$tb.CreateType();" +
      `$req=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Req}'))|ConvertFrom-Json;` +
      "$br=([string]$req.base).Replace('/','\\').TrimEnd('\\');" +
      "$tlist=@($req.targets|ForEach-Object{([string]$_).Replace('/','\\').TrimEnd('\\')}|Where-Object{$_});" +
      "function FpExU([string]$p){if($p.StartsWith('\\\\?\\')){$p}elseif($p.StartsWith('\\\\')){'\\\\?\\UNC\\'+$p.Substring(2)}else{'\\\\?\\'+$p}};" +
      "function FpInfoU([string]$p){$h=$kt::CreateFileW((FpExU $p),0x00100080,7,[IntPtr]::Zero,3,0x02200000,[IntPtr]::Zero);if($h -eq [IntPtr]::Zero -or $h -eq [IntPtr](-1)){return $null};try{$q=[byte[]]::new(52);if(-not $kt::GetFileInformationByHandle($h,$q)){return $null};@([BitConverter]::ToUInt32($q,0),[BitConverter]::ToUInt32($q,28))}finally{[void]$kt::CloseHandle($h)}};" +
      "$ri=FpInfoU $br;" +
      "if($ri -and $tlist.Count -gt 0){" +
      "if(($ri[0] -band 1024) -ne 0){$reparse=$true};" +
      "$rVol=$ri[1];$walkOk=$true;" +
      "$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);" +
      "foreach($tp in $tlist){" +
      "$vsb=[Text.StringBuilder]::new(1024);" +
      "if(-not $kt::GetVolumePathNameW($tp,$vsb,1024)){$walkOk=$false;break};" +
      "$vp=$vsb.ToString().Trim();" +
      "if(-not $vp){$walkOk=$false;break};" +
      "$vols+=$vp;" +
      "$cur=$tp;" +
      "while($cur.Length -gt $br.Length){" +
      "if($seen.Add($cur)){" +
      "$ci=FpInfoU $cur;if(-not $ci){$walkOk=$false;break};" +
      "if(($ci[0] -band 1024) -ne 0){$reparse=$true};" +
      "if($rVol -ne 0 -and $ci[1] -ne 0 -and $ci[1] -ne $rVol){$crossVol=$true}" +
      "};" +
      "$sl=$cur.LastIndexOf('\\');if($sl -le $br.Length){break};$cur=$cur.Substring(0,$sl)" +
      "};" +
      "if(-not $walkOk){break}" +
      "};" +
      "$ok=$walkOk" +
      "}" +
      "}catch{$ok=$false};" +
      "@{Ok=$ok;Volumes=$vols;Reparse=$reparse;CrossVolume=$crossVol} | ConvertTo-Json -Compress";
    const uncOut = await execRunner(psExe, ["-NoProfile", "-NonInteractive", "-Command", uncPs], {
      cwd: sysRoot,
      timeout: 3000,
      maxBuffer: 64 * 1024,
      windowsHide: true,
    })
      .then((res) => res.stdout)
      .catch(() => "");
    let parsedOk = false;
    let volumes: string[] = [];
    let reparse = false;
    let crossVol = false;
    const trimmed = uncOut.trim();
    if (trimmed.startsWith("{")) {
      try {
        const obj = JSON.parse(trimmed) as {
          Ok?: unknown;
          Volumes?: unknown;
          Reparse?: unknown;
          CrossVolume?: unknown;
        };
        if (obj && obj.Ok === true) {
          parsedOk = true;
          reparse = obj.Reparse === true;
          crossVol = obj.CrossVolume === true;
          if (Array.isArray(obj.Volumes)) {
            volumes = obj.Volumes.filter((v): v is string => typeof v === "string" && v.trim().length > 0);
          } else if (typeof obj.Volumes === "string" && obj.Volumes.trim()) {
            volumes = [obj.Volumes];
          }
        }
      } catch {
        parsedOk = false;
      }
    }
    if (!parsedOk || volumes.length < normTargets.length) {
      return { ok: false, reason: "Windows UNC volume topology check failed before launch" };
    }
    if (reparse) {
      return { ok: false, reason: "Target path crosses a reparse point or mounted folder on Windows UNC share" };
    }
    if (crossVol) {
      return { ok: false, reason: "Target path crosses a different volume boundary inside Windows UNC share" };
    }
    for (const vol of volumes) {
      const cleanVol = normalizeWinSlash(stripWinExtendedPrefix(vol));
      if (!isWinWithin(normBase, cleanVol)) {
        return { ok: false, reason: `Windows UNC volume root (${vol}) does not match expected share` };
      }
    }
    return checkNestedMountVolLines(volumes, baseRoot, normTargets);
  };

  const driveMatch = /^([a-zA-Z]):(?:\\|$)/.exec(mp);
  if (!driveMatch) {
    // Direct UNC share path (e.g. \\host\share)
    if (mp.startsWith("\\\\")) {
      const info = parseSshfsWinUnc(mp);
      const synthetic: DiscoveredMount = {
        ...mount,
        windowsUncSource: mp,
        mountId: computeWindowsMountId(mp, mp, info),
        remoteHost: info.remoteHost,
        remoteUser: info.remoteUser,
        remotePort: info.remotePort,
      };
      if (doesDiscoveredMountMatchIdentity(synthetic, expectedMountId, mp)) {
        const uncTargets: string[] = [];
        for (const cand of [originalDrivePath, localTargetPath]) {
          if (!cand || !cand.trim()) continue;
          if (!isWinWithin(mp, cand)) {
            return { live: false, reason: "Target path escaped expected Windows UNC share" };
          }
          if (!uncTargets.some((existing) => existing.toLowerCase() === cand.toLowerCase())) {
            uncTargets.push(cand);
          }
        }
        if (uncTargets.length > 0) {
          const uncCheck = await verifyWindowsUncTargetUnprivileged(mp, uncTargets);
          return uncCheck.ok ? { live: true, reason: null } : { live: false, reason: uncCheck.reason };
        }
        return { live: true, reason: null };
      }
    }
    return { live: false, reason: "Windows UNC mount identity no longer matches expected share" };
  }

  const driveLetter = driveMatch[1].toUpperCase();
  const driveColon = `${driveLetter}:`;
  const driveRoot = `${driveColon}\\`;
  const needsMountVol = Boolean(localTargetPath || originalDrivePath);

  const b64CheckPaths = needsMountVol
    ? Buffer.from(
        JSON.stringify([originalDrivePath, localTargetPath].filter((p): p is string => Boolean(p && p.trim()))),
        "utf8",
      ).toString("base64")
    : "";

  // Single combined UTF-8 PowerShell call:
  // 1. In-memory Reflection.Emit `WNetGetConnectionW` (lossless UTF-16->UTF-8 UNC + definitive connected/1201 status).
  // 2. ONLY if WNet is inconclusive (`$c -ne 0 -and $c -ne 1201`): falls back to `Get-PSDrive` + code-page-aware `net.exe use X:`
  //    (PowerShell automatically decodes OEM console output into UTF-16 before emitting UTF-8 JSON!).
  // 3. When target paths are supplied, runs `mountvol.exe` inside the same invocation; if `mountvol.exe` is denied
  //    for a standard non-admin Windows user, falls back to unprivileged `GetVolumePathNameW` (1 process, zero CIM!).
  const utf8UncPs =
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;" +
    "$sr=if($env:SystemRoot){$env:SystemRoot}else{'C:\\Windows'};" +
    "$r=$null;$c=-1;$nu=$null;$nt=$null;" +
    "try{" +
    "$da=[Runtime.InteropServices.DllImportAttribute];" +
    "$tb=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly([Reflection.AssemblyName]'FpWNet',[Reflection.Emit.AssemblyBuilderAccess]::Run).DefineDynamicModule('M').DefineType('FpMpr',0x100181);" +
    "$m=$tb.DefineMethod('WNetGetConnectionW',0x2016,[uint32],[type[]]@([string],[Text.StringBuilder],[uint32].MakeByRefType()));" +
    "$m.SetImplementationFlags(128);" +
    "$m.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($da.GetConstructor([type[]]@([string])),[object[]]@('mpr'),[Reflection.FieldInfo[]]@($da.GetField('CharSet')),[object[]]@([Runtime.InteropServices.CharSet]3)));" +
    "$mvFn=$tb.DefineMethod('GetVolumePathNameW',0x2016,[bool],[type[]]@([string],[Text.StringBuilder],[uint32]));" +
    "$mvFn.SetImplementationFlags(128);" +
    "$mvFn.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($da.GetConstructor([type[]]@([string])),[object[]]@('kernel32'),[Reflection.FieldInfo[]]@($da.GetField('CharSet')),[object[]]@([Runtime.InteropServices.CharSet]3)));" +
    "$nt=$tb.CreateType();" +
    "$sb=[Text.StringBuilder]::new(1024);[uint32]$ln=1024;" +
    `$c=$nt::WNetGetConnectionW('${driveColon}',$sb,[ref]$ln);` +
    `if($c -eq 234 -and $ln -gt 0 -and $ln -lt 32768){$sb=[Text.StringBuilder]::new([int]$ln);$c=$nt::WNetGetConnectionW('${driveColon}',$sb,[ref]$ln)};` +
    "if($c -eq 0 -and $sb.Length -gt 0){$r=$sb.ToString()}" +
    "}catch{};" +
    "if($c -ne 0 -and $c -ne 1201){" +
    `try{$global:LASTEXITCODE=0;$nuLines=& "$sr\\System32\\net.exe" use '${driveColon}' 2>$null;if($nuLines){$nu=(@($nuLines) -join "\`n")}}catch{};` +
    `if(-not $r){$d=Get-PSDrive -Name '${driveLetter}' -PSProvider FileSystem -ErrorAction SilentlyContinue;if($d -and $d.DisplayRoot){$r=[string]$d.DisplayRoot}}` +
    "};" +
    (needsMountVol
      ? `$mvOk=$false;$mvLines=@();try{$global:LASTEXITCODE=0;$rawMv=& "$sr\\System32\\mountvol.exe" 2>$null;if($? -and $LASTEXITCODE -eq 0){$mvOk=$true;$mvLines=@($rawMv|ForEach-Object{[string]$_}|Where-Object{$_.Trim() -match '^[A-Za-z]:\\\\'})}}catch{};if(-not $mvOk -and $nt){try{$cps=@([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64CheckPaths}'))|ConvertFrom-Json);$gvpOk=($cps.Count -gt 0);foreach($cp in $cps){$vsb=[Text.StringBuilder]::new(1024);if($cp -and $nt::GetVolumePathNameW(([string]$cp).Replace('/','\\'),$vsb,1024)){$vp=$vsb.ToString().Trim();if($vp -match '^[A-Za-z]:\\\\' -or $vp -match '^\\\\\\\\'){$mvLines+=$vp}else{$gvpOk=$false}}else{$gvpOk=$false}};$mvOk=$gvpOk}catch{$mvOk=$false}};`
      : "$mvOk=$true;$mvLines=@();") +
    `@{LocalPath='${driveColon}';RemotePath=$r;WNetCode=$c;NetUse=$nu;MountVolOk=$mvOk;MountVol=$mvLines} | ConvertTo-Json -Compress`;

  const psOut = await execRunner(psExe, ["-NoProfile", "-NonInteractive", "-Command", utf8UncPs], {
    cwd: sysRoot,
    timeout: 3000,
    maxBuffer: 128 * 1024,
    windowsHide: true,
  })
    .then((res) => res.stdout)
    .catch(() => "");

  const parseNetUseStatusAndRemote = (rawNet: string): { disconnected: boolean; netRemote: string | null } => {
    const STATUS_KEY_RE = /^(?:Status|状态|狀態|État|Estado|Stato|ステータス|상태|Статус|Stan|Durum|Stav)$/i;
    const REMOTE_KEY_RE = /^(?:Remote name|远程名|遠端名稱|Nom distant|Nombre remoto|Nome remoto|リモート名|원격 이름|Удаленное имя)$/i;
    const OFFLINE_STATUS_RE =
      /^(?:(?:Disconnected|Unavailable|Reconnecting|Network error|Déconnecté|Desconectado|Disconnesso|Getrennt)(?:$|[\s(（,，.])|(?:已断开|已斷開|已中斷連線|不可用|重新连接|重新連線|切断|연결\s*끊김|Отключен)(?:$|[\s(（,，.]))/i;
    let netRemote: string | null = null;
    let disconnected = false;
    for (const rawLine of rawNet.split(/\r?\n/)) {
      const ln = rawLine.trim();
      if (!ln) continue;
      const kv = /^([^\r\n\\]+?)\s{2,}(.+)$/.exec(ln);
      if (kv) {
        const key = kv[1].trim();
        const val = kv[2].trim();
        if (STATUS_KEY_RE.test(key)) {
          if (OFFLINE_STATUS_RE.test(val)) {
            disconnected = true;
          }
          continue;
        }
        if (REMOTE_KEY_RE.test(key) && val.startsWith("\\\\")) {
          if (!netRemote) netRemote = val;
          continue;
        }
      }
      if (!netRemote) {
        const uncMatch = /(\\\\[^\r\n]+)/.exec(ln);
        if (uncMatch) netRemote = uncMatch[1].trim();
      }
    }
    return { disconnected, netRemote };
  };

  let psParsed = false;
  let psRemote: string | null = null;
  let psWnetCode: number | null = null;
  let psNetUseText: string | null = null;
  let psMountVolOk: boolean | null = null;
  let psMountVolLines: string[] | null = null;
  const trimmedPs = psOut.trim();
  if (trimmedPs.startsWith("{")) {
    try {
      const obj = JSON.parse(trimmedPs) as {
        RemotePath?: unknown;
        WNetCode?: unknown;
        Status?: unknown;
        NetUse?: unknown;
        MountVolOk?: unknown;
        MountVol?: unknown;
      };
      if (obj && typeof obj === "object" && ("RemotePath" in obj || "WNetCode" in obj)) {
        psParsed = true;
        psRemote = typeof obj.RemotePath === "string" && obj.RemotePath.trim() ? obj.RemotePath.trim() : null;
        psWnetCode = typeof obj.WNetCode === "number" ? obj.WNetCode : null;
        psNetUseText = typeof obj.NetUse === "string" ? obj.NetUse : null;
        if (typeof obj.MountVolOk === "boolean") {
          psMountVolOk = obj.MountVolOk;
        }
        if (Array.isArray(obj.MountVol)) {
          psMountVolLines = obj.MountVol.filter((x): x is string => typeof x === "string");
        } else if (typeof obj.MountVol === "string" && obj.MountVol.trim()) {
          psMountVolLines = [obj.MountVol];
        }
        if (
          typeof obj.Status === "string" &&
          /^(?:disconnected|unavailable|reconnecting)$/i.test(obj.Status.trim())
        ) {
          return { live: false, reason: `Windows mapped drive ${driveColon} is disconnected or unavailable` };
        }
      }
    } catch {
      psParsed = false;
    }
  }

  if (psWnetCode === 1201) {
    return { live: false, reason: `Windows mapped drive ${driveColon} is disconnected or unavailable` };
  }

  // Only consult standalone `net.exe use X:` if PowerShell returned no JSON OR WNet was inconclusive and NetUse wasn't returned.
  let netRemote: string | null = null;
  let netDisconnected = false;
  if (psNetUseText !== null) {
    const parsedNet = parseNetUseStatusAndRemote(psNetUseText);
    netDisconnected = parsedNet.disconnected;
    netRemote = parsedNet.netRemote;
  } else if (!psParsed || (psWnetCode !== 0 && psWnetCode !== 1201)) {
    const netExe = join(sysRoot, "System32", "net.exe");
    const netOut = await execRunner(netExe, ["use", driveColon], {
      cwd: sysRoot,
      timeout: 2000,
      maxBuffer: 64 * 1024,
      windowsHide: true,
    })
      .then((res) => res.stdout)
      .catch(() => "");
    const parsedNet = parseNetUseStatusAndRemote(netOut);
    netDisconnected = parsedNet.disconnected;
    netRemote = parsedNet.netRemote;
  }

  if (netDisconnected) {
    return { live: false, reason: `Windows mapped drive ${driveColon} is disconnected or unavailable` };
  }

  // Prefer the lossless UTF-8 PowerShell (`WNetGetConnectionW` / `Get-PSDrive`) UNC identity whenever available.
  // Fall back to `net use` UNC ONLY when PowerShell didn't supply RemotePath and both expected & observed paths are clean ASCII.
  const hasNonAscii = (s: string): boolean => Array.from(s).some((ch) => ch.charCodeAt(0) > 0x7f);
  const hasNonAsciiExpected =
    hasNonAscii(mount.windowsUncSource ?? "") ||
    hasNonAscii(mount.remotePrefix ?? "") ||
    hasNonAscii(mount.remoteHost ?? "");
  const liveRemote =
    psRemote ??
    (psNetUseText !== null && netRemote && !/[?\ufffd]/.test(netRemote)
      ? netRemote
      : !psParsed && netRemote && !hasNonAsciiExpected && !/[?\ufffd]/.test(netRemote) && !hasNonAscii(netRemote)
        ? netRemote
        : null);

  if (!liveRemote) {
    return { live: false, reason: `Windows mapped drive ${driveColon} is offline or disconnected` };
  }

  const info = parseSshfsWinUnc(liveRemote);
  const liveMount: DiscoveredMount = {
    ...mount,
    localMountpoint: driveRoot,
    windowsUncSource: liveRemote,
    mountId: computeWindowsMountId(driveRoot, liveRemote, info),
    remoteHost: info.remoteHost,
    remoteUser: info.remoteUser,
    remotePort: info.remotePort,
    remotePrefix: info.remotePrefix,
    mountRoot: info.homeSubpath ?? null,
  };
  if (!doesDiscoveredMountMatchIdentity(liveMount, expectedMountId, liveRemote)) {
    return { live: false, reason: `Windows drive ${driveColon} now maps to a different share (${liveRemote})` };
  }

  // Verify target path(s) against BOTH the drive root (`Z:\`) AND the live UNC share (`\\host\share`),
  // supporting Windows `realpath` returning the canonical UNC target of a mapped drive (#1)!
  const drivePathsForMountVol: string[] = [];
  if (originalDrivePath) {
    const driveTail = winRelativeTail(driveRoot, originalDrivePath);
    if (driveTail === null) {
      return { live: false, reason: "Original drive path escaped expected Windows mountpoint" };
    }
    drivePathsForMountVol.push(originalDrivePath);
    if (localTargetPath) {
      const targetDriveTail = winRelativeTail(driveRoot, localTargetPath);
      const targetUncTail = winRelativeTail(liveRemote, localTargetPath);
      const targetMatchesSameRelative =
        (targetDriveTail !== null && targetDriveTail === driveTail) ||
        (targetUncTail !== null && targetUncTail === driveTail);
      if (!targetMatchesSameRelative) {
        return { live: false, reason: "Canonical target path does not match original drive path on verified Windows share" };
      }
      if (targetDriveTail !== null) {
        drivePathsForMountVol.push(localTargetPath);
      }
    }
  } else if (localTargetPath) {
    const targetDriveTail = winRelativeTail(driveRoot, localTargetPath);
    const targetUncTail = winRelativeTail(liveRemote, localTargetPath);
    if (targetDriveTail !== null) {
      drivePathsForMountVol.push(localTargetPath);
    } else if (targetUncTail !== null) {
      drivePathsForMountVol.push(targetUncTail ? `${driveColon}${targetUncTail}` : driveRoot);
    } else {
      return { live: false, reason: "Target path escaped expected Windows mountpoint and live share" };
    }
  }

  if (needsMountVol && drivePathsForMountVol.length > 0) {
    if (psMountVolOk !== null) {
      if (!psMountVolOk) {
        return { live: false, reason: "Windows mountvol.exe topology check failed before launch" };
      }
      const mvCheck = checkNestedMountVolLines(psMountVolLines ?? [], driveRoot, drivePathsForMountVol);
      if (!mvCheck.ok) {
        return { live: false, reason: mvCheck.reason };
      }
      if (localTargetPath && localTargetPath.replaceAll("/", "\\").startsWith("\\\\")) {
        const uncMvCheck = checkNestedMountVolLines(psMountVolLines ?? [], liveRemote, [localTargetPath]);
        if (!uncMvCheck.ok) {
          return { live: false, reason: uncMvCheck.reason };
        }
      }
    } else {
      const mvCheck = await runStandaloneMountVol(driveRoot, drivePathsForMountVol);
      if (!mvCheck.ok) {
        return { live: false, reason: mvCheck.reason };
      }
    }
  }

  return { live: true, reason: null };
}
