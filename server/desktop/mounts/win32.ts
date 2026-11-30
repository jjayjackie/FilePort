import { execFile } from "node:child_process";
import { join } from "node:path";
import { promisify } from "node:util";
import {
  parseSshfsWinUnc,
  parseWindowsNetUseOutput,
  parseWindowsSmbMappingsJson,
} from "../../../shared/mount-parsers";
import type { DiscoveredMount } from "../../../shared/schemas";

export { parseSshfsWinUnc, parseWindowsNetUseOutput, parseWindowsSmbMappingsJson };

const execFileAsync = promisify(execFile);

export async function discoverWindowsMounts(): Promise<DiscoveredMount[]> {
  const sysRoot = process.env.SystemRoot?.trim() || "C:\\Windows";
  const psExe = join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const netExe = join(sysRoot, "System32", "net.exe");

  const psScript =
    "$items = @(); " +
    "try { $items += @(Get-SmbMapping | Select-Object LocalPath,RemotePath,Status) } catch {}; " +
    "try { $items += @(Get-PSDrive -PSProvider FileSystem | Where-Object { $_.DisplayRoot } | Select-Object @{N='LocalPath';E={$_.Name + ':'}},@{N='RemotePath';E={$_.DisplayRoot}},@{N='Status';E={'OK'}}) } catch {}; " +
    "if ($items.Count -gt 0) { $items | ConvertTo-Json -Compress }";
  const psOut = await execFileAsync(psExe, ["-NoProfile", "-NonInteractive", "-Command", psScript], {
    cwd: sysRoot,
    timeout: 2500,
    maxBuffer: 256 * 1024,
    windowsHide: true,
  })
    .then((res) => res.stdout)
    .catch(() => "");

  const discovered = new Map<string, DiscoveredMount>();
  for (const mount of parseWindowsSmbMappingsJson(psOut)) {
    if (mount.localMountpoint) discovered.set(mount.localMountpoint.toLowerCase(), mount);
  }

  const netOut = await execFileAsync(netExe, ["use"], {
    cwd: sysRoot,
    timeout: 2500,
    maxBuffer: 256 * 1024,
    windowsHide: true,
  })
    .then((res) => res.stdout)
    .catch(() => "");
  for (const mount of parseWindowsNetUseOutput(netOut)) {
    if (!mount.localMountpoint) continue;
    const key = mount.localMountpoint.toLowerCase();
    if (!discovered.has(key)) {
      discovered.set(key, mount);
    }
  }
  return [...discovered.values()];
}
