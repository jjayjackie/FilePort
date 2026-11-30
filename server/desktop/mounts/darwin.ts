import { execFile } from "node:child_process";
import { promisify } from "node:util";
import {
  parseAllDarwinMountpoints,
  parseDarwinMountOutput,
  type DarwinTopologyEntry,
} from "../../../shared/mount-parsers";
import type { DiscoveredMount } from "../../../shared/schemas";

export { parseAllDarwinMountpoints, parseDarwinMountOutput, type DarwinTopologyEntry };

const execFileAsync = promisify(execFile);

export async function discoverAllDarwinMountpoints(): Promise<DarwinTopologyEntry[]> {
  const stdout = await execFileAsync("/sbin/mount", [], {
    timeout: 2500,
    maxBuffer: 1024 * 1024,
  }).then((res) => res.stdout);
  return parseAllDarwinMountpoints(stdout);
}

export async function discoverDarwinMounts(): Promise<DiscoveredMount[]> {
  const stdout = await execFileAsync("/sbin/mount", [], {
    timeout: 2500,
    maxBuffer: 256 * 1024,
  })
    .then((res) => res.stdout)
    .catch(() => "");
  return stdout ? parseDarwinMountOutput(stdout) : [];
}
