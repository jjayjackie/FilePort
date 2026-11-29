// Stages the installable plugin (no tests, scripts, or dev tooling) into dist/file-port.
import { cp, mkdir, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const target = join(root, "dist", "file-port");
await rm(join(root, "dist"), { recursive: true, force: true });
await mkdir(target, { recursive: true });

const include = [
  "paseo-plugin.json",
  "package.json",
  "tsconfig.json",
  "tsconfig.server.json",
  "index.client.tsx",
  "index.server.ts",
  "README.md",
  "README.zh-CN.md",
  "OVERVIEW.md",
  "OVERVIEW.zh-CN.md",
  "LICENSE",
  "assets",
  "client",
  "server",
  "shared",
];

for (const entry of include) {
  await cp(join(root, entry), join(target, entry), {
    recursive: true,
    filter: (source) => !/\.test\.ts$/.test(source),
  });
}

const { version } = JSON.parse(await readFile(join(root, "package.json"), "utf8"));
console.log(`Staged file-port ${version} in dist/file-port`);
