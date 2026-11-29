// Mirrors Paseo v0.18.1's actual plugin compiler (packages/server/src/server/plugins/compiler-build.ts):
// CJS format, neutral/es2020 + async-await lowering for client (Hermes compat), node/node20 for server,
// SVG text loader, host externals, and shared-module boundary verification.
import { build } from "esbuild";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));

const client = await build({
  absWorkingDir: root,
  entryPoints: ["index.client.tsx"],
  bundle: true,
  write: false,
  metafile: true,
  format: "cjs",
  jsx: "automatic",
  platform: "neutral",
  target: "es2020",
  mainFields: ["module", "main"],
  supported: { "async-await": false },
  loader: { ".json": "json", ".svg": "text" },
  external: [
    "react",
    "react/jsx-runtime",
    "react-native",
    "@tanstack/react-query",
    "zod",
    "@getpaseo/plugin",
    "@getpaseo/plugin/*",
  ],
  logLevel: "warning",
});

const server = await build({
  absWorkingDir: root,
  entryPoints: ["index.server.ts"],
  bundle: true,
  write: false,
  metafile: true,
  format: "cjs",
  platform: "node",
  target: "node20",
  loader: { ".json": "json" },
  external: [
    "zod",
    "@getpaseo/plugin",
    "@getpaseo/plugin/*",
    "@getpaseo/client",
    "@getpaseo/protocol",
  ],
  logLevel: "warning",
});

const size = (result) => result.outputFiles.reduce((sum, file) => sum + file.contents.length, 0);
const clientCode = client.outputFiles.map((file) => file.text).join("\n");
if (/require\(["']node:|from\s*["']node:/.test(clientCode)) {
  console.error("Client bundle references a Node builtin module.");
  process.exit(1);
}

for (const [inputFile, info] of Object.entries(client.metafile.inputs)) {
  if (inputFile.startsWith("server/")) {
    console.error(`Client bundle transitively imported server module: ${inputFile}`);
    process.exit(1);
  }
  if (inputFile.startsWith("shared/")) {
    for (const imp of info.imports) {
      if (imp.path.startsWith("client/") || imp.path.startsWith("server/")) {
        console.error(`Shared module ${inputFile} imported runtime module ${imp.path}`);
        process.exit(1);
      }
    }
  }
}

for (const inputFile of Object.keys(server.metafile.inputs)) {
  if (inputFile.startsWith("client/")) {
    console.error(`Server bundle transitively imported client module: ${inputFile}`);
    process.exit(1);
  }
}

console.log(`Paseo-compatible CJS bundles OK: client ${size(client)} bytes, server ${size(server)} bytes.`);
