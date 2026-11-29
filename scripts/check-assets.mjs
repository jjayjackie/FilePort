// Validates paseo-plugin.json, PNG assets, media paths, and en/zh-CN translation key & placeholder parity.
import { readFile, stat } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const errors = [];

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

async function checkPng(relPath) {
  if (relPath.startsWith("/") || relPath.includes("\\") || relPath.includes("..")) {
    errors.push(`Asset path must be package-relative with forward slashes: ${relPath}`);
    return;
  }
  const full = join(root, relPath);
  try {
    const st = await stat(full);
    if (!st.isFile() || st.size < 64) {
      errors.push(`Asset missing or too small: ${relPath}`);
      return;
    }
    const buf = await readFile(full);
    if (!buf.subarray(0, 8).equals(PNG_MAGIC)) {
      errors.push(`Asset is not a valid PNG file: ${relPath}`);
    }
  } catch {
    errors.push(`Asset not found: ${relPath}`);
  }
}

const manifest = JSON.parse(await readFile(join(root, "paseo-plugin.json"), "utf8"));
if (!/^[a-z][a-z0-9-]*$/.test(manifest.id ?? "")) {
  errors.push(`Invalid plugin id in paseo-plugin.json: ${manifest.id}`);
}
if (!manifest.name || !manifest.description) {
  errors.push("paseo-plugin.json must define non-empty name and description");
}
if (manifest.icon) await checkPng(manifest.icon);
else errors.push("paseo-plugin.json must define icon");

if (!Array.isArray(manifest.media) || manifest.media.length === 0) {
  errors.push("paseo-plugin.json must include at least one media screenshot");
} else {
  for (const mediaPath of manifest.media) {
    if (typeof mediaPath !== "string" || !mediaPath.endsWith(".png")) {
      errors.push(`Unsupported media entry: ${String(mediaPath)}`);
    } else {
      await checkPng(mediaPath);
    }
  }
}

function flatten(obj, prefix = "", out = new Map()) {
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) {
      flatten(v, key, out);
    } else if (typeof v === "string") {
      out.set(key, v);
    } else {
      errors.push(`Non-string translation leaf at ${key}`);
    }
  }
  return out;
}

const placeholders = (text) => [...text.matchAll(/\{\{([a-zA-Z0-9_]+)\}\}/g)].map((m) => m[1]).sort();

const en = flatten(JSON.parse(await readFile(join(root, "client/locales/en.json"), "utf8")));
const zh = flatten(JSON.parse(await readFile(join(root, "client/locales/zh-CN.json"), "utf8")));

for (const [key, enVal] of en) {
  if (!zh.has(key)) {
    errors.push(`Missing zh-CN translation for key: ${key}`);
    continue;
  }
  const enVars = placeholders(enVal).join(",");
  const zhVars = placeholders(zh.get(key)).join(",");
  if (enVars !== zhVars) {
    errors.push(`Interpolation mismatch for ${key}: en=[${enVars}] vs zh-CN=[${zhVars}]`);
  }
}
for (const key of zh.keys()) {
  if (!en.has(key)) {
    errors.push(`Extra zh-CN key absent from en.json: ${key}`);
  }
}

if (errors.length) {
  console.error(`Asset and i18n check failed:\n${errors.map((e) => `  - ${e}`).join("\n")}`);
  process.exit(1);
}
console.log(`Assets and i18n parity check passed (${en.size} translation keys, ${manifest.media.length} screenshots).`);
