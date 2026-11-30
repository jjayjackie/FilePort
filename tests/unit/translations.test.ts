import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../..", import.meta.url).href);

function flatten(obj: Record<string, unknown>, prefix = "", out = new Map<string, string>()): Map<string, string> {
  for (const [key, value] of Object.entries(obj)) {
    const full = prefix ? `${prefix}.${key}` : key;
    if (value && typeof value === "object" && !Array.isArray(value)) {
      flatten(value as Record<string, unknown>, full, out);
    } else if (typeof value === "string") {
      out.set(full, value);
    } else {
      throw new Error(`Unexpected non-string translation leaf at ${full}`);
    }
  }
  return out;
}

function placeholders(value: string): string[] {
  return [...value.matchAll(/\{\{([a-zA-Z0-9_]+)\}\}/g)].map((m) => m[1]).sort();
}

test("en.json and zh-CN.json have identical keys, matching placeholders, and localized Chinese strings", async () => {
  const enRaw = JSON.parse(await readFile(join(root, "client/locales/en.json"), "utf8")) as Record<string, unknown>;
  const zhRaw = JSON.parse(await readFile(join(root, "client/locales/zh-CN.json"), "utf8")) as Record<string, unknown>;
  const en = flatten(enRaw);
  const zh = flatten(zhRaw);

  assert.ok(en.size > 100, "expected rich translation catalog");
  assert.deepEqual([...en.keys()].sort(), [...zh.keys()].sort());

  const brandKeys = new Set(["app.name", "app.panelTitle", "app.settingsTitle", "app.sidebarConnections"]);
  for (const [key, enVal] of en) {
    const zhVal = zh.get(key)!;
    assert.deepEqual(placeholders(zhVal), placeholders(enVal), `placeholder mismatch at ${key}`);
    if (!brandKeys.has(key)) {
      assert.match(zhVal, /[\u4e00-\u9fff]/, `zh-CN key ${key} must be translated into Chinese (got "${zhVal}")`);
    }
  }
});

test("client UI components do not hardcode untranslated English UI literals or raw enum strings", async () => {
  for (const relPath of ["client/panel.tsx", "client/editor.tsx", "client/ui.tsx", "client/actions.tsx", "client/connections.tsx", "client/transfers.ts"]) {
    const src = await readFile(join(root, relPath), "utf8");
    assert.equal(/label="Lock"|label="Load more…"|label="Revoke"/.test(src), false, `Untranslated label in ${relPath}`);
    assert.equal(/`Paired · \$\{/.test(src), false, `Untranslated Paired string in ${relPath}`);
    assert.equal(/\{t\("preview\.kind"\)\}: \{selectedEntry\.kind\}/.test(src), false, `Raw English entry.kind in ${relPath}`);
    assert.equal(/label=\{handoffReq\.action\}/.test(src), false, `Raw English desktopAction enum in ${relPath}`);
    assert.equal(
      /Cross-host paste is not supported|Replacement is not permitted|Keeping a duplicate copy is not permitted/.test(src),
      false,
      `Hardcoded untranslated English error message in ${relPath}`,
    );
  }
});

test("OVERVIEW.md and OVERVIEW.zh-CN.md satisfy Paseo registry validator rules", async () => {
  for (const file of ["OVERVIEW.md", "OVERVIEW.zh-CN.md"]) {
    const text = await readFile(join(root, file), "utf8");
    assert.ok(text.trim().length > 200, `${file} should be substantive`);
    assert.equal(/\bpaseo\s+plugin\s+add\b/i.test(text), false, `${file} must not include paseo plugin add`);
    assert.equal(/\bnpm\s+(?:install|i)\b/i.test(text), false, `${file} must not include npm install`);
    assert.equal(/img\.shields\.io/i.test(text), false, `${file} must not contain badges`);
  }
});

test("sidebar SVG icon complies with Paseo inline SVG safety rules", async () => {
  const svg = await readFile(join(root, "client/icons/file-port.svg"), "utf8");
  assert.ok(svg.trimStart().startsWith("<svg"));
  assert.ok(svg.includes("currentColor"));
  assert.equal(/<(script|style|foreignObject)/i.test(svg), false);
  assert.equal(/\son[a-z]+\s*=|javascript:/i.test(svg), false);
});
