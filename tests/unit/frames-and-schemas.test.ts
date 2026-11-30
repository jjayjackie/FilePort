import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import test from "node:test";
import { canonicalRequestHashClient, hmacSha256HexClient, sha256HexClient } from "../../client/crypto";
import * as contracts from "../../shared/contracts";
import {
  BINARY_CHUNK_BYTES,
  canonicalJson,
  decodeBase64,
  decodeUploadFrame,
  dirnameForFlavor,
  encodeBase64,
  encodeRelativePathForMarkdown,
  encodeUploadFrame,
  escapeMarkdownLinkLabel,
  formatByteSize,
  formatNativeFileMarkdownLink,
  formatSshUri,
  isAbsolutePathForFlavor,
  isSafeSshHost,
  isSafeSshUser,
  isUnsafeWindowsNamespace,
  isValidSegmentName,
  isValidWindowsSegmentName,
  matchRemotePrefix,
  quotePosixSingleArg,
  utf8ByteLength,
} from "../../shared/frames";
import { canonicalRequestHash } from "../../server/storage";

test("all shared/contracts RPC definitions load cleanly under Paseo defineRpc lowercase rule", () => {
  const rpcNames: string[] = [];
  for (const [exportName, value] of Object.entries(contracts)) {
    assert.ok(value && typeof value === "object", `Export ${exportName} must be an RPC object`);
    const rpc = value as { name?: unknown; input?: unknown; output?: unknown };
    assert.equal(typeof rpc.name, "string", `${exportName}.name must be a string`);
    assert.match(rpc.name as string, /^[a-z][a-z0-9._-]*$/, `RPC ${rpc.name} violates Paseo lowercase name regex`);
    assert.ok(rpc.input && rpc.output, `${exportName} must define input and output schemas`);
    rpcNames.push(rpc.name as string);
  }
  assert.ok(rpcNames.includes("dir.resolve-path"));
  assert.ok(rpcNames.includes("trash.preview-purge"));
  assert.ok(rpcNames.includes("download.prepare"));
  assert.equal(new Set(rpcNames).size, rpcNames.length, "Duplicate RPC wire names detected");
});

test("binary upload frame codec round-trips transfer id, 64-bit offset, and payload", () => {
  const transfer = "ab".repeat(32);
  const payload = new Uint8Array([0, 1, 2, 127, 128, 255]);
  const offset = 5_000_000_123; // > 2^32 to exercise high 32-bit word
  const frame = encodeUploadFrame(transfer, offset, payload);
  const decoded = decodeUploadFrame(frame);

  assert.equal(decoded.version, 1);
  assert.equal(decoded.transfer, transfer);
  assert.equal(decoded.offset, offset);
  assert.deepEqual(decoded.data, payload);

  assert.throws(() => decodeUploadFrame(new Uint8Array(10)), /truncated/i);
  const badVer = new Uint8Array(frame);
  badVer[0] = 9;
  assert.throws(() => decodeUploadFrame(badVer), /version/i);
  assert.throws(
    () => encodeUploadFrame(transfer, 0, new Uint8Array(BINARY_CHUNK_BYTES + 1)),
    /exceeds maximum/i,
  );
});

test("canonical base64 codec round-trips and rejects malformed input", () => {
  for (const sample of [
    new Uint8Array(0),
    new Uint8Array([0]),
    new Uint8Array([1, 2]),
    new Uint8Array([3, 4, 5]),
    new Uint8Array(Array.from({ length: 259 }, (_, i) => i & 0xff)),
  ]) {
    const encoded = encodeBase64(sample);
    assert.equal(encoded, Buffer.from(sample).toString("base64"));
    assert.deepEqual(decodeBase64(encoded), sample);
  }
  assert.throws(() => decodeBase64("AA==\n"), /Invalid/);
  assert.throws(() => decodeBase64("AB=="), /Non-canonical/);
  assert.throws(() => decodeBase64("AAA"), /Invalid/);
});

test("client pure-JS SHA-256, HMAC-SHA256, and canonicalRequestHash match node:crypto", () => {
  const samples = [
    "",
    "hello fileport",
    "a".repeat(55),
    "a".repeat(56),
    "a".repeat(64),
    "你好世界 — FilePort industrial file sidebar 🚀".repeat(17),
  ];
  for (const s of samples) {
    const expected = createHash("sha256").update(s, "utf8").digest("hex");
    assert.equal(sha256HexClient(s), expected);
  }
  const secretHex = "0123456789abcdef".repeat(4);
  const msg = "desktop.open:dev-12345678:1795999999000:abcdef0123456789abcdef0123456789";
  const expectedHmac = createHmac("sha256", Buffer.from(secretHex, "hex")).update(msg).digest("hex");
  assert.equal(hmacSha256HexClient(secretHex, msg), expectedHmac);

  // Canonical request hashing ignores undefined keys and sorts keys identically on client & server.
  const a = { b: 2, a: "hi", c: undefined, nested: { z: 1, a: true } };
  const b = { nested: { a: true, z: 1 }, a: "hi", b: 2 };
  assert.equal(canonicalJson(a), canonicalJson(b));
  assert.equal(
    canonicalRequestHashClient("desktop.resolve", a),
    canonicalRequestHash("desktop.resolve", b),
  );
});

test("segment and Windows namespace validation blocks traversal, superscript COM/LPT, ADS, and device paths", () => {
  assert.equal(isValidSegmentName("hello.ts"), true);
  assert.equal(isValidSegmentName("中文文件.md"), true);
  assert.equal(utf8ByteLength("中文"), 6);
  assert.equal(isValidSegmentName("."), false);
  assert.equal(isValidSegmentName(".."), false);
  assert.equal(isValidSegmentName("a/b"), false);
  assert.equal(isValidSegmentName("a\\b"), false);
  assert.equal(isValidSegmentName("bad\u0000name"), false);
  assert.equal(isValidSegmentName("a".repeat(256)), false);

  // Standard + superscript Windows reserved device names
  for (const bad of ["CON", "nul.txt", "COM1", "COM¹", "COM²", "COM³", "LPT¹.log", "lpt³", "file.txt:ads", "trailing.", "trailing "]) {
    assert.equal(isValidWindowsSegmentName(bad), false, `Expected ${bad} to be rejected on Windows`);
  }
  assert.equal(isValidWindowsSegmentName("normal-file_1.txt"), true);

  // Windows device namespaces (normalized across slash/backslash variants)
  for (const ns of ["\\\\?\\C:\\foo", "//?/C:/foo", "\\\\.\\COM1", "//./NUL", "\\??\\C:\\Windows"]) {
    assert.equal(isUnsafeWindowsNamespace(ns), true, `Expected ${ns} to be flagged as unsafe namespace`);
  }
  assert.equal(isUnsafeWindowsNamespace("\\\\fileserver\\team\\src"), false);

  // Absolute path checks reject drive-relative Windows paths
  assert.equal(isAbsolutePathForFlavor("C:relative\\path", "win32"), false);
  assert.equal(isAbsolutePathForFlavor("C:\\abs\\path", "win32"), true);
  assert.equal(isAbsolutePathForFlavor("\\\\server\\share", "win32"), true);
  assert.equal(isAbsolutePathForFlavor("/srv/app", "posix"), true);
  assert.equal(isAbsolutePathForFlavor("relative/path", "posix"), false);

  assert.equal(dirnameForFlavor("/srv/app/file.ts", "posix"), "/srv/app");
  assert.equal(dirnameForFlavor("C:\\work\\sub\\file.ts", "win32"), "C:\\work\\sub");
});

test("whole-segment prefix matcher validates root `/` segments and prevents sibling collisions", () => {
  const hit = matchRemotePrefix("/srv/projects", "/srv/projects/demo/a.ts", "posix");
  assert.equal(hit.matched, true);
  assert.deepEqual(hit.relativeSegments, ["demo", "a.ts"]);
  assert.equal(hit.prefixDepth, 2);

  const exact = matchRemotePrefix("/srv/projects/", "/srv/projects", "posix");
  assert.equal(exact.matched, true);
  assert.deepEqual(exact.relativeSegments, []);

  const sibling = matchRemotePrefix("/srv/projects", "/srv/projects-old/a.ts", "posix");
  assert.equal(sibling.matched, false);

  // Root `/` mapping MUST reject traversal or destination-invalid Windows segments!
  assert.equal(matchRemotePrefix("/", "/srv/../etc/passwd", "posix").matched, false);
  assert.equal(matchRemotePrefix("/", "/srv/COM¹/a.ts", "posix", "win32").matched, false);
  assert.equal(matchRemotePrefix("/", "/srv/ok/a.ts", "posix", "posix").matched, true);

  const winHit = matchRemotePrefix("\\\\fileserver\\Team", "\\\\FILESERVER\\team\\src\\app.ts", "win32");
  assert.equal(winHit.matched, true);
  assert.deepEqual(winHit.relativeSegments, ["src", "app.ts"]);
});

test("Markdown escaping, POSIX quoting, SSH host checks, SSH URIs, and byte formatting handle edge cases", () => {
  assert.equal(escapeMarkdownLinkLabel("a[b](c)_*`\\.md"), "a\\[b\\]\\(c\\)\\_\\*\\`\\\\.md");
  assert.equal(
    encodeRelativePathForMarkdown("dir #1/file (v2)?x=1.md"),
    "dir%20%231/file%20%28v2%29%3Fx%3D1.md",
  );

  assert.equal(quotePosixSingleArg("/srv/o'malley/my project; rm -rf /"), "'/srv/o'\\''malley/my project; rm -rf /'");
  assert.equal(isSafeSshHost("build.example.com"), true);
  assert.equal(isSafeSshHost("2001:db8::1"), true);
  assert.equal(isSafeSshHost("-oProxyCommand=bad"), false);
  assert.equal(isSafeSshHost("host;evil"), false);
  assert.equal(isSafeSshUser("alice_1"), true);
  assert.equal(isSafeSshUser("-evil"), false);

  assert.equal(
    formatSshUri({ host: "2001:db8::1", user: "alice", port: 2222, remotePath: "/srv/my proj/a b.ts" }),
    "ssh://alice@[2001:db8::1]:2222/srv/my%20proj/a%20b.ts",
  );
  assert.equal(
    formatSshUri({ scheme: "sftp", host: "2001:db8::1", remotePath: "/srv/dir #1/file?x=1%20 .txt" }),
    "sftp://[2001:db8::1]/srv/dir%20%231/file%3Fx%3D1%2520%20.txt",
  );
  // POSIX path normalization MUST preserve significant trailing spaces!
  const trailingSpaceHit = matchRemotePrefix("/srv/projects", "/srv/projects/notes ", "posix", "posix");
  assert.equal(trailingSpaceHit.matched, true);
  assert.deepEqual(trailingSpaceHit.relativeSegments, ["notes "]);
  assert.equal(matchRemotePrefix("/srv/projects", "/srv/projects/notes ", "posix", "win32").matched, false);

  assert.equal(formatByteSize(0), "0 B");
  assert.equal(formatByteSize(1536), "1.50 KiB");

  // Native Paseo multi-tab file Markdown links preserve spaces, parentheses, `#`, CJK, and Windows drives
  assert.equal(
    formatNativeFileMarkdownLink("/Users/alice/my dir/file (1) #v2 测试.ts", "posix"),
    "[open](file:///Users/alice/my%20dir/file%20%281%29%20%23v2%20%E6%B5%8B%E8%AF%95.ts)",
  );
  assert.equal(
    formatNativeFileMarkdownLink("C:\\Users\\bob\\My Proj\\app (main).ts", "win32"),
    "[open](file:///C:/Users/bob/My%20Proj/app%20%28main%29.ts)",
  );
});
