import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import test from "node:test";
import { hmacSha256HexClient, sha256HexClient } from "../../client/crypto";
import {
  BINARY_CHUNK_BYTES,
  decodeBase64,
  decodeUploadFrame,
  encodeBase64,
  encodeUploadFrame,
  formatByteSize,
  formatSshUri,
  isSafeSshHost,
  isSafeSshUser,
  isValidSegmentName,
  isValidWindowsSegmentName,
  matchRemotePrefix,
  quotePosixSingleArg,
  utf8ByteLength,
} from "../../shared/frames";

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

test("client pure-JS SHA-256 and HMAC-SHA256 match node:crypto across block boundaries", () => {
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
});

test("segment validation blocks traversal, control chars, and Windows reserved/ADS forms", () => {
  assert.equal(isValidSegmentName("hello.ts"), true);
  assert.equal(isValidSegmentName("中文文件.md"), true);
  assert.equal(utf8ByteLength("中文"), 6);
  assert.equal(isValidSegmentName("."), false);
  assert.equal(isValidSegmentName(".."), false);
  assert.equal(isValidSegmentName("a/b"), false);
  assert.equal(isValidSegmentName("a\\b"), false);
  assert.equal(isValidSegmentName("bad\u0000name"), false);
  assert.equal(isValidSegmentName("a".repeat(256)), false);

  assert.equal(isValidWindowsSegmentName("CON"), false);
  assert.equal(isValidWindowsSegmentName("nul.txt"), false);
  assert.equal(isValidWindowsSegmentName("file.txt:ads"), false);
  assert.equal(isValidWindowsSegmentName("trailing."), false);
  assert.equal(isValidWindowsSegmentName("trailing "), false);
  assert.equal(isValidWindowsSegmentName("normal-file_1.txt"), true);
});

test("whole-segment prefix matcher prevents sibling prefix collisions", () => {
  const hit = matchRemotePrefix("/srv/projects", "/srv/projects/demo/a.ts", "posix");
  assert.equal(hit.matched, true);
  assert.deepEqual(hit.relativeSegments, ["demo", "a.ts"]);
  assert.equal(hit.prefixDepth, 2);

  const exact = matchRemotePrefix("/srv/projects/", "/srv/projects", "posix");
  assert.equal(exact.matched, true);
  assert.deepEqual(exact.relativeSegments, []);

  const sibling = matchRemotePrefix("/srv/projects", "/srv/projects-old/a.ts", "posix");
  assert.equal(sibling.matched, false);

  const winHit = matchRemotePrefix("\\\\fileserver\\Team", "\\\\FILESERVER\\team\\src\\app.ts", "win32");
  assert.equal(winHit.matched, true);
  assert.deepEqual(winHit.relativeSegments, ["src", "app.ts"]);
});

test("POSIX quoting, SSH host checks, SSH URIs, and byte formatting handle edge cases", () => {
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
  assert.equal(formatByteSize(0), "0 B");
  assert.equal(formatByteSize(1536), "1.50 KiB");
});
