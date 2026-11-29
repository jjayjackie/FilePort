import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  BASE64_RAW_CHUNK_BYTES,
  BINARY_CHUNK_BYTES,
  decodeBase64,
  encodeBase64,
  encodeUploadFrame,
} from "../../shared/frames";
import { FilePortService } from "../../server/service";

async function createTransferFixture() {
  const root = await mkdtemp(join(tmpdir(), "fileport-xfer-test-"));
  const wsDir = join(root, "workspace");
  const dataDir = join(root, "plugin-data");
  await mkdir(wsDir, { recursive: true });
  const service = new FilePortService({
    dataDir,
    resolveWorkspaceDirectory: async () => wsDir,
  });
  await service.init();
  const opened = await service.openSession("wks_xfer");
  return {
    root,
    wsDir,
    service,
    opened,
    cleanup: async () => {
      await service.dispose();
      await rm(root, { recursive: true, force: true });
    },
  };
}

test("multi-chunk binary upload, zero-byte upload, base64 retry, and SHA-256 verification", async () => {
  const fx = await createTransferFixture();
  try {
    // 1. Multi-chunk binary upload (> 256 KiB -> 3 chunks)
    const payload = randomBytes(BINARY_CHUNK_BYTES * 2 + 12345);
    const expectedHash = createHash("sha256").update(payload).digest("hex");
    const op1 = randomUUID();
    const begun = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      name: "large.bin",
      size: payload.byteLength,
      policy: "fail",
      op: op1,
    });
    assert.equal(begun.status, "ready");
    let offset = 0;
    while (offset < payload.byteLength) {
      const end = Math.min(offset + BINARY_CHUNK_BYTES, payload.byteLength);
      const frame = encodeUploadFrame(begun.transfer!, offset, payload.subarray(offset, end));
      const ack = await fx.service.transfers.putBinaryChunk(frame);
      assert.equal(ack.nextOffset, end);
      offset = ack.nextOffset;
    }
    const receipt = await fx.service.transfers.finishUpload({
      transfer: begun.transfer!,
      size: payload.byteLength,
      sha256: expectedHash,
      op: op1,
    });
    assert.equal(receipt.status, "committed");
    const diskBytes = await readFile(join(fx.wsDir, "large.bin"));
    assert.equal(Buffer.compare(diskBytes, payload), 0);

    // Aborting after commit preserves committed terminal state and receipt
    const postAbort = await fx.service.transfers.abortTransfer(begun.transfer!);
    assert.equal(postAbort.phase, "committed");
    assert.equal(postAbort.finalReceipt?.op, op1);

    // 2. Zero-byte upload
    const emptyOp = randomUUID();
    const emptyBegun = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      name: "empty.txt",
      size: 0,
      policy: "fail",
      op: emptyOp,
    });
    const emptyReceipt = await fx.service.transfers.finishUpload({
      transfer: emptyBegun.transfer!,
      size: 0,
      sha256: createHash("sha256").update(new Uint8Array(0)).digest("hex"),
      op: emptyOp,
    });
    assert.equal(emptyReceipt.status, "committed");
    assert.equal((await stat(join(fx.wsDir, "empty.txt"))).size, 0);

    // 3. Base64 upload with duplicate-chunk idempotency & gap rejection
    const b64Payload = randomBytes(BASE64_RAW_CHUNK_BYTES + 1024);
    const b64Hash = createHash("sha256").update(b64Payload).digest("hex");
    const b64Op = randomUUID();
    const b64Begun = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      name: "fallback.dat",
      size: b64Payload.byteLength,
      policy: "fail",
      op: b64Op,
    });
    const firstChunk = b64Payload.subarray(0, BASE64_RAW_CHUNK_BYTES);
    const ack1 = await fx.service.transfers.putBase64Chunk({
      transfer: b64Begun.transfer!,
      offset: 0,
      data: encodeBase64(firstChunk),
    });
    assert.equal(ack1.nextOffset, BASE64_RAW_CHUNK_BYTES);
    // Exact duplicate chunk retry succeeds idempotently
    const ackDup = await fx.service.transfers.putBase64Chunk({
      transfer: b64Begun.transfer!,
      offset: 0,
      data: encodeBase64(firstChunk),
    });
    assert.equal(ackDup.nextOffset, BASE64_RAW_CHUNK_BYTES);
    // Out-of-order gap chunk is rejected
    await assert.rejects(
      () =>
        fx.service.transfers.putBase64Chunk({
          transfer: b64Begun.transfer!,
          offset: BASE64_RAW_CHUNK_BYTES + 10,
          data: encodeBase64(new Uint8Array([1, 2])),
        }),
      /Out-of-order/i,
    );
    // Send remaining bytes & commit
    await fx.service.transfers.putBase64Chunk({
      transfer: b64Begun.transfer!,
      offset: BASE64_RAW_CHUNK_BYTES,
      data: encodeBase64(b64Payload.subarray(BASE64_RAW_CHUNK_BYTES)),
    });
    const b64Done = await fx.service.transfers.finishUpload({
      transfer: b64Begun.transfer!,
      size: b64Payload.byteLength,
      sha256: b64Hash,
      op: b64Op,
    });
    assert.equal(b64Done.status, "committed");
    assert.equal(Buffer.compare(await readFile(join(fx.wsDir, "fallback.dat")), b64Payload), 0);
  } finally {
    await fx.cleanup();
  }
});

test("upload conflict policies (keepBoth, replace with revision guard) preserve existing file on mismatch", async () => {
  const fx = await createTransferFixture();
  try {
    await writeFile(join(fx.wsDir, "config.json"), '{"v":1}', "utf8");
    const listed = await fx.service.fs.listDirectory({
      session: fx.opened.session,
      dir: fx.opened.initialDir.dir,
      limit: 50,
      hidden: false,
      sort: "name",
      direction: "asc",
    });
    const original = listed.items.find((i) => i.name === "config.json")!;

    // Policy fail returns conflict with existingEntry revision
    const conflict = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      name: "config.json",
      size: 7,
      policy: "fail",
      op: randomUUID(),
    });
    assert.equal(conflict.status, "conflict");
    assert.equal(conflict.conflict?.existingEntry?.revision, original.revision);

    // Policy keepBoth writes alongside original
    const kbOp = randomUUID();
    const kbBytes = Buffer.from('{"v":2}', "utf8");
    const kbBegun = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      name: "config.json",
      size: kbBytes.byteLength,
      policy: "keepBoth",
      op: kbOp,
    });
    await fx.service.transfers.putBinaryChunk(encodeUploadFrame(kbBegun.transfer!, 0, kbBytes));
    const kbDone = await fx.service.transfers.finishUpload({
      transfer: kbBegun.transfer!,
      size: kbBytes.byteLength,
      sha256: createHash("sha256").update(kbBytes).digest("hex"),
      op: kbOp,
    });
    assert.equal(kbDone.status, "committed");
    assert.equal(kbDone.entry?.name, "config (copy).json");

    // Policy replace: if file mutates externally during upload, commit detects revision mismatch & preserves disk file
    const repOp = randomUUID();
    const repBytes = Buffer.from('{"v":3}', "utf8");
    const repBegun = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      name: "config.json",
      size: repBytes.byteLength,
      policy: "replace",
      expectedDestRev: original.revision,
      op: repOp,
    });
    await fx.service.transfers.putBinaryChunk(encodeUploadFrame(repBegun.transfer!, 0, repBytes));
    // External concurrent edit changes file size & mtime before uploadFinish
    await writeFile(join(fx.wsDir, "config.json"), '{"v":999,"concurrent":true}', "utf8");

    const repFinish = await fx.service.transfers.finishUpload({
      transfer: repBegun.transfer!,
      size: repBytes.byteLength,
      sha256: createHash("sha256").update(repBytes).digest("hex"),
      op: repOp,
    });
    assert.equal(repFinish.status, "conflict");
    assert.equal(repFinish.conflict?.code, "revision_mismatch");
    assert.equal(await readFile(join(fx.wsDir, "config.json"), "utf8"), '{"v":999,"concurrent":true}');
  } finally {
    await fx.cleanup();
  }
});

test("101-file folder + empty directory upload and POSIX ustar folder download", async () => {
  const fx = await createTransferFixture();
  try {
    // Create top folder, empty subfolder, and 101 files (exceeds Chromium's 100-item batch edge case)
    const folderReceipt = await fx.service.fs.createEntry({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      kind: "directory",
      name: "batch-bundle",
      op: randomUUID(),
    });
    const batchCap = folderReceipt.entry!.id;

    const emptyReceipt = await fx.service.fs.createEntry({
      session: fx.opened.session,
      parent: batchCap,
      kind: "directory",
      name: "empty-sub",
      op: randomUUID(),
    });
    assert.equal(emptyReceipt.status, "committed");

    for (let i = 1; i <= 101; i += 1) {
      const name = `file-${String(i).padStart(3, "0")}.txt`;
      const data = Buffer.from(`payload-${i}`, "utf8");
      const op = randomUUID();
      const begun = await fx.service.transfers.beginUpload({
        session: fx.opened.session,
        parent: batchCap,
        name,
        size: data.byteLength,
        policy: "fail",
        op,
      });
      await fx.service.transfers.putBinaryChunk(encodeUploadFrame(begun.transfer!, 0, data));
      const done = await fx.service.transfers.finishUpload({
        transfer: begun.transfer!,
        size: data.byteLength,
        sha256: createHash("sha256").update(data).digest("hex"),
        op,
      });
      assert.equal(done.status, "committed");
    }

    // Download whole folder as POSIX ustar `.tar` via base64 fallback & verify SHA-256 + contents
    const batchStat = await fx.service.fs.statEntry(fx.opened.session, batchCap);
    const dl = await fx.service.transfers.beginDownload({
      session: fx.opened.session,
      entry: batchStat.entry.id,
      expectedRev: batchStat.entry.revision,
      format: "tar",
      op: randomUUID(),
    });
    assert.equal(dl.fileName, "batch-bundle.tar");
    assert.equal(dl.mimeType, "application/x-tar");

    const chunks: Uint8Array[] = [];
    let offset = 0;
    while (offset < dl.totalSize) {
      const res = await fx.service.transfers.readDownloadBase64({
        transfer: dl.transfer,
        offset,
        length: BASE64_RAW_CHUNK_BYTES,
      });
      const bytes = decodeBase64(res.data);
      chunks.push(bytes);
      offset += bytes.byteLength;
      if (res.eof) break;
    }
    await fx.service.transfers.closeDownload(dl.transfer);

    const tarBuf = Buffer.concat(chunks);
    assert.equal(tarBuf.byteLength, dl.totalSize);
    assert.equal(createHash("sha256").update(tarBuf).digest("hex"), dl.sha256);
    assert.equal(tarBuf.subarray(257, 262).toString("ascii"), "ustar");
    assert.ok(tarBuf.includes(Buffer.from("batch-bundle/empty-sub/")));
    assert.ok(tarBuf.includes(Buffer.from("batch-bundle/file-101.txt")));
    assert.ok(tarBuf.includes(Buffer.from("payload-101")));
  } finally {
    await fx.cleanup();
  }
});
