import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chmod, mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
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
import { HostSettingsSchema, type HostSettings } from "../../shared/schemas";
import { FilePortService } from "../../server/service";
import { resolvePluginDataDir } from "../../server/storage";
import { createDirectoryTarArchive } from "../../server/tar";

async function createTransferFixture(overrides?: Partial<HostSettings>) {
  const root = await mkdtemp(join(tmpdir(), "fileport-xfer-test-"));
  const wsDir = join(root, "workspace");
  const extraDir = join(root, "extra-root");
  const dataDir = join(root, "plugin-data");
  await mkdir(wsDir, { recursive: true });
  await mkdir(extraDir, { recursive: true });
  const settings = HostSettingsSchema.parse(overrides ?? {});
  const service = new FilePortService({
    dataDir,
    getHostSettings: () => settings,
    resolveWorkspaceDirectory: async () => wsDir,
  });
  await service.init();
  const opened = await service.openSession("wks_xfer");
  return {
    root,
    wsDir,
    extraDir,
    dataDir,
    service,
    opened,
    cleanup: async () => {
      await service.dispose();
      await rm(root, { recursive: true, force: true });
    },
  };
}

test("multi-chunk binary upload, zero-byte upload, base64 retry, and incremental SHA-256 verification", async () => {
  const fx = await createTransferFixture();
  try {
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

    // Zero-byte upload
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

    // Base64 upload with duplicate-chunk idempotency & gap rejection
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
    // Exact duplicate last-chunk retry succeeds idempotently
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

test("atomic no-replace protects competing files, replace preserves restrictive mode & rejects missing revision", async () => {
  const fx = await createTransferFixture();
  try {
    // 1. Competing file appearing during upload under `policy: "fail"` is NEVER overwritten!
    const raceOp = randomUUID();
    const raceBytes = Buffer.from("upload-v1", "utf8");
    const raceBegun = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      name: "raced.txt",
      size: raceBytes.byteLength,
      policy: "fail",
      op: raceOp,
    });
    await fx.service.transfers.putBinaryChunk(encodeUploadFrame(raceBegun.transfer!, 0, raceBytes));
    // External writer creates `raced.txt` right before uploadFinish!
    await writeFile(join(fx.wsDir, "raced.txt"), "competing-writer-wins", "utf8");
    const raceFinish = await fx.service.transfers.finishUpload({
      transfer: raceBegun.transfer!,
      size: raceBytes.byteLength,
      sha256: createHash("sha256").update(raceBytes).digest("hex"),
      op: raceOp,
    });
    assert.equal(raceFinish.status, "conflict");
    assert.equal(await readFile(join(fx.wsDir, "raced.txt"), "utf8"), "competing-writer-wins");

    // 2. Policy `replace` requires expectedDestRev, detects concurrent edits, AND preserves restrictive 0600 permissions!
    const secretFile = join(fx.wsDir, "secret.conf");
    await writeFile(secretFile, '{"v":1}', "utf8");
    if (process.platform !== "win32") {
      await chmod(secretFile, 0o600);
    }
    const listed = await fx.service.fs.listDirectory({
      session: fx.opened.session,
      dir: fx.opened.initialDir.dir,
      limit: 50,
      hidden: false,
      sort: "name",
      direction: "asc",
    });
    const original = listed.items.find((i) => i.name === "secret.conf")!;

    // Missing expectedDestRev is rejected on replace!
    const noRev = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      name: "secret.conf",
      size: 7,
      policy: "replace",
      op: randomUUID(),
    });
    assert.equal(noRev.status, "conflict");
    assert.equal(noRev.conflict?.code, "revision_mismatch");

    // Valid replace preserves 0600 permissions!
    const repBytes = Buffer.from('{"v":2}', "utf8");
    const repOp = randomUUID();
    const repBegun = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      name: "secret.conf",
      size: repBytes.byteLength,
      policy: "replace",
      expectedDestRev: original.revision,
      op: repOp,
    });
    await fx.service.transfers.putBinaryChunk(encodeUploadFrame(repBegun.transfer!, 0, repBytes));
    const repDone = await fx.service.transfers.finishUpload({
      transfer: repBegun.transfer!,
      size: repBytes.byteLength,
      sha256: createHash("sha256").update(repBytes).digest("hex"),
      op: repOp,
    });
    assert.equal(repDone.status, "committed");
    assert.equal(await readFile(secretFile, "utf8"), '{"v":2}');
    if (process.platform !== "win32") {
      const postMode = (await stat(secretFile)).mode & 0o777;
      assert.equal(postMode, 0o600, "Replacing a 0600 file must preserve its restrictive permissions");
    }
  } finally {
    await fx.cleanup();
  }
});

test("root revocation mid-transfer aborts active leases and quota limits reject excess concurrency", async () => {
  const fx = await createTransferFixture({ maxConcurrentTransfers: 1 });
  try {
    const granted = await fx.service.roots.grantRoot(fx.opened.session, fx.extraDir, "write");
    const begun1 = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: granted.directory.dir,
      name: "active.bin",
      size: 16,
      policy: "fail",
      op: randomUUID(),
    });
    assert.equal(begun1.status, "ready");

    // Second concurrent upload exceeds maxConcurrentTransfers=1
    await assert.rejects(
      () =>
        fx.service.transfers.beginUpload({
          session: fx.opened.session,
          parent: granted.directory.dir,
          name: "second.bin",
          size: 16,
          policy: "fail",
          op: randomUUID(),
        }),
      /concurrent|limit/i,
    );

    // Revoking the granted root immediately aborts active upload!
    await fx.service.roots.revokeRoot(fx.opened.session, granted.root.rootId);
    await assert.rejects(
      () => fx.service.transfers.putBinaryChunk(encodeUploadFrame(begun1.transfer!, 0, Buffer.from("0123456789abcdef"))),
      /aborted|closed|revoked/i,
    );
  } finally {
    await fx.cleanup();
  }
});

test("101-file folder + empty dir upload, async download.prepare tar job, and tar error/abort lifecycle", async () => {
  const fx = await createTransferFixture();
  try {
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

    // Synchronous beginDownload MUST reject `format: "tar"` (forcing async cancellable download.prepare)
    const batchStat = await fx.service.fs.statEntry(fx.opened.session, batchCap);
    await assert.rejects(
      () =>
        fx.service.transfers.beginDownload({
          session: fx.opened.session,
          entry: batchStat.entry.id,
          expectedRev: batchStat.entry.revision,
          format: "tar",
          op: randomUUID(),
        }),
      /download\.prepare/i,
    );

    // Download whole folder via async `download.prepare` job + base64 chunk reads
    const { jobId } = await fx.service.jobs.startDownloadPrepare({
      session: fx.opened.session,
      entry: batchStat.entry.id,
      expectedRev: batchStat.entry.revision,
      format: "tar",
      op: randomUUID(),
    });
    let st = fx.service.jobs.getStatus({ session: fx.opened.session, jobId, limit: 1 });
    for (let i = 0; i < 100 && st.status === "running"; i += 1) {
      await new Promise((r) => setTimeout(r, 25));
      st = fx.service.jobs.getStatus({ session: fx.opened.session, jobId, limit: 1 });
    }
    assert.equal(st.status, "completed");
    const dl = st.preparedDownload!;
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

    // Tar stream error handling: unwritable output path rejects cleanly with NO unhandled error event!
    await assert.rejects(
      () =>
        createDirectoryTarArchive({
          sourceDir: join(fx.wsDir, "batch-bundle"),
          rootFolderName: "batch-bundle",
          outputPath: join(fx.root, "nonexistent-parent-dir", "cannot-create.tar"),
          maxEntries: 500,
          maxBytes: 1024 * 1024,
          maxDepth: 16,
        }),
      /ENOENT|EACCES|EISDIR|failed/i,
    );

    // Pre-aborted signal cancels cleanly without leaving orphaned archive
    const abortCtrl = new AbortController();
    abortCtrl.abort();
    await assert.rejects(
      () =>
        createDirectoryTarArchive({
          sourceDir: join(fx.wsDir, "batch-bundle"),
          rootFolderName: "batch-bundle",
          outputPath: join(fx.root, "aborted.tar"),
          maxEntries: 500,
          maxBytes: 1024 * 1024,
          maxDepth: 16,
          signal: abortCtrl.signal,
        }),
      /cancelled/i,
    );

    // Pre-existing outputPath MUST fail with EEXIST and NEVER be unlinked by createDirectoryTarArchive!
    const existingTar = join(fx.root, "precious-existing.tar");
    await writeFile(existingTar, "DO-NOT-DELETE", "utf8");
    await assert.rejects(
      () =>
        createDirectoryTarArchive({
          sourceDir: join(fx.wsDir, "batch-bundle"),
          rootFolderName: "batch-bundle",
          outputPath: existingTar,
          maxEntries: 500,
          maxBytes: 1024 * 1024,
          maxDepth: 16,
        }),
      /EEXIST/i,
    );
    assert.equal(await readFile(existingTar, "utf8"), "DO-NOT-DELETE");
  } finally {
    await fx.cleanup();
  }
});

test("Round 2 transfers & journal: duplicate op reuses lease, mismatched finish op fails after commit, private staging dir, and indeterminate restart recovery", async () => {
  const fx = await createTransferFixture({ maxConcurrentTransfers: 1 });
  try {
    // 1. Duplicate beginUpload with same `op` reuses the existing lease instead of burning a second slot!
    const dupOp = randomUUID();
    const payload = Buffer.from("hello-private-staging", "utf8");
    const first = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      name: "staged.txt",
      size: payload.byteLength,
      policy: "fail",
      op: dupOp,
    });
    assert.equal(first.status, "ready");
    const second = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      name: "staged.txt",
      size: payload.byteLength,
      policy: "fail",
      op: dupOp,
    });
    assert.equal(second.status, "ready");
    assert.equal(second.transfer, first.transfer);

    // Workspace MUST NOT contain `.fileport-stage-` while upload is staged in private $DATA_DIR/staging!
    const wsBeforeCommit = await fx.service.fs.listDirectory({
      session: fx.opened.session,
      dir: fx.opened.initialDir.dir,
      limit: 50,
      hidden: true,
      sort: "name",
      direction: "asc",
      bypassCache: true,
    });
    assert.equal(wsBeforeCommit.items.some((i) => i.name.startsWith(".fileport-stage-")), false);

    await fx.service.transfers.putBinaryChunk(encodeUploadFrame(first.transfer!, 0, payload));
    const expectedHash = createHash("sha256").update(payload).digest("hex");
    const done = await fx.service.transfers.finishUpload({
      transfer: first.transfer!,
      size: payload.byteLength,
      sha256: expectedHash,
      op: dupOp,
    });
    assert.equal(done.status, "committed");

    // Mismatched `op` OR mismatched `sha256` on upload.finish MUST throw even after `finalReceipt` is cached!
    await assert.rejects(
      () =>
        fx.service.transfers.finishUpload({
          transfer: first.transfer!,
          size: payload.byteLength,
          sha256: expectedHash,
          op: randomUUID(),
        }),
      /operation ID must match/i,
    );
    await assert.rejects(
      () =>
        fx.service.transfers.finishUpload({
          transfer: first.transfer!,
          size: payload.byteLength,
          sha256: "f".repeat(64),
          op: dupOp,
        }),
      /SHA-256 digest does not match/i,
    );

    // 2. Round 3 strict crash recovery:
    //    - Unproven matching digest WITHOUT priorTargetRev/phase -> MUST return "indeterminate"!
    //    - Proven new-target publish (`phase: "publishing"`, `priorTargetRev: null`, absent stage, matching digest) -> "committed"!
    //    - ReserveTarPreparation release before markCreated NEVER unlinks pre-existing file on EEXIST!
    const existingTar = join(fx.root, "do-not-delete-tar.tar");
    await writeFile(existingTar, "KEEP-TAR", "utf8");
    const tarPrep = await fx.service.transfers.reserveTarPreparation(existingTar);
    await assert.rejects(
      () =>
        createDirectoryTarArchive({
          sourceDir: fx.wsDir,
          rootFolderName: "ws",
          outputPath: existingTar,
          maxEntries: 100,
          maxBytes: 1024 * 1024,
          maxDepth: 8,
          onCreated: (id) => tarPrep.markCreated(id),
        }),
      /EEXIST/i,
    );
    await tarPrep.release();
    assert.equal(await readFile(existingTar, "utf8"), "KEEP-TAR");

    const opUnknown = randomUUID();
    const opAmbiguousDigest = randomUUID();
    const opProvenNewCommit = randomUUID();
    const verifiedTarget = join(fx.wsDir, "staged.txt");
    await fx.service.dispose();

    await writeFile(
      join(fx.dataDir, "operation-journal.json"),
      JSON.stringify({
        version: 2,
        records: [
          {
            op: opUnknown,
            scope: "entry.rename",
            requestHash: "a".repeat(64),
            state: "in_flight",
            recordedAtMs: Date.now(),
          },
          {
            op: opAmbiguousDigest,
            scope: "upload",
            requestHash: "c".repeat(64),
            state: "in_flight",
            evidence: {
              targetPath: verifiedTarget,
              expectedSha256: expectedHash,
            },
            recordedAtMs: Date.now(),
          },
          {
            op: opProvenNewCommit,
            scope: "upload",
            requestHash: "b".repeat(64),
            state: "in_flight",
            evidence: {
              phase: "publishing",
              targetPath: verifiedTarget,
              expectedSha256: expectedHash,
              priorTargetRev: null,
              stagePath: join(fx.dataDir, "staging", "already-moved.tmp"),
            },
            recordedAtMs: Date.now(),
          },
        ],
      }),
      "utf8",
    );

    const restarted = new FilePortService({
      dataDir: fx.dataDir,
      resolveWorkspaceDirectory: async () => fx.wsDir,
    });
    try {
      await restarted.init();
      const recUnknown = await restarted.journal.lookup(opUnknown);
      assert.equal(recUnknown?.status, "indeterminate");
      const recAmbiguous = await restarted.journal.lookup(opAmbiguousDigest);
      assert.equal(recAmbiguous?.status, "indeterminate");
      const recVerified = await restarted.journal.lookup(opProvenNewCommit);
      assert.equal(recVerified?.status, "committed");
    } finally {
      await restarted.dispose();
    }

    // 3. Stable default data directory resolves to $PASEO_HOME/plugin-data/file-port regardless of cwd!
    const prevDataEnv = process.env.PASEO_PLUGIN_DATA_DIR;
    const prevHomeEnv = process.env.PASEO_HOME;
    const prevIdEnv = process.env.PASEO_PLUGIN_ID;
    try {
      delete process.env.PASEO_PLUGIN_DATA_DIR;
      delete process.env.PASEO_PLUGIN_ID;
      process.env.PASEO_HOME = join(fx.root, "fake-paseo-home");
      assert.equal(resolvePluginDataDir(), join(fx.root, "fake-paseo-home", "plugin-data", "file-port"));
    } finally {
      if (prevDataEnv === undefined) delete process.env.PASEO_PLUGIN_DATA_DIR;
      else process.env.PASEO_PLUGIN_DATA_DIR = prevDataEnv;
      if (prevHomeEnv === undefined) delete process.env.PASEO_HOME;
      else process.env.PASEO_HOME = prevHomeEnv;
      if (prevIdEnv === undefined) delete process.env.PASEO_PLUGIN_ID;
      else process.env.PASEO_PLUGIN_ID = prevIdEnv;
    }
  } finally {
    await fx.cleanup();
  }
});

test("Round 4 transfers: Keep Both replay returns suffixed path with fresh session cap, missing RO path blocks upload, and startupCleanup preserves identity-less legacy stages", async () => {
  const fx = await createTransferFixture();
  try {
    // 1. MEDIUM #17: Keep Both upload -> restart -> replay beginUpload in a NEW session returns the suffixed file (NOT the original)!
    await writeFile(join(fx.wsDir, "report.txt"), "ORIGINAL-PREEXISTING", "utf8");
    const kbOp = randomUUID();
    const kbPayload = Buffer.from("UPLOADED-KEEPBOTH-CONTENT", "utf8");
    const kbHash = createHash("sha256").update(kbPayload).digest("hex");
    const kbBegin = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      name: "report.txt",
      size: kbPayload.byteLength,
      policy: "keepBoth",
      op: kbOp,
    });
    assert.equal(kbBegin.status, "ready");
    await fx.service.transfers.putBinaryChunk(encodeUploadFrame(kbBegin.transfer!, 0, kbPayload));
    const kbDone = await fx.service.transfers.finishUpload({
      transfer: kbBegin.transfer!,
      size: kbPayload.byteLength,
      sha256: kbHash,
      op: kbOp,
    });
    assert.equal(kbDone.status, "committed");
    assert.equal(kbDone.entry?.name, "report (copy).txt");

    // 2. MEDIUM #20: Offline RO configured root blocks uploading directly to that missing path!
    const missingRoUploadPath = join(fx.wsDir, "blocked-ro-file.txt");
    await fx.service.roots.reconcileConfiguredRoots(
      HostSettingsSchema.parse({
        preconfiguredRoots: [{ path: missingRoUploadPath, label: "RO Target", mode: "read" }],
      }),
    );
    const blockedUp = await fx.service.transfers.beginUpload({
      session: fx.opened.session,
      parent: fx.opened.initialDir.dir,
      name: "blocked-ro-file.txt",
      size: 4,
      policy: "fail",
      op: randomUUID(),
    });
    assert.equal(blockedUp.status, "conflict");
    assert.equal(blockedUp.conflict?.code, "boundary_denied");
    await fx.service.roots.reconcileConfiguredRoots(HostSettingsSchema.parse({ preconfiguredRoots: [] }));

    // 3. MEDIUM #19: Startup cleanup MUST preserve identity-less legacy entries in `active-stages.json`!
    const preciousUnowned = join(fx.wsDir, ".fileport-stage-legacy-preserve.tmp");
    await writeFile(preciousUnowned, "PRESERVE-UNOWNED", "utf8");
    await fx.service.dispose();
    await writeFile(
      join(fx.dataDir, "active-stages.json"),
      JSON.stringify({
        version: 1,
        stages: [
          {
            transfer: "e".repeat(64),
            path: preciousUnowned,
            pid: 9999999,
          },
        ],
      }),
      "utf8",
    );

    const restarted = new FilePortService({
      dataDir: fx.dataDir,
      resolveWorkspaceDirectory: async () => fx.wsDir,
    });
    try {
      await restarted.init();
      // Identity-less legacy stage entry MUST NOT be deleted!
      assert.equal(await readFile(preciousUnowned, "utf8"), "PRESERVE-UNOWNED");

      // Replay Keep Both op in a brand-new session -> MUST return `report (copy).txt` with valid new-session cap!
      const s2 = await restarted.openSession("wks_xfer");
      const replay = await restarted.transfers.beginUpload({
        session: s2.session,
        parent: s2.initialDir.dir,
        name: "report.txt",
        size: kbPayload.byteLength,
        policy: "keepBoth",
        op: kbOp,
      });
      assert.equal(replay.status, "skipped");
      assert.equal(replay.receipt?.status, "committed");
      assert.equal(replay.receipt?.entry?.name, "report (copy).txt");
      const statReplayed = await restarted.fs.statEntry(s2.session, replay.receipt!.entry!.id);
      assert.equal(statReplayed.entry.name, "report (copy).txt");
    } finally {
      await restarted.dispose();
    }
  } finally {
    await fx.cleanup();
  }
});
