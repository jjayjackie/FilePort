import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { FilePortService } from "../../server/service";

async function createIsolatedFixture() {
  const root = await mkdtemp(join(tmpdir(), "fileport-fs-test-"));
  const parentDir = join(root, "projects");
  const wsDir = join(parentDir, "demo");
  const siblingDir = join(parentDir, "shared-assets");
  const outsideDir = join(root, "outside-secret");
  const dataDir = join(root, "plugin-data");

  await mkdir(wsDir, { recursive: true });
  await mkdir(siblingDir, { recursive: true });
  await mkdir(outsideDir, { recursive: true });
  await writeFile(join(wsDir, "README.md"), "# Demo Workspace\n", "utf8");
  await writeFile(join(wsDir, ".hidden.env"), "PORT=3000\n", "utf8");
  await writeFile(join(siblingDir, "logo.txt"), "sibling-asset", "utf8");
  await writeFile(join(outsideDir, "secret.txt"), "do-not-follow", "utf8");

  const service = new FilePortService({
    dataDir,
    resolveWorkspaceDirectory: async () => wsDir,
  });
  await service.init();

  return {
    root,
    parentDir,
    wsDir,
    siblingDir,
    outsideDir,
    service,
    cleanup: async () => {
      await service.dispose();
      await rm(root, { recursive: true, force: true });
    },
  };
}

test("parent directory navigation enforces explicit root grants, write boundaries, and immediate revocation", async () => {
  const fx = await createIsolatedFixture();
  try {
    const opened = await fx.service.openSession("wks_demo");
    assert.equal(opened.initialDir.workspaceRelativePath, ".");
    assert.equal(opened.initialDir.canGoUp, false);
    assert.equal(opened.initialDir.upBoundaryReason, "grant_boundary");
    assert.ok(opened.initialDir.proposedParentPath);

    // Stepping up before grant reports boundary cleanly
    const blocked = await fx.service.fs.parentDir(opened.session, opened.initialDir.dir);
    assert.equal(blocked.status, "boundary");
    assert.equal(blocked.boundaryReason, "grant_boundary");

    // Grant parent read-only and step up
    const granted = await fx.service.roots.grantRoot(opened.session, blocked.proposedParentPath!, "read");
    assert.equal(granted.root.mode, "read");

    const up = await fx.service.fs.parentDir(opened.session, opened.initialDir.dir);
    assert.equal(up.status, "ok");
    assert.ok(up.directory);

    const listedParent = await fx.service.fs.listDirectory({
      session: opened.session,
      dir: up.directory.dir,
      limit: 50,
      hidden: false,
      sort: "name",
      direction: "asc",
    });
    const names = listedParent.items.map((i) => i.name);
    assert.ok(names.includes("demo"));
    assert.ok(names.includes("shared-assets"));

    // Creating inside read-only parent is rejected cleanly
    const readOnlyCreate = await fx.service.fs.createEntry({
      session: opened.session,
      parent: up.directory.dir,
      kind: "file",
      name: "blocked.txt",
      op: randomUUID(),
    });
    assert.equal(readOnlyCreate.status, "conflict");
    assert.equal(readOnlyCreate.conflict?.code, "boundary_denied");

    // Revoking parent root immediately invalidates handles inside siblingDir
    const siblingItem = listedParent.items.find((i) => i.name === "shared-assets")!;
    const revoked = await fx.service.roots.revokeRoot(opened.session, granted.root.rootId);
    assert.equal(revoked.revoked, true);
    await assert.rejects(
      () =>
        fx.service.fs.listDirectory({
          session: opened.session,
          dir: siblingItem.id,
          limit: 50,
          hidden: false,
          sort: "name",
          direction: "asc",
        }),
      /invalid|revoked/i,
    );
  } finally {
    await fx.cleanup();
  }
});

test("create, rename with revision guard, trash put/restore collision keepBoth, and two-step purge", async () => {
  const fx = await createIsolatedFixture();
  try {
    const opened = await fx.service.openSession("wks_demo");

    // Create file idempotently
    const createOp = randomUUID();
    const created1 = await fx.service.fs.createEntry({
      session: opened.session,
      parent: opened.initialDir.dir,
      kind: "file",
      name: "notes.txt",
      op: createOp,
    });
    assert.equal(created1.status, "committed");
    assert.ok(created1.entry);
    const createdReplay = await fx.service.fs.createEntry({
      session: opened.session,
      parent: opened.initialDir.dir,
      kind: "file",
      name: "notes.txt",
      op: createOp,
    });
    assert.equal(createdReplay.status, "committed");
    assert.equal(createdReplay.entry?.name, "notes.txt");

    // Rename rejects stale revision, succeeds with current revision
    const staleRename = await fx.service.fs.renameEntry({
      session: opened.session,
      entry: created1.entry.id,
      expectedRev: "0:0:0",
      name: "notes-v2.txt",
      op: randomUUID(),
    });
    assert.equal(staleRename.status, "conflict");
    assert.equal(staleRename.conflict?.code, "revision_mismatch");

    const renamed = await fx.service.fs.renameEntry({
      session: opened.session,
      entry: created1.entry.id,
      expectedRev: created1.entry.revision,
      name: "notes-v2.txt",
      op: randomUUID(),
    });
    assert.equal(renamed.status, "committed");
    assert.equal(renamed.entry?.name, "notes-v2.txt");

    // Protected workspace root cannot be trashed
    const protectTrash = await fx.service.trash.put({
      session: opened.session,
      entries: [{ entry: opened.initialDir.dir, expectedRev: "any" }],
      op: randomUUID(),
    });
    assert.equal(protectTrash.trashed.length, 0);
    assert.equal(protectTrash.conflicts[0]?.code, "protected_path");

    // Move renamed file to trash, create colliding file with same name, restore -> keepBoth preserves both
    await writeFile(join(fx.wsDir, "notes-v2.txt"), "original-trashed-body", "utf8");
    const refreshedStat = await fx.service.fs.statEntry(opened.session, renamed.entry!.id);
    const trashed = await fx.service.trash.put({
      session: opened.session,
      entries: [{ entry: refreshedStat.entry.id, expectedRev: refreshedStat.entry.revision }],
      op: randomUUID(),
    });
    assert.equal(trashed.trashed.length, 1);

    await writeFile(join(fx.wsDir, "notes-v2.txt"), "newer-colliding-body", "utf8");
    const restored = await fx.service.trash.restore({
      session: opened.session,
      trashId: trashed.trashed[0].trashId,
      policy: "keepBoth",
      op: randomUUID(),
    });
    assert.equal(restored.status, "committed");
    assert.equal(restored.entry?.name, "notes-v2 (copy).txt");
    assert.equal(await readFile(join(fx.wsDir, "notes-v2.txt"), "utf8"), "newer-colliding-body");
    assert.equal(await readFile(join(fx.wsDir, "notes-v2 (copy).txt"), "utf8"), "original-trashed-body");

    // Trash again and verify two-step single-use purge token
    const trashed2 = await fx.service.trash.put({
      session: opened.session,
      entries: [{ entry: restored.entry!.id, expectedRev: restored.entry!.revision }],
      op: randomUUID(),
    });
    assert.equal(trashed2.trashed.length, 1);

    const preview = await fx.service.trash.previewPurge({
      session: opened.session,
      trashIds: [trashed2.trashed[0].trashId],
      all: false,
    });
    assert.equal(preview.count, 1);

    const purged = await fx.service.trash.purge({
      session: opened.session,
      confirmToken: preview.confirmToken,
      op: randomUUID(),
    });
    assert.equal(purged.purgedCount, 1);

    // Token cannot be replayed
    await assert.rejects(
      () =>
        fx.service.trash.purge({
          session: opened.session,
          confirmToken: preview.confirmToken,
          op: randomUUID(),
        }),
      /invalid|expired|used/i,
    );
  } finally {
    await fx.cleanup();
  }
});

test("symlinks outside authorized root are marked outside and never followed by recursive search", async () => {
  if (process.platform === "win32") return; // Symlink creation requires elevated privileges on Windows CI
  const fx = await createIsolatedFixture();
  try {
    await symlink(fx.outsideDir, join(fx.wsDir, "escape-link"));
    await symlink(join(fx.wsDir, "does-not-exist"), join(fx.wsDir, "broken-link"));

    const opened = await fx.service.openSession("wks_demo");
    const listed = await fx.service.fs.listDirectory({
      session: opened.session,
      dir: opened.initialDir.dir,
      limit: 50,
      hidden: false,
      sort: "name",
      direction: "asc",
    });

    const escapeEntry = listed.items.find((i) => i.name === "escape-link");
    const brokenEntry = listed.items.find((i) => i.name === "broken-link");
    assert.equal(escapeEntry?.kind, "link");
    assert.equal(escapeEntry?.linkTargetKind, "outside");
    assert.equal(brokenEntry?.kind, "link");
    assert.equal(brokenEntry?.linkTargetKind, "broken");

    // Recursive search must NOT descend into escape-link to find secret.txt
    const { jobId } = await fx.service.jobs.startSearch({
      session: opened.session,
      dir: opened.initialDir.dir,
      query: "secret",
      hidden: true,
      op: randomUUID(),
    });
    let st = fx.service.jobs.getStatus({ session: opened.session, jobId, limit: 50 });
    for (let i = 0; i < 40 && st.status === "running"; i += 1) {
      await new Promise((r) => setTimeout(r, 25));
      st = fx.service.jobs.getStatus({ session: opened.session, jobId, limit: 50 });
    }
    assert.equal(st.status, "completed");
    assert.equal(st.searchHits?.length ?? 0, 0);
  } finally {
    await fx.cleanup();
  }
});
