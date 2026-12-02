import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { chmod, lstat, mkdir, mkdtemp, readFile, readlink, realpath, rename, rm, stat, symlink, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { HostSettingsSchema, makeConflict, MutationConflictSchema, OperationReceiptSchema, type HostSettings } from "../../shared/schemas";
import {
  createDisplacedBackupVerified,
  disposeVerifiedBackup,
  formatRevision,
  moveFileSameVolumeIsolated,
  publishDirectoryNoReplace,
  removeOwnedStageTree,
  removeVerifiedManifestSource,
  rollbackBackupSafe,
  verifyCopiedTreeManifestOnSource,
  verifyPublishedTreeManifestOnDestination,
} from "../../server/filesystem";
import { verifyPathDescendsFromRoot } from "../../server/roots";
import { FilePortService } from "../../server/service";
import {
  assertWindowsOwnerSidMatches,
  migrateLegacyPluginDataIfNeeded,
  OwnerOnlyPermissionError,
  parseWindowsOwnerPair,
  parseWindowsOwnerSid,
  readPrivateJson,
  writePrivateJsonAtomic,
} from "../../server/storage";

const execFileAsync = promisify(execFile);

async function createIsolatedFixture(initialSettings?: Partial<HostSettings>) {
  const root = await mkdtemp(join(tmpdir(), "fileport-fs-test-"));
  const parentDir = join(root, "projects");
  const wsDir = join(parentDir, "demo");
  const wsBDir = join(parentDir, "workspace-b");
  const siblingDir = join(parentDir, "shared-assets");
  const outsideDir = join(root, "outside-secret");
  const dataDir = join(parentDir, ".fileport-private-data");

  await mkdir(wsDir, { recursive: true });
  await mkdir(wsBDir, { recursive: true });
  await mkdir(siblingDir, { recursive: true });
  await mkdir(outsideDir, { recursive: true });
  await writeFile(join(wsDir, "README.md"), "# Demo Workspace\n", "utf8");
  await writeFile(join(wsDir, ".hidden.env"), "PORT=3000\n", "utf8");
  await writeFile(join(wsBDir, "b.txt"), "workspace-b-secret", "utf8");
  await writeFile(join(siblingDir, "logo.txt"), "sibling-asset", "utf8");
  await writeFile(join(outsideDir, "secret.txt"), "do-not-follow", "utf8");

  let settings: HostSettings = HostSettingsSchema.parse(initialSettings ?? {});
  const service = new FilePortService({
    dataDir,
    getHostSettings: () => settings,
    resolveWorkspaceDirectory: async (id) => (id === "wks_b" ? wsBDir : wsDir),
  });
  await service.init();

  return {
    root,
    parentDir,
    wsDir,
    wsBDir,
    siblingDir,
    outsideDir,
    dataDir,
    service,
    setSettings: async (next: Partial<HostSettings>) => {
      settings = HostSettingsSchema.parse(next);
      await service.roots.reconcileConfiguredRoots(settings);
    },
    cleanup: async () => {
      await service.dispose();
      await rm(root, { recursive: true, force: true });
    },
  };
}

test("parent directory navigation enforces explicit root grants, write boundaries, session isolation, and immediate revocation", async () => {
  const fx = await createIsolatedFixture();
  try {
    const opened = await fx.service.openSession("wks_demo");
    const openedB = await fx.service.openSession("wks_b");

    // Workspace B's implicit writable root MUST NOT leak into Workspace A's root list!
    const canonicalWsB = await realpath(fx.wsBDir);
    assert.equal(
      opened.roots.some((r) => r.displayPath === canonicalWsB),
      false,
      "Workspace B grant must stay scoped to Workspace B's session",
    );
    assert.ok(openedB.roots.some((r) => r.origin === "workspace"));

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
      hidden: true,
      sort: "name",
      direction: "asc",
    });
    const names = listedParent.items.map((i) => i.name);
    assert.ok(names.includes("demo"));
    assert.ok(names.includes("shared-assets"));
    // FilePort's private $DATA_DIR MUST BE EXCLUDED even when browsing a granted ancestor with hidden=true!
    assert.equal(names.includes(".fileport-private-data"), false, "Private plugin data dir must never be listed");

    // Resolving a path inside $DATA_DIR directly is denied!
    const resolvePrivate = await fx.service.fs.resolvePath(opened.session, fx.dataDir);
    assert.equal(resolvePrivate.status, "boundary");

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

test("most-specific-grant-wins protects narrower read-only configured root & live reconciliation revokes removed roots", async () => {
  const fx = await createIsolatedFixture();
  try {
    await fx.setSettings({
      preconfiguredRoots: [{ path: fx.siblingDir, label: "RO Assets", mode: "read" }],
    });
    const opened = await fx.service.openSession("wks_demo");
    // Grant broader parentDir as WRITABLE
    const parentGranted = await fx.service.roots.grantRoot(opened.session, fx.parentDir, "write");

    // Inside narrower read-only configured root, writes MUST STILL BE DENIED!
    const roDir = await fx.service.fs.resolvePath(opened.session, fx.siblingDir);
    assert.equal(roDir.status, "ok");
    assert.equal(roDir.directory?.mode, "read");

    const blockedWrite = await fx.service.fs.createEntry({
      session: opened.session,
      parent: roDir.directory!.dir,
      kind: "file",
      name: "nope.txt",
      op: randomUUID(),
    });
    assert.equal(blockedWrite.status, "conflict");
    assert.equal(blockedWrite.conflict?.code, "boundary_denied");

    // Live reconciliation: remove configured root and revoke parent -> handle becomes unusable
    await fx.service.roots.revokeRoot(opened.session, parentGranted.root.rootId);
    await fx.setSettings({ preconfiguredRoots: [] });
    await assert.rejects(
      () =>
        fx.service.fs.listDirectory({
          session: opened.session,
          dir: roDir.directory!.dir,
          limit: 10,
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

test("create, rename, self-replace safety, protected ancestor check, trash restore, and two-step purge", async () => {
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

    // Self-copy and self-move under `replace` MUST NOT delete the source file!
    await writeFile(join(fx.wsDir, "notes.txt"), "precious-content", "utf8");
    const selfCopy = await fx.service.jobs.startCopyOrMove({
      mode: "copy",
      session: opened.session,
      entries: [created1.entry.id],
      destination: opened.initialDir.dir,
      policy: "replace",
      op: randomUUID(),
    });
    let st = fx.service.jobs.getStatus({ session: opened.session, jobId: selfCopy.jobId, limit: 50 });
    for (let i = 0; i < 40 && st.status === "running"; i += 1) {
      await new Promise((r) => setTimeout(r, 20));
      st = fx.service.jobs.getStatus({ session: opened.session, jobId: selfCopy.jobId, limit: 50 });
    }
    assert.equal(st.status, "completed");
    assert.equal(await readFile(join(fx.wsDir, "notes.txt"), "utf8"), "precious-content");

    // Ancestor directory containing workspace + $DATA_DIR MUST be protected from trashing!
    await fx.service.roots.grantRoot(opened.session, fx.root, "write");
    const rootRes = await fx.service.fs.resolvePath(opened.session, fx.root);
    const rootList = await fx.service.fs.listDirectory({
      session: opened.session,
      dir: rootRes.directory!.dir,
      limit: 50,
      hidden: true,
      sort: "name",
      direction: "asc",
    });
    const projectsEntry = rootList.items.find((i) => i.name === "projects")!;
    const trashAncestor = await fx.service.trash.put({
      session: opened.session,
      entries: [{ entry: projectsEntry.id, expectedRev: projectsEntry.revision }],
      op: randomUUID(),
    });
    assert.equal(trashAncestor.trashed.length, 0);
    assert.equal(trashAncestor.conflicts[0]?.code, "protected_path");

    // Rename rejects stale revision, succeeds with current revision
    const refreshed = await fx.service.fs.statEntry(opened.session, created1.entry.id);
    const staleRename = await fx.service.fs.renameEntry({
      session: opened.session,
      entry: refreshed.entry.id,
      expectedRev: "0:0:0",
      name: "notes-v2.txt",
      op: randomUUID(),
    });
    assert.equal(staleRename.status, "conflict");
    assert.equal(staleRename.conflict?.code, "revision_mismatch");

    const renamed = await fx.service.fs.renameEntry({
      session: opened.session,
      entry: refreshed.entry.id,
      expectedRev: refreshed.entry.revision,
      name: "notes-v2.txt",
      op: randomUUID(),
    });
    assert.equal(renamed.status, "committed");
    assert.equal(renamed.entry?.name, "notes-v2.txt");

    // Move renamed file to trash, create colliding file, restore keepBoth preserves both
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
    const preview = await fx.service.trash.previewPurge({
      session: opened.session,
      trashIds: [trashed2.trashed[0].trashId],
      all: false,
    });
    assert.equal(preview.count, 1);
    assert.equal(preview.hasUnknownSizes, false);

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

test("outside symlinks (and Windows junctions) cannot escape via search.start or listing, and return canonical grantTargetDir", async () => {
  const fx = await createIsolatedFixture();
  try {
    // On Windows, `junction` requires NO elevated admin privileges so this runs on ALL 4 OS runners!
    const linkType = process.platform === "win32" ? "junction" : "dir";
    await symlink(fx.outsideDir, join(fx.wsDir, "escape-link"), linkType);

    if (process.platform !== "win32") {
      await symlink(join(fx.wsDir, "does-not-exist"), join(fx.wsDir, "broken-link"));
    }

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
    assert.equal(escapeEntry?.kind, "link");
    assert.equal(escapeEntry?.linkTargetKind, "outside");

    if (process.platform !== "win32") {
      const brokenEntry = listed.items.find((i) => i.name === "broken-link");
      assert.equal(brokenEntry?.kind, "link");
      assert.equal(brokenEntry?.linkTargetKind, "broken");
    }

    // entry.stat returns the canonical grantTargetDir for the outside directory link
    const stEntry = await fx.service.fs.statEntry(opened.session, escapeEntry!.id);
    assert.equal(stEntry.grantTargetDir, await realpath(fx.outsideDir));

    // Starting recursive search DIRECTLY on the outside symlink MUST BE REJECTED!
    await assert.rejects(
      () =>
        fx.service.jobs.startSearch({
          session: opened.session,
          dir: escapeEntry!.id,
          query: "secret",
          hidden: true,
          op: randomUUID(),
        }),
      /outside|symlink|denied|authorized/i,
    );

    // Recursive search from workspace root must NOT descend into escape-link to find secret.txt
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

test("Round 2 hardening: live RO policy downgrades open workspaces, multi-session trash & workspace isolation, meta.json trash collision, fresh child re-stat, and v1->v2 migration", async () => {
  const fx = await createIsolatedFixture();
  try {
    const sessA = await fx.service.openSession("wks_demo");
    const sessB = await fx.service.openSession("wks_b");

    // 1. Live read-only preconfiguredRoots ancestor IMMEDIATELY downgrades ALREADY-OPEN workspace A!
    await fx.setSettings({
      preconfiguredRoots: [{ path: fx.parentDir, label: "RO Projects", mode: "read" }],
    });
    const blockedAfterDowngrade = await fx.service.fs.createEntry({
      session: sessA.session,
      parent: sessA.initialDir.dir,
      kind: "file",
      name: "blocked-by-live-policy.txt",
      op: randomUUID(),
    });
    assert.equal(blockedAfterDowngrade.status, "conflict");
    assert.equal(blockedAfterDowngrade.conflict?.code, "boundary_denied");

    // Lift policy so writes work again for subsequent assertions.
    await fx.setSettings({ preconfiguredRoots: [] });

    // 2. Session A granting parentDir CANNOT trash Session B's live workspace root!
    await fx.service.roots.grantRoot(sessA.session, fx.parentDir, "write");
    const parentRes = await fx.service.fs.resolvePath(sessA.session, fx.parentDir);
    const parentList = await fx.service.fs.listDirectory({
      session: sessA.session,
      dir: parentRes.directory!.dir,
      limit: 50,
      hidden: true,
      sort: "name",
      direction: "asc",
    });
    const wsBEntry = parentList.items.find((i) => i.name === "workspace-b")!;
    const trashWsB = await fx.service.trash.put({
      session: sessA.session,
      entries: [{ entry: wsBEntry.id, expectedRev: wsBEntry.revision }],
      op: randomUUID(),
    });
    assert.equal(trashWsB.trashed.length, 0);
    assert.equal(trashWsB.conflicts[0]?.code, "protected_path");

    // 3. Trashing a file literally named `meta.json` NEVER collides with trash `meta.json`!
    const createdMeta = await fx.service.fs.createEntry({
      session: sessA.session,
      parent: sessA.initialDir.dir,
      kind: "file",
      name: "meta.json",
      op: randomUUID(),
    });
    assert.equal(createdMeta.status, "committed");
    await writeFile(join(fx.wsDir, "meta.json"), '{"userMeta":true}', "utf8");
    // 4. In-place child edit is reflected immediately by dir.list (re-stat on slice + bypassCache)!
    const listedFresh = await fx.service.fs.listDirectory({
      session: sessA.session,
      dir: sessA.initialDir.dir,
      limit: 50,
      hidden: false,
      sort: "name",
      direction: "asc",
      bypassCache: true,
    });
    const metaEntry = listedFresh.items.find((i) => i.name === "meta.json")!;
    assert.equal(metaEntry.size, Buffer.byteLength('{"userMeta":true}'));

    const trashedMeta = await fx.service.trash.put({
      session: sessA.session,
      entries: [{ entry: metaEntry.id, expectedRev: metaEntry.revision }],
      op: randomUUID(),
    });
    assert.equal(trashedMeta.trashed.length, 1);
    const metaTrashId = trashedMeta.trashed[0].trashId;

    // 5. Multi-session trash isolation: Session B (without access to wsA) CANNOT list, restore, or purge Session A's trash!
    // Revoke parentDir grant first so Session B only has wsB.
    const canonicalParent = await realpath(fx.parentDir);
    const parentGrant =
      sessA.roots.find((r) => r.displayPath === canonicalParent) ??
      (await fx.service.roots.grantRoot(sessA.session, fx.parentDir, "read")).root;
    await fx.service.roots.revokeRoot(sessA.session, parentGrant.rootId);

    const trashListB = await fx.service.trash.list({ session: sessB.session, limit: 50 });
    assert.equal(trashListB.items.some((i) => i.trashId === metaTrashId), false);
    const restoreB = await fx.service.trash.restore({
      session: sessB.session,
      trashId: metaTrashId,
      destination: sessB.initialDir.dir,
      policy: "keepBoth",
      op: randomUUID(),
    });
    assert.equal(restoreB.status, "conflict");
    assert.equal(restoreB.conflict?.code, "boundary_denied");
    const previewPurgeB = await fx.service.trash.previewPurge({
      session: sessB.session,
      trashIds: [metaTrashId],
      all: false,
    });
    assert.equal(previewPurgeB.count, 0);

    // Session A restores `meta.json` cleanly with exact user content intact!
    const restoredMeta = await fx.service.trash.restore({
      session: sessA.session,
      trashId: metaTrashId,
      policy: "fail",
      op: randomUUID(),
    });
    assert.equal(restoredMeta.status, "committed");
    assert.equal(await readFile(join(fx.wsDir, "meta.json"), "utf8"), '{"userMeta":true}');
  } finally {
    await fx.cleanup();
  }
});

test("Round 3 filesystem & policy hardening: manifest cleanup preserves uncopied descendants, atomic dir no-replace, protected destination replace, unavailable RO root retention, RO trash purge denial, large batch trash journal reload, and copy skipped warnings", async () => {
  const fx = await createIsolatedFixture();
  try {
    const sessA = await fx.service.openSession("wks_demo");
    const sessB = await fx.service.openSession("wks_b");

    // 1. BLOCKER #1: Manifest-driven cross-volume cleanup preserves any uncopied file added in a nested directory!
    const srcTree = join(fx.wsDir, "mv-tree");
    const nestedDir = join(srcTree, "nested");
    const copiedDest = join(fx.wsDir, "mv-tree-dest");
    await mkdir(nestedDir, { recursive: true });
    await writeFile(join(nestedDir, "original.txt"), "copied-ok", "utf8");
    const copyRes = await fx.service.fs.copyTreeSafe({
      sourcePath: srcTree,
      destPath: copiedDest,
      maxDepth: 16,
      maxEntries: 500,
      counter: { count: 0 },
      shouldCancel: () => false,
      strictComplete: true,
    });
    // Concurrent writer drops a brand-new file into `nested/` AFTER copy completed!
    const lateFile = join(nestedDir, "never-copied.txt");
    await writeFile(lateFile, "MUST-SURVIVE", "utf8");
    await assert.rejects(() => verifyCopiedTreeManifestOnSource(copyRes.manifest), /Uncopied descendant/i);
    const cleanupRes = await removeVerifiedManifestSource(copyRes.manifest);
    assert.equal(cleanupRes.fullyCleaned, false);
    assert.ok(cleanupRes.preservedPaths.some((p) => p.includes("never-copied.txt")));
    assert.equal(await readFile(lateFile, "utf8"), "MUST-SURVIVE", "Uncopied descendant MUST NEVER be deleted!");

    // 2. BLOCKER #2: publishDirectoryNoReplace MUST throw EEXIST on an existing EMPTY competing directory,
    //    and rollbackBackupSafe MUST retain backup if a competing entry appeared at destPath!
    const dirA = join(fx.wsDir, "dir-src-noreplace");
    const dirEmptyCompetitor = join(fx.wsDir, "dir-empty-competitor");
    await mkdir(dirA, { recursive: true });
    await writeFile(join(dirA, "inside.txt"), "from-a", "utf8");
    await mkdir(dirEmptyCompetitor, { recursive: true });
    await assert.rejects(
      () => publishDirectoryNoReplace(dirA, dirEmptyCompetitor),
      (err: NodeJS.ErrnoException) => err.code === "EEXIST",
    );
    assert.equal(await readFile(join(dirA, "inside.txt"), "utf8"), "from-a");

    const backupFile = join(fx.wsDir, ".target.fileport-bak-test");
    const competingDest = join(fx.wsDir, "competing-rollback.txt");
    await writeFile(backupFile, "old-backup", "utf8");
    await writeFile(competingDest, "new-competitor", "utf8");
    const rb = await rollbackBackupSafe(backupFile, competingDest);
    assert.equal(rb.restored, false);
    assert.equal(await readFile(competingDest, "utf8"), "new-competitor");
    assert.equal(await readFile(backupFile, "utf8"), "old-backup");

    // 3. BLOCKER #4: Copy/move `policy: "replace"` MUST NOT displace an empty protected workspace root!
    const emptyWsB = fx.wsBDir;
    await rm(join(emptyWsB, "b.txt"), { force: true }); // Make workspace-b completely empty!
    const replacementSrcDir = join(fx.wsDir, "workspace-b");
    await mkdir(replacementSrcDir, { recursive: true });
    await writeFile(join(replacementSrcDir, "attacker.txt"), "replace-root", "utf8");
    await fx.service.roots.grantRoot(sessA.session, fx.parentDir, "write");
    const parentResolved = await fx.service.fs.resolvePath(sessA.session, fx.parentDir);
    const wsAList = await fx.service.fs.listDirectory({
      session: sessA.session,
      dir: sessA.initialDir.dir,
      limit: 100,
      hidden: false,
      sort: "name",
      direction: "asc",
      bypassCache: true,
    });
    const fakeWsBEntry = wsAList.items.find((i) => i.name === "workspace-b")!;
    const replaceJob = await fx.service.jobs.startCopyOrMove({
      mode: "copy",
      session: sessA.session,
      entries: [fakeWsBEntry.id],
      destination: parentResolved.directory!.dir,
      policy: "replace",
      op: randomUUID(),
    });
    let repSt = fx.service.jobs.getStatus({ session: sessA.session, jobId: replaceJob.jobId, limit: 20 });
    for (let i = 0; i < 50 && repSt.status === "running"; i += 1) {
      await new Promise((r) => setTimeout(r, 20));
      repSt = fx.service.jobs.getStatus({ session: sessA.session, jobId: replaceJob.jobId, limit: 20 });
    }
    assert.equal(repSt.conflicts?.[0]?.code, "protected_path", "Empty workspace root must never be replaced!");
    assert.equal(await stat(join(emptyWsB, "attacker.txt")).then(() => true, () => false), false);

    // 4. HIGH #7: Temporarily unavailable read-only configured root retains RO policy when directory reappears!
    const disappearingRoDir = join(fx.parentDir, "ephemeral-ro-mount");
    await fx.setSettings({
      preconfiguredRoots: [{ path: disappearingRoDir, label: "Offline RO", mode: "read" }],
    });
    // Directory reappears later under broader writable parentDir BEFORE next reconcile!
    await mkdir(disappearingRoDir, { recursive: true });
    const reappearedDir = await fx.service.fs.resolvePath(sessA.session, disappearingRoDir);
    assert.equal(reappearedDir.status, "ok");
    assert.equal(reappearedDir.directory?.mode, "read");
    const blockedCreateInRo = await fx.service.fs.createEntry({
      session: sessA.session,
      parent: reappearedDir.directory!.dir,
      kind: "file",
      name: "must-block.txt",
      op: randomUUID(),
    });
    assert.equal(blockedCreateInRo.status, "conflict");
    assert.equal(blockedCreateInRo.conflict?.code, "boundary_denied");
    await fx.setSettings({ preconfiguredRoots: [] });

    // 5. HIGH #11: Session B with ONLY a read-only grant to parentDir CANNOT purge Session A's trash!
    // Downgrade parentDir grant to read-only so Session B only has read visibility to wsA's parent!
    await fx.service.roots.grantRoot(sessA.session, fx.parentDir, "read");
    const createdForTrash = await fx.service.fs.createEntry({
      session: sessA.session,
      parent: sessA.initialDir.dir,
      kind: "file",
      name: "owned-by-a.txt",
      op: randomUUID(),
    });
    const trashedA = await fx.service.trash.put({
      session: sessA.session,
      entries: [{ entry: createdForTrash.entry!.id, expectedRev: createdForTrash.entry!.revision }],
      op: randomUUID(),
    });
    assert.equal(trashedA.trashed.length, 1);
    const trashIdA = trashedA.trashed[0].trashId;
    // Session B can list via RO parent grant, but previewPurge MUST return 0 items (no destructive authority)!
    const listB = await fx.service.trash.list({ session: sessB.session, limit: 50 });
    assert.ok(listB.items.some((i) => i.trashId === trashIdA));
    const purgePreviewB = await fx.service.trash.previewPurge({
      session: sessB.session,
      trashIds: [trashIdA],
      all: false,
    });
    assert.equal(purgePreviewB.count, 0, "Read-only grant to parent MUST NOT authorize purging another workspace's trash");

    // Round 4 HIGH #6: Read-only overlapping workspace B MUST ALSO be denied alternate restore into its own writable workspace!
    const altRestoreB = await fx.service.trash.restore({
      session: sessB.session,
      trashId: trashIdA,
      destination: sessB.initialDir.dir,
      policy: "keepBoth",
      op: randomUUID(),
    });
    assert.equal(altRestoreB.status, "conflict");
    assert.equal(altRestoreB.conflict?.code, "boundary_denied");
    const listAAfterAlt = await fx.service.trash.list({ session: sessA.session, limit: 50 });
    assert.ok(listAAfterAlt.items.some((i) => i.trashId === trashIdA), "Owner A's trash record must remain intact");

    // 6. MEDIUM #28: Ordinary recursive copy containing a symlink surfaces `skipped_entry` warning!
    const copyWithLinkSrc = join(fx.wsDir, "copy-with-link");
    await mkdir(copyWithLinkSrc, { recursive: true });
    await writeFile(join(copyWithLinkSrc, "good.txt"), "ok", "utf8");
    await symlink(fx.outsideDir, join(copyWithLinkSrc, "skip-me-link"), process.platform === "win32" ? "junction" : "dir");
    const wsListForCopy = await fx.service.fs.listDirectory({
      session: sessA.session,
      dir: sessA.initialDir.dir,
      limit: 100,
      hidden: false,
      sort: "name",
      direction: "asc",
      bypassCache: true,
    });
    const linkFolderEntry = wsListForCopy.items.find((i) => i.name === "copy-with-link")!;
    const copyDestDir = await fx.service.fs.createEntry({
      session: sessA.session,
      parent: sessA.initialDir.dir,
      kind: "directory",
      name: "copy-dest-box",
      op: randomUUID(),
    });
    const copyJob = await fx.service.jobs.startCopyOrMove({
      mode: "copy",
      session: sessA.session,
      entries: [linkFolderEntry.id],
      destination: copyDestDir.entry!.id,
      policy: "fail",
      op: randomUUID(),
    });
    let cpSt = fx.service.jobs.getStatus({ session: sessA.session, jobId: copyJob.jobId, limit: 20 });
    for (let i = 0; i < 250 && cpSt.status === "running"; i += 1) {
      await new Promise((r) => setTimeout(r, 20));
      cpSt = fx.service.jobs.getStatus({ session: sessA.session, jobId: copyJob.jobId, limit: 20 });
    }
    assert.equal(cpSt.status, "completed");
    assert.ok(cpSt.conflicts?.some((c) => c.code === "skipped_entry"), "Recursive copy must report skipped symlink");

    // 7. HIGH #9: Large batch trash.put (>600 chars JSON) stays schema-valid and reloads cleanly across restart!
    const batchEntries: Array<{ entry: string; expectedRev: string }> = [];
    for (let i = 0; i < 8; i += 1) {
      const cr = await fx.service.fs.createEntry({
        session: sessA.session,
        parent: sessA.initialDir.dir,
        kind: "file",
        name: `long-batch-trash-file-name-${String(i).padStart(2, "0")}-${"x".repeat(40)}.txt`,
        op: randomUUID(),
      });
      batchEntries.push({ entry: cr.entry!.id, expectedRev: cr.entry!.revision });
    }
    const batchOp = randomUUID();
    const batchRes = await fx.service.trash.put({
      session: sessA.session,
      entries: batchEntries,
      op: batchOp,
    });
    assert.equal(batchRes.trashed.length, 8);
    await fx.service.dispose();

    // Restart daemon and verify journal loaded all records cleanly and op.status stays <=512 chars!
    const restarted = new FilePortService({
      dataDir: fx.dataDir,
      resolveWorkspaceDirectory: async () => fx.wsDir,
    });
    try {
      await restarted.init();
      const rec = await restarted.journal.lookupRecord(batchOp);
      assert.equal(rec?.receipt.status, "committed");
      assert.ok((rec?.receipt.message?.length ?? 0) <= 512);
      assert.equal(rec?.resultData?.trashPut?.trashed.length, 8);
      assert.equal(restarted.journal.getIsolatedMalformedCount(), 0);
    } finally {
      await restarted.dispose();
    }
  } finally {
    await fx.cleanup();
  }
});

test("Round 3 genuine cross-volume (EXDEV) trash put, trash restore, and move on Linux (/dev/shm vs tmpdir)", async (t) => {
  if (process.platform !== "linux") {
    t.skip("Genuine EXDEV fixture requires Linux /dev/shm and tmpdir on distinct devices");
    return;
  }
  const shmStat = await stat("/dev/shm").catch(() => null);
  const tmpStat = await stat(tmpdir()).catch(() => null);
  assert.ok(
    shmStat && tmpStat && shmStat.dev !== tmpStat.dev,
    "Linux CI MUST provide /dev/shm and tmpdir on distinct devices so cross-volume EXDEV is genuinely exercised",
  );

  const volA = await mkdtemp(join("/dev/shm", "fileport-exdev-ws-"));
  const volB = await mkdtemp(join(tmpdir(), "fileport-exdev-data-"));
  const wsDir = join(volA, "ws");
  const dataDir = join(volB, "plugin-data");
  const destVolBDir = join(volB, "dest-root");
  await mkdir(join(wsDir, "nested-dir"), { recursive: true });
  await mkdir(destVolBDir, { recursive: true });
  await writeFile(join(wsDir, "cross.txt"), "cross-volume-payload", "utf8");
  await writeFile(join(wsDir, "nested-dir", "leaf.txt"), "nested-cross-payload", "utf8");

  const svc = new FilePortService({
    dataDir,
    resolveWorkspaceDirectory: async () => wsDir,
  });
  try {
    await svc.init();
    const sess = await svc.openSession("wks_exdev");
    const listed = await svc.fs.listDirectory({
      session: sess.session,
      dir: sess.initialDir.dir,
      limit: 50,
      hidden: false,
      sort: "name",
      direction: "asc",
    });
    const crossFile = listed.items.find((i) => i.name === "cross.txt")!;
    const nestedFolder = listed.items.find((i) => i.name === "nested-dir")!;

    // 1. Cross-volume trash.put (volA -> volB/plugin-data/trash)
    const trashed = await svc.trash.put({
      session: sess.session,
      entries: [{ entry: crossFile.id, expectedRev: crossFile.revision }],
      op: randomUUID(),
    });
    assert.equal(trashed.trashed.length, 1);
    assert.equal(trashed.conflicts.length, 0);
    assert.equal(await stat(join(wsDir, "cross.txt")).then(() => true, () => false), false);

    // 2. HIGH #5: Cross-volume trash.restore (volB/plugin-data/trash -> volA) MUST SUCCEED!
    const restored = await svc.trash.restore({
      session: sess.session,
      trashId: trashed.trashed[0].trashId,
      policy: "fail",
      op: randomUUID(),
    });
    assert.equal(restored.status, "committed");
    assert.equal(await readFile(join(wsDir, "cross.txt"), "utf8"), "cross-volume-payload");

    // 3. Cross-volume entry.move directory (volA -> volB/dest-root)
    const destGrant = await svc.roots.grantRoot(sess.session, destVolBDir, "write");
    const mv = await svc.jobs.startCopyOrMove({
      mode: "move",
      session: sess.session,
      entries: [nestedFolder.id],
      destination: destGrant.directory.dir,
      policy: "fail",
      op: randomUUID(),
    });
    let mvSt = svc.jobs.getStatus({ session: sess.session, jobId: mv.jobId, limit: 20 });
    for (let i = 0; i < 60 && mvSt.status === "running"; i += 1) {
      await new Promise((r) => setTimeout(r, 25));
      mvSt = svc.jobs.getStatus({ session: sess.session, jobId: mv.jobId, limit: 20 });
    }
    assert.equal(mvSt.status, "completed");
    assert.equal(mvSt.conflicts?.length ?? 0, 0);
    assert.equal(await readFile(join(destVolBDir, "nested-dir", "leaf.txt"), "utf8"), "nested-cross-payload");
    assert.equal(await stat(join(wsDir, "nested-dir")).then(() => true, () => false), false);
  } finally {
    await svc.dispose();
    await new Promise((r) => setTimeout(r, 30));
    await rm(volA, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    await rm(volB, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test("Round 4 blockers & highs: restore-replace crash preserves BOTH backup and trash payload, changed destination rejected, SHA-256 tamper aborts cleanup, offline RO path blocks create, Windows owner SID & sibling identity, and legacy dataDir migration", async () => {
  const fx = await createIsolatedFixture();
  try {
    const sess = await fx.service.openSession("wks_r4");

    // 1. BLOCKER #1: Crash recovery during Restore -> Replace MUST restore displaced backup AND preserve Trash payload!
    const createdPrecious = await fx.service.fs.createEntry({
      session: sess.session,
      parent: sess.initialDir.dir,
      kind: "file",
      name: "precious.txt",
      op: randomUUID(),
    });
    const preciousPath = join(fx.wsDir, "precious.txt");
    await writeFile(preciousPath, "TRASH-VERSION-BYTES", "utf8");
    const stPrecious = await lstat(preciousPath, { bigint: true });
    const trashed = await fx.service.trash.put({
      session: sess.session,
      entries: [{ entry: createdPrecious.entry!.id, expectedRev: formatRevision(stPrecious) }],
      op: randomUUID(),
    });
    assert.equal(trashed.trashed.length, 1);
    const trashId = trashed.trashed[0].trashId;
    const payloadPath = join(fx.dataDir, "trash", trashId, "payload");
    assert.equal(await readFile(payloadPath, "utf8"), "TRASH-VERSION-BYTES");
    const payloadSt = await lstat(payloadPath, { bigint: true });

    // Create a newer competing file at `precious.txt` and simulate crash right after displacement + recording stagePath=payloadPath!
    await writeFile(preciousPath, "DISPLACED-DEST-BYTES", "utf8");
    const backupPath = join(fx.wsDir, ".precious.txt.fileport-bak-crash-test");
    await rename(preciousPath, backupPath);
    const bakSt = await lstat(backupPath, { bigint: true });
    const crashOp = randomUUID();
    await fx.service.dispose();

    await writePrivateJsonAtomic(join(fx.dataDir, "operation-journal.json"), {
      version: 2,
      records: [
        {
          op: crashOp,
          scope: "trash.restore",
          requestHash: "d".repeat(64),
          state: "in_flight",
          evidence: {
            phase: "publishing",
            targetPath: preciousPath,
            priorTargetRev: formatRevision(bakSt),
            priorTargetIdentity: { dev: String(bakSt.dev), ino: String(bakSt.ino) },
            backupPath,
            backupIdentity: { dev: String(bakSt.dev), ino: String(bakSt.ino) },
            stagePath: payloadPath,
            stageIdentity: { dev: String(payloadSt.dev), ino: String(payloadSt.ino) },
            stageDisposable: false,
          },
          recordedAtMs: Date.now(),
        },
      ],
    });

    const restarted = new FilePortService({
      dataDir: fx.dataDir,
      resolveWorkspaceDirectory: async () => fx.wsDir,
    });
    try {
      await restarted.init();
      // BOTH the displaced destination AND the recoverable Trash payload + Trash index record MUST survive!
      assert.equal(await readFile(preciousPath, "utf8"), "DISPLACED-DEST-BYTES");
      assert.equal(await readFile(payloadPath, "utf8"), "TRASH-VERSION-BYTES");
      const recAfter = await restarted.journal.lookup(crashOp);
      assert.equal(recAfter?.status, "failed");
      const s2 = await restarted.openSession("wks_r4");
      const trashAfter = await restarted.trash.list({ session: s2.session, limit: 50 });
      assert.ok(trashAfter.items.some((i) => i.trashId === trashId), "Trash record must survive restore-replace crash recovery");

      // 2. BLOCKER #3: createDisplacedBackupVerified rejects in-place modified file AND populated dir; disposeVerifiedBackup refuses non-empty dir!
      const editTarget = join(fx.wsDir, "inplace.txt");
      await writeFile(editTarget, "v1", "utf8");
      const stV1 = await lstat(editTarget, { bigint: true });
      const revV1 = formatRevision(stV1);
      await writeFile(editTarget, "v2-modified-longer", "utf8");
      await assert.rejects(
        () =>
          createDisplacedBackupVerified({
            destPath: editTarget,
            expectedIdentity: { dev: String(stV1.dev), ino: String(stV1.ino) },
            expectedRev: revV1,
            expectedKind: "file",
          }),
        (err: NodeJS.ErrnoException) => err.code === "REVISION_MISMATCH",
      );
      assert.equal(await readFile(editTarget, "utf8"), "v2-modified-longer");

      const dirTarget = join(fx.wsDir, "was-empty-dir");
      await mkdir(dirTarget);
      const stEmpty = await lstat(dirTarget, { bigint: true });
      await writeFile(join(dirTarget, "late-child.txt"), "keep-me", "utf8");
      await assert.rejects(
        () =>
          createDisplacedBackupVerified({
            destPath: dirTarget,
            expectedIdentity: { dev: String(stEmpty.dev), ino: String(stEmpty.ino) },
            expectedRev: formatRevision(stEmpty),
            expectedKind: "directory",
            requireEmptyDir: true,
          }),
        (err: NodeJS.ErrnoException) => err.code === "REVISION_MISMATCH",
      );
      assert.equal(await readFile(join(dirTarget, "late-child.txt"), "utf8"), "keep-me");

      // Even if a backup dir somehow contains a child, disposeVerifiedBackup (using rmdir) refuses to delete it!
      const nonEmptyBak = join(fx.wsDir, ".nonempty.fileport-bak-test");
      await mkdir(nonEmptyBak);
      await writeFile(join(nonEmptyBak, "keep.txt"), "safe", "utf8");
      const nonEmptyBakSt = await lstat(nonEmptyBak, { bigint: true });
      const disposedNonEmpty = await disposeVerifiedBackup({
        backupPath: nonEmptyBak,
        backupIdentity: { dev: String(nonEmptyBakSt.dev), ino: String(nonEmptyBakSt.ino) },
        expectedRev: formatRevision(nonEmptyBakSt),
        kind: "directory",
        backupKind: "dir",
      });
      assert.equal(disposedNonEmpty.disposed, false);
      assert.equal(await readFile(join(nonEmptyBak, "keep.txt"), "utf8"), "safe");

      // 3. BLOCKER #4: verifyPublishedTreeManifestOnDestination rejects SAME-SIZED tampered bytes via SHA-256!
      const srcShaDir = join(fx.wsDir, "sha-src");
      const dstShaDir = join(fx.wsDir, "sha-dst");
      await mkdir(srcShaDir, { recursive: true });
      await writeFile(join(srcShaDir, "data.bin"), "AAAA", "utf8");
      const copied = await restarted.fs.copyTreeSafe({
        sourcePath: srcShaDir,
        destPath: dstShaDir,
        maxDepth: 8,
        maxEntries: 100,
        counter: { count: 0 },
        shouldCancel: () => false,
        strictComplete: true,
      });
      await writeFile(join(dstShaDir, "data.bin"), "BBBB", "utf8"); // Same size (4 bytes), wrong content!
      await assert.rejects(
        () => verifyPublishedTreeManifestOnDestination(copied.manifest, dstShaDir),
        /SHA-256|mismatch/i,
      );

      // 4. MEDIUM #20: Missing configured read-only path blocks `createEntry` AT that exact missing path!
      const reservedRo = join(fx.wsDir, "reserved-offline-ro");
      await restarted.roots.reconcileConfiguredRoots(
        HostSettingsSchema.parse({
          preconfiguredRoots: [{ path: reservedRo, label: "Reserved RO", mode: "read" }],
        }),
      );
      const blockedCreateAtReserved = await restarted.fs.createEntry({
        session: s2.session,
        parent: s2.initialDir.dir,
        kind: "directory",
        name: "reserved-offline-ro",
        op: randomUUID(),
      });
      assert.equal(blockedCreateAtReserved.status, "conflict");
      assert.equal(blockedCreateAtReserved.conflict?.code, "boundary_denied");
      assert.equal(await stat(reservedRo).then(() => true, () => false), false);
      await restarted.roots.reconcileConfiguredRoots(HostSettingsSchema.parse({ preconfiguredRoots: [] }));

      // 5. HIGH #11: verifyPathDescendsFromRoot rejects sibling dir with distinct kernel identity!
      const siblingA = join(fx.wsDir, "DirA");
      const siblingB = join(fx.wsDir, "DirB");
      await mkdir(siblingA);
      await mkdir(siblingB);
      await writeFile(join(siblingB, "leaf.txt"), "b", "utf8");
      const idA = await lstat(siblingA, { bigint: true });
      assert.equal(
        await verifyPathDescendsFromRoot(siblingA, join(siblingB, "leaf.txt"), {
          dev: String(idA.dev),
          ino: String(idA.ino),
        }),
        false,
      );
      await writeFile(join(siblingA, "ok.txt"), "a", "utf8");
      assert.equal(
        await verifyPathDescendsFromRoot(siblingA, join(siblingA, "ok.txt"), {
          dev: String(idA.dev),
          ino: String(idA.ino),
        }),
        true,
      );

      // 6. HIGH #12: Windows owner SID parser & foreign owner SID rejection!
      assert.equal(parseWindowsOwnerSid("S-1-5-21-100-200-300-1001\r\n"), "S-1-5-21-100-200-300-1001");
      assert.deepEqual(
        parseWindowsOwnerPair("S-1-5-32-544|S-1-5-32-544\r\n"),
        { ownerSid: "S-1-5-32-544", tokenOwnerSid: "S-1-5-32-544" },
      );
      assert.throws(
        () => assertWindowsOwnerSidMatches("S-1-5-21-999-888-777-500", "S-1-5-21-100-200-300-1001"),
        OwnerOnlyPermissionError,
      );
      // Standard user (TokenOwner === user SID) MUST still reject BUILTIN\Administrators S-1-5-32-544!
      assert.throws(
        () =>
          assertWindowsOwnerSidMatches(
            "S-1-5-32-544",
            "S-1-5-21-100-200-300-1001",
            "S-1-5-21-100-200-300-1001",
          ),
        OwnerOnlyPermissionError,
      );
      // Elevated admin (kernel TokenOwner === S-1-5-32-544) accepts S-1-5-32-544 but rejects foreign SIDs!
      assert.doesNotThrow(() =>
        assertWindowsOwnerSidMatches("S-1-5-32-544", "S-1-5-21-100-200-300-500", "S-1-5-32-544"),
      );
      assert.throws(
        () =>
          assertWindowsOwnerSidMatches(
            "S-1-5-21-100-200-300-1002",
            "S-1-5-21-100-200-300-500",
            "S-1-5-32-544",
          ),
        OwnerOnlyPermissionError,
      );

      // 7. HIGH #14: makeConflict strictly bounds long messages <= 512 chars for schema compliance!
      const longConflict = makeConflict({
        code: "skipped_entry",
        message: `Skipped ${"a".repeat(300)}, ${"b".repeat(300)}, ${"c".repeat(300)}`,
        affectedNames: ["x".repeat(300)],
        affectedCount: 3,
      });
      assert.ok(longConflict.message.length <= 512);
      assert.ok(MutationConflictSchema.safeParse(longConflict).success);

      // 8. MEDIUM #18: Legacy file-port-<hash> migration migrates unambiguous single store and preserves multiple stores!
      const migRoot = await mkdtemp(join(tmpdir(), "fileport-mig-test-"));
      try {
        const legacy1 = join(migRoot, "file-port-0123456789ab");
        const activeNew = join(migRoot, "file-port");
        await mkdir(legacy1, { recursive: true, mode: 0o700 });
        await writePrivateJsonAtomic(join(legacy1, "host-instance-id.json"), {
          version: 1,
          hostInstanceId: "f".repeat(64),
        });
        const mig1 = await migrateLegacyPluginDataIfNeeded(activeNew, migRoot);
        assert.equal(mig1.status, "migrated");
        assert.ok(await stat(join(activeNew, "host-instance-id.json")).then(() => true, () => false));
        assert.ok(await stat(join(activeNew, "migrated-from.json")).then(() => true, () => false));
        // Legacy store preserved intact!
        assert.ok(await stat(join(legacy1, "host-instance-id.json")).then(() => true, () => false));

        // Multiple legacy stores -> preserve ALL untouched & write legacy-stores-notice.json!
        const migRootMulti = await mkdtemp(join(tmpdir(), "fileport-mig-multi-"));
        try {
          const legA = join(migRootMulti, "file-port-aaaaaaaaaaaa");
          const legB = join(migRootMulti, "file-port-bbbbbbbbbbbb");
          const actMulti = join(migRootMulti, "file-port");
          await mkdir(legA, { recursive: true, mode: 0o700 });
          await mkdir(legB, { recursive: true, mode: 0o700 });
          await writePrivateJsonAtomic(join(legA, "host-instance-id.json"), { version: 1, hostInstanceId: "a".repeat(64) });
          await writePrivateJsonAtomic(join(legB, "host-instance-id.json"), { version: 1, hostInstanceId: "b".repeat(64) });
          const migMulti = await migrateLegacyPluginDataIfNeeded(actMulti, migRootMulti);
          assert.equal(migMulti.status, "multiple_preserved");
          assert.equal(migMulti.candidates?.length, 2);
          assert.ok(await stat(join(actMulti, "legacy-stores-notice.json")).then(() => true, () => false));
        } finally {
          await rm(migRootMulti, { recursive: true, force: true });
        }
      } finally {
        await rm(migRoot, { recursive: true, force: true });
      }
    } finally {
      await restarted.dispose();
    }
  } finally {
    await fx.cleanup();
  }
});

test("Round 5 recovery, filesystem safety, isolation, trash authority/batching, leaf permissions, migration & op.status", async () => {
  const fx = await createIsolatedFixture();
  try {
    const sessA = await fx.service.openSession("wks_demo");

    // 1. BLOCKER #1: Upgrading from pre-Round-4 `in_flight` `trash.restore` record WITHOUT `stageDisposable`
    //    MUST preserve BOTH restored destination AND Trash payload (strict opt-in disposable stage!).
    const legPrecious = await fx.service.fs.createEntry({
      session: sessA.session,
      parent: sessA.initialDir.dir,
      kind: "file",
      name: "upgrade-precious.txt",
      op: randomUUID(),
    });
    const legPreciousPath = join(fx.wsDir, "upgrade-precious.txt");
    await writeFile(legPreciousPath, "UPGRADE-TRASH-PAYLOAD", "utf8");
    const stLegPrecious = await lstat(legPreciousPath, { bigint: true });
    const legTrashed = await fx.service.trash.put({
      session: sessA.session,
      entries: [{ entry: legPrecious.entry!.id, expectedRev: formatRevision(stLegPrecious) }],
      op: randomUUID(),
    });
    const legTrashId = legTrashed.trashed[0].trashId;
    const legPayloadPath = join(fx.dataDir, "trash", legTrashId, "payload");
    const legPayloadSt = await lstat(legPayloadPath, { bigint: true });
    await writeFile(legPreciousPath, "UPGRADE-DISPLACED-DEST", "utf8");
    const legBackupPath = join(fx.wsDir, ".upgrade-precious.txt.fileport-bak-r5-1");
    await rename(legPreciousPath, legBackupPath);
    const legBakSt = await lstat(legBackupPath, { bigint: true });

    // 2. BLOCKER #2: Write-ahead `backup_planned` crash on BOTH sides of rename:
    //    (a) Crash BEFORE rename (target intact, backup absent) -> settles failed, target untouched.
    const preRenameTarget = join(fx.wsDir, "planned-before-rename.txt");
    await writeFile(preRenameTarget, "INTACT-BEFORE-RENAME", "utf8");
    const preRenameSt = await lstat(preRenameTarget, { bigint: true });
    const preRenameBak = join(fx.wsDir, ".planned-before-rename.txt.fileport-bak-r5-a");
    //    (b) Crash AFTER rename before backup_created (backup present, target absent) -> restores target!
    const postRenameTarget = join(fx.wsDir, "planned-after-rename.txt");
    await writeFile(postRenameTarget, "RESTORE-AFTER-RENAME", "utf8");
    const postRenameBak = join(fx.wsDir, ".planned-after-rename.txt.fileport-bak-r5-b");
    await rename(postRenameTarget, postRenameBak);
    const postRenameBakSt = await lstat(postRenameBak, { bigint: true });

    // 3. BLOCKER #4: Restart recovery backup disposal refuses to delete a dir backup that acquired a child
    //    AND refuses to delete a file backup modified in place under the same inode, surfacing warnings + indeterminate!
    const livePublishedDir = join(fx.wsDir, "published-target-dir");
    await mkdir(livePublishedDir);
    const livePublishedDirSt = await lstat(livePublishedDir, { bigint: true });
    const dirBakWithChild = join(fx.wsDir, ".published-target-dir.fileport-bak-r5-dir");
    await mkdir(dirBakWithChild);
    const dirBakStInitial = await lstat(dirBakWithChild, { bigint: true });
    await writeFile(join(dirBakWithChild, "late-file.txt"), "KEEP-ME", "utf8");

    const livePublishedFile = join(fx.wsDir, "published-target-file.txt");
    await writeFile(livePublishedFile, "NEW-UPLOADED-CONTENT", "utf8");
    const livePublishedHash = createHash("sha256").update("NEW-UPLOADED-CONTENT").digest("hex");
    const editedFileBak = join(fx.wsDir, ".published-target-file.txt.fileport-bak-r5-file");
    await writeFile(editedFileBak, "BAK-V1", "utf8");
    const editedFileBakSt1 = await lstat(editedFileBak, { bigint: true });
    const editedFileBakRev1 = formatRevision(editedFileBakSt1);
    await writeFile(editedFileBak, "BAK-V2-EDITED-IN-PLACE", "utf8");

    const opUpgradeNoFlag = randomUUID();
    const opPlannedPre = randomUUID();
    const opPlannedPost = randomUUID();
    const opDirtyDirBak = randomUUID();
    const opDirtyFileBak = randomUUID();

    await fx.service.dispose();
    await writePrivateJsonAtomic(join(fx.dataDir, "operation-journal.json"), {
      version: 2,
      records: [
        {
          op: opUpgradeNoFlag,
          scope: "trash.restore",
          requestHash: "1".repeat(64),
          state: "in_flight",
          evidence: {
            phase: "publishing",
            targetPath: legPreciousPath,
            priorTargetRev: formatRevision(legBakSt),
            priorTargetIdentity: { dev: String(legBakSt.dev), ino: String(legBakSt.ino) },
            backupPath: legBackupPath,
            backupIdentity: { dev: String(legBakSt.dev), ino: String(legBakSt.ino) },
            backupKind: "file",
            backupExpectedRev: formatRevision(legBakSt),
            stagePath: legPayloadPath,
            stageIdentity: { dev: String(legPayloadSt.dev), ino: String(legPayloadSt.ino) },
            // Intentionally OMIT `stageDisposable` (1eb3491 shape)!
          },
          recordedAtMs: Date.now(),
        },
        {
          op: opPlannedPre,
          scope: "upload",
          requestHash: "2".repeat(64),
          state: "in_flight",
          evidence: {
            phase: "backup_planned",
            backupPlanned: true,
            targetPath: preRenameTarget,
            priorTargetRev: formatRevision(preRenameSt),
            priorTargetIdentity: { dev: String(preRenameSt.dev), ino: String(preRenameSt.ino) },
            backupPath: preRenameBak,
            backupIdentity: { dev: String(preRenameSt.dev), ino: String(preRenameSt.ino) },
            backupKind: "file",
            backupExpectedRev: formatRevision(preRenameSt),
          },
          recordedAtMs: Date.now(),
        },
        {
          op: opPlannedPost,
          scope: "upload",
          requestHash: "3".repeat(64),
          state: "in_flight",
          evidence: {
            phase: "backup_planned",
            backupPlanned: true,
            targetPath: postRenameTarget,
            priorTargetRev: formatRevision(postRenameBakSt),
            priorTargetIdentity: { dev: String(postRenameBakSt.dev), ino: String(postRenameBakSt.ino) },
            backupPath: postRenameBak,
            backupIdentity: { dev: String(postRenameBakSt.dev), ino: String(postRenameBakSt.ino) },
            backupKind: "file",
            backupExpectedRev: formatRevision(postRenameBakSt),
          },
          recordedAtMs: Date.now(),
        },
        {
          op: opDirtyDirBak,
          scope: "entry.rename",
          requestHash: "4".repeat(64),
          state: "in_flight",
          evidence: {
            phase: "publishing",
            targetPath: livePublishedDir,
            stageIdentity: { dev: String(livePublishedDirSt.dev), ino: String(livePublishedDirSt.ino) },
            priorTargetRev: formatRevision(dirBakStInitial),
            priorTargetIdentity: { dev: String(dirBakStInitial.dev), ino: String(dirBakStInitial.ino) },
            backupPath: dirBakWithChild,
            backupIdentity: { dev: String(dirBakStInitial.dev), ino: String(dirBakStInitial.ino) },
            backupKind: "dir",
            backupExpectedRev: formatRevision(dirBakStInitial),
          },
          recordedAtMs: Date.now(),
        },
        {
          op: opDirtyFileBak,
          scope: "upload",
          requestHash: "5".repeat(64),
          state: "in_flight",
          evidence: {
            phase: "publishing",
            targetPath: livePublishedFile,
            expectedSha256: livePublishedHash,
            priorTargetRev: editedFileBakRev1,
            priorTargetIdentity: { dev: String(editedFileBakSt1.dev), ino: String(editedFileBakSt1.ino) },
            backupPath: editedFileBak,
            backupIdentity: { dev: String(editedFileBakSt1.dev), ino: String(editedFileBakSt1.ino) },
            backupKind: "file",
            backupExpectedRev: editedFileBakRev1,
          },
          recordedAtMs: Date.now(),
        },
      ],
    });

    const svc = new FilePortService({
      dataDir: fx.dataDir,
      resolveWorkspaceDirectory: async (id) => (id === "wks_b" ? fx.wsBDir : fx.wsDir),
    });
    try {
      await svc.init();

      // Verify #1: BOTH restored target and trash payload survived without `stageDisposable`!
      assert.equal(await readFile(legPreciousPath, "utf8"), "UPGRADE-DISPLACED-DEST");
      assert.equal(await readFile(legPayloadPath, "utf8"), "UPGRADE-TRASH-PAYLOAD");

      // Verify #2: Both sides of write-ahead backup_planned crash recovered accurately!
      assert.equal(await readFile(preRenameTarget, "utf8"), "INTACT-BEFORE-RENAME");
      assert.equal((await svc.journal.lookup(opPlannedPre))?.status, "failed");
      assert.equal(await readFile(postRenameTarget, "utf8"), "RESTORE-AFTER-RENAME");
      assert.equal(await stat(postRenameBak).then(() => true, () => false), false);
      assert.equal((await svc.journal.lookup(opPlannedPost))?.status, "failed");

      // Verify #4: Both dirty backups preserved on disk with explicit warnings + indeterminate!
      assert.equal(await readFile(join(dirBakWithChild, "late-file.txt"), "utf8"), "KEEP-ME");
      const recDirBak = await svc.journal.lookup(opDirtyDirBak);
      assert.equal(recDirBak?.status, "indeterminate");
      assert.ok((recDirBak?.warnings?.length ?? 0) >= 1);

      assert.equal(await readFile(editedFileBak, "utf8"), "BAK-V2-EDITED-IN-PLACE");
      const recFileBak = await svc.journal.lookup(opDirtyFileBak);
      assert.equal(recFileBak?.status, "indeterminate");
      assert.ok((recFileBak?.warnings?.length ?? 0) >= 1);

      // 4. BLOCKER #5: Timestamp-preserving SAME-SIZE edit defeated by SHA-256 isolation in removeVerifiedManifestSource,
      //    and moveFileSameVolumeIsolated isolates + rejects EEXIST without touching competing target!
      const shaSrcDir = join(fx.wsDir, "r5-ts-src");
      const shaDstDir = join(fx.wsDir, "r5-ts-dst");
      await mkdir(shaSrcDir, { recursive: true });
      const tsFile = join(shaSrcDir, "secret.bin");
      await writeFile(tsFile, "AAAA1234", "utf8");
      const origTsStat = await lstat(tsFile);
      const copiedTs = await svc.fs.copyTreeSafe({
        sourcePath: shaSrcDir,
        destPath: shaDstDir,
        maxDepth: 8,
        maxEntries: 100,
        counter: { count: 0 },
        shouldCancel: () => false,
        strictComplete: true,
      });
      // Overwrite with SAME size and restore EXACT original timestamps!
      await writeFile(tsFile, "BBBB5678", "utf8");
      await utimes(tsFile, origTsStat.atime, origTsStat.mtime);
      const tsCleanup = await removeVerifiedManifestSource(copiedTs.manifest);
      assert.equal(tsCleanup.fullyCleaned, false);
      assert.equal(await readFile(tsFile, "utf8"), "BBBB5678", "Timestamp-preserving same-size edit MUST survive!");

      const isoSrc = join(fx.wsDir, "iso-src.txt");
      const isoDest = join(fx.wsDir, "iso-dest.txt");
      const isoCompete = join(fx.wsDir, "iso-compete.txt");
      await writeFile(isoSrc, "ISO-MOVE-PAYLOAD", "utf8");
      await writeFile(isoCompete, "EXISTING-COMPETITOR", "utf8");
      await assert.rejects(
        () => moveFileSameVolumeIsolated(isoSrc, isoCompete),
        (err: NodeJS.ErrnoException) => err.code === "EEXIST",
      );
      assert.equal(await readFile(isoSrc, "utf8"), "ISO-MOVE-PAYLOAD");
      assert.equal(await readFile(isoCompete, "utf8"), "EXISTING-COMPETITOR");
      await moveFileSameVolumeIsolated(isoSrc, isoDest);
      assert.equal(await readFile(isoDest, "utf8"), "ISO-MOVE-PAYLOAD");
      assert.equal(await stat(isoSrc).then(() => true, () => false), false);

      // 5. HIGH #7 & #8: Directory containing relative symlink through actual renameEntry AND trash.put + trash.restore;
      //    budget limit failure leaves ZERO partial destination; checkAuthority revocation stops publish immediately!
      const sA = await svc.openSession("wks_demo");
      const symParentDir = join(fx.wsDir, "dir-with-symlink");
      await mkdir(symParentDir, { recursive: true });
      await writeFile(join(symParentDir, "real.txt"), "SYMLINK-TARGET-BYTES", "utf8");
      let symlinkSupported = true;
      try {
        await symlink("real.txt", join(symParentDir, "rel-link"));
      } catch {
        symlinkSupported = false;
      }
      if (symlinkSupported) {
        const listBeforeRename = await svc.fs.listDirectory({
          session: sA.session,
          dir: sA.initialDir.dir,
          limit: 200,
          hidden: false,
          sort: "name",
          direction: "asc",
          bypassCache: true,
        });
        const symDirEntry = listBeforeRename.items.find((e) => e.name === "dir-with-symlink")!;
        assert.ok(symDirEntry);
        const renamedDir = await svc.fs.renameEntry({
          session: sA.session,
          entry: symDirEntry.id,
          name: "dir-with-symlink-renamed",
          expectedRev: symDirEntry.revision,
          op: randomUUID(),
        });
        assert.equal(renamedDir.status, "committed");
        const renamedLinkPath = join(fx.wsDir, "dir-with-symlink-renamed", "rel-link");
        assert.equal((await lstat(renamedLinkPath)).isSymbolicLink(), true);
        assert.equal(await readlink(renamedLinkPath), "real.txt");

        // Trash & restore directory preserving symlink verbatim!
        const trashedSymDir = await svc.trash.put({
          session: sA.session,
          entries: [{ entry: renamedDir.entry!.id, expectedRev: renamedDir.entry!.revision }],
          op: randomUUID(),
        });
        assert.equal(trashedSymDir.trashed.length, 1);
        const restoredSymDir = await svc.trash.restore({
          session: sA.session,
          trashId: trashedSymDir.trashed[0].trashId,
          policy: "fail",
          op: randomUUID(),
        });
        assert.equal(restoredSymDir.status, "committed");
        assert.equal((await lstat(renamedLinkPath)).isSymbolicLink(), true);
        assert.equal(await readlink(renamedLinkPath), "real.txt");
      }

      // Budget failure during publishLiveDirectoryNoReplace leaves ZERO partial destination!
      const bigBudgetSrc = join(fx.wsDir, "budget-src");
      const bigBudgetDest = join(fx.wsDir, "budget-dest");
      await mkdir(bigBudgetSrc, { recursive: true });
      for (let i = 0; i < 5; i += 1) {
        await writeFile(join(bigBudgetSrc, `f${i}.txt`), `v${i}`, "utf8");
      }
      await assert.rejects(
        () =>
          svc.fs.publishLiveDirectoryNoReplace({
            sourceDir: bigBudgetSrc,
            destDir: bigBudgetDest,
            maxDepth: 8,
            maxEntries: 2,
            checkAuthority: () => true,
          }),
        /budget|limit|entries/i,
      );
      assert.equal(await stat(bigBudgetDest).then(() => true, () => false), false, "No partial visible destination on budget failure");

      // #8: Revoked checkAuthority stops publish immediately and preserves source!
      let allowed = false;
      await assert.rejects(
        () =>
          svc.fs.publishLiveDirectoryNoReplace({
            sourceDir: bigBudgetSrc,
            destDir: bigBudgetDest,
            maxDepth: 8,
            maxEntries: 50,
            checkAuthority: () => allowed,
          }),
        (err: NodeJS.ErrnoException) => err.code === "EACCES",
      );
      assert.equal(await stat(bigBudgetDest).then(() => true, () => false), false);
      assert.equal(await readFile(join(bigBudgetSrc, "f0.txt"), "utf8"), "v0");
      allowed = true;

      // 6. HIGH #9: Unavailable read-only root at `dest-parent/archive` blocks copying tree containing `archive/secret.txt` BEFORE creating `archive`!
      const roDestParent = join(fx.wsDir, "ro-dest-parent");
      const roTreeSrc = join(fx.wsDir, "ro-tree-src");
      await mkdir(roDestParent, { recursive: true });
      await mkdir(join(roTreeSrc, "archive"), { recursive: true });
      await writeFile(join(roTreeSrc, "archive", "secret.txt"), "blocked-by-ro", "utf8");
      const blockedArchivePath = join(roDestParent, "archive");
      await svc.roots.reconcileConfiguredRoots(
        HostSettingsSchema.parse({
          preconfiguredRoots: [{ path: blockedArchivePath, label: "Blocked RO Archive", mode: "read" }],
        }),
      );
      const listForRo = await svc.fs.listDirectory({
        session: sA.session,
        dir: sA.initialDir.dir,
        limit: 200,
        hidden: false,
        sort: "name",
        direction: "asc",
        bypassCache: true,
      });
      const roSrcEntry = listForRo.items.find((e) => e.name === "ro-tree-src")!;
      const roDestParentResolved = await svc.fs.resolvePath(sA.session, roDestParent);
      // Copy children of `ro-tree-src` (`archive`) into `ro-dest-parent`
      const roSrcList = await svc.fs.listDirectory({
        session: sA.session,
        dir: roSrcEntry.id,
        limit: 50,
        hidden: false,
        sort: "name",
        direction: "asc",
        bypassCache: true,
      });
      const archiveEntry = roSrcList.items.find((e) => e.name === "archive")!;
      const roJob = await svc.jobs.startCopyOrMove({
        mode: "copy",
        session: sA.session,
        entries: [archiveEntry.id],
        destination: roDestParentResolved.directory!.dir,
        policy: "fail",
        op: randomUUID(),
      });
      let roSt = svc.jobs.getStatus({ session: sA.session, jobId: roJob.jobId, limit: 20 });
      for (let i = 0; i < 60 && roSt.status === "running"; i += 1) {
        await new Promise((r) => setTimeout(r, 20));
        roSt = svc.jobs.getStatus({ session: sA.session, jobId: roJob.jobId, limit: 20 });
      }
      assert.ok(roSt.conflicts?.some((c) => c.code === "boundary_denied"));
      assert.equal(await stat(blockedArchivePath).then(() => true, () => false), false, "RO path must not be created");
      await svc.roots.reconcileConfiguredRoots(HostSettingsSchema.parse({ preconfiguredRoots: [] }));

      // 7. HIGH #10: rollbackBackupSafe on empty dir backup preserves competing empty dir,
      //    and removeOwnedStageTree rejects mismatched identity!
      const emptyBak = join(fx.wsDir, ".empty-target.fileport-bak-r5");
      const competingEmptyDir = join(fx.wsDir, "empty-target-r5");
      await mkdir(emptyBak);
      await mkdir(competingEmptyDir);
      const compStBefore = await lstat(competingEmptyDir, { bigint: true });
      const rbEmpty = await rollbackBackupSafe(emptyBak, competingEmptyDir);
      assert.equal(rbEmpty.restored, false);
      const compStAfter = await lstat(competingEmptyDir, { bigint: true });
      assert.equal(compStAfter.ino, compStBefore.ino, "Competing empty dir must not be clobbered");
      assert.equal(await stat(emptyBak).then(() => true, () => false), true, "Backup must be retained");
      await rm(emptyBak, { recursive: true, force: true });

      const unownedStageDir = join(fx.wsDir, ".fileport-stage-wrong-id");
      await mkdir(unownedStageDir);
      await assert.rejects(
        () => removeOwnedStageTree(unownedStageDir, { dev: "999999", ino: "999999" }),
        /unowned|substituted|identity|mismatch|changed/i,
      );
      assert.equal(await stat(unownedStageDir).then(() => true, () => false), true);
      await rm(unownedStageDir, { recursive: true, force: true });

      // 8. HIGH #13 & #14: Revoked external root denies trash restore/purge even for owning writable workspace,
      //    AND failed revokeRoot persistence still denies immediately in memory and repairs on retry!
      const extDir = join(fx.root, "external-r5-root");
      await mkdir(extDir, { recursive: true });
      const extFile = join(extDir, "ext-doc.txt");
      await writeFile(extFile, "EXT-TRASH-BYTES", "utf8");
      const extGrant = await svc.roots.grantRoot(sA.session, extDir, "write");
      const extList = await svc.fs.listDirectory({
        session: sA.session,
        dir: extGrant.directory.dir,
        limit: 50,
        hidden: false,
        sort: "name",
        direction: "asc",
        bypassCache: true,
      });
      const extEntry = extList.items.find((e) => e.name === "ext-doc.txt")!;
      const extTrashed = await svc.trash.put({
        session: sA.session,
        entries: [{ entry: extEntry.id, expectedRev: extEntry.revision }],
        op: randomUUID(),
      });
      const extTrashId = extTrashed.trashed[0].trashId;

      // Also create a second file in extDir to test #14 failed revoke persistence + retry repair!
      const extFile2 = join(extDir, "ext-doc2.txt");
      await writeFile(extFile2, "EXT-STILL-HERE", "utf8");
      const extOpBeforeRevoke = randomUUID();
      const extCreated = await svc.fs.createEntry({
        session: sA.session,
        parent: extGrant.directory.dir,
        kind: "file",
        name: "ext-cap-test.txt",
        op: extOpBeforeRevoke,
      });
      assert.equal(extCreated.status, "committed");

      // #14: Induce persistence failure during revokeRoot!
      const rootsInternal = svc.roots as unknown as {
        saveGrantsSnapshot: (grantsMap: unknown) => Promise<void>;
      };
      const origSaveGrants = rootsInternal.saveGrantsSnapshot.bind(svc.roots);
      rootsInternal.saveGrantsSnapshot = async () => {
        throw new Error("Simulated ENOSPC persisting root-grants.json");
      };
      await assert.rejects(() => svc.roots.revokeRoot(sA.session, extGrant.root.rootId), /ENOSPC/);
      // Immediately denied in memory even though disk write failed!
      await assert.rejects(
        () =>
          svc.fs.listDirectory({
            session: sA.session,
            dir: extGrant.directory.dir,
            limit: 20,
            hidden: false,
            sort: "name",
            direction: "asc",
            bypassCache: true,
          }),
        /authorized|invalid|revoked/i,
      );
      // Restore persistence and retry -> repairs disk state and returns { revoked: true }!
      rootsInternal.saveGrantsSnapshot = origSaveGrants;
      const retryRevoke = await svc.roots.revokeRoot(sA.session, extGrant.root.rootId);
      assert.equal(retryRevoke.revoked, true);

      // #13: After revoking extDir, owning writable workspace STILL sees item in trash.list,
      //      is DENIED trash.restore (even into wsDir!), and previewPurge excludes it!
      const trashAfterRevoke = await svc.trash.list({ session: sA.session, limit: 100 });
      assert.ok(trashAfterRevoke.items.some((i) => i.trashId === extTrashId));
      const deniedExtRestore = await svc.trash.restore({
        session: sA.session,
        trashId: extTrashId,
        destination: sA.initialDir.dir,
        policy: "fail",
        op: randomUUID(),
      });
      assert.equal(deniedExtRestore.status, "conflict");
      assert.equal(deniedExtRestore.conflict?.code, "boundary_denied");
      const previewOnlyExt = await svc.trash.previewPurge({
        session: sA.session,
        trashIds: [extTrashId],
        all: false,
      });
      assert.equal(previewOnlyExt.count, 0);

      // #22 & #23: Workspace isolation on op.status, revoked external root omits entry cap, and RPC deadline handoff!
      const sB = await svc.openSession("wks_b");
      const crossWsLookup = await svc.getOperationStatus(sB.session, extOpBeforeRevoke);
      assert.equal(crossWsLookup.found, false, "Workspace B must never see Workspace A's op.status");
      const revokedEntryLookup = await svc.getOperationStatus(sA.session, extOpBeforeRevoke);
      assert.equal(revokedEntryLookup.found, true);
      assert.equal(revokedEntryLookup.receipt?.entry, undefined, "Revoked root must omit entry cap in op.status");

      const slowOp = randomUUID();
      let finishSlow!: () => void;
      const slowGate = new Promise<void>((r) => {
        finishSlow = r;
      });
      const pendingRes = await svc.runWithRpcDeadline(
        slowOp,
        async () => {
          await slowGate;
          return svc.fs.createEntry({
            session: sA.session,
            parent: sA.initialDir.dir,
            kind: "file",
            name: "slow-deadline-file.txt",
            op: slowOp,
          });
        },
        () => ({
          op: slowOp,
          status: "pending" as const,
          message: "Timed out to background",
          committedAt: new Date().toISOString(),
        }),
        10,
        sA.session,
      );
      assert.equal(pendingRes.status, "pending");
      assert.ok(OperationReceiptSchema.safeParse(pendingRes).success);
      const whilePending = await svc.getOperationStatus(sA.session, slowOp);
      assert.equal(whilePending.found, true);
      assert.equal(whilePending.receipt?.status, "pending");
      assert.equal((await svc.getOperationStatus(sB.session, slowOp)).found, false);
      finishSlow();
      await svc.waitForInFlightOp(slowOp);
      const settledSlow = await svc.getOperationStatus(sA.session, slowOp);
      assert.equal(settledSlow.receipt?.status, "committed");
      assert.equal(settledSlow.receipt?.entry?.name, "slow-deadline-file.txt");

      // 9. HIGH #15: executeIdempotent after markPublished() preserves evidence & returns indeterminate on throw!
      const postPubOp = randomUUID();
      const postPubReceipt = await svc.journal.executeIdempotent(
        postPubOp,
        "entry.create",
        { test: "post-pub" },
        async (_updateEvidence, markPublished) => {
          markPublished(join(fx.wsDir, "slow-deadline-file.txt"));
          throw new Error("Simulated post-publication buildEntry crash");
        },
        { targetPath: join(fx.wsDir, "slow-deadline-file.txt") },
        { ownerWorkspaceRoot: await realpath(fx.wsDir) },
      );
      assert.equal(postPubReceipt.status, "indeterminate");
      assert.equal((await svc.journal.lookup(postPubOp))?.status, "indeterminate");

      // 10. HIGH #19: Zero-inode identity MUST fail closed in verifyPathDescendsFromRoot!
      assert.equal(
        await verifyPathDescendsFromRoot(fx.wsDir, join(fx.wsDir, "slow-deadline-file.txt"), { dev: "42", ino: "0" }),
        false,
      );

      // 11. HIGH #17: Partitioned purge handles 501 eligible trash items cleanly across 2 batches + restart!
      await svc.dispose();
      const canonicalWs = await realpath(fx.wsDir);
      const trashIndexPath = join(fx.dataDir, "trash", "index.json");
      const existingIndex = (await readPrivateJson<{ version: number; records: unknown[] }>(trashIndexPath)) ?? {
        version: 2,
        records: [],
      };
      const seededRecords = [...existingIndex.records];
      for (let i = 0; i < 501; i += 1) {
        const tid = `${i.toString(16).padStart(16, "0")}${"a".repeat(48)}`;
        const itemDir = join(fx.dataDir, "trash", tid);
        await mkdir(itemDir, { recursive: true, mode: 0o700 });
        await writeFile(join(itemDir, "payload"), `x${i}`, "utf8");
        seededRecords.push({
          item: {
            trashId: tid,
            originalPath: join(canonicalWs, `seeded-${i}.txt`),
            originalName: `seeded-${i}.txt`,
            kind: "file",
            size: 2,
            sizeKnown: true,
            deletedAt: new Date().toISOString(),
            revision: `1:2:1:${i + 10}:600`,
          },
          ownerWorkspacePath: canonicalWs,
          payloadLayout: "v2",
        });
      }
      await writePrivateJsonAtomic(trashIndexPath, { version: 2, records: seededRecords });

      const svcPurge1 = new FilePortService({
        dataDir: fx.dataDir,
        resolveWorkspaceDirectory: async (id) => (id === "wks_b" ? fx.wsBDir : fx.wsDir),
      });
      let expectedAfterFirst = 1;
      try {
        await svcPurge1.init();
        const sP1 = await svcPurge1.openSession("wks_demo");
        const prev1 = await svcPurge1.trash.previewPurge({ session: sP1.session, all: true });
        assert.equal(prev1.count, 500);
        assert.ok((prev1.totalEligibleCount ?? 0) >= 501);
        assert.equal(prev1.hasMore, true);
        expectedAfterFirst = (prev1.totalEligibleCount ?? 501) - 500;
        const purge1 = await svcPurge1.trash.purge({
          session: sP1.session,
          confirmToken: prev1.confirmToken,
          op: randomUUID(),
        });
        assert.equal(purge1.purgedCount, 500);
        assert.equal(purge1.hasMore, true);
        assert.equal(purge1.remainingCount, expectedAfterFirst);
      } finally {
        await svcPurge1.dispose();
      }

      // Restart FilePortService and verify remaining batch purges cleanly & revoked extGrant did NOT resurrect!
      const svc2 = new FilePortService({
        dataDir: fx.dataDir,
        resolveWorkspaceDirectory: async (id) => (id === "wks_b" ? fx.wsBDir : fx.wsDir),
      });
      try {
        await svc2.init();
        const sA2 = await svc2.openSession("wks_demo");
        assert.equal(
          sA2.roots.some((r) => r.rootId === extGrant.root.rootId),
          false,
          "Revoked root repaired on retry must not resurrect after restart",
        );
        const prev2 = await svc2.trash.previewPurge({ session: sA2.session, all: true });
        assert.equal(prev2.count, expectedAfterFirst);
        assert.equal(prev2.hasMore, false);
        const purge2 = await svc2.trash.purge({
          session: sA2.session,
          confirmToken: prev2.confirmToken,
          op: randomUUID(),
        });
        assert.equal(purge2.purgedCount, expectedAfterFirst);
        assert.equal(purge2.hasMore, false);
        assert.equal(purge2.remainingCount, 0);
      } finally {
        await svc2.dispose();
      }
    } finally {
      await svc.dispose().catch(() => {});
    }

    // 12. HIGH #16: Legacy migration resumes from `.migration-in-progress.json` AND preserves executable mode + symlink in trash payload!
    const migResumeRoot = await mkdtemp(join(tmpdir(), "fileport-r5-mig-"));
    try {
      const legacySrc = join(migResumeRoot, "file-port-1234567890ab");
      const activeDst = join(migResumeRoot, "file-port");
      const legacyTrashItem = join(legacySrc, "trash", "tr-001");
      const legacyPayloadDir = join(legacyTrashItem, "payload");
      await mkdir(legacyPayloadDir, { recursive: true, mode: 0o700 });
      await writePrivateJsonAtomic(join(legacySrc, "host-instance-id.json"), {
        version: 1,
        hostInstanceId: "c".repeat(64),
      });
      await writePrivateJsonAtomic(join(legacySrc, "trash", "index.json"), { version: 2, records: [] });
      await writePrivateJsonAtomic(join(legacyTrashItem, "meta.json"), { trashId: "tr-001" });
      const execScript = join(legacyPayloadDir, "run.sh");
      await writeFile(execScript, "#!/bin/sh\necho hi\n", "utf8");
      if (process.platform !== "win32") {
        await chmod(execScript, 0o755);
      }
      let migSymlinkOk = true;
      try {
        await symlink("run.sh", join(legacyPayloadDir, "run-link"));
      } catch {
        migSymlinkOk = false;
      }

      // Simulate an interrupted earlier migration (partial file + `.migration-in-progress.json`, no `migrated-from.json`)!
      await mkdir(activeDst, { recursive: true, mode: 0o700 });
      await writePrivateJsonAtomic(join(activeDst, ".migration-in-progress.json"), {
        version: 1,
        sourceDir: legacySrc,
        startedAt: new Date().toISOString(),
      });
      await writePrivateJsonAtomic(join(activeDst, "host-instance-id.json"), {
        version: 1,
        hostInstanceId: "c".repeat(64),
      });

      const resumed = await migrateLegacyPluginDataIfNeeded(activeDst, migResumeRoot);
      assert.equal(resumed.status, "migrated");
      const migratedScript = join(activeDst, "trash", "tr-001", "payload", "run.sh");
      assert.equal(await readFile(migratedScript, "utf8"), "#!/bin/sh\necho hi\n");
      if (process.platform !== "win32") {
        const stExec = await lstat(migratedScript);
        assert.equal(stExec.mode & 0o777, 0o755, "Migrated trash payload must preserve executable mode!");
      }
      if (migSymlinkOk) {
        const migratedLink = join(activeDst, "trash", "tr-001", "payload", "run-link");
        assert.equal((await lstat(migratedLink)).isSymbolicLink(), true, "Migrated trash payload must preserve symlink verbatim!");
        assert.equal(await readlink(migratedLink), "run.sh");
      }
    } finally {
      await rm(migResumeRoot, { recursive: true, force: true });
    }

    // 13. HIGH #20: Unsafe existing leaf file inside valid 0700 dataDir fails closed with OwnerOnlyPermissionError!
    const leafDataDir = join(fx.root, "leaf-perm-data");
    const leafFile = join(leafDataDir, "operation-journal.json");
    await writePrivateJsonAtomic(leafFile, { version: 2, records: [] });
    if (process.platform !== "win32") {
      await chmod(leafFile, 0o644);
      await assert.rejects(() => readPrivateJson(leafFile), OwnerOnlyPermissionError);
      const symLeaf = join(leafDataDir, "sym-journal.json");
      await symlink(leafFile, symLeaf);
      await assert.rejects(() => readPrivateJson(symLeaf), OwnerOnlyPermissionError);
    } else {
      const systemRoot = process.env.SystemRoot?.trim() || "C:\\Windows";
      const icaclsExe = join(systemRoot, "System32", "icacls.exe");
      await execFileAsync(icaclsExe, [leafFile, "/grant", "*S-1-5-32-545:(R)"], {
        cwd: systemRoot,
        windowsHide: true,
      });
      await assert.rejects(() => readPrivateJson(leafFile), OwnerOnlyPermissionError);
    }

    // 14. Post-displacement journal failure during Job Copy Replace AND Trash Restore Replace MUST immediately
    //     roll back the displaced original file instead of stranding a hidden `.fileport-bak-*` file!
    const fx2 = await createIsolatedFixture();
    try {
      const s2 = await fx2.service.openSession("wks_demo");
      const srcDir = join(fx2.wsDir, "disp-src");
      const dstDir = join(fx2.wsDir, "disp-dst");
      await mkdir(srcDir, { recursive: true });
      await mkdir(dstDir, { recursive: true });
      await writeFile(join(srcDir, "target.txt"), "REPLACEMENT-COPY", "utf8");
      await writeFile(join(dstDir, "target.txt"), "ORIGINAL-JOB-TARGET", "utf8");
      const srcDirResolved = await fx2.service.fs.resolvePath(s2.session, srcDir);
      const dstDirResolved = await fx2.service.fs.resolvePath(s2.session, dstDir);
      const srcList = await fx2.service.fs.listDirectory({
        session: s2.session,
        dir: srcDirResolved.directory!.dir,
        limit: 50,
        hidden: false,
        sort: "name",
        direction: "asc",
        bypassCache: true,
      });
      const srcTarget = srcList.items.find((e) => e.name === "target.txt")!;
      const origUpsert = fx2.service.journal.upsertBatchItemEvidence.bind(fx2.service.journal);
      let failJobBackupCreatedOnce = true;
      fx2.service.journal.upsertBatchItemEvidence = async (op, item) => {
        if (item.phase === "backup_created" && failJobBackupCreatedOnce) {
          failJobBackupCreatedOnce = false;
          throw new Error("Simulated journal failure on job backup_created");
        }
        return origUpsert(op, item);
      };
      try {
        const repJob = await fx2.service.jobs.startCopyOrMove({
          mode: "copy",
          session: s2.session,
          entries: [srcTarget.id],
          destination: dstDirResolved.directory!.dir,
          policy: "replace",
          op: randomUUID(),
        });
        let repStatus = fx2.service.jobs.getStatus({ session: s2.session, jobId: repJob.jobId, limit: 20 });
        for (let i = 0; i < 120 && repStatus.status === "running"; i += 1) {
          await new Promise((r) => setTimeout(r, 25));
          repStatus = fx2.service.jobs.getStatus({ session: s2.session, jobId: repJob.jobId, limit: 20 });
        }
        assert.equal(repStatus.status, "failed");
      } finally {
        fx2.service.journal.upsertBatchItemEvidence = origUpsert;
      }
      assert.equal(
        await readFile(join(dstDir, "target.txt"), "utf8"),
        "ORIGINAL-JOB-TARGET",
        "Job replace MUST roll back displaced original if backup_created journal write throws!",
      );

      // Trash Restore Replace: fail `updateEvidence(phase: "backup_created")` right after backup displacement!
      const trPath = join(fx2.wsDir, "restore-journal-fail.txt");
      const trCreated = await fx2.service.fs.createEntry({
        session: s2.session,
        parent: s2.initialDir.dir,
        kind: "file",
        name: "restore-journal-fail.txt",
        op: randomUUID(),
      });
      await writeFile(trPath, "TRASHED-VERSION", "utf8");
      const trSt = await lstat(trPath, { bigint: true });
      const trPut = await fx2.service.trash.put({
        session: s2.session,
        entries: [{ entry: trCreated.entry!.id, expectedRev: formatRevision(trSt) }],
        op: randomUUID(),
      });
      const trId = trPut.trashed[0].trashId;
      await writeFile(trPath, "LIVE-ORIGINAL-BEFORE-RESTORE", "utf8");

      const origExec = fx2.service.journal.executeIdempotent.bind(fx2.service.journal);
      let failTrashBackupCreatedOnce = true;
      fx2.service.journal.executeIdempotent = async (op, scope, payload, runner, initialEv, opts) =>
        origExec(
          op,
          scope,
          payload,
          (updateEv, markPub) =>
            runner(async (ev) => {
              if (scope === "trash.restore" && ev.phase === "backup_created" && failTrashBackupCreatedOnce) {
                failTrashBackupCreatedOnce = false;
                throw new Error("Simulated journal failure on trash.restore backup_created");
              }
              return updateEv(ev);
            }, markPub),
          initialEv,
          opts,
        );
      try {
        await assert.rejects(
          () =>
            fx2.service.trash.restore({
              session: s2.session,
              trashId: trId,
              policy: "replace",
              op: randomUUID(),
            }),
          /Simulated journal failure on trash\.restore/,
        );
      } finally {
        fx2.service.journal.executeIdempotent = origExec;
      }
      assert.equal(
        await readFile(trPath, "utf8"),
        "LIVE-ORIGINAL-BEFORE-RESTORE",
        "Trash restore replace MUST immediately roll back displaced original if backup_created journal write throws!",
      );
    } finally {
      await fx2.cleanup();
    }
  } finally {
    await fx.cleanup();
  }
});

test("direct side editor readEntryText / writeEntryText atomic save and deleteEntriesPermanent safety", async () => {
  const fx = await createIsolatedFixture();
  try {
    const opened = await fx.service.openSession("wks_editor_del");
    const editPath = join(fx.wsDir, "editable.sh");
    await writeFile(editPath, "#!/bin/sh\necho v1\n", "utf8");
    if (process.platform !== "win32") {
      await chmod(editPath, 0o750);
    }
    const delDir = join(fx.wsDir, "disposable-dir");
    await mkdir(join(delDir, "nested"), { recursive: true });
    await writeFile(join(delDir, "nested", "leaf.txt"), "bye\n", "utf8");

    const listed = await fx.service.fs.listDirectory({
      session: opened.session,
      dir: opened.initialDir.dir,
      limit: 100,
      hidden: false,
      sort: "name",
      direction: "asc",
    });
    const editEntry = listed.items.find((i) => i.name === "editable.sh")!;
    const dirEntry = listed.items.find((i) => i.name === "disposable-dir")!;
    assert.ok(editEntry);
    assert.ok(dirEntry);

    // 1. Read text
    const readRes = await fx.service.fs.readEntryText(opened.session, editEntry.id, 1024 * 1024);
    assert.equal(readRes.mode, "text");
    assert.equal(readRes.content, "#!/bin/sh\necho v1\n");
    assert.equal(readRes.writable, true);

    // 2. Atomic write preserving executable mode
    const writeRes = await fx.service.fs.writeEntryText({
      session: opened.session,
      entry: editEntry.id,
      content: "#!/bin/sh\necho v2\n",
      expectedRev: readRes.revision,
      op: randomUUID(),
    });
    assert.equal(writeRes.status, "committed");
    assert.equal(await readFile(editPath, "utf8"), "#!/bin/sh\necho v2\n");
    if (process.platform !== "win32") {
      const stAfter = await stat(editPath);
      assert.equal(stAfter.mode & 0o777, 0o750, "writeEntryText must preserve existing POSIX mode");
    }

    // 3. Stale expectedRev returns revision_mismatch without clobbering disk content
    const staleWrite = await fx.service.fs.writeEntryText({
      session: opened.session,
      entry: editEntry.id,
      content: "#!/bin/sh\necho clobber\n",
      expectedRev: readRes.revision,
      op: randomUUID(),
    });
    assert.equal(staleWrite.status, "conflict");
    assert.equal(staleWrite.conflict?.code, "revision_mismatch");
    assert.equal(await readFile(editPath, "utf8"), "#!/bin/sh\necho v2\n");

    // 4. Permanent delete deletes regular file & nested folder cleanly
    const delRes = await fx.service.fs.deleteEntriesPermanent({
      session: opened.session,
      entries: [
        { entry: editEntry.id, expectedRev: writeRes.entry!.revision },
        { entry: dirEntry.id, expectedRev: dirEntry.revision },
      ],
      op: randomUUID(),
    });
    assert.equal(delRes.deletedCount, 2);
    assert.equal(delRes.conflicts.length, 0);
    await assert.rejects(() => lstat(editPath), { code: "ENOENT" });
    await assert.rejects(() => lstat(delDir), { code: "ENOENT" });

    // 5. Permanent delete refuses protected workspace root
    const wsStat = await lstat(fx.wsDir, { bigint: true });
    const protectedRes = await fx.service.fs.deleteEntriesPermanent({
      session: opened.session,
      entries: [{ entry: opened.initialDir.dir, expectedRev: formatRevision(wsStat) }],
      op: randomUUID(),
    });
    assert.equal(protectedRes.deletedCount, 0);
    assert.equal(protectedRes.conflicts[0]?.code, "protected_path");
  } finally {
    await fx.cleanup();
  }
});

test("Same-host cross-workspace entryCopy and entryMove succeed via sourceSession while rejecting cross-workspace caps without sourceSession", async () => {
  const fx = await createIsolatedFixture();
  try {
    const sA = await fx.service.openSession("wks_demo");
    const sB = await fx.service.openSession("wks_b");

    await writeFile(join(fx.wsDir, "shared-copy.txt"), "hello-cross-copy", "utf8");
    await mkdir(join(fx.wsDir, "move-bundle", "deep"), { recursive: true });
    await writeFile(join(fx.wsDir, "move-bundle", "deep", "note.txt"), "hello-cross-move", "utf8");

    const listA = await fx.service.fs.listDirectory({
      session: sA.session,
      dir: sA.initialDir.dir,
      limit: 100,
      hidden: false,
      sort: "name",
      direction: "asc",
    });
    const copyEntry = listA.items.find((i) => i.name === "shared-copy.txt")!;
    const moveDirEntry = listA.items.find((i) => i.name === "move-bundle")!;
    assert.ok(copyEntry);
    assert.ok(moveDirEntry);

    const waitJob = async (sess: string, jobId: string) => {
      for (let i = 0; i < 400; i += 1) {
        const st = fx.service.jobs.getStatus({ session: sess, jobId, limit: 100 });
        if (st.status !== "running") return st;
        await new Promise((r) => setTimeout(r, 50));
      }
      throw new Error("Timed out waiting for copy/move job");
    };

    // 1. Cross-workspace cap WITHOUT sourceSession MUST remain rejected (`boundary_denied`)!
    const deniedJob = await fx.service.jobs.startCopyOrMove({
      mode: "copy",
      session: sB.session,
      entries: [copyEntry.id],
      destination: sB.initialDir.dir,
      policy: "keepBoth",
      op: randomUUID(),
    });
    const deniedSt = await waitJob(sB.session, deniedJob.jobId);
    assert.equal(deniedSt.processedCount, 0);
    assert.equal(deniedSt.conflicts?.[0]?.code, "boundary_denied");

    // 2. Cross-workspace copy WITH sourceSession succeeds cleanly!
    const copyJob = await fx.service.jobs.startCopyOrMove({
      mode: "copy",
      session: sB.session,
      sourceSession: sA.session,
      entries: [copyEntry.id],
      destination: sB.initialDir.dir,
      policy: "keepBoth",
      op: randomUUID(),
    });
    const copySt = await waitJob(sB.session, copyJob.jobId);
    assert.equal(copySt.status, "completed");
    assert.equal(copySt.processedCount, 1);
    assert.equal(await readFile(join(fx.wsBDir, "shared-copy.txt"), "utf8"), "hello-cross-copy");
    assert.equal(await readFile(join(fx.wsDir, "shared-copy.txt"), "utf8"), "hello-cross-copy");

    // 3. Cross-workspace move of nested folder WITH sourceSession moves atomically and removes source!
    const moveJob = await fx.service.jobs.startCopyOrMove({
      mode: "move",
      session: sB.session,
      sourceSession: sA.session,
      entries: [moveDirEntry.id],
      destination: sB.initialDir.dir,
      policy: "keepBoth",
      op: randomUUID(),
    });
    const moveSt = await waitJob(sB.session, moveJob.jobId);
    assert.equal(moveSt.status, "completed");
    assert.equal(moveSt.processedCount, 1);
    assert.equal(await readFile(join(fx.wsBDir, "move-bundle", "deep", "note.txt"), "utf8"), "hello-cross-move");
    await assert.rejects(() => lstat(join(fx.wsDir, "move-bundle")), { code: "ENOENT" });
  } finally {
    await fx.cleanup();
  }
});
