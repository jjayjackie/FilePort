import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { lstat, mkdir, mkdtemp, readFile, realpath, rename, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { HostSettingsSchema, makeConflict, MutationConflictSchema, type HostSettings } from "../../shared/schemas";
import {
  createDisplacedBackupVerified,
  disposeVerifiedBackup,
  formatRevision,
  publishDirectoryNoReplace,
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
} from "../../server/storage";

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
    for (let i = 0; i < 50 && cpSt.status === "running"; i += 1) {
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
    await rm(volA, { recursive: true, force: true });
    await rm(volB, { recursive: true, force: true });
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

    await writeFile(
      join(fx.dataDir, "operation-journal.json"),
      JSON.stringify({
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
      }),
      "utf8",
    );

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
        await writeFile(
          join(legacy1, "host-instance-id.json"),
          JSON.stringify({ version: 1, hostInstanceId: "f".repeat(64) }),
          { mode: 0o600 },
        );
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
          await writeFile(join(legA, "host-instance-id.json"), JSON.stringify({ version: 1, hostInstanceId: "a".repeat(64) }), { mode: 0o600 });
          await writeFile(join(legB, "host-instance-id.json"), JSON.stringify({ version: 1, hostInstanceId: "b".repeat(64) }), { mode: 0o600 });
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
