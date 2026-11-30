import { execFile } from "node:child_process";
import { chmod, lstat, mkdir, open, readdir, readFile, realpath, unlink, writeFile } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { isValidSegmentName } from "../../shared/frames";
import type { ConflictPolicy, HostSettings } from "../../shared/schemas";
import { buildKeepBothName, copySingleFileAtomic, publishFileNoReplace, statOptional } from "../filesystem";
import type { RootManager } from "../roots";
import { ensurePrivateDir, randomCap } from "../storage";
import type { TransferManager } from "../transfers";
import type { DesktopLaunchEnvironment } from "./launch";

const execFileAsync = promisify(execFile);

export type OsClipboardSnapshot =
  | { kind: "empty" }
  | { kind: "unavailable"; reason?: string }
  | { kind: "files"; paths: string[] }
  | { kind: "image"; tempPngPath: string }
  | { kind: "text"; text: string };

export type OsClipboardReaderFn = (stagingDir: string) => Promise<OsClipboardSnapshot>;

export interface StagedClipboardItem {
  kind: "file" | "directory";
  relativeSegments: string[];
  size: number;
  transfer?: string;
  sha256?: string;
}

function encodePowerShellUtf16Base64(script: string): string {
  return Buffer.from(script, "utf16le").toString("base64");
}

function isJsonTextPayload(text: string): boolean {
  const trimmed = text.trim();
  if (trimmed.length < 2 || trimmed.length > 2 * 1024 * 1024) return false;
  if (!(trimmed.startsWith("{") && trimmed.endsWith("}")) && !(trimmed.startsWith("[") && trimmed.endsWith("]"))) {
    return false;
  }
  try {
    const parsed = JSON.parse(trimmed);
    return typeof parsed === "object" && parsed !== null;
  } catch {
    return false;
  }
}

export function formatClipboardTimestampName(ext: string, now = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  const stamp =
    `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-` +
    `${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  return `clipboard-${stamp}.${ext}`;
}

async function readDarwinClipboard(stagingDir: string): Promise<OsClipboardSnapshot> {
  const tempPngPath = join(stagingDir, `.fp-clip-${randomCap().slice(0, 16)}.png`);
  const jxa = [
    "ObjC.import('Foundation');",
    "ObjC.import('AppKit');",
    "function run(argv) {",
    "  var outPng = argv[0];",
    "  var pb = $.NSPasteboard.generalPasteboard;",
    "  var urls = pb.readObjectsForClassesOptions($([$.NSURL]), $({ NSPasteboardURLReadingFileURLsOnlyKey: true }));",
    "  if (urls && Number(urls.count) > 0) {",
    "    var paths = [];",
    "    for (var i = 0; i < Number(urls.count); i++) {",
    "      var u = urls.objectAtIndex(i);",
    "      if (u && u.isFileURL) {",
    "        var p = ObjC.unwrap(u.path);",
    "        if (p) paths.push(p);",
    "      }",
    "    }",
    "    if (paths.length > 0) return JSON.stringify({ kind: 'files', paths: paths });",
    "  }",
    "  var pngData = pb.dataForType('public.png');",
    "  if (pngData && Number(pngData.length) > 0) {",
    "    if (pngData.writeToFileAtomically(outPng, true)) {",
    "      return JSON.stringify({ kind: 'image' });",
    "    }",
    "  }",
    "  var tiffData = pb.dataForType('public.tiff');",
    "  if (tiffData && Number(tiffData.length) > 0) {",
    "    var rep = $.NSBitmapImageRep.imageRepWithData(tiffData);",
    "    if (rep) {",
    "      var conv = rep.representationUsingTypeProperties($.NSPNGFileType, $({}));",
    "      if (conv && Number(conv.length) > 0 && conv.writeToFileAtomically(outPng, true)) {",
    "        return JSON.stringify({ kind: 'image' });",
    "      }",
    "    }",
    "  }",
    "  var txt = pb.stringForType('public.utf8-plain-text');",
    "  if (txt) {",
    "    var str = ObjC.unwrap(txt);",
    "    if (typeof str === 'string' && str.length > 0) return JSON.stringify({ kind: 'text', text: str });",
    "  }",
    "  return JSON.stringify({ kind: 'empty' });",
    "}",
  ].join("\n");

  try {
    const { stdout } = await execFileAsync("/usr/bin/osascript", ["-l", "JavaScript", "-e", jxa, tempPngPath], {
      timeout: 6_000,
      maxBuffer: 8 * 1024 * 1024,
    });
    const parsed = JSON.parse(stdout.trim()) as { kind?: string; paths?: string[]; text?: string };
    if (parsed.kind === "files" && Array.isArray(parsed.paths) && parsed.paths.length > 0) {
      return { kind: "files", paths: parsed.paths.filter((p): p is string => typeof p === "string" && p.length > 0) };
    }
    if (parsed.kind === "image") {
      return { kind: "image", tempPngPath };
    }
    if (parsed.kind === "text" && typeof parsed.text === "string" && parsed.text.length > 0) {
      return { kind: "text", text: parsed.text };
    }
    return { kind: "empty" };
  } catch (error) {
    await unlink(tempPngPath).catch(() => {});
    return { kind: "unavailable", reason: error instanceof Error ? error.message : String(error) };
  }
}

async function readWindowsClipboard(stagingDir: string): Promise<OsClipboardSnapshot> {
  const token = randomCap().slice(0, 16);
  const metaPath = join(stagingDir, `.fp-clip-${token}.json`);
  const pngPath = join(stagingDir, `.fp-clip-${token}.png`);
  const txtPath = join(stagingDir, `.fp-clip-${token}.txt`);

  const metaB64 = Buffer.from(metaPath, "utf8").toString("base64");
  const pngB64 = Buffer.from(pngPath, "utf8").toString("base64");
  const txtB64 = Buffer.from(txtPath, "utf8").toString("base64");

  const ps = [
    "$ErrorActionPreference = 'Stop';",
    "Add-Type -AssemblyName System.Windows.Forms;",
    "Add-Type -AssemblyName System.Drawing;",
    `$metaPath = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${metaB64}'));`,
    `$pngPath = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${pngB64}'));`,
    `$txtPath = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${txtB64}'));`,
    "$utf8NoBom = New-Object System.Text.UTF8Encoding($false);",
    "$files = [System.Windows.Forms.Clipboard]::GetFileDropList();",
    "if ($files -and $files.Count -gt 0) {",
    "  $arr = @(); foreach ($f in $files) { if ($f) { $arr += [string]$f } };",
    "  $json = @{ kind = 'files'; paths = $arr } | ConvertTo-Json -Compress;",
    "  [System.IO.File]::WriteAllText($metaPath, $json, $utf8NoBom);",
    "} elseif ([System.Windows.Forms.Clipboard]::ContainsImage()) {",
    "  $img = [System.Windows.Forms.Clipboard]::GetImage();",
    "  if ($img) {",
    "    try { $img.Save($pngPath, [System.Drawing.Imaging.ImageFormat]::Png); } finally { $img.Dispose(); }",
    "    [System.IO.File]::WriteAllText($metaPath, '{\"kind\":\"image\"}', $utf8NoBom);",
    "  } else {",
    "    [System.IO.File]::WriteAllText($metaPath, '{\"kind\":\"empty\"}', $utf8NoBom);",
    "  }",
    "} elseif ([System.Windows.Forms.Clipboard]::ContainsText()) {",
    "  $txt = [System.Windows.Forms.Clipboard]::GetText();",
    "  if ($txt -and $txt.Length -gt 0) {",
    "    [System.IO.File]::WriteAllText($txtPath, $txt, $utf8NoBom);",
    "    [System.IO.File]::WriteAllText($metaPath, '{\"kind\":\"text\"}', $utf8NoBom);",
    "  } else {",
    "    [System.IO.File]::WriteAllText($metaPath, '{\"kind\":\"empty\"}', $utf8NoBom);",
    "  }",
    "} else {",
    "  [System.IO.File]::WriteAllText($metaPath, '{\"kind\":\"empty\"}', $utf8NoBom);",
    "}",
  ].join(" ");

  try {
    await execFileAsync(
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Sta", "-EncodedCommand", encodePowerShellUtf16Base64(ps)],
      { timeout: 8_000, windowsHide: true },
    );
    const metaRaw = await readFile(metaPath, "utf8");
    const parsed = JSON.parse(metaRaw) as { kind?: string; paths?: string[] };
    if (parsed.kind === "files" && Array.isArray(parsed.paths) && parsed.paths.length > 0) {
      return { kind: "files", paths: parsed.paths.filter((p): p is string => typeof p === "string" && p.length > 0) };
    }
    if (parsed.kind === "image") {
      return { kind: "image", tempPngPath: pngPath };
    }
    if (parsed.kind === "text") {
      const text = await readFile(txtPath, "utf8");
      if (text.length > 0) return { kind: "text", text };
    }
    return { kind: "empty" };
  } catch (error) {
    await unlink(pngPath).catch(() => {});
    return { kind: "unavailable", reason: error instanceof Error ? error.message : String(error) };
  } finally {
    await unlink(metaPath).catch(() => {});
    await unlink(txtPath).catch(() => {});
  }
}

function parseFileUriList(raw: string): string[] {
  const out: string[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed === "copy" || trimmed === "cut") continue;
    if (trimmed.startsWith("file://")) {
      try {
        out.push(fileURLToPath(trimmed));
      } catch {
        // Ignore malformed file URIs
      }
    }
  }
  return out;
}

async function readLinuxClipboard(stagingDir: string): Promise<OsClipboardSnapshot> {
  const tempPngPath = join(stagingDir, `.fp-clip-${randomCap().slice(0, 16)}.png`);
  const useWayland = Boolean(process.env.WAYLAND_DISPLAY);

  const runTool = async (cmd: string, args: string[], binary = false): Promise<Buffer | null> => {
    try {
      const res = await execFileAsync(cmd, args, {
        timeout: 4_000,
        maxBuffer: 32 * 1024 * 1024,
        encoding: binary ? "buffer" : "utf8",
      });
      return binary ? (res.stdout as unknown as Buffer) : Buffer.from(String(res.stdout), "utf8");
    } catch {
      return null;
    }
  };

  try {
    const typesBuf = useWayland
      ? await runTool("wl-paste", ["--list-types"])
      : await runTool("xclip", ["-selection", "clipboard", "-t", "TARGETS", "-o"]);
    if (!typesBuf) return { kind: "unavailable", reason: "Clipboard utility (wl-paste/xclip) unavailable" };

    const types = new Set(
      typesBuf
        .toString("utf8")
        .split(/\r?\n/)
        .map((t) => t.trim())
        .filter(Boolean),
    );

    const readMime = (mime: string, binary = false) =>
      useWayland
        ? runTool("wl-paste", ["--no-newline", "--type", mime], binary)
        : runTool("xclip", ["-selection", "clipboard", "-t", mime, "-o"], binary);

    if (types.has("text/uri-list") || types.has("x-special/gnome-copied-files")) {
      const mime = types.has("text/uri-list") ? "text/uri-list" : "x-special/gnome-copied-files";
      const buf = await readMime(mime);
      if (buf) {
        const paths = parseFileUriList(buf.toString("utf8"));
        if (paths.length > 0) return { kind: "files", paths };
      }
    }

    if (types.has("image/png")) {
      const png = await readMime("image/png", true);
      if (png && png.byteLength > 0) {
        await writeFile(tempPngPath, png, { mode: 0o600 });
        return { kind: "image", tempPngPath };
      }
    }

    const textMime = types.has("text/plain;charset=utf-8")
      ? "text/plain;charset=utf-8"
      : types.has("UTF8_STRING")
        ? "UTF8_STRING"
        : types.has("text/plain")
          ? "text/plain"
          : null;
    if (textMime) {
      const txtBuf = await readMime(textMime);
      const text = txtBuf ? txtBuf.toString("utf8") : "";
      if (text.length > 0) return { kind: "text", text };
    }

    return { kind: "empty" };
  } catch (error) {
    await unlink(tempPngPath).catch(() => {});
    return { kind: "unavailable", reason: error instanceof Error ? error.message : String(error) };
  }
}

export async function defaultReadOsClipboard(
  stagingDir: string,
  launchEnv: DesktopLaunchEnvironment,
): Promise<OsClipboardSnapshot> {
  if (!launchEnv.hasGuiSession()) {
    return { kind: "unavailable", reason: "No interactive GUI session" };
  }
  await ensurePrivateDir(stagingDir);
  if (launchEnv.platform === "darwin") return readDarwinClipboard(stagingDir);
  if (launchEnv.platform === "win32") return readWindowsClipboard(stagingDir);
  if (launchEnv.platform === "linux") return readLinuxClipboard(stagingDir);
  return { kind: "unavailable", reason: `Unsupported desktop platform: ${launchEnv.platform}` };
}

function isSameOrDescendantPath(ancestor: string, candidate: string): boolean {
  const normA = ancestor.replaceAll("\\", "/").replace(/\/+$/, "").toLowerCase();
  const normC = candidate.replaceAll("\\", "/").replace(/\/+$/, "").toLowerCase();
  if (!normA) return false;
  return normC === normA || normC.startsWith(`${normA}/`);
}

async function resolveUniqueChildName(destDir: string, desiredName: string, policy: ConflictPolicy): Promise<string | null> {
  if (!(await statOptional(join(destDir, desiredName)))) {
    return desiredName;
  }
  if (policy === "fail" || policy === "skip") return null;
  for (let attempt = 1; attempt <= 200; attempt += 1) {
    const candidate = buildKeepBothName(desiredName, attempt);
    if (!(await statOptional(join(destDir, candidate)))) {
      return candidate;
    }
  }
  return null;
}

async function writeAtomicTextFile(
  destPath: string,
  text: string,
  options: { beforePublish?: () => void } = {},
): Promise<void> {
  const tmpPath = join(destPath, "..", `.fileport-clip-${process.pid}-${randomCap().slice(0, 12)}`);
  let published = false;
  let fd: Awaited<ReturnType<typeof open>> | null = null;
  try {
    fd = await open(tmpPath, "wx", 0o600);
    await fd.writeFile(Buffer.from(text, "utf8"));
    await fd.sync().catch(() => {});
    await fd.close();
    fd = null;
    options.beforePublish?.();
    await publishFileNoReplace(tmpPath, destPath);
    published = true;
  } finally {
    if (fd) await fd.close().catch(() => {});
    if (!published) {
      await unlink(tmpPath).catch(() => {});
    }
  }
}

export class DesktopClipboardService {
  private readonly reader: OsClipboardReaderFn;

  constructor(
    private readonly roots: RootManager,
    private readonly transfers: TransferManager,
    private readonly launchEnv: DesktopLaunchEnvironment,
    private readonly getHostSettings: () => HostSettings,
    customReader?: OsClipboardReaderFn,
  ) {
    this.reader = customReader ?? ((dir) => defaultReadOsClipboard(dir, this.launchEnv));
  }

  private assertPublishAllowed(
    session: ReturnType<RootManager["requireHandle"]>["session"],
    targetPath: string,
    kind: "file" | "directory",
  ): void {
    const parent = dirname(targetPath);
    if (!this.roots.hasWriteAccess(session, parent) || !this.roots.hasWriteAccess(session, targetPath)) {
      throw new Error("Destination directory is read-only or write permission was revoked");
    }
    if (this.roots.isBlockedByReadPolicyForCreate(targetPath, kind)) {
      throw new Error("Destination path is blocked by a configured read-only host policy");
    }
  }

  private async collectProposedTreeDescendants(
    srcDir: string,
    relPrefix: string,
    maxEntries: number,
    out: Array<{ relPath: string; kind: "file" | "directory" | "symlink" }>,
  ): Promise<void> {
    if (out.length >= maxEntries) return;
    const children = await readdir(srcDir, { withFileTypes: true }).catch(() => []);
    for (const child of children) {
      if (out.length >= maxEntries) return;
      if (!isValidSegmentName(child.name)) continue;
      const full = join(srcDir, child.name);
      const st = await lstat(full, { bigint: true }).catch(() => null);
      if (!st || st.isSymbolicLink()) continue;
      const relPath = relPrefix ? `${relPrefix}/${child.name}` : child.name;
      if (st.isDirectory()) {
        out.push({ relPath, kind: "directory" });
        await this.collectProposedTreeDescendants(full, relPath, maxEntries, out);
      } else if (st.isFile()) {
        out.push({ relPath, kind: "file" });
      }
    }
  }

  private async copyTreeRecursive(
    session: ReturnType<RootManager["requireHandle"]>["session"],
    srcPath: string,
    destPath: string,
    budget: { remainingEntries: number; remainingBytes: number; skippedCount: number },
  ): Promise<boolean> {
    if (budget.remainingEntries <= 0) {
      budget.skippedCount += 1;
      return false;
    }
    const st = await lstat(srcPath, { bigint: true }).catch(() => null);
    if (!st || st.isSymbolicLink()) {
      budget.skippedCount += 1;
      return false;
    }
    if (st.isFile()) {
      const size = Number(st.size);
      if (size > budget.remainingBytes) {
        budget.skippedCount += 1;
        return false;
      }
      this.assertPublishAllowed(session, destPath, "file");
      budget.remainingEntries -= 1;
      budget.remainingBytes -= size;
      await copySingleFileAtomic(srcPath, destPath, Number(st.mode) & 0o777, {
        expectedSrcStat: st,
        beforePublish: () => this.assertPublishAllowed(session, destPath, "file"),
      });
      return true;
    }
    if (st.isDirectory()) {
      this.assertPublishAllowed(session, destPath, "directory");
      budget.remainingEntries -= 1;
      const desiredMode = Number(st.mode) & 0o777;
      // On POSIX, create read-only source directories (e.g. 0555 / 0000) with temporary owner-write bits
      // so non-root users can populate children, then restore exact source mode on every exit!
      const needsModeRestore = process.platform !== "win32" && (desiredMode & 0o700) !== 0o700;
      const createMode = process.platform === "win32" ? desiredMode || 0o755 : desiredMode | 0o700;
      await mkdir(destPath, { mode: createMode });
      let copyError: unknown = null;
      try {
        const children = await readdir(srcPath, { withFileTypes: true });
        for (const child of children) {
          if (!isValidSegmentName(child.name)) {
            budget.skippedCount += 1;
            continue;
          }
          await this.copyTreeRecursive(session, join(srcPath, child.name), join(destPath, child.name), budget);
        }
      } catch (err) {
        copyError = err;
        throw err;
      } finally {
        if (needsModeRestore) {
          if (copyError) {
            await chmod(destPath, desiredMode).catch(() => {});
          } else {
            await chmod(destPath, desiredMode);
          }
        }
      }
      return true;
    }
    budget.skippedCount += 1;
    return false;
  }

  async pasteIntoSession(input: {
    session: string;
    destination: string;
    policy: ConflictPolicy;
    ignoreIfTextEquals?: string;
    allowText: boolean;
    op: string;
  }): Promise<{
    status: "committed" | "unchanged_internal" | "empty" | "unavailable";
    count: number;
    createdNames: string[];
    skippedCount: number;
    reason?: string;
  }> {
    const destResolved = this.roots.requireHandle(input.session, input.destination);
    await this.roots.assertConfinedNoSymlinkAncestors(destResolved.session, destResolved.handle.lexicalPath);
    const destDir = await realpath(destResolved.handle.lexicalPath);
    const destStat = await lstat(destDir);
    if (!destStat.isDirectory()) {
      throw new Error("Destination must be a directory");
    }
    if (!this.roots.hasWriteAccess(destResolved.session, destDir)) {
      throw new Error("Destination directory is read-only");
    }

    const stagingDir = this.transfers.getStagingFallbackDir();
    await ensurePrivateDir(stagingDir);
    const snap = await this.reader(stagingDir);
    let tempToClean: string | null = snap.kind === "image" ? snap.tempPngPath : null;

    try {
      if (snap.kind === "unavailable") {
        return { status: "unavailable", count: 0, createdNames: [], skippedCount: 0, reason: snap.reason };
      }
      if (snap.kind === "empty") {
        return { status: "empty", count: 0, createdNames: [], skippedCount: 0 };
      }
      if (snap.kind === "text") {
        if (input.ignoreIfTextEquals !== undefined && snap.text === input.ignoreIfTextEquals) {
          return { status: "unchanged_internal", count: 0, createdNames: [], skippedCount: 0 };
        }
        if (!input.allowText || snap.text.length === 0) {
          return { status: "empty", count: 0, createdNames: [], skippedCount: 0 };
        }
        const ext = isJsonTextPayload(snap.text) ? "json" : "txt";
        const targetName = await resolveUniqueChildName(destDir, formatClipboardTimestampName(ext), "keepBoth");
        if (!targetName) {
          return { status: "empty", count: 0, createdNames: [], skippedCount: 1 };
        }
        const targetFull = join(destDir, targetName);
        this.assertPublishAllowed(destResolved.session, targetFull, "file");
        await writeAtomicTextFile(targetFull, snap.text, {
          beforePublish: () => this.assertPublishAllowed(destResolved.session, targetFull, "file"),
        });
        return { status: "committed", count: 1, createdNames: [targetName], skippedCount: 0 };
      }

      if (snap.kind === "image") {
        const targetName = await resolveUniqueChildName(destDir, formatClipboardTimestampName("png"), "keepBoth");
        if (!targetName) {
          return { status: "empty", count: 0, createdNames: [], skippedCount: 1 };
        }
        const targetFull = join(destDir, targetName);
        this.assertPublishAllowed(destResolved.session, targetFull, "file");
        await copySingleFileAtomic(snap.tempPngPath, targetFull, 0o644, {
          beforePublish: () => this.assertPublishAllowed(destResolved.session, targetFull, "file"),
        });
        return { status: "committed", count: 1, createdNames: [targetName], skippedCount: 0 };
      }

      // snap.kind === "files"
      const settings = this.getHostSettings();
      const budget = {
        remainingEntries: settings.maxRecursiveEntries,
        remainingBytes: settings.maxStagedBytes,
        skippedCount: 0,
      };
      let createdCount = 0;
      const createdNames: string[] = [];
      for (const rawPath of snap.paths) {
        const cleanName = basename(rawPath);
        if (!isValidSegmentName(cleanName)) {
          budget.skippedCount += 1;
          continue;
        }
        const realSrc = await realpath(rawPath).catch(() => null);
        if (!realSrc) {
          budget.skippedCount += 1;
          continue;
        }
        if (isSameOrDescendantPath(realSrc, destDir)) {
          budget.skippedCount += 1;
          continue;
        }
        const targetName = await resolveUniqueChildName(destDir, cleanName, input.policy === "fail" ? "keepBoth" : input.policy);
        if (!targetName) {
          budget.skippedCount += 1;
          continue;
        }
        const targetFull = join(destDir, targetName);
        const srcTopStat = await lstat(realSrc, { bigint: true }).catch(() => null);
        if (!srcTopStat || srcTopStat.isSymbolicLink()) {
          budget.skippedCount += 1;
          continue;
        }
        if (srcTopStat.isDirectory()) {
          const descendants: Array<{ relPath: string; kind: "file" | "directory" | "symlink" }> = [];
          await this.collectProposedTreeDescendants(realSrc, "", settings.maxRecursiveEntries, descendants);
          this.roots.assertTreePathsNotBlockedByReadPolicy(targetFull, descendants);
        }
        const ok = await this.copyTreeRecursive(destResolved.session, realSrc, targetFull, budget);
        if (ok) {
          createdCount += 1;
          if (createdNames.length < 200) {
            createdNames.push(targetName);
          }
        }
      }
      if (createdCount === 0) {
        return { status: "empty", count: 0, createdNames: [], skippedCount: budget.skippedCount };
      }
      return {
        status: "committed",
        count: createdCount,
        createdNames,
        skippedCount: budget.skippedCount,
      };
    } finally {
      if (tempToClean) {
        const pathToUnlink = tempToClean;
        tempToClean = null;
        await unlink(pathToUnlink).catch(() => {});
      }
    }
  }

  async stageForRemoteUpload(input: {
    ignoreIfTextEquals?: string;
    allowText: boolean;
  }): Promise<{
    status: "staged" | "unchanged_internal" | "empty" | "unavailable";
    items: StagedClipboardItem[];
    skippedCount: number;
    reason?: string;
  }> {
    const stagingDir = this.transfers.getStagingFallbackDir();
    await ensurePrivateDir(stagingDir);
    const snap = await this.reader(stagingDir);

    if (snap.kind === "unavailable") {
      return { status: "unavailable", items: [], skippedCount: 0, reason: snap.reason };
    }
    if (snap.kind === "empty") {
      return { status: "empty", items: [], skippedCount: 0 };
    }
    if (snap.kind === "text") {
      if (input.ignoreIfTextEquals !== undefined && snap.text === input.ignoreIfTextEquals) {
        return { status: "unchanged_internal", items: [], skippedCount: 0 };
      }
      if (!input.allowText || snap.text.length === 0) {
        return { status: "empty", items: [], skippedCount: 0 };
      }
      const ext = isJsonTextPayload(snap.text) ? "json" : "txt";
      const displayName = formatClipboardTimestampName(ext);
      const tmpTxt = join(stagingDir, `.fp-stage-txt-${randomCap().slice(0, 16)}.${ext}`);
      await writeFile(tmpTxt, Buffer.from(snap.text, "utf8"), { mode: 0o600 });
      try {
        const lease = await this.transfers.createClipboardFileLease(tmpTxt, {
          cleanupTempOnClose: true,
          displayName,
        });
        return {
          status: "staged",
          items: [
            {
              kind: "file",
              relativeSegments: [displayName],
              size: lease.totalSize,
              transfer: lease.transfer,
              sha256: lease.sha256,
            },
          ],
          skippedCount: 0,
        };
      } catch (error) {
        await unlink(tmpTxt).catch(() => {});
        throw error;
      }
    }

    if (snap.kind === "image") {
      const displayName = formatClipboardTimestampName("png");
      try {
        const lease = await this.transfers.createClipboardFileLease(snap.tempPngPath, {
          cleanupTempOnClose: true,
          displayName,
        });
        return {
          status: "staged",
          items: [
            {
              kind: "file",
              relativeSegments: [displayName],
              size: lease.totalSize,
              transfer: lease.transfer,
              sha256: lease.sha256,
            },
          ],
          skippedCount: 0,
        };
      } catch (error) {
        await unlink(snap.tempPngPath).catch(() => {});
        throw error;
      }
    }

    // snap.kind === "files"
    const settings = this.getHostSettings();
    const maxItems = Math.min(2000, settings.maxRecursiveEntries);
    const items: StagedClipboardItem[] = [];
    let remainingBytes = settings.maxStagedBytes;
    let skippedCount = 0;

    const walkForStage = async (absPath: string, relSegments: string[]): Promise<void> => {
      if (items.length >= maxItems || relSegments.length > 64) {
        skippedCount += 1;
        return;
      }
      const st = await lstat(absPath, { bigint: true }).catch(() => null);
      if (!st || st.isSymbolicLink()) {
        skippedCount += 1;
        return;
      }
      if (st.isFile()) {
        const size = Number(st.size);
        if (size > remainingBytes) {
          skippedCount += 1;
          return;
        }
        remainingBytes -= size;
        const lease = await this.transfers.createClipboardFileLease(absPath, {
          displayName: relSegments[relSegments.length - 1],
        });
        items.push({
          kind: "file",
          relativeSegments: relSegments,
          size: lease.totalSize,
          transfer: lease.transfer,
          sha256: lease.sha256,
        });
        return;
      }
      if (st.isDirectory()) {
        items.push({ kind: "directory", relativeSegments: relSegments, size: 0 });
        const children = await readdir(absPath, { withFileTypes: true }).catch(() => []);
        for (const child of children) {
          if (!isValidSegmentName(child.name)) {
            skippedCount += 1;
            continue;
          }
          await walkForStage(join(absPath, child.name), [...relSegments, child.name]);
        }
        return;
      }
      skippedCount += 1;
    };

    for (const rawPath of snap.paths) {
      const name = basename(rawPath);
      if (!isValidSegmentName(name)) {
        skippedCount += 1;
        continue;
      }
      const realSrc = await realpath(rawPath).catch(() => null);
      if (!realSrc) {
        skippedCount += 1;
        continue;
      }
      await walkForStage(realSrc, [name]);
    }

    if (items.length === 0) {
      return { status: "empty", items: [], skippedCount };
    }
    return { status: "staged", items, skippedCount };
  }
}
