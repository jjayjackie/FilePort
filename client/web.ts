import { Platform } from "react-native";
import { decodeBase64, DOWNLOAD_BLOB_LIMIT_BYTES, isValidSegmentName } from "../shared/frames";
import type {
  DesktopActionKind,
  DesktopExecuteResult,
  DiscoveredMount,
  EntryKind,
  FileEntry,
  HostCapabilities,
  HostOs,
  LinkTargetKind,
  MountMapping,
  MutationConflict,
  PlatformFlavor,
  RemoteShellFlavor,
} from "../shared/schemas";

/**
 * Guarded browser/DOM adapter for Desktop (Electron) and Web Paseo clients.
 * Every browser global is feature-detected behind structural interfaces so `tsconfig.json`
 * stays free of `lib: ["DOM"]` and React Native iOS/Android degrades cleanly.
 */

interface WebStorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface BrowserFileLike {
  readonly name: string;
  readonly size: number;
  readonly type?: string;
  readonly webkitRelativePath?: string;
  /** Optional expected SHA-256 hex digest (e.g. staged clipboard lease) verified before remote commit. */
  readonly expectedSha256?: string;
  /** Optional pre-upload preparation hook (validates 0-byte remote source revision/size before commit). */
  prepare?(): Promise<void>;
  slice(start?: number, end?: number): { arrayBuffer(): Promise<ArrayBuffer> };
  /** Optional cleanup hook called ONLY when the upload reaches a terminal phase or is cancelled/disposed. */
  close?(): Promise<void> | void;
}

export interface DroppedUploadItem {
  kind: "file" | "directory";
  /** Clean validated path segments relative to the drop destination directory. */
  relativeSegments: string[];
  file?: BrowserFileLike;
}

export interface DropCollectionResult {
  items: DroppedUploadItem[];
  skippedCount: number;
}

export interface DesktopInfoSnapshot {
  capabilities: HostCapabilities;
  selfServerId: string | null;
  connectedHosts: Array<{
    serverId: string;
    label: string | null;
    targetDescription: string;
  }>;
}

export interface DesktopExecuteRequest {
  mode?: "local_workspace" | "remote_mount";
  localSession?: string;
  localTargetCap?: string;
  remoteHostId?: string;
  remoteHostName?: string;
  remoteHomePath?: string | null;
  sshTargetHint?: string;
  remotePath?: string;
  remoteParentDir?: string;
  remoteFlavor?: PlatformFlavor;
  remoteShellFlavor?: RemoteShellFlavor;
  targetKind?: EntryKind;
  action: DesktopActionKind;
  preferredMappingId?: string;
  preferredLocalPath?: string;
  terminalId?: string;
}

export interface CrossHostWorkspaceRpc {
  sessionOpen(workspaceId: string): Promise<{ session: string; initialDir: { dir: string; displayPath: string } }>;
  dirResolvePath(
    session: string,
    path: string,
  ): Promise<{ status: "ok" | "boundary" | "not_found"; directory?: { dir: string; displayPath: string } }>;
  dirList(
    session: string,
    dir: string,
    cursor?: string,
    exactName?: string,
  ): Promise<{ items: FileEntry[]; nextCursor: string | null }>;
  downloadPrepare(input: {
    session: string;
    entry: string;
    expectedRev: string;
    format: "file" | "tar";
    op: string;
  }): Promise<{ jobId: string }>;
  jobStatus(
    session: string,
    jobId: string,
  ): Promise<{
    status: "running" | "completed" | "cancelled" | "failed";
    preparedDownload?: {
      transfer: string;
      fileName: string;
      mimeType: string;
      totalSize: number;
      sha256: string;
    };
    error?: string;
  }>;
  downloadRead(transfer: string, offset: number, length: number): Promise<Uint8Array>;
  downloadRead64(
    transfer: string,
    offset: number,
    length: number,
  ): Promise<{ data: string; bytesRead: number; eof: boolean }>;
  downloadClose(transfer: string): Promise<void>;
  entryReadText?(
    session: string,
    entry: string,
    maxBytes?: number,
  ): Promise<{
    mode: "text" | "binary";
    content: string;
    revision: string;
    size: number;
    truncated: boolean;
    writable: boolean;
  }>;
  trashPut(
    session: string,
    entries: Array<{
      entry: string;
      expectedRev: string;
      expectedTree?: Array<{
        relativePath: string;
        kind: "file" | "directory" | "link" | "other";
        expectedRev: string;
      }>;
    }>,
    op: string,
  ): Promise<{ pending?: boolean; trashedCount?: number; conflicts: MutationConflict[] }>;
  opStatus(
    session: string,
    op: string,
  ): Promise<{
    found: boolean;
    receipt?: { status: string };
    trashPut?: { trashedCount: number; conflictsCount: number };
  }>;
}

export interface RegisteredDesktopHostBridge {
  key: string;
  hostId?: string;
  label?: string;
  cachedInfo: DesktopInfoSnapshot | null;
  workspaceRpc?: CrossHostWorkspaceRpc;
  refreshInfo(): Promise<DesktopInfoSnapshot | null>;
  executeDesktop(input: DesktopExecuteRequest): Promise<DesktopExecuteResult>;
  discoverMounts(forceRefresh?: boolean): Promise<{
    mounts: DiscoveredMount[];
    scannedAt: string;
    capabilities: HostCapabilities;
  }>;
  listMappings(): Promise<{ revision: string; mappings: MountMapping[] }>;
  saveMapping(
    expectedRevision: string,
    mapping: MountMapping,
  ): Promise<{
    status: "saved" | "conflict";
    revision: string;
    mappings: MountMapping[];
    error?: string;
  }>;
  removeMapping(
    expectedRevision: string,
    mappingId: string,
  ): Promise<{
    status: "saved" | "conflict";
    revision: string;
    mappings: MountMapping[];
    error?: string;
  }>;
  stageClipboard?(input: {
    ignoreIfTextEquals?: string;
    allowText?: boolean;
  }): Promise<{
    status: "staged" | "unchanged_internal" | "empty" | "unavailable";
    items: Array<{
      kind: "file" | "directory";
      relativeSegments: string[];
      size: number;
      transfer?: string;
      sha256?: string;
    }>;
    skippedCount: number;
    reason?: string;
  }>;
  /** Read-only OS clipboard staging for zero-local-plugin desktop bridges; publishes via remote TransferQueue + targetCap. */
  readLocalClipboardItems?(input: {
    ignoreIfTextEquals?: string;
  }): Promise<{
    status: "staged" | "unchanged_internal" | "empty" | "unavailable";
    items: DroppedUploadItem[];
    skippedCount: number;
    reason?: string;
  }>;
}

export interface SharedFileClipboardState {
  mode: "copy" | "cut";
  hostId: string;
  hostLabel: string;
  sourceWorkspaceId: string;
  sourceSession: string;
  sourceParentPath: string;
  entries: FileEntry[];
  copiedAtMs: number;
  systemClipboardEcho?: string;
}

export interface ExtractedClipboardPayload {
  items: DroppedUploadItem[];
  skippedCount: number;
  hasOnlyGenericImage: boolean;
  plainText: string;
  htmlText: string;
  uriListText: string;
}

export interface InternalDragPayload {
  sourceHostId: string;
  sourceHostLabel: string;
  sourceWorkspaceId: string;
  sourceSession: string;
  sourceParentPath: string;
  entries: FileEntry[];
}

export interface CachedHostCapabilitiesMeta {
  hostId: string;
  label: string;
  homePath: string | null;
  hostname: string | null;
  os: HostOs;
  pathFlavor: PlatformFlavor;
  workspaceRootPath?: string | null;
}

interface RectLike {
  left: number;
  top: number;
  width: number;
  height: number;
}

interface EventTargetLike {
  addEventListener(type: string, listener: (event: unknown) => void, options?: boolean | { capture?: boolean }): void;
  removeEventListener(type: string, listener: (event: unknown) => void, options?: boolean | { capture?: boolean }): void;
  getBoundingClientRect?(): RectLike;
  querySelector?(selector: string): { click?(): void } | null;
  contains?(other: unknown): boolean;
  setAttribute?(name: string, value: string): void;
  getAttribute?(name: string): string | null;
  parentElement?: EventTargetLike | null;
  activeElement?: EventTargetLike | null;
  draggable?: boolean;
  tagName?: string;
  isContentEditable?: boolean;
}

interface DataTransferItemLike {
  kind?: string;
  type?: string;
  getAsFile?(): BrowserFileLike | null;
  webkitGetAsEntry?(): FileSystemEntryLike | null;
  getAsFileSystemHandle?(): Promise<FileSystemHandleLike | null>;
}

interface FileSystemEntryLike {
  readonly isFile: boolean;
  readonly isDirectory: boolean;
  readonly name: string;
  file?(success: (file: BrowserFileLike) => void, error?: (err: unknown) => void): void;
  createReader?(): {
    readEntries(success: (entries: FileSystemEntryLike[]) => void, error?: (err: unknown) => void): void;
  };
}

interface FileSystemHandleLike {
  readonly kind: "file" | "directory";
  readonly name: string;
  getFile?(): Promise<BrowserFileLike>;
  values?(): AsyncIterable<FileSystemHandleLike>;
}

interface DragEventLike {
  preventDefault(): void;
  stopPropagation(): void;
  altKey?: boolean;
  ctrlKey?: boolean;
  shiftKey?: boolean;
  metaKey?: boolean;
  relatedTarget?: unknown;
  dataTransfer?: {
    types?: ArrayLike<string>;
    items?: ArrayLike<DataTransferItemLike>;
    files?: ArrayLike<BrowserFileLike>;
    dropEffect?: string;
    effectAllowed?: string;
    setData?(format: string, data: string): void;
    getData?(format: string): string;
  } | null;
  target?: EventTargetLike | null;
}

interface ClipboardEventLike {
  preventDefault(): void;
  stopPropagation?(): void;
  clipboardData?: {
    types?: ArrayLike<string>;
    items?: ArrayLike<DataTransferItemLike>;
    files?: ArrayLike<BrowserFileLike>;
    getData?(format: string): string;
  } | null;
  target?: EventTargetLike | null;
}

interface KeyboardEventLike {
  key: string;
  code?: string;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  preventDefault(): void;
  stopPropagation(): void;
  target?: EventTargetLike | null;
}

interface MouseEventLike {
  preventDefault(): void;
  stopPropagation(): void;
  clientX: number;
  clientY: number;
  button?: number;
  target?: EventTargetLike | null;
}

interface WheelEventLike {
  target?: EventTargetLike | null;
}

interface WritableStreamLike {
  write(data: Uint8Array): Promise<void>;
  close(): Promise<void>;
  abort?(): Promise<void>;
}

export interface SavePickerHandleLike {
  createWritable(): Promise<WritableStreamLike>;
}

interface WindowLike {
  showSaveFilePicker?(options: { suggestedName: string }): Promise<SavePickerHandleLike>;
  showDirectoryPicker?(): Promise<FileSystemHandleLike>;
  URL?: {
    createObjectURL(blob: unknown): string;
    revokeObjectURL(url: string): void;
  };
  Blob?: new (parts: Uint8Array[], options?: { type?: string }) => unknown;
}

interface DocumentLike {
  createElement(tag: string): Record<string, unknown>;
  body?: {
    appendChild(el: unknown): void;
    removeChild(el: unknown): void;
  };
}

interface ClipboardItemLike {
  readonly types?: readonly string[];
  getType(type: string): Promise<{ arrayBuffer(): Promise<ArrayBuffer>; text?(): Promise<string> }>;
}

interface NavigatorLike {
  platform?: string;
  userAgent?: string;
  clipboard?: {
    read?(): Promise<ClipboardItemLike[]>;
    readText?(): Promise<string>;
    writeText?(text: string): Promise<void>;
  };
}

const STORAGE_PREFIX = "file-port:v1:";

function getLocalStorage(): WebStorageLike | null {
  try {
    const store = (globalThis as { localStorage?: WebStorageLike }).localStorage;
    return store && typeof store.getItem === "function" && typeof store.setItem === "function" ? store : null;
  } catch {
    return null;
  }
}

export function isWebPlatform(): boolean {
  return Platform.OS === "web";
}

export function detectClientMacLike(): boolean {
  try {
    const nav = (globalThis as { navigator?: NavigatorLike }).navigator;
    const raw = `${nav?.platform ?? ""} ${nav?.userAgent ?? ""}`.toLowerCase();
    return raw.includes("mac");
  } catch {
    return false;
  }
}

export function detectClientWindowsLike(): boolean {
  try {
    const nav = (globalThis as { navigator?: NavigatorLike }).navigator;
    const raw = `${nav?.platform ?? ""} ${nav?.userAgent ?? ""}`.toLowerCase();
    return raw.includes("win");
  } catch {
    return false;
  }
}

export function readStoredJson<T>(key: string): T | null {
  const store = getLocalStorage();
  if (!store) return null;
  try {
    const raw = store.getItem(`${STORAGE_PREFIX}${key}`);
    return raw ? (JSON.parse(raw) as T) : null;
  } catch {
    return null;
  }
}

export function writeStoredJson(key: string, value: unknown): void {
  const store = getLocalStorage();
  if (!store) return;
  try {
    store.setItem(`${STORAGE_PREFIX}${key}`, JSON.stringify(value));
  } catch {
    // Ignore storage quota or private-mode failures.
  }
}

export function removeStoredKey(key: string): void {
  const store = getLocalStorage();
  if (!store) return;
  try {
    store.removeItem(`${STORAGE_PREFIX}${key}`);
  } catch {
    // Ignore storage removal errors.
  }
}

/**
 * Pure floating context menu coordinate clamper: guarantees the menu stays completely inside the
 * panel bounds when right-clicking near the right or bottom edges (flips/clamps cleanly like VS Code).
 */
export function clampFloatingMenuPosition(input: {
  anchorX: number;
  anchorY: number;
  menuWidth: number;
  menuHeight: number;
  containerWidth: number;
  containerHeight: number;
  margin?: number;
}): { left: number; top: number; maxHeight: number } {
  const margin = input.margin ?? 6;
  const maxWidth = Math.max(160, input.containerWidth - margin * 2);
  const effectiveWidth = Math.min(input.menuWidth, maxWidth);
  const maxHeight = Math.max(160, input.containerHeight - margin * 2);
  const effectiveHeight = Math.min(input.menuHeight, maxHeight);

  let left = input.anchorX;
  if (left + effectiveWidth + margin > input.containerWidth) {
    left = Math.max(margin, input.anchorX - effectiveWidth);
  }
  if (left + effectiveWidth + margin > input.containerWidth) {
    left = Math.max(margin, input.containerWidth - effectiveWidth - margin);
  }
  left = Math.max(margin, left);

  let top = input.anchorY;
  if (top + effectiveHeight + margin > input.containerHeight) {
    top = Math.max(margin, input.anchorY - effectiveHeight);
  }
  if (top + effectiveHeight + margin > input.containerHeight) {
    top = Math.max(margin, input.containerHeight - effectiveHeight - margin);
  }
  top = Math.max(margin, top);

  return { left: Math.round(left), top: Math.round(top), maxHeight: Math.round(maxHeight) };
}

/** Converts viewport pointer `(clientX, clientY)` into coordinates relative to `containerNode`. */
export function toContainerRelativeCoords(
  containerNode: unknown,
  clientX: number,
  clientY: number,
): { x: number; y: number } {
  const el = containerNode as EventTargetLike | null;
  if (el && typeof el.getBoundingClientRect === "function") {
    const rect = el.getBoundingClientRect();
    return {
      x: Math.max(0, clientX - rect.left),
      y: Math.max(0, clientY - rect.top),
    };
  }
  return { x: Math.max(0, clientX), y: Math.max(0, clientY) };
}

/** Triggers Paseo's native workspace file opener link inside a hidden `<Markdown>` container on Web/Electron. */
export function clickRenderedLinkInContainer(node: unknown): boolean {
  if (Platform.OS !== "web" || !node) return false;
  const el = node as EventTargetLike;
  if (typeof el.querySelector !== "function") return false;
  const target = el.querySelector('a, [role="link"]');
  if (target && typeof target.click === "function") {
    target.click();
    return true;
  }
  return false;
}

/** Alias for triggering Paseo's native `<Markdown>` file anchor click. */
export function triggerNativeFileAnchorClick(containerNode: unknown): boolean {
  return clickRenderedLinkInContainer(containerNode);
}

/** Attaches mouse hover enter/leave listeners to a React Native Web view node. */
export function attachHoverListener(
  node: unknown,
  onHoverChange: (hovered: boolean) => void,
): () => void {
  if (Platform.OS !== "web" || !node || typeof (node as EventTargetLike).addEventListener !== "function") {
    return () => {};
  }
  const el = node as EventTargetLike;
  const onEnter = () => onHoverChange(true);
  const onLeave = () => onHoverChange(false);
  el.addEventListener("pointerenter", onEnter);
  el.addEventListener("pointerleave", onLeave);
  return () => {
    el.removeEventListener("pointerenter", onEnter);
    el.removeEventListener("pointerleave", onLeave);
  };
}

/** Attaches background contextmenu handler for right-clicking empty space in the explorer tree. */
export function attachContainerContextMenu(
  node: unknown,
  onContextMenu: (coords: { x: number; y: number }) => void,
): () => void {
  if (Platform.OS !== "web" || !node || typeof (node as EventTargetLike).addEventListener !== "function") {
    return () => {};
  }
  const el = node as EventTargetLike;
  const onCtx = (raw: unknown) => {
    const ev = raw as MouseEventLike;
    if (isEditableElement(ev.target)) return;
    ev.preventDefault();
    ev.stopPropagation();
    onContextMenu({ x: ev.clientX, y: ev.clientY });
  };
  el.addEventListener("contextmenu", onCtx);
  return () => el.removeEventListener("contextmenu", onCtx);
}

/**
 * Suppresses Electron/Paseo's native Copy/Paste/Select All context menu anywhere inside the
 * FilePort Explorer panel (toolbar, breadcrumbs, margins, scrollbars) except inside editable inputs.
 */
export function attachPanelContextMenuGuard(containerNode: unknown): () => void {
  if (Platform.OS !== "web" || !containerNode || typeof (containerNode as EventTargetLike).addEventListener !== "function") {
    return () => {};
  }
  const el = containerNode as EventTargetLike;
  const onCtx = (raw: unknown) => {
    const ev = raw as MouseEventLike;
    if (isEditableElement(ev.target)) return;
    ev.preventDefault();
    ev.stopPropagation();
  };
  el.addEventListener("contextmenu", onCtx);
  return () => el.removeEventListener("contextmenu", onCtx);
}

/**
 * VS Code-style capture-phase dismissal for FloatingContextMenu on Web/Electron without any
 * pointer-blocking backdrop:
 * - Right-clicking another file row closes the prior menu in capture phase AND lets the target row's
 *   `contextmenu` handler immediately retarget the floating menu in 1 single click (zero native menu!).
 * - Right-clicking directly on the open menu suppresses the native Electron context menu.
 * - Left-clicking, scrolling, pressing Escape, or blurring outside the menu dismisses it immediately.
 */
export function attachFloatingMenuWebDismiss(menuNode: unknown, onClose: () => void): () => void {
  if (Platform.OS !== "web") return () => {};
  const doc = (globalThis as { document?: EventTargetLike }).document;
  const win = globalThis as unknown as EventTargetLike;
  if (!doc || typeof doc.addEventListener !== "function") return () => {};

  const isInsideMenu = (target: unknown): boolean => {
    if (!menuNode || !target) return false;
    if (menuNode === target) return true;
    return Boolean((menuNode as EventTargetLike).contains?.(target));
  };

  const onPointerDown = (raw: unknown) => {
    const ev = raw as MouseEventLike;
    if (isInsideMenu(ev.target)) return;
    // Left-click / touch outside closes the menu; right-click (button === 2) flows to target row's contextmenu.
    if ((ev.button ?? 0) === 0) {
      onClose();
    }
  };

  const onContextMenuCapture = (raw: unknown) => {
    const ev = raw as MouseEventLike;
    if (isInsideMenu(ev.target)) {
      ev.preventDefault();
      ev.stopPropagation();
      return;
    }
    // Dismiss current menu before target row's bubble-phase handler opens the new menu in the same event tick!
    onClose();
  };

  const onWheel = (raw: unknown) => {
    const ev = raw as WheelEventLike;
    if (!isInsideMenu(ev.target)) {
      onClose();
    }
  };

  const onKeyDown = (raw: unknown) => {
    const ev = raw as KeyboardEventLike;
    if (ev.key === "Escape") {
      ev.preventDefault();
      onClose();
    }
  };

  const onBlur = () => {
    onClose();
  };

  doc.addEventListener("pointerdown", onPointerDown, true);
  doc.addEventListener("contextmenu", onContextMenuCapture, true);
  doc.addEventListener("wheel", onWheel, true);
  doc.addEventListener("keydown", onKeyDown, true);
  if (typeof win.addEventListener === "function") {
    win.addEventListener("blur", onBlur);
  }

  return () => {
    doc.removeEventListener("pointerdown", onPointerDown, true);
    doc.removeEventListener("contextmenu", onContextMenuCapture, true);
    doc.removeEventListener("wheel", onWheel, true);
    doc.removeEventListener("keydown", onKeyDown, true);
    if (typeof win.removeEventListener === "function") {
      win.removeEventListener("blur", onBlur);
    }
  };
}

function isEditableElement(target: EventTargetLike | null | undefined): boolean {
  let cur: EventTargetLike | null | undefined = target;
  for (let depth = 0; cur && depth < 8; depth += 1) {
    const tag = typeof cur.tagName === "string" ? cur.tagName.toUpperCase() : "";
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(cur.isContentEditable)) {
      return true;
    }
    if (typeof cur.getAttribute === "function") {
      const ce = cur.getAttribute("contenteditable");
      if (ce === "" || ce === "true" || ce === "plaintext-only") return true;
      if (cur.getAttribute("role") === "textbox") return true;
    }
    cur = cur.parentElement;
  }
  return false;
}

function utf8EncodeToBytes(value: string): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < value.length; i += 1) {
    let code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < value.length) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = ((code - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
        i += 1;
      }
    }
    if (code <= 0x7f) {
      bytes.push(code);
    } else if (code <= 0x7ff) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code <= 0xffff) {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    } else {
      bytes.push(
        0xf0 | (code >> 18),
        0x80 | ((code >> 12) & 0x3f),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f),
      );
    }
  }
  return new Uint8Array(bytes);
}

/** Pure in-memory `BrowserFileLike` for clipboard images, screenshots, HTML images, and text snippets. */
export class MemoryBrowserFile implements BrowserFileLike {
  readonly name: string;
  readonly size: number;
  readonly type: string;
  private readonly bytes: Uint8Array;

  constructor(name: string, bytes: Uint8Array, type = "application/octet-stream") {
    this.name = name;
    this.bytes = bytes;
    this.size = bytes.byteLength;
    this.type = type;
  }

  slice(start = 0, end = this.size): { arrayBuffer(): Promise<ArrayBuffer> } {
    const s = Math.max(0, start);
    const e = Math.min(this.size, Math.max(s, end));
    const sub = this.bytes.slice(s, e);
    return {
      arrayBuffer: async () => sub.buffer.slice(sub.byteOffset, sub.byteOffset + sub.byteLength) as ArrayBuffer,
    };
  }
}

export function formatClipboardTimestampName(ext: string, now = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  const stamp =
    `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-` +
    `${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  const cleanExt = ext.replace(/[^a-z0-9]/gi, "").toLowerCase() || "bin";
  return `clipboard-${stamp}.${cleanExt}`;
}

function mimeToExt(mime: string | undefined): string {
  const lower = (mime ?? "").toLowerCase();
  if (lower.includes("png")) return "png";
  if (lower.includes("jpeg") || lower.includes("jpg")) return "jpg";
  if (lower.includes("webp")) return "webp";
  if (lower.includes("gif")) return "gif";
  if (lower.includes("bmp")) return "bmp";
  if (lower.includes("svg")) return "svg";
  return "bin";
}

const GENERIC_CLIPBOARD_IMAGE_RE = /^(?:image|pasted|clipboard|screenshot)\.(png|jpe?g|gif|webp|bmp|tiff?)$/i;

export function makeTextClipboardUploadItem(text: string, now = new Date()): DroppedUploadItem {
  let ext = "txt";
  const trimmed = text.trim();
  if (
    trimmed.length >= 2 &&
    trimmed.length <= 2 * 1024 * 1024 &&
    ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]")))
  ) {
    try {
      const parsed = JSON.parse(trimmed);
      if (typeof parsed === "object" && parsed !== null) ext = "json";
    } catch {
      // Keep .txt
    }
  }
  const name = formatClipboardTimestampName(ext, now);
  const bytes = utf8EncodeToBytes(text);
  return {
    kind: "file",
    relativeSegments: [name],
    file: new MemoryBrowserFile(name, bytes, ext === "json" ? "application/json" : "text/plain; charset=utf-8"),
  };
}

export function extractHtmlDataImageItem(html: string, now = new Date()): DroppedUploadItem | null {
  if (!html) return null;
  const match = /src=["'](data:image\/(png|jpeg|jpg|gif|webp);base64,([A-Za-z0-9+/=\s]+))["']/i.exec(html);
  if (!match) return null;
  const rawSubtype = match[2].toLowerCase();
  const ext = rawSubtype === "jpeg" ? "jpg" : rawSubtype;
  const b64 = match[3].replace(/\s+/g, "");
  try {
    const bytes = decodeBase64(b64, 32 * 1024 * 1024);
    if (bytes.byteLength === 0) return null;
    const name = formatClipboardTimestampName(ext, now);
    return {
      kind: "file",
      relativeSegments: [name],
      file: new MemoryBrowserFile(name, bytes, `image/${rawSubtype}`),
    };
  } catch {
    return null;
  }
}

export function syncSystemClipboardText(text: string): void {
  if (Platform.OS !== "web" || !text) return;
  try {
    const nav = (globalThis as { navigator?: NavigatorLike }).navigator;
    if (nav?.clipboard && typeof nav.clipboard.writeText === "function") {
      void nav.clipboard.writeText(text).catch(() => {});
    }
  } catch {
    // Ignore clipboard write restrictions
  }
}

/**
 * Synchronously captures all `ClipboardEvent.clipboardData` representations (files, directory handles/entries,
 * `Win+V` screenshots/images, rich HTML embedded images, `text/uri-list`, and plain text) BEFORE Chromium
 * invalidates `clipboardData`, then resolves them cleanly into an `ExtractedClipboardPayload`.
 */
export async function extractBrowserClipboardEvent(
  ev: ClipboardEventLike,
  now = new Date(),
): Promise<ExtractedClipboardPayload> {
  const dt = ev.clipboardData;
  const plainText = typeof dt?.getData === "function" ? dt.getData("text/plain") || "" : "";
  const htmlText = typeof dt?.getData === "function" ? dt.getData("text/html") || "" : "";
  const uriListText = typeof dt?.getData === "function" ? dt.getData("text/uri-list") || "" : "";

  const captured: CapturedDropItem[] = [];
  const rawFileNames: string[] = [];
  const dtItems = dt?.items;
  if (dtItems && dtItems.length > 0) {
    for (let i = 0; i < dtItems.length; i += 1) {
      const item = dtItems[i];
      if (!item || item.kind !== "file") continue;
      const flat = typeof item.getAsFile === "function" ? item.getAsFile() : null;
      if (flat?.name) rawFileNames.push(flat.name);
      captured.push({
        handlePromise:
          typeof item.getAsFileSystemHandle === "function"
            ? item.getAsFileSystemHandle().catch(() => null)
            : null,
        webkitEntry: typeof item.webkitGetAsEntry === "function" ? item.webkitGetAsEntry() : null,
        flatFile: flat,
      });
    }
  } else if (dt?.files) {
    for (let i = 0; i < dt.files.length; i += 1) {
      const flat = dt.files[i];
      if (!flat) continue;
      if (flat.name) rawFileNames.push(flat.name);
      captured.push({ handlePromise: null, webkitEntry: null, flatFile: flat });
    }
  }

  const resolved = await resolveCapturedDropItems(captured);
  let hasOnlyGenericImage = false;
  const items: DroppedUploadItem[] = [];
  let genericIdx = 0;

  if (resolved.items.length > 0) {
    const allGenericImgs = resolved.items.every(
      (it) =>
        it.kind === "file" &&
        it.relativeSegments.length === 1 &&
        (GENERIC_CLIPBOARD_IMAGE_RE.test(it.relativeSegments[0]) || !it.file?.name),
    );
    hasOnlyGenericImage = allGenericImgs && (plainText.trim().length > 0 || uriListText.trim().length > 0);
    for (const it of resolved.items) {
      if (
        it.kind === "file" &&
        it.relativeSegments.length === 1 &&
        it.file &&
        (GENERIC_CLIPBOARD_IMAGE_RE.test(it.relativeSegments[0]) || !isValidSegmentName(it.relativeSegments[0]))
      ) {
        const extMatch = GENERIC_CLIPBOARD_IMAGE_RE.exec(it.relativeSegments[0]);
        const ext = extMatch ? extMatch[1].toLowerCase().replace("jpeg", "jpg") : mimeToExt(it.file.type);
        const base = formatClipboardTimestampName(ext, now);
        const finalName = genericIdx === 0 ? base : base.replace(`.${ext}`, `-${genericIdx}.${ext}`);
        genericIdx += 1;
        const origFile = it.file;
        items.push({
          kind: "file",
          relativeSegments: [finalName],
          file: {
            name: finalName,
            size: origFile.size,
            type: origFile.type,
            slice: (s, e) => origFile.slice(s, e),
          },
        });
      } else {
        items.push(it);
      }
    }
  } else if (htmlText) {
    const htmlImg = extractHtmlDataImageItem(htmlText, now);
    if (htmlImg) {
      items.push(htmlImg);
    }
  }

  return {
    items,
    skippedCount: resolved.skippedCount,
    hasOnlyGenericImage: hasOnlyGenericImage && rawFileNames.length > 0,
    plainText,
    htmlText,
    uriListText,
  };
}

/**
 * Reads the OS system clipboard via the Async Clipboard API (`navigator.clipboard.read()` / `readText()`),
 * enabling Right-Click -> Paste for screenshots, copied images, rich HTML images, and `Win+V` / macOS app text.
 */
export async function readAsyncSystemClipboard(now = new Date()): Promise<ExtractedClipboardPayload> {
  const empty: ExtractedClipboardPayload = {
    items: [],
    skippedCount: 0,
    hasOnlyGenericImage: false,
    plainText: "",
    htmlText: "",
    uriListText: "",
  };
  if (Platform.OS !== "web") return empty;
  const nav = (globalThis as { navigator?: NavigatorLike }).navigator;
  if (!nav?.clipboard) return empty;

  let plainText = "";
  let htmlText = "";
  let uriListText = "";
  const items: DroppedUploadItem[] = [];

  if (typeof nav.clipboard.read === "function") {
    try {
      const clipItems = await nav.clipboard.read();
      let imgIndex = 0;
      for (const clipItem of clipItems) {
        const types = clipItem.types ?? [];
        const imgType = types.find((t) =>
          t === "image/png" || t === "image/jpeg" || t === "image/webp" || t === "image/gif",
        );
        if (imgType) {
          try {
            const blob = await clipItem.getType(imgType);
            const buf = await blob.arrayBuffer();
            if (buf.byteLength > 0) {
              const ext = mimeToExt(imgType);
              const base = formatClipboardTimestampName(ext, now);
              const name = imgIndex === 0 ? base : base.replace(`.${ext}`, `-${imgIndex}.${ext}`);
              imgIndex += 1;
              items.push({
                kind: "file",
                relativeSegments: [name],
                file: new MemoryBrowserFile(name, new Uint8Array(buf), imgType),
              });
            }
          } catch {
            // Ignore unreadable clipboard image blob
          }
        }
        if (!htmlText && types.includes("text/html")) {
          try {
            const blob = await clipItem.getType("text/html");
            htmlText = typeof blob.text === "function" ? await blob.text() : "";
          } catch {
            // Ignore
          }
        }
        if (!uriListText && types.includes("text/uri-list")) {
          try {
            const blob = await clipItem.getType("text/uri-list");
            uriListText = typeof blob.text === "function" ? await blob.text() : "";
          } catch {
            // Ignore
          }
        }
        if (!plainText && types.includes("text/plain")) {
          try {
            const blob = await clipItem.getType("text/plain");
            plainText = typeof blob.text === "function" ? await blob.text() : "";
          } catch {
            // Ignore
          }
        }
      }
    } catch {
      // Fall back to readText() when clipboard.read() permission is denied or unsupported
    }
  }

  if (items.length === 0 && htmlText) {
    const htmlImg = extractHtmlDataImageItem(htmlText, now);
    if (htmlImg) items.push(htmlImg);
  }

  if (!plainText && typeof nav.clipboard.readText === "function") {
    try {
      plainText = (await nav.clipboard.readText()) || "";
    } catch {
      // Ignore permission errors
    }
  }

  return {
    items,
    skippedCount: 0,
    hasOnlyGenericImage: items.length > 0 && (plainText.trim().length > 0 || uriListText.trim().length > 0),
    plainText,
    htmlText,
    uriListText,
  };
}

const INTERNAL_DRAG_MIME = "application/x-fileport-entries";

function hasInternalDragType(dt: DragEventLike["dataTransfer"]): boolean {
  if (!dt?.types) return false;
  for (let i = 0; i < dt.types.length; i += 1) {
    if (dt.types[i] === INTERNAL_DRAG_MIME) return true;
  }
  return false;
}

function readInternalDragPayloadFromEvent(ev: DragEventLike): InternalDragPayload | null {
  const active = getActiveInternalDrag();
  if (active) return active;
  if (typeof ev.dataTransfer?.getData === "function") {
    try {
      const raw = ev.dataTransfer.getData(INTERNAL_DRAG_MIME);
      if (raw) {
        const parsed = JSON.parse(raw) as InternalDragPayload;
        if (parsed && typeof parsed.sourceHostId === "string" && Array.isArray(parsed.entries)) {
          return parsed;
        }
      }
    } catch {
      // Ignore malformed external drag data
    }
  }
  return null;
}

function normalizeComparablePath(raw: string): string {
  const trimmed = raw.trim().replaceAll("\\", "/");
  const stripped = trimmed.replace(/\/+$/, "");
  return stripped.length > 0 ? stripped : "/";
}

/**
 * Pure guard deciding whether `payload` can meaningfully and safely drop into `(targetHostId, targetDirPath)`:
 * - Rejects dropping onto the exact same parent directory on the same host (no-op)
 * - Rejects dropping a folder onto itself or any of its descendants on the same host
 * - Always permits cross-host and cross-workspace drops!
 */
export function canDropInternalPayload(
  payload: InternalDragPayload,
  targetHostId: string,
  targetDirPath: string,
): boolean {
  if (!payload || payload.entries.length === 0) return false;
  if (payload.sourceHostId !== targetHostId) return true;
  const normTarget = normalizeComparablePath(targetDirPath);
  const normSrcParent = normalizeComparablePath(payload.sourceParentPath);
  if (normSrcParent === normTarget) return false;
  for (const entry of payload.entries) {
    const normEntry = normalizeComparablePath(entry.displayPath);
    if (normTarget === normEntry) return false;
    if (normTarget.startsWith(`${normEntry}/`)) return false;
  }
  return true;
}

function hasDesktopFiles(dt: DragEventLike["dataTransfer"]): boolean {
  if (!dt) return false;
  if (hasInternalDragType(dt)) return false;
  if (dt.types) {
    for (let i = 0; i < dt.types.length; i += 1) {
      if (dt.types[i] === "Files") return true;
    }
  }
  if (dt.items) {
    for (let i = 0; i < dt.items.length; i += 1) {
      if (dt.items[i]?.kind === "file") return true;
    }
  }
  return Boolean(dt.files && dt.files.length > 0);
}

async function walkFileSystemHandle(
  handle: FileSystemHandleLike,
  prefix: string[],
  out: DroppedUploadItem[],
  skipped: { count: number },
): Promise<void> {
  if (!isValidSegmentName(handle.name)) {
    skipped.count += 1;
    return;
  }
  const segments = [...prefix, handle.name];
  if (handle.kind === "file" && typeof handle.getFile === "function") {
    const file = await handle.getFile();
    out.push({ kind: "file", relativeSegments: segments, file });
    return;
  }
  if (handle.kind === "directory" && typeof handle.values === "function") {
    out.push({ kind: "directory", relativeSegments: segments });
    for await (const child of handle.values()) {
      await walkFileSystemHandle(child, segments, out, skipped);
    }
  }
}

async function readAllDirectoryEntries(entry: FileSystemEntryLike): Promise<FileSystemEntryLike[]> {
  if (typeof entry.createReader !== "function") return [];
  const reader = entry.createReader();
  const all: FileSystemEntryLike[] = [];
  // Chromium returns at most 100 entries per `readEntries` call; loop until empty batch.
  while (true) {
    const batch = await new Promise<FileSystemEntryLike[]>((resolve, reject) => {
      reader.readEntries(resolve, reject);
    });
    if (batch.length === 0) break;
    all.push(...batch);
  }
  return all;
}

async function walkWebkitEntry(
  entry: FileSystemEntryLike,
  prefix: string[],
  out: DroppedUploadItem[],
  skipped: { count: number },
): Promise<void> {
  if (!isValidSegmentName(entry.name)) {
    skipped.count += 1;
    return;
  }
  const segments = [...prefix, entry.name];
  if (entry.isFile && typeof entry.file === "function") {
    const file = await new Promise<BrowserFileLike>((resolve, reject) => {
      entry.file!(resolve, reject);
    });
    out.push({ kind: "file", relativeSegments: segments, file });
    return;
  }
  if (entry.isDirectory) {
    out.push({ kind: "directory", relativeSegments: segments });
    const children = await readAllDirectoryEntries(entry);
    for (const child of children) {
      await walkWebkitEntry(child, segments, out, skipped);
    }
  }
}

interface CapturedDropItem {
  handlePromise: Promise<FileSystemHandleLike | null> | null;
  webkitEntry: FileSystemEntryLike | null;
  flatFile: BrowserFileLike | null;
}

/**
 * Pure per-item transactional drop resolver exported for unit testing:
 * - Resolves each captured item independently (`getAsFileSystemHandle` -> `webkitGetAsEntry` -> `flatFile`)
 *   into a scratch branch BEFORE committing into `items`, so a partially walked subtree that fails
 *   mid-traversal NEVER duplicates descendants on fallback!
 * - Counts invalid descendant filenames in `skippedCount` accurately.
 */
export async function resolveCapturedDropItems(captured: CapturedDropItem[]): Promise<DropCollectionResult> {
  const items: DroppedUploadItem[] = [];
  let skippedCount = 0;

  for (const cap of captured) {
    let handled = false;
    if (cap.handlePromise) {
      try {
        const handle = await cap.handlePromise;
        if (handle) {
          const branch: DroppedUploadItem[] = [];
          const branchSkipped = { count: 0 };
          await walkFileSystemHandle(handle, [], branch, branchSkipped);
          if (branch.length > 0 || branchSkipped.count > 0) {
            items.push(...branch);
            skippedCount += branchSkipped.count;
            handled = true;
          }
        }
      } catch {
        // Discard partial branch and fall through cleanly to legacy entry or flat file.
      }
    }
    if (!handled && cap.webkitEntry) {
      try {
        const branch: DroppedUploadItem[] = [];
        const branchSkipped = { count: 0 };
        await walkWebkitEntry(cap.webkitEntry, [], branch, branchSkipped);
        if (branch.length > 0 || branchSkipped.count > 0) {
          items.push(...branch);
          skippedCount += branchSkipped.count;
          handled = true;
        }
      } catch {
        // Discard partial branch and fall through to flat file.
      }
    }
    if (!handled && cap.flatFile) {
      if (isValidSegmentName(cap.flatFile.name)) {
        items.push({ kind: "file", relativeSegments: [cap.flatFile.name], file: cap.flatFile });
        handled = true;
      }
    }
    if (!handled) {
      skippedCount += 1;
    }
  }
  return { items, skippedCount };
}

/**
 * Attaches drag-and-drop (BOTH external OS desktop files AND internal FilePort tree drags,
 * including cross-workspace and cross-host drags!) and focused clipboard-paste listeners to a
 * React Native Web View ref.
 * Captures BOTH the hovered folder target (`getDropTarget()`) AND all fallback item representations
 * SYNCHRONOUSLY inside `onDrop` BEFORE clearing drag/hover state so row-to-folder drops ALWAYS land
 * inside the hovered directory!
 */
export function attachDropAndPasteTarget<T = unknown>(
  node: unknown,
  callbacks: {
    getDropTarget?: () => T | null;
    onDragActiveChange(active: boolean): void;
    onDropItems(result: DropCollectionResult & { target: T | null }): void;
    onSystemPaste?(payload: ExtractedClipboardPayload): void;
    onInternalDrop?(info: {
      payload: InternalDragPayload;
      target: T | null;
      copyRequested: boolean;
      moveRequested: boolean;
    }): void;
    canAcceptInternalRootDrop?(payload: InternalDragPayload, target: T | null): boolean;
  },
): () => void {
  if (Platform.OS !== "web" || !node || typeof (node as EventTargetLike).addEventListener !== "function") {
    return () => {};
  }
  const el = node as EventTargetLike;
  const doc = (globalThis as { document?: EventTargetLike }).document;
  const registry = getDesktopBridgeRegistry();
  registry.mountedPasteTargets.add(el);
  if (registry.mountedPasteTargets.size === 1 && !registry.activePasteTarget) {
    registry.activePasteTarget = el;
  }
  try {
    el.setAttribute?.("tabindex", "-1");
  } catch {
    // Ignore read-only mock nodes
  }

  let dragDepth = 0;

  const markActive = () => {
    registry.activePasteTarget = el;
  };

  const onDocPointerDown = (raw: unknown) => {
    const ev = raw as MouseEventLike;
    if (!ev.target) return;
    if (ev.target === el || el.contains?.(ev.target)) {
      registry.activePasteTarget = el;
    } else if (registry.activePasteTarget === el) {
      registry.activePasteTarget = null;
    }
  };

  const isInternalEvent = (ev: DragEventLike): boolean =>
    Boolean(getActiveInternalDrag() || hasInternalDragType(ev.dataTransfer));

  const onDragEnter = (raw: unknown) => {
    const ev = raw as DragEventLike;
    if (isInternalEvent(ev)) {
      ev.preventDefault();
      return;
    }
    if (!hasDesktopFiles(ev.dataTransfer)) return;
    ev.preventDefault();
    if (ev.relatedTarget && el.contains?.(ev.relatedTarget)) {
      callbacks.onDragActiveChange(true);
      return;
    }
    dragDepth += 1;
    callbacks.onDragActiveChange(true);
  };

  const onDragOver = (raw: unknown) => {
    const ev = raw as DragEventLike;
    if (isInternalEvent(ev)) {
      const payload = getActiveInternalDrag();
      const target = callbacks.getDropTarget ? callbacks.getDropTarget() : null;
      if (!payload || !callbacks.canAcceptInternalRootDrop || callbacks.canAcceptInternalRootDrop(payload, target)) {
        ev.preventDefault();
        if (ev.dataTransfer) {
          ev.dataTransfer.dropEffect = ev.altKey || ev.ctrlKey ? "copy" : "move";
        }
      }
      return;
    }
    if (!hasDesktopFiles(ev.dataTransfer)) return;
    ev.preventDefault();
    if (ev.dataTransfer) ev.dataTransfer.dropEffect = "copy";
    callbacks.onDragActiveChange(true);
  };

  const onDragLeave = (raw: unknown) => {
    const ev = raw as DragEventLike;
    if (ev.relatedTarget && el.contains?.(ev.relatedTarget)) return;
    if (isInternalEvent(ev)) return;
    if (!hasDesktopFiles(ev.dataTransfer)) return;
    if (ev.relatedTarget) {
      // Confirmed exit to an element outside `el` -> reset depth immediately!
      dragDepth = 0;
      callbacks.onDragActiveChange(false);
      return;
    }
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) callbacks.onDragActiveChange(false);
  };

  const onDrop = (raw: unknown) => {
    const ev = raw as DragEventLike;
    const internalPayload = readInternalDragPayloadFromEvent(ev);
    if (internalPayload) {
      ev.preventDefault();
      ev.stopPropagation();
      const capturedTarget = callbacks.getDropTarget ? callbacks.getDropTarget() : null;
      setActiveInternalDrag(null);
      dragDepth = 0;
      callbacks.onDragActiveChange(false);
      callbacks.onInternalDrop?.({
        payload: internalPayload,
        target: capturedTarget,
        copyRequested: Boolean(ev.altKey || ev.ctrlKey),
        moveRequested: Boolean(ev.shiftKey),
      });
      return;
    }
    if (!hasDesktopFiles(ev.dataTransfer)) return;
    ev.preventDefault();
    ev.stopPropagation();

    const capturedTarget = callbacks.getDropTarget ? callbacks.getDropTarget() : null;
    dragDepth = 0;
    callbacks.onDragActiveChange(false);

    const captured: CapturedDropItem[] = [];
    const dtItems = ev.dataTransfer?.items;
    if (dtItems && dtItems.length > 0) {
      for (let i = 0; i < dtItems.length; i += 1) {
        const item = dtItems[i];
        if (!item || item.kind !== "file") continue;
        captured.push({
          handlePromise:
            typeof item.getAsFileSystemHandle === "function"
              ? item.getAsFileSystemHandle().catch(() => null)
              : null,
          webkitEntry: typeof item.webkitGetAsEntry === "function" ? item.webkitGetAsEntry() : null,
          flatFile: typeof item.getAsFile === "function" ? item.getAsFile() : null,
        });
      }
    } else if (ev.dataTransfer?.files) {
      for (let i = 0; i < ev.dataTransfer.files.length; i += 1) {
        const f = ev.dataTransfer.files[i];
        if (f) captured.push({ handlePromise: null, webkitEntry: null, flatFile: f });
      }
    }

    void resolveCapturedDropItems(captured).then((result) => {
      if (result.items.length > 0 || result.skippedCount > 0) {
        callbacks.onDropItems({ ...result, target: capturedTarget });
      }
    });
  };

  const handlePasteEvent = (raw: unknown, fromDocument: boolean) => {
    const ev = raw as ClipboardEventLike;
    if (registry.handledPasteEvents.has(raw as object)) return;
    if (isEditableElement(ev.target) || isEditableElement(doc?.activeElement)) return;
    if (fromDocument) {
      const targetInsideEl = Boolean(ev.target && (ev.target === el || el.contains?.(ev.target)));
      const activeInsideEl = Boolean(doc?.activeElement && (doc.activeElement === el || el.contains?.(doc.activeElement)));
      if (!targetInsideEl && !activeInsideEl && registry.activePasteTarget !== el) {
        return;
      }
    }
    registry.handledPasteEvents.add(raw as object);
    registry.lastPasteEventMs = Date.now();

    if (callbacks.onSystemPaste) {
      ev.preventDefault();
      // Capture synchronous clipboardData immediately BEFORE returning from the event tick!
      const payloadPromise = extractBrowserClipboardEvent(ev);
      void payloadPromise.then((payload) => {
        callbacks.onSystemPaste?.(payload);
      });
      return;
    }

    // Legacy fallback when `onSystemPaste` is not provided
    const files: BrowserFileLike[] = [];
    const items = ev.clipboardData?.items;
    if (items) {
      for (let i = 0; i < items.length; i += 1) {
        const item = items[i];
        if (item?.kind === "file" && typeof item.getAsFile === "function") {
          const f = item.getAsFile();
          if (f) files.push(f);
        }
      }
    }
    if (files.length === 0 && ev.clipboardData?.files) {
      for (let i = 0; i < ev.clipboardData.files.length; i += 1) {
        const f = ev.clipboardData.files[i];
        if (f) files.push(f);
      }
    }
    if (files.length === 0) return;
    ev.preventDefault();
    const collected: DroppedUploadItem[] = [];
    for (const file of files) {
      const name = isValidSegmentName(file.name) ? file.name : `pasted-${Date.now()}.bin`;
      collected.push({ kind: "file", relativeSegments: [name], file });
    }
    callbacks.onDropItems({ items: collected, skippedCount: 0, target: null });
  };

  const onElPaste = (raw: unknown) => handlePasteEvent(raw, false);
  const onDocPaste = (raw: unknown) => handlePasteEvent(raw, true);

  el.addEventListener("pointerdown", markActive);
  el.addEventListener("focusin", markActive);
  el.addEventListener("contextmenu", markActive);
  el.addEventListener("dragenter", onDragEnter);
  el.addEventListener("dragover", onDragOver);
  el.addEventListener("dragleave", onDragLeave);
  el.addEventListener("drop", onDrop);
  el.addEventListener("paste", onElPaste);
  if (doc && typeof doc.addEventListener === "function") {
    doc.addEventListener("pointerdown", onDocPointerDown, true);
    doc.addEventListener("paste", onDocPaste);
  }

  return () => {
    registry.mountedPasteTargets.delete(el);
    if (registry.activePasteTarget === el) {
      registry.activePasteTarget = null;
    }
    el.removeEventListener("pointerdown", markActive);
    el.removeEventListener("focusin", markActive);
    el.removeEventListener("contextmenu", markActive);
    el.removeEventListener("dragenter", onDragEnter);
    el.removeEventListener("dragover", onDragOver);
    el.removeEventListener("dragleave", onDragLeave);
    el.removeEventListener("drop", onDrop);
    el.removeEventListener("paste", onElPaste);
    if (doc && typeof doc.removeEventListener === "function") {
      doc.removeEventListener("pointerdown", onDocPointerDown, true);
      doc.removeEventListener("paste", onDocPaste);
    }
  };
}

/**
 * Attaches contextmenu (right-click) with pointer coordinates, hover state, draggable tree source,
 * and folder drag-hover interception (for both external desktop files AND internal FilePort drags)
 * to a React Native Web row node.
 */
export function attachRowWebHandlers(
  node: unknown,
  handlers: {
    onContextMenu?(coords: { x: number; y: number }): void;
    onDragHoverChange?(hovered: boolean): void;
    onHoverChange?(hovered: boolean): void;
    getDragPayload?(): InternalDragPayload | null;
    onDragStateChange?(dragging: boolean): void;
    canAcceptInternalDrop?(payload: InternalDragPayload): boolean;
  },
): () => void {
  if (Platform.OS !== "web" || !node || typeof (node as EventTargetLike).addEventListener !== "function") {
    return () => {};
  }
  const el = node as EventTargetLike;

  const isDraggable = Boolean(handlers.getDragPayload);
  if (isDraggable) {
    try {
      el.draggable = true;
      el.setAttribute?.("draggable", "true");
    } catch {
      // Ignore read-only mock nodes
    }
  }

  const onCtx = (raw: unknown) => {
    if (!handlers.onContextMenu) return;
    const ev = raw as MouseEventLike;
    ev.preventDefault();
    ev.stopPropagation();
    handlers.onContextMenu({ x: ev.clientX, y: ev.clientY });
  };

  const onDragStart = (raw: unknown) => {
    const ev = raw as DragEventLike;
    if (isEditableElement(ev.target)) {
      ev.preventDefault();
      return;
    }
    const payload = handlers.getDragPayload?.();
    if (!payload || payload.entries.length === 0) {
      ev.preventDefault();
      return;
    }
    setActiveInternalDrag(payload);
    if (ev.dataTransfer) {
      ev.dataTransfer.effectAllowed = "copyMove";
      try {
        ev.dataTransfer.setData?.(INTERNAL_DRAG_MIME, JSON.stringify(payload));
        ev.dataTransfer.setData?.("text/plain", payload.entries.map((e) => e.displayPath).join("\n"));
      } catch {
        // Ignore restricted dataTransfer implementations
      }
    }
    handlers.onDragStateChange?.(true);
  };

  const onDragEnd = () => {
    setActiveInternalDrag(null);
    handlers.onDragStateChange?.(false);
  };

  const onDragOver = (raw: unknown) => {
    const ev = raw as DragEventLike;
    const activeInternal = getActiveInternalDrag();
    if (activeInternal || hasInternalDragType(ev.dataTransfer)) {
      if (activeInternal && handlers.canAcceptInternalDrop && !handlers.canAcceptInternalDrop(activeInternal)) {
        return;
      }
      ev.preventDefault();
      handlers.onDragHoverChange?.(true);
      return;
    }
    if (!hasDesktopFiles(ev.dataTransfer)) return;
    ev.preventDefault();
    handlers.onDragHoverChange?.(true);
  };

  const onDragLeave = (raw: unknown) => {
    const ev = raw as DragEventLike;
    if (ev.relatedTarget && el.contains?.(ev.relatedTarget)) return;
    handlers.onDragHoverChange?.(false);
  };

  const onEnter = () => handlers.onHoverChange?.(true);
  const onLeave = () => handlers.onHoverChange?.(false);

  if (handlers.onContextMenu) {
    el.addEventListener("contextmenu", onCtx);
  }
  if (isDraggable) {
    el.addEventListener("dragstart", onDragStart);
    el.addEventListener("dragend", onDragEnd);
  }
  if (handlers.onDragHoverChange) {
    el.addEventListener("dragover", onDragOver);
    el.addEventListener("dragleave", onDragLeave);
  }
  if (handlers.onHoverChange) {
    el.addEventListener("pointerenter", onEnter);
    el.addEventListener("pointerleave", onLeave);
  }
  return () => {
    if (handlers.onContextMenu) {
      el.removeEventListener("contextmenu", onCtx);
    }
    if (isDraggable) {
      el.removeEventListener("dragstart", onDragStart);
      el.removeEventListener("dragend", onDragEnd);
    }
    if (handlers.onDragHoverChange) {
      el.removeEventListener("dragover", onDragOver);
      el.removeEventListener("dragleave", onDragLeave);
    }
    if (handlers.onHoverChange) {
      el.removeEventListener("pointerenter", onEnter);
      el.removeEventListener("pointerleave", onLeave);
    }
  };
}

export interface TreeKeyboardCallbacks {
  onMove(delta: -1 | 1): void;
  onEnter(): void;
  onOpenToSide?(): void;
  onRevealInExplorer?(): void;
  onParent(): void;
  onRename(): void;
  onDelete(): void;
  onPermanentDelete?(): void;
  onOpenMenu(): void;
  onFocusFilter(): void;
  onCopy(): void;
  onCut(): void;
  hasInternalClipboard(): boolean;
  onPaste(): void;
  onCopyPath(): void;
  onCopyRelativePath?(): void;
  onEscape(): void;
}

/**
 * Attaches VS Code-style keyboard shortcuts scoped strictly to the FilePort tree container.
 * Only consumes `Cmd/Ctrl+V` when FilePort actually holds an internal clipboard so browser
 * file-paste events continue working naturally!
 */
export function attachTreeKeyboardHandler(node: unknown, cb: TreeKeyboardCallbacks): () => void {
  if (Platform.OS !== "web" || !node || typeof (node as EventTargetLike).addEventListener !== "function") {
    return () => {};
  }
  const el = node as EventTargetLike;
  const handler = (raw: unknown) => {
    const ev = raw as KeyboardEventLike;
    if (isEditableElement(ev.target)) return;
    const mod = ev.metaKey || ev.ctrlKey;
    const lower = ev.key.toLowerCase();

    if (mod && (lower === "e" || lower === "k")) return;

    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      cb.onMove(1);
    } else if (ev.key === "ArrowUp" && ev.altKey) {
      ev.preventDefault();
      cb.onParent();
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      cb.onMove(-1);
    } else if (ev.key === "Enter" && mod) {
      ev.preventDefault();
      (cb.onOpenToSide ?? cb.onEnter)();
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      cb.onEnter();
    } else if (ev.key === "F2") {
      ev.preventDefault();
      cb.onRename();
    } else if (ev.key === "Delete" && ev.shiftKey) {
      ev.preventDefault();
      (cb.onPermanentDelete ?? cb.onDelete)();
    } else if (ev.key === "Delete" || (ev.key === "Backspace" && mod)) {
      ev.preventDefault();
      cb.onDelete();
    } else if (ev.key === "F10" && ev.shiftKey) {
      ev.preventDefault();
      cb.onOpenMenu();
    } else if (ev.key === "/" && !mod && !ev.altKey) {
      ev.preventDefault();
      cb.onFocusFilter();
    } else if (ev.altKey && (ev.shiftKey || ev.metaKey) && lower === "r") {
      ev.preventDefault();
      cb.onRevealInExplorer?.();
    } else if (ev.altKey && ev.shiftKey && !mod && lower === "c") {
      ev.preventDefault();
      cb.onCopyPath();
    } else if (mod && ev.shiftKey && lower === "c") {
      ev.preventDefault();
      (cb.onCopyRelativePath ?? cb.onCopyPath)();
    } else if (mod && !ev.shiftKey && lower === "c") {
      ev.preventDefault();
      cb.onCopy();
    } else if (mod && !ev.shiftKey && lower === "x") {
      ev.preventDefault();
      cb.onCut();
    } else if (mod && !ev.shiftKey && lower === "v") {
      const doc = (globalThis as { document?: EventTargetLike }).document;
      if (doc && typeof doc.addEventListener === "function") {
        // Let the browser dispatch the native `paste` event so OS clipboards (`Win+V`, Finder, WeChat, screenshots)
        // are ALWAYS inspected first; fall back to `cb.onPaste()` only if no `paste` event fires within 60ms!
        const triggeredAt = Date.now();
        setTimeout(() => {
          const reg = getDesktopBridgeRegistry();
          if (reg.lastPasteEventMs >= triggeredAt) return;
          cb.onPaste();
        }, 60);
      } else if (cb.hasInternalClipboard()) {
        ev.preventDefault();
        cb.onPaste();
      }
    } else if (ev.key === "Escape") {
      cb.onEscape();
    }
  };
  el.addEventListener("keydown", handler);
  return () => el.removeEventListener("keydown", handler);
}

/**
 * Opens a native file or folder picker.
 * For directories, prefers `window.showDirectoryPicker()` (which preserves empty subdirectories!),
 * falling back to a transient `<input type="file" webkitdirectory>` where unavailable.
 */
export async function pickLocalFiles(options: { directory: boolean }): Promise<DroppedUploadItem[]> {
  if (Platform.OS !== "web") return [];
  const win = globalThis as unknown as WindowLike;

  if (options.directory && typeof win.showDirectoryPicker === "function") {
    try {
      const dirHandle = await win.showDirectoryPicker();
      const out: DroppedUploadItem[] = [];
      await walkFileSystemHandle(dirHandle, [], out, { count: 0 });
      return out;
    } catch (error) {
      if ((error as { name?: string })?.name === "AbortError") {
        return [];
      }
    }
  }

  const doc = (globalThis as { document?: DocumentLike }).document;
  if (!doc || typeof doc.createElement !== "function") return [];

  return new Promise((resolve) => {
    const input = doc.createElement("input");
    input.type = "file";
    input.multiple = true;
    if (options.directory) {
      input.webkitdirectory = true;
    }
    let settled = false;
    const finish = (items: DroppedUploadItem[]) => {
      if (settled) return;
      settled = true;
      resolve(items);
    };
    input.onchange = () => {
      const files = input.files as ArrayLike<BrowserFileLike> | undefined;
      const out: DroppedUploadItem[] = [];
      if (files) {
        for (let i = 0; i < files.length; i += 1) {
          const f = files[i];
          if (!f) continue;
          const rel = f.webkitRelativePath && f.webkitRelativePath.includes("/") ? f.webkitRelativePath : f.name;
          const segments = rel.split("/").filter(Boolean);
          if (segments.length > 0 && segments.every(isValidSegmentName)) {
            out.push({ kind: "file", relativeSegments: segments, file: f });
          }
        }
      }
      finish(out);
    };
    input.oncancel = () => finish([]);
    (input.click as (() => void) | undefined)?.();
  });
}

export interface DownloadWriter {
  mode: "stream" | "blob";
  write(chunk: Uint8Array): Promise<void>;
  finish(): Promise<void>;
  abort(): Promise<void>;
}

export type PreAcquiredSaveTarget =
  | { status: "handle"; handle: SavePickerHandleLike }
  | { status: "cancelled" }
  | { status: "blob_fallback" }
  | { status: "unsupported" };

export async function acquireSaveTargetOnGesture(suggestedName: string): Promise<PreAcquiredSaveTarget> {
  if (Platform.OS !== "web") return { status: "unsupported" };
  const win = globalThis as unknown as WindowLike;
  if (typeof win.showSaveFilePicker === "function") {
    try {
      const handle = await win.showSaveFilePicker({ suggestedName });
      return { status: "handle", handle };
    } catch (error) {
      if ((error as { name?: string })?.name === "AbortError") {
        return { status: "cancelled" };
      }
      return { status: "blob_fallback" };
    }
  }
  const doc = (globalThis as { document?: DocumentLike }).document;
  if (!doc || !win.Blob || !win.URL) return { status: "unsupported" };
  return { status: "blob_fallback" };
}

export async function openDownloadWriter(input: {
  target: PreAcquiredSaveTarget;
  fileName: string;
  mimeType: string;
  totalSize: number;
}): Promise<DownloadWriter | { error: "blob_limit_exceeded" | "unsupported" | "cancelled" }> {
  if (input.target.status === "cancelled") return { error: "cancelled" };
  if (input.target.status === "unsupported") return { error: "unsupported" };

  if (input.target.status === "handle") {
    const stream = await input.target.handle.createWritable();
    return {
      mode: "stream",
      write: (chunk) => stream.write(chunk),
      finish: () => stream.close(),
      abort: () => (stream.abort ? stream.abort() : stream.close()),
    };
  }

  if (input.totalSize > DOWNLOAD_BLOB_LIMIT_BYTES) {
    return { error: "blob_limit_exceeded" };
  }
  const win = globalThis as unknown as WindowLike;
  const doc = (globalThis as { document?: DocumentLike }).document;
  if (!doc || !win.Blob || !win.URL) return { error: "unsupported" };

  const parts: Uint8Array[] = [];
  let totalWritten = 0;
  return {
    mode: "blob",
    async write(chunk: Uint8Array) {
      totalWritten += chunk.byteLength;
      if (totalWritten > DOWNLOAD_BLOB_LIMIT_BYTES) {
        throw new Error("Download exceeded 32 MiB browser Blob cap");
      }
      parts.push(new Uint8Array(chunk));
    },
    async finish() {
      const blob = new win.Blob!(parts, { type: input.mimeType });
      const url = win.URL!.createObjectURL(blob);
      try {
        const anchor = doc.createElement("a");
        anchor.href = url;
        anchor.download = input.fileName;
        doc.body?.appendChild(anchor);
        (anchor.click as (() => void) | undefined)?.();
        doc.body?.removeChild(anchor);
      } finally {
        setTimeout(() => win.URL!.revokeObjectURL(url), 10_000);
      }
    },
    async abort() {
      parts.length = 0;
    },
  };
}

// --- Zero-pairing direct in-window Desktop RPC Bridge (L <-> R without screen jumps or pairing!) ---

interface DesktopBridgeRegistry {
  bridges: Map<string, RegisteredDesktopHostBridge>;
  mappingListeners: Set<() => void>;
  clipboardListeners: Set<() => void>;
  fsMutatedListeners: Set<(hostId: string) => void>;
  clipboard: SharedFileClipboardState | null;
  clipboardLoaded: boolean;
  activeInternalDrag: InternalDragPayload | null;
  activePasteTarget: EventTargetLike | null;
  mountedPasteTargets: Set<EventTargetLike>;
  handledPasteEvents: WeakSet<object>;
  lastPasteEventMs: number;
}

const DESKTOP_BRIDGE_SYMBOL = "__filePortDesktopBridgeV2__";
const SHARED_CLIPBOARD_STORAGE_KEY = "clipboard:v1";
const HOST_META_STORAGE_KEY = "host-meta:v1";

function getDesktopBridgeRegistry(): DesktopBridgeRegistry {
  const g = globalThis as Record<string, unknown>;
  const existing = g[DESKTOP_BRIDGE_SYMBOL] as Partial<DesktopBridgeRegistry> | undefined;
  if (existing && existing.bridges instanceof Map) {
    if (!(existing.mappingListeners instanceof Set)) existing.mappingListeners = new Set();
    if (!(existing.clipboardListeners instanceof Set)) existing.clipboardListeners = new Set();
    if (!(existing.fsMutatedListeners instanceof Set)) existing.fsMutatedListeners = new Set();
    if (existing.clipboard === undefined) existing.clipboard = null;
    if (existing.clipboardLoaded === undefined) existing.clipboardLoaded = false;
    if (existing.activeInternalDrag === undefined) existing.activeInternalDrag = null;
    if (existing.activePasteTarget === undefined) existing.activePasteTarget = null;
    if (!(existing.mountedPasteTargets instanceof Set)) existing.mountedPasteTargets = new Set();
    if (!(existing.handledPasteEvents instanceof WeakSet)) existing.handledPasteEvents = new WeakSet();
    if (typeof existing.lastPasteEventMs !== "number") existing.lastPasteEventMs = 0;
    return existing as DesktopBridgeRegistry;
  }
  const created: DesktopBridgeRegistry = {
    bridges: new Map(),
    mappingListeners: new Set(),
    clipboardListeners: new Set(),
    fsMutatedListeners: new Set(),
    clipboard: null,
    clipboardLoaded: false,
    activeInternalDrag: null,
    activePasteTarget: null,
    mountedPasteTargets: new Set(),
    handledPasteEvents: new WeakSet(),
    lastPasteEventMs: 0,
  };
  g[DESKTOP_BRIDGE_SYMBOL] = created;
  return created;
}

export function getActiveInternalDrag(): InternalDragPayload | null {
  return getDesktopBridgeRegistry().activeInternalDrag;
}

export function setActiveInternalDrag(payload: InternalDragPayload | null): void {
  getDesktopBridgeRegistry().activeInternalDrag = payload;
}

export function getSharedFileClipboard(): SharedFileClipboardState | null {
  const registry = getDesktopBridgeRegistry();
  if (!registry.clipboardLoaded) {
    registry.clipboardLoaded = true;
    const stored = readStoredJson<SharedFileClipboardState>(SHARED_CLIPBOARD_STORAGE_KEY);
    if (
      stored &&
      (stored.mode === "copy" || stored.mode === "cut") &&
      typeof stored.hostId === "string" &&
      Array.isArray(stored.entries) &&
      stored.entries.length > 0
    ) {
      registry.clipboard = stored;
    }
  }
  return registry.clipboard;
}

export function setSharedFileClipboard(next: SharedFileClipboardState | null): void {
  const registry = getDesktopBridgeRegistry();
  registry.clipboardLoaded = true;
  registry.clipboard = next && next.entries.length > 0 ? next : null;
  if (registry.clipboard) {
    writeStoredJson(SHARED_CLIPBOARD_STORAGE_KEY, registry.clipboard);
  } else {
    removeStoredKey(SHARED_CLIPBOARD_STORAGE_KEY);
  }
  for (const listener of [...registry.clipboardListeners]) {
    try {
      listener();
    } catch {
      // Ignore individual subscriber errors
    }
  }
}

export function subscribeSharedFileClipboard(listener: () => void): () => void {
  const registry = getDesktopBridgeRegistry();
  registry.clipboardListeners.add(listener);
  return () => {
    registry.clipboardListeners.delete(listener);
  };
}

export function notifyWorkspaceFsMutated(hostId: string): void {
  const listeners = [...getDesktopBridgeRegistry().fsMutatedListeners];
  for (const listener of listeners) {
    try {
      listener(hostId);
    } catch {
      // Ignore individual subscriber errors
    }
  }
}

export function subscribeWorkspaceFsMutated(listener: (hostId: string) => void): () => void {
  const registry = getDesktopBridgeRegistry();
  registry.fsMutatedListeners.add(listener);
  return () => {
    registry.fsMutatedListeners.delete(listener);
  };
}

export function findDesktopHostBridgeById(hostId: string): RegisteredDesktopHostBridge | null {
  for (const b of listDesktopHostBridges()) {
    if (b.hostId === hostId || b.cachedInfo?.selfServerId === hostId) {
      return b;
    }
  }
  return null;
}

export function notifyDesktopMappingsChanged(): void {
  const listeners = [...getDesktopBridgeRegistry().mappingListeners];
  for (const listener of listeners) {
    try {
      listener();
    } catch {
      // Ignore individual subscriber errors so all surfaces stay updated.
    }
  }
}

export function subscribeDesktopMappingsChanged(listener: () => void): () => void {
  const registry = getDesktopBridgeRegistry();
  registry.mappingListeners.add(listener);
  return () => {
    registry.mappingListeners.delete(listener);
  };
}

const LOCAL_MAPPINGS_STORAGE_KEY = "local-mappings:v1";

interface StoredClientMappingsBlob {
  version: number;
  mappings: MountMapping[];
  unsyncedIds?: string[];
  suppressedAutoKeys?: string[];
}

let memoryClientMappingsFallback: StoredClientMappingsBlob = {
  version: 0,
  mappings: [],
  unsyncedIds: [],
  suppressedAutoKeys: [],
};
let memoryHostMetaFallback: Record<string, CachedHostCapabilitiesMeta> = {};

function normalizeMappingRemotePrefix(prefix: string): string {
  const trimmed = prefix.trim().replaceAll("\\", "/");
  const stripped = trimmed.replace(/\/+$/, "");
  return stripped.length > 0 ? stripped : "/";
}

export function makeAutoMountSuppressKey(
  remoteHostId: string,
  mountIdentity: string | null | undefined,
  localPrefix: string,
): string {
  const idPart = mountIdentity?.trim() || localPrefix.trim().replaceAll("\\", "/").replace(/\/+$/, "").toLowerCase();
  return `${remoteHostId}::${idPart}`;
}

function readRawClientMappingsBlob(): StoredClientMappingsBlob {
  const stored = readStoredJson<StoredClientMappingsBlob>(LOCAL_MAPPINGS_STORAGE_KEY);
  if (stored && typeof stored.version === "number" && Array.isArray(stored.mappings)) {
    const normalized: StoredClientMappingsBlob = {
      version: stored.version,
      mappings: stored.mappings,
      unsyncedIds: Array.isArray(stored.unsyncedIds)
        ? stored.unsyncedIds.filter((id): id is string => typeof id === "string")
        : [],
      suppressedAutoKeys: Array.isArray(stored.suppressedAutoKeys)
        ? stored.suppressedAutoKeys.filter((k): k is string => typeof k === "string")
        : [],
    };
    memoryClientMappingsFallback = normalized;
    return normalized;
  }
  return memoryClientMappingsFallback;
}

function writeRawClientMappingsBlob(blob: StoredClientMappingsBlob): void {
  const normalized: StoredClientMappingsBlob = {
    version: blob.version,
    mappings: blob.mappings,
    unsyncedIds: blob.unsyncedIds ?? [],
    suppressedAutoKeys: blob.suppressedAutoKeys ?? [],
  };
  memoryClientMappingsFallback = normalized;
  writeStoredJson(LOCAL_MAPPINGS_STORAGE_KEY, normalized);
}

export function isAutoMountSuppressed(
  remoteHostId: string,
  mountIdentity: string | null | undefined,
  localPrefix: string,
): boolean {
  const suppressed = new Set(readRawClientMappingsBlob().suppressedAutoKeys ?? []);
  if (suppressed.size === 0) return false;
  if (suppressed.has(makeAutoMountSuppressKey(remoteHostId, mountIdentity, localPrefix))) return true;
  return suppressed.has(makeAutoMountSuppressKey(remoteHostId, null, localPrefix));
}

export function suppressAutoMountKey(key: string): void {
  const store = readRawClientMappingsBlob();
  const next = new Set(store.suppressedAutoKeys ?? []);
  next.add(key);
  writeRawClientMappingsBlob({ ...store, suppressedAutoKeys: [...next] });
}

export function clearSuppressedAutoMountsForHost(remoteHostId?: string): void {
  const store = readRawClientMappingsBlob();
  const current = store.suppressedAutoKeys ?? [];
  const next = remoteHostId ? current.filter((k) => !k.startsWith(`${remoteHostId}::`)) : [];
  if (next.length !== current.length) {
    writeRawClientMappingsBlob({ ...store, suppressedAutoKeys: next });
  }
}

export function rememberHostCapabilitiesMeta(meta: CachedHostCapabilitiesMeta): void {
  const stored = readStoredJson<Record<string, CachedHostCapabilitiesMeta>>(HOST_META_STORAGE_KEY);
  const current = stored && typeof stored === "object" ? { ...stored } : { ...memoryHostMetaFallback };
  const prev = current[meta.hostId];
  current[meta.hostId] = {
    ...meta,
    workspaceRootPath: meta.workspaceRootPath ?? prev?.workspaceRootPath ?? null,
  };
  memoryHostMetaFallback = current;
  writeStoredJson(HOST_META_STORAGE_KEY, current);
}

export function readHostCapabilitiesMeta(hostId: string): CachedHostCapabilitiesMeta | null {
  const stored = readStoredJson<Record<string, CachedHostCapabilitiesMeta>>(HOST_META_STORAGE_KEY);
  if (stored && typeof stored === "object") {
    memoryHostMetaFallback = stored;
  }
  return memoryHostMetaFallback[hostId] ?? null;
}

export function clearClientMappingsStore(): void {
  memoryClientMappingsFallback = { version: 0, mappings: [], unsyncedIds: [], suppressedAutoKeys: [] };
  memoryHostMetaFallback = {};
  removeStoredKey(LOCAL_MAPPINGS_STORAGE_KEY);
  removeStoredKey(HOST_META_STORAGE_KEY);
  setSharedFileClipboard(null);
  setActiveInternalDrag(null);
}

export function readClientMappingsStore(): {
  revision: string;
  version: number;
  mappings: MountMapping[];
  unsyncedIds: string[];
} {
  const blob = readRawClientMappingsBlob();
  return {
    revision: `rev-local-${blob.version}`,
    version: blob.version,
    mappings: blob.mappings,
    unsyncedIds: blob.unsyncedIds ?? [],
  };
}

export function saveClientMappingLocal(
  expectedRevision: string,
  mapping: MountMapping,
  markUnsynced = true,
): {
  status: "saved" | "conflict";
  revision: string;
  mappings: MountMapping[];
  error?: string;
} {
  const store = readRawClientMappingsBlob();
  const currentRev = `rev-local-${store.version}`;
  if (expectedRevision !== currentRev) {
    return {
      status: "conflict",
      revision: currentRev,
      mappings: store.mappings,
      error: "Local mount mapping revision conflict",
    };
  }
  const targetPrefix = normalizeMappingRemotePrefix(mapping.remotePrefix);
  const existingMatch = store.mappings.find(
    (m) =>
      m.id === mapping.id ||
      (m.remoteHostId === mapping.remoteHostId &&
        normalizeMappingRemotePrefix(m.remotePrefix) === targetPrefix),
  );
  const effectiveMapping: MountMapping = existingMatch ? { ...mapping, id: existingMatch.id } : mapping;
  const nextMappings = [
    ...store.mappings.filter(
      (m) =>
        m.id !== effectiveMapping.id &&
        !(
          m.remoteHostId === effectiveMapping.remoteHostId &&
          normalizeMappingRemotePrefix(m.remotePrefix) === targetPrefix
        ),
    ),
    effectiveMapping,
  ];
  const unsynced = new Set(store.unsyncedIds ?? []);
  if (markUnsynced) {
    unsynced.add(effectiveMapping.id);
  } else {
    unsynced.delete(effectiveMapping.id);
  }
  const suppressed = new Set(store.suppressedAutoKeys ?? []);
  if (!effectiveMapping.id.startsWith("map-auto-")) {
    suppressed.delete(
      makeAutoMountSuppressKey(effectiveMapping.remoteHostId, effectiveMapping.mountIdentity, effectiveMapping.localPrefix),
    );
    suppressed.delete(makeAutoMountSuppressKey(effectiveMapping.remoteHostId, null, effectiveMapping.localPrefix));
  }
  const nextStore: StoredClientMappingsBlob = {
    version: store.version + 1,
    mappings: nextMappings,
    unsyncedIds: [...unsynced],
    suppressedAutoKeys: [...suppressed],
  };
  writeRawClientMappingsBlob(nextStore);
  notifyDesktopMappingsChanged();
  return {
    status: "saved",
    revision: `rev-local-${nextStore.version}`,
    mappings: nextMappings,
  };
}

export function removeClientMappingLocal(
  expectedRevision: string,
  mappingId: string,
): {
  status: "saved" | "conflict";
  revision: string;
  mappings: MountMapping[];
  error?: string;
} {
  const store = readRawClientMappingsBlob();
  const currentRev = `rev-local-${store.version}`;
  if (expectedRevision !== currentRev) {
    return {
      status: "conflict",
      revision: currentRev,
      mappings: store.mappings,
      error: "Local mount mapping revision conflict",
    };
  }
  const removed = store.mappings.find((m) => m.id === mappingId);
  const nextMappings = store.mappings.filter((m) => m.id !== mappingId);
  const nextUnsynced = (store.unsyncedIds ?? []).filter((id) => id !== mappingId);
  const suppressed = new Set(store.suppressedAutoKeys ?? []);
  if (removed) {
    suppressed.add(makeAutoMountSuppressKey(removed.remoteHostId, removed.mountIdentity, removed.localPrefix));
    suppressed.add(makeAutoMountSuppressKey(removed.remoteHostId, null, removed.localPrefix));
  }
  const nextStore: StoredClientMappingsBlob = {
    version: store.version + 1,
    mappings: nextMappings,
    unsyncedIds: nextUnsynced,
    suppressedAutoKeys: [...suppressed],
  };
  writeRawClientMappingsBlob(nextStore);
  notifyDesktopMappingsChanged();
  return {
    status: "saved",
    revision: `rev-local-${nextStore.version}`,
    mappings: nextMappings,
  };
}

export function mountMappingFingerprint(m: MountMapping): string {
  return JSON.stringify([
    m.id,
    m.remoteHostId,
    m.remoteHostLabel,
    m.remotePrefix,
    m.remoteFlavor,
    m.remoteShellFlavor ?? null,
    m.localPrefix,
    m.protocol,
    m.mountIdentity ?? null,
    m.sshHost ?? null,
    m.sshUser ?? null,
    m.sshPort ?? null,
    m.enabled,
  ]);
}

export function listUnsyncedClientMappingsForDesktop(desktopHostId: string): MountMapping[] {
  const store = readRawClientMappingsBlob();
  const unsyncedSet = new Set(store.unsyncedIds ?? []);
  if (unsyncedSet.size === 0) return [];
  return store.mappings.filter(
    (m) => unsyncedSet.has(m.id) && (m.desktopHostId === desktopHostId || m.desktopHostId === "local"),
  );
}

export function acknowledgeSyncedClientMappings(
  synced: ReadonlyArray<{ id: string; fingerprint: string }>,
): void {
  if (synced.length === 0) return;
  const store = readRawClientMappingsBlob();
  const ackFpById = new Map(synced.map((entry) => [entry.id, entry.fingerprint]));
  const currentById = new Map(store.mappings.map((m) => [m.id, m]));
  const prevUnsynced = store.unsyncedIds ?? [];
  const nextUnsynced = prevUnsynced.filter((id) => {
    const ackFp = ackFpById.get(id);
    if (!ackFp) return true;
    const current = currentById.get(id);
    // Only clear unsynced flag if the mapping has NOT been edited again while the RPC was in flight!
    return Boolean(current && mountMappingFingerprint(current) !== ackFp);
  });
  if (nextUnsynced.length === prevUnsynced.length) return;
  writeRawClientMappingsBlob({
    version: store.version,
    mappings: store.mappings,
    unsyncedIds: nextUnsynced,
    suppressedAutoKeys: store.suppressedAutoKeys ?? [],
  });
}

export function takeUnsyncedClientMappingsForDesktop(desktopHostId: string): MountMapping[] {
  return listUnsyncedClientMappingsForDesktop(desktopHostId);
}

export function mirrorDaemonMappingsToClient(desktopHostId: string, daemonMappings: MountMapping[]): void {
  const store = readRawClientMappingsBlob();
  const daemonById = new Map(daemonMappings.map((m) => [m.id, m]));
  const unsyncedSet = new Set(store.unsyncedIds ?? []);
  const otherDesktopMappings = store.mappings.filter(
    (m) => m.desktopHostId !== desktopHostId && m.desktopHostId !== "local",
  );
  // Keep any still-unsynced local mapping (including in-place edits whose ID already exists on the daemon with older content!)
  const preservedUnsynced = store.mappings.filter((m) => {
    if (m.desktopHostId !== desktopHostId && m.desktopHostId !== "local") return false;
    if (!unsyncedSet.has(m.id)) return false;
    const daemonVersion = daemonById.get(m.id);
    return !daemonVersion || mountMappingFingerprint(daemonVersion) !== mountMappingFingerprint(m);
  });
  const preservedIds = new Set(preservedUnsynced.map((m) => m.id));
  const filteredDaemon = daemonMappings.filter((m) => !preservedIds.has(m.id));
  const nextMappings = [...otherDesktopMappings, ...filteredDaemon, ...preservedUnsynced];
  const nextUnsynced = (store.unsyncedIds ?? []).filter((id) => {
    if (preservedIds.has(id)) return true;
    const daemonVersion = daemonById.get(id);
    if (!daemonVersion) return true;
    const localVersion = store.mappings.find((m) => m.id === id);
    return Boolean(localVersion && mountMappingFingerprint(localVersion) !== mountMappingFingerprint(daemonVersion));
  });
  writeRawClientMappingsBlob({
    version: store.version + 1,
    mappings: nextMappings,
    unsyncedIds: nextUnsynced,
    suppressedAutoKeys: store.suppressedAutoKeys ?? [],
  });
}

export function registerDesktopHostBridge(bridge: RegisteredDesktopHostBridge): () => void {
  const registry = getDesktopBridgeRegistry();
  registry.bridges.set(bridge.key, bridge);
  return () => {
    if (registry.bridges.get(bridge.key) === bridge) {
      registry.bridges.delete(bridge.key);
    }
  };
}

export function listDesktopHostBridges(): RegisteredDesktopHostBridge[] {
  return [...getDesktopBridgeRegistry().bridges.values()];
}

/**
 * Automatically selects the best online local GUI desktop host bridge in the current Paseo window
 * without requiring manual pairing or host-ID configuration:
 * 1. Explicit `preferredDesktopHostId` (if configured and has GUI session)
 * 2. Online GUI host whose `connectedHosts` lists `currentHostId` (returning its SSH `targetDescription`!)
 * 3. Current host itself if it has a GUI desktop session (`isLocalSelf: true`)
 * 4. Any online local GUI desktop host registered in this window
 */
export async function findBestDesktopBridge(
  currentHostId: string,
  preferredDesktopHostId?: string,
): Promise<{
  bridge: RegisteredDesktopHostBridge;
  isLocalSelf: boolean;
  sshTargetHint?: string;
} | null> {
  const bridges = listDesktopHostBridges();
  if (bridges.length === 0) return null;

  await Promise.all(
    bridges.map((b) => (b.cachedInfo ? Promise.resolve(b.cachedInfo) : b.refreshInfo().catch(() => null))),
  );

  const guiBridges = bridges.filter((b) => b.cachedInfo?.capabilities.supportsNativeDesktopOpen === true);
  if (guiBridges.length === 0) return null;

  const isSameHost = (b: RegisteredDesktopHostBridge, targetId: string) =>
    b.hostId === targetId || b.cachedInfo?.selfServerId === targetId;

  const pref = preferredDesktopHostId?.trim();
  if (pref) {
    const matchedPref = guiBridges.find((b) => isSameHost(b, pref));
    if (matchedPref) {
      const remoteEntry = matchedPref.cachedInfo?.connectedHosts.find((h) => h.serverId === currentHostId);
      return {
        bridge: matchedPref,
        isLocalSelf: isSameHost(matchedPref, currentHostId),
        sshTargetHint: remoteEntry?.targetDescription,
      };
    }
  }

  // If another local GUI host lists `currentHostId` as a connected remote host, route to that local GUI host!
  for (const b of guiBridges) {
    if (isSameHost(b, currentHostId)) continue;
    const remoteEntry = b.cachedInfo?.connectedHosts.find((h) => h.serverId === currentHostId);
    if (remoteEntry) {
      return {
        bridge: b,
        isLocalSelf: false,
        sshTargetHint: remoteEntry.targetDescription,
      };
    }
  }

  // If browsing the local GUI desktop host directly
  const selfGui = guiBridges.find((b) => isSameHost(b, currentHostId));
  if (selfGui) {
    return { bridge: selfGui, isLocalSelf: true };
  }

  // Fallback to the first available online GUI desktop host in this window
  return { bridge: guiBridges[0], isLocalSelf: false };
}

// --- Rich Extension & Folder Role SVG Icon System + Theme-Aware Diff Palette ---

/** Detects whether a Paseo theme surface color (`#rgb`, `#rrggbb`, or `rgb(...)`) is dark. */
export function isDarkSurfaceColor(surfaceColor: string | undefined | null): boolean {
  if (!surfaceColor || typeof surfaceColor !== "string") return true;
  const s = surfaceColor.trim();
  let r: number | null = null;
  let g: number | null = null;
  let b: number | null = null;
  if (s.startsWith("#")) {
    const hex = s.slice(1);
    if (hex.length === 3 || hex.length === 4) {
      r = Number.parseInt(hex[0] + hex[0], 16);
      g = Number.parseInt(hex[1] + hex[1], 16);
      b = Number.parseInt(hex[2] + hex[2], 16);
    } else if (hex.length === 6 || hex.length === 8) {
      r = Number.parseInt(hex.slice(0, 2), 16);
      g = Number.parseInt(hex.slice(2, 4), 16);
      b = Number.parseInt(hex.slice(4, 6), 16);
    }
  } else {
    const m = /^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})/i.exec(s);
    if (m) {
      r = Number(m[1]);
      g = Number(m[2]);
      b = Number(m[3]);
    }
  }
  if (r === null || g === null || b === null || Number.isNaN(r) || Number.isNaN(g) || Number.isNaN(b)) {
    return true;
  }
  const luminance = 0.2126 * r + 0.7152 * g + 0.0722 * b;
  return luminance < 140;
}

const FOLDER_ROLE_BY_NAME: Readonly<Record<string, string>> = {
  src: "dir-src",
  client: "dir-src",
  app: "dir-src",
  components: "dir-src",
  ui: "dir-src",
  pages: "dir-src",
  views: "dir-src",
  hooks: "dir-src",
  web: "dir-src",
  frontend: "dir-src",
  server: "dir-server",
  api: "dir-server",
  backend: "dir-server",
  daemon: "dir-server",
  services: "dir-server",
  routes: "dir-server",
  shared: "dir-shared",
  common: "dir-shared",
  core: "dir-shared",
  lib: "dir-shared",
  libs: "dir-shared",
  packages: "dir-shared",
  utils: "dir-shared",
  schemas: "dir-shared",
  types: "dir-shared",
  tests: "dir-test",
  test: "dir-test",
  __tests__: "dir-test",
  spec: "dir-test",
  specs: "dir-test",
  e2e: "dir-test",
  docs: "dir-docs",
  doc: "dir-docs",
  guides: "dir-docs",
  wiki: "dir-docs",
  scripts: "dir-config",
  bin: "dir-config",
  tools: "dir-config",
  config: "dir-config",
  ".github": "dir-config",
  ".vscode": "dir-config",
  ".husky": "dir-config",
  assets: "dir-assets",
  public: "dir-assets",
  static: "dir-assets",
  images: "dir-assets",
  img: "dir-assets",
  icons: "dir-assets",
  screenshots: "dir-assets",
  media: "dir-assets",
  fonts: "dir-assets",
  node_modules: "dir-build",
  dist: "dir-build",
  build: "dir-build",
  out: "dir-build",
  coverage: "dir-build",
  ".next": "dir-build",
  ".turbo": "dir-build",
  target: "dir-build",
  vendor: "dir-build",
  ".git": "dir-git",
};

/** Classifies any filesystem entry into a fine-grained semantic icon kind for distinct icons and colors. */
export function classifyEntryIconKind(entry: {
  name: string;
  kind: EntryKind;
  linkTargetKind?: LinkTargetKind;
}): string {
  const lower = entry.name.toLowerCase();
  if (entry.kind === "link" && entry.linkTargetKind === "directory") {
    return "dir-symlink";
  }
  if (entry.kind === "directory") {
    if (Object.hasOwn(FOLDER_ROLE_BY_NAME, lower)) {
      return FOLDER_ROLE_BY_NAME[lower];
    }
    if (lower.startsWith(".")) return "dir-hidden";
    return "dir-default";
  }
  if (entry.kind === "link") {
    return "symlink";
  }

  // Exact & special filename matches first
  if (lower === "package.json") return "package-json";
  if (
    lower === "package-lock.json" ||
    lower === "pnpm-lock.yaml" ||
    lower === "yarn.lock" ||
    lower === "bun.lock" ||
    lower === "bun.lockb" ||
    lower === "cargo.lock" ||
    lower === "poetry.lock" ||
    lower.endsWith(".lock")
  ) {
    return "lock";
  }
  if (lower === "tsconfig.json" || /^tsconfig\..+\.json$/.test(lower) || lower === "jsconfig.json") {
    return "tsconfig";
  }
  if (lower === "paseo-plugin.json") return "plugin-json";
  if (
    lower.startsWith("eslint.config.") ||
    lower.startsWith(".eslintrc") ||
    lower === "biome.json" ||
    lower.startsWith(".prettier") ||
    lower === ".editorconfig"
  ) {
    return "lint-config";
  }
  if (lower === "license" || lower.startsWith("license.") || lower === "copying" || lower.startsWith("copying.")) {
    return "license";
  }
  if (
    lower === "dockerfile" ||
    lower.startsWith("dockerfile.") ||
    lower.startsWith("docker-compose") ||
    lower === "compose.yml" ||
    lower === "compose.yaml"
  ) {
    return "docker";
  }
  if (lower === ".gitignore" || lower === ".gitattributes" || lower === ".gitmodules" || lower === ".gitkeep") {
    return "git";
  }
  if (lower === ".env" || lower.startsWith(".env.") || lower === ".npmrc" || lower === ".nvmrc") {
    return "env";
  }
  if (lower === "makefile" || lower === "gnumakefile") return "shell";
  if (lower === "go.mod" || lower === "go.sum") return "go";
  if (lower === "cargo.toml") return "rust";

  // Compound & extension matches
  if (/\.(d\.ts|d\.mts|d\.cts)$/.test(lower)) return "dts";
  if (/\.(ts|mts|cts)$/.test(lower)) return "ts";
  if (lower.endsWith(".tsx")) return "tsx";
  if (lower.endsWith(".jsx")) return "jsx";
  if (/\.(js|mjs|cjs)$/.test(lower)) return "js";
  if (/\.(json|jsonc|json5)$/.test(lower)) return "json";
  if (
    /\.(md|mdx|markdown)$/.test(lower) ||
    lower.startsWith("readme") ||
    lower.startsWith("overview") ||
    lower.startsWith("release_notes") ||
    lower.startsWith("changelog")
  ) {
    return "markdown";
  }
  if (/\.(yml|yaml|toml|ini|conf|cfg|xml|plist)$/.test(lower)) return "yaml";
  if (/\.(sh|bash|zsh|fish|ps1|bat|cmd)$/.test(lower)) return "shell";
  if (/\.(html|htm)$/.test(lower)) return "html";
  if (/\.(css|scss|sass|less)$/.test(lower)) return "css";
  if (lower.endsWith(".vue")) return "vue";
  if (lower.endsWith(".svelte")) return "svelte";
  if (/\.(py|pyi|ipynb)$/.test(lower)) return "python";
  if (lower.endsWith(".rs")) return "rust";
  if (lower.endsWith(".go")) return "go";
  if (lower.endsWith(".swift")) return "swift";
  if (/\.(c|h|cpp|hpp|cc|cxx|cs)$/.test(lower)) return "c-cpp";
  if (/\.(java|kt|kts|gradle|scala)$/.test(lower)) return "jvm";
  if (lower.endsWith(".svg")) return "svg";
  if (/\.(png|jpg|jpeg|webp|gif|bmp|ico|avif|heic|tiff?)$/.test(lower)) return "image";
  if (/\.(mp3|wav|flac|ogg|m4a|mp4|mov|webm|mkv|avi)$/.test(lower)) return "media";
  if (/\.(zip|tar|gz|tgz|bz2|xz|7z|rar|wasm|dmg|deb|rpm)$/.test(lower)) return "archive";
  if (lower.endsWith(".pdf")) return "pdf";
  if (/\.(sql|sqlite|sqlite3|db|prisma)$/.test(lower)) return "database";
  if (/\.(csv|tsv)$/.test(lower)) return "csv";
  if (/\.(txt|log|rst)$/.test(lower)) return "text";
  return "file";
}

interface IconPaletteSpec {
  dark: string;
  light: string;
}

const ENTRY_ICON_COLORS: Readonly<Record<string, IconPaletteSpec>> = {
  "dir-default": { dark: "#60a5fa", light: "#2563eb" },
  "dir-src": { dark: "#38bdf8", light: "#0284c7" },
  "dir-server": { dark: "#818cf8", light: "#4f46e5" },
  "dir-shared": { dark: "#2dd4bf", light: "#0d9488" },
  "dir-test": { dark: "#34d399", light: "#059669" },
  "dir-docs": { dark: "#60a5fa", light: "#2563eb" },
  "dir-config": { dark: "#fbbf24", light: "#d97706" },
  "dir-assets": { dark: "#fb7185", light: "#e11d48" },
  "dir-build": { dark: "#94a3b8", light: "#64748b" },
  "dir-git": { dark: "#fb923c", light: "#ea580c" },
  "dir-hidden": { dark: "#94a3b8", light: "#64748b" },
  "dir-symlink": { dark: "#22d3ee", light: "#0891b2" },
  ts: { dark: "#3b82f6", light: "#2563eb" },
  dts: { dark: "#60a5fa", light: "#0284c7" },
  tsx: { dark: "#22d3ee", light: "#0891b2" },
  jsx: { dark: "#38bdf8", light: "#0284c7" },
  js: { dark: "#facc15", light: "#ca8a04" },
  json: { dark: "#fbbf24", light: "#d97706" },
  "package-json": { dark: "#f87171", light: "#dc2626" },
  lock: { dark: "#f59e0b", light: "#b45309" },
  tsconfig: { dark: "#60a5fa", light: "#2563eb" },
  "plugin-json": { dark: "#818cf8", light: "#4f46e5" },
  "lint-config": { dark: "#a78bfa", light: "#7c3aed" },
  markdown: { dark: "#60a5fa", light: "#2563eb" },
  license: { dark: "#f59e0b", light: "#b45309" },
  yaml: { dark: "#f472b6", light: "#db2777" },
  env: { dark: "#eab308", light: "#a16207" },
  shell: { dark: "#4ade80", light: "#16a34a" },
  html: { dark: "#fb923c", light: "#ea580c" },
  css: { dark: "#c084fc", light: "#9333ea" },
  vue: { dark: "#4ade80", light: "#16a34a" },
  svelte: { dark: "#f97316", light: "#ea580c" },
  python: { dark: "#60a5fa", light: "#2563eb" },
  rust: { dark: "#fb923c", light: "#c2410c" },
  go: { dark: "#22d3ee", light: "#0891b2" },
  swift: { dark: "#f97316", light: "#ea580c" },
  "c-cpp": { dark: "#818cf8", light: "#4f46e5" },
  jvm: { dark: "#f87171", light: "#dc2626" },
  svg: { dark: "#fbbf24", light: "#d97706" },
  image: { dark: "#34d399", light: "#059669" },
  media: { dark: "#f472b6", light: "#db2777" },
  archive: { dark: "#fb923c", light: "#c2410c" },
  pdf: { dark: "#f87171", light: "#dc2626" },
  database: { dark: "#38bdf8", light: "#0284c7" },
  csv: { dark: "#4ade80", light: "#16a34a" },
  git: { dark: "#f87171", light: "#dc2626" },
  docker: { dark: "#38bdf8", light: "#0284c7" },
  text: { dark: "#94a3b8", light: "#64748b" },
  symlink: { dark: "#22d3ee", light: "#0891b2" },
  file: { dark: "#94a3b8", light: "#64748b" },
};

function buildFolderSvg(color: string, expanded: boolean, kindKey: string): string {
  const fillOpacity = expanded ? "0.24" : "0.18";
  const base = expanded
    ? `<path d="M3 6.8A2.3 2.3 0 0 1 5.3 4.5h3.7a1.8 1.8 0 0 1 1.35.6l1.05 1.15a1.2 1.2 0 0 0 .9.4h6.4A2.3 2.3 0 0 1 21 8.95v1.35H6.1a2 2 0 0 0-1.92 1.45L3 16.2V6.8Z" fill="${color}" fill-opacity="0.22" stroke="${color}" stroke-width="1.65" stroke-linejoin="round"/><path d="M3.4 17.75 4.85 11.9A1.7 1.7 0 0 1 6.5 10.6h13.7a1.5 1.5 0 0 1 1.46 1.85l-1.35 5.4A2.1 2.1 0 0 1 18.28 19.5H5.15a1.8 1.8 0 0 1-1.75-1.75Z" fill="${color}" fill-opacity="${fillOpacity}" stroke="${color}" stroke-width="1.65" stroke-linejoin="round"/>`
    : `<path d="M3 7a2.3 2.3 0 0 1 2.3-2.3h3.65a1.8 1.8 0 0 1 1.35.6l1.1 1.2a1.2 1.2 0 0 0 .9.4h6.4A2.3 2.3 0 0 1 21 9.2v8.1a2.3 2.3 0 0 1-2.3 2.3H5.3A2.3 2.3 0 0 1 3 17.3V7Z" fill="${color}" fill-opacity="${fillOpacity}" stroke="${color}" stroke-width="1.7" stroke-linejoin="round"/>`;

  let badge = "";
  if (kindKey === "dir-symlink") {
    badge = `<path d="M13 15.5h3.5V12M16.5 12 12 16.5" stroke="${color}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`;
  } else if (kindKey === "dir-src") {
    badge = `<path d="M10.5 12.2 8.7 14l1.8 1.8M13.5 12.2 15.3 14l-1.8 1.8" stroke="${color}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>`;
  } else if (kindKey === "dir-test") {
    badge = `<path d="M9.5 14.2 11.3 16l3.4-3.6" stroke="${color}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`;
  } else if (kindKey === "dir-assets") {
    badge = `<circle cx="10.2" cy="13.2" r="1.2" fill="${color}"/><path d="M10.5 16.3 13 13.5l2.5 2.8" stroke="${color}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>`;
  } else if (kindKey === "dir-server") {
    badge = `<path d="M9 12.5h6M9 15.5h6" stroke="${color}" stroke-width="1.6" stroke-linecap="round"/>`;
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none">${base}${badge}</svg>`;
}

function buildFileSvg(kindKey: string, color: string): string {
  const wrap = (inner: string) =>
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none">${inner}</svg>`;

  switch (kindKey) {
    case "ts":
    case "dts":
      return wrap(
        `<rect x="3" y="3" width="18" height="18" rx="3.5" fill="${color}" fill-opacity="0.18" stroke="${color}" stroke-width="1.7"/><path d="M7.2 10.2h4.4M9.4 10.2v6.6" stroke="${color}" stroke-width="1.8" stroke-linecap="round"/><path d="M16.8 11.4c-.4-.8-1.1-1.2-2-1.2-1.1 0-1.9.6-1.9 1.5 0 2.1 4.1 1.2 4.1 3.5 0 1.1-.9 1.8-2.2 1.8-1 0-1.9-.4-2.3-1.2" stroke="${color}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
      );
    case "js":
      return wrap(
        `<rect x="3" y="3" width="18" height="18" rx="3.5" fill="${color}" fill-opacity="0.18" stroke="${color}" stroke-width="1.7"/><path d="M10.5 10.2v4.9c0 1.1-.7 1.8-1.7 1.8-.8 0-1.4-.4-1.7-1" stroke="${color}" stroke-width="1.8" stroke-linecap="round"/><path d="M16.9 11.4c-.4-.8-1.1-1.2-2-1.2-1.1 0-1.8.6-1.8 1.5 0 2.1 4 1.2 4 3.5 0 1.1-.9 1.8-2.2 1.8-1 0-1.8-.4-2.2-1.2" stroke="${color}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
      );
    case "tsx":
    case "jsx":
      return wrap(
        `<circle cx="12" cy="12" r="2.1" fill="${color}"/><ellipse cx="12" cy="12" rx="9" ry="3.8" stroke="${color}" stroke-width="1.5"/><ellipse cx="12" cy="12" rx="9" ry="3.8" transform="rotate(60 12 12)" stroke="${color}" stroke-width="1.5"/><ellipse cx="12" cy="12" rx="9" ry="3.8" transform="rotate(120 12 12)" stroke="${color}" stroke-width="1.5"/>`,
      );
    case "json":
      return wrap(
        `<path d="M8.5 5.5C6.8 5.5 6.2 6.5 6.2 8v2.2c0 1-.6 1.8-1.7 1.8 1.1 0 1.7.8 1.7 1.8V16c0 1.5.6 2.5 2.3 2.5" stroke="${color}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/><path d="M15.5 5.5c1.7 0 2.3 1 2.3 2.5v2.2c0 1 .6 1.8 1.7 1.8-1.1 0-1.7.8-1.7 1.8V16c0 1.5-.6 2.5-2.3 2.5" stroke="${color}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/><circle cx="10.2" cy="12" r="1.1" fill="${color}"/><circle cx="13.8" cy="12" r="1.1" fill="${color}"/>`,
      );
    case "tsconfig":
      return wrap(
        `<circle cx="12" cy="12" r="3.4" fill="${color}" fill-opacity="0.2" stroke="${color}" stroke-width="1.7"/><path d="M12 3.8v2.2M12 18v2.2M3.8 12H6M18 12h2.2M6.2 6.2l1.6 1.6M16.2 16.2l1.6 1.6M17.8 6.2l-1.6 1.6M7.8 16.2l-1.6 1.6" stroke="${color}" stroke-width="1.8" stroke-linecap="round"/>`,
      );
    case "package-json":
      return wrap(
        `<path d="M12 3.2 19.5 7.4v9.2L12 20.8 4.5 16.6V7.4L12 3.2Z" fill="${color}" fill-opacity="0.16" stroke="${color}" stroke-width="1.7" stroke-linejoin="round"/><path d="M4.8 7.6 12 11.8l7.2-4.2M12 11.8v8.8" stroke="${color}" stroke-width="1.65" stroke-linejoin="round"/>`,
      );
    case "lock":
      return wrap(
        `<rect x="5" y="10.5" width="14" height="10" rx="2.5" fill="${color}" fill-opacity="0.18" stroke="${color}" stroke-width="1.7"/><path d="M8.5 10.5V7.8a3.5 3.5 0 0 1 7 0v2.7" stroke="${color}" stroke-width="1.75" stroke-linecap="round"/><circle cx="12" cy="15.4" r="1.4" fill="${color}"/>`,
      );
    case "plugin-json":
      return wrap(
        `<path d="M12 3.5 14.3 9l5.7 2.2-5.7 2.3L12 19.5l-2.3-6L4 11.2 9.7 9 12 3.5Z" fill="${color}" fill-opacity="0.2" stroke="${color}" stroke-width="1.7" stroke-linejoin="round"/>`,
      );
    case "lint-config":
      return wrap(
        `<path d="M12 3.5 19.4 7.75v8.5L12 20.5l-7.4-4.25v-8.5L12 3.5Z" fill="${color}" fill-opacity="0.18" stroke="${color}" stroke-width="1.7" stroke-linejoin="round"/><circle cx="12" cy="12" r="2.7" stroke="${color}" stroke-width="1.7"/>`,
      );
    case "markdown":
      return wrap(
        `<rect x="2.8" y="5" width="18.4" height="14" rx="2.6" fill="${color}" fill-opacity="0.16" stroke="${color}" stroke-width="1.7"/><path d="M6.2 15.2V8.8l2.6 3.2 2.6-3.2v6.4" stroke="${color}" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/><path d="M16.2 8.8v6.2m0 0-2-2.1m2 2.1 2-2.1" stroke="${color}" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/>`,
      );
    case "license":
      return wrap(
        `<path d="M12 3.2 19 6v5.5c0 4.6-3 7.6-7 9.3-4-1.7-7-4.7-7-9.3V6l7-2.8Z" fill="${color}" fill-opacity="0.18" stroke="${color}" stroke-width="1.7" stroke-linejoin="round"/><path d="M9.2 12l2 2 3.8-4" stroke="${color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>`,
      );
    case "yaml":
      return wrap(
        `<path d="M5 7h14M5 12h14M5 17h14" stroke="${color}" stroke-width="1.75" stroke-linecap="round"/><circle cx="9" cy="7" r="2.1" fill="${color}"/><circle cx="15" cy="12" r="2.1" fill="${color}"/><circle cx="10.5" cy="17" r="2.1" fill="${color}"/>`,
      );
    case "env":
      return wrap(
        `<circle cx="8.8" cy="12" r="3.6" fill="${color}" fill-opacity="0.18" stroke="${color}" stroke-width="1.75"/><path d="M12.4 12h7.6m-2.4 0v2.6m-2.8-2.6v1.8" stroke="${color}" stroke-width="1.8" stroke-linecap="round"/>`,
      );
    case "shell":
      return wrap(
        `<rect x="3" y="4.5" width="18" height="15" rx="2.8" fill="${color}" fill-opacity="0.16" stroke="${color}" stroke-width="1.7"/><path d="M7 9.3 10.2 12 7 14.7M12.2 14.8h4.5" stroke="${color}" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"/>`,
      );
    case "html":
      return wrap(
        `<path d="M8.5 7.2 3.8 12l4.7 4.8M15.5 7.2l4.7 4.8-4.7 4.8M13.5 5.8l-3 12.4" stroke="${color}" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"/>`,
      );
    case "css":
      return wrap(
        `<path d="M9.8 4.8 7.8 19.2M16.2 4.8l-2 14.4M5 9.2h14.5M4.5 14.8H19" stroke="${color}" stroke-width="1.85" stroke-linecap="round"/>`,
      );
    case "vue":
      return wrap(
        `<path d="M3.5 5.5h3.8L12 13.8l4.7-8.3h3.8L12 20 3.5 5.5Z" fill="${color}" fill-opacity="0.2" stroke="${color}" stroke-width="1.65" stroke-linejoin="round"/>`,
      );
    case "svelte":
      return wrap(
        `<path d="M15.8 6.4c-1.8-1.4-4.7-1.4-6.3.2-1.4 1.4-1.2 3.7.5 4.7l4 2.2c1.6.9 1.8 3.2.4 4.5-1.6 1.5-4.4 1.5-6.2.1" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>`,
      );
    case "python":
      return wrap(
        `<path d="M8 9V6.8C8 5.2 9.4 4 12 4s4 1.2 4 2.8v3.4c0 1.3-1 2.3-2.4 2.3h-3.2C8.9 12.5 8 13.5 8 14.9v2.3C8 18.8 9.4 20 12 20s4-1.2 4-2.8V15" stroke="${color}" stroke-width="1.75" stroke-linecap="round"/><circle cx="10.2" cy="6.8" r="1" fill="${color}"/><circle cx="13.8" cy="17.2" r="1" fill="${color}"/>`,
      );
    case "rust":
      return wrap(
        `<circle cx="12" cy="12" r="4.6" fill="${color}" fill-opacity="0.18" stroke="${color}" stroke-width="1.8"/><path d="M12 3.5v2.3M12 18.2v2.3M3.5 12h2.3M18.2 12h2.3M5.9 5.9l1.7 1.7M16.4 16.4l1.7 1.7M18.1 5.9l-1.7 1.7M7.6 16.4l-1.7 1.7" stroke="${color}" stroke-width="1.8" stroke-linecap="round"/>`,
      );
    case "go":
      return wrap(
        `<path d="M3.5 9.5h4.2M2.8 12.5h4.6M4.2 15.5h3.5" stroke="${color}" stroke-width="1.7" stroke-linecap="round"/><circle cx="14.8" cy="12" r="5.2" fill="${color}" fill-opacity="0.18" stroke="${color}" stroke-width="1.8"/><path d="M14.8 12h3.4" stroke="${color}" stroke-width="1.75" stroke-linecap="round"/>`,
      );
    case "swift":
      return wrap(
        `<path d="M18.8 17.6c-2.6 1.8-6.4 1.9-9.8-.2-2.2-1.3-3.8-3.2-4.6-5.2 2.4 1.7 5.2 2.4 7.7 1.8-2.6-2-4.7-4.7-5.6-7.4 2.4 1.9 5 3.3 7.6 4.1-1.3-1.8-2.2-3.7-2.6-5.7 3.9 2.6 6.7 6.8 6.4 10.6.8.9 1.2 1.6.9 2Z" fill="${color}" fill-opacity="0.2" stroke="${color}" stroke-width="1.55" stroke-linejoin="round"/>`,
      );
    case "c-cpp":
    case "jvm":
      return wrap(
        `<path d="M12 3.2 19.6 7.6v8.8L12 20.8 4.4 16.4V7.6L12 3.2Z" fill="${color}" fill-opacity="0.18" stroke="${color}" stroke-width="1.7" stroke-linejoin="round"/><path d="M14.5 9.6a3.2 3.2 0 1 0 0 4.8" stroke="${color}" stroke-width="1.9" stroke-linecap="round"/>`,
      );
    case "svg":
      return wrap(
        `<path d="M4.5 18.5 11.2 5.8a1 1 0 0 1 1.6 0l6.7 12.7" stroke="${color}" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/><circle cx="12" cy="5.5" r="1.8" fill="${color}"/><circle cx="4.8" cy="18.2" r="1.8" fill="${color}"/><circle cx="19.2" cy="18.2" r="1.8" fill="${color}"/>`,
      );
    case "image":
      return wrap(
        `<rect x="3.2" y="4.2" width="17.6" height="15.6" rx="2.6" fill="${color}" fill-opacity="0.16" stroke="${color}" stroke-width="1.7"/><circle cx="8.6" cy="9.4" r="1.7" fill="${color}"/><path d="M4.2 17.2 9.4 12.4l3.3 3.1 2.7-2.4 4.4 4.1" stroke="${color}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
      );
    case "media":
      return wrap(
        `<rect x="3.2" y="4.5" width="17.6" height="15" rx="2.6" fill="${color}" fill-opacity="0.16" stroke="${color}" stroke-width="1.7"/><path d="M10 9.1 15.8 12 10 14.9V9.1Z" fill="${color}"/>`,
      );
    case "archive":
      return wrap(
        `<rect x="4" y="4" width="16" height="16" rx="2.6" fill="${color}" fill-opacity="0.16" stroke="${color}" stroke-width="1.7"/><path d="M12 4.5v15M10.5 7.5h1.5M12 10.5h1.5M10.5 13.5h1.5M12 16.5h1.5" stroke="${color}" stroke-width="1.7" stroke-linecap="round"/>`,
      );
    case "pdf":
      return wrap(
        `<path d="M6 3.5h7.8L18.5 8.2V19a1.5 1.5 0 0 1-1.5 1.5H6A1.5 1.5 0 0 1 4.5 19V5A1.5 1.5 0 0 1 6 3.5Z" fill="${color}" fill-opacity="0.18" stroke="${color}" stroke-width="1.7" stroke-linejoin="round"/><path d="M13.5 3.8v4.7h4.7M8 13.5h8M8 16.5h5" stroke="${color}" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/>`,
      );
    case "database":
      return wrap(
        `<ellipse cx="12" cy="6.5" rx="7" ry="2.8" fill="${color}" fill-opacity="0.2" stroke="${color}" stroke-width="1.7"/><path d="M5 6.5v11c0 1.55 3.13 2.8 7 2.8s7-1.25 7-2.8v-11M5 12c0 1.55 3.13 2.8 7 2.8s7-1.25 7-2.8" stroke="${color}" stroke-width="1.7"/>`,
      );
    case "csv":
      return wrap(
        `<rect x="3.5" y="4.5" width="17" height="15" rx="2.4" fill="${color}" fill-opacity="0.16" stroke="${color}" stroke-width="1.7"/><path d="M3.8 9.5h16.4M3.8 14.5h16.4M9.5 4.8v14.4M14.8 4.8v14.4" stroke="${color}" stroke-width="1.5"/>`,
      );
    case "git":
      return wrap(
        `<circle cx="7" cy="6.5" r="2.2" fill="${color}" fill-opacity="0.22" stroke="${color}" stroke-width="1.7"/><circle cx="7" cy="17.5" r="2.2" fill="${color}" fill-opacity="0.22" stroke="${color}" stroke-width="1.7"/><circle cx="17" cy="9.5" r="2.2" fill="${color}" fill-opacity="0.22" stroke="${color}" stroke-width="1.7"/><path d="M7 8.7v6.6M17 11.7c0 3-2.5 5.3-7.8 5.8" stroke="${color}" stroke-width="1.7" stroke-linecap="round"/>`,
      );
    case "docker":
      return wrap(
        `<path d="M4.5 13h15c-.4 3.5-3.2 6-7.5 6s-7.1-2.5-7.5-6Z" fill="${color}" fill-opacity="0.2" stroke="${color}" stroke-width="1.65" stroke-linejoin="round"/><rect x="6.5" y="8.8" width="2.8" height="2.6" rx="0.5" stroke="${color}" stroke-width="1.5"/><rect x="10.6" y="8.8" width="2.8" height="2.6" rx="0.5" stroke="${color}" stroke-width="1.5"/><rect x="14.7" y="8.8" width="2.8" height="2.6" rx="0.5" stroke="${color}" stroke-width="1.5"/><rect x="10.6" y="5.1" width="2.8" height="2.6" rx="0.5" stroke="${color}" stroke-width="1.5"/>`,
      );
    case "symlink":
      return wrap(
        `<path d="M9.5 14.5 14.5 9.5M10.5 7.5l1.6-1.6a3.5 3.5 0 0 1 5 5l-1.6 1.6M13.5 16.5l-1.6 1.6a3.5 3.5 0 0 1-5-5l1.6-1.6" stroke="${color}" stroke-width="1.8" stroke-linecap="round"/>`,
      );
    case "text":
      return wrap(
        `<path d="M6.2 3.5h7.6L18.5 8.2V19a1.5 1.5 0 0 1-1.5 1.5H6.2A1.5 1.5 0 0 1 4.7 19V5a1.5 1.5 0 0 1 1.5-1.5Z" fill="${color}" fill-opacity="0.14" stroke="${color}" stroke-width="1.65" stroke-linejoin="round"/><path d="M13.5 3.8v4.5h4.5M8 12h8M8 15.5h5.5" stroke="${color}" stroke-width="1.6" stroke-linecap="round"/>`,
      );
    default:
      return wrap(
        `<path d="M6.2 3.5h7.6L18.5 8.2V19a1.5 1.5 0 0 1-1.5 1.5H6.2A1.5 1.5 0 0 1 4.7 19V5a1.5 1.5 0 0 1 1.5-1.5Z" fill="${color}" fill-opacity="0.12" stroke="${color}" stroke-width="1.65" stroke-linejoin="round"/><path d="M13.5 3.8v4.5h4.5" stroke="${color}" stroke-width="1.65" stroke-linejoin="round"/>`,
      );
  }
}

export interface ResolvedEntryVisual {
  kindKey: string;
  icon: { svg: string };
  color: string;
}

const entryVisualCache = new Map<string, ResolvedEntryVisual>();

/**
 * Resolves a cached, theme-calibrated inline SVG icon + semantic color for any file or folder entry.
 * All SVGs are pure geometric vectors compliant with Paseo's `findSvgIconProblem` contract.
 */
export function resolveEntryVisual(
  entry: { name: string; kind: EntryKind; hidden?: boolean; linkTargetKind?: LinkTargetKind },
  expanded = false,
  surfaceColor = "#0d0f12",
): ResolvedEntryVisual {
  const kindKey = classifyEntryIconKind(entry);
  const dark = isDarkSurfaceColor(surfaceColor);
  const isFolder = kindKey.startsWith("dir-");
  const cacheKey = `${kindKey}|${dark ? 1 : 0}|${isFolder && expanded ? 1 : 0}`;
  const hit = entryVisualCache.get(cacheKey);
  if (hit) return hit;

  const spec = Object.hasOwn(ENTRY_ICON_COLORS, kindKey)
    ? ENTRY_ICON_COLORS[kindKey]
    : ENTRY_ICON_COLORS.file;
  const color = dark ? spec.dark : spec.light;
  const svg = isFolder ? buildFolderSvg(color, expanded, kindKey) : buildFileSvg(kindKey, color);
  const visual: ResolvedEntryVisual = { kindKey, icon: { svg }, color };
  if (entryVisualCache.size < 256) {
    entryVisualCache.set(cacheKey, visual);
  }
  return visual;
}

export interface DiffColorPalette {
  addRowBg: string;
  delRowBg: string;
  addWordBg: string;
  delWordBg: string;
  addGutterBg: string;
  delGutterBg: string;
  hunkBarBg: string;
  emptySideBg: string;
}

/** Returns subtle, high-contrast diff row & inline-word tint colors adapted to dark or light themes. */
export function resolveDiffPalette(surfaceColor: string): DiffColorPalette {
  const dark = isDarkSurfaceColor(surfaceColor);
  if (dark) {
    return {
      addRowBg: "rgba(34, 197, 94, 0.12)",
      delRowBg: "rgba(239, 68, 68, 0.13)",
      addWordBg: "rgba(34, 197, 94, 0.30)",
      delWordBg: "rgba(239, 68, 68, 0.32)",
      addGutterBg: "rgba(34, 197, 94, 0.18)",
      delGutterBg: "rgba(239, 68, 68, 0.20)",
      hunkBarBg: "rgba(56, 189, 248, 0.10)",
      emptySideBg: "rgba(148, 163, 184, 0.06)",
    };
  }
  return {
    addRowBg: "rgba(22, 163, 74, 0.10)",
    delRowBg: "rgba(220, 38, 38, 0.10)",
    addWordBg: "rgba(22, 163, 74, 0.26)",
    delWordBg: "rgba(220, 38, 38, 0.24)",
    addGutterBg: "rgba(22, 163, 74, 0.16)",
    delGutterBg: "rgba(220, 38, 38, 0.15)",
    hunkBarBg: "rgba(2, 132, 199, 0.08)",
    emptySideBg: "rgba(100, 116, 139, 0.07)",
  };
}

// --- Smart Responsive Breadcrumb Truncation & Tooltip ---

export type BreadcrumbDisplayItem<T> =
  | { kind: "segment"; segment: T; index: number; isCurrent: boolean }
  | { kind: "ellipsis"; hiddenSegments: T[] };

/** Estimates rendered pixel width of a breadcrumb segment (accounting for CJK characters and lock icon). */
export function estimateBreadcrumbLabelWidth(label: string, hasLock: boolean): number {
  let textPx = 0;
  for (let i = 0; i < label.length; i += 1) {
    const code = label.charCodeAt(i);
    textPx += code >= 0x2e80 ? 11.5 : 6.6;
  }
  const clampedText = Math.min(textPx, 160);
  return Math.ceil(clampedText) + 12 + (hasLock ? 13 : 0);
}

/**
 * Computes responsive breadcrumbs that ALWAYS keep the trailing current directory visible
 * and collapse overflowed middle ancestor segments into an interactive `…` dropdown item.
 */
export function computeVisibleBreadcrumbs<T extends { label: string; displayPath: string; authorized?: boolean }>(
  segments: readonly T[],
  availableWidthPx: number,
): BreadcrumbDisplayItem<T>[] {
  const count = segments.length;
  if (count === 0) return [];
  if (count === 1) {
    return [{ kind: "segment", segment: segments[0], index: 0, isCurrent: true }];
  }

  const CHEVRON_PX = 14;
  const ELLIPSIS_PX = 26;
  const budget = Math.max(80, availableWidthPx);
  const widths = segments.map((seg) => estimateBreadcrumbLabelWidth(seg.label, seg.authorized === false));
  const totalWidth = widths.reduce((sum, w) => sum + w, 0) + CHEVRON_PX * (count - 1);

  if (totalWidth <= budget) {
    return segments.map((segment, index) => ({
      kind: "segment",
      segment,
      index,
      isCurrent: index === count - 1,
    }));
  }

  const lastIdx = count - 1;
  const lastWidth = Math.min(widths[lastIdx], Math.max(54, budget - ELLIPSIS_PX - CHEVRON_PX));
  let used = lastWidth + ELLIPSIS_PX + CHEVRON_PX;

  // Prefer keeping root segment[0] if it fits comfortably alongside `…` and current directory
  const keepRoot = used + widths[0] + CHEVRON_PX <= budget;
  if (keepRoot) {
    used += widths[0] + CHEVRON_PX;
  }

  // Fill additional trailing ancestors from right to left while within budget
  const tailIndices: number[] = [];
  const stopIdx = keepRoot ? 1 : 0;
  for (let i = lastIdx - 1; i >= stopIdx; i -= 1) {
    const need = widths[i] + CHEVRON_PX;
    if (used + need <= budget) {
      tailIndices.unshift(i);
      used += need;
    } else {
      break;
    }
  }

  const firstTailIdx = tailIndices.length > 0 ? tailIndices[0] : lastIdx;
  const hiddenStart = keepRoot ? 1 : 0;
  const hiddenSegments = segments.slice(hiddenStart, firstTailIdx);

  const result: BreadcrumbDisplayItem<T>[] = [];
  if (keepRoot) {
    result.push({ kind: "segment", segment: segments[0], index: 0, isCurrent: false });
  }
  if (hiddenSegments.length > 0) {
    result.push({ kind: "ellipsis", hiddenSegments });
  }
  for (const idx of tailIndices) {
    result.push({ kind: "segment", segment: segments[idx], index: idx, isCurrent: false });
  }
  result.push({ kind: "segment", segment: segments[lastIdx], index: lastIdx, isCurrent: true });
  return result;
}

/** Attaches a native hover tooltip (`title` attribute) to a Web view node. */
export function attachElementTitle(node: unknown, title: string): void {
  if (Platform.OS !== "web" || !node) return;
  try {
    (node as EventTargetLike).setAttribute?.("title", title);
  } catch {
    // Ignore read-only mock nodes
  }
}

/** Scrolls a tree row element cleanly into view (`block: "nearest"`) on Web/Electron. */
export function scrollElementIntoViewNearest(node: unknown): void {
  if (Platform.OS !== "web" || !node) return;
  try {
    const el = node as { scrollIntoView?(opts?: { block?: string; inline?: string }): void };
    if (typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
  } catch {
    // Ignore unsupported scrollIntoView environments
  }
}

// --- Active Paseo Workspace File Tab Observer (Auto-Reveal / Follow Active File) ---

/**
 * Resolves a Paseo file tab path (relative or absolute, with optional `#L10` line fragment)
 * into a clean absolute host path matching `flavor`.
 */
export function resolveWorkspaceTabFilePath(
  rawPath: string,
  workspaceRootPath: string | null,
  flavor: PlatformFlavor = "posix",
): string | null {
  let clean = rawPath.trim();
  if (!clean) return null;
  // Strip ONLY recognized terminal line/column hash fragments (e.g. `#L42`, `#L10C2-L20C8`, `#line=12-20`)
  // so filenames containing literal `#` characters (e.g. `report#final.md`) remain intact!
  clean = clean.replace(/#(?:L\d+(?:C\d+)?(?:-L?\d+(?:C\d+)?)?|line=\d+(?:-\d+)?)$/i, "");
  if (!clean) return null;

  const isWinAbs = /^[a-zA-Z]:[\\/]/.test(clean) || clean.startsWith("\\\\");
  const isPosixAbs = clean.startsWith("/");
  if (isWinAbs) {
    return clean.replaceAll("/", "\\").replace(/\\+$/, "");
  }
  if (isPosixAbs) {
    const collapsed = clean.replace(/\/+/g, "/");
    return collapsed.length > 1 ? collapsed.replace(/\/+$/, "") : collapsed;
  }

  if (!workspaceRootPath) return null;
  const relSegments = clean
    .replaceAll("\\", "/")
    .split("/")
    .filter((seg) => seg.length > 0 && seg !== ".");
  if (relSegments.length === 0 || relSegments.some((seg) => seg === "..")) {
    return null;
  }
  if (flavor === "win32") {
    const root = workspaceRootPath.replaceAll("/", "\\").replace(/\\+$/, "");
    return `${root}\\${relSegments.join("\\")}`;
  }
  const root = workspaceRootPath.replaceAll("\\", "/").replace(/\/+$/, "");
  return `${root || ""}/${relSegments.join("/")}`;
}

interface PersistedWorkspaceTabLike {
  tabId?: unknown;
  target?: {
    kind?: unknown;
    path?: unknown;
  } | null;
}

interface PersistedWorkspacePaneLike {
  id?: unknown;
  focusedTabId?: unknown;
  tabs?: PersistedWorkspaceTabLike[];
  hidden?: unknown;
}

interface PersistedLayoutNodeLike {
  kind?: unknown;
  pane?: PersistedWorkspacePaneLike;
  group?: {
    children?: PersistedLayoutNodeLike[];
  };
}

function collectVisiblePanesFromLayoutNode(
  node: PersistedLayoutNodeLike | null | undefined,
  out: PersistedWorkspacePaneLike[],
): void {
  if (!node || typeof node !== "object") return;
  if (node.kind === "pane" && node.pane && typeof node.pane === "object") {
    if (node.pane.hidden !== true) {
      out.push(node.pane);
    }
    return;
  }
  if (node.kind === "group" && Array.isArray(node.group?.children)) {
    for (const child of node.group.children) {
      collectVisiblePanesFromLayoutNode(child, out);
    }
  }
}

function readFocusedFileFromPane(pane: PersistedWorkspacePaneLike): { tabId: string; path: string } | null {
  const focusedId = typeof pane.focusedTabId === "string" ? pane.focusedTabId : null;
  if (!focusedId || !Array.isArray(pane.tabs)) return null;
  const tab = pane.tabs.find((t) => t && t.tabId === focusedId);
  if (tab?.target?.kind === "file" && typeof tab.target.path === "string" && tab.target.path.trim().length > 0) {
    return { tabId: focusedId, path: tab.target.path.trim() };
  }
  return null;
}

export interface ActiveWorkspaceFileSnapshot {
  filePath: string | null;
  editorFocused: boolean;
  selectionKey: string;
}

/**
 * Pure parser for Paseo's persisted `workspace-layout-state` JSON in `localStorage`.
 * Returns the active open file tab for `(hostId, workspaceId)` while excluding the Explorer sidebar pane.
 */
export function extractActiveFileFromWorkspaceLayoutJson(
  rawJson: string | null,
  hostId: string,
  workspaceId: string,
): ActiveWorkspaceFileSnapshot {
  const empty: ActiveWorkspaceFileSnapshot = { filePath: null, editorFocused: false, selectionKey: "" };
  if (!rawJson) return empty;
  try {
    const parsed = JSON.parse(rawJson) as {
      state?: Record<string, unknown>;
      layoutByWorkspace?: Record<string, unknown>;
    } | null;
    const state = (parsed && typeof parsed.state === "object" && parsed.state !== null
      ? parsed.state
      : parsed) as Record<string, unknown> | null;
    if (!state || typeof state !== "object") return empty;

    const layoutMap = state.layoutByWorkspace as Record<
      string,
      { root?: PersistedLayoutNodeLike; focusedPaneId?: unknown }
    > | undefined;
    if (!layoutMap || typeof layoutMap !== "object") return empty;

    const exactKey = `${hostId}:${workspaceId}`;
    let workspaceKey: string | null = exactKey in layoutMap ? exactKey : null;
    if (!workspaceKey) {
      const suffix = `:${workspaceId}`;
      workspaceKey = Object.keys(layoutMap).find((k) => k.endsWith(suffix)) ?? null;
    }
    if (!workspaceKey) return empty;

    const layout = layoutMap[workspaceKey];
    if (!layout || !layout.root) return empty;

    const explorerMap = (state.explorerSidebarPaneIdByWorkspace ??
      state.explorerPaneIdByWorkspace) as Record<string, unknown> | undefined;
    const explorerPaneId = typeof explorerMap?.[workspaceKey] === "string" ? (explorerMap[workspaceKey] as string) : null;
    const focusedPaneId = typeof layout.focusedPaneId === "string" ? layout.focusedPaneId : null;

    const panes: PersistedWorkspacePaneLike[] = [];
    collectVisiblePanesFromLayoutNode(layout.root, panes);
    const editorPanes = panes.filter((p) => typeof p.id === "string" && p.id !== explorerPaneId);

    // 1. Prioritize the currently focused editor pane
    if (focusedPaneId && focusedPaneId !== explorerPaneId) {
      const focusedPane = editorPanes.find((p) => p.id === focusedPaneId);
      if (focusedPane) {
        const focusedFile = readFocusedFileFromPane(focusedPane);
        if (focusedFile) {
          return {
            filePath: focusedFile.path,
            editorFocused: true,
            selectionKey: `1:${focusedPaneId}:${focusedFile.tabId}:${focusedFile.path}`,
          };
        }
      }
    }

    // 2. Fallback: another visible non-explorer pane currently displaying a focused file tab
    for (const pane of editorPanes) {
      const file = readFocusedFileFromPane(pane);
      if (file) {
        const pid = String(pane.id ?? "");
        return {
          filePath: file.path,
          editorFocused: false,
          selectionKey: `0:${pid}:${file.tabId}:${file.path}`,
        };
      }
    }

    return empty;
  } catch {
    return empty;
  }
}

const PASEO_WORKSPACE_LAYOUT_STORAGE_KEY = "workspace-layout-state";

/**
 * Observes Paseo's active editor file tab for `(hostId, workspaceId)` with O(1) idle overhead.
 * Emits `onActiveFile` initially (if a file tab is open) and whenever the active file path changes
 * or focus returns from the Explorer sidebar to an open file editor pane.
 */
export function subscribeActiveWorkspaceFile(input: {
  hostId: string;
  workspaceId: string;
  onActiveFile(info: { path: string; editorFocused: boolean; selectionKey: string }): void;
}): () => void {
  if (Platform.OS !== "web") return () => {};
  const store = getLocalStorage();
  if (!store) return () => {};

  let lastRaw: string | null | undefined;
  let lastPath: string | null = null;
  let lastEditorFocused = false;
  let lastSelectionKey = "";
  const pendingTimers = new Set<ReturnType<typeof setTimeout>>();

  const checkNow = (forceEmitIfFile = false) => {
    let raw: string | null = null;
    try {
      raw = store.getItem(PASEO_WORKSPACE_LAYOUT_STORAGE_KEY);
    } catch {
      return;
    }
    if (!forceEmitIfFile && raw === lastRaw) return;
    lastRaw = raw;
    const snap = extractActiveFileFromWorkspaceLayoutJson(raw, input.hostId, input.workspaceId);
    if (!snap.filePath) {
      lastPath = null;
      lastEditorFocused = false;
      lastSelectionKey = "";
      return;
    }
    const pathChanged = snap.filePath !== lastPath;
    const refocusedEditor = snap.editorFocused && !lastEditorFocused;
    const keyChanged = snap.selectionKey !== lastSelectionKey;
    lastPath = snap.filePath;
    lastEditorFocused = snap.editorFocused;
    lastSelectionKey = snap.selectionKey;
    if (forceEmitIfFile || pathChanged || (refocusedEditor && keyChanged)) {
      input.onActiveFile({
        path: snap.filePath,
        editorFocused: snap.editorFocused,
        selectionKey: snap.selectionKey,
      });
    }
  };

  const scheduleCheck = () => {
    for (const delayMs of [20, 100]) {
      const id = setTimeout(() => {
        pendingTimers.delete(id);
        checkNow(false);
      }, delayMs);
      pendingTimers.add(id);
    }
  };

  checkNow(true);

  const doc = (globalThis as { document?: EventTargetLike }).document;
  const win = globalThis as unknown as EventTargetLike;
  if (doc && typeof doc.addEventListener === "function") {
    doc.addEventListener("pointerup", scheduleCheck, true);
    doc.addEventListener("click", scheduleCheck, true);
    doc.addEventListener("keyup", scheduleCheck, true);
  }
  if (typeof win.addEventListener === "function") {
    win.addEventListener("focus", scheduleCheck);
    win.addEventListener("popstate", scheduleCheck);
    win.addEventListener("storage", scheduleCheck);
  }
  const setInt = (globalThis as { setInterval?: (fn: () => void, ms: number) => unknown }).setInterval;
  const clearInt = (globalThis as { clearInterval?: (id: unknown) => void }).clearInterval;
  const intervalId = typeof setInt === "function" ? setInt(() => checkNow(false), 400) : null;

  return () => {
    for (const id of pendingTimers) {
      clearTimeout(id);
    }
    pendingTimers.clear();
    if (intervalId !== null && typeof clearInt === "function") {
      clearInt(intervalId);
    }
    if (doc && typeof doc.removeEventListener === "function") {
      doc.removeEventListener("pointerup", scheduleCheck, true);
      doc.removeEventListener("click", scheduleCheck, true);
      doc.removeEventListener("keyup", scheduleCheck, true);
    }
    if (typeof win.removeEventListener === "function") {
      win.removeEventListener("focus", scheduleCheck);
      win.removeEventListener("popstate", scheduleCheck);
      win.removeEventListener("storage", scheduleCheck);
    }
  };
}
