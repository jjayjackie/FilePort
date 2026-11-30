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
