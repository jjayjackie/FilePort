import { Platform } from "react-native";
import { DOWNLOAD_BLOB_LIMIT_BYTES, isValidSegmentName } from "../shared/frames";
import type {
  DesktopActionKind,
  DesktopProof,
  EntryKind,
  PlatformFlavor,
  RemoteShellFlavor,
} from "../shared/schemas";
import {
  canonicalRequestHashClient,
  hmacSha256HexClient,
  randomHexClient,
  randomUuidClient,
} from "./crypto";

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
  slice(start?: number, end?: number): { arrayBuffer(): Promise<ArrayBuffer> };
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

export interface DesktopHandoffRequest {
  requestId: string;
  desktopHostId: string;
  remoteHostId: string;
  remoteHostName: string;
  remotePath: string;
  remoteParentDir?: string;
  remoteFlavor: PlatformFlavor;
  remoteShellFlavor?: RemoteShellFlavor;
  entryKind: EntryKind;
  action: DesktopActionKind;
  bindOnly?: boolean;
  createdAtMs: number;
  expiresAtMs: number;
}

export interface DesktopHandoffOutcome {
  accepted: boolean;
  /** Handoff receiver NEVER auto-launches; it prompts on L or rejects/unavailable. */
  status: "prompted" | "unavailable" | "rejected";
  message?: string;
}

export type LocalDesktopReceiver = (request: DesktopHandoffRequest) => Promise<DesktopHandoffOutcome>;

interface EventTargetLike {
  addEventListener(type: string, listener: (event: unknown) => void, options?: boolean | { capture?: boolean }): void;
  removeEventListener(type: string, listener: (event: unknown) => void, options?: boolean | { capture?: boolean }): void;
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
  dataTransfer?: {
    types?: ArrayLike<string>;
    items?: ArrayLike<DataTransferItemLike>;
    files?: ArrayLike<BrowserFileLike>;
    dropEffect?: string;
  } | null;
  target?: unknown;
}

interface ClipboardEventLike {
  preventDefault(): void;
  clipboardData?: {
    items?: ArrayLike<DataTransferItemLike>;
    files?: ArrayLike<BrowserFileLike>;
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

export interface PairedDesktopCredential {
  secret: string;
  hostInstanceId: string;
  epoch: number;
}

const STORAGE_PREFIX = "file-port:v1:";
const DEVICE_ID_KEY = `${STORAGE_PREFIX}device-id`;
const HANDOFF_TTL_MS = 60_000;

function getLocalStorage(): WebStorageLike | null {
  try {
    const store = (globalThis as { localStorage?: WebStorageLike }).localStorage;
    return store && typeof store.getItem === "function" && typeof store.setItem === "function" ? store : null;
  } catch {
    return null;
  }
}

function getSessionStorage(): WebStorageLike | null {
  try {
    const store = (globalThis as { sessionStorage?: WebStorageLike }).sessionStorage;
    return store && typeof store.getItem === "function" && typeof store.setItem === "function" ? store : null;
  } catch {
    return null;
  }
}

export function isWebPlatform(): boolean {
  return Platform.OS === "web";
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

let inMemoryDeviceId: string | null = null;
const inMemoryCredentials = new Map<string, PairedDesktopCredential>();

export function getOrCreateDeviceId(): string {
  if (inMemoryDeviceId) return inMemoryDeviceId;
  const store = getLocalStorage();
  if (store) {
    try {
      const existing = store.getItem(DEVICE_ID_KEY);
      if (existing && existing.length >= 8) {
        inMemoryDeviceId = existing;
        return existing;
      }
      const created = `dev-${randomUuidClient()}`;
      store.setItem(DEVICE_ID_KEY, created);
      inMemoryDeviceId = created;
      return created;
    } catch {
      // Fall through to in-memory device ID.
    }
  }
  inMemoryDeviceId = `dev-${randomUuidClient()}`;
  return inMemoryDeviceId;
}

function scrubLegacyBrowserPairingSecrets(desktopHostId: string): void {
  const sStore = getSessionStorage();
  if (sStore) {
    try {
      sStore.removeItem(`${STORAGE_PREFIX}pair-cred:${desktopHostId}`);
      sStore.removeItem(`${STORAGE_PREFIX}pair-secret:${desktopHostId}`);
    } catch {
      // Ignore cleanup errors.
    }
  }
  const lStore = getLocalStorage();
  if (lStore) {
    try {
      lStore.removeItem(`${STORAGE_PREFIX}pair-cred:${desktopHostId}`);
      lStore.removeItem(`${STORAGE_PREFIX}pair-secret:${desktopHostId}`);
    } catch {
      // Ignore cleanup errors.
    }
  }
}

/**
 * Stores pairing credentials STRICTLY in memory (never written to browser localStorage or
 * sessionStorage where XSS or cross-tab scripts could harvest the HMAC secret).
 * Also scrubs any legacy v1 persisted pairing keys from browser storage.
 */
export function readPairedCredential(desktopHostId: string): PairedDesktopCredential | null {
  scrubLegacyBrowserPairingSecrets(desktopHostId);
  return inMemoryCredentials.get(desktopHostId) ?? null;
}

export function savePairedCredential(desktopHostId: string, cred: PairedDesktopCredential): void {
  scrubLegacyBrowserPairingSecrets(desktopHostId);
  inMemoryCredentials.set(desktopHostId, cred);
}

export function updatePairedEpoch(desktopHostId: string, hostInstanceId: string, epoch: number): void {
  const existing = readPairedCredential(desktopHostId);
  if (!existing || existing.hostInstanceId !== hostInstanceId) return;
  if (existing.epoch !== epoch) {
    savePairedCredential(desktopHostId, { ...existing, epoch });
  }
}

export function clearPairedCredential(desktopHostId: string): void {
  inMemoryCredentials.delete(desktopHostId);
  scrubLegacyBrowserPairingSecrets(desktopHostId);
}

/**
 * Signs a canonical request-bound HMAC-SHA256 desktop proof bound to
 * `(hostInstanceId, epoch, scope, canonicalRequestHash, deviceId, timestamp, nonce)`.
 */
export function createDesktopProof(
  desktopHostId: string,
  scope: string,
  requestPayload: unknown,
): DesktopProof | null {
  const cred = readPairedCredential(desktopHostId);
  if (!cred) return null;
  const deviceId = getOrCreateDeviceId();
  const timestamp = Date.now();
  const nonce = randomHexClient(16);
  const requestHash = canonicalRequestHashClient(scope, requestPayload);
  const signingInput = `${cred.hostInstanceId}:${cred.epoch}:${scope}:${requestHash}:${deviceId}:${timestamp}:${nonce}`;
  const signature = hmacSha256HexClient(cred.secret, signingInput);
  return {
    deviceId,
    hostInstanceId: cred.hostInstanceId,
    epoch: cred.epoch,
    timestamp,
    nonce,
    requestHash,
    signature,
  };
}

function isEditableElement(target: EventTargetLike | null | undefined): boolean {
  if (!target) return false;
  const tag = typeof target.tagName === "string" ? target.tagName.toUpperCase() : "";
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(target.isContentEditable);
}

function hasDesktopFiles(dt: DragEventLike["dataTransfer"]): boolean {
  if (!dt) return false;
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
 * Attaches drag-and-drop and focused clipboard-paste file listeners to a React Native Web View ref.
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
  },
): () => void {
  if (Platform.OS !== "web" || !node || typeof (node as EventTargetLike).addEventListener !== "function") {
    return () => {};
  }
  const el = node as EventTargetLike;
  let dragDepth = 0;

  const onDragEnter = (raw: unknown) => {
    const ev = raw as DragEventLike;
    if (!hasDesktopFiles(ev.dataTransfer)) return;
    ev.preventDefault();
    dragDepth += 1;
    callbacks.onDragActiveChange(true);
  };

  const onDragOver = (raw: unknown) => {
    const ev = raw as DragEventLike;
    if (!hasDesktopFiles(ev.dataTransfer)) return;
    ev.preventDefault();
    if (ev.dataTransfer) ev.dataTransfer.dropEffect = "copy";
    callbacks.onDragActiveChange(true);
  };

  const onDragLeave = (raw: unknown) => {
    const ev = raw as DragEventLike;
    if (!hasDesktopFiles(ev.dataTransfer)) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) callbacks.onDragActiveChange(false);
  };

  const onDrop = (raw: unknown) => {
    const ev = raw as DragEventLike;
    if (!hasDesktopFiles(ev.dataTransfer)) return;
    ev.preventDefault();
    ev.stopPropagation();

    // Capture the hovered folder target SYNCHRONOUSLY BEFORE clearing drag/hover state!
    const capturedTarget = callbacks.getDropTarget ? callbacks.getDropTarget() : null;
    dragDepth = 0;
    callbacks.onDragActiveChange(false);

    // Synchronously capture ALL fallback representations per item before the browser clears dataTransfer.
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

  const onPaste = (raw: unknown) => {
    const ev = raw as ClipboardEventLike;
    if (isEditableElement(ev.target)) return;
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

  el.addEventListener("dragenter", onDragEnter);
  el.addEventListener("dragover", onDragOver);
  el.addEventListener("dragleave", onDragLeave);
  el.addEventListener("drop", onDrop);
  el.addEventListener("paste", onPaste);

  return () => {
    el.removeEventListener("dragenter", onDragEnter);
    el.removeEventListener("dragover", onDragOver);
    el.removeEventListener("dragleave", onDragLeave);
    el.removeEventListener("drop", onDrop);
    el.removeEventListener("paste", onPaste);
  };
}

/**
 * Attaches contextmenu (right-click) and drag-hover interception to a React Native Web row node.
 * Intentionally does NOT clear drag-hover on bubbling `drop` so the ancestor panel's `onDrop`
 * can synchronously capture the hovered folder target before clearing drag state!
 */
export function attachRowWebHandlers(
  node: unknown,
  handlers: {
    onContextMenu(coords: { x: number; y: number }): void;
    onDragHoverChange?(hovered: boolean): void;
  },
): () => void {
  if (Platform.OS !== "web" || !node || typeof (node as EventTargetLike).addEventListener !== "function") {
    return () => {};
  }
  const el = node as EventTargetLike;
  const onCtx = (raw: unknown) => {
    const ev = raw as MouseEventLike;
    ev.preventDefault();
    ev.stopPropagation();
    handlers.onContextMenu({ x: ev.clientX, y: ev.clientY });
  };
  const onDragOver = (raw: unknown) => {
    const ev = raw as DragEventLike;
    if (!hasDesktopFiles(ev.dataTransfer)) return;
    handlers.onDragHoverChange?.(true);
  };
  const onDragLeave = () => {
    handlers.onDragHoverChange?.(false);
  };
  el.addEventListener("contextmenu", onCtx);
  if (handlers.onDragHoverChange) {
    el.addEventListener("dragover", onDragOver);
    el.addEventListener("dragleave", onDragLeave);
  }
  return () => {
    el.removeEventListener("contextmenu", onCtx);
    if (handlers.onDragHoverChange) {
      el.removeEventListener("dragover", onDragOver);
      el.removeEventListener("dragleave", onDragLeave);
    }
  };
}

export interface TreeKeyboardCallbacks {
  onMove(delta: -1 | 1): void;
  onEnter(): void;
  onParent(): void;
  onRename(): void;
  onDelete(): void;
  onOpenMenu(): void;
  onFocusFilter(): void;
  onCopy(): void;
  onCut(): void;
  hasInternalClipboard(): boolean;
  onPaste(): void;
  onCopyPath(): void;
  onEscape(): void;
}

/**
 * Attaches keyboard navigation scoped strictly to the FilePort tree container.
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

    if (mod && (ev.key.toLowerCase() === "e" || ev.key.toLowerCase() === "k")) return;

    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      cb.onMove(1);
    } else if (ev.key === "ArrowUp" && ev.altKey) {
      ev.preventDefault();
      cb.onParent();
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      cb.onMove(-1);
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      cb.onEnter();
    } else if (ev.key === "F2") {
      ev.preventDefault();
      cb.onRename();
    } else if (ev.key === "Delete" || (ev.key === "Backspace" && mod)) {
      ev.preventDefault();
      cb.onDelete();
    } else if (ev.key === "F10" && ev.shiftKey) {
      ev.preventDefault();
      cb.onOpenMenu();
    } else if (ev.key === "/" && !mod && !ev.altKey) {
      ev.preventDefault();
      cb.onFocusFilter();
    } else if (mod && ev.shiftKey && ev.key.toLowerCase() === "c") {
      ev.preventDefault();
      cb.onCopyPath();
    } else if (mod && !ev.shiftKey && ev.key.toLowerCase() === "c") {
      ev.preventDefault();
      cb.onCopy();
    } else if (mod && !ev.shiftKey && ev.key.toLowerCase() === "x") {
      ev.preventDefault();
      cb.onCut();
    } else if (mod && !ev.shiftKey && ev.key.toLowerCase() === "v") {
      // Only hijack paste when FilePort holds an internal copy/cut selection.
      if (cb.hasInternalClipboard()) {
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
      // Fall back to webkitdirectory input if picker API failed unexpectedly.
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

/**
 * MUST be invoked synchronously during the initiating click gesture BEFORE any RPC,
 * so browser user activation does not expire and user cancellation (`AbortError`) is respected cleanly.
 */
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

// --- Narrow same-window L <-> R desktop handoff bus (prompt-only, never auto-launches!) ---

interface HandoffBus {
  receivers: Map<string, LocalDesktopReceiver>;
  pendingRequests: Map<string, DesktopHandoffRequest>;
}

const HANDOFF_SYMBOL = "__filePortDesktopHandoffBusV1__";

function getHandoffBus(): HandoffBus {
  const g = globalThis as Record<string, unknown>;
  const existing = g[HANDOFF_SYMBOL] as HandoffBus | undefined;
  if (existing && existing.receivers instanceof Map && existing.pendingRequests instanceof Map) {
    return existing;
  }
  const created: HandoffBus = {
    receivers: new Map(),
    pendingRequests: new Map(),
  };
  g[HANDOFF_SYMBOL] = created;
  return created;
}

export function registerLocalDesktopReceiver(desktopHostId: string, receiver: LocalDesktopReceiver): () => void {
  const bus = getHandoffBus();
  bus.receivers.set(desktopHostId, receiver);
  return () => {
    if (bus.receivers.get(desktopHostId) === receiver) {
      bus.receivers.delete(desktopHostId);
    }
  };
}

export function hasLocalDesktopReceiver(desktopHostId: string): boolean {
  return getHandoffBus().receivers.has(desktopHostId);
}

export function storePendingHandoffRequest(
  input: Omit<DesktopHandoffRequest, "requestId" | "createdAtMs" | "expiresAtMs">,
): DesktopHandoffRequest {
  const bus = getHandoffBus();
  const now = Date.now();
  for (const [id, req] of bus.pendingRequests) {
    if (req.expiresAtMs <= now) bus.pendingRequests.delete(id);
  }
  const request: DesktopHandoffRequest = {
    ...input,
    requestId: randomHexClient(16),
    createdAtMs: now,
    expiresAtMs: now + HANDOFF_TTL_MS,
  };
  bus.pendingRequests.set(request.requestId, request);
  return request;
}

/** Peeks at a pending handoff request WITHOUT consuming it so a mismatched host never eats it. */
export function peekPendingHandoffRequest(requestId: string): DesktopHandoffRequest | null {
  const bus = getHandoffBus();
  const req = bus.pendingRequests.get(requestId);
  if (!req) return null;
  if (Date.now() > req.expiresAtMs) {
    bus.pendingRequests.delete(requestId);
    return null;
  }
  return req;
}

/** Consumes a pending handoff request ONLY when `activeHostId` matches `req.desktopHostId`. */
export function consumePendingHandoffRequest(
  requestId: string,
  activeHostId: string,
): { status: "consumed"; request: DesktopHandoffRequest } | { status: "wrong_host"; targetHostId: string } | { status: "missing" } {
  const bus = getHandoffBus();
  const req = peekPendingHandoffRequest(requestId);
  if (!req) return { status: "missing" };
  if (req.desktopHostId !== activeHostId) {
    return { status: "wrong_host", targetHostId: req.desktopHostId };
  }
  bus.pendingRequests.delete(requestId);
  return { status: "consumed", request: req };
}

export async function dispatchDesktopHandoff(request: DesktopHandoffRequest): Promise<DesktopHandoffOutcome> {
  const bus = getHandoffBus();
  // Verify the request actually exists in the pending bus, matches target host, and is unexpired.
  const registered = bus.pendingRequests.get(request.requestId);
  if (!registered || registered.desktopHostId !== request.desktopHostId || Date.now() > registered.expiresAtMs) {
    return { accepted: false, status: "rejected", message: "Desktop handoff request is invalid or expired" };
  }
  const receiver = bus.receivers.get(request.desktopHostId);
  if (!receiver) {
    return { accepted: false, status: "unavailable", message: "No active local desktop receiver in this window" };
  }
  return receiver(registered);
}
