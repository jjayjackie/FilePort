import { Platform } from "react-native";
import { DOWNLOAD_BLOB_LIMIT_BYTES, isValidSegmentName } from "../shared/frames";
import type { DesktopActionKind, DesktopProof, EntryKind, PlatformFlavor } from "../shared/schemas";
import { hmacSha256HexClient, randomHexClient, randomUuidClient } from "./crypto";

/**
 * Guarded browser/DOM adapter for Desktop (Electron) and Web Paseo clients.
 * Every browser global is feature-detected behind structural interfaces so `tsconfig.json`
 * stays free of `lib: ["DOM"]` and React Native iOS/Android degrades cleanly without errors.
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

export interface DesktopHandoffRequest {
  requestId: string;
  desktopHostId: string;
  remoteHostId: string;
  remoteHostName: string;
  remotePath: string;
  remoteFlavor: PlatformFlavor;
  entryKind: EntryKind;
  action: DesktopActionKind;
  createdAtMs: number;
  expiresAtMs: number;
}

export interface DesktopHandoffOutcome {
  accepted: boolean;
  launched?: boolean;
  status: "launched" | "prompted" | "unavailable" | "rejected";
  message?: string;
}

export type LocalDesktopReceiver = (request: DesktopHandoffRequest) => Promise<DesktopHandoffOutcome>;

interface EventTargetLike {
  addEventListener(type: string, listener: (event: unknown) => void, options?: boolean | { capture?: boolean }): void;
  removeEventListener(type: string, listener: (event: unknown) => void, options?: boolean | { capture?: boolean }): void;
  contains?(other: unknown): boolean;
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

interface SavePickerHandleLike {
  createWritable(): Promise<WritableStreamLike>;
}

interface WindowLike {
  showSaveFilePicker?(options: { suggestedName: string }): Promise<SavePickerHandleLike>;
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

const STORAGE_PREFIX = "file-port:v1:";
const DEVICE_ID_KEY = `${STORAGE_PREFIX}device-id`;
const HANDOFF_TTL_MS = 60_000;

function getStorage(): WebStorageLike | null {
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

export function readStoredJson<T>(key: string): T | null {
  const store = getStorage();
  if (!store) return null;
  try {
    const raw = store.getItem(`${STORAGE_PREFIX}${key}`);
    return raw ? (JSON.parse(raw) as T) : null;
  } catch {
    return null;
  }
}

export function writeStoredJson(key: string, value: unknown): void {
  const store = getStorage();
  if (!store) return;
  try {
    store.setItem(`${STORAGE_PREFIX}${key}`, JSON.stringify(value));
  } catch {
    // Storage quota exceeded or restricted mode — degrade silently.
  }
}

export function removeStoredKey(key: string): void {
  const store = getStorage();
  if (!store) return;
  try {
    store.removeItem(`${STORAGE_PREFIX}${key}`);
  } catch {
    // Ignore storage removal errors.
  }
}

let inMemoryDeviceId: string | null = null;
const inMemorySecrets = new Map<string, string>();

export function getOrCreateDeviceId(): string {
  if (inMemoryDeviceId) return inMemoryDeviceId;
  const store = getStorage();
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
      // Fall back to ephemeral device ID.
    }
  }
  inMemoryDeviceId = `dev-${randomUuidClient()}`;
  return inMemoryDeviceId;
}

export function readPairedSecret(desktopHostId: string): string | null {
  const mem = inMemorySecrets.get(desktopHostId);
  if (mem) return mem;
  const stored = readStoredJson<{ secret: string }>(`pair-secret:${desktopHostId}`);
  if (stored && typeof stored.secret === "string" && /^[0-9a-f]{64}$/.test(stored.secret)) {
    inMemorySecrets.set(desktopHostId, stored.secret);
    return stored.secret;
  }
  return null;
}

export function savePairedSecret(desktopHostId: string, secretHex: string): void {
  inMemorySecrets.set(desktopHostId, secretHex);
  writeStoredJson(`pair-secret:${desktopHostId}`, { secret: secretHex });
}

export function clearPairedSecret(desktopHostId: string): void {
  inMemorySecrets.delete(desktopHostId);
  removeStoredKey(`pair-secret:${desktopHostId}`);
}

export function createDesktopProof(desktopHostId: string, scope: string): DesktopProof | null {
  const secret = readPairedSecret(desktopHostId);
  if (!secret) return null;
  const deviceId = getOrCreateDeviceId();
  const timestamp = Date.now();
  const nonce = randomHexClient(16);
  const signature = hmacSha256HexClient(secret, `${scope}:${deviceId}:${timestamp}:${nonce}`);
  return { deviceId, timestamp, nonce, signature };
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
): Promise<void> {
  if (!isValidSegmentName(handle.name)) return;
  const segments = [...prefix, handle.name];
  if (handle.kind === "file" && typeof handle.getFile === "function") {
    const file = await handle.getFile();
    out.push({ kind: "file", relativeSegments: segments, file });
    return;
  }
  if (handle.kind === "directory" && typeof handle.values === "function") {
    out.push({ kind: "directory", relativeSegments: segments });
    for await (const child of handle.values()) {
      await walkFileSystemHandle(child, segments, out);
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
): Promise<void> {
  if (!isValidSegmentName(entry.name)) return;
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
      await walkWebkitEntry(child, segments, out);
    }
  }
}

/**
 * Attaches drag-and-drop and focused clipboard-paste file listeners to a React Native Web View ref.
 * Captures `DataTransferItem` handles synchronously during `drop` before any `await`.
 */
export function attachDropAndPasteTarget(
  node: unknown,
  callbacks: {
    onDragActiveChange(active: boolean): void;
    onDropItems(items: DroppedUploadItem[]): void;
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
    dragDepth = 0;
    callbacks.onDragActiveChange(false);

    // Synchronously capture all entries/handles before the browser clears `dataTransfer`.
    const handlePromises: Promise<FileSystemHandleLike | null>[] = [];
    const webkitEntries: FileSystemEntryLike[] = [];
    const flatFiles: BrowserFileLike[] = [];
    const items = ev.dataTransfer?.items;
    if (items && items.length > 0) {
      for (let i = 0; i < items.length; i += 1) {
        const item = items[i];
        if (!item || item.kind !== "file") continue;
        if (typeof item.getAsFileSystemHandle === "function") {
          handlePromises.push(item.getAsFileSystemHandle().catch(() => null));
        } else if (typeof item.webkitGetAsEntry === "function") {
          const entry = item.webkitGetAsEntry();
          if (entry) webkitEntries.push(entry);
        } else if (typeof item.getAsFile === "function") {
          const f = item.getAsFile();
          if (f) flatFiles.push(f);
        }
      }
    } else if (ev.dataTransfer?.files) {
      for (let i = 0; i < ev.dataTransfer.files.length; i += 1) {
        const f = ev.dataTransfer.files[i];
        if (f) flatFiles.push(f);
      }
    }

    void (async () => {
      const collected: DroppedUploadItem[] = [];
      if (handlePromises.length > 0) {
        const handles = await Promise.all(handlePromises);
        for (const h of handles) {
          if (h) await walkFileSystemHandle(h, [], collected);
        }
      }
      if (collected.length === 0 && webkitEntries.length > 0) {
        for (const entry of webkitEntries) {
          await walkWebkitEntry(entry, [], collected);
        }
      }
      if (collected.length === 0 && flatFiles.length > 0) {
        for (const file of flatFiles) {
          if (isValidSegmentName(file.name)) {
            collected.push({ kind: "file", relativeSegments: [file.name], file });
          }
        }
      }
      if (collected.length > 0) {
        callbacks.onDropItems(collected);
      }
    })();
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
    callbacks.onDropItems(collected);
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

/** Attaches contextmenu (right-click) interception to a React Native Web row node. */
export function attachContextMenuHandler(
  node: unknown,
  onContextMenu: (coords: { x: number; y: number }) => void,
): () => void {
  if (Platform.OS !== "web" || !node || typeof (node as EventTargetLike).addEventListener !== "function") {
    return () => {};
  }
  const el = node as EventTargetLike;
  const handler = (raw: unknown) => {
    const ev = raw as MouseEventLike;
    ev.preventDefault();
    ev.stopPropagation();
    onContextMenu({ x: ev.clientX, y: ev.clientY });
  };
  el.addEventListener("contextmenu", handler);
  return () => el.removeEventListener("contextmenu", handler);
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
  onPaste(): void;
  onCopyPath(): void;
  onEscape(): void;
}

/** Attaches keyboard navigation scoped strictly to the FilePort tree container while ignoring text inputs. */
export function attachTreeKeyboardHandler(node: unknown, cb: TreeKeyboardCallbacks): () => void {
  if (Platform.OS !== "web" || !node || typeof (node as EventTargetLike).addEventListener !== "function") {
    return () => {};
  }
  const el = node as EventTargetLike;
  const handler = (raw: unknown) => {
    const ev = raw as KeyboardEventLike;
    if (isEditableElement(ev.target)) return;
    const mod = ev.metaKey || ev.ctrlKey;

    // Never intercept Paseo's Cmd+E explorer toggle or Cmd+K command center.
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
      ev.preventDefault();
      cb.onPaste();
    } else if (ev.key === "Escape") {
      cb.onEscape();
    }
  };
  el.addEventListener("keydown", handler);
  return () => el.removeEventListener("keydown", handler);
}

/** Opens a native file or folder picker via a transient DOM `<input type="file">`. */
export function pickLocalFiles(options: { directory: boolean }): Promise<DroppedUploadItem[]> {
  if (Platform.OS !== "web") return Promise.resolve([]);
  const doc = (globalThis as { document?: DocumentLike }).document;
  if (!doc || typeof doc.createElement !== "function") return Promise.resolve([]);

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

/**
 * Acquires a streaming File System Access API writer if available (must be called during user gesture),
 * or falls back to a bounded 32 MiB in-memory Blob download with guaranteed `URL.revokeObjectURL`.
 */
export async function createDownloadWriter(input: {
  fileName: string;
  mimeType: string;
  totalSize: number;
}): Promise<DownloadWriter | { error: "blob_limit_exceeded" | "unsupported" }> {
  if (Platform.OS !== "web") return { error: "unsupported" };
  const win = globalThis as unknown as WindowLike;

  if (typeof win.showSaveFilePicker === "function") {
    try {
      const pickerHandle = await win.showSaveFilePicker({ suggestedName: input.fileName });
      const stream = await pickerHandle.createWritable();
      return {
        mode: "stream",
        write: (chunk) => stream.write(chunk),
        finish: () => stream.close(),
        abort: () => (stream.abort ? stream.abort() : stream.close()),
      };
    } catch {
      // User cancelled picker or API unavailable in context -> fall back only if under Blob cap.
    }
  }

  if (input.totalSize > DOWNLOAD_BLOB_LIMIT_BYTES) {
    return { error: "blob_limit_exceeded" };
  }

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

// --- Narrow same-window L <-> R desktop handoff registry (in-memory, zero secrets) ---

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

export function consumePendingHandoffRequest(requestId: string): DesktopHandoffRequest | null {
  const bus = getHandoffBus();
  const req = bus.pendingRequests.get(requestId);
  if (!req) return null;
  bus.pendingRequests.delete(requestId);
  if (Date.now() > req.expiresAtMs) return null;
  return req;
}

export async function dispatchDesktopHandoff(request: DesktopHandoffRequest): Promise<DesktopHandoffOutcome> {
  const bus = getHandoffBus();
  if (Date.now() > request.expiresAtMs) {
    return { accepted: false, status: "rejected", message: "Desktop handoff request expired" };
  }
  const receiver = bus.receivers.get(request.desktopHostId);
  if (!receiver) {
    return { accepted: false, status: "unavailable", message: "No active local desktop receiver in this window" };
  }
  return receiver(request);
}
