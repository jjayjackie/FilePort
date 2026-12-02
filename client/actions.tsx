import type { PluginTheme } from "@getpaseo/plugin";
import { usePaseo, useRpc, useTerminals, useTranslation } from "@getpaseo/plugin/client";
import { Icon, Modal, ScrollView, useToast } from "@getpaseo/plugin/client/ui";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Pressable, Text, View } from "react-native";
import {
  downloadClose,
  downloadPrepare,
  downloadRead,
  downloadRead64,
  entryCreate,
  jobCancel,
  jobStatus,
  opStatus,
  terminalStartupPoll,
  terminalStartupPrepare,
  transferAbort,
  transferStatus,
  trashList,
  trashPreviewPurge,
  trashPurge,
  trashRestore,
  uploadBegin,
  uploadFinish,
  uploadPut,
  uploadPut64,
  wireEcho,
} from "../shared/contracts";
import {
  encodeUtf16LeBase64,
  encodeUtf8Base64,
  formatByteSize,
  matchRemotePrefix,
  normalizePrefixPath,
  quotePosixSingleArg,
} from "../shared/frames";
import type { MutationConflict, PlatformFlavor, RootGrant, TransferPhase, TrashItem } from "../shared/schemas";
import { randomUuidClient } from "./crypto";
import { messages } from "./messages";
import type { TransferErrorCode, TransferItemState, TransferRpcBindings } from "./transfers";
import { Badge, Button, ConfirmDialog, Divider, useText } from "./ui";

export function conflictLabelKey(code: MutationConflict["code"]): `conflict.${MutationConflict["code"]}` {
  return `conflict.${code}`;
}

export function formatConflictForDisplay(
  conflict: MutationConflict | undefined,
  translate: (key: string, params?: Record<string, string | number>) => string,
  fallback: string,
): string {
  if (!conflict) return fallback;
  const summary = translate(conflictLabelKey(conflict.code));
  const names = conflict.affectedNames?.filter(Boolean) ?? [];
  const count = conflict.affectedCount;
  if (names.length === 0 && !count) return summary;
  const shown = names.slice(0, 3);
  const sample = shown.join(", ");
  const effectiveTotal = Math.max(count ?? 0, names.length);
  const extraCount = Math.max(0, effectiveTotal - shown.length);
  const detailText =
    sample && extraCount > 0
      ? `${sample} (+${extraCount})`
      : sample || (count !== undefined ? String(count) : "");
  return detailText ? translate("conflict.withDetails", { summary, details: detailText }) : summary;
}

/**
 * Reconciles a host mutation that handed off with `status: "pending"` before Paseo's 30s RPC timeout
 * by polling `op.status` with exponential backoff until the host settles the operation.
 */
export async function pollPendingOperationReceipt(
  callOpStatus: (input: { session: string; op: string }) => Promise<{
    found: boolean;
    receipt?: import("../shared/schemas").OperationReceipt;
    trashPut?: { trashed: TrashItem[]; conflicts: MutationConflict[] };
    trashPurge?: { purgedCount: number; reclaimedBytes: number; hasMore?: boolean; remainingCount?: number };
  }>,
  session: string,
  op: string,
  options?: { baseMs?: number; maxMs?: number; maxAttempts?: number },
): Promise<import("../shared/schemas").OperationReceipt> {
  let delayMs = options?.baseMs ?? 300;
  const maxMs = options?.maxMs ?? 3000;
  const maxAttempts = options?.maxAttempts ?? 120;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    try {
      const res = await callOpStatus({ session, op });
      if (res.found && res.receipt && res.receipt.status !== "pending") {
        return res.receipt;
      }
    } catch {
      // Keep retrying transient errors until settled or bounded limit reached.
    }
    await new Promise<void>((resolveWait) => {
      setTimeout(() => resolveWait(), delayMs);
    });
    delayMs = Math.min(maxMs, Math.round(delayMs * 1.4));
  }
  return {
    op,
    status: "indeterminate",
    message: "Operation is still running or unconfirmed on host; refresh to verify outcome",
    committedAt: new Date().toISOString(),
  };
}

export function transferErrorLabelKey(code: TransferErrorCode): `transfer.error.${TransferErrorCode}` {
  return `transfer.error.${code}`;
}

export class TerminalLaunchCancelledError extends Error {
  readonly code = "TERMINAL_LAUNCH_CANCELLED";

  constructor(message = "Terminal launch cancelled") {
    super(message);
    this.name = "TerminalLaunchCancelledError";
  }
}

export interface TerminalLaunchQueueController<THandle extends { id: string }> {
  enqueue(cwd: string): Promise<THandle>;
  getLatestSeq(): number;
  cancelAll(): void;
}

/**
 * Pure FIFO terminal-creation queue:
 * - Each enqueued request gets its own Promise so an individual failure rejects ONLY its caller
 *   and NEVER strands subsequent queued requests!
 * - Tracks `latestSeq` so an older terminal finishing after a newer click NEVER steals focus!
 * - `cancelAll()` drops queued launches and invalidates any in-flight completion (e.g. unmount or workspace switch).
 */
export function createTerminalLaunchQueue<THandle extends { id: string }>(
  createFn: (cwd: string, isCancelled: () => boolean) => Promise<THandle>,
  onCreatedLatest: (handle: THandle) => void,
  onStartNewRequest?: () => void,
): TerminalLaunchQueueController<THandle> {
  let latestSeq = 0;
  let generation = 0;
  let draining = false;
  const queue: Array<{
    cwd: string;
    seq: number;
    gen: number;
    resolve: (handle: THandle) => void;
    reject: (error: unknown) => void;
  }> = [];

  const drain = async () => {
    if (draining) return;
    draining = true;
    try {
      while (queue.length > 0) {
        const next = queue.shift()!;
        const isCancelled = () => next.gen !== generation;
        if (isCancelled()) {
          next.reject(new TerminalLaunchCancelledError());
          continue;
        }
        try {
          const handle = await createFn(next.cwd, isCancelled);
          if (isCancelled()) {
            const killable = handle as { kill?: () => Promise<void> };
            if (typeof killable.kill === "function") {
              void killable.kill().catch(() => undefined);
            }
            next.reject(new TerminalLaunchCancelledError());
            continue;
          }
          if (next.seq === latestSeq) {
            onCreatedLatest(handle);
          }
          next.resolve(handle);
        } catch (error) {
          // Reject ONLY this entry's caller and continue draining remaining queued requests!
          next.reject(error);
        }
      }
    } finally {
      draining = false;
    }
  };

  return {
    enqueue(cwd: string): Promise<THandle> {
      const seq = ++latestSeq;
      const gen = generation;
      onStartNewRequest?.();
      return new Promise<THandle>((resolve, reject) => {
        if (queue.length >= 4) {
          const dropped = queue.pop();
          dropped?.reject(new Error("Superseded by newer terminal launch request"));
        }
        queue.push({ cwd, seq, gen, resolve, reject });
        void drain();
      });
    },
    getLatestSeq: () => latestSeq,
    cancelAll() {
      generation += 1;
      latestSeq += 1;
      const pending = queue.splice(0, queue.length);
      for (const item of pending) {
        item.reject(new TerminalLaunchCancelledError());
      }
    },
  };
}

/**
 * Binds all transfer & job RPCs against the active surface's `PluginRpcProvider`.
 */
export function useTransferRpc(): TransferRpcBindings {
  const callWireEcho = useRpc(wireEcho);
  const callEntryCreate = useRpc(entryCreate);
  const callUploadBegin = useRpc(uploadBegin);
  const callUploadPut = useRpc(uploadPut);
  const callUploadPut64 = useRpc(uploadPut64);
  const callUploadFinish = useRpc(uploadFinish);
  const callTransferStatus = useRpc(transferStatus);
  const callTransferAbort = useRpc(transferAbort);
  const callDownloadPrepare = useRpc(downloadPrepare);
  const callDownloadRead = useRpc(downloadRead);
  const callDownloadRead64 = useRpc(downloadRead64);
  const callDownloadClose = useRpc(downloadClose);
  const callJobStatus = useRpc(jobStatus);
  const callJobCancel = useRpc(jobCancel);
  const callOpStatus = useRpc(opStatus);

  return useMemo(
    () => ({
      wireEcho: callWireEcho,
      entryCreate: callEntryCreate,
      uploadBegin: callUploadBegin,
      uploadPut: callUploadPut,
      uploadPut64: callUploadPut64,
      uploadFinish: callUploadFinish,
      transferStatus: callTransferStatus,
      transferAbort: callTransferAbort,
      downloadPrepare: callDownloadPrepare,
      downloadRead: callDownloadRead,
      downloadRead64: callDownloadRead64,
      downloadClose: callDownloadClose,
      jobStatus: callJobStatus,
      jobCancel: callJobCancel,
      opStatus: callOpStatus,
    }),
    [
      callDownloadClose,
      callDownloadPrepare,
      callDownloadRead,
      callDownloadRead64,
      callEntryCreate,
      callJobCancel,
      callJobStatus,
      callOpStatus,
      callTransferAbort,
      callTransferStatus,
      callUploadBegin,
      callUploadFinish,
      callUploadPut,
      callUploadPut64,
      callWireEcho,
    ],
  );
}

/**
 * Returns true when `targetCwd` is identical to or strictly beneath `workspaceDir` at whole-segment
 * boundaries (matching Paseo's `useWorkspaceTerminals` directory ownership scope).
 */
export function isDirWithinWorkspaceRoot(
  workspaceDir: string | null | undefined,
  targetCwd: string,
  flavor: PlatformFlavor = "posix",
): boolean {
  if (!workspaceDir || !targetCwd) return false;
  return matchRemotePrefix(workspaceDir, targetCwd, flavor).matched;
}

// Reject ALL ASCII C0 controls (0x00-0x1F, e.g. CR/LF/NUL/ESC/Ctrl-U/Ctrl-C), DEL (0x7F),
// and C1 controls (0x80-0x9F) so terminal line-editing / escape sequences can never be injected.
// eslint-disable-next-line no-control-regex
const TERMINAL_CONTROL_CHAR_RE = /[\x00-\x1f\x7f\u0080-\u009f]/;

/**
 * Builds a shell-safe `cd` / `Set-Location` line to move an integrated terminal started at
 * `workspaceDir` into an out-of-workspace directory (e.g., parent folder browsing).
 * - On Windows (PowerShell), passes the literal path strictly as UTF-8 Base64 data into
 *   `Set-Location -LiteralPath` so `$()`, backticks, wildcards, quotes, and Unicode are NEVER expanded.
 * - On POSIX, single-quotes the literal path via `cd -- '...'`.
 * Returns `null` if the path contains any terminal control characters or invalid Windows quote characters.
 */
export function buildIntegratedTerminalCdCommand(
  targetCwd: string,
  _workspaceDir: string | null | undefined,
  flavor: PlatformFlavor = "posix",
): string | null {
  if (!targetCwd || TERMINAL_CONTROL_CHAR_RE.test(targetCwd)) return null;
  if (flavor === "win32") {
    const normTarget = normalizePrefixPath(targetCwd, "win32");
    if (!normTarget || normTarget.includes('"')) return null;
    const b64 = encodeUtf8Base64(normTarget);
    return `Set-Location -LiteralPath ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64}')))\r`;
  }
  const normTarget = normalizePrefixPath(targetCwd, "posix");
  if (!normTarget) return null;
  return `cd -- ${quotePosixSingleArg(normTarget)}\r`;
}

export interface IntegratedTerminalCreateOptions {
  workspaceId: string;
  cwd: string;
  command?: string;
  args?: string[];
  /** Confirmation channel chosen by `buildIntegratedTerminalCreateOptions` when `command` is set. */
  startupStatusMode?: "status-file" | "marker";
}

const DEFAULT_WIN_POWERSHELL_EXE = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";

function sanitizePosixShellPath(raw: string | null | undefined): string | null {
  const trimmed = raw?.trim() ?? "";
  if (!trimmed || !trimmed.startsWith("/") || trimmed.includes("\0") || TERMINAL_CONTROL_CHAR_RE.test(trimmed)) {
    return null;
  }
  return trimmed;
}

function isZshShellPath(shellPath: string): boolean {
  const base = shellPath.replace(/\/+$/, "").split("/").pop() ?? "";
  return base === "zsh";
}

function resolveSafeWindowsPowerShell(raw: string | null | undefined): string {
  const trimmed = raw?.trim().replace(/\//g, "\\") ?? "";
  if (
    trimmed &&
    /^[a-zA-Z]:\\/.test(trimmed) &&
    !trimmed.includes("\0") &&
    !trimmed.includes('"') &&
    !TERMINAL_CONTROL_CHAR_RE.test(trimmed) &&
    !/\\\.{1,2}(?:\\|$)/.test(trimmed) &&
    /\\(pwsh|pwsh-preview|powershell)\.exe$/i.test(trimmed)
  ) {
    return trimmed;
  }
  return DEFAULT_WIN_POWERSHELL_EXE;
}

/**
 * Returns `true` iff `targetDir` belongs to `workspaceDir` under Paseo v0.18.1's workspace-root
 * terminal ownership rules — i.e., `targetDir` is inside `workspaceDir` AND is NOT claimed by any
 * strictly deeper active nested workspace root on the same host (`resolveTerminalOwnerRoot`).
 */
export function isDirOwnedByWorkspaceRoot(
  workspaceDir: string | null | undefined,
  targetDir: string,
  otherWorkspaceDirs: readonly string[] | null | undefined,
  flavor: PlatformFlavor = "posix",
): boolean {
  if (!workspaceDir) return true;
  if (!isDirWithinWorkspaceRoot(workspaceDir, targetDir, flavor)) return false;
  if (!otherWorkspaceDirs || otherWorkspaceDirs.length === 0) return true;
  const wsNorm = normalizePrefixPath(workspaceDir, flavor);
  if (!wsNorm) return false;
  for (const other of otherWorkspaceDirs) {
    if (!other) continue;
    const otherNorm = normalizePrefixPath(other, flavor);
    if (!otherNorm || otherNorm.length <= wsNorm.length) continue;
    if (isDirWithinWorkspaceRoot(otherNorm, targetDir, flavor)) {
      return false;
    }
  }
  return true;
}

const INTEGRATED_TERM_CD_ERR_MARKER = "===FP_TERM_CD_ERR===";
const INTEGRATED_TERM_CD_OK_PREFIX = "===FP_TERM_CD_OK:";

export interface ListedWorkspaceDirectoryPage {
  entries?: ReadonlyArray<{
    id?: string;
    workspaceDirectory?: string | null;
    directory?: string | null;
  }>;
  pageInfo?: {
    nextCursor?: string | null;
    hasMore?: boolean;
  } | null;
}

export type WorkspaceDirectoryListFn = (opts: {
  includeBackground?: boolean;
  page?: { limit: number; cursor?: string };
}) => Promise<ListedWorkspaceDirectoryPage>;

/**
 * Enumerates all other active workspace directories on the current Paseo host by following
 * `pageInfo.nextCursor` and reading Paseo's `workspaceDirectory` field (with `directory` fallback).
 * Reports `complete: false` if the lookup times out, throws, or hits the page cap while more pages
 * remain so callers fall back safely to the workspace-root wrapper instead of missing a nested root.
 */
export async function collectOtherWorkspaceDirsOnHost(
  listFn: WorkspaceDirectoryListFn | null | undefined,
  currentWorkspaceId: string,
  options?: {
    timeoutMs?: number;
    maxPages?: number;
    pageLimit?: number;
    isCancelled?: () => boolean;
  },
): Promise<{ complete: boolean; dirs: string[] }> {
  if (typeof listFn !== "function") {
    return { complete: false, dirs: [] };
  }
  const timeoutMs = options?.timeoutMs ?? 400;
  const maxPages = options?.maxPages ?? 10;
  const pageLimit = options?.pageLimit ?? 100;
  const deadline = Date.now() + timeoutMs;
  const dirs: string[] = [];
  const seenCursors = new Set<string>();
  let cursor: string | undefined;

  for (let pageIndex = 0; pageIndex < maxPages; pageIndex += 1) {
    if (options?.isCancelled?.()) {
      return { complete: false, dirs: [] };
    }
    const rem = deadline - Date.now();
    if (rem <= 0) {
      return { complete: false, dirs };
    }
    const pageResp = await Promise.race([
      listFn({
        includeBackground: true,
        page: cursor ? { limit: pageLimit, cursor } : { limit: pageLimit },
      }).catch(() => null),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), rem)),
    ]);
    if (!pageResp || !Array.isArray(pageResp.entries)) {
      return { complete: false, dirs };
    }
    for (const entry of pageResp.entries) {
      if (!entry || entry.id === currentWorkspaceId) continue;
      const rawDir =
        typeof entry.workspaceDirectory === "string" && entry.workspaceDirectory.trim().length > 0
          ? entry.workspaceDirectory
          : typeof entry.directory === "string" && entry.directory.trim().length > 0
            ? entry.directory
            : null;
      if (rawDir) {
        dirs.push(rawDir);
      }
    }
    const nextCursor =
      typeof pageResp.pageInfo?.nextCursor === "string" && pageResp.pageInfo.nextCursor.length > 0
        ? pageResp.pageInfo.nextCursor
        : null;
    if (!nextCursor) {
      return { complete: !pageResp.pageInfo?.hasMore, dirs };
    }
    if (seenCursors.has(nextCursor)) {
      return { complete: false, dirs };
    }
    seenCursors.add(nextCursor);
    cursor = nextCursor;
  }
  return { complete: false, dirs };
}

/**
 * Verifies a wrapped integrated terminal startup (out-of-workspace, nested-workspace, or Windows UNC)
 * before focusing the tab:
 * - Preferred path (`pollStatus`): polls FilePort's private owner-only status file on the host
 *   (100% immune to shell startup `clear`/`cls`/`Clear-Host` or verbose MOTDs, with zero marker noise
 *   printed to the user's terminal).
 * - Fallback path (`startupToken`): checks rendered capture for `===FP_TERM_CD_OK:<token>===`.
 * Kills the terminal and throws immediately on `ERR:` / `===FP_TERM_CD_ERR===`, early process exit,
 * cancellation (checked after EVERY async boundary, including the final capture/poll), or timeout.
 */
export async function verifyWrappedIntegratedTerminalStartup(
  handle: {
    capture?: (opts?: { stripAnsi?: boolean }) => Promise<{ lines?: string[] } | null>;
    refresh?: () => Promise<unknown | null>;
    kill?: () => Promise<void>;
  },
  targetCwd: string,
  options?: {
    startupToken?: string | null;
    pollStatus?: () => Promise<{ status: "pending" | "ok" | "error"; error?: string } | null>;
    cleanupStatus?: () => void;
    deadlineMs?: number;
    pollIntervalMs?: number;
    captureTimeoutMs?: number;
    isCancelled?: () => boolean;
  },
): Promise<void> {
  const startupToken = options?.startupToken?.trim() || "";
  const okMarker = startupToken ? `${INTEGRATED_TERM_CD_OK_PREFIX}${startupToken}===` : "";
  const pollStatusFn = options?.pollStatus;
  const deadlineMs = options?.deadlineMs ?? 5_000;
  const pollIntervalMs = options?.pollIntervalMs ?? 75;
  const capTimeout = options?.captureTimeoutMs ?? 180;
  const deadline = Date.now() + deadlineMs;
  let cleanedUp = false;
  const cleanupQuietly = () => {
    if (cleanedUp) return;
    cleanedUp = true;
    try {
      options?.cleanupStatus?.();
    } catch {
      // Ignore cleanup errors.
    }
  };
  const killQuietly = () => {
    if (typeof handle.kill === "function") {
      void handle.kill().catch(() => undefined);
    }
  };
  const throwIfCancelled = () => {
    if (options?.isCancelled?.()) {
      cleanupQuietly();
      killQuietly();
      throw new TerminalLaunchCancelledError();
    }
  };
  const extractErr = (lines?: string[]): string | null => {
    if (!Array.isArray(lines) || lines.length === 0) return null;
    for (const rawLine of lines) {
      const idx = rawLine.indexOf(INTEGRATED_TERM_CD_ERR_MARKER);
      if (idx >= 0) {
        const detail = rawLine.slice(idx + INTEGRATED_TERM_CD_ERR_MARKER.length).trim();
        return detail || `Cannot open integrated terminal at ${targetCwd}`;
      }
    }
    return null;
  };
  const hasOkMarker = (lines?: string[]): boolean => {
    if (!okMarker || !Array.isArray(lines) || lines.length === 0) return false;
    return lines.some((line) => line.includes(okMarker));
  };
  const safeCapture = async (remMs: number): Promise<{ lines?: string[] } | null> => {
    if (typeof handle.capture !== "function") return null;
    const wait = Math.max(1, Math.min(capTimeout, remMs));
    return Promise.race([
      handle.capture({ stripAnsi: true }).catch(() => null),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), wait)),
    ]);
  };
  let inFlightPoll: Promise<{ status: "pending" | "ok" | "error"; error?: string } | null> | null = null;
  const safePollStatus = async (
    remMs: number,
  ): Promise<{ status: "pending" | "ok" | "error"; error?: string } | null> => {
    if (typeof pollStatusFn !== "function") return null;
    if (!inFlightPoll) {
      const pending = pollStatusFn()
        .catch(() => null)
        .finally(() => {
          if (inFlightPoll === pending) {
            inFlightPoll = null;
          }
        });
      inFlightPoll = pending;
    }
    const wait = Math.max(1, Math.min(Math.max(capTimeout, 500), remMs));
    return Promise.race([
      inFlightPoll,
      new Promise<null>((resolve) => setTimeout(() => resolve(null), wait)),
    ]);
  };

  try {
    while (true) {
      throwIfCancelled();
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;

      if (pollStatusFn) {
        const st = await safePollStatus(remaining);
        throwIfCancelled();
        if (st?.status === "ok") {
          return;
        }
        if (st?.status === "error") {
          killQuietly();
          throw new Error(st.error || `Cannot open integrated terminal at ${targetCwd}`);
        }
      } else {
        const cap = await safeCapture(remaining);
        throwIfCancelled();
        const errMsg = extractErr(cap?.lines);
        if (errMsg) {
          killQuietly();
          throw new Error(errMsg);
        }
        if (okMarker && hasOkMarker(cap?.lines)) {
          return;
        }
      }

      if (typeof handle.refresh === "function") {
        const refreshRem = Math.max(1, Math.min(capTimeout, deadline - Date.now()));
        const alive = await Promise.race([
          handle.refresh().catch(() => "err" as const),
          new Promise<"timeout">((resolve) => setTimeout(() => resolve("timeout"), refreshRem)),
        ]);
        throwIfCancelled();
        if (alive === null) {
          let finalErr: string | null = null;
          if (pollStatusFn) {
            const finalSt = await safePollStatus(Math.max(capTimeout, 400));
            throwIfCancelled();
            if (finalSt?.status === "error") {
              finalErr = finalSt.error || `Cannot open integrated terminal at ${targetCwd}`;
            }
          }
          if (!finalErr) {
            const finalCap = await safeCapture(capTimeout);
            throwIfCancelled();
            finalErr =
              extractErr(finalCap?.lines) ?? `Integrated terminal exited immediately while opening ${targetCwd}`;
          }
          throw new Error(finalErr);
        }
      }

      const afterCheck = deadline - Date.now();
      if (afterCheck <= 0) break;
      await new Promise<void>((resolve) => setTimeout(() => resolve(), Math.min(pollIntervalMs, afterCheck)));
    }

    throwIfCancelled();
    if (pollStatusFn) {
      const finalSt = await safePollStatus(Math.max(capTimeout, 400));
      throwIfCancelled();
      if (finalSt?.status === "error") {
        killQuietly();
        throw new Error(finalSt.error || `Cannot open integrated terminal at ${targetCwd}`);
      }
      if (finalSt?.status === "ok") {
        return;
      }
      killQuietly();
      throw new Error(`Timed out confirming directory change while opening integrated terminal at ${targetCwd}`);
    }

    const finalCap = await safeCapture(capTimeout);
    throwIfCancelled();
    const finalErr = extractErr(finalCap?.lines);
    if (finalErr) {
      killQuietly();
      throw new Error(finalErr);
    }
    if (okMarker && hasOkMarker(finalCap?.lines)) {
      return;
    }
    killQuietly();
    throw new Error(`Timed out confirming directory change while opening integrated terminal at ${targetCwd}`);
  } finally {
    cleanupQuietly();
  }
}

/**
 * Builds startup options for `paseo.terminals.create`:
 * - Owned by `workspaceDir` (not out-of-tree, not under a deeper active nested workspace, and either
 *   targeting `workspaceDir` itself or backed by a complete workspace listing) and non-UNC on Windows:
 *   passes `{ workspaceId, cwd: normTarget }` directly for native shell startup.
 * - Out-of-tree, under a deeper active nested workspace, or unverified subdirectory when workspace
 *   enumeration was incomplete: keeps `cwd: normWs` so Paseo v0.18.1 tab reconciliation never drops
 *   the tab. When `statusFilePath` is provided, writes `OK\n` / `ERR:<msg>\n` to the private host
 *   status file (immune to shell `clear`/`cls` and keeping the terminal output clean); otherwise
 *   emits per-launch `===FP_TERM_CD_OK:<token>===` / `===FP_TERM_CD_ERR===`.
 * - Windows direct UNC (`\\server\share\...`), out-of-tree, or nested-workspace targets: launches a trusted
 *   UNC-capable PowerShell (`pwsh.exe` or `powershell.exe`, never `cmd.exe`) with `Set-Location -ErrorAction Stop`.
 */
export function buildIntegratedTerminalCreateOptions(
  workspaceId: string,
  targetCwd: string,
  workspaceDir: string | null | undefined,
  flavor: PlatformFlavor = "posix",
  defaultShell?: string | null,
  otherWorkspaceDirs?: readonly string[] | null,
  startupOptions?: {
    workspaceLookupComplete?: boolean;
    startupToken?: string | null;
    statusFilePath?: string | null;
  },
): IntegratedTerminalCreateOptions | null {
  if (!targetCwd || targetCwd.includes("\0")) return null;
  const rawToken = startupOptions?.startupToken?.trim() ?? "";
  const safeToken = /^[a-zA-Z0-9_-]{4,64}$/.test(rawToken) ? rawToken : "ok";
  const okMarker = `${INTEGRATED_TERM_CD_OK_PREFIX}${safeToken}===`;
  const rawStatusPath = startupOptions?.statusFilePath ?? "";
  const statusFilePath =
    rawStatusPath.length > 0 &&
    !rawStatusPath.includes("\0") &&
    (flavor !== "win32" || !TERMINAL_CONTROL_CHAR_RE.test(rawStatusPath))
      ? rawStatusPath
      : null;
  const lookupComplete = startupOptions?.workspaceLookupComplete ?? true;

  if (flavor === "win32") {
    if (TERMINAL_CONTROL_CHAR_RE.test(targetCwd)) return null;
    const normTarget = normalizePrefixPath(targetCwd, "win32");
    if (!normTarget || normTarget.includes('"')) return null;
    const isUncTarget = normTarget.startsWith("\\\\");
    const normWs = workspaceDir ? normalizePrefixPath(workspaceDir, "win32") : null;
    const isExactWsRoot = Boolean(normWs && normTarget.toLowerCase() === normWs.toLowerCase());
    const ownedByWorkspace =
      !normWs ||
      isExactWsRoot ||
      (lookupComplete && isDirOwnedByWorkspaceRoot(normWs, normTarget, otherWorkspaceDirs, "win32"));
    if (!isUncTarget && ownedByWorkspace) {
      return { workspaceId, cwd: normTarget };
    }
    const recordedCwd = ownedByWorkspace ? normTarget : normWs!;
    const winPsExe = resolveSafeWindowsPowerShell(defaultShell);
    const targetB64 = encodeUtf8Base64(normTarget);
    const psStartup = statusFilePath
      ? `$fpEap=$ErrorActionPreference;try{Set-Location -LiteralPath ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${targetB64}'))) -ErrorAction Stop;[IO.File]::WriteAllText([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encodeUtf8Base64(statusFilePath)}')),'OK'+[char]10)}catch{$m=($_.Exception.Message -replace '[\\r\\n]+',' ');try{[IO.File]::WriteAllText([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encodeUtf8Base64(statusFilePath)}')),'ERR:'+$m+[char]10)}catch{};[Console]::Error.WriteLine('${INTEGRATED_TERM_CD_ERR_MARKER}'+$m);exit 1};$ErrorActionPreference=$fpEap`
      : `$fpEap=$ErrorActionPreference;try{Set-Location -LiteralPath ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${targetB64}'))) -ErrorAction Stop;Write-Output '${okMarker}'}catch{[Console]::Error.WriteLine('${INTEGRATED_TERM_CD_ERR_MARKER}'+$_.Exception.Message);exit 1};$ErrorActionPreference=$fpEap`;
    return {
      workspaceId,
      cwd: recordedCwd,
      command: winPsExe,
      args: ["-NoExit", "-EncodedCommand", encodeUtf16LeBase64(psStartup)],
      startupStatusMode: statusFilePath ? "status-file" : "marker",
    };
  }
  const normTarget = normalizePrefixPath(targetCwd, "posix");
  if (!normTarget) return null;
  const normWs = workspaceDir ? normalizePrefixPath(workspaceDir, "posix") : null;
  const isExactWsRoot = Boolean(normWs && normTarget === normWs);
  if (
    !normWs ||
    isExactWsRoot ||
    (lookupComplete && isDirOwnedByWorkspaceRoot(normWs, normTarget, otherWorkspaceDirs, "posix"))
  ) {
    return { workspaceId, cwd: normTarget };
  }
  const shellPath = sanitizePosixShellPath(defaultShell);
  if (shellPath && isZshShellPath(shellPath)) {
    if (statusFilePath) {
      return {
        workspaceId,
        cwd: normWs,
        command: shellPath,
        args: [
          "-f",
          "-c",
          `builtin cd -- "$1" || { printf "ERR:Cannot change directory: %s\\n" "$1" > "$2" 2>/dev/null || true; printf "${INTEGRATED_TERM_CD_ERR_MARKER}Cannot change directory: %s\\n" "$1" >&2; exit 1; }; printf "OK\\n" > "$2" 2>/dev/null || { printf "${INTEGRATED_TERM_CD_ERR_MARKER}Failed to record terminal startup status\\n" >&2; exit 1; }; exec "$0"`,
          shellPath,
          normTarget,
          statusFilePath,
        ],
        startupStatusMode: "status-file",
      };
    }
    return {
      workspaceId,
      cwd: normWs,
      command: shellPath,
      args: [
        "-f",
        "-c",
        `builtin cd -- "$1" || { printf "${INTEGRATED_TERM_CD_ERR_MARKER}Cannot change directory: %s\\n" "$1" >&2; exit 1; }; printf "${INTEGRATED_TERM_CD_OK_PREFIX}%s===\\n" "$2"; exec "$0"`,
        shellPath,
        normTarget,
        safeToken,
      ],
      startupStatusMode: "marker",
    };
  }
  if (statusFilePath) {
    return {
      workspaceId,
      cwd: normWs,
      command: "/bin/sh",
      args: shellPath
        ? [
            "-c",
            `cd -- "$1" || { printf "ERR:Cannot change directory: %s\\n" "$1" > "$2" 2>/dev/null || true; printf "${INTEGRATED_TERM_CD_ERR_MARKER}Cannot change directory: %s\\n" "$1" >&2; exit 1; }; printf "OK\\n" > "$2" 2>/dev/null || { printf "${INTEGRATED_TERM_CD_ERR_MARKER}Failed to record terminal startup status\\n" >&2; exit 1; }; exec "$3"`,
            "fp-cd",
            normTarget,
            statusFilePath,
            shellPath,
          ]
        : [
            "-c",
            `cd -- "$1" || { printf "ERR:Cannot change directory: %s\\n" "$1" > "$2" 2>/dev/null || true; printf "${INTEGRATED_TERM_CD_ERR_MARKER}Cannot change directory: %s\\n" "$1" >&2; exit 1; }; printf "OK\\n" > "$2" 2>/dev/null || { printf "${INTEGRATED_TERM_CD_ERR_MARKER}Failed to record terminal startup status\\n" >&2; exit 1; }; exec "\${SHELL:-/bin/sh}"`,
            "fp-cd",
            normTarget,
            statusFilePath,
          ],
      startupStatusMode: "status-file",
    };
  }
  return {
    workspaceId,
    cwd: normWs,
    command: "/bin/sh",
    args: shellPath
      ? [
          "-c",
          `cd -- "$1" || { printf "${INTEGRATED_TERM_CD_ERR_MARKER}Cannot change directory: %s\\n" "$1" >&2; exit 1; }; printf "${INTEGRATED_TERM_CD_OK_PREFIX}%s===\\n" "$2"; exec "$3"`,
          "fp-cd",
          normTarget,
          safeToken,
          shellPath,
        ]
      : [
          "-c",
          `cd -- "$1" || { printf "${INTEGRATED_TERM_CD_ERR_MARKER}Cannot change directory: %s\\n" "$1" >&2; exit 1; }; printf "${INTEGRATED_TERM_CD_OK_PREFIX}%s===\\n" "$2"; exec "\${SHELL:-/bin/sh}"`,
          "fp-cd",
          normTarget,
          safeToken,
        ],
    startupStatusMode: "marker",
  };
}

const INTEGRATED_TERMINAL_SETTLE_FOCUS_DELAYS_MS = [140, 380] as const;

interface MinimalEventTarget {
  addEventListener(type: string, listener: () => void, options?: { capture?: boolean }): void;
  removeEventListener(type: string, listener: () => void, options?: { capture?: boolean }): void;
}

/**
 * Installs capture-phase user-interaction listeners so clicking another tab or pressing any key
 * immediately cancels pending integrated-terminal focus intent (from enqueue through create and
 * settle retries — never steals focus back after the user switches tabs!).
 */
export function installFocusRetryCancelGuard(
  onCancel: () => void,
  target?: MinimalEventTarget | null,
): () => void {
  const globalWin =
    typeof globalThis !== "undefined" ? (globalThis as { window?: unknown }).window : undefined;
  const eventTarget: MinimalEventTarget | null =
    target !== undefined
      ? target
      : globalWin &&
          typeof globalWin === "object" &&
          typeof (globalWin as Partial<MinimalEventTarget>).addEventListener === "function" &&
          typeof (globalWin as Partial<MinimalEventTarget>).removeEventListener === "function"
        ? (globalWin as MinimalEventTarget)
        : null;
  if (!eventTarget) {
    return () => undefined;
  }
  const events = ["pointerdown", "mousedown", "touchstart", "keydown"] as const;
  let active = true;
  const cleanup = () => {
    if (!active) return;
    active = false;
    for (const ev of events) {
      try {
        eventTarget.removeEventListener(ev, handleInteraction, { capture: true });
      } catch {
        // Ignore teardown failures on synthetic test stubs.
      }
    }
  };
  const handleInteraction = () => {
    cleanup();
    onCancel();
  };
  for (const ev of events) {
    try {
      eventTarget.addEventListener(ev, handleInteraction, { capture: true });
    } catch {
      // Ignore synthetic targets that only expose partial listeners.
    }
  }
  return cleanup;
}

/**
 * Creates Paseo integrated terminals at target `cwd`s in FIFO order (queueing rapid clicks
 * instead of dropping them), starts the host's configured shell directly at `cwd` while retaining
 * `workspaceId` (preserving macOS zsh integration and Windows default shell with zero wrapper
 * commands or PTY keystroke writes), scopes terminal-tab updates by `workspaceId`, tracks focus
 * intent from enqueue through slow terminal creation and workspace tab reconciliation (cancelling
 * immediately on any user pointer/key interaction), and cancels queued launches on unmount or
 * host/workspace switch!
 */
export function useOpenPaseoTerminalAtDir(
  hostId: string,
  workspaceId: string,
  options?: {
    workspaceDir?: string | null;
    pathFlavor?: PlatformFlavor;
    defaultShell?: string | null;
    sessionId?: string | null;
  },
) {
  const paseo = usePaseo();
  const toast = useToast();
  const callStartupPrepare = useRpc(terminalStartupPrepare);
  const callStartupPoll = useRpc(terminalStartupPoll);
  const callStartupPrepareRef = useRef(callStartupPrepare);
  callStartupPrepareRef.current = callStartupPrepare;
  const callStartupPollRef = useRef(callStartupPoll);
  callStartupPollRef.current = callStartupPoll;
  const terminals = useTerminals({
    hosts: [hostId],
    where: (terminal) => terminal.workspace.id === workspaceId,
  });
  const terminalsRef = useRef(terminals);
  terminalsRef.current = terminals;
  const workspaceDirRef = useRef(options?.workspaceDir ?? null);
  workspaceDirRef.current = options?.workspaceDir ?? null;
  const pathFlavorRef = useRef<PlatformFlavor>(options?.pathFlavor ?? "posix");
  pathFlavorRef.current = options?.pathFlavor ?? "posix";
  const defaultShellRef = useRef<string | null>(options?.defaultShell ?? null);
  defaultShellRef.current = options?.defaultShell ?? null;
  const sessionIdRef = useRef<string | null>(options?.sessionId ?? null);
  sessionIdRef.current = options?.sessionId ?? null;
  const scopeKey = `${hostId}::${workspaceId}`;
  const scopeKeyRef = useRef(scopeKey);
  scopeKeyRef.current = scopeKey;
  const mountedRef = useRef(true);
  const focusSeqRef = useRef(0);
  const focusIntentCancelledRef = useRef(false);
  const focusTimersRef = useRef<Array<ReturnType<typeof setTimeout>>>([]);
  const focusCancelGuardRef = useRef<(() => void) | null>(null);
  const [latestPendingFocusId, setLatestPendingFocusId] = useState<string | null>(null);

  const clearFocusTimersOnly = useCallback(() => {
    for (const timer of focusTimersRef.current) {
      clearTimeout(timer);
    }
    focusTimersRef.current = [];
  }, []);

  const clearFocusState = useCallback(() => {
    focusCancelGuardRef.current?.();
    focusCancelGuardRef.current = null;
    clearFocusTimersOnly();
  }, [clearFocusTimersOnly]);

  const armFocusCancelGuard = useCallback(
    (seq: number) => {
      if (focusCancelGuardRef.current) return;
      focusCancelGuardRef.current = installFocusRetryCancelGuard(() => {
        focusCancelGuardRef.current = null;
        if (focusSeqRef.current === seq) {
          focusIntentCancelledRef.current = true;
          focusSeqRef.current += 1;
          clearFocusTimersOnly();
          setLatestPendingFocusId(null);
        }
      });
    },
    [clearFocusTimersOnly],
  );

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      clearFocusState();
    };
  }, [clearFocusState]);

  const focusTerminalWithSettle = useCallback(
    (targetId: string) => {
      if (!mountedRef.current || focusIntentCancelledRef.current) return;
      clearFocusTimersOnly();
      const seq = focusSeqRef.current;
      armFocusCancelGuard(seq);
      const tryFocus = () => {
        if (!mountedRef.current || focusIntentCancelledRef.current || focusSeqRef.current !== seq) return;
        const currentMatch = terminalsRef.current.find((ref) => ref.id === targetId);
        if (!currentMatch) return;
        try {
          paseo.terminals.ref(currentMatch).focus();
        } catch {
          // Terminal ref may not yet be registered in Paseo's layout store; settle passes retry.
        }
      };
      tryFocus();
      // Paseo's workspace-screen `collapseStaleEntityTabs` can close a newly focused terminal tab if
      // `pluginTerminals` delivers before `useWorkspaceTerminals`'s React Query updates, and then
      // `addMissingEntityTabs` opens it unfocused. Bounded settle re-focus passes recover focus,
      // and cancel immediately on ANY user pointer/key interaction so we never steal focus after a tab switch!
      const lastIndex = INTEGRATED_TERMINAL_SETTLE_FOCUS_DELAYS_MS.length - 1;
      INTEGRATED_TERMINAL_SETTLE_FOCUS_DELAYS_MS.forEach((delayMs, idx) => {
        const timer = setTimeout(() => {
          focusTimersRef.current = focusTimersRef.current.filter((t) => t !== timer);
          tryFocus();
          if (idx === lastIndex && focusSeqRef.current === seq) {
            focusCancelGuardRef.current?.();
            focusCancelGuardRef.current = null;
          }
        }, delayMs);
        focusTimersRef.current.push(timer);
      });
    },
    [armFocusCancelGuard, clearFocusTimersOnly, paseo],
  );

  useEffect(() => {
    if (!latestPendingFocusId) return;
    if (focusIntentCancelledRef.current) {
      setLatestPendingFocusId(null);
      return;
    }
    const match = terminals.find((ref) => ref.id === latestPendingFocusId);
    if (match) {
      setLatestPendingFocusId(null);
      focusTerminalWithSettle(match.id);
    }
  }, [focusTerminalWithSettle, latestPendingFocusId, terminals]);

  const queueController = useMemo(
    () =>
      createTerminalLaunchQueue(
        async (targetCwd, isQueueCancelled) => {
          const checkCancelled = () =>
            isQueueCancelled() || !mountedRef.current || scopeKeyRef.current !== `${hostId}::${workspaceId}`;
          const wsDir = workspaceDirRef.current;
          const flavor = pathFlavorRef.current;
          const hostShell = defaultShellRef.current;
          const listWs = (paseo as { workspaces?: { list?: WorkspaceDirectoryListFn } }).workspaces?.list;
          const wsScan = wsDir
            ? await collectOtherWorkspaceDirsOnHost(listWs, workspaceId, { isCancelled: checkCancelled })
            : { complete: true, dirs: [] };
          // Check cancellation IMMEDIATELY after async workspace listing and BEFORE terminals.create()
          // so switching workspaces while workspaces.list() is pending never spawns a terminal in the old workspace!
          if (checkCancelled()) {
            throw new TerminalLaunchCancelledError();
          }
          const startupToken = randomUuidClient().replace(/-/g, "").slice(0, 16);
          let createOpts = buildIntegratedTerminalCreateOptions(
            workspaceId,
            targetCwd,
            wsDir,
            flavor,
            hostShell,
            wsScan.dirs,
            { workspaceLookupComplete: wsScan.complete, startupToken },
          );
          if (!createOpts) {
            throw new Error("Cannot open integrated terminal at a directory containing unsupported control characters");
          }
          const activeSession = sessionIdRef.current;
          let preparedStartup: { token: string; statusPath: string } | null = null;
          const cleanupPrepared = () => {
            if (!preparedStartup || !activeSession) return;
            const tok = preparedStartup.token;
            preparedStartup = null;
            void callStartupPollRef.current({ session: activeSession, token: tok, cleanup: true }).catch(() => undefined);
          };
          if (createOpts.command && activeSession) {
            const prep = await Promise.race([
              callStartupPrepareRef.current({ session: activeSession }).catch(() => null),
              new Promise<null>((resolve) => setTimeout(() => resolve(null), 2_000)),
            ]);
            if (prep) {
              preparedStartup = prep;
              if (checkCancelled()) {
                cleanupPrepared();
                throw new TerminalLaunchCancelledError();
              }
              const withStatusOpts = buildIntegratedTerminalCreateOptions(
                workspaceId,
                targetCwd,
                wsDir,
                flavor,
                hostShell,
                wsScan.dirs,
                {
                  workspaceLookupComplete: wsScan.complete,
                  startupToken,
                  statusFilePath: prep.statusPath,
                },
              );
              if (withStatusOpts && withStatusOpts.startupStatusMode === "status-file") {
                createOpts = withStatusOpts;
              } else {
                cleanupPrepared();
              }
            } else if (checkCancelled()) {
              throw new TerminalLaunchCancelledError();
            }
          }
          const { startupStatusMode, ...terminalCreatePayload } = createOpts;
          let handle: Awaited<ReturnType<typeof paseo.terminals.create>>;
          try {
            handle = await paseo.terminals.create(terminalCreatePayload);
          } catch (err) {
            cleanupPrepared();
            throw err;
          }
          if (checkCancelled()) {
            cleanupPrepared();
            void handle.kill().catch(() => undefined);
            throw new TerminalLaunchCancelledError();
          }
          if (createOpts.command) {
            const useStatusFile = startupStatusMode === "status-file";
            const activePrepToken = useStatusFile ? (preparedStartup?.token ?? null) : null;
            await verifyWrappedIntegratedTerminalStartup(handle, targetCwd, {
              startupToken,
              pollStatus:
                activePrepToken && activeSession
                  ? () => callStartupPollRef.current({ session: activeSession, token: activePrepToken })
                  : undefined,
              cleanupStatus: activePrepToken ? cleanupPrepared : undefined,
              isCancelled: checkCancelled,
            });
            if (checkCancelled()) {
              void handle.kill().catch(() => undefined);
              throw new TerminalLaunchCancelledError();
            }
          }
          return handle;
        },
        (handle) => {
          if (
            !mountedRef.current ||
            scopeKeyRef.current !== `${hostId}::${workspaceId}` ||
            focusIntentCancelledRef.current
          ) {
            return;
          }
          const immediate = terminalsRef.current.find((ref) => ref.id === handle.id);
          if (immediate) {
            setLatestPendingFocusId(null);
            focusTerminalWithSettle(immediate.id);
          } else {
            setLatestPendingFocusId(handle.id);
          }
        },
        () => {
          clearFocusState();
          const seq = ++focusSeqRef.current;
          focusIntentCancelledRef.current = false;
          setLatestPendingFocusId(null);
          armFocusCancelGuard(seq);
        },
      ),
    [armFocusCancelGuard, clearFocusState, focusTerminalWithSettle, hostId, paseo, workspaceId],
  );

  useEffect(() => {
    return () => {
      queueController.cancelAll();
      clearFocusState();
      focusIntentCancelledRef.current = true;
      focusSeqRef.current += 1;
      setLatestPendingFocusId(null);
    };
  }, [clearFocusState, queueController]);

  return useCallback(
    (cwd: string) =>
      queueController
        .enqueue(cwd)
        .then(() => undefined)
        .catch((error: unknown) => {
          if (error instanceof TerminalLaunchCancelledError) return;
          if (mountedRef.current) {
            toast.error(error instanceof Error ? error.message : String(error));
          }
        }),
    [queueController, toast],
  );
}

export function TrashModal({
  theme,
  open,
  session,
  roots,
  onClose,
  onMutated,
}: {
  theme: PluginTheme;
  open: boolean;
  session: string | null;
  roots: readonly RootGrant[];
  onClose(): void;
  onMutated(): void;
}) {
  const { t } = useTranslation(messages);
  const toast = useToast();
  const tx = useText(theme);
  const c = theme.colors;

  const callTrashList = useRpc(trashList);
  const callTrashRestore = useRpc(trashRestore);
  const callTrashPreviewPurge = useRpc(trashPreviewPurge);
  const callTrashPurge = useRpc(trashPurge);
  const callOpStatus = useRpc(opStatus);

  const [items, setItems] = useState<TrashItem[]>([]);
  const [total, setTotal] = useState(0);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [restoreDestCap, setRestoreDestCap] = useState<string>("");
  const [pendingPurge, setPendingPurge] = useState<{
    token: string;
    count: number;
    totalBytes: number;
    hasUnknownSizes: boolean;
  } | null>(null);

  const writableRoots = useMemo(() => roots.filter((r) => r.mode === "write"), [roots]);

  const load = useCallback(
    async (cursor?: string, append = false) => {
      if (!session) return;
      setLoading(true);
      try {
        const res = await callTrashList({ session, cursor, limit: 100 });
        setItems((prev) => (append ? [...prev, ...res.items] : res.items));
        setTotal(res.total);
        setNextCursor(res.nextCursor);
      } catch (error) {
        toast.error(error instanceof Error ? error.message : String(error));
      } finally {
        setLoading(false);
      }
    },
    [callTrashList, session, toast],
  );

  useEffect(() => {
    if (open && session) {
      void load(undefined, false);
    }
  }, [open, session, load]);

  const handleRestore = async (item: TrashItem) => {
    if (!session) return;
    setBusyId(item.trashId);
    try {
      const opId = randomUuidClient();
      let receipt = await callTrashRestore({
        session,
        trashId: item.trashId,
        destination: restoreDestCap || undefined,
        policy: "keepBoth",
        op: opId,
      });
      if (receipt.status === "pending") {
        receipt = await pollPendingOperationReceipt(callOpStatus, session, opId);
      }
      if (receipt.status === "committed") {
        if (receipt.warnings && receipt.warnings.length > 0) {
          toast.show(
            formatConflictForDisplay(
              receipt.warnings[0],
              (key, params) => t(key as Parameters<typeof t>[0], params as never),
              t("conflict.partial_cleanup"),
            ),
            { variant: "warning" },
          );
        } else {
          toast.show(t("trash.restored", { name: receipt.entry?.name ?? item.originalName }), {
            variant: "success",
          });
        }
        onMutated();
        await load(undefined, false);
      } else {
        toast.error(
          formatConflictForDisplay(
            receipt.conflict,
            (key, params) => t(key as Parameters<typeof t>[0], params as never),
            receipt.message ?? t("common.restoreFailed"),
          ),
        );
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusyId(null);
    }
  };

  const handleRequestPurge = async (trashIds?: string[], all = false) => {
    if (!session) return;
    try {
      const preview = await callTrashPreviewPurge({ session, trashIds, all });
      if (preview.count === 0) return;
      setPendingPurge({
        token: preview.confirmToken,
        count: preview.count,
        totalBytes: preview.totalBytes,
        hasUnknownSizes: preview.hasUnknownSizes,
      });
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    }
  };

  const handleConfirmPurge = async () => {
    if (!session || !pendingPurge) return;
    setBusyId("purge");
    try {
      const opId = randomUuidClient();
      const res = await callTrashPurge({
        session,
        confirmToken: pendingPurge.token,
        op: opId,
      });
      if (res.pending) {
        const settled = await pollPendingOperationReceipt(callOpStatus, session, opId);
        setPendingPurge(null);
        if (settled.status === "committed") {
          toast.show(settled.message ?? t("trash.purged", { count: pendingPurge.count }), { variant: "success" });
        } else {
          toast.show(settled.message ?? t("conflict.partial_cleanup"), { variant: "warning" });
        }
        await load(undefined, false);
        return;
      }
      setPendingPurge(null);
      toast.show(t("trash.purged", { count: res.purgedCount }), { variant: "success" });
      await load(undefined, false);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setBusyId(null);
    }
  };

  const purgeSizeLabel = pendingPurge
    ? `${formatByteSize(pendingPurge.totalBytes)}${
        pendingPurge.hasUnknownSizes ? ` ${t("trash.sizeUnknownSuffix")}` : ""
      }`
    : "0 B";

  return (
    <>
      <Modal title={t("trash.title")} open={open} onOpenChange={(next) => !next && onClose()}>
        <Modal.Content>
          <View style={{ gap: 10 }}>
            <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}>
              <Badge theme={theme} label={t("common.itemsCount", { count: total })} />
              <View style={{ flexDirection: "row", gap: 6 }}>
                <Button
                  theme={theme}
                  label={t("nav.refresh")}
                  icon="RefreshCw"
                  compact
                  onPress={() => void load(undefined, false)}
                />
                <Button
                  theme={theme}
                  label={t("trash.purgeAll")}
                  icon="Trash2"
                  variant="danger"
                  compact
                  disabled={total === 0}
                  onPress={() => void handleRequestPurge(undefined, true)}
                />
              </View>
            </View>

            {/* Authorized restore target selector (supports restoring even when original root was revoked) */}
            {writableRoots.length > 0 ? (
              <View style={{ gap: 4 }}>
                <Text style={tx.microLabel}>{t("trash.restoreDestination")}</Text>
                <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 5 }}>
                  <Button
                    theme={theme}
                    label={t("trash.restoreOriginal")}
                    compact
                    variant={restoreDestCap === "" ? "primary" : "secondary"}
                    onPress={() => setRestoreDestCap("")}
                  />
                  {writableRoots.map((root) => (
                    <Button
                      key={root.rootId}
                      theme={theme}
                      label={root.label}
                      compact
                      variant={restoreDestCap === root.dirCap ? "primary" : "secondary"}
                      onPress={() => setRestoreDestCap(root.dirCap)}
                    />
                  ))}
                </View>
              </View>
            ) : null}

            <Divider theme={theme} />
            {loading && items.length === 0 ? (
              <Text style={tx.muted}>{t("common.loading")}</Text>
            ) : items.length === 0 ? (
              <Text style={tx.muted}>{t("trash.empty")}</Text>
            ) : (
              <ScrollView style={{ maxHeight: 360 }}>
                <View style={{ gap: 6 }}>
                  {items.map((item) => (
                    <View
                      key={item.trashId}
                      style={{
                        borderWidth: 1,
                        borderColor: c.border,
                        borderRadius: 5,
                        padding: 8,
                        backgroundColor: c.surface1,
                        gap: 6,
                      }}
                    >
                      <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                        <Icon
                          name={item.kind === "directory" ? "Folder" : "File"}
                          size={14}
                          color={c.foregroundMuted}
                        />
                        <Text numberOfLines={1} style={[tx.body, { flex: 1, fontWeight: "600" }]}>
                          {item.originalName}
                        </Text>
                        <Text style={tx.monoMuted}>
                          {formatByteSize(item.size)}
                          {item.sizeKnown === false ? ` ${t("trash.sizeUnknownSuffix")}` : ""}
                        </Text>
                      </View>
                      <Text numberOfLines={1} style={tx.monoMuted}>
                        {item.originalPath}
                      </Text>
                      <View style={{ flexDirection: "row", justifyContent: "flex-end", gap: 6 }}>
                        <Button
                          theme={theme}
                          label={t("trash.restore")}
                          icon="RotateCcw"
                          compact
                          busy={busyId === item.trashId}
                          onPress={() => void handleRestore(item)}
                        />
                        <Button
                          theme={theme}
                          label={t("trash.purgeSelected")}
                          icon="Trash2"
                          variant="danger"
                          compact
                          disabled={busyId !== null}
                          onPress={() => void handleRequestPurge([item.trashId], false)}
                        />
                      </View>
                    </View>
                  ))}
                  {nextCursor ? (
                    <View style={{ alignItems: "center", paddingTop: 4 }}>
                      <Button
                        theme={theme}
                        label={t("common.loadMore")}
                        compact
                        busy={loading}
                        onPress={() => void load(nextCursor, true)}
                      />
                    </View>
                  ) : null}
                </View>
              </ScrollView>
            )}
          </View>
        </Modal.Content>
      </Modal>

      <ConfirmDialog
        theme={theme}
        open={Boolean(pendingPurge)}
        title={t("trash.confirmPurgeTitle")}
        body={t("trash.confirmPurgeBody", {
          count: pendingPurge?.count ?? 0,
          size: purgeSizeLabel,
        })}
        confirmLabel={t("trash.purgeSelected")}
        cancelLabel={t("dialogs.cancel")}
        tone="danger"
        busy={busyId === "purge"}
        onConfirm={() => void handleConfirmPurge()}
        onClose={() => setPendingPurge(null)}
      />
    </>
  );
}

function phaseLabelKey(phase: TransferPhase): `transfer.phase.${TransferPhase}` {
  return `transfer.phase.${phase}`;
}

export function TransferQueueModal({
  theme,
  open,
  items,
  onCancel,
  onClearDone,
  onClose,
}: {
  theme: PluginTheme;
  open: boolean;
  items: readonly TransferItemState[];
  onCancel(id: string): void;
  onClearDone(): void;
  onClose(): void;
}) {
  const { t } = useTranslation(messages);
  const tx = useText(theme);
  const c = theme.colors;

  return (
    <Modal title={t("transfer.queueTitle")} open={open} onOpenChange={(next) => !next && onClose()}>
      <Modal.Content>
        <View style={{ gap: 10 }}>
          <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}>
            <Badge theme={theme} label={t("common.itemsCount", { count: items.length })} />
            <Button theme={theme} label={t("transfer.clearDone")} compact onPress={onClearDone} />
          </View>
          <ScrollView style={{ maxHeight: 380 }}>
            <View style={{ gap: 6 }}>
              {items.map((item) => {
                const pct =
                  item.totalBytes > 0
                    ? Math.min(100, Math.round((item.bytesTransferred / item.totalBytes) * 100))
                    : item.phase === "committed"
                      ? 100
                      : 0;
                const tone =
                  item.phase === "committed"
                    ? "success"
                    : item.phase === "failed"
                      ? "danger"
                      : item.phase === "conflict" || item.phase === "skipped" || item.phase === "indeterminate"
                        ? "warning"
                        : "accent";
                const cancellable =
                  item.phase === "pending" ||
                  item.phase === "transferring" ||
                  item.phase === "committing" ||
                  item.phase === "conflict";
                const errorDisplay = item.errorCode
                  ? t(transferErrorLabelKey(item.errorCode), item.errorParams)
                  : item.error;
                return (
                  <View
                    key={item.id}
                    style={{
                      borderWidth: 1,
                      borderColor: c.border,
                      borderRadius: 5,
                      padding: 8,
                      backgroundColor: c.surface1,
                      gap: 5,
                    }}
                  >
                    <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                      <Icon
                        name={item.direction === "upload" ? "Upload" : "Download"}
                        size={13}
                        color={c.foregroundMuted}
                      />
                      <Text numberOfLines={1} style={[tx.body, { flex: 1, fontWeight: "600" }]}>
                        {item.relativePath}
                      </Text>
                      <Badge theme={theme} label={`${pct}%`} tone={tone} />
                      {cancellable ? (
                        <Pressable
                          accessibilityRole="button"
                          accessibilityLabel={t("transfer.cancel")}
                          onPress={() => onCancel(item.id)}
                          hitSlop={6}
                        >
                          <Icon name="X" size={14} color={c.foregroundMuted} />
                        </Pressable>
                      ) : null}
                    </View>
                    <Text style={tx.monoMuted}>
                      {formatByteSize(item.bytesTransferred)} / {formatByteSize(item.totalBytes)} ·{" "}
                      {t(phaseLabelKey(item.phase))}
                    </Text>
                    {errorDisplay ? (
                      <Text style={{ color: c.statusDanger, fontSize: 11 }}>{errorDisplay}</Text>
                    ) : null}
                    {item.conflict ? (
                      <View style={{ gap: 6, marginTop: 4 }}>
                        <Text style={tx.muted}>
                          {t("transfer.conflictBody", {
                            name: item.conflict.fileName,
                            path: item.conflict.destDisplayPath,
                          })}
                        </Text>
                        <View style={{ flexDirection: "row", gap: 6, flexWrap: "wrap" }}>
                          <Button
                            theme={theme}
                            label={t("transfer.skip")}
                            compact
                            onPress={() => item.conflict?.resolve("skip")}
                          />
                          {item.conflict.canKeepBoth ? (
                            <Button
                              theme={theme}
                              label={t("transfer.keepBoth")}
                              compact
                              variant="primary"
                              onPress={() => item.conflict?.resolve("keepBoth")}
                            />
                          ) : null}
                          {item.conflict.canReplace ? (
                            <Button
                              theme={theme}
                              label={t("transfer.replace")}
                              compact
                              variant="danger"
                              onPress={() => item.conflict?.resolve("replace")}
                            />
                          ) : null}
                        </View>
                      </View>
                    ) : null}
                  </View>
                );
              })}
            </View>
          </ScrollView>
        </View>
      </Modal.Content>
    </Modal>
  );
}
