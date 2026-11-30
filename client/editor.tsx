import type { PluginWorkspacePanelProps } from "@getpaseo/plugin/client";
import { useRpc, useTabState, useTranslation } from "@getpaseo/plugin/client";
import { FlatList, Icon, Loading, Markdown } from "@getpaseo/plugin/client/ui";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { type LayoutChangeEvent, Pressable, Text, View } from "react-native";
import { dirList, dirResolvePath, entryReadText, sessionOpen } from "../shared/contracts";
import { dirnameForFlavor, formatNativeFileMarkdownLink } from "../shared/frames";
import {
  CompareTabStateSchema,
  DEFAULT_COMPARE_TAB_STATE,
  type FileEntry,
  type PlatformFlavor,
} from "../shared/schemas";
import { messages } from "./messages";
import { Badge, Banner, Button, useText } from "./ui";
import {
  attachElementTitle,
  findDesktopHostBridgeById,
  resolveDiffPalette,
  resolveEntryVisual,
  triggerNativeFileAnchorClick,
} from "./web";

export interface DiffLine {
  kind: "context" | "add" | "del";
  leftNum: number | null;
  rightNum: number | null;
  text: string;
}

export interface InlineChangeSpan {
  prefixLen: number;
  leftChangeEnd: number;
  rightChangeEnd: number;
}

export type AlignedDiffRow =
  | {
      kind: "context";
      key: string;
      leftNum: number;
      rightNum: number;
      text: string;
    }
  | {
      kind: "change";
      key: string;
      hunkIndex: number;
      isHunkStart: boolean;
      left: DiffLine | null;
      right: DiffLine | null;
      inlineSpan: InlineChangeSpan | null;
    }
  | {
      kind: "collapsed";
      key: string;
      blockId: number;
      hiddenCount: number;
      firstLeftNum: number;
      lastLeftNum: number;
      firstRightNum: number;
      lastRightNum: number;
    };

export interface WorkspaceCompareSide {
  hostId: string;
  workspaceId: string;
  sessionId?: string | null;
  entryId?: string | null;
  path: string;
  name: string;
  flavor?: PlatformFlavor;
}

export interface WorkspaceCompareRequest {
  left: WorkspaceCompareSide;
  right: WorkspaceCompareSide;
  requestedAtMs: number;
}

export interface SharedCompareSource {
  hostId: string;
  workspaceId: string;
  sessionId: string;
  entry: FileEntry;
  flavor: PlatformFlavor;
}

// Module-level cross-panel compare source & workspace compare target stores
let sharedCompareSource: SharedCompareSource | null = null;
const compareSourceListeners = new Set<() => void>();
const workspaceCompareRequests = new Map<string, WorkspaceCompareRequest>();
const workspaceCompareListeners = new Set<(workspaceId: string) => void>();

export function getSharedCompareSource(): SharedCompareSource | null {
  return sharedCompareSource;
}

export function setSharedCompareSource(next: SharedCompareSource | null): void {
  sharedCompareSource = next;
  for (const listener of [...compareSourceListeners]) {
    try {
      listener();
    } catch {
      // Ignore individual subscriber errors
    }
  }
}

export function useSharedCompareSource(): SharedCompareSource | null {
  const [source, setSource] = useState<SharedCompareSource | null>(() => sharedCompareSource);
  useEffect(() => {
    setSource(sharedCompareSource);
    const onChange = () => setSource(sharedCompareSource);
    compareSourceListeners.add(onChange);
    return () => {
      compareSourceListeners.delete(onChange);
    };
  }, []);
  return source;
}

export function setWorkspaceCompareRequest(
  workspaceId: string,
  pair: { left: WorkspaceCompareSide; right: WorkspaceCompareSide },
): void {
  workspaceCompareRequests.set(workspaceId, {
    left: pair.left,
    right: pair.right,
    requestedAtMs: Date.now(),
  });
  for (const listener of [...workspaceCompareListeners]) {
    try {
      listener(workspaceId);
    } catch {
      // Ignore individual subscriber errors
    }
  }
}

export function getWorkspaceCompareRequest(workspaceId: string): WorkspaceCompareRequest | null {
  return workspaceCompareRequests.get(workspaceId) ?? null;
}

function useWorkspaceCompareRequest(workspaceId: string): WorkspaceCompareRequest | null {
  const [req, setReq] = useState<WorkspaceCompareRequest | null>(
    () => workspaceCompareRequests.get(workspaceId) ?? null,
  );
  useEffect(() => {
    setReq(workspaceCompareRequests.get(workspaceId) ?? null);
    const onChange = (changedWs: string) => {
      if (changedWs === workspaceId) {
        setReq(workspaceCompareRequests.get(workspaceId) ?? null);
      }
    };
    workspaceCompareListeners.add(onChange);
    return () => {
      workspaceCompareListeners.delete(onChange);
    };
  }, [workspaceId]);
  return req;
}

/**
 * Computes a bounded line-by-line unified diff (pure LCS for files up to 2000 lines,
 * falling back to fast line comparison on very large files).
 */
export function computeLineDiff(leftText: string, rightText: string): DiffLine[] {
  const a = leftText.split(/\r?\n/);
  const b = rightText.split(/\r?\n/);
  const m = a.length;
  const n = b.length;

  // Bounded DP for responsive rendering inside Paseo workspace tabs
  if (m * n > 2_000_000) {
    const out: DiffLine[] = [];
    const max = Math.max(m, n);
    for (let i = 0; i < max; i += 1) {
      if (i < m && i < n && a[i] === b[i]) {
        out.push({ kind: "context", leftNum: i + 1, rightNum: i + 1, text: a[i] });
      } else {
        if (i < m) out.push({ kind: "del", leftNum: i + 1, rightNum: null, text: a[i] });
        if (i < n) out.push({ kind: "add", leftNum: null, rightNum: i + 1, text: b[i] });
      }
    }
    return out;
  }

  const dp = new Uint32Array((m + 1) * (n + 1));
  const width = n + 1;
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) {
        dp[i * width + j] = dp[(i + 1) * width + (j + 1)] + 1;
      } else {
        const down = dp[(i + 1) * width + j];
        const right = dp[i * width + (j + 1)];
        dp[i * width + j] = down >= right ? down : right;
      }
    }
  }

  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      out.push({ kind: "context", leftNum: i + 1, rightNum: j + 1, text: a[i] });
      i += 1;
      j += 1;
    } else if (dp[(i + 1) * width + j] >= dp[i * width + (j + 1)]) {
      out.push({ kind: "del", leftNum: i + 1, rightNum: null, text: a[i] });
      i += 1;
    } else {
      out.push({ kind: "add", leftNum: null, rightNum: j + 1, text: b[j] });
      j += 1;
    }
  }
  while (i < m) {
    out.push({ kind: "del", leftNum: i + 1, rightNum: null, text: a[i] });
    i += 1;
  }
  while (j < n) {
    out.push({ kind: "add", leftNum: null, rightNum: j + 1, text: b[j] });
    j += 1;
  }
  return out;
}

/**
 * Computes the minimal changed character span between a paired deleted line and added line
 * so Side-by-Side and Unified views highlight the exact modified characters cleanly.
 */
export function computeInlineChangeSpan(leftText: string, rightText: string): InlineChangeSpan | null {
  if (leftText === rightText) return null;
  if (leftText.length > 4000 || rightText.length > 4000) return null;
  const minLen = Math.min(leftText.length, rightText.length);
  let prefixLen = 0;
  while (prefixLen < minLen && leftText.charCodeAt(prefixLen) === rightText.charCodeAt(prefixLen)) {
    prefixLen += 1;
  }
  let suffixLen = 0;
  while (
    suffixLen < minLen - prefixLen &&
    leftText.charCodeAt(leftText.length - 1 - suffixLen) === rightText.charCodeAt(rightText.length - 1 - suffixLen)
  ) {
    suffixLen += 1;
  }
  const leftChangeEnd = leftText.length - suffixLen;
  const rightChangeEnd = rightText.length - suffixLen;
  if (prefixLen === 0 && suffixLen === 0) {
    return null;
  }
  return { prefixLen, leftChangeEnd, rightChangeEnd };
}

/**
 * Aligns unified `DiffLine[]` into side-by-side paired rows with numbered hunks, inline character
 * diff spans, and collapsible unchanged context blocks (just like VS Code & GitHub PR diffs).
 */
export function buildAlignedDiffRows(
  lines: readonly DiffLine[],
  options: {
    collapseUnchanged?: boolean;
    contextLines?: number;
    expandedBlocks?: ReadonlySet<number>;
  } = {},
): { rows: AlignedDiffRow[]; hunkCount: number; added: number; removed: number } {
  const collapseUnchanged = options.collapseUnchanged ?? true;
  const contextLines = Math.max(0, options.contextLines ?? 3);
  const expandedBlocks = options.expandedBlocks;

  const rawRows: AlignedDiffRow[] = [];
  let hunkCount = 0;
  let added = 0;
  let removed = 0;
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    if (line.kind === "context") {
      rawRows.push({
        kind: "context",
        key: `ctx-${line.leftNum ?? 0}-${line.rightNum ?? 0}-${i}`,
        leftNum: line.leftNum ?? 0,
        rightNum: line.rightNum ?? 0,
        text: line.text,
      });
      i += 1;
      continue;
    }

    const dels: DiffLine[] = [];
    const adds: DiffLine[] = [];
    while (i < lines.length && lines[i].kind !== "context") {
      if (lines[i].kind === "del") {
        dels.push(lines[i]);
        removed += 1;
      } else {
        adds.push(lines[i]);
        added += 1;
      }
      i += 1;
    }

    const hunkIdx = hunkCount;
    hunkCount += 1;
    const pairLen = Math.max(dels.length, adds.length);
    for (let k = 0; k < pairLen; k += 1) {
      const left = k < dels.length ? dels[k] : null;
      const right = k < adds.length ? adds[k] : null;
      const inlineSpan = left && right ? computeInlineChangeSpan(left.text, right.text) : null;
      rawRows.push({
        kind: "change",
        key: `chg-${hunkIdx}-${k}-${left?.leftNum ?? "n"}-${right?.rightNum ?? "n"}`,
        hunkIndex: hunkIdx,
        isHunkStart: k === 0,
        left,
        right,
        inlineSpan,
      });
    }
  }

  if (!collapseUnchanged || hunkCount === 0) {
    return { rows: rawRows, hunkCount, added, removed };
  }

  const out: AlignedDiffRow[] = [];
  let blockId = 0;
  let idx = 0;
  while (idx < rawRows.length) {
    if (rawRows[idx].kind !== "context") {
      out.push(rawRows[idx]);
      idx += 1;
      continue;
    }
    const runStart = idx;
    while (idx < rawRows.length && rawRows[idx].kind === "context") {
      idx += 1;
    }
    const runEnd = idx;
    const isLeading = runStart === 0;
    const isTrailing = runEnd === rawRows.length;
    const keepHead = isLeading ? 0 : contextLines;
    const keepTail = isTrailing ? 0 : contextLines;
    const hideStart = runStart + keepHead;
    const hideEnd = runEnd - keepTail;
    const hiddenCount = hideEnd - hideStart;

    if (hiddenCount >= 4 && !expandedBlocks?.has(blockId)) {
      for (let k = runStart; k < hideStart; k += 1) {
        out.push(rawRows[k]);
      }
      const first = rawRows[hideStart] as Extract<AlignedDiffRow, { kind: "context" }>;
      const last = rawRows[hideEnd - 1] as Extract<AlignedDiffRow, { kind: "context" }>;
      out.push({
        kind: "collapsed",
        key: `col-${blockId}-${first.leftNum}-${last.leftNum}`,
        blockId,
        hiddenCount,
        firstLeftNum: first.leftNum,
        lastLeftNum: last.leftNum,
        firstRightNum: first.rightNum,
        lastRightNum: last.rightNum,
      });
      for (let k = hideEnd; k < runEnd; k += 1) {
        out.push(rawRows[k]);
      }
    } else {
      for (let k = runStart; k < runEnd; k += 1) {
        out.push(rawRows[k]);
      }
    }
    blockId += 1;
  }

  return { rows: out, hunkCount, added, removed };
}

function basenameFromPath(fullPath: string): string {
  const clean = fullPath.replaceAll("\\", "/").replace(/\/+$/, "");
  const idx = clean.lastIndexOf("/");
  return idx >= 0 ? clean.slice(idx + 1) : clean;
}

function renderCodeWithInlineSpan(
  text: string,
  span: InlineChangeSpan | null,
  side: "left" | "right",
  highlightBg: string,
  baseStyle: object,
) {
  if (!span) {
    return (
      <Text selectable style={baseStyle}>
        {text || " "}
      </Text>
    );
  }
  const changeEnd = side === "left" ? span.leftChangeEnd : span.rightChangeEnd;
  if (changeEnd <= span.prefixLen) {
    return (
      <Text selectable style={baseStyle}>
        {text || " "}
      </Text>
    );
  }
  const pre = text.slice(0, span.prefixLen);
  const mid = text.slice(span.prefixLen, changeEnd);
  const post = text.slice(changeEnd);
  return (
    <Text selectable style={baseStyle}>
      {pre}
      <Text style={{ backgroundColor: highlightBg, borderRadius: 2 }}>{mid}</Text>
      {post}
    </Text>
  );
}

/**
 * Full-width, full-height Paseo Workspace Tab (`locations: ["workspace"]`) for comparing two files
 * side-by-side or unified, with inline character diff highlighting, collapsible unchanged regions,
 * hunk navigation, swap sides, and 1-click native tab opening.
 */
export function FolderComparePanel({ theme, host, workspaceId, tab }: PluginWorkspacePanelProps) {
  const { t } = useTranslation(messages);
  const tx = useText(theme);
  const c = theme.colors;
  const liveRequest = useWorkspaceCompareRequest(workspaceId);
  const [tabState, setTabState] = useTabState(tab, CompareTabStateSchema, DEFAULT_COMPARE_TAB_STATE);

  const callSessionOpen = useRpc(sessionOpen);
  const callDirResolvePath = useRpc(dirResolvePath);
  const callDirList = useRpc(dirList);
  const callEntryReadText = useRpc(entryReadText);

  const [paneWidth, setPaneWidth] = useState(960);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [diffLines, setDiffLines] = useState<DiffLine[]>([]);
  const [truncatedNotice, setTruncatedNotice] = useState(false);
  const [expandedBlocks, setExpandedBlocks] = useState<Set<number>>(() => new Set());
  const [activeHunkIndex, setActiveHunkIndex] = useState(0);
  const [reloadNonce, setReloadNonce] = useState(0);

  // Hidden Paseo native link trigger so clicking either compared filename opens it directly in Paseo's native tab
  const [nativeOpenReq, setNativeOpenReq] = useState<{ seq: number; markdown: string } | null>(null);
  const nativeOpenSeqRef = useRef(0);
  const nativeOpenHostRef = useRef<unknown>(null);

  // Refs for virtualized FlatList hunk jump scrolling and tooltips
  const diffListRef = useRef<{
    scrollToIndex?: (params: { index: number; animated?: boolean; viewPosition?: number }) => void;
    scrollToOffset?: (params: { offset: number; animated?: boolean }) => void;
  } | null>(null);
  const scrollRetryTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const leftPathRef = useRef<unknown>(null);
  const rightPathRef = useRef<unknown>(null);

  useEffect(() => {
    return () => {
      if (scrollRetryTimerRef.current !== null) {
        clearTimeout(scrollRetryTimerRef.current);
        scrollRetryTimerRef.current = null;
      }
    };
  }, []);

  const [manualViewMode, setManualViewMode] = useState<"split" | "unified" | null>(
    () => tabState.viewMode ?? null,
  );
  const [collapseUnchanged, setCollapseUnchanged] = useState<boolean>(
    () => tabState.collapseUnchanged ?? true,
  );

  const effectiveViewMode: "split" | "unified" = manualViewMode ?? (paneWidth >= 680 ? "split" : "unified");

  // Active compared pair: live request from Explorer takes priority, falling back to persisted tabState
  const activePair = useMemo<{ left: WorkspaceCompareSide; right: WorkspaceCompareSide } | null>(() => {
    if (liveRequest) {
      return { left: liveRequest.left, right: liveRequest.right };
    }
    if (tabState.leftPath && tabState.rightPath) {
      return {
        left: {
          hostId: tabState.leftHostId ?? host.id,
          workspaceId: tabState.leftWorkspaceId ?? workspaceId,
          path: tabState.leftPath,
          name: tabState.leftName ?? basenameFromPath(tabState.leftPath),
        },
        right: {
          hostId: tabState.rightHostId ?? host.id,
          workspaceId: tabState.rightWorkspaceId ?? workspaceId,
          path: tabState.rightPath,
          name: tabState.rightName ?? basenameFromPath(tabState.rightPath),
        },
      };
    }
    return null;
  }, [
    host.id,
    liveRequest,
    tabState.leftHostId,
    tabState.leftName,
    tabState.leftPath,
    tabState.leftWorkspaceId,
    tabState.rightHostId,
    tabState.rightName,
    tabState.rightPath,
    tabState.rightWorkspaceId,
    workspaceId,
  ]);

  // Persist active pair & view choices into Paseo tab state
  useEffect(() => {
    if (!liveRequest) return;
    setTabState({
      version: 1,
      leftHostId: liveRequest.left.hostId,
      leftWorkspaceId: liveRequest.left.workspaceId,
      leftPath: liveRequest.left.path,
      leftName: liveRequest.left.name,
      rightHostId: liveRequest.right.hostId,
      rightWorkspaceId: liveRequest.right.workspaceId,
      rightPath: liveRequest.right.path,
      rightName: liveRequest.right.name,
      viewMode: manualViewMode ?? undefined,
      collapseUnchanged,
    });
  }, [collapseUnchanged, liveRequest, manualViewMode, setTabState]);

  useEffect(() => {
    if (!nativeOpenReq) return;
    if (triggerNativeFileAnchorClick(nativeOpenHostRef.current)) return;
    const t1 = setTimeout(() => triggerNativeFileAnchorClick(nativeOpenHostRef.current), 16);
    const t2 = setTimeout(() => triggerNativeFileAnchorClick(nativeOpenHostRef.current), 64);
    return () => {
      clearTimeout(t1);
      clearTimeout(t2);
    };
  }, [nativeOpenReq]);

  useEffect(() => {
    if (activePair) {
      attachElementTitle(leftPathRef.current, activePair.left.path);
      attachElementTitle(rightPathRef.current, activePair.right.path);
    }
  }, [activePair]);

  const readSideContent = useCallback(
    async (side: WorkspaceCompareSide): Promise<{ content: string; truncated: boolean }> => {
      const MAX_BYTES = 1024 * 1024;
      const flavor: PlatformFlavor =
        side.flavor ?? (/^[a-zA-Z]:[\\/]/.test(side.path) || side.path.startsWith("\\\\") ? "win32" : "posix");

      // Same host: use active panel's RPC bindings directly (with automatic session/cap recovery!)
      if (side.hostId === host.id) {
        if (side.sessionId && side.entryId) {
          try {
            const res = await callEntryReadText({
              session: side.sessionId,
              entry: side.entryId,
              maxBytes: MAX_BYTES,
            });
            return { content: res.content, truncated: res.truncated };
          } catch {
            // Fall through to path-based session recovery below
          }
        }
        const opened = await callSessionOpen({ workspaceId: side.workspaceId || workspaceId, protocol: 1 });
        const parentPath = dirnameForFlavor(side.path, flavor);
        const resolved = await callDirResolvePath({ session: opened.session, path: parentPath });
        if (resolved.status !== "ok" || !resolved.directory) {
          throw new Error(resolved.reason ?? t("conflict.boundary_denied"));
        }
        const fileName = basenameFromPath(side.path);
        const listed = await callDirList({
          session: opened.session,
          dir: resolved.directory.dir,
          exactName: fileName,
          limit: 50,
          hidden: true,
          sort: "name",
          direction: "asc",
        });
        const hit = listed.items.find((it) => it.name === fileName);
        if (!hit) {
          throw new Error(t("conflict.not_found"));
        }
        const res = await callEntryReadText({
          session: opened.session,
          entry: hit.id,
          maxBytes: MAX_BYTES,
        });
        return { content: res.content, truncated: res.truncated };
      }

      // Cross-host compare via live in-window desktop host bridge
      const bridge = findDesktopHostBridgeById(side.hostId);
      const rpc = bridge?.workspaceRpc;
      if (!rpc || !rpc.entryReadText) {
        throw new Error(t("common.crossHostPasteUnsupported"));
      }
      if (side.sessionId && side.entryId) {
        try {
          const res = await rpc.entryReadText(side.sessionId, side.entryId, MAX_BYTES);
          return { content: res.content, truncated: res.truncated };
        } catch {
          // Fall through to path recovery on remote host
        }
      }
      const opened = await rpc.sessionOpen(side.workspaceId);
      const parentPath = dirnameForFlavor(side.path, flavor);
      const resolved = await rpc.dirResolvePath(opened.session, parentPath);
      if (resolved.status !== "ok" || !resolved.directory) {
        throw new Error(t("conflict.boundary_denied"));
      }
      const fileName = basenameFromPath(side.path);
      const listed = await rpc.dirList(opened.session, resolved.directory.dir, undefined, fileName);
      const hit = listed.items.find((it) => it.name === fileName);
      if (!hit) {
        throw new Error(t("conflict.not_found"));
      }
      const res = await rpc.entryReadText(opened.session, hit.id, MAX_BYTES);
      return { content: res.content, truncated: res.truncated };
    },
    [callDirList, callDirResolvePath, callEntryReadText, callSessionOpen, host.id, t, workspaceId],
  );

  useEffect(() => {
    if (!activePair) {
      setDiffLines([]);
      setErrorMsg(null);
      setTruncatedNotice(false);
      return;
    }
    let active = true;
    setLoading(true);
    setErrorMsg(null);
    setExpandedBlocks(new Set());
    setActiveHunkIndex(0);

    void Promise.all([readSideContent(activePair.left), readSideContent(activePair.right)])
      .then(([leftRes, rightRes]) => {
        if (!active) return;
        setTruncatedNotice(leftRes.truncated || rightRes.truncated);
        setDiffLines(computeLineDiff(leftRes.content, rightRes.content));
      })
      .catch((error) => {
        if (active) setErrorMsg(error instanceof Error ? error.message : String(error));
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [activePair, readSideContent, reloadNonce]);

  const diffPalette = useMemo(() => resolveDiffPalette(c.surface0), [c.surface0]);

  const aligned = useMemo(
    () =>
      buildAlignedDiffRows(diffLines, {
        collapseUnchanged,
        contextLines: 3,
        expandedBlocks,
      }),
    [collapseUnchanged, diffLines, expandedBlocks],
  );

  const hunkRowIndices = useMemo(() => {
    const out: number[] = [];
    for (let i = 0; i < aligned.rows.length; i += 1) {
      const row = aligned.rows[i];
      if (row.kind === "change" && row.isHunkStart) {
        out.push(i);
      }
    }
    return out;
  }, [aligned.rows]);

  const leftVisual = useMemo(
    () =>
      activePair
        ? resolveEntryVisual({ name: activePair.left.name, kind: "file" }, false, c.surface0)
        : null,
    [activePair, c.surface0],
  );
  const rightVisual = useMemo(
    () =>
      activePair
        ? resolveEntryVisual({ name: activePair.right.name, kind: "file" }, false, c.surface0)
        : null,
    [activePair, c.surface0],
  );

  const openSideInNativeTab = (side: WorkspaceCompareSide) => {
    // Only open files belonging to the current host in Paseo's native workspace tab;
    // remote cross-host paths would otherwise resolve against the local host's filesystem!
    if (side.hostId !== host.id) return;
    const flavor: PlatformFlavor =
      side.flavor ?? (/^[a-zA-Z]:[\\/]/.test(side.path) || side.path.startsWith("\\\\") ? "win32" : "posix");
    setNativeOpenReq({
      seq: ++nativeOpenSeqRef.current,
      markdown: formatNativeFileMarkdownLink(side.path, flavor),
    });
  };

  const handleSwapSides = () => {
    if (!activePair) return;
    setWorkspaceCompareRequest(workspaceId, {
      left: activePair.right,
      right: activePair.left,
    });
  };

  const handleJumpHunk = (delta: -1 | 1) => {
    if (hunkRowIndices.length <= 0) return;
    const nextIdx = (activeHunkIndex + delta + hunkRowIndices.length) % hunkRowIndices.length;
    setActiveHunkIndex(nextIdx);
    const targetRowIdx = hunkRowIndices[nextIdx];
    if (typeof targetRowIdx === "number") {
      try {
        diffListRef.current?.scrollToIndex?.({ index: targetRowIdx, animated: true, viewPosition: 0.2 });
      } catch {
        // Ignore if list is unmeasured
      }
    }
  };

  const handleScrollToIndexFailed = useCallback(
    (info: { index: number; averageItemLength: number }) => {
      const approxOffset = Math.max(0, info.averageItemLength * info.index);
      diffListRef.current?.scrollToOffset?.({ offset: approxOffset, animated: false });
      if (scrollRetryTimerRef.current !== null) {
        clearTimeout(scrollRetryTimerRef.current);
      }
      scrollRetryTimerRef.current = setTimeout(() => {
        scrollRetryTimerRef.current = null;
        try {
          diffListRef.current?.scrollToIndex?.({ index: info.index, animated: true, viewPosition: 0.2 });
        } catch {
          // Best-effort retry
        }
      }, 50);
    },
    [],
  );

  const renderDiffRow = useCallback(
    ({ item: row }: { item: AlignedDiffRow }) => {
      if (row.kind === "collapsed") {
        return (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={t("editor.hiddenLines", { count: row.hiddenCount })}
            onPress={() => {
              setExpandedBlocks((prev) => {
                const next = new Set(prev);
                next.add(row.blockId);
                return next;
              });
            }}
            style={({ pressed }) => ({
              flexDirection: "row",
              alignItems: "center",
              justifyContent: "center",
              gap: 8,
              paddingVertical: 5,
              paddingHorizontal: 12,
              backgroundColor: pressed ? c.surface2 : diffPalette.hunkBarBg,
              borderTopWidth: 1,
              borderBottomWidth: 1,
              borderColor: c.border,
            })}
          >
            <Icon name="UnfoldVertical" size={12} color={c.accent} />
            <Text style={[tx.monoMuted, { color: c.accent }]}>
              {t("editor.hiddenLines", { count: row.hiddenCount })}
            </Text>
          </Pressable>
        );
      }

      if (effectiveViewMode === "split") {
        if (row.kind === "context") {
          return (
            <View
              style={{
                flexDirection: "row",
                alignItems: "stretch",
                minHeight: 20,
              }}
            >
              {/* Left half */}
              <View
                style={{
                  flex: 1,
                  minWidth: 0,
                  flexDirection: "row",
                  borderRightWidth: 1,
                  borderRightColor: c.border,
                }}
              >
                <Text
                  style={[
                    tx.monoMuted,
                    {
                      width: 44,
                      textAlign: "right",
                      paddingRight: 8,
                      paddingVertical: 1,
                      opacity: 0.65,
                    },
                  ]}
                >
                  {row.leftNum}
                </Text>
                <Text selectable style={[tx.mono, { flex: 1, paddingHorizontal: 8, paddingVertical: 1, lineHeight: 18 }]}>
                  {row.text || " "}
                </Text>
              </View>
              {/* Right half */}
              <View style={{ flex: 1, minWidth: 0, flexDirection: "row" }}>
                <Text
                  style={[
                    tx.monoMuted,
                    {
                      width: 44,
                      textAlign: "right",
                      paddingRight: 8,
                      paddingVertical: 1,
                      opacity: 0.65,
                    },
                  ]}
                >
                  {row.rightNum}
                </Text>
                <Text selectable style={[tx.mono, { flex: 1, paddingHorizontal: 8, paddingVertical: 1, lineHeight: 18 }]}>
                  {row.text || " "}
                </Text>
              </View>
            </View>
          );
        }

        // Side-by-side paired change row
        const isFocusedHunk = row.hunkIndex === activeHunkIndex && row.isHunkStart;
        return (
          <View
            style={{
              flexDirection: "row",
              alignItems: "stretch",
              minHeight: 20,
              borderTopWidth: isFocusedHunk ? 1 : 0,
              borderTopColor: isFocusedHunk ? c.accent : "transparent",
            }}
          >
            {/* Left (Removed) Column */}
            <View
              style={{
                flex: 1,
                minWidth: 0,
                flexDirection: "row",
                borderRightWidth: 1,
                borderRightColor: c.border,
                backgroundColor: row.left ? diffPalette.delRowBg : diffPalette.emptySideBg,
              }}
            >
              <View
                style={{
                  width: 44,
                  paddingRight: 6,
                  paddingVertical: 1,
                  alignItems: "flex-end",
                  backgroundColor: row.left ? diffPalette.delGutterBg : "transparent",
                }}
              >
                <Text style={[tx.monoMuted, { color: row.left ? c.statusDanger : c.foregroundMuted }]}>
                  {row.left?.leftNum ?? ""}
                </Text>
              </View>
              <Text
                style={[
                  tx.mono,
                  {
                    width: 16,
                    textAlign: "center",
                    paddingVertical: 1,
                    color: c.statusDanger,
                    fontWeight: "700",
                  },
                ]}
              >
                {row.left ? "−" : ""}
              </Text>
              <View style={{ flex: 1, minWidth: 0, paddingRight: 8, paddingVertical: 1 }}>
                {row.left
                  ? renderCodeWithInlineSpan(
                      row.left.text,
                      row.inlineSpan,
                      "left",
                      diffPalette.delWordBg,
                      [tx.mono, { lineHeight: 18 }],
                    )
                  : null}
              </View>
            </View>

            {/* Right (Added) Column */}
            <View
              style={{
                flex: 1,
                minWidth: 0,
                flexDirection: "row",
                backgroundColor: row.right ? diffPalette.addRowBg : diffPalette.emptySideBg,
              }}
            >
              <View
                style={{
                  width: 44,
                  paddingRight: 6,
                  paddingVertical: 1,
                  alignItems: "flex-end",
                  backgroundColor: row.right ? diffPalette.addGutterBg : "transparent",
                }}
              >
                <Text style={[tx.monoMuted, { color: row.right ? c.statusSuccess : c.foregroundMuted }]}>
                  {row.right?.rightNum ?? ""}
                </Text>
              </View>
              <Text
                style={[
                  tx.mono,
                  {
                    width: 16,
                    textAlign: "center",
                    paddingVertical: 1,
                    color: c.statusSuccess,
                    fontWeight: "700",
                  },
                ]}
              >
                {row.right ? "+" : ""}
              </Text>
              <View style={{ flex: 1, minWidth: 0, paddingRight: 8, paddingVertical: 1 }}>
                {row.right
                  ? renderCodeWithInlineSpan(
                      row.right.text,
                      row.inlineSpan,
                      "right",
                      diffPalette.addWordBg,
                      [tx.mono, { lineHeight: 18 }],
                    )
                  : null}
              </View>
            </View>
          </View>
        );
      }

      // Unified mode
      if (row.kind === "context") {
        return (
          <View style={{ flexDirection: "row", alignItems: "flex-start", paddingHorizontal: 8, paddingVertical: 1 }}>
            <Text style={[tx.monoMuted, { width: 40, textAlign: "right", paddingRight: 6, opacity: 0.65 }]}>
              {row.leftNum}
            </Text>
            <Text style={[tx.monoMuted, { width: 40, textAlign: "right", paddingRight: 8, opacity: 0.65 }]}>
              {row.rightNum}
            </Text>
            <Text style={[tx.monoMuted, { width: 14 }]}> </Text>
            <Text selectable style={[tx.mono, { flex: 1, lineHeight: 18 }]}>
              {row.text || " "}
            </Text>
          </View>
        );
      }

      const isFocusedUnified = row.hunkIndex === activeHunkIndex && row.isHunkStart;
      return (
        <View
          style={{
            borderTopWidth: isFocusedUnified ? 1 : 0,
            borderTopColor: isFocusedUnified ? c.accent : "transparent",
          }}
        >
          {row.left ? (
            <View
              style={{
                flexDirection: "row",
                alignItems: "flex-start",
                paddingHorizontal: 8,
                paddingVertical: 1,
                backgroundColor: diffPalette.delRowBg,
                borderLeftWidth: 2,
                borderLeftColor: c.statusDanger,
              }}
            >
              <Text style={[tx.monoMuted, { width: 40, textAlign: "right", paddingRight: 6, color: c.statusDanger }]}>
                {row.left.leftNum ?? ""}
              </Text>
              <Text style={[tx.monoMuted, { width: 40, textAlign: "right", paddingRight: 8 }]} />
              <Text style={[tx.mono, { width: 14, color: c.statusDanger, fontWeight: "700" }]}>−</Text>
              <View style={{ flex: 1, minWidth: 0 }}>
                {renderCodeWithInlineSpan(
                  row.left.text,
                  row.inlineSpan,
                  "left",
                  diffPalette.delWordBg,
                  [tx.mono, { lineHeight: 18 }],
                )}
              </View>
            </View>
          ) : null}
          {row.right ? (
            <View
              style={{
                flexDirection: "row",
                alignItems: "flex-start",
                paddingHorizontal: 8,
                paddingVertical: 1,
                backgroundColor: diffPalette.addRowBg,
                borderLeftWidth: 2,
                borderLeftColor: c.statusSuccess,
              }}
            >
              <Text style={[tx.monoMuted, { width: 40, textAlign: "right", paddingRight: 6 }]} />
              <Text style={[tx.monoMuted, { width: 40, textAlign: "right", paddingRight: 8, color: c.statusSuccess }]}>
                {row.right.rightNum ?? ""}
              </Text>
              <Text style={[tx.mono, { width: 14, color: c.statusSuccess, fontWeight: "700" }]}>+</Text>
              <View style={{ flex: 1, minWidth: 0 }}>
                {renderCodeWithInlineSpan(
                  row.right.text,
                  row.inlineSpan,
                  "right",
                  diffPalette.addWordBg,
                  [tx.mono, { lineHeight: 18 }],
                )}
              </View>
            </View>
          ) : null}
        </View>
      );
    },
    [activeHunkIndex, c.accent, c.border, c.foregroundMuted, c.statusDanger, c.statusSuccess, c.surface2, diffPalette, effectiveViewMode, t, tx.mono, tx.monoMuted],
  );

  const onLayout = (e: LayoutChangeEvent) => {
    const w = Math.round(e.nativeEvent.layout.width);
    if (w > 0 && Math.abs(w - paneWidth) > 8) {
      setPaneWidth(w);
    }
  };

  if (!activePair) {
    return (
      <View
        onLayout={onLayout}
        style={{
          flex: 1,
          backgroundColor: c.surface0,
          alignItems: "center",
          justifyContent: "center",
          padding: 32,
          gap: 10,
        }}
      >
        <Icon name="GitCompare" size={32} color={c.foregroundMuted} />
        <Text style={tx.title}>{t("editor.emptyCompareTitle")}</Text>
        <Text style={[tx.muted, { textAlign: "center", maxWidth: 420 }]}>{t("editor.emptyCompareHint")}</Text>
      </View>
    );
  }

  return (
    <View onLayout={onLayout} style={{ flex: 1, minHeight: 0, backgroundColor: c.surface0 }}>
      {/* Top IDE Compare Header Bar */}
      <View
        style={{
          flexDirection: "row",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          paddingHorizontal: 14,
          paddingVertical: 9,
          borderBottomWidth: 1,
          borderBottomColor: c.border,
          backgroundColor: c.surface1,
          gap: 10,
        }}
      >
        <View style={{ flex: 1, minWidth: 240, gap: 3 }}>
          <View style={{ flexDirection: "row", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <Pressable
              disabled={activePair.left.hostId !== host.id}
              accessibilityRole={activePair.left.hostId === host.id ? "button" : "text"}
              accessibilityLabel={
                activePair.left.hostId === host.id ? t("editor.openLeftNative") : activePair.left.name
              }
              onPress={activePair.left.hostId === host.id ? () => openSideInNativeTab(activePair.left) : undefined}
              style={{
                flexDirection: "row",
                alignItems: "center",
                gap: 5,
                paddingHorizontal: 7,
                paddingVertical: 3,
                borderRadius: 5,
                backgroundColor: c.surface0,
                borderWidth: 1,
                borderColor: c.border,
              }}
            >
              {leftVisual ? <Icon icon={leftVisual.icon} size={14} color={leftVisual.color} /> : null}
              <Text numberOfLines={1} style={[tx.body, { fontWeight: "600", maxWidth: 220 }]}>
                {activePair.left.name}
              </Text>
            </Pressable>
            <Icon name="ArrowLeftRight" size={13} color={c.foregroundMuted} />
            <Pressable
              disabled={activePair.right.hostId !== host.id}
              accessibilityRole={activePair.right.hostId === host.id ? "button" : "text"}
              accessibilityLabel={
                activePair.right.hostId === host.id ? t("editor.openRightNative") : activePair.right.name
              }
              onPress={activePair.right.hostId === host.id ? () => openSideInNativeTab(activePair.right) : undefined}
              style={{
                flexDirection: "row",
                alignItems: "center",
                gap: 5,
                paddingHorizontal: 7,
                paddingVertical: 3,
                borderRadius: 5,
                backgroundColor: c.surface0,
                borderWidth: 1,
                borderColor: c.border,
              }}
            >
              {rightVisual ? <Icon icon={rightVisual.icon} size={14} color={rightVisual.color} /> : null}
              <Text numberOfLines={1} style={[tx.body, { fontWeight: "600", maxWidth: 220 }]}>
                {activePair.right.name}
              </Text>
            </Pressable>
            <Badge theme={theme} label={`+${aligned.added}`} tone="success" />
            <Badge theme={theme} label={`−${aligned.removed}`} tone="danger" />
            {aligned.hunkCount > 0 ? (
              <Badge theme={theme} label={t("editor.changesCount", { count: aligned.hunkCount })} tone="neutral" />
            ) : null}
          </View>
        </View>

        <View style={{ flexDirection: "row", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
          {aligned.hunkCount > 0 ? (
            <>
              <Button
                theme={theme}
                label={t("editor.prevChange")}
                icon="ChevronUp"
                iconOnly
                compact
                variant="secondary"
                onPress={() => handleJumpHunk(-1)}
              />
              <Button
                theme={theme}
                label={t("editor.nextChange")}
                icon="ChevronDown"
                iconOnly
                compact
                variant="secondary"
                onPress={() => handleJumpHunk(1)}
              />
            </>
          ) : null}
          <Button
            theme={theme}
            label={effectiveViewMode === "split" ? t("editor.splitView") : t("editor.unifiedView")}
            icon={effectiveViewMode === "split" ? "Columns2" : "Rows2"}
            compact
            variant="secondary"
            onPress={() => {
              const next = effectiveViewMode === "split" ? "unified" : "split";
              setManualViewMode(next);
              setTabState({ ...tabState, version: 1, viewMode: next });
            }}
          />
          <Button
            theme={theme}
            label={collapseUnchanged ? t("editor.expandUnchanged") : t("editor.collapseUnchanged")}
            icon={collapseUnchanged ? "UnfoldVertical" : "FoldVertical"}
            compact
            variant={collapseUnchanged ? "primary" : "secondary"}
            onPress={() => {
              const next = !collapseUnchanged;
              setCollapseUnchanged(next);
              setExpandedBlocks(new Set());
              setTabState({ ...tabState, version: 1, collapseUnchanged: next });
            }}
          />
          <Button
            theme={theme}
            label={t("editor.swapSides")}
            icon="ArrowLeftRight"
            iconOnly
            compact
            variant="secondary"
            onPress={handleSwapSides}
          />
          <Button
            theme={theme}
            label={t("nav.refresh")}
            icon="RefreshCw"
            iconOnly
            compact
            variant="secondary"
            onPress={() => setReloadNonce((n) => n + 1)}
          />
        </View>
      </View>

      {/* Split-mode Sticky File Column Headers */}
      {effectiveViewMode === "split" ? (
        <View
          style={{
            flexDirection: "row",
            borderBottomWidth: 1,
            borderBottomColor: c.border,
            backgroundColor: c.surface1,
          }}
        >
          <View
            ref={leftPathRef as never}
            style={{
              flex: 1,
              minWidth: 0,
              flexDirection: "row",
              alignItems: "center",
              gap: 6,
              paddingHorizontal: 12,
              paddingVertical: 5,
              borderRightWidth: 1,
              borderRightColor: c.border,
            }}
          >
            <Text style={[tx.mono, { color: c.statusDanger, fontWeight: "700" }]}>−</Text>
            <Text numberOfLines={1} ellipsizeMode="middle" style={[tx.monoMuted, { flex: 1 }]}>
              {activePair.left.path}
            </Text>
          </View>
          <View
            ref={rightPathRef as never}
            style={{
              flex: 1,
              minWidth: 0,
              flexDirection: "row",
              alignItems: "center",
              gap: 6,
              paddingHorizontal: 12,
              paddingVertical: 5,
            }}
          >
            <Text style={[tx.mono, { color: c.statusSuccess, fontWeight: "700" }]}>+</Text>
            <Text numberOfLines={1} ellipsizeMode="middle" style={[tx.monoMuted, { flex: 1 }]}>
              {activePair.right.path}
            </Text>
          </View>
        </View>
      ) : null}

      {truncatedNotice ? (
        <View style={{ paddingHorizontal: 12, paddingTop: 8 }}>
          <Banner theme={theme} tone="warning" icon="Info" message={t("editor.truncatedReadOnly")} />
        </View>
      ) : null}

      {errorMsg ? (
        <View style={{ padding: 14 }}>
          <Banner theme={theme} tone="danger" icon="AlertTriangle" message={errorMsg} />
        </View>
      ) : loading ? (
        <Loading />
      ) : !truncatedNotice && aligned.added === 0 && aligned.removed === 0 ? (
        <View
          style={{
            flex: 1,
            alignItems: "center",
            justifyContent: "center",
            padding: 32,
            gap: 8,
          }}
        >
          <Icon name="CheckCircle2" size={30} color={c.statusSuccess} />
          <Text style={tx.title}>{t("editor.identicalTitle")}</Text>
          <Text style={[tx.muted, { textAlign: "center" }]}>{t("editor.identicalHint")}</Text>
        </View>
      ) : (
        <FlatList
          ref={diffListRef as never}
          data={aligned.rows}
          keyExtractor={(row: AlignedDiffRow) => row.key}
          renderItem={renderDiffRow}
          extraData={activeHunkIndex}
          initialNumToRender={60}
          maxToRenderPerBatch={60}
          windowSize={11}
          removeClippedSubviews={false}
          onScrollToIndexFailed={handleScrollToIndexFailed}
          style={{ flex: 1 }}
          contentContainerStyle={{ paddingBottom: 24 }}
        />
      )}

      {/* Hidden Paseo native file opener bridge for 1-click opening of Left/Right file in native editor tabs */}
      {nativeOpenReq ? (
        <View
          ref={nativeOpenHostRef as never}
          pointerEvents="none"
          style={{ position: "absolute", width: 0, height: 0, opacity: 0, overflow: "hidden" }}
        >
          <Markdown>{nativeOpenReq.markdown}</Markdown>
        </View>
      ) : null}
    </View>
  );
}
