import type { PluginOpenScreenInput, PluginWorkspacePanelProps } from "@getpaseo/plugin/client";
import { useRpc, useSettings, useTabState, useTranslation, useWorkspace } from "@getpaseo/plugin/client";
import {
  copyText,
  FlatList,
  Icon,
  Loading,
  Markdown,
  Modal,
  ScrollView,
  TextInput,
  useToast,
} from "@getpaseo/plugin/client/ui";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { type LayoutChangeEvent, Pressable, Text, View } from "react-native";
import {
  desktopOpen,
  desktopPairStatus,
  desktopResolve,
  dirList,
  dirParent,
  dirResolvePath,
  entryCopy,
  entryCreate,
  entryMove,
  entryPreview,
  entryRename,
  entryStat,
  jobCancel,
  jobStatus,
  opStatus,
  rootsGrant,
  rootsOpen,
  rootsRevoke,
  searchStart,
  sessionOpen,
  trashPut,
} from "../shared/contracts";
import {
  encodeRelativePathForMarkdown,
  escapeMarkdownLinkLabel,
  formatByteSize,
  formatSshUri,
  isSafeSshHost,
} from "../shared/frames";
import {
  DEFAULT_PANEL_TAB_STATE,
  deviceSettingsDefinition,
  PanelTabStateSchema,
  type DesktopActionKind,
  type DirectoryContext,
  type EntryKind,
  type FileEntry,
  type HostCapabilities,
  type LinkTargetKind,
  type MutationConflict,
  type RootGrant,
  type RootMode,
  type SearchHit,
  type SortDirection,
  type SortField,
} from "../shared/schemas";
import {
  formatConflictForDisplay,
  pollPendingOperationReceipt,
  TrashModal,
  TransferQueueModal,
  useOpenPaseoTerminalAtDir,
  useTransferRpc,
} from "./actions";
import { randomUuidClient } from "./crypto";
import { messages } from "./messages";
import { useTransferQueue } from "./transfers";
import {
  ActionMenuModal,
  Badge,
  Banner,
  Button,
  Divider,
  InputDialog,
  useText,
  type ActionMenuItem,
} from "./ui";
import {
  acquireSaveTargetOnGesture,
  attachDropAndPasteTarget,
  attachRowWebHandlers,
  attachTreeKeyboardHandler,
  createDesktopProof,
  dispatchDesktopHandoff,
  getOrCreateDeviceId,
  hasLocalDesktopReceiver,
  isWebPlatform,
  pickLocalFiles,
  readPairedCredential,
  readStoredJson,
  storePendingHandoffRequest,
  updatePairedEpoch,
  writeStoredJson,
  type DroppedUploadItem,
} from "./web";

interface PanelExtraProps {
  openScreen(input: PluginOpenScreenInput): void;
}

interface ClipboardState {
  mode: "copy" | "cut";
  hostId: string;
  entries: FileEntry[];
}

interface ParentGrantPrompt {
  path: string;
}

interface DropTargetDir {
  id: string;
  displayPath: string;
}

function entryIconName(entry: FileEntry): string {
  if (entry.kind === "directory") return "Folder";
  if (entry.kind === "link") {
    return entry.linkTargetKind === "directory" ? "FolderSymlink" : "Link2";
  }
  const lower = entry.name.toLowerCase();
  if (/\.(ts|tsx|js|jsx|mjs|cjs|py|rs|go|java|c|cpp|h|sh|zsh)$/.test(lower)) return "FileCode2";
  if (/\.(json|yaml|yml|toml|ini|env|xml)$/.test(lower)) return "FileJson";
  if (/\.(md|mdx|txt|rst)$/.test(lower)) return "FileText";
  if (/\.(png|jpg|jpeg|webp|gif|svg|ico)$/.test(lower)) return "FileImage";
  if (/\.(zip|tar|gz|tgz|bz2|xz|7z)$/.test(lower)) return "FileArchive";
  return "File";
}

function formatShortDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function entryKindLabelKey(kind: EntryKind): `entryKind.${EntryKind}` {
  return `entryKind.${kind}`;
}

function linkKindLabelKey(kind: LinkTargetKind): `linkKind.${LinkTargetKind}` {
  return `linkKind.${kind}`;
}

function TreeRow({
  entry,
  selected,
  dropHovered,
  compact,
  showColumns,
  theme,
  menuButtonLabel,
  linkKindLabel,
  onSelect,
  onActivate,
  onOpenMenu,
  onDragHoverChange,
}: {
  entry: FileEntry;
  selected: boolean;
  dropHovered: boolean;
  compact: boolean;
  showColumns: boolean;
  theme: PluginWorkspacePanelProps["theme"];
  menuButtonLabel: string;
  linkKindLabel?: string;
  onSelect(): void;
  onActivate(): void;
  onOpenMenu(): void;
  onDragHoverChange?(hovered: boolean): void;
}) {
  const c = theme.colors;
  const tx = useText(theme);
  const rowRef = useRef<unknown>(null);
  const lastTapRef = useRef<number>(0);

  useEffect(() => {
    return attachRowWebHandlers(rowRef.current, {
      onContextMenu: () => {
        onSelect();
        onOpenMenu();
      },
      onDragHoverChange,
    });
  }, [onDragHoverChange, onOpenMenu, onSelect]);

  const handlePress = () => {
    const now = Date.now();
    const isDouble = now - lastTapRef.current < 320;
    lastTapRef.current = now;
    onSelect();
    if (isDouble || entry.kind === "directory" || (entry.kind === "link" && entry.linkTargetKind === "directory")) {
      if (isDouble || compact) onActivate();
    }
  };

  return (
    <View ref={rowRef as never}>
      <Pressable
        accessibilityRole="button"
        accessibilityLabel={entry.name}
        onPress={handlePress}
        onLongPress={() => {
          onSelect();
          onOpenMenu();
        }}
        style={({ pressed }) => ({
          height: compact ? 40 : 28,
          flexDirection: "row",
          alignItems: "center",
          paddingHorizontal: 8,
          gap: 7,
          borderLeftWidth: 2,
          borderLeftColor: dropHovered || selected ? c.accent : "transparent",
          backgroundColor: dropHovered ? c.surface2 : selected ? c.surface2 : pressed ? c.surface1 : "transparent",
        })}
      >
        <Icon
          name={entryIconName(entry)}
          size={14}
          color={entry.kind === "directory" ? c.accent : entry.hidden ? c.foregroundMuted : c.foreground}
        />
        <Text
          numberOfLines={1}
          style={{
            flex: 1,
            color: entry.hidden ? c.foregroundMuted : c.foreground,
            fontSize: 12,
            fontWeight: entry.kind === "directory" ? "600" : "400",
          }}
        >
          {entry.name}
        </Text>
        {entry.kind === "link" && entry.linkTargetKind ? (
          <Badge
            theme={theme}
            label={linkKindLabel ?? entry.linkTargetKind}
            tone={entry.linkTargetKind === "broken" || entry.linkTargetKind === "loop" ? "danger" : "neutral"}
          />
        ) : null}
        {showColumns ? (
          <>
            <Text style={[tx.monoMuted, { width: 72, textAlign: "right" }]}>
              {entry.kind === "file" ? formatByteSize(entry.size) : "—"}
            </Text>
            <Text style={[tx.monoMuted, { width: 118, textAlign: "right" }]}>
              {formatShortDate(entry.modifiedAt)}
            </Text>
          </>
        ) : null}
        <Pressable
          accessibilityRole="button"
          accessibilityLabel={menuButtonLabel}
          onPress={(e) => {
            e.stopPropagation?.();
            onSelect();
            onOpenMenu();
          }}
          hitSlop={6}
          style={{ padding: 2 }}
        >
          <Icon name="MoreHorizontal" size={13} color={c.foregroundMuted} />
        </Pressable>
      </Pressable>
    </View>
  );
}

export function FilePortPanel({
  theme,
  host,
  layout,
  workspaceId,
  tab,
  openScreen,
}: PluginWorkspacePanelProps & PanelExtraProps) {
  const { t } = useTranslation(messages);
  const toast = useToast();
  const tx = useText(theme);
  const c = theme.colors;
  const workspaceDir = useWorkspace(workspaceId, (w) => w.directory);
  const devicePrefs = useSettings(deviceSettingsDefinition);
  const [tabState, setTabState] = useTabState(tab, PanelTabStateSchema, DEFAULT_PANEL_TAB_STATE);
  const transferRpc = useTransferRpc();
  const { queue, items: transferItems } = useTransferQueue(host.id);
  const openPaseoTerminal = useOpenPaseoTerminalAtDir(host.id, workspaceId);

  // RPC bindings
  const callSessionOpen = useRpc(sessionOpen);
  const callDirList = useRpc(dirList);
  const callDirParent = useRpc(dirParent);
  const callDirResolvePath = useRpc(dirResolvePath);
  const callRootsOpen = useRpc(rootsOpen);
  const callRootsGrant = useRpc(rootsGrant);
  const callRootsRevoke = useRpc(rootsRevoke);
  const callEntryStat = useRpc(entryStat);
  const callEntryPreview = useRpc(entryPreview);
  const callEntryCreate = useRpc(entryCreate);
  const callEntryRename = useRpc(entryRename);
  const callEntryCopy = useRpc(entryCopy);
  const callEntryMove = useRpc(entryMove);
  const callTrashPut = useRpc(trashPut);
  const callSearchStart = useRpc(searchStart);
  const callJobStatus = useRpc(jobStatus);
  const callJobCancel = useRpc(jobCancel);
  const callOpStatus = useRpc(opStatus);
  const callDesktopResolve = useRpc(desktopResolve);
  const callDesktopOpen = useRpc(desktopOpen);
  const callDesktopPairStatus = useRpc(desktopPairStatus);

  // Extract primitive device preferences so React effects NEVER depend on the fresh `useSettings()` object!
  const prefsReady = devicePrefs.status === "ready";
  const prefShowHidden = prefsReady ? devicePrefs.values.showHiddenFiles : false;
  const prefSortField: SortField = prefsReady ? devicePrefs.values.sortField : "name";
  const prefSortDirection: SortDirection = prefsReady ? devicePrefs.values.sortDirection : "asc";
  const prefRememberRecents = prefsReady ? devicePrefs.values.rememberRecentPaths : false;
  const prefSameWindowHandoff = prefsReady ? devicePrefs.values.enableSameWindowHandoff === true : false;
  const prefShowPreviewWide = !prefsReady || devicePrefs.values.showPreviewPaneOnWide;
  const preferredDesktopHostId = prefsReady ? devicePrefs.values.preferredDesktopHostId.trim() : "";

  // Layout measurement (panel width can be narrow 240pt even in wide desktop window)
  const [panelWidth, setPanelWidth] = useState(320);
  const showColumns = !layout.compact && panelWidth >= 600;
  const showInspector = !layout.compact && panelWidth >= 840 && prefShowPreviewWide;

  // Session & directory state
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [workspaceRoot, setWorkspaceRoot] = useState<RootGrant | null>(null);
  const [roots, setRoots] = useState<RootGrant[]>([]);
  const [capabilities, setCapabilities] = useState<HostCapabilities | null>(null);
  const [currentDir, setCurrentDir] = useState<DirectoryContext | null>(null);
  const [entries, setEntries] = useState<FileEntry[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Monotonic sequencing refs to reject out-of-order listings and track active mounted state.
  const mountedRef = useRef(true);
  const activeSessionRef = useRef<string | null>(null);
  const loadGenRef = useRef(0);
  const currentDirPathRef = useRef<string | null>(null);
  const currentDirCapRef = useRef<string | null>(null);
  const uploadRefreshTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (uploadRefreshTimerRef.current) {
        clearTimeout(uploadRefreshTimerRef.current);
        uploadRefreshTimerRef.current = null;
      }
    };
  }, []);

  // Navigation history per tab
  const [history, setHistory] = useState<string[]>([]);
  const [historyIndex, setHistoryIndex] = useState(-1);

  // View preferences (synced cleanly once devicePrefs becomes ready, respecting explicit tab overrides)
  const [showHidden, setShowHidden] = useState(tabState.showHidden ?? false);
  const [sortField, setSortField] = useState<SortField>(tabState.sortField ?? "name");
  const [sortDirection, setSortDirection] = useState<SortDirection>(tabState.sortDirection ?? "asc");
  const userToggledViewRef = useRef(
    tabState.showHidden !== undefined || tabState.sortField !== undefined || tabState.sortDirection !== undefined,
  );

  useEffect(() => {
    if (!prefsReady || userToggledViewRef.current) return;
    setShowHidden(prefShowHidden);
    setSortField(prefSortField);
    setSortDirection(prefSortDirection);
  }, [prefShowHidden, prefSortDirection, prefSortField, prefsReady]);

  const [filterText, setFilterText] = useState("");
  const [filterOpen, setFilterOpen] = useState(false);

  // Selection, actual parent directory & cap (supports recursive search hits!), & inspector preview
  const [selectedEntry, setSelectedEntry] = useState<FileEntry | null>(null);
  const [selectedParentPath, setSelectedParentPath] = useState<string | null>(null);
  const [selectedParentCap, setSelectedParentCap] = useState<string | null>(null);
  const [selectedStat, setSelectedStat] = useState<{
    workspaceRelativePath: string | null;
    canOpenInPaseo: boolean;
    canPreview: boolean;
    linkTargetDisplay: string | null;
    grantTargetDir: string | null;
  } | null>(null);
  const [previewData, setPreviewData] = useState<{
    mode: "text" | "hex" | "unsupported";
    content: string;
    truncated: boolean;
    bytesRead: number;
    totalSize: number;
    reason?: string;
  } | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewModalOpen, setPreviewModalOpen] = useState(false);

  // Modals, drag target & clipboard
  const [menuTarget, setMenuTarget] = useState<FileEntry | null>(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const [toolbarMenuOpen, setToolbarMenuOpen] = useState(false);
  const [rootsMenuOpen, setRootsMenuOpen] = useState(false);
  const [grantPrompt, setGrantPrompt] = useState<ParentGrantPrompt | null>(null);
  const [createDialog, setCreateDialog] = useState<{ kind: "file" | "directory"; parentCap: string } | null>(null);
  const [renameDialog, setRenameDialog] = useState<FileEntry | null>(null);
  const [trashOpen, setTrashOpen] = useState(false);
  const [transfersOpen, setTransfersOpen] = useState(false);
  const [manualLocatorModal, setManualLocatorModal] = useState<string | null>(null);
  const [clipboard, setClipboard] = useState<ClipboardState | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [hoveredDropDir, setHoveredDropDir] = useState<DropTargetDir | null>(null);
  const hoveredDropDirRef = useRef<DropTargetDir | null>(null);
  const [recentPaths, setRecentPaths] = useState<string[]>([]);

  // Recursive search state (with pagination guard and automatic cancellation on close/unmount)
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchJobId, setSearchJobId] = useState<string | null>(null);
  const [searchHits, setSearchHits] = useState<SearchHit[]>([]);
  const [searchNextCursor, setSearchNextCursor] = useState<string | null>(null);
  const [searchMeta, setSearchMeta] = useState<{
    running: boolean;
    scanned: number;
    truncated: boolean;
  }>({ running: false, scanned: 0, truncated: false });
  const activeSearchJobRef = useRef<{ session: string; jobId: string } | null>(null);
  const searchGenRef = useRef(0);
  const searchPaginatedRef = useRef(false);
  const searchLoadedCountRef = useRef(0);
  searchLoadedCountRef.current = searchHits.length;

  const containerRef = useRef<unknown>(null);

  const recordRecentPath = useCallback(
    (dirPath: string) => {
      // Fail closed: ONLY record recent paths once device settings affirmatively allow it!
      if (!prefsReady || !prefRememberRecents) return;
      const key = `recents:${host.id}`;
      const existing = readStoredJson<string[]>(key) ?? [];
      const next = [dirPath, ...existing.filter((p) => p !== dirPath)].slice(0, 12);
      writeStoredJson(key, next);
      setRecentPaths(next);
    },
    [host.id, prefRememberRecents, prefsReady],
  );

  // Load recent paths when modal opens (depends ONLY on primitives — NEVER `devicePrefs` object!).
  useEffect(() => {
    if (!rootsMenuOpen) return;
    if (prefsReady && prefRememberRecents) {
      setRecentPaths(readStoredJson<string[]>(`recents:${host.id}`) ?? []);
    } else {
      setRecentPaths([]);
    }
  }, [host.id, prefRememberRecents, prefsReady, rootsMenuOpen]);

  const loadDirectory = useCallback(
    async (
      sess: string,
      dirCap: string,
      options: { pushHistory?: boolean; cursor?: string; append?: boolean; bypassCache?: boolean } = {},
    ) => {
      const gen = ++loadGenRef.current;
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await callDirList({
          session: sess,
          dir: dirCap,
          cursor: options.cursor,
          limit: 120,
          hidden: showHidden,
          sort: sortField,
          direction: sortDirection,
          filter: filterText.trim() || undefined,
          bypassCache: options.bypassCache,
        });
        // Reject out-of-order or stale-session responses!
        if (!mountedRef.current || gen !== loadGenRef.current || sess !== activeSessionRef.current) {
          return;
        }
        const prevDirPath = currentDirPathRef.current;
        currentDirPathRef.current = res.directory.displayPath;
        currentDirCapRef.current = res.directory.dir;
        setCurrentDir(res.directory);
        setEntries((prev) => (options.append ? [...prev, ...res.items] : res.items));
        setNextCursor(res.nextCursor);

        if (!options.append) {
          setSelectedEntry((prevSel) => {
            if (!prevSel || prevDirPath !== res.directory.displayPath) return null;
            return res.items.find((item) => item.displayPath === prevSel.displayPath) ?? null;
          });
          setSelectedParentPath(res.directory.displayPath);
          setSelectedParentCap(res.directory.dir);
        }

        recordRecentPath(res.directory.displayPath);
        // Persist ONLY explicit user view overrides into tabState so global device preference updates still apply!
        setTabState(
          userToggledViewRef.current
            ? {
                version: 1,
                currentPath: res.directory.displayPath,
                showHidden,
                sortField,
                sortDirection,
              }
            : {
                version: 1,
                currentPath: res.directory.displayPath,
              },
        );
        if (options.pushHistory !== false) {
          setHistory((prev) => {
            const trimmed = prev.slice(0, historyIndex + 1);
            if (trimmed[trimmed.length - 1] === res.directory.displayPath) return trimmed;
            const next = [...trimmed, res.directory.displayPath].slice(-40);
            setHistoryIndex(next.length - 1);
            return next;
          });
        }
      } catch (error) {
        if (mountedRef.current && gen === loadGenRef.current) {
          setErrorMsg(error instanceof Error ? error.message : String(error));
        }
      } finally {
        if (mountedRef.current && gen === loadGenRef.current) {
          setLoading(false);
        }
      }
    },
    [
      callDirList,
      filterText,
      historyIndex,
      recordRecentPath,
      setTabState,
      showHidden,
      sortDirection,
      sortField,
    ],
  );

  // Initialize FilePort session for the active workspace.
  useEffect(() => {
    let active = true;
    loadGenRef.current += 1;
    setLoading(true);
    setErrorMsg(null);
    setSelectedEntry(null);
    setSelectedParentPath(null);
    void (async () => {
      try {
        const opened = await callSessionOpen({ workspaceId, protocol: 1 });
        if (!active) return;
        activeSessionRef.current = opened.session;
        setSessionId(opened.session);
        setWorkspaceRoot(opened.workspaceRoot);
        setRoots(opened.roots);
        setCapabilities(opened.capabilities);
        queue.setMaxConcurrent(opened.limits.maxConcurrentTransfers);

        let initialCap = opened.initialDir.dir;
        if (tabState.currentPath && tabState.currentPath !== opened.initialDir.displayPath) {
          const restored = await callDirResolvePath({
            session: opened.session,
            path: tabState.currentPath,
          }).catch(() => null);
          if (restored?.status === "ok" && restored.directory) {
            initialCap = restored.directory.dir;
          }
        }
        if (!active) return;
        await loadDirectory(opened.session, initialCap, { pushHistory: true });
      } catch (error) {
        if (!active) return;
        setErrorMsg(error instanceof Error ? error.message : String(error));
        setLoading(false);
      }
    })();
    return () => {
      active = false;
      activeSessionRef.current = null;
    };
    // Intentionally reopen session only when host or workspace changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [host.id, workspaceId, workspaceDir]);

  // Reload current directory when view filters/sorting change.
  const currentDirCap = currentDir?.dir ?? null;
  useEffect(() => {
    if (!sessionId || !currentDirCap) return;
    void loadDirectory(sessionId, currentDirCap, { pushHistory: false });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [showHidden, sortField, sortDirection, filterText]);

  // Inspect & preview selected entry.
  useEffect(() => {
    if (!sessionId || !selectedEntry) {
      setSelectedStat(null);
      setPreviewData(null);
      return;
    }
    let active = true;
    setPreviewLoading(true);
    void (async () => {
      try {
        const st = await callEntryStat({ session: sessionId, entry: selectedEntry.id });
        if (!active) return;
        setSelectedStat({
          workspaceRelativePath: st.workspaceRelativePath,
          canOpenInPaseo: st.canOpenInPaseo,
          canPreview: st.canPreview,
          linkTargetDisplay: st.linkTargetDisplay,
          grantTargetDir: st.grantTargetDir,
        });
        if (st.canPreview && (showInspector || previewModalOpen)) {
          const prev = await callEntryPreview({ session: sessionId, entry: selectedEntry.id });
          if (active) setPreviewData(prev);
        } else {
          setPreviewData(null);
        }
      } catch {
        if (active) {
          setSelectedStat(null);
          setPreviewData(null);
        }
      } finally {
        if (active) setPreviewLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [callEntryPreview, callEntryStat, previewModalOpen, selectedEntry, sessionId, showInspector]);

  const refreshCurrent = useCallback(() => {
    if (!sessionId || !currentDir) return;
    void loadDirectory(sessionId, currentDir.dir, { pushHistory: false, bypassCache: true });
  }, [currentDir, loadDirectory, sessionId]);

  const handleGoUp = useCallback(async () => {
    if (!sessionId || !currentDir) return;
    try {
      const res = await callDirParent({ session: sessionId, dir: currentDir.dir });
      if (res.status === "ok" && res.directory) {
        await loadDirectory(sessionId, res.directory.dir);
        return;
      }
      if (res.boundaryReason === "grant_boundary" && res.proposedParentPath) {
        if (capabilities?.allowWiderRootGrants) {
          setGrantPrompt({ path: res.proposedParentPath });
        } else {
          toast.error(t("nav.permissionDenied"));
        }
      } else if (res.boundaryReason === "fs_root") {
        toast.show(t("nav.atFsRoot"), { variant: "info" });
      } else {
        toast.error(t("nav.permissionDenied"));
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    }
  }, [callDirParent, capabilities?.allowWiderRootGrants, currentDir, loadDirectory, sessionId, t, toast]);

  const handleGrantAndNavigate = useCallback(
    async (pathToGrant: string, mode: RootMode) => {
      if (!sessionId) return;
      try {
        const res = await callRootsGrant({ session: sessionId, path: pathToGrant, mode });
        setRoots(res.roots);
        setGrantPrompt(null);
        await loadDirectory(sessionId, res.directory.dir);
      } catch (error) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    },
    [callRootsGrant, loadDirectory, sessionId, toast],
  );

  const handleNavigateToPath = useCallback(
    async (targetPath: string, pushHistory = true) => {
      if (!sessionId) return;
      try {
        const res = await callDirResolvePath({ session: sessionId, path: targetPath });
        if (res.status === "ok" && res.directory) {
          await loadDirectory(sessionId, res.directory.dir, { pushHistory });
        } else if (res.status === "boundary" && res.proposedPath) {
          if (capabilities?.allowWiderRootGrants) {
            setGrantPrompt({ path: res.proposedPath });
          } else {
            toast.error(t("nav.permissionDenied"));
          }
        } else {
          toast.error(res.reason ?? t("nav.permissionDenied"));
        }
      } catch (error) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    },
    [callDirResolvePath, capabilities?.allowWiderRootGrants, loadDirectory, sessionId, t, toast],
  );

  const handleHistoryMove = useCallback(
    (delta: -1 | 1) => {
      const nextIdx = historyIndex + delta;
      if (nextIdx < 0 || nextIdx >= history.length) return;
      setHistoryIndex(nextIdx);
      void handleNavigateToPath(history[nextIdx], false);
    },
    [handleNavigateToPath, history, historyIndex],
  );

  const handleUploadItems = useCallback(
    (dropped: DroppedUploadItem[], targetCap?: string, targetPath?: string) => {
      if (!sessionId || !currentDir || dropped.length === 0) return;
      const originSession = sessionId;
      const originDirPath = currentDir.displayPath;
      const destCap = targetCap ?? currentDir.dir;
      const destPath = targetPath ?? currentDir.displayPath;
      void queue.enqueueDroppedItems({
        rpc: transferRpc,
        session: originSession,
        targetDirCap: destCap,
        targetDisplayPath: destPath,
        dropped,
        onDirectoryMutated: () => {
          // Compare stable `(originSession, originDirPath)` (NOT ephemeral dirCap!) and coalesce batch refreshes.
          if (
            !mountedRef.current ||
            activeSessionRef.current !== originSession ||
            currentDirPathRef.current !== originDirPath
          ) {
            return;
          }
          if (uploadRefreshTimerRef.current) {
            clearTimeout(uploadRefreshTimerRef.current);
          }
          uploadRefreshTimerRef.current = setTimeout(() => {
            uploadRefreshTimerRef.current = null;
            const liveCap = currentDirCapRef.current;
            if (
              mountedRef.current &&
              liveCap &&
              activeSessionRef.current === originSession &&
              currentDirPathRef.current === originDirPath
            ) {
              void loadDirectory(originSession, liveCap, { pushHistory: false, bypassCache: true });
            }
          }, 120);
        },
      });
    },
    [currentDir, loadDirectory, queue, sessionId, transferRpc],
  );

  // Attach Desktop drag-and-drop & paste target to panel root.
  // `getDropTarget` captures hovered folder SYNCHRONOUSLY inside onDrop BEFORE drag/hover state clears!
  useEffect(() => {
    return attachDropAndPasteTarget<DropTargetDir>(containerRef.current, {
      getDropTarget: () => hoveredDropDirRef.current,
      onDragActiveChange: (active) => {
        setDragActive(active);
        if (!active) {
          hoveredDropDirRef.current = null;
          setHoveredDropDir(null);
        }
      },
      onDropItems: (result) => {
        hoveredDropDirRef.current = null;
        setHoveredDropDir(null);
        if (result.skippedCount > 0) {
          toast.show(t("transfer.droppedSkipped", { count: result.skippedCount }), { variant: "warning" });
        }
        if (result.items.length > 0) {
          handleUploadItems(
            result.items,
            result.target?.id ?? currentDir?.dir,
            result.target?.displayPath ?? currentDir?.displayPath,
          );
        }
      },
    });
  }, [currentDir?.dir, currentDir?.displayPath, handleUploadItems, t, toast]);

  const isBrowsingPreferredDesktop = Boolean(preferredDesktopHostId && host.id === preferredDesktopHostId);

  const refreshLocalPairingEpoch = useCallback(async (): Promise<boolean> => {
    try {
      const status = await callDesktopPairStatus({ deviceId: getOrCreateDeviceId() });
      if (status.paired) {
        updatePairedEpoch(host.id, status.hostInstanceId, status.epoch);
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }, [callDesktopPairStatus, host.id]);

  // Execute desktop action (Reveal in Finder/Explorer or Open Native/SSH Terminal)
  const triggerDesktopAction = useCallback(
    async (entry: FileEntry | null, action: DesktopActionKind) => {
      const targetPath = entry?.displayPath ?? currentDir?.displayPath;
      const targetCap = entry?.id ?? currentDir?.dir;
      const entryKind = entry?.kind ?? "directory";
      const parentDirPath =
        entry?.kind === "directory"
          ? entry.displayPath
          : (selectedParentPath ?? currentDir?.displayPath ?? undefined);
      if (!targetPath) return;

      // Require explicit desktop selection — NEVER default to remote host R!
      if (!prefsReady || !preferredDesktopHostId) {
        toast.show(t("connections.selectDesktopFirst"), { variant: "warning" });
        return;
      }

      // Case A: Browsing the explicitly configured & paired local desktop daemon directly.
      // Authenticates via L's active `(localSession, localTargetCap)` — NEVER caller-supplied hostInstanceId!
      if (host.id === preferredDesktopHostId) {
        if (!sessionId || !targetCap) return;
        if (!readPairedCredential(host.id)) {
          toast.show(t("connections.pairMissing"), { variant: "warning" });
          openScreen({ screenId: "connections" });
          return;
        }
        const resolvePayload = {
          mode: "local_workspace" as const,
          localSession: sessionId,
          localTargetCap: targetCap,
          remoteFlavor: capabilities?.pathFlavor ?? "posix",
          action,
        };
        const runResolve = async () => {
          const proof = createDesktopProof(host.id, "desktop.resolve", resolvePayload);
          if (!proof) throw new Error(t("connections.pairMissing"));
          return callDesktopResolve({ proof, ...resolvePayload });
        };
        try {
          let resolved;
          try {
            resolved = await runResolve();
          } catch (firstErr) {
            const msg = firstErr instanceof Error ? firstErr.message : String(firstErr);
            if (msg.includes("epoch is stale") && (await refreshLocalPairingEpoch())) {
              resolved = await runResolve();
            } else {
              throw firstErr;
            }
          }
          if (resolved.status === "matched" && resolved.actionToken) {
            const token = resolved.actionToken;
            const runOpen = async () => {
              const openPayload = { actionToken: token };
              const openProof = createDesktopProof(host.id, "desktop.open", openPayload);
              if (!openProof) throw new Error(t("connections.pairMissing"));
              return callDesktopOpen({ proof: openProof, actionToken: token });
            };
            let opened;
            try {
              opened = await runOpen();
            } catch (openErr) {
              const msg = openErr instanceof Error ? openErr.message : String(openErr);
              if (msg.includes("epoch is stale") && (await refreshLocalPairingEpoch())) {
                opened = await runOpen();
              } else {
                throw openErr;
              }
            }
            toast.show(`${opened.targetLabel}: ${opened.detail ?? targetPath}`, { variant: "success" });
            return;
          }
          toast.error(resolved.reason ?? t("connections.handoffUnbound"));
        } catch (error) {
          toast.error(error instanceof Error ? error.message : String(error));
        }
        return;
      }

      // Case B: Remote SSH host -> create expiring single-use handoff request targeting L.
      // Do NOT guess or send `"posix"` shell flavor from R; L's desktop-owner mapping controls shell flavor!
      const remoteFlavor = capabilities?.pathFlavor ?? "posix";
      const req = storePendingHandoffRequest({
        desktopHostId: preferredDesktopHostId,
        remoteHostId: host.id,
        remoteHostName: capabilities?.hostname ?? host.label,
        remotePath: targetPath,
        remoteParentDir: parentDirPath,
        remoteFlavor,
        entryKind,
        action,
      });

      if (prefSameWindowHandoff && hasLocalDesktopReceiver(preferredDesktopHostId)) {
        const outcome = await dispatchDesktopHandoff(req);
        if (outcome.accepted && outcome.status === "prompted") {
          toast.show(t("connections.handoffQueued"), { variant: "info" });
          return;
        }
      }

      // Fallback when L has no active same-window receiver: copy locator JSON; if clipboard fails, show copyable modal!
      const locator = JSON.stringify({
        remoteHostId: req.remoteHostId,
        remoteHostName: req.remoteHostName,
        remotePath: req.remotePath,
        remoteParentDir: req.remoteParentDir,
        remoteFlavor: req.remoteFlavor,
        entryKind: req.entryKind,
        action: req.action,
      });
      try {
        await copyText(locator);
        toast.show(t("connections.handoffQueued"), { variant: "info" });
      } catch {
        setManualLocatorModal(locator);
      }
    },
    [
      callDesktopOpen,
      callDesktopResolve,
      capabilities?.hostname,
      capabilities?.pathFlavor,
      currentDir?.dir,
      currentDir?.displayPath,
      host.id,
      host.label,
      openScreen,
      prefSameWindowHandoff,
      preferredDesktopHostId,
      prefsReady,
      refreshLocalPairingEpoch,
      selectedParentPath,
      sessionId,
      t,
      toast,
    ],
  );

  // Route "Bind local mount…" strictly to the explicitly selected local desktop host L (never open R's Connections!).
  const triggerBindLocalMount = useCallback(
    async (remoteTargetPath: string) => {
      if (!prefsReady || !preferredDesktopHostId) {
        toast.show(t("connections.selectDesktopFirst"), { variant: "warning" });
        return;
      }
      const remoteFlavor = capabilities?.pathFlavor ?? "posix";
      if (host.id === preferredDesktopHostId) {
        openScreen({
          screenId: "connections",
          params: {
            bindHostId: host.id,
            bindHostLabel: host.label,
            bindRemotePath: remoteTargetPath,
            bindRemoteFlavor: remoteFlavor,
          },
        });
        return;
      }
      const req = storePendingHandoffRequest({
        desktopHostId: preferredDesktopHostId,
        remoteHostId: host.id,
        remoteHostName: capabilities?.hostname ?? host.label,
        remotePath: remoteTargetPath,
        remoteParentDir: remoteTargetPath,
        remoteFlavor,
        entryKind: "directory",
        action: "reveal",
        bindOnly: true,
      });
      if (prefSameWindowHandoff && hasLocalDesktopReceiver(preferredDesktopHostId)) {
        const outcome = await dispatchDesktopHandoff(req);
        if (outcome.accepted && outcome.status === "prompted") {
          toast.show(t("connections.handoffQueued"), { variant: "info" });
          return;
        }
      }
      const locator = JSON.stringify({
        remoteHostId: req.remoteHostId,
        remoteHostName: req.remoteHostName,
        remotePath: req.remotePath,
        remoteParentDir: req.remoteParentDir,
        remoteFlavor: req.remoteFlavor,
        entryKind: "directory",
        action: "reveal",
        bindOnly: true,
      });
      try {
        await copyText(locator);
        toast.show(t("connections.handoffQueued"), { variant: "info" });
      } catch {
        setManualLocatorModal(locator);
      }
    },
    [
      capabilities?.hostname,
      capabilities?.pathFlavor,
      host.id,
      host.label,
      openScreen,
      prefSameWindowHandoff,
      preferredDesktopHostId,
      prefsReady,
      t,
      toast,
    ],
  );

  const handleActivateEntry = useCallback(
    async (entry: FileEntry, parentDisplayPath?: string, parentCap?: string) => {
      if (!sessionId) return;
      if (entry.kind === "directory" || (entry.kind === "link" && entry.linkTargetKind === "directory")) {
        setSearchOpen(false);
        await loadDirectory(sessionId, entry.id);
        return;
      }
      if (entry.kind === "link" && entry.linkTargetKind === "outside") {
        const st = await callEntryStat({ session: sessionId, entry: entry.id }).catch(() => null);
        // Use server-computed canonical `grantTargetDir` (never raw `readlink` text!).
        if (st?.grantTargetDir) {
          if (capabilities?.allowWiderRootGrants) {
            setGrantPrompt({ path: st.grantTargetDir });
          } else {
            toast.error(t("nav.permissionDenied"));
          }
          return;
        }
      }
      setSelectedEntry(entry);
      setSelectedParentPath(parentDisplayPath ?? currentDir?.displayPath ?? null);
      setSelectedParentCap(parentCap ?? currentDir?.dir ?? null);
      if (!showInspector) {
        setPreviewModalOpen(true);
      }
    },
    [
      callEntryStat,
      capabilities?.allowWiderRootGrants,
      currentDir?.dir,
      currentDir?.displayPath,
      loadDirectory,
      sessionId,
      showInspector,
      t,
      toast,
    ],
  );

  // Generic job monitor without an artificial 60-poll cap.
  const monitorJobToCompletion = useCallback(
    async (sess: string, jobId: string) => {
      while (mountedRef.current && activeSessionRef.current === sess) {
        const st = await callJobStatus({ session: sess, jobId, limit: 100 });
        if (st.status !== "running") {
          return st;
        }
        await new Promise<void>((r) => {
          setTimeout(() => r(), 200);
        });
      }
      return null;
    },
    [callJobStatus],
  );

  const formatConflictText = useCallback(
    (conflict: MutationConflict | undefined, fallback: string): string =>
      formatConflictForDisplay(
        conflict,
        (key, params) => t(key as Parameters<typeof t>[0], params as never),
        fallback,
      ),
    [t],
  );

  const handleCreateSubmit = async (name: string) => {
    if (!sessionId || !createDialog) return;
    try {
      const receipt = await callEntryCreate({
        session: sessionId,
        parent: createDialog.parentCap,
        kind: createDialog.kind,
        name,
        op: randomUuidClient(),
      });
      if (receipt.status === "committed") {
        setCreateDialog(null);
        refreshCurrent();
      } else {
        toast.error(formatConflictText(receipt.conflict, t("common.createFailed")));
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    }
  };

  const handleRenameSubmit = async (newName: string) => {
    if (!sessionId || !renameDialog) return;
    try {
      const opId = randomUuidClient();
      let receipt = await callEntryRename({
        session: sessionId,
        entry: renameDialog.id,
        expectedRev: renameDialog.revision,
        name: newName,
        op: opId,
      });
      if (receipt.status === "pending") {
        receipt = await pollPendingOperationReceipt(callOpStatus, sessionId, opId);
      }
      if (receipt.status === "committed") {
        setRenameDialog(null);
        if (receipt.warnings && receipt.warnings.length > 0) {
          toast.show(formatConflictText(receipt.warnings[0], t("conflict.partial_cleanup")), {
            variant: "warning",
          });
        }
        refreshCurrent();
      } else {
        toast.error(formatConflictText(receipt.conflict, receipt.message ?? t("common.renameFailed")));
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    }
  };

  const handleTrashEntries = useCallback(
    async (targets: FileEntry[]) => {
      if (!sessionId || targets.length === 0) return;
      try {
        const opId = randomUuidClient();
        const res = await callTrashPut({
          session: sessionId,
          entries: targets.map((e) => ({ entry: e.id, expectedRev: e.revision })),
          op: opId,
        });
        if (res.pending) {
          const settled = await pollPendingOperationReceipt(callOpStatus, sessionId, opId);
          if (settled.status === "committed") {
            if (selectedEntry && targets.some((tItem) => tItem.id === selectedEntry.id)) {
              setSelectedEntry(null);
            }
            refreshCurrent();
          } else {
            toast.show(settled.message ?? t("conflict.partial_cleanup"), { variant: "warning" });
            refreshCurrent();
          }
          return;
        }
        if (res.conflicts.length > 0) {
          toast.error(formatConflictText(res.conflicts[0], t("common.jobFailed", { reason: t("toolbar.trash") })));
        }
        if (res.trashed.length > 0) {
          if (selectedEntry && targets.some((tItem) => tItem.id === selectedEntry.id)) {
            setSelectedEntry(null);
          }
          refreshCurrent();
        }
      } catch (error) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    },
    [callOpStatus, callTrashPut, formatConflictText, refreshCurrent, selectedEntry, sessionId, t, toast],
  );

  const handlePasteClipboard = useCallback(
    async (destDirCap: string) => {
      if (!sessionId || !clipboard || clipboard.entries.length === 0) return;
      if (clipboard.hostId !== host.id) {
        toast.error(t("common.crossHostPasteUnsupported"));
        return;
      }
      try {
        const rpc = clipboard.mode === "cut" ? callEntryMove : callEntryCopy;
        const { jobId } = await rpc({
          session: sessionId,
          entries: clipboard.entries.map((e) => e.id),
          destination: destDirCap,
          policy: "keepBoth",
          op: randomUuidClient(),
        });
        const finalSt = await monitorJobToCompletion(sessionId, jobId);
        if (!finalSt) return;
        const hadConflicts = Boolean(finalSt.conflicts && finalSt.conflicts.length > 0);
        if (hadConflicts) {
          toast.error(formatConflictText(finalSt.conflicts![0], t("common.jobFailed", { reason: t("menu.copy") })));
        }
        if (finalSt.status === "failed") {
          toast.error(t("common.jobFailed", { reason: finalSt.error ?? t("transfer.phase.failed") }));
        } else if (finalSt.status === "cancelled") {
          toast.show(t("transfer.cancelled"), { variant: "warning" });
        } else if (clipboard.mode === "cut" && !hadConflicts) {
          // Only clear cut clipboard when the move actually succeeded without conflicts!
          setClipboard(null);
        }
        refreshCurrent();
      } catch (error) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    },
    [
      callEntryCopy,
      callEntryMove,
      clipboard,
      formatConflictText,
      host.id,
      monitorJobToCompletion,
      refreshCurrent,
      sessionId,
      t,
      toast,
    ],
  );

  const handleDuplicateEntry = useCallback(
    async (target: FileEntry, destinationCap?: string) => {
      const destCap = destinationCap ?? currentDir?.dir;
      if (!sessionId || !destCap) return;
      try {
        const { jobId } = await callEntryCopy({
          session: sessionId,
          entries: [target.id],
          destination: destCap,
          policy: "keepBoth",
          op: randomUuidClient(),
        });
        const finalSt = await monitorJobToCompletion(sessionId, jobId);
        if (!finalSt) return;
        if (finalSt.conflicts && finalSt.conflicts.length > 0) {
          toast.error(formatConflictText(finalSt.conflicts[0], t("common.duplicateFailed")));
        } else if (finalSt.status === "failed") {
          toast.error(finalSt.error ? t("common.jobFailed", { reason: finalSt.error }) : t("common.duplicateFailed"));
        }
        refreshCurrent();
      } catch (error) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    },
    [callEntryCopy, currentDir?.dir, formatConflictText, monitorJobToCompletion, refreshCurrent, sessionId, t, toast],
  );

  const handleDownload = useCallback(
    async (entry: FileEntry, format: "file" | "tar") => {
      if (!sessionId) return;
      const suggestedName = format === "tar" ? `${entry.name}.tar` : entry.name;
      // Acquire browser save picker synchronously on the user click gesture BEFORE any RPC!
      const saveTarget = await acquireSaveTargetOnGesture(suggestedName);
      if (saveTarget.status === "cancelled") {
        return;
      }
      if (saveTarget.status === "unsupported") {
        toast.error(t("transfer.nativeTransferUnsupported"));
        return;
      }
      const res = await queue.downloadEntry({
        rpc: transferRpc,
        session: sessionId,
        entry,
        format,
        saveTarget,
      });
      if (res.ok) {
        toast.show(t("transfer.downloaded", { name: res.fileName }), { variant: "success" });
      } else if (res.reason === "cancelled") {
        toast.show(t("transfer.cancelled"), { variant: "info" });
      } else if (res.reason === "blob_limit_exceeded") {
        toast.error(t("transfer.downloadLimitWarning"));
      } else if (res.reason === "unsupported") {
        toast.error(t("transfer.nativeTransferUnsupported"));
      } else if (res.reason === "checksum_mismatch") {
        toast.error(t("transfer.error.checksumMismatch"));
      } else if (res.reason === "download_prep_failed") {
        toast.error(t("transfer.error.downloadPrepFailed"));
      } else {
        toast.error(t("transfer.failed", { reason: res.reason }));
      }
    },
    [queue, sessionId, t, toast, transferRpc],
  );

  // Cancel any running recursive search AND invalidate any in-flight `search.start` RPC!
  const cancelActiveSearch = useCallback(() => {
    searchGenRef.current += 1;
    const running = activeSearchJobRef.current;
    if (running) {
      activeSearchJobRef.current = null;
      void callJobCancel({ session: running.session, jobId: running.jobId }).catch(() => {});
    }
  }, [callJobCancel]);

  // Cancel active search on unmount or session change.
  useEffect(() => {
    return () => {
      cancelActiveSearch();
    };
  }, [cancelActiveSearch, sessionId]);

  const handleStartSearch = async () => {
    if (!sessionId || !currentDir || !searchQuery.trim()) return;
    cancelActiveSearch();
    const gen = ++searchGenRef.current;
    const originSession = sessionId;
    searchPaginatedRef.current = false;
    try {
      const { jobId } = await callSearchStart({
        session: originSession,
        dir: currentDir.dir,
        query: searchQuery.trim(),
        hidden: showHidden,
        op: randomUuidClient(),
      });
      // Reject and immediately cancel superseded search jobs if a newer search started or session changed!
      if (!mountedRef.current || gen !== searchGenRef.current || activeSessionRef.current !== originSession) {
        void callJobCancel({ session: originSession, jobId }).catch(() => {});
        return;
      }
      activeSearchJobRef.current = { session: originSession, jobId };
      setSearchJobId(jobId);
      setSearchHits([]);
      setSearchNextCursor(null);
      setSearchMeta({ running: true, scanned: 0, truncated: false });
    } catch (error) {
      if (mountedRef.current && gen === searchGenRef.current) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    }
  };

  const handleLoadMoreSearchHits = async () => {
    if (!sessionId || !searchJobId || !searchNextCursor) return;
    const gen = searchGenRef.current;
    const activeJob = searchJobId;
    searchPaginatedRef.current = true;
    try {
      const st = await callJobStatus({
        session: sessionId,
        jobId: activeJob,
        cursor: searchNextCursor,
        limit: 200,
      });
      if (gen !== searchGenRef.current || activeJob !== searchJobId) return;
      setSearchHits((prev) => {
        const seen = new Set(prev.map((h) => h.entry.id));
        const extra = (st.searchHits ?? []).filter((h) => !seen.has(h.entry.id));
        return [...prev, ...extra];
      });
      setSearchNextCursor(st.nextCursor ?? null);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    }
  };

  useEffect(() => {
    if (!sessionId || !searchJobId) return;
    let active = true;
    const gen = searchGenRef.current;
    const poll = async () => {
      while (active) {
        try {
          const st = await callJobStatus({ session: sessionId, jobId: searchJobId, limit: 200 });
          if (!active || gen !== searchGenRef.current) return;
          if (!searchPaginatedRef.current) {
            setSearchHits(st.searchHits ?? []);
            setSearchNextCursor(st.nextCursor ?? null);
          } else if (st.processedCount > searchLoadedCountRef.current) {
            // Keep pagination reachable when a running search discovers additional matches beyond the loaded slice!
            setSearchNextCursor((prev) => prev ?? String(searchLoadedCountRef.current));
          }
          setSearchMeta({
            running: st.status === "running",
            scanned: st.scannedCount,
            truncated: st.truncated,
          });
          if (st.status !== "running") {
            if (activeSearchJobRef.current?.jobId === searchJobId) {
              activeSearchJobRef.current = null;
            }
            if (st.status === "failed" && st.error) {
              toast.error(t("common.jobFailed", { reason: st.error }));
            }
            return;
          }
        } catch (error) {
          if (active) {
            setSearchMeta((prev) => ({ ...prev, running: false }));
            toast.error(error instanceof Error ? error.message : String(error));
          }
          return;
        }
        await new Promise<void>((r) => {
          setTimeout(() => r(), 250);
        });
      }
    };
    void poll();
    return () => {
      active = false;
    };
  }, [callJobStatus, searchJobId, sessionId, t, toast]);

  // Tree keyboard navigation (operates on visible search hits while search is active, or current directory entries!)
  useEffect(() => {
    const showingSearch = Boolean(searchOpen && searchJobId);
    return attachTreeKeyboardHandler(containerRef.current, {
      onMove: (delta) => {
        if (showingSearch) {
          if (searchHits.length === 0) return;
          const idx = selectedEntry ? searchHits.findIndex((h) => h.entry.id === selectedEntry.id) : -1;
          const nextIdx = Math.max(0, Math.min(searchHits.length - 1, idx + delta));
          const hit = searchHits[nextIdx];
          if (hit) {
            setSelectedEntry(hit.entry);
            setSelectedParentPath(hit.parentDisplayPath);
            setSelectedParentCap(hit.parentCap);
          }
          return;
        }
        if (entries.length === 0) return;
        const idx = selectedEntry ? entries.findIndex((e) => e.id === selectedEntry.id) : -1;
        const nextIdx = Math.max(0, Math.min(entries.length - 1, idx + delta));
        setSelectedEntry(entries[nextIdx] ?? null);
        setSelectedParentPath(currentDir?.displayPath ?? null);
        setSelectedParentCap(currentDir?.dir ?? null);
      },
      onEnter: () => {
        if (!selectedEntry) return;
        if (showingSearch) {
          const hit = searchHits.find((h) => h.entry.id === selectedEntry.id);
          void handleActivateEntry(selectedEntry, hit?.parentDisplayPath, hit?.parentCap);
        } else {
          void handleActivateEntry(selectedEntry);
        }
      },
      onParent: () => void handleGoUp(),
      onRename: () => {
        if (selectedEntry) setRenameDialog(selectedEntry);
      },
      onDelete: () => {
        if (selectedEntry) void handleTrashEntries([selectedEntry]);
      },
      onOpenMenu: () => {
        if (selectedEntry) {
          setMenuTarget(selectedEntry);
          setMenuOpen(true);
        }
      },
      onFocusFilter: () => setFilterOpen(true),
      onCopy: () => {
        if (selectedEntry) {
          setClipboard({ mode: "copy", hostId: host.id, entries: [selectedEntry] });
          toast.show(t("menu.copy"), { variant: "info" });
        }
      },
      onCut: () => {
        if (selectedEntry) {
          setClipboard({ mode: "cut", hostId: host.id, entries: [selectedEntry] });
          toast.show(t("menu.cut"), { variant: "info" });
        }
      },
      hasInternalClipboard: () => Boolean(clipboard && clipboard.entries.length > 0),
      onPaste: () => {
        const destCap = showingSearch ? selectedParentCap ?? currentDir?.dir : currentDir?.dir;
        if (destCap) void handlePasteClipboard(destCap);
      },
      onCopyPath: () => {
        const pathToCopy = selectedEntry?.displayPath ?? currentDir?.displayPath;
        if (pathToCopy) {
          void copyText(pathToCopy).then(() => toast.show(t("common.copied"), { variant: "success" }));
        }
      },
      onEscape: () => {
        setMenuOpen(false);
        setToolbarMenuOpen(false);
        setFilterOpen(false);
        setFilterText("");
      },
    });
  }, [
    clipboard,
    currentDir,
    entries,
    handleActivateEntry,
    handleGoUp,
    handlePasteClipboard,
    handleTrashEntries,
    host.id,
    searchHits,
    searchJobId,
    searchOpen,
    selectedEntry,
    selectedParentCap,
    t,
    toast,
  ]);

  // Only show OS-specific Finder/Explorer/Files when browsing the paired local desktop L directly;
  // use neutral desktop wording when browsing a remote host R whose paired desktop OS may differ!
  const revealMenuLabel = useMemo(() => {
    if (!isBrowsingPreferredDesktop) {
      return t("menu.showOnDesktopGeneric");
    }
    const label = capabilities?.fileManagerLabel ?? "finder";
    if (label === "finder") return t("menu.showInFinder");
    if (label === "explorer") return t("menu.showInExplorer");
    if (label === "files") return t("menu.showInFiles");
    return t("menu.openContainingFolder");
  }, [capabilities?.fileManagerLabel, isBrowsingPreferredDesktop, t]);

  // Build context menu items for selected row (or current directory)
  const buildEntryMenuItems = useCallback(
    (target: FileEntry | null): ActionMenuItem[] => {
      const dirForOps =
        target && target.kind === "directory"
          ? target.id
          : (selectedParentCap ?? currentDir?.dir ?? "");
      const dirPathForOps =
        target && target.kind === "directory"
          ? target.displayPath
          : (selectedParentPath ?? currentDir?.displayPath ?? "");
      const items: ActionMenuItem[] = [];

      if (target) {
        items.push({
          id: "preview",
          group: "open",
          label: target.kind === "directory" ? t("menu.openInPaseo") : t("menu.preview"),
          icon: target.kind === "directory" ? "FolderOpen" : "Eye",
          onPress: () => void handleActivateEntry(target),
        });
      }

      // Desktop & terminal group
      items.push({
        id: "reveal-desktop",
        group: "desktop",
        label: revealMenuLabel,
        icon: "FolderSearch",
        onPress: () => void triggerDesktopAction(target, "reveal"),
      });
      items.push({
        id: "paseo-terminal",
        group: "desktop",
        label: t("menu.openPaseoTerminal", { host: host.label }),
        icon: "Terminal",
        onPress: () => {
          if (!dirPathForOps) return;
          void openPaseoTerminal(dirPathForOps).catch((err) =>
            toast.error(err instanceof Error ? err.message : String(err)),
          );
        },
      });
      items.push({
        id: "native-terminal",
        group: "desktop",
        label: t("menu.openNativeTerminal"),
        icon: "SquareTerminal",
        onPress: () => void triggerDesktopAction(target, "open-native-terminal"),
      });
      items.push({
        id: "ssh-terminal",
        group: "desktop",
        label: t("menu.openSshTerminal"),
        icon: "Globe",
        onPress: () => void triggerDesktopAction(target, "open-ssh-terminal"),
      });

      // Transfer & create group
      if (isWebPlatform()) {
        items.push({
          id: "upload-files",
          group: "transfer",
          label: t("menu.uploadHere"),
          icon: "Upload",
          onPress: () => {
            void pickLocalFiles({ directory: false }).then((picked) =>
              handleUploadItems(picked, dirForOps, dirPathForOps),
            );
          },
        });
        items.push({
          id: "upload-folder",
          group: "transfer",
          label: t("menu.uploadFolderHere"),
          icon: "FolderUp",
          onPress: () => {
            void pickLocalFiles({ directory: true }).then((picked) =>
              handleUploadItems(picked, dirForOps, dirPathForOps),
            );
          },
        });
      }
      if (target && (target.kind === "file" || target.kind === "directory")) {
        items.push({
          id: "download",
          group: "transfer",
          label: target.kind === "directory" ? t("menu.downloadTar") : t("menu.download"),
          icon: "Download",
          onPress: () => void handleDownload(target, target.kind === "directory" ? "tar" : "file"),
        });
      }
      if (dirForOps) {
        items.push({
          id: "new-file",
          group: "transfer",
          label: t("menu.newFileHere"),
          icon: "FilePlus",
          onPress: () => setCreateDialog({ kind: "file", parentCap: dirForOps }),
        });
        items.push({
          id: "new-folder",
          group: "transfer",
          label: t("menu.newFolderHere"),
          icon: "FolderPlus",
          onPress: () => setCreateDialog({ kind: "directory", parentCap: dirForOps }),
        });
      }

      // Organize group
      if (target) {
        items.push({
          id: "rename",
          group: "organize",
          label: t("menu.rename"),
          icon: "Pencil",
          onPress: () => setRenameDialog(target),
        });
        items.push({
          id: "duplicate",
          group: "organize",
          label: t("menu.duplicate"),
          icon: "CopyPlus",
          onPress: () => void handleDuplicateEntry(target, selectedParentCap ?? currentDir?.dir),
        });
        items.push({
          id: "cut",
          group: "organize",
          label: t("menu.cut"),
          icon: "Scissors",
          onPress: () => setClipboard({ mode: "cut", hostId: host.id, entries: [target] }),
        });
        items.push({
          id: "copy",
          group: "organize",
          label: t("menu.copy"),
          icon: "Copy",
          onPress: () => setClipboard({ mode: "copy", hostId: host.id, entries: [target] }),
        });
      }
      if (clipboard && clipboard.entries.length > 0 && dirForOps) {
        items.push({
          id: "paste",
          group: "organize",
          label: t("menu.pasteHere", { count: clipboard.entries.length }),
          icon: "ClipboardPaste",
          onPress: () => void handlePasteClipboard(dirForOps),
        });
      }
      if (target) {
        items.push({
          id: "trash",
          group: "organize",
          label: t("menu.moveToTrash"),
          icon: "Trash2",
          tone: "danger",
          onPress: () => void handleTrashEntries([target]),
        });
      }

      // Paths group (uses entry's own workspaceRelativePath — never stale selectedStat — and copies structured locator instead of guessed SSH hostname!)
      const absPath = target?.displayPath ?? currentDir?.displayPath;
      if (absPath) {
        items.push({
          id: "copy-abs",
          group: "paths",
          label: t("menu.copyAbsPath"),
          icon: "ClipboardCopy",
          onPress: () => void copyText(absPath).then(() => toast.show(t("common.copied"), { variant: "success" })),
        });
      }
      const wsRel = target ? target.workspaceRelativePath : currentDir?.workspaceRelativePath;
      if (wsRel) {
        items.push({
          id: "copy-rel",
          group: "paths",
          label: t("menu.copyRelPath"),
          icon: "FileDiff",
          onPress: () => void copyText(wsRel).then(() => toast.show(t("common.copied"), { variant: "success" })),
        });
      }
      if (absPath && capabilities?.pathFlavor === "posix" && capabilities.hostname && isSafeSshHost(capabilities.hostname)) {
        const sshUri = formatSshUri({
          scheme: "sftp",
          host: capabilities.hostname,
          remotePath: absPath,
        });
        items.push({
          id: "copy-ssh-uri",
          group: "paths",
          label: t("menu.copySshUri"),
          icon: "Globe",
          onPress: () => void copyText(sshUri).then(() => toast.show(t("common.copied"), { variant: "success" })),
        });
      }
      if (absPath) {
        items.push({
          id: "copy-remote-locator",
          group: "paths",
          label: t("menu.copyRemoteLocator"),
          icon: "Link",
          onPress: () => {
            const locator = JSON.stringify({
              remoteHostId: host.id,
              remoteHostName: capabilities?.hostname ?? host.label,
              remotePath: absPath,
              remoteParentDir: dirPathForOps || undefined,
              remoteFlavor: capabilities?.pathFlavor ?? "posix",
              entryKind: target?.kind ?? "directory",
              action: "reveal",
            });
            void copyText(locator)
              .then(() => toast.show(t("common.copied"), { variant: "success" }))
              .catch(() => setManualLocatorModal(locator));
          },
        });
      }
      items.push({
        id: "bind-mount",
        group: "paths",
        label: t("menu.bindLocalMount"),
        icon: "HardDrive",
        onPress: () => void triggerBindLocalMount(dirPathForOps || absPath || "/"),
      });

      return items;
    },
    [
      capabilities?.hostname,
      capabilities?.pathFlavor,
      clipboard,
      currentDir,
      handleActivateEntry,
      handleDownload,
      handleDuplicateEntry,
      handlePasteClipboard,
      handleTrashEntries,
      handleUploadItems,
      host.id,
      host.label,
      openPaseoTerminal,
      revealMenuLabel,
      selectedParentCap,
      selectedParentPath,
      t,
      toast,
      triggerBindLocalMount,
      triggerDesktopAction,
    ],
  );

  // Active transfer summary bar (tracks skipped separately from committed!)
  const activeTransfers = transferItems.filter(
    (item) =>
      item.phase === "pending" ||
      item.phase === "transferring" ||
      item.phase === "committing" ||
      item.phase === "conflict",
  );
  const completedTransfers = transferItems.filter((item) => item.phase === "committed").length;
  const skippedTransfers = transferItems.filter((item) => item.phase === "skipped").length;
  const failedTransfers = transferItems.filter((item) => item.phase === "failed").length;
  const totalTransferBytes = transferItems.reduce((sum, i) => sum + i.totalBytes, 0);
  const doneTransferBytes = transferItems.reduce((sum, i) => sum + i.bytesTransferred, 0);
  const transferPercent =
    totalTransferBytes > 0 ? Math.min(100, Math.round((doneTransferBytes / totalTransferBytes) * 100)) : 0;
  const conflictItem = transferItems.find((item) => item.conflict);

  const visibleBreadcrumbs = useMemo(() => {
    const segs = currentDir?.breadcrumbs ?? [];
    if (segs.length <= 3 || panelWidth >= 560) return segs;
    return [segs[0], ...segs.slice(-2)];
  }, [currentDir?.breadcrumbs, panelWidth]);

  const handleLayout = (event: LayoutChangeEvent) => {
    const w = event.nativeEvent.layout.width;
    if (w > 0 && Math.abs(w - panelWidth) > 8) setPanelWidth(w);
  };

  const openInPaseoMarkdown =
    selectedStat?.canOpenInPaseo && selectedStat.workspaceRelativePath && selectedEntry
      ? `[${escapeMarkdownLinkLabel(selectedEntry.name)}](${encodeRelativePathForMarkdown(
          selectedStat.workspaceRelativePath,
        )})`
      : null;

  return (
    <View
      ref={containerRef as never}
      onLayout={handleLayout}
      style={{ flex: 1, backgroundColor: c.surface0, position: "relative" }}
    >
      {/* Top 36pt industrial toolbar */}
      <View
        style={{
          height: 36,
          flexDirection: "row",
          alignItems: "center",
          paddingHorizontal: 6,
          gap: 4,
          borderBottomWidth: 1,
          borderBottomColor: c.border,
          backgroundColor: c.surface1,
        }}
      >
        <Button
          theme={theme}
          label={t("nav.up")}
          icon="ArrowUp"
          iconOnly
          compact
          variant="ghost"
          disabled={!currentDir || currentDir.upBoundaryReason === "fs_root"}
          onPress={() => void handleGoUp()}
        />
        <Button
          theme={theme}
          label={t("nav.back")}
          icon="ChevronLeft"
          iconOnly
          compact
          variant="ghost"
          disabled={historyIndex <= 0}
          onPress={() => handleHistoryMove(-1)}
        />
        <Button
          theme={theme}
          label={t("nav.forward")}
          icon="ChevronRight"
          iconOnly
          compact
          variant="ghost"
          disabled={historyIndex < 0 || historyIndex >= history.length - 1}
          onPress={() => handleHistoryMove(1)}
        />

        {/* Individual clickable breadcrumb segments */}
        <View
          style={{
            flex: 1,
            flexDirection: "row",
            alignItems: "center",
            gap: 2,
            paddingHorizontal: 6,
            paddingVertical: 3,
            borderRadius: 4,
            borderWidth: 1,
            borderColor: c.border,
            backgroundColor: c.surface0,
            overflow: "hidden",
          }}
        >
          {visibleBreadcrumbs.map((seg, idx) => (
            <View key={seg.displayPath} style={{ flexDirection: "row", alignItems: "center", gap: 2 }}>
              {idx > 0 && visibleBreadcrumbs[idx - 1]?.label !== "/" ? <Text style={tx.muted}>/</Text> : null}
              <Pressable
                accessibilityRole="button"
                accessibilityLabel={seg.displayPath}
                onPress={() => {
                  if (!sessionId) return;
                  if (seg.authorized && seg.dirCap) {
                    void loadDirectory(sessionId, seg.dirCap);
                  } else if (capabilities?.allowWiderRootGrants) {
                    setGrantPrompt({ path: seg.displayPath });
                  } else {
                    toast.error(t("nav.permissionDenied"));
                  }
                }}
                style={({ pressed }) => ({
                  paddingHorizontal: 3,
                  paddingVertical: 1,
                  borderRadius: 3,
                  backgroundColor: pressed ? c.surface2 : "transparent",
                })}
              >
                <Text
                  numberOfLines={1}
                  style={[
                    tx.mono,
                    {
                      fontSize: 11,
                      maxWidth: 105,
                      color: seg.authorized ? c.foreground : c.foregroundMuted,
                    },
                  ]}
                >
                  {seg.label}
                </Text>
              </Pressable>
            </View>
          ))}
        </View>

        <Button
          theme={theme}
          label={t("nav.roots")}
          icon="FolderTree"
          iconOnly
          compact
          variant="ghost"
          onPress={() => setRootsMenuOpen(true)}
        />

        {currentDir ? (
          <Badge
            theme={theme}
            label={currentDir.mode === "write" ? t("nav.readWriteBadge") : t("nav.readOnlyBadge")}
            tone={currentDir.mode === "write" ? "accent" : "warning"}
          />
        ) : null}

        <Button
          theme={theme}
          label={t("nav.refresh")}
          icon="RefreshCw"
          iconOnly
          compact
          variant="ghost"
          onPress={refreshCurrent}
        />
        <Button
          theme={theme}
          label={t("toolbar.more")}
          icon="MoreVertical"
          iconOnly
          compact
          variant="ghost"
          onPress={() => setToolbarMenuOpen(true)}
        />
      </View>

      {/* Optional inline filter bar */}
      {filterOpen ? (
        <View
          style={{
            flexDirection: "row",
            alignItems: "center",
            gap: 6,
            paddingHorizontal: 8,
            paddingVertical: 5,
            borderBottomWidth: 1,
            borderBottomColor: c.border,
            backgroundColor: c.surface1,
          }}
        >
          <Icon name="Filter" size={13} color={c.foregroundMuted} />
          <TextInput
            value={filterText}
            onChangeText={setFilterText}
            placeholder={t("toolbar.filterPlaceholder")}
            placeholderTextColor={c.foregroundMuted}
            autoFocus
            style={{ flex: 1, color: c.foreground, fontSize: 12, paddingVertical: 2 }}
          />
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={t("dialogs.close")}
            onPress={() => {
              setFilterText("");
              setFilterOpen(false);
            }}
            hitSlop={6}
          >
            <Icon name="X" size={13} color={c.foregroundMuted} />
          </Pressable>
        </View>
      ) : null}

      {/* Optional recursive search bar */}
      {searchOpen ? (
        <View
          style={{
            gap: 6,
            paddingHorizontal: 8,
            paddingVertical: 6,
            borderBottomWidth: 1,
            borderBottomColor: c.border,
            backgroundColor: c.surface1,
          }}
        >
          <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
            <Icon name="Search" size={13} color={c.accent} />
            <TextInput
              value={searchQuery}
              onChangeText={setSearchQuery}
              placeholder={t("toolbar.searchPlaceholder")}
              placeholderTextColor={c.foregroundMuted}
              onSubmitEditing={() => void handleStartSearch()}
              style={{ flex: 1, color: c.foreground, fontSize: 12, paddingVertical: 2 }}
            />
            {searchMeta.running && searchJobId && sessionId ? (
              <Button
                theme={theme}
                label={t("common.stopSearch")}
                compact
                variant="danger"
                onPress={cancelActiveSearch}
              />
            ) : (
              <Button
                theme={theme}
                label={t("dialogs.confirm")}
                compact
                variant="primary"
                onPress={() => void handleStartSearch()}
              />
            )}
            <Pressable
              accessibilityRole="button"
              accessibilityLabel={t("dialogs.close")}
              onPress={() => {
                cancelActiveSearch();
                setSearchOpen(false);
                setSearchJobId(null);
                setSearchHits([]);
                setSearchNextCursor(null);
              }}
              hitSlop={6}
            >
              <Icon name="X" size={13} color={c.foregroundMuted} />
            </Pressable>
          </View>
          {searchJobId ? (
            <Text style={tx.muted}>
              {searchMeta.running
                ? t("common.searchScanning", { scanned: searchMeta.scanned, found: searchHits.length })
                : t("common.searchDone", { scanned: searchMeta.scanned, found: searchHits.length })}
              {searchMeta.truncated ? ` · ${t("common.searchTruncated")}` : ""}
            </Text>
          ) : null}
        </View>
      ) : null}

      {errorMsg ? (
        <View style={{ padding: 8 }}>
          <Banner theme={theme} tone="danger" icon="AlertCircle" message={errorMsg} />
        </View>
      ) : null}

      {/* Main content area: tree + optional wide inspector */}
      <View style={{ flex: 1, flexDirection: "row" }}>
        <View style={{ flex: 1 }}>
          {loading && entries.length === 0 ? (
            <Loading />
          ) : searchOpen && searchJobId ? (
            <FlatList
              data={searchHits}
              keyExtractor={(hit) => hit.entry.id}
              renderItem={({ item: hit }) => (
                <Pressable
                  onPress={() => void handleActivateEntry(hit.entry, hit.parentDisplayPath, hit.parentCap)}
                  style={{
                    paddingHorizontal: 10,
                    paddingVertical: 6,
                    borderBottomWidth: 1,
                    borderBottomColor: c.border,
                    backgroundColor: selectedEntry?.id === hit.entry.id ? c.surface2 : "transparent",
                    gap: 2,
                  }}
                >
                  <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                    <Icon name={entryIconName(hit.entry)} size={13} color={c.accent} />
                    <Text numberOfLines={1} style={[tx.body, { flex: 1, fontWeight: "600" }]}>
                      {hit.entry.name}
                    </Text>
                    <Pressable
                      accessibilityRole="button"
                      accessibilityLabel={`${t("menu.title")}: ${hit.entry.name}`}
                      onPress={(e) => {
                        e.stopPropagation?.();
                        setSelectedEntry(hit.entry);
                        setSelectedParentPath(hit.parentDisplayPath);
                        setSelectedParentCap(hit.parentCap);
                        setMenuTarget(hit.entry);
                        setMenuOpen(true);
                      }}
                      hitSlop={6}
                      style={{ padding: 2 }}
                    >
                      <Icon name="MoreHorizontal" size={13} color={c.foregroundMuted} />
                    </Pressable>
                  </View>
                  <Text numberOfLines={1} style={tx.monoMuted}>
                    {hit.relativePath}
                  </Text>
                </Pressable>
              )}
              ListEmptyComponent={
                <View style={{ padding: 16 }}>
                  <Text style={tx.muted}>{t("common.noMatches")}</Text>
                </View>
              }
              ListFooterComponent={
                searchNextCursor ? (
                  <View style={{ padding: 8, alignItems: "center" }}>
                    <Button
                      theme={theme}
                      label={t("common.loadMore")}
                      compact
                      onPress={() => void handleLoadMoreSearchHits()}
                    />
                  </View>
                ) : null
              }
            />
          ) : (
            <FlatList
              data={entries}
              keyExtractor={(item) => item.id}
              ListHeaderComponent={
                currentDir && currentDir.upBoundaryReason !== "fs_root" ? (
                  <Pressable
                    accessibilityRole="button"
                    accessibilityLabel={t("nav.upRow")}
                    onPress={() => void handleGoUp()}
                    style={({ pressed }) => ({
                      height: layout.compact ? 38 : 28,
                      flexDirection: "row",
                      alignItems: "center",
                      paddingHorizontal: 10,
                      gap: 7,
                      borderBottomWidth: 1,
                      borderBottomColor: c.border,
                      backgroundColor: pressed ? c.surface2 : c.surface0,
                    })}
                  >
                    <Icon name="CornerLeftUp" size={13} color={c.accent} />
                    <Text numberOfLines={1} style={[tx.monoMuted, { flex: 1 }]}>
                      {t("nav.upRow")}
                    </Text>
                    {currentDir.upBoundaryReason === "grant_boundary" ? (
                      <Badge theme={theme} label={t("nav.lockedBadge")} tone="warning" />
                    ) : null}
                  </Pressable>
                ) : null
              }
              renderItem={({ item }) => {
                const isDirRow =
                  item.kind === "directory" || (item.kind === "link" && item.linkTargetKind === "directory");
                return (
                  <TreeRow
                    entry={item}
                    selected={selectedEntry?.id === item.id}
                    dropHovered={hoveredDropDir?.id === item.id}
                    compact={layout.compact}
                    showColumns={showColumns}
                    theme={theme}
                    menuButtonLabel={`${t("menu.title")}: ${item.name}`}
                    linkKindLabel={item.linkTargetKind ? t(linkKindLabelKey(item.linkTargetKind)) : undefined}
                    onSelect={() => {
                      setSelectedEntry(item);
                      setSelectedParentPath(currentDir?.displayPath ?? null);
                      setSelectedParentCap(currentDir?.dir ?? null);
                    }}
                    onActivate={() => void handleActivateEntry(item)}
                    onOpenMenu={() => {
                      setMenuTarget(item);
                      setMenuOpen(true);
                    }}
                    onDragHoverChange={
                      isDirRow
                        ? (hovered) => {
                            if (hovered) {
                              const next = { id: item.id, displayPath: item.displayPath };
                              hoveredDropDirRef.current = next;
                              setHoveredDropDir(next);
                            } else if (hoveredDropDirRef.current?.id === item.id) {
                              hoveredDropDirRef.current = null;
                              setHoveredDropDir(null);
                            }
                          }
                        : undefined
                    }
                  />
                );
              }}
              ListEmptyComponent={
                <View style={{ padding: 16 }}>
                  <Text style={tx.muted}>{filterText.trim() ? t("common.noMatches") : t("common.emptyDir")}</Text>
                </View>
              }
              ListFooterComponent={
                nextCursor && sessionId && currentDir ? (
                  <View style={{ padding: 8, alignItems: "center" }}>
                    <Button
                      theme={theme}
                      label={t("common.loadMore")}
                      compact
                      onPress={() =>
                        void loadDirectory(sessionId, currentDir.dir, {
                          cursor: nextCursor,
                          append: true,
                          pushHistory: false,
                        })
                      }
                    />
                  </View>
                ) : null
              }
            />
          )}
        </View>

        {/* Wide workspace right-hand Inspector & Preview pane */}
        {showInspector ? (
          <View
            style={{
              width: 300,
              borderLeftWidth: 1,
              borderLeftColor: c.border,
              backgroundColor: c.surface1,
              padding: 12,
              gap: 10,
            }}
          >
            <Text style={tx.microLabel}>{t("preview.title")}</Text>
            {selectedEntry ? (
              <ScrollView style={{ flex: 1 }}>
                <View style={{ gap: 8 }}>
                  <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                    <Icon name={entryIconName(selectedEntry)} size={16} color={c.accent} />
                    <Text numberOfLines={2} style={[tx.title, { flex: 1 }]}>
                      {selectedEntry.name}
                    </Text>
                  </View>
                  <Text style={tx.monoMuted}>{selectedEntry.displayPath}</Text>
                  <Divider theme={theme} />
                  <View style={{ gap: 4 }}>
                    <Text style={tx.muted}>
                      {t("preview.kind")}: {t(entryKindLabelKey(selectedEntry.kind))}
                      {selectedEntry.linkTargetKind ? ` → ${t(linkKindLabelKey(selectedEntry.linkTargetKind))}` : ""}
                    </Text>
                    <Text style={tx.monoMuted}>
                      {t("preview.size")}: {formatByteSize(selectedEntry.size)}
                    </Text>
                    <Text style={tx.monoMuted}>
                      {t("preview.modified")}: {formatShortDate(selectedEntry.modifiedAt)}
                    </Text>
                    <Text style={tx.monoMuted}>
                      {t("preview.permissions")}: {selectedEntry.permissions}
                    </Text>
                  </View>

                  {openInPaseoMarkdown ? (
                    <View
                      style={{
                        borderWidth: 1,
                        borderColor: c.border,
                        borderRadius: 5,
                        padding: 8,
                        backgroundColor: c.surface0,
                        gap: 4,
                      }}
                    >
                      <Text style={tx.muted}>{t("preview.openLinkHint")}</Text>
                      <Markdown>{openInPaseoMarkdown}</Markdown>
                    </View>
                  ) : null}

                  <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                    <Button
                      theme={theme}
                      label={revealMenuLabel}
                      icon="FolderSearch"
                      compact
                      onPress={() => void triggerDesktopAction(selectedEntry, "reveal")}
                    />
                    <Button
                      theme={theme}
                      label={t("menu.openPaseoTerminal", { host: host.label })}
                      icon="Terminal"
                      compact
                      onPress={() =>
                        void openPaseoTerminal(
                          selectedEntry.kind === "directory"
                            ? selectedEntry.displayPath
                            : (selectedParentPath ?? currentDir?.displayPath ?? selectedEntry.displayPath),
                        )
                      }
                    />
                  </View>

                  <Divider theme={theme} />
                  {previewLoading ? (
                    <Text style={tx.muted}>{t("preview.loading")}</Text>
                  ) : previewData && previewData.mode !== "unsupported" ? (
                    <View style={{ gap: 4 }}>
                      {previewData.truncated ? (
                        <Text style={tx.muted}>
                          {t("preview.truncated", {
                            shown: formatByteSize(previewData.bytesRead),
                            total: formatByteSize(previewData.totalSize),
                          })}
                        </Text>
                      ) : null}
                      <View
                        style={{
                          borderWidth: 1,
                          borderColor: c.border,
                          borderRadius: 5,
                          padding: 8,
                          backgroundColor: c.surface0,
                        }}
                      >
                        <Text selectable style={[tx.mono, { fontSize: 10 }]}>
                          {previewData.content}
                        </Text>
                      </View>
                    </View>
                  ) : (
                    <Text style={tx.muted}>{previewData?.reason ?? t("preview.unsupported")}</Text>
                  )}
                </View>
              </ScrollView>
            ) : (
              <Text style={tx.muted}>{t("preview.empty")}</Text>
            )}
          </View>
        ) : null}
      </View>

      {/* Single-row transfer status strip when work is present */}
      {transferItems.length > 0 ? (
        <Pressable
          onPress={() => setTransfersOpen(true)}
          style={{
            height: 30,
            flexDirection: "row",
            alignItems: "center",
            paddingHorizontal: 8,
            gap: 8,
            borderTopWidth: 1,
            borderTopColor: c.border,
            backgroundColor: c.surface1,
          }}
        >
          <Icon
            name={activeTransfers.length > 0 ? "ArrowUpDown" : "CheckCircle2"}
            size={13}
            color={conflictItem ? c.statusWarning : activeTransfers.length > 0 ? c.accent : c.statusSuccess}
          />
          <Text numberOfLines={1} style={[tx.mono, { flex: 1 }]}>
            {activeTransfers.length > 0
              ? t("transfer.activeSummary", {
                  active: activeTransfers.length,
                  done: completedTransfers,
                  total: transferItems.length,
                  percent: transferPercent,
                })
              : t("transfer.idleSummary", {
                  done: completedTransfers,
                  skipped: skippedTransfers,
                  failed: failedTransfers,
                })}
          </Text>
          {conflictItem ? <Badge theme={theme} label={t("transfer.conflictTitle")} tone="warning" /> : null}
        </Pressable>
      ) : null}

      {/* Drag-and-drop overlay showing the actual hovered folder or current directory */}
      {dragActive ? (
        <View
          pointerEvents="none"
          style={{
            position: "absolute",
            top: 4,
            left: 4,
            right: 4,
            bottom: 4,
            borderWidth: 2,
            borderStyle: "dashed",
            borderColor: c.accent,
            borderRadius: 6,
            backgroundColor: c.surface1,
            opacity: 0.94,
            alignItems: "center",
            justifyContent: "center",
            padding: 16,
            gap: 6,
          }}
        >
          <Icon name="UploadCloud" size={28} color={c.accent} />
          <Text style={tx.title}>{t("transfer.dropOverlayTitle")}</Text>
          <Text numberOfLines={2} style={tx.monoMuted}>
            {t("transfer.dropOverlayTarget", {
              host: host.label,
              path: hoveredDropDir?.displayPath ?? currentDir?.displayPath ?? "",
            })}
          </Text>
        </View>
      ) : null}

      {/* Entry right-click / overflow context menu */}
      <ActionMenuModal
        theme={theme}
        open={menuOpen}
        title={menuTarget?.name ?? t("menu.title")}
        subtitle={menuTarget?.displayPath ?? currentDir?.displayPath}
        items={buildEntryMenuItems(menuTarget)}
        onClose={() => setMenuOpen(false)}
      />

      {/* Toolbar overflow menu */}
      <ActionMenuModal
        theme={theme}
        open={toolbarMenuOpen}
        title={t("toolbar.more")}
        subtitle={`${host.label} · ${currentDir?.displayPath ?? ""}`}
        items={[
          ...(isWebPlatform()
            ? [
                {
                  id: "tb-upload-files",
                  group: "transfer",
                  label: t("toolbar.uploadFiles"),
                  icon: "Upload",
                  onPress: () =>
                    void pickLocalFiles({ directory: false }).then((picked) => handleUploadItems(picked)),
                },
                {
                  id: "tb-upload-folder",
                  group: "transfer",
                  label: t("toolbar.uploadFolder"),
                  icon: "FolderUp",
                  onPress: () =>
                    void pickLocalFiles({ directory: true }).then((picked) => handleUploadItems(picked)),
                },
              ]
            : []),
          {
            id: "tb-new-file",
            group: "create",
            label: t("toolbar.newFile"),
            icon: "FilePlus",
            onPress: () => currentDir && setCreateDialog({ kind: "file", parentCap: currentDir.dir }),
          },
          {
            id: "tb-new-folder",
            group: "create",
            label: t("toolbar.newFolder"),
            icon: "FolderPlus",
            onPress: () => currentDir && setCreateDialog({ kind: "directory", parentCap: currentDir.dir }),
          },
          {
            id: "tb-filter",
            group: "find",
            label: t("toolbar.filterPlaceholder"),
            icon: "Filter",
            onPress: () => setFilterOpen((v) => !v),
          },
          {
            id: "tb-search",
            group: "find",
            label: t("toolbar.searchRecursive"),
            icon: "Search",
            onPress: () => {
              setSearchOpen((v) => {
                if (v) cancelActiveSearch();
                return !v;
              });
            },
          },
          {
            id: "tb-hidden",
            group: "view",
            label: showHidden ? t("toolbar.hideHidden") : t("toolbar.showHidden"),
            icon: showHidden ? "EyeOff" : "Eye",
            onPress: () => {
              userToggledViewRef.current = true;
              setShowHidden((v) => !v);
            },
          },
          {
            id: "tb-sort",
            group: "view",
            label: t("toolbar.sortBy", {
              field:
                sortField === "name"
                  ? t("toolbar.sortName")
                  : sortField === "modified"
                    ? t("toolbar.sortModified")
                    : t("toolbar.sortSize"),
            }),
            icon: "ArrowUpDown",
            onPress: () => {
              userToggledViewRef.current = true;
              const order: SortField[] = ["name", "modified", "size"];
              const next = order[(order.indexOf(sortField) + 1) % order.length];
              setSortField(next);
              setSortDirection(next === "name" ? "asc" : "desc");
            },
          },
          {
            id: "tb-paseo-term",
            group: "tools",
            label: t("menu.openPaseoTerminal", { host: host.label }),
            icon: "Terminal",
            onPress: () => currentDir && void openPaseoTerminal(currentDir.displayPath),
          },
          {
            id: "tb-reveal",
            group: "tools",
            label: revealMenuLabel,
            icon: "FolderSearch",
            onPress: () => void triggerDesktopAction(null, "reveal"),
          },
          {
            id: "tb-trash",
            group: "tools",
            label: t("toolbar.trash"),
            icon: "Trash2",
            onPress: () => setTrashOpen(true),
          },
          {
            id: "tb-connections",
            group: "tools",
            label: t("nav.mounts"),
            icon: "HardDrive",
            onPress: () => openScreen({ screenId: "connections" }),
          },
        ]}
        onClose={() => setToolbarMenuOpen(false)}
      />

      {/* Roots, recent paths, and quick jumps modal */}
      <Modal title={t("nav.roots")} open={rootsMenuOpen} onOpenChange={setRootsMenuOpen}>
        <Modal.Content>
          <ScrollView style={{ maxHeight: 420 }}>
            <View style={{ gap: 10 }}>
              <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                {workspaceRoot && sessionId ? (
                  <Button
                    theme={theme}
                    label={t("nav.workspaceRoot")}
                    icon="FolderGit2"
                    compact
                    onPress={() => {
                      setRootsMenuOpen(false);
                      void callRootsOpen({ session: sessionId, rootId: workspaceRoot.rootId }).then((dir) =>
                        loadDirectory(sessionId, dir.dir),
                      );
                    }}
                  />
                ) : null}
                {capabilities?.homePath ? (
                  <Button
                    theme={theme}
                    label={t("nav.home")}
                    icon="Home"
                    compact
                    onPress={() => {
                      setRootsMenuOpen(false);
                      void handleNavigateToPath(capabilities.homePath!);
                    }}
                  />
                ) : null}
                <Button
                  theme={theme}
                  label={t("nav.mounts")}
                  icon="HardDrive"
                  compact
                  onPress={() => {
                    setRootsMenuOpen(false);
                    openScreen({ screenId: "connections" });
                  }}
                />
              </View>

              <Divider theme={theme} />
              <Text style={tx.microLabel}>{t("nav.roots")}</Text>
              {roots.map((r) => (
                <View
                  key={r.rootId}
                  style={{
                    flexDirection: "row",
                    alignItems: "center",
                    gap: 6,
                    paddingVertical: 4,
                  }}
                >
                  <Pressable
                    onPress={() => {
                      setRootsMenuOpen(false);
                      if (sessionId) {
                        void callRootsOpen({ session: sessionId, rootId: r.rootId }).then((dir) =>
                          loadDirectory(sessionId, dir.dir),
                        );
                      }
                    }}
                    style={{ flex: 1 }}
                  >
                    <Text numberOfLines={1} style={[tx.body, { fontWeight: "600" }]}>
                      {r.label}
                    </Text>
                    <Text numberOfLines={1} style={tx.monoMuted}>
                      {r.displayPath}
                    </Text>
                  </Pressable>
                  <Badge
                    theme={theme}
                    label={r.mode === "write" ? t("nav.readWriteBadge") : t("nav.readOnlyBadge")}
                    tone={r.mode === "write" ? "accent" : "warning"}
                  />
                  {r.removable && sessionId ? (
                    <Button
                      theme={theme}
                      label={t("nav.revoke")}
                      icon="X"
                      iconOnly
                      compact
                      variant="danger"
                      onPress={() => {
                        void callRootsRevoke({ session: sessionId, rootId: r.rootId }).then((res) =>
                          setRoots(res.roots),
                        );
                      }}
                    />
                  ) : null}
                </View>
              ))}

              {/* Consent-aware Recent Directories */}
              {prefsReady && prefRememberRecents ? (
                <>
                  <Divider theme={theme} />
                  <Text style={tx.microLabel}>{t("nav.recent")}</Text>
                  {recentPaths.length === 0 ? (
                    <Text style={tx.muted}>{t("nav.noRecents")}</Text>
                  ) : (
                    recentPaths.map((recentPath) => (
                      <Pressable
                        key={recentPath}
                        onPress={() => {
                          setRootsMenuOpen(false);
                          void handleNavigateToPath(recentPath);
                        }}
                        style={({ pressed }) => ({
                          paddingHorizontal: 6,
                          paddingVertical: 5,
                          borderRadius: 4,
                          backgroundColor: pressed ? c.surface2 : "transparent",
                        })}
                      >
                        <Text numberOfLines={1} style={tx.monoMuted}>
                          {recentPath}
                        </Text>
                      </Pressable>
                    ))
                  )}
                </>
              ) : null}
            </View>
          </ScrollView>
        </Modal.Content>
      </Modal>

      {/* Parent / wider root grant confirmation modal */}
      <Modal
        title={t("nav.grantRequiredTitle")}
        open={Boolean(grantPrompt)}
        onOpenChange={(open) => !open && setGrantPrompt(null)}
      >
        <Modal.Content>
          <View style={{ gap: 12 }}>
            <Text style={tx.body}>
              {t("nav.grantRequiredBody", { path: grantPrompt?.path ?? "" })}
            </Text>
            <View style={{ flexDirection: "row", justifyContent: "flex-end", gap: 8, flexWrap: "wrap" }}>
              <Button theme={theme} label={t("dialogs.cancel")} variant="ghost" onPress={() => setGrantPrompt(null)} />
              <Button
                theme={theme}
                label={t("nav.grantRead")}
                onPress={() => grantPrompt && void handleGrantAndNavigate(grantPrompt.path, "read")}
              />
              <Button
                theme={theme}
                label={t("nav.grantReadWrite")}
                variant="primary"
                onPress={() => grantPrompt && void handleGrantAndNavigate(grantPrompt.path, "write")}
              />
            </View>
          </View>
        </Modal.Content>
      </Modal>

      {/* Preview modal on narrow Explorer docks */}
      <Modal
        title={selectedEntry?.name ?? t("preview.title")}
        open={previewModalOpen && !showInspector}
        onOpenChange={setPreviewModalOpen}
      >
        <Modal.Content>
          <View style={{ gap: 10 }}>
            {openInPaseoMarkdown ? (
              <View style={{ gap: 4 }}>
                <Text style={tx.muted}>{t("preview.openLinkHint")}</Text>
                <Markdown>{openInPaseoMarkdown}</Markdown>
              </View>
            ) : null}
            {previewLoading ? (
              <Text style={tx.muted}>{t("preview.loading")}</Text>
            ) : previewData && previewData.mode !== "unsupported" ? (
              <ScrollView style={{ maxHeight: 380 }}>
                <Text selectable style={[tx.mono, { fontSize: 11 }]}>
                  {previewData.content}
                </Text>
              </ScrollView>
            ) : (
              <Text style={tx.muted}>{previewData?.reason ?? t("preview.unsupported")}</Text>
            )}
          </View>
        </Modal.Content>
      </Modal>

      {/* Create file/folder dialog */}
      {createDialog ? (
        <InputDialog
          theme={theme}
          open
          title={createDialog.kind === "directory" ? t("dialogs.newFolderTitle") : t("dialogs.newFileTitle")}
          placeholder={t("dialogs.namePlaceholder")}
          confirmLabel={t("dialogs.create")}
          cancelLabel={t("dialogs.cancel")}
          onConfirm={(name) => void handleCreateSubmit(name)}
          onClose={() => setCreateDialog(null)}
        />
      ) : null}

      {/* Rename dialog */}
      {renameDialog ? (
        <InputDialog
          theme={theme}
          open
          title={t("dialogs.renameTitle", { name: renameDialog.name })}
          placeholder={t("dialogs.namePlaceholder")}
          initialValue={renameDialog.name}
          confirmLabel={t("dialogs.rename")}
          cancelLabel={t("dialogs.cancel")}
          onConfirm={(name) => void handleRenameSubmit(name)}
          onClose={() => setRenameDialog(null)}
        />
      ) : null}

      <TrashModal
        theme={theme}
        open={trashOpen}
        session={sessionId}
        roots={roots}
        onClose={() => setTrashOpen(false)}
        onMutated={refreshCurrent}
      />

      <TransferQueueModal
        theme={theme}
        open={transfersOpen}
        items={transferItems}
        onCancel={(id) => queue.cancel(id)}
        onClearDone={() => queue.clearCompleted()}
        onClose={() => setTransfersOpen(false)}
      />

      {/* Manual locator copy fallback when browser clipboard is unavailable */}
      <Modal
        title={t("connections.manualCopyLocatorTitle")}
        open={Boolean(manualLocatorModal)}
        onOpenChange={(open) => !open && setManualLocatorModal(null)}
      >
        <Modal.Content>
          <View style={{ gap: 10 }}>
            <Text style={tx.muted}>{t("connections.manualCopyLocatorHint")}</Text>
            <View
              style={{
                borderWidth: 1,
                borderColor: c.border,
                borderRadius: 5,
                padding: 8,
                backgroundColor: c.surface0,
              }}
            >
              <Text selectable style={[tx.mono, { fontSize: 11 }]}>
                {manualLocatorModal ?? ""}
              </Text>
            </View>
            <View style={{ flexDirection: "row", justifyContent: "flex-end" }}>
              <Button
                theme={theme}
                label={t("dialogs.close")}
                variant="primary"
                onPress={() => setManualLocatorModal(null)}
              />
            </View>
          </View>
        </Modal.Content>
      </Modal>
    </View>
  );
}
