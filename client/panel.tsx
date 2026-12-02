import type { PluginWorkspacePanelProps } from "@getpaseo/plugin/client";
import { useHosts, useRpc, useSettings, useTabState, useTranslation, useWorkspace } from "@getpaseo/plugin/client";
import {
  copyText,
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
  clipboardPaste,
  desktopExecute,
  dirList,
  dirParent,
  dirResolvePath,
  entryCopy,
  entryCreate,
  entryDeletePermanent,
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
import { dirnameForFlavor, formatByteSize, formatNativeFileMarkdownLink, matchRemotePrefix } from "../shared/frames";
import {
  DEFAULT_PANEL_TAB_STATE,
  deviceSettingsDefinition,
  PanelTabStateSchema,
  type BreadcrumbSegment,
  type DesktopActionKind,
  type DesktopCandidate,
  type DirectoryContext,
  type EntryKind,
  type FileEntry,
  type HostCapabilities,
  type LinkTargetKind,
  type MountMapping,
  type PlatformFlavor,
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
import { QuickMountBindModal } from "./connections";
import { randomUuidClient } from "./crypto";
import { setSharedCompareSource, setWorkspaceCompareRequest, useSharedCompareSource } from "./editor";
import {
  autoMaterializeMountMappings,
  getBridgeLastMountScanAtMs,
  hasPositiveDesktopLocalitySync,
  isDesktopTargetLocallyAuthorizedLive,
  resolveDesktopExecutionTarget,
} from "./local-desktop";
import { messages } from "./messages";
import { executeCrossHostEntryTransfer, StagedClipboardBrowserFile, useTransferQueue } from "./transfers";
import {
  Badge,
  Banner,
  Button,
  ConfirmDialog,
  Divider,
  FloatingContextMenu,
  useText,
  type ActionMenuItem,
} from "./ui";
import {
  acquireSaveTargetOnGesture,
  attachContainerContextMenu,
  attachDropAndPasteTarget,
  attachElementTitle,
  attachPanelContextMenuGuard,
  attachRowWebHandlers,
  attachTreeKeyboardHandler,
  canDropInternalPayload,
  computeVisibleBreadcrumbs,
  detectClientMacLike,
  extractHtmlDataImageItem,
  findDesktopHostBridgeById,
  getSharedFileClipboard,
  isWebPlatform,
  listDesktopHostBridges,
  makeTextClipboardUploadItem,
  notifyWorkspaceFsMutated,
  pickLocalFiles,
  readAsyncSystemClipboard,
  readStoredJson,
  rememberHostCapabilitiesMeta,
  resolveEntryVisual,
  resolveWorkspaceTabFilePath,
  scrollElementIntoViewNearest,
  setSharedFileClipboard,
  subscribeActiveWorkspaceFile,
  subscribeDesktopMappingsChanged,
  subscribeSharedFileClipboard,
  subscribeWorkspaceFsMutated,
  syncSystemClipboardText,
  toContainerRelativeCoords,
  triggerNativeFileAnchorClick,
  writeStoredJson,
  type DroppedUploadItem,
  type ExtractedClipboardPayload,
  type InternalDragPayload,
  type RegisteredDesktopHostBridge,
  type SharedFileClipboardState,
} from "./web";

const PARENT_DROP_TARGET_ID = "__fileport_parent_drop__";

function normalizePathForCompare(raw: string): string {
  const trimmed = raw.trim().replaceAll("\\", "/").replace(/\/+$/, "");
  return trimmed.length > 0 ? trimmed : "/";
}

/**
 * Returns true when at least one enabled saved/auto-materialized local mount mapping on the active
 * desktop host already covers `remotePath` for `remoteHostId`.
 */
export function hasConfiguredMountForPath(
  mappings: readonly MountMapping[],
  remoteHostId: string,
  remotePath: string,
  remoteFlavor: PlatformFlavor = "posix",
): boolean {
  if (!remoteHostId || !remotePath) return false;
  return mappings.some(
    (mapping) =>
      mapping.enabled !== false &&
      mapping.remoteHostId === remoteHostId &&
      Boolean(mapping.localPrefix?.trim()) &&
      matchRemotePrefix(mapping.remotePrefix, remotePath, remoteFlavor).matched,
  );
}

interface ParentGrantPrompt {
  path: string;
}

interface DropTargetDir {
  id: string;
  displayPath: string;
}

interface ExpandedDirBranch {
  dirCap: string;
  displayPath: string;
  loading: boolean;
  loadingMore?: boolean;
  items: FileEntry[];
  nextCursor: string | null;
  branchGen: number;
  querySig: string;
}

interface InlineCreateState {
  kind: "file" | "directory";
  parentCap: string;
  parentPath: string;
  depth: number;
}

interface FloatingMenuState {
  anchor: { x: number; y: number };
  target: FileEntry | null;
  parentPath: string;
  parentCap: string;
}

interface PendingDesktopRequest {
  target: FileEntry | null;
  action: DesktopActionKind;
  parentPath: string;
  parentCap: string;
}

type VisibleTreeNode =
  | {
      kind: "entry";
      key: string;
      entry: FileEntry;
      depth: number;
      parentPath: string;
      parentCap: string;
      isFolderLike: boolean;
      isExpanded: boolean;
    }
  | {
      kind: "inline-create";
      key: string;
      createKind: "file" | "directory";
      depth: number;
      parentPath: string;
      parentCap: string;
    }
  | {
      kind: "loading";
      key: string;
      depth: number;
    }
  | {
      kind: "load-more-branch";
      key: string;
      dirPath: string;
      dirCap: string;
      cursor: string;
      depth: number;
      loading: boolean;
    };

function isFolderLikeEntry(entry: FileEntry): boolean {
  return entry.kind === "directory" || (entry.kind === "link" && entry.linkTargetKind === "directory");
}

function TreeIndentGuides({ depth, borderColor }: { depth: number; borderColor: string }) {
  if (depth <= 0) return null;
  const cols: number[] = [];
  for (let i = 0; i < depth; i += 1) cols.push(i);
  return (
    <View style={{ flexDirection: "row", alignSelf: "stretch" }}>
      {cols.map((i) => (
        <View
          key={i}
          style={{
            width: 14,
            alignItems: "center",
            justifyContent: "center",
          }}
        >
          <View
            style={{
              width: 1,
              flex: 1,
              backgroundColor: borderColor,
              opacity: 0.45,
            }}
          />
        </View>
      ))}
    </View>
  );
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

function InlineNameRow({
  depth,
  icon,
  svgIcon,
  iconColor,
  initialValue,
  placeholder,
  theme,
  onCommit,
  onCancel,
}: {
  depth: number;
  icon?: string;
  svgIcon?: { svg: string };
  iconColor?: string;
  initialValue: string;
  placeholder: string;
  theme: PluginWorkspacePanelProps["theme"];
  onCommit(value: string): void;
  onCancel(): void;
}) {
  const c = theme.colors;
  const [draft, setDraft] = useState(initialValue);
  const committedRef = useRef(false);

  const submit = () => {
    if (committedRef.current) return;
    const trimmed = draft.trim();
    if (!trimmed) {
      committedRef.current = true;
      onCancel();
      return;
    }
    committedRef.current = true;
    onCommit(trimmed);
  };

  return (
    <View
      style={{
        height: 28,
        marginHorizontal: 4,
        borderRadius: 5,
        flexDirection: "row",
        alignItems: "center",
        paddingLeft: 6,
        paddingRight: 6,
        gap: 6,
        backgroundColor: c.surface2,
        borderWidth: 1,
        borderColor: c.accent,
      }}
    >
      <TreeIndentGuides depth={depth} borderColor={c.border} />
      {svgIcon ? (
        <Icon icon={svgIcon} size={15} color={iconColor ?? c.accent} />
      ) : (
        <Icon name={icon ?? "File"} size={14} color={iconColor ?? c.accent} />
      )}
      <TextInput
        value={draft}
        onChangeText={setDraft}
        placeholder={placeholder}
        placeholderTextColor={c.foregroundMuted}
        autoFocus
        selectTextOnFocus
        onSubmitEditing={submit}
        onBlur={() => {
          if (!committedRef.current) onCancel();
        }}
        style={{
          flex: 1,
          height: 21,
          paddingHorizontal: 6,
          paddingVertical: 1,
          borderWidth: 1,
          borderColor: c.border,
          borderRadius: 4,
          color: c.foreground,
          backgroundColor: c.surface0,
          fontSize: 12,
        }}
      />
      <Pressable
        accessibilityRole="button"
        accessibilityLabel="Confirm"
        onPress={submit}
        hitSlop={4}
        style={{ padding: 2 }}
      >
        <Icon name="Check" size={13} color={c.statusSuccess} />
      </Pressable>
      <Pressable
        accessibilityRole="button"
        accessibilityLabel="Cancel"
        onPress={() => {
          committedRef.current = true;
          onCancel();
        }}
        hitSlop={4}
        style={{ padding: 2 }}
      >
        <Icon name="X" size={13} color={c.foregroundMuted} />
      </Pressable>
    </View>
  );
}

function UpDropRow({
  label,
  parentHint,
  lockedLabel,
  locked,
  compact,
  dropHovered,
  theme,
  onPress,
  onDragHoverChange,
  canAcceptInternalDrop,
}: {
  label: string;
  parentHint?: string;
  lockedLabel: string;
  locked: boolean;
  compact: boolean;
  dropHovered: boolean;
  theme: PluginWorkspacePanelProps["theme"];
  onPress(): void;
  onDragHoverChange?(hovered: boolean): void;
  canAcceptInternalDrop?(payload: InternalDragPayload): boolean;
}) {
  const c = theme.colors;
  const tx = useText(theme);
  const rowRef = useRef<unknown>(null);
  const [hovered, setHovered] = useState(false);
  const handlersRef = useRef({ onDragHoverChange, canAcceptInternalDrop });
  handlersRef.current = { onDragHoverChange, canAcceptInternalDrop };
  const hasDrop = Boolean(onDragHoverChange);

  useEffect(() => {
    return attachRowWebHandlers(rowRef.current, {
      onHoverChange: setHovered,
      onDragHoverChange: hasDrop ? (h) => handlersRef.current.onDragHoverChange?.(h) : undefined,
      canAcceptInternalDrop: hasDrop
        ? (payload) => handlersRef.current.canAcceptInternalDrop?.(payload) ?? true
        : undefined,
    });
  }, [hasDrop]);

  return (
    <View ref={rowRef as never} style={{ marginHorizontal: 4, marginTop: 3, marginBottom: 2 }}>
      <Pressable
        accessibilityRole="button"
        accessibilityLabel={label}
        onPress={onPress}
        style={({ pressed }) => ({
          height: compact ? 34 : 24,
          flexDirection: "row",
          alignItems: "center",
          paddingHorizontal: 8,
          gap: 7,
          borderRadius: 5,
          borderWidth: 1,
          borderColor: dropHovered ? c.accent : "transparent",
          backgroundColor: dropHovered ? c.surface2 : hovered || pressed ? c.surface1 : "transparent",
        })}
      >
        <Icon name="CornerLeftUp" size={13} color={c.accent} />
        <Text numberOfLines={1} style={[tx.body, { color: c.foregroundMuted, fontWeight: "600", flex: 1 }]}>
          {label}
        </Text>
        {parentHint ? (
          <Text numberOfLines={1} style={[tx.monoMuted, { maxWidth: 110, opacity: 0.7 }]}>
            {parentHint}
          </Text>
        ) : null}
        {locked ? <Badge theme={theme} label={lockedLabel} icon="Lock" tone="warning" /> : null}
      </Pressable>
    </View>
  );
}

function TreeRow({
  entry,
  depth,
  isFolderLike,
  isExpanded,
  selected,
  isCompareSource,
  scrollIntoViewSeq,
  dropHovered,
  compact,
  showColumns,
  theme,
  menuButtonLabel,
  linkKindLabel,
  onSelect,
  onToggleExpand,
  onActivate,
  onOpenMenuAt,
  onDragHoverChange,
  getDragPayload,
  canAcceptInternalDrop,
}: {
  entry: FileEntry;
  depth: number;
  isFolderLike: boolean;
  isExpanded: boolean;
  selected: boolean;
  isCompareSource?: boolean;
  scrollIntoViewSeq?: number;
  dropHovered: boolean;
  compact: boolean;
  showColumns: boolean;
  theme: PluginWorkspacePanelProps["theme"];
  menuButtonLabel: string;
  linkKindLabel?: string;
  onSelect(): void;
  onToggleExpand?(): void;
  onActivate(): void;
  onOpenMenuAt(coords?: { x: number; y: number }): void;
  onDragHoverChange?(hovered: boolean): void;
  getDragPayload?(): InternalDragPayload | null;
  canAcceptInternalDrop?(payload: InternalDragPayload): boolean;
}) {
  const c = theme.colors;
  const tx = useText(theme);
  const rowRef = useRef<unknown>(null);
  const lastTapRef = useRef<number>(0);
  const [hovered, setHovered] = useState(false);
  const [dragging, setDragging] = useState(false);
  const visual = useMemo(
    () => resolveEntryVisual(entry, isExpanded, c.surface0),
    [c.surface0, entry, isExpanded],
  );

  const handlersRef = useRef({
    onSelect,
    onOpenMenuAt,
    onDragHoverChange,
    getDragPayload,
    canAcceptInternalDrop,
  });
  handlersRef.current = {
    onSelect,
    onOpenMenuAt,
    onDragHoverChange,
    getDragPayload,
    canAcceptInternalDrop,
  };
  const isDraggable = Boolean(getDragPayload);
  const isDropTarget = Boolean(onDragHoverChange);

  useEffect(() => {
    attachElementTitle(rowRef.current, entry.displayPath);
    return attachRowWebHandlers(rowRef.current, {
      onContextMenu: (coords) => {
        handlersRef.current.onSelect();
        handlersRef.current.onOpenMenuAt(coords);
      },
      onDragHoverChange: isDropTarget
        ? (isHovered) => handlersRef.current.onDragHoverChange?.(isHovered)
        : undefined,
      onHoverChange: setHovered,
      getDragPayload: isDraggable ? () => handlersRef.current.getDragPayload?.() ?? null : undefined,
      onDragStateChange: isDraggable ? setDragging : undefined,
      canAcceptInternalDrop: isDropTarget
        ? (payload) => handlersRef.current.canAcceptInternalDrop?.(payload) ?? true
        : undefined,
    });
  }, [entry.displayPath, isDraggable, isDropTarget]);

  useEffect(() => {
    if (!scrollIntoViewSeq || !selected) return;
    const timer = setTimeout(() => {
      scrollElementIntoViewNearest(rowRef.current);
    }, 16);
    return () => clearTimeout(timer);
  }, [scrollIntoViewSeq, selected]);

  const handlePress = () => {
    const now = Date.now();
    const isDouble = now - lastTapRef.current < 320;
    lastTapRef.current = now;
    onSelect();
    if (isFolderLike) {
      if (isDouble) {
        onActivate();
      } else if (onToggleExpand) {
        onToggleExpand();
      } else if (compact) {
        onActivate();
      }
      return;
    }
    if (isDouble || compact) {
      onActivate();
    }
  };

  return (
    <View ref={rowRef as never} style={{ marginHorizontal: 4, marginVertical: 0.5 }}>
      <Pressable
        accessibilityRole="button"
        accessibilityLabel={entry.name}
        onPress={handlePress}
        onLongPress={() => {
          onSelect();
          onOpenMenuAt();
        }}
        style={({ pressed }) => ({
          height: compact ? 36 : 26,
          flexDirection: "row",
          alignItems: "center",
          paddingLeft: 4,
          paddingRight: 6,
          gap: 5,
          borderRadius: 5,
          opacity: dragging ? 0.5 : entry.hidden ? 0.78 : 1,
          borderWidth: 1,
          borderColor: dropHovered ? c.accent : selected ? c.border : "transparent",
          backgroundColor: dropHovered
            ? c.surface2
            : selected
              ? c.surface2
              : hovered || pressed
                ? c.surface1
                : "transparent",
        })}
      >
        <View
          style={{
            width: 2,
            height: 14,
            borderRadius: 1,
            backgroundColor: dropHovered || selected ? c.accent : "transparent",
            marginRight: 1,
          }}
        />
        <TreeIndentGuides depth={depth} borderColor={c.border} />
        <View style={{ width: 14, alignItems: "center", justifyContent: "center" }}>
          {isFolderLike && onToggleExpand ? (
            <Icon
              name={isExpanded ? "ChevronDown" : "ChevronRight"}
              size={12}
              color={c.foregroundMuted}
            />
          ) : null}
        </View>
        <Icon icon={visual.icon} size={15} color={visual.color} />
        <Text
          numberOfLines={1}
          style={{
            flex: 1,
            color: entry.hidden ? c.foregroundMuted : c.foreground,
            fontSize: 12.5,
            fontWeight: entry.kind === "directory" ? "500" : selected ? "500" : "400",
          }}
        >
          {entry.name}
        </Text>
        {isCompareSource ? (
          <Icon name="GitCompare" size={12} color={c.accent} />
        ) : null}
        {entry.kind === "link" && entry.linkTargetKind ? (
          <Badge
            theme={theme}
            label={linkKindLabel ?? entry.linkTargetKind}
            tone={entry.linkTargetKind === "broken" || entry.linkTargetKind === "loop" ? "danger" : "neutral"}
          />
        ) : null}
        {showColumns ? (
          <>
            <Text style={[tx.monoMuted, { width: 70, textAlign: "right" }]}>
              {entry.kind === "file" ? formatByteSize(entry.size) : "—"}
            </Text>
            <Text style={[tx.monoMuted, { width: 114, textAlign: "right" }]}>
              {formatShortDate(entry.modifiedAt)}
            </Text>
          </>
        ) : null}
        {hovered || selected || compact ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={menuButtonLabel}
            onPress={(e) => {
              e.stopPropagation?.();
              onSelect();
              onOpenMenuAt();
            }}
            hitSlop={6}
            style={{ padding: 2 }}
          >
            <Icon name="MoreHorizontal" size={13} color={c.foregroundMuted} />
          </Pressable>
        ) : null}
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
  onOpenComparePanel,
}: PluginWorkspacePanelProps & { onOpenComparePanel?: () => void }) {
  const { t } = useTranslation(messages);
  const toast = useToast();
  const tx = useText(theme);
  const c = theme.colors;
  const workspaceDir = useWorkspace(workspaceId, (w) => w.directory);
  const hosts = useHosts();
  const devicePrefs = useSettings(deviceSettingsDefinition);
  const [tabState, setTabState] = useTabState(tab, PanelTabStateSchema, DEFAULT_PANEL_TAB_STATE);
  const transferRpc = useTransferRpc();
  const { queue, items: transferItems } = useTransferQueue(host.id);
  const isMac = useMemo(() => detectClientMacLike(), []);
  const hostsKey = useMemo(
    () => hosts.map((h) => `${h.serverId}:${h.status}:${h.label}`).join("|"),
    [hosts],
  );
  const hostsRef = useRef(hosts);
  hostsRef.current = hosts;
  const stableHosts = useMemo(() => {
    void hostsKey;
    return hostsRef.current;
  }, [hostsKey]);

  // RPC bindings (100% zero pairing!)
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
  const callEntryDeletePermanent = useRpc(entryDeletePermanent);
  const callTrashPut = useRpc(trashPut);
  const callSearchStart = useRpc(searchStart);
  const callJobStatus = useRpc(jobStatus);
  const callJobCancel = useRpc(jobCancel);
  const callOpStatus = useRpc(opStatus);
  const callDesktopExecute = useRpc(desktopExecute);
  const callClipboardPaste = useRpc(clipboardPaste);

  // Primitive device preferences (never depend on fresh useSettings object)
  const devicePrefsLoading = devicePrefs.status === "loading";
  const prefsReady = devicePrefs.status === "ready";
  const prefShowHidden = prefsReady ? devicePrefs.values.showHiddenFiles : false;
  const prefSortField: SortField = prefsReady ? devicePrefs.values.sortField : "name";
  const prefSortDirection: SortDirection = prefsReady ? devicePrefs.values.sortDirection : "asc";
  const prefRememberRecents = prefsReady ? devicePrefs.values.rememberRecentPaths : true;
  const prefShowPreviewWide = !prefsReady || devicePrefs.values.showPreviewPaneOnWide;
  const prefAutoReveal = prefsReady ? devicePrefs.values.autoRevealActiveFile : true;
  const preferredDesktopHostId = prefsReady ? devicePrefs.values.preferredDesktopHostId.trim() : "";

  // Panel layout bounds (used for responsive columns AND floating menu clamping)
  const [panelWidth, setPanelWidth] = useState(320);
  const [panelHeight, setPanelHeight] = useState(640);
  const showColumns = !layout.compact && panelWidth >= 600;
  const showInspector = !layout.compact && panelWidth >= 840 && prefShowPreviewWide;

  // Session & directory state
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [workspaceRoot, setWorkspaceRoot] = useState<RootGrant | null>(null);
  const [roots, setRoots] = useState<RootGrant[]>([]);
  const [capabilities, setCapabilities] = useState<HostCapabilities | null>(null);
  const capabilitiesRef = useRef(capabilities);
  capabilitiesRef.current = capabilities;
  const openPaseoTerminal = useOpenPaseoTerminalAtDir(host.id, workspaceId, {
    workspaceDir,
    pathFlavor: capabilities?.pathFlavor ?? "posix",
    defaultShell: capabilities?.defaultShell ?? null,
    sessionId,
  });
  const [currentDir, setCurrentDir] = useState<DirectoryContext | null>(null);
  const [entries, setEntries] = useState<FileEntry[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // VS Code expandable tree state (keyed by folder displayPath)
  const [expandedDirs, setExpandedDirs] = useState<Record<string, ExpandedDirBranch>>({});

  // Monotonic sequencing refs
  const mountedRef = useRef(true);
  const activeSessionRef = useRef<string | null>(null);
  const loadGenRef = useRef(0);
  const navGenRef = useRef(0);
  const branchGenCounterRef = useRef(0);
  const branchRefreshSeqRef = useRef<Map<string, number>>(new Map());
  const currentDirPathRef = useRef<string | null>(null);
  const currentDirCapRef = useRef<string | null>(null);
  const uploadRefreshTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const dirtyRefreshPathsRef = useRef<Set<string>>(new Set());
  const autoExpandTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const skipNextSelfMutatedRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (uploadRefreshTimerRef.current) {
        clearTimeout(uploadRefreshTimerRef.current);
        uploadRefreshTimerRef.current = null;
      }
      if (autoExpandTimerRef.current) {
        clearTimeout(autoExpandTimerRef.current);
        autoExpandTimerRef.current = null;
      }
    };
  }, []);

  // Navigation history per tab
  const [history, setHistory] = useState<string[]>([]);
  const [historyIndex, setHistoryIndex] = useState(-1);

  // View preferences (initialize directly from devicePrefs if already ready; live-sync Settings changes!)
  const [showHidden, setShowHidden] = useState(
    () => tabState.showHidden ?? (prefsReady ? prefShowHidden : false),
  );
  const [sortField, setSortField] = useState<SortField>(
    () => tabState.sortField ?? (prefsReady ? prefSortField : "name"),
  );
  const [sortDirection, setSortDirection] = useState<SortDirection>(
    () => tabState.sortDirection ?? (prefsReady ? prefSortDirection : "asc"),
  );
  const [autoReveal, setAutoReveal] = useState<boolean>(
    () => tabState.autoReveal ?? (prefsReady ? prefAutoReveal : true),
  );
  const userToggledViewRef = useRef(
    tabState.showHidden !== undefined || tabState.sortField !== undefined || tabState.sortDirection !== undefined,
  );
  const userToggledAutoRevealRef = useRef(tabState.autoReveal !== undefined);
  const prevPrefsSnapshotRef = useRef<{
    showHidden: boolean;
    sortField: SortField;
    sortDirection: SortDirection;
    autoReveal: boolean;
  } | null>(
    prefsReady
      ? {
          showHidden: prefShowHidden,
          sortField: prefSortField,
          sortDirection: prefSortDirection,
          autoReveal: prefAutoReveal,
        }
      : null,
  );

  useEffect(() => {
    if (!prefsReady) return;
    const prev = prevPrefsSnapshotRef.current;
    prevPrefsSnapshotRef.current = {
      showHidden: prefShowHidden,
      sortField: prefSortField,
      sortDirection: prefSortDirection,
      autoReveal: prefAutoReveal,
    };
    if (!prev) {
      if (!userToggledViewRef.current) {
        setShowHidden(prefShowHidden);
        setSortField(prefSortField);
        setSortDirection(prefSortDirection);
      }
      if (!userToggledAutoRevealRef.current) {
        setAutoReveal(prefAutoReveal);
      }
      return;
    }
    // If the user explicitly changed Settings while this panel is open, honor the new preference immediately!
    if (prev.showHidden !== prefShowHidden) {
      userToggledViewRef.current = false;
      setShowHidden(prefShowHidden);
    }
    if (prev.sortField !== prefSortField) {
      userToggledViewRef.current = false;
      setSortField(prefSortField);
    }
    if (prev.sortDirection !== prefSortDirection) {
      userToggledViewRef.current = false;
      setSortDirection(prefSortDirection);
    }
    if (prev.autoReveal !== prefAutoReveal) {
      userToggledAutoRevealRef.current = false;
      setAutoReveal(prefAutoReveal);
    }
  }, [prefAutoReveal, prefShowHidden, prefSortDirection, prefSortField, prefsReady]);

  const [filterText, setFilterText] = useState("");
  const [filterOpen, setFilterOpen] = useState(false);

  const viewQueryRef = useRef({ showHidden, sortField, sortDirection, filterText });
  viewQueryRef.current = { showHidden, sortField, sortDirection, filterText };
  const loadedViewSigRef = useRef<string | null>(null);

  // Selection, inline editing, cross-workspace compare source & inspector
  const [selectedEntry, setSelectedEntry] = useState<FileEntry | null>(null);
  const [selectedParentPath, setSelectedParentPath] = useState<string | null>(null);
  const [selectedParentCap, setSelectedParentCap] = useState<string | null>(null);
  const compareSource = useSharedCompareSource();
  const [scrollTarget, setScrollTarget] = useState<{ path: string; seq: number } | null>(null);
  const scrollTargetSeqRef = useRef(0);
  const revealSeqRef = useRef(0);
  const [breadcrumbWidth, setBreadcrumbWidth] = useState(180);
  const breadcrumbBarRef = useRef<unknown>(null);
  const [collapsedBreadcrumbsMenu, setCollapsedBreadcrumbsMenu] = useState<{
    anchor: { x: number; y: number };
    segments: BreadcrumbSegment[];
  } | null>(null);
  const [pathBarEditing, setPathBarEditing] = useState(false);
  const [pathBarDraft, setPathBarDraft] = useState("");
  const [nativeFileOpenReq, setNativeFileOpenReq] = useState<{ seq: number; markdown: string } | null>(null);
  const nativeOpenSeqRef = useRef(0);
  const nativeOpenHostRef = useRef<unknown>(null);
  const [renamingNode, setRenamingNode] = useState<{
    entry: FileEntry;
    parentPath: string;
    parentCap: string;
  } | null>(null);
  const [inlineCreate, setInlineCreate] = useState<InlineCreateState | null>(null);

  const [selectedStat, setSelectedStat] = useState<{
    workspaceRelativePath: string | null;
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

  // Floating context menu (VS Code style) + compact dialogs only where destructive/needed
  const [floatingMenu, setFloatingMenu] = useState<FloatingMenuState | null>(null);
  const [toolbarMenuOpen, setToolbarMenuOpen] = useState(false);
  const [rootsMenuOpen, setRootsMenuOpen] = useState(false);
  const [grantPrompt, setGrantPrompt] = useState<ParentGrantPrompt | null>(null);
  const [permanentDeleteTarget, setPermanentDeleteTarget] = useState<{
    entry: FileEntry;
    parentPath: string;
  } | null>(null);
  const [deletingPermanent, setDeletingPermanent] = useState(false);
  const [trashOpen, setTrashOpen] = useState(false);
  const [transfersOpen, setTransfersOpen] = useState(false);
  const [clipboard, setClipboardState] = useState<SharedFileClipboardState | null>(() => getSharedFileClipboard());
  useEffect(() => subscribeSharedFileClipboard(() => setClipboardState(getSharedFileClipboard())), []);
  const [dragActive, setDragActive] = useState(false);
  const [hoveredDropDir, setHoveredDropDir] = useState<DropTargetDir | null>(null);
  const hoveredDropDirRef = useRef<DropTargetDir | null>(null);
  const [recentPaths, setRecentPaths] = useState<string[]>([]);

  // Inline quick-bind / disambiguation for unmounted, offline, or editable SSH mounts (never switches screens!)
  const desktopSelectionKey = `${host.id}::${preferredDesktopHostId}`;
  const desktopSelectionKeyRef = useRef(desktopSelectionKey);
  desktopSelectionKeyRef.current = desktopSelectionKey;
  const preferredDesktopHostIdRef = useRef(preferredDesktopHostId);
  preferredDesktopHostIdRef.current = preferredDesktopHostId;
  const [remoteDesktopState, setRemoteDesktopState] = useState<{
    bridge: RegisteredDesktopHostBridge;
    forHostId: string;
    forPreferredHostId: string;
    sshTargetHint?: string;
    sshTargetAuthoritative?: boolean;
    remoteAddresses?: string[];
  } | null>(null);
  const activeRemoteDesktop = useMemo(() => {
    if (!remoteDesktopState || devicePrefsLoading) return null;
    if (
      remoteDesktopState.forHostId !== host.id ||
      remoteDesktopState.forPreferredHostId !== preferredDesktopHostId
    ) {
      return null;
    }
    const cachedId = remoteDesktopState.bridge.hostId ?? remoteDesktopState.bridge.cachedInfo?.selfServerId;
    if (!cachedId) return null;
    const summary = stableHosts.find((h) => h.serverId === cachedId);
    if (!summary || summary.status !== "online") return null;
    return remoteDesktopState;
  }, [devicePrefsLoading, host.id, preferredDesktopHostId, remoteDesktopState, stableHosts]);
  const activeRemoteDesktopRef = useRef(activeRemoteDesktop);
  activeRemoteDesktopRef.current = activeRemoteDesktop;
  const remoteDesktopBridge = activeRemoteDesktop?.bridge ?? null;
  const mappingsRefreshGenRef = useRef(0);
  const [remoteHostMappingsState, setRemoteHostMappingsState] = useState<{
    bridge: RegisteredDesktopHostBridge;
    selectionKey: string;
    mappings: MountMapping[];
  } | null>(null);
  const remoteHostMappings = useMemo(() => {
    if (
      !remoteHostMappingsState ||
      !remoteDesktopBridge ||
      remoteHostMappingsState.bridge !== remoteDesktopBridge ||
      remoteHostMappingsState.selectionKey !== desktopSelectionKey
    ) {
      return [];
    }
    return remoteHostMappingsState.mappings;
  }, [desktopSelectionKey, remoteDesktopBridge, remoteHostMappingsState]);
  const refreshRemoteHostMappings = useCallback(
    async (bridge: RegisteredDesktopHostBridge | null, expectedSelectionKey: string) => {
      // Validate selection AND active bridge identity BEFORE mutating generation or clearing state,
      // so an obsolete bridge's prewarm/callback can NEVER discard the active bridge's mappings!
      if (
        !mountedRef.current ||
        desktopSelectionKeyRef.current !== expectedSelectionKey ||
        (activeRemoteDesktopRef.current?.bridge ?? null) !== bridge
      ) {
        return;
      }
      const reqGen = ++mappingsRefreshGenRef.current;
      if (!bridge) {
        setRemoteHostMappingsState(null);
        return;
      }
      // Immediately discard any snapshot belonging to a different desktop bridge or host selection.
      setRemoteHostMappingsState((prev) =>
        prev && prev.bridge === bridge && prev.selectionKey === expectedSelectionKey ? prev : null,
      );
      try {
        const res =
          typeof bridge.listMappingsReadOnly === "function"
            ? await bridge.listMappingsReadOnly()
            : await bridge.listMappings();
        if (
          !mountedRef.current ||
          mappingsRefreshGenRef.current !== reqGen ||
          desktopSelectionKeyRef.current !== expectedSelectionKey ||
          activeRemoteDesktopRef.current?.bridge !== bridge
        ) {
          return;
        }
        setRemoteHostMappingsState({
          bridge,
          selectionKey: expectedSelectionKey,
          mappings: res.mappings,
        });
      } catch {
        if (
          !mountedRef.current ||
          mappingsRefreshGenRef.current !== reqGen ||
          desktopSelectionKeyRef.current !== expectedSelectionKey ||
          activeRemoteDesktopRef.current?.bridge !== bridge
        ) {
          return;
        }
        setRemoteHostMappingsState(null);
      }
    },
    [],
  );
  useEffect(() => {
    void refreshRemoteHostMappings(remoteDesktopBridge, desktopSelectionKey);
  }, [desktopSelectionKey, refreshRemoteHostMappings, remoteDesktopBridge]);
  useEffect(() => {
    return subscribeDesktopMappingsChanged(() => {
      void refreshRemoteHostMappings(
        activeRemoteDesktopRef.current?.bridge ?? null,
        desktopSelectionKeyRef.current,
      );
    });
  }, [refreshRemoteHostMappings]);
  const quickBindInstanceSeqRef = useRef(0);
  const [quickBindState, setQuickBindState] = useState<{
    instanceId: number;
    bridge: RegisteredDesktopHostBridge;
    forHostId: string;
    forPreferredHostId: string;
    remotePrefix: string;
    sshTargetHint?: string;
    sshTargetAuthoritative?: boolean;
    remoteAddresses?: string[];
    freshlyProbedMounts?: boolean;
    /** Timestamp (ms) of the last full `resolveDesktopExecutionTarget` validation (NOT extended by locality-only checks!). */
    lastFullResolveAtMs: number;
    pending: PendingDesktopRequest | null;
  } | null>(null);
  const activeQuickBindState = useMemo(() => {
    if (!quickBindState || devicePrefsLoading) return null;
    if (
      quickBindState.forHostId !== host.id ||
      quickBindState.forPreferredHostId !== preferredDesktopHostId
    ) {
      return null;
    }
    const cachedId = quickBindState.bridge.hostId ?? quickBindState.bridge.cachedInfo?.selfServerId;
    if (!cachedId) return null;
    const summary = stableHosts.find((h) => h.serverId === cachedId);
    if (!summary || summary.status !== "online") return null;
    if (activeRemoteDesktop && activeRemoteDesktop.bridge !== quickBindState.bridge) {
      return null;
    }
    return quickBindState;
  }, [activeRemoteDesktop, devicePrefsLoading, host.id, preferredDesktopHostId, quickBindState, stableHosts]);
  const activeQuickBindRef = useRef(activeQuickBindState);
  activeQuickBindRef.current = activeQuickBindState;
  useEffect(() => {
    if (quickBindState && !activeQuickBindState) {
      setQuickBindState(null);
    }
  }, [activeQuickBindState, quickBindState]);
  const [ambiguousDesktop, setAmbiguousDesktop] = useState<{
    candidates: DesktopCandidate[];
    pending: PendingDesktopRequest;
  } | null>(null);
  useEffect(() => {
    setAmbiguousDesktop(null);
  }, [desktopSelectionKey]);

  // Recursive search state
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
  const currentSearchJobIdRef = useRef<string | null>(null);
  const searchGenRef = useRef(0);
  const searchPaginatedRef = useRef(false);
  const searchLoadingMoreRef = useRef(false);
  const searchLoadedCountRef = useRef(0);
  searchLoadedCountRef.current = searchHits.length;

  const containerRef = useRef<unknown>(null);
  const treeBgRef = useRef<unknown>(null);

  const recordRecentPath = useCallback(
    (dirPath: string) => {
      if (!prefsReady || !prefRememberRecents) return;
      const key = `recents:${host.id}`;
      const existing = readStoredJson<string[]>(key) ?? [];
      const next = [dirPath, ...existing.filter((p) => p !== dirPath)].slice(0, 12);
      writeStoredJson(key, next);
      setRecentPaths(next);
    },
    [host.id, prefRememberRecents, prefsReady],
  );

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
      options: {
        pushHistory?: boolean;
        cursor?: string;
        append?: boolean;
        bypassCache?: boolean;
        revealSeq?: number;
        isRefresh?: boolean;
      } = {},
    ): Promise<{ directory: DirectoryContext; items: FileEntry[] } | null> => {
      if (options.revealSeq !== undefined && (!autoRevealRef.current || options.revealSeq !== revealSeqRef.current)) {
        return null;
      }
      const gen = ++loadGenRef.current;
      if (!options.append && !options.isRefresh) {
        navGenRef.current += 1;
      }
      if (!options.append && options.revealSeq === undefined) {
        revealSeqRef.current += 1;
      }
      const {
        showHidden: reqHidden,
        sortField: reqSort,
        sortDirection: reqDirection,
        filterText: reqFilterRaw,
      } = viewQueryRef.current;
      const reqFilter = reqFilterRaw.trim();
      const reqSig = `${reqHidden}|${reqSort}|${reqDirection}|${reqFilter}`;
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await callDirList({
          session: sess,
          dir: dirCap,
          cursor: options.cursor,
          limit: 120,
          hidden: reqHidden,
          sort: reqSort,
          direction: reqDirection,
          filter: reqFilter || undefined,
          bypassCache: options.bypassCache,
        });
        if (
          !mountedRef.current ||
          gen !== loadGenRef.current ||
          sess !== activeSessionRef.current ||
          (options.revealSeq !== undefined && (!autoRevealRef.current || options.revealSeq !== revealSeqRef.current))
        ) {
          return null;
        }
        const prevDirPath = currentDirPathRef.current;
        currentDirPathRef.current = res.directory.displayPath;
        currentDirCapRef.current = res.directory.dir;
        loadedViewSigRef.current = reqSig;
        setCurrentDir(res.directory);
        setEntries((prev) => {
          if (!options.append) return res.items;
          const seen = new Set(prev.map((item) => item.displayPath));
          const extra = res.items.filter((item) => !seen.has(item.displayPath));
          return extra.length > 0 ? [...prev, ...extra] : prev;
        });
        setNextCursor(res.nextCursor);

        if (!options.append) {
          if (prevDirPath !== res.directory.displayPath) {
            branchRefreshSeqRef.current.clear();
            setExpandedDirs({});
            setRenamingNode(null);
            setInlineCreate(null);
          }
          setSelectedEntry((prevSel) => {
            if (!prevSel || prevDirPath !== res.directory.displayPath) return null;
            return res.items.find((item) => item.displayPath === prevSel.displayPath) ?? null;
          });
          setSelectedParentPath(res.directory.displayPath);
          setSelectedParentCap(res.directory.dir);
        }

        recordRecentPath(res.directory.displayPath);
        setTabState(
          userToggledViewRef.current
            ? {
                version: 1,
                currentPath: res.directory.displayPath,
                showHidden: reqHidden,
                sortField: reqSort,
                sortDirection: reqDirection,
                ...(userToggledAutoRevealRef.current ? { autoReveal } : {}),
              }
            : {
                version: 1,
                currentPath: res.directory.displayPath,
                ...(userToggledAutoRevealRef.current ? { autoReveal } : {}),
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
        return { directory: res.directory, items: res.items };
      } catch (error) {
        if (
          mountedRef.current &&
          gen === loadGenRef.current &&
          (options.revealSeq === undefined || (autoRevealRef.current && options.revealSeq === revealSeqRef.current))
        ) {
          setErrorMsg(error instanceof Error ? error.message : String(error));
        }
        return null;
      } finally {
        if (mountedRef.current && gen === loadGenRef.current) {
          setLoading(false);
        }
      }
    },
    [
      autoReveal,
      callDirList,
      historyIndex,
      recordRecentPath,
      setTabState,
    ],
  );
  const loadDirectoryRef = useRef(loadDirectory);
  loadDirectoryRef.current = loadDirectory;

  // Refresh a specific expanded child branch OR root directory after a mutation
  const refreshBranchOrRoot = useCallback(
    async (
      targetParentPath?: string | null,
      guard?: { expectedSession?: string; expectedNavGen?: number },
    ) => {
      if (!sessionId || !currentDir) return;
      if (activeSessionRef.current !== sessionId) return;
      if (guard?.expectedSession && activeSessionRef.current !== guard.expectedSession) return;
      if (guard?.expectedNavGen !== undefined && navGenRef.current !== guard.expectedNavGen) return;
      if (currentDirPathRef.current !== currentDir.displayPath) return;

      if (targetParentPath && targetParentPath !== currentDir.displayPath) {
        const branch = expandedDirsRef.current[targetParentPath];
        if (!branch) return;
        const reqSession = sessionId;
        const reqQuerySig = `${showHidden}|${sortField}|${sortDirection}`;
        const expectedDirPath = currentDir.displayPath;
        const reqNavGen = navGenRef.current;
        const refreshSeq = ++branchGenCounterRef.current;
        branchRefreshSeqRef.current.set(targetParentPath, refreshSeq);
        try {
          const res = await callDirList({
            session: reqSession,
            dir: branch.dirCap,
            limit: 200,
            hidden: showHidden,
            sort: sortField,
            direction: sortDirection,
            bypassCache: true,
          });
          if (
            mountedRef.current &&
            activeSessionRef.current === reqSession &&
            currentDirPathRef.current === expectedDirPath &&
            branchRefreshSeqRef.current.get(targetParentPath) === refreshSeq
          ) {
            setExpandedDirs((prev) => {
              const cur = prev[targetParentPath];
              if (!cur || cur.querySig !== reqQuerySig) return prev;
              return {
                ...prev,
                [targetParentPath]: {
                  dirCap: res.directory.dir,
                  displayPath: res.directory.displayPath,
                  loading: false,
                  loadingMore: false,
                  items: res.items,
                  nextCursor: res.nextCursor,
                  branchGen: ++branchGenCounterRef.current,
                  querySig: reqQuerySig,
                },
              };
            });
          }
          return;
        } catch {
          // Only fall through to root refresh if no navigation started and this refresh is still current!
          if (
            !mountedRef.current ||
            activeSessionRef.current !== reqSession ||
            currentDirPathRef.current !== expectedDirPath ||
            navGenRef.current !== reqNavGen ||
            branchRefreshSeqRef.current.get(targetParentPath) !== refreshSeq
          ) {
            return;
          }
        }
      }
      await loadDirectory(sessionId, currentDir.dir, { pushHistory: false, bypassCache: true, isRefresh: true });
    },
    [callDirList, currentDir, loadDirectory, sessionId, showHidden, sortDirection, sortField],
  );

  const toggleExpandDir = useCallback(
    async (entry: FileEntry) => {
      if (!sessionId || !isFolderLikeEntry(entry)) return;
      const key = entry.displayPath;
      if (expandedDirs[key]) {
        // Collapsing a folder cancels any pending auto-reveal and prunes bounded refresh tracking for that subtree.
        revealSeqRef.current += 1;
        for (const k of [...branchRefreshSeqRef.current.keys()]) {
          if (k === key || k.startsWith(`${key}/`) || k.startsWith(`${key}\\`)) {
            branchRefreshSeqRef.current.delete(k);
          }
        }
        setExpandedDirs((prev) => {
          const next = { ...prev };
          for (const k of Object.keys(next)) {
            if (k === key || k.startsWith(`${key}/`) || k.startsWith(`${key}\\`)) {
              delete next[k];
            }
          }
          return next;
        });
        return;
      }
      branchRefreshSeqRef.current.delete(key);
      const reqSession = sessionId;
      const openGen = ++branchGenCounterRef.current;
      const reqQuerySig = `${showHidden}|${sortField}|${sortDirection}`;
      setExpandedDirs((prev) => ({
        ...prev,
        [key]: {
          dirCap: entry.id,
          displayPath: key,
          loading: true,
          loadingMore: false,
          items: [],
          nextCursor: null,
          branchGen: openGen,
          querySig: reqQuerySig,
        },
      }));
      try {
        const res = await callDirList({
          session: reqSession,
          dir: entry.id,
          limit: 200,
          hidden: showHidden,
          sort: sortField,
          direction: sortDirection,
        });
        if (!mountedRef.current || activeSessionRef.current !== reqSession) return;
        setExpandedDirs((prev) => {
          const cur = prev[key];
          if (!cur || cur.branchGen !== openGen) return prev;
          return {
            ...prev,
            [key]: {
              dirCap: res.directory.dir,
              displayPath: res.directory.displayPath,
              loading: false,
              loadingMore: false,
              items: res.items,
              nextCursor: res.nextCursor,
              branchGen: openGen,
              querySig: reqQuerySig,
            },
          };
        });
      } catch (error) {
        if (mountedRef.current && activeSessionRef.current === reqSession) {
          setExpandedDirs((prev) => {
            if (prev[key]?.branchGen !== openGen) return prev;
            const next = { ...prev };
            delete next[key];
            return next;
          });
          toast.error(error instanceof Error ? error.message : String(error));
        }
      }
    },
    [callDirList, expandedDirs, sessionId, showHidden, sortDirection, sortField, toast],
  );

  const loadMoreBranch = useCallback(
    async (dirPath: string) => {
      if (!sessionId) return;
      const branch = expandedDirsRef.current[dirPath];
      if (!branch || branch.loading || !branch.nextCursor || branch.loadingMore) return;
      const reqSession = sessionId;
      const reqBranchGen = branch.branchGen;
      const reqCursor = branch.nextCursor;
      const reqQuerySig = `${showHidden}|${sortField}|${sortDirection}`;
      if (branch.querySig !== reqQuerySig) return;
      setExpandedDirs((prev) => {
        const cur = prev[dirPath];
        if (!cur || cur.branchGen !== reqBranchGen || cur.nextCursor !== reqCursor) return prev;
        return { ...prev, [dirPath]: { ...cur, loadingMore: true } };
      });
      try {
        const res = await callDirList({
          session: reqSession,
          dir: branch.dirCap,
          cursor: reqCursor,
          limit: 200,
          hidden: showHidden,
          sort: sortField,
          direction: sortDirection,
        });
        if (!mountedRef.current || activeSessionRef.current !== reqSession) return;
        setExpandedDirs((prev) => {
          const cur = prev[dirPath];
          if (
            !cur ||
            cur.loading ||
            cur.branchGen !== reqBranchGen ||
            cur.nextCursor !== reqCursor ||
            cur.querySig !== reqQuerySig
          ) {
            return prev;
          }
          const seen = new Set(cur.items.map((it) => it.displayPath));
          const merged = [...cur.items];
          for (const item of res.items) {
            if (!seen.has(item.displayPath)) {
              merged.push(item);
            }
          }
          return {
            ...prev,
            [dirPath]: {
              dirCap: res.directory.dir,
              displayPath: res.directory.displayPath,
              loading: false,
              loadingMore: false,
              items: merged,
              nextCursor: res.nextCursor,
              branchGen: reqBranchGen,
              querySig: reqQuerySig,
            },
          };
        });
      } catch (error) {
        if (mountedRef.current && activeSessionRef.current === reqSession) {
          setExpandedDirs((prev) => {
            const cur = prev[dirPath];
            if (!cur || cur.branchGen !== reqBranchGen) return prev;
            return { ...prev, [dirPath]: { ...cur, loadingMore: false } };
          });
          toast.error(error instanceof Error ? error.message : String(error));
        }
      }
    },
    [callDirList, sessionId, showHidden, sortDirection, sortField, toast],
  );

  // Initialize FilePort session for active workspace.
  useEffect(() => {
    let active = true;
    loadGenRef.current += 1;
    navGenRef.current += 1;
    loadedViewSigRef.current = null;
    setLoading(true);
    setErrorMsg(null);
    setSelectedEntry(null);
    setSelectedParentPath(null);
    branchRefreshSeqRef.current.clear();
    setExpandedDirs({});
    void (async () => {
      try {
        const opened = await callSessionOpen({ workspaceId, protocol: 1 });
        if (!active) return;
        activeSessionRef.current = opened.session;
        setSessionId(opened.session);
        setWorkspaceRoot(opened.workspaceRoot);
        setRoots(opened.roots);
        setCapabilities(opened.capabilities);
        rememberHostCapabilitiesMeta({
          hostId: host.id,
          label: host.label,
          homePath: opened.capabilities.homePath,
          hostname: opened.capabilities.hostname,
          os: opened.capabilities.os,
          pathFlavor: opened.capabilities.pathFlavor,
          workspaceRootPath: opened.workspaceRoot.displayPath,
        });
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
        await loadDirectoryRef.current(opened.session, initialCap, { pushHistory: true });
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

  // Reload current directory & collapse stale expansions whenever view preferences/filters diverge
  // from what was last loaded (including async devicePrefs resolving mid-sessionOpen!).
  const currentDirCap = currentDir?.dir ?? null;
  const desiredViewSig = `${showHidden}|${sortField}|${sortDirection}|${filterText.trim()}`;
  useEffect(() => {
    if (!sessionId || !currentDirCap) return;
    if (loadedViewSigRef.current === desiredViewSig) return;
    branchRefreshSeqRef.current.clear();
    setExpandedDirs({});
    void loadDirectory(sessionId, currentDirCap, { pushHistory: false });
  }, [currentDirCap, desiredViewSig, loadDirectory, sessionId]);

  // Inspect & preview selected entry when wide inspector pane is visible.
  useEffect(() => {
    if (!sessionId || !selectedEntry || !showInspector) {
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
          canPreview: st.canPreview,
          linkTargetDisplay: st.linkTargetDisplay,
          grantTargetDir: st.grantTargetDir,
        });
        if (st.canPreview) {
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
  }, [callEntryPreview, callEntryStat, selectedEntry, sessionId, showInspector]);

  const refreshCurrent = useCallback(() => {
    if (!sessionId || !currentDir) return;
    setExpandedDirs({});
    void loadDirectory(sessionId, currentDir.dir, { pushHistory: false, bypassCache: true });
  }, [currentDir, loadDirectory, sessionId]);

  const refreshCurrentRef = useRef(refreshCurrent);
  refreshCurrentRef.current = refreshCurrent;

  useEffect(() => {
    return subscribeWorkspaceFsMutated((mutatedHostId) => {
      if (mutatedHostId !== host.id) return;
      if (skipNextSelfMutatedRef.current) {
        skipNextSelfMutatedRef.current = false;
        return;
      }
      refreshCurrentRef.current();
    });
  }, [host.id]);

  const expandedDirsRef = useRef(expandedDirs);
  expandedDirsRef.current = expandedDirs;
  const toggleExpandDirRef = useRef(toggleExpandDir);
  toggleExpandDirRef.current = toggleExpandDir;

  const clearAutoExpandTimer = useCallback(() => {
    if (autoExpandTimerRef.current) {
      clearTimeout(autoExpandTimerRef.current);
      autoExpandTimerRef.current = null;
    }
  }, []);

  const setHoveredFolderTarget = useCallback(
    (entry: FileEntry | null, hovered: boolean) => {
      const next = hovered && entry ? { id: entry.id, displayPath: entry.displayPath } : null;
      const prev = hoveredDropDirRef.current;
      // Avoid clearing/restarting the 550 ms auto-expand timer (and re-rendering) on repeated dragover events on the same folder!
      if (prev?.id === next?.id && prev?.displayPath === next?.displayPath) {
        return;
      }
      clearAutoExpandTimer();
      hoveredDropDirRef.current = next;
      setHoveredDropDir(next);
      if (hovered && entry && isFolderLikeEntry(entry) && !expandedDirsRef.current[entry.displayPath]) {
        autoExpandTimerRef.current = setTimeout(() => {
          autoExpandTimerRef.current = null;
          if (hoveredDropDirRef.current?.id === entry.id && !expandedDirsRef.current[entry.displayPath]) {
            void toggleExpandDirRef.current(entry);
          }
        }, 550);
      }
    },
    [clearAutoExpandTimer],
  );

  const setHoveredParentTarget = useCallback(
    (hovered: boolean) => {
      clearAutoExpandTimer();
      const next = hovered ? { id: PARENT_DROP_TARGET_ID, displayPath: ".." } : null;
      hoveredDropDirRef.current = next;
      setHoveredDropDir(next);
    },
    [clearAutoExpandTimer],
  );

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

  const scheduleDebouncedBranchRefresh = useCallback(
    (originSession: string, originDirPath: string, destPath: string) => {
      if (
        !mountedRef.current ||
        activeSessionRef.current !== originSession ||
        currentDirPathRef.current !== originDirPath
      ) {
        return;
      }
      dirtyRefreshPathsRef.current.add(destPath);
      if (uploadRefreshTimerRef.current) {
        clearTimeout(uploadRefreshTimerRef.current);
      }
      uploadRefreshTimerRef.current = setTimeout(() => {
        uploadRefreshTimerRef.current = null;
        const pathsToRefresh = [...dirtyRefreshPathsRef.current];
        dirtyRefreshPathsRef.current.clear();
        const liveCap = currentDirCapRef.current;
        if (
          mountedRef.current &&
          liveCap &&
          activeSessionRef.current === originSession &&
          currentDirPathRef.current === originDirPath
        ) {
          for (const dirtyPath of pathsToRefresh) {
            void refreshBranchOrRoot(dirtyPath);
          }
        }
      }, 120);
    },
    [refreshBranchOrRoot],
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
          scheduleDebouncedBranchRefresh(originSession, originDirPath, destPath);
        },
      });
    },
    [currentDir, queue, scheduleDebouncedBranchRefresh, sessionId, transferRpc],
  );

  // Suppress Electron/Paseo's native Copy/Paste/Select All context menu everywhere inside FilePort
  useEffect(() => {
    return attachPanelContextMenuGuard(containerRef.current);
  }, []);

  // Background right-click opens VS Code context menu for current directory
  useEffect(() => {
    return attachContainerContextMenu(treeBgRef.current, (coords) => {
      if (!currentDir) return;
      setToolbarMenuOpen(false);
      setFloatingMenu({
        anchor: toContainerRelativeCoords(containerRef.current, coords.x, coords.y),
        target: null,
        parentPath: currentDir.displayPath,
        parentCap: currentDir.dir,
      });
    });
  }, [currentDir]);

  // Trigger Paseo's native multi-tab file opener whenever a file is opened (supports opening multiple files simultaneously!)
  useEffect(() => {
    if (!nativeFileOpenReq) return;
    if (triggerNativeFileAnchorClick(nativeOpenHostRef.current)) return;
    const t1 = setTimeout(() => {
      triggerNativeFileAnchorClick(nativeOpenHostRef.current);
    }, 16);
    const t2 = setTimeout(() => {
      triggerNativeFileAnchorClick(nativeOpenHostRef.current);
    }, 64);
    return () => {
      clearTimeout(t1);
      clearTimeout(t2);
    };
  }, [nativeFileOpenReq]);

  // Direct 1-click native Paseo multi-tab file open (NO custom editor panel, never overwrites open tabs!)
  const openFileDirectly = useCallback(
    (entry: FileEntry) => {
      const seq = ++nativeOpenSeqRef.current;
      const flavor = capabilities?.pathFlavor ?? "posix";
      setNativeFileOpenReq({
        seq,
        markdown: formatNativeFileMarkdownLink(entry.displayPath, flavor),
      });
    },
    [capabilities?.pathFlavor],
  );

  const requestScrollToPath = useCallback((displayPath: string) => {
    setScrollTarget({ path: displayPath, seq: ++scrollTargetSeqRef.current });
  }, []);

  const toggleAutoReveal = useCallback(() => {
    const next = !autoReveal;
    userToggledAutoRevealRef.current = true;
    setAutoReveal(next);
    setTabState({
      ...tabState,
      version: 1,
      autoReveal: next,
    });
    if (devicePrefs.status === "ready") {
      void devicePrefs.save({ ...devicePrefs.values, autoRevealActiveFile: next }, devicePrefs.revision);
    }
  }, [autoReveal, devicePrefs, setTabState, tabState]);

  // Keep native hover tooltip updated with full untruncated directory path
  useEffect(() => {
    if (currentDir?.displayPath) {
      attachElementTitle(breadcrumbBarRef.current, currentDir.displayPath);
    }
  }, [currentDir?.displayPath]);

  // Auto-reveal & focus the active open Paseo file tab inside Folder when `autoReveal` is enabled
  const currentDirRef = useRef(currentDir);
  currentDirRef.current = currentDir;
  const entriesRef = useRef(entries);
  entriesRef.current = entries;
  const autoRevealRef = useRef(autoReveal);
  autoRevealRef.current = autoReveal;
  const searchActiveRef = useRef(false);
  searchActiveRef.current = searchOpen && (searchHits.length > 0 || searchMeta.running);

  useEffect(() => {
    if (!autoReveal) {
      revealSeqRef.current += 1;
    }
  }, [autoReveal]);

  const revealFilePathInTree = useCallback(
    async (absPath: string) => {
      const liveDir = currentDirRef.current;
      if (!sessionId || !liveDir || !autoRevealRef.current || searchActiveRef.current) return;
      const mySeq = ++revealSeqRef.current;
      const flavor = capabilities?.pathFlavor ?? "posix";
      const curEntries = entriesRef.current;
      const reqQuerySig = `${showHidden}|${sortField}|${sortDirection}`;

      const isRevealStillValid = (expectedDirPath: string): boolean =>
        mountedRef.current &&
        autoRevealRef.current &&
        mySeq === revealSeqRef.current &&
        activeSessionRef.current === sessionId &&
        currentDirPathRef.current === expectedDirPath;

      const expandAndSelectUnder = async (
        baseDirCap: string,
        baseDisplayPath: string,
        baseItems: FileEntry[],
        relSegments: string[],
      ): Promise<"revealed" | "fallback" | "cancelled"> => {
        if (relSegments.length === 0 || relSegments.length > 8) return "fallback";
        let curCap = baseDirCap;
        let curPath = baseDisplayPath;
        let curItems = baseItems;
        const newlyOpenedBranches: Record<string, ExpandedDirBranch> = {};
        const branchEntriesToMerge = new Map<string, FileEntry[]>();
        const requiredOpenBranches = new Map<string, number>();
        const missingBaseEntries: FileEntry[] = [];

        const ensureVisibleInParent = (parentPath: string, found: FileEntry): void => {
          if (parentPath === baseDisplayPath) {
            if (
              !baseItems.some((it) => it.displayPath === found.displayPath) &&
              !missingBaseEntries.some((it) => it.displayPath === found.displayPath)
            ) {
              missingBaseEntries.push(found);
            }
            return;
          }
          const newlyOpened = newlyOpenedBranches[parentPath];
          if (newlyOpened) {
            if (!newlyOpened.items.some((it) => it.displayPath === found.displayPath)) {
              newlyOpenedBranches[parentPath] = {
                ...newlyOpened,
                items: [...newlyOpened.items, found],
              };
            }
            return;
          }
          const list = branchEntriesToMerge.get(parentPath) ?? [];
          if (!list.some((it) => it.displayPath === found.displayPath)) {
            list.push(found);
            branchEntriesToMerge.set(parentPath, list);
          }
        };

        for (let i = 0; i < relSegments.length - 1; i += 1) {
          if (!isRevealStillValid(baseDisplayPath)) {
            return "cancelled";
          }
          const seg = relSegments[i];
          let folderEntry = curItems.find((it) => it.name === seg && isFolderLikeEntry(it));
          if (!folderEntry) {
            const exact = await callDirList({
              session: sessionId,
              dir: curCap,
              exactName: seg,
              limit: 20,
              hidden: true,
              sort: sortField,
              direction: sortDirection,
            }).catch(() => null);
            if (!isRevealStillValid(baseDisplayPath)) return "cancelled";
            folderEntry = exact?.items.find((it) => it.name === seg && isFolderLikeEntry(it));
            if (folderEntry) {
              ensureVisibleInParent(curPath, folderEntry);
            }
          }
          if (!folderEntry) return "fallback";

          const existingBranch = expandedDirsRef.current[folderEntry.displayPath];
          if (existingBranch && !existingBranch.loading && existingBranch.querySig === reqQuerySig) {
            requiredOpenBranches.set(folderEntry.displayPath, existingBranch.branchGen);
            curCap = existingBranch.dirCap;
            curPath = existingBranch.displayPath;
            curItems = existingBranch.items;
          } else {
            const listed = await callDirList({
              session: sessionId,
              dir: folderEntry.id,
              limit: 200,
              hidden: showHidden,
              sort: sortField,
              direction: sortDirection,
            }).catch(() => null);
            if (!isRevealStillValid(baseDisplayPath)) return "cancelled";
            if (!listed) return "fallback";
            newlyOpenedBranches[folderEntry.displayPath] = {
              dirCap: listed.directory.dir,
              displayPath: listed.directory.displayPath,
              loading: false,
              loadingMore: false,
              items: listed.items,
              nextCursor: listed.nextCursor,
              branchGen: ++branchGenCounterRef.current,
              querySig: reqQuerySig,
            };
            curCap = listed.directory.dir;
            curPath = listed.directory.displayPath;
            curItems = listed.items;
          }
        }

        if (!isRevealStillValid(baseDisplayPath)) {
          return "cancelled";
        }
        const leafName = relSegments[relSegments.length - 1];
        let leafEntry = curItems.find((it) => it.name === leafName);
        if (!leafEntry) {
          const exact = await callDirList({
            session: sessionId,
            dir: curCap,
            exactName: leafName,
            limit: 20,
            hidden: true,
            sort: sortField,
            direction: sortDirection,
          }).catch(() => null);
          if (!isRevealStillValid(baseDisplayPath)) return "cancelled";
          leafEntry = exact?.items.find((it) => it.name === leafName);
          if (leafEntry) {
            ensureVisibleInParent(curPath, leafEntry);
          }
        }
        if (!isRevealStillValid(baseDisplayPath)) return "cancelled";
        if (!leafEntry) return "fallback";

        // Treat collapse/replacement of any pre-existing traversed branch as cancellation (never navigate away!)
        for (const [branchPath, expectedGen] of requiredOpenBranches) {
          const liveBranch = expandedDirsRef.current[branchPath];
          if (!liveBranch || liveBranch.loading || liveBranch.branchGen !== expectedGen || liveBranch.querySig !== reqQuerySig) {
            return "cancelled";
          }
        }

        // If Load More inserted the target row while `exactName` was awaiting, select the retained live handle!
        const liveParentItems =
          curPath === baseDisplayPath ? entriesRef.current : expandedDirsRef.current[curPath]?.items;
        const selectedTarget =
          liveParentItems?.find((it) => it.displayPath === leafEntry.displayPath) ?? leafEntry;

        if (missingBaseEntries.length > 0) {
          setEntries((prev) => {
            if (currentDirPathRef.current !== baseDisplayPath) return prev;
            const seen = new Set(prev.map((it) => it.displayPath));
            const extra = missingBaseEntries.filter((it) => !seen.has(it.displayPath));
            return extra.length > 0 ? [...prev, ...extra] : prev;
          });
        }
        if (Object.keys(newlyOpenedBranches).length > 0 || branchEntriesToMerge.size > 0) {
          setExpandedDirs((prev) => {
            if (currentDirPathRef.current !== baseDisplayPath) return prev;
            for (const [branchPath, expectedGen] of requiredOpenBranches) {
              const curBranch = prev[branchPath];
              if (!curBranch || curBranch.loading || curBranch.branchGen !== expectedGen || curBranch.querySig !== reqQuerySig) {
                return prev;
              }
            }
            let changed = false;
            const next = { ...prev };
            for (const [branchPath, newBranch] of Object.entries(newlyOpenedBranches)) {
              if (!next[branchPath]) {
                next[branchPath] = newBranch;
                changed = true;
              }
            }
            for (const [branchPath, extraEntries] of branchEntriesToMerge) {
              const curBranch = next[branchPath];
              if (!curBranch || curBranch.loading || curBranch.querySig !== reqQuerySig) continue;
              const seen = new Set(curBranch.items.map((it) => it.displayPath));
              const toAdd = extraEntries.filter((it) => !seen.has(it.displayPath));
              if (toAdd.length > 0) {
                next[branchPath] = {
                  ...curBranch,
                  items: [...curBranch.items, ...toAdd],
                };
                changed = true;
              }
            }
            return changed ? next : prev;
          });
        }
        setSelectedEntry(selectedTarget);
        setSelectedParentPath(curPath);
        setSelectedParentCap(curCap);
        requestScrollToPath(selectedTarget.displayPath);
        return "revealed";
      };

      // Case 1: target is inside currentDir (direct child or nested subfolder up to depth 8)
      const underCurrent = matchRemotePrefix(liveDir.displayPath, absPath, flavor);
      if (underCurrent.matched && underCurrent.relativeSegments.length > 0) {
        const outcome = await expandAndSelectUnder(
          liveDir.dir,
          liveDir.displayPath,
          curEntries,
          underCurrent.relativeSegments,
        );
        if (
          outcome !== "fallback" ||
          !mountedRef.current ||
          !autoRevealRef.current ||
          mySeq !== revealSeqRef.current ||
          activeSessionRef.current !== sessionId
        ) {
          return;
        }
      }

      // Case 2: target is inside workspaceRoot while currentDir is elsewhere -> navigate to workspaceRoot & expand!
      if (workspaceRoot && workspaceRoot.displayPath !== liveDir.displayPath) {
        const underWorkspace = matchRemotePrefix(workspaceRoot.displayPath, absPath, flavor);
        if (underWorkspace.matched && underWorkspace.relativeSegments.length > 0 && underWorkspace.relativeSegments.length <= 8) {
          const loaded = await loadDirectory(sessionId, workspaceRoot.dirCap, {
            pushHistory: false,
            revealSeq: mySeq,
          });
          if (!loaded || !isRevealStillValid(loaded.directory.displayPath)) return;
          const outcome = await expandAndSelectUnder(
            loaded.directory.dir,
            loaded.directory.displayPath,
            loaded.items,
            underWorkspace.relativeSegments,
          );
          if (
            outcome !== "fallback" ||
            !mountedRef.current ||
            !autoRevealRef.current ||
            mySeq !== revealSeqRef.current ||
            activeSessionRef.current !== sessionId
          ) {
            return;
          }
        }
      }

      // Case 3: deep target (> 8 levels) or outside workspaceRoot (already authorized parent/root) -> silently navigate to its parent dir
      const parentPath = dirnameForFlavor(absPath, flavor);
      const resolved = await callDirResolvePath({ session: sessionId, path: parentPath }).catch(() => null);
      if (
        !mountedRef.current ||
        !autoRevealRef.current ||
        mySeq !== revealSeqRef.current ||
        activeSessionRef.current !== sessionId ||
        resolved?.status !== "ok" ||
        !resolved.directory
      ) {
        return;
      }
      const loaded = await loadDirectory(sessionId, resolved.directory.dir, {
        pushHistory: false,
        revealSeq: mySeq,
      });
      if (!loaded || !isRevealStillValid(loaded.directory.displayPath)) return;
      const leafMatch = matchRemotePrefix(loaded.directory.displayPath, absPath, flavor);
      if (leafMatch.matched && leafMatch.relativeSegments.length === 1) {
        const leafName = leafMatch.relativeSegments[0];
        let hit = loaded.items.find((it) => it.name === leafName);
        let fromExactLookup = false;
        if (!hit) {
          const listed = await callDirList({
            session: sessionId,
            dir: loaded.directory.dir,
            exactName: leafName,
            limit: 20,
            hidden: true,
            sort: sortField,
            direction: sortDirection,
          }).catch(() => null);
          if (!isRevealStillValid(loaded.directory.displayPath)) return;
          hit = listed?.items.find((it) => it.name === leafName);
          fromExactLookup = Boolean(hit);
        }
        if (hit && isRevealStillValid(loaded.directory.displayPath)) {
          const retainedHit =
            entriesRef.current.find((it) => it.displayPath === hit.displayPath) ?? hit;
          if (fromExactLookup) {
            const matchedHit = hit;
            setEntries((prev) => {
              if (currentDirPathRef.current !== loaded.directory.displayPath) return prev;
              return prev.some((it) => it.displayPath === matchedHit.displayPath) ? prev : [...prev, matchedHit];
            });
          }
          setSelectedEntry(retainedHit);
          setSelectedParentPath(loaded.directory.displayPath);
          setSelectedParentCap(loaded.directory.dir);
          requestScrollToPath(retainedHit.displayPath);
        }
      }
    },
    [
      callDirList,
      callDirResolvePath,
      capabilities?.pathFlavor,
      loadDirectory,
      requestScrollToPath,
      sessionId,
      showHidden,
      sortDirection,
      sortField,
      workspaceRoot,
    ],
  );

  const revealFilePathInTreeRef = useRef(revealFilePathInTree);
  revealFilePathInTreeRef.current = revealFilePathInTree;
  const hasCurrentDir = Boolean(currentDir);

  useEffect(() => {
    if (!autoReveal || !sessionId || !hasCurrentDir) return;
    const flavor = capabilities?.pathFlavor ?? "posix";
    const rootPath = workspaceRoot?.displayPath ?? workspaceDir ?? null;
    return subscribeActiveWorkspaceFile({
      hostId: host.id,
      workspaceId,
      onActiveFile: ({ path }) => {
        const abs = resolveWorkspaceTabFilePath(path, rootPath, flavor);
        if (abs) {
          void revealFilePathInTreeRef.current(abs);
        }
      },
    });
  }, [
    autoReveal,
    capabilities?.pathFlavor,
    hasCurrentDir,
    host.id,
    sessionId,
    workspaceDir,
    workspaceId,
    workspaceRoot?.displayPath,
  ]);

  // Background pre-warm: keep local desktop mount table hot AND auto-materialize mount mappings
  // BEFORE the user ever right-clicks (works both with local plugin AND zero-install over SSH!).
  useEffect(() => {
    if (!capabilities || devicePrefsLoading) return;
    let active = true;
    const expectedSelectionKey = desktopSelectionKey;
    void (async () => {
      const target = await resolveDesktopExecutionTarget({
        currentHostId: host.id,
        hosts: stableHosts,
        preferredDesktopHostId,
        currentHostOs: capabilities.os,
        currentHostHasGui: capabilities.supportsNativeDesktopOpen,
      });
      if (!active || desktopSelectionKeyRef.current !== expectedSelectionKey) return;
      if (target.kind === "remote_bridge") {
        setRemoteDesktopState({
          bridge: target.bridge,
          forHostId: host.id,
          forPreferredHostId: preferredDesktopHostId,
          sshTargetHint: target.sshTargetHint,
          sshTargetAuthoritative: target.sshTargetAuthoritative,
          remoteAddresses: target.remoteAddresses,
        });
        const checkAutoMaterializeSync = (): boolean => {
          if (!active || !mountedRef.current || desktopSelectionKeyRef.current !== expectedSelectionKey) {
            return false;
          }
          const bid = target.bridge.hostId ?? target.bridge.cachedInfo?.selfServerId ?? null;
          if (!bid) return false;
          const summary = hostsRef.current.find((h) => h.serverId === bid);
          if (summary && summary.status !== "online") return false;
          if (target.bridge.cachedInfo?.capabilities.supportsNativeDesktopOpen === false) return false;
          if (
            !target.bridge.key.startsWith("zero-install:") &&
            !listDesktopHostBridges().includes(target.bridge)
          ) {
            return false;
          }
          if (preferredDesktopHostId && preferredDesktopHostId === bid) {
            return true;
          }
          return hasPositiveDesktopLocalitySync(bid, hostsRef.current);
        };
        const authorizeAutoMaterializeLive = async (): Promise<boolean> => {
          if (!active || !mountedRef.current || desktopSelectionKeyRef.current !== expectedSelectionKey) {
            return false;
          }
          const bid = target.bridge.hostId ?? target.bridge.cachedInfo?.selfServerId ?? null;
          if (!bid) return false;
          const summary = hostsRef.current.find((h) => h.serverId === bid);
          if (summary && summary.status !== "online") return false;
          if (target.bridge.cachedInfo?.capabilities.supportsNativeDesktopOpen === false) return false;
          if (
            !target.bridge.key.startsWith("zero-install:") &&
            !listDesktopHostBridges().includes(target.bridge)
          ) {
            return false;
          }
          if (preferredDesktopHostId && preferredDesktopHostId === bid) {
            return true;
          }
          return isDesktopTargetLocallyAuthorizedLive(bid, hostsRef.current);
        };
        void autoMaterializeMountMappings({
          bridge: target.bridge,
          remoteHostId: host.id,
          remoteHostLabel: host.label,
          remoteHomePath: capabilities.homePath,
          workspaceRootPath: workspaceRoot?.displayPath ?? currentDirPathRef.current ?? null,
          sampleRemotePath: currentDirPathRef.current ?? workspaceRoot?.displayPath ?? null,
          remoteHostName: capabilities.hostname,
          sshTargetHint: target.sshTargetHint,
          remoteFlavor: capabilities.pathFlavor,
          isStillValid: checkAutoMaterializeSync,
          authorize: authorizeAutoMaterializeLive,
        })
          .then(() => {
            if (
              active &&
              mountedRef.current &&
              desktopSelectionKeyRef.current === expectedSelectionKey &&
              activeRemoteDesktopRef.current?.bridge === target.bridge
            ) {
              void refreshRemoteHostMappings(target.bridge, expectedSelectionKey);
            }
          })
          .catch(() => {});
      } else {
        setRemoteDesktopState(null);
        setQuickBindState(null);
      }
    })();
    return () => {
      active = false;
    };
  }, [
    capabilities,
    desktopSelectionKey,
    devicePrefsLoading,
    host.id,
    host.label,
    preferredDesktopHostId,
    refreshRemoteHostMappings,
    stableHosts,
    workspaceRoot?.displayPath,
  ]);

  const openConfigureMountModal = useCallback(
    async (targetDirPath?: string) => {
      if (devicePrefsLoading) {
        toast.show(t("common.loading"), { variant: "info" });
        return;
      }
      const expectedSelectionKey = desktopSelectionKeyRef.current;
      // Always re-resolve live execution target on open so transport/locality changes take effect immediately!
      const target = await resolveDesktopExecutionTarget({
        currentHostId: host.id,
        hosts: stableHosts,
        preferredDesktopHostId,
        currentHostOs: capabilities?.os ?? null,
        currentHostHasGui: capabilities?.supportsNativeDesktopOpen ?? null,
      });
      if (!mountedRef.current || desktopSelectionKeyRef.current !== expectedSelectionKey) {
        return;
      }
      if (target.kind === "remote_bridge") {
        setRemoteDesktopState({
          bridge: target.bridge,
          forHostId: host.id,
          forPreferredHostId: preferredDesktopHostId,
          sshTargetHint: target.sshTargetHint,
          sshTargetAuthoritative: target.sshTargetAuthoritative,
          remoteAddresses: target.remoteAddresses,
        });
        const latestScanAtMs = getBridgeLastMountScanAtMs(target.bridge) ?? target.lastMountScanAtMs ?? null;
        setQuickBindState({
          instanceId: ++quickBindInstanceSeqRef.current,
          bridge: target.bridge,
          forHostId: host.id,
          forPreferredHostId: preferredDesktopHostId,
          remotePrefix: workspaceRoot?.displayPath ?? targetDirPath ?? currentDir?.displayPath ?? "/",
          sshTargetHint: target.sshTargetHint,
          sshTargetAuthoritative: target.sshTargetAuthoritative,
          remoteAddresses: target.remoteAddresses,
          freshlyProbedMounts: Boolean(
            target.freshlyProbedMounts || (latestScanAtMs !== null && Date.now() - latestScanAtMs < 10_000),
          ),
          lastFullResolveAtMs: Date.now(),
          pending: null,
        });
      } else {
        setRemoteDesktopState(null);
        setQuickBindState(null);
        toast.error(t("common.noGuiSession"));
      }
    },
    [
      capabilities?.os,
      capabilities?.supportsNativeDesktopOpen,
      currentDir?.displayPath,
      devicePrefsLoading,
      host.id,
      preferredDesktopHostId,
      stableHosts,
      t,
      toast,
      workspaceRoot?.displayPath,
    ],
  );

  // Zero-pairing, zero-local-plugin 1-click Desktop Action ("Show in File Explorer/Finder", "Open With...", "Open External Terminal")
  const triggerDesktopAction = useCallback(
    async (
      req: PendingDesktopRequest,
      override?: {
        preferredMappingId?: string;
        preferredLocalPath?: string;
        fallbackSshTried?: boolean;
        prevalidatedTarget?: {
          bridge: RegisteredDesktopHostBridge;
          sshTargetHint?: string;
          sshTargetAuthoritative?: boolean;
          remoteAddresses?: string[];
        };
      },
    ) => {
      if (!sessionId || !currentDir) return;
      if (devicePrefsLoading) {
        toast.show(t("common.loading"), { variant: "info" });
        return;
      }
      const expectedSelectionKey = desktopSelectionKeyRef.current;
      const targetCap = req.target ? req.target.id : req.parentCap;
      const targetPath = req.target ? req.target.displayPath : req.parentPath;
      const targetKind: EntryKind = req.target ? (isFolderLikeEntry(req.target) ? "directory" : "file") : "directory";
      const dirPath = req.target && !isFolderLikeEntry(req.target) ? req.parentPath : targetPath;
      const remoteFlavor = capabilities?.pathFlavor ?? "posix";

      try {
        let target: Awaited<ReturnType<typeof resolveDesktopExecutionTarget>> | null = null;
        if (override?.prevalidatedTarget) {
          const pv = override.prevalidatedTarget;
          const bid = pv.bridge.hostId ?? pv.bridge.cachedInfo?.selfServerId ?? null;
          const summary = bid ? hostsRef.current.find((h) => h.serverId === bid) : null;
          const stillRegistered =
            pv.bridge.key.startsWith("zero-install:") || listDesktopHostBridges().includes(pv.bridge);
          const authOk =
            Boolean(bid && summary && summary.status === "online" && stillRegistered) &&
            pv.bridge.cachedInfo?.capabilities.supportsNativeDesktopOpen !== false &&
            (Boolean(preferredDesktopHostId && preferredDesktopHostId === bid) ||
              (await isDesktopTargetLocallyAuthorizedLive(bid!, hostsRef.current)));
          if (authOk && mountedRef.current && desktopSelectionKeyRef.current === expectedSelectionKey) {
            const pvScanAtMs = getBridgeLastMountScanAtMs(pv.bridge);
            target = {
              kind: "remote_bridge",
              bridge: pv.bridge,
              sshTargetHint: pv.sshTargetHint,
              sshTargetAuthoritative: pv.sshTargetAuthoritative,
              remoteAddresses: pv.remoteAddresses,
              freshlyProbedMounts: false,
              ...(pvScanAtMs !== null ? { lastMountScanAtMs: pvScanAtMs } : {}),
            };
          }
        }
        if (!target) {
          target = await resolveDesktopExecutionTarget({
            currentHostId: host.id,
            hosts: stableHosts,
            preferredDesktopHostId,
            currentHostOs: capabilities?.os ?? null,
            currentHostHasGui: capabilities?.supportsNativeDesktopOpen ?? null,
          });
        }
        if (!mountedRef.current || desktopSelectionKeyRef.current !== expectedSelectionKey) {
          return;
        }
        if (target.kind === "remote_bridge") {
          setRemoteDesktopState({
            bridge: target.bridge,
            forHostId: host.id,
            forPreferredHostId: preferredDesktopHostId,
            sshTargetHint: target.sshTargetHint,
            sshTargetAuthoritative: target.sshTargetAuthoritative,
            remoteAddresses: target.remoteAddresses,
          });
        } else {
          setRemoteDesktopState(null);
          setQuickBindState(null);
        }

        let result;
        if (target.kind === "none") {
          toast.error(t("common.noGuiSession"));
          return;
        } else if (target.kind === "local_self") {
          result = await callDesktopExecute({
            mode: "local_workspace",
            localSession: sessionId,
            localTargetCap: targetCap,
            remoteFlavor,
            action: req.action,
            preferredMappingId: override?.preferredMappingId,
            preferredLocalPath: override?.preferredLocalPath,
          });
        } else {
          result = await target.bridge.executeDesktop({
            mode: "remote_mount",
            remoteHostId: host.id,
            remoteHostName: capabilities?.hostname ?? host.label,
            remoteHomePath: capabilities?.homePath ?? null,
            sshTargetHint: target.sshTargetHint,
            sshTargetAuthoritative: target.sshTargetAuthoritative,
            remoteAddresses: target.remoteAddresses,
            remotePath: targetPath,
            remoteParentDir: dirPath,
            remoteFlavor,
            targetKind,
            action: req.action,
            preferredMappingId: override?.preferredMappingId,
            preferredLocalPath: override?.preferredLocalPath,
          });
        }
        if (!mountedRef.current || desktopSelectionKeyRef.current !== expectedSelectionKey) {
          return;
        }

        if (result.status === "launched") {
          toast.show(result.detail ?? result.targetLabel ?? t("menu.desktopLaunched"), { variant: "success" });
          return;
        }
        if (result.status === "pending") {
          toast.show(
            t("menu.desktopPending", { target: result.detail ?? result.targetLabel ?? t("menu.desktopLaunched") }),
            { variant: "info" },
          );
          return;
        }

        // For "Open in External Terminal" on an unmounted SSH host, seamlessly fall back to native SSH terminal
        // reusing the already-validated bridge & endpoint metadata (with live auth check, zero duplicate full resolution!).
        if (
          result.status === "unbound" &&
          req.action === "open-native-terminal" &&
          !override?.fallbackSshTried &&
          target.kind === "remote_bridge"
        ) {
          await triggerDesktopAction(
            { ...req, action: "open-ssh-terminal" },
            {
              ...override,
              fallbackSshTried: true,
              prevalidatedTarget: {
                bridge: target.bridge,
                sshTargetHint: target.sshTargetHint,
                sshTargetAuthoritative: target.sshTargetAuthoritative,
                remoteAddresses: target.remoteAddresses,
              },
            },
          );
          return;
        }

        if (result.status === "ambiguous" && result.candidates.length > 0) {
          setAmbiguousDesktop({ candidates: result.candidates, pending: req });
          return;
        }

        if (result.status === "unavailable") {
          toast.error(result.reason ?? t("common.noGuiSession"));
          return;
        }

        if (
          (result.status === "unbound" || result.status === "mount_offline") &&
          target.kind === "remote_bridge"
        ) {
          if (result.status === "mount_offline") {
            const baseMsg = result.resolvedLocalPath
              ? t("connections.pathMissingOffline", { path: result.resolvedLocalPath })
              : t("connections.handoffOffline");
            const detailReason = result.reason?.trim() ?? "";
            if (detailReason) {
              console.warn("[FilePort Desktop] mount_offline:", result.resolvedLocalPath, detailReason);
            }
            toast.error(detailReason ? `${baseMsg} (${detailReason})` : baseMsg);
          }
          // Only skip Quick Bind's initial forced mount scan when mounts were genuinely scanned recently
          // (never after an SSH-only action or a registered bridge that performed no mount scan!).
          const latestScanAtMs = getBridgeLastMountScanAtMs(target.bridge) ?? target.lastMountScanAtMs ?? null;
          const mountsRecentlyScanned = Boolean(
            req.action !== "open-ssh-terminal" &&
              (target.freshlyProbedMounts || (latestScanAtMs !== null && Date.now() - latestScanAtMs < 10_000)),
          );
          setQuickBindState({
            instanceId: ++quickBindInstanceSeqRef.current,
            bridge: target.bridge,
            forHostId: host.id,
            forPreferredHostId: preferredDesktopHostId,
            remotePrefix: workspaceRoot?.displayPath ?? dirPath,
            sshTargetHint: target.sshTargetHint,
            sshTargetAuthoritative: target.sshTargetAuthoritative,
            remoteAddresses: target.remoteAddresses,
            freshlyProbedMounts: mountsRecentlyScanned,
            lastFullResolveAtMs: Date.now(),
            pending: req,
          });
          return;
        }

        toast.error(result.reason ?? t("common.noGuiSession"));
      } catch (error) {
        if (mountedRef.current && desktopSelectionKeyRef.current === expectedSelectionKey) {
          toast.error(error instanceof Error ? error.message : String(error));
        }
      }
    },
    [
      callDesktopExecute,
      capabilities?.homePath,
      capabilities?.hostname,
      capabilities?.os,
      capabilities?.pathFlavor,
      capabilities?.supportsNativeDesktopOpen,
      currentDir,
      devicePrefsLoading,
      host.id,
      host.label,
      preferredDesktopHostId,
      sessionId,
      stableHosts,
      t,
      toast,
      workspaceRoot?.displayPath,
    ],
  );

  // Mutations
  const handleCreateEntry = useCallback(
    async (kind: "file" | "directory", parentCap: string, parentPath: string, name: string) => {
      if (!sessionId) return;
      const expectedSession = sessionId;
      const expectedNavGen = navGenRef.current;
      try {
        const res = await callEntryCreate({
          session: sessionId,
          parent: parentCap,
          kind,
          name,
          op: randomUuidClient(),
        });
        if (res.status === "committed") {
          setInlineCreate(null);
          await refreshBranchOrRoot(parentPath, { expectedSession, expectedNavGen });
        } else {
          toast.error(
            formatConflictForDisplay(
              res.conflict,
              (key, params) => t(key as Parameters<typeof t>[0], params as never),
              res.message ?? t("common.createFailed"),
            ),
          );
        }
      } catch (error) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    },
    [callEntryCreate, refreshBranchOrRoot, sessionId, t, toast],
  );

  const handleRenameEntry = useCallback(
    async (entry: FileEntry, parentPath: string, newName: string) => {
      if (!sessionId || newName === entry.name) {
        setRenamingNode(null);
        return;
      }
      const expectedSession = sessionId;
      const expectedNavGen = navGenRef.current;
      try {
        const res = await callEntryRename({
          session: sessionId,
          entry: entry.id,
          expectedRev: entry.revision,
          name: newName,
          op: randomUuidClient(),
        });
        if (res.status === "committed") {
          setRenamingNode(null);
          await refreshBranchOrRoot(parentPath, { expectedSession, expectedNavGen });
        } else {
          toast.error(
            formatConflictForDisplay(
              res.conflict,
              (key, params) => t(key as Parameters<typeof t>[0], params as never),
              res.message ?? t("common.renameFailed"),
            ),
          );
        }
      } catch (error) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    },
    [callEntryRename, refreshBranchOrRoot, sessionId, t, toast],
  );

  const handleMoveToTrash = useCallback(
    async (entry: FileEntry, parentPath: string) => {
      if (!sessionId) return;
      const expectedSession = sessionId;
      const expectedNavGen = navGenRef.current;
      try {
        const opId = randomUuidClient();
        const res = await callTrashPut({
          session: sessionId,
          entries: [{ entry: entry.id, expectedRev: entry.revision }],
          op: opId,
        });
        if (res.pending) {
          const settled = await pollPendingOperationReceipt(callOpStatus, sessionId, opId);
          if (settled.status === "committed") {
            if (settled.warnings && settled.warnings.length > 0) {
              toast.show(
                formatConflictForDisplay(
                  settled.warnings[0],
                  (key, params) => t(key as Parameters<typeof t>[0], params as never),
                  t("conflict.partial_cleanup"),
                ),
                { variant: "warning" },
              );
            } else {
              toast.show(t("menu.moveToTrash"), { variant: "success" });
            }
          } else {
            toast.error(
              formatConflictForDisplay(
                settled.conflict,
                (key, params) => t(key as Parameters<typeof t>[0], params as never),
                settled.message ?? t("common.jobFailed", { reason: settled.status }),
              ),
            );
          }
          await refreshBranchOrRoot(parentPath, { expectedSession, expectedNavGen });
          return;
        }
        if (res.conflicts.length > 0) {
          toast.error(
            formatConflictForDisplay(
              res.conflicts[0],
              (key, params) => t(key as Parameters<typeof t>[0], params as never),
              t("conflict.boundary_denied"),
            ),
          );
        } else {
          toast.show(t("menu.moveToTrash"), { variant: "success" });
        }
        await refreshBranchOrRoot(parentPath, { expectedSession, expectedNavGen });
      } catch (error) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    },
    [callOpStatus, callTrashPut, refreshBranchOrRoot, sessionId, t, toast],
  );

  const handleConfirmPermanentDelete = useCallback(async () => {
    if (!sessionId || !permanentDeleteTarget) return;
    const expectedSession = sessionId;
    const expectedNavGen = navGenRef.current;
    setDeletingPermanent(true);
    try {
      const res = await callEntryDeletePermanent({
        session: sessionId,
        entries: [{ entry: permanentDeleteTarget.entry.id, expectedRev: permanentDeleteTarget.entry.revision }],
        op: randomUuidClient(),
      });
      if (res.conflicts.length > 0) {
        toast.error(
          formatConflictForDisplay(
            res.conflicts[0],
            (key, params) => t(key as Parameters<typeof t>[0], params as never),
            t("conflict.boundary_denied"),
          ),
        );
      } else {
        toast.show(t("trash.purged", { count: res.deletedCount }), { variant: "success" });
      }
      const parent = permanentDeleteTarget.parentPath;
      setPermanentDeleteTarget(null);
      await refreshBranchOrRoot(parent, { expectedSession, expectedNavGen });
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setDeletingPermanent(false);
    }
  }, [callEntryDeletePermanent, permanentDeleteTarget, refreshBranchOrRoot, sessionId, t, toast]);

  const writeClipboard = useCallback(
    (mode: "copy" | "cut", entriesToClip: FileEntry[], parentPath: string) => {
      if (!sessionId || entriesToClip.length === 0) return;
      const echoText = entriesToClip.map((e) => e.displayPath).join("\n");
      syncSystemClipboardText(echoText);
      setSharedFileClipboard({
        mode,
        hostId: host.id,
        hostLabel: host.label,
        sourceWorkspaceId: workspaceId,
        sourceSession: sessionId,
        sourceParentPath: parentPath,
        entries: entriesToClip,
        copiedAtMs: Date.now(),
        systemClipboardEcho: echoText,
      });
    },
    [host.id, host.label, sessionId, workspaceId],
  );

  const transferEntriesToDestination = useCallback(
    async (
      payload: InternalDragPayload,
      mode: "copy" | "cut",
      destCap: string,
      destPath: string,
      clearClipboardOnCut: boolean,
      initiatingCopiedAtMs?: number,
    ) => {
      if (!sessionId || !currentDir || payload.entries.length === 0) return;

      const clearInitiatingCutClipboard = () => {
        if (!clearClipboardOnCut) return;
        const currentClip = getSharedFileClipboard();
        if (
          currentClip &&
          currentClip.mode === "cut" &&
          (initiatingCopiedAtMs === undefined || currentClip.copiedAtMs === initiatingCopiedAtMs)
        ) {
          setSharedFileClipboard(null);
        }
      };

      // Path A: Same host (same workspace OR cross-workspace instant native OS copy/move via sourceSession!)
      if (payload.sourceHostId === host.id) {
        const normDest = normalizePathForCompare(destPath);
        const normSrcParent = normalizePathForCompare(payload.sourceParentPath);
        for (const entry of payload.entries) {
          const normEntry = normalizePathForCompare(entry.displayPath);
          if (normDest === normEntry || normDest.startsWith(`${normEntry}/`)) {
            toast.error(t("common.cannotDropIntoSelf"));
            return;
          }
        }
        if (mode === "cut" && normSrcParent === normDest) {
          return;
        }

        const pollSameHostJob = async (jobId: string) => {
          let transientErrors = 0;
          for (let attempt = 0; attempt < 300; attempt += 1) {
            await new Promise<void>((r) => {
              setTimeout(() => r(), 140);
            });
            try {
              const st = await callJobStatus({ session: sessionId, jobId, limit: 100 });
              transientErrors = 0;
              if (st.status !== "running") {
                return st;
              }
            } catch (pollErr) {
              transientErrors += 1;
              if (transientErrors >= 5) {
                throw pollErr;
              }
            }
          }
          return null;
        };

        const isConfirmedExpiredSessionError = (err: unknown): boolean => {
          const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
          return msg.includes("unknown or expired") || msg.includes("unknown session") || msg.includes("expired session");
        };

        const startSameHostJob = async (
          srcSessionId: string,
          entryCaps: string[],
          opId: string,
          expectedRevs?: string[],
        ) => {
          if (mode === "cut") {
            return callEntryMove({
              session: sessionId,
              sourceSession: srcSessionId !== sessionId ? srcSessionId : undefined,
              entries: entryCaps,
              expectedRevs,
              destination: destCap,
              policy: "keepBoth",
              op: opId,
            });
          }
          return callEntryCopy({
            session: sessionId,
            sourceSession: srcSessionId !== sessionId ? srcSessionId : undefined,
            entries: entryCaps,
            destination: destCap,
            policy: "keepBoth",
            op: opId,
          });
        };

        const pasteSession = sessionId;
        const pasteNavGen = navGenRef.current;
        try {
          toast.show(t("common.jobRunning"), { variant: "info" });
          const isCrossWorkspace = payload.sourceSession !== sessionId;
          const initialOpId = randomUuidClient();
          const expectedRevs = payload.entries.map((e) => e.revision);
          let finalStatus: Awaited<ReturnType<typeof pollSameHostJob>> = null;
          let needsReopenRetry = false;
          let startedJobId: string | null = null;

          try {
            const started = await startSameHostJob(
              payload.sourceSession,
              payload.entries.map((e) => e.id),
              initialOpId,
              expectedRevs,
            );
            startedJobId = started.jobId;
          } catch (startErr) {
            if (!isCrossWorkspace || !isConfirmedExpiredSessionError(startErr)) {
              throw startErr;
            }
            needsReopenRetry = true;
          }

          if (startedJobId) {
            finalStatus = await pollSameHostJob(startedJobId);
            if (
              isCrossWorkspace &&
              finalStatus &&
              finalStatus.processedCount === 0 &&
              finalStatus.conflicts?.some((cf) => cf.code === "boundary_denied")
            ) {
              needsReopenRetry = true;
            }
          }

          // If the origin workspace session expired after switching tabs, reopen it and verify EVERY entry's path, kind, and revision!
          if (needsReopenRetry) {
            const reopened = await callSessionOpen({ workspaceId: payload.sourceWorkspaceId, protocol: 1 });
            const resolvedParent = await callDirResolvePath({
              session: reopened.session,
              path: payload.sourceParentPath,
            });
            if (resolvedParent.status !== "ok" || !resolvedParent.directory) {
              throw new Error(t("conflict.boundary_denied"));
            }
            const freshCaps: string[] = [];
            for (const orig of payload.entries) {
              // O(1) exact-name lookup avoids enumerating huge parent directories & capability FIFO eviction!
              const exactRes = await callDirList({
                session: reopened.session,
                dir: resolvedParent.directory.dir,
                exactName: orig.name,
                limit: 200,
                hidden: true,
                sort: "name",
                direction: "asc",
              });
              const hit = exactRes.items.find(
                (item) =>
                  item.displayPath === orig.displayPath &&
                  item.kind === orig.kind &&
                  item.revision === orig.revision,
              );
              if (hit) freshCaps.push(hit.id);
            }
            if (freshCaps.length !== payload.entries.length) {
              throw new Error(t("conflict.revision_mismatch"));
            }
            const retryOpId = startedJobId ? randomUuidClient() : initialOpId;
            const retried = await startSameHostJob(reopened.session, freshCaps, retryOpId, expectedRevs);
            finalStatus = await pollSameHostJob(retried.jobId);
          }

          if (finalStatus) {
            if (finalStatus.status === "failed") {
              toast.error(t("common.jobFailed", { reason: finalStatus.error ?? "failed" }));
            } else if (finalStatus.conflicts && finalStatus.conflicts.length > 0) {
              toast.show(
                formatConflictForDisplay(
                  finalStatus.conflicts[0],
                  (key, params) => t(key as Parameters<typeof t>[0], params as never),
                  t("conflict.skipped_entry"),
                ),
                { variant: "warning" },
              );
            } else if (finalStatus.processedCount > 0) {
              toast.show(
                t(mode === "cut" ? "common.movedSuccess" : "common.copiedSuccess", {
                  count: finalStatus.processedCount,
                }),
                { variant: "success" },
              );
            }
          }

          const sameHostFullySucceeded = Boolean(
            finalStatus &&
              finalStatus.status === "completed" &&
              (!finalStatus.conflicts || finalStatus.conflicts.length === 0) &&
              finalStatus.processedCount > 0,
          );
          if (mode === "cut" && sameHostFullySucceeded) {
            clearInitiatingCutClipboard();
          }
          await refreshBranchOrRoot(destPath, { expectedSession: pasteSession, expectedNavGen: pasteNavGen });
          if (
            mode === "cut" &&
            normSrcParent !== normDest &&
            activeSessionRef.current === pasteSession &&
            navGenRef.current === pasteNavGen &&
            currentDirPathRef.current === currentDir.displayPath
          ) {
            if (
              expandedDirsRef.current[payload.sourceParentPath] ||
              normSrcParent === normalizePathForCompare(currentDir.displayPath)
            ) {
              await refreshBranchOrRoot(payload.sourceParentPath, {
                expectedSession: pasteSession,
                expectedNavGen: pasteNavGen,
              });
            }
          }
          skipNextSelfMutatedRef.current = true;
          notifyWorkspaceFsMutated(host.id);
        } catch (error) {
          toast.error(error instanceof Error ? error.message : String(error));
        }
        return;
      }

      // Path B: Cross-host streaming copy / cut via TransferQueue (works across SSH/local hosts!)
      const sourceBridge = findDesktopHostBridgeById(payload.sourceHostId);
      if (!sourceBridge?.workspaceRpc) {
        toast.error(t("common.crossHostPasteUnsupported"));
        return;
      }
      try {
        toast.show(t("common.jobRunning"), { variant: "info" });
        const originSession = sessionId;
        const originDirPath = currentDir.displayPath;
        const res = await executeCrossHostEntryTransfer({
          sourceRpc: sourceBridge.workspaceRpc,
          payload,
          mode,
          destQueue: queue,
          destRpc: transferRpc,
          destSession: originSession,
          destDirCap: destCap,
          destDisplayPath: destPath,
          onDestMutated: () => {
            scheduleDebouncedBranchRefresh(originSession, originDirPath, destPath);
          },
        });
        if (res.transferredCount > 0) {
          scheduleDebouncedBranchRefresh(originSession, originDirPath, destPath);
        }
        if (res.skippedCount > 0) {
          toast.show(t("conflict.skipped_entry"), { variant: "warning" });
        } else if (res.transferredCount > 0) {
          toast.show(
            t(mode === "cut" && res.sourceCleaned ? "common.movedSuccess" : "common.copiedSuccess", {
              count: res.transferredCount,
            }),
            { variant: "success" },
          );
        }
        if (mode === "cut" && res.sourceCleaned) {
          clearInitiatingCutClipboard();
          notifyWorkspaceFsMutated(payload.sourceHostId);
        }
      } catch (error) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    },
    [
      callDirList,
      callDirResolvePath,
      callEntryCopy,
      callEntryMove,
      callJobStatus,
      callSessionOpen,
      currentDir,
      host.id,
      queue,
      refreshBranchOrRoot,
      scheduleDebouncedBranchRefresh,
      sessionId,
      t,
      toast,
      transferRpc,
    ],
  );

  const handlePasteClipboard = useCallback(
    async (destCap?: string, destPath?: string) => {
      if (!sessionId || !currentDir || !clipboard || clipboard.entries.length === 0) return;
      const targetCap = destCap ?? currentDir.dir;
      const targetPath = destPath ?? currentDir.displayPath;
      await transferEntriesToDestination(
        {
          sourceHostId: clipboard.hostId,
          sourceHostLabel: clipboard.hostLabel,
          sourceWorkspaceId: clipboard.sourceWorkspaceId,
          sourceSession: clipboard.sourceSession,
          sourceParentPath: clipboard.sourceParentPath,
          entries: clipboard.entries,
        },
        clipboard.mode,
        targetCap,
        targetPath,
        true,
        clipboard.copiedAtMs,
      );
    },
    [clipboard, currentDir, sessionId, transferEntriesToDestination],
  );

  // Universal OS + Folder Smart Paste: supports Windows Win+V (images/HTML/text), macOS Finder/WeChat/Feishu/Preview
  // files/folders/images/text, Windows Explorer files/folders, Linux Wayland/X11, AND Folder internal clipboard!
  const handleSmartPaste = useCallback(
    async (destCap?: string, destPath?: string, browserPayload?: ExtractedClipboardPayload) => {
      if (!sessionId || !currentDir) return;
      const targetCap = destCap ?? currentDir.dir;
      const targetPath = destPath ?? currentDir.displayPath;
      // Enforce actual destination writability (both current directory and any selected child folder).
      if (targetCap === currentDir.dir) {
        if (currentDir.mode !== "write") {
          toast.error(t("conflict.boundary_denied"));
          return;
        }
      } else {
        const knownDest =
          entries.find((e) => e.id === targetCap) ??
          Object.values(expandedDirsRef.current)
            .flatMap((b) => b.items)
            .find((e) => e.id === targetCap);
        if (knownDest && !knownDest.writable) {
          toast.error(t("conflict.boundary_denied"));
          return;
        }
      }
      const internalClip = clipboard && clipboard.entries.length > 0 ? clipboard : null;

      // 1. Browser PasteEvent already yielded real non-generic files/folders (not a macOS Finder icon PNG)
      if (browserPayload && browserPayload.items.length > 0 && !browserPayload.hasOnlyGenericImage) {
        if (browserPayload.skippedCount > 0) {
          toast.show(t("transfer.droppedSkipped", { count: browserPayload.skippedCount }), { variant: "warning" });
        }
        handleUploadItems(browserPayload.items, targetCap, targetPath);
        return;
      }

      // 2. Browser PasteEvent text matches Folder's own copy marker -> execute fast internal copy/move!
      if (
        browserPayload &&
        internalClip?.systemClipboardEcho &&
        browserPayload.plainText === internalClip.systemClipboardEcho &&
        !browserPayload.hasOnlyGenericImage &&
        !extractHtmlDataImageItem(browserPayload.htmlText)
      ) {
        await handlePasteClipboard(targetCap, targetPath);
        return;
      }

      // 3. Query native OS clipboard on the user's verified local desktop host when:
      //    - Right-Click -> Paste (`!browserPayload`)
      //    - Browser PasteEvent had 0 files (e.g. copied folder in Explorer/Finder)
      //    - Browser PasteEvent only exposed a generic `image.png` alongside filename text (macOS Finder icon trap!)
      const shouldQueryNativeOs =
        !browserPayload || browserPayload.items.length === 0 || browserPayload.hasOnlyGenericImage;

      const expectedSession = sessionId;
      const expectedNavGen = navGenRef.current;
      const expectedDirPath = currentDirPathRef.current;
      const expectedSelectionKey = desktopSelectionKeyRef.current;
      const isPasteTargetStillValid = (): boolean =>
        mountedRef.current &&
        activeSessionRef.current === expectedSession &&
        navGenRef.current === expectedNavGen &&
        currentDirPathRef.current === expectedDirPath &&
        desktopSelectionKeyRef.current === expectedSelectionKey;
      const releaseDroppedItems = (items: readonly DroppedUploadItem[]) => {
        for (const item of items) {
          if (item.kind === "file" && item.file) {
            void Promise.resolve(item.file.close?.()).catch(() => {});
          }
        }
      };
      const isSourceBridgeStillValidSync = (
        expectedBridge: RegisteredDesktopHostBridge,
        expectedBridgeId: string | null,
        initialPanelBridge: RegisteredDesktopHostBridge | null,
      ): boolean => {
        if (!isPasteTargetStillValid()) return false;
        const currentBridgeId = expectedBridge.hostId ?? expectedBridge.cachedInfo?.selfServerId ?? expectedBridgeId;
        if (expectedBridgeId && currentBridgeId && currentBridgeId !== expectedBridgeId) return false;
        if (currentBridgeId && currentBridgeId !== host.id) {
          const summary = hostsRef.current.find((h) => h.serverId === currentBridgeId);
          if (hostsRef.current.length > 0 && (!summary || summary.status !== "online")) {
            return false;
          }
        }
        if (expectedBridge.cachedInfo && !expectedBridge.cachedInfo.capabilities.supportsNativeDesktopOpen) {
          return false;
        }
        // Only treat the panel ref as a signal if it CHANGED away from expectedBridge during this paste
        // (live resolution is authoritative when Auto just switched from a stale cached bridge A to new bridge B!).
        const currentPanelBridge = activeRemoteDesktopRef.current?.bridge ?? null;
        if (
          currentPanelBridge !== null &&
          currentPanelBridge !== expectedBridge &&
          currentPanelBridge !== initialPanelBridge
        ) {
          return false;
        }
        if (!expectedBridge.key.startsWith("zero-install:") && !listDesktopHostBridges().includes(expectedBridge)) {
          return false;
        }
        return true;
      };
      const revalidateSourceBridge = async (
        expectedBridge: RegisteredDesktopHostBridge,
        expectedBridgeId: string | null,
        initialPanelBridge: RegisteredDesktopHostBridge | null,
      ): Promise<boolean> => {
        if (!isSourceBridgeStillValidSync(expectedBridge, expectedBridgeId, initialPanelBridge)) return false;
        const latestTarget = await resolveDesktopExecutionTarget({
          currentHostId: host.id,
          hosts: hostsRef.current,
          preferredDesktopHostId: preferredDesktopHostIdRef.current,
          forceRefresh: false,
          currentHostOs: capabilities?.os ?? null,
          currentHostHasGui: capabilities?.supportsNativeDesktopOpen ?? null,
        }).catch(() => null);
        if (!isSourceBridgeStillValidSync(expectedBridge, expectedBridgeId, initialPanelBridge)) return false;
        if (!latestTarget || latestTarget.kind !== "remote_bridge") return false;
        if (latestTarget.bridge !== expectedBridge) return false;
        const latestId = latestTarget.bridge.hostId ?? latestTarget.bridge.cachedInfo?.selfServerId ?? null;
        if (expectedBridgeId && latestId && latestId !== expectedBridgeId) return false;
        return true;
      };

      if (shouldQueryNativeOs && !devicePrefsLoading) {
        try {
          const initialPanelBridge = activeRemoteDesktopRef.current?.bridge ?? null;
          const target = await resolveDesktopExecutionTarget({
            currentHostId: host.id,
            hosts: stableHosts,
            preferredDesktopHostId,
            currentHostOs: capabilities?.os ?? null,
            currentHostHasGui: capabilities?.supportsNativeDesktopOpen ?? null,
          });
          if (!isPasteTargetStillValid()) {
            return;
          }
          if (target.kind === "local_self") {
            if (capabilities?.supportsNativeDesktopOpen) {
              const res = await callClipboardPaste({
                session: sessionId,
                destination: targetCap,
                policy: "keepBoth",
                ignoreIfTextEquals: internalClip?.systemClipboardEcho,
                allowText: true,
                op: randomUuidClient(),
              });
              if (!isPasteTargetStillValid()) {
                return;
              }
              if (res.status === "unchanged_internal" && internalClip) {
                await handlePasteClipboard(targetCap, targetPath);
                return;
              }
              if (res.status === "committed" && res.count > 0) {
                await refreshBranchOrRoot(targetPath, { expectedSession, expectedNavGen });
                if (res.skippedCount > 0) {
                  toast.show(t("transfer.droppedSkipped", { count: res.skippedCount }), { variant: "warning" });
                }
                toast.show(t("common.pastedFromSystem", { count: res.count }), { variant: "success" });
                return;
              }
              if (res.skippedCount > 0) {
                toast.show(t("transfer.droppedSkipped", { count: res.skippedCount }), { variant: "warning" });
                return;
              }
            }
          } else if (target.kind === "remote_bridge" && target.bridge.stageClipboard && target.bridge.workspaceRpc) {
            // Remote SSH workspace: pull OS clipboard files/folders via verified local desktop bridge
            // and route publication strictly through the remote host's TransferQueue + targetCap!
            const expectedBridge = target.bridge;
            const expectedBridgeId = expectedBridge.hostId ?? expectedBridge.cachedInfo?.selfServerId ?? null;
            const rpc = target.bridge.workspaceRpc;
            const staged = await target.bridge.stageClipboard({
              ignoreIfTextEquals: internalClip?.systemClipboardEcho,
              allowText: !browserPayload,
            });
            const releaseStagedLeases = () => {
              for (const item of staged.items) {
                if (item.transfer) {
                  void rpc.downloadClose(item.transfer).catch(() => {});
                }
              }
            };
            if (!(await revalidateSourceBridge(expectedBridge, expectedBridgeId, initialPanelBridge))) {
              releaseStagedLeases();
              return;
            }
            if (staged.status === "unchanged_internal" && internalClip) {
              await handlePasteClipboard(targetCap, targetPath);
              return;
            }
            if (staged.status === "staged" && staged.items.length > 0) {
              if (staged.skippedCount > 0) {
                toast.show(t("transfer.droppedSkipped", { count: staged.skippedCount }), { variant: "warning" });
              }
              const uploadItems: DroppedUploadItem[] = [];
              for (const item of staged.items) {
                if (item.kind === "directory") {
                  uploadItems.push({ kind: "directory", relativeSegments: item.relativeSegments });
                } else if (item.transfer) {
                  const name = item.relativeSegments[item.relativeSegments.length - 1] ?? "clipboard.bin";
                  uploadItems.push({
                    kind: "file",
                    relativeSegments: item.relativeSegments,
                    file: new StagedClipboardBrowserFile(rpc, item.transfer, name, item.size, item.sha256),
                  });
                }
              }
              if (uploadItems.length > 0) {
                if (!isSourceBridgeStillValidSync(expectedBridge, expectedBridgeId, initialPanelBridge)) {
                  releaseDroppedItems(uploadItems);
                  return;
                }
                handleUploadItems(uploadItems, targetCap, targetPath);
                return;
              }
            } else if (staged.skippedCount > 0) {
              toast.show(t("transfer.droppedSkipped", { count: staged.skippedCount }), { variant: "warning" });
              return;
            }
          } else if (target.kind === "remote_bridge" && target.bridge.readLocalClipboardItems) {
            // Zero-local-plugin SSH desktop bridge: read-only local clipboard staging published strictly via remote TransferQueue + targetCap!
            const expectedBridge = target.bridge;
            const expectedBridgeId = expectedBridge.hostId ?? expectedBridge.cachedInfo?.selfServerId ?? null;
            const localRead = await target.bridge.readLocalClipboardItems({
              ignoreIfTextEquals: internalClip?.systemClipboardEcho,
            });
            if (!(await revalidateSourceBridge(expectedBridge, expectedBridgeId, initialPanelBridge))) {
              releaseDroppedItems(localRead.items);
              return;
            }
            if (localRead.status === "unchanged_internal" && internalClip) {
              await handlePasteClipboard(targetCap, targetPath);
              return;
            }
            if (localRead.status === "staged" && localRead.items.length > 0) {
              if (localRead.skippedCount > 0) {
                toast.show(t("transfer.droppedSkipped", { count: localRead.skippedCount }), { variant: "warning" });
              }
              handleUploadItems(localRead.items, targetCap, targetPath);
              return;
            }
            if (localRead.skippedCount > 0) {
              toast.show(t("transfer.droppedSkipped", { count: localRead.skippedCount }), { variant: "warning" });
              return;
            }
          }
        } catch {
          // Fall through seamlessly to browser clipboard payload / async clipboard API
        }
      }

      if (!isPasteTargetStillValid()) {
        return;
      }

      // 4. Browser PasteEvent payload or Async Clipboard API (handles Win+V images/screenshots/text/HTML & Web!)
      const effective = browserPayload ?? (await readAsyncSystemClipboard());
      if (!isPasteTargetStillValid()) {
        releaseDroppedItems(effective.items);
        return;
      }
      if (
        internalClip &&
        effective.items.length === 0 &&
        (!effective.plainText || effective.plainText === internalClip.systemClipboardEcho)
      ) {
        await handlePasteClipboard(targetCap, targetPath);
        return;
      }
      if (effective.items.length > 0) {
        if (effective.skippedCount > 0) {
          toast.show(t("transfer.droppedSkipped", { count: effective.skippedCount }), { variant: "warning" });
        }
        handleUploadItems(effective.items, targetCap, targetPath);
        return;
      }
      if (effective.plainText.length > 0) {
        handleUploadItems([makeTextClipboardUploadItem(effective.plainText)], targetCap, targetPath);
        return;
      }
      if (internalClip) {
        await handlePasteClipboard(targetCap, targetPath);
        return;
      }
      toast.show(t("common.clipboardEmpty"), { variant: "info" });
    },
    [
      callClipboardPaste,
      capabilities?.os,
      capabilities?.supportsNativeDesktopOpen,
      clipboard,
      currentDir,
      devicePrefsLoading,
      entries,
      handlePasteClipboard,
      handleUploadItems,
      host.id,
      preferredDesktopHostId,
      refreshBranchOrRoot,
      sessionId,
      stableHosts,
      t,
      toast,
    ],
  );

  // Desktop + Internal tree drag-and-drop & universal OS clipboard paste (stable ref avoids mid-drag listener churn!)
  const selectedFolderTarget =
    selectedEntry && isFolderLikeEntry(selectedEntry)
      ? { id: selectedEntry.id, displayPath: selectedEntry.displayPath }
      : null;
  const dropRuntimeRef = useRef({
    currentDir,
    sessionId,
    selectedFolderTarget,
    allowWiderRootGrants: Boolean(capabilities?.allowWiderRootGrants),
    hostId: host.id,
    handleUploadItems,
    handleSmartPaste,
    transferEntriesToDestination,
    callDirParent,
    clearAutoExpandTimer,
    t,
    toast,
  });
  dropRuntimeRef.current = {
    currentDir,
    sessionId,
    selectedFolderTarget,
    allowWiderRootGrants: Boolean(capabilities?.allowWiderRootGrants),
    hostId: host.id,
    handleUploadItems,
    handleSmartPaste,
    transferEntriesToDestination,
    callDirParent,
    clearAutoExpandTimer,
    t,
    toast,
  };

  useEffect(() => {
    const resolveParentForDrop = async (): Promise<{ dir: string; displayPath: string } | null> => {
      const rt = dropRuntimeRef.current;
      if (!rt.sessionId || !rt.currentDir) return null;
      const res = await rt.callDirParent({ session: rt.sessionId, dir: rt.currentDir.dir });
      if (res.status === "ok" && res.directory) {
        return { dir: res.directory.dir, displayPath: res.directory.displayPath };
      }
      if (res.boundaryReason === "grant_boundary" && res.proposedParentPath) {
        if (rt.allowWiderRootGrants) {
          setGrantPrompt({ path: res.proposedParentPath });
        } else {
          rt.toast.error(rt.t("nav.permissionDenied"));
        }
      } else {
        rt.toast.error(rt.t("nav.permissionDenied"));
      }
      return null;
    };

    return attachDropAndPasteTarget<DropTargetDir>(containerRef.current, {
      getDropTarget: () => hoveredDropDirRef.current,
      onDragActiveChange: (active) => {
        setDragActive(active);
        if (!active) {
          dropRuntimeRef.current.clearAutoExpandTimer();
          hoveredDropDirRef.current = null;
          setHoveredDropDir(null);
        }
      },
      canAcceptInternalRootDrop: (payload, target) => {
        const rt = dropRuntimeRef.current;
        if (!rt.currentDir || rt.currentDir.mode !== "write") return false;
        if (target?.id === PARENT_DROP_TARGET_ID) {
          return Boolean(rt.currentDir.canGoUp);
        }
        const destPath = target?.displayPath ?? rt.currentDir.displayPath;
        return canDropInternalPayload(payload, rt.hostId, destPath);
      },
      onInternalDrop: ({ payload, target, copyRequested, moveRequested }) => {
        const rt = dropRuntimeRef.current;
        rt.clearAutoExpandTimer();
        hoveredDropDirRef.current = null;
        setHoveredDropDir(null);
        if (!rt.sessionId || !rt.currentDir) return;
        const mode: "copy" | "cut" =
          payload.sourceHostId === rt.hostId
            ? copyRequested
              ? "copy"
              : "cut"
            : moveRequested
              ? "cut"
              : "copy";

        if (target?.id === PARENT_DROP_TARGET_ID) {
          void resolveParentForDrop().then((parentDir) => {
            if (!parentDir) return;
            void dropRuntimeRef.current.transferEntriesToDestination(
              payload,
              mode,
              parentDir.dir,
              parentDir.displayPath,
              false,
            );
          });
          return;
        }

        const destCap = target?.id ?? rt.currentDir.dir;
        const destPath = target?.displayPath ?? rt.currentDir.displayPath;
        void rt.transferEntriesToDestination(payload, mode, destCap, destPath, false);
      },
      onSystemPaste: (payload) => {
        const rt = dropRuntimeRef.current;
        const sel = rt.selectedFolderTarget;
        void rt.handleSmartPaste(sel?.id ?? rt.currentDir?.dir, sel?.displayPath ?? rt.currentDir?.displayPath, payload);
      },
      onDropItems: (result) => {
        const rt = dropRuntimeRef.current;
        rt.clearAutoExpandTimer();
        hoveredDropDirRef.current = null;
        setHoveredDropDir(null);
        if (result.skippedCount > 0) {
          rt.toast.show(rt.t("transfer.droppedSkipped", { count: result.skippedCount }), { variant: "warning" });
        }
        if (result.items.length === 0) return;
        if (result.target?.id === PARENT_DROP_TARGET_ID) {
          void resolveParentForDrop().then((parentDir) => {
            if (!parentDir) return;
            dropRuntimeRef.current.handleUploadItems(result.items, parentDir.dir, parentDir.displayPath);
          });
          return;
        }
        rt.handleUploadItems(
          result.items,
          result.target?.id ?? rt.currentDir?.dir,
          result.target?.displayPath ?? rt.currentDir?.displayPath,
        );
      },
    });
  }, []);

  const handleDownload = useCallback(
    async (entry: FileEntry, format: "file" | "tar") => {
      if (!sessionId) return;
      if (!isWebPlatform()) {
        toast.show(t("transfer.nativeTransferUnsupported"), { variant: "info" });
        return;
      }
      const suggestedName = format === "tar" ? `${entry.name}.tar` : entry.name;
      const saveTarget = await acquireSaveTargetOnGesture(suggestedName);
      if (saveTarget.status === "cancelled") return;
      if (saveTarget.status === "unsupported") {
        toast.show(t("transfer.nativeTransferUnsupported"), { variant: "info" });
        return;
      }
      void queue.downloadEntry({
        rpc: transferRpc,
        session: sessionId,
        entry,
        format,
        saveTarget,
      });
      toast.show(t("transfer.downloadPreparing"), { variant: "info" });
    },
    [queue, sessionId, t, toast, transferRpc],
  );

  const handlePickUpload = useCallback(
    async (directory: boolean, targetCap?: string, targetPath?: string) => {
      if (!isWebPlatform()) {
        toast.show(t("transfer.nativeTransferUnsupported"), { variant: "info" });
        return;
      }
      const picked = await pickLocalFiles({ directory });
      if (picked.length > 0) {
        handleUploadItems(picked, targetCap, targetPath);
      }
    },
    [handleUploadItems, t, toast],
  );

  // Recursive search with automatic cancellation on close/unmount
  const cancelActiveSearch = useCallback(() => {
    searchGenRef.current += 1;
    searchLoadingMoreRef.current = false;
    currentSearchJobIdRef.current = null;
    const active = activeSearchJobRef.current;
    activeSearchJobRef.current = null;
    if (active) {
      void callJobCancel({ session: active.session, jobId: active.jobId }).catch(() => {});
    }
    setSearchJobId(null);
    setSearchMeta((m) => ({ ...m, running: false }));
  }, [callJobCancel]);

  const resetSearchState = useCallback(
    (closeBar: boolean) => {
      cancelActiveSearch();
      setSearchQuery("");
      setSearchHits([]);
      setSearchNextCursor(null);
      setSearchMeta({ running: false, scanned: 0, truncated: false });
      if (closeBar) {
        setSearchOpen(false);
      }
    },
    [cancelActiveSearch],
  );

  useEffect(() => {
    return () => {
      const active = activeSearchJobRef.current;
      activeSearchJobRef.current = null;
      if (active) {
        void callJobCancel({ session: active.session, jobId: active.jobId }).catch(() => {});
      }
    };
  }, [callJobCancel]);

  const handleStartSearch = useCallback(async () => {
    if (!sessionId || !currentDir || !searchQuery.trim()) return;
    cancelActiveSearch();
    const myGen = ++searchGenRef.current;
    searchPaginatedRef.current = false;
    setSearchHits([]);
    setSearchNextCursor(null);
    setSearchMeta({ running: true, scanned: 0, truncated: false });
    try {
      const { jobId } = await callSearchStart({
        session: sessionId,
        dir: currentDir.dir,
        query: searchQuery.trim(),
        hidden: showHidden,
        op: randomUuidClient(),
      });
      if (!mountedRef.current || myGen !== searchGenRef.current) {
        void callJobCancel({ session: sessionId, jobId }).catch(() => {});
        return;
      }
      activeSearchJobRef.current = { session: sessionId, jobId };
      currentSearchJobIdRef.current = jobId;
      setSearchJobId(jobId);

      let pollDelayMs = 180;
      while (mountedRef.current && myGen === searchGenRef.current) {
        await new Promise<void>((r) => {
          setTimeout(() => r(), pollDelayMs);
        });
        if (!mountedRef.current || myGen !== searchGenRef.current) return;
        const st = await callJobStatus({ session: sessionId, jobId, limit: 100 });
        if (!mountedRef.current || myGen !== searchGenRef.current) return;
        if (!searchPaginatedRef.current && st.searchHits && st.searchHits.length >= searchLoadedCountRef.current) {
          setSearchHits(st.searchHits);
          setSearchNextCursor(st.nextCursor ?? null);
        } else if (searchPaginatedRef.current && !searchLoadingMoreRef.current) {
          const reportedTotal = st.totalCount ?? st.searchHits?.length ?? 0;
          if (reportedTotal > searchLoadedCountRef.current) {
            setSearchNextCursor(String(searchLoadedCountRef.current));
          }
        }
        setSearchMeta({ running: st.status === "running", scanned: st.scannedCount, truncated: st.truncated });
        if (st.status !== "running") {
          if (activeSearchJobRef.current?.jobId === jobId) activeSearchJobRef.current = null;
          break;
        }
        pollDelayMs = Math.min(1000, Math.round(pollDelayMs * 1.15));
      }
    } catch (error) {
      if (mountedRef.current && myGen === searchGenRef.current) {
        toast.error(error instanceof Error ? error.message : String(error));
        setSearchMeta((m) => ({ ...m, running: false }));
      }
    }
  }, [callJobCancel, callJobStatus, callSearchStart, cancelActiveSearch, currentDir, searchQuery, sessionId, showHidden, toast]);

  const handleLoadMoreSearchHits = useCallback(async () => {
    if (!sessionId || !searchJobId || !searchNextCursor || searchLoadingMoreRef.current) return;
    const myGen = searchGenRef.current;
    const myJobId = searchJobId;
    searchLoadingMoreRef.current = true;
    try {
      searchPaginatedRef.current = true;
      const st = await callJobStatus({
        session: sessionId,
        jobId: myJobId,
        cursor: searchNextCursor,
        limit: 100,
      });
      if (!mountedRef.current || myGen !== searchGenRef.current || currentSearchJobIdRef.current !== myJobId) {
        return;
      }
      if (st.searchHits) {
        setSearchHits((prev) => [...prev, ...st.searchHits!]);
      }
      setSearchNextCursor(st.nextCursor ?? null);
    } catch (error) {
      if (mountedRef.current && myGen === searchGenRef.current && currentSearchJobIdRef.current === myJobId) {
        toast.error(error instanceof Error ? error.message : String(error));
      }
    } finally {
      if (myGen === searchGenRef.current) {
        searchLoadingMoreRef.current = false;
      }
    }
  }, [callJobStatus, searchJobId, searchNextCursor, sessionId, toast]);

  // Flatten root + expanded child branches into VS Code-style visible tree rows
  const visibleNodes = useMemo<VisibleTreeNode[]>(() => {
    if (!currentDir) return [];
    const out: VisibleTreeNode[] = [];

    const appendCreateRowIfHere = (dirPath: string, depth: number) => {
      if (inlineCreate && inlineCreate.parentPath === dirPath) {
        out.push({
          kind: "inline-create",
          key: `create:${dirPath}:${inlineCreate.kind}`,
          createKind: inlineCreate.kind,
          depth,
          parentPath: dirPath,
          parentCap: inlineCreate.parentCap,
        });
      }
    };

    const walk = (list: FileEntry[], parentPath: string, parentCap: string, depth: number) => {
      appendCreateRowIfHere(parentPath, depth);
      for (const entry of list) {
        const folderLike = isFolderLikeEntry(entry);
        const branch = folderLike ? expandedDirs[entry.displayPath] : undefined;
        out.push({
          kind: "entry",
          key: entry.displayPath,
          entry,
          depth,
          parentPath,
          parentCap,
          isFolderLike: folderLike,
          isExpanded: Boolean(branch),
        });
        if (branch) {
          if (branch.loading) {
            out.push({
              kind: "loading",
              key: `loading:${entry.displayPath}`,
              depth: depth + 1,
            });
          } else {
            walk(branch.items, branch.displayPath, branch.dirCap, depth + 1);
            if (branch.nextCursor) {
              out.push({
                kind: "load-more-branch",
                key: `more:${entry.displayPath}`,
                dirPath: branch.displayPath,
                dirCap: branch.dirCap,
                cursor: branch.nextCursor,
                depth: depth + 1,
                loading: Boolean(branch.loadingMore),
              });
            }
          }
        }
      }
    };

    walk(entries, currentDir.displayPath, currentDir.dir, 0);
    return out;
  }, [currentDir, entries, expandedDirs, inlineCreate]);

  const flatSelectableNodes = useMemo(
    () => visibleNodes.filter((n): n is Extract<VisibleTreeNode, { kind: "entry" }> => n.kind === "entry"),
    [visibleNodes],
  );

  const activeDesktopOs =
    remoteDesktopBridge?.cachedInfo?.capabilities.os ??
    (capabilities?.supportsNativeDesktopOpen ? capabilities.os : null) ??
    (isMac ? "darwin" : null);
  const revealLabel =
    activeDesktopOs === "darwin"
      ? t("menu.showInFinder")
      : activeDesktopOs === "linux"
        ? t("menu.showInFiles")
        : t("menu.showInExplorer");
  const activeDesktopSupportedActions = remoteDesktopBridge
    ? remoteDesktopBridge.cachedInfo?.capabilities.supportedDesktopActions
    : capabilities?.supportsNativeDesktopOpen
      ? capabilities.supportedDesktopActions
      : undefined;
  const supportsRevealAction =
    !activeDesktopSupportedActions || activeDesktopSupportedActions.includes("reveal");
  const supportsOpenDefaultAction =
    !activeDesktopSupportedActions || activeDesktopSupportedActions.includes("open-default");
  const supportsOpenContainingFolderAction =
    !activeDesktopSupportedActions || activeDesktopSupportedActions.includes("open-containing-folder");
  // Avoid showing two overlapping File Explorer/Finder open actions when Reveal is already supported.
  const showOpenContainingFolderAction = !supportsRevealAction && supportsOpenContainingFolderAction;
  const supportsExternalTerminalAction =
    !activeDesktopSupportedActions || activeDesktopSupportedActions.includes("open-native-terminal");
  const supportsSshTerminalAction =
    Boolean(remoteDesktopBridge) &&
    (!activeDesktopSupportedActions || activeDesktopSupportedActions.includes("open-ssh-terminal"));

  // Scoped VS Code keyboard shortcuts inside the Explorer tree
  useEffect(() => {
    return attachTreeKeyboardHandler(containerRef.current, {
      onMove: (delta) => {
        if (flatSelectableNodes.length === 0) return;
        const idx = selectedEntry
          ? flatSelectableNodes.findIndex((n) => n.entry.id === selectedEntry.id)
          : -1;
        const nextIdx = Math.max(0, Math.min(flatSelectableNodes.length - 1, idx + delta));
        const node = flatSelectableNodes[nextIdx];
        if (node) {
          setSelectedEntry(node.entry);
          setSelectedParentPath(node.parentPath);
          setSelectedParentCap(node.parentCap);
          requestScrollToPath(node.entry.displayPath);
        }
      },
      onEnter: () => {
        if (!selectedEntry || !sessionId) return;
        if (isFolderLikeEntry(selectedEntry)) {
          void loadDirectory(sessionId, selectedEntry.id);
        } else {
          openFileDirectly(selectedEntry);
        }
      },
      onOpenToSide: () => {
        if (!selectedEntry || !sessionId || isFolderLikeEntry(selectedEntry)) return;
        openFileDirectly(selectedEntry);
      },
      onRevealInExplorer: supportsRevealAction
        ? () => {
            if (!currentDir || !supportsRevealAction) return;
            void triggerDesktopAction({
              target: selectedEntry,
              action: "reveal",
              parentPath: selectedParentPath ?? currentDir.displayPath,
              parentCap: selectedParentCap ?? currentDir.dir,
            });
          }
        : undefined,
      onParent: () => void handleGoUp(),
      onRename: () => {
        if (selectedEntry && currentDir) {
          setRenamingNode({
            entry: selectedEntry,
            parentPath: selectedParentPath ?? currentDir.displayPath,
            parentCap: selectedParentCap ?? currentDir.dir,
          });
        }
      },
      onDelete: () => {
        if (selectedEntry && currentDir) {
          void handleMoveToTrash(selectedEntry, selectedParentPath ?? currentDir.displayPath);
        }
      },
      onPermanentDelete: () => {
        if (selectedEntry && currentDir) {
          setPermanentDeleteTarget({
            entry: selectedEntry,
            parentPath: selectedParentPath ?? currentDir.displayPath,
          });
        }
      },
      onOpenMenu: () => {
        if (!currentDir) return;
        setFloatingMenu({
          anchor: { x: Math.min(120, Math.round(panelWidth * 0.35)), y: 96 },
          target: selectedEntry,
          parentPath: selectedParentPath ?? currentDir.displayPath,
          parentCap: selectedParentCap ?? currentDir.dir,
        });
      },
      onFocusFilter: () => setFilterOpen(true),
      onCopy: () => {
        if (!selectedEntry || !currentDir) return;
        writeClipboard("copy", [selectedEntry], selectedParentPath ?? currentDir.displayPath);
        toast.show(t("common.copied"), { variant: "info" });
      },
      onCut: () => {
        if (!selectedEntry || !currentDir) return;
        writeClipboard("cut", [selectedEntry], selectedParentPath ?? currentDir.displayPath);
      },
      hasInternalClipboard: () => Boolean(clipboard && clipboard.entries.length > 0),
      onPaste: () => {
        const dest = selectedEntry && isFolderLikeEntry(selectedEntry) ? selectedEntry : null;
        void handleSmartPaste(dest?.id ?? currentDir?.dir, dest?.displayPath ?? currentDir?.displayPath);
      },
      onCopyPath: () => {
        const pathToCopy = selectedEntry?.displayPath ?? currentDir?.displayPath;
        if (pathToCopy) {
          void copyText(pathToCopy);
          toast.show(t("common.copied"), { variant: "info" });
        }
      },
      onCopyRelativePath: () => {
        const rel = selectedEntry?.workspaceRelativePath ?? currentDir?.workspaceRelativePath;
        if (rel) {
          void copyText(rel);
          toast.show(t("common.copied"), { variant: "info" });
        }
      },
      onEscape: () => {
        setFloatingMenu(null);
        setToolbarMenuOpen(false);
        setCollapsedBreadcrumbsMenu(null);
        setPathBarEditing(false);
        setRenamingNode(null);
        setInlineCreate(null);
        setFilterText("");
        setFilterOpen(false);
      },
    });
  }, [
    clipboard,
    currentDir,
    flatSelectableNodes,
    handleGoUp,
    handleMoveToTrash,
    handleSmartPaste,
    loadDirectory,
    openFileDirectly,
    panelWidth,
    requestScrollToPath,
    selectedEntry,
    selectedParentCap,
    selectedParentPath,
    sessionId,
    supportsRevealAction,
    t,
    toast,
    triggerDesktopAction,
    writeClipboard,
  ]);

  // Build VS Code-style floating context menu items matching the user's screenshot!
  const floatingMenuItems = useMemo<ActionMenuItem[]>(() => {
    if (!floatingMenu || !currentDir || !sessionId) return [];
    const target = floatingMenu.target;
    const parentPath = floatingMenu.parentPath;
    const parentCap = floatingMenu.parentCap;
    const isDir = !target || isFolderLikeEntry(target);
    const dirPathForTarget = target ? (isDir ? target.displayPath : parentPath) : currentDir.displayPath;
    const dirCapForTarget = target ? (isDir ? target.id : parentCap) : currentDir.dir;
    const canWriteTarget = currentDir.mode === "write" && (!target || target.writable);
    const items: ActionMenuItem[] = [];

    // Group 1: Open / Reveal / Terminal (identical ordering to VS Code screenshot!)
    if (target && !isDir) {
      items.push({
        id: "open-to-side",
        group: "open",
        label: t("menu.openToSide"),
        shortcut: isMac ? "⌘Enter" : "Ctrl+Enter",
        onPress: () => openFileDirectly(target),
      });
    } else if (target && isDir) {
      items.push({
        id: "enter-folder",
        group: "open",
        label: t("menu.openFolderRoot"),
        shortcut: "Enter",
        onPress: () => void loadDirectory(sessionId, target.id),
      });
    }
    if (supportsOpenDefaultAction) {
      items.push({
        id: "open-with",
        group: "open",
        label: t("menu.openWith"),
        onPress: () =>
          void triggerDesktopAction({
            target,
            action: "open-default",
            parentPath,
            parentCap,
          }),
      });
    }

    if (supportsRevealAction) {
      items.push({
        id: "reveal-in-explorer",
        group: "open",
        label: revealLabel,
        shortcut: isMac ? "⌥⌘R" : "Shift+Alt+R",
        onPress: () =>
          void triggerDesktopAction({
            target,
            action: "reveal",
            parentPath,
            parentCap,
          }),
      });
    }
    if (showOpenContainingFolderAction) {
      items.push({
        id: "open-containing-folder",
        group: "open",
        label: t("menu.openContainingFolder"),
        onPress: () =>
          void triggerDesktopAction({
            target,
            action: "open-containing-folder",
            parentPath,
            parentCap,
          }),
      });
    }
    items.push({
      id: "open-integrated-terminal",
      group: "open",
      label: t("menu.openIntegratedTerminal"),
      onPress: () => void openPaseoTerminal(dirPathForTarget),
    });
    if (supportsExternalTerminalAction) {
      items.push({
        id: "open-external-terminal",
        group: "open",
        label: t("menu.openExternalTerminal"),
        onPress: () =>
          void triggerDesktopAction({
            target,
            action: "open-native-terminal",
            parentPath,
            parentCap,
          }),
      });
    }
    if (supportsSshTerminalAction) {
      items.push({
        id: "open-ssh-terminal",
        group: "open",
        label: t("menu.openSshTerminal"),
        onPress: () =>
          void triggerDesktopAction({
            target,
            action: "open-ssh-terminal",
            parentPath,
            parentCap,
          }),
      });
    }
    const isTargetMountConfigured = hasConfiguredMountForPath(
      remoteHostMappings,
      host.id,
      dirPathForTarget,
      capabilities?.pathFlavor ?? "posix",
    );
    if (remoteDesktopBridge && !isTargetMountConfigured) {
      items.push({
        id: "configure-local-mount",
        group: "open",
        label: t("menu.configureMount"),
        onPress: () => void openConfigureMountModal(dirPathForTarget),
      });
    }

    // Group 2: Compare (for files — opens full-workspace Split/Unified Folder Compare tab!)
    if (target && !isDir) {
      items.push({
        id: "select-for-compare",
        group: "compare",
        label: t("menu.selectForCompare"),
        onPress: () => {
          setSharedCompareSource({
            hostId: host.id,
            workspaceId,
            sessionId,
            entry: target,
            flavor: capabilities?.pathFlavor ?? "posix",
          });
          toast.show(t("menu.selectedForCompareToast", { name: target.name }), { variant: "info" });
        },
      });
      if (
        compareSource &&
        (compareSource.hostId !== host.id || compareSource.entry.displayPath !== target.displayPath)
      ) {
        items.push({
          id: "compare-with-selected",
          group: "compare",
          label: t("menu.compareWithSelected", { name: compareSource.entry.name }),
          onPress: () => {
            setWorkspaceCompareRequest(workspaceId, {
              left: {
                hostId: compareSource.hostId,
                workspaceId: compareSource.workspaceId,
                sessionId: compareSource.sessionId,
                entryId: compareSource.entry.id,
                path: compareSource.entry.displayPath,
                name: compareSource.entry.name,
                flavor: compareSource.flavor,
              },
              right: {
                hostId: host.id,
                workspaceId,
                sessionId,
                entryId: target.id,
                path: target.displayPath,
                name: target.name,
                flavor: capabilities?.pathFlavor ?? "posix",
              },
            });
            onOpenComparePanel?.();
          },
        });
      }
    }

    // Group 3: Cut / Copy / Paste (cross-workspace & cross-host!)
    if (target) {
      items.push({
        id: "cut",
        group: "clipboard",
        label: t("menu.cut"),
        shortcut: isMac ? "⌘X" : "Ctrl+X",
        disabled: !canWriteTarget,
        onPress: () => writeClipboard("cut", [target], parentPath),
      });
      items.push({
        id: "copy",
        group: "clipboard",
        label: t("menu.copy"),
        shortcut: isMac ? "⌘C" : "Ctrl+C",
        onPress: () => {
          writeClipboard("copy", [target], parentPath);
          toast.show(t("common.copied"), { variant: "info" });
        },
      });
    }
    items.push({
      id: "paste",
      group: "clipboard",
      label: t("menu.paste"),
      shortcut: isMac ? "⌘V" : "Ctrl+V",
      disabled: currentDir.mode !== "write",
      onPress: () => void handleSmartPaste(dirCapForTarget, dirPathForTarget),
    });

    // Group 4: Transfer & Create
    if (target && target.kind === "file") {
      items.push({
        id: "download",
        group: "transfer",
        label: t("menu.download"),
        onPress: () => void handleDownload(target, "file"),
      });
    } else if (target && target.kind === "directory") {
      items.push({
        id: "download-tar",
        group: "transfer",
        label: t("menu.downloadTar"),
        onPress: () => void handleDownload(target, "tar"),
      });
    }
    if (isDir) {
      const createDepth = target ? (visibleNodes.find((n) => n.kind === "entry" && n.entry.id === target.id)?.depth ?? 0) + 1 : 0;
      items.push({
        id: "new-file",
        group: "transfer",
        label: t("menu.newFileHere"),
        disabled: currentDir.mode !== "write",
        onPress: () => {
          if (target && !expandedDirs[target.displayPath]) {
            void toggleExpandDir(target);
          }
          setInlineCreate({
            kind: "file",
            parentCap: dirCapForTarget,
            parentPath: dirPathForTarget,
            depth: createDepth,
          });
        },
      });
      items.push({
        id: "new-folder",
        group: "transfer",
        label: t("menu.newFolderHere"),
        disabled: currentDir.mode !== "write",
        onPress: () => {
          if (target && !expandedDirs[target.displayPath]) {
            void toggleExpandDir(target);
          }
          setInlineCreate({
            kind: "directory",
            parentCap: dirCapForTarget,
            parentPath: dirPathForTarget,
            depth: createDepth,
          });
        },
      });
      items.push({
        id: "upload-files",
        group: "transfer",
        label: t("menu.uploadHere"),
        disabled: currentDir.mode !== "write",
        onPress: () => void handlePickUpload(false, dirCapForTarget, dirPathForTarget),
      });
      items.push({
        id: "upload-folder",
        group: "transfer",
        label: t("menu.uploadFolderHere"),
        disabled: currentDir.mode !== "write",
        onPress: () => void handlePickUpload(true, dirCapForTarget, dirPathForTarget),
      });
    }

    // Group 5: Copy Path / Copy Relative Path (identical to VS Code screenshot!)
    const absPath = target?.displayPath ?? currentDir.displayPath;
    const relPath = target?.workspaceRelativePath ?? currentDir.workspaceRelativePath;
    items.push({
      id: "copy-path",
      group: "paths",
      label: t("menu.copyPath"),
      shortcut: isMac ? "⌥⌘C" : "Shift+Alt+C",
      onPress: () => {
        void copyText(absPath);
        toast.show(t("common.copied"), { variant: "info" });
      },
    });
    if (relPath) {
      items.push({
        id: "copy-rel-path",
        group: "paths",
        label: t("menu.copyRelPath"),
        shortcut: isMac ? "⇧⌥⌘C" : "Ctrl+K Ctrl+Shift+C",
        onPress: () => {
          void copyText(relPath);
          toast.show(t("common.copied"), { variant: "info" });
        },
      });
    }

    // Group 6: Rename / Move to Trash / Permanent Delete (identical to VS Code screenshot!)
    if (target) {
      items.push({
        id: "rename",
        group: "edit",
        label: t("menu.rename"),
        shortcut: "F2",
        disabled: !canWriteTarget,
        onPress: () => setRenamingNode({ entry: target, parentPath, parentCap }),
      });
      items.push({
        id: "trash",
        group: "edit",
        label: t("menu.moveToTrash"),
        shortcut: isMac ? "⌘⌫" : "Del",
        disabled: !canWriteTarget,
        onPress: () => void handleMoveToTrash(target, parentPath),
      });
      items.push({
        id: "permanent-delete",
        group: "edit",
        label: t("menu.deletePermanently"),
        shortcut: isMac ? "⇧⌘⌫" : "Shift+Del",
        tone: "danger",
        disabled: !canWriteTarget,
        onPress: () => setPermanentDeleteTarget({ entry: target, parentPath }),
      });
    }

    return items;
  }, [
    capabilities?.pathFlavor,
    compareSource,
    currentDir,
    expandedDirs,
    floatingMenu,
    handleDownload,
    handleMoveToTrash,
    handlePickUpload,
    handleSmartPaste,
    host.id,
    isMac,
    loadDirectory,
    onOpenComparePanel,
    openConfigureMountModal,
    openFileDirectly,
    openPaseoTerminal,
    remoteDesktopBridge,
    remoteHostMappings,
    revealLabel,
    sessionId,
    showOpenContainingFolderAction,
    supportsExternalTerminalAction,
    supportsOpenDefaultAction,
    supportsRevealAction,
    supportsSshTerminalAction,
    t,
    toast,
    toggleExpandDir,
    triggerDesktopAction,
    visibleNodes,
    workspaceId,
    writeClipboard,
  ]);

  // Toolbar overflow floating menu (NO modal!)
  const toolbarMenuItems = useMemo<ActionMenuItem[]>(() => {
    if (!currentDir) return [];
    const applySort = (nextField: SortField, nextDir: SortDirection) => {
      userToggledViewRef.current = true;
      setSortField(nextField);
      setSortDirection(nextDir);
    };
    return [
      {
        id: "tb-auto-reveal",
        group: "view",
        label: autoReveal ? t("toolbar.autoRevealOn") : t("toolbar.autoRevealOff"),
        onPress: toggleAutoReveal,
      },
      {
        id: "tb-hidden",
        group: "view",
        label: showHidden ? t("toolbar.hideHidden") : t("toolbar.showHidden"),
        onPress: () => {
          userToggledViewRef.current = true;
          setShowHidden((v) => !v);
        },
      },
      {
        id: "tb-sort-name",
        group: "view",
        label: t("toolbar.sortBy", { field: t("toolbar.sortName") }),
        onPress: () => applySort("name", sortField === "name" && sortDirection === "asc" ? "desc" : "asc"),
      },
      {
        id: "tb-sort-modified",
        group: "view",
        label: t("toolbar.sortBy", { field: t("toolbar.sortModified") }),
        onPress: () => applySort("modified", sortField === "modified" && sortDirection === "desc" ? "asc" : "desc"),
      },
      {
        id: "tb-sort-size",
        group: "view",
        label: t("toolbar.sortBy", { field: t("toolbar.sortSize") }),
        onPress: () => applySort("size", sortField === "size" && sortDirection === "desc" ? "asc" : "desc"),
      },
      {
        id: "tb-upload-files",
        group: "actions",
        label: t("toolbar.uploadFiles"),
        disabled: currentDir.mode !== "write",
        onPress: () => void handlePickUpload(false),
      },
      {
        id: "tb-upload-folder",
        group: "actions",
        label: t("toolbar.uploadFolder"),
        disabled: currentDir.mode !== "write",
        onPress: () => void handlePickUpload(true),
      },
      ...(supportsOpenDefaultAction
        ? [
            {
              id: "tb-open-with",
              group: "desktop",
              label: t("menu.openWith"),
              onPress: () =>
                void triggerDesktopAction({
                  target: selectedEntry,
                  action: "open-default",
                  parentPath: selectedParentPath ?? currentDir.displayPath,
                  parentCap: selectedParentCap ?? currentDir.dir,
                }),
            },
          ]
        : []),
      ...(supportsRevealAction
        ? [
            {
              id: "tb-reveal",
              group: "desktop",
              label: revealLabel,
              shortcut: isMac ? "⌥⌘R" : "Shift+Alt+R",
              onPress: () =>
                void triggerDesktopAction({
                  target: selectedEntry,
                  action: "reveal",
                  parentPath: selectedParentPath ?? currentDir.displayPath,
                  parentCap: selectedParentCap ?? currentDir.dir,
                }),
            },
          ]
        : []),
      ...(showOpenContainingFolderAction
        ? [
            {
              id: "tb-open-containing-folder",
              group: "desktop",
              label: t("menu.openContainingFolder"),
              onPress: () =>
                void triggerDesktopAction({
                  target: selectedEntry,
                  action: "open-containing-folder",
                  parentPath: selectedParentPath ?? currentDir.displayPath,
                  parentCap: selectedParentCap ?? currentDir.dir,
                }),
            },
          ]
        : []),
      {
        id: "tb-terminal",
        group: "desktop",
        label: t("menu.openIntegratedTerminal"),
        onPress: () =>
          void openPaseoTerminal(
            selectedEntry && isFolderLikeEntry(selectedEntry)
              ? selectedEntry.displayPath
              : (selectedParentPath ?? currentDir.displayPath),
          ),
      },
      ...(supportsExternalTerminalAction
        ? [
            {
              id: "tb-external-terminal",
              group: "desktop",
              label: t("menu.openExternalTerminal"),
              onPress: () =>
                void triggerDesktopAction({
                  target: selectedEntry,
                  action: "open-native-terminal",
                  parentPath: selectedParentPath ?? currentDir.displayPath,
                  parentCap: selectedParentCap ?? currentDir.dir,
                }),
            },
          ]
        : []),
      ...(supportsSshTerminalAction
        ? [
            {
              id: "tb-ssh-terminal",
              group: "desktop",
              label: t("menu.openSshTerminal"),
              onPress: () =>
                void triggerDesktopAction({
                  target: selectedEntry,
                  action: "open-ssh-terminal",
                  parentPath: selectedParentPath ?? currentDir.displayPath,
                  parentCap: selectedParentCap ?? currentDir.dir,
                }),
            },
          ]
        : []),
      ...(remoteDesktopBridge
        ? [
            {
              id: "tb-configure-mount",
              group: "desktop",
              label: t("menu.configureMount"),
              onPress: () =>
                void openConfigureMountModal(
                  selectedEntry && isFolderLikeEntry(selectedEntry)
                    ? selectedEntry.displayPath
                    : (selectedParentPath ?? currentDir.displayPath),
                ),
            },
          ]
        : []),
      {
        id: "tb-roots",
        group: "other",
        label: t("nav.roots"),
        onPress: () => setRootsMenuOpen(true),
      },
      {
        id: "tb-trash",
        group: "other",
        label: t("toolbar.trash"),
        onPress: () => setTrashOpen(true),
      },
    ];
  }, [
    autoReveal,
    currentDir,
    handlePickUpload,
    isMac,
    openConfigureMountModal,
    openPaseoTerminal,
    remoteDesktopBridge,
    revealLabel,
    selectedEntry,
    selectedParentCap,
    selectedParentPath,
    showHidden,
    showOpenContainingFolderAction,
    sortDirection,
    sortField,
    supportsExternalTerminalAction,
    supportsOpenDefaultAction,
    supportsRevealAction,
    supportsSshTerminalAction,
    t,
    toggleAutoReveal,
    triggerDesktopAction,
  ]);

  // Transfer summary strip
  const transferSummary = useMemo(() => {
    if (transferItems.length === 0) return null;
    let active = 0;
    let done = 0;
    let skipped = 0;
    let failed = 0;
    let totalBytes = 0;
    let transferred = 0;
    for (const item of transferItems) {
      totalBytes += item.totalBytes;
      transferred += item.bytesTransferred;
      if (item.phase === "pending" || item.phase === "transferring" || item.phase === "committing" || item.phase === "conflict") {
        active += 1;
      } else if (item.phase === "committed") {
        done += 1;
      } else if (item.phase === "skipped") {
        skipped += 1;
      } else if (item.phase === "failed" || item.phase === "expired" || item.phase === "indeterminate") {
        failed += 1;
      }
    }
    const percent = totalBytes > 0 ? Math.min(100, Math.round((transferred / totalBytes) * 100)) : done > 0 ? 100 : 0;
    return { active, done, skipped, failed, total: transferItems.length, percent };
  }, [transferItems]);

  const onPanelLayout = (event: LayoutChangeEvent) => {
    const w = Math.round(event.nativeEvent.layout.width);
    const h = Math.round(event.nativeEvent.layout.height);
    if (w > 0 && Math.abs(w - panelWidth) > 4) setPanelWidth(w);
    if (h > 0 && Math.abs(h - panelHeight) > 4) setPanelHeight(h);
  };

  return (
    <View
      ref={containerRef as never}
      onLayout={onPanelLayout}
      style={{ flex: 1, minHeight: 0, backgroundColor: c.surface0, position: "relative" }}
    >
      {/* Compact VS Code-style Explorer Toolbar */}
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          paddingHorizontal: 6,
          paddingVertical: 5,
          borderBottomWidth: 1,
          borderBottomColor: c.border,
          backgroundColor: c.surface1,
          gap: 3,
        }}
      >
        <View style={{ flexDirection: "row", alignItems: "center", gap: 2 }}>
          <Button
            theme={theme}
            label={t("nav.back")}
            icon="ArrowLeft"
            iconOnly
            compact
            variant="ghost"
            disabled={historyIndex <= 0}
            onPress={() => handleHistoryMove(-1)}
          />
          <Button
            theme={theme}
            label={t("nav.forward")}
            icon="ArrowRight"
            iconOnly
            compact
            variant="ghost"
            disabled={historyIndex < 0 || historyIndex >= history.length - 1}
            onPress={() => handleHistoryMove(1)}
          />
          <Button
            theme={theme}
            label={t("nav.up")}
            icon="ArrowUp"
            iconOnly
            compact
            variant="ghost"
            disabled={!currentDir?.canGoUp}
            onPress={() => void handleGoUp()}
          />
          <Button
            theme={theme}
            label={t("nav.refresh")}
            icon="RefreshCw"
            iconOnly
            compact
            variant="ghost"
            onPress={refreshCurrent}
          />
        </View>

        <View style={{ flexDirection: "row", alignItems: "center", gap: 2 }}>
          <Button
            theme={theme}
            label={autoReveal ? t("toolbar.autoRevealOn") : t("toolbar.autoRevealOff")}
            icon={autoReveal ? "LocateFixed" : "Locate"}
            iconOnly
            compact
            variant={autoReveal ? "primary" : "ghost"}
            onPress={toggleAutoReveal}
          />
          <Button
            theme={theme}
            label={t("toolbar.newFile")}
            icon="FilePlus"
            iconOnly
            compact
            variant="ghost"
            disabled={!currentDir || currentDir.mode !== "write"}
            onPress={() => {
              if (!currentDir) return;
              setInlineCreate({
                kind: "file",
                parentCap: currentDir.dir,
                parentPath: currentDir.displayPath,
                depth: 0,
              });
            }}
          />
          <Button
            theme={theme}
            label={t("toolbar.newFolder")}
            icon="FolderPlus"
            iconOnly
            compact
            variant="ghost"
            disabled={!currentDir || currentDir.mode !== "write"}
            onPress={() => {
              if (!currentDir) return;
              setInlineCreate({
                kind: "directory",
                parentCap: currentDir.dir,
                parentPath: currentDir.displayPath,
                depth: 0,
              });
            }}
          />
          <Button
            theme={theme}
            label={t("toolbar.searchRecursive")}
            icon="Search"
            iconOnly
            compact
            variant={searchOpen ? "primary" : "ghost"}
            onPress={() => {
              if (searchOpen) {
                resetSearchState(true);
              } else {
                setSearchOpen(true);
              }
            }}
          />
          <Button
            theme={theme}
            label={t("toolbar.more")}
            icon="MoreHorizontal"
            iconOnly
            compact
            variant={toolbarMenuOpen ? "primary" : "ghost"}
            onPress={() => {
              setFloatingMenu(null);
              setCollapsedBreadcrumbsMenu(null);
              setToolbarMenuOpen((v) => !v);
            }}
          />
        </View>
      </View>

      {/* Smart Responsive Path / Breadcrumb Bar (auto-collapses middle parents into `…`, never clips current folder or RW/RO badge!) */}
      {pathBarEditing ? (
        <View
          style={{
            flexDirection: "row",
            alignItems: "center",
            paddingHorizontal: 8,
            paddingVertical: 4,
            borderBottomWidth: 1,
            borderBottomColor: c.border,
            backgroundColor: c.surface1,
            gap: 6,
          }}
        >
          <Icon name="FolderInput" size={13} color={c.accent} />
          <TextInput
            value={pathBarDraft}
            onChangeText={setPathBarDraft}
            placeholder={t("nav.pathInputPlaceholder")}
            placeholderTextColor={c.foregroundMuted}
            autoFocus
            selectTextOnFocus
            onSubmitEditing={() => {
              const target = pathBarDraft.trim();
              setPathBarEditing(false);
              if (target && target !== currentDir?.displayPath) {
                void handleNavigateToPath(target);
              }
            }}
            style={{
              flex: 1,
              height: 22,
              paddingHorizontal: 7,
              paddingVertical: 1,
              borderWidth: 1,
              borderColor: c.accent,
              borderRadius: 4,
              color: c.foreground,
              backgroundColor: c.surface0,
              fontFamily: "monospace",
              fontSize: 11,
            }}
          />
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={t("nav.goToPath")}
            onPress={() => {
              const target = pathBarDraft.trim();
              setPathBarEditing(false);
              if (target && target !== currentDir?.displayPath) {
                void handleNavigateToPath(target);
              }
            }}
            hitSlop={4}
            style={{ padding: 2 }}
          >
            <Icon name="Check" size={13} color={c.statusSuccess} />
          </Pressable>
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={t("dialogs.cancel")}
            onPress={() => setPathBarEditing(false)}
            hitSlop={4}
            style={{ padding: 2 }}
          >
            <Icon name="X" size={13} color={c.foregroundMuted} />
          </Pressable>
        </View>
      ) : (
        <View
          ref={breadcrumbBarRef as never}
          style={{
            flexDirection: "row",
            alignItems: "center",
            paddingHorizontal: 8,
            paddingVertical: 4,
            borderBottomWidth: 1,
            borderBottomColor: c.border,
            backgroundColor: c.surface0,
            gap: 5,
          }}
        >
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={t("nav.roots")}
            onPress={() => setRootsMenuOpen(true)}
            style={{
              flexDirection: "row",
              alignItems: "center",
              flexShrink: 0,
              gap: 4,
              paddingHorizontal: 5,
              paddingVertical: 2,
              borderRadius: 4,
              backgroundColor: c.surface1,
              borderWidth: 1,
              borderColor: c.border,
            }}
          >
            <Icon name="HardDrive" size={11} color={c.accent} />
            <Text numberOfLines={1} style={[tx.muted, { color: c.foreground, fontWeight: "600", maxWidth: 78 }]}>
              {host.label}
            </Text>
          </Pressable>

          <View
            onLayout={(e) => {
              const w = Math.round(e.nativeEvent.layout.width);
              if (w > 0 && Math.abs(w - breadcrumbWidth) > 4) {
                setBreadcrumbWidth(w);
              }
            }}
            style={{
              flex: 1,
              minWidth: 0,
              flexDirection: "row",
              alignItems: "center",
              overflow: "hidden",
              gap: 1,
            }}
          >
            {computeVisibleBreadcrumbs(currentDir?.breadcrumbs ?? [], breadcrumbWidth).map((item, idx) => {
              if (item.kind === "ellipsis") {
                return (
                  <View key="bc-ellipsis" style={{ flexDirection: "row", alignItems: "center", flexShrink: 0, gap: 1 }}>
                    {idx > 0 ? <Icon name="ChevronRight" size={11} color={c.foregroundMuted} /> : null}
                    <Pressable
                      accessibilityRole="button"
                      accessibilityLabel={t("toolbar.collapsedParents")}
                      onPress={() => {
                        setFloatingMenu(null);
                        setToolbarMenuOpen(false);
                        setCollapsedBreadcrumbsMenu((prev) =>
                          prev
                            ? null
                            : {
                                anchor: { x: Math.min(96, Math.round(panelWidth * 0.28)), y: 66 },
                                segments: item.hiddenSegments,
                              },
                        );
                      }}
                      style={({ pressed }) => ({
                        paddingHorizontal: 5,
                        paddingVertical: 1,
                        borderRadius: 4,
                        backgroundColor: pressed ? c.surface2 : c.surface1,
                        borderWidth: 1,
                        borderColor: c.border,
                      })}
                    >
                      <Text style={[tx.muted, { color: c.foreground, fontWeight: "600", lineHeight: 14 }]}>…</Text>
                    </Pressable>
                  </View>
                );
              }
              const seg = item.segment;
              return (
                <View
                  key={`${seg.displayPath}-${item.index}`}
                  style={{
                    flexDirection: "row",
                    alignItems: "center",
                    flexShrink: item.isCurrent ? 1 : 0,
                    minWidth: item.isCurrent ? 0 : undefined,
                    gap: 1,
                  }}
                >
                  {idx > 0 ? <Icon name="ChevronRight" size={11} color={c.foregroundMuted} /> : null}
                  <Pressable
                    accessibilityRole="button"
                    accessibilityLabel={seg.label}
                    onPress={() => {
                      if (item.isCurrent) {
                        if (currentDir?.displayPath) {
                          setPathBarDraft(currentDir.displayPath);
                          setPathBarEditing(true);
                        }
                        return;
                      }
                      if (seg.authorized && seg.dirCap && sessionId) {
                        void loadDirectory(sessionId, seg.dirCap);
                      } else if (capabilities?.allowWiderRootGrants) {
                        setGrantPrompt({ path: seg.displayPath });
                      } else {
                        toast.error(t("nav.permissionDenied"));
                      }
                    }}
                    style={({ pressed }) => ({
                      flexDirection: "row",
                      alignItems: "center",
                      flexShrink: item.isCurrent ? 1 : 0,
                      minWidth: item.isCurrent ? 0 : undefined,
                      gap: 3,
                      paddingHorizontal: 4,
                      paddingVertical: 2,
                      borderRadius: 4,
                      backgroundColor: pressed ? c.surface1 : "transparent",
                    })}
                  >
                    {!seg.authorized ? <Icon name="Lock" size={10} color={c.foregroundMuted} /> : null}
                    <Text
                      numberOfLines={1}
                      ellipsizeMode="middle"
                      style={{
                        color: item.isCurrent ? c.foreground : c.foregroundMuted,
                        fontSize: 11,
                        fontWeight: item.isCurrent ? "600" : "400",
                        flexShrink: item.isCurrent ? 1 : 0,
                      }}
                    >
                      {seg.label}
                    </Text>
                  </Pressable>
                </View>
              );
            })}
          </View>

          {currentDir ? (
            <View style={{ flexDirection: "row", alignItems: "center", flexShrink: 0, gap: 4 }}>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel={t("toolbar.editPath")}
                onPress={() => {
                  setPathBarDraft(currentDir.displayPath);
                  setPathBarEditing(true);
                }}
                hitSlop={4}
                style={{ padding: 2 }}
              >
                <Icon name="Pencil" size={11} color={c.foregroundMuted} />
              </Pressable>
              <Badge
                theme={theme}
                label={currentDir.mode === "write" ? t("nav.readWriteBadge") : t("nav.readOnlyBadge")}
                tone={currentDir.mode === "write" ? "neutral" : "warning"}
              />
            </View>
          ) : null}
        </View>
      )}

      {/* Filter bar */}
      {filterOpen ? (
        <View
          style={{
            flexDirection: "row",
            alignItems: "center",
            paddingHorizontal: 8,
            paddingVertical: 5,
            borderBottomWidth: 1,
            borderBottomColor: c.border,
            backgroundColor: c.surface1,
            gap: 6,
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
            accessibilityLabel={t("common.clearSearch")}
            onPress={() => {
              setFilterText("");
              setFilterOpen(false);
            }}
          >
            <Icon name="X" size={14} color={c.foregroundMuted} />
          </Pressable>
        </View>
      ) : null}

      {/* Recursive search bar */}
      {searchOpen ? (
        <View
          style={{
            paddingHorizontal: 8,
            paddingVertical: 6,
            borderBottomWidth: 1,
            borderBottomColor: c.border,
            backgroundColor: c.surface1,
            gap: 6,
          }}
        >
          <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
            <TextInput
              value={searchQuery}
              onChangeText={setSearchQuery}
              placeholder={t("toolbar.searchPlaceholder")}
              placeholderTextColor={c.foregroundMuted}
              onSubmitEditing={() => void handleStartSearch()}
              style={{
                flex: 1,
                borderWidth: 1,
                borderColor: c.border,
                borderRadius: 4,
                paddingHorizontal: 8,
                paddingVertical: 4,
                color: c.foreground,
                backgroundColor: c.surface0,
                fontSize: 12,
              }}
            />
            {searchMeta.running ? (
              <Button theme={theme} label={t("common.stopSearch")} compact variant="danger" onPress={cancelActiveSearch} />
            ) : (
              <Button
                theme={theme}
                label={t("toolbar.searchRecursive")}
                icon="Search"
                iconOnly
                compact
                variant="primary"
                disabled={!searchQuery.trim()}
                onPress={() => void handleStartSearch()}
              />
            )}
          </View>
          {searchMeta.running || searchHits.length > 0 || searchMeta.scanned > 0 ? (
            <View style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between" }}>
              <Text style={tx.muted}>
                {searchMeta.running
                  ? t("common.searchScanning", { scanned: searchMeta.scanned, found: searchHits.length })
                  : t("common.searchDone", { scanned: searchMeta.scanned, found: searchHits.length })}
                {searchMeta.truncated ? ` · ${t("common.searchTruncated")}` : ""}
              </Text>
              <Pressable onPress={() => resetSearchState(false)}>
                <Text style={[tx.muted, { color: c.accent }]}>{t("common.clearSearch")}</Text>
              </Pressable>
            </View>
          ) : null}
        </View>
      ) : null}

      {/* Main tree + optional wide inspector */}
      <View style={{ flex: 1, minHeight: 0, flexDirection: "row" }}>
        <View ref={treeBgRef as never} style={{ flex: 1, minHeight: 0, minWidth: 0 }}>
          {errorMsg ? (
            <View style={{ padding: 10 }}>
              <Banner
                theme={theme}
                tone="danger"
                icon="AlertCircle"
                message={errorMsg}
                action={<Button theme={theme} label={t("nav.refresh")} compact onPress={refreshCurrent} />}
              />
            </View>
          ) : null}

          {searchOpen && (searchHits.length > 0 || searchMeta.running) ? (
            <ScrollView key="search-results-scroll" style={{ flex: 1 }}>
              {searchHits.map((hit) => (
                <TreeRow
                  key={`${hit.entry.id}-${hit.relativePath}`}
                  entry={hit.entry}
                  depth={0}
                  isFolderLike={isFolderLikeEntry(hit.entry)}
                  isExpanded={false}
                  selected={selectedEntry?.id === hit.entry.id}
                  dropHovered={hoveredDropDir?.id === hit.entry.id}
                  compact={layout.compact}
                  showColumns={showColumns}
                  theme={theme}
                  menuButtonLabel={t("menu.title")}
                  linkKindLabel={hit.entry.linkTargetKind ? t(linkKindLabelKey(hit.entry.linkTargetKind)) : undefined}
                  onSelect={() => {
                    setSelectedEntry(hit.entry);
                    setSelectedParentPath(hit.parentDisplayPath);
                    setSelectedParentCap(hit.parentCap);
                  }}
                  onActivate={() => {
                    if (isFolderLikeEntry(hit.entry) && sessionId) {
                      void loadDirectory(sessionId, hit.entry.id);
                    } else {
                      openFileDirectly(hit.entry);
                    }
                  }}
                  onOpenMenuAt={(coords) => {
                    setToolbarMenuOpen(false);
                    const anchor = coords
                      ? toContainerRelativeCoords(containerRef.current, coords.x, coords.y)
                      : { x: Math.min(120, Math.round(panelWidth * 0.35)), y: 120 };
                    setFloatingMenu({
                      anchor,
                      target: hit.entry,
                      parentPath: hit.parentDisplayPath,
                      parentCap: hit.parentCap,
                    });
                  }}
                  onDragHoverChange={
                    isFolderLikeEntry(hit.entry)
                      ? (hovered) => setHoveredFolderTarget(hit.entry, hovered)
                      : undefined
                  }
                  getDragPayload={
                    sessionId
                      ? () => ({
                          sourceHostId: host.id,
                          sourceHostLabel: host.label,
                          sourceWorkspaceId: workspaceId,
                          sourceSession: sessionId,
                          sourceParentPath: hit.parentDisplayPath,
                          entries: [hit.entry],
                        })
                      : undefined
                  }
                  canAcceptInternalDrop={
                    isFolderLikeEntry(hit.entry)
                      ? (payload) =>
                          currentDir?.mode === "write" && canDropInternalPayload(payload, host.id, hit.entry.displayPath)
                      : undefined
                  }
                />
              ))}
              {searchNextCursor ? (
                <View style={{ padding: 10, alignItems: "center" }}>
                  <Button theme={theme} label={t("common.loadMore")} compact onPress={() => void handleLoadMoreSearchHits()} />
                </View>
              ) : null}
            </ScrollView>
          ) : loading && entries.length === 0 ? (
            <Loading />
          ) : (
            <ScrollView key="directory-tree-scroll" style={{ flex: 1 }}>
              {currentDir?.canGoUp ? (
                <UpDropRow
                  label={t("nav.upRow")}
                  parentHint={
                    currentDir.breadcrumbs.length >= 2
                      ? currentDir.breadcrumbs[currentDir.breadcrumbs.length - 2]?.label
                      : undefined
                  }
                  lockedLabel={t("nav.lockedBadge")}
                  locked={currentDir.upBoundaryReason === "grant_boundary"}
                  compact={layout.compact}
                  dropHovered={hoveredDropDir?.id === PARENT_DROP_TARGET_ID}
                  theme={theme}
                  onPress={() => void handleGoUp()}
                  onDragHoverChange={currentDir.mode === "write" ? setHoveredParentTarget : undefined}
                  canAcceptInternalDrop={() => Boolean(currentDir.canGoUp && currentDir.mode === "write")}
                />
              ) : null}
              {visibleNodes.length === 0 ? (
                <View style={{ padding: 24, alignItems: "center", gap: 6 }}>
                  <Icon name="FolderOpen" size={24} color={c.foregroundMuted} />
                  <Text style={tx.muted}>{filterText.trim() ? t("common.noMatches") : t("common.emptyDir")}</Text>
                </View>
              ) : (
                visibleNodes.map((node) => {
                  if (node.kind === "loading") {
                    return (
                      <View
                        key={node.key}
                        style={{
                          height: 24,
                          flexDirection: "row",
                          alignItems: "center",
                          paddingLeft: 18 + node.depth * 14,
                        }}
                      >
                        <Text style={tx.muted}>{t("common.loading")}</Text>
                      </View>
                    );
                  }
                  if (node.kind === "load-more-branch") {
                    return (
                      <View
                        key={node.key}
                        style={{
                          flexDirection: "row",
                          alignItems: "center",
                          paddingLeft: 12 + node.depth * 14,
                          paddingVertical: 3,
                        }}
                      >
                        <Button
                          theme={theme}
                          label={t("common.loadMore")}
                          compact
                          variant="ghost"
                          busy={node.loading}
                          onPress={() => void loadMoreBranch(node.dirPath)}
                        />
                      </View>
                    );
                  }
                  if (node.kind === "inline-create") {
                    return (
                      <InlineNameRow
                        key={node.key}
                        depth={node.depth}
                        icon={node.createKind === "directory" ? "FolderPlus" : "FilePlus"}
                        initialValue=""
                        placeholder={t("dialogs.namePlaceholder")}
                        theme={theme}
                        onCommit={(name) =>
                          void handleCreateEntry(node.createKind, node.parentCap, node.parentPath, name)
                        }
                        onCancel={() => setInlineCreate(null)}
                      />
                    );
                  }
                  if (renamingNode && renamingNode.entry.id === node.entry.id) {
                    const renameVisual = resolveEntryVisual(node.entry, node.isExpanded, c.surface0);
                    return (
                      <InlineNameRow
                        key={`rename:${node.key}`}
                        depth={node.depth}
                        svgIcon={renameVisual.icon}
                        iconColor={renameVisual.color}
                        initialValue={node.entry.name}
                        placeholder={t("dialogs.namePlaceholder")}
                        theme={theme}
                        onCommit={(newName) => void handleRenameEntry(node.entry, node.parentPath, newName)}
                        onCancel={() => setRenamingNode(null)}
                      />
                    );
                  }
                  const isCompareStaged = Boolean(
                    compareSource &&
                      compareSource.hostId === host.id &&
                      compareSource.entry.displayPath === node.entry.displayPath,
                  );
                  return (
                    <TreeRow
                      key={node.key}
                      entry={node.entry}
                      depth={node.depth}
                      isFolderLike={node.isFolderLike}
                      isExpanded={node.isExpanded}
                      selected={
                        selectedEntry?.id === node.entry.id ||
                        selectedEntry?.displayPath === node.entry.displayPath
                      }
                      isCompareSource={isCompareStaged}
                      scrollIntoViewSeq={
                        scrollTarget && scrollTarget.path === node.entry.displayPath ? scrollTarget.seq : undefined
                      }
                      dropHovered={hoveredDropDir?.id === node.entry.id}
                      compact={layout.compact}
                      showColumns={showColumns}
                      theme={theme}
                      menuButtonLabel={t("menu.title")}
                      linkKindLabel={node.entry.linkTargetKind ? t(linkKindLabelKey(node.entry.linkTargetKind)) : undefined}
                      onSelect={() => {
                        setSelectedEntry(node.entry);
                        setSelectedParentPath(node.parentPath);
                        setSelectedParentCap(node.parentCap);
                      }}
                      onToggleExpand={node.isFolderLike ? () => void toggleExpandDir(node.entry) : undefined}
                      onActivate={() => {
                        if (node.isFolderLike && sessionId) {
                          void loadDirectory(sessionId, node.entry.id);
                        } else {
                          openFileDirectly(node.entry);
                        }
                      }}
                      onOpenMenuAt={(coords) => {
                        setToolbarMenuOpen(false);
                        const anchor = coords
                          ? toContainerRelativeCoords(containerRef.current, coords.x, coords.y)
                          : { x: Math.min(120, Math.round(panelWidth * 0.35)), y: 120 };
                        setFloatingMenu({
                          anchor,
                          target: node.entry,
                          parentPath: node.parentPath,
                          parentCap: node.parentCap,
                        });
                      }}
                      onDragHoverChange={
                        node.isFolderLike
                          ? (hovered) => setHoveredFolderTarget(node.entry, hovered)
                          : undefined
                      }
                      getDragPayload={
                        sessionId
                          ? () => ({
                              sourceHostId: host.id,
                              sourceHostLabel: host.label,
                              sourceWorkspaceId: workspaceId,
                              sourceSession: sessionId,
                              sourceParentPath: node.parentPath,
                              entries: [node.entry],
                            })
                          : undefined
                      }
                      canAcceptInternalDrop={
                        node.isFolderLike
                          ? (payload) =>
                              currentDir?.mode === "write" &&
                              canDropInternalPayload(payload, host.id, node.entry.displayPath)
                          : undefined
                      }
                    />
                  );
                })
              )}
              {nextCursor && sessionId && currentDir ? (
                <View style={{ padding: 10, alignItems: "center" }}>
                  <Button
                    theme={theme}
                    label={t("common.loadMore")}
                    compact
                    busy={loading}
                    onPress={() =>
                      void loadDirectory(sessionId, currentDir.dir, {
                        cursor: nextCursor,
                        append: true,
                        pushHistory: false,
                      })
                    }
                  />
                </View>
              ) : null}
            </ScrollView>
          )}
        </View>

        {/* Optional wide inspector pane */}
        {showInspector ? (
          <View
            style={{
              width: 300,
              minHeight: 0,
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
                    {(() => {
                      const selVisual = resolveEntryVisual(selectedEntry, false, c.surface1);
                      return <Icon icon={selVisual.icon} size={17} color={selVisual.color} />;
                    })()}
                    <Text numberOfLines={2} style={[tx.title, { flex: 1 }]}>
                      {selectedEntry.name}
                    </Text>
                  </View>
                  <Text selectable style={tx.monoMuted}>
                    {selectedEntry.displayPath}
                  </Text>
                  <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                    <Badge theme={theme} label={t(entryKindLabelKey(selectedEntry.kind))} />
                    <Badge theme={theme} label={selectedEntry.permissions} />
                    {selectedEntry.kind === "file" ? (
                      <Badge theme={theme} label={formatByteSize(selectedEntry.size)} />
                    ) : null}
                  </View>
                  {selectedStat?.linkTargetDisplay ? (
                    <Text style={tx.monoMuted}>
                      {t("preview.symlinkTarget")}: {selectedStat.linkTargetDisplay}
                    </Text>
                  ) : null}
                  {selectedStat?.grantTargetDir && capabilities?.allowWiderRootGrants ? (
                    <Button
                      theme={theme}
                      label={t("nav.grantRequiredTitle")}
                      icon="LockOpen"
                      compact
                      onPress={() => setGrantPrompt({ path: selectedStat.grantTargetDir! })}
                    />
                  ) : null}
                  <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                    {!isFolderLikeEntry(selectedEntry) ? (
                      <Button
                        theme={theme}
                        label={t("menu.openToSide")}
                        icon="FileCode2"
                        variant="primary"
                        compact
                        onPress={() => openFileDirectly(selectedEntry)}
                      />
                    ) : null}
                    {supportsOpenDefaultAction ? (
                      <Button
                        theme={theme}
                        label={t("menu.openWith")}
                        compact
                        onPress={() =>
                          void triggerDesktopAction({
                            target: selectedEntry,
                            action: "open-default",
                            parentPath: selectedParentPath ?? currentDir?.displayPath ?? "",
                            parentCap: selectedParentCap ?? currentDir?.dir ?? "",
                          })
                        }
                      />
                    ) : null}
                    {supportsRevealAction ? (
                      <Button
                        theme={theme}
                        label={revealLabel}
                        icon="FolderSearch"
                        compact
                        onPress={() =>
                          void triggerDesktopAction({
                            target: selectedEntry,
                            action: "reveal",
                            parentPath: selectedParentPath ?? currentDir?.displayPath ?? "",
                            parentCap: selectedParentCap ?? currentDir?.dir ?? "",
                          })
                        }
                      />
                    ) : null}
                    {showOpenContainingFolderAction ? (
                      <Button
                        theme={theme}
                        label={t("menu.openContainingFolder")}
                        compact
                        onPress={() =>
                          void triggerDesktopAction({
                            target: selectedEntry,
                            action: "open-containing-folder",
                            parentPath: selectedParentPath ?? currentDir?.displayPath ?? "",
                            parentCap: selectedParentCap ?? currentDir?.dir ?? "",
                          })
                        }
                      />
                    ) : null}
                    {supportsExternalTerminalAction ? (
                      <Button
                        theme={theme}
                        label={t("menu.openExternalTerminal")}
                        compact
                        onPress={() =>
                          void triggerDesktopAction({
                            target: selectedEntry,
                            action: "open-native-terminal",
                            parentPath: selectedParentPath ?? currentDir?.displayPath ?? "",
                            parentCap: selectedParentCap ?? currentDir?.dir ?? "",
                          })
                        }
                      />
                    ) : null}
                    {supportsSshTerminalAction ? (
                      <Button
                        theme={theme}
                        label={t("menu.openSshTerminal")}
                        compact
                        onPress={() =>
                          void triggerDesktopAction({
                            target: selectedEntry,
                            action: "open-ssh-terminal",
                            parentPath: selectedParentPath ?? currentDir?.displayPath ?? "",
                            parentCap: selectedParentCap ?? currentDir?.dir ?? "",
                          })
                        }
                      />
                    ) : null}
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
                          padding: 8,
                          borderRadius: 5,
                          borderWidth: 1,
                          borderColor: c.border,
                          backgroundColor: c.surface0,
                        }}
                      >
                        <Text selectable style={[tx.mono, { fontSize: 10 }]}>
                          {previewData.content}
                        </Text>
                      </View>
                    </View>
                  ) : (
                    <Text style={tx.muted}>{t("preview.unsupported")}</Text>
                  )}
                </View>
              </ScrollView>
            ) : (
              <Text style={tx.muted}>{t("preview.empty")}</Text>
            )}
          </View>
        ) : null}
      </View>

      {/* Compact Transfer Strip */}
      {transferSummary ? (
        <Pressable
          accessibilityRole="button"
          accessibilityLabel={t("transfer.queueTitle")}
          onPress={() => setTransfersOpen(true)}
          style={{
            flexDirection: "row",
            alignItems: "center",
            justifyContent: "space-between",
            paddingHorizontal: 10,
            paddingVertical: 6,
            borderTopWidth: 1,
            borderTopColor: c.border,
            backgroundColor: c.surface1,
            gap: 8,
          }}
        >
          <View style={{ flexDirection: "row", alignItems: "center", gap: 6, flex: 1 }}>
            <Icon
              name={transferSummary.active > 0 ? "ArrowUpDown" : "CheckCircle2"}
              size={13}
              color={transferSummary.failed > 0 ? c.statusDanger : c.accent}
            />
            <Text numberOfLines={1} style={tx.muted}>
              {transferSummary.active > 0
                ? t("transfer.activeSummary", {
                    active: transferSummary.active,
                    done: transferSummary.done,
                    total: transferSummary.total,
                    percent: transferSummary.percent,
                  })
                : t("transfer.idleSummary", {
                    done: transferSummary.done,
                    skipped: transferSummary.skipped,
                    failed: transferSummary.failed,
                  })}
            </Text>
          </View>
          <Badge theme={theme} label={t("transfer.queueTitle")} />
        </Pressable>
      ) : null}

      {/* Drag-and-drop overlay */}
      {dragActive ? (
        <View
          pointerEvents="none"
          style={{
            position: "absolute",
            top: 8,
            left: 8,
            right: 8,
            bottom: 8,
            borderRadius: 8,
            borderWidth: 2,
            borderStyle: "dashed",
            borderColor: c.accent,
            backgroundColor: c.surface1,
            opacity: 0.94,
            alignItems: "center",
            justifyContent: "center",
            gap: 8,
            padding: 16,
            zIndex: 80,
          }}
        >
          <Icon name="UploadCloud" size={28} color={c.accent} />
          <Text style={tx.title}>{t("transfer.dropOverlayTitle")}</Text>
          <Text numberOfLines={2} style={[tx.monoMuted, { textAlign: "center" }]}>
            {t("transfer.dropOverlayTarget", {
              host: host.label,
              path:
                hoveredDropDir?.id === PARENT_DROP_TARGET_ID
                  ? ".."
                  : (hoveredDropDir?.displayPath ?? currentDir?.displayPath ?? ""),
            })}
          </Text>
        </View>
      ) : null}

      {/* VS Code-Style Floating Right-Click Context Menu (ZERO modal dialog!) */}
      <FloatingContextMenu
        theme={theme}
        open={Boolean(floatingMenu)}
        anchor={floatingMenu?.anchor ?? null}
        containerWidth={panelWidth}
        containerHeight={panelHeight}
        items={floatingMenuItems}
        onClose={() => setFloatingMenu(null)}
      />

      {/* Toolbar Overflow Floating Menu */}
      <FloatingContextMenu
        theme={theme}
        open={toolbarMenuOpen}
        anchor={{ x: Math.max(8, panelWidth - 256), y: 38 }}
        containerWidth={panelWidth}
        containerHeight={panelHeight}
        items={toolbarMenuItems}
        onClose={() => setToolbarMenuOpen(false)}
      />

      {/* Collapsed Breadcrumb Ancestors Floating Dropdown */}
      <FloatingContextMenu
        theme={theme}
        open={Boolean(collapsedBreadcrumbsMenu)}
        anchor={collapsedBreadcrumbsMenu?.anchor ?? null}
        containerWidth={panelWidth}
        containerHeight={panelHeight}
        items={(collapsedBreadcrumbsMenu?.segments ?? []).map((seg, idx) => ({
          id: `bc-hidden-${idx}-${seg.displayPath}`,
          group: "parents",
          label: seg.authorized ? seg.label : `🔒 ${seg.label}`,
          onPress: () => {
            if (seg.authorized && seg.dirCap && sessionId) {
              void loadDirectory(sessionId, seg.dirCap);
            } else if (capabilities?.allowWiderRootGrants) {
              setGrantPrompt({ path: seg.displayPath });
            } else {
              toast.error(t("nav.permissionDenied"));
            }
          },
        }))}
        onClose={() => setCollapsedBreadcrumbsMenu(null)}
      />

      {/* Roots & Recent Directories Modal */}
      <Modal title={t("nav.roots")} open={rootsMenuOpen} onOpenChange={setRootsMenuOpen}>
        <Modal.Content>
          <View style={{ gap: 10 }}>
            <View style={{ gap: 6 }}>
              {roots.map((r) => (
                <View
                  key={r.rootId}
                  style={{
                    flexDirection: "row",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    padding: 8,
                    borderWidth: 1,
                    borderColor: c.border,
                    borderRadius: 5,
                    backgroundColor: c.surface1,
                  }}
                >
                  <Pressable
                    style={{ flex: 1, gap: 2 }}
                    onPress={() => {
                      if (!sessionId) return;
                      setRootsMenuOpen(false);
                      void callRootsOpen({ session: sessionId, rootId: r.rootId })
                        .then((dir) => loadDirectory(sessionId, dir.dir))
                        .catch((err) => toast.error(err instanceof Error ? err.message : String(err)));
                    }}
                  >
                    <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                      <Text style={[tx.body, { fontWeight: "600" }]}>{r.label}</Text>
                      <Badge
                        theme={theme}
                        label={r.mode === "write" ? t("nav.readWriteBadge") : t("nav.readOnlyBadge")}
                      />
                    </View>
                    <Text numberOfLines={1} style={tx.monoMuted}>
                      {r.displayPath}
                    </Text>
                  </Pressable>
                  {r.removable ? (
                    <Button
                      theme={theme}
                      label={t("nav.revoke")}
                      variant="danger"
                      compact
                      onPress={() => {
                        if (!sessionId) return;
                        void callRootsRevoke({ session: sessionId, rootId: r.rootId })
                          .then((res) => setRoots(res.roots))
                          .catch((err) => toast.error(err instanceof Error ? err.message : String(err)));
                      }}
                    />
                  ) : null}
                </View>
              ))}
            </View>
            <Divider theme={theme} />
            <Text style={tx.microLabel}>{t("nav.recent")}</Text>
            {recentPaths.length === 0 ? (
              <Text style={tx.muted}>{t("nav.noRecents")}</Text>
            ) : (
              <View style={{ gap: 4 }}>
                {recentPaths.map((p) => (
                  <Pressable
                    key={p}
                    onPress={() => {
                      setRootsMenuOpen(false);
                      void handleNavigateToPath(p);
                    }}
                    style={{ paddingVertical: 5, paddingHorizontal: 6, borderRadius: 4, backgroundColor: c.surface1 }}
                  >
                    <Text numberOfLines={1} style={tx.mono}>
                      {p}
                    </Text>
                  </Pressable>
                ))}
              </View>
            )}
          </View>
        </Modal.Content>
      </Modal>

      {/* Parent-directory authorization modal */}
      <Modal
        title={t("nav.grantRequiredTitle")}
        open={Boolean(grantPrompt)}
        onOpenChange={(next) => !next && setGrantPrompt(null)}
      >
        <Modal.Content>
          <View style={{ gap: 12 }}>
            <Text style={tx.body}>{t("nav.grantRequiredBody", { path: grantPrompt?.path ?? "" })}</Text>
            <View style={{ flexDirection: "row", justifyContent: "flex-end", gap: 8, flexWrap: "wrap" }}>
              <Button theme={theme} label={t("dialogs.cancel")} variant="ghost" onPress={() => setGrantPrompt(null)} />
              <Button
                theme={theme}
                label={t("nav.grantRead")}
                variant="secondary"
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

      {/* Permanent delete confirmation dialog */}
      <ConfirmDialog
        theme={theme}
        open={Boolean(permanentDeleteTarget)}
        title={t("dialogs.confirmPermanentDeleteTitle")}
        body={t("dialogs.confirmPermanentDeleteBody", { name: permanentDeleteTarget?.entry.name ?? "" })}
        confirmLabel={t("menu.deletePermanently")}
        cancelLabel={t("dialogs.cancel")}
        tone="danger"
        busy={deletingPermanent}
        onConfirm={() => void handleConfirmPermanentDelete()}
        onClose={() => setPermanentDeleteTarget(null)}
      />

      {/* Inline quick-bind / edit modal for SSH host local mount mappings */}
      <QuickMountBindModal
        theme={theme}
        open={Boolean(activeQuickBindState)}
        desktopBridge={activeQuickBindState?.bridge ?? null}
        modalInstanceId={activeQuickBindState?.instanceId ?? 0}
        skipInitialForceMountScan={Boolean(activeQuickBindState?.freshlyProbedMounts)}
        isBridgeValid={
          activeQuickBindState
            ? () => {
                const cur = activeQuickBindRef.current;
                if (
                  !cur ||
                  cur.instanceId !== activeQuickBindState.instanceId ||
                  cur.bridge !== activeQuickBindState.bridge
                ) {
                  return false;
                }
                const expectedKey = `${cur.forHostId}::${cur.forPreferredHostId}`;
                if (desktopSelectionKeyRef.current !== expectedKey) return false;
                const bid = cur.bridge.hostId ?? cur.bridge.cachedInfo?.selfServerId ?? null;
                if (!bid) return false;
                const summary = hostsRef.current.find((h) => h.serverId === bid);
                if (!summary || summary.status !== "online") return false;
                if (cur.bridge.cachedInfo?.capabilities.supportsNativeDesktopOpen === false) return false;
                if (
                  !cur.bridge.key.startsWith("zero-install:") &&
                  !listDesktopHostBridges().includes(cur.bridge)
                ) {
                  return false;
                }
                if (cur.forPreferredHostId && cur.forPreferredHostId === bid) {
                  return true;
                }
                return hasPositiveDesktopLocalitySync(bid, hostsRef.current);
              }
            : undefined
        }
        authorizeBridge={
          activeQuickBindState
            ? async () => {
                const cur = activeQuickBindRef.current;
                if (
                  !cur ||
                  cur.instanceId !== activeQuickBindState.instanceId ||
                  cur.bridge !== activeQuickBindState.bridge
                ) {
                  return false;
                }
                const expectedKey = `${cur.forHostId}::${cur.forPreferredHostId}`;
                if (desktopSelectionKeyRef.current !== expectedKey) return false;
                const bid = cur.bridge.hostId ?? cur.bridge.cachedInfo?.selfServerId ?? null;
                if (!bid) return false;
                const summary = hostsRef.current.find((h) => h.serverId === bid);
                if (!summary || summary.status !== "online") return false;
                if (cur.bridge.cachedInfo?.capabilities.supportsNativeDesktopOpen === false) return false;
                if (
                  !cur.bridge.key.startsWith("zero-install:") &&
                  !listDesktopHostBridges().includes(cur.bridge)
                ) {
                  return false;
                }
                if (cur.forPreferredHostId && cur.forPreferredHostId === bid) {
                  return true;
                }
                return isDesktopTargetLocallyAuthorizedLive(bid, hostsRef.current);
              }
            : undefined
        }
        revalidateBridge={
          activeQuickBindState
            ? async () => {
                const cur = activeQuickBindRef.current;
                if (
                  !cur ||
                  cur.instanceId !== activeQuickBindState.instanceId ||
                  cur.bridge !== activeQuickBindState.bridge
                ) {
                  return { ok: false };
                }
                const expectedKey = `${cur.forHostId}::${cur.forPreferredHostId}`;
                if (desktopSelectionKeyRef.current !== expectedKey) return { ok: false };
                // Fast live authorization check when this bridge was freshly resolved (<5s ago) to avoid
                // redundant full desktop resolutions before listing, saving, and retrying pending actions!
                const bid = cur.bridge.hostId ?? cur.bridge.cachedInfo?.selfServerId ?? null;
                const summary = bid ? hostsRef.current.find((h) => h.serverId === bid) : null;
                const stillRegistered =
                  cur.bridge.key.startsWith("zero-install:") || listDesktopHostBridges().includes(cur.bridge);
                if (
                  bid &&
                  summary &&
                  summary.status === "online" &&
                  stillRegistered &&
                  cur.bridge.cachedInfo?.capabilities.supportsNativeDesktopOpen !== false &&
                  Date.now() - cur.lastFullResolveAtMs < 5_000
                ) {
                  const fastLiveOk =
                    Boolean(cur.forPreferredHostId && cur.forPreferredHostId === bid) ||
                    (await isDesktopTargetLocallyAuthorizedLive(bid, hostsRef.current));
                  if (
                    fastLiveOk &&
                    mountedRef.current &&
                    activeQuickBindRef.current?.instanceId === cur.instanceId &&
                    activeQuickBindRef.current?.bridge === cur.bridge &&
                    desktopSelectionKeyRef.current === expectedKey
                  ) {
                    // Do NOT extend `lastFullResolveAtMs` on locality-only checks so full endpoint metadata re-resolves every 5s!
                    return { ok: true, sshTargetHint: cur.sshTargetHint };
                  }
                }
                const latest = await resolveDesktopExecutionTarget({
                  currentHostId: cur.forHostId,
                  hosts: hostsRef.current,
                  preferredDesktopHostId: cur.forPreferredHostId,
                  currentHostOs: capabilitiesRef.current?.os ?? null,
                  currentHostHasGui: capabilitiesRef.current?.supportsNativeDesktopOpen ?? null,
                }).catch(() => ({ kind: "none" as const }));
                const stillCur = activeQuickBindRef.current;
                if (
                  !mountedRef.current ||
                  !stillCur ||
                  stillCur.instanceId !== cur.instanceId ||
                  stillCur.bridge !== cur.bridge ||
                  desktopSelectionKeyRef.current !== expectedKey
                ) {
                  return { ok: false };
                }
                if (latest.kind !== "remote_bridge" || latest.bridge !== cur.bridge) {
                  setQuickBindState(null);
                  if (latest.kind !== "remote_bridge") {
                    setRemoteDesktopState(null);
                  }
                  toast.error(t("common.noGuiSession"));
                  return { ok: false };
                }
                const refreshedNow = Date.now();
                stillCur.lastFullResolveAtMs = refreshedNow;
                stillCur.sshTargetHint = latest.sshTargetHint;
                stillCur.sshTargetAuthoritative = latest.sshTargetAuthoritative;
                stillCur.remoteAddresses = latest.remoteAddresses;
                setRemoteDesktopState({
                  bridge: latest.bridge,
                  forHostId: cur.forHostId,
                  forPreferredHostId: cur.forPreferredHostId,
                  sshTargetHint: latest.sshTargetHint,
                  sshTargetAuthoritative: latest.sshTargetAuthoritative,
                  remoteAddresses: latest.remoteAddresses,
                });
                setQuickBindState((prev) =>
                  prev && prev.instanceId === cur.instanceId && prev.bridge === cur.bridge
                    ? {
                        ...prev,
                        sshTargetHint: latest.sshTargetHint,
                        sshTargetAuthoritative: latest.sshTargetAuthoritative,
                        remoteAddresses: latest.remoteAddresses,
                        lastFullResolveAtMs: refreshedNow,
                      }
                    : prev,
                );
                return { ok: true, sshTargetHint: latest.sshTargetHint };
              }
            : undefined
        }
        remoteHostId={host.id}
        remoteHostLabel={host.label}
        remotePrefix={activeQuickBindState?.remotePrefix ?? "/"}
        remoteFlavor={capabilities?.pathFlavor ?? "posix"}
        remoteHomePath={capabilities?.homePath ?? null}
        workspaceRootPath={workspaceRoot?.displayPath ?? currentDir?.displayPath ?? null}
        remoteHostName={capabilities?.hostname ?? null}
        sshTargetHint={activeQuickBindState?.sshTargetHint ?? activeRemoteDesktop?.sshTargetHint}
        hasPendingAction={Boolean(activeQuickBindState?.pending)}
        onBound={(boundInstanceId) => {
          const cur = activeQuickBindRef.current;
          if (
            !cur ||
            cur.instanceId !== boundInstanceId ||
            cur.bridge !== activeQuickBindState?.bridge
          ) {
            setQuickBindState(null);
            return;
          }
          const pending = cur.pending;
          setQuickBindState(null);
          if (pending) {
            void triggerDesktopAction(pending, {
              prevalidatedTarget: {
                bridge: cur.bridge,
                sshTargetHint: cur.sshTargetHint,
                sshTargetAuthoritative: cur.sshTargetAuthoritative,
                remoteAddresses: cur.remoteAddresses,
              },
            });
          }
        }}
        onClose={() => setQuickBindState(null)}
      />

      {/* Inline disambiguation picker when multiple local mounts match the same SSH path */}
      <Modal
        title={t("connections.handoffAmbiguous")}
        open={Boolean(ambiguousDesktop)}
        onOpenChange={(next) => !next && setAmbiguousDesktop(null)}
      >
        <Modal.Content>
          <View style={{ gap: 8 }}>
            {(ambiguousDesktop?.candidates ?? []).map((cand, idx) => (
              <Button
                key={`${cand.localPath}-${idx}`}
                theme={theme}
                label={`${cand.label} (${cand.localPath})`}
                onPress={() => {
                  const pending = ambiguousDesktop?.pending;
                  setAmbiguousDesktop(null);
                  if (pending) {
                    void triggerDesktopAction(pending, {
                      preferredMappingId: cand.mappingId ?? undefined,
                      preferredLocalPath: cand.localPath,
                    });
                  }
                }}
              />
            ))}
          </View>
        </Modal.Content>
      </Modal>

      {/* Host Trash Modal */}
      <TrashModal
        theme={theme}
        open={trashOpen}
        session={sessionId}
        roots={roots}
        onClose={() => setTrashOpen(false)}
        onMutated={refreshCurrent}
      />

      {/* Transfer Queue Modal */}
      <TransferQueueModal
        theme={theme}
        open={transfersOpen}
        items={transferItems}
        onCancel={(id) => queue.cancel(id)}
        onClearDone={() => queue.clearCompleted()}
        onClose={() => setTransfersOpen(false)}
      />

      {/* Hidden 0x0 Paseo native Markdown link bridge: opens multiple files simultaneously in native Paseo tabs */}
      {nativeFileOpenReq ? (
        <View
          ref={nativeOpenHostRef as never}
          pointerEvents="none"
          style={{ position: "absolute", width: 0, height: 0, opacity: 0, overflow: "hidden" }}
        >
          <Markdown>{nativeFileOpenReq.markdown}</Markdown>
        </View>
      ) : null}
    </View>
  );
}
