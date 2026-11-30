import type { PluginWorkspacePanelProps } from "@getpaseo/plugin/client";
import { useRpc, useTranslation } from "@getpaseo/plugin/client";
import { Icon, Loading, ScrollView, TextInput, useToast } from "@getpaseo/plugin/client/ui";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Text, View } from "react-native";
import { entryPreview, entryReadText, entryWriteText } from "../shared/contracts";
import { formatByteSize } from "../shared/frames";
import type { FileEntry } from "../shared/schemas";
import { useOpenPaseoTerminalAtDir } from "./actions";
import { randomUuidClient } from "./crypto";
import { messages } from "./messages";
import { Badge, Banner, Button, Divider, useText } from "./ui";

export type EditorTarget =
  | {
      kind: "file";
      hostId: string;
      sessionId: string;
      entry: FileEntry;
      parentPath: string;
      initialView?: "text" | "hex";
      openedAtMs: number;
    }
  | {
      kind: "diff";
      hostId: string;
      sessionId: string;
      left: FileEntry;
      right: FileEntry;
      openedAtMs: number;
    };

const editorTargets = new Map<string, EditorTarget>();
const editorListeners = new Set<(workspaceId: string) => void>();

export function openFileInSideEditor(
  workspaceId: string,
  target: Omit<Extract<EditorTarget, { kind: "file" }>, "kind" | "openedAtMs">,
): void {
  editorTargets.set(workspaceId, { ...target, kind: "file", openedAtMs: Date.now() });
  for (const listener of editorListeners) listener(workspaceId);
}

export function openDiffInSideEditor(
  workspaceId: string,
  target: Omit<Extract<EditorTarget, { kind: "diff" }>, "kind" | "openedAtMs">,
): void {
  editorTargets.set(workspaceId, { ...target, kind: "diff", openedAtMs: Date.now() });
  for (const listener of editorListeners) listener(workspaceId);
}

export function getSideEditorTarget(workspaceId: string): EditorTarget | null {
  return editorTargets.get(workspaceId) ?? null;
}

function useEditorTarget(workspaceId: string): EditorTarget | null {
  const [target, setTarget] = useState<EditorTarget | null>(() => editorTargets.get(workspaceId) ?? null);
  useEffect(() => {
    setTarget(editorTargets.get(workspaceId) ?? null);
    const onUpdate = (changedWs: string) => {
      if (changedWs === workspaceId) {
        setTarget(editorTargets.get(workspaceId) ?? null);
      }
    };
    editorListeners.add(onUpdate);
    return () => {
      editorListeners.delete(onUpdate);
    };
  }, [workspaceId]);
  return target;
}

export interface DiffLine {
  kind: "context" | "add" | "del";
  leftNum: number | null;
  rightNum: number | null;
  text: string;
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

  // Bounded DP for responsive rendering inside Paseo tabs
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
 * Direct side workspace tab (`locations: ["workspace"]`) for viewing/editing files (including parent-directory
 * files above the workspace root), inspecting hex dumps, and comparing two files side-by-side/unified.
 */
export function FilePortEditorPanel({ theme, host, workspaceId, tab }: PluginWorkspacePanelProps) {
  const { t } = useTranslation(messages);
  const toast = useToast();
  const tx = useText(theme);
  const c = theme.colors;
  const target = useEditorTarget(workspaceId);
  const openPaseoTerminal = useOpenPaseoTerminalAtDir(host.id, workspaceId);

  const callReadText = useRpc(entryReadText);
  const callWriteText = useRpc(entryWriteText);
  const callPreview = useRpc(entryPreview);

  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<"text" | "hex">("text");
  const [originalContent, setOriginalContent] = useState("");
  const [draftContent, setDraftContent] = useState("");
  const [revision, setRevision] = useState("");
  const [fileSize, setFileSize] = useState(0);
  const [truncated, setTruncated] = useState(false);
  const [writable, setWritable] = useState(false);
  const [saving, setSaving] = useState(false);
  const [hexDump, setHexDump] = useState<string | null>(null);

  const [diffLines, setDiffLines] = useState<DiffLine[]>([]);

  const isDirty = target?.kind === "file" && viewMode === "text" && writable && !truncated && draftContent !== originalContent;

  useEffect(() => {
    tab.setModified(isDirty);
  }, [isDirty, tab]);

  const loadTarget = useCallback(async () => {
    if (!target) return;
    setLoading(true);
    setErrorMsg(null);
    setHexDump(null);
    try {
      if (target.kind === "file") {
        const requestedView = target.initialView ?? "text";
        if (requestedView === "hex") {
          const prev = await callPreview({ session: target.sessionId, entry: target.entry.id });
          setViewMode("hex");
          setHexDump(prev.content);
          setOriginalContent(prev.content);
          setDraftContent(prev.content);
          setRevision(prev.revision);
          setFileSize(prev.totalSize);
          setTruncated(prev.truncated);
          setWritable(false);
          return;
        }
        const res = await callReadText({
          session: target.sessionId,
          entry: target.entry.id,
          maxBytes: 1024 * 1024,
        });
        if (res.mode === "binary") {
          setViewMode("hex");
          setHexDump(res.content);
          setOriginalContent(res.content);
          setDraftContent(res.content);
          setWritable(false);
        } else {
          setViewMode("text");
          setOriginalContent(res.content);
          setDraftContent(res.content);
          setWritable(res.writable && !res.truncated);
        }
        setRevision(res.revision);
        setFileSize(res.size);
        setTruncated(res.truncated);
      } else {
        const [leftRes, rightRes] = await Promise.all([
          callReadText({ session: target.sessionId, entry: target.left.id, maxBytes: 1024 * 1024 }),
          callReadText({ session: target.sessionId, entry: target.right.id, maxBytes: 1024 * 1024 }),
        ]);
        setDiffLines(computeLineDiff(leftRes.content, rightRes.content));
      }
    } catch (error) {
      setErrorMsg(error instanceof Error ? error.message : String(error));
    } finally {
      setLoading(false);
    }
  }, [callPreview, callReadText, target]);

  useEffect(() => {
    void loadTarget();
  }, [loadTarget]);

  const handleSave = async () => {
    if (!target || target.kind !== "file" || !writable || truncated || !isDirty) return;
    setSaving(true);
    try {
      const receipt = await callWriteText({
        session: target.sessionId,
        entry: target.entry.id,
        content: draftContent,
        expectedRev: revision,
        op: randomUuidClient(),
      });
      if (receipt.status === "committed") {
        setOriginalContent(draftContent);
        if (receipt.entry) {
          setRevision(receipt.entry.revision);
          setFileSize(receipt.entry.size);
        }
        toast.show(t("editor.saved"), { variant: "success" });
      } else {
        toast.error(receipt.conflict?.message ?? receipt.message ?? t("editor.saveFailed"));
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setSaving(false);
    }
  };

  const diffSummary = useMemo(() => {
    let added = 0;
    let removed = 0;
    for (const line of diffLines) {
      if (line.kind === "add") added += 1;
      else if (line.kind === "del") removed += 1;
    }
    return { added, removed };
  }, [diffLines]);

  if (!target) {
    return (
      <View
        style={{
          flex: 1,
          backgroundColor: c.surface0,
          alignItems: "center",
          justifyContent: "center",
          padding: 24,
          gap: 8,
        }}
      >
        <Icon name="FileCode2" size={28} color={c.foregroundMuted} />
        <Text style={tx.title}>{t("editor.emptyTitle")}</Text>
        <Text style={tx.muted}>{t("editor.emptyHint")}</Text>
      </View>
    );
  }

  if (target.kind === "diff") {
    return (
      <View style={{ flex: 1, backgroundColor: c.surface0 }}>
        <View
          style={{
            flexDirection: "row",
            alignItems: "center",
            justifyContent: "space-between",
            paddingHorizontal: 12,
            paddingVertical: 8,
            borderBottomWidth: 1,
            borderBottomColor: c.border,
            backgroundColor: c.surface1,
            gap: 8,
          }}
        >
          <View style={{ flex: 1, gap: 2 }}>
            <Text numberOfLines={1} style={tx.title}>
              {target.left.name} ↔ {target.right.name}
            </Text>
            <Text numberOfLines={1} style={tx.monoMuted}>
              {target.left.displayPath} · {target.right.displayPath}
            </Text>
          </View>
          <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
            <Badge theme={theme} label={`+${diffSummary.added}`} tone="success" />
            <Badge theme={theme} label={`-${diffSummary.removed}`} tone="danger" />
            <Button theme={theme} label={t("nav.refresh")} icon="RefreshCw" compact onPress={() => void loadTarget()} />
          </View>
        </View>
        {loading ? (
          <Loading />
        ) : errorMsg ? (
          <View style={{ padding: 12 }}>
            <Banner theme={theme} tone="danger" icon="AlertCircle" message={errorMsg} />
          </View>
        ) : (
          <ScrollView style={{ flex: 1 }} contentContainerStyle={{ padding: 10 }}>
            <View style={{ gap: 1 }}>
              {diffLines.map((line, idx) => {
                const marker = line.kind === "add" ? "+" : line.kind === "del" ? "-" : " ";
                const fg =
                  line.kind === "add"
                    ? c.statusSuccess
                    : line.kind === "del"
                      ? c.statusDanger
                      : c.foreground;
                return (
                  <View
                    key={`${idx}-${line.leftNum ?? "n"}-${line.rightNum ?? "n"}`}
                    style={{
                      flexDirection: "row",
                      gap: 8,
                      paddingHorizontal: 6,
                      paddingVertical: 1,
                      backgroundColor: line.kind === "context" ? "transparent" : c.surface1,
                    }}
                  >
                    <Text style={[tx.monoMuted, { width: 34, textAlign: "right" }]}>{line.leftNum ?? ""}</Text>
                    <Text style={[tx.monoMuted, { width: 34, textAlign: "right" }]}>{line.rightNum ?? ""}</Text>
                    <Text style={[tx.mono, { color: fg, width: 12 }]}>{marker}</Text>
                    <Text selectable style={[tx.mono, { color: fg, flex: 1 }]}>
                      {line.text}
                    </Text>
                  </View>
                );
              })}
            </View>
          </ScrollView>
        )}
      </View>
    );
  }

  return (
    <View style={{ flex: 1, backgroundColor: c.surface0 }}>
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          paddingHorizontal: 12,
          paddingVertical: 8,
          borderBottomWidth: 1,
          borderBottomColor: c.border,
          backgroundColor: c.surface1,
          gap: 8,
        }}
      >
        <View style={{ flex: 1, gap: 2 }}>
          <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
            <Icon name="FileCode2" size={14} color={c.accent} />
            <Text numberOfLines={1} style={tx.title}>
              {target.entry.name}
              {isDirty ? " ●" : ""}
            </Text>
            <Badge
              theme={theme}
              label={writable ? t("nav.readWriteBadge") : t("nav.readOnlyBadge")}
              tone={writable ? "accent" : "warning"}
            />
            <Text style={tx.monoMuted}>{formatByteSize(fileSize)}</Text>
          </View>
          <Text numberOfLines={1} style={tx.monoMuted}>
            {target.entry.displayPath}
          </Text>
        </View>
        <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
          {viewMode === "text" && writable && !truncated ? (
            <Button
              theme={theme}
              label={t("editor.save")}
              icon="Save"
              variant="primary"
              compact
              busy={saving}
              disabled={!isDirty}
              onPress={() => void handleSave()}
            />
          ) : null}
          <Button
            theme={theme}
            label={viewMode === "hex" ? t("editor.viewText") : t("editor.viewHex")}
            compact
            onPress={() => {
              if (viewMode === "text") {
                setViewMode("hex");
                if (!hexDump) {
                  void callPreview({ session: target.sessionId, entry: target.entry.id })
                    .then((p) => setHexDump(p.content))
                    .catch(() => {});
                }
              } else {
                setViewMode("text");
              }
            }}
          />
          <Button
            theme={theme}
            label={t("menu.openIntegratedTerminal")}
            icon="Terminal"
            iconOnly
            compact
            onPress={() => void openPaseoTerminal(target.parentPath)}
          />
          <Button
            theme={theme}
            label={t("nav.refresh")}
            icon="RefreshCw"
            iconOnly
            compact
            onPress={() => void loadTarget()}
          />
        </View>
      </View>

      {truncated ? (
        <View style={{ paddingHorizontal: 12, paddingTop: 8 }}>
          <Banner theme={theme} tone="warning" icon="Info" message={t("editor.truncatedReadOnly")} />
        </View>
      ) : null}

      {errorMsg ? (
        <View style={{ padding: 12 }}>
          <Banner theme={theme} tone="danger" icon="AlertCircle" message={errorMsg} />
        </View>
      ) : loading ? (
        <Loading />
      ) : viewMode === "hex" ? (
        <ScrollView style={{ flex: 1 }} contentContainerStyle={{ padding: 12 }}>
          <Text selectable style={[tx.mono, { fontSize: 11, lineHeight: 18 }]}>
            {hexDump ?? originalContent}
          </Text>
        </ScrollView>
      ) : writable && !truncated ? (
        <View style={{ flex: 1, padding: 10 }}>
          <TextInput
            value={draftContent}
            onChangeText={setDraftContent}
            multiline
            textAlignVertical="top"
            style={{
              flex: 1,
              color: c.foreground,
              backgroundColor: c.surface0,
              fontFamily: "monospace",
              fontSize: 12,
              lineHeight: 19,
              padding: 8,
              borderWidth: 1,
              borderColor: c.border,
              borderRadius: 5,
            }}
          />
        </View>
      ) : (
        <ScrollView style={{ flex: 1 }} contentContainerStyle={{ padding: 12 }}>
          <Divider theme={theme} />
          <Text selectable style={[tx.mono, { fontSize: 12, lineHeight: 19, paddingTop: 8 }]}>
            {originalContent}
          </Text>
        </ScrollView>
      )}
    </View>
  );
}
