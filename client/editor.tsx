import type { PluginTheme } from "@getpaseo/plugin";
import { useRpc, useTranslation } from "@getpaseo/plugin/client";
import { Loading, Modal, ScrollView } from "@getpaseo/plugin/client/ui";
import { useEffect, useState } from "react";
import { Text, View } from "react-native";
import { entryReadText } from "../shared/contracts";
import type { FileEntry } from "../shared/schemas";
import { messages } from "./messages";
import { Badge, Banner, useText } from "./ui";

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

  // Bounded DP for responsive rendering inside Paseo dialogs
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
 * Lightweight on-demand diff comparison modal triggered ONLY when the user explicitly selects
 * "Select for Compare" -> "Compare with Selected" in the context menu.
 * Regular file opening uses Paseo's native multi-tab file editor directly (no FilePort Editor tab!).
 */
export function FileCompareModal({
  theme,
  open,
  sessionId,
  left,
  right,
  onClose,
}: {
  theme: PluginTheme;
  open: boolean;
  sessionId: string | null;
  left: FileEntry | null;
  right: FileEntry | null;
  onClose(): void;
}) {
  const { t } = useTranslation(messages);
  const tx = useText(theme);
  const c = theme.colors;
  const callReadText = useRpc(entryReadText);

  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [diffLines, setDiffLines] = useState<DiffLine[]>([]);

  useEffect(() => {
    if (!open || !sessionId || !left || !right) {
      setDiffLines([]);
      setErrorMsg(null);
      return;
    }
    let active = true;
    setLoading(true);
    setErrorMsg(null);
    void Promise.all([
      callReadText({ session: sessionId, entry: left.id, maxBytes: 1024 * 1024 }),
      callReadText({ session: sessionId, entry: right.id, maxBytes: 1024 * 1024 }),
    ])
      .then(([leftRes, rightRes]) => {
        if (active) setDiffLines(computeLineDiff(leftRes.content, rightRes.content));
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
  }, [callReadText, left, open, right, sessionId]);

  const title =
    left && right
      ? t("editor.compareTitle", { left: left.name, right: right.name })
      : t("menu.selectForCompare");

  return (
    <Modal title={title} open={open} onOpenChange={(next) => !next && onClose()}>
      <Modal.Content scrollable={false}>
        <View style={{ gap: 8, maxHeight: 520 }}>
          {left && right ? (
            <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
              <Badge theme={theme} label={`− ${left.name}`} tone="danger" />
              <Badge theme={theme} label={`+ ${right.name}`} tone="success" />
            </View>
          ) : null}
          {errorMsg ? <Banner theme={theme} tone="danger" icon="AlertTriangle" message={errorMsg} /> : null}
          {loading ? (
            <Loading />
          ) : (
            <ScrollView
              style={{
                maxHeight: 440,
                borderWidth: 1,
                borderColor: c.border,
                borderRadius: 5,
                backgroundColor: c.surface0,
              }}
            >
              <View style={{ padding: 6 }}>
                {diffLines.map((line, idx) => (
                  <View
                    key={idx}
                    style={{
                      flexDirection: "row",
                      alignItems: "flex-start",
                      gap: 8,
                      paddingHorizontal: 6,
                      paddingVertical: 1,
                      backgroundColor: line.kind === "context" ? "transparent" : c.surface1,
                      borderLeftWidth: 2,
                      borderLeftColor:
                        line.kind === "add"
                          ? c.statusSuccess
                          : line.kind === "del"
                            ? c.statusDanger
                            : "transparent",
                    }}
                  >
                    <Text style={[tx.monoMuted, { width: 32, textAlign: "right" }]}>
                      {line.leftNum ?? ""}
                    </Text>
                    <Text style={[tx.monoMuted, { width: 32, textAlign: "right" }]}>
                      {line.rightNum ?? ""}
                    </Text>
                    <Text
                      style={{
                        width: 12,
                        fontFamily: "monospace",
                        fontSize: 12,
                        color:
                          line.kind === "add"
                            ? c.statusSuccess
                            : line.kind === "del"
                              ? c.statusDanger
                              : c.foregroundMuted,
                      }}
                    >
                      {line.kind === "add" ? "+" : line.kind === "del" ? "-" : " "}
                    </Text>
                    <Text selectable style={[tx.mono, { flex: 1 }]}>
                      {line.text}
                    </Text>
                  </View>
                ))}
              </View>
            </ScrollView>
          )}
        </View>
      </Modal.Content>
    </Modal>
  );
}
