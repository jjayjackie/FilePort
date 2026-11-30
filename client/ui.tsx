import type { PluginTheme } from "@getpaseo/plugin";
import { Icon, Modal, ScrollView, TextInput } from "@getpaseo/plugin/client/ui";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  ActivityIndicator,
  Pressable,
  Text,
  View,
  type StyleProp,
  type ViewStyle,
} from "react-native";
import {
  attachFloatingMenuWebDismiss,
  attachHoverListener,
  clampFloatingMenuPosition,
  isWebPlatform,
} from "./web";

/**
 * Clean industrial UI primitives strictly styled with Paseo theme tokens (`theme.colors.*`).
 * Tight 4-6px radii, 1px hairline borders, tabular numerals, crisp hierarchy.
 */

export type Tone = "neutral" | "accent" | "success" | "warning" | "danger";

export function toneColor(theme: PluginTheme, tone: Tone): string {
  switch (tone) {
    case "accent":
      return theme.colors.accent;
    case "success":
      return theme.colors.statusSuccess;
    case "warning":
      return theme.colors.statusWarning;
    case "danger":
      return theme.colors.statusDanger;
    default:
      return theme.colors.foregroundMuted;
  }
}

export function useText(theme: PluginTheme) {
  return useMemo(
    () => ({
      title: { color: theme.colors.foreground, fontSize: 14, fontWeight: "600" as const },
      body: { color: theme.colors.foreground, fontSize: 12 },
      muted: { color: theme.colors.foregroundMuted, fontSize: 11 },
      microLabel: {
        color: theme.colors.foregroundMuted,
        fontSize: 10,
        fontWeight: "700" as const,
        letterSpacing: 0.7,
        textTransform: "uppercase" as const,
      },
      mono: {
        color: theme.colors.foreground,
        fontSize: 11,
        fontFamily: "monospace",
        fontVariant: ["tabular-nums" as const],
      },
      monoMuted: {
        color: theme.colors.foregroundMuted,
        fontSize: 11,
        fontFamily: "monospace",
        fontVariant: ["tabular-nums" as const],
      },
    }),
    [theme],
  );
}

interface ButtonProps {
  theme: PluginTheme;
  label: string;
  icon?: string;
  onPress(): void;
  variant?: "primary" | "secondary" | "danger" | "ghost";
  disabled?: boolean;
  busy?: boolean;
  compact?: boolean;
  iconOnly?: boolean;
  accessibilityLabel?: string;
  style?: StyleProp<ViewStyle>;
}

export function Button({
  theme,
  label,
  icon,
  onPress,
  variant = "secondary",
  disabled,
  busy,
  compact,
  iconOnly,
  accessibilityLabel,
  style,
}: ButtonProps) {
  const c = theme.colors;
  const fg = variant === "primary" ? c.accentForeground : variant === "danger" ? c.statusDanger : c.foreground;
  const inactive = Boolean(disabled || busy);
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={accessibilityLabel ?? label}
      accessibilityState={{ disabled: inactive, busy: Boolean(busy) }}
      disabled={inactive}
      onPress={onPress}
      hitSlop={4}
      style={({ pressed }) => [
        {
          minHeight: compact ? 26 : 32,
          paddingHorizontal: iconOnly ? (compact ? 6 : 8) : compact ? 8 : 11,
          borderRadius: 5,
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "center",
          gap: 5,
          borderWidth: variant === "ghost" ? 0 : 1,
          borderColor:
            variant === "primary" ? c.accent : variant === "danger" ? c.statusDanger : c.border,
          backgroundColor:
            variant === "primary" ? c.accent : variant === "ghost" ? "transparent" : c.surface1,
          opacity: inactive ? 0.45 : pressed ? 0.75 : 1,
        },
        style,
      ]}
    >
      {busy ? (
        <ActivityIndicator size="small" color={fg} />
      ) : icon ? (
        <Icon name={icon} size={compact ? 13 : 14} color={fg} />
      ) : null}
      {iconOnly ? null : (
        <Text numberOfLines={1} style={{ color: fg, fontSize: compact ? 11 : 12, fontWeight: "600" }}>
          {label}
        </Text>
      )}
    </Pressable>
  );
}

export function Badge({
  theme,
  label,
  tone = "neutral",
  icon,
}: {
  theme: PluginTheme;
  label: string;
  tone?: Tone;
  icon?: string;
}) {
  const c = theme.colors;
  const accent = toneColor(theme, tone);
  return (
    <View
      style={{
        flexDirection: "row",
        alignItems: "center",
        gap: 4,
        borderWidth: 1,
        borderColor: tone === "neutral" ? c.border : accent,
        backgroundColor: c.surface1,
        borderRadius: 4,
        paddingHorizontal: 6,
        paddingVertical: 2,
      }}
    >
      {icon ? <Icon name={icon} size={11} color={accent} /> : null}
      <Text
        numberOfLines={1}
        style={{
          color: tone === "neutral" ? c.foregroundMuted : accent,
          fontSize: 10,
          fontWeight: "700",
          letterSpacing: 0.4,
          fontVariant: ["tabular-nums"],
        }}
      >
        {label}
      </Text>
    </View>
  );
}

export function Divider({ theme }: { theme: PluginTheme }) {
  return <View style={{ height: 1, backgroundColor: theme.colors.border }} />;
}

export function Banner({
  theme,
  tone = "neutral",
  icon,
  message,
  action,
}: {
  theme: PluginTheme;
  tone?: Tone;
  icon: string;
  message: string;
  action?: ReactNode;
}) {
  const c = theme.colors;
  const accent = toneColor(theme, tone);
  return (
    <View
      style={{
        flexDirection: "row",
        alignItems: "center",
        gap: 8,
        paddingHorizontal: 10,
        paddingVertical: 7,
        borderRadius: 5,
        borderWidth: 1,
        borderColor: c.border,
        borderLeftWidth: 3,
        borderLeftColor: accent,
        backgroundColor: c.surface1,
      }}
    >
      <Icon name={icon} size={14} color={accent} />
      <Text style={{ flex: 1, color: c.foreground, fontSize: 12 }}>{message}</Text>
      {action}
    </View>
  );
}

export interface ActionMenuItem {
  id: string;
  label: string;
  icon?: string;
  shortcut?: string;
  tone?: Tone;
  disabled?: boolean;
  hint?: string;
  group?: string;
  onPress(): void;
}

function FloatingMenuRow({
  theme,
  item,
  onSelect,
}: {
  theme: PluginTheme;
  item: ActionMenuItem;
  onSelect(): void;
}) {
  const c = theme.colors;
  const rowRef = useRef<unknown>(null);
  const [hovered, setHovered] = useState(false);

  useEffect(() => {
    return attachHoverListener(rowRef.current, setHovered);
  }, []);

  const active = hovered && !item.disabled;
  const fg = active
    ? c.accentForeground
    : item.tone === "danger"
      ? c.statusDanger
      : item.disabled
        ? c.foregroundMuted
        : c.foreground;
  const shortcutFg = active ? c.accentForeground : c.foregroundMuted;

  return (
    <View ref={rowRef as never}>
      <Pressable
        accessibilityRole="menuitem"
        accessibilityLabel={item.label}
        accessibilityState={{ disabled: Boolean(item.disabled) }}
        disabled={item.disabled}
        onPress={onSelect}
        style={({ pressed }) => ({
          minHeight: 26,
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 14,
          paddingHorizontal: 12,
          paddingVertical: 4,
          marginHorizontal: 4,
          borderRadius: 4,
          backgroundColor: active || (pressed && !item.disabled) ? c.accent : "transparent",
          opacity: item.disabled ? 0.45 : 1,
        })}
      >
        <Text
          numberOfLines={1}
          style={{
            flex: 1,
            color: fg,
            fontSize: 12,
            fontWeight: "400",
          }}
        >
          {item.label}
        </Text>
        {item.shortcut ? (
          <Text
            numberOfLines={1}
            style={{
              color: shortcutFg,
              fontSize: 11,
              fontVariant: ["tabular-nums"],
            }}
          >
            {item.shortcut}
          </Text>
        ) : null}
      </Pressable>
    </View>
  );
}

/**
 * VS Code-style anchored floating context menu rendered inside the Explorer panel (ZERO `<Modal>` dialog!).
 * Clamps automatically against panel width/height and highlights hovered rows with Paseo theme accent tokens.
 */
export function FloatingContextMenu({
  theme,
  open,
  anchor,
  containerWidth,
  containerHeight,
  items,
  onClose,
}: {
  theme: PluginTheme;
  open: boolean;
  anchor: { x: number; y: number } | null;
  containerWidth: number;
  containerHeight: number;
  items: readonly ActionMenuItem[];
  onClose(): void;
}) {
  const c = theme.colors;
  const menuCardRef = useRef<unknown>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const isWeb = isWebPlatform();

  useEffect(() => {
    if (!open || !isWeb) return;
    return attachFloatingMenuWebDismiss(menuCardRef.current, () => onCloseRef.current());
  }, [isWeb, open]);

  if (!open || !anchor || items.length === 0) return null;

  let separatorCount = 0;
  for (let i = 1; i < items.length; i += 1) {
    if (items[i].group !== items[i - 1].group) separatorCount += 1;
  }
  const menuWidth = 248;
  const estimatedHeight = items.length * 26 + separatorCount * 9 + 10;
  const pos = clampFloatingMenuPosition({
    anchorX: anchor.x,
    anchorY: anchor.y,
    menuWidth,
    menuHeight: estimatedHeight,
    containerWidth: Math.max(containerWidth, 260),
    containerHeight: Math.max(containerHeight, 260),
  });

  let lastGroup: string | undefined;

  const menuCard = (
    <View
      ref={menuCardRef as never}
      style={{
        position: "absolute",
        left: pos.left,
        top: pos.top,
        width: Math.min(menuWidth, Math.max(180, containerWidth - 12)),
        maxHeight: pos.maxHeight,
        zIndex: 100,
        backgroundColor: c.surface1,
        borderWidth: 1,
        borderColor: c.border,
        borderRadius: 6,
        paddingVertical: 4,
        shadowColor: c.foreground,
        shadowOpacity: 0.22,
        shadowRadius: 12,
        shadowOffset: { width: 0, height: 6 },
        elevation: 8,
      }}
    >
      <ScrollView style={{ maxHeight: pos.maxHeight - 8 }}>
        <View>
          {items.map((item, idx) => {
            const showSep = idx > 0 && item.group !== lastGroup;
            lastGroup = item.group;
            return (
              <View key={item.id}>
                {showSep ? (
                  <View
                    style={{
                      height: 1,
                      backgroundColor: c.border,
                      marginVertical: 4,
                      marginHorizontal: 6,
                    }}
                  />
                ) : null}
                <FloatingMenuRow
                  theme={theme}
                  item={item}
                  onSelect={() => {
                    onClose();
                    item.onPress();
                  }}
                />
              </View>
            );
          })}
        </View>
      </ScrollView>
    </View>
  );

  // On Web/Electron, render with `box-none` (NO blocking backdrop!) so right-clicking another file row
  // hits that row directly in 1 click without triggering Electron's native Copy/Paste/Select All menu!
  if (isWeb) {
    return (
      <View
        pointerEvents="box-none"
        style={{
          position: "absolute",
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          zIndex: 90,
        }}
      >
        {menuCard}
      </View>
    );
  }

  return (
    <View
      style={{
        position: "absolute",
        top: 0,
        left: 0,
        right: 0,
        bottom: 0,
        zIndex: 90,
      }}
    >
      {/* Touch-outside dismissal layer on mobile iOS/Android */}
      <Pressable
        accessibilityRole="button"
        accessibilityLabel="Close menu"
        onPress={onClose}
        style={{
          position: "absolute",
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
        }}
      />
      {menuCard}
    </View>
  );
}

export function ActionMenuModal({
  theme,
  open,
  title,
  subtitle,
  items,
  onClose,
}: {
  theme: PluginTheme;
  open: boolean;
  title: string;
  subtitle?: string;
  items: readonly ActionMenuItem[];
  onClose(): void;
}) {
  const c = theme.colors;
  const tx = useText(theme);
  let lastGroup: string | undefined;

  return (
    <Modal title={title} open={open} onOpenChange={(next) => !next && onClose()}>
      <Modal.Content>
        {subtitle ? (
          <Text numberOfLines={2} style={[tx.monoMuted, { marginBottom: 8 }]}>
            {subtitle}
          </Text>
        ) : null}
        <ScrollView style={{ maxHeight: 420 }}>
          <View style={{ gap: 2 }}>
            {items.map((item, idx) => {
              const showSep = idx > 0 && item.group !== lastGroup;
              lastGroup = item.group;
              const fg = item.tone === "danger" ? c.statusDanger : item.disabled ? c.foregroundMuted : c.foreground;
              return (
                <View key={item.id}>
                  {showSep ? (
                    <View style={{ height: 1, backgroundColor: c.border, marginVertical: 5 }} />
                  ) : null}
                  <Pressable
                    accessibilityRole="menuitem"
                    accessibilityLabel={item.label}
                    accessibilityState={{ disabled: Boolean(item.disabled) }}
                    disabled={item.disabled}
                    onPress={() => {
                      onClose();
                      item.onPress();
                    }}
                    style={({ pressed }) => ({
                      flexDirection: "row",
                      alignItems: "center",
                      gap: 10,
                      paddingHorizontal: 10,
                      paddingVertical: 8,
                      borderRadius: 5,
                      backgroundColor: pressed ? c.surface2 : "transparent",
                      opacity: item.disabled ? 0.45 : 1,
                    })}
                  >
                    {item.icon ? <Icon name={item.icon} size={15} color={fg} /> : null}
                    <View style={{ flex: 1 }}>
                      <Text numberOfLines={1} style={{ color: fg, fontSize: 13, fontWeight: "500" }}>
                        {item.label}
                      </Text>
                      {item.hint ? (
                        <Text numberOfLines={1} style={tx.muted}>
                          {item.hint}
                        </Text>
                      ) : null}
                    </View>
                  </Pressable>
                </View>
              );
            })}
          </View>
        </ScrollView>
      </Modal.Content>
    </Modal>
  );
}

export function InputDialog({
  theme,
  open,
  title,
  placeholder,
  initialValue = "",
  confirmLabel,
  cancelLabel,
  onConfirm,
  onClose,
}: {
  theme: PluginTheme;
  open: boolean;
  title: string;
  placeholder: string;
  initialValue?: string;
  confirmLabel: string;
  cancelLabel: string;
  onConfirm(value: string): void;
  onClose(): void;
}) {
  const c = theme.colors;
  const [value, setValue] = useState(initialValue);

  return (
    <Modal title={title} open={open} onOpenChange={(next) => !next && onClose()}>
      <Modal.Content>
        <View style={{ gap: 12 }}>
          <TextInput
            value={value}
            onChangeText={setValue}
            placeholder={placeholder}
            placeholderTextColor={c.foregroundMuted}
            autoFocus
            onSubmitEditing={() => {
              const trimmed = value.trim();
              if (trimmed) onConfirm(trimmed);
            }}
            style={{
              borderWidth: 1,
              borderColor: c.border,
              borderRadius: 5,
              paddingHorizontal: 10,
              paddingVertical: 8,
              color: c.foreground,
              backgroundColor: c.surface1,
              fontSize: 13,
            }}
          />
          <View style={{ flexDirection: "row", justifyContent: "flex-end", gap: 8 }}>
            <Button theme={theme} label={cancelLabel} variant="ghost" onPress={onClose} />
            <Button
              theme={theme}
              label={confirmLabel}
              variant="primary"
              disabled={!value.trim()}
              onPress={() => onConfirm(value.trim())}
            />
          </View>
        </View>
      </Modal.Content>
    </Modal>
  );
}

export function ConfirmDialog({
  theme,
  open,
  title,
  body,
  confirmLabel,
  cancelLabel,
  tone = "accent",
  busy,
  onConfirm,
  onClose,
}: {
  theme: PluginTheme;
  open: boolean;
  title: string;
  body: string;
  confirmLabel: string;
  cancelLabel: string;
  tone?: "accent" | "danger";
  busy?: boolean;
  onConfirm(): void;
  onClose(): void;
}) {
  const tx = useText(theme);
  return (
    <Modal title={title} open={open} onOpenChange={(next) => !next && onClose()}>
      <Modal.Content>
        <View style={{ gap: 14 }}>
          <Text style={tx.body}>{body}</Text>
          <View style={{ flexDirection: "row", justifyContent: "flex-end", gap: 8 }}>
            <Button theme={theme} label={cancelLabel} variant="ghost" onPress={onClose} disabled={busy} />
            <Button
              theme={theme}
              label={confirmLabel}
              variant={tone === "danger" ? "danger" : "primary"}
              busy={busy}
              onPress={onConfirm}
            />
          </View>
        </View>
      </Modal.Content>
    </Modal>
  );
}
