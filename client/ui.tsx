import type { PluginTheme } from "@getpaseo/plugin";
import { Icon, Modal, ScrollView, TextInput } from "@getpaseo/plugin/client/ui";
import { useMemo, useState, type ReactNode } from "react";
import {
  ActivityIndicator,
  Pressable,
  Text,
  View,
  type StyleProp,
  type ViewStyle,
} from "react-native";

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
  icon: string;
  tone?: Tone;
  disabled?: boolean;
  hint?: string;
  group?: string;
  onPress(): void;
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
                    <Icon name={item.icon} size={15} color={fg} />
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
