import {
  DEFAULT_SETTINGS,
  HISTORY_BYTE_BUDGET,
  HISTORY_COALESCE_MS,
  HISTORY_RETENTION_MS,
  MAX_PASSWORD_HISTORY,
  TRASH_RETENTION_MS,
  VAULT_FORMAT_VERSION,
  emptyVault,
  isLoginItem,
  type LoginItem,
  type PasswordHistoryEntry,
  type SecureNote,
  type TrashEntry,
  type VaultData,
  type VaultItem,
  type VaultSettings,
  type VaultSnapshot,
} from "./types";

export class VaultFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "VaultFormatError";
  }
}

export function nowIso(): string {
  return new Date().toISOString();
}

export function createId(): string {
  return crypto.randomUUID();
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function asString(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function asBoolean(value: unknown, fallback = false): boolean {
  return typeof value === "boolean" ? value : fallback;
}

function asStringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string") : [];
}

function normalizePasswordHistory(value: unknown): PasswordHistoryEntry[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value
    .filter(isRecord)
    .map((entry) => ({
      password: asString(entry.password),
      changedAt: asString(entry.changedAt, nowIso()),
    }))
    .filter((entry) => entry.password.length > 0)
    .slice(0, MAX_PASSWORD_HISTORY);
}

function normalizeItem(value: unknown): VaultItem | null {
  if (!isRecord(value) || typeof value.id !== "string" || !value.id) {
    return null;
  }
  const timestamp = nowIso();
  if (value.type === "note") {
    return {
      id: value.id,
      type: "note",
      title: asString(value.title, "Untitled"),
      content: asString(value.content),
      category: asString(value.category, "Personal"),
      tags: asStringArray(value.tags),
      favorite: asBoolean(value.favorite),
      createdAt: asString(value.createdAt, timestamp),
      updatedAt: asString(value.updatedAt, timestamp),
    };
  }
  if (value.type === "login" || value.type === undefined) {
    return {
      id: value.id,
      type: "login",
      title: asString(value.title, "Untitled"),
      url: asString(value.url),
      username: asString(value.username),
      password: asString(value.password),
      totpSecret: asString(value.totpSecret),
      category: asString(value.category, "Personal"),
      tags: asStringArray(value.tags),
      favorite: asBoolean(value.favorite),
      notes: asString(value.notes),
      passwordHistory: normalizePasswordHistory(value.passwordHistory),
      createdAt: asString(value.createdAt, timestamp),
      updatedAt: asString(value.updatedAt, timestamp),
    };
  }
  return null;
}

function normalizeTrash(value: unknown): TrashEntry[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.flatMap((entry) => {
    if (!isRecord(entry)) {
      return [];
    }
    const item = normalizeItem(entry.item);
    if (!item) {
      return [];
    }
    return [{ item, deletedAt: asString(entry.deletedAt, nowIso()) }];
  });
}

function normalizeHistory(value: unknown): VaultSnapshot[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.flatMap((entry) => {
    if (!isRecord(entry) || typeof entry.id !== "string") {
      return [];
    }
    const items = Array.isArray(entry.items)
      ? entry.items.map(normalizeItem).filter((item): item is VaultItem => item !== null)
      : [];
    return [
      {
        id: entry.id,
        savedAt: asString(entry.savedAt, nowIso()),
        label: asString(entry.label, "Vault change"),
        items,
        trash: normalizeTrash(entry.trash),
      },
    ];
  });
}

function normalizeSettings(value: unknown): VaultSettings {
  const input = isRecord(value) ? value : {};
  const theme = input.theme;
  return {
    autoLockMinutes:
      typeof input.autoLockMinutes === "number" && Number.isFinite(input.autoLockMinutes)
        ? input.autoLockMinutes
        : DEFAULT_SETTINGS.autoLockMinutes,
    clipboardClearSeconds:
      typeof input.clipboardClearSeconds === "number" && Number.isFinite(input.clipboardClearSeconds)
        ? input.clipboardClearSeconds
        : DEFAULT_SETTINGS.clipboardClearSeconds,
    theme: theme === "light" || theme === "dark" || theme === "system" ? theme : DEFAULT_SETTINGS.theme,
    lockOnHide: typeof input.lockOnHide === "boolean" ? input.lockOnHide : DEFAULT_SETTINGS.lockOnHide,
    recoveryKitCreatedAt:
      typeof input.recoveryKitCreatedAt === "string" ? input.recoveryKitCreatedAt : null,
    recoveryKitFingerprint: asString(input.recoveryKitFingerprint),
    recoveryReminderDismissedFingerprint: asString(input.recoveryReminderDismissedFingerprint),
    recoveryReminderDismissedAt:
      typeof input.recoveryReminderDismissedAt === "string" ? input.recoveryReminderDismissedAt : null,
  };
}

export function normalizeVault(input: unknown): VaultData {
  const base = emptyVault();
  if (!isRecord(input)) {
    return base;
  }
  const items = Array.isArray(input.items)
    ? input.items.map(normalizeItem).filter((item): item is VaultItem => item !== null)
    : [];
  return purgeExpired({
    version: typeof input.version === "number" ? input.version : VAULT_FORMAT_VERSION,
    items,
    trash: normalizeTrash(input.trash),
    history: normalizeHistory(input.history),
    historyCompacted: input.historyCompacted === true,
    settings: normalizeSettings(input.settings),
  });
}

export function assertVaultData(input: unknown): VaultData {
  if (!isRecord(input) || !Array.isArray(input.items)) {
    throw new VaultFormatError("Vault payload is invalid");
  }
  for (const item of input.items) {
    if (!isRecord(item) || typeof item.id !== "string" || !item.id) {
      throw new VaultFormatError("Vault item is invalid");
    }
    if (item.type !== "login" && item.type !== "note" && item.type !== undefined) {
      throw new VaultFormatError("Vault item type is invalid");
    }
  }
  if (input.trash !== undefined && !Array.isArray(input.trash)) {
    throw new VaultFormatError("Vault recycle bin is invalid");
  }
  if (input.history !== undefined && !Array.isArray(input.history)) {
    throw new VaultFormatError("Vault history is invalid");
  }
  if (input.settings !== undefined && !isRecord(input.settings)) {
    throw new VaultFormatError("Vault settings are invalid");
  }
  return normalizeVault(input);
}

function historyBytes(history: VaultSnapshot[]): number {
  return JSON.stringify(history).length;
}

function keepNewestPerBucket(
  history: VaultSnapshot[],
  bucketMs: number,
): VaultSnapshot[] {
  const kept: VaultSnapshot[] = [];
  for (const snapshot of history) {
    const previous = kept[kept.length - 1];
    if (
      previous &&
      Math.abs(Date.parse(previous.savedAt) - Date.parse(snapshot.savedAt)) < bucketMs
    ) {
      continue;
    }
    kept.push(snapshot);
  }
  return kept;
}

export function coalesceHistory(
  history: VaultSnapshot[],
  now = Date.now(),
): { history: VaultSnapshot[]; compacted: boolean } {
  const fresh = history
    .filter((entry) => now - Date.parse(entry.savedAt) <= HISTORY_RETENTION_MS)
    .sort((a, b) => Date.parse(b.savedAt) - Date.parse(a.savedAt));
  let next = keepNewestPerBucket(fresh, HISTORY_COALESCE_MS);
  let compacted = false;
  if (historyBytes(next) > HISTORY_BYTE_BUDGET) {
    next = keepNewestPerBucket(next, 60 * 60 * 1000);
    compacted = true;
  }
  if (historyBytes(next) > HISTORY_BYTE_BUDGET) {
    next = keepNewestPerBucket(next, 24 * 60 * 60 * 1000);
    compacted = true;
  }
  while (next.length > 1 && historyBytes(next) > HISTORY_BYTE_BUDGET) {
    next = next.slice(0, -1);
    compacted = true;
  }
  return { history: next, compacted };
}

export function purgeExpired(vault: VaultData, now = Date.now()): VaultData {
  const coalesced = coalesceHistory(vault.history, now);
  return {
    ...vault,
    version: VAULT_FORMAT_VERSION,
    trash: vault.trash.filter((entry) => now - Date.parse(entry.deletedAt) <= TRASH_RETENTION_MS),
    history: coalesced.history,
    historyCompacted: coalesced.compacted,
  };
}

export function createLogin(partial: Partial<LoginItem> = {}): LoginItem {
  const timestamp = nowIso();
  return {
    id: partial.id ?? createId(),
    type: "login",
    title: partial.title ?? "",
    url: partial.url ?? "",
    username: partial.username ?? "",
    password: partial.password ?? "",
    totpSecret: partial.totpSecret ?? "",
    category: partial.category ?? "Personal",
    tags: partial.tags ?? [],
    favorite: partial.favorite ?? false,
    notes: partial.notes ?? "",
    passwordHistory: partial.passwordHistory ?? [],
    createdAt: partial.createdAt ?? timestamp,
    updatedAt: partial.updatedAt ?? timestamp,
  };
}

export function createNote(partial: Partial<SecureNote> = {}): SecureNote {
  const timestamp = nowIso();
  return {
    id: partial.id ?? createId(),
    type: "note",
    title: partial.title ?? "",
    content: partial.content ?? "",
    category: partial.category ?? "Personal",
    tags: partial.tags ?? [],
    favorite: partial.favorite ?? false,
    createdAt: partial.createdAt ?? timestamp,
    updatedAt: partial.updatedAt ?? timestamp,
  };
}

export function upsertItem(vault: VaultData, item: VaultItem): VaultData {
  const timestamp = nowIso();
  const index = vault.items.findIndex((entry) => entry.id === item.id);
  const previous = index === -1 ? null : vault.items[index];
  let nextItem: VaultItem = { ...item, updatedAt: timestamp };
  if (isLoginItem(nextItem)) {
    const previousHistory = isLoginItem(previous ?? nextItem)
      ? (previous && isLoginItem(previous) ? previous.passwordHistory : nextItem.passwordHistory)
      : [];
    const passwordChanged =
      previous && isLoginItem(previous) && previous.password !== nextItem.password && previous.password;
    nextItem = {
      ...nextItem,
      passwordHistory: passwordChanged
        ? [{ password: previous.password, changedAt: timestamp }, ...previousHistory].slice(
            0,
            MAX_PASSWORD_HISTORY,
          )
        : previousHistory,
    };
  }
  const items = [...vault.items];
  if (index === -1) {
    items.unshift(nextItem);
  } else {
    items[index] = nextItem;
  }
  return { ...vault, items };
}

export function deleteItem(vault: VaultData, id: string, deletedAt = nowIso()): VaultData {
  const item = vault.items.find((entry) => entry.id === id);
  if (!item) {
    return vault;
  }
  return {
    ...vault,
    items: vault.items.filter((entry) => entry.id !== id),
    trash: [{ item, deletedAt }, ...vault.trash.filter((entry) => entry.item.id !== id)],
  };
}

export function restoreTrashItem(vault: VaultData, id: string): VaultData {
  const entry = vault.trash.find((item) => item.item.id === id);
  if (!entry) {
    return vault;
  }
  return {
    ...vault,
    items: [entry.item, ...vault.items.filter((item) => item.id !== id)],
    trash: vault.trash.filter((item) => item.item.id !== id),
  };
}

export function purgeTrashItem(vault: VaultData, id: string): VaultData {
  return { ...vault, trash: vault.trash.filter((entry) => entry.item.id !== id) };
}

export function restoreSnapshot(vault: VaultData, snapshotId: string): VaultData {
  const snapshot = vault.history.find((entry) => entry.id === snapshotId);
  if (!snapshot) {
    return vault;
  }
  return {
    ...vault,
    items: snapshot.items,
    trash: snapshot.trash,
  };
}

export function prepareVaultSave(previous: VaultData, next: VaultData, now = new Date()): VaultData {
  const purged = purgeExpired(next, now.getTime());
  const changed =
    JSON.stringify(previous.items) !== JSON.stringify(purged.items) ||
    JSON.stringify(previous.trash) !== JSON.stringify(purged.trash);
  if (!changed) {
    return {
      ...purged,
      history: purgeExpired({ ...previous, items: [], trash: [] }, now.getTime()).history,
      historyCompacted: previous.historyCompacted,
    };
  }
  const newest = previous.history[0];
  const closeToNewest =
    newest && now.getTime() - Date.parse(newest.savedAt) < HISTORY_COALESCE_MS;
  if (closeToNewest) {
    return purgeExpired(
      {
        ...purged,
        history: previous.history,
        historyCompacted: previous.historyCompacted,
      },
      now.getTime(),
    );
  }
  const snapshot: VaultSnapshot = {
    id: createId(),
    savedAt: now.toISOString(),
    label: "Vault change",
    items: previous.items,
    trash: previous.trash,
  };
  return purgeExpired(
    {
      ...purged,
      history: [snapshot, ...previous.history.filter((entry) => entry.id !== snapshot.id)],
      historyCompacted: previous.historyCompacted,
    },
    now.getTime(),
  );
}

export function toggleFavorite(vault: VaultData, id: string): VaultData {
  return {
    ...vault,
    items: vault.items.map((item) =>
      item.id === id
        ? { ...item, favorite: !item.favorite, updatedAt: nowIso() }
        : item,
    ),
  };
}

export type VaultFilter = "all" | "favorites" | "login" | "note" | "trash" | string;

export function filterItems(
  items: VaultItem[],
  query: string,
  filter: VaultFilter,
): VaultItem[] {
  const needle = query.trim().toLowerCase();
  return items
    .filter((item) => {
      if (filter === "favorites" && !item.favorite) return false;
      if (filter === "login" && item.type !== "login") return false;
      if (filter === "note" && item.type !== "note") return false;
      if (
        filter !== "all" &&
        filter !== "favorites" &&
        filter !== "login" &&
        filter !== "note" &&
        filter !== "trash" &&
        item.category !== filter
      ) {
        return false;
      }
      if (!needle) return true;
      const haystack = [
        item.title,
        item.category,
        item.tags.join(" "),
        isLoginItem(item) ? item.username : "",
        isLoginItem(item) ? item.url : "",
        isLoginItem(item) ? item.notes : item.content,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(needle);
    })
    .sort((a, b) => {
      if (a.favorite !== b.favorite) {
        return a.favorite ? -1 : 1;
      }
      return a.title.localeCompare(b.title);
    });
}

export function collectCategories(items: VaultItem[]): string[] {
  return [...new Set(items.map((item) => item.category).filter(Boolean))].sort();
}

export function safeHttpUrl(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const url = new URL(candidate);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return null;
    }
    return url.toString();
  } catch {
    return null;
  }
}

export function parseTags(value: string): string[] {
  return value
    .split(",")
    .map((tag) => tag.trim())
    .filter(Boolean);
}
