import {
  DEFAULT_SETTINGS,
  emptyVault,
  isLoginItem,
  type LoginItem,
  type SecureNote,
  type VaultData,
  type VaultItem,
} from "./types";

export function nowIso(): string {
  return new Date().toISOString();
}

export function createId(): string {
  return crypto.randomUUID();
}

export function normalizeVault(input: VaultData | null | undefined): VaultData {
  const base = emptyVault();
  if (!input) {
    return base;
  }
  return {
    version: input.version || base.version,
    items: Array.isArray(input.items) ? input.items : [],
    settings: {
      ...DEFAULT_SETTINGS,
      ...(input.settings ?? {}),
    },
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
  const next = { ...item, updatedAt: nowIso() };
  const index = vault.items.findIndex((entry) => entry.id === item.id);
  const items = [...vault.items];
  if (index === -1) {
    items.unshift(next);
  } else {
    items[index] = next;
  }
  return { ...vault, items };
}

export function deleteItem(vault: VaultData, id: string): VaultData {
  return { ...vault, items: vault.items.filter((item) => item.id !== id) };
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

export type VaultFilter = "all" | "favorites" | "login" | "note" | string;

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
