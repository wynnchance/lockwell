import { describe, expect, it } from "vitest";
import { emptyVault } from "../src/lib/types.ts";
import {
  VaultFormatError,
  assertVaultData,
  deleteItem,
  prepareVaultSave,
  purgeExpired,
  restoreSnapshot,
  restoreTrashItem,
  upsertItem,
} from "../src/lib/vault.ts";
import { createLogin } from "../src/lib/vault.ts";

describe("vault validation and local history features", () => {
  it("rejects malformed vault payloads before they can replace a working copy", () => {
    expect(() => assertVaultData({ items: "nope" })).toThrow(VaultFormatError);
    expect(() => assertVaultData({ items: [{ title: "missing id" }] })).toThrow(VaultFormatError);
    expect(assertVaultData({ items: [] }).items).toEqual([]);
  });

  it("keeps previous passwords when a login password changes", () => {
    const vault = emptyVault();
    const login = createLogin({ title: "Mail", password: "first-password" });
    const created = upsertItem(vault, login);
    const updated = upsertItem(created, { ...created.items[0]!, password: "second-password" });
    const item = updated.items[0];
    expect(item?.type).toBe("login");
    if (item?.type === "login") {
      expect(item.password).toBe("second-password");
      expect(item.passwordHistory[0]?.password).toBe("first-password");
    }
  });

  it("moves deleted items to the recycle bin and restores them", () => {
    const vault = upsertItem(emptyVault(), createLogin({ title: "Bank", password: "secret" }));
    const id = vault.items[0]!.id;
    const deleted = deleteItem(vault, id, "2026-12-01T00:00:00.000Z");
    expect(deleted.items).toHaveLength(0);
    expect(deleted.trash).toHaveLength(1);
    const restored = restoreTrashItem(deleted, id);
    expect(restored.items[0]?.title).toBe("Bank");
    expect(restored.trash).toHaveLength(0);
  });

  it("records encrypted-vault snapshots and restores a previous version", () => {
    const first = upsertItem(emptyVault(), createLogin({ title: "One", password: "a" }));
    const saved = prepareVaultSave(emptyVault(), first, new Date("2026-12-20T00:00:00.000Z"));
    expect(saved.history).toHaveLength(1);
    const second = upsertItem(saved, createLogin({ title: "Two", password: "b" }));
    const savedAgain = prepareVaultSave(saved, second, new Date("2026-12-21T00:00:00.000Z"));
    const restored = restoreSnapshot(savedAgain, savedAgain.history[0]!.id);
    expect(restored.items.map((item) => item.title)).toEqual(["One"]);
  });

  it("drops history and trash older than 30 days", () => {
    const vault = emptyVault();
    vault.history = [
      {
        id: "old",
        savedAt: "2026-10-01T00:00:00.000Z",
        label: "Vault change",
        items: [],
        trash: [],
      },
    ];
    vault.trash = [
      {
        deletedAt: "2026-10-01T00:00:00.000Z",
        item: createLogin({ title: "Old", password: "x" }),
      },
    ];
    const purged = purgeExpired(vault, Date.parse("2026-12-28T00:00:00.000Z"));
    expect(purged.history).toHaveLength(0);
    expect(purged.trash).toHaveLength(0);
  });
});
