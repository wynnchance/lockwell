import "fake-indexeddb/auto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { decryptVault, deriveSecrets, encryptVault, generateSalt } from "../src/lib/crypto.ts";
import { loadAccount, loadActiveAccount, loadQuarantine, saveAccount, saveQuarantine } from "../src/lib/idb.ts";
import { decideLoginVault } from "../src/lib/loginReconcile.ts";
import { buildQuarantineRecord } from "../src/lib/quarantine.ts";
import { recoveryReminder, vaultChangeFingerprint } from "../src/lib/recoveryReminder.ts";
import {
  captureEpoch,
  resumeVaultWrites,
  suspendVaultWrites,
} from "../src/lib/sessionGuard.ts";
import {
  drainExclusive,
  encryptAndCache,
  loadLatestVault,
  runExclusive,
} from "../src/lib/syncEngine.ts";
import {
  HISTORY_COALESCE_MS,
  MAX_PASSWORD_HISTORY,
  PASSWORD_HISTORY_LIMIT_TEXT,
  VAULT_HISTORY_LIMIT_TEXT,
  emptyVault,
  KDF_ITERATIONS,
  type AccountRecord,
  type VaultSnapshot,
} from "../src/lib/types.ts";
import {
  coalesceHistory,
  createLogin,
  prepareVaultSave,
  upsertItem,
} from "../src/lib/vault.ts";
import { deactivateActiveAccount } from "../src/lib/idb.ts";

function account(email: string, blob: { iv: string; ciphertext: string }): AccountRecord {
  return {
    email,
    salt: "c2FsdA==",
    kdfIterations: KDF_ITERATIONS,
    vault: blob,
    revision: 1,
    updatedAt: new Date().toISOString(),
    sessionToken: "token",
    pendingSync: true,
    lastSyncedAt: null,
  };
}

describe("second review fixes", () => {
  afterEach(() => {
    resumeVaultWrites();
    vi.unstubAllGlobals();
  });

  it("reloads the latest local vault before applying a second tab's edit", async () => {
    const salt = generateSalt();
    const secrets = await deriveSecrets("tab-master-password", salt, KDF_ITERATIONS);
    const start = emptyVault();
    const blob = await encryptVault(secrets.encryptionKey, start);
    const record = account("tabs@example.com", blob);
    record.pendingSync = false;
    await saveAccount(record);

    async function addItem(title: string) {
      await runExclusive(async () => {
        const memoryAccount = (await loadAccount(record.email)) ?? record;
        const memory = await decryptVault(secrets.encryptionKey, memoryAccount.vault);
        const latest = await loadLatestVault(record, secrets.encryptionKey, memory);
        const next = upsertItem(latest.vault, createLogin({ title, password: title }));
        await encryptAndCache(latest.account, secrets.encryptionKey, next);
      });
    }

    await Promise.all([addItem("Tab A"), addItem("Tab B")]);
    const stored = await loadAccount(record.email);
    const opened = await decryptVault(secrets.encryptionKey, stored!.vault);
    expect(opened.items.map((item) => item.title).sort()).toEqual(["Tab A", "Tab B"]);
  });

  it("quarantines undecryptable pending data instead of choosing the cloud copy", async () => {
    const local = account("keep@example.com", { iv: "aXY=", ciphertext: "local-pending" });
    expect(
      decideLoginVault(local, { revision: 1, iv: "bXY=", ciphertext: "remote" }, { localDecryptable: false })
        .action,
    ).toBe("quarantine");
    const kept = buildQuarantineRecord({
      email: local.email,
      vault: local.vault,
      revision: local.revision,
      updatedAt: local.updatedAt,
    });
    await saveQuarantine(kept);
    await saveAccount({ ...local, vault: { iv: "bXY=", ciphertext: "remote" }, pendingSync: false });
    const stored = await loadQuarantine(local.email);
    expect(stored?.vault.ciphertext).toBe("local-pending");
    expect(JSON.stringify(stored)).not.toContain("plain-password");
  });

  it("reminds the owner to regenerate a stale recovery kit and brings the reminder back after more changes", () => {
    const vault = emptyVault();
    const login = createLogin({ title: "Mail", password: "one", updatedAt: "2026-12-01T00:00:00.000Z" });
    vault.items = [login];
    vault.settings.recoveryKitCreatedAt = "2026-12-01T00:00:00.000Z";
    vault.settings.recoveryKitFingerprint = vaultChangeFingerprint(vault.items);
    expect(recoveryReminder(vault, Date.parse("2026-12-02T00:00:00.000Z")).show).toBe(false);

    vault.items = [{ ...login, password: "two", updatedAt: "2026-12-03T00:00:00.000Z" }];
    const changed = recoveryReminder(vault, Date.parse("2026-12-03T00:00:00.000Z"));
    expect(changed.show).toBe(true);
    expect(changed.reason).toBe("changes");

    vault.settings.recoveryReminderDismissedFingerprint = vaultChangeFingerprint(vault.items);
    vault.settings.recoveryReminderDismissedAt = "2026-12-03T00:00:00.000Z";
    expect(recoveryReminder(vault, Date.parse("2026-12-03T01:00:00.000Z")).show).toBe(false);

    vault.items = [{ ...login, password: "three", updatedAt: "2026-12-04T00:00:00.000Z" }];
    expect(recoveryReminder(vault, Date.parse("2026-12-04T00:00:00.000Z")).show).toBe(true);

    const periodic = emptyVault();
    periodic.settings.recoveryKitCreatedAt = "2026-12-01T00:00:00.000Z";
    periodic.settings.recoveryKitFingerprint = vaultChangeFingerprint(periodic.items);
    expect(recoveryReminder(periodic, Date.parse("2026-12-10T00:00:00.000Z")).reason).toBe("periodic");
  });

  it("keeps vault history for 30 days, combines close snapshots, and states the real limits", () => {
    const now = Date.parse("2026-12-28T12:00:00.000Z");
    const snapshots: VaultSnapshot[] = [];
    for (let index = 0; index < 50; index += 1) {
      snapshots.push({
        id: `snap-${index}`,
        savedAt: new Date(now - index * 12 * 60 * 60 * 1000).toISOString(),
        label: "Vault change",
        items: [],
        trash: [],
      });
    }
    snapshots.push({
      id: "too-old",
      savedAt: "2026-11-01T00:00:00.000Z",
      label: "Vault change",
      items: [],
      trash: [],
    });
    const coalesced = coalesceHistory(snapshots, now);
    expect(coalesced.history.some((entry) => entry.id === "too-old")).toBe(false);
    expect(coalesced.history.length).toBeGreaterThan(40);
    expect(coalesced.compacted).toBe(false);

    const first = upsertItem(emptyVault(), createLogin({ title: "One", password: "a" }));
    const saved = prepareVaultSave(emptyVault(), first, new Date("2026-12-28T12:00:00.000Z"));
    const second = upsertItem(saved, createLogin({ title: "Two", password: "b" }));
    const soon = prepareVaultSave(saved, second, new Date(Date.parse(saved.history[0]!.savedAt) + 60_000));
    expect(soon.history).toHaveLength(1);
    expect(HISTORY_COALESCE_MS).toBe(15 * 60 * 1000);

    let vault = emptyVault();
    let login = createLogin({ title: "Mail", password: "p0" });
    vault = upsertItem(vault, login);
    for (let index = 1; index <= 25; index += 1) {
      login = { ...vault.items[0]!, password: `p${index}` } as typeof login;
      vault = upsertItem(vault, login);
    }
    const item = vault.items[0];
    expect(item?.type).toBe("login");
    if (item?.type === "login") {
      expect(item.passwordHistory).toHaveLength(MAX_PASSWORD_HISTORY);
    }
    expect(VAULT_HISTORY_LIMIT_TEXT).toContain("30 days");
    expect(VAULT_HISTORY_LIMIT_TEXT).toContain("15 minutes");
    expect(PASSWORD_HISTORY_LIMIT_TEXT).toContain("20 previous passwords");
  });

  it("does not reactivate a signed-out account when a late save finishes", async () => {
    const salt = generateSalt();
    const secrets = await deriveSecrets("signout-master-password", salt, KDF_ITERATIONS);
    const blob = await encryptVault(secrets.encryptionKey, emptyVault());
    const record = account("late@example.com", blob);
    await saveAccount(record);
    expect((await loadActiveAccount())?.email).toBe("late@example.com");

    const epoch = captureEpoch();
    suspendVaultWrites();
    await drainExclusive();
    await deactivateActiveAccount();
    expect(await loadActiveAccount()).toBeNull();

    await expect(
      encryptAndCache(record, secrets.encryptionKey, upsertItem(emptyVault(), createLogin({ title: "Late" }))),
    ).rejects.toThrow(/cancelled/i);
    expect(epoch).not.toBe(captureEpoch());
    expect(await loadActiveAccount()).toBeNull();
    const stored = await loadAccount("late@example.com");
    expect(stored?.vault.ciphertext).toBe(blob.ciphertext);
    expect(stored?.sessionToken).toBeNull();
  });
});
