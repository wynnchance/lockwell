import "fake-indexeddb/auto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { deriveSecrets, generateSalt } from "../src/lib/crypto.ts";
import {
  clearActiveSession,
  deactivateActiveAccount,
  loadAccount,
  loadActiveAccount,
  saveAccount,
  setSessionTokenKey,
} from "../src/lib/idb.ts";
import { KDF_ITERATIONS } from "../src/lib/types.ts";
import type { AccountRecord } from "../src/lib/types.ts";

function record(email: string): AccountRecord {
  return {
    email,
    salt: "c2FsdA==",
    kdfIterations: 600_000,
    vault: { iv: "aXY=", ciphertext: "Y2lwaGVy" },
    revision: 1,
    updatedAt: "2026-12-28T00:00:00.000Z",
    sessionToken: "session-token",
    pendingSync: true,
    lastSyncedAt: null,
  };
}

describe("local account cache", () => {
  beforeEach(async () => {
    await deactivateActiveAccount();
  });

  it("clears the active account pointer when switching accounts without deleting the encrypted cache", async () => {
    await saveAccount(record("ada@example.com"));
    expect((await loadActiveAccount())?.email).toBe("ada@example.com");
    await deactivateActiveAccount();
    expect(await loadActiveAccount()).toBeNull();
    const cached = await loadAccount("ada@example.com");
    expect(cached?.pendingSync).toBe(true);
    expect(cached?.sessionToken).toBeNull();
    expect(cached?.vault.ciphertext).toBe("Y2lwaGVy");
  });
});

function rawStoredAccount(email: string): Promise<Record<string, unknown> | undefined> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("lockwell", 1);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const request = db.transaction("accounts", "readonly").objectStore("accounts").get(email);
      request.onsuccess = () => {
        db.close();
        resolve(request.result as Record<string, unknown> | undefined);
      };
      request.onerror = () => reject(request.error);
    };
  });
}

describe("session token at rest", () => {
  afterEach(() => {
    setSessionTokenKey(null);
  });

  async function vaultKey(password = "token-master-password") {
    return (await deriveSecrets(password, generateSalt(), KDF_ITERATIONS)).encryptionKey;
  }

  it("never writes the session token to storage in the clear", async () => {
    setSessionTokenKey(await vaultKey());
    await saveAccount(record("sealed@example.com"));
    const raw = await rawStoredAccount("sealed@example.com");
    expect(raw?.sessionToken).toBeNull();
    expect(JSON.stringify(raw)).not.toContain("session-token");
    expect(raw?.sessionTokenEnc).toBeTruthy();
    // Unlocked, the token comes back.
    expect((await loadAccount("sealed@example.com"))?.sessionToken).toBe("session-token");
  });

  it("gives no usable token while the vault is locked, and returns it on unlock", async () => {
    const key = await vaultKey();
    setSessionTokenKey(key);
    await saveAccount(record("locked@example.com"));

    setSessionTokenKey(null);
    const locked = await loadAccount("locked@example.com");
    expect(locked?.sessionToken).toBeNull();
    expect(locked?.sessionTokenEnc).toBeTruthy();

    // A locked record can be saved back without losing the encrypted token.
    await saveAccount({ ...locked!, pendingSync: false });
    setSessionTokenKey(key);
    expect((await loadAccount("locked@example.com"))?.sessionToken).toBe("session-token");
  });

  it("cannot be opened with a different key", async () => {
    setSessionTokenKey(await vaultKey());
    await saveAccount(record("other-key@example.com"));
    setSessionTokenKey(await vaultKey("a-different-master-password"));
    expect((await loadAccount("other-key@example.com"))?.sessionToken).toBeNull();
  });

  it("keeps the stored token when a save lands just after the vault locks", async () => {
    const key = await vaultKey();
    setSessionTokenKey(key);
    await saveAccount(record("late-save@example.com"));
    const inMemory = await loadAccount("late-save@example.com");

    setSessionTokenKey(null);
    await saveAccount({ ...inMemory!, revision: 2 });
    const raw = await rawStoredAccount("late-save@example.com");
    expect(raw?.sessionToken).toBeNull();
    expect(JSON.stringify(raw)).not.toContain("session-token");

    setSessionTokenKey(key);
    const reopened = await loadAccount("late-save@example.com");
    expect(reopened?.revision).toBe(2);
    expect(reopened?.sessionToken).toBe("session-token");
  });

  it("removes the encrypted token on sign-out", async () => {
    const key = await vaultKey();
    setSessionTokenKey(key);
    await saveAccount(record("signout@example.com"));
    setSessionTokenKey(null);
    await clearActiveSession();
    setSessionTokenKey(key);
    const cleared = await loadAccount("signout@example.com");
    expect(cleared?.sessionToken).toBeNull();
    expect((await rawStoredAccount("signout@example.com"))?.sessionTokenEnc).toBeNull();
  });
});
