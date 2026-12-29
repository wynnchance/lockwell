import "fake-indexeddb/auto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { decryptVault, deriveSecrets, encryptVault, generateSalt } from "../src/lib/crypto.ts";
import { loadAccount, saveAccount, setSessionTokenKey } from "../src/lib/idb.ts";
import {
  encryptAndCache,
  pullVault,
  runExclusive,
  syncAccountUnlocked,
} from "../src/lib/syncEngine.ts";
import { emptyVault, KDF_ITERATIONS, type AccountRecord, type VaultData } from "../src/lib/types.ts";
import { createLogin, upsertItem } from "../src/lib/vault.ts";

function vaultWith(title: string, password: string): VaultData {
  return upsertItem(emptyVault(), createLogin({ title, password }));
}

describe("sync races and remote validation", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    setSessionTokenKey(null);
  });

  it("serializes overlapping saves so a slower earlier write cannot replace a newer vault", async () => {
    const salt = generateSalt();
    const secrets = await deriveSecrets("race-master-password", salt, KDF_ITERATIONS);
    const first = vaultWith("First", "one");
    const second = vaultWith("Second", "two");
    const blob = await encryptVault(secrets.encryptionKey, emptyVault());
    // An unlocked vault: the session token is stored encrypted with this key.
    setSessionTokenKey(secrets.encryptionKey);
    const account: AccountRecord = {
      email: "race@example.com",
      salt: "c2FsdA==",
      kdfIterations: KDF_ITERATIONS,
      vault: blob,
      revision: 1,
      updatedAt: new Date().toISOString(),
      sessionToken: "token",
      pendingSync: false,
      lastSyncedAt: null,
    };
    await saveAccount(account);

    let revision = 1;
    const puts: Array<{ expectedRevision: number; ciphertext: string }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          expectedRevision: number;
          ciphertext: string;
          iv: string;
        };
        puts.push({ expectedRevision: body.expectedRevision, ciphertext: body.ciphertext });
        await new Promise((resolve) => setTimeout(resolve, 30));
        if (body.expectedRevision !== revision) {
          return new Response(JSON.stringify({ error: "conflict", vault: { revision } }), {
            status: 409,
            headers: { "Content-Type": "application/json" },
          });
        }
        revision += 1;
        return new Response(
          JSON.stringify({
            iv: body.iv,
            ciphertext: body.ciphertext,
            revision,
            updatedAt: new Date().toISOString(),
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }),
    );

    async function save(vault: VaultData) {
      await runExclusive(async () => {
        const latest = (await loadAccount(account.email)) ?? account;
        const cached = await encryptAndCache(latest, secrets.encryptionKey, vault);
        await syncAccountUnlocked(cached, secrets.encryptionKey);
      });
    }

    await Promise.all([save(first), save(second)]);
    const stored = await loadAccount(account.email);
    expect(stored?.pendingSync).toBe(false);
    expect(stored?.revision).toBe(3);
    const opened = await decryptVault(secrets.encryptionKey, stored!.vault);
    expect(["First", "Second"]).toContain(opened.items[0]?.title);
    expect(puts.map((entry) => entry.expectedRevision)).toEqual([1, 2]);
  });

  it("does not replace the last working vault when the cloud copy cannot be decrypted", async () => {
    const salt = generateSalt();
    const secrets = await deriveSecrets("validate-master-password", salt, KDF_ITERATIONS);
    const vault = vaultWith("Safe", "keep-me");
    const blob = await encryptVault(secrets.encryptionKey, vault);
    const account: AccountRecord = {
      email: "validate@example.com",
      salt: "c2FsdA==",
      kdfIterations: KDF_ITERATIONS,
      vault: blob,
      revision: 1,
      updatedAt: new Date().toISOString(),
      sessionToken: "token",
      pendingSync: false,
      lastSyncedAt: null,
    };
    await saveAccount(account);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        return new Response(
          JSON.stringify({
            iv: blob.iv,
            ciphertext: "bm90LXZhbGlkLWNpcGhlcnRleHQ=",
            revision: 2,
            updatedAt: new Date().toISOString(),
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }),
    );

    await expect(pullVault(account, secrets.encryptionKey)).rejects.toThrow();
    const stored = await loadAccount(account.email);
    expect(stored?.vault.ciphertext).toBe(blob.ciphertext);
    expect(stored?.revision).toBe(1);
    const opened = await decryptVault(secrets.encryptionKey, stored!.vault);
    expect(opened.items[0]?.title).toBe("Safe");
  });

  it("treats an expired session as an auth error instead of an offline cache fallback", async () => {
    const salt = generateSalt();
    const secrets = await deriveSecrets("auth-master-password", salt, KDF_ITERATIONS);
    const blob = await encryptVault(secrets.encryptionKey, emptyVault());
    const account: AccountRecord = {
      email: "auth@example.com",
      salt: "c2FsdA==",
      kdfIterations: KDF_ITERATIONS,
      vault: blob,
      revision: 1,
      updatedAt: new Date().toISOString(),
      sessionToken: "expired",
      pendingSync: false,
      lastSyncedAt: null,
    };
    await saveAccount(account);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        return new Response(JSON.stringify({ error: "Session expired" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }),
    );
    await expect(pullVault(account, secrets.encryptionKey)).rejects.toMatchObject({ status: 401 });
  });
});
