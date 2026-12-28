import "fake-indexeddb/auto";
import { beforeEach, describe, expect, it } from "vitest";
import {
  deactivateActiveAccount,
  loadAccount,
  loadActiveAccount,
  saveAccount,
} from "../src/lib/idb.ts";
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
