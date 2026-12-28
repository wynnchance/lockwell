import { describe, expect, it } from "vitest";
import { decideLoginVault } from "../src/lib/loginReconcile.ts";
import type { AccountRecord } from "../src/lib/types.ts";

function account(partial: Partial<AccountRecord>): AccountRecord {
  return {
    email: "ada@example.com",
    salt: "c2FsdA==",
    kdfIterations: 600_000,
    vault: { iv: "aXY=", ciphertext: "local-cipher" },
    revision: 3,
    updatedAt: "2026-12-28T00:00:00.000Z",
    sessionToken: null,
    pendingSync: false,
    lastSyncedAt: null,
    ...partial,
  };
}

describe("login vault reconciliation", () => {
  it("uses the cloud vault when this device has no unsynced edits", () => {
    expect(
      decideLoginVault(account({ pendingSync: false }), {
        revision: 4,
        iv: "bXY=",
        ciphertext: "remote-cipher",
      }).action,
    ).toBe("use-remote");
  });

  it("keeps unsynced local edits when the cloud revision has not moved", () => {
    expect(
      decideLoginVault(account({ pendingSync: true, revision: 3 }), {
        revision: 3,
        iv: "bXY=",
        ciphertext: "remote-cipher",
      }).action,
    ).toBe("keep-local-and-push");
  });

  it("asks before replacing unsynced local edits when the cloud copy also changed", () => {
    expect(
      decideLoginVault(account({ pendingSync: true, revision: 3 }), {
        revision: 5,
        iv: "bXY=",
        ciphertext: "remote-cipher",
      }).action,
    ).toBe("conflict");
  });
});
