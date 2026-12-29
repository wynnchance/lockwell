import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { D1Store, type D1Like } from "../server/d1Store.ts";
import { SqliteStore } from "../server/sqliteStore.ts";
import { SCHEMA_SQL, type CredentialChange, type LockwellStore } from "../server/store.ts";

// A stand-in for Cloudflare D1 backed by SQLite, including transactional batches.
class MemoryD1 implements D1Like {
  constructor(readonly sqlite: DatabaseSync) {}

  prepare(query: string) {
    const sqlite = this.sqlite;
    let bound: unknown[] = [];
    const statement = {
      bind(...values: unknown[]) {
        bound = values;
        return statement;
      },
      async first<T>() {
        return (sqlite.prepare(query).get(...(bound as never[])) as T | undefined) ?? null;
      },
      async run() {
        const result = sqlite.prepare(query).run(...(bound as never[]));
        return { meta: { changes: Number(result.changes) } };
      },
    };
    return statement;
  }

  async batch(statements: Array<{ run(): Promise<{ meta?: { changes?: number } }> }>) {
    this.sqlite.exec("BEGIN");
    try {
      const results = [];
      for (const statement of statements) {
        results.push(await statement.run());
      }
      this.sqlite.exec("COMMIT");
      return results;
    } catch (error) {
      this.sqlite.exec("ROLLBACK");
      throw error;
    }
  }
}

function stores(): Array<{ name: string; store: LockwellStore; sqlite: DatabaseSync }> {
  const node = new SqliteStore(":memory:");
  const d1Sqlite = new DatabaseSync(":memory:");
  d1Sqlite.exec(SCHEMA_SQL);
  return [
    { name: "SQLite (Node)", store: node, sqlite: node.sqlite },
    { name: "D1 (Cloudflare)", store: new D1Store(new MemoryD1(d1Sqlite)), sqlite: d1Sqlite },
  ];
}

async function seed(store: LockwellStore) {
  await store.insertUser({
    id: "u1",
    email: "ada@example.com",
    salt: "old-salt",
    kdf_iterations: 600_000,
    auth_hash: "old-hash",
    created_at: "2026-12-28T00:00:00.000Z",
    recovery_salt: null,
    recovery_iterations: null,
    recovery_auth_hash: null,
    recovery_iv: null,
    recovery_ciphertext: null,
    recovery_updated_at: null,
  });
  await store.insertVault({
    user_id: "u1",
    ciphertext: "old-cipher",
    iv: "old-iv",
    revision: 4,
    updated_at: "2026-12-28T00:00:00.000Z",
  });
  await store.insertSession({
    token_hash: "old-session",
    user_id: "u1",
    created_at: "2026-12-28T00:00:00.000Z",
    expires_at: "2099-01-01T00:00:00.000Z",
  });
}

const change: CredentialChange = {
  userId: "u1",
  ciphertext: "new-cipher",
  iv: "new-iv",
  expectedRevision: 4,
  nextRevision: 5,
  updatedAt: "2026-12-29T00:00:00.000Z",
  salt: "new-salt",
  iterations: 600_000,
  authHash: "new-hash",
};

describe.each(stores())("changing the master password on $name", ({ store, sqlite }) => {
  it("replaces vault, login, and sessions together", async () => {
    await seed(store);
    expect(await store.replaceVaultAndAuth(change)).toBe(true);
    expect((await store.getVault("u1"))?.ciphertext).toBe("new-cipher");
    expect((await store.getVault("u1"))?.revision).toBe(5);
    const user = await store.getUserById("u1");
    expect(user?.auth_hash).toBe("new-hash");
    expect(user?.salt).toBe("new-salt");
    expect(await store.getSession("old-session")).toBeNull();
  });

  it("changes nothing when the vault revision is stale", async () => {
    // Revision is now 5, and the change still expects 4. A second stale attempt that happens to
    // target revision 5 as its "next" must not touch the login either.
    expect(await store.replaceVaultAndAuth({ ...change, authHash: "stale-hash", iv: "stale-iv" })).toBe(false);
    expect((await store.getVault("u1"))?.ciphertext).toBe("new-cipher");
    expect((await store.getUserById("u1"))?.auth_hash).toBe("new-hash");
  });

  it("leaves the vault untouched if the login update fails", async () => {
    await store.insertSession({
      token_hash: "live-session",
      user_id: "u1",
      created_at: "2026-12-29T00:00:00.000Z",
      expires_at: "2099-01-01T00:00:00.000Z",
    });
    sqlite.exec(
      "CREATE TRIGGER fail_login_update BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT, 'simulated failure'); END;",
    );
    await expect(
      store.replaceVaultAndAuth({
        ...change,
        ciphertext: "half-written",
        iv: "half-iv",
        expectedRevision: 5,
        nextRevision: 6,
        authHash: "never-stored",
      }),
    ).rejects.toThrow();
    sqlite.exec("DROP TRIGGER fail_login_update;");
    // Still the vault and login from before, and the session survives.
    expect((await store.getVault("u1"))?.ciphertext).toBe("new-cipher");
    expect((await store.getVault("u1"))?.revision).toBe(5);
    expect((await store.getUserById("u1"))?.auth_hash).toBe("new-hash");
    expect(await store.getSession("live-session")).not.toBeNull();
  });
});
