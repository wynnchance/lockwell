import { describe, expect, it } from "vitest";
import { handleApi } from "../server/api.ts";
import { D1Store, type D1Like } from "../server/d1Store.ts";
import { SCHEMA_SQL } from "../server/store.ts";
import { deriveSecrets, encryptVault, generateSalt } from "../src/lib/crypto.ts";
import { createRecoveryKit } from "../src/lib/recovery.ts";
import { bytesToBase64 } from "../src/lib/encoding.ts";
import { emptyVault, KDF_ITERATIONS } from "../src/lib/types.ts";
import { createLogin } from "../src/lib/vault.ts";
import { DatabaseSync } from "node:sqlite";

class MemoryD1 implements D1Like {
  constructor(private readonly sqlite: DatabaseSync) {
    this.sqlite.exec("PRAGMA foreign_keys = ON;");
  }

  prepare(query: string) {
    const sqlite = this.sqlite;
    let bound: unknown[] = [];
    const statement = {
      bind(...values: unknown[]) {
        bound = values;
        return statement;
      },
      async first<T>() {
        return (sqlite.prepare(query).get(...bound) as T | undefined) ?? null;
      },
      async run() {
        const result = sqlite.prepare(query).run(...bound);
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

async function call(
  store: D1Store,
  path: string,
  options: RequestInit & { token?: string } = {},
) {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (options.token) {
    headers.set("Authorization", `Bearer ${options.token}`);
  }
  const response = await handleApi(
    new Request(`https://lockwell.test${path}`, { ...options, headers }),
    { store, pepper: "worker-test-pepper", clientIp: "127.0.0.1", registration: { mode: "open" } },
  );
  return { response, payload: await response.json() };
}

describe("Worker D1 API", () => {
  it("registers, syncs, bumps revision, and rejects stale writes without storing plaintext", async () => {
    const sqlite = new DatabaseSync(":memory:");
    sqlite.exec(SCHEMA_SQL);
    const store = new D1Store(new MemoryD1(sqlite));
    const email = "d1@example.com";
    const password = "correct-horse-battery";
    const salt = generateSalt();
    const secrets = await deriveSecrets(password, salt, KDF_ITERATIONS);
    const vault = emptyVault();
    vault.items.push(
      createLogin({
        title: "Bank",
        username: "secret-user",
        password: "plain-password-should-never-leak",
        url: "https://bank.example",
      }),
    );
    const blob = await encryptVault(secrets.encryptionKey, vault);

    const registered = await call(store, "/api/auth/register", {
      method: "POST",
      body: JSON.stringify({
        email,
        salt: bytesToBase64(salt),
        kdfIterations: KDF_ITERATIONS,
        authVerifier: secrets.authVerifier,
        vault: blob,
      }),
    });
    expect(registered.response.status).toBe(201);

    const login = await call(store, "/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, authVerifier: secrets.authVerifier }),
    });
    expect(login.response.status).toBe(200);

    const nextBlob = await encryptVault(secrets.encryptionKey, vault);
    const write = await call(store, "/api/vault", {
      method: "PUT",
      token: login.payload.token,
      body: JSON.stringify({ ...nextBlob, expectedRevision: 1 }),
    });
    expect(write.response.status).toBe(200);
    expect(write.payload.revision).toBe(2);

    const conflict = await call(store, "/api/vault", {
      method: "PUT",
      token: login.payload.token,
      body: JSON.stringify({ ...nextBlob, expectedRevision: 1 }),
    });
    expect(conflict.response.status).toBe(409);
    expect(conflict.payload.vault.revision).toBe(2);

    const dump = JSON.stringify({
      users: sqlite.prepare("SELECT * FROM users").all(),
      vaults: sqlite.prepare("SELECT * FROM vaults").all(),
    });
    expect(dump).not.toContain(password);
    expect(dump).not.toContain("plain-password-should-never-leak");
    expect(dump).not.toContain("secret-user");
    expect(dump).not.toContain("Bank");
    sqlite.close();
  });

  it("keeps recovery material encrypted in D1", async () => {
    const sqlite = new DatabaseSync(":memory:");
    sqlite.exec(SCHEMA_SQL);
    const store = new D1Store(new MemoryD1(sqlite));
    const email = "d1-recover@example.com";
    const password = "correct-horse-battery";
    const salt = generateSalt();
    const secrets = await deriveSecrets(password, salt, KDF_ITERATIONS);
    const vault = emptyVault();
    vault.items.push(
      createLogin({
        title: "Bank",
        username: "secret-user",
        password: "plain-password-should-never-leak",
        url: "https://bank.example",
      }),
    );
    const blob = await encryptVault(secrets.encryptionKey, vault);
    const registered = await call(store, "/api/auth/register", {
      method: "POST",
      body: JSON.stringify({
        email,
        salt: bytesToBase64(salt),
        kdfIterations: KDF_ITERATIONS,
        authVerifier: secrets.authVerifier,
        vault: blob,
      }),
    });
    const kit = await createRecoveryKit(email, vault);
    const saved = await call(store, "/api/account/recovery", {
      method: "POST",
      token: registered.payload.token,
      body: JSON.stringify({
        currentAuthVerifier: secrets.authVerifier,
        salt: bytesToBase64(kit.salt),
        kdfIterations: KDF_ITERATIONS,
        authVerifier: kit.secrets.authVerifier,
        vault: { iv: kit.kit.cipher.iv, ciphertext: kit.kit.cipher.ciphertext },
      }),
    });
    expect(saved.response.status).toBe(200);
    const dump = JSON.stringify(sqlite.prepare("SELECT * FROM users").all());
    expect(dump).not.toContain(kit.recoveryKey);
    expect(dump).not.toContain(kit.recoveryKey.replace(/-/g, ""));
    expect(dump).not.toContain("plain-password-should-never-leak");
    expect(dump).not.toContain(password);
    sqlite.close();
  });
});
