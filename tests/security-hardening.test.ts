import { afterEach, describe, expect, it, vi } from "vitest";
import { deriveSecrets, encryptVault, generateSalt } from "../src/lib/crypto.ts";
import { bytesToBase64 } from "../src/lib/encoding.ts";
import { emptyVault, KDF_ITERATIONS } from "../src/lib/types.ts";
import { registrationPolicy, type RegistrationPolicy } from "../server/api.ts";
import { createServer } from "../server/index.ts";
import { isValidEmail } from "../server/auth.ts";
import { jsonFetch, withServer } from "./helpers.ts";

async function register(baseUrl: string, email: string, password: string) {
  const salt = generateSalt();
  const secrets = await deriveSecrets(password, salt, KDF_ITERATIONS);
  const blob = await encryptVault(secrets.encryptionKey, emptyVault());
  const { payload } = await jsonFetch(baseUrl, "/api/auth/register", {
    method: "POST",
    body: JSON.stringify({
      email,
      salt: bytesToBase64(salt),
      kdfIterations: KDF_ITERATIONS,
      authVerifier: secrets.authVerifier,
      vault: blob,
    }),
  });
  return { token: payload.token as string, secrets, blob };
}

describe("security hardening", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("does not let a session token alone set a recovery key and take over the account", async () => {
    await withServer(async (baseUrl) => {
      const email = "owner@example.com";
      const owner = await register(baseUrl, email, "owner-master-password");
      const attackerRecovery = "YXR0YWNrZXItcmVjb3Zlcnk=";
      const envelope = {
        salt: "YXR0YWNrZXJzYWx0eHh4eA==",
        kdfIterations: KDF_ITERATIONS,
        authVerifier: attackerRecovery,
        vault: owner.blob,
      };

      const withoutPassword = await jsonFetch(baseUrl, "/api/account/recovery", {
        method: "POST",
        token: owner.token,
        body: JSON.stringify(envelope),
      });
      expect(withoutPassword.response.status).toBe(400);

      const wrongPassword = await jsonFetch(baseUrl, "/api/account/recovery", {
        method: "POST",
        token: owner.token,
        body: JSON.stringify({ ...envelope, currentAuthVerifier: "d3JvbmctdmVyaWZpZXI=" }),
      });
      expect(wrongPassword.response.status).toBe(401);

      const takeover = await jsonFetch(baseUrl, "/api/auth/recover", {
        method: "POST",
        body: JSON.stringify({
          email,
          recoveryVerifier: attackerRecovery,
          newSalt: "bmV3c2FsdG5ld3NhbHR4eA==",
          newKdfIterations: KDF_ITERATIONS,
          newAuthVerifier: "YXR0YWNrZXItdmVyaWZpZXI=",
          vault: owner.blob,
        }),
      });
      expect(takeover.response.status).toBe(401);

      const ownerLogin = await jsonFetch(baseUrl, "/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, authVerifier: owner.secrets.authVerifier }),
      });
      expect(ownerLogin.response.status).toBe(200);
    });
  });

  it("rejects oversized emails before they reach the database", async () => {
    expect(isValidEmail(`${"a".repeat(300)}@example.com`)).toBe(false);
    expect(isValidEmail("ada@example.com")).toBe(true);
    const { app, db } = createServer({ dbPath: ":memory:", pepper: "test-pepper" });
    await new Promise<void>((resolve) => app.listen(0, "127.0.0.1", () => resolve()));
    const { port } = app.address() as { port: number };
    try {
      const response = await fetch(`http://127.0.0.1:${port}/api/auth/prelogin`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: `${"a".repeat(100_000)}@example.com` }),
      });
      expect(response.status).toBe(400);
      const row = db.sqlite.prepare("SELECT count(*) AS rows FROM rate_limits").get() as {
        rows: number;
      };
      expect(row.rows).toBe(0);
    } finally {
      await new Promise<void>((resolve) => app.close(() => resolve()));
      db.close();
    }
  });

  it("refuses request bodies over the size limit", async () => {
    await withServer(async (baseUrl) => {
      const response = await fetch(`${baseUrl}/api/auth/prelogin`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "ada@example.com", pad: "p".repeat(5 * 1024 * 1024) }),
      }).catch(() => null);
      // Either a clean 413 or a dropped connection is acceptable. Accepting the body is not.
      expect(response === null || response.status === 413).toBe(true);
    });
  });

  it("clears expired rate-limit windows and expired sessions", async () => {
    const { db } = createServer({ dbPath: ":memory:", pepper: "test-pepper" });
    try {
      db.sqlite
        .prepare("INSERT INTO rate_limits (key, count, reset_at) VALUES (?, 5, ?)")
        .run("stale", Date.now() - 1000);
      expect(await db.hitRateLimit("fresh", 5, 60_000)).toBe(true);
      const keys = db.sqlite.prepare("SELECT key FROM rate_limits").all() as Array<{ key: string }>;
      expect(keys.map((row) => row.key)).toEqual(["fresh"]);

      db.sqlite
        .prepare(
          "INSERT INTO users (id, email, salt, kdf_iterations, auth_hash, created_at) VALUES ('u', 'u@example.com', 's', 600000, 'h', 'now')",
        )
        .run();
      await db.insertSession({
        token_hash: "old",
        user_id: "u",
        created_at: "2020-01-01T00:00:00.000Z",
        expires_at: "2020-02-01T00:00:00.000Z",
      });
      await db.deleteExpiredSessions(new Date().toISOString());
      expect(await db.getSession("old")).toBeNull();
    } finally {
      db.close();
    }
  });

  it("refuses to start in production without a pepper", () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("LOCKWELL_PEPPER", "");
    expect(() => createServer({ dbPath: ":memory:" })).toThrow(/LOCKWELL_PEPPER/);
    const configured = createServer({ dbPath: ":memory:", pepper: "a-real-secret" });
    configured.db.close();
  });
});

describe("registration policy", () => {
  const invite = "invite-code-for-two-coworkers";

  async function tryRegister(baseUrl: string, email: string, inviteCode?: string) {
    const salt = generateSalt();
    const secrets = await deriveSecrets("some-master-password", salt, KDF_ITERATIONS);
    const blob = await encryptVault(secrets.encryptionKey, emptyVault());
    const response = await fetch(`${baseUrl}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email,
        salt: bytesToBase64(salt),
        kdfIterations: KDF_ITERATIONS,
        authVerifier: secrets.authVerifier,
        vault: blob,
        inviteCode,
      }),
    });
    return response.status;
  }

  async function withPolicy<T>(
    registration: RegistrationPolicy | undefined,
    run: (baseUrl: string) => Promise<T>,
  ): Promise<T> {
    const { app, db } = createServer({ dbPath: ":memory:", pepper: "test-pepper", registration });
    await new Promise<void>((resolve) => app.listen(0, "127.0.0.1", () => resolve()));
    const { port } = app.address() as { port: number };
    try {
      return await run(`http://127.0.0.1:${port}`);
    } finally {
      await new Promise<void>((resolve) => app.close(() => resolve()));
      db.close();
    }
  }

  it("requires the invite code when one is configured", async () => {
    await withPolicy({ mode: "invite", code: invite }, async (baseUrl) => {
      expect(await tryRegister(baseUrl, "a@example.com")).toBe(403);
      expect(await tryRegister(baseUrl, "a@example.com", "wrong-invite-code-entirely")).toBe(403);
      expect(await tryRegister(baseUrl, "a@example.com", invite)).toBe(201);
    });
  });

  it("refuses all sign-ups when closed", async () => {
    await withPolicy({ mode: "closed", reason: "Registration is closed on this server." }, async (baseUrl) => {
      expect(await tryRegister(baseUrl, "a@example.com", invite)).toBe(403);
    });
  });

  it("is closed by default in production and open in local development", () => {
    expect(registrationPolicy({}, "closed").mode).toBe("closed");
    expect(registrationPolicy({}, "open").mode).toBe("open");
    expect(registrationPolicy({ openRegistration: "1" }, "closed").mode).toBe("open");
    expect(registrationPolicy({ inviteCode: invite }, "closed")).toEqual({ mode: "invite", code: invite });
    expect(registrationPolicy({ inviteCode: "short" }, "open").mode).toBe("closed");
  });

  it("closes a production Node server that has no invite code", async () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("LOCKWELL_INVITE_CODE", "");
    vi.stubEnv("LOCKWELL_OPEN_REGISTRATION", "");
    await withPolicy(undefined, async (baseUrl) => {
      expect(await tryRegister(baseUrl, "a@example.com")).toBe(403);
    });
    vi.stubEnv("LOCKWELL_INVITE_CODE", invite);
    await withPolicy(undefined, async (baseUrl) => {
      expect(await tryRegister(baseUrl, "a@example.com", invite)).toBe(201);
    });
  });
});
