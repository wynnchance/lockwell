import { describe, expect, it } from "vitest";
import { deriveSecrets, encryptVault, generateSalt } from "../src/lib/crypto.ts";
import { bytesToBase64 } from "../src/lib/encoding.ts";
import { emptyVault, KDF_ITERATIONS } from "../src/lib/types.ts";
import { createLogin } from "../src/lib/vault.ts";
import { jsonFetch, withServer } from "./helpers.ts";

async function registerUser(baseUrl: string, email: string, password: string) {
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
  const { response, payload } = await jsonFetch(baseUrl, "/api/auth/register", {
    method: "POST",
    body: JSON.stringify({
      email,
      salt: bytesToBase64(salt),
      kdfIterations: KDF_ITERATIONS,
      authVerifier: secrets.authVerifier,
      vault: blob,
    }),
  });
  return { response, payload, secrets, salt, blob, vault };
}

describe("Lockwell API", () => {
  it("registers and logs in with an auth verifier, never the master password", async () => {
    await withServer(async (baseUrl) => {
      const email = "ada@example.com";
      const password = "correct-horse-battery";
      const registered = await registerUser(baseUrl, email, password);
      expect(registered.response.status).toBe(201);
      expect(JSON.stringify(registered.payload)).not.toContain(password);
      expect(JSON.stringify(registered.payload)).not.toContain("plain-password-should-never-leak");
      expect(registered.payload.vault.ciphertext).toBe(registered.blob.ciphertext);

      const prelogin = await jsonFetch(baseUrl, "/api/auth/prelogin", {
        method: "POST",
        body: JSON.stringify({ email }),
      });
      expect(prelogin.payload.salt).toBe(bytesToBase64(registered.salt));

      const login = await jsonFetch(baseUrl, "/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          email,
          authVerifier: registered.secrets.authVerifier,
        }),
      });
      expect(login.response.status).toBe(200);
      expect(login.payload.token).toBeTruthy();
      expect(JSON.stringify(login.payload)).not.toContain("plain-password-should-never-leak");
    });
  });

  it("rejects login with the wrong auth verifier", async () => {
    await withServer(async (baseUrl) => {
      const registered = await registerUser(baseUrl, "grace@example.com", "right-password-1");
      const wrong = await deriveSecrets("wrong-password-1", registered.salt, KDF_ITERATIONS);
      const login = await jsonFetch(baseUrl, "/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          email: "grace@example.com",
          authVerifier: wrong.authVerifier,
        }),
      });
      expect(login.response.status).toBe(401);
    });
  });

  it("requires a session token to read or write the vault", async () => {
    await withServer(async (baseUrl) => {
      const unauth = await jsonFetch(baseUrl, "/api/vault");
      expect(unauth.response.status).toBe(401);

      const registered = await registerUser(baseUrl, "alan@example.com", "session-password");
      const vault = await jsonFetch(baseUrl, "/api/vault", { token: registered.payload.token });
      expect(vault.response.status).toBe(200);
      expect(vault.payload.revision).toBe(1);
      expect(JSON.stringify(vault.payload)).not.toContain("secret-user");
    });
  });

  it("increments revision on write and returns 409 on a stale revision", async () => {
    await withServer(async (baseUrl) => {
      const registered = await registerUser(baseUrl, "linus@example.com", "sync-password-1");
      const token = registered.payload.token as string;
      const nextBlob = await encryptVault(registered.secrets.encryptionKey, registered.vault);

      const firstWrite = await jsonFetch(baseUrl, "/api/vault", {
        method: "PUT",
        token,
        body: JSON.stringify({
          iv: nextBlob.iv,
          ciphertext: nextBlob.ciphertext,
          expectedRevision: 1,
        }),
      });
      expect(firstWrite.response.status).toBe(200);
      expect(firstWrite.payload.revision).toBe(2);

      const staleWrite = await jsonFetch(baseUrl, "/api/vault", {
        method: "PUT",
        token,
        body: JSON.stringify({
          iv: nextBlob.iv,
          ciphertext: nextBlob.ciphertext,
          expectedRevision: 1,
        }),
      });
      expect(staleWrite.response.status).toBe(409);
      expect(staleWrite.payload.vault.revision).toBe(2);
    });
  });
});
