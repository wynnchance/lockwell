import "fake-indexeddb/auto";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  decryptVault,
  deriveEncryptionKeyBits,
  deriveMasterKeyBits,
  encryptVault,
  generateSalt,
  importEncryptionKey,
} from "../src/lib/crypto.ts";
import { bytesToBase64, randomBytes } from "../src/lib/encoding.ts";
import { deleteQuickUnlock, loadQuickUnlock, saveQuickUnlock } from "../src/lib/idb.ts";
import {
  QuickUnlockError,
  enableQuickUnlock,
  quickUnlock,
  quickUnlockAvailable,
  unwrapUnlockSecrets,
  wrapUnlockSecrets,
} from "../src/lib/quickUnlock.ts";
import { emptyVault, KDF_ITERATIONS } from "../src/lib/types.ts";
import { createLogin } from "../src/lib/vault.ts";

async function vaultKeyRaw(): Promise<Uint8Array> {
  const salt = generateSalt();
  const master = await deriveMasterKeyBits("quick-unlock-master-password", salt, KDF_ITERATIONS);
  return deriveEncryptionKeyBits(master, salt);
}

/**
 * A stand-in for a phone or laptop with a screen lock. Each passkey holds its own secret, and
 * returns the same PRF output for the same salt, as real devices do.
 */
function fakeDevice(options: { prf?: boolean; approve?: () => boolean; prfAtCreate?: boolean } = {}) {
  const passkeys = new Map<string, Uint8Array>();
  const prompts = { create: 0, get: 0 };
  const approve = options.approve ?? (() => true);

  async function prf(secret: Uint8Array, salt: BufferSource): Promise<ArrayBuffer> {
    const key = await crypto.subtle.importKey("raw", secret.slice(), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return crypto.subtle.sign("HMAC", key, salt);
  }
  function denied(): never {
    const error = new Error("The operation either timed out or was not allowed.");
    error.name = "NotAllowedError";
    throw error;
  }

  vi.stubGlobal("window", { isSecureContext: true, location: { hostname: "lockwell.example" } });
  vi.stubGlobal("PublicKeyCredential", {
    isUserVerifyingPlatformAuthenticatorAvailable: async () => true,
  });
  vi.stubGlobal("navigator", {
    credentials: {
      async create(request: { publicKey: { extensions?: { prf?: { eval?: { first: BufferSource } } } } }) {
        prompts.create += 1;
        if (!approve()) denied();
        const id = randomBytes(16);
        const secret = randomBytes(32);
        passkeys.set(bytesToBase64(id), secret);
        const salt = request.publicKey.extensions?.prf?.eval?.first;
        const results =
          options.prf === false
            ? {}
            : {
                prf: {
                  enabled: true,
                  ...(options.prfAtCreate && salt ? { results: { first: await prf(secret, salt) } } : {}),
                },
              };
        return { rawId: id.buffer, getClientExtensionResults: () => results };
      },
      async get(request: {
        publicKey: {
          allowCredentials: Array<{ id: ArrayBuffer }>;
          extensions: { prf: { eval: { first: BufferSource } } };
        };
      }) {
        prompts.get += 1;
        if (!approve()) denied();
        const id = bytesToBase64(new Uint8Array(request.publicKey.allowCredentials[0]!.id));
        const secret = passkeys.get(id);
        if (!secret) denied();
        const first = await prf(secret!, request.publicKey.extensions.prf.eval.first);
        return { getClientExtensionResults: () => ({ prf: { results: { first } } }) };
      },
    },
  });
  return { prompts, passkeys };
}

describe("quick unlock", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("wraps the vault key so only the passkey's secret opens it", async () => {
    const raw = await vaultKeyRaw();
    const salt = randomBytes(32);
    const secret = randomBytes(32);
    const wrapped = await wrapUnlockSecrets(secret, salt, raw, "login-verifier");
    expect(JSON.stringify(wrapped)).not.toContain(bytesToBase64(raw));
    expect(JSON.stringify(wrapped)).not.toContain("login-verifier");

    const opened = await unwrapUnlockSecrets(secret, salt, wrapped);
    expect(opened.authVerifier).toBe("login-verifier");

    const wrong = unwrapUnlockSecrets(randomBytes(32), salt, wrapped);
    await expect(wrong).rejects.toBeInstanceOf(QuickUnlockError);
    await expect(wrong).rejects.toMatchObject({ stale: true });
  });

  it("turns on, then unlocks the real vault with the device alone", async () => {
    const device = fakeDevice();
    const raw = await vaultKeyRaw();
    const vault = emptyVault();
    vault.items.push(createLogin({ title: "Bank", password: "vault-secret" }));
    const blob = await encryptVault(await importEncryptionKey(raw), vault);

    const record = await enableQuickUnlock({
      email: "Ada@Example.com",
      vaultKeyRaw: raw,
      authVerifier: "login-verifier",
    });
    expect(record.email).toBe("ada@example.com");
    // One prompt to create the passkey, one to use it.
    expect(device.prompts).toEqual({ create: 1, get: 1 });
    // What is stored on the device gives nothing away by itself.
    const stored = JSON.stringify(record);
    expect(stored).not.toContain(bytesToBase64(raw));
    expect(stored).not.toContain("login-verifier");
    expect(stored).not.toContain("vault-secret");

    const secrets = await quickUnlock(record);
    expect(secrets.authVerifier).toBe("login-verifier");
    const opened = await decryptVault(secrets.encryptionKey, blob);
    expect(opened.items[0]?.title).toBe("Bank");
  });

  it("needs only one prompt on devices that return the secret when the passkey is created", async () => {
    const device = fakeDevice({ prfAtCreate: true });
    const record = await enableQuickUnlock({
      email: "ada@example.com",
      vaultKeyRaw: await vaultKeyRaw(),
      authVerifier: "login-verifier",
    });
    expect(device.prompts).toEqual({ create: 1, get: 0 });
    expect((await quickUnlock(record)).authVerifier).toBe("login-verifier");
  });

  it("refuses to turn on where the device cannot provide a secret", async () => {
    fakeDevice({ prf: false });
    await expect(
      enableQuickUnlock({ email: "ada@example.com", vaultKeyRaw: await vaultKeyRaw(), authVerifier: "v" }),
    ).rejects.toThrow(/cannot do quick unlock/);
  });

  it("reports unavailable where there is no screen lock to use", async () => {
    vi.stubGlobal("window", { isSecureContext: true, location: { hostname: "lockwell.example" } });
    vi.stubGlobal("navigator", { credentials: {} });
    vi.stubGlobal("PublicKeyCredential", {
      isUserVerifyingPlatformAuthenticatorAvailable: async () => false,
    });
    expect(await quickUnlockAvailable()).toBe(false);
    vi.stubGlobal("window", { isSecureContext: false, location: { hostname: "lockwell.example" } });
    expect(await quickUnlockAvailable()).toBe(false);
  });

  it("keeps the record when the user cancels, so they can try again", async () => {
    let allow = true;
    fakeDevice({ approve: () => allow });
    const record = await enableQuickUnlock({
      email: "ada@example.com",
      vaultKeyRaw: await vaultKeyRaw(),
      authVerifier: "login-verifier",
    });
    allow = false;
    const cancelled = quickUnlock(record);
    await expect(cancelled).rejects.toThrow(/cancelled or timed out/);
    await expect(cancelled).rejects.toMatchObject({ stale: false });
    allow = true;
    expect((await quickUnlock(record)).authVerifier).toBe("login-verifier");
  });

  it("marks the record stale when it was made by a different passkey", async () => {
    fakeDevice();
    const record = await enableQuickUnlock({
      email: "ada@example.com",
      vaultKeyRaw: await vaultKeyRaw(),
      authVerifier: "login-verifier",
    });
    const other = await enableQuickUnlock({
      email: "ada@example.com",
      vaultKeyRaw: await vaultKeyRaw(),
      authVerifier: "other-verifier",
    });
    // The stored copy from one setup paired with the passkey from another.
    await expect(quickUnlock({ ...record, credentialId: other.credentialId })).rejects.toMatchObject({
      stale: true,
    });
  });

  it("stores and removes the record per account", async () => {
    fakeDevice();
    const record = await enableQuickUnlock({
      email: "ada@example.com",
      vaultKeyRaw: await vaultKeyRaw(),
      authVerifier: "login-verifier",
    });
    await saveQuickUnlock(record);
    expect((await loadQuickUnlock("ADA@example.com"))?.credentialId).toBe(record.credentialId);
    expect(await loadQuickUnlock("someone-else@example.com")).toBeNull();
    await deleteQuickUnlock("ada@example.com");
    expect(await loadQuickUnlock("ada@example.com")).toBeNull();
  });
});
