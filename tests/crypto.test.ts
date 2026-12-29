import { describe, expect, it } from "vitest";
import {
  decryptVault,
  deriveAuthKeyBits,
  deriveEncryptionKey,
  deriveMasterKeyBits,
  deriveSecrets,
  encryptVault,
  generateSalt,
  hashAuthVerifier,
} from "../src/lib/crypto.ts";
import { bytesToBase64 } from "../src/lib/encoding.ts";
import { emptyVault, KDF_ITERATIONS } from "../src/lib/types.ts";
import { createLogin } from "../src/lib/vault.ts";

describe("zero-knowledge cryptography", () => {
  it("derives a 256-bit master key with PBKDF2-SHA256 at 600,000 iterations", async () => {
    const salt = generateSalt();
    const master = await deriveMasterKeyBits("correct horse battery staple", salt, KDF_ITERATIONS);
    expect(KDF_ITERATIONS).toBeGreaterThanOrEqual(600_000);
    expect(master.byteLength).toBe(32);

    const again = await deriveMasterKeyBits("correct horse battery staple", salt, KDF_ITERATIONS);
    expect(bytesToBase64(again)).toBe(bytesToBase64(master));

    const otherSalt = generateSalt();
    const different = await deriveMasterKeyBits(
      "correct horse battery staple",
      otherSalt,
      KDF_ITERATIONS,
    );
    expect(bytesToBase64(different)).not.toBe(bytesToBase64(master));
  });

  it("uses HKDF to derive distinct encryption and auth keys", async () => {
    const salt = generateSalt();
    const master = await deriveMasterKeyBits("master-password-1", salt);
    const encryptionKey = await deriveEncryptionKey(master, salt);
    const authKey = await deriveAuthKeyBits(master, salt);
    const verifier = await hashAuthVerifier(authKey);

    expect(encryptionKey.algorithm).toMatchObject({ name: "AES-GCM", length: 256 });
    expect(authKey.byteLength).toBe(32);
    expect(verifier).not.toContain("master-password-1");
    expect(bytesToBase64(authKey)).not.toBe(verifier);
  });

  it("round-trips a vault through AES-256-GCM with a fresh 96-bit IV", async () => {
    const salt = generateSalt();
    const secrets = await deriveSecrets("vault-password-ok", salt);
    const vault = emptyVault();
    vault.items.push(
      createLogin({
        title: "Mail",
        url: "https://mail.example",
        username: "ada",
        password: "s3cret-value",
      }),
    );

    const first = await encryptVault(secrets.encryptionKey, vault);
    const second = await encryptVault(secrets.encryptionKey, vault);
    expect(first.iv).not.toBe(second.iv);
    expect(atob(first.iv).length).toBe(12);
    expect(first.ciphertext).not.toContain("s3cret-value");
    expect(first.ciphertext).not.toContain("mail.example");

    const decrypted = await decryptVault(secrets.encryptionKey, first);
    expect(decrypted.items[0]).toMatchObject({
      title: "Mail",
      username: "ada",
      password: "s3cret-value",
    });
  });

  it("rejects decryption with the wrong master password", async () => {
    const salt = generateSalt();
    const right = await deriveSecrets("right-password", salt);
    const wrong = await deriveSecrets("wrong-password", salt);
    const blob = await encryptVault(right.encryptionKey, emptyVault());
    await expect(decryptVault(wrong.encryptionKey, blob)).rejects.toThrow(/Unable to decrypt/);
  });
});
