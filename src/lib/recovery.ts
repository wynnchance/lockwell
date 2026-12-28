import {
  decryptVault,
  deriveSecrets,
  encryptVault,
  generateSalt,
} from "./crypto";
import { base64ToBytes, bytesToBase64, randomBytes } from "./encoding";
import {
  KDF_ITERATIONS,
  RECOVERY_KIT_FORMAT,
  VAULT_FORMAT_VERSION,
  type DerivedSecrets,
  type EncryptedBlob,
  type RecoveryKit,
  type VaultData,
} from "./types";

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function generateRecoveryKey(): string {
  const bytes = randomBytes(32);
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += CROCKFORD[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += CROCKFORD[(value << (5 - bits)) & 31];
  }
  return output.match(/.{1,4}/g)?.join("-") ?? output;
}

export function normalizeRecoveryKey(value: string): string {
  return value.toUpperCase().replace(/[^0-9A-HJKMNP-TV-Z]/g, "");
}

export async function deriveRecoverySecrets(
  recoveryKey: string,
  salt: Uint8Array,
  iterations: number = KDF_ITERATIONS,
): Promise<DerivedSecrets> {
  const normalized = normalizeRecoveryKey(recoveryKey);
  if (normalized.length < 32) {
    throw new Error("Enter the full recovery key");
  }
  return deriveSecrets(normalized, salt, iterations);
}

export async function createRecoveryKit(
  email: string,
  vault: VaultData,
  recoveryKey = generateRecoveryKey(),
): Promise<{ kit: RecoveryKit; secrets: DerivedSecrets; salt: Uint8Array }> {
  const salt = generateSalt();
  const secrets = await deriveRecoverySecrets(recoveryKey, salt, KDF_ITERATIONS);
  const blob = await encryptVault(secrets.encryptionKey, vault);
  return {
    salt,
    secrets,
    kit: {
      format: RECOVERY_KIT_FORMAT,
      version: VAULT_FORMAT_VERSION,
      email,
      createdAt: new Date().toISOString(),
      kdf: {
        name: "PBKDF2-SHA256",
        iterations: KDF_ITERATIONS,
        salt: bytesToBase64(salt),
      },
      cipher: {
        name: "AES-256-GCM",
        iv: blob.iv,
        ciphertext: blob.ciphertext,
      },
      recoveryKey,
    },
  };
}

export function assertRecoveryKit(value: unknown): RecoveryKit {
  if (!value || typeof value !== "object") {
    throw new Error("This file is not a Lockwell recovery kit");
  }
  const kit = value as RecoveryKit;
  if (kit.format !== RECOVERY_KIT_FORMAT) {
    throw new Error("This file is not a Lockwell recovery kit");
  }
  if (!kit.recoveryKey || !kit.kdf?.salt || !kit.cipher?.iv || !kit.cipher?.ciphertext) {
    throw new Error("Recovery kit is incomplete");
  }
  if (kit.kdf.iterations < KDF_ITERATIONS) {
    throw new Error("Recovery kit KDF parameters are too weak");
  }
  return kit;
}

export async function openRecoveryKit(kit: RecoveryKit, recoveryKey = kit.recoveryKey): Promise<VaultData> {
  const secrets = await deriveRecoverySecrets(
    recoveryKey,
    base64ToBytes(kit.kdf.salt),
    kit.kdf.iterations,
  );
  return decryptVault(secrets.encryptionKey, {
    iv: kit.cipher.iv,
    ciphertext: kit.cipher.ciphertext,
  });
}

export async function openRecoveryBlob(
  recoveryKey: string,
  salt: string,
  iterations: number,
  blob: EncryptedBlob,
): Promise<{ vault: VaultData; secrets: DerivedSecrets }> {
  const secrets = await deriveRecoverySecrets(recoveryKey, base64ToBytes(salt), iterations);
  const vault = await decryptVault(secrets.encryptionKey, blob);
  return { vault, secrets };
}

export function recoveryKitPrintHtml(kit: RecoveryKit): string {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>Lockwell recovery kit</title>
    <style>
      body { font-family: Georgia, serif; max-width: 720px; margin: 40px auto; color: #1c1915; }
      code { font-size: 1.2rem; letter-spacing: 0.08em; }
      .warn { border: 1px solid #b42318; padding: 12px; }
    </style>
  </head>
  <body>
    <h1>Lockwell recovery kit</h1>
    <p>Account: ${kit.email}</p>
    <p>Created: ${kit.createdAt}</p>
    <p>Recovery key:</p>
    <p><code>${kit.recoveryKey}</code></p>
    <div class="warn">
      Anyone with this key and the encrypted recovery file can open the vault.
      Lockwell cannot recover this key. Store this page somewhere offline and private.
      The master password is not printed here.
    </div>
  </body>
</html>`;
}
