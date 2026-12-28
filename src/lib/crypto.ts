import {
  asBufferSource,
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  randomBytes,
  utf8Decode,
  utf8Encode,
  wipeBytes,
} from "./encoding";
import {
  BACKUP_FORMAT,
  KDF_ITERATIONS,
  VAULT_FORMAT_VERSION,
  type DerivedSecrets,
  type EncryptedBackup,
  type EncryptedBlob,
  type VaultData,
} from "./types";
import { assertVaultData } from "./vault";

const AES_IV_BYTES = 12;
const SALT_BYTES = 16;
const AUTH_INFO = utf8Encode("lockwell/auth/v1");
const ENCRYPTION_INFO = utf8Encode("lockwell/encryption/v1");

export class CryptoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CryptoError";
  }
}

export function generateSalt(): Uint8Array {
  return randomBytes(SALT_BYTES);
}

export function generateIv(): Uint8Array {
  return randomBytes(AES_IV_BYTES);
}

async function importPasswordKey(password: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", asBufferSource(utf8Encode(password)), "PBKDF2", false, [
    "deriveBits",
  ]);
}

export async function deriveMasterKeyBits(
  password: string,
  salt: Uint8Array,
  iterations: number = KDF_ITERATIONS,
): Promise<Uint8Array> {
  if (!password) {
    throw new CryptoError("Master password is required");
  }
  if (iterations < KDF_ITERATIONS) {
    throw new CryptoError(`PBKDF2 iterations must be at least ${KDF_ITERATIONS}`);
  }
  const passwordKey = await importPasswordKey(password);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: asBufferSource(salt),
      iterations,
    },
    passwordKey,
    256,
  );
  return new Uint8Array(bits);
}

async function importHkdfKey(masterKeyBits: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", asBufferSource(masterKeyBits), "HKDF", false, [
    "deriveBits",
    "deriveKey",
  ]);
}

export async function deriveEncryptionKeyBits(
  masterKeyBits: Uint8Array,
  salt: Uint8Array,
): Promise<Uint8Array> {
  const hkdfKey = await importHkdfKey(masterKeyBits);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: asBufferSource(salt),
      info: asBufferSource(ENCRYPTION_INFO),
    },
    hkdfKey,
    256,
  );
  return new Uint8Array(bits);
}

export async function importEncryptionKey(
  rawKey: Uint8Array,
): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", asBufferSource(rawKey), { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function deriveEncryptionKey(
  masterKeyBits: Uint8Array,
  salt: Uint8Array,
): Promise<CryptoKey> {
  const raw = await deriveEncryptionKeyBits(masterKeyBits, salt);
  try {
    return await importEncryptionKey(raw);
  } finally {
    wipeBytes(raw);
  }
}

export async function deriveAuthKeyBits(
  masterKeyBits: Uint8Array,
  salt: Uint8Array,
): Promise<Uint8Array> {
  const hkdfKey = await importHkdfKey(masterKeyBits);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: asBufferSource(salt),
      info: asBufferSource(AUTH_INFO),
    },
    hkdfKey,
    256,
  );
  return new Uint8Array(bits);
}

export async function hashAuthVerifier(authKeyBits: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", asBufferSource(authKeyBits));
  return bytesToBase64(digest);
}

export async function deriveSecrets(
  password: string,
  salt: Uint8Array,
  iterations: number = KDF_ITERATIONS,
): Promise<DerivedSecrets> {
  const masterKeyBits = await deriveMasterKeyBits(password, salt, iterations);
  try {
    const encryptionKey = await deriveEncryptionKey(masterKeyBits, salt);
    const authKeyBits = await deriveAuthKeyBits(masterKeyBits, salt);
    try {
      const authVerifier = await hashAuthVerifier(authKeyBits);
      return { encryptionKey, authVerifier };
    } finally {
      wipeBytes(authKeyBits);
    }
  } finally {
    wipeBytes(masterKeyBits);
  }
}

export async function encryptBytes(
  key: CryptoKey,
  plaintext: Uint8Array,
  iv: Uint8Array = generateIv(),
): Promise<EncryptedBlob> {
  if (iv.byteLength !== AES_IV_BYTES) {
    throw new CryptoError("AES-GCM IV must be 96 bits");
  }
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: asBufferSource(iv) },
    key,
    asBufferSource(plaintext),
  );
  return {
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ciphertext),
  };
}

export async function decryptBytes(
  key: CryptoKey,
  blob: EncryptedBlob,
): Promise<Uint8Array> {
  try {
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: asBufferSource(base64ToBytes(blob.iv)) },
      key,
      asBufferSource(base64ToBytes(blob.ciphertext)),
    );
    return new Uint8Array(plaintext);
  } catch {
    throw new CryptoError("Unable to decrypt vault. Check the master password.");
  }
}

export async function encryptVault(
  key: CryptoKey,
  vault: VaultData,
): Promise<EncryptedBlob> {
  const payload = utf8Encode(JSON.stringify(vault));
  try {
    return await encryptBytes(key, payload);
  } finally {
    wipeBytes(payload);
  }
}

export async function decryptVault(
  key: CryptoKey,
  blob: EncryptedBlob,
): Promise<VaultData> {
  const plaintext = await decryptBytes(key, blob);
  try {
    const parsed = JSON.parse(utf8Decode(plaintext)) as unknown;
    return assertVaultData(parsed);
  } catch (error) {
    if (error instanceof CryptoError) {
      throw error;
    }
    throw new CryptoError("Vault payload is invalid");
  } finally {
    wipeBytes(plaintext);
  }
}

export async function createEncryptedBackup(
  password: string,
  vault: VaultData,
  iterations: number = KDF_ITERATIONS,
): Promise<EncryptedBackup> {
  const salt = generateSalt();
  const secrets = await deriveSecrets(password, salt, iterations);
  const blob = await encryptVault(secrets.encryptionKey, vault);
  return {
    format: BACKUP_FORMAT,
    version: VAULT_FORMAT_VERSION,
    kdf: {
      name: "PBKDF2-SHA256",
      iterations,
      salt: bytesToBase64(salt),
    },
    cipher: {
      name: "AES-256-GCM",
      iv: blob.iv,
      ciphertext: blob.ciphertext,
    },
    exportedAt: new Date().toISOString(),
  };
}

export async function openEncryptedBackup(
  password: string,
  backup: EncryptedBackup,
): Promise<VaultData> {
  if (backup.format !== BACKUP_FORMAT) {
    throw new CryptoError("This file is not a Lockwell encrypted backup");
  }
  if (backup.kdf.iterations < KDF_ITERATIONS) {
    throw new CryptoError("Backup KDF parameters are too weak");
  }
  const salt = base64ToBytes(backup.kdf.salt);
  const secrets = await deriveSecrets(password, salt, backup.kdf.iterations);
  return decryptVault(secrets.encryptionKey, {
    iv: backup.cipher.iv,
    ciphertext: backup.cipher.ciphertext,
  });
}

export function assertEncryptedBackup(value: unknown): EncryptedBackup {
  if (!value || typeof value !== "object") {
    throw new CryptoError("This file is not a Lockwell encrypted backup");
  }
  const backup = value as EncryptedBackup;
  if (backup.format !== BACKUP_FORMAT) {
    throw new CryptoError("This file is not a Lockwell encrypted backup");
  }
  if (!backup.kdf || backup.kdf.name !== "PBKDF2-SHA256" || typeof backup.kdf.salt !== "string") {
    throw new CryptoError("Backup KDF parameters are invalid");
  }
  if (!backup.cipher || backup.cipher.name !== "AES-256-GCM") {
    throw new CryptoError("Backup cipher is invalid");
  }
  if (typeof backup.cipher.iv !== "string" || typeof backup.cipher.ciphertext !== "string") {
    throw new CryptoError("Backup payload is invalid");
  }
  return backup;
}

export function fingerprintVerifier(authVerifier: string): string {
  return bytesToHex(base64ToBytes(authVerifier)).slice(0, 12);
}

export { AES_IV_BYTES, SALT_BYTES };
