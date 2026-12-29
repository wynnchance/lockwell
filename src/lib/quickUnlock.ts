// Quick unlock: open the vault with the device's own screen lock (Face ID, fingerprint,
// Windows Hello, or the device PIN) instead of typing the master password.
//
// How it stays safe: the device creates a passkey that only its screen lock can use. Each time
// it is used, the passkey returns the same secret value (the WebAuthn "PRF" extension). That
// value encrypts a copy of the vault key, which is stored on this device only. Without the
// passkey, the stored copy cannot be opened. Nothing here is sent to the server, and the master
// password still works and is still required to turn this on.

import { CryptoError, decryptBytes, encryptBytes, importEncryptionKey } from "./crypto";
import {
  asBufferSource,
  base64ToBytes,
  bytesToBase64,
  randomBytes,
  utf8Decode,
  utf8Encode,
  wipeBytes,
} from "./encoding";
import type { EncryptedBlob } from "./types";

export const QUICK_UNLOCK_FORMAT = "lockwell-quick-unlock";
const WRAP_INFO = utf8Encode("lockwell/quick-unlock/v1");

export interface QuickUnlockRecord {
  format: typeof QUICK_UNLOCK_FORMAT;
  version: 1;
  email: string;
  /** Identifies the passkey to the device. Not a secret. */
  credentialId: string;
  /** Input the passkey turns into the wrapping secret. Not a secret. */
  prfSalt: string;
  /** The vault key and login verifier, encrypted with the passkey's secret. */
  wrapped: EncryptedBlob;
  createdAt: string;
}

export interface UnlockSecrets {
  encryptionKey: CryptoKey;
  authVerifier: string;
}

export class QuickUnlockError extends Error {
  constructor(
    message: string,
    /** True when the stored record can never work again and should be removed. */
    readonly stale = false,
  ) {
    super(message);
    this.name = "QuickUnlockError";
  }
}

const UNSUPPORTED =
  "This browser or device cannot do quick unlock. Keep using the master password here.";

/** Whether this device has a screen lock the browser can use. Says nothing certain about PRF. */
export async function quickUnlockAvailable(): Promise<boolean> {
  try {
    if (
      typeof window === "undefined" ||
      !window.isSecureContext ||
      typeof PublicKeyCredential === "undefined" ||
      !navigator.credentials
    ) {
      return false;
    }
    const capabilities = await (
      PublicKeyCredential as unknown as {
        getClientCapabilities?: () => Promise<Record<string, boolean>>;
      }
    ).getClientCapabilities?.();
    if (capabilities && capabilities["extension:prf"] === false) {
      return false;
    }
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

async function wrappingKey(prfOutput: Uint8Array, salt: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey("raw", asBufferSource(prfOutput), "HKDF", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: asBufferSource(salt), info: asBufferSource(WRAP_INFO) },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function wrapUnlockSecrets(
  prfOutput: Uint8Array,
  salt: Uint8Array,
  vaultKeyRaw: Uint8Array,
  authVerifier: string,
): Promise<EncryptedBlob> {
  const payload = utf8Encode(JSON.stringify({ key: bytesToBase64(vaultKeyRaw), authVerifier }));
  try {
    return await encryptBytes(await wrappingKey(prfOutput, salt), payload);
  } finally {
    wipeBytes(payload);
  }
}

export async function unwrapUnlockSecrets(
  prfOutput: Uint8Array,
  salt: Uint8Array,
  wrapped: EncryptedBlob,
): Promise<UnlockSecrets> {
  let plaintext: Uint8Array;
  try {
    plaintext = await decryptBytes(await wrappingKey(prfOutput, salt), wrapped);
  } catch {
    throw new QuickUnlockError(
      "Quick unlock no longer matches this device. Use the master password, then turn it on again in Settings.",
      true,
    );
  }
  try {
    const parsed = JSON.parse(utf8Decode(plaintext)) as { key?: unknown; authVerifier?: unknown };
    if (typeof parsed.key !== "string" || typeof parsed.authVerifier !== "string") {
      throw new CryptoError("Quick unlock data is invalid");
    }
    const raw = base64ToBytes(parsed.key);
    try {
      return { encryptionKey: await importEncryptionKey(raw), authVerifier: parsed.authVerifier };
    } finally {
      wipeBytes(raw);
    }
  } catch {
    throw new QuickUnlockError("Quick unlock data on this device is damaged.", true);
  } finally {
    wipeBytes(plaintext);
  }
}

interface PrfResults {
  prf?: { enabled?: boolean; results?: { first?: ArrayBuffer | ArrayBufferView } };
}

function prfOutputOf(credential: Credential | null): Uint8Array | null {
  const results = (credential as PublicKeyCredential | null)?.getClientExtensionResults?.() as
    | PrfResults
    | undefined;
  const first = results?.prf?.results?.first;
  if (!first) {
    return null;
  }
  return first instanceof ArrayBuffer
    ? new Uint8Array(first.slice(0))
    : new Uint8Array(first.buffer.slice(first.byteOffset, first.byteOffset + first.byteLength));
}

function describeFailure(error: unknown, fallback: string): QuickUnlockError {
  if (error instanceof QuickUnlockError) {
    return error;
  }
  const name = error instanceof Error ? error.name : "";
  if (name === "NotAllowedError" || name === "AbortError") {
    return new QuickUnlockError("Quick unlock was cancelled or timed out.");
  }
  if (name === "NotSupportedError" || name === "SecurityError") {
    return new QuickUnlockError(UNSUPPORTED);
  }
  return new QuickUnlockError(fallback);
}

async function askPasskey(credentialId: Uint8Array, prfSalt: Uint8Array): Promise<Uint8Array | null> {
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: asBufferSource(randomBytes(32)),
      rpId: window.location.hostname,
      allowCredentials: [{ type: "public-key", id: asBufferSource(credentialId) }],
      userVerification: "required",
      timeout: 60_000,
      extensions: { prf: { eval: { first: asBufferSource(prfSalt) } } } as AuthenticationExtensionsClientInputs,
    },
  });
  return prfOutputOf(assertion);
}

/**
 * Turns quick unlock on for this device. The caller must already have checked the master
 * password and passes the vault key it produced.
 */
export async function enableQuickUnlock(input: {
  email: string;
  vaultKeyRaw: Uint8Array;
  authVerifier: string;
}): Promise<QuickUnlockRecord> {
  if (!(await quickUnlockAvailable())) {
    throw new QuickUnlockError(UNSUPPORTED);
  }
  const prfSalt = randomBytes(32);
  let prfOutput: Uint8Array | null = null;
  try {
    const created = (await navigator.credentials.create({
      publicKey: {
        challenge: asBufferSource(randomBytes(32)),
        rp: { name: "Lockwell", id: window.location.hostname },
        user: {
          id: asBufferSource(randomBytes(16)),
          name: input.email,
          displayName: `Lockwell quick unlock (${input.email})`,
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: {
          authenticatorAttachment: "platform",
          residentKey: "preferred",
          userVerification: "required",
        },
        attestation: "none",
        timeout: 60_000,
        extensions: { prf: { eval: { first: asBufferSource(prfSalt) } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (!created) {
      throw new QuickUnlockError("Quick unlock was cancelled or timed out.");
    }
    const extension = (created.getClientExtensionResults() as PrfResults).prf;
    if (!extension?.enabled && !extension?.results?.first) {
      throw new QuickUnlockError(UNSUPPORTED);
    }
    const credentialId = new Uint8Array(created.rawId);
    // Some devices hand the secret back straight away. Others need the passkey used once.
    prfOutput = prfOutputOf(created) ?? (await askPasskey(credentialId, prfSalt));
    if (!prfOutput) {
      throw new QuickUnlockError(UNSUPPORTED);
    }
    return {
      format: QUICK_UNLOCK_FORMAT,
      version: 1,
      email: input.email.trim().toLowerCase(),
      credentialId: bytesToBase64(credentialId),
      prfSalt: bytesToBase64(prfSalt),
      wrapped: await wrapUnlockSecrets(prfOutput, prfSalt, input.vaultKeyRaw, input.authVerifier),
      createdAt: new Date().toISOString(),
    };
  } catch (error) {
    throw describeFailure(error, "Quick unlock could not be turned on.");
  } finally {
    wipeBytes(prfOutput);
  }
}

/** Asks the device to verify the user, then returns the vault key. */
export async function quickUnlock(record: QuickUnlockRecord): Promise<UnlockSecrets> {
  let prfOutput: Uint8Array | null = null;
  try {
    const prfSalt = base64ToBytes(record.prfSalt);
    prfOutput = await askPasskey(base64ToBytes(record.credentialId), prfSalt);
    if (!prfOutput) {
      throw new QuickUnlockError(UNSUPPORTED);
    }
    return await unwrapUnlockSecrets(prfOutput, prfSalt, record.wrapped);
  } catch (error) {
    throw describeFailure(error, "Quick unlock failed. Use the master password.");
  } finally {
    wipeBytes(prfOutput);
  }
}
