import {
  deriveAuthKeyBits,
  deriveEncryptionKeyBits,
  deriveMasterKeyBits,
  hashAuthVerifier,
} from "./crypto";
import { base64ToBytes, bytesToBase64, wipeBytes } from "./encoding";

export interface KdfWorkerRequest {
  id: string;
  password: string;
  salt: string;
  iterations: number;
}

export interface KdfWorkerSuccess {
  id: string;
  ok: true;
  encryptionKeyRaw: string;
  authVerifier: string;
}

export interface KdfWorkerFailure {
  id: string;
  ok: false;
  error: string;
}

self.onmessage = async (event: MessageEvent<KdfWorkerRequest>) => {
  const { id, password, salt, iterations } = event.data;
  const saltBytes = base64ToBytes(salt);
  let masterKeyBits: Uint8Array | null = null;
  let encryptionKeyRaw: Uint8Array | null = null;
  let authKeyBits: Uint8Array | null = null;
  try {
    masterKeyBits = await deriveMasterKeyBits(password, saltBytes, iterations);
    encryptionKeyRaw = await deriveEncryptionKeyBits(masterKeyBits, saltBytes);
    authKeyBits = await deriveAuthKeyBits(masterKeyBits, saltBytes);
    const authVerifier = await hashAuthVerifier(authKeyBits);
    const response: KdfWorkerSuccess = {
      id,
      ok: true,
      encryptionKeyRaw: bytesToBase64(encryptionKeyRaw),
      authVerifier,
    };
    self.postMessage(response);
  } catch (error) {
    const response: KdfWorkerFailure = {
      id,
      ok: false,
      error: error instanceof Error ? error.message : "Key derivation failed",
    };
    self.postMessage(response);
  } finally {
    wipeBytes(masterKeyBits);
    wipeBytes(encryptionKeyRaw);
    wipeBytes(authKeyBits);
  }
};
