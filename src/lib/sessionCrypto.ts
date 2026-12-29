import {
  deriveAuthKeyBits,
  deriveEncryptionKeyBits,
  deriveMasterKeyBits,
  hashAuthVerifier,
  importEncryptionKey,
} from "./crypto";
import { base64ToBytes, bytesToBase64, wipeBytes } from "./encoding";
import type { DerivedSecrets } from "./types";
import type {
  KdfWorkerFailure,
  KdfWorkerRequest,
  KdfWorkerSuccess,
} from "./kdf.worker";

let worker: Worker | null = null;

function getWorker(): Worker | null {
  if (typeof Worker === "undefined") {
    return null;
  }
  if (!worker) {
    worker = new Worker(new URL("./kdf.worker.ts", import.meta.url), {
      type: "module",
    });
  }
  return worker;
}

/**
 * Derives the raw vault key and login verifier, off the main thread where possible. The caller
 * owns the returned key bytes and must wipe them when done.
 */
export async function deriveRawSecretsOffMainThread(
  password: string,
  salt: Uint8Array,
  iterations: number,
): Promise<{ encryptionKeyRaw: Uint8Array; authVerifier: string }> {
  const activeWorker = getWorker();
  if (!activeWorker) {
    const masterKeyBits = await deriveMasterKeyBits(password, salt, iterations);
    let authKeyBits: Uint8Array | null = null;
    try {
      const encryptionKeyRaw = await deriveEncryptionKeyBits(masterKeyBits, salt);
      authKeyBits = await deriveAuthKeyBits(masterKeyBits, salt);
      return { encryptionKeyRaw, authVerifier: await hashAuthVerifier(authKeyBits) };
    } finally {
      wipeBytes(masterKeyBits);
      wipeBytes(authKeyBits);
    }
  }

  const id = crypto.randomUUID();
  const request: KdfWorkerRequest = {
    id,
    password,
    salt: bytesToBase64(salt),
    iterations,
  };

  const result = await new Promise<KdfWorkerSuccess | KdfWorkerFailure>(
    (resolve, reject) => {
      const onMessage = (
        event: MessageEvent<KdfWorkerSuccess | KdfWorkerFailure>,
      ) => {
        if (event.data.id !== id) {
          return;
        }
        activeWorker.removeEventListener("message", onMessage);
        activeWorker.removeEventListener("error", onError);
        resolve(event.data);
      };
      const onError = () => {
        activeWorker.removeEventListener("message", onMessage);
        activeWorker.removeEventListener("error", onError);
        reject(new Error("Key derivation worker failed"));
      };
      activeWorker.addEventListener("message", onMessage);
      activeWorker.addEventListener("error", onError);
      activeWorker.postMessage(request);
    },
  );

  if (!result.ok) {
    throw new Error(result.error);
  }
  return {
    encryptionKeyRaw: base64ToBytes(result.encryptionKeyRaw),
    authVerifier: result.authVerifier,
  };
}

export async function deriveSecretsOffMainThread(
  password: string,
  salt: Uint8Array,
  iterations: number,
): Promise<DerivedSecrets> {
  const { encryptionKeyRaw, authVerifier } = await deriveRawSecretsOffMainThread(
    password,
    salt,
    iterations,
  );
  try {
    return { encryptionKey: await importEncryptionKey(encryptionKeyRaw), authVerifier };
  } finally {
    wipeBytes(encryptionKeyRaw);
  }
}

export function terminateKdfWorker(): void {
  worker?.terminate();
  worker = null;
}
