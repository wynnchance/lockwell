import {
  deriveSecrets,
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

export async function deriveSecretsOffMainThread(
  password: string,
  salt: Uint8Array,
  iterations: number,
): Promise<DerivedSecrets> {
  const activeWorker = getWorker();
  if (!activeWorker) {
    return deriveSecrets(password, salt, iterations);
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

  const raw = base64ToBytes(result.encryptionKeyRaw);
  try {
    const encryptionKey = await importEncryptionKey(raw);
    return { encryptionKey, authVerifier: result.authVerifier };
  } finally {
    wipeBytes(raw);
  }
}

export function terminateKdfWorker(): void {
  worker?.terminate();
  worker = null;
}
