import type { AccountRecord } from "./types";

const DB_NAME = "lockwell";
const DB_VERSION = 1;
const STORE = "accounts";
const META = "meta";

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE)) {
        db.createObjectStore(STORE, { keyPath: "email" });
      }
      if (!db.objectStoreNames.contains(META)) {
        db.createObjectStore(META);
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("IndexedDB failed"));
  });
}

function requestToPromise<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("IndexedDB request failed"));
  });
}

export async function saveAccount(record: AccountRecord): Promise<void> {
  const db = await openDb();
  try {
    const tx = db.transaction([STORE, META], "readwrite");
    tx.objectStore(STORE).put(record);
    tx.objectStore(META).put(record.email, "activeEmail");
    await new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("Failed to save account"));
    });
  } finally {
    db.close();
  }
}

export async function loadAccount(email: string): Promise<AccountRecord | null> {
  const db = await openDb();
  try {
    const tx = db.transaction(STORE, "readonly");
    const record = await requestToPromise(
      tx.objectStore(STORE).get(email.toLowerCase()) as IDBRequest<AccountRecord | undefined>,
    );
    return record ?? null;
  } finally {
    db.close();
  }
}

export async function loadActiveAccount(): Promise<AccountRecord | null> {
  const db = await openDb();
  try {
    const tx = db.transaction([STORE, META], "readonly");
    const email = await requestToPromise(
      tx.objectStore(META).get("activeEmail") as IDBRequest<string | undefined>,
    );
    if (!email) {
      return null;
    }
    const record = await requestToPromise(
      tx.objectStore(STORE).get(email) as IDBRequest<AccountRecord | undefined>,
    );
    return record ?? null;
  } finally {
    db.close();
  }
}

export async function clearActiveSession(): Promise<void> {
  const account = await loadActiveAccount();
  if (!account) {
    return;
  }
  await saveAccount({ ...account, sessionToken: null });
}

export async function forgetDevice(): Promise<void> {
  const db = await openDb();
  try {
    const tx = db.transaction([STORE, META], "readwrite");
    tx.objectStore(STORE).clear();
    tx.objectStore(META).clear();
    await new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("Failed to clear local vault"));
    });
  } finally {
    db.close();
  }
}
