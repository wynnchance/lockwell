import type { AccountRecord } from "./types";
import type { QuarantineRecord } from "./quarantine";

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

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export async function saveAccount(
  record: AccountRecord,
  options: { activate?: boolean } = {},
): Promise<void> {
  const db = await openDb();
  try {
    const tx = db.transaction([STORE, META], "readwrite");
    const stored = { ...record, email: normalizeEmail(record.email) };
    tx.objectStore(STORE).put(stored);
    if (options.activate !== false) {
      tx.objectStore(META).put(stored.email, "activeEmail");
    }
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
      tx.objectStore(STORE).get(normalizeEmail(email)) as IDBRequest<AccountRecord | undefined>,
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

export async function deactivateActiveAccount(): Promise<void> {
  const account = await loadActiveAccount();
  const db = await openDb();
  try {
    const tx = db.transaction([STORE, META], "readwrite");
    if (account) {
      tx.objectStore(STORE).put({
        ...account,
        email: normalizeEmail(account.email),
        sessionToken: null,
      });
    }
    tx.objectStore(META).delete("activeEmail");
    await new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("Failed to switch accounts"));
    });
  } finally {
    db.close();
  }
}

export async function saveQuarantine(record: QuarantineRecord): Promise<void> {
  const db = await openDb();
  try {
    const tx = db.transaction(META, "readwrite");
    tx.objectStore(META).put(record, `quarantine:${normalizeEmail(record.email)}`);
    await new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("Failed to keep the unreadable local vault"));
    });
  } finally {
    db.close();
  }
}

export async function loadQuarantine(email: string): Promise<QuarantineRecord | null> {
  const db = await openDb();
  try {
    const tx = db.transaction(META, "readonly");
    const record = await requestToPromise(
      tx.objectStore(META).get(`quarantine:${normalizeEmail(email)}`) as IDBRequest<
        QuarantineRecord | undefined
      >,
    );
    return record ?? null;
  } finally {
    db.close();
  }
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
