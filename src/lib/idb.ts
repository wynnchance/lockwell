import { decryptBytes, encryptBytes } from "./crypto";
import { utf8Decode, utf8Encode } from "./encoding";
import type { AccountRecord, EncryptedBlob } from "./types";
import type { QuarantineRecord } from "./quarantine";
import type { QuickUnlockRecord } from "./quickUnlock";

// The vault key, held only while the vault is unlocked. The session token is written to disk
// encrypted with it and is never stored in the clear.
let sessionTokenKey: CryptoKey | null = null;

export function setSessionTokenKey(key: CryptoKey | null): void {
  sessionTokenKey = key;
}

async function sealSessionToken(token: string): Promise<EncryptedBlob | null> {
  if (!sessionTokenKey) {
    return null;
  }
  return encryptBytes(sessionTokenKey, utf8Encode(token));
}

/**
 * Turns a stored record into its in-memory form. With the vault unlocked the token is decrypted;
 * while locked the record keeps only the encrypted token.
 */
export async function revealSessionToken(record: AccountRecord): Promise<AccountRecord> {
  if (record.sessionToken) {
    // In memory already, or a record written by an older version. It is encrypted on next save.
    return { ...record, sessionTokenEnc: null };
  }
  if (!record.sessionTokenEnc || !sessionTokenKey) {
    return record;
  }
  try {
    const token = utf8Decode(await decryptBytes(sessionTokenKey, record.sessionTokenEnc));
    return { ...record, sessionToken: token, sessionTokenEnc: null };
  } catch {
    return { ...record, sessionToken: null, sessionTokenEnc: null };
  }
}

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
  // Encrypt before opening the transaction: IndexedDB closes a transaction that waits on
  // anything else.
  const sealed = record.sessionToken ? await sealSessionToken(record.sessionToken) : null;
  const db = await openDb();
  try {
    const tx = db.transaction([STORE, META], "readwrite");
    const email = normalizeEmail(record.email);
    const accounts = tx.objectStore(STORE);
    const write = (sessionTokenEnc: EncryptedBlob | null) => {
      accounts.put({ ...record, email, sessionToken: null, sessionTokenEnc });
    };
    if (record.sessionToken && !sealed) {
      // A save that lands just after the vault locked. The token cannot be encrypted now, so
      // keep whatever encrypted token is already stored instead of writing it in the clear.
      const existing = accounts.get(email) as IDBRequest<AccountRecord | undefined>;
      existing.onsuccess = () => write(existing.result?.sessionTokenEnc ?? null);
    } else {
      write(record.sessionToken ? sealed : (record.sessionTokenEnc ?? null));
    }
    if (options.activate !== false) {
      tx.objectStore(META).put(email, "activeEmail");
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
    return record ? await revealSessionToken(record) : null;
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
    return record ? await revealSessionToken(record) : null;
  } finally {
    db.close();
  }
}

export async function clearActiveSession(): Promise<void> {
  const account = await loadActiveAccount();
  if (!account) {
    return;
  }
  await saveAccount({ ...account, sessionToken: null, sessionTokenEnc: null });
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
        sessionTokenEnc: null,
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

function quickUnlockKey(email: string): string {
  return `quick-unlock:${normalizeEmail(email)}`;
}

export async function saveQuickUnlock(record: QuickUnlockRecord): Promise<void> {
  const db = await openDb();
  try {
    const tx = db.transaction(META, "readwrite");
    tx.objectStore(META).put(record, quickUnlockKey(record.email));
    await new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("Failed to save quick unlock"));
    });
  } finally {
    db.close();
  }
}

export async function loadQuickUnlock(email: string): Promise<QuickUnlockRecord | null> {
  const db = await openDb();
  try {
    const tx = db.transaction(META, "readonly");
    const record = await requestToPromise(
      tx.objectStore(META).get(quickUnlockKey(email)) as IDBRequest<QuickUnlockRecord | undefined>,
    );
    return record ?? null;
  } finally {
    db.close();
  }
}

export async function deleteQuickUnlock(email: string): Promise<void> {
  const db = await openDb();
  try {
    const tx = db.transaction(META, "readwrite");
    tx.objectStore(META).delete(quickUnlockKey(email));
    await new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("Failed to remove quick unlock"));
    });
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
