const LOCK_NAME = "lockwell-vault";
const STORAGE_LOCK_KEY = "lockwell-vault-lock";
const UPDATE_KEY = "lockwell-vault-updated";
const TAB_ID = crypto.randomUUID();

let memoryChain: Promise<void> = Promise.resolve();
let channel: BroadcastChannel | null = null;

interface StorageLock {
  owner: string;
  expires: number;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function readStorageLock(): StorageLock | null {
  try {
    const raw = localStorage.getItem(STORAGE_LOCK_KEY);
    return raw ? (JSON.parse(raw) as StorageLock) : null;
  } catch {
    return null;
  }
}

async function withStorageLock<T>(task: () => Promise<T>): Promise<T> {
  const owner = crypto.randomUUID();
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    const current = readStorageLock();
    if (!current || current.expires < Date.now()) {
      const next = { owner, expires: Date.now() + 12_000 };
      localStorage.setItem(STORAGE_LOCK_KEY, JSON.stringify(next));
      await delay(25);
      const confirmed = readStorageLock();
      if (confirmed?.owner === owner) {
        const heartbeat = setInterval(() => {
          const held = readStorageLock();
          if (held?.owner === owner) {
            localStorage.setItem(
              STORAGE_LOCK_KEY,
              JSON.stringify({ owner, expires: Date.now() + 12_000 }),
            );
          }
        }, 4000);
        try {
          return await task();
        } finally {
          clearInterval(heartbeat);
          if (readStorageLock()?.owner === owner) {
            localStorage.removeItem(STORAGE_LOCK_KEY);
          }
        }
      }
    }
    await delay(40);
  }
  throw new Error("Could not lock the vault across browser tabs");
}

async function withMemoryLock<T>(task: () => Promise<T>): Promise<T> {
  const run = memoryChain.then(task, task);
  memoryChain = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

export async function withCrossTabLock<T>(task: () => Promise<T>): Promise<T> {
  const locks = globalThis.navigator?.locks;
  if (locks?.request) {
    return locks.request(LOCK_NAME, { mode: "exclusive" }, () => task());
  }
  if (typeof localStorage !== "undefined") {
    return withStorageLock(task);
  }
  return withMemoryLock(task);
}

function getChannel(): BroadcastChannel | null {
  if (typeof BroadcastChannel === "undefined") {
    return null;
  }
  if (!channel) {
    channel = new BroadcastChannel(LOCK_NAME);
  }
  return channel;
}

export function announceVaultUpdated(email: string): void {
  const message = {
    type: "vault-updated",
    email: email.trim().toLowerCase(),
    tabId: TAB_ID,
    at: Date.now(),
  };
  getChannel()?.postMessage(message);
  try {
    localStorage.setItem(UPDATE_KEY, JSON.stringify(message));
  } catch {
    // Storage can be unavailable in private or test environments.
  }
}

export function subscribeVaultUpdates(handler: (email: string) => void): () => void {
  const onMessage = (event: MessageEvent) => {
    const data = event.data as { type?: string; email?: string; tabId?: string } | undefined;
    if (data?.type === "vault-updated" && data.email && data.tabId !== TAB_ID) {
      handler(data.email);
    }
  };
  const onStorage = (event: StorageEvent) => {
    if (event.key !== UPDATE_KEY || !event.newValue) {
      return;
    }
    try {
      const data = JSON.parse(event.newValue) as { type?: string; email?: string; tabId?: string };
      if (data.type === "vault-updated" && data.email && data.tabId !== TAB_ID) {
        handler(data.email);
      }
    } catch {
      // Ignore malformed cross-tab notices.
    }
  };
  getChannel()?.addEventListener("message", onMessage);
  if (typeof window !== "undefined") {
    window.addEventListener("storage", onStorage);
  }
  return () => {
    getChannel()?.removeEventListener("message", onMessage);
    if (typeof window !== "undefined") {
      window.removeEventListener("storage", onStorage);
    }
  };
}
