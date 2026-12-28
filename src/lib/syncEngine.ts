import { ApiError, fetchVault, isConflictError, putVault } from "./api";
import { decryptVault, encryptVault } from "./crypto";
import { loadAccount, saveAccount } from "./idb";
import type { AccountRecord, EncryptedBlob, RemoteVault, VaultData } from "./types";
import { assertVaultData } from "./vault";

export interface SyncOutcome {
  account: AccountRecord;
  conflict: RemoteVault | null;
  offline: boolean;
  vault: VaultData | null;
}

let exclusiveChain: Promise<void> = Promise.resolve();

export function runExclusive<T>(task: () => Promise<T>): Promise<T> {
  const run = exclusiveChain.then(task, task);
  exclusiveChain = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

export async function persistEncryptedVault(
  account: AccountRecord,
  blob: EncryptedBlob,
  pendingSync: boolean,
): Promise<AccountRecord> {
  const next: AccountRecord = {
    ...account,
    vault: blob,
    pendingSync,
    updatedAt: new Date().toISOString(),
  };
  await saveAccount(next);
  return next;
}

export async function encryptAndCache(
  account: AccountRecord,
  key: CryptoKey,
  vault: VaultData,
): Promise<AccountRecord> {
  const latest = (await loadAccount(account.email)) ?? account;
  const blob = await encryptVault(key, vault);
  return persistEncryptedVault(
    {
      ...latest,
      sessionToken: account.sessionToken ?? latest.sessionToken,
    },
    blob,
    true,
  );
}

async function readValidatedVault(key: CryptoKey, blob: EncryptedBlob): Promise<VaultData> {
  return assertVaultData(await decryptVault(key, blob));
}

function sameBlob(left: EncryptedBlob, right: EncryptedBlob): boolean {
  return left.iv === right.iv && left.ciphertext === right.ciphertext;
}

export async function pushVault(account: AccountRecord, key: CryptoKey): Promise<SyncOutcome> {
  if (!account.sessionToken) {
    return { account, conflict: null, offline: true, vault: null };
  }
  const started = (await loadAccount(account.email)) ?? account;
  try {
    const remote = await putVault(started.sessionToken ?? account.sessionToken, {
      iv: started.vault.iv,
      ciphertext: started.vault.ciphertext,
      expectedRevision: started.revision,
    });
    const latest = (await loadAccount(account.email)) ?? started;
    if (!sameBlob(latest.vault, started.vault)) {
      const next: AccountRecord = {
        ...latest,
        revision: remote.revision,
        pendingSync: true,
        lastSyncedAt: new Date().toISOString(),
      };
      await saveAccount(next);
      return { account: next, conflict: null, offline: false, vault: null };
    }
    const vault = await readValidatedVault(key, {
      iv: remote.iv,
      ciphertext: remote.ciphertext,
    });
    const next: AccountRecord = {
      ...latest,
      vault: { iv: remote.iv, ciphertext: remote.ciphertext },
      revision: remote.revision,
      updatedAt: remote.updatedAt,
      pendingSync: false,
      lastSyncedAt: new Date().toISOString(),
    };
    await saveAccount(next);
    return { account: next, conflict: null, offline: false, vault };
  } catch (error) {
    if (isConflictError(error)) {
      const payload = error.payload as { vault?: RemoteVault };
      return {
        account: (await loadAccount(account.email)) ?? started,
        conflict: payload.vault ?? null,
        offline: false,
        vault: null,
      };
    }
    if (error instanceof ApiError && error.status === 401) {
      throw error;
    }
    return {
      account: (await loadAccount(account.email)) ?? started,
      conflict: null,
      offline: true,
      vault: null,
    };
  }
}

export async function pullVault(account: AccountRecord, key: CryptoKey): Promise<SyncOutcome> {
  if (!account.sessionToken) {
    return { account, conflict: null, offline: !navigator.onLine, vault: null };
  }
  const started = (await loadAccount(account.email)) ?? account;
  try {
    const remote = await fetchVault(started.sessionToken ?? account.sessionToken);
    const latest = (await loadAccount(account.email)) ?? started;
    if (latest.pendingSync && remote.revision !== latest.revision) {
      return { account: latest, conflict: remote, offline: false, vault: null };
    }
    if (latest.pendingSync && remote.revision === latest.revision) {
      return { account: latest, conflict: null, offline: false, vault: null };
    }
    if (!latest.pendingSync && remote.revision !== latest.revision) {
      const vault = await readValidatedVault(key, {
        iv: remote.iv,
        ciphertext: remote.ciphertext,
      });
      const next: AccountRecord = {
        ...latest,
        vault: { iv: remote.iv, ciphertext: remote.ciphertext },
        revision: remote.revision,
        updatedAt: remote.updatedAt,
        pendingSync: false,
        lastSyncedAt: new Date().toISOString(),
      };
      await saveAccount(next);
      return { account: next, conflict: null, offline: false, vault };
    }
    const next = {
      ...latest,
      lastSyncedAt: new Date().toISOString(),
    };
    await saveAccount(next);
    return { account: next, conflict: null, offline: false, vault: null };
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) {
      throw error;
    }
    if (error instanceof Error && error.name === "CryptoError") {
      throw error;
    }
    const cached = (await loadAccount(account.email)) ?? account;
    return { account: cached, conflict: null, offline: true, vault: null };
  }
}

export async function syncAccountUnlocked(
  account: AccountRecord,
  key: CryptoKey,
): Promise<SyncOutcome> {
  const latest = (await loadAccount(account.email)) ?? account;
  if (latest.pendingSync) {
    const pushed = await pushVault(latest, key);
    if (pushed.conflict || pushed.offline || pushed.account.pendingSync) {
      return pushed;
    }
    return pushed;
  }
  return pullVault(latest, key);
}

export async function syncAccount(account: AccountRecord, key: CryptoKey): Promise<SyncOutcome> {
  return runExclusive(() => syncAccountUnlocked(account, key));
}

export async function resolveConflictKeepLocal(
  account: AccountRecord,
  remote: RemoteVault,
  key: CryptoKey,
): Promise<SyncOutcome> {
  return runExclusive(async () => {
    const latest = (await loadAccount(account.email)) ?? account;
    const next: AccountRecord = {
      ...latest,
      revision: remote.revision,
      pendingSync: true,
    };
    await saveAccount(next);
    return pushVault(next, key);
  });
}

export async function resolveConflictKeepRemote(
  account: AccountRecord,
  remote: RemoteVault,
  key: CryptoKey,
): Promise<SyncOutcome> {
  return runExclusive(async () => {
    const vault = await readValidatedVault(key, {
      iv: remote.iv,
      ciphertext: remote.ciphertext,
    });
    const latest = (await loadAccount(account.email)) ?? account;
    const next: AccountRecord = {
      ...latest,
      vault: { iv: remote.iv, ciphertext: remote.ciphertext },
      revision: remote.revision,
      updatedAt: remote.updatedAt,
      pendingSync: false,
      lastSyncedAt: new Date().toISOString(),
    };
    await saveAccount(next);
    return { account: next, conflict: null, offline: false, vault };
  });
}
