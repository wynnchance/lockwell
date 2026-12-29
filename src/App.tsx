import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { GeneratorModal } from "./components/GeneratorModal";
import { HistoryModal } from "./components/HistoryModal";
import { InstallModal } from "./components/InstallModal";
import { ItemEditor } from "./components/ItemEditor";
import { SettingsModal } from "./components/SettingsModal";
import { TotpBadge } from "./components/TotpBadge";
import {
  LoginView,
  RecoverView,
  RegisterView,
  RestoreBackupView,
  UnlockView,
  WelcomeView,
} from "./components/AuthViews";
import {
  changeRemotePassword,
  fetchRecoveryVault,
  isAuthError,
  loginAccount,
  logoutAccount,
  prelogin,
  recoverAccount,
  recoveryPrelogin,
  registerAccount,
  saveRecoveryEnvelope,
} from "./lib/api";
import { copySecret } from "./lib/clipboard";
import {
  assertEncryptedBackup,
  createEncryptedBackup,
  decryptVault,
  encryptVault,
  generateSalt,
  openEncryptedBackup,
} from "./lib/crypto";
import { base64ToBytes, bytesToBase64, wipeBytes } from "./lib/encoding";
import {
  deactivateActiveAccount,
  deleteQuickUnlock,
  forgetDevice,
  loadAccount,
  loadActiveAccount,
  loadQuarantine,
  loadQuickUnlock,
  revealSessionToken,
  saveAccount,
  saveQuarantine,
  saveQuickUnlock,
  setSessionTokenKey,
} from "./lib/idb";
import {
  QuickUnlockError,
  enableQuickUnlock,
  quickUnlock,
  quickUnlockAvailable,
  type QuickUnlockRecord,
} from "./lib/quickUnlock";
import { decideLoginVault } from "./lib/loginReconcile";
import { buildQuarantineRecord, type QuarantineRecord } from "./lib/quarantine";
import { recoveryReminder, vaultChangeFingerprint } from "./lib/recoveryReminder";
import {
  isCancelledWrite,
  resumeVaultWrites,
  suspendVaultWrites,
} from "./lib/sessionGuard";
import {
  assertRecoveryKit,
  createRecoveryKit,
  deriveRecoverySecrets,
  recoveryKitPrintHtml,
} from "./lib/recovery";
import {
  deriveRawSecretsOffMainThread,
  deriveSecretsOffMainThread,
  terminateKdfWorker,
} from "./lib/sessionCrypto";
import {
  drainExclusive,
  encryptAndCache,
  loadLatestVault,
  resolveConflictKeepLocal,
  resolveConflictKeepRemote,
  runExclusive,
  syncAccountUnlocked,
} from "./lib/syncEngine";
import { subscribeVaultUpdates } from "./lib/tabLock";
import { applyTheme, loadThemePreference, saveThemePreference } from "./lib/theme";
import {
  KDF_ITERATIONS,
  PASSWORD_HISTORY_LIMIT_TEXT,
  emptyVault,
  isLoginItem,
  type AccountRecord,
  type RemoteVault,
  type VaultData,
  type VaultItem,
  type VaultSettings,
} from "./lib/types";
import {
  collectCategories,
  deleteItem,
  filterItems,
  normalizeVault,
  prepareVaultSave,
  purgeTrashItem,
  restoreSnapshot,
  restoreTrashItem,
  safeHttpUrl,
  toggleFavorite,
  upsertItem,
  type VaultFilter,
} from "./lib/vault";

type Screen = "boot" | "welcome" | "login" | "register" | "unlock" | "recover" | "restore" | "vault";

function downloadJson(filename: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

export function App() {
  const [screen, setScreen] = useState<Screen>("boot");
  const [account, setAccount] = useState<AccountRecord | null>(null);
  const [vault, setVault] = useState<VaultData | null>(null);
  const [encryptionKey, setEncryptionKey] = useState<CryptoKey | null>(null);
  const [authVerifier, setAuthVerifier] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<VaultFilter>("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [editorItem, setEditorItem] = useState<VaultItem | null | undefined>(undefined);
  const [showGenerator, setShowGenerator] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [showInstall, setShowInstall] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [conflict, setConflict] = useState<RemoteVault | null>(null);
  const [loginConflict, setLoginConflict] = useState<{
    local: AccountRecord;
    remote: AccountRecord;
    vault: VaultData;
    remoteVault: VaultData;
  } | null>(null);
  const [offline, setOffline] = useState(!navigator.onLine);
  const [needsReauth, setNeedsReauth] = useState(false);
  const [reauthPassword, setReauthPassword] = useState("");
  const [toast, setToast] = useState("");
  const [revealPassword, setRevealPassword] = useState(false);
  const [installEvent, setInstallEvent] = useState<BeforeInstallPromptEvent | null>(null);
  const [pendingImport, setPendingImport] = useState<VaultData | null>(null);
  const [quarantine, setQuarantine] = useState<QuarantineRecord | null>(null);
  const [pendingCloudOpen, setPendingCloudOpen] = useState<{
    record: AccountRecord;
    vault: VaultData;
    key: CryptoKey;
    verifier: string;
  } | null>(null);
  const [quickUnlockRecord, setQuickUnlockRecord] = useState<QuickUnlockRecord | null>(null);
  const [quickUnlockSupported, setQuickUnlockSupported] = useState(false);
  const lastActivity = useRef(Date.now());
  const vaultRef = useRef<VaultData | null>(null);
  const keyRef = useRef<CryptoKey | null>(null);
  const accountRef = useRef<AccountRecord | null>(null);

  vaultRef.current = vault;
  keyRef.current = encryptionKey;
  accountRef.current = account;

  const markActive = useCallback(() => {
    lastActivity.current = Date.now();
  }, []);

  const lock = useCallback(() => {
    setVault(null);
    setEncryptionKey(null);
    setAuthVerifier(null);
    setSelectedId(null);
    setEditorItem(undefined);
    setShowGenerator(false);
    setShowSettings(false);
    setShowHistory(false);
    setRevealPassword(false);
    setNeedsReauth(false);
    setReauthPassword("");
    setSessionTokenKey(null);
    terminateKdfWorker();
    if (accountRef.current) {
      setScreen("unlock");
    }
  }, []);

  const showToast = useCallback((message: string) => {
    setToast(message);
    window.setTimeout(() => setToast(""), 2200);
  }, []);

  const handleAuthExpired = useCallback(async () => {
    const current = accountRef.current;
    if (current) {
      const next = { ...current, sessionToken: null, sessionTokenEnc: null };
      await saveAccount(next);
      accountRef.current = next;
      setAccount(next);
    }
    setOffline(false);
    setNeedsReauth(true);
  }, []);

  useEffect(() => {
    const preference = vault?.settings.theme ?? loadThemePreference();
    applyTheme(preference);
    if (vault?.settings.theme) {
      saveThemePreference(vault.settings.theme);
    }
  }, [vault?.settings.theme]);

  useEffect(() => {
    const onOnline = () => setOffline(false);
    const onOffline = () => setOffline(true);
    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);
    const onInstall = (event: BeforeInstallPromptEvent) => {
      event.preventDefault();
      setInstallEvent(event);
    };
    window.addEventListener("beforeinstallprompt", onInstall);
    return () => {
      window.removeEventListener("online", onOnline);
      window.removeEventListener("offline", onOffline);
      window.removeEventListener("beforeinstallprompt", onInstall);
    };
  }, []);

  // Whether this device can do quick unlock, and whether it is turned on for this account.
  const accountEmail = account?.email ?? null;
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const [supported, record] = await Promise.all([
        quickUnlockAvailable(),
        accountEmail ? loadQuickUnlock(accountEmail).catch(() => null) : Promise.resolve(null),
      ]);
      if (!cancelled) {
        setQuickUnlockSupported(supported);
        setQuickUnlockRecord(record);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [accountEmail]);

  useEffect(() => {
    void (async () => {
      const cached = await loadActiveAccount();
      if (cached) {
        setAccount(cached);
        setScreen("unlock");
      } else {
        setScreen("welcome");
      }
    })();
  }, []);

  useEffect(() => {
    if (screen !== "vault" || !vault) {
      return;
    }
    const bump = () => {
      lastActivity.current = Date.now();
    };
    const events: Array<keyof WindowEventMap> = ["mousemove", "keydown", "touchstart", "click"];
    events.forEach((event) => window.addEventListener(event, bump));
    const timer = window.setInterval(() => {
      const minutes = vaultRef.current?.settings.autoLockMinutes ?? 5;
      if (minutes > 0 && Date.now() - lastActivity.current > minutes * 60_000) {
        lock();
      }
    }, 4000);
    const onHide = () => {
      if (vaultRef.current?.settings.lockOnHide && document.visibilityState === "hidden") {
        lock();
      }
    };
    const onPageHide = () => {
      if (vaultRef.current?.settings.lockOnHide) {
        lock();
      }
    };
    document.addEventListener("visibilitychange", onHide);
    window.addEventListener("pagehide", onPageHide);
    return () => {
      events.forEach((event) => window.removeEventListener(event, bump));
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onHide);
      window.removeEventListener("pagehide", onPageHide);
    };
  }, [lock, screen, vault]);

  const applyOutcome = useCallback(
    async (outcome: Awaited<ReturnType<typeof syncAccountUnlocked>>) => {
      accountRef.current = outcome.account;
      setAccount(outcome.account);
      setOffline(outcome.offline);
      if (outcome.conflict) {
        setConflict(outcome.conflict);
        return;
      }
      if (outcome.vault) {
        vaultRef.current = outcome.vault;
        setVault(outcome.vault);
      }
    },
    [],
  );

  const persistVault = useCallback(
    async (mutate: (current: VaultData) => VaultData) => {
      try {
        await runExclusive(async () => {
          const key = keyRef.current;
          const currentAccount = accountRef.current;
          const currentVault = vaultRef.current;
          if (!key || !currentAccount || !currentVault) {
            throw new Error("Vault is locked");
          }
          const latest = await loadLatestVault(currentAccount, key, currentVault);
          const nextVault = prepareVaultSave(latest.vault, mutate(latest.vault));
          vaultRef.current = nextVault;
          setVault(nextVault);
          const cached = await encryptAndCache(latest.account, key, nextVault);
          accountRef.current = cached;
          setAccount(cached);
          try {
            const outcome = await syncAccountUnlocked(cached, key);
            await applyOutcome(outcome);
          } catch (err) {
            if (isCancelledWrite(err)) {
              return;
            }
            if (isAuthError(err)) {
              await handleAuthExpired();
              return;
            }
            setOffline(true);
          }
        });
      } catch (err) {
        if (!isCancelledWrite(err)) {
          throw err;
        }
      }
    },
    [applyOutcome, handleAuthExpired],
  );

  const refreshFromCloud = useCallback(async () => {
    await runExclusive(async () => {
      const currentAccount = accountRef.current;
      const key = keyRef.current;
      if (!currentAccount || !key || needsReauth) {
        return;
      }
      try {
        const outcome = await syncAccountUnlocked(currentAccount, key);
        await applyOutcome(outcome);
      } catch (err) {
        if (isCancelledWrite(err)) {
          return;
        }
        if (isAuthError(err)) {
          await handleAuthExpired();
          return;
        }
        setOffline(true);
      }
    });
  }, [applyOutcome, handleAuthExpired, needsReauth]);

  useEffect(() => {
    if (screen !== "vault") {
      return;
    }
    void refreshFromCloud();
    const onOnline = () => {
      void refreshFromCloud();
    };
    window.addEventListener("online", onOnline);
    const timer = window.setInterval(() => {
      void refreshFromCloud();
    }, 20000);
    return () => {
      window.removeEventListener("online", onOnline);
      window.clearInterval(timer);
    };
  }, [refreshFromCloud, screen]);

  useEffect(() => {
    return subscribeVaultUpdates((email) => {
      void (async () => {
        const current = accountRef.current;
        const key = keyRef.current;
        if (!current || !key || current.email !== email || screen !== "vault") {
          return;
        }
        const latest = await loadAccount(email);
        if (!latest) {
          return;
        }
        try {
          const nextVault = normalizeVault(await decryptVault(key, latest.vault));
          accountRef.current = latest;
          vaultRef.current = nextVault;
          setAccount(latest);
          setVault(nextVault);
        } catch {
          // Keep the current working copy if the other tab's blob cannot be opened.
        }
      })();
    });
  }, [screen]);

  async function finishOpenVault(
    stored: AccountRecord,
    key: CryptoKey,
    verifier: string,
    vaultData: VaultData,
  ) {
    resumeVaultWrites();
    // From here the session token can be read from, and written to, encrypted storage.
    setSessionTokenKey(key);
    const record = await revealSessionToken(stored);
    await saveAccount(record);
    accountRef.current = record;
    setAccount(record);
    setEncryptionKey(key);
    setAuthVerifier(verifier);
    const nextVault = pendingImport
      ? prepareVaultSave(vaultData, { ...pendingImport, settings: vaultData.settings })
      : vaultData;
    setVault(nextVault);
    vaultRef.current = nextVault;
    setPendingImport(null);
    // Without a session token nothing can sync, so ask for the master password again.
    setNeedsReauth(!record.sessionToken);
    setQuarantine(await loadQuarantine(record.email));
    markActive();
    setScreen("vault");
    if (pendingImport) {
      accountRef.current = record;
      keyRef.current = key;
      await persistVault(() => nextVault);
    }
  }

  async function handleRegister(email: string, password: string, inviteCode: string) {
    setBusy(true);
    setError("");
    try {
      const salt = generateSalt();
      const secrets = await deriveSecretsOffMainThread(password, salt, KDF_ITERATIONS);
      const vaultData = emptyVault();
      const blob = await encryptVault(secrets.encryptionKey, vaultData);
      const result = await registerAccount({
        email,
        salt: bytesToBase64(salt),
        kdfIterations: KDF_ITERATIONS,
        authVerifier: secrets.authVerifier,
        vault: blob,
        inviteCode: inviteCode.trim() || undefined,
      });
      const record: AccountRecord = {
        email: result.email,
        salt: result.salt,
        kdfIterations: result.kdfIterations,
        vault: { iv: result.vault.iv, ciphertext: result.vault.ciphertext },
        revision: result.vault.revision,
        updatedAt: result.vault.updatedAt,
        sessionToken: result.token,
        pendingSync: false,
        lastSyncedAt: new Date().toISOString(),
      };
      await finishOpenVault(record, secrets.encryptionKey, secrets.authVerifier, vaultData);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to create vault");
    } finally {
      setBusy(false);
    }
  }

  async function handleLogin(email: string, password: string) {
    setBusy(true);
    setError("");
    try {
      const params = await prelogin(email);
      const secrets = await deriveSecretsOffMainThread(
        password,
        base64ToBytes(params.salt),
        params.kdfIterations,
      );
      const result = await loginAccount({
        email,
        authVerifier: secrets.authVerifier,
      });
      const remoteVault = normalizeVault(await decryptVault(secrets.encryptionKey, result.vault));
      const remoteRecord: AccountRecord = {
        email: result.email,
        salt: result.salt,
        kdfIterations: result.kdfIterations,
        vault: { iv: result.vault.iv, ciphertext: result.vault.ciphertext },
        revision: result.vault.revision,
        updatedAt: result.vault.updatedAt,
        sessionToken: result.token,
        pendingSync: false,
        lastSyncedAt: new Date().toISOString(),
      };
      const local = await loadAccount(result.email);
      let localVault: VaultData | null = null;
      let localDecryptable: boolean | undefined;
      if (local?.pendingSync) {
        try {
          localVault = normalizeVault(await decryptVault(secrets.encryptionKey, local.vault));
          localDecryptable = true;
        } catch {
          localDecryptable = false;
        }
      }
      const decision = local
        ? decideLoginVault(local, result.vault, { localDecryptable })
        : { action: "use-remote" as const };
      if (decision.action === "quarantine" && local) {
        const kept = buildQuarantineRecord({
          email: result.email,
          vault: local.vault,
          revision: local.revision,
          updatedAt: local.updatedAt,
        });
        await saveQuarantine(kept);
        setQuarantine(kept);
        setPendingCloudOpen({
          record: remoteRecord,
          vault: remoteVault,
          key: secrets.encryptionKey,
          verifier: secrets.authVerifier,
        });
        setEncryptionKey(secrets.encryptionKey);
        setAuthVerifier(secrets.authVerifier);
        return;
      }
      if (decision.action === "conflict" && local && localVault) {
        setLoginConflict({
          local: { ...local, sessionToken: result.token, salt: result.salt, kdfIterations: result.kdfIterations },
          remote: remoteRecord,
          vault: localVault,
          remoteVault,
        });
        setEncryptionKey(secrets.encryptionKey);
        setAuthVerifier(secrets.authVerifier);
        return;
      }
      if (decision.action === "keep-local-and-push" && local && localVault) {
        const record: AccountRecord = {
          ...local,
          salt: result.salt,
          kdfIterations: result.kdfIterations,
          sessionToken: result.token,
          pendingSync: true,
        };
        await finishOpenVault(record, secrets.encryptionKey, secrets.authVerifier, localVault);
        accountRef.current = record;
        keyRef.current = secrets.encryptionKey;
        await persistVault(() => localVault);
        return;
      }
      await finishOpenVault(remoteRecord, secrets.encryptionKey, secrets.authVerifier, remoteVault);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to sign in");
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlock(password: string) {
    if (!account) return;
    setBusy(true);
    setError("");
    try {
      const secrets = await deriveSecretsOffMainThread(
        password,
        base64ToBytes(account.salt),
        account.kdfIterations,
      );
      const vaultData = normalizeVault(await decryptVault(secrets.encryptionKey, account.vault));
      await finishOpenVault(account, secrets.encryptionKey, secrets.authVerifier, vaultData);
    } catch {
      setError("Unable to unlock. Check the master password.");
    } finally {
      setBusy(false);
    }
  }

  async function turnOffQuickUnlock(email: string) {
    try {
      await deleteQuickUnlock(email);
    } catch {
      // The stored copy is useless without the device passkey, so a failed delete is not a leak.
    }
    setQuickUnlockRecord(null);
  }

  async function handleQuickUnlock() {
    if (!account || !quickUnlockRecord) return;
    setBusy(true);
    setError("");
    try {
      const secrets = await quickUnlock(quickUnlockRecord);
      let vaultData: VaultData;
      try {
        vaultData = normalizeVault(await decryptVault(secrets.encryptionKey, account.vault));
      } catch {
        // The vault was re-encrypted since quick unlock was set up, for example after a master
        // password change. The stored key is no longer the vault's key.
        throw new QuickUnlockError(
          "Quick unlock is out of date on this device. Use the master password, then turn it on again in Settings.",
          true,
        );
      }
      await finishOpenVault(account, secrets.encryptionKey, secrets.authVerifier, vaultData);
    } catch (err) {
      if (err instanceof QuickUnlockError && err.stale) {
        await turnOffQuickUnlock(account.email);
      }
      setError(err instanceof Error ? err.message : "Quick unlock failed. Use the master password.");
    } finally {
      setBusy(false);
    }
  }

  async function handleReauth() {
    if (!account) return;
    setBusy(true);
    setError("");
    try {
      const secrets = await deriveSecretsOffMainThread(
        reauthPassword,
        base64ToBytes(account.salt),
        account.kdfIterations,
      );
      if (authVerifier && secrets.authVerifier !== authVerifier) {
        throw new Error("Master password is incorrect");
      }
      const result = await loginAccount({
        email: account.email,
        authVerifier: secrets.authVerifier,
      });
      const next = { ...account, sessionToken: result.token };
      await saveAccount(next);
      setAccount(next);
      accountRef.current = next;
      setNeedsReauth(false);
      setReauthPassword("");
      markActive();
      await refreshFromCloud();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to sign in again");
    } finally {
      setBusy(false);
    }
  }

  async function switchAccount() {
    const token = accountRef.current?.sessionToken;
    if (token) {
      try {
        await logoutAccount(token);
      } catch {
        // Sign-out still continues if the server cannot be reached.
      }
    }
    suspendVaultWrites();
    await drainExclusive();
    const signedOut = accountRef.current?.email;
    if (signedOut) {
      await turnOffQuickUnlock(signedOut);
    }
    await deactivateActiveAccount();
    lock();
    setAccount(null);
    setVault(null);
    setQuarantine(null);
    setPendingCloudOpen(null);
    setScreen("welcome");
  }

  async function copyValue(label: string, value: string) {
    if (!value || !vault) return;
    await copySecret(value, vault.settings.clipboardClearSeconds);
    showToast(
      vault.settings.clipboardClearSeconds
        ? `${label} copied · clears in ${vault.settings.clipboardClearSeconds}s, or when you return to Lockwell`
        : `${label} copied`,
    );
  }

  const visibleItems = useMemo(
    () => (vault && filter !== "trash" ? filterItems(vault.items, query, filter) : []),
    [filter, query, vault],
  );
  const selected = vault?.items.find((item) => item.id === selectedId) ?? null;
  const categories = vault ? collectCategories(vault.items) : [];

  if (screen === "boot") {
    return (
      <div className="auth-page">
        <div className="auth-card">Opening Lockwell…</div>
      </div>
    );
  }

  if (screen === "welcome") {
    return (
      <WelcomeView
        offlineHint={offline}
        onLogin={() => {
          setError("");
          setScreen("login");
        }}
        onRegister={() => {
          setError("");
          setScreen("register");
        }}
        onRecover={() => {
          setError("");
          setScreen("recover");
        }}
        onRestoreBackup={() => {
          setError("");
          setScreen("restore");
        }}
      />
    );
  }

  if (screen === "register") {
    return (
      <RegisterView
        busy={busy}
        error={error}
        onBack={() => setScreen("welcome")}
        onSubmit={(email, password, inviteCode) => void handleRegister(email, password, inviteCode)}
      />
    );
  }

  if (screen === "login") {
    return (
      <>
        <LoginView
          busy={busy}
          error={error}
          onBack={() => setScreen("welcome")}
          onSubmit={(email, password) => void handleLogin(email, password)}
        />
        {pendingCloudOpen && quarantine ? (
          <div className="modal-backdrop">
            <div className="modal stack">
              <h2 style={{ margin: 0, fontFamily: "var(--serif)" }}>Unsynced local copy kept</h2>
              <p>
                This device has unsynced encrypted data that this master password could not open.
                Lockwell kept that copy and did not delete it. Download the encrypted file before
                continuing with the cloud vault.
              </p>
              <button
                className="btn btn-primary"
                type="button"
                onClick={() =>
                  downloadJson(
                    `lockwell-quarantine-${quarantine.email}-${quarantine.quarantinedAt.slice(0, 10)}.json`,
                    quarantine,
                  )
                }
              >
                Download encrypted copy
              </button>
              <button
                className="btn"
                type="button"
                onClick={() => {
                  void (async () => {
                    const pending = pendingCloudOpen;
                    setPendingCloudOpen(null);
                    await finishOpenVault(pending.record, pending.key, pending.verifier, pending.vault);
                  })();
                }}
              >
                Continue with cloud vault
              </button>
            </div>
          </div>
        ) : null}
        {loginConflict ? (
          <div className="modal-backdrop">
            <div className="modal stack">
              <h2 style={{ margin: 0, fontFamily: "var(--serif)" }}>Unsynced changes on this device</h2>
              <p>
                This device has encrypted edits that never reached the server, and the cloud copy also
                changed. Choose which copy to keep. The other copy will not be discarded until you
                choose.
              </p>
              <button
                className="btn btn-primary"
                type="button"
                onClick={() => {
                  void (async () => {
                    if (!encryptionKey || !authVerifier) return;
                    const record = { ...loginConflict.local, pendingSync: true };
                    setLoginConflict(null);
                    await finishOpenVault(record, encryptionKey, authVerifier, loginConflict.vault);
                    accountRef.current = record;
                    keyRef.current = encryptionKey;
                    await persistVault(() => loginConflict.vault);
                  })();
                }}
              >
                Keep this device
              </button>
              <button
                className="btn"
                type="button"
                onClick={() => {
                  void (async () => {
                    if (!encryptionKey || !authVerifier) return;
                    const remote = loginConflict.remote;
                    const remoteVault = loginConflict.remoteVault;
                    setLoginConflict(null);
                    await finishOpenVault(remote, encryptionKey, authVerifier, remoteVault);
                  })();
                }}
              >
                Keep cloud copy
              </button>
            </div>
          </div>
        ) : null}
      </>
    );
  }

  if (screen === "recover") {
    return (
      <RecoverView
        busy={busy}
        error={error}
        onBack={() => setScreen("welcome")}
        onSubmit={(input) => {
          void (async () => {
            setBusy(true);
            setError("");
            try {
              let recovered: VaultData;
              let recoverySecrets: Awaited<ReturnType<typeof deriveRecoverySecrets>>;
              if (input.kitFile) {
                const kit = assertRecoveryKit(JSON.parse(await input.kitFile.text()) as unknown);
                // Kit files written by older versions also held the key. New ones never do.
                const recoveryKey = input.recoveryKey || kit.recoveryKey || "";
                recoverySecrets = await deriveRecoverySecrets(
                  recoveryKey,
                  base64ToBytes(kit.kdf.salt),
                  kit.kdf.iterations,
                );
                recovered = normalizeVault(
                  await decryptVault(recoverySecrets.encryptionKey, {
                    iv: kit.cipher.iv,
                    ciphertext: kit.cipher.ciphertext,
                  }),
                );
              } else {
                const params = await recoveryPrelogin(input.email);
                recoverySecrets = await deriveRecoverySecrets(
                  input.recoveryKey,
                  base64ToBytes(params.salt),
                  params.kdfIterations,
                );
                let stored;
                try {
                  // The server releases the encrypted copy only after the key is proven.
                  stored = await fetchRecoveryVault({
                    email: input.email,
                    recoveryVerifier: recoverySecrets.authVerifier,
                  });
                } catch (fetchError) {
                  if (isAuthError(fetchError)) {
                    throw new Error(
                      "That email and recovery key do not match a recovery kit stored online. Check both, or add the downloaded kit file.",
                    );
                  }
                  throw fetchError;
                }
                recovered = normalizeVault(
                  await decryptVault(recoverySecrets.encryptionKey, {
                    iv: stored.iv,
                    ciphertext: stored.ciphertext,
                  }),
                );
              }
              const salt = generateSalt();
              const secrets = await deriveSecretsOffMainThread(input.newPassword, salt, KDF_ITERATIONS);
              const blob = await encryptVault(secrets.encryptionKey, recovered);
              try {
                const result = await recoverAccount({
                  email: input.email,
                  recoveryVerifier: recoverySecrets.authVerifier,
                  newSalt: bytesToBase64(salt),
                  newKdfIterations: KDF_ITERATIONS,
                  newAuthVerifier: secrets.authVerifier,
                  vault: blob,
                });
                const record: AccountRecord = {
                  email: result.email,
                  salt: result.salt,
                  kdfIterations: result.kdfIterations,
                  vault: { iv: result.vault.iv, ciphertext: result.vault.ciphertext },
                  revision: result.vault.revision,
                  updatedAt: result.vault.updatedAt,
                  sessionToken: result.token,
                  pendingSync: false,
                  lastSyncedAt: new Date().toISOString(),
                };
                await finishOpenVault(record, secrets.encryptionKey, secrets.authVerifier, recovered);
              } catch (recoverError) {
                if (!input.kitFile) {
                  throw recoverError;
                }
                const record: AccountRecord = {
                  email: input.email.trim().toLowerCase(),
                  salt: bytesToBase64(salt),
                  kdfIterations: KDF_ITERATIONS,
                  vault: blob,
                  revision: 1,
                  updatedAt: new Date().toISOString(),
                  sessionToken: null,
                  pendingSync: true,
                  lastSyncedAt: null,
                };
                await finishOpenVault(record, secrets.encryptionKey, secrets.authVerifier, recovered);
                setNeedsReauth(true);
              }
            } catch (err) {
              setError(err instanceof Error ? err.message : "Unable to recover vault");
            } finally {
              setBusy(false);
            }
          })();
        }}
      />
    );
  }

  if (screen === "restore") {
    return (
      <RestoreBackupView
        busy={busy}
        error={error}
        onBack={() => setScreen("welcome")}
        onSubmit={(file, password) => {
          void (async () => {
            setBusy(true);
            setError("");
            try {
              const parsed = assertEncryptedBackup(JSON.parse(await file.text()) as unknown);
              const imported = normalizeVault(await openEncryptedBackup(password, parsed));
              setPendingImport(imported);
              setScreen("login");
              setError("Backup decrypted. Sign in to save it into your vault.");
            } catch (err) {
              setError(err instanceof Error ? err.message : "Unable to restore backup");
            } finally {
              setBusy(false);
            }
          })();
        }}
      />
    );
  }

  if (screen === "unlock" && account) {
    return (
      <UnlockView
        email={account.email}
        busy={busy}
        error={error}
        offline={offline}
        onUnlock={(password) => void handleUnlock(password)}
        onQuickUnlock={quickUnlockRecord ? () => void handleQuickUnlock() : undefined}
        onSwitchAccount={() => {
          void switchAccount();
        }}
      />
    );
  }

  if (!vault || !account) {
    return null;
  }

  return (
    <div className="app-shell vault-layout">
      <header className="topbar">
        <div className="brand-lockup desktop-only">
          <div className="brand-mark">L</div>
          <strong>Lockwell</strong>
        </div>
        <div className="brand-lockup mobile-brand mobile-only">
          <div className="brand-mark">L</div>
        </div>
        <div className="search">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <circle cx="11" cy="11" r="7" stroke="currentColor" strokeWidth="2" />
            <path d="M20 20l-3.5-3.5" stroke="currentColor" strokeWidth="2" />
          </svg>
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search vault"
            aria-label="Search vault"
          />
        </div>
        <span className={`sync-pill ${conflict ? "conflict" : needsReauth ? "conflict" : offline ? "offline" : ""}`}>
          <span className="desktop-only">
            {conflict
              ? "Sync conflict"
              : needsReauth
                ? "Sign in again to sync"
                : offline
                  ? "Offline · encrypted cache"
                  : account.pendingSync
                    ? "Encrypted locally · syncing"
                    : "Encrypted locally · synced"}
          </span>
          <span className="mobile-only">
            {conflict ? "Conflict" : needsReauth ? "Sign in" : offline ? "Offline" : account.pendingSync ? "Syncing" : "Encrypted"}
          </span>
        </span>
        <button className="btn desktop-only" type="button" onClick={() => setEditorItem(null)}>
          New
        </button>
        <button className="btn btn-icon" type="button" onClick={() => setShowGenerator(true)} aria-label="Generator">
          ⌁
        </button>
        <button className="btn btn-icon" type="button" onClick={() => setShowSettings(true)} aria-label="Settings">
          ⚙
        </button>
        <button className="btn lock-btn" type="button" onClick={lock}>
          Lock
        </button>
      </header>

      <aside className="sidebar stack">
        <button className={`nav-btn ${filter === "all" ? "active" : ""}`} onClick={() => setFilter("all")}>
          All items
        </button>
        <button
          className={`nav-btn ${filter === "favorites" ? "active" : ""}`}
          onClick={() => setFilter("favorites")}
        >
          Favorites
        </button>
        <button className={`nav-btn ${filter === "login" ? "active" : ""}`} onClick={() => setFilter("login")}>
          Logins
        </button>
        <button className={`nav-btn ${filter === "note" ? "active" : ""}`} onClick={() => setFilter("note")}>
          Secure notes
        </button>
        <button className={`nav-btn ${filter === "trash" ? "active" : ""}`} onClick={() => setFilter("trash")}>
          Recycle bin
        </button>
        <button className="nav-btn" type="button" onClick={() => setShowHistory(true)}>
          Version history
        </button>
        <div className="tiny muted" style={{ padding: "8px 12px 0" }}>
          Categories
        </div>
        {categories.map((category) => (
          <button
            key={category}
            className={`nav-btn ${filter === category ? "active" : ""}`}
            onClick={() => setFilter(category)}
          >
            {category}
          </button>
        ))}
        <div className="banner tiny">
          Vault contents are encrypted in this browser before sync. The server never sees titles,
          URLs, or passwords.
        </div>
      </aside>

      <section className="list-pane">
        {quarantine ? (
          <div className="banner warn" style={{ margin: 12 }}>
            An unsynced encrypted copy from this device could not be opened and was kept, not deleted.
            Download it so nothing is lost.
            <div className="row wrap" style={{ marginTop: 8 }}>
              <button
                className="btn"
                type="button"
                onClick={() =>
                  downloadJson(
                    `lockwell-quarantine-${quarantine.email}-${quarantine.quarantinedAt.slice(0, 10)}.json`,
                    quarantine,
                  )
                }
              >
                Download encrypted copy
              </button>
            </div>
          </div>
        ) : null}
        {recoveryReminder(vault).show ? (
          <div className="banner warn" style={{ margin: 12 }}>
            {recoveryReminder(vault).message}
            <div className="row wrap" style={{ marginTop: 8 }}>
              <button className="btn" type="button" onClick={() => setShowSettings(true)}>
                Open recovery kit settings
              </button>
              <button
                className="btn btn-ghost"
                type="button"
                onClick={() => {
                  const fingerprint = vaultChangeFingerprint(vault.items);
                  void persistVault((current) => ({
                    ...current,
                    settings: {
                      ...current.settings,
                      recoveryReminderDismissedFingerprint: fingerprint,
                      recoveryReminderDismissedAt: new Date().toISOString(),
                    },
                  }));
                }}
              >
                Dismiss
              </button>
            </div>
          </div>
        ) : null}
        {needsReauth ? (
          <div className="banner warn" style={{ margin: 12 }}>
            Your sign-in session expired. The vault stays unlocked on this device. Sign in again to
            resume sync.
            <div className="row" style={{ marginTop: 8 }}>
              <input
                type="password"
                value={reauthPassword}
                onChange={(event) => setReauthPassword(event.target.value)}
                placeholder="Master password"
                aria-label="Master password to resume sync"
              />
              <button className="btn btn-primary" type="button" disabled={busy} onClick={() => void handleReauth()}>
                Resume sync
              </button>
            </div>
            {error ? <div className="tiny">{error}</div> : null}
          </div>
        ) : null}
        <div className="chip-row">
          {(["all", "favorites", "login", "note", "trash"] as const).map((value) => (
            <button
              key={value}
              className={`chip ${filter === value ? "active" : ""}`}
              onClick={() => setFilter(value)}
            >
              {value === "all"
                ? "All"
                : value === "favorites"
                  ? "Favorites"
                  : value === "login"
                    ? "Logins"
                    : value === "note"
                      ? "Notes"
                      : "Trash"}
            </button>
          ))}
          <button className="chip" type="button" onClick={() => setShowHistory(true)}>
            History
          </button>
        </div>
        <div className="item-list">
          {filter === "trash" ? (
            vault.trash.length === 0 ? (
              <div className="empty">Recycle bin is empty. Deleted items stay here for 30 days.</div>
            ) : (
              vault.trash.map((entry) => (
                <div key={entry.item.id} className="item-card trash-card">
                  <div className="avatar">{entry.item.title.slice(0, 1).toUpperCase() || "?"}</div>
                  <div>
                    <h3>{entry.item.title}</h3>
                    <p>Deleted {new Date(entry.deletedAt).toLocaleString()}</p>
                    <div className="row wrap trash-actions">
                      <button
                        className="btn"
                        type="button"
                        onClick={() => void persistVault((current) => restoreTrashItem(current, entry.item.id))}
                      >
                        Restore
                      </button>
                      <button
                        className="btn btn-danger"
                        type="button"
                        onClick={() => void persistVault((current) => purgeTrashItem(current, entry.item.id))}
                      >
                        Delete forever
                      </button>
                    </div>
                  </div>
                </div>
              ))
            )
          ) : visibleItems.length === 0 ? (
            <div className="empty">No items match this view. Add a login or secure note.</div>
          ) : (
            visibleItems.map((item) => (
              <button
                key={item.id}
                className={`item-card ${selected?.id === item.id ? "active" : ""}`}
                onClick={() => {
                  setSelectedId(item.id);
                  setRevealPassword(false);
                }}
              >
                <div className="avatar">{item.title.slice(0, 1).toUpperCase() || "?"}</div>
                <div>
                  <h3>
                    {item.favorite ? "★ " : ""}
                    {item.title}
                  </h3>
                  <p>
                    {isLoginItem(item)
                      ? item.username || item.url || "Login"
                      : "Secure note"}
                  </p>
                </div>
                <span className="tiny muted">{item.category}</span>
              </button>
            ))
          )}
        </div>
      </section>

      <section className={`detail-pane ${selected ? "open" : ""}`}>
        {selected ? (
          <div className="stack">
            <div className="spread">
              <button className="btn btn-ghost mobile-only" type="button" onClick={() => setSelectedId(null)}>
                Back
              </button>
              <div className="row">
                <button
                  className="btn"
                  type="button"
                  onClick={() => void persistVault((current) => toggleFavorite(current, selected.id))}
                >
                  {selected.favorite ? "Unfavorite" : "Favorite"}
                </button>
                <button className="btn" type="button" onClick={() => setEditorItem(selected)}>
                  Edit
                </button>
              </div>
            </div>
            <h2 style={{ fontFamily: "var(--serif)", fontSize: "1.8rem" }}>{selected.title}</h2>
            <div className="tiny muted">
              {selected.category}
              {selected.tags.length ? ` · ${selected.tags.join(", ")}` : ""}
            </div>
            {isLoginItem(selected) ? (
              <>
                {selected.url ? (
                  <div className="stack">
                    <div className="tiny muted">Website</div>
                    {safeHttpUrl(selected.url) ? (
                      <a href={safeHttpUrl(selected.url)!} target="_blank" rel="noreferrer">
                        {selected.url}
                      </a>
                    ) : (
                      <div>{selected.url}</div>
                    )}
                  </div>
                ) : null}
                <div className="stack">
                  <div className="tiny muted">Username</div>
                  <div className="secret-row">
                    <div>{selected.username || "—"}</div>
                    <button className="btn" type="button" onClick={() => void copyValue("Username", selected.username)}>
                      Copy
                    </button>
                  </div>
                </div>
                <div className="stack">
                  <div className="tiny muted">Password</div>
                  <div className="secret-row">
                    <div className="mono">{revealPassword ? selected.password : "••••••••••••"}</div>
                    <button className="btn" type="button" onClick={() => setRevealPassword((value) => !value)}>
                      {revealPassword ? "Hide" : "Show"}
                    </button>
                    <button className="btn" type="button" onClick={() => void copyValue("Password", selected.password)}>
                      Copy
                    </button>
                  </div>
                </div>
                {selected.passwordHistory.length ? (
                  <div className="stack">
                    <div className="tiny muted">Previous passwords</div>
                    <div className="tiny muted">{PASSWORD_HISTORY_LIMIT_TEXT}</div>
                    {selected.passwordHistory.map((entry) => (
                      <div key={`${entry.changedAt}-${entry.password}`} className="secret-row">
                        <div className="mono">{revealPassword ? entry.password : "••••••••••••"}</div>
                        <button
                          className="btn"
                          type="button"
                          onClick={() => void copyValue("Previous password", entry.password)}
                        >
                          Copy
                        </button>
                      </div>
                    ))}
                  </div>
                ) : null}
                <TotpBadge secret={selected.totpSecret} onCopy={(code) => void copyValue("TOTP code", code)} />
                {selected.notes ? (
                  <div className="stack">
                    <div className="tiny muted">Notes</div>
                    <div>{selected.notes}</div>
                  </div>
                ) : null}
              </>
            ) : (
              <div className="stack">
                <div className="tiny muted">Secure note</div>
                <div style={{ whiteSpace: "pre-wrap" }}>{selected.content}</div>
                <button className="btn" type="button" onClick={() => void copyValue("Note", selected.content)}>
                  Copy note
                </button>
              </div>
            )}
            <button
              className="btn btn-danger"
              type="button"
              onClick={() => {
                if (window.confirm("Move this item to the recycle bin for 30 days?")) {
                  void persistVault((current) => deleteItem(current, selected.id));
                  setSelectedId(null);
                }
              }}
            >
              Delete
            </button>
          </div>
        ) : (
          <div className="empty">Select an item to view details.</div>
        )}
      </section>

      <button className="fab" type="button" onClick={() => setEditorItem(null)} aria-label="Add item">
        +
      </button>

      {editorItem !== undefined ? (
        <ItemEditor
          item={editorItem}
          onClose={() => setEditorItem(undefined)}
          onSave={(item) => {
            void persistVault((current) => upsertItem(current, item));
            setSelectedId(item.id);
            setEditorItem(undefined);
          }}
        />
      ) : null}

      {showGenerator ? <GeneratorModal onClose={() => setShowGenerator(false)} /> : null}

      {showHistory ? (
        <HistoryModal
          history={vault.history}
          compacted={vault.historyCompacted}
          onClose={() => setShowHistory(false)}
          onRestore={(snapshotId) => {
            void persistVault((current) => restoreSnapshot(current, snapshotId));
            setShowHistory(false);
          }}
        />
      ) : null}

      {showSettings ? (
        <SettingsModal
          email={account.email}
          settings={vault.settings}
          onClose={() => setShowSettings(false)}
          onSaveSettings={(settings: VaultSettings) => {
            saveThemePreference(settings.theme);
            applyTheme(settings.theme);
            void persistVault((current) => ({
              ...current,
              settings: {
                ...settings,
                recoveryKitCreatedAt: current.settings.recoveryKitCreatedAt,
                recoveryKitFingerprint: current.settings.recoveryKitFingerprint,
                recoveryReminderDismissedFingerprint: current.settings.recoveryReminderDismissedFingerprint,
                recoveryReminderDismissedAt: current.settings.recoveryReminderDismissedAt,
              },
            }));
          }}
          onChangePassword={async (currentPassword, nextPassword) => {
            if (!account.sessionToken || !authVerifier) {
              throw new Error("Sign in online to change the master password");
            }
            const current = await deriveSecretsOffMainThread(
              currentPassword,
              base64ToBytes(account.salt),
              account.kdfIterations,
            );
            if (current.authVerifier !== authVerifier) {
              throw new Error("Current master password is incorrect");
            }
            const salt = generateSalt();
            const next = await deriveSecretsOffMainThread(nextPassword, salt, KDF_ITERATIONS);
            // Hold the vault lock so no save or sync can slip in between reading the vault and
            // replacing it, and re-encrypt the newest copy rather than what this screen last drew.
            await runExclusive(async () => {
              const currentAccount = accountRef.current;
              const currentKey = keyRef.current;
              const currentVault = vaultRef.current;
              if (!currentAccount?.sessionToken || !currentKey || !currentVault) {
                throw new Error("Sign in online to change the master password");
              }
              const latest = await loadLatestVault(currentAccount, currentKey, currentVault);
              if (latest.account.pendingSync) {
                throw new Error(
                  "This device has changes that have not synced yet. Wait for sync to finish, then try again.",
                );
              }
              const blob = await encryptVault(next.encryptionKey, latest.vault);
              const result = await changeRemotePassword(currentAccount.sessionToken, {
                authVerifier: current.authVerifier,
                newSalt: bytesToBase64(salt),
                newKdfIterations: KDF_ITERATIONS,
                newAuthVerifier: next.authVerifier,
                vault: blob,
                expectedRevision: latest.account.revision,
              });
              const record: AccountRecord = {
                email: result.email,
                salt: result.salt,
                kdfIterations: result.kdfIterations,
                vault: { iv: result.vault.iv, ciphertext: result.vault.ciphertext },
                revision: result.vault.revision,
                updatedAt: result.vault.updatedAt,
                sessionToken: result.token,
                pendingSync: false,
                lastSyncedAt: new Date().toISOString(),
              };
              // The new session token is stored under the new key.
              setSessionTokenKey(next.encryptionKey);
              await saveAccount(record);
              accountRef.current = record;
              keyRef.current = next.encryptionKey;
              vaultRef.current = latest.vault;
              setAccount(record);
              setVault(latest.vault);
              setEncryptionKey(next.encryptionKey);
              setAuthVerifier(next.authVerifier);
              // The stored quick-unlock copy holds the old vault key, so it no longer opens anything.
              await turnOffQuickUnlock(record.email);
            });
          }}
          quickUnlockSupported={quickUnlockSupported}
          quickUnlockEnabled={Boolean(quickUnlockRecord)}
          onEnableQuickUnlock={async (password) => {
            const derived = await deriveRawSecretsOffMainThread(
              password,
              base64ToBytes(account.salt),
              account.kdfIterations,
            );
            try {
              if (derived.authVerifier !== authVerifier) {
                throw new Error("Master password is incorrect");
              }
              const record = await enableQuickUnlock({
                email: account.email,
                vaultKeyRaw: derived.encryptionKeyRaw,
                authVerifier: derived.authVerifier,
              });
              await saveQuickUnlock(record);
              setQuickUnlockRecord(record);
            } finally {
              wipeBytes(derived.encryptionKeyRaw);
            }
          }}
          onDisableQuickUnlock={async () => {
            await turnOffQuickUnlock(account.email);
          }}
          onExport={async (password) => {
            const check = await deriveSecretsOffMainThread(
              password,
              base64ToBytes(account.salt),
              account.kdfIterations,
            );
            if (check.authVerifier !== authVerifier) {
              throw new Error("Master password is incorrect");
            }
            const backup = await createEncryptedBackup(password, vault, KDF_ITERATIONS);
            downloadJson(`lockwell-backup-${new Date().toISOString().slice(0, 10)}.json`, backup);
          }}
          onImport={async (file, password) => {
            const parsed = assertEncryptedBackup(JSON.parse(await file.text()) as unknown);
            const imported = normalizeVault(await openEncryptedBackup(password, parsed));
            await persistVault((current) => ({
              ...imported,
              settings: { ...current.settings, ...imported.settings },
            }));
          }}
          onCreateRecoveryKit={async (password) => {
            const check = await deriveSecretsOffMainThread(
              password,
              base64ToBytes(account.salt),
              account.kdfIterations,
            );
            if (check.authVerifier !== authVerifier) {
              throw new Error("Master password is incorrect");
            }
            const { kit, recoveryKey, secrets, salt } = await createRecoveryKit(account.email, vault);
            if (account.sessionToken) {
              await saveRecoveryEnvelope(account.sessionToken, {
                currentAuthVerifier: check.authVerifier,
                salt: bytesToBase64(salt),
                kdfIterations: KDF_ITERATIONS,
                authVerifier: secrets.authVerifier,
                vault: { iv: kit.cipher.iv, ciphertext: kit.cipher.ciphertext },
              });
            }
            // The file holds only the encrypted copy. The key is shown on screen for the user to
            // print or write down, and is never written to disk next to the file it unlocks.
            downloadJson(`lockwell-recovery-kit-${new Date().toISOString().slice(0, 10)}.json`, kit);
            try {
              await persistVault((current) => {
                const fingerprint = vaultChangeFingerprint(current.items);
                return {
                  ...current,
                  settings: {
                    ...current.settings,
                    recoveryKitCreatedAt: kit.createdAt,
                    recoveryKitFingerprint: fingerprint,
                    recoveryReminderDismissedFingerprint: fingerprint,
                    recoveryReminderDismissedAt: kit.createdAt,
                  },
                };
              });
            } catch {
              // The kit already exists and the old key is already replaced, so the key must still
              // be shown. Only the "kit is up to date" reminder state failed to save.
            }
            return {
              recoveryKey,
              print: () => {
                const printed = window.open("", "_blank");
                if (!printed) {
                  return false;
                }
                printed.document.write(recoveryKitPrintHtml(kit, recoveryKey));
                printed.document.close();
                printed.focus();
                printed.print();
                return true;
              },
            };
          }}
          onInstall={() => {
            setShowSettings(false);
            setShowInstall(true);
          }}
          onLogout={() => {
            void switchAccount();
          }}
          onForget={() => {
            if (window.confirm("Remove the cached encrypted vault from this device?")) {
              void (async () => {
                suspendVaultWrites();
                await drainExclusive();
                await forgetDevice();
                setQuickUnlockRecord(null);
                lock();
                setAccount(null);
                setScreen("welcome");
              })();
            }
          }}
        />
      ) : null}

      {showInstall ? (
        <InstallModal
          canPrompt={Boolean(installEvent)}
          onClose={() => setShowInstall(false)}
          onInstall={() => {
            void installEvent?.prompt();
            setShowInstall(false);
          }}
        />
      ) : null}

      {conflict ? (
        <div className="modal-backdrop">
          <div className="modal stack">
            <h2 style={{ margin: 0, fontFamily: "var(--serif)" }}>Sync conflict</h2>
            <p>
              Another device saved a newer encrypted vault (revision {conflict.revision}). Choose
              which copy to keep. The other copy will be replaced.
            </p>
            <button
              className="btn btn-primary"
              type="button"
              onClick={() => {
                void (async () => {
                  if (!encryptionKey) return;
                  const outcome = await resolveConflictKeepLocal(account, conflict, encryptionKey);
                  await applyOutcome(outcome);
                  setConflict(outcome.conflict);
                })();
              }}
            >
              Keep this device
            </button>
            <button
              className="btn"
              type="button"
              onClick={() => {
                void (async () => {
                  if (!encryptionKey) return;
                  const outcome = await resolveConflictKeepRemote(account, conflict, encryptionKey);
                  await applyOutcome(outcome);
                  setConflict(null);
                })();
              }}
            >
              Keep cloud copy
            </button>
          </div>
        </div>
      ) : null}

      {toast ? (
        <div
          className="banner"
          style={{ position: "fixed", left: 16, right: 16, bottom: 16, zIndex: 30 }}
        >
          {toast}
        </div>
      ) : null}
    </div>
  );
}
