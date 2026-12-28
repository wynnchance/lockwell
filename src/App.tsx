import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { GeneratorModal } from "./components/GeneratorModal";
import { InstallModal } from "./components/InstallModal";
import { ItemEditor } from "./components/ItemEditor";
import { SettingsModal } from "./components/SettingsModal";
import { TotpBadge } from "./components/TotpBadge";
import {
  LoginView,
  RegisterView,
  UnlockView,
  WelcomeView,
} from "./components/AuthViews";
import {
  changeRemotePassword,
  loginAccount,
  logoutAccount,
  prelogin,
  registerAccount,
} from "./lib/api";
import { copySecret } from "./lib/clipboard";
import {
  createEncryptedBackup,
  decryptVault,
  encryptVault,
  generateSalt,
  openEncryptedBackup,
} from "./lib/crypto";
import { base64ToBytes, bytesToBase64 } from "./lib/encoding";
import {
  clearActiveSession,
  forgetDevice,
  loadActiveAccount,
  saveAccount,
} from "./lib/idb";
import { deriveSecretsOffMainThread, terminateKdfWorker } from "./lib/sessionCrypto";
import {
  encryptAndCache,
  resolveConflictKeepLocal,
  resolveConflictKeepRemote,
  syncAccount,
} from "./lib/syncEngine";
import { applyTheme, loadThemePreference, saveThemePreference } from "./lib/theme";
import {
  KDF_ITERATIONS,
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
  safeHttpUrl,
  toggleFavorite,
  upsertItem,
  type VaultFilter,
} from "./lib/vault";

type Screen = "boot" | "welcome" | "login" | "register" | "unlock" | "vault";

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
  const [conflict, setConflict] = useState<RemoteVault | null>(null);
  const [offline, setOffline] = useState(!navigator.onLine);
  const [toast, setToast] = useState("");
  const [revealPassword, setRevealPassword] = useState(false);
  const [installEvent, setInstallEvent] = useState<BeforeInstallPromptEvent | null>(null);
  const lastActivity = useRef(Date.now());
  const vaultRef = useRef<VaultData | null>(null);
  const keyRef = useRef<CryptoKey | null>(null);
  const accountRef = useRef<AccountRecord | null>(null);

  vaultRef.current = vault;
  keyRef.current = encryptionKey;
  accountRef.current = account;

  const lock = useCallback(() => {
    setVault(null);
    setEncryptionKey(null);
    setAuthVerifier(null);
    setSelectedId(null);
    setEditorItem(undefined);
    setShowGenerator(false);
    setShowSettings(false);
    setRevealPassword(false);
    terminateKdfWorker();
    if (accountRef.current) {
      setScreen("unlock");
    }
  }, []);

  const showToast = useCallback((message: string) => {
    setToast(message);
    window.setTimeout(() => setToast(""), 2200);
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
    return () => {
      events.forEach((event) => window.removeEventListener(event, bump));
      window.clearInterval(timer);
    };
  }, [lock, screen, vault]);

  const persistVault = useCallback(
    async (nextVault: VaultData) => {
      const key = keyRef.current;
      const currentAccount = accountRef.current;
      if (!key || !currentAccount) {
        throw new Error("Vault is locked");
      }
      setVault(nextVault);
      const cached = await encryptAndCache(currentAccount, key, nextVault);
      setAccount(cached);
      const outcome = await syncAccount(cached);
      setAccount(outcome.account);
      setOffline(outcome.offline);
      if (outcome.conflict) {
        setConflict(outcome.conflict);
      }
    },
    [],
  );

  const refreshFromCloud = useCallback(async () => {
    const currentAccount = accountRef.current;
    const key = keyRef.current;
    if (!currentAccount || !key) {
      return;
    }
    try {
      const outcome = await syncAccount(currentAccount);
      setAccount(outcome.account);
      setOffline(outcome.offline);
      if (outcome.conflict) {
        setConflict(outcome.conflict);
        return;
      }
      if (
        outcome.account.vault.ciphertext !== currentAccount.vault.ciphertext ||
        outcome.account.revision !== currentAccount.revision
      ) {
        const decrypted = normalizeVault(await decryptVault(key, outcome.account.vault));
        setVault(decrypted);
      }
    } catch {
      setOffline(true);
    }
  }, []);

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

  async function handleRegister(email: string, password: string) {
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
      await saveAccount(record);
      setAccount(record);
      setEncryptionKey(secrets.encryptionKey);
      setAuthVerifier(secrets.authVerifier);
      setVault(vaultData);
      setScreen("vault");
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
      const vaultData = normalizeVault(
        await decryptVault(secrets.encryptionKey, result.vault),
      );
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
      await saveAccount(record);
      setAccount(record);
      setEncryptionKey(secrets.encryptionKey);
      setAuthVerifier(secrets.authVerifier);
      setVault(vaultData);
      setScreen("vault");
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
      setEncryptionKey(secrets.encryptionKey);
      setAuthVerifier(secrets.authVerifier);
      setVault(vaultData);
      setScreen("vault");
      lastActivity.current = Date.now();
    } catch {
      setError("Unable to unlock. Check the master password.");
    } finally {
      setBusy(false);
    }
  }

  async function copyValue(label: string, value: string) {
    if (!value || !vault) return;
    await copySecret(value, vault.settings.clipboardClearSeconds);
    showToast(
      vault.settings.clipboardClearSeconds
        ? `${label} copied · clipboard clears in ${vault.settings.clipboardClearSeconds}s`
        : `${label} copied`,
    );
  }

  const visibleItems = useMemo(
    () => (vault ? filterItems(vault.items, query, filter) : []),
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
      />
    );
  }

  if (screen === "register") {
    return (
      <RegisterView
        busy={busy}
        error={error}
        onBack={() => setScreen("welcome")}
        onSubmit={(email, password) => void handleRegister(email, password)}
      />
    );
  }

  if (screen === "login") {
    return (
      <LoginView
        busy={busy}
        error={error}
        onBack={() => setScreen("welcome")}
        onSubmit={(email, password) => void handleLogin(email, password)}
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
        onSwitchAccount={() => {
          void clearActiveSession();
          setAccount(null);
          setScreen("welcome");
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
        <span className={`sync-pill ${conflict ? "conflict" : offline ? "offline" : ""}`}>
          <span className="desktop-only">
            {conflict
              ? "Sync conflict"
              : offline
                ? "Offline · encrypted cache"
                : account.pendingSync
                  ? "Encrypted locally · syncing"
                  : "Encrypted locally · synced"}
          </span>
          <span className="mobile-only">
            {conflict ? "Conflict" : offline ? "Offline" : account.pendingSync ? "Syncing" : "Encrypted"}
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
        <div className="chip-row">
          {(["all", "favorites", "login", "note"] as const).map((value) => (
            <button
              key={value}
              className={`chip ${filter === value ? "active" : ""}`}
              onClick={() => setFilter(value)}
            >
              {value === "all" ? "All" : value === "favorites" ? "Favorites" : value === "login" ? "Logins" : "Notes"}
            </button>
          ))}
        </div>
        <div className="item-list">
          {visibleItems.length === 0 ? (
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
                  onClick={() => void persistVault(toggleFavorite(vault, selected.id))}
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
                if (window.confirm("Delete this item from the vault?")) {
                  void persistVault(deleteItem(vault, selected.id));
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
            void persistVault(upsertItem(vault, item));
            setSelectedId(item.id);
            setEditorItem(undefined);
          }}
        />
      ) : null}

      {showGenerator ? <GeneratorModal onClose={() => setShowGenerator(false)} /> : null}

      {showSettings ? (
        <SettingsModal
          email={account.email}
          settings={vault.settings}
          onClose={() => setShowSettings(false)}
          onSaveSettings={(settings: VaultSettings) => {
            saveThemePreference(settings.theme);
            applyTheme(settings.theme);
            void persistVault({ ...vault, settings });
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
            const blob = await encryptVault(next.encryptionKey, vault);
            const result = await changeRemotePassword(account.sessionToken, {
              authVerifier: current.authVerifier,
              newSalt: bytesToBase64(salt),
              newKdfIterations: KDF_ITERATIONS,
              newAuthVerifier: next.authVerifier,
              vault: blob,
              expectedRevision: account.revision,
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
            await saveAccount(record);
            setAccount(record);
            setEncryptionKey(next.encryptionKey);
            setAuthVerifier(next.authVerifier);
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
            const parsed = JSON.parse(await file.text()) as unknown;
            const imported = normalizeVault(
              await openEncryptedBackup(password, parsed as never),
            );
            await persistVault({
              ...imported,
              settings: { ...vault.settings, ...imported.settings },
            });
          }}
          onInstall={() => {
            setShowSettings(false);
            setShowInstall(true);
          }}
          onLogout={() => {
            if (account.sessionToken) {
              void logoutAccount(account.sessionToken);
            }
            void clearActiveSession();
            lock();
            setAccount(null);
            setScreen("welcome");
          }}
          onForget={() => {
            if (window.confirm("Remove the cached encrypted vault from this device?")) {
              void forgetDevice();
              lock();
              setAccount(null);
              setScreen("welcome");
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
                  const outcome = await resolveConflictKeepLocal(account, conflict);
                  setAccount(outcome.account);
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
                  const next = await resolveConflictKeepRemote(account, conflict);
                  const decrypted = normalizeVault(await decryptVault(encryptionKey, next.vault));
                  setAccount(next);
                  setVault(decrypted);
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
