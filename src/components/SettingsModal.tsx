import { useState } from "react";
import type { ThemePreference, VaultSettings } from "../lib/types";
import { assertStrongMasterPassword } from "../lib/strength";
import { MasterPasswordMeter, useMasterPasswordStrength } from "./MasterPasswordMeter";

export function SettingsModal({
  email,
  settings,
  onClose,
  onSaveSettings,
  onChangePassword,
  onExport,
  onImport,
  onCreateRecoveryKit,
  quickUnlockSupported,
  quickUnlockEnabled,
  onEnableQuickUnlock,
  onDisableQuickUnlock,
  onInstall,
  onLogout,
  onForget,
}: {
  email: string;
  settings: VaultSettings;
  onClose: () => void;
  onSaveSettings: (settings: VaultSettings) => void;
  onChangePassword: (currentPassword: string, nextPassword: string) => Promise<void>;
  onExport: (password: string) => Promise<void>;
  onImport: (file: File, password: string) => Promise<void>;
  onCreateRecoveryKit: (password: string) => Promise<{ recoveryKey: string; print: () => boolean }>;
  quickUnlockSupported: boolean;
  quickUnlockEnabled: boolean;
  onEnableQuickUnlock: (password: string) => Promise<void>;
  onDisableQuickUnlock: () => Promise<void>;
  onInstall: () => void;
  onLogout: () => void;
  onForget: () => void;
}) {
  const [draft, setDraft] = useState(settings);
  const [currentPassword, setCurrentPassword] = useState("");
  const [nextPassword, setNextPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [backupPassword, setBackupPassword] = useState("");
  const [importPassword, setImportPassword] = useState("");
  const [importFile, setImportFile] = useState<File | null>(null);
  const [recoveryPassword, setRecoveryPassword] = useState("");
  const [quickUnlockPassword, setQuickUnlockPassword] = useState("");
  const [newKit, setNewKit] = useState<{ recoveryKey: string; print: () => boolean } | null>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const { strength: nextStrength } = useMasterPasswordStrength(nextPassword, email);

  async function run(action: () => Promise<void>, success: string) {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await action();
      setMessage(success);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal stack" onClick={(event) => event.stopPropagation()}>
        <div className="spread">
          <h2 style={{ margin: 0, fontFamily: "var(--serif)" }}>Settings</h2>
          <button className="btn btn-ghost" type="button" onClick={onClose}>
            Close
          </button>
        </div>
        <p className="muted">{email}</p>
        {message ? <div className="banner">{message}</div> : null}
        {error ? <div className="banner error">{error}</div> : null}

        <label className="field">
          <span>Theme</span>
          <select
            value={draft.theme}
            onChange={(event) =>
              setDraft({ ...draft, theme: event.target.value as ThemePreference })
            }
          >
            <option value="system">Match system</option>
            <option value="light">Light</option>
            <option value="dark">Dark</option>
          </select>
        </label>
        <label className="field">
          <span>Auto-lock after inactivity</span>
          <select
            value={draft.autoLockMinutes}
            onChange={(event) =>
              setDraft({ ...draft, autoLockMinutes: Number(event.target.value) })
            }
          >
            <option value={1}>1 minute</option>
            <option value={5}>5 minutes</option>
            <option value={15}>15 minutes</option>
            <option value={30}>30 minutes</option>
            <option value={0}>Never</option>
          </select>
        </label>
        <label className="row">
          <input
            type="checkbox"
            checked={draft.lockOnHide}
            onChange={(event) => setDraft({ ...draft, lockOnHide: event.target.checked })}
          />
          Lock when the device sleeps or Lockwell is in the background
        </label>
        <label className="field">
          <span>Clear clipboard after copy</span>
          <select
            value={draft.clipboardClearSeconds}
            onChange={(event) =>
              setDraft({ ...draft, clipboardClearSeconds: Number(event.target.value) })
            }
          >
            <option value={10}>10 seconds</option>
            <option value={30}>30 seconds</option>
            <option value={60}>60 seconds</option>
            <option value={0}>Never</option>
          </select>
        </label>
        <button
          className="btn btn-primary"
          type="button"
          onClick={() => onSaveSettings(draft)}
        >
          Save preferences
        </button>

        <hr style={{ border: 0, borderTop: "1px solid var(--line)", width: "100%" }} />
        <h3>Quick unlock on this device</h3>
        <p className="tiny muted">
          Unlock with Face ID, fingerprint, Windows Hello, or this device's screen lock instead of
          typing the master password. A copy of the vault key is kept on this device, locked by a
          passkey that only the device's screen lock can use. Nothing is sent to the server. The
          master password still works, and is still needed on new devices and for changes like
          this one. Anyone who can unlock this device's screen can open the vault.
        </p>
        {quickUnlockEnabled ? (
          <>
            <div className="banner">Quick unlock is on for this device.</div>
            <button
              className="btn"
              type="button"
              disabled={busy}
              onClick={() =>
                run(
                  onDisableQuickUnlock,
                  "Quick unlock turned off. You can also delete the \"Lockwell quick unlock\" passkey in this device's password settings.",
                )
              }
            >
              Turn off quick unlock
            </button>
          </>
        ) : quickUnlockSupported ? (
          <>
            <label className="field">
              <span>Master password to turn on quick unlock</span>
              <input
                type="password"
                autoComplete="current-password"
                value={quickUnlockPassword}
                onChange={(event) => setQuickUnlockPassword(event.target.value)}
              />
            </label>
            <button
              className="btn"
              type="button"
              disabled={busy || !quickUnlockPassword}
              onClick={() =>
                run(async () => {
                  await onEnableQuickUnlock(quickUnlockPassword);
                  setQuickUnlockPassword("");
                }, "Quick unlock is on. Your device may have asked you to confirm twice.")
              }
            >
              Turn on quick unlock
            </button>
          </>
        ) : (
          <div className="tiny muted">
            This browser or device does not offer a screen lock that Lockwell can use, so quick
            unlock is not available here.
          </div>
        )}

        <hr style={{ border: 0, borderTop: "1px solid var(--line)", width: "100%" }} />
        <h3>Change master password</h3>
        <p className="tiny muted">
          Lockwell re-encrypts the vault on this device, then uploads only the new encrypted blob.
          This requires a network connection. It also turns quick unlock off on this device, so
          turn it back on afterwards.
        </p>
        <label className="field">
          <span>Current master password</span>
          <input
            type="password"
            value={currentPassword}
            onChange={(event) => setCurrentPassword(event.target.value)}
          />
        </label>
        <label className="field">
          <span>New master password</span>
          <input
            type="password"
            value={nextPassword}
            onChange={(event) => setNextPassword(event.target.value)}
            autoComplete="new-password"
          />
        </label>
        <MasterPasswordMeter password={nextPassword} strength={nextStrength} />
        <label className="field">
          <span>Confirm new master password</span>
          <input
            type="password"
            value={confirmPassword}
            onChange={(event) => setConfirmPassword(event.target.value)}
          />
        </label>
        <button
          className="btn"
          type="button"
          disabled={busy}
          onClick={() =>
            run(async () => {
              if (nextPassword.length < 12) {
                throw new Error("Use at least 12 characters for the new master password");
              }
              if (nextPassword !== confirmPassword) {
                throw new Error("New passwords do not match");
              }
              await assertStrongMasterPassword(nextPassword, [email]);
              await onChangePassword(currentPassword, nextPassword);
              setCurrentPassword("");
              setNextPassword("");
              setConfirmPassword("");
            }, "Master password updated and vault re-encrypted")
          }
        >
          Re-encrypt vault
        </button>

        <hr style={{ border: 0, borderTop: "1px solid var(--line)", width: "100%" }} />
        <h3>Encrypted backup</h3>
        <p className="tiny muted">
          Export writes an encrypted JSON file that can be restored later without Cloudflare or the
          sync server. It cannot be opened without the master password used at export time.
        </p>
        <label className="field">
          <span>Master password for export</span>
          <input
            type="password"
            value={backupPassword}
            onChange={(event) => setBackupPassword(event.target.value)}
          />
        </label>
        <button
          className="btn"
          type="button"
          disabled={busy}
          onClick={() => run(() => onExport(backupPassword), "Encrypted backup downloaded")}
        >
          Export encrypted backup
        </button>
        <label className="field">
          <span>Backup file</span>
          <input
            type="file"
            accept="application/json,.json"
            onChange={(event) => setImportFile(event.target.files?.[0] ?? null)}
          />
        </label>
        <label className="field">
          <span>Master password for that backup</span>
          <input
            type="password"
            value={importPassword}
            onChange={(event) => setImportPassword(event.target.value)}
          />
        </label>
        <button
          className="btn"
          type="button"
          disabled={busy || !importFile}
          onClick={() =>
            run(async () => {
              if (!importFile) throw new Error("Choose a backup file");
              await onImport(importFile, importPassword);
            }, "Backup imported and encrypted locally")
          }
        >
          Import encrypted backup
        </button>

        <hr style={{ border: 0, borderTop: "1px solid var(--line)", width: "100%" }} />
        <h3>Emergency recovery kit</h3>
        <p className="tiny muted">
          Creates a recovery key and an encrypted copy of this vault. The downloaded file holds only
          the encrypted copy. The key is shown here once and never goes to the server or into the
          file, so print it or write it down and keep it apart from the file. Anyone with both can
          open the vault. Creating a new kit replaces the recovery key stored for online recovery.
          Older kit files still open with their own keys, so destroy them.
        </p>
        <label className="field">
          <span>Master password to create a recovery kit</span>
          <input
            type="password"
            value={recoveryPassword}
            onChange={(event) => setRecoveryPassword(event.target.value)}
          />
        </label>
        <button
          className="btn"
          type="button"
          disabled={busy}
          onClick={() =>
            run(async () => {
              setNewKit(null);
              setNewKit(await onCreateRecoveryKit(recoveryPassword));
              setRecoveryPassword("");
            }, "Recovery kit file downloaded. Save the recovery key below before closing Settings.")
          }
        >
          Create recovery kit
        </button>
        {newKit ? (
          <div className="banner warn stack">
            <strong>Your recovery key</strong>
            <div className="mono" style={{ wordBreak: "break-all", userSelect: "all" }}>
              {newKit.recoveryKey}
            </div>
            <div className="tiny">
              This key is shown only now. Print it or write it down, and store it offline, apart from
              the kit file. Lockwell cannot show it again.
            </div>
            <div className="row wrap">
              <button
                className="btn"
                type="button"
                onClick={() => {
                  if (!newKit.print()) {
                    setError("The browser blocked the print window. Allow pop-ups, or write the key down.");
                  }
                }}
              >
                Print recovery key
              </button>
              <button className="btn btn-ghost" type="button" onClick={() => setNewKit(null)}>
                I have saved it
              </button>
            </div>
          </div>
        ) : null}

        <hr style={{ border: 0, borderTop: "1px solid var(--line)", width: "100%" }} />
        <button className="btn" type="button" onClick={onInstall}>
          Install app / PWA guide
        </button>
        <button className="btn" type="button" onClick={onLogout}>
          Sign out
        </button>
        <button className="btn btn-danger" type="button" onClick={onForget}>
          Forget this device
        </button>
      </div>
    </div>
  );
}
