import { useState } from "react";
import { MasterPasswordMeter, useMasterPasswordStrength } from "./MasterPasswordMeter";

export function WelcomeView({
  onLogin,
  onRegister,
  onRecover,
  onRestoreBackup,
  offlineHint,
}: {
  onLogin: () => void;
  onRegister: () => void;
  onRecover: () => void;
  onRestoreBackup: () => void;
  offlineHint: boolean;
}) {
  return (
    <div className="auth-page">
      <div className="auth-card stack">
        <div className="brand-lockup">
          <div className="brand-mark">L</div>
          <strong>Lockwell</strong>
        </div>
        <h2>Your vault stays encrypted on this device.</h2>
        <p className="muted">
          Lockwell is a zero-knowledge password manager. The master password never leaves the
          browser. The server stores only an opaque encrypted blob, salt, IV, revision, and a hashed
          auth verifier.
        </p>
        <div className="banner">
          Encryption happens locally with PBKDF2, HKDF, and AES-256-GCM before anything syncs.
        </div>
        {offlineHint ? (
          <div className="banner offline">You appear to be offline. You can still unlock a vault already cached on this device.</div>
        ) : null}
        <button className="btn btn-primary full" type="button" onClick={onRegister}>
          Create a vault
        </button>
        <button className="btn full" type="button" onClick={onLogin}>
          Sign in
        </button>
        <button className="btn btn-ghost full" type="button" onClick={onRecover}>
          Recover with a recovery kit
        </button>
        <button className="btn btn-ghost full" type="button" onClick={onRestoreBackup}>
          Restore an encrypted backup
        </button>
      </div>
    </div>
  );
}

export function RegisterView({
  busy,
  error,
  onBack,
  onSubmit,
}: {
  busy: boolean;
  error: string;
  onBack: () => void;
  onSubmit: (email: string, password: string, inviteCode: string) => void;
}) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [inviteCode, setInviteCode] = useState("");
  const { strength, tooWeak } = useMasterPasswordStrength(password, email);

  return (
    <div className="auth-page">
      <form
        className="auth-card stack"
        onSubmit={(event) => {
          event.preventDefault();
          onSubmit(email, password, inviteCode);
        }}
      >
        <button className="btn btn-ghost" type="button" onClick={onBack}>
          Back
        </button>
        <h2>Create your vault</h2>
        <p className="muted">
          Choose a master password you can remember. Lockwell cannot recover it. If you lose it,
          only an encrypted backup can restore the vault.
        </p>
        {error ? <div className="banner error">{error}</div> : null}
        <label className="field">
          <span>Email</span>
          <input
            type="email"
            autoComplete="username"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
          />
        </label>
        <label className="field">
          <span>Master password</span>
          <input
            type="password"
            autoComplete="new-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
            minLength={12}
          />
        </label>
        <MasterPasswordMeter password={password} strength={strength} />
        <label className="field">
          <span>Confirm master password</span>
          <input
            type="password"
            autoComplete="new-password"
            value={confirm}
            onChange={(event) => setConfirm(event.target.value)}
            required
          />
        </label>
        <label className="field">
          <span>Invite code, if this server requires one</span>
          <input
            value={inviteCode}
            onChange={(event) => setInviteCode(event.target.value)}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
          />
        </label>
        {password && confirm && password !== confirm ? (
          <div className="banner error">Passwords do not match</div>
        ) : null}
        <button
          className="btn btn-primary full"
          type="submit"
          disabled={busy || password !== confirm || password.length < 12 || !strength || tooWeak}
        >
          {busy ? "Deriving keys locally…" : "Create encrypted vault"}
        </button>
      </form>
    </div>
  );
}

export function LoginView({
  busy,
  error,
  onBack,
  onSubmit,
}: {
  busy: boolean;
  error: string;
  onBack: () => void;
  onSubmit: (email: string, password: string) => void;
}) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  return (
    <div className="auth-page">
      <form
        className="auth-card stack"
        onSubmit={(event) => {
          event.preventDefault();
          onSubmit(email, password);
        }}
      >
        <button className="btn btn-ghost" type="button" onClick={onBack}>
          Back
        </button>
        <h2>Sign in</h2>
        <p className="muted">
          Your master password is used only in this browser to derive keys. The server receives a
          hashed auth verifier, never the password itself.
        </p>
        {error ? <div className="banner error">{error}</div> : null}
        <label className="field">
          <span>Email</span>
          <input
            type="email"
            autoComplete="username"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
          />
        </label>
        <label className="field">
          <span>Master password</span>
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
        </label>
        <button className="btn btn-primary full" type="submit" disabled={busy}>
          {busy ? "Unlocking locally…" : "Sign in and sync"}
        </button>
      </form>
    </div>
  );
}

export function UnlockView({
  email,
  busy,
  error,
  offline,
  onUnlock,
  onQuickUnlock,
  onSwitchAccount,
}: {
  email: string;
  busy: boolean;
  error: string;
  offline: boolean;
  onUnlock: (password: string) => void;
  /** Present when quick unlock is turned on for this account on this device. */
  onQuickUnlock?: () => void;
  onSwitchAccount: () => void;
}) {
  const [password, setPassword] = useState("");
  return (
    <div className="auth-page">
      <form
        className="auth-card stack"
        onSubmit={(event) => {
          event.preventDefault();
          onUnlock(password);
        }}
      >
        <div className="brand-lockup">
          <div className="brand-mark">L</div>
          <strong>Lockwell</strong>
        </div>
        <h2>Unlock vault</h2>
        <p className="muted">{email}</p>
        {offline ? (
          <div className="banner offline">Offline mode: unlocking the encrypted vault cached on this device.</div>
        ) : (
          <div className="banner">Encrypted locally. Sync happens after unlock.</div>
        )}
        {error ? <div className="banner error">{error}</div> : null}
        {onQuickUnlock ? (
          <>
            <button
              className="btn btn-primary full"
              type="button"
              disabled={busy}
              onClick={onQuickUnlock}
            >
              Unlock with this device
            </button>
            <div className="tiny muted" style={{ textAlign: "center" }}>
              Face ID, fingerprint, or this device's screen lock. Or use the master password:
            </div>
          </>
        ) : null}
        <label className="field">
          <span>Master password</span>
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
            autoFocus={!onQuickUnlock}
          />
        </label>
        <button
          className={onQuickUnlock ? "btn full" : "btn btn-primary full"}
          type="submit"
          disabled={busy}
        >
          {busy ? "Unlocking…" : onQuickUnlock ? "Unlock with master password" : "Unlock"}
        </button>
        <button className="btn btn-ghost full" type="button" onClick={onSwitchAccount}>
          Use a different account
        </button>
      </form>
    </div>
  );
}

export function RecoverView({
  busy,
  error,
  onBack,
  onSubmit,
}: {
  busy: boolean;
  error: string;
  onBack: () => void;
  onSubmit: (input: {
    email: string;
    recoveryKey: string;
    kitFile: File | null;
    newPassword: string;
  }) => void;
}) {
  const [email, setEmail] = useState("");
  const [recoveryKey, setRecoveryKey] = useState("");
  const [kitFile, setKitFile] = useState<File | null>(null);
  const [newPassword, setNewPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const { strength, tooWeak } = useMasterPasswordStrength(newPassword, email);
  return (
    <div className="auth-page">
      <form
        className="auth-card stack"
        onSubmit={(event) => {
          event.preventDefault();
          onSubmit({ email, recoveryKey, kitFile, newPassword });
        }}
      >
        <button className="btn btn-ghost" type="button" onClick={onBack}>
          Back
        </button>
        <h2>Recover vault</h2>
        <p className="muted">
          Enter the recovery key you printed or wrote down. If you also have the downloaded kit
          file, Lockwell can restore the vault even without the sync server. A new master password
          is required.
        </p>
        {error ? <div className="banner error">{error}</div> : null}
        <label className="field">
          <span>Email</span>
          <input type="email" value={email} onChange={(event) => setEmail(event.target.value)} required />
        </label>
        <label className="field">
          <span>Recovery key</span>
          <input
            value={recoveryKey}
            onChange={(event) => setRecoveryKey(event.target.value)}
            placeholder="XXXX-XXXX-XXXX-XXXX"
            autoComplete="off"
            autoCapitalize="characters"
            spellCheck={false}
            required
          />
        </label>
        <label className="field">
          <span>Recovery kit file, optional if the kit was saved online</span>
          <input
            type="file"
            accept="application/json,.json"
            onChange={(event) => setKitFile(event.target.files?.[0] ?? null)}
          />
        </label>
        <label className="field">
          <span>New master password</span>
          <input
            type="password"
            value={newPassword}
            onChange={(event) => setNewPassword(event.target.value)}
            minLength={12}
            autoComplete="new-password"
            required
          />
        </label>
        <MasterPasswordMeter password={newPassword} strength={strength} />
        <label className="field">
          <span>Confirm new master password</span>
          <input
            type="password"
            value={confirm}
            onChange={(event) => setConfirm(event.target.value)}
            required
          />
        </label>
        <button
          className="btn btn-primary full"
          type="submit"
          disabled={busy || newPassword.length < 12 || newPassword !== confirm || !strength || tooWeak}
        >
          {busy ? "Recovering locally…" : "Recover and set a new password"}
        </button>
      </form>
    </div>
  );
}

export function RestoreBackupView({
  busy,
  error,
  onBack,
  onSubmit,
}: {
  busy: boolean;
  error: string;
  onBack: () => void;
  onSubmit: (file: File, password: string) => void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [password, setPassword] = useState("");
  return (
    <div className="auth-page">
      <form
        className="auth-card stack"
        onSubmit={(event) => {
          event.preventDefault();
          if (file) onSubmit(file, password);
        }}
      >
        <button className="btn btn-ghost" type="button" onClick={onBack}>
          Back
        </button>
        <h2>Restore encrypted backup</h2>
        <p className="muted">
          The backup is decrypted in this browser. After it opens, sign in or create a vault to save
          it. Cloudflare is not required to read the file.
        </p>
        {error ? <div className="banner error">{error}</div> : null}
        <label className="field">
          <span>Backup file</span>
          <input
            type="file"
            accept="application/json,.json"
            onChange={(event) => setFile(event.target.files?.[0] ?? null)}
            required
          />
        </label>
        <label className="field">
          <span>Master password used for that backup</span>
          <input
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
        </label>
        <button className="btn btn-primary full" type="submit" disabled={busy || !file}>
          {busy ? "Decrypting backup…" : "Decrypt backup"}
        </button>
      </form>
    </div>
  );
}
