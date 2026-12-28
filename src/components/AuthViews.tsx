import { useState } from "react";
import { measurePassword } from "../lib/generator";
import { StrengthMeter } from "./StrengthMeter";

export function WelcomeView({
  onLogin,
  onRegister,
  offlineHint,
}: {
  onLogin: () => void;
  onRegister: () => void;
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
  onSubmit: (email: string, password: string) => void;
}) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const strength = measurePassword(password);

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
        <StrengthMeter password={password} />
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
        {password && confirm && password !== confirm ? (
          <div className="banner error">Passwords do not match</div>
        ) : null}
        {password && strength.score < 2 ? (
          <div className="banner warn">Use a longer master password. This one is easy to guess.</div>
        ) : null}
        <button
          className="btn btn-primary full"
          type="submit"
          disabled={busy || password !== confirm || password.length < 12}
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
  onSwitchAccount,
}: {
  email: string;
  busy: boolean;
  error: string;
  offline: boolean;
  onUnlock: (password: string) => void;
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
        <label className="field">
          <span>Master password</span>
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
            autoFocus
          />
        </label>
        <button className="btn btn-primary full" type="submit" disabled={busy}>
          {busy ? "Deriving keys…" : "Unlock"}
        </button>
        <button className="btn btn-ghost full" type="button" onClick={onSwitchAccount}>
          Use a different account
        </button>
      </form>
    </div>
  );
}
