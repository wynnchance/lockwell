export interface UserRow {
  id: string;
  email: string;
  salt: string;
  kdf_iterations: number;
  auth_hash: string;
  created_at: string;
  recovery_salt: string | null;
  recovery_iterations: number | null;
  recovery_auth_hash: string | null;
  recovery_iv: string | null;
  recovery_ciphertext: string | null;
  recovery_updated_at: string | null;
}

export interface RecoveryEnvelope {
  salt: string;
  iterations: number;
  authHash: string;
  iv: string;
  ciphertext: string;
  updatedAt: string;
}

export interface CredentialChange {
  userId: string;
  ciphertext: string;
  iv: string;
  expectedRevision: number;
  nextRevision: number;
  updatedAt: string;
  salt: string;
  iterations: number;
  authHash: string;
}

export interface VaultRow {
  user_id: string;
  ciphertext: string;
  iv: string;
  revision: number;
  updated_at: string;
}

export interface SessionRow {
  token_hash: string;
  user_id: string;
  created_at: string;
  expires_at: string;
}

export interface LockwellStore {
  getUserByEmail(email: string): Promise<UserRow | null>;
  getUserById(id: string): Promise<UserRow | null>;
  insertUser(user: UserRow): Promise<void>;
  updateUserAuth(
    userId: string,
    salt: string,
    iterations: number,
    authHash: string,
  ): Promise<void>;
  updateUserRecovery(userId: string, recovery: RecoveryEnvelope): Promise<void>;
  getVault(userId: string): Promise<VaultRow | null>;
  insertVault(vault: VaultRow): Promise<void>;
  updateVaultIfRevision(
    userId: string,
    ciphertext: string,
    iv: string,
    expectedRevision: number,
    nextRevision: number,
    updatedAt: string,
  ): Promise<boolean>;
  /**
   * Replaces the vault, the login credentials, and all sessions as one step. Either all of it
   * happens or none of it does, so a failure can never leave a vault encrypted under a new
   * password next to the old login. Returns false if the vault revision did not match.
   */
  replaceVaultAndAuth(change: CredentialChange): Promise<boolean>;
  insertSession(session: SessionRow): Promise<void>;
  getSession(tokenHash: string): Promise<SessionRow | null>;
  deleteSession(tokenHash: string): Promise<void>;
  deleteUserSessions(userId: string): Promise<void>;
  deleteExpiredSessions(nowIso: string): Promise<void>;
  hitRateLimit(key: string, limit: number, windowMs: number): Promise<boolean>;
  /** Hits recorded for this key in its current window, without recording another. */
  rateLimitCount(key: string): Promise<number>;
}

export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  salt TEXT NOT NULL,
  kdf_iterations INTEGER NOT NULL,
  auth_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  recovery_salt TEXT,
  recovery_iterations INTEGER,
  recovery_auth_hash TEXT,
  recovery_iv TEXT,
  recovery_ciphertext TEXT,
  recovery_updated_at TEXT
);
CREATE TABLE IF NOT EXISTS vaults (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  ciphertext TEXT NOT NULL,
  iv TEXT NOT NULL,
  revision INTEGER NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset_at INTEGER NOT NULL
);
`;
