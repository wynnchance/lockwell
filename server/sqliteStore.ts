import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  SCHEMA_SQL,
  type CredentialChange,
  type LockwellStore,
  type RecoveryEnvelope,
  type SessionRow,
  type UserRow,
  type VaultRow,
} from "./store.js";

const RECOVERY_COLUMNS = [
  "recovery_salt TEXT",
  "recovery_iterations INTEGER",
  "recovery_auth_hash TEXT",
  "recovery_iv TEXT",
  "recovery_ciphertext TEXT",
  "recovery_updated_at TEXT",
];

export class SqliteStore implements LockwellStore {
  readonly sqlite: DatabaseSync;

  constructor(path: string) {
    if (path !== ":memory:") {
      mkdirSync(dirname(path), { recursive: true });
    }
    this.sqlite = new DatabaseSync(path);
    this.sqlite.exec("PRAGMA journal_mode = WAL;");
    this.sqlite.exec("PRAGMA foreign_keys = ON;");
    this.sqlite.exec(SCHEMA_SQL);
    this.ensureRecoveryColumns();
  }

  private ensureRecoveryColumns(): void {
    const columns = this.sqlite.prepare("PRAGMA table_info(users)").all() as Array<{ name: string }>;
    const names = new Set(columns.map((column) => column.name));
    for (const definition of RECOVERY_COLUMNS) {
      const name = definition.split(" ")[0]!;
      if (!names.has(name)) {
        this.sqlite.exec(`ALTER TABLE users ADD COLUMN ${definition}`);
      }
    }
  }

  async getUserByEmail(email: string): Promise<UserRow | null> {
    return (
      (this.sqlite.prepare("SELECT * FROM users WHERE email = ?").get(email) as
        | UserRow
        | undefined) ?? null
    );
  }

  async getUserById(id: string): Promise<UserRow | null> {
    return (
      (this.sqlite.prepare("SELECT * FROM users WHERE id = ?").get(id) as UserRow | undefined) ??
      null
    );
  }

  async insertUser(user: UserRow): Promise<void> {
    this.sqlite
      .prepare(
        `INSERT INTO users (id, email, salt, kdf_iterations, auth_hash, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        user.id,
        user.email,
        user.salt,
        user.kdf_iterations,
        user.auth_hash,
        user.created_at,
      );
  }

  async updateUserAuth(
    userId: string,
    salt: string,
    iterations: number,
    authHash: string,
  ): Promise<void> {
    this.sqlite
      .prepare("UPDATE users SET salt = ?, kdf_iterations = ?, auth_hash = ? WHERE id = ?")
      .run(salt, iterations, authHash, userId);
  }

  async updateUserRecovery(userId: string, recovery: RecoveryEnvelope): Promise<void> {
    this.sqlite
      .prepare(
        `UPDATE users
         SET recovery_salt = ?, recovery_iterations = ?, recovery_auth_hash = ?,
             recovery_iv = ?, recovery_ciphertext = ?, recovery_updated_at = ?
         WHERE id = ?`,
      )
      .run(
        recovery.salt,
        recovery.iterations,
        recovery.authHash,
        recovery.iv,
        recovery.ciphertext,
        recovery.updatedAt,
        userId,
      );
  }

  async getVault(userId: string): Promise<VaultRow | null> {
    return (
      (this.sqlite.prepare("SELECT * FROM vaults WHERE user_id = ?").get(userId) as
        | VaultRow
        | undefined) ?? null
    );
  }

  async insertVault(vault: VaultRow): Promise<void> {
    this.sqlite
      .prepare(
        `INSERT INTO vaults (user_id, ciphertext, iv, revision, updated_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(vault.user_id, vault.ciphertext, vault.iv, vault.revision, vault.updated_at);
  }

  async updateVaultIfRevision(
    userId: string,
    ciphertext: string,
    iv: string,
    expectedRevision: number,
    nextRevision: number,
    updatedAt: string,
  ): Promise<boolean> {
    const result = this.sqlite
      .prepare(
        `UPDATE vaults
         SET ciphertext = ?, iv = ?, revision = ?, updated_at = ?
         WHERE user_id = ? AND revision = ?`,
      )
      .run(ciphertext, iv, nextRevision, updatedAt, userId, expectedRevision);
    return Number(result.changes) === 1;
  }

  async replaceVaultAndAuth(change: CredentialChange): Promise<boolean> {
    this.sqlite.exec("BEGIN IMMEDIATE");
    try {
      const vault = this.sqlite
        .prepare(
          `UPDATE vaults
           SET ciphertext = ?, iv = ?, revision = ?, updated_at = ?
           WHERE user_id = ? AND revision = ?`,
        )
        .run(
          change.ciphertext,
          change.iv,
          change.nextRevision,
          change.updatedAt,
          change.userId,
          change.expectedRevision,
        );
      if (Number(vault.changes) !== 1) {
        this.sqlite.exec("ROLLBACK");
        return false;
      }
      this.sqlite
        .prepare("UPDATE users SET salt = ?, kdf_iterations = ?, auth_hash = ? WHERE id = ?")
        .run(change.salt, change.iterations, change.authHash, change.userId);
      this.sqlite.prepare("DELETE FROM sessions WHERE user_id = ?").run(change.userId);
      this.sqlite.exec("COMMIT");
      return true;
    } catch (error) {
      this.sqlite.exec("ROLLBACK");
      throw error;
    }
  }

  async insertSession(session: SessionRow): Promise<void> {
    this.sqlite
      .prepare(
        `INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
         VALUES (?, ?, ?, ?)`,
      )
      .run(session.token_hash, session.user_id, session.created_at, session.expires_at);
  }

  async getSession(tokenHash: string): Promise<SessionRow | null> {
    return (
      (this.sqlite.prepare("SELECT * FROM sessions WHERE token_hash = ?").get(tokenHash) as
        | SessionRow
        | undefined) ?? null
    );
  }

  async deleteSession(tokenHash: string): Promise<void> {
    this.sqlite.prepare("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash);
  }

  async deleteUserSessions(userId: string): Promise<void> {
    this.sqlite.prepare("DELETE FROM sessions WHERE user_id = ?").run(userId);
  }

  async deleteExpiredSessions(nowIso: string): Promise<void> {
    this.sqlite.prepare("DELETE FROM sessions WHERE expires_at < ?").run(nowIso);
  }

  async hitRateLimit(key: string, limit: number, windowMs: number): Promise<boolean> {
    const now = Date.now();
    const existing = this.sqlite
      .prepare("SELECT count, reset_at FROM rate_limits WHERE key = ?")
      .get(key) as { count: number; reset_at: number } | undefined;
    if (!existing || existing.reset_at < now) {
      // A new window is starting, so clear out windows that have already ended.
      this.sqlite.prepare("DELETE FROM rate_limits WHERE reset_at < ?").run(now);
      this.sqlite
        .prepare(
          `INSERT INTO rate_limits (key, count, reset_at) VALUES (?, 1, ?)
           ON CONFLICT(key) DO UPDATE SET count = 1, reset_at = excluded.reset_at`,
        )
        .run(key, now + windowMs);
      return true;
    }
    if (existing.count >= limit) {
      return false;
    }
    this.sqlite.prepare("UPDATE rate_limits SET count = count + 1 WHERE key = ?").run(key);
    return true;
  }

  async rateLimitCount(key: string): Promise<number> {
    const existing = this.sqlite
      .prepare("SELECT count, reset_at FROM rate_limits WHERE key = ?")
      .get(key) as { count: number; reset_at: number } | undefined;
    return existing && existing.reset_at >= Date.now() ? existing.count : 0;
  }

  close(): void {
    this.sqlite.close();
  }
}
