import type {
  CredentialChange,
  LockwellStore,
  RecoveryEnvelope,
  SessionRow,
  UserRow,
  VaultRow,
} from "./store.js";

export interface D1Like {
  prepare(query: string): D1PreparedLike;
  /** Runs the statements as one transaction: if any fails, none of them apply. */
  batch(statements: D1PreparedLike[]): Promise<Array<{ meta?: { changes?: number } }>>;
}

interface D1PreparedLike {
  bind(...values: unknown[]): D1PreparedLike;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  run(): Promise<{ meta?: { changes?: number } }>;
}

export class D1Store implements LockwellStore {
  constructor(private readonly db: D1Like) {}

  async getUserByEmail(email: string): Promise<UserRow | null> {
    return this.db.prepare("SELECT * FROM users WHERE email = ?").bind(email).first<UserRow>();
  }

  async getUserById(id: string): Promise<UserRow | null> {
    return this.db.prepare("SELECT * FROM users WHERE id = ?").bind(id).first<UserRow>();
  }

  async insertUser(user: UserRow): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO users (id, email, salt, kdf_iterations, auth_hash, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        user.id,
        user.email,
        user.salt,
        user.kdf_iterations,
        user.auth_hash,
        user.created_at,
      )
      .run();
  }

  async updateUserAuth(
    userId: string,
    salt: string,
    iterations: number,
    authHash: string,
  ): Promise<void> {
    await this.db
      .prepare("UPDATE users SET salt = ?, kdf_iterations = ?, auth_hash = ? WHERE id = ?")
      .bind(salt, iterations, authHash, userId)
      .run();
  }

  async updateUserRecovery(userId: string, recovery: RecoveryEnvelope): Promise<void> {
    await this.db
      .prepare(
        `UPDATE users
         SET recovery_salt = ?, recovery_iterations = ?, recovery_auth_hash = ?,
             recovery_iv = ?, recovery_ciphertext = ?, recovery_updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        recovery.salt,
        recovery.iterations,
        recovery.authHash,
        recovery.iv,
        recovery.ciphertext,
        recovery.updatedAt,
        userId,
      )
      .run();
  }

  async getVault(userId: string): Promise<VaultRow | null> {
    return this.db.prepare("SELECT * FROM vaults WHERE user_id = ?").bind(userId).first<VaultRow>();
  }

  async insertVault(vault: VaultRow): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO vaults (user_id, ciphertext, iv, revision, updated_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .bind(vault.user_id, vault.ciphertext, vault.iv, vault.revision, vault.updated_at)
      .run();
  }

  async updateVaultIfRevision(
    userId: string,
    ciphertext: string,
    iv: string,
    expectedRevision: number,
    nextRevision: number,
    updatedAt: string,
  ): Promise<boolean> {
    const result = await this.db
      .prepare(
        `UPDATE vaults
         SET ciphertext = ?, iv = ?, revision = ?, updated_at = ?
         WHERE user_id = ? AND revision = ?`,
      )
      .bind(ciphertext, iv, nextRevision, updatedAt, userId, expectedRevision)
      .run();
    return (result.meta?.changes ?? 0) === 1;
  }

  async replaceVaultAndAuth(change: CredentialChange): Promise<boolean> {
    // D1 runs a batch as a single transaction but cannot branch inside it. The second and third
    // statements therefore apply only if the first one did: they check that the vault now holds
    // exactly the new revision and IV. The IV is random, so that can only be this write.
    const applied =
      "EXISTS (SELECT 1 FROM vaults WHERE user_id = ? AND revision = ? AND iv = ? AND ciphertext = ?)";
    const marker = [change.userId, change.nextRevision, change.iv, change.ciphertext];
    const results = await this.db.batch([
      this.db
        .prepare(
          `UPDATE vaults
           SET ciphertext = ?, iv = ?, revision = ?, updated_at = ?
           WHERE user_id = ? AND revision = ?`,
        )
        .bind(
          change.ciphertext,
          change.iv,
          change.nextRevision,
          change.updatedAt,
          change.userId,
          change.expectedRevision,
        ),
      this.db
        .prepare(
          `UPDATE users SET salt = ?, kdf_iterations = ?, auth_hash = ? WHERE id = ? AND ${applied}`,
        )
        .bind(change.salt, change.iterations, change.authHash, change.userId, ...marker),
      this.db
        .prepare(`DELETE FROM sessions WHERE user_id = ? AND ${applied}`)
        .bind(change.userId, ...marker),
    ]);
    return (results[0]?.meta?.changes ?? 0) === 1;
  }

  async insertSession(session: SessionRow): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
         VALUES (?, ?, ?, ?)`,
      )
      .bind(session.token_hash, session.user_id, session.created_at, session.expires_at)
      .run();
  }

  async getSession(tokenHash: string): Promise<SessionRow | null> {
    return this.db
      .prepare("SELECT * FROM sessions WHERE token_hash = ?")
      .bind(tokenHash)
      .first<SessionRow>();
  }

  async deleteSession(tokenHash: string): Promise<void> {
    await this.db.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
  }

  async deleteUserSessions(userId: string): Promise<void> {
    await this.db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(userId).run();
  }

  async deleteExpiredSessions(nowIso: string): Promise<void> {
    await this.db.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(nowIso).run();
  }

  async hitRateLimit(key: string, limit: number, windowMs: number): Promise<boolean> {
    const now = Date.now();
    const existing = await this.db
      .prepare("SELECT count, reset_at FROM rate_limits WHERE key = ?")
      .bind(key)
      .first<{ count: number; reset_at: number }>();
    if (!existing || existing.reset_at < now) {
      // A new window is starting, so clear out windows that have already ended.
      await this.db.prepare("DELETE FROM rate_limits WHERE reset_at < ?").bind(now).run();
      await this.db
        .prepare(
          `INSERT INTO rate_limits (key, count, reset_at) VALUES (?, 1, ?)
           ON CONFLICT(key) DO UPDATE SET count = 1, reset_at = excluded.reset_at`,
        )
        .bind(key, now + windowMs)
        .run();
      return true;
    }
    if (existing.count >= limit) {
      return false;
    }
    await this.db.prepare("UPDATE rate_limits SET count = count + 1 WHERE key = ?").bind(key).run();
    return true;
  }

  async rateLimitCount(key: string): Promise<number> {
    const existing = await this.db
      .prepare("SELECT count, reset_at FROM rate_limits WHERE key = ?")
      .bind(key)
      .first<{ count: number; reset_at: number }>();
    return existing && existing.reset_at >= Date.now() ? existing.count : 0;
  }
}
