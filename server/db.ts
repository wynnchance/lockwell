import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

export interface UserRow {
  id: string;
  email: string;
  salt: string;
  kdf_iterations: number;
  auth_hash: string;
  created_at: string;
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

export class LockwellDb {
  readonly sqlite: DatabaseSync;

  constructor(path: string) {
    if (path !== ":memory:") {
      mkdirSync(dirname(path), { recursive: true });
    }
    this.sqlite = new DatabaseSync(path);
    this.sqlite.exec("PRAGMA journal_mode = WAL;");
    this.sqlite.exec("PRAGMA foreign_keys = ON;");
    this.migrate();
  }

  private migrate(): void {
    this.sqlite.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        salt TEXT NOT NULL,
        kdf_iterations INTEGER NOT NULL,
        auth_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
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
    `);
  }

  getUserByEmail(email: string): UserRow | undefined {
    return this.sqlite
      .prepare("SELECT * FROM users WHERE email = ?")
      .get(email) as UserRow | undefined;
  }

  getUserById(id: string): UserRow | undefined {
    return this.sqlite.prepare("SELECT * FROM users WHERE id = ?").get(id) as
      | UserRow
      | undefined;
  }

  insertUser(user: UserRow): void {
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

  updateUserAuth(userId: string, salt: string, iterations: number, authHash: string): void {
    this.sqlite
      .prepare(
        "UPDATE users SET salt = ?, kdf_iterations = ?, auth_hash = ? WHERE id = ?",
      )
      .run(salt, iterations, authHash, userId);
  }

  getVault(userId: string): VaultRow | undefined {
    return this.sqlite
      .prepare("SELECT * FROM vaults WHERE user_id = ?")
      .get(userId) as VaultRow | undefined;
  }

  insertVault(vault: VaultRow): void {
    this.sqlite
      .prepare(
        `INSERT INTO vaults (user_id, ciphertext, iv, revision, updated_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(vault.user_id, vault.ciphertext, vault.iv, vault.revision, vault.updated_at);
  }

  updateVault(
    userId: string,
    ciphertext: string,
    iv: string,
    revision: number,
    updatedAt: string,
  ): void {
    this.sqlite
      .prepare(
        `UPDATE vaults
         SET ciphertext = ?, iv = ?, revision = ?, updated_at = ?
         WHERE user_id = ?`,
      )
      .run(ciphertext, iv, revision, updatedAt, userId);
  }

  insertSession(session: SessionRow): void {
    this.sqlite
      .prepare(
        `INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
         VALUES (?, ?, ?, ?)`,
      )
      .run(session.token_hash, session.user_id, session.created_at, session.expires_at);
  }

  getSession(tokenHash: string): SessionRow | undefined {
    return this.sqlite
      .prepare("SELECT * FROM sessions WHERE token_hash = ?")
      .get(tokenHash) as SessionRow | undefined;
  }

  deleteSession(tokenHash: string): void {
    this.sqlite.prepare("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash);
  }

  deleteUserSessions(userId: string): void {
    this.sqlite.prepare("DELETE FROM sessions WHERE user_id = ?").run(userId);
  }

  close(): void {
    this.sqlite.close();
  }
}
