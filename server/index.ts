import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import express, { type NextFunction, type Request, type Response } from "express";
import {
  dummySaltForEmail,
  hashSecret,
  hashToken,
  isValidEmail,
  normalizeEmail,
  randomToken,
  verifySecret,
} from "./auth.js";
import { LockwellDb, type UserRow } from "./db.js";
import { applyVaultWrite } from "./sync.js";

const MIN_KDF_ITERATIONS = 600_000;
const MAX_BLOB_CHARS = 2_000_000;
const SESSION_DAYS = 30;
const __dirname = dirname(fileURLToPath(import.meta.url));

interface RateBucket {
  count: number;
  resetAt: number;
}

const rateBuckets = new Map<string, RateBucket>();

function nowIso(): string {
  return new Date().toISOString();
}

function clientKey(req: Request, extra = ""): string {
  return `${req.ip ?? "unknown"}:${extra}`;
}

function rateLimit(key: string, limit: number, windowMs: number): boolean {
  const now = Date.now();
  const bucket = rateBuckets.get(key);
  if (!bucket || bucket.resetAt < now) {
    rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (bucket.count >= limit) {
    return false;
  }
  bucket.count += 1;
  return true;
}

function isBase64(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_BLOB_CHARS && /^[A-Za-z0-9+/=]+$/.test(value);
}

function publicVault(row: { ciphertext: string; iv: string; revision: number; updated_at: string }) {
  return {
    ciphertext: row.ciphertext,
    iv: row.iv,
    revision: row.revision,
    updatedAt: row.updated_at,
  };
}

function readBearer(req: Request): string | null {
  const header = req.header("authorization");
  if (!header?.startsWith("Bearer ")) {
    return null;
  }
  return header.slice("Bearer ".length).trim() || null;
}

export interface CreateServerOptions {
  dbPath: string;
  pepper?: string;
  serveStatic?: boolean;
}

export function createServer(options: CreateServerOptions) {
  const db = new LockwellDb(options.dbPath);
  const pepper = options.pepper ?? process.env.LOCKWELL_PEPPER ?? "lockwell-dev-pepper";
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", 1);
  app.use(express.json({ limit: "2mb" }));

  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; worker-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
    );
    if (req.path.startsWith("/api/")) {
      res.setHeader("Cache-Control", "no-store");
    }
    next();
  });

  function issueSession(userId: string): string {
    const token = randomToken();
    const created = new Date();
    const expires = new Date(created.getTime() + SESSION_DAYS * 24 * 60 * 60 * 1000);
    db.insertSession({
      token_hash: hashToken(token),
      user_id: userId,
      created_at: created.toISOString(),
      expires_at: expires.toISOString(),
    });
    return token;
  }

  function requireUser(req: Request, res: Response): UserRow | null {
    const token = readBearer(req);
    if (!token) {
      res.status(401).json({ error: "Authentication required" });
      return null;
    }
    const session = db.getSession(hashToken(token));
    if (!session || Date.parse(session.expires_at) < Date.now()) {
      if (session) {
        db.deleteSession(session.token_hash);
      }
      res.status(401).json({ error: "Session expired" });
      return null;
    }
    const user = db.getUserById(session.user_id);
    if (!user) {
      res.status(401).json({ error: "Authentication required" });
      return null;
    }
    return user;
  }

  app.get("/api/health", (_req, res) => {
    res.json({ ok: true, service: "lockwell" });
  });

  app.post("/api/auth/prelogin", (req, res) => {
    const email = normalizeEmail(String(req.body?.email ?? ""));
    if (!isValidEmail(email)) {
      res.status(400).json({ error: "Enter a valid email address" });
      return;
    }
    if (!rateLimit(clientKey(req, `prelogin:${email}`), 30, 15 * 60 * 1000)) {
      res.status(429).json({ error: "Too many attempts. Try again later." });
      return;
    }
    const user = db.getUserByEmail(email);
    res.json({
      salt: user?.salt ?? dummySaltForEmail(email, pepper),
      kdfIterations: user?.kdf_iterations ?? MIN_KDF_ITERATIONS,
    });
  });

  app.post("/api/auth/register", async (req, res) => {
    try {
      const email = normalizeEmail(String(req.body?.email ?? ""));
      const salt = req.body?.salt;
      const kdfIterations = Number(req.body?.kdfIterations);
      const authVerifier = req.body?.authVerifier;
      const vault = req.body?.vault;
      if (!isValidEmail(email)) {
        res.status(400).json({ error: "Enter a valid email address" });
        return;
      }
      if (!rateLimit(clientKey(req, "register"), 10, 15 * 60 * 1000)) {
        res.status(429).json({ error: "Too many attempts. Try again later." });
        return;
      }
      if (!isBase64(salt) || !isBase64(authVerifier) || !isBase64(vault?.iv) || !isBase64(vault?.ciphertext)) {
        res.status(400).json({ error: "Registration payload is invalid" });
        return;
      }
      if (!Number.isInteger(kdfIterations) || kdfIterations < MIN_KDF_ITERATIONS) {
        res.status(400).json({ error: "KDF parameters are too weak" });
        return;
      }
      if (db.getUserByEmail(email)) {
        res.status(409).json({ error: "An account with this email already exists" });
        return;
      }
      const userId = randomUUID();
      const createdAt = nowIso();
      db.insertUser({
        id: userId,
        email,
        salt,
        kdf_iterations: kdfIterations,
        auth_hash: await hashSecret(authVerifier),
        created_at: createdAt,
      });
      db.insertVault({
        user_id: userId,
        ciphertext: vault.ciphertext,
        iv: vault.iv,
        revision: 1,
        updated_at: createdAt,
      });
      const token = issueSession(userId);
      res.status(201).json({
        token,
        email,
        salt,
        kdfIterations,
        vault: {
          ciphertext: vault.ciphertext,
          iv: vault.iv,
          revision: 1,
          updatedAt: createdAt,
        },
      });
    } catch {
      res.status(500).json({ error: "Unable to create account" });
    }
  });

  app.post("/api/auth/login", async (req, res) => {
    try {
      const email = normalizeEmail(String(req.body?.email ?? ""));
      const authVerifier = req.body?.authVerifier;
      if (!isValidEmail(email) || typeof authVerifier !== "string") {
        res.status(400).json({ error: "Invalid email or master password" });
        return;
      }
      if (!rateLimit(clientKey(req, `login:${email}`), 12, 15 * 60 * 1000)) {
        res.status(429).json({ error: "Too many attempts. Try again later." });
        return;
      }
      const user = db.getUserByEmail(email);
      const dummyHash = await hashSecret("dummy-verifier-value");
      const ok = user
        ? await verifySecret(authVerifier, user.auth_hash)
        : await verifySecret(authVerifier, dummyHash);
      if (!user || !ok) {
        res.status(401).json({ error: "Invalid email or master password" });
        return;
      }
      const vault = db.getVault(user.id);
      if (!vault) {
        res.status(500).json({ error: "Vault is missing" });
        return;
      }
      const token = issueSession(user.id);
      res.json({
        token,
        email: user.email,
        salt: user.salt,
        kdfIterations: user.kdf_iterations,
        vault: publicVault(vault),
      });
    } catch {
      res.status(500).json({ error: "Unable to sign in" });
    }
  });

  app.post("/api/auth/logout", (req, res) => {
    const token = readBearer(req);
    if (token) {
      db.deleteSession(hashToken(token));
    }
    res.json({ ok: true });
  });

  app.get("/api/vault", (req, res) => {
    const user = requireUser(req, res);
    if (!user) return;
    const vault = db.getVault(user.id);
    if (!vault) {
      res.status(404).json({ error: "Vault not found" });
      return;
    }
    res.json(publicVault(vault));
  });

  app.put("/api/vault", (req, res) => {
    const user = requireUser(req, res);
    if (!user) return;
    const vault = db.getVault(user.id);
    if (!vault) {
      res.status(404).json({ error: "Vault not found" });
      return;
    }
    const expectedRevision = Number(req.body?.expectedRevision);
    const iv = req.body?.iv;
    const ciphertext = req.body?.ciphertext;
    if (!isBase64(iv) || !isBase64(ciphertext)) {
      res.status(400).json({ error: "Vault payload is invalid" });
      return;
    }
    const result = applyVaultWrite({
      currentRevision: vault.revision,
      expectedRevision,
    });
    if (!result.ok) {
      res.status(409).json({
        error: "Vault was updated on another device",
        vault: publicVault(vault),
      });
      return;
    }
    const updatedAt = nowIso();
    db.updateVault(user.id, ciphertext, iv, result.nextRevision, updatedAt);
    res.json({
      ciphertext,
      iv,
      revision: result.nextRevision,
      updatedAt,
    });
  });

  app.post("/api/account/password", async (req, res) => {
    try {
      const user = requireUser(req, res);
      if (!user) return;
      const authVerifier = req.body?.authVerifier;
      const newSalt = req.body?.newSalt;
      const newKdfIterations = Number(req.body?.newKdfIterations);
      const newAuthVerifier = req.body?.newAuthVerifier;
      const vaultBody = req.body?.vault;
      const expectedRevision = Number(req.body?.expectedRevision);
      if (
        typeof authVerifier !== "string" ||
        !isBase64(newSalt) ||
        !isBase64(newAuthVerifier) ||
        !isBase64(vaultBody?.iv) ||
        !isBase64(vaultBody?.ciphertext)
      ) {
        res.status(400).json({ error: "Password change payload is invalid" });
        return;
      }
      if (!Number.isInteger(newKdfIterations) || newKdfIterations < MIN_KDF_ITERATIONS) {
        res.status(400).json({ error: "KDF parameters are too weak" });
        return;
      }
      const verified = await verifySecret(authVerifier, user.auth_hash);
      if (!verified) {
        res.status(401).json({ error: "Current master password is incorrect" });
        return;
      }
      const vault = db.getVault(user.id);
      if (!vault) {
        res.status(404).json({ error: "Vault not found" });
        return;
      }
      const result = applyVaultWrite({
        currentRevision: vault.revision,
        expectedRevision,
      });
      if (!result.ok) {
        res.status(409).json({
          error: "Vault was updated on another device",
          vault: publicVault(vault),
        });
        return;
      }
      const updatedAt = nowIso();
      db.updateUserAuth(
        user.id,
        newSalt,
        newKdfIterations,
        await hashSecret(newAuthVerifier),
      );
      db.updateVault(
        user.id,
        vaultBody.ciphertext,
        vaultBody.iv,
        result.nextRevision,
        updatedAt,
      );
      db.deleteUserSessions(user.id);
      const token = issueSession(user.id);
      res.json({
        token,
        email: user.email,
        salt: newSalt,
        kdfIterations: newKdfIterations,
        vault: {
          ciphertext: vaultBody.ciphertext,
          iv: vaultBody.iv,
          revision: result.nextRevision,
          updatedAt,
        },
      });
    } catch {
      res.status(500).json({ error: "Unable to change master password" });
    }
  });

  const distDir = join(__dirname, "..", "dist");
  if (options.serveStatic && existsSync(distDir)) {
    app.use(express.static(distDir, { index: false, maxAge: "1h" }));
    app.get(/^(?!\/api\/).*/, (_req, res) => {
      res.sendFile(join(distDir, "index.html"));
    });
  }

  app.use((error: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error("Unhandled server error");
    res.status(500).json({ error: "Internal server error" });
    void error;
  });

  return { app, db };
}

export function startServer(): void {
  const port = Number(process.env.PORT ?? (process.env.NODE_ENV === "production" ? 8080 : 8787));
  const dbPath = process.env.LOCKWELL_DB ?? join(__dirname, "..", "data", "lockwell.sqlite");
  const serveStatic = process.env.NODE_ENV === "production" || process.env.LOCKWELL_SERVE_STATIC === "1";
  const { app } = createServer({ dbPath, serveStatic });
  app.listen(port, "0.0.0.0", () => {
    console.log(`Lockwell listening on http://127.0.0.1:${port}`);
  });
}

const isDirectRun = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isDirectRun) {
  startServer();
}
