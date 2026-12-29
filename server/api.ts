import {
  dummySaltForEmail,
  hashSecret,
  hashToken,
  isValidEmail,
  normalizeEmail,
  randomToken,
  timingSafeEqual,
  verifySecret,
} from "./auth.js";
import type { LockwellStore, UserRow } from "./store.js";
import { applyVaultWrite } from "./sync.js";

const MIN_KDF_ITERATIONS = 600_000;
const MAX_BLOB_CHARS = 1_500_000;
const SESSION_DAYS = 30;
/** Wrong master-password guesses allowed per account per window, across all IP addresses. */
export const MAX_FAILED_LOGINS_PER_ACCOUNT = 20;
const FAILED_LOGIN_WINDOW_MS = 60 * 60 * 1000;

export const MAX_BODY_BYTES = 4 * 1024 * 1024;

/** Headers for every response, including the app page and its assets. */
export const DOCUMENT_SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Strict-Transport-Security": "max-age=31536000",
  "Content-Security-Policy":
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; worker-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
};

const SECURITY_HEADERS: Record<string, string> = {
  ...DOCUMENT_SECURITY_HEADERS,
  "Cache-Control": "no-store",
};

export const MIN_INVITE_CODE_LENGTH = 16;

export type RegistrationPolicy =
  | { mode: "open" }
  | { mode: "invite"; code: string }
  | { mode: "closed"; reason: string };

/**
 * Decides who may create an account.
 * - LOCKWELL_INVITE_CODE set: new accounts need that code.
 * - LOCKWELL_OPEN_REGISTRATION=1: anyone may register.
 * - Neither: use the fallback, which is "closed" for any real deployment.
 */
export function registrationPolicy(
  settings: { inviteCode?: string | null; openRegistration?: string | null },
  fallback: "open" | "closed",
): RegistrationPolicy {
  const code = settings.inviteCode?.trim();
  if (code) {
    if (code.length < MIN_INVITE_CODE_LENGTH) {
      return {
        mode: "closed",
        reason: `Registration is closed: the server's invite code must be at least ${MIN_INVITE_CODE_LENGTH} characters.`,
      };
    }
    return { mode: "invite", code };
  }
  if (settings.openRegistration === "1" || fallback === "open") {
    return { mode: "open" };
  }
  return { mode: "closed", reason: "Registration is closed on this server." };
}

export interface ApiContext {
  store: LockwellStore;
  pepper: string;
  clientIp: string;
  registration: RegistrationPolicy;
}

function nowIso(): string {
  return new Date().toISOString();
}

function isBase64(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= MAX_BLOB_CHARS &&
    /^[A-Za-z0-9+/=]+$/.test(value)
  );
}

function publicVault(row: { ciphertext: string; iv: string; revision: number; updated_at: string }) {
  return {
    ciphertext: row.ciphertext,
    iv: row.iv,
    revision: row.revision,
    updatedAt: row.updated_at,
  };
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...SECURITY_HEADERS,
    },
  });
}

async function readJson(request: Request): Promise<Record<string, unknown>> {
  try {
    const body = (await request.json()) as unknown;
    if (body && typeof body === "object") {
      return body as Record<string, unknown>;
    }
    return {};
  } catch {
    return {};
  }
}

function readBearer(request: Request): string | null {
  const header = request.headers.get("authorization");
  if (!header?.startsWith("Bearer ")) {
    return null;
  }
  return header.slice("Bearer ".length).trim() || null;
}

async function issueSession(store: LockwellStore, pepper: string, userId: string): Promise<string> {
  const token = randomToken();
  const created = new Date();
  await store.deleteExpiredSessions(created.toISOString());
  const expires = new Date(created.getTime() + SESSION_DAYS * 24 * 60 * 60 * 1000);
  await store.insertSession({
    token_hash: await hashToken(token, pepper),
    user_id: userId,
    created_at: created.toISOString(),
    expires_at: expires.toISOString(),
  });
  return token;
}

async function requireUser(
  request: Request,
  store: LockwellStore,
  pepper: string,
): Promise<UserRow | Response> {
  const token = readBearer(request);
  if (!token) {
    return json({ error: "Authentication required" }, 401);
  }
  const session = await store.getSession(await hashToken(token, pepper));
  if (!session || Date.parse(session.expires_at) < Date.now()) {
    if (session) {
      await store.deleteSession(session.token_hash);
    }
    return json({ error: "Session expired" }, 401);
  }
  const user = await store.getUserById(session.user_id);
  if (!user) {
    return json({ error: "Authentication required" }, 401);
  }
  return user;
}

export async function handleApi(request: Request, ctx: ApiContext): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();

  try {
    const declaredLength = Number(request.headers.get("content-length") ?? "0");
    if (Number.isFinite(declaredLength) && declaredLength > MAX_BODY_BYTES) {
      return json({ error: "Request is too large" }, 413);
    }

    if (method === "GET" && path === "/api/health") {
      return json({ ok: true, service: "lockwell" });
    }

    if (method === "POST" && path === "/api/auth/recovery/prelogin") {
      const body = await readJson(request);
      const email = normalizeEmail(String(body.email ?? ""));
      if (!isValidEmail(email)) {
        return json({ error: "Enter a valid email address" }, 400);
      }
      if (!(await ctx.store.hitRateLimit(`${ctx.clientIp}:recovery-prelogin:${email}`, 20, 15 * 60 * 1000))) {
        return json({ error: "Too many attempts. Try again later." }, 429);
      }
      // Only the KDF parameters are public. The encrypted recovery copy is released by
      // /api/auth/recovery/vault once the caller proves it holds the recovery key, and an
      // unknown account gets a stable dummy salt so this endpoint does not reveal who has a kit.
      const user = await ctx.store.getUserByEmail(email);
      const hasKit = Boolean(user?.recovery_salt && user.recovery_iv && user.recovery_ciphertext);
      return json({
        salt: hasKit ? user!.recovery_salt : await dummySaltForEmail(email, ctx.pepper, "recovery"),
        kdfIterations: hasKit ? (user!.recovery_iterations ?? MIN_KDF_ITERATIONS) : MIN_KDF_ITERATIONS,
      });
    }

    if (method === "POST" && path === "/api/auth/recovery/vault") {
      const body = await readJson(request);
      const email = normalizeEmail(String(body.email ?? ""));
      const recoveryVerifier = body.recoveryVerifier;
      if (!isValidEmail(email) || typeof recoveryVerifier !== "string") {
        return json({ error: "Recovery failed" }, 400);
      }
      if (!(await ctx.store.hitRateLimit(`${ctx.clientIp}:recovery-vault:${email}`, 8, 15 * 60 * 1000))) {
        return json({ error: "Too many attempts. Try again later." }, 429);
      }
      const user = await ctx.store.getUserByEmail(email);
      const dummyHash = await hashSecret("dummy-recovery-verifier", ctx.pepper);
      const ok = await verifySecret(recoveryVerifier, user?.recovery_auth_hash ?? dummyHash, ctx.pepper);
      if (!user?.recovery_auth_hash || !user.recovery_iv || !user.recovery_ciphertext || !ok) {
        return json({ error: "Recovery failed" }, 401);
      }
      return json({
        iv: user.recovery_iv,
        ciphertext: user.recovery_ciphertext,
        updatedAt: user.recovery_updated_at,
      });
    }

    if (method === "POST" && path === "/api/auth/recover") {
      const body = await readJson(request);
      const email = normalizeEmail(String(body.email ?? ""));
      const recoveryVerifier = body.recoveryVerifier;
      const newSalt = body.newSalt;
      const newKdfIterations = Number(body.newKdfIterations);
      const newAuthVerifier = body.newAuthVerifier;
      const vault = body.vault as { iv?: unknown; ciphertext?: unknown } | undefined;
      if (!isValidEmail(email) || typeof recoveryVerifier !== "string") {
        return json({ error: "Recovery failed" }, 400);
      }
      if (!(await ctx.store.hitRateLimit(`${ctx.clientIp}:recover:${email}`, 8, 15 * 60 * 1000))) {
        return json({ error: "Too many attempts. Try again later." }, 429);
      }
      if (
        !isBase64(newSalt) ||
        !isBase64(newAuthVerifier) ||
        !isBase64(vault?.iv) ||
        !isBase64(vault?.ciphertext)
      ) {
        return json({ error: "Recovery payload is invalid" }, 400);
      }
      if (!Number.isInteger(newKdfIterations) || newKdfIterations < MIN_KDF_ITERATIONS) {
        return json({ error: "KDF parameters are too weak" }, 400);
      }
      const user = await ctx.store.getUserByEmail(email);
      const dummyHash = await hashSecret("dummy-recovery-verifier", ctx.pepper);
      const ok = user?.recovery_auth_hash
        ? await verifySecret(recoveryVerifier, user.recovery_auth_hash, ctx.pepper)
        : await verifySecret(recoveryVerifier, dummyHash, ctx.pepper);
      if (!user || !ok) {
        return json({ error: "Recovery failed" }, 401);
      }
      const currentVault = await ctx.store.getVault(user.id);
      const updatedAt = nowIso();
      const nextRevision = (currentVault?.revision ?? 0) + 1;
      if (currentVault) {
        const updated = await ctx.store.updateVaultIfRevision(
          user.id,
          vault.ciphertext,
          vault.iv,
          currentVault.revision,
          nextRevision,
          updatedAt,
        );
        if (!updated) {
          return json({ error: "Vault was updated on another device" }, 409);
        }
      } else {
        await ctx.store.insertVault({
          user_id: user.id,
          ciphertext: vault.ciphertext,
          iv: vault.iv,
          revision: nextRevision,
          updated_at: updatedAt,
        });
      }
      await ctx.store.updateUserAuth(
        user.id,
        newSalt,
        newKdfIterations,
        await hashSecret(newAuthVerifier, ctx.pepper),
      );
      await ctx.store.deleteUserSessions(user.id);
      const token = await issueSession(ctx.store, ctx.pepper, user.id);
      return json({
        token,
        email: user.email,
        salt: newSalt,
        kdfIterations: newKdfIterations,
        vault: {
          ciphertext: vault.ciphertext,
          iv: vault.iv,
          revision: nextRevision,
          updatedAt,
        },
      });
    }

    if (method === "POST" && path === "/api/auth/prelogin") {
      const body = await readJson(request);
      const email = normalizeEmail(String(body.email ?? ""));
      if (!isValidEmail(email)) {
        return json({ error: "Enter a valid email address" }, 400);
      }
      if (!(await ctx.store.hitRateLimit(`${ctx.clientIp}:prelogin:${email}`, 30, 15 * 60 * 1000))) {
        return json({ error: "Too many attempts. Try again later." }, 429);
      }
      const user = await ctx.store.getUserByEmail(email);
      return json({
        salt: user?.salt ?? (await dummySaltForEmail(email, ctx.pepper)),
        kdfIterations: user?.kdf_iterations ?? MIN_KDF_ITERATIONS,
      });
    }

    if (method === "POST" && path === "/api/auth/register") {
      const body = await readJson(request);
      const email = normalizeEmail(String(body.email ?? ""));
      const salt = body.salt;
      const kdfIterations = Number(body.kdfIterations);
      const authVerifier = body.authVerifier;
      const vault = body.vault as { iv?: unknown; ciphertext?: unknown } | undefined;
      if (!isValidEmail(email)) {
        return json({ error: "Enter a valid email address" }, 400);
      }
      if (!(await ctx.store.hitRateLimit(`${ctx.clientIp}:register`, 10, 15 * 60 * 1000))) {
        return json({ error: "Too many attempts. Try again later." }, 429);
      }
      if (ctx.registration.mode === "closed") {
        return json({ error: ctx.registration.reason }, 403);
      }
      if (ctx.registration.mode === "invite") {
        const supplied = typeof body.inviteCode === "string" ? body.inviteCode.trim() : "";
        // Compare keyed hashes so the check takes the same time whatever was supplied.
        const [expected, actual] = await Promise.all([
          hashSecret(ctx.registration.code, ctx.pepper),
          hashSecret(supplied, ctx.pepper),
        ]);
        if (!supplied || !timingSafeEqual(expected, actual)) {
          return json({ error: "A valid invite code is required to create an account." }, 403);
        }
      }
      if (
        !isBase64(salt) ||
        !isBase64(authVerifier) ||
        !isBase64(vault?.iv) ||
        !isBase64(vault?.ciphertext)
      ) {
        return json({ error: "Registration payload is invalid" }, 400);
      }
      if (!Number.isInteger(kdfIterations) || kdfIterations < MIN_KDF_ITERATIONS) {
        return json({ error: "KDF parameters are too weak" }, 400);
      }
      if (await ctx.store.getUserByEmail(email)) {
        return json({ error: "An account with this email already exists" }, 409);
      }
      const userId = crypto.randomUUID();
      const createdAt = nowIso();
      await ctx.store.insertUser({
        id: userId,
        email,
        salt,
        kdf_iterations: kdfIterations,
        auth_hash: await hashSecret(authVerifier, ctx.pepper),
        created_at: createdAt,
        recovery_salt: null,
        recovery_iterations: null,
        recovery_auth_hash: null,
        recovery_iv: null,
        recovery_ciphertext: null,
        recovery_updated_at: null,
      });
      await ctx.store.insertVault({
        user_id: userId,
        ciphertext: vault.ciphertext,
        iv: vault.iv,
        revision: 1,
        updated_at: createdAt,
      });
      const token = await issueSession(ctx.store, ctx.pepper, userId);
      return json(
        {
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
        },
        201,
      );
    }

    if (method === "POST" && path === "/api/auth/login") {
      const body = await readJson(request);
      const email = normalizeEmail(String(body.email ?? ""));
      const authVerifier = body.authVerifier;
      if (!isValidEmail(email) || typeof authVerifier !== "string") {
        return json({ error: "Invalid email or master password" }, 400);
      }
      if (!(await ctx.store.hitRateLimit(`${ctx.clientIp}:login:${email}`, 12, 15 * 60 * 1000))) {
        return json({ error: "Too many attempts. Try again later." }, 429);
      }
      // Per-account cap, whatever address the guesses come from. While it is reached even the
      // right password is refused, otherwise an attacker could keep testing guesses. It is
      // tracked for unknown emails too, so it does not reveal which accounts exist.
      const failureKey = `login-failures:${email}`;
      if ((await ctx.store.rateLimitCount(failureKey)) >= MAX_FAILED_LOGINS_PER_ACCOUNT) {
        return json(
          { error: "Too many wrong attempts for this account. Try again in up to an hour." },
          429,
        );
      }
      const user = await ctx.store.getUserByEmail(email);
      const dummyHash = await hashSecret("dummy-verifier-value", ctx.pepper);
      const ok = user
        ? await verifySecret(authVerifier, user.auth_hash, ctx.pepper)
        : await verifySecret(authVerifier, dummyHash, ctx.pepper);
      if (!user || !ok) {
        await ctx.store.hitRateLimit(failureKey, MAX_FAILED_LOGINS_PER_ACCOUNT, FAILED_LOGIN_WINDOW_MS);
        return json({ error: "Invalid email or master password" }, 401);
      }
      const vault = await ctx.store.getVault(user.id);
      if (!vault) {
        return json({ error: "Vault is missing" }, 500);
      }
      const token = await issueSession(ctx.store, ctx.pepper, user.id);
      return json({
        token,
        email: user.email,
        salt: user.salt,
        kdfIterations: user.kdf_iterations,
        vault: publicVault(vault),
      });
    }

    if (method === "POST" && path === "/api/auth/logout") {
      const token = readBearer(request);
      if (token) {
        await ctx.store.deleteSession(await hashToken(token, ctx.pepper));
      }
      return json({ ok: true });
    }

    if (method === "GET" && path === "/api/vault") {
      const user = await requireUser(request, ctx.store, ctx.pepper);
      if (user instanceof Response) return user;
      const vault = await ctx.store.getVault(user.id);
      if (!vault) {
        return json({ error: "Vault not found" }, 404);
      }
      return json(publicVault(vault));
    }

    if (method === "PUT" && path === "/api/vault") {
      const user = await requireUser(request, ctx.store, ctx.pepper);
      if (user instanceof Response) return user;
      const vault = await ctx.store.getVault(user.id);
      if (!vault) {
        return json({ error: "Vault not found" }, 404);
      }
      const body = await readJson(request);
      const expectedRevision = Number(body.expectedRevision);
      const iv = body.iv;
      const ciphertext = body.ciphertext;
      if (!isBase64(iv) || !isBase64(ciphertext)) {
        return json({ error: "Vault payload is invalid" }, 400);
      }
      const result = applyVaultWrite({
        currentRevision: vault.revision,
        expectedRevision,
      });
      if (!result.ok) {
        return json(
          {
            error: "Vault was updated on another device",
            vault: publicVault(vault),
          },
          409,
        );
      }
      const updatedAt = nowIso();
      const updated = await ctx.store.updateVaultIfRevision(
        user.id,
        ciphertext,
        iv,
        expectedRevision,
        result.nextRevision,
        updatedAt,
      );
      if (!updated) {
        const current = await ctx.store.getVault(user.id);
        return json(
          {
            error: "Vault was updated on another device",
            vault: current ? publicVault(current) : publicVault(vault),
          },
          409,
        );
      }
      return json({
        ciphertext,
        iv,
        revision: result.nextRevision,
        updatedAt,
      });
    }

    if (method === "POST" && path === "/api/account/password") {
      const user = await requireUser(request, ctx.store, ctx.pepper);
      if (user instanceof Response) return user;
      const body = await readJson(request);
      const authVerifier = body.authVerifier;
      const newSalt = body.newSalt;
      const newKdfIterations = Number(body.newKdfIterations);
      const newAuthVerifier = body.newAuthVerifier;
      const vaultBody = body.vault as { iv?: unknown; ciphertext?: unknown } | undefined;
      const expectedRevision = Number(body.expectedRevision);
      if (
        typeof authVerifier !== "string" ||
        !isBase64(newSalt) ||
        !isBase64(newAuthVerifier) ||
        !isBase64(vaultBody?.iv) ||
        !isBase64(vaultBody?.ciphertext)
      ) {
        return json({ error: "Password change payload is invalid" }, 400);
      }
      if (!Number.isInteger(newKdfIterations) || newKdfIterations < MIN_KDF_ITERATIONS) {
        return json({ error: "KDF parameters are too weak" }, 400);
      }
      const verified = await verifySecret(authVerifier, user.auth_hash, ctx.pepper);
      if (!verified) {
        return json({ error: "Current master password is incorrect" }, 401);
      }
      const vault = await ctx.store.getVault(user.id);
      if (!vault) {
        return json({ error: "Vault not found" }, 404);
      }
      const result = applyVaultWrite({
        currentRevision: vault.revision,
        expectedRevision,
      });
      if (!result.ok) {
        return json(
          {
            error: "Vault was updated on another device",
            vault: publicVault(vault),
          },
          409,
        );
      }
      const updatedAt = nowIso();
      const updated = await ctx.store.updateVaultIfRevision(
        user.id,
        vaultBody.ciphertext,
        vaultBody.iv,
        expectedRevision,
        result.nextRevision,
        updatedAt,
      );
      if (!updated) {
        const current = await ctx.store.getVault(user.id);
        return json(
          {
            error: "Vault was updated on another device",
            vault: current ? publicVault(current) : publicVault(vault),
          },
          409,
        );
      }
      await ctx.store.updateUserAuth(
        user.id,
        newSalt,
        newKdfIterations,
        await hashSecret(newAuthVerifier, ctx.pepper),
      );
      await ctx.store.deleteUserSessions(user.id);
      const token = await issueSession(ctx.store, ctx.pepper, user.id);
      return json({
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
    }

    if (method === "POST" && path === "/api/account/recovery") {
      const user = await requireUser(request, ctx.store, ctx.pepper);
      if (user instanceof Response) return user;
      const body = await readJson(request);
      const salt = body.salt;
      const kdfIterations = Number(body.kdfIterations);
      const authVerifier = body.authVerifier;
      const currentAuthVerifier = body.currentAuthVerifier;
      const vault = body.vault as { iv?: unknown; ciphertext?: unknown } | undefined;
      if (
        typeof currentAuthVerifier !== "string" ||
        !isBase64(salt) ||
        !isBase64(authVerifier) ||
        !isBase64(vault?.iv) ||
        !isBase64(vault?.ciphertext)
      ) {
        return json({ error: "Recovery payload is invalid" }, 400);
      }
      if (!Number.isInteger(kdfIterations) || kdfIterations < MIN_KDF_ITERATIONS) {
        return json({ error: "KDF parameters are too weak" }, 400);
      }
      // A recovery key can reset the master password, so a session token alone must not be
      // able to set one. Require proof of the current master password as well.
      if (!(await ctx.store.hitRateLimit(`${ctx.clientIp}:set-recovery:${user.id}`, 8, 15 * 60 * 1000))) {
        return json({ error: "Too many attempts. Try again later." }, 429);
      }
      if (!(await verifySecret(currentAuthVerifier, user.auth_hash, ctx.pepper))) {
        return json({ error: "Current master password is incorrect" }, 401);
      }
      await ctx.store.updateUserRecovery(user.id, {
        salt,
        iterations: kdfIterations,
        authHash: await hashSecret(authVerifier, ctx.pepper),
        iv: vault.iv,
        ciphertext: vault.ciphertext,
        updatedAt: nowIso(),
      });
      return json({ ok: true });
    }

    return json({ error: "Not found" }, 404);
  } catch (error) {
    console.error(error);
    return json({ error: "Internal server error" }, 500);
  }
}
