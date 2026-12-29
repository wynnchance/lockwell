import { sessionAbortSignal } from "./sessionGuard";
import type { EncryptedBlob, RemoteVault } from "./types";

export class ApiError extends Error {
  status: number;
  payload: unknown;

  constructor(message: string, status: number, payload: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.payload = payload;
  }
}

export interface PreloginResponse {
  salt: string;
  kdfIterations: number;
}

export interface AuthSuccess {
  token: string;
  email: string;
  salt: string;
  kdfIterations: number;
  vault: RemoteVault;
}

export interface ConflictPayload {
  error: string;
  vault: RemoteVault;
}

async function parseJson(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) {
    return null;
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return { error: text };
  }
}

async function request<T>(
  path: string,
  options: RequestInit & { token?: string | null } = {},
): Promise<T> {
  const headers = new Headers(options.headers);
  headers.set("Accept", "application/json");
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (options.token) {
    headers.set("Authorization", `Bearer ${options.token}`);
  }
  const response = await fetch(path, {
    ...options,
    headers,
    signal: options.signal ?? sessionAbortSignal(),
  });
  const payload = await parseJson(response);
  if (!response.ok) {
    const message =
      payload && typeof payload === "object" && "error" in payload
        ? String((payload as { error: unknown }).error)
        : `Request failed (${response.status})`;
    throw new ApiError(message, response.status, payload);
  }
  return payload as T;
}

export async function apiHealth(): Promise<boolean> {
  try {
    const result = await request<{ ok: boolean }>("/api/health");
    return result.ok === true;
  } catch {
    return false;
  }
}

export function prelogin(email: string): Promise<PreloginResponse> {
  return request<PreloginResponse>("/api/auth/prelogin", {
    method: "POST",
    body: JSON.stringify({ email }),
  });
}

export function registerAccount(input: {
  email: string;
  salt: string;
  kdfIterations: number;
  authVerifier: string;
  vault: EncryptedBlob;
  inviteCode?: string;
}): Promise<AuthSuccess> {
  return request<AuthSuccess>("/api/auth/register", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function loginAccount(input: {
  email: string;
  authVerifier: string;
}): Promise<AuthSuccess> {
  return request<AuthSuccess>("/api/auth/login", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function logoutAccount(token: string): Promise<{ ok: boolean }> {
  return request<{ ok: boolean }>("/api/auth/logout", {
    method: "POST",
    token,
  });
}

export function fetchVault(token: string): Promise<RemoteVault> {
  return request<RemoteVault>("/api/vault", { token });
}

export function putVault(
  token: string,
  input: EncryptedBlob & { expectedRevision: number },
): Promise<RemoteVault> {
  return request<RemoteVault>("/api/vault", {
    method: "PUT",
    token,
    body: JSON.stringify(input),
  });
}

export function changeRemotePassword(
  token: string,
  input: {
    authVerifier: string;
    newSalt: string;
    newKdfIterations: number;
    newAuthVerifier: string;
    vault: EncryptedBlob;
    expectedRevision: number;
  },
): Promise<AuthSuccess> {
  return request<AuthSuccess>("/api/account/password", {
    method: "POST",
    token,
    body: JSON.stringify(input),
  });
}

export function isConflictError(error: unknown): error is ApiError {
  return error instanceof ApiError && error.status === 409;
}

export function isAuthError(error: unknown): error is ApiError {
  return error instanceof ApiError && error.status === 401;
}

export interface RecoveryPreloginResponse {
  salt: string;
  kdfIterations: number;
}

export function saveRecoveryEnvelope(
  token: string,
  input: {
    /** Verifier for the current master password. A session token alone cannot set a recovery key. */
    currentAuthVerifier: string;
    salt: string;
    kdfIterations: number;
    authVerifier: string;
    vault: EncryptedBlob;
  },
): Promise<{ ok: boolean }> {
  return request<{ ok: boolean }>("/api/account/recovery", {
    method: "POST",
    token,
    body: JSON.stringify(input),
  });
}

export function recoveryPrelogin(email: string): Promise<RecoveryPreloginResponse> {
  return request<RecoveryPreloginResponse>("/api/auth/recovery/prelogin", {
    method: "POST",
    body: JSON.stringify({ email }),
  });
}

export function fetchRecoveryVault(input: {
  email: string;
  recoveryVerifier: string;
}): Promise<EncryptedBlob> {
  return request<EncryptedBlob>("/api/auth/recovery/vault", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function recoverAccount(input: {
  email: string;
  recoveryVerifier: string;
  newSalt: string;
  newKdfIterations: number;
  newAuthVerifier: string;
  vault: EncryptedBlob;
}): Promise<AuthSuccess> {
  return request<AuthSuccess>("/api/auth/recover", {
    method: "POST",
    body: JSON.stringify(input),
  });
}
