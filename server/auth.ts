const encoder = new TextEncoder();

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export const MAX_EMAIL_LENGTH = 254;

export function isValidEmail(email: string): boolean {
  return email.length <= MAX_EMAIL_LENGTH && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let mismatch = 0;
  for (let i = 0; i < a.length; i += 1) {
    mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return mismatch === 0;
}

export function randomToken(bytes = 32): string {
  const buffer = new Uint8Array(bytes);
  crypto.getRandomValues(buffer);
  return bytesToBase64Url(buffer);
}

async function hmacSha256(pepper: string, value: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(pepper),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(value)));
}

export async function hashSecret(secret: string, pepper: string): Promise<string> {
  return `hmac$${bytesToBase64(await hmacSha256(pepper, `auth:${secret}`))}`;
}

export async function verifySecret(
  secret: string,
  stored: string,
  pepper: string,
): Promise<boolean> {
  if (!stored.startsWith("hmac$")) {
    return false;
  }
  const expected = await hashSecret(secret, pepper);
  return timingSafeEqual(expected, stored);
}

export async function dummySaltForEmail(
  email: string,
  pepper: string,
  purpose: "login" | "recovery" = "login",
): Promise<string> {
  const label = purpose === "login" ? "salt" : "recovery-salt";
  const mac = await hmacSha256(pepper, `${label}:${normalizeEmail(email)}`);
  return bytesToBase64(mac.subarray(0, 16));
}

export async function hashToken(token: string, pepper: string): Promise<string> {
  return bytesToHex(await hmacSha256(pepper, `session:${token}`));
}
