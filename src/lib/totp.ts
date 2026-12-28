import { asBufferSource } from "./encoding";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export interface TotpCode {
  code: string;
  remaining: number;
  period: number;
}

export function normalizeTotpSecret(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) {
    return "";
  }
  if (trimmed.toLowerCase().startsWith("otpauth://")) {
    try {
      const url = new URL(trimmed);
      return (url.searchParams.get("secret") ?? "").replace(/\s+/g, "").toUpperCase();
    } catch {
      return "";
    }
  }
  return trimmed.replace(/[\s-]+/g, "").toUpperCase();
}

export function decodeBase32(secret: string): Uint8Array {
  const normalized = normalizeTotpSecret(secret).replace(/=+$/g, "");
  if (!normalized) {
    throw new Error("TOTP secret is empty");
  }
  let bits = 0;
  let value = 0;
  const output: number[] = [];
  for (const char of normalized) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index === -1) {
      throw new Error("TOTP secret is not valid Base32");
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(output);
}

function counterBytes(counter: number): Uint8Array {
  const bytes = new Uint8Array(8);
  let remaining = counter;
  for (let i = 7; i >= 0; i -= 1) {
    bytes[i] = remaining & 0xff;
    remaining = Math.floor(remaining / 256);
  }
  return bytes;
}

export async function generateTotp(
  secret: string,
  timestampMs: number = Date.now(),
  period = 30,
  digits = 6,
): Promise<TotpCode> {
  const keyBytes = decodeBase32(secret);
  const counter = Math.floor(timestampMs / 1000 / period);
  const key = await crypto.subtle.importKey(
    "raw",
    asBufferSource(keyBytes),
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  const hmac = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, asBufferSource(counterBytes(counter))),
  );
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const binary =
    ((hmac[offset]! & 0x7f) << 24) |
    ((hmac[offset + 1]! & 0xff) << 16) |
    ((hmac[offset + 2]! & 0xff) << 8) |
    (hmac[offset + 3]! & 0xff);
  const otp = (binary % 10 ** digits).toString().padStart(digits, "0");
  const remaining = period - (Math.floor(timestampMs / 1000) % period);
  return { code: otp, remaining, period };
}

export function isProbablyTotpSecret(value: string): boolean {
  try {
    const decoded = decodeBase32(value);
    return decoded.byteLength >= 10;
  } catch {
    return false;
  }
}
