import { PASSPHRASE_WORDS } from "./words";

export interface PasswordOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

export interface PassphraseOptions {
  words: number;
  separator: string;
  capitalize: boolean;
  includeNumber: boolean;
}

const UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const UPPER_AMBIGUOUS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER = "abcdefghijkmnopqrstuvwxyz";
const LOWER_AMBIGUOUS = "abcdefghijklmnopqrstuvwxyz";
const NUMBERS = "23456789";
const NUMBERS_AMBIGUOUS = "0123456789";
const SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?";

export const DEFAULT_PASSWORD_OPTIONS: PasswordOptions = {
  length: 20,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
  excludeAmbiguous: true,
};

export const DEFAULT_PASSPHRASE_OPTIONS: PassphraseOptions = {
  words: 5,
  separator: "-",
  capitalize: true,
  includeNumber: true,
};

function randomIndex(max: number): number {
  if (max <= 0) {
    throw new Error("Character set is empty");
  }
  const limit = Math.floor(0x100000000 / max) * max;
  const buffer = new Uint32Array(1);
  let value = 0;
  do {
    crypto.getRandomValues(buffer);
    value = buffer[0]!;
  } while (value >= limit);
  return value % max;
}

function pickChar(charset: string): string {
  return charset[randomIndex(charset.length)]!;
}

export function buildCharset(options: PasswordOptions): string {
  let charset = "";
  if (options.uppercase) {
    charset += options.excludeAmbiguous ? UPPER : UPPER_AMBIGUOUS;
  }
  if (options.lowercase) {
    charset += options.excludeAmbiguous ? LOWER : LOWER_AMBIGUOUS;
  }
  if (options.numbers) {
    charset += options.excludeAmbiguous ? NUMBERS : NUMBERS_AMBIGUOUS;
  }
  if (options.symbols) {
    charset += SYMBOLS;
  }
  return charset;
}

export function generatePassword(options: PasswordOptions): string {
  const charset = buildCharset(options);
  if (!charset) {
    throw new Error("Select at least one character type");
  }
  const length = Math.min(128, Math.max(8, Math.round(options.length)));
  const required: string[] = [];
  if (options.uppercase) {
    required.push(pickChar(options.excludeAmbiguous ? UPPER : UPPER_AMBIGUOUS));
  }
  if (options.lowercase) {
    required.push(pickChar(options.excludeAmbiguous ? LOWER : LOWER_AMBIGUOUS));
  }
  if (options.numbers) {
    required.push(pickChar(options.excludeAmbiguous ? NUMBERS : NUMBERS_AMBIGUOUS));
  }
  if (options.symbols) {
    required.push(pickChar(SYMBOLS));
  }
  const chars = [...required];
  while (chars.length < length) {
    chars.push(pickChar(charset));
  }
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j]!, chars[i]!];
  }
  return chars.join("");
}

export function generatePassphrase(options: PassphraseOptions): string {
  const count = Math.min(12, Math.max(3, Math.round(options.words)));
  const words: string[] = [];
  for (let i = 0; i < count; i += 1) {
    let word = PASSPHRASE_WORDS[randomIndex(PASSPHRASE_WORDS.length)]!;
    if (options.capitalize) {
      word = word[0]!.toUpperCase() + word.slice(1);
    }
    words.push(word);
  }
  if (options.includeNumber) {
    const index = randomIndex(words.length);
    words[index] = `${words[index]}${randomIndex(10)}`;
  }
  return words.join(options.separator);
}

export function passwordEntropyBits(password: string, options?: PasswordOptions): number {
  if (!password) {
    return 0;
  }
  const charsetSize = options ? buildCharset(options).length : estimateCharsetSize(password);
  if (charsetSize <= 1) {
    return 0;
  }
  return password.length * Math.log2(charsetSize);
}

export function passphraseEntropyBits(options: PassphraseOptions): number {
  const wordBits = Math.log2(PASSPHRASE_WORDS.length) * options.words;
  const numberBits = options.includeNumber ? Math.log2(10) + Math.log2(options.words) : 0;
  return wordBits + numberBits;
}

function estimateCharsetSize(password: string): number {
  let size = 0;
  if (/[a-z]/.test(password)) size += 26;
  if (/[A-Z]/.test(password)) size += 26;
  if (/[0-9]/.test(password)) size += 10;
  if (/[^A-Za-z0-9]/.test(password)) size += 20;
  return size;
}

export type StrengthLabel = "Too weak" | "Weak" | "Fair" | "Strong" | "Excellent";

export interface StrengthResult {
  bits: number;
  score: 0 | 1 | 2 | 3 | 4;
  label: StrengthLabel;
}

export function measureStrength(bits: number): StrengthResult {
  if (bits < 28) return { bits, score: 0, label: "Too weak" };
  if (bits < 36) return { bits, score: 1, label: "Weak" };
  if (bits < 60) return { bits, score: 2, label: "Fair" };
  if (bits < 80) return { bits, score: 3, label: "Strong" };
  return { bits, score: 4, label: "Excellent" };
}

export function measurePassword(password: string): StrengthResult {
  return measureStrength(passwordEntropyBits(password));
}
