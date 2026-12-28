export const KDF_ITERATIONS = 600_000;
export const VAULT_FORMAT_VERSION = 1;
export const BACKUP_FORMAT = "lockwell-backup";

export type ThemePreference = "light" | "dark" | "system";
export type ItemType = "login" | "note";

export interface VaultSettings {
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  theme: ThemePreference;
}

export interface LoginItem {
  id: string;
  type: "login";
  title: string;
  url: string;
  username: string;
  password: string;
  totpSecret: string;
  category: string;
  tags: string[];
  favorite: boolean;
  notes: string;
  createdAt: string;
  updatedAt: string;
}

export interface SecureNote {
  id: string;
  type: "note";
  title: string;
  content: string;
  category: string;
  tags: string[];
  favorite: boolean;
  createdAt: string;
  updatedAt: string;
}

export type VaultItem = LoginItem | SecureNote;

export interface VaultData {
  version: number;
  items: VaultItem[];
  settings: VaultSettings;
}

export interface EncryptedBlob {
  iv: string;
  ciphertext: string;
}

export interface KdfParams {
  name: "PBKDF2-SHA256";
  iterations: number;
  salt: string;
}

export interface EncryptedBackup {
  format: typeof BACKUP_FORMAT;
  version: number;
  kdf: KdfParams;
  cipher: {
    name: "AES-256-GCM";
    iv: string;
    ciphertext: string;
  };
  exportedAt: string;
}

export interface RemoteVault extends EncryptedBlob {
  revision: number;
  updatedAt: string;
}

export interface AccountRecord {
  email: string;
  salt: string;
  kdfIterations: number;
  vault: EncryptedBlob;
  revision: number;
  updatedAt: string;
  sessionToken: string | null;
  pendingSync: boolean;
  lastSyncedAt: string | null;
}

export interface DerivedSecrets {
  encryptionKey: CryptoKey;
  authVerifier: string;
}

export const DEFAULT_SETTINGS: VaultSettings = {
  autoLockMinutes: 5,
  clipboardClearSeconds: 30,
  theme: "system",
};

export const DEFAULT_CATEGORIES = [
  "Personal",
  "Work",
  "Finance",
  "Social",
  "Shopping",
  "Other",
] as const;

export function emptyVault(): VaultData {
  return {
    version: VAULT_FORMAT_VERSION,
    items: [],
    settings: { ...DEFAULT_SETTINGS },
  };
}

export function isLoginItem(item: VaultItem): item is LoginItem {
  return item.type === "login";
}

export function isSecureNote(item: VaultItem): item is SecureNote {
  return item.type === "note";
}
