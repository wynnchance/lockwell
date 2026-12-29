export const KDF_ITERATIONS = 600_000;
export const VAULT_FORMAT_VERSION = 2;
export const BACKUP_FORMAT = "lockwell-backup";
export const RECOVERY_KIT_FORMAT = "lockwell-recovery-kit";
export const HISTORY_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
export const TRASH_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
export const HISTORY_COALESCE_MS = 15 * 60 * 1000;
export const HISTORY_BYTE_BUDGET = 600_000;
export const MAX_PASSWORD_HISTORY = 20;
export const RECOVERY_REMINDER_INTERVAL_MS = 7 * 24 * 60 * 60 * 1000;
export const VAULT_HISTORY_LIMIT_TEXT =
  "Version history is kept for 30 days. Edits made within 15 minutes are combined into one version. If the vault is very large, older copies inside those 30 days may be combined further so the encrypted vault stays within storage limits.";
export const PASSWORD_HISTORY_LIMIT_TEXT =
  "Each login keeps up to 20 previous passwords.";

export type ThemePreference = "light" | "dark" | "system";
export type ItemType = "login" | "note";

export interface VaultSettings {
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  theme: ThemePreference;
  lockOnHide: boolean;
  recoveryKitCreatedAt: string | null;
  recoveryKitFingerprint: string;
  recoveryReminderDismissedFingerprint: string;
  recoveryReminderDismissedAt: string | null;
}

export interface PasswordHistoryEntry {
  password: string;
  changedAt: string;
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
  passwordHistory: PasswordHistoryEntry[];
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

export interface TrashEntry {
  item: VaultItem;
  deletedAt: string;
}

export interface VaultSnapshot {
  id: string;
  savedAt: string;
  label: string;
  items: VaultItem[];
  trash: TrashEntry[];
}

export interface VaultData {
  version: number;
  items: VaultItem[];
  trash: TrashEntry[];
  history: VaultSnapshot[];
  historyCompacted: boolean;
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

export interface RecoveryKit {
  format: typeof RECOVERY_KIT_FORMAT;
  version: number;
  email: string;
  createdAt: string;
  kdf: KdfParams;
  cipher: {
    name: "AES-256-GCM";
    iv: string;
    ciphertext: string;
  };
  /**
   * Only present in kit files written by older versions. New kit files never
   * hold the key: the file is useless without the key the user wrote down.
   */
  recoveryKey?: string;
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
  /** The sync session token. Held in memory only while the vault is unlocked. */
  sessionToken: string | null;
  /**
   * The session token as it is stored on disk: encrypted with the vault key, so a copy of the
   * browser's storage cannot be used to reach the server without the master password.
   */
  sessionTokenEnc?: EncryptedBlob | null;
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
  lockOnHide: true,
  recoveryKitCreatedAt: null,
  recoveryKitFingerprint: "",
  recoveryReminderDismissedFingerprint: "",
  recoveryReminderDismissedAt: null,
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
    trash: [],
    history: [],
    historyCompacted: false,
    settings: { ...DEFAULT_SETTINGS },
  };
}

export function isLoginItem(item: VaultItem): item is LoginItem {
  return item.type === "login";
}

export function isSecureNote(item: VaultItem): item is SecureNote {
  return item.type === "note";
}
