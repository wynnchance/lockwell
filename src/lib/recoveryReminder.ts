import {
  RECOVERY_REMINDER_INTERVAL_MS,
  type VaultData,
  type VaultItem,
} from "./types";

export interface KitDrift {
  added: number;
  changed: number;
  removed: number;
  total: number;
}

export interface RecoveryReminder {
  show: boolean;
  reason: "changes" | "periodic" | null;
  drift: KitDrift;
  daysOld: number;
  message: string;
}

export function vaultChangeFingerprint(items: VaultItem[]): string {
  return JSON.stringify(
    items
      .map((item) => [item.id, item.updatedAt] as const)
      .sort((left, right) => left[0].localeCompare(right[0])),
  );
}

export function measureKitDrift(previousFingerprint: string, items: VaultItem[]): KitDrift {
  const previous = new Map<string, string>();
  if (previousFingerprint) {
    try {
      const parsed = JSON.parse(previousFingerprint) as Array<[string, string]>;
      for (const [id, updatedAt] of parsed) {
        if (id && updatedAt) {
          previous.set(id, updatedAt);
        }
      }
    } catch {
      // An unreadable fingerprint is treated as a full change set.
    }
  }
  let added = 0;
  let changed = 0;
  const seen = new Set<string>();
  for (const item of items) {
    seen.add(item.id);
    const before = previous.get(item.id);
    if (!before) {
      added += 1;
    } else if (before !== item.updatedAt) {
      changed += 1;
    }
  }
  let removed = 0;
  for (const id of previous.keys()) {
    if (!seen.has(id)) {
      removed += 1;
    }
  }
  return { added, changed, removed, total: added + changed + removed };
}

function daysBetween(from: string, now: number): number {
  return Math.max(0, Math.floor((now - Date.parse(from)) / (24 * 60 * 60 * 1000)));
}

export function recoveryReminder(vault: VaultData, now = Date.now()): RecoveryReminder {
  const createdAt = vault.settings.recoveryKitCreatedAt;
  const fingerprint = vaultChangeFingerprint(vault.items);
  const drift = measureKitDrift(vault.settings.recoveryKitFingerprint, vault.items);
  if (!createdAt) {
    return { show: false, reason: null, drift, daysOld: 0, message: "" };
  }
  const daysOld = daysBetween(createdAt, now);
  const dismissedFingerprint = vault.settings.recoveryReminderDismissedFingerprint;
  const dismissedAt = vault.settings.recoveryReminderDismissedAt;
  const dismissedRecently =
    Boolean(dismissedAt) && now - Date.parse(dismissedAt!) < RECOVERY_REMINDER_INTERVAL_MS;

  if (drift.total > 0 && fingerprint !== dismissedFingerprint) {
    const parts = [
      drift.added ? `${drift.added} added` : "",
      drift.changed ? `${drift.changed} changed` : "",
      drift.removed ? `${drift.removed} removed` : "",
    ].filter(Boolean);
    return {
      show: true,
      reason: "changes",
      drift,
      daysOld,
      message: `Your recovery kit is out of date (${parts.join(", ")} since it was created). Regenerate it so recovery includes the latest vault.`,
    };
  }

  if (daysOld >= 7 && !dismissedRecently) {
    return {
      show: true,
      reason: "periodic",
      drift,
      daysOld,
      message: `Your recovery kit is ${daysOld} days old. Regenerate it and store the new kit somewhere secure.`,
    };
  }

  return { show: false, reason: null, drift, daysOld, message: "" };
}
