import { describe, expect, it } from "vitest";
import {
  createEncryptedBackup,
  decryptVault,
  deriveSecrets,
  encryptVault,
  generateSalt,
  openEncryptedBackup,
} from "../src/lib/crypto.ts";
import {
  assertRecoveryKit,
  createRecoveryKit,
  generateRecoveryKey,
  openRecoveryKit,
  recoveryKitPrintHtml,
} from "../src/lib/recovery.ts";
import { emptyVault, KDF_ITERATIONS } from "../src/lib/types.ts";
import { createLogin } from "../src/lib/vault.ts";

describe("recovery kit and independent backups", () => {
  it("opens a recovery kit with the recovery key and rejects a wrong key", async () => {
    const vault = emptyVault();
    vault.items.push(createLogin({ title: "Mail", password: "recovery-secret" }));
    const { kit, recoveryKey } = await createRecoveryKit("ada@example.com", vault);
    const opened = await openRecoveryKit(kit, recoveryKey);
    expect(opened.items[0]?.title).toBe("Mail");
    await expect(openRecoveryKit(kit, generateRecoveryKey())).rejects.toThrow();
    expect(JSON.stringify(kit.cipher)).not.toContain("recovery-secret");
  });

  it("never writes the recovery key into the kit file", async () => {
    const vault = emptyVault();
    vault.items.push(createLogin({ title: "Mail", password: "recovery-secret" }));
    const { kit, recoveryKey } = await createRecoveryKit("ada@example.com", vault);
    const file = JSON.stringify(kit);
    expect(file).not.toContain(recoveryKey);
    expect(file).not.toContain(recoveryKey.replace(/-/g, ""));
    expect("recoveryKey" in kit).toBe(false);
    // The file on its own must still be accepted as a kit when the key is typed in.
    expect(assertRecoveryKit(JSON.parse(file)).cipher.ciphertext).toBe(kit.cipher.ciphertext);
  });

  it("escapes the account email on the printable recovery page", async () => {
    const { kit, recoveryKey } = await createRecoveryKit(
      "<img/src=x/onerror=alert(1)>@example.com",
      emptyVault(),
    );
    const html = recoveryKitPrintHtml(kit, recoveryKey);
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img/src=x/onerror=alert(1)&gt;@example.com");
    expect(html).toContain(recoveryKey);
  });

  it("exports and restores an encrypted backup without any server", async () => {
    const vault = emptyVault();
    vault.items.push(createLogin({ title: "Offline", password: "backup-secret" }));
    const backup = await createEncryptedBackup("backup-master-password", vault, KDF_ITERATIONS);
    expect(JSON.stringify(backup)).not.toContain("backup-secret");
    const restored = await openEncryptedBackup("backup-master-password", backup);
    expect(restored.items[0]?.title).toBe("Offline");
    await expect(openEncryptedBackup("wrong-master-password", backup)).rejects.toThrow();
  });

  it("still encrypts vault history and trash as opaque ciphertext", async () => {
    const salt = generateSalt();
    const secrets = await deriveSecrets("history-master-password", salt, KDF_ITERATIONS);
    const vault = emptyVault();
    vault.items.push(createLogin({ title: "Now", password: "current-secret" }));
    vault.history = [
      {
        id: "snap",
        savedAt: new Date().toISOString(),
        label: "Vault change",
        items: [createLogin({ title: "Then", password: "old-secret" })],
        trash: [],
      },
    ];
    const blob = await encryptVault(secrets.encryptionKey, vault);
    expect(blob.ciphertext).not.toContain("old-secret");
    expect(blob.ciphertext).not.toContain("current-secret");
    const opened = await decryptVault(secrets.encryptionKey, blob);
    expect(opened.history[0]?.items[0]?.title).toBe("Then");
  });
});
