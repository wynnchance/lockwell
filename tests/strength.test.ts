import { describe, expect, it } from "vitest";
import { generatePassphrase, generatePassword, measurePassword } from "../src/lib/generator.ts";
import {
  MIN_MASTER_PASSWORD_SCORE,
  assertStrongMasterPassword,
  measureMasterPassword,
} from "../src/lib/strength.ts";

describe("master password strength", () => {
  it("rejects guessable passwords that the simple estimate rated as strong", async () => {
    for (const weak of ["password1234", "Password123!", "qwertyuiop12", "letmein2026!", "Summer2026!!"]) {
      // The old meter: length times character variety.
      expect(measurePassword(weak).score, weak).toBeGreaterThanOrEqual(MIN_MASTER_PASSWORD_SCORE);
      // The new one sees the pattern.
      expect((await measureMasterPassword(weak)).score, weak).toBeLessThan(MIN_MASTER_PASSWORD_SCORE);
      await expect(assertStrongMasterPassword(weak)).rejects.toThrow(/too easy to guess/);
    }
  });

  it("accepts generated passwords and passphrases", async () => {
    const password = generatePassword({
      length: 20,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      excludeAmbiguous: true,
    });
    const passphrase = generatePassphrase({ words: 5, separator: "-", capitalize: true, includeNumber: true });
    await expect(assertStrongMasterPassword(password)).resolves.toBeUndefined();
    await expect(assertStrongMasterPassword(passphrase)).resolves.toBeUndefined();
  });

  it("counts the account email against the password", async () => {
    const withEmail = await measureMasterPassword("chancewynn-lockwell", ["chancewynn@example.com"]);
    const without = await measureMasterPassword("chancewynn-lockwell");
    expect(withEmail.bits).toBeLessThan(without.bits);
  });
});
