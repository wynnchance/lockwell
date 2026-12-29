import { describe, expect, it } from "vitest";
import { generatePassword, generatePassphrase, measurePassword } from "../src/lib/generator.ts";
import { generateTotp } from "../src/lib/totp.ts";

describe("generator and TOTP", () => {
  it("generates passwords that include the requested character classes", () => {
    const password = generatePassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      excludeAmbiguous: true,
    });
    expect(password).toHaveLength(24);
    expect(password).toMatch(/[A-Z]/);
    expect(password).toMatch(/[a-z]/);
    expect(password).toMatch(/[0-9]/);
    expect(password).toMatch(/[^A-Za-z0-9]/);
    expect(measurePassword(password).score).toBeGreaterThanOrEqual(3);
  });

  it("generates a memorable passphrase", () => {
    const phrase = generatePassphrase({
      words: 5,
      separator: "-",
      capitalize: true,
      includeNumber: true,
    });
    expect(phrase.split("-")).toHaveLength(5);
  });

  it("produces a 6-digit TOTP code for a known secret", async () => {
    const result = await generateTotp("JBSWY3DPEHPK3PXP", 0, 30, 6);
    expect(result.code).toMatch(/^\d{6}$/);
    expect(result.remaining).toBeGreaterThan(0);
  });
});
