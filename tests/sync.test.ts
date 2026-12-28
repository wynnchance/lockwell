import { describe, expect, it } from "vitest";
import { applyVaultWrite } from "../server/sync.ts";

describe("vault sync versioning", () => {
  it("increments the revision when the expected revision matches", () => {
    expect(applyVaultWrite({ currentRevision: 4, expectedRevision: 4 })).toEqual({
      ok: true,
      nextRevision: 5,
    });
  });

  it("detects a conflict when another device already wrote a newer revision", () => {
    expect(applyVaultWrite({ currentRevision: 7, expectedRevision: 6 })).toEqual({
      ok: false,
      conflict: true,
      currentRevision: 7,
    });
  });

  it("rejects missing or invalid expected revisions", () => {
    expect(applyVaultWrite({ currentRevision: 1, expectedRevision: 0 }).ok).toBe(false);
  });
});
