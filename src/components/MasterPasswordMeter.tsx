import { useEffect, useState } from "react";
import {
  MIN_MASTER_PASSWORD_SCORE,
  WEAK_MASTER_PASSWORD_MESSAGE,
  measureMasterPassword,
  type MasterPasswordStrength,
} from "../lib/strength";
import { StrengthMeter } from "./StrengthMeter";

/**
 * Tracks the strength of a master password as it is typed. `strength` is null while the
 * estimate for the current text is still being worked out.
 */
export function useMasterPasswordStrength(
  password: string,
  email = "",
): { strength: MasterPasswordStrength | null; tooWeak: boolean } {
  const [state, setState] = useState<{ password: string; strength: MasterPasswordStrength } | null>(
    null,
  );
  useEffect(() => {
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void measureMasterPassword(password, email ? [email] : []).then((strength) => {
        if (!cancelled) {
          setState({ password, strength });
        }
      });
    }, 120);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [password, email]);
  const strength = state && state.password === password ? state.strength : null;
  return {
    strength,
    tooWeak: Boolean(password) && strength !== null && strength.score < MIN_MASTER_PASSWORD_SCORE,
  };
}

export function MasterPasswordMeter({
  password,
  strength,
}: {
  password: string;
  strength: MasterPasswordStrength | null;
}) {
  if (!password) {
    return null;
  }
  if (!strength) {
    return <div className="tiny muted">Checking strength…</div>;
  }
  const weak = strength.score < MIN_MASTER_PASSWORD_SCORE;
  return (
    <>
      <StrengthMeter result={strength} />
      {weak ? (
        <div className="banner warn">
          {WEAK_MASTER_PASSWORD_MESSAGE}
          {strength.warning ? ` ${strength.warning}` : ""}
        </div>
      ) : null}
    </>
  );
}
