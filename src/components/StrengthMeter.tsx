import { measurePassword, type StrengthResult } from "../lib/generator";

export function StrengthMeter({
  password,
  result,
}: {
  password?: string;
  result?: StrengthResult;
}) {
  const strength = result ?? measurePassword(password ?? "");
  if (!(password || result)) {
    return null;
  }
  return (
    <div className="strength" aria-live="polite">
      <div className="strength-bar" data-score={strength.score}>
        <i />
      </div>
      <div className="tiny muted">
        {strength.label} · {Math.round(strength.bits)} bits
      </div>
    </div>
  );
}
