import { useEffect, useState } from "react";
import { generateTotp, isProbablyTotpSecret } from "../lib/totp";

export function TotpBadge({
  secret,
  onCopy,
}: {
  secret: string;
  onCopy: (code: string) => void;
}) {
  const [code, setCode] = useState("------");
  const [remaining, setRemaining] = useState(30);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!isProbablyTotpSecret(secret)) {
      setError(secret ? "TOTP secret is invalid" : "");
      setCode("------");
      return;
    }
    let cancelled = false;
    const tick = async () => {
      try {
        const next = await generateTotp(secret);
        if (!cancelled) {
          setCode(next.code);
          setRemaining(next.remaining);
          setError("");
        }
      } catch {
        if (!cancelled) {
          setError("Unable to generate TOTP code");
        }
      }
    };
    void tick();
    const id = window.setInterval(() => {
      void tick();
    }, 1000);
    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
  }, [secret]);

  if (!secret) {
    return null;
  }

  return (
    <div className="totp-box">
      <div>
        <div className="tiny muted">Authenticator code · {remaining}s</div>
        <div className="totp-code mono">{error ? "------" : `${code.slice(0, 3)} ${code.slice(3)}`}</div>
        {error ? <div className="tiny" style={{ color: "var(--danger)" }}>{error}</div> : null}
      </div>
      <button className="btn" type="button" onClick={() => onCopy(code)} disabled={Boolean(error)}>
        Copy
      </button>
    </div>
  );
}
