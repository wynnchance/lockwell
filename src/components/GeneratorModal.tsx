import { useMemo, useState } from "react";
import {
  DEFAULT_PASSPHRASE_OPTIONS,
  DEFAULT_PASSWORD_OPTIONS,
  generatePassphrase,
  generatePassword,
  measureStrength,
  passphraseEntropyBits,
  passwordEntropyBits,
  type PassphraseOptions,
  type PasswordOptions,
} from "../lib/generator";
import { StrengthMeter } from "./StrengthMeter";

export function GeneratorModal({
  onClose,
  onUse,
}: {
  onClose: () => void;
  onUse?: (value: string) => void;
}) {
  const [mode, setMode] = useState<"password" | "passphrase">("password");
  const [passwordOptions, setPasswordOptions] = useState<PasswordOptions>(DEFAULT_PASSWORD_OPTIONS);
  const [passphraseOptions, setPassphraseOptions] = useState<PassphraseOptions>(
    DEFAULT_PASSPHRASE_OPTIONS,
  );
  const [value, setValue] = useState(() => generatePassword(DEFAULT_PASSWORD_OPTIONS));

  const strength = useMemo(() => {
    if (mode === "password") {
      return measureStrength(passwordEntropyBits(value, passwordOptions));
    }
    return measureStrength(passphraseEntropyBits(passphraseOptions));
  }, [mode, passphraseOptions, passwordOptions, value]);

  function regenerate(
    nextMode = mode,
    nextPassword = passwordOptions,
    nextPassphrase = passphraseOptions,
  ) {
    setValue(
      nextMode === "password"
        ? generatePassword(nextPassword)
        : generatePassphrase(nextPassphrase),
    );
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal stack" onClick={(event) => event.stopPropagation()}>
        <div className="spread">
          <h2 style={{ margin: 0, fontFamily: "var(--serif)" }}>Generator</h2>
          <button className="btn btn-ghost" type="button" onClick={onClose}>
            Close
          </button>
        </div>
        <div className="row">
          <button
            className={`chip ${mode === "password" ? "active" : ""}`}
            type="button"
            onClick={() => {
              setMode("password");
              regenerate("password");
            }}
          >
            Password
          </button>
          <button
            className={`chip ${mode === "passphrase" ? "active" : ""}`}
            type="button"
            onClick={() => {
              setMode("passphrase");
              regenerate("passphrase");
            }}
          >
            Passphrase
          </button>
        </div>
        <div className="banner mono" style={{ wordBreak: "break-all", fontSize: "1.05rem" }}>
          {value}
        </div>
        <StrengthMeter result={strength} />
        {mode === "password" ? (
          <div className="stack">
            <label className="field">
              <span>Length: {passwordOptions.length}</span>
              <input
                type="range"
                min={8}
                max={64}
                value={passwordOptions.length}
                onChange={(event) => {
                  const next = { ...passwordOptions, length: Number(event.target.value) };
                  setPasswordOptions(next);
                  regenerate("password", next);
                }}
              />
            </label>
            {(
              [
                ["uppercase", "Uppercase"],
                ["lowercase", "Lowercase"],
                ["numbers", "Numbers"],
                ["symbols", "Symbols"],
                ["excludeAmbiguous", "Exclude ambiguous characters"],
              ] as const
            ).map(([key, label]) => (
              <label key={key} className="row">
                <input
                  type="checkbox"
                  checked={passwordOptions[key]}
                  onChange={(event) => {
                    const next = { ...passwordOptions, [key]: event.target.checked };
                    setPasswordOptions(next);
                    try {
                      regenerate("password", next);
                    } catch {
                      setValue("");
                    }
                  }}
                />
                {label}
              </label>
            ))}
          </div>
        ) : (
          <div className="stack">
            <label className="field">
              <span>Words: {passphraseOptions.words}</span>
              <input
                type="range"
                min={3}
                max={8}
                value={passphraseOptions.words}
                onChange={(event) => {
                  const next = { ...passphraseOptions, words: Number(event.target.value) };
                  setPassphraseOptions(next);
                  regenerate("passphrase", passwordOptions, next);
                }}
              />
            </label>
            <label className="field">
              <span>Separator</span>
              <input
                value={passphraseOptions.separator}
                onChange={(event) => {
                  const next = { ...passphraseOptions, separator: event.target.value || "-" };
                  setPassphraseOptions(next);
                  regenerate("passphrase", passwordOptions, next);
                }}
              />
            </label>
            <label className="row">
              <input
                type="checkbox"
                checked={passphraseOptions.capitalize}
                onChange={(event) => {
                  const next = { ...passphraseOptions, capitalize: event.target.checked };
                  setPassphraseOptions(next);
                  regenerate("passphrase", passwordOptions, next);
                }}
              />
              Capitalize words
            </label>
            <label className="row">
              <input
                type="checkbox"
                checked={passphraseOptions.includeNumber}
                onChange={(event) => {
                  const next = { ...passphraseOptions, includeNumber: event.target.checked };
                  setPassphraseOptions(next);
                  regenerate("passphrase", passwordOptions, next);
                }}
              />
              Include a number
            </label>
          </div>
        )}
        <div className="row wrap">
          <button className="btn" type="button" onClick={() => regenerate()}>
            Generate again
          </button>
          <button
            className="btn"
            type="button"
            onClick={() => navigator.clipboard.writeText(value)}
          >
            Copy
          </button>
          {onUse ? (
            <button className="btn btn-primary" type="button" onClick={() => onUse(value)}>
              Use this
            </button>
          ) : null}
        </div>
      </div>
    </div>
  );
}
