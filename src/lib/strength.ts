import { measurePassword, measureStrength, type StrengthResult } from "./generator";

/**
 * Lowest strength accepted for a master password: "Fair", about 36 bits of guessing work.
 * The master password is the only thing protecting the vault, so the check has to see through
 * dictionary words, common passwords, keyboard runs, dates, and letter-for-symbol swaps.
 */
export const MIN_MASTER_PASSWORD_SCORE = 2;
export const WEAK_MASTER_PASSWORD_MESSAGE =
  "This master password is too easy to guess. Use four or more unrelated words, or a longer mix that is not built from common words, names, dates, or keyboard patterns.";

export interface MasterPasswordStrength extends StrengthResult {
  /** A short hint from the estimator about what makes the password weak, if anything. */
  warning: string;
}

type Estimator = (password: string, userInputs: string[]) => MasterPasswordStrength;

let estimator: Promise<Estimator> | null = null;

/**
 * Loads the pattern-aware estimator. It carries large word lists, so it is fetched only when a
 * master password is being chosen instead of on every app start.
 */
function loadEstimator(): Promise<Estimator> {
  if (!estimator) {
    estimator = (async () => {
      const [{ ZxcvbnFactory }, common, english] = await Promise.all([
        import("@zxcvbn-ts/core"),
        import("@zxcvbn-ts/language-common"),
        import("@zxcvbn-ts/language-en"),
      ]);
      const zxcvbn = new ZxcvbnFactory({
        translations: english.translations,
        graphs: common.adjacencyGraphs,
        dictionary: { ...common.dictionary, ...english.dictionary },
      });
      return (password: string, userInputs: string[]) => {
        const result = zxcvbn.check(password, userInputs);
        const bits = result.guessesLog10 * Math.log2(10);
        return { ...measureStrength(bits), warning: result.feedback.warning ?? "" };
      };
    })();
    // Let a later attempt retry if the download failed, for example while offline.
    estimator.catch(() => {
      estimator = null;
    });
  }
  return estimator;
}

/**
 * Estimates how hard a master password is to guess. `userInputs` are things an attacker would
 * try first, such as the account email.
 */
export async function measureMasterPassword(
  password: string,
  userInputs: string[] = [],
): Promise<MasterPasswordStrength> {
  if (!password) {
    return { ...measureStrength(0), warning: "" };
  }
  // Very long inputs are slow to analyse and are not weak for lack of length.
  const sample = password.slice(0, 128);
  const inputs = userInputs.flatMap((value) => [value, ...value.split(/[@._\-+\s]+/)]).filter(Boolean);
  try {
    return (await loadEstimator())(sample, inputs);
  } catch {
    // The estimator could not be loaded. Fall back to the simple length-and-character estimate
    // so the screen still works; it is more generous, which is why it is not the default.
    return { ...measurePassword(sample), warning: "" };
  }
}

export async function assertStrongMasterPassword(
  password: string,
  userInputs: string[] = [],
): Promise<void> {
  const strength = await measureMasterPassword(password, userInputs);
  if (strength.score < MIN_MASTER_PASSWORD_SCORE) {
    throw new Error(WEAK_MASTER_PASSWORD_MESSAGE);
  }
}
