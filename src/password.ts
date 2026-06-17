/**
 * Cryptographically secure password generator backed by Web Crypto API.
 *
 * Guarantees at least one character from each enabled character class, then
 * fills the remaining length from the combined charset. The full result is
 * shuffled with a Fisher-Yates algorithm driven by `crypto.getRandomValues`.
 */

export interface PasswordOptions {
  /** Total password length. */
  length: number;
  /** Include uppercase letters (A–Z). */
  upper: boolean;
  /** Include lowercase letters (a–z). */
  lower: boolean;
  /** Include digits (0–9). */
  digits: boolean;
  /** Include symbols (!@#$%^&*…). */
  symbols: boolean;
}

const UPPER   = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER   = 'abcdefghijklmnopqrstuvwxyz';
const DIGITS  = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{}|;:,.<>?';

/**
 * Generates a cryptographically random password satisfying `opts`.
 * Falls back to lowercase + digits when no character class is enabled.
 */
export function generatePassword(opts: PasswordOptions): string {
  let charset = '';
  const required: string[] = [];

  if (opts.upper)   { charset += UPPER;   required.push(UPPER[randInt(UPPER.length)] as string); }
  if (opts.lower)   { charset += LOWER;   required.push(LOWER[randInt(LOWER.length)] as string); }
  if (opts.digits)  { charset += DIGITS;  required.push(DIGITS[randInt(DIGITS.length)] as string); }
  if (opts.symbols) { charset += SYMBOLS; required.push(SYMBOLS[randInt(SYMBOLS.length)] as string); }

  if (!charset) charset = LOWER + DIGITS;

  const remaining = opts.length - required.length;
  const rest = Array.from(
    { length: Math.max(0, remaining) },
    () => charset[randInt(charset.length)] as string,
  );

  return shuffle([...required, ...rest]).join('');
}

function randInt(max: number): number {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return (arr[0] as number) % max;
}

function shuffle<T>(arr: T[]): T[] {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randInt(i + 1);
    [arr[i], arr[j]] = [arr[j] as T, arr[i] as T];
  }
  return arr;
}
