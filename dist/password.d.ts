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
/**
 * Generates a cryptographically random password satisfying `opts`.
 * Falls back to lowercase + digits when no character class is enabled.
 */
export declare function generatePassword(opts: PasswordOptions): string;
//# sourceMappingURL=password.d.ts.map