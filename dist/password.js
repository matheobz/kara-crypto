/**
 * Cryptographically secure password generator backed by Web Crypto API.
 *
 * Guarantees at least one character from each enabled character class, then
 * fills the remaining length from the combined charset. The full result is
 * shuffled with a Fisher-Yates algorithm driven by `crypto.getRandomValues`.
 */
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const DIGITS = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{}|;:,.<>?';
/**
 * Generates a cryptographically random password satisfying `opts`.
 * Falls back to lowercase + digits when no character class is enabled.
 */
export function generatePassword(opts) {
    let charset = '';
    const required = [];
    if (opts.upper) {
        charset += UPPER;
        required.push(UPPER[randInt(UPPER.length)]);
    }
    if (opts.lower) {
        charset += LOWER;
        required.push(LOWER[randInt(LOWER.length)]);
    }
    if (opts.digits) {
        charset += DIGITS;
        required.push(DIGITS[randInt(DIGITS.length)]);
    }
    if (opts.symbols) {
        charset += SYMBOLS;
        required.push(SYMBOLS[randInt(SYMBOLS.length)]);
    }
    if (!charset)
        charset = LOWER + DIGITS;
    const remaining = opts.length - required.length;
    const rest = Array.from({ length: Math.max(0, remaining) }, () => charset[randInt(charset.length)]);
    return shuffle([...required, ...rest]).join('');
}
function randInt(max) {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    return arr[0] % max;
}
function shuffle(arr) {
    for (let i = arr.length - 1; i > 0; i--) {
        const j = randInt(i + 1);
        [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
}
//# sourceMappingURL=password.js.map