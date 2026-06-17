/**
 * kara-crypto — Zero-knowledge AES-256-GCM + PBKDF2-SHA256 crypto primitives.
 *
 * All operations run inside the Web Crypto API (SubtleCrypto).
 * No secret material is ever transmitted or exposed as extractable bits
 * beyond what the caller explicitly requests.
 *
 * @module kara-crypto
 */
export { bytesToBase64, base64ToBytes, randomBase64 } from './codec.js';
export { KDF_ITERATIONS_V2, deriveKekFromSecret, deriveKekAndVerifier } from './kdf.js';
export { aesGcmEncrypt, aesGcmDecrypt } from './aes.js';
export { generateDek, wrapDek, unwrapDek } from './dek.js';
export { generatePassword, type PasswordOptions } from './password.js';
//# sourceMappingURL=index.d.ts.map