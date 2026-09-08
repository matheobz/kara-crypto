/**
 * kara-crypto — Zero-knowledge AES-256-GCM + PBKDF2-SHA256 crypto primitives.
 *
 * All operations run inside the Web Crypto API (SubtleCrypto).
 * No secret material is ever transmitted or exposed as extractable bits
 * beyond what the caller explicitly requests.
 *
 * @module kara-crypto
 */
export { bytesToBase64, base64ToBytes, randomBase64, bytesToBase64Url, base64UrlToBytes } from './codec.js';
export { KDF_ITERATIONS_V2, deriveKekFromSecret, deriveKekAndVerifier } from './kdf.js';
export { aesGcmEncrypt, aesGcmDecrypt } from './aes.js';
export { generateDek, wrapDek, unwrapDek } from './dek.js';
export { encryptBytes, decryptBytes, CONTAINER_VERSION, CONTAINER_IV_BYTES, CONTAINER_HEADER_BYTES, CONTAINER_OVERHEAD_BYTES, } from './container.js';
export { randomToken, generateEphemeralKey, importRawKey, EPHEMERAL_KEY_BYTES, TOKEN_BYTES } from './keys.js';
export { generatePassword, type PasswordOptions } from './password.js';
//# sourceMappingURL=index.d.ts.map