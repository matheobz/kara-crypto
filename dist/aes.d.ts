/**
 * AES-256-GCM authenticated encryption over the Web Crypto API.
 *
 * All IVs are 96 bits (12 bytes) as recommended by NIST SP 800-38D.
 * The GCM authentication tag (128 bits) is appended to the ciphertext
 * automatically by SubtleCrypto — it is included in the Base64 output.
 */
/**
 * Encrypts `plaintext` with AES-256-GCM.
 *
 * @param key        - AES-GCM CryptoKey (256-bit).
 * @param plaintext  - Raw bytes to encrypt.
 * @param ivB64      - Optional Base64-encoded 12-byte IV. A fresh random IV is
 *                     generated when omitted. Provide a fixed IV only in tests.
 * @returns          Base64-encoded `iv` and `ciphertext` (with GCM tag appended).
 */
export declare function aesGcmEncrypt(key: CryptoKey, plaintext: Uint8Array, ivB64?: string): Promise<{
    iv: string;
    ciphertext: string;
}>;
/**
 * Decrypts an AES-256-GCM ciphertext.
 *
 * Throws a `DOMException` (OperationError) if the authentication tag is
 * invalid — i.e., the key is wrong or the ciphertext was tampered with.
 */
export declare function aesGcmDecrypt(key: CryptoKey, ivB64: string, ciphertextB64: string): Promise<Uint8Array<ArrayBuffer>>;
//# sourceMappingURL=aes.d.ts.map