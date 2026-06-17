/**
 * Key Derivation Functions — PBKDF2-SHA256 over the Web Crypto API.
 *
 * Zero-knowledge design:
 *   deriveKekAndVerifier() splits 512 PBKDF2 output bits into two independent halves:
 *   - KEK  (bits 0–255)  : the actual AES-GCM key, never transmitted.
 *   - verifier (bits 256–511) : sent to the server to authenticate the user.
 *
 *   Because the split happens inside an irreversible KDF output, a server that
 *   stores or leaks the verifier gains zero information about the KEK.
 */
/**
 * PBKDF2 iteration count recommended by NIST SP 800-132 and OWASP (2023).
 * Use a lower value only in unit tests.
 */
export declare const KDF_ITERATIONS_V2 = 600000;
/**
 * Derives a non-extractable 256-bit AES-GCM KEK from a user secret.
 *
 * Provided for backwards compatibility with v1 vaults that do not use the
 * verifier split. Prefer `deriveKekAndVerifier` for new implementations.
 */
export declare function deriveKekFromSecret(secretValue: string, saltB64: string, iterations: number): Promise<CryptoKey>;
/**
 * Derives 512 bits from PBKDF2-SHA256 and splits them:
 *   - first 256 bits  → KEK  (non-extractable CryptoKey, AES-GCM 256)
 *   - last  256 bits  → verifier (Base64-encoded, safe to store server-side)
 *
 * The user's secret never leaves the client. The verifier alone cannot
 * reconstruct the KEK because PBKDF2 is a one-way function.
 */
export declare function deriveKekAndVerifier(secretValue: string, saltB64: string, iterations: number): Promise<{
    kek: CryptoKey;
    verifier: string;
}>;
//# sourceMappingURL=kdf.d.ts.map