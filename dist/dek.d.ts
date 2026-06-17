/**
 * Data Encryption Key (DEK) lifecycle: generation, wrapping, and unwrapping.
 *
 * The two-layer key hierarchy works as follows:
 *
 *   User secret
 *       │  PBKDF2-SHA256 (600k iterations)
 *       ▼
 *   KEK (Key Encryption Key) — client only, never transmitted
 *       │  AES-GCM encrypt
 *       ▼
 *   wrapped_dek  ──► stored server-side
 *
 *   DEK (Data Encryption Key) — random, refreshable
 *       │  AES-GCM encrypt
 *       ▼
 *   ciphertext   ──► stored server-side
 *
 * Rotating the user's secret only requires re-wrapping the DEK;
 * the vault content does not need to be re-encrypted.
 */
/** Generates a new random 256-bit AES-GCM Data Encryption Key. */
export declare function generateDek(): Promise<CryptoKey>;
/**
 * Wraps a DEK with a KEK using AES-GCM.
 * The result can be stored server-side; it is useless without the KEK.
 *
 * @returns `wrapped_dek` (Base64 ciphertext) and `wrap_iv` (Base64 IV).
 */
export declare function wrapDek(kek: CryptoKey, dek: CryptoKey): Promise<{
    wrapped_dek: string;
    wrap_iv: string;
}>;
/**
 * Unwraps a DEK from its wrapped form using the KEK.
 * Throws a `DOMException` (OperationError) if the KEK is incorrect.
 */
export declare function unwrapDek(kek: CryptoKey, wrapIvB64: string, wrappedDekB64: string): Promise<CryptoKey>;
//# sourceMappingURL=dek.d.ts.map