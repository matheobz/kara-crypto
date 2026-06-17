/**
 * Base64 ↔ Uint8Array codec utilities.
 * Uses the built-in btoa/atob APIs available in all modern runtimes.
 */
/** Encodes a Uint8Array to a standard Base64 string. */
export declare function bytesToBase64(bytes: Uint8Array): string;
/** Decodes a standard Base64 string to a Uint8Array backed by a plain ArrayBuffer. */
export declare function base64ToBytes(b64: string): Uint8Array<ArrayBuffer>;
/**
 * Returns a cryptographically random Base64 string backed by `byteLen` random bytes.
 * Suitable for generating salts and IVs.
 */
export declare function randomBase64(byteLen?: number): string;
//# sourceMappingURL=codec.d.ts.map