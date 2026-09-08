/**
 * Versioned binary AES-256-GCM container for arbitrary byte payloads.
 *
 * `aesGcmEncrypt` returns Base64 strings, which suits small JSON payloads
 * stored in a database column. Files are different: they can weigh megabytes
 * and are stored as opaque objects (e.g. in an object store), so they are
 * kept as raw bytes in a self-describing container:
 *
 *   ┌──────────┬────────────────┬──────────────────────────────┐
 *   │ 1 byte   │ 12 bytes       │ n + 16 bytes                 │
 *   │ version  │ IV (random)    │ AES-GCM ciphertext + tag     │
 *   └──────────┴────────────────┴──────────────────────────────┘
 *
 * The version byte lets a future format change coexist with old blobs.
 * The IV is unique per encryption; the 128-bit GCM tag authenticates
 * both the ciphertext and, through the key, the caller's intent — any
 * single-bit change makes `decryptBytes` throw.
 *
 * The same DEK that protects a vault's text content can protect its files:
 * rotating the user's secret re-wraps the DEK and never touches the blobs.
 */
/** Current container format version. */
export declare const CONTAINER_VERSION = 1;
/** AES-GCM IV size (96 bits, NIST SP 800-38D). */
export declare const CONTAINER_IV_BYTES = 12;
/** Header = version byte + IV. */
export declare const CONTAINER_HEADER_BYTES: number;
/** Total overhead over the plaintext = header + 16-byte GCM tag. */
export declare const CONTAINER_OVERHEAD_BYTES: number;
/**
 * Encrypts raw bytes into a versioned container.
 *
 * @param key       - AES-GCM CryptoKey (256-bit) with the `encrypt` usage.
 * @param plaintext - Bytes to protect (a file, typically).
 * @returns         `[version][iv][ciphertext + tag]` as a Uint8Array.
 */
export declare function encryptBytes(key: CryptoKey, plaintext: Uint8Array): Promise<Uint8Array<ArrayBuffer>>;
/**
 * Decrypts a container produced by `encryptBytes`.
 *
 * Throws `Error('container_too_short')` or `Error('container_unsupported_version')`
 * before touching the key, and a `DOMException` (OperationError) if the key is
 * wrong or the data was tampered with.
 */
export declare function decryptBytes(key: CryptoKey, container: Uint8Array): Promise<Uint8Array<ArrayBuffer>>;
//# sourceMappingURL=container.d.ts.map