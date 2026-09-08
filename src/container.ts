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
export const CONTAINER_VERSION = 0x01;
/** AES-GCM IV size (96 bits, NIST SP 800-38D). */
export const CONTAINER_IV_BYTES = 12;
/** Header = version byte + IV. */
export const CONTAINER_HEADER_BYTES = 1 + CONTAINER_IV_BYTES;
/** Total overhead over the plaintext = header + 16-byte GCM tag. */
export const CONTAINER_OVERHEAD_BYTES = CONTAINER_HEADER_BYTES + 16;

/**
 * Encrypts raw bytes into a versioned container.
 *
 * @param key       - AES-GCM CryptoKey (256-bit) with the `encrypt` usage.
 * @param plaintext - Bytes to protect (a file, typically).
 * @returns         `[version][iv][ciphertext + tag]` as a Uint8Array.
 */
export async function encryptBytes(
  key: CryptoKey,
  plaintext: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const iv = new Uint8Array(new ArrayBuffer(CONTAINER_IV_BYTES));
  crypto.getRandomValues(iv);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext.slice()));
  const out = new Uint8Array(new ArrayBuffer(CONTAINER_HEADER_BYTES + ct.length));
  out[0] = CONTAINER_VERSION;
  out.set(iv, 1);
  out.set(ct, CONTAINER_HEADER_BYTES);
  return out;
}

/**
 * Decrypts a container produced by `encryptBytes`.
 *
 * Throws `Error('container_too_short')` or `Error('container_unsupported_version')`
 * before touching the key, and a `DOMException` (OperationError) if the key is
 * wrong or the data was tampered with.
 */
export async function decryptBytes(
  key: CryptoKey,
  container: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (container.length < CONTAINER_OVERHEAD_BYTES) throw new Error('container_too_short');
  if (container[0] !== CONTAINER_VERSION) throw new Error('container_unsupported_version');
  const iv = container.slice(1, CONTAINER_HEADER_BYTES);
  const ct = container.slice(CONTAINER_HEADER_BYTES);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return new Uint8Array(pt);
}
