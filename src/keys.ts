/**
 * Ephemeral keys and random tokens.
 *
 * Some flows need a key that lives for one operation and travels
 * out-of-band — typically in the fragment of a URL (`https://…/d/TOKEN#KEY`),
 * which browsers never send to any server. Kara uses this to hand a file
 * from a sandboxed Notion iframe to the system browser without exposing
 * the vault's long-lived DEK:
 *
 *   1. generate an ephemeral key E and a random token T
 *   2. re-encrypt the (already decrypted) file with E → `encryptBytes`
 *   3. store the blob under T, single-read, short TTL
 *   4. open `/d/T#E` — the receiving page imports E and decrypts
 *
 * An attacker who captures the URL and wins the race obtains that one
 * file, once. Never the DEK, never the rest of the vault.
 */

import { bytesToBase64Url, base64UrlToBytes } from './codec.js';

/** Raw size of an AES-256 key. */
export const EPHEMERAL_KEY_BYTES = 32;
/** Default token size: 128 bits of entropy → 22 URL-safe characters. */
export const TOKEN_BYTES = 16;

/**
 * Returns a cryptographically random URL-safe token (Base64url, no padding).
 * 16 bytes → 22 characters → 3.4 × 10³⁸ possibilities: not enumerable.
 */
export function randomToken(byteLen = TOKEN_BYTES): string {
  const bytes = new Uint8Array(new ArrayBuffer(byteLen));
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

/**
 * Generates a single-use AES-256-GCM key.
 *
 * @returns `key`    — non-extractable CryptoKey for `encrypt`, kept in memory
 *          `keyB64` — the same key as Base64url (43 chars), to carry out-of-band
 *                     (URL fragment) and re-import with `importRawKey`.
 */
export async function generateEphemeralKey(): Promise<{ key: CryptoKey; keyB64: string }> {
  const raw = new Uint8Array(new ArrayBuffer(EPHEMERAL_KEY_BYTES));
  crypto.getRandomValues(raw);
  const key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt']);
  const keyB64 = bytesToBase64Url(raw);
  raw.fill(0);
  return { key, keyB64 };
}

/**
 * Imports a raw AES-256-GCM key carried as Base64url (see `generateEphemeralKey`).
 * Throws `Error('key_invalid')` if the decoded length is not 32 bytes.
 */
export async function importRawKey(
  keyB64: string,
  usages: KeyUsage[] = ['decrypt'],
): Promise<CryptoKey> {
  const raw = base64UrlToBytes(keyB64);
  if (raw.length !== EPHEMERAL_KEY_BYTES) throw new Error('key_invalid');
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, usages);
}
