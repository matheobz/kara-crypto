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

import { aesGcmDecrypt, aesGcmEncrypt } from './aes.js';

/** Generates a new random 256-bit AES-GCM Data Encryption Key. */
export async function generateDek(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

/**
 * Wraps a DEK with a KEK using AES-GCM.
 * The result can be stored server-side; it is useless without the KEK.
 *
 * @returns `wrapped_dek` (Base64 ciphertext) and `wrap_iv` (Base64 IV).
 */
export async function wrapDek(
  kek: CryptoKey,
  dek: CryptoKey,
): Promise<{ wrapped_dek: string; wrap_iv: string }> {
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', dek));
  const wrap = await aesGcmEncrypt(kek, raw);
  return { wrapped_dek: wrap.ciphertext, wrap_iv: wrap.iv };
}

/**
 * Unwraps a DEK from its wrapped form using the KEK.
 * Throws a `DOMException` (OperationError) if the KEK is incorrect.
 */
export async function unwrapDek(
  kek: CryptoKey,
  wrapIvB64: string,
  wrappedDekB64: string,
): Promise<CryptoKey> {
  const rawBytes = await aesGcmDecrypt(kek, wrapIvB64, wrappedDekB64);
  return crypto.subtle.importKey('raw', rawBytes, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
}
