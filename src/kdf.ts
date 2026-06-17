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

import { base64ToBytes, bytesToBase64 } from './codec.js';

/**
 * PBKDF2 iteration count recommended by NIST SP 800-132 and OWASP (2023).
 * Use a lower value only in unit tests.
 */
export const KDF_ITERATIONS_V2 = 600_000;

/**
 * Derives a non-extractable 256-bit AES-GCM KEK from a user secret.
 *
 * Provided for backwards compatibility with v1 vaults that do not use the
 * verifier split. Prefer `deriveKekAndVerifier` for new implementations.
 */
export async function deriveKekFromSecret(
  secretValue: string,
  saltB64: string,
  iterations: number,
): Promise<CryptoKey> {
  const salt = base64ToBytes(saltB64);
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secretValue),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * Derives 512 bits from PBKDF2-SHA256 and splits them:
 *   - first 256 bits  → KEK  (non-extractable CryptoKey, AES-GCM 256)
 *   - last  256 bits  → verifier (Base64-encoded, safe to store server-side)
 *
 * The user's secret never leaves the client. The verifier alone cannot
 * reconstruct the KEK because PBKDF2 is a one-way function.
 */
export async function deriveKekAndVerifier(
  secretValue: string,
  saltB64: string,
  iterations: number,
): Promise<{ kek: CryptoKey; verifier: string }> {
  const salt = base64ToBytes(saltB64);
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secretValue),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    baseKey,
    512,
  );
  const kekBytes = new Uint8Array(bits, 0, 32);
  const verifierBytes = new Uint8Array(bits, 32, 32);
  const kek = await crypto.subtle.importKey(
    'raw',
    kekBytes,
    { name: 'AES-GCM' },
    false,
    ['encrypt', 'decrypt'],
  );
  return { kek, verifier: bytesToBase64(verifierBytes) };
}
