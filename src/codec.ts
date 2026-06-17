/**
 * Base64 ↔ Uint8Array codec utilities.
 * Uses the built-in btoa/atob APIs available in all modern runtimes.
 */

/** Encodes a Uint8Array to a standard Base64 string. */
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i] as number);
  return btoa(binary);
}

/** Decodes a standard Base64 string to a Uint8Array backed by a plain ArrayBuffer. */
export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const buf = new ArrayBuffer(bin.length);
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

/**
 * Returns a cryptographically random Base64 string backed by `byteLen` random bytes.
 * Suitable for generating salts and IVs.
 */
export function randomBase64(byteLen = 12): string {
  const buf = new ArrayBuffer(byteLen);
  const bytes = new Uint8Array(buf);
  crypto.getRandomValues(bytes);
  return bytesToBase64(bytes);
}
