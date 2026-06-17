import { describe, it, expect } from 'vitest';
import { aesGcmEncrypt, aesGcmDecrypt } from '../src/aes.js';
import { deriveKekAndVerifier } from '../src/kdf.js';
import { randomBase64, base64ToBytes } from '../src/codec.js';

const T = 1_000;

async function makeKey(): Promise<CryptoKey> {
  const { kek } = await deriveKekAndVerifier('test-secret', randomBase64(16), T);
  return kek;
}

describe('aesGcmEncrypt / aesGcmDecrypt', () => {
  it('encrypts and decrypts back to the original plaintext', async () => {
    const key = await makeKey();
    const plaintext = new TextEncoder().encode('hello world');
    const { iv, ciphertext } = await aesGcmEncrypt(key, plaintext);
    const decrypted = await aesGcmDecrypt(key, iv, ciphertext);
    expect(new TextDecoder().decode(decrypted)).toBe('hello world');
  });

  it('ciphertext differs from plaintext', async () => {
    const key = await makeKey();
    const plaintext = new TextEncoder().encode('hello world');
    const { ciphertext } = await aesGcmEncrypt(key, plaintext);
    expect(ciphertext).not.toBe(btoa('hello world'));
  });

  it('two encryptions of the same plaintext produce different ciphertexts (random IV)', async () => {
    const key = await makeKey();
    const plaintext = new TextEncoder().encode('same data');
    const enc1 = await aesGcmEncrypt(key, plaintext);
    const enc2 = await aesGcmEncrypt(key, plaintext);
    expect(enc1.ciphertext).not.toBe(enc2.ciphertext);
    expect(enc1.iv).not.toBe(enc2.iv);
  });

  it('fixed IV produces deterministic ciphertext (test helper)', async () => {
    const key = await makeKey();
    const pt = new TextEncoder().encode('deterministic');
    const iv = randomBase64(12);
    const enc1 = await aesGcmEncrypt(key, pt, iv);
    const enc2 = await aesGcmEncrypt(key, pt, iv);
    expect(enc1.ciphertext).toBe(enc2.ciphertext);
  });

  it('IV is always 12 bytes', async () => {
    const key = await makeKey();
    const { iv } = await aesGcmEncrypt(key, new TextEncoder().encode('test'));
    expect(base64ToBytes(iv).length).toBe(12);
  });

  it('wrong key → decrypt throws (GCM tag authentication failure)', async () => {
    const key1 = await makeKey();
    const key2 = await makeKey();
    const { iv, ciphertext } = await aesGcmEncrypt(key1, new TextEncoder().encode('secret'));
    await expect(aesGcmDecrypt(key2, iv, ciphertext)).rejects.toThrow();
  });

  it('tampered ciphertext → decrypt throws', async () => {
    const key = await makeKey();
    const { iv, ciphertext } = await aesGcmEncrypt(key, new TextEncoder().encode('secret'));
    // Flip one Base64 character to simulate tampering.
    const tampered = ciphertext.slice(0, -1) + (ciphertext.at(-1) === 'A' ? 'B' : 'A');
    await expect(aesGcmDecrypt(key, iv, tampered)).rejects.toThrow();
  });

  it('handles empty plaintext', async () => {
    const key = await makeKey();
    const { iv, ciphertext } = await aesGcmEncrypt(key, new Uint8Array(0));
    const decrypted = await aesGcmDecrypt(key, iv, ciphertext);
    expect(decrypted.length).toBe(0);
  });

  it('handles large plaintext (64 KB)', async () => {
    const key = await makeKey();
    const plaintext = new Uint8Array(65_536).fill(0xab);
    const { iv, ciphertext } = await aesGcmEncrypt(key, plaintext);
    const decrypted = await aesGcmDecrypt(key, iv, ciphertext);
    expect(decrypted).toEqual(plaintext);
  });
});
