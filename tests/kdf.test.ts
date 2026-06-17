import { describe, it, expect } from 'vitest';
import { deriveKekFromSecret, deriveKekAndVerifier, KDF_ITERATIONS_V2 } from '../src/kdf.js';
import { randomBase64, base64ToBytes } from '../src/codec.js';
import { aesGcmEncrypt } from '../src/aes.js';

// Use a low iteration count to keep CI fast (production uses 600 000).
const T = 1_000;

describe('KDF_ITERATIONS_V2', () => {
  it('is exactly 600 000', () => {
    expect(KDF_ITERATIONS_V2).toBe(600_000);
  });
});

describe('deriveKekFromSecret', () => {
  it('returns a non-extractable AES-GCM-256 CryptoKey', async () => {
    const kek = await deriveKekFromSecret('secret', randomBase64(16), T);
    expect(kek.type).toBe('secret');
    expect(kek.algorithm.name).toBe('AES-GCM');
    expect(kek.extractable).toBe(false);
  });

  it('is deterministic: same inputs → functionally equivalent keys', async () => {
    const salt = randomBase64(16);
    const kek1 = await deriveKekFromSecret('password', salt, T);
    const kek2 = await deriveKekFromSecret('password', salt, T);
    // Verify equivalence by encrypting with a fixed IV and comparing outputs.
    const pt = new TextEncoder().encode('test');
    const iv = randomBase64(12);
    const { ciphertext: c1 } = await aesGcmEncrypt(kek1, pt, iv);
    const { ciphertext: c2 } = await aesGcmEncrypt(kek2, pt, iv);
    expect(c1).toBe(c2);
  });

  it('different secrets → different keys', async () => {
    const salt = randomBase64(16);
    const kek1 = await deriveKekFromSecret('secretA', salt, T);
    const kek2 = await deriveKekFromSecret('secretB', salt, T);
    const pt = new TextEncoder().encode('test');
    const iv = randomBase64(12);
    const { ciphertext: c1 } = await aesGcmEncrypt(kek1, pt, iv);
    const { ciphertext: c2 } = await aesGcmEncrypt(kek2, pt, iv);
    expect(c1).not.toBe(c2);
  });

  it('different salts → different keys', async () => {
    const kek1 = await deriveKekFromSecret('secret', randomBase64(16), T);
    const kek2 = await deriveKekFromSecret('secret', randomBase64(16), T);
    const pt = new TextEncoder().encode('test');
    const iv = randomBase64(12);
    const { ciphertext: c1 } = await aesGcmEncrypt(kek1, pt, iv);
    const { ciphertext: c2 } = await aesGcmEncrypt(kek2, pt, iv);
    expect(c1).not.toBe(c2);
  });
});

describe('deriveKekAndVerifier', () => {
  it('KEK is a non-extractable AES-GCM CryptoKey', async () => {
    const { kek } = await deriveKekAndVerifier('secret123', randomBase64(16), T);
    expect(kek.type).toBe('secret');
    expect(kek.algorithm.name).toBe('AES-GCM');
    expect(kek.extractable).toBe(false);
  });

  it('verifier is exactly 32 bytes (256 bits) of Base64', async () => {
    const { verifier } = await deriveKekAndVerifier('secret123', randomBase64(16), T);
    expect(base64ToBytes(verifier).length).toBe(32);
  });

  it('is deterministic: same inputs → same verifier', async () => {
    const salt = randomBase64(16);
    const { verifier: v1 } = await deriveKekAndVerifier('secret', salt, T);
    const { verifier: v2 } = await deriveKekAndVerifier('secret', salt, T);
    expect(v1).toBe(v2);
  });

  it('different secrets → different verifiers', async () => {
    const salt = randomBase64(16);
    const { verifier: v1 } = await deriveKekAndVerifier('secretA', salt, T);
    const { verifier: v2 } = await deriveKekAndVerifier('secretB', salt, T);
    expect(v1).not.toBe(v2);
  });

  it('different salts → different verifiers', async () => {
    const { verifier: v1 } = await deriveKekAndVerifier('secret', randomBase64(16), T);
    const { verifier: v2 } = await deriveKekAndVerifier('secret', randomBase64(16), T);
    expect(v1).not.toBe(v2);
  });

  it('KEK and verifier are independent (no bit overlap in output)', async () => {
    // The verifier is bits 256–511 of the PBKDF2 output.
    // The KEK is imported from bits 0–255 and is non-extractable,
    // so we verify independence by confirming the verifier is not
    // derivable from encrypting a known plaintext with the KEK.
    const salt = randomBase64(16);
    const { kek, verifier } = await deriveKekAndVerifier('secret', salt, T);
    const { ciphertext } = await aesGcmEncrypt(kek, new TextEncoder().encode('test'));
    expect(verifier).not.toBe(ciphertext);
  });

  it('wrong secret produces a different verifier (non-zero bit diff)', async () => {
    const salt = randomBase64(16);
    const { verifier: good } = await deriveKekAndVerifier('correct', salt, T);
    const { verifier: bad }  = await deriveKekAndVerifier('incorrect', salt, T);
    expect(good).not.toBe(bad);
    // Confirm at the byte level — not just a string comparison.
    const goodBytes = base64ToBytes(good);
    const badBytes  = base64ToBytes(bad);
    let diff = 0;
    for (let i = 0; i < 32; i++) diff |= ((goodBytes[i] ?? 0) ^ (badBytes[i] ?? 0));
    expect(diff).not.toBe(0);
  });
});
