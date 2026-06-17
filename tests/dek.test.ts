import { describe, it, expect } from 'vitest';
import { generateDek, wrapDek, unwrapDek } from '../src/dek.js';
import { deriveKekAndVerifier } from '../src/kdf.js';
import { randomBase64 } from '../src/codec.js';
import { aesGcmEncrypt } from '../src/aes.js';

const T = 1_000;

async function makeKek(secret = 'test-secret'): Promise<CryptoKey> {
  const { kek } = await deriveKekAndVerifier(secret, randomBase64(16), T);
  return kek;
}

describe('generateDek', () => {
  it('returns an extractable AES-GCM-256 CryptoKey', async () => {
    const dek = await generateDek();
    expect(dek.type).toBe('secret');
    expect(dek.algorithm.name).toBe('AES-GCM');
    expect(dek.extractable).toBe(true);
  });

  it('two generated DEKs are different', async () => {
    const dek1 = await generateDek();
    const dek2 = await generateDek();
    const raw1 = new Uint8Array(await crypto.subtle.exportKey('raw', dek1));
    const raw2 = new Uint8Array(await crypto.subtle.exportKey('raw', dek2));
    expect(raw1).not.toEqual(raw2);
  });
});

describe('wrapDek / unwrapDek', () => {
  it('wrap then unwrap recovers an equivalent DEK', async () => {
    const kek = await makeKek();
    const dek = await generateDek();
    const { wrapped_dek, wrap_iv } = await wrapDek(kek, dek);
    const recovered = await unwrapDek(kek, wrap_iv, wrapped_dek);

    // Verify equivalence: both keys must produce the same ciphertext for a fixed IV.
    const pt = new TextEncoder().encode('vault content');
    const iv = randomBase64(12);
    const { ciphertext: c1 } = await aesGcmEncrypt(dek, pt, iv);
    const { ciphertext: c2 } = await aesGcmEncrypt(recovered, pt, iv);
    expect(c1).toBe(c2);
  });

  it('wrong KEK → unwrap throws', async () => {
    const kek1 = await makeKek('secret1');
    const kek2 = await makeKek('secret2');
    const dek = await generateDek();
    const { wrapped_dek, wrap_iv } = await wrapDek(kek1, dek);
    await expect(unwrapDek(kek2, wrap_iv, wrapped_dek)).rejects.toThrow();
  });

  it('wrong IV → unwrap throws', async () => {
    const kek = await makeKek();
    const dek = await generateDek();
    const { wrapped_dek } = await wrapDek(kek, dek);
    const wrongIv = randomBase64(12);
    await expect(unwrapDek(kek, wrongIv, wrapped_dek)).rejects.toThrow();
  });

  it('wrapped DEK is Base64-encoded and non-empty', async () => {
    const kek = await makeKek();
    const dek = await generateDek();
    const { wrapped_dek, wrap_iv } = await wrapDek(kek, dek);
    expect(wrapped_dek.length).toBeGreaterThan(0);
    expect(wrap_iv.length).toBeGreaterThan(0);
    expect(() => atob(wrapped_dek)).not.toThrow();
    expect(() => atob(wrap_iv)).not.toThrow();
  });

  it('same DEK wrapped twice produces different wrapped_dek (random IV)', async () => {
    const kek = await makeKek();
    const dek = await generateDek();
    const wrap1 = await wrapDek(kek, dek);
    const wrap2 = await wrapDek(kek, dek);
    expect(wrap1.wrap_iv).not.toBe(wrap2.wrap_iv);
    expect(wrap1.wrapped_dek).not.toBe(wrap2.wrapped_dek);
  });
});
