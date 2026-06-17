/**
 * End-to-end integration tests covering full vault lifecycle scenarios.
 * These tests mirror real-world usage and act as regression guards for
 * cross-function contract changes.
 */
import { describe, it, expect } from 'vitest';
import {
  randomBase64,
  deriveKekAndVerifier,
  generateDek,
  wrapDek,
  unwrapDek,
  aesGcmEncrypt,
  aesGcmDecrypt,
} from '../src/index.js';
import { base64ToBytes } from '../src/codec.js';

const T = 1_000;

describe('Full vault lifecycle (v2 protocol)', () => {
  it('create → unlock with correct secret succeeds', async () => {
    const secret = 'myP@ssword!42';
    const salt = randomBase64(16);

    // --- Vault creation ---
    const { kek, verifier } = await deriveKekAndVerifier(secret, salt, T);
    const dek = await generateDek();
    const { wrapped_dek, wrap_iv } = await wrapDek(kek, dek);
    const plaintext = 'my secret note';
    const { iv: dataIv, ciphertext } = await aesGcmEncrypt(dek, new TextEncoder().encode(plaintext));

    // Simulate server: store salt, kdf_iterations, wrapped_dek, wrap_iv, ciphertext, verifier.
    // (verifier is compared server-side; only wrapped_dek and ciphertext are sent back on unlock)
    expect(base64ToBytes(verifier).length).toBe(32); // correct shape

    // --- Vault unlock (fresh session) ---
    const { kek: kek2, verifier: verifier2 } = await deriveKekAndVerifier(secret, salt, T);
    expect(verifier2).toBe(verifier); // server would accept this

    const recoveredDek = await unwrapDek(kek2, wrap_iv, wrapped_dek);
    const decrypted = await aesGcmDecrypt(recoveredDek, dataIv, ciphertext);
    expect(new TextDecoder().decode(decrypted)).toBe(plaintext);
  });

  it('wrong secret → wrong verifier → unwrap fails', async () => {
    const salt = randomBase64(16);
    const { kek: rightKek, verifier: rightVerifier } = await deriveKekAndVerifier('correct', salt, T);
    const { kek: wrongKek, verifier: wrongVerifier } = await deriveKekAndVerifier('incorrect', salt, T);

    expect(rightVerifier).not.toBe(wrongVerifier); // server rejects this

    const dek = await generateDek();
    const { wrapped_dek, wrap_iv } = await wrapDek(rightKek, dek);
    await expect(unwrapDek(wrongKek, wrap_iv, wrapped_dek)).rejects.toThrow();
  });

  it('secret rotation: re-wrap DEK with new KEK, content survives', async () => {
    const salt = randomBase64(16);
    const oldSecret = 'oldSecret';
    const newSecret = 'newSecret!99';

    // Initial creation
    const { kek: oldKek } = await deriveKekAndVerifier(oldSecret, salt, T);
    const dek = await generateDek();
    const { wrapped_dek: oldWrapped, wrap_iv: oldIv } = await wrapDek(oldKek, dek);
    const content = 'sensitive data';
    const { iv: dataIv, ciphertext } = await aesGcmEncrypt(dek, new TextEncoder().encode(content));

    // Rotation: unwrap with old KEK, re-wrap with new KEK
    const recoveredDek = await unwrapDek(oldKek, oldIv, oldWrapped);
    const newSalt = randomBase64(16);
    const { kek: newKek } = await deriveKekAndVerifier(newSecret, newSalt, T);
    const { wrapped_dek: newWrapped, wrap_iv: newIv } = await wrapDek(newKek, recoveredDek);

    // Unlock with new secret
    const { kek: freshKek } = await deriveKekAndVerifier(newSecret, newSalt, T);
    const freshDek = await unwrapDek(freshKek, newIv, newWrapped);
    const decrypted = await aesGcmDecrypt(freshDek, dataIv, ciphertext);
    expect(new TextDecoder().decode(decrypted)).toBe(content);
  });

  it('old secret no longer unlocks after rotation', async () => {
    const salt = randomBase64(16);
    const { kek: oldKek } = await deriveKekAndVerifier('old', salt, T);
    const dek = await generateDek();
    const { wrapped_dek: oldWrapped, wrap_iv: oldIv } = await wrapDek(oldKek, dek);

    // Rotate to new salt + new KEK
    const newSalt = randomBase64(16);
    const { kek: newKek } = await deriveKekAndVerifier('new', newSalt, T);
    const { wrapped_dek: newWrapped, wrap_iv: newIv } = await wrapDek(newKek, dek);

    // The old KEK must not open the newly wrapped DEK
    await expect(unwrapDek(oldKek, newIv, newWrapped)).rejects.toThrow();
    // The new KEK must not open the old wrapped DEK
    await expect(unwrapDek(newKek, oldIv, oldWrapped)).rejects.toThrow();
  });
});
