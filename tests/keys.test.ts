import { describe, it, expect } from 'vitest';
import { randomToken, generateEphemeralKey, importRawKey, EPHEMERAL_KEY_BYTES } from '../src/keys.js';
import { encryptBytes, decryptBytes } from '../src/container.js';
import { bytesToBase64Url, base64UrlToBytes } from '../src/codec.js';

describe('randomToken', () => {
  it('is 22 URL-safe characters for the default 16 bytes', () => {
    const t = randomToken();
    expect(t).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(base64UrlToBytes(t).length).toBe(16);
  });

  it('is different on every call', () => {
    expect(randomToken()).not.toBe(randomToken());
  });

  it('honours a custom length', () => {
    expect(base64UrlToBytes(randomToken(32)).length).toBe(32);
  });
});

describe('generateEphemeralKey / importRawKey', () => {
  it('exposes the key as 43 URL-safe characters (32 bytes)', async () => {
    const { keyB64 } = await generateEphemeralKey();
    expect(keyB64).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(base64UrlToBytes(keyB64).length).toBe(EPHEMERAL_KEY_BYTES);
  });

  it('the in-memory key is non-extractable and encrypt-only', async () => {
    const { key } = await generateEphemeralKey();
    expect(key.extractable).toBe(false);
    expect(key.usages).toEqual(['encrypt']);
  });

  it('what is encrypted with the generated key decrypts with the re-imported one', async () => {
    const { key, keyB64 } = await generateEphemeralKey();
    const file = crypto.getRandomValues(new Uint8Array(2_048));
    const container = await encryptBytes(key, file);
    const receiver = await importRawKey(keyB64); // e.g. read from a URL fragment
    expect(await decryptBytes(receiver, container)).toEqual(file);
  });

  it('a different ephemeral key cannot decrypt', async () => {
    const { key } = await generateEphemeralKey();
    const { keyB64: other } = await generateEphemeralKey();
    const container = await encryptBytes(key, new TextEncoder().encode('one file'));
    await expect(decryptBytes(await importRawKey(other), container)).rejects.toThrow();
  });

  it('rejects a key of the wrong size', async () => {
    await expect(importRawKey(bytesToBase64Url(new Uint8Array(16)))).rejects.toThrow('key_invalid');
  });

  it('two generated keys are different', async () => {
    const a = await generateEphemeralKey();
    const b = await generateEphemeralKey();
    expect(a.keyB64).not.toBe(b.keyB64);
  });
});
