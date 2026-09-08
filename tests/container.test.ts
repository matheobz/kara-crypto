import { describe, it, expect } from 'vitest';
import {
  encryptBytes, decryptBytes,
  CONTAINER_VERSION, CONTAINER_HEADER_BYTES, CONTAINER_OVERHEAD_BYTES,
} from '../src/container.js';
import { generateDek } from '../src/dek.js';

describe('encryptBytes / decryptBytes', () => {
  it('round-trips arbitrary bytes', async () => {
    const key = await generateDek();
    const plaintext = crypto.getRandomValues(new Uint8Array(5_000));
    const container = await encryptBytes(key, plaintext);
    expect(await decryptBytes(key, container)).toEqual(plaintext);
  });

  it('has the documented layout: version byte, 12-byte IV, ciphertext + tag', async () => {
    const key = await generateDek();
    const plaintext = new TextEncoder().encode('layout');
    const container = await encryptBytes(key, plaintext);
    expect(container[0]).toBe(CONTAINER_VERSION);
    expect(container.length).toBe(plaintext.length + CONTAINER_OVERHEAD_BYTES);
    expect(CONTAINER_HEADER_BYTES).toBe(13);
    expect(CONTAINER_OVERHEAD_BYTES).toBe(29);
  });

  it('handles empty plaintext', async () => {
    const key = await generateDek();
    const container = await encryptBytes(key, new Uint8Array(0));
    expect(container.length).toBe(CONTAINER_OVERHEAD_BYTES);
    expect((await decryptBytes(key, container)).length).toBe(0);
  });

  it('two encryptions of the same bytes differ (random IV)', async () => {
    const key = await generateDek();
    const plaintext = new TextEncoder().encode('same data');
    const a = await encryptBytes(key, plaintext);
    const b = await encryptBytes(key, plaintext);
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
    expect(Buffer.from(a.subarray(1, 13)).equals(Buffer.from(b.subarray(1, 13)))).toBe(false);
  });

  it('wrong key → throws (GCM tag authentication failure)', async () => {
    const container = await encryptBytes(await generateDek(), new TextEncoder().encode('secret'));
    await expect(decryptBytes(await generateDek(), container)).rejects.toThrow();
  });

  it('tampered byte → throws', async () => {
    const key = await generateDek();
    const container = await encryptBytes(key, new TextEncoder().encode('secret'));
    container[container.length - 1] ^= 0xff;
    await expect(decryptBytes(key, container)).rejects.toThrow();
  });

  it('rejects a container that is too short, before touching the key', async () => {
    const key = await generateDek();
    await expect(decryptBytes(key, new Uint8Array(CONTAINER_OVERHEAD_BYTES - 1))).rejects.toThrow('container_too_short');
  });

  it('rejects an unknown version byte', async () => {
    const key = await generateDek();
    const container = await encryptBytes(key, new TextEncoder().encode('v'));
    container[0] = 0x02;
    await expect(decryptBytes(key, container)).rejects.toThrow('container_unsupported_version');
  });

  it('handles a large payload (1 MB)', async () => {
    const key = await generateDek();
    const plaintext = new Uint8Array(1_048_576).fill(0xab);
    const container = await encryptBytes(key, plaintext);
    expect(await decryptBytes(key, container)).toEqual(plaintext);
  });

  it('does not depend on the plaintext view offset', async () => {
    const key = await generateDek();
    const backing = new Uint8Array(100).fill(7);
    const view = backing.subarray(20, 60); // offset view into a larger buffer
    const container = await encryptBytes(key, view);
    expect(await decryptBytes(key, container)).toEqual(new Uint8Array(40).fill(7));
  });
});
