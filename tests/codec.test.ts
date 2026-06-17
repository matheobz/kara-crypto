import { describe, it, expect } from 'vitest';
import { bytesToBase64, base64ToBytes, randomBase64 } from '../src/codec.js';

describe('bytesToBase64 / base64ToBytes', () => {
  it('round-trips without data loss', () => {
    const original = new Uint8Array([0, 1, 127, 128, 255]);
    expect(base64ToBytes(bytesToBase64(original))).toEqual(original);
  });

  it('handles empty input', () => {
    expect(base64ToBytes(bytesToBase64(new Uint8Array([])))).toEqual(new Uint8Array([]));
  });

  it('handles single byte', () => {
    const bytes = new Uint8Array([42]);
    expect(base64ToBytes(bytesToBase64(bytes))).toEqual(bytes);
  });

  it('handles all-zero bytes', () => {
    const bytes = new Uint8Array(32);
    expect(base64ToBytes(bytesToBase64(bytes))).toEqual(bytes);
  });

  it('handles all-max bytes', () => {
    const bytes = new Uint8Array(32).fill(255);
    expect(base64ToBytes(bytesToBase64(bytes))).toEqual(bytes);
  });
});

describe('randomBase64', () => {
  it('produces a Base64 string of the requested byte length', () => {
    const b64 = randomBase64(16);
    expect(base64ToBytes(b64).length).toBe(16);
  });

  it('defaults to 12 bytes', () => {
    expect(base64ToBytes(randomBase64()).length).toBe(12);
  });

  it('two calls produce different values', () => {
    expect(randomBase64(16)).not.toBe(randomBase64(16));
  });

  it('produces valid Base64 for various lengths', () => {
    for (const len of [1, 8, 12, 16, 32, 64]) {
      const b64 = randomBase64(len);
      expect(() => base64ToBytes(b64)).not.toThrow();
      expect(base64ToBytes(b64).length).toBe(len);
    }
  });
});
