import { describe, it, expect } from 'vitest';
import { bytesToBase64, base64ToBytes, randomBase64 } from '../src/codec.js';
import { bytesToBase64Url, base64UrlToBytes } from '../src/codec.js';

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

describe('bytesToBase64Url / base64UrlToBytes', () => {
  it('round-trips without loss', () => {
    const bytes = crypto.getRandomValues(new Uint8Array(37));
    expect(base64UrlToBytes(bytesToBase64Url(bytes))).toEqual(bytes);
  });

  it('never contains +, / or = (URL-safe, unpadded)', () => {
    for (let i = 0; i < 20; i++) {
      const s = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(1 + i)));
      expect(s).not.toMatch(/[+/=]/);
    }
  });

  it('accepts padded input too', () => {
    const bytes = new Uint8Array([251, 255, 191]); // Base64 "+/+/" → Base64url "-_-_"
    expect(bytesToBase64Url(bytes)).toBe('-_-_');
    expect(base64UrlToBytes('-_-_')).toEqual(bytes);
    expect(base64UrlToBytes(bytesToBase64Url(new Uint8Array([1])) + '==')).toEqual(new Uint8Array([1]));
  });
});
