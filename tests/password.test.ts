import { describe, it, expect } from 'vitest';
import { generatePassword } from '../src/password.js';
import type { PasswordOptions } from '../src/password.js';

const base: PasswordOptions = { length: 16, upper: true, lower: true, digits: true, symbols: true };

describe('generatePassword', () => {
  it('returns a string of the requested length', () => {
    expect(generatePassword(base).length).toBe(16);
  });

  it('two calls produce different passwords', () => {
    expect(generatePassword(base)).not.toBe(generatePassword(base));
  });

  it('contains at least one uppercase when upper is enabled', () => {
    const pw = generatePassword({ ...base, lower: false, digits: false, symbols: false });
    expect(/[A-Z]/.test(pw)).toBe(true);
  });

  it('contains at least one lowercase when lower is enabled', () => {
    const pw = generatePassword({ ...base, upper: false, digits: false, symbols: false });
    expect(/[a-z]/.test(pw)).toBe(true);
  });

  it('contains at least one digit when digits is enabled', () => {
    const pw = generatePassword({ ...base, upper: false, lower: false, symbols: false });
    expect(/[0-9]/.test(pw)).toBe(true);
  });

  it('contains at least one symbol when symbols is enabled', () => {
    const pw = generatePassword({ ...base, upper: false, lower: false, digits: false });
    expect(/[!@#$%^&*()\-_=+\[\]{}|;:,.<>?]/.test(pw)).toBe(true);
  });

  it('contains no uppercase when upper is disabled', () => {
    const pw = generatePassword({ ...base, upper: false });
    expect(/[A-Z]/.test(pw)).toBe(false);
  });

  it('contains no digit when digits is disabled', () => {
    const pw = generatePassword({ ...base, digits: false });
    expect(/[0-9]/.test(pw)).toBe(false);
  });

  it('respects length for short passwords', () => {
    for (const length of [4, 8, 12, 20, 32]) {
      expect(generatePassword({ ...base, length }).length).toBe(length);
    }
  });

  it('falls back to lowercase+digits when all classes are disabled', () => {
    const pw = generatePassword({ length: 20, upper: false, lower: false, digits: false, symbols: false });
    expect(pw.length).toBe(20);
    expect(/^[a-z0-9]+$/.test(pw)).toBe(true);
  });

  it('handles all four character classes enabled together', () => {
    const pw = generatePassword({ length: 30, upper: true, lower: true, digits: true, symbols: true });
    expect(pw.length).toBe(30);
    expect(/[A-Z]/.test(pw)).toBe(true);
    expect(/[a-z]/.test(pw)).toBe(true);
    expect(/[0-9]/.test(pw)).toBe(true);
    expect(/[!@#$%^&*()\-_=+\[\]{}|;:,.<>?]/.test(pw)).toBe(true);
  });
});
