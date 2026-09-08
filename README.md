# kara-crypto

> Zero-knowledge AES-256-GCM + PBKDF2-SHA256 crypto primitives for browser and Node.js 18+

This library contains the client-side cryptographic primitives used by [Kara](https://karaapp.fr), a zero-knowledge encrypted vault application. It is extracted as a standalone, auditable package with no runtime dependencies.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## Zero-knowledge architecture

Kara encrypts vault content entirely in the browser before any data leaves the device. The server stores only encrypted blobs and a cryptographic verifier — it never has access to the user's secret or plaintext.

### Key hierarchy

```
User secret (PIN or passphrase)
        │
        │  PBKDF2-SHA256  (600 000 iterations, 16-byte random salt)
        │  ─────────────────────────────────────────────────────────
        │         512 bits of output
        │           │
        ├── bits  0–255 → KEK  (Key Encryption Key)
        │                      non-extractable AES-GCM-256
        │                      stays in browser memory only
        │
        └── bits 256–511 → verifier (Base64, 256 bits)
                            sent to server for authentication
                            cannot reconstruct the KEK

KEK  ──[AES-GCM encrypt]──►  wrapped DEK  ──► stored server-side
                                                (useless without KEK)

DEK  ──[AES-GCM encrypt]──►  ciphertext   ──► stored server-side
(Data Encryption Key, random 256-bit)
```

### What the server sees

| Field | Content | Secret? |
|---|---|---|
| `kdf_salt` | 16-byte random salt | No (public) |
| `kdf_iterations` | 600 000 | No (public) |
| `verifier` | 256-bit PBKDF2 output slice | No (authentication token, not a key) |
| `wrap_iv` | 12-byte AES-GCM IV | No (public) |
| `wrapped_dek` | DEK encrypted with KEK | No (encrypted) |
| `data_iv` | 12-byte AES-GCM IV | No (public) |
| `ciphertext` | Vault content encrypted with DEK | No (encrypted) |
| Encrypted file (`encryptBytes`) | Binary container: version + IV + ciphertext | ❌ |
| Single-use handoff blob | Encrypted with an ephemeral key carried only in a URL fragment | ❌ |

The user's secret and the KEK **never leave the client**.

### Why split KEK and verifier from a single KDF call?

A naïve design might store a hash of the secret for authentication and derive the KEK separately. The problem: if those two operations ever share derivation material, a server breach could allow offline attacks against the KEK.

By deriving 512 bits from a single PBKDF2 call and deterministically splitting them, both halves inherit the full cost of the KDF (600 000 iterations) while remaining cryptographically independent — an attacker who knows the verifier gains zero information about the KEK, and vice versa.

---

## Installation

```bash
npm install kara-crypto
```

**Requirements:** any runtime with the [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API) (`globalThis.crypto.subtle`):
- Node.js ≥ 18
- All modern browsers (Chrome, Firefox, Safari, Edge)
- Deno, Bun, Cloudflare Workers

---

## API

### Codec

```typescript
import { bytesToBase64, base64ToBytes, randomBase64 } from 'kara-crypto';

// Encode / decode
const b64 = bytesToBase64(new Uint8Array([1, 2, 3]));
const bytes = base64ToBytes(b64);

// Generate a cryptographically random salt or IV
const salt = randomBase64(16); // 16 random bytes → Base64
const iv   = randomBase64(12); // 12 random bytes → Base64
```

### Key derivation

```typescript
import { deriveKekAndVerifier, deriveKekFromSecret, KDF_ITERATIONS_V2 } from 'kara-crypto';

// Recommended: derive KEK + verifier in one call (v2 protocol)
const { kek, verifier } = await deriveKekAndVerifier(
  userSecret,        // string — PIN or passphrase
  saltB64,           // Base64 salt (store server-side)
  KDF_ITERATIONS_V2, // 600 000
);
// → send `verifier` to server for authentication
// → keep `kek` in memory, never transmit it

// Legacy (v1): derive KEK only
const kek = await deriveKekFromSecret(userSecret, saltB64, iterations);
```

### AES-GCM encryption

```typescript
import { aesGcmEncrypt, aesGcmDecrypt } from 'kara-crypto';

const { iv, ciphertext } = await aesGcmEncrypt(key, plaintext /* Uint8Array */);
const plaintext = await aesGcmDecrypt(key, iv, ciphertext);
// Throws DOMException (OperationError) if the key is wrong or data is tampered.
```

### DEK wrapping

```typescript
import { generateDek, wrapDek, unwrapDek } from 'kara-crypto';

const dek = await generateDek();
const { wrapped_dek, wrap_iv } = await wrapDek(kek, dek);
// Store wrapped_dek + wrap_iv server-side.

// On unlock:
const dek = await unwrapDek(kek, wrap_iv, wrapped_dek);
// Throws if kek is wrong.
```

### Binary file container

```typescript
import { encryptBytes, decryptBytes, CONTAINER_OVERHEAD_BYTES } from 'kara-crypto';

// Files are kept as raw bytes, not Base64: [0x01][IV 12 bytes][ciphertext + GCM tag]
const container = await encryptBytes(dek, fileBytes /* Uint8Array */);
// container.length === fileBytes.length + CONTAINER_OVERHEAD_BYTES (29)
// Store it as an opaque object (e.g. an object store), named by a random id.

const fileBytes = await decryptBytes(dek, container);
// Throws Error('container_too_short' | 'container_unsupported_version') on malformed input,
// DOMException (OperationError) if the key is wrong or the data was tampered.
```

The same DEK protects a vault's text and its files: rotating the user's secret re-wraps the DEK and never touches the blobs.

### Ephemeral keys and URL-safe tokens

```typescript
import { generateEphemeralKey, importRawKey, randomToken, bytesToBase64Url } from 'kara-crypto';

// Sender: a key that lives for one operation
const { key, keyB64 } = await generateEphemeralKey(); // key: encrypt-only, non-extractable
const token = randomToken();                           // 16 random bytes → 22 URL-safe chars
const blob  = await encryptBytes(key, fileBytes);
// Store `blob` under `token`, single-read, short TTL — then open:
//   https://example.com/d/<token>#<keyB64>
// The fragment (#…) is never sent to any server.

// Receiver: import the key from the fragment and decrypt
const receiver = await importRawKey(location.hash.slice(1));
const fileBytes = await decryptBytes(receiver, blob);
```

### Password generation

```typescript
import { generatePassword } from 'kara-crypto';
import type { PasswordOptions } from 'kara-crypto';

const password = generatePassword({
  length: 20,
  upper: true,
  lower: true,
  digits: true,
  symbols: true,
});
```

---

## Complete vault example

```typescript
import {
  randomBase64, deriveKekAndVerifier, generateDek,
  wrapDek, unwrapDek, aesGcmEncrypt, aesGcmDecrypt,
  KDF_ITERATIONS_V2,
} from 'kara-crypto';

// ── Vault creation ─────────────────────────────────────────────────────────

const secret = 'my-passphrase';
const salt   = randomBase64(16); // persist server-side

const { kek, verifier } = await deriveKekAndVerifier(secret, salt, KDF_ITERATIONS_V2);
// → send `verifier` to server as the authentication credential
// → `kek` stays in memory

const dek = await generateDek();
const { wrapped_dek, wrap_iv } = await wrapDek(kek, dek);
// → persist wrapped_dek + wrap_iv server-side

const content   = new TextEncoder().encode('my secret note');
const { iv, ciphertext } = await aesGcmEncrypt(dek, content);
// → persist iv + ciphertext server-side

// ── Vault unlock (new session) ─────────────────────────────────────────────

// Server authenticates the user by comparing the derived verifier.
const { kek: freshKek, verifier: freshVerifier } = await deriveKekAndVerifier(
  secret, salt, KDF_ITERATIONS_V2
);
// → if freshVerifier !== storedVerifier, reject (wrong secret)

// Server returns wrapped_dek + wrap_iv + iv + ciphertext.
const recoveredDek = await unwrapDek(freshKek, wrap_iv, wrapped_dek);
const plaintext    = await aesGcmDecrypt(recoveredDek, iv, ciphertext);
console.log(new TextDecoder().decode(plaintext)); // "my secret note"
```

---

## How Kara uses it: encrypted files and single-use download links

Kara's *briefcase* vaults store files. Each file is encrypted client-side with
the vault's DEK via `encryptBytes` before upload; the object store only ever
sees a blob named by a random UUID, plus its size. Name and MIME type live in
the vault's encrypted payload.

Inside Notion, Kara runs in a sandboxed iframe where downloads are blocked and
`window.open` is refused — the only way out is a real link opened in the
system browser, a separate program with no shared memory. To download a file
without re-entering the vault secret, Kara relays it through a **single-use
handoff**:

1. The embed generates an ephemeral key `E` (`generateEphemeralKey`) and a token `T` (`randomToken`).
2. It decrypts the file with the DEK, re-encrypts it with `E` (`encryptBytes`) and stores the blob under `T`, readable **once**, for 30 seconds after it is ready.
3. The link `https://…/d/T#E` opens in the browser. `E` travels in the fragment, which browsers never send to a server.
4. The page consumes `T` atomically, fetches the blob, imports `E` (`importRawKey`), decrypts and saves the file.

What this buys: the server never sees `E`, the plaintext or the DEK. An
attacker who captures the URL *and* consumes the token before the user — a
window of one or two seconds in practice — obtains that one file, once. Never
the DEK, never the rest of the vault. With 128 bits of entropy and a 30-second
lifetime, `T` cannot be enumerated. The full threat model is published at
[getkara.app/security](https://www.getkara.app/security).

---

## Running tests

```bash
npm install
npm test
```

Tests use `iterations = 1 000` instead of 600 000 so the suite finishes in under a second. Production iteration count is verified as a constant (`KDF_ITERATIONS_V2 === 600_000`).

---

## Security notes

- **PBKDF2 cost:** 600 000 SHA-256 iterations align with OWASP 2023 recommendations. Raise this value over time as hardware improves; it is stored alongside each vault so old vaults continue to work.
- **IV reuse:** Never reuse an IV with the same key. All encrypt functions generate a fresh random IV by default.
- **GCM tag:** AES-GCM appends a 128-bit authentication tag to every ciphertext. Any single-bit change to the ciphertext will cause decryption to throw — there is no silent corruption.
- **Non-extractable KEK:** The KEK is imported as `extractable: false`, meaning it cannot be read out of memory via the Web Crypto API. It can only be used for encrypt/decrypt operations.
- **Ephemeral keys are single-use:** `generateEphemeralKey` returns an encrypt-only, non-extractable key and wipes the raw bytes after Base64url export. Never reuse a `keyB64` for a second blob; the receiving side should discard it after one decryption.
- **Fragments stay client-side:** anything after `#` in a URL is never sent in an HTTP request. It still lands in browser history — which is why handoff tokens must be single-read and short-lived.
- **No secret in error messages:** Errors from `aesGcmDecrypt` and `unwrapDek` are plain `DOMException` instances with no secret material.

---

## License

[MIT](LICENSE) © Kara
