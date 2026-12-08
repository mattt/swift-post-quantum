# Symmetric keys and hashes

Quantum computers do not break symmetric ciphers, MACs, or hash functions the way they break elliptic curves and RSA.
Apple's advice is to double the key size: "Upgrade your 128-bit key ciphers to use 256-bit keys instead"
(WWDC25 session 314).
This area ranks below TLS, key agreement, and signatures.

## Search

Run `scripts/scan.sh --area sym PATH`.

| ID | What it finds | Usual class |
| --- | --- | --- |
| SYM-01 | `SymmetricKey(size: .bits128)`, `kCCKeySizeAES128`, a 16-byte HKDF output | actionable |
| SYM-02 | PBKDF2 (`CCKeyDerivationPBKDF`) | not quantum-relevant; check the secret and the parameters |
| SYM-03 | MD5, SHA-1, DES, 3DES, RC4 | not quantum-relevant; classically weak |

The scanner cannot see a key size that comes from data, such as `SymmetricKey(data:)` with 16 bytes.
Read the code where keys are made or loaded.

AES-256, ChaCha20-Poly1305, and SHA-256 and longer hashes, also inside HMAC and HKDF, are not quantum-relevant.
The hash choice is separate from a derived key's strength, which depends on the input and on the output length.

## SYM-01: 128-bit keys

A 128-bit key matters when the ciphertext can leave the device and must stay secret for many years.
If the code does not show where the data goes, say so and ask.

For a new key, the change is the size: `SymmetricKey(size: .bits256)`.
For a derived key or for stored data, the change is larger, and this skill gives no code for it.
A change must preserve:

- **Independence from old keys.**
  HKDF output is one stream for one input, salt, and `info` (RFC 5869, Section 2.3):
  a 16-byte output is the start of the 32-byte output.
  A longer output alone gives the holder of an old key half of the new one.
  A new `info` value is not enough if an old file identifier can equal the new `info` with its identifier.
  New keys need an independent master key, or `info` encodings that provably cannot equal
  any `info` that the old format can produce.
  Do not rely on different salt bytes: the salt is an HMAC key (RFC 5869, Section 2.2),
  and HMAC gave the same output for the salts `78` and `78 00` in a local test.
- **The strength of the input.** A derived key is no stronger than its master key.
- **Readability of stored data.** Data under the old key stays under it until someone encrypts it again,
  and that is a data migration (see "Properties to preserve" in `key-agreement.md`).
- **The wrapping.** If a public-key step wrapped the key, that step is the larger risk (see `key-agreement.md`).

## SYM-02: PBKDF2 and short secrets

A key from a password is as strong as the password. Record PBKDF2 as not quantum-relevant, and check:

- The status of `CCKeyDerivationPBKDF`. The header says that rounds cannot be zero and that the call returns an error.
  Code that ignores the status can use a buffer that the call did not fill.
- The result of `CCCalibratePBKDF`, which is `(unsigned)(-1)` on error.
- The parameters. A change of PRF, rounds, salt, or length must keep every existing record readable,
  including records with an empty salt, which CommonCrypto permits.
  Stored parameters are input to check before use.
- Short secrets, such as PINs, need a rate limit that a server or the Secure Enclave enforces.

This skill gives no replacement code. Report what you find and what a change must keep.

## SYM-03: classically weak algorithms

These are weak without a quantum computer. Report them as not quantum-relevant, with a note to replace them.
The replacement depends on the use: a hash, an HMAC with its key, or a cipher.
