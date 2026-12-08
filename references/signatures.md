# Signatures

A quantum computer can derive an elliptic-curve or RSA private key from its public key.
The attacker can then sign anything, for as long as a verifier trusts that public key.
After the key is recovered, forging needs no quantum computer.
So the risk depends on how long verifiers trust a key, not on when a signature was made
or on how long one signature or token is valid.
Check this area after TLS and key agreement.

## Search

Run `scripts/scan.sh --area sig PATH`.

| ID | What it finds |
| --- | --- |
| SIG-01 | CryptoKit `P256.Signing`, `P384.Signing`, `P521.Signing`, `Curve25519.Signing`, Secure Enclave P-256 signing |
| SIG-02 | `SecKey` signatures, ECDSA and RSA signature algorithms, swift-crypto `_RSA.Signing` |
| SIG-03 | JWT and JOSE libraries and algorithm names |
| SIG-04 | `SecKey` key types (find what the key does) |

For each hit, find who verifies the signature, how long verifiers trust the public key,
what a forged signature can do, where the private key is, and what authorizes its use.

## Classify and rank

- **Actionable:** the developer controls the signer and every verifier.
- **Platform:** Apple, a TLS stack, an identity provider, or another third party chooses the algorithm (see `platform.md`).
- Rank by the trust lifetime of the key and by the impact of a forgery, in either class.
  Update manifests, license files that never expire, signed device commands, and keys in an app binary rank high.
- A token is not safe because it expires soon. If verifiers trust the issuer key for years, rank the key, not the token.
  Rotation limits the time to forge under each key. It does not remove the risk; report the rotation period and what remains.

This skill gives no JOSE algorithm name for ML-DSA or composite signatures (unverified); check the IANA registry.

## What the SDK has

- CryptoKit has `MLDSA65` and `MLDSA87`, and `SecureEnclave.MLDSA65` and `SecureEnclave.MLDSA87`, from iOS 26 and macOS 26.
  It has no hybrid signature type.
- `SecKey.h` in the macOS 27 SDK has no `SecKeyAlgorithm` for ML-DSA or ML-KEM,
  so `SecKeyCreateSignature` on an app's key has no post-quantum algorithm.
  Other parts of Security.framework do name post-quantum algorithms (see `platform.md`).

## The composite signature file

`Sources/CompositeSignatures/CompositeMLDSA65P256.swift` implements one suite of RFC 10073,
`id-MLDSA65-ECDSA-P256-SHA512`, on CryptoKit. It needs iOS 26 or macOS 26.
The developer copies the file; it is not a dependency.
`Tests/CompositeSignaturesTests` checks it against the RFC's Appendix D and E values.

What a composite signature gives (RFC 10073, Sections 3.3 and 9.2):

- Verification succeeds only if the ML-DSA-65 half and the ECDSA P-256 half both verify.
- To forge a signature on a message that the key holder never signed,
  an attacker must break both components or find a SHA-512 collision.
  Against a quantum computer, which breaks ECDSA, that rests on ML-DSA.
  The classical half protects against a flaw in ML-DSA or its implementation that needs no quantum computer.
- The guarantee covers new messages only.
  Anyone can change the ECDSA half of a valid signature into another valid signature for the same message.
  Signature bytes are not a replay identifier or a unique ID.

What the caller must do, because the file cannot enforce it:

- Generate both components together, and never use a component alone or in another key (RFC 10073, Sections 3.1 and 9.3).
  The software key's serialized form holds both private components,
  and each Secure Enclave blob restores its half with CryptoKit alone.
- Never accept one half as a signature.
- Give a composite key a new key ID. Verifiers must learn the new key before any signer uses it,
  and must get it through a channel that is already authenticated.
- Keep the old key ID's risk in the report until verifiers stop trusting it.

## Properties to preserve

Moving a signing key is a change of key custody. Record what the old key has, and keep each property:

| Property | Look for |
| --- | --- |
| Where the private key is | The Secure Enclave (`kSecAttrTokenIDSecureEnclave`), a smart card or other token (`kSecAttrAccessGroupToken`), a non-extractable keychain key, a server or HSM |
| What authorizes a signature | A protection class, access-control flags such as user presence or biometry, a token PIN |
| How long one authorization lasts | A prompt for each signature, or one prompt for several |
| Who can verify | Every verifier, including old app versions and servers |

What follows from them:

- `CompositeMLDSA65P256.PrivateKey` is a software key whose private components can be exported.
  It does not replace a key that must not leave hardware.
- `CompositeMLDSA65P256.SecureEnclavePrivateKey` keeps both halves in the Secure Enclave.
  It has no default access control: pass the old key's protection class and flags.
  CryptoKit's own default is `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` with no flags.
- The test suite checks, on a Mac, that a `[.privateKeyUsage, .userPresence]` policy blocks both halves
  through an `LAContext` that cannot prompt.
- An `LAContext` that has authenticated can authorize later operations without a prompt
  (`kSecUseAuthenticationContext`, `SecItem.h`).
  One composite signature is two Secure Enclave operations.
  If the app needs consent for each signature, the developer must test two signatures in a row on a device.
  This skill did not test a prompt, a declined prompt, or a locked device (unverified).
- A key on a smart card, in an HSM, or behind a PIN has no composite replacement in this skill.
  Report "open: needs expert review".

Report the fix as questions for the developer's plan: which verifiers change first, how the new public key
reaches them, which custody and authorization carry over, and when the old key stops being trusted.
