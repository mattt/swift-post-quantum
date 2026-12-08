# Key agreement and encryption

Public-key encryption and key agreement are harvest-now-decrypt-later risks.
An attacker who records the ciphertext and the public values today
can recover the data when a quantum computer can solve the elliptic-curve or RSA problem,
unless an independent secret also protects the data.
An ephemeral key does not help: its public key is in the recording.
A pre-shared key can: in HPKE PSK mode, the recipient's private key alone does not decrypt (RFC 9180, Section 9.1).
Credit a PSK with that protection only with evidence of both of these:

- it was generated with at least 32 bytes of entropy (RFC 9180, Section 9.5);
- every time it was delivered or stored, it stayed secret from anyone who could record it,
  and no recording can reveal it later.
  A PSK that was sent in the clear fails. So does a PSK that only classical public-key cryptography protected,
  such as a download over TLS with a classical key exchange.

If either point is unknown, leave the exposure open. This rule applies to every pre-shared key in this skill.
For each finding, record the mode, any independent secret, and what you could not find out.
This file gives no migration code.

## Search

Run `scripts/scan.sh --area kex PATH`.

| ID | What it finds |
| --- | --- |
| KEX-01 | CryptoKit `KeyAgreement` for P-256, P-384, P-521, or Curve25519 |
| KEX-02 | HPKE with a Diffie-Hellman cipher suite or KEM |
| KEX-03 | `SecKey` encryption and key exchange (ECIES, RSA, ECDH), swift-crypto `_RSA.Encryption` |
| KEX-04 | libsodium, Signal, other third-party key agreement, "ECDH" in custom code |

For each hit, find what the derived key protects, where the ciphertext goes, and how long the data must stay secret.
Data that crosses a network or rests on a server ranks first.
Data that never leaves the device ranks lower, because an attacker must first take it from the device.

Classes: actionable when the app's code chooses the algorithm;
platform when a library or service that the developer cannot change does;
not quantum-relevant only when the data has no value after the session
and no key that stays trusted authenticates anyone.

Assess authentication separately from secrecy.
Where a long-lived key authenticates a party (static-static agreement, an HPKE auth-mode sender key),
an attacker who recovers its private key can impersonate that party for as long as peers trust the public key,
even if every old message is worthless. Rank that key by its trust lifetime, as `signatures.md` describes.

## Facts from the SDK

Checked in the CryptoKit interface of the macOS 27 SDK:

- `XWingMLKEM768X25519` (a hybrid of ML-KEM-768 and X25519), `MLKEM768`, and `MLKEM1024`
  are available from iOS 26 and macOS 26.
- `HPKE` is available from iOS 17 and macOS 14.
  `HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256` is available from iOS 26 and macOS 26.
- HPKE auth mode and PSK mode take only Diffie-Hellman keys
  (`HPKEDiffieHellmanPrivateKey`, `HPKEDiffieHellmanPublicKey`). X-Wing HPKE has base mode only.
- The Secure Enclave has P-256, ML-KEM-768, and ML-KEM-1024 keys. It has no X25519 key and no X-Wing key.
- A new Secure Enclave key gets `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` with no flags,
  unless the caller passes an access control.

An X-Wing public key is 1216 bytes and its encapsulated key is 1120 bytes (measured with CryptoKit).
Storage and transport must have room for the values of the KEM in use.

## Why a KEM is not a drop-in replacement for Diffie-Hellman

Diffie-Hellman is symmetric: each party combines its private key with the other's public key.
Ordinary KEM encapsulation is one-way: only the recipient has a key pair, and anyone can encapsulate to its public key.

- Ordinary encapsulation says nothing about who the sender is.
  (RFC 9180, Section 4, also defines an optional authenticated interface that uses a sender private key.
  CryptoKit's X-Wing HPKE has base mode only.)
- Static-static Diffie-Hellman, and HPKE auth mode, give authentication only when each party already holds
  an authenticated copy of the other's public key.
  Deriving a key with a public key that the caller supplied proves nothing about who the peer is,
  or that the peer is present.

So only one change is an algorithm swap:
HPKE base mode with a Diffie-Hellman suite, moved to the X-Wing suite and an X-Wing recipient key.
Base mode has no sender authentication and no pre-shared key before or after.
The sender must first get the recipient's X-Wing public key through an authenticated channel
and know that it belongs to the intended recipient: base mode encrypts to whoever holds the key.
Before you call the change a swap, check the algorithms and the minimum strength that the app requires.
X-Wing combines ML-KEM-768 with X25519.
If the old suite uses P-384 or P-521, or a policy names approved algorithms,
report the change as undetermined until the developer confirms that X-Wing meets the requirement.
Even then, check the properties below, and give the new protocol version a new `info` value.
Every other change is a new protocol.

## Properties to preserve

Record which of these the old code has. A change must keep each one, or the developer must decide to give it up.

| Property | The old code has it if |
| --- | --- |
| Authentication of the sender or peer | HPKE auth or PSK mode, static-static agreement with authenticated keys, a signature, or an authenticated channel |
| Confidentiality from a pre-shared key | HPKE PSK mode (the PSK enters the key schedule: RFC 9180, Section 5.1), or a PSK in the key derivation, and a PSK that meets the conditions at the top of this file |
| Authorization scope of a pre-shared key | The PSK is known to two parties, or to one group |
| Forward secrecy | Name the long-term secret (a static private key or a PSK). The old code has the property against that secret if its later disclosure does not let an attacker recover old session keys from a recording. New keys for each session do not show this: TLS 1.3 with a PSK and no key exchange (`psk_ke`) has none (RFC 8446, Appendix E.1). HPKE has none, in any mode, against disclosure of the recipient's long-term secrets (its private key and, in the PSK modes, also the PSK), and has it against disclosure of the sender's secrets (RFC 9180, Section 9.7.4) |
| Access control of the private key | A Secure Enclave or token key, a keychain protection class, or access-control flags |
| Recoverability of stored data | Ciphertext exists that only the old key opens, including backups |
| Sender privacy | An observer cannot tell who sent a message. Authentication does not show this: a sender public key or a PSK identifier that is sent in the clear can identify the sender (RFC 9180, Section 9.9). Read what the old protocol sends; if you cannot tell, record the property as undetermined |

What follows from them:

- A pre-shared key can protect data without public-key cryptography. Do not drop one.
- A signature beside a ciphertext shows observers who sent it. It does not replace a protocol that kept the sender private.
- A Secure Enclave key has no hybrid replacement in CryptoKit.
  An X-Wing key lives in app memory; a Secure Enclave ML-KEM key is not hybrid and is not an HPKE recipient.
  Either choice gives up a property, so the developer chooses.
- A new key must get the old key's protection class and flags explicitly.
- Stored data stays readable only while a key that opens it exists.
  Sealing it again is a data migration for the people who operate the store to plan and test.
  A copy that an attacker already recorded cannot be protected; rotate what it contains.

## What to report

| Old code | Fix to report |
| --- | --- |
| HPKE base mode | Move to the X-Wing suite, after the checks above. Undetermined if the required algorithms or strength are unknown. |
| HPKE auth or PSK mode; key agreement for a session; a custom protocol | "Open: needs protocol design and expert review", with the properties that the design must keep. |
| `SecKey` encryption or key exchange | "Open: needs expert review". A move to another API is a protocol change. The review must settle the algorithms and strength that the app's policy requires, how the sender authenticates the recipient's new public key, and the custody and access control of the private key. |
| Stored data sealed to a classical key | A finding for the data's owner, with the recoverability requirement. |
| A third-party library | The library, its version, and whether it has a post-quantum mode that is turned on. |

Protocols to name for a design review:

- For transport: TLS 1.3 with mutual authentication and the hybrid group (see `tls.md`).
- For messages between users or devices: the Messaging Layer Security protocol (RFC 9420) or the Signal protocol.
  The seven cipher suites that RFC 9420 defines are classical,
  so adopting MLS with one of them leaves the quantum finding open.
  This skill evaluated no implementation and no post-quantum suite of either protocol (unverified).

An app that supports systems before 26 has only classical algorithms in CryptoKit there.
Report that path as an open finding.
