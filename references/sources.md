# Sources and verification status

Each fact in this skill has one of three kinds of source. The reference files name the source beside the fact.
Checks were made on 2026-12-05 with Xcode's macOS 27 SDK and macOS 27.0.1 on an Apple M4 Max.

## SDK files (verified by reading)

Paths are under `$(xcrun --show-sdk-path)/System/Library/Frameworks/`.

| Source | Facts |
| --- | --- |
| `CryptoKit.framework/Modules/CryptoKit.swiftmodule/arm64e-apple-macos.swiftinterface` | Availability of X-Wing, ML-KEM, ML-DSA, their Secure Enclave types, and HPKE; HPKE auth and PSK modes take only Diffie-Hellman keys; no hybrid signature type; no X25519 or X-Wing key in the Secure Enclave; the default access control of Secure Enclave keys |
| `Security.framework/Headers/SecProtocolOptions.h`, `SecProtocolMetadata.h` | No option requires a key-exchange group; Apple's TLS metadata has getters for the protocol version and cipher suite and none for the group; the PSK identity hint |
| `Security.framework/Headers/SecKey.h`, `SecItem.h` | No `SecKeyAlgorithm` for ML-DSA or ML-KEM; `kSecUseAuthenticationContext`; `kSecAttrAccessGroupToken` |
| `Security.framework/Headers/CSCommon.h`, `oidsalg.h` | `kSecCSUsePostQuantumSignature`; composite ML-DSA algorithm identifiers |
| `AuthenticationServices.framework/Headers/ASCOSEConstants.h` | `ASCOSEAlgorithmIdentifierES256` is the only named algorithm constant; the type is an extensible enumeration |
| `usr/include/CommonCrypto/CommonKeyDerivation.h` (under the SDK root) | PBKDF2: rounds cannot be zero, the salt can be empty, the calibration error value |

## Standards (verified by reading the RFC text)

| Source | Facts |
| --- | --- |
| [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024) | `X25519MLKEM768`, code point 4588, for TLS 1.3 and DTLS; two other hybrid groups, described for deployments that require FIPS-approved mechanisms |
| [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446), Sections 2.3, 4.1.1, and 4.2.9, and Appendices E.1 and E.8 | `psk_ke` has no forward secrecy; 0-RTT data uses keys from the offered PSK only; earlier TLS versions have static RSA; the server selects the group; `psk_ke` and `psk_dhe_ke` |
| [RFC 9258](https://www.rfc-editor.org/rfc/rfc9258), [RFC 8773](https://www.rfc-editor.org/rfc/rfc8773) | Titles and status only |
| [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180), Sections 4, 5.1, 5.1.3, 9.1, 9.5, 9.7.4, and 9.9 | HPKE is forward secret for sender compromise and not for recipient compromise; The optional authenticated KEM interface; the PSK enters the HPKE key schedule; auth mode; PSK-mode secrecy holds unless the recipient key and the PSK are both compromised; a PSK needs at least 32 bytes of entropy; a PSK identifier or sender key in the clear can identify the sender |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), Sections 2.2 and 2.3 | The salt is the HMAC key of the extract step; HKDF output is the first octets of one stream |
| [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420), Section 17.1 | The MLS cipher suites are classical |
| [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073), Sections 3.1, 3.3, 4, 6, 9.2, and 9.3, Appendices D and E | The composite signature format, its security properties, and the test values |

## Observations (true for the tested configuration only)

- `nscurl --tls-diagnostics` printed the TLS version and the group `X25519MLKEM768` for one public host,
  and failed for an untrusted certificate and for a host name that the certificate did not cover.
- `scripts/verify/psk-tls-version.swift`: TLS 1.2 with `0x00A8` between two Network.framework peers on loopback.
- `swift test`: the message representatives equal the Appendix D values of RFC 10073;
  the Appendix E signatures verify with the Appendix E public key;
  new signatures from the Appendix E private key verify. The Secure Enclave tests need an unlocked Mac.
- HMAC-SHA256 gave the same output for the keys `78` and `78 00` (Python `hmac`).
- X-Wing key sizes, measured with CryptoKit.

## Other sources (read, not confirmed a second way)

- WWDC25 session 314 transcript: hybrid TLS by default from iOS 26 and macOS 26; Secure Transport;
  Apple services; "Upgrade your 128-bit key ciphers".
- Apple documentation through Sosumi: ATS keys, `NSPinnedDomains`, APNs provider tokens (ES256), App Attest key format.
- swift-nio-ssl release notes and pull requests
  [#535](https://github.com/apple/swift-nio-ssl/pull/535) and [#582](https://github.com/apple/swift-nio-ssl/pull/582):
  the constant from 2.31.0, the default from 2.37.1.
- Sparkle's `SUConstants.m`: `SUPublicEDKey` and `SUPublicDSAKey`.

## Unverified

- Which TLS stack `CFStream` and `NSStream` use.
- How a developer produces a post-quantum code signature.
- Any implementation of RFC 9258, RFC 8773, MLS, or Signal, and any post-quantum suite for MLS or Signal.
- JOSE algorithm names for ML-DSA or composite signatures.
- Secure Enclave signing with a prompt, after a declined prompt, and on a locked device.
- The composite file with swift-crypto, and every claim about server rollout by Apple or by a third party.
