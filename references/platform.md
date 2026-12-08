# What the developer cannot change

Some cryptography in an app belongs to Apple, a server operator, or a dependency.
The class is platform, because the developer cannot change the algorithm.
The class does not lower the rank: rank each item by its exposure, as `SKILL.md` describes.
Report what controls the item, the kind of risk, and what the developer can do or track.

## Search

Run `scripts/scan.sh --area platform PATH`.
Code signing, server certificates, and third-party SDKs have no pattern.
List server certificates and third-party SDKs for every project, and code signing as the item below describes.

| ID | What it finds |
| --- | --- |
| PLAT-01 | App Attest (`DCAppAttestService`) and DeviceCheck (`DCDevice`) |
| PLAT-02 | Passkeys and security keys (`ASAuthorization…PublicKeyCredential…`) |
| PLAT-03 | Update frameworks with their own signatures (Sparkle `SUPublicEDKey`, `SUPublicDSAKey`) |
| PLAT-04 | Certificate and public-key pinning (`NSPinnedDomains`, `SecTrustCopyKey`) |
| PLAT-05 | Apple services (APNs, CloudKit) |

## Items

**Code signing.**
This item depends on the target.
For a target that is not distributed through Apple's signing, such as a server on Linux,
Apple's signing does not apply. Find out whether the deployment signs its packages or container images;
if it does, report who controls that signing and its algorithm, and otherwise report nothing here.
The rest of this item is for apps that Apple's code signing or notarization covers.
Apple chooses the algorithms.
The macOS 27 SDK shows that Apple has started on post-quantum code signatures:
`CSCommon.h` has `kSecCSUsePostQuantumSignature`, which selects "the post-quantum (PQ) signature slot"
of "a dual-signed code object", and `oidsalg.h` names composite ML-DSA algorithm identifiers.
This skill did not find out how a developer produces such a signature (unverified).
The developer protects the signing identity and tracks Xcode release notes.

**App Attest and DeviceCheck (PLAT-01).**
A `DCDevice` hit shows DeviceCheck tokens, not an App Attest key. The rest of this item is for `DCAppAttestService`.
Apple's documentation describes the attested key as an X9.62 point, so it is an elliptic-curve key that Apple chooses.
A forged assertion needs the key's private half, which a quantum attacker could derive from an attestation.
The developer's server decides how long it trusts an attested key.

**Passkeys and security keys (PLAT-02).**
`ASCOSEConstants.h` in the macOS 27 SDK names one algorithm constant, `ASCOSEAlgorithmIdentifierES256`.
The type is extensible, so the header does not show that other algorithms are impossible.
The risk is forgery, not recorded traffic.
An attacker who recovers a passkey's private key from the public key that the server stores
can then sign in, without a quantum computer, for as long as the server trusts that key.
The developer keeps the server's list of accepted algorithms easy to extend and tracks the SDK and the WebAuthn specification.

**APNs and CloudKit (PLAT-05).**
Apple runs the servers and chooses their TLS (WWDC25 session 314 says that Apple is enabling quantum-secure TLS for them).
A provider server signs APNs tokens with ES256, which Apple's documentation requires.
The provider server's own TLS stack is a TLS finding (see `tls.md`).

**Update frameworks (PLAT-03).**
Sparkle verifies updates with an Ed25519 key in `SUPublicEDKey`; older apps can also have `SUPublicDSAKey`.
The framework chooses the algorithm, but the key and its lifetime are the developer's,
and a forged update installs code. Rank it as a long-lived signature key.
If the developer controls both the signing and the verification of an updater, it is a SIG finding (see `signatures.md`).

**Server certificates and pinning (PLAT-04).**
The certificate authority chooses a certificate's signature algorithm.
A hybrid key exchange protects recorded traffic; the certificate protects authentication at connection time.
A pin on a public key stops matching when that public key changes, for example to a post-quantum key.
A change of only the issuer's signature algorithm can leave the pin valid.
A change to a pin set must preserve:

- the scope: a leaf pin admits one server key, and a pin on an authority admits every key that it certifies
  (the connection still needs valid server trust and a matching host name);
- continuity: installed apps accept the next key before the server uses it;
- the authenticity of any pin update that the app downloads, checked with a key that is independent of the pinned connection.

This skill gives no rotation procedure. `NSPinnedDomains` changes only with an app release.

**Third-party SDKs and their servers.**
An SDK makes its own connections. Record the vendor and the version.
Its endpoints are TLS-09 findings if you can confirm them in its documentation or configuration.
