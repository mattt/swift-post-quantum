# TLS

Recorded TLS traffic is the largest harvest-now-decrypt-later exposure in most apps, so check this area first.
This file gives no configuration to copy.

## Facts

- For TLS over a stream, the hybrid key-exchange group `X25519MLKEM768` (code point 4588, RFC 10024)
  exists only in TLS 1.3. RFC 10024 also registers it for DTLS, which this skill does not cover.
  RFC 10024 defines two more hybrid groups, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.
  In this file, "the hybrid group" is `X25519MLKEM768`, the one that Apple's stack is said to offer;
  a connection that negotiated one of the other two is also hybrid.
- Apple says that, from iOS 26 and macOS 26, `URLSession` and Network.framework offer it by default
  (WWDC25 session 314).
  On macOS 27.0.1, `nscurl` negotiated it with a public host.
- A client only offers groups. The server selects one that both sides support (RFC 8446, Section 4.1.1),
  so a connection can be classical although the client offered the hybrid group.
  In TLS 1.3, the handshake fails with no common group, except that a handshake with a pre-shared key
  can succeed with no group at all (`psk_ke`, RFC 8446, Section 4.2.9).
  Earlier TLS versions also have key exchanges that use no group, such as RSA key transport.
- The group is not the only protection. A pre-shared key can protect traffic with no hybrid group,
  but only with evidence that it has enough entropy and that it stayed secret from anyone who could record it
  each time it was delivered (see the rule at the top of `key-agreement.md`).
  Without that evidence, the exposure stays open.
- The group does not protect everything. 0-RTT data is encrypted only under keys from an earlier PSK
  (RFC 8446, Section 2.3), so its protection depends on how that PSK was established.
- Apple's public TLS metadata does not report the negotiated group.
  `SecProtocolMetadata.h` and `NSURLSession.h` have getters for the protocol version and the cipher suite, and none for the group.
  Other TLS libraries can report it.
- The macOS 27 SDK has no public option that requires a group (`SecProtocolOptions.h`).

So a missing `X25519MLKEM768` alone is not evidence that recorded traffic can be decrypted later.
For each TLS finding, record the TLS version, the key-exchange mode or group, any PSK or 0-RTT data,
and what you could not find out.

## Search

Run `scripts/scan.sh --area tls PATH`, and read the source at each location.

| ID | What it finds | What it means |
| --- | --- | --- |
| TLS-01 | A maximum TLS version set by hand | A maximum below TLS 1.3 removes the hybrid group. Read the value: a maximum of TLS 1.3 is not a finding. |
| TLS-02 | TLS pre-shared key APIs | A lead. See "TLS-02". |
| TLS-03 | Secure Transport, `CFStream` and `NSStream` TLS settings | Apple says that Secure Transport cannot use TLS 1.3 and will not support quantum-secure TLS (WWDC25 session 314). Whether the stream APIs can use TLS 1.3 or a hybrid group is unverified; report them as leads to check. |
| TLS-04 | App Transport Security exceptions | See "TLS-04". |
| TLS-05 | A deployment target below 26 | On an older system, Apple's stack does not offer the hybrid group. |
| TLS-06 | A swift-nio-ssl curve list set by hand | The list replaces the default. A list without `.x25519_MLKEM768` does not offer the group. |
| TLS-07 | Another TLS stack | The app gets the hybrid group only if that library and its settings offer it. |
| TLS-08 | swift-nio-ssl before 2.37.1 in a `Package.resolved` | The default group list includes `x25519_MLKEM768` from 2.37.1. The constant exists from 2.31.0. A pin without a version needs a check by hand. |
| TLS-09 | `https://` and `wss://` literals, and ATS exception domains | Places where the code names a server. See "TLS-09". |

The usual class is actionable, except TLS-09, which is platform when a third party runs the server.
A minimum TLS version of 1.2 with no maximum is not quantum-relevant.

## What a change must preserve

Each of these settings can exist for a reason. Find the reason before you propose a change.

- **A minimum TLS version.** Keep it. Only a maximum removes the hybrid group.
- **The operator's group list (TLS-06).** A list can be a deliberate restriction.
  The quantum fix is to add one hybrid group that the operator's policy permits.
  Check the required algorithms and the minimum strength first:
  RFC 10024 describes `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` for deployments that require FIPS-approved mechanisms.
  If you do not know the policy, report the choice of group as undetermined.
  Do not remove the list and do not add other groups: both enable key exchanges that the operator excluded.
- **Other keys in the ATS dictionary (TLS-04).** `NSPinnedDomains` is in the same dictionary as the exceptions.
  A fix removes one obsolete exception, never the dictionary.
- **Trust decisions in old code (TLS-03, TLS-07).** Secure Transport and third-party callbacks often hold
  certificate checks, pins, and client identities. A move to `URLSession` or Network.framework must keep each one.
- **Reachability.** A cap or an exception can exist because a server fails without it.
  Removing it is a change for the developer to test against that server.

A dependency update (TLS-08) and a deployment target (TLS-05) are product decisions. Report them; do not make them.

## TLS-02: pre-shared keys

A hit is a lead. Confirm in the source that the connection uses a PSK.
`sec_protocol_options_set_tls_pre_shared_key_identity_hint` alone only sets a hint.

In one test (`scripts/verify/psk-tls-version.swift`: two Network.framework peers, loopback, macOS 27.0.1),
a PSK connection negotiated TLS 1.2 with `TLS_PSK_WITH_AES_128_GCM_SHA256` (`0x00A8`),
and did not connect when TLS 1.3 was required.
The result applies to that configuration. Check the version that the app's own connection negotiates
(`sec_protocol_metadata_get_negotiated_tls_protocol_version`).

A PSK-only cipher suite uses no public-key cryptography, so its secrecy rests on the PSK and the cipher,
and it has no forward secrecy.
Such a connection is not a harvest-now-decrypt-later finding by itself.
Apply the rule in "Facts" before you credit the PSK.
Report how the PSK was made and delivered, who holds it, whether forward secrecy matters for the data,
and the cipher's key size.

Keep the PSK. Replacing it is a protocol change, and this skill gives no replacement.
Report "open: needs expert review" with the properties that a replacement must keep:

- the confidentiality that the PSK gives without public-key cryptography;
- the authorization scope: the same parties, and no others, can connect;
- authentication of both peers, for as long as the PSK gave it, including against a quantum computer;
- a hybrid key exchange that is enforced, not only offered, at every endpoint that terminates TLS.

Standards to name: TLS 1.3 with an external PSK and an ephemeral key exchange
(`psk_dhe_ke`, RFC 8446, Section 4.2.9), RFC 9258, and RFC 8773 (experimental).
This skill tested no implementation of them (unverified).

## TLS-04: App Transport Security

ATS keys set no maximum version, so they do not remove the hybrid group.
They matter because `NSAllowsArbitraryLoads` and `NSExceptionAllowsInsecureHTTPLoads` permit plain HTTP,
and because a lowered minimum can mark a server that cannot do TLS 1.3.
Report the exception, find why it exists, and check the endpoints of its domain.

## TLS-09: endpoints

The scanner prints where a URL literal or an ATS exception domain is, and no host.
Read the source at each location and confirm the complete host and port.
A literal can be one part of a URL that the code completes at run time.
Do not check a host that you have not confirmed.

One check is supported, on macOS: `nscurl --tls-diagnostics https://HOST:PORT`.
It counts as evidence only if all of these are true:

- the command reports no TLS error (on macOS 27.0.1, it failed for a certificate that the system did not trust,
  and for a host reached by an IP address that its certificate did not name);
- the output shows TLS 1.3, `Negotiated TLS version (codepoint): 0x0304`;
- the output shows `Negotiated TLS key exchange group (name): X25519MLKEM768`.

The conclusion is narrow: this Mac's TLS stack negotiated the hybrid group with that host and port, at that time.
It does not show what the app negotiates when the app differs in any way that TLS-01 to TLS-08 list,
and it does not cover another endpoint, another region of a CDN, or the connection behind a load balancer.
If the check fails, report the endpoint as not checked, with the error.
Do not infer the cause, even if another host fails too.

An endpoint that a third party runs is class platform.
A classical key exchange there, with no independent secret, is still a harvest-now-decrypt-later finding.
