---
name: swift-post-quantum
description: "Check a Swift app or package for cryptography that a future quantum computer could break: find it, classify it, rank it, and say what each finding means and what a change must preserve. Use when asked to audit an iOS, macOS, or server-side Swift project for post-quantum or quantum-safe readiness; to review TLS settings, CryptoKit, Security framework, or JWT code for quantum risk; to assess a move to X-Wing, ML-KEM, ML-DSA, or hybrid signatures; or to check one of these areas (TLS, key agreement and encryption, signatures, symmetric keys and hashes, platform cryptography)."
---

# Swift post-quantum check

This skill finds cryptography in a Swift app or package that a quantum computer could break,
classifies each finding, ranks it, and says what the finding means and what a change must preserve.
It does not teach migrations.
Run the whole check, or one area.
Paths in this file are relative to the skill's directory.

## Areas

| Area | Reference | Scanner area |
| --- | --- | --- |
| TLS: what keeps or loses the hybrid `X25519MLKEM768` group | `references/tls.md` | `tls` |
| Key agreement and encryption: ECDH, HPKE, ECIES, custom protocols | `references/key-agreement.md` | `kex` |
| Signatures: ECDSA, Ed25519, SecKey, JWT; composite ML-DSA | `references/signatures.md` | `sig` |
| Symmetric keys and hashes: AES-128, PBKDF2, short secrets | `references/symmetric-and-hashes.md` | `sym` |
| What the developer cannot change: code signing, App Attest, passkeys, APNs, updaters, certificates | `references/platform.md` | `platform` |

`references/sources.md` gives the source and status of each fact.

## Workflow

1. **Learn the project:** its targets, deployment targets, dependencies, and whether code runs on Linux or a server.
2. **Scan.** Run `scripts/scan.sh PATH`, or `scripts/scan.sh --area AREA PATH`.
   Each hit is a lead: a pattern ID, a usual class, `file:line`, and the name that matched.
   The scanner prints no source text, because source lines can hold credentials.
   If it exits with status 1 and prints "INCOMPLETE", it could not read some paths;
   name them in the report as not checked.
3. **Read each hit.** Open the source at the location and the reference file for the pattern's area.
   Learn what the key or connection protects, for how long, and who controls the other side.
   Discard hits that are not cryptography.
4. **Check what the scanner cannot see:** key sizes that come from data, stored data sealed to elliptic-curve or RSA keys,
   custom protocols, hosts that the code builds at run time, and the items in `references/platform.md` that have no pattern, each for the targets that it applies to.
5. **Check endpoints** only as "TLS-09" in `references/tls.md` describes.
   Confirm the complete host and port in the source first.
   State a result as what one client negotiated with one endpoint, never as what the app negotiates.
6. **Classify and rank** each finding, then report.
7. **Change code only when the developer asks,** and only where the reference file calls the change an algorithm swap.
   For every other finding the fix is "open: needs expert review":
   list the properties that the change must preserve and name the standard that the reference file points to.
   Do not design a protocol, a key migration, or a data migration yourself.

## Classes

- **actionable**: the app's code, settings, or dependency versions choose the cryptography.
- **platform**: Apple, a server operator, or a third-party dependency chooses it. Say what to track and whom to ask.
- **not quantum-relevant**: fine against a quantum computer (for example, AES-256 and SHA-256).
  Report classically weak algorithms here too, with a note.

The class says who can fix a finding. It does not say how much the finding matters.

## Risk order

Rank every finding by what an attacker gains, whatever its class.

1. **Harvest now, decrypt later.** Data that an attacker can record today and decrypt later:
   TLS with a classical key exchange, key agreement and public-key encryption of data in transit,
   and stored or backed-up data sealed to an elliptic-curve or RSA key.
   First record what protects the recorded data: the negotiated mode or group,
   any independent secret such as a pre-shared key, and what you could not find out.
   Credit a pre-shared key only with evidence that it stayed secret from anyone who could record it.
   A missing `X25519MLKEM768` alone does not show that the data can be decrypted later.
2. **Long-lived signature and authentication keys.** Rank by how long verifiers or peers trust the public key,
   not by how long one signature, token, or message matters.
3. **Symmetric keys.** 128-bit keys for data that must stay secret for years.
4. **Not quantum-relevant** findings, for completeness.

Within a level, put the largest impact first: sensitive user data, long secrecy lifetimes,
and forgeries that install code or act on a device.

## Properties to preserve

A change that makes cryptography quantum-safe can remove a protection that the old code had.
For each finding, record which of these the old code has; the reference files give the details:
authentication of the peer or sender; a pre-shared key's confidentiality and authorization scope; forward secrecy;
custody and access control of private keys; recoverability of stored data; sender privacy;
and the operator's restrictions, such as minimum versions, group lists, and pins.

## Report

Give one table, ordered by risk, then the details for each finding.

| # | ID | Location | Class | Risk | Finding | Fix |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | TLS-01 | `Sources/APIClient.swift:7` | actionable | undetermined: harvest now, decrypt later if the key exchange is classical and no pre-shared key that stayed secret protects the traffic | TLS capped at 1.2, so no hybrid group | Remove the cap after the developer confirms why it exists (`references/tls.md`) |

- Give one row for each code site, with every pattern ID that matched it, or `manual` for an item that you found by hand.
- Do not copy secrets from the source into the report.
- If the code does not show a fact that the class or risk depends on, write "undetermined", say what would decide it,
  and list the question after the table.
- After the table, list each endpoint that you checked, with the client, the TLS version, and the group;
  the endpoints that you did not check; and anything that you could not verify.

## Rules

- Do not invent APIs. Check a declaration in the `.swiftinterface` files and headers
  under `$(xcrun --show-sdk-path)/System/Library/Frameworks/` before you name it.
- Do not present a platform behavior as a fact unless `references/sources.md` marks it verified.
- Do not remove a TLS group list, an ATS dictionary, a pin, or an access control to fix a quantum finding.
- Never accept either half of a composite signature alone, and never use signature bytes as a unique identifier.
- Do not replace a TLS pre-shared key with a certificate-based connection for quantum reasons.
- When a migration needs a new protocol or moves stored data, stop at the report and recommend expert review.
