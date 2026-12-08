# LegacyApp fixture

This directory is a test fixture for the skill, not a working app.
It has at least one known problem in each area of the check,
and two pieces of code that the scanner must not report.
`scripts/test-fixture.sh` runs `scripts/scan.sh` on it
and compares the ID, class, location, and matched name of each finding with `expected-findings.txt`.
The sources hold placeholder secrets and hosts that the scanner must not print;
the test fails if any of them is in the output.
The test also scans the fixture through a symbolic link and expects the same findings.

| Area | File | Problem | Pattern IDs |
| --- | --- | --- | --- |
| TLS | `Sources/APIClient.swift` | TLS capped at 1.2 | TLS-01 |
| TLS | `Info.plist` | ATS exception lowers the minimum TLS version | TLS-04 |
| TLS | `Package.swift` | Deployment targets below 26 | TLS-05 |
| TLS | `Package.resolved` | swift-nio-ssl 2.36.0 | TLS-08 |
| TLS | `Sources/APIClient.swift`, `Info.plist` | Places that name a server: `https://` and `wss://` literals, some with credentials or a host that the code completes at run time, and an ATS exception domain | TLS-09 |
| Key agreement | `Sources/DeviceSync.swift` | HPKE with P-256 | KEX-01, KEX-02 |
| Signatures | `Sources/LicenseVerifier.swift` | Long-lived Ed25519 license key | SIG-01 |
| Symmetric | `Sources/Vault.swift` | AES-128 backup key | SYM-01 |
| Platform | `Sources/Attestation.swift` | App Attest | PLAT-01 |

The revision and origin hashes in `Package.resolved` are placeholders.
