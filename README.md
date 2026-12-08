# swift-post-quantum

This agent skill checks your Swift app or package for cryptography
that a future quantum computer could break.
It says what each finding means and what a fix must preserve.

The five areas are TLS, key agreement and encryption, signatures,
symmetric keys and hashes,
and cryptography that Apple, servers, or dependencies control.
The report labels findings actionable, platform, or not quantum-relevant
and lists harvest-now-decrypt-later risks first.

This repository is a sample, not a dependency.

## Installation

Install `swift-post-quantum` in your agent's skills directory.
Claude Code uses `~/.claude/skills/swift-post-quantum` globally
or `.claude/skills/swift-post-quantum` per project.

```console
$ mkdir -p ~/.claude/skills
$ cp -R path/to/swift-post-quantum ~/.claude/skills/
```

Ask your agent "Check this app for quantum-vulnerable cryptography"
or "Check only the TLS settings for post-quantum problems".

Run the pattern scanner `scripts/scan.sh` without an agent (Bash 3.2 or later).

```console
$ ~/.claude/skills/swift-post-quantum/scripts/scan.sh path/to/project
```

## Contents

- `SKILL.md` describes the workflow, classes, risk order, and report format.
- `references/` groups search patterns and criteria for each finding into one file per area.
  `sources.md` lists sources.
- `scripts/verify/psk-tls-version.swift` shows which TLS version Network.framework negotiates
  with a pre-shared key.
- Copy `Sources/CompositeSignatures/CompositeMLDSA65P256.swift` into your project
  for RFC 10073 composite ML-DSA-65 and ECDSA P-256 signatures with CryptoKit.

## Checks

`Package.swift` declares no products and exists only to test the composite signatures.

- `Tests/CompositeSignaturesTests/` checks signatures against RFC 10073 test vectors.
  The Secure Enclave test requires a Mac with a Secure Enclave.
- `Fixtures/LegacyApp/` is a small project with at least one known problem in each area.
  `scripts/test-fixture.sh` compares the scan with expected findings.

`swift test` needs macOS 26 or later
and Xcode with the macOS 26 SDK or later.
`scripts/test-fixture.sh` needs only Bash and standard tools.
To read `Package.resolved` files, `scripts/scan.sh` uses `osascript` on macOS and `python3` on other systems.
Without one of them, the scan lists each lockfile as not read.
`scripts/check-frontmatter.py` parses the front matter of `SKILL.md` with a YAML parser and needs `uv`.

```console
$ swift test
$ scripts/test-fixture.sh
$ uv run scripts/check-frontmatter.py
```

## Known limits

These were not tested:

- TLS negotiation with live endpoints, beyond spot checks of public hosts.
- Secure Enclave signing with a prompt, after a declined prompt, and on a locked device.
- The composite signature file on Linux, or with swift-crypto.
- Any operating system before macOS 27.
  The checks ran on macOS 27.0.1 with the macOS 27 SDK.

`references/sources.md` lists what else is unverified.

## License

MIT.
See `LICENSE`.
