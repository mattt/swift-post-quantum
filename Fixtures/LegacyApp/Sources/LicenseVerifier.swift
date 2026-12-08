import CryptoKit
import Foundation

// Known problem (signatures): license files are signed with a long-lived
// Ed25519 key that the app verifies for years.
struct LicenseVerifier {
    let publicKey: Curve25519.Signing.PublicKey

    func isValid(license: Data, signature: Data) -> Bool {
        publicKey.isValidSignature(signature, for: license)
    }
}
