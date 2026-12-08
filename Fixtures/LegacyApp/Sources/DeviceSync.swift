import CryptoKit
import Foundation

// Known problem (key agreement): sync payloads are sealed to a peer device
// with HPKE over P-256. An attacker who records them today can open them
// with a future quantum computer.
func sealForPeer(_ payload: Data, peer: P256.KeyAgreement.PublicKey) throws -> (encapsulatedKey: Data, ciphertext: Data) {
    var sender = try HPKE.Sender(
        recipientKey: peer,
        ciphersuite: .P256_SHA256_AES_GCM_256,
        info: Data("device-sync".utf8))
    let ciphertext = try sender.seal(payload)
    return (sender.encapsulatedKey, ciphertext)
}
