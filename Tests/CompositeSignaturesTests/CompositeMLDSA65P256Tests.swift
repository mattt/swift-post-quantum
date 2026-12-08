import CryptoKit
import Foundation
import Security
import Testing

#if canImport(LocalAuthentication)
    import LocalAuthentication
#endif

@testable import CompositeSignatures

/// The test case id-MLDSA65-ECDSA-P256-SHA512 from RFC 10073, Appendix E.
struct RFCVector {
    let message: Data
    let context: Data
    let publicKey: Data
    let privateKey: Data
    let signature: Data
    let signatureWithContext: Data
    let privateKeyPKCS8: Data

    static let shared: RFCVector = {
        let url = Bundle.module.url(
            forResource: "rfc10073-mldsa65-ecdsa-p256-sha512",
            withExtension: "json",
            subdirectory: "Resources")!
        let root = try! JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let test = root["test"] as! [String: String]
        precondition(test["tcId"] == "id-MLDSA65-ECDSA-P256-SHA512")
        func decode(_ value: String?) -> Data { Data(base64Encoded: value!)! }
        return RFCVector(
            message: decode(root["m"] as? String),
            context: decode(root["ctx"] as? String),
            publicKey: decode(test["pk"]),
            privateKey: decode(test["sk"]),
            signature: decode(test["s"]),
            signatureWithContext: decode(test["sWithContext"]),
            privateKeyPKCS8: decode(test["sk_pkcs8"]))
    }()
}

extension Data {
    init(hex: String) {
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        self.init(bytes)
    }
}

typealias Composite = CompositeMLDSA65P256

@Suite("RFC 10073 id-MLDSA65-ECDSA-P256-SHA512")
struct CompositeMLDSA65P256Tests {
    let vector = RFCVector.shared

    // MARK: Appendix D

    @Test("Message representative without context matches Appendix D")
    func representativeWithoutContext() throws {
        let message = Data(hex: "00010203040506070809")
        let expected = Data(
            hex: "436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
                + "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
                + "00"
                + "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f"
                + "202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533")
        #expect(try Composite.messageRepresentative(for: message, context: Data()) == expected)
    }

    @Test("Message representative with an 8-byte context matches Appendix D")
    func representativeWithContext() throws {
        let message = Data(hex: "00010203040506070809")
        let context = Data(hex: "0813061205162623")
        let expected = Data(
            hex: "436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
                + "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
                + "08" + "0813061205162623"
                + "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f"
                + "202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533")
        #expect(try Composite.messageRepresentative(for: message, context: context) == expected)
    }

    // MARK: Appendix E

    @Test("Appendix E sizes match Section 4")
    func vectorSizes() {
        #expect(vector.publicKey.count == 1952 + 65)
        #expect(vector.signature.count > 3309)
        #expect(vector.signatureWithContext.count > 3309)
        #expect(!vector.context.isEmpty)
    }

    @Test("Appendix E signature with empty context verifies")
    func verifiesVectorSignature() throws {
        let publicKey = try Composite.PublicKey(rawRepresentation: vector.publicKey)
        #expect(publicKey.isValidSignature(vector.signature, for: vector.message))
        #expect(publicKey.isValidSignature(vector.signature, for: vector.message, context: Data()))
    }

    @Test("Appendix E signature with nonempty context verifies")
    func verifiesVectorSignatureWithContext() throws {
        let publicKey = try Composite.PublicKey(rawRepresentation: vector.publicKey)
        #expect(publicKey.isValidSignature(vector.signatureWithContext, for: vector.message, context: vector.context))
    }

    @Test("A signature does not verify under a different context or message")
    func contextAndMessageAreBound() throws {
        let publicKey = try Composite.PublicKey(rawRepresentation: vector.publicKey)
        #expect(!publicKey.isValidSignature(vector.signature, for: vector.message, context: vector.context))
        #expect(!publicKey.isValidSignature(vector.signatureWithContext, for: vector.message))
        var otherMessage = vector.message
        otherMessage[otherMessage.startIndex] ^= 0x01
        #expect(!publicKey.isValidSignature(vector.signature, for: otherMessage))
    }

    @Test("Appendix E private key loads, matches pk, and round-trips")
    func loadsVectorPrivateKey() throws {
        let privateKey = try Composite.PrivateKey(rawRepresentation: vector.privateKey)
        #expect(privateKey.publicKey.rawRepresentation == vector.publicKey)
        #expect(privateKey.rawRepresentation == vector.privateKey)
    }

    @Test("New signatures from the Appendix E private key verify with pk", arguments: [false, true])
    func signsWithVectorPrivateKey(useContext: Bool) throws {
        let privateKey = try Composite.PrivateKey(rawRepresentation: vector.privateKey)
        let publicKey = try Composite.PublicKey(rawRepresentation: vector.publicKey)
        let context = useContext ? vector.context : Data()
        let signature = try privateKey.signature(for: vector.message, context: context)
        #expect(publicKey.isValidSignature(signature, for: vector.message, context: context))
    }

    // MARK: Both halves are required (Section 3.3)

    @Test("Altering the ML-DSA half fails")
    func alteredMLDSAHalfFails() throws {
        let publicKey = try Composite.PublicKey(rawRepresentation: vector.publicKey)
        for offset in [0, 1000, 3308] {
            var signature = vector.signature
            signature[signature.startIndex + offset] ^= 0x01
            #expect(!publicKey.isValidSignature(signature, for: vector.message))
        }
    }

    @Test("Altering the ECDSA half fails")
    func alteredECDSAHalfFails() throws {
        let publicKey = try Composite.PublicKey(rawRepresentation: vector.publicKey)
        // Flip a bit in the last byte of s, which leaves the DER structure intact.
        var signature = vector.signature
        signature[signature.endIndex - 1] ^= 0x01
        #expect(!publicKey.isValidSignature(signature, for: vector.message))
    }

    @Test("Replacing the ECDSA half with a valid one from another signature fails")
    func swappedECDSAHalfFails() throws {
        let publicKey = try Composite.PublicKey(rawRepresentation: vector.publicKey)
        let mldsaHalf = vector.signature.prefix(3309)
        let otherECDSAHalf = vector.signatureWithContext.dropFirst(3309)
        #expect(!publicKey.isValidSignature(mldsaHalf + otherECDSAHalf, for: vector.message))
    }

    @Test("Removing either half fails")
    func removedHalfFails() throws {
        let publicKey = try Composite.PublicKey(rawRepresentation: vector.publicKey)
        let mldsaHalf = vector.signature.prefix(3309)
        let ecdsaHalf = vector.signature.dropFirst(3309)
        #expect(!publicKey.isValidSignature(mldsaHalf, for: vector.message))
        #expect(!publicKey.isValidSignature(ecdsaHalf, for: vector.message))
        #expect(!publicKey.isValidSignature(Data(), for: vector.message))
    }

    @Test("With CryptoKit alone, each half is a valid component signature over M', not over the message")
    func componentKeysVerifyHalvesSeparately() throws {
        // The composite type does not expose its component keys, so this test
        // builds them from the serialized public key with CryptoKit.
        let mldsaKey = try MLDSA65.PublicKey(rawRepresentation: vector.publicKey.prefix(1952))
        let ecdsaKey = try P256.Signing.PublicKey(x963Representation: vector.publicKey.dropFirst(1952))
        let mldsaHalf = vector.signature.prefix(3309)
        let ecdsaHalf = try P256.Signing.ECDSASignature(derRepresentation: vector.signature.dropFirst(3309))
        let representative = try Composite.messageRepresentative(for: vector.message, context: Data())

        // The halves are valid component signatures over M'...
        #expect(mldsaKey.isValidSignature(mldsaHalf, for: representative, context: Composite.label))
        #expect(ecdsaKey.isValidSignature(ecdsaHalf, for: representative))
        // ...but not over the plain message, and ML-DSA not without the label.
        #expect(!mldsaKey.isValidSignature(mldsaHalf, for: vector.message))
        #expect(!mldsaKey.isValidSignature(mldsaHalf, for: representative))
        #expect(!ecdsaKey.isValidSignature(ecdsaHalf, for: vector.message))
    }

    // MARK: Malformed input

    @Test("Trailing bytes after the DER signature fail")
    func trailingBytesFail() throws {
        let publicKey = try Composite.PublicKey(rawRepresentation: vector.publicKey)
        #expect(!publicKey.isValidSignature(vector.signature + Data([0x00]), for: vector.message))
    }

    @Test("Malformed DER fails")
    func malformedDERFails() throws {
        let publicKey = try Composite.PublicKey(rawRepresentation: vector.publicKey)
        let mldsaHalf = vector.signature.prefix(3309)
        var ecdsaHalf = Data(vector.signature.dropFirst(3309))

        // Wrong outer tag.
        var wrongTag = ecdsaHalf
        wrongTag[wrongTag.startIndex] = 0x31
        #expect(!publicKey.isValidSignature(mldsaHalf + wrongTag, for: vector.message))

        // Wrong outer length.
        var wrongLength = ecdsaHalf
        wrongLength[wrongLength.startIndex + 1] &+= 1
        #expect(!publicKey.isValidSignature(mldsaHalf + wrongLength, for: vector.message))

        // Truncated.
        ecdsaHalf.removeLast()
        #expect(!publicKey.isValidSignature(mldsaHalf + ecdsaHalf, for: vector.message))

        // Random bytes of a plausible length.
        #expect(!publicKey.isValidSignature(mldsaHalf + Data(repeating: 0x30, count: 70), for: vector.message))
    }

    @Test("Public keys of the wrong length or format are rejected")
    func rejectsMalformedPublicKeys() throws {
        let key = vector.publicKey
        #expect(throws: Composite.Error.invalidPublicKey) {
            try Composite.PublicKey(rawRepresentation: key + Data([0x00]))
        }
        #expect(throws: Composite.Error.invalidPublicKey) {
            try Composite.PublicKey(rawRepresentation: key.dropLast())
        }
        #expect(throws: Composite.Error.invalidPublicKey) {
            try Composite.PublicKey(rawRepresentation: key.prefix(1952))
        }
        // A compressed point (33 bytes) is not allowed.
        let ecdsa = try P256.Signing.PublicKey(x963Representation: key.dropFirst(1952))
        #expect(throws: Composite.Error.invalidPublicKey) {
            try Composite.PublicKey(rawRepresentation: key.prefix(1952) + ecdsa.compressedRepresentation)
        }
        // The uncompressed point must start with 0x04.
        var wrongPrefix = key
        wrongPrefix[wrongPrefix.startIndex + 1952] = 0x05
        #expect(throws: Composite.Error.invalidPublicKey) {
            try Composite.PublicKey(rawRepresentation: wrongPrefix)
        }
    }

    // MARK: Private key encoding (Section 4)

    /// The parts of the Appendix E private key: seed, ECPrivateKey header,
    /// scalar, and the namedCurve parameter.
    var privateKeyParts: (seed: Data, header: Data, scalar: Data, parameters: Data) {
        let key = vector.privateKey
        return (
            Data(key.prefix(32)), Data(key.dropFirst(32).prefix(7)), Data(key.dropFirst(39).prefix(32)),
            Data(key.suffix(12))
        )
    }

    @Test("The Appendix E private key has the one encoding that Section 4 allows")
    func vectorPrivateKeyEncoding() {
        let parts = privateKeyParts
        #expect(vector.privateKey.count == 83)
        #expect(parts.header == Data(hex: "30310201010420"))
        #expect(parts.parameters == Data(hex: "a00a06082a8648ce3d030107"))
    }

    @Test("A PKCS #8 or SEC1-with-public-key component is rejected")
    func rejectsOtherPrivateKeyWrappers() throws {
        let parts = privateKeyParts
        let ecdsa = try P256.Signing.PrivateKey(rawRepresentation: parts.scalar)

        // CryptoKit's DER export is PKCS #8 with the public key (138 bytes).
        // CryptoKit imports it, so a reader that calls
        // `P256.Signing.PrivateKey(derRepresentation:)` would accept it.
        let pkcs8 = ecdsa.derRepresentation
        #expect((try? P256.Signing.PrivateKey(derRepresentation: pkcs8)) != nil)
        #expect(throws: Composite.Error.invalidPrivateKey) {
            try Composite.PrivateKey(rawRepresentation: parts.seed + pkcs8)
        }

        // RFC 5915 ECPrivateKey with the optional publicKey field.
        var withPublicKey = Data(hex: "30770201010420") + parts.scalar + parts.parameters
        withPublicKey += Data(hex: "a144034200") + ecdsa.publicKey.x963Representation
        #expect((try? P256.Signing.PrivateKey(derRepresentation: withPublicKey)) != nil)
        #expect(throws: Composite.Error.invalidPrivateKey) {
            try Composite.PrivateKey(rawRepresentation: parts.seed + withPublicKey)
        }

        // The Appendix E PKCS #8 form of the whole composite key is not the raw form.
        #expect(throws: Composite.Error.invalidPrivateKey) {
            try Composite.PrivateKey(rawRepresentation: vector.privateKeyPKCS8)
        }
    }

    @Test("Private keys with a wrong length or a changed field are rejected")
    func rejectsMalformedPrivateKeys() throws {
        let parts = privateKeyParts
        let key = vector.privateKey
        var candidates: [(String, Data)] = [
            ("trailing byte", key + Data([0x00])),
            ("truncated", key.dropLast()),
            ("seed only", parts.seed),
            ("empty", Data()),
            ("no curve parameter", parts.seed + Data(hex: "30250201010420") + parts.scalar),
            ("version 0", parts.seed + Data(hex: "30310201000420") + parts.scalar + parts.parameters),
            (
                "long-form length",
                parts.seed + Data(hex: "3081310201010420") + parts.scalar + parts.parameters
            ),
            ("zero scalar", parts.seed + parts.header + Data(count: 32) + parts.parameters),
            ("31-byte seed", parts.seed.dropLast() + parts.header + parts.scalar + parts.parameters + Data([0x00])),
        ]
        // Another curve's OID of the same length (1.2.840.10045.3.1.6 in place of 3.1.7).
        var otherCurve = key
        otherCurve[otherCurve.endIndex - 1] = 0x06
        candidates.append(("another curve", otherCurve))

        for (name, candidate) in candidates {
            #expect(throws: Composite.Error.invalidPrivateKey, "\(name)") {
                try Composite.PrivateKey(rawRepresentation: candidate)
            }
        }
    }

    // MARK: Sizes of generated values (Section 4)

    @Test("Generated keys and signatures have the sizes in Section 4")
    func generatedSizes() throws {
        let privateKey = try Composite.PrivateKey()
        #expect(privateKey.rawRepresentation.count == 83)
        #expect(privateKey.publicKey.rawRepresentation.count == 1952 + 65)
        #expect(privateKey.publicKey.rawRepresentation[1952] == 0x04)
        for _ in 0..<8 {
            let signature = try privateKey.signature(for: vector.message)
            #expect((3309 + 8...3309 + 72).contains(signature.count))
        }
    }

    // MARK: Context length

    @Test("Contexts of 0 to 255 bytes work; 256 bytes fails")
    func contextLength() throws {
        let privateKey = try Composite.PrivateKey()
        let publicKey = privateKey.publicKey
        for count in [0, 1, 255] {
            let context = Data(repeating: 0xA5, count: count)
            let signature = try privateKey.signature(for: vector.message, context: context)
            #expect(publicKey.isValidSignature(signature, for: vector.message, context: context))
        }
        let tooLong = Data(repeating: 0xA5, count: 256)
        #expect(throws: Composite.Error.contextTooLong) {
            try privateKey.signature(for: vector.message, context: tooLong)
        }
        let signature = try privateKey.signature(for: vector.message)
        #expect(!publicKey.isValidSignature(signature, for: vector.message, context: tooLong))
    }

    // MARK: Fresh software keys

    @Test("A generated key signs, verifies, and round-trips")
    func generatedKey() throws {
        let privateKey = try Composite.PrivateKey()
        let restored = try Composite.PrivateKey(rawRepresentation: privateKey.rawRepresentation)
        #expect(restored.publicKey.rawRepresentation == privateKey.publicKey.rawRepresentation)
        let publicKey = try Composite.PublicKey(rawRepresentation: privateKey.publicKey.rawRepresentation)
        let signature = try restored.signature(for: Data("update manifest".utf8), context: Data("v2".utf8))
        #expect(publicKey.isValidSignature(signature, for: Data("update manifest".utf8), context: Data("v2".utf8)))
        #expect(!publicKey.isValidSignature(signature, for: Data("update manifest".utf8)))
        // The RFC vector key must not verify this key's signature.
        let rfcKey = try Composite.PublicKey(rawRepresentation: vector.publicKey)
        #expect(!rfcKey.isValidSignature(signature, for: Data("update manifest".utf8), context: Data("v2".utf8)))
    }

    // MARK: Secure Enclave

    static func accessControl(_ flags: SecAccessControlCreateFlags) -> SecAccessControl {
        SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, nil)!
    }

    @Test("Secure Enclave key signs and verifies", .enabled(if: SecureEnclave.isAvailable))
    func secureEnclaveKey() throws {
        let privateKey = try Composite.SecureEnclavePrivateKey(accessControl: Self.accessControl([.privateKeyUsage]))
        let message = Data("signed device command".utf8)
        let context = Data("device-commands/v1".utf8)
        let signature = try privateKey.signature(for: message, context: context)
        #expect((3309 + 8...3309 + 72).contains(signature.count))

        let publicKey = try Composite.PublicKey(rawRepresentation: privateKey.publicKey.rawRepresentation)
        #expect(publicKey.isValidSignature(signature, for: message, context: context))
        #expect(!publicKey.isValidSignature(signature, for: message))

        var altered = signature
        altered[altered.startIndex] ^= 0x01
        #expect(!publicKey.isValidSignature(altered, for: message, context: context))

        let restored = try Composite.SecureEnclavePrivateKey(
            mldsaDataRepresentation: privateKey.mldsaDataRepresentation,
            ecdsaDataRepresentation: privateKey.ecdsaDataRepresentation)
        #expect(restored.publicKey.rawRepresentation == privateKey.publicKey.rawRepresentation)
        let second = try restored.signature(for: message, context: context)
        #expect(publicKey.isValidSignature(second, for: message, context: context))
    }

    #if canImport(LocalAuthentication)
        /// A context that fails instead of showing an authentication prompt,
        /// which stands for a user who does not authorize the operation.
        static func nonInteractiveContext() -> LAContext {
            let context = LAContext()
            context.interactionNotAllowed = true
            return context
        }

        @Test(
            "A user-presence policy applies to both halves of a Secure Enclave key",
            .enabled(if: SecureEnclave.isAvailable))
        func secureEnclavePolicyAppliesToBothHalves() throws {
            let policy = Self.accessControl([.privateKeyUsage, .userPresence])
            let privateKey = try Composite.SecureEnclavePrivateKey(
                accessControl: policy, authenticationContext: Self.nonInteractiveContext())
            let message = Data("signed device command".utf8)

            // Without user presence, the composite key gives no signature.
            #expect(throws: (any Error).self) { try privateKey.signature(for: message) }

            // The same holds after the key is restored from its blobs.
            let restored = try Composite.SecureEnclavePrivateKey(
                mldsaDataRepresentation: privateKey.mldsaDataRepresentation,
                ecdsaDataRepresentation: privateKey.ecdsaDataRepresentation,
                authenticationContext: Self.nonInteractiveContext())
            #expect(throws: (any Error).self) { try restored.signature(for: message) }

            // Each half refuses on its own, so neither was created with a weaker policy.
            let mldsa = try SecureEnclave.MLDSA65.PrivateKey(
                dataRepresentation: privateKey.mldsaDataRepresentation,
                authenticationContext: Self.nonInteractiveContext())
            #expect(throws: (any Error).self) { try mldsa.signature(for: message) }
            let ecdsa = try SecureEnclave.P256.Signing.PrivateKey(
                dataRepresentation: privateKey.ecdsaDataRepresentation,
                authenticationContext: Self.nonInteractiveContext())
            #expect(throws: (any Error).self) { try ecdsa.signature(for: message) }
        }
    #endif
}
