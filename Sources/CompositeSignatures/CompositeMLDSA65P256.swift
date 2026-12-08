// CompositeMLDSA65P256.swift
//
// Composite ML-DSA signatures for the suite id-MLDSA65-ECDSA-P256-SHA512
// (OID 1.3.6.1.5.5.7.6.45), as RFC 10073 defines it, built on CryptoKit.
//
// Copy this file into your project. It has no dependencies other than
// CryptoKit, Foundation, and (for the Secure Enclave key) Security and
// LocalAuthentication. It is a sample under the MIT License, not a package.
//
// What this file guarantees, and what it does not:
//
// - `isValidSignature` returns true only if the ML-DSA-65 half and the
//   ECDSA P-256 half both verify (RFC 10073, Section 3.3).
// - A forger of a signature on a message that the key holder never signed
//   must break both component algorithms or find a SHA-512 collision
//   (RFC 10073, Section 9.2.1). The claim covers new messages only.
//   Against a quantum computer, which breaks ECDSA, it rests on ML-DSA.
// - A signature is not a unique value. Anyone can change the ECDSA half of
//   a valid signature into another valid signature for the same message
//   (RFC 10073, Section 9.2.2). Do not use signature bytes as a replay
//   identifier, a deduplication key, or a transaction ID.
// - The types in this file do not expose a component key, but they cannot
//   stop other code from using one. The software key's `rawRepresentation`
//   holds both private components, and each Secure Enclave blob restores
//   its half with CryptoKit alone. The caller must keep the two components
//   together, must never sign or verify with one half, and must never put a
//   component in another key (RFC 10073, Sections 3.1 and 9.3).
//
// Wire formats (RFC 10073, Section 4):
//   public key = ML-DSA-65 public key (1952 bytes)
//                || uncompressed P-256 point (65 bytes, starts with 0x04)
//   signature  = ML-DSA-65 signature (3309 bytes)
//                || DER Ecdsa-Sig-Value (8 to 72 bytes)
//   private key (software key only, Section 4.2)
//              = ML-DSA-65 seed (32 bytes) || ECPrivateKey DER (RFC 5915)
//                with the namedCurve parameter and without the publicKey
//                field (51 bytes); 83 bytes in total

import CryptoKit
import Foundation
import Security

// tvOS has no LocalAuthentication framework.
#if canImport(LocalAuthentication)
    import LocalAuthentication
#endif

/// The composite signature algorithm id-MLDSA65-ECDSA-P256-SHA512 from RFC 10073.
@available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
enum CompositeMLDSA65P256 {
    /// The ASCII string "CompositeAlgorithmSignatures2025" (RFC 10073, Section 2.2).
    static let prefix = Data("CompositeAlgorithmSignatures2025".utf8)

    /// The signature label for this suite (RFC 10073, Section 6).
    /// The label is also the context for the ML-DSA half (Section 3.2).
    static let label = Data("COMPSIG-MLDSA65-ECDSA-P256-SHA512".utf8)

    /// The maximum length of the application context, in bytes (Section 2.2).
    static let maximumContextByteCount = 255

    static let mldsaPublicKeyByteCount = 1952
    static let mldsaSignatureByteCount = 3309
    static let ecdsaPublicKeyByteCount = 65
    static let publicKeyByteCount = mldsaPublicKeyByteCount + ecdsaPublicKeyByteCount
    static let ecdsaSignatureByteCounts = 8...72
    static let mldsaSeedByteCount = 32
    static let privateKeyByteCount = mldsaSeedByteCount + ecPrivateKeyHeader.count + 32 + ecPrivateKeyTrailer.count

    /// The fixed bytes of the only ECPrivateKey encoding that Section 4 allows
    /// for P-256 (RFC 5915):
    ///
    ///     SEQUENCE (49 bytes) {
    ///       INTEGER 1,                              -- version
    ///       OCTET STRING (32 bytes),                -- privateKey
    ///       [0] { OBJECT IDENTIFIER prime256v1 } }  -- parameters
    ///
    /// The header comes before the 32-byte scalar and the trailer after it.
    /// The publicKey field is absent.
    fileprivate static let ecPrivateKeyHeader = Data([0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20])
    fileprivate static let ecPrivateKeyTrailer = Data(
        [0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])

    enum Error: Swift.Error, Equatable {
        /// The application context is longer than 255 bytes.
        case contextTooLong
        /// The public key does not have the composite format.
        case invalidPublicKey
        /// The private key does not have the composite format.
        case invalidPrivateKey
    }

    /// Returns the message representative M' (RFC 10073, Sections 2.2 and 3.2):
    ///
    ///     M' = Prefix || Label || len(ctx) || ctx || SHA512(M)
    static func messageRepresentative<M: DataProtocol, C: DataProtocol>(
        for message: M,
        context: C
    ) throws -> Data {
        guard context.count <= maximumContextByteCount else {
            throw Error.contextTooLong
        }
        var representative = Data()
        representative.reserveCapacity(prefix.count + label.count + 1 + context.count + SHA512.byteCount)
        representative.append(prefix)
        representative.append(label)
        representative.append(UInt8(context.count))
        representative.append(contentsOf: context)
        representative.append(contentsOf: SHA512.hash(data: message))
        return representative
    }

    /// Signs a message representative with both halves and concatenates the results.
    fileprivate static func combine(mldsaSignature: Data, ecdsaSignature: P256.Signing.ECDSASignature) -> Data {
        precondition(mldsaSignature.count == mldsaSignatureByteCount)
        return mldsaSignature + ecdsaSignature.derRepresentation
    }

    // MARK: - Public key

    /// A composite verification key.
    struct PublicKey: Sendable {
        private let mldsa: MLDSA65.PublicKey
        private let ecdsa: P256.Signing.PublicKey

        fileprivate init(mldsa: MLDSA65.PublicKey, ecdsa: P256.Signing.PublicKey) {
            self.mldsa = mldsa
            self.ecdsa = ecdsa
        }

        /// Creates a key from its serialized form (RFC 10073, Section 4.1).
        ///
        /// The input must be exactly 2017 bytes: the ML-DSA-65 public key
        /// followed by an uncompressed P-256 point.
        init<D: DataProtocol>(rawRepresentation: D) throws {
            let bytes = Data(rawRepresentation)
            guard bytes.count == CompositeMLDSA65P256.publicKeyByteCount else {
                throw Error.invalidPublicKey
            }
            let split = bytes.startIndex + CompositeMLDSA65P256.mldsaPublicKeyByteCount
            let ecdsaBytes = bytes[split...]
            guard ecdsaBytes.first == 0x04 else {
                throw Error.invalidPublicKey
            }
            do {
                self.mldsa = try MLDSA65.PublicKey(rawRepresentation: bytes[..<split])
                self.ecdsa = try P256.Signing.PublicKey(x963Representation: ecdsaBytes)
            } catch {
                throw Error.invalidPublicKey
            }
        }

        /// The serialized key: ML-DSA-65 public key || uncompressed P-256 point.
        var rawRepresentation: Data {
            mldsa.rawRepresentation + ecdsa.x963Representation
        }

        /// Returns `true` only if both component signatures verify (Section 3.3).
        ///
        /// Returns `false` for a context longer than 255 bytes, a signature of the
        /// wrong length, an ECDSA half that is not canonical DER, or trailing bytes.
        func isValidSignature<S: DataProtocol, M: DataProtocol>(
            _ signature: S,
            for message: M,
            context: some DataProtocol = Data()
        ) -> Bool {
            // Check the length first, before copying the signature or hashing the message.
            let mldsaCount = CompositeMLDSA65P256.mldsaSignatureByteCount
            guard CompositeMLDSA65P256.ecdsaSignatureByteCounts.contains(signature.count - mldsaCount) else {
                return false
            }
            guard let representative = try? CompositeMLDSA65P256.messageRepresentative(for: message, context: context)
            else {
                return false
            }
            let bytes = Data(signature)
            let split = bytes.startIndex + mldsaCount
            let mldsaSignature = bytes[..<split]
            let ecdsaBytes = Data(bytes[split...])

            // Accept only canonical DER with no trailing bytes: parse, re-encode,
            // and require the same bytes.
            guard let ecdsaSignature = try? P256.Signing.ECDSASignature(derRepresentation: ecdsaBytes),
                ecdsaSignature.derRepresentation == ecdsaBytes
            else {
                return false
            }

            guard mldsa.isValidSignature(mldsaSignature, for: representative, context: CompositeMLDSA65P256.label)
            else {
                return false
            }
            // CryptoKit hashes the representative with SHA-256 for P-256
            // (ecdsa-with-SHA256, RFC 10073 Section 6).
            return ecdsa.isValidSignature(ecdsaSignature, for: representative)
        }
    }

    // MARK: - Software private key

    /// A composite signing key held in memory.
    ///
    /// Generate both halves together and never reuse either half in another key
    /// or alone (RFC 10073, Sections 3.1 and 9.3).
    struct PrivateKey: Sendable {
        private let mldsa: MLDSA65.PrivateKey
        private let ecdsa: P256.Signing.PrivateKey

        /// Generates a new key with fresh component keys.
        init() throws {
            self.mldsa = try MLDSA65.PrivateKey()
            self.ecdsa = P256.Signing.PrivateKey()
        }

        /// Creates a key from its serialized form (RFC 10073, Section 4):
        /// the 32-byte ML-DSA-65 seed followed by a DER ECPrivateKey.
        ///
        /// The input must be exactly 83 bytes, and the ECPrivateKey must be the
        /// one encoding that Section 4 requires: version 1, a 32-byte private
        /// key, the namedCurve parameter for P-256, and no publicKey field.
        /// A PKCS #8 wrapper, a publicKey field, a missing or different curve
        /// parameter, a non-minimal length, and trailing bytes are all rejected.
        init<D: DataProtocol>(rawRepresentation: D) throws {
            let bytes = Data(rawRepresentation)
            let header = CompositeMLDSA65P256.ecPrivateKeyHeader
            let trailer = CompositeMLDSA65P256.ecPrivateKeyTrailer
            guard bytes.count == CompositeMLDSA65P256.privateKeyByteCount else {
                throw Error.invalidPrivateKey
            }
            let seed = bytes.prefix(CompositeMLDSA65P256.mldsaSeedByteCount)
            let der = bytes.dropFirst(CompositeMLDSA65P256.mldsaSeedByteCount)
            guard der.prefix(header.count) == header, der.suffix(trailer.count) == trailer else {
                throw Error.invalidPrivateKey
            }
            let scalar = der.dropFirst(header.count).dropLast(trailer.count)
            do {
                self.mldsa = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil)
                self.ecdsa = try P256.Signing.PrivateKey(rawRepresentation: scalar)
            } catch {
                throw Error.invalidPrivateKey
            }
        }

        /// The serialized key: ML-DSA-65 seed || ECPrivateKey DER without the
        /// publicKey field, with the namedCurve parameter (RFC 10073, Section 4).
        /// It is always 83 bytes.
        ///
        /// Store this value as a secret, for example in the keychain.
        var rawRepresentation: Data {
            mldsa.seedRepresentation + CompositeMLDSA65P256.ecPrivateKeyHeader + ecdsa.rawRepresentation
                + CompositeMLDSA65P256.ecPrivateKeyTrailer
        }

        var publicKey: PublicKey {
            PublicKey(mldsa: mldsa.publicKey, ecdsa: ecdsa.publicKey)
        }

        /// Signs a message (RFC 10073, Section 3.2).
        ///
        /// - Throws: `Error.contextTooLong` if the context is longer than 255 bytes,
        ///   or an error from CryptoKit if either half fails.
        func signature<M: DataProtocol>(for message: M, context: some DataProtocol = Data()) throws -> Data {
            let representative = try CompositeMLDSA65P256.messageRepresentative(for: message, context: context)
            let mldsaSignature = try mldsa.signature(for: representative, context: CompositeMLDSA65P256.label)
            let ecdsaSignature = try ecdsa.signature(for: representative)
            return CompositeMLDSA65P256.combine(mldsaSignature: mldsaSignature, ecdsaSignature: ecdsaSignature)
        }
    }

    // MARK: - Secure Enclave private key

    /// A composite signing key with both halves in the Secure Enclave.
    ///
    /// The private key material never leaves the Secure Enclave. Each half has
    /// its own opaque `dataRepresentation`; store both, together, for example in
    /// the keychain as generic passwords. The blobs work only on this device.
    ///
    /// The access control that you pass at generation applies to both halves.
    /// There is no default: when this key replaces an existing key, pass the
    /// protection class and the flags of the key that it replaces, so that the
    /// new key cannot sign in a state where the old key could not (for example,
    /// while the device is locked, or without user presence).
    ///
    /// Include `.privateKeyUsage` whenever the flags contain a constraint such
    /// as `.userPresence` or `.biometryCurrentSet`. On macOS 27.0.1, a key
    /// with `.userPresence` alone refused every signing operation.
    ///
    /// The initializers take an optional `LAContext`. Without one, the system
    /// makes a context for each call (`kSecUseAuthenticationContext`,
    /// `SecItem.h`), so the two halves are authorized separately. Passing one
    /// context to both halves is a way to authorize both with one prompt; it
    /// is not required. An `LAContext` that has authenticated can also
    /// authorize later operations without a new prompt. If each composite
    /// signature needs the user's consent, test on a device that two
    /// signatures in a row each ask for it. This file does not enforce that,
    /// and its tests do not cover a prompt.
    struct SecureEnclavePrivateKey: Sendable {
        private let mldsa: SecureEnclave.MLDSA65.PrivateKey
        private let ecdsa: SecureEnclave.P256.Signing.PrivateKey

        #if canImport(LocalAuthentication)
            /// Generates a new key with fresh component keys in the Secure Enclave.
            /// Both halves get the same access control.
            init(accessControl: SecAccessControl, authenticationContext: LAContext? = nil) throws {
                self.mldsa = try SecureEnclave.MLDSA65.PrivateKey(
                    accessControl: accessControl,
                    authenticationContext: authenticationContext)
                self.ecdsa = try SecureEnclave.P256.Signing.PrivateKey(
                    accessControl: accessControl,
                    authenticationContext: authenticationContext)
            }

            /// Restores a key from the two blobs that the Secure Enclave issued.
            /// The access control from generation still applies.
            init(
                mldsaDataRepresentation: Data,
                ecdsaDataRepresentation: Data,
                authenticationContext: LAContext? = nil
            ) throws {
                self.mldsa = try SecureEnclave.MLDSA65.PrivateKey(
                    dataRepresentation: mldsaDataRepresentation,
                    authenticationContext: authenticationContext)
                self.ecdsa = try SecureEnclave.P256.Signing.PrivateKey(
                    dataRepresentation: ecdsaDataRepresentation,
                    authenticationContext: authenticationContext)
            }
        #else
            /// Generates a new key with fresh component keys in the Secure Enclave.
            /// Both halves get the same access control.
            init(accessControl: SecAccessControl) throws {
                self.mldsa = try SecureEnclave.MLDSA65.PrivateKey(accessControl: accessControl)
                self.ecdsa = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl)
            }

            /// Restores a key from the two blobs that the Secure Enclave issued.
            /// The access control from generation still applies.
            init(mldsaDataRepresentation: Data, ecdsaDataRepresentation: Data) throws {
                self.mldsa = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: mldsaDataRepresentation)
                self.ecdsa = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: ecdsaDataRepresentation)
            }
        #endif

        var mldsaDataRepresentation: Data { mldsa.dataRepresentation }
        var ecdsaDataRepresentation: Data { ecdsa.dataRepresentation }

        var publicKey: PublicKey {
            PublicKey(mldsa: mldsa.publicKey, ecdsa: ecdsa.publicKey)
        }

        /// Signs a message (RFC 10073, Section 3.2). The output has the same
        /// format as a software key's signature.
        func signature<M: DataProtocol>(for message: M, context: some DataProtocol = Data()) throws -> Data {
            let representative = try CompositeMLDSA65P256.messageRepresentative(for: message, context: context)
            let mldsaSignature = try mldsa.signature(for: representative, context: CompositeMLDSA65P256.label)
            let ecdsaSignature = try ecdsa.signature(for: representative)
            return CompositeMLDSA65P256.combine(mldsaSignature: mldsaSignature, ecdsaSignature: ecdsaSignature)
        }
    }
}
