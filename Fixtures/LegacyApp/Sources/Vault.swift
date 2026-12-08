import CryptoKit
import Foundation

// Known problem (symmetric): backups are encrypted with AES-128.
func makeBackupKey() -> SymmetricKey {
    SymmetricKey(size: .bits128)
}

func encryptBackup(_ data: Data, key: SymmetricKey) throws -> Data {
    try AES.GCM.seal(data, using: key).combined!
}
