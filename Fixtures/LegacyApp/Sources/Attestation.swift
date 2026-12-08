import DeviceCheck

// Known item (platform): App Attest keys and attestations use algorithms
// that Apple chooses. The app cannot change them; track them.
func makeAttestKey() async throws -> String {
    try await DCAppAttestService.shared.generateKey()
}
