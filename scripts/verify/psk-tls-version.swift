// psk-tls-version.swift: show which TLS version Network.framework uses
// when both peers have a pre-shared key.
//
// Run on macOS: swift scripts/verify/psk-tls-version.swift
//
// The script starts a listener and a client on the loopback interface. Both
// add the same PSK and allow TLS 1.2 and 1.3. It prints the negotiated version
// and cipher suite, then tries again with TLS 1.3 required.
//
// Result on macOS 27.0.1 (2026-12-05):
//   PSK, TLS 1.2 to 1.3 allowed: version 0x0303, cipher suite 0x00A8
//   PSK, TLS 1.3 required: not connected; waiting with TLS status -9838
//   (-9858 in another run)
//
// The result applies to this configuration: two Network.framework peers on
// one Mac, over the loopback interface. A line with a version or a TLS status
// is an observation of TLS. "inconclusive" and "timed out" show nothing.

import Foundation
import Network
import Security

let psk = Data(repeating: 0x42, count: 32).withUnsafeBytes { DispatchData(bytes: $0) }
let pskIdentity = Data("client-1".utf8).withUnsafeBytes { DispatchData(bytes: $0) }

func parameters(minimum: tls_protocol_version_t) -> NWParameters {
    let tls = NWProtocolTLS.Options()
    let options = tls.securityProtocolOptions
    sec_protocol_options_add_pre_shared_key(options, psk as __DispatchData, pskIdentity as __DispatchData)
    sec_protocol_options_set_min_tls_protocol_version(options, minimum)
    sec_protocol_options_set_max_tls_protocol_version(options, .TLSv13)
    return NWParameters(tls: tls)
}

func run(minimum: tls_protocol_version_t, label: String) {
    let done = DispatchSemaphore(value: 0)
    let listener: NWListener
    do {
        // Bind the listener to the loopback interface only.
        let listenerParameters = parameters(minimum: minimum)
        listenerParameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: listenerParameters)
    } catch {
        print("\(label): inconclusive, cannot start the listener: \(error)")
        return
    }
    listener.newConnectionHandler = { connection in connection.start(queue: .global()) }
    listener.stateUpdateHandler = { state in
        if case .failed(let error) = state {
            print("\(label): inconclusive, the listener failed: \(error)")
            done.signal()
            return
        }
        guard case .ready = state else { return }
        guard let port = listener.port else {
            print("\(label): inconclusive, the listener is ready but has no port")
            done.signal()
            return
        }
        let connection = NWConnection(host: "127.0.0.1", port: port, using: parameters(minimum: minimum))
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if let metadata = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata {
                    let handshake = metadata.securityProtocolMetadata
                    let version = sec_protocol_metadata_get_negotiated_tls_protocol_version(handshake).rawValue
                    let suite = sec_protocol_metadata_get_negotiated_tls_ciphersuite(handshake).rawValue
                    print("\(label): version 0x\(String(format: "%04X", version)), cipher suite 0x\(String(format: "%04X", suite))")
                } else {
                    print("\(label): inconclusive, connected but the connection has no TLS metadata")
                }
                connection.cancel()
                done.signal()
            case .failed(.tls(let status)):
                // A terminal error from the TLS handshake.
                print("\(label): TLS handshake failed with status \(status)")
                connection.cancel()
                done.signal()
            case .failed(let error):
                // A terminal error that did not come from TLS shows nothing about TLS.
                print("\(label): inconclusive, the connection failed outside TLS: \(error)")
                connection.cancel()
                done.signal()
            case .waiting(let error):
                // A wait is not terminal. On macOS 27.0.1, Network.framework
                // reported the TLS status of this test in this state.
                if case .tls(let status) = error {
                    print("\(label): not connected; waiting with TLS status \(status)")
                } else {
                    print("\(label): inconclusive, the connection is waiting: \(error)")
                }
                connection.cancel()
                done.signal()
            default:
                break
            }
        }
        connection.start(queue: .global())
    }
    listener.start(queue: .global())
    if done.wait(timeout: .now() + 10) == .timedOut {
        print("\(label): timed out (no result)")
    }
    listener.cancel()
}

run(minimum: .TLSv12, label: "PSK, TLS 1.2 to 1.3 allowed")
run(minimum: .TLSv13, label: "PSK, TLS 1.3 required")
