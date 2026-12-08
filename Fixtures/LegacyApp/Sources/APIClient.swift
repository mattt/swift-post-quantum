import Foundation

// Known problem (TLS): the session caps TLS at 1.2, so it never offers
// the hybrid X25519MLKEM768 group.
func makeAPISession() -> URLSession {
    let configuration = URLSessionConfiguration.default
    configuration.tlsMaximumSupportedProtocolVersion = .TLSv12
    return URLSession(configuration: configuration)
}

let apiBaseURL = URL(string: "https://api.example.com/v1")!

// Known items (TLS): the scanner must report where each URL literal is, with
// its scheme, and must print nothing else from these lines. The password
// "hunter2-canary" and the token "tok-canary" must never appear in its output.
let eventsURL = URL(string: "wss://events.example.com:9443/stream")!
let loginURL = URL(string: "https://user:hunter2-canary@login.example.com:444/session")!
let encodedURL = URL(string: "https://user:hunter2%2Dcanary@login.example.com/session")!
let apiToken = "tok-canary"; let signingKey = P256.Signing.PrivateKey()
func tenantURL(suffix: String) -> URL {
    // A partial literal: the host is complete only at run time.
    URL(string: "https://tenant-" + suffix)!
}

// Not findings: a minimum TLS version does not remove the hybrid group, and
// ordinary trust evaluation is not pinning. The scanner must not report them.
func makeStrictSession() -> URLSession {
    let configuration = URLSessionConfiguration.default
    configuration.tlsMinimumSupportedProtocolVersion = .TLSv12
    return URLSession(configuration: configuration)
}

func isTrusted(_ trust: SecTrust) -> Bool {
    SecTrustEvaluateWithError(trust, nil)
}
