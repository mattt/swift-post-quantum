#!/bin/bash
# scan.sh: find cryptography in a Swift app or package that a future
# quantum computer could break, and other places the skill must check.
#
# Each hit is a lead, not a verdict. Read the code at each hit and classify it
# with the reference file for its area (see SKILL.md).
#
# The output never contains source lines, string literals, or URL hosts from
# the scanned project, because they can hold credentials. A hit names the
# pattern, the location, and the text that the pattern itself matched (an API
# or setting name).
#
# Usage:
#   scripts/scan.sh [--area AREA] [--list] [PATH]
#
# Areas: tls, kex, sig, sym, platform (default: all)
# Requires: Bash 3.2 or later, grep, awk, find. To read Package.resolved
# (TLS-08), also a JSON decoder: osascript on macOS, python3 elsewhere.
# Without one, the scan lists each lockfile as not read.
#
# Exit status: 0 when the scan read every file, 1 when it could not read a
# file or directory (the scan is incomplete), 2 for a usage error.

set -u

# Read files as bytes. In a UTF-8 locale, awk can stop at a byte sequence that
# is not valid UTF-8 and quote the input in its error message.
export LC_ALL=C

usage() {
    cat <<'EOF'
Usage: scan.sh [--area AREA] [--list] [PATH]

Search PATH (default: the current directory) for code, settings, and
dependencies that the swift-post-quantum skill checks.

Options:
  --area AREA   Scan one area: tls, kex, sig, sym, or platform.
  --list        Print the patterns and exit.
  -h, --help    Show this help.

Output: one line per hit, in the form
  ID  CLASS  FILE:LINE  MATCH
MATCH is the API or setting name that the pattern matched. The scanner does
not print the source line or any URL. Read the source at FILE:LINE.
CLASS is the usual class for the pattern; confirm it by reading the code.

Exit status: 0 if the scan read every file; 1 if it could not read a file or
directory, which it lists under "INCOMPLETE"; 2 for a usage error.
EOF
}

area_filter=""
list_only=0
root="."

while [ $# -gt 0 ]; do
    case "$1" in
        --area)
            if [ $# -lt 2 ]; then
                echo "scan.sh: --area needs a value" >&2
                exit 2
            fi
            area_filter="$2"
            shift 2
            ;;
        --list) list_only=1; shift ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "scan.sh: unknown option: $1" >&2; usage >&2; exit 2 ;;
        *) root="$1"; shift ;;
    esac
done

case "$area_filter" in
    ""|tls|kex|sig|sym|platform) ;;
    *) echo "scan.sh: unknown area: $area_filter" >&2; exit 2 ;;
esac

if [ ! -d "$root" ]; then
    echo "scan.sh: not a directory: $root" >&2
    exit 2
fi

newline='
'
case "$root" in
    *"$newline"*) echo "scan.sh: the path contains a newline, which the scanner does not support" >&2; exit 2 ;;
esac

# Pattern table. Fields, separated by "|":
#   ID, area, usual class, file set, extended regular expression, summary.
# File sets: code (Swift, Objective-C, C), plist, build (Xcode project,
# xcconfig, Package.swift), all (code + plist + build).
# Keep each ID in step with its section in references/.
patterns() {
    cat <<'EOF'
TLS-01|tls|actionable|code|tlsMaximumSupportedProtocolVersion|TLSMaximumSupportedProtocol|sec_protocol_options_set_max_tls_protocol_version|sec_protocol_options_set_tls_max_version|maximumTLSVersion|Maximum TLS version set by hand (a finding when the value is below TLS 1.3)
TLS-02|tls|actionable|code|sec_protocol_options_add_pre_shared_key|sec_protocol_options_set_pre_shared_key_selection_block|sec_protocol_options_set_tls_pre_shared_key_identity_hint|TLS pre-shared key API (a lead: confirm that the connection uses a PSK, and which TLS version it negotiates)
TLS-03|tls|actionable|code|SSLCreateContext|SSLNewContext|SSLHandshake|SSLSetIOFuncs|SSLSetProtocolVersionM|SSLContextRef|kCFStreamPropertySSLSettings|kCFStreamSSLLevel|NSStreamSocketSecurityLevel|Secure Transport or stream-level TLS
TLS-04|tls|actionable|plist|NSAllowsArbitraryLoads|NSExceptionMinimumTLSVersion|NSExceptionAllowsInsecureHTTPLoads|NSThirdPartyExceptionMinimumTLSVersion|NSTemporaryExceptionMinimumTLSVersion|NSExceptionRequiresForwardSecrecy|App Transport Security exception
TLS-05|tls|actionable|build|(IPHONEOS|MACOSX|TVOS|WATCHOS|XROS)_DEPLOYMENT_TARGET = ([0-9]|1[0-9]|2[0-5])([.;]|$)|\.(iOS|macOS|tvOS|watchOS|visionOS|macCatalyst)\(\.v([0-9]|1[0-9]|2[0-5])([_)]|$)|\.(iOS|macOS|tvOS|watchOS|visionOS|macCatalyst)\("([0-9]|1[0-9]|2[0-5])\.|Deployment target below 26
TLS-06|tls|actionable|code|\.curves *=|curves:|NIOTLSCurve|swift-nio-ssl curve list set by hand
TLS-07|tls|actionable|code|import (OpenSSL|BoringSSL|CNIOBoringSSL|WolfSSL|MbedTLS)|SSL_CTX_new|SSL_set1_groups|SSL_CTX_set1_curves|mbedtls_ssl_setup|GCDAsyncSocket|startTLS|Starscream|SocketRocket|Custom or third-party TLS stack
KEX-01|kex|actionable|code|(P256|P384|P521|Curve25519)\.KeyAgreement|sharedSecretFromKeyAgreement|SecureEnclave\.P256\.KeyAgreement|Elliptic-curve Diffie-Hellman key agreement
KEX-02|kex|actionable|code|P256_SHA256_AES_GCM_256|P384_SHA384_AES_GCM_256|P521_SHA512_AES_GCM_256|Curve25519_SHA256_ChachaPoly|P256_HKDF_SHA256|P384_HKDF_SHA384|P521_HKDF_SHA512|Curve25519_HKDF_SHA256|HPKE with a Diffie-Hellman KEM
KEX-03|kex|actionable|code|SecKeyCreateEncryptedData|SecKeyCreateDecryptedData|kSecKeyAlgorithmECIES|kSecKeyAlgorithmRSAEncryption|kSecKeyAlgorithmECDHKeyExchange|SecKeyCopyKeyExchangeResult|SecKeyEncrypt\(|SecKeyDecrypt\(|_RSA\.Encryption|SecKey or swift-crypto public-key encryption or key exchange (ECIES, RSA, ECDH)
KEX-04|kex|actionable|code|crypto_box|crypto_kx|crypto_scalarmult|crypto_sealbox|import (Sodium|Clibsodium|CryptoSwift|LibSignalClient|SignalProtocol)|DiffieHellman|ECDH|Custom handshake or third-party key agreement
SIG-01|sig|actionable|code|(P256|P384|P521|Curve25519)\.Signing|SecureEnclave\.P256\.Signing|ECDSASignature|CryptoKit elliptic-curve signature
SIG-02|sig|actionable|code|SecKeyCreateSignature|SecKeyVerifySignature|kSecKeyAlgorithmECDSASignature|kSecKeyAlgorithmRSASignature|SecKeyRawSign|SecKeyRawVerify|_RSA\.Signing|SecKey or swift-crypto RSA signature
SIG-03|sig|actionable|code|import (JWTKit|SwiftJWT|JOSESwift|JWTDecode)|"(ES256|ES384|ES512|RS256|RS384|RS512|PS256|PS384|PS512|EdDSA)"|\.(es256|es384|es512|rs256|rs384|rs512|ps256|eddsa)\b|JWT or JOSE signature
SIG-04|sig|actionable|code|kSecAttrKeyTypeECSECPrimeRandom|kSecAttrKeyTypeEC\b|kSecAttrKeyTypeRSA|SecKey key type (find what the key does)
SYM-01|sym|actionable|code|SymmetricKey\(size: *\.bits128\)|\.bits128|kCCKeySizeAES128|outputByteCount: *16\b|AES-128 or a 128-bit derived key
SYM-02|sym|not-quantum-relevant|code|PBKDF2|CCKeyDerivationPBKDF|CCCalibratePBKDF|kCCPBKDF2|Password-based key derivation (check the secret, not the quantum risk)
SYM-03|sym|not-quantum-relevant|code|Insecure\.(MD5|SHA1)|CC_MD5|CC_SHA1(_Init)?\(|kCCHmacAlgSHA1|kCCHmacAlgMD5|kCCAlgorithmDES|kCCAlgorithm3DES|kCCAlgorithmRC4|Classically weak hash or cipher
PLAT-01|platform|platform|code|DCAppAttestService|DCDevice|App Attest or DeviceCheck
PLAT-02|platform|platform|code|ASAuthorizationPlatformPublicKeyCredential|ASAuthorizationSecurityKeyPublicKeyCredential|ASAuthorizationPublicKeyCredential|Passkeys or security keys (WebAuthn)
PLAT-03|platform|platform|all|SUPublicEDKey|SUPublicDSAKey|import Sparkle|SPUStandardUpdaterController|SPUUpdater|Update framework with its own signatures
PLAT-04|platform|platform|all|NSPinnedDomains|NSPinnedLeafIdentities|NSPinnedCAIdentities|SecTrustCopyKey|SecCertificateCopyKey|Certificate or public-key pinning
PLAT-05|platform|platform|all|registerForRemoteNotifications|aps-environment|CKContainer|Apple service (APNs, CloudKit)
EOF
}

if [ "$list_only" -eq 1 ]; then
    patterns | awk -F'|' -v a="$area_filter" '
        a == "" || $2 == a {
            regex = $5
            for (i = 6; i < NF; i++) regex = regex "|" $i
            printf "%s  %s  %s\n    %s\n", $1, $3, $NF, regex
        }'
    exit 0
fi

tmp_dir="$(mktemp -d)" || { echo "scan.sh: cannot create a temporary directory" >&2; exit 1; }
trap 'rm -rf "$tmp_dir"' EXIT

# Problems that make the scan incomplete. Each record is a path and a fixed
# message. The error output of find, grep, awk, and plutil is discarded,
# because a tool can quote the content of a file in its error message.
errors="$tmp_dir/errors"
: > "$errors"
note() {
    printf '%s: %s\n' "$1" "$2" >> "$errors"
}
unread="could not be read or parsed"

# If this skill is installed inside the project (for example, in
# .claude/skills/), do not report its own fixture and samples.
skill_dir="$(cd "$(dirname "$0")/.." && pwd -P)" || skill_dir=""
root_dir="$(cd "$root" && pwd -P)" || root_dir=""
skip_dir=""
case "$skill_dir/" in
    "$root_dir"/?*) [ -n "$root_dir" ] && skip_dir="${skill_dir#"$root_dir"/}" ;;
esac

# Collect the files once. Skip build output and version control.
# -H follows a symbolic link that is the scan root itself.
# The file lists hold one path on each line, so the scanner does not enter or
# read a path whose name contains a newline. It reports each one instead.
find -H "$root" \
    \( -name .git -o -name .build -o -name DerivedData -o -name .swiftpm -o -name node_modules -o -name "*${newline}*" \) -prune -o \
    -type f -print > "$tmp_dir/found" 2> /dev/null ||
    note "$root" "find reported an error, so some paths were not read"
# Xcode keeps the lockfile of a package under .swiftpm; read those too.
find -H "$root" \
    \( -name .git -o -name .build -o -name DerivedData -o -name node_modules -o -name "*${newline}*" \) -prune -o \
    -type f -name Package.resolved -path '*/.swiftpm/*' -print >> "$tmp_dir/found" 2> /dev/null ||
    note "$root" "find reported an error, so some paths were not read"
# Name the directories that find could not enter.
find -H "$root" \
    \( -name .git -o -name .build -o -name DerivedData -o -name node_modules -o -name "*${newline}*" \) -prune -o \
    -type d -print 2> /dev/null |
    while IFS= read -r dir; do
        if [ ! -r "$dir" ] || [ ! -x "$dir" ]; then
            note "$dir" "$unread"
        fi
    done
# Name the paths that were skipped because of a newline, with "?" in its place.
find -H "$root" \
    \( -name .git -o -name .build -o -name DerivedData -o -name node_modules \) -prune -o \
    -name "*${newline}*" -prune -print0 2> /dev/null |
    while IFS= read -r -d '' skipped; do
        note "$(printf '%s' "$skipped" | tr '\n' '?')" "the name contains a newline; not scanned"
    done
if [ -n "$skip_dir" ]; then
    grep -vF -- "/$skip_dir/" "$tmp_dir/found" > "$tmp_dir/all" || true
else
    cp "$tmp_dir/found" "$tmp_dir/all"
fi

grep -E '\.(swift|m|mm|h|c|cc|cpp)$' "$tmp_dir/all" > "$tmp_dir/code" || true
grep -E '\.(plist|entitlements)$' "$tmp_dir/all" > "$tmp_dir/plist" || true
grep -E '(\.pbxproj|\.xcconfig|/Package(@swift-[0-9.]+)?\.swift)$' "$tmp_dir/all" > "$tmp_dir/build" || true
cat "$tmp_dir/code" "$tmp_dir/plist" "$tmp_dir/build" | sort -u > "$tmp_dir/every"

hits=0

# Print the path of a text form of a file. A binary property list is
# converted to XML with plutil, so that patterns match its keys; line numbers
# then refer to the converted text. Every other file is read as it is.
scan_source() {
    case "$1" in
        *.plist|*.entitlements)
            if [ "$(head -c 6 "$1" 2> /dev/null)" = "bplist" ]; then
                if command -v plutil >/dev/null 2>&1 &&
                    plutil -convert xml1 -o "$tmp_dir/converted.xml" "$1" > /dev/null 2>&1; then
                    printf '%s\n' "$tmp_dir/converted.xml"
                else
                    note "$1" "cannot convert this binary property list (plutil is needed)"
                    printf '%s\n' /dev/null
                fi
                return
            fi
            ;;
    esac
    printf '%s\n' "$1"
}

# Record a failure of the grep and awk that read one file. grep exits with 1
# when it finds nothing, and with a larger status for an error.
check_readers() {
    if [ "$2" -gt 1 ] || [ "$3" -ne 0 ]; then
        note "$1" "$unread"
    fi
}

# Print grep hits for one pattern from the table.
run_pattern() {
    id="$1"; class="$2"; set_name="$3"; regex="$4"
    case "$set_name" in
        code) list="$tmp_dir/code" ;;
        plist) list="$tmp_dir/plist" ;;
        build) list="$tmp_dir/build" ;;
        *) list="$tmp_dir/every" ;;
    esac
    [ -s "$list" ] || return 0
    while IFS= read -r file; do
        # -o prints only the text that the pattern matched, never the rest
        # of the line. Report the first match on each line.
        grep -noE -- "$regex" "$(scan_source "$file")" 2> /dev/null |
            SCAN_FILE="$file" awk -v id="$id" -v class="$class" '
                !/^[0-9]+:/ { bad = 1; next }   # For example, "Binary file matches".
                END { if (bad) exit 3 }
                {
                    n = index($0, ":")
                    lineno = substr($0, 1, n - 1)
                    if (lineno in seen) next
                    seen[lineno] = 1
                    match_text = substr($0, n + 1)
                    gsub(/[[:space:]]+/, " ", match_text)
                    printf "%-8s %-21s %s:%s  %s\n", id, class, ENVIRON["SCAN_FILE"], lineno, match_text
                }' 2> /dev/null
        check_readers "$file" "${PIPESTATUS[0]}" "${PIPESTATUS[1]}"
    done < "$list"
}

while IFS='|' read -r id area class set_name rest; do
    [ -n "$id" ] || continue
    if [ -n "$area_filter" ] && [ "$area" != "$area_filter" ]; then
        continue
    fi
    # The regex is every field except the last (the summary).
    regex="${rest%|*}"
    summary="${rest##*|}"
    out="$(run_pattern "$id" "$class" "$set_name" "$regex")"
    if [ -n "$out" ]; then
        printf '\n## %s: %s\n' "$id" "$summary"
        printf '%s\n' "$out"
        hits=$((hits + $(printf '%s\n' "$out" | wc -l)))
    fi
done <<EOF
$(patterns)
EOF

# TLS-08: swift-nio-ssl versions before 2.37.1 do not offer X25519MLKEM768
# by default. Read every Package.resolved file.
if [ -z "$area_filter" ] || [ "$area_filter" = "tls" ]; then
    grep -E '/Package\.resolved$' "$tmp_dir/all" > "$tmp_dir/resolved" || true
    # Package.resolved is JSON, so a JSON decoder reads it: osascript
    # (JavaScript) on macOS, python3 elsewhere. With no decoder, or when the
    # file is not JSON of schema 1, 2, or 3, the file is listed as not read.
    # A decoder prints one line for each swift-nio-ssl pin, made of fixed
    # words and digits only: "old X.Y.Z", "prerelease", "absent" (no version:
    # a branch or revision pin), or "unreadable". A pin at 2.37.1 or later
    # prints nothing.
    json_decoder="${SCAN_JSON_DECODER:-}"
    if [ -z "$json_decoder" ]; then
        if command -v osascript >/dev/null 2>&1; then json_decoder=osascript
        elif command -v python3 >/dev/null 2>&1; then json_decoder=python3
        else json_decoder=none
        fi
    fi
    IFS= read -r -d '' pins_js <<'JS'
function run(argv) {
    ObjC.import("Foundation");
    var text = $.NSString.stringWithContentsOfFileEncodingError(argv[0], $.NSUTF8StringEncoding, null);
    if (text.isNil()) throw new Error("unreadable");
    var root = JSON.parse(text.js);
    function isObject(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }
    if (!isObject(root)) throw new Error("schema");
    var schema = root.version, pins;
    if (schema === 1) pins = isObject(root.object) ? root.object.pins : null;
    else if (schema === 2 || schema === 3) pins = root.pins;
    if (!Array.isArray(pins)) throw new Error("schema");
    var out = [];
    pins.forEach(function (pin) {
        if (!isObject(pin)) throw new Error("schema");
        var name = schema === 1 ? pin["package"] : pin.identity;
        var location = schema === 1 ? pin.repositoryURL : pin.location;
        var named = typeof name === "string" && name.toLowerCase() === "swift-nio-ssl";
        var located = typeof location === "string" && /\/swift-nio-ssl(\.git)?\/?$/.test(location.toLowerCase());
        if (!named && !located) return;
        var version = isObject(pin.state) ? pin.state.version : null;
        if (version === null || version === undefined) { out.push("absent"); return; }
        var m = typeof version === "string" ? /^(\d{1,9})\.(\d{1,9})\.(\d{1,9})([-+][0-9A-Za-z.+-]+)?$/.exec(version) : null;
        if (!m) { out.push("unreadable"); return; }
        var a = Number(m[1]), b = Number(m[2]), c = Number(m[3]);
        if (a < 2 || (a === 2 && b < 37) || (a === 2 && b === 37 && c < 1)) out.push("old " + a + "." + b + "." + c);
        else if (a === 2 && b === 37 && c === 1 && m[4] && m[4].charAt(0) === "-") out.push("prerelease");
    });
    return out.join("\n");
}
JS
    IFS= read -r -d '' pins_py <<'PY'
import json, re, sys
def reject(token):  # NaN and Infinity, which Python accepts and JSON does not
    sys.exit(3)
with open(sys.argv[1], "rb") as f:
    root = json.loads(f.read(), parse_constant=reject)
if not isinstance(root, dict):
    sys.exit(3)
schema = root.get("version")
if isinstance(schema, bool) or schema not in (1, 2, 3):
    sys.exit(3)
if schema == 1:
    pins = root["object"].get("pins") if isinstance(root.get("object"), dict) else None
else:
    pins = root.get("pins")
if not isinstance(pins, list):
    sys.exit(3)
out = []
for pin in pins:
    if not isinstance(pin, dict):
        sys.exit(3)
    name = pin.get("package" if schema == 1 else "identity")
    location = pin.get("repositoryURL" if schema == 1 else "location")
    named = isinstance(name, str) and name.lower() == "swift-nio-ssl"
    located = isinstance(location, str) and re.search(r"/swift-nio-ssl(\.git)?/?\Z", location.lower())
    if not named and not located:
        continue
    state = pin.get("state")
    version = state.get("version") if isinstance(state, dict) else None
    if version is None:
        out.append("absent")
        continue
    m = re.fullmatch(r"([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})([-+][0-9A-Za-z.+-]+)?", version) if isinstance(version, str) else None
    if not m:
        out.append("unreadable")
        continue
    a, b, c = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if (a, b, c) < (2, 37, 1):
        out.append("old %d.%d.%d" % (a, b, c))
    elif (a, b, c) == (2, 37, 1) and (m.group(4) or "").startswith("-"):
        out.append("prerelease")
print("\n".join(out))
PY
    while IFS= read -r file; do
        case "$json_decoder" in
            osascript) pins="$(osascript -l JavaScript -e "$pins_js" "$file" 2> /dev/null)" ;;
            python3) pins="$(python3 -I -c "$pins_py" "$file" 2> /dev/null)" ;;
            *)
                note "$file" "no JSON decoder (osascript or python3), so the swift-nio-ssl version was not read"
                continue
                ;;
        esac
        # shellcheck disable=SC2181
        if [ $? -ne 0 ]; then
            note "$file" "$unread"
            continue
        fi
        [ -n "$pins" ] || continue
        # The line of the first mention of the package, as a place to start.
        line="$(grep -n -m 1 -F 'swift-nio-ssl' "$file" 2> /dev/null | cut -d: -f1)"
        case "$line" in ""|*[!0-9]*) line=1 ;; esac
        while IFS= read -r pin; do
            case "$pin" in
                "old "*)
                    version="${pin#old }"
                    case "$version" in
                        *[!0-9.]*|"") note "$file" "$unread"; continue ;;
                    esac
                    text="swift-nio-ssl $version is before 2.37.1 (check the requirement in Package.swift before you change it)"
                    ;;
                prerelease) text="swift-nio-ssl prerelease of 2.37.1 (find by hand whether it has the default group list)" ;;
                absent) text="swift-nio-ssl without a version, pinned to a branch or a revision (find the version by hand)" ;;
                unreadable) text="swift-nio-ssl with a version that the scanner cannot read (find the version by hand)" ;;
                *) note "$file" "$unread"; continue ;;
            esac
            printf '%-8s %-21s %s:%s  %s\n' "TLS-08" "actionable" "$file" "$line" "$text"
        done <<EOF
$pins
EOF
    done < "$tmp_dir/resolved" > "$tmp_dir/nio"
    if [ -s "$tmp_dir/nio" ]; then
        printf '\n## TLS-08: swift-nio-ssl pins (the default group list has the hybrid group from 2.37.1)\n'
        cat "$tmp_dir/nio"
        hits=$((hits + $(grep -c '^TLS-08' "$tmp_dir/nio")))
    fi

    # TLS-09: places where the code names a TLS endpoint: https:// and wss://
    # literals in code and property lists (not package manifests, which hold
    # dependency URLs), and ATS exception domains. Print the location and the
    # scheme only. A literal can be one part of a URL that the code completes
    # at run time, and it can hold credentials, so the scanner does not print
    # or interpret the host.
    grep -hvE '/Package(@swift-[0-9.]+)?\.swift$' "$tmp_dir/code" "$tmp_dir/plist" | sort > "$tmp_dir/host_files"
    : > "$tmp_dir/host_hits"
    while IFS= read -r file; do
        source_file="$(scan_source "$file")"
        grep -noE -- '(https|wss)://' "$source_file" 2> /dev/null | SCAN_FILE="$file" awk '
            !/^[0-9]+:(https|wss):\/\/$/ { bad = 1; next }
            END { if (bad) exit 3 }
            {
                n = index($0, ":")
                key = $0
                if (key in seen) next
                seen[key] = 1
                printf "%-8s %-21s %s:%s  %s\n", "TLS-09", "platform", ENVIRON["SCAN_FILE"], substr($0, 1, n - 1), substr($0, n + 1)
            }' 2> /dev/null
        check_readers "$file" "${PIPESTATUS[0]}" "${PIPESTATUS[1]}"
        case "$file" in
            *.plist)
                # ATS exception domains: the keys of the NSExceptionDomains
                # dictionary. Print where each key is, not the domain.
                SCAN_FILE="$file" awk '
                    !armed && /<key>NSExceptionDomains<\/key>/ {
                        armed = 1
                        depth = 0
                        sub(/.*<key>NSExceptionDomains<\/key>/, "")
                    }
                    armed {
                        text = $0
                        while (armed && match(text, /<dict>|<\/dict>|<dict\/>|<key>[^<]*<\/key>/)) {
                            token = substr(text, RSTART, RLENGTH)
                            text = substr(text, RSTART + RLENGTH)
                            if (token == "<dict>") depth++
                            else if (token == "</dict>") { depth--; if (depth == 0) armed = 0 }
                            else if (token == "<dict/>") { if (depth == 0) armed = 0 }
                            else if (depth == 1) printf "%-8s %-21s %s:%d  %s\n", "TLS-09", "platform", ENVIRON["SCAN_FILE"], NR, "NSExceptionDomains-entry"
                        }
                    }' "$source_file" 2> /dev/null || note "$file" "$unread"
                ;;
        esac
    done < "$tmp_dir/host_files" >> "$tmp_dir/host_hits"
    if [ -s "$tmp_dir/host_hits" ]; then
        printf '\n## TLS-09: URL literals and ATS exception domains (class depends on who runs the server)\n'
        cat "$tmp_dir/host_hits"
        hits=$((hits + $(grep -c '^TLS-09' "$tmp_dir/host_hits")))
        printf 'The scanner does not print hosts. Read the source at each location and confirm the complete host and port before you check an endpoint. A literal can be one part of a URL that the code completes at run time.\n'
    fi
fi

printf '\n%d hits in %s' "$hits" "$root"
[ -n "$area_filter" ] && printf ' (area: %s)' "$area_filter"
printf '\n'
printf 'Also check by hand (no pattern): code signing (Apple signing and notarization for Apple targets; for other targets, whoever signs the packages or images, if anyone does), server certificates, third-party SDKs and their servers (references/platform.md); key sizes that come from data, and stored data sealed to elliptic-curve or RSA keys.\n'

if [ -s "$errors" ]; then
    printf '\n## INCOMPLETE: the scan did not read these paths, so it can have missed findings in them\n'
    sort -u "$errors"
    exit 1
fi
exit 0
