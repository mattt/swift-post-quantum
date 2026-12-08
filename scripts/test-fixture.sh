#!/bin/bash
# test-fixture.sh: run scan.sh on the fixture and check that
#   - each finding's ID, class, location, and match equal
#     Fixtures/LegacyApp/expected-findings.txt, with no other finding;
#   - the output contains no text from the fixture's source lines (the
#     fixture holds canary secrets and host names for this check);
#   - a scan through a symbolic link to the fixture gives the same findings;
#   - the summary counts every finding line;
#   - a reader failure, an unreadable file, and a path with a newline give an
#     incomplete scan (status 1) that prints nothing from the files;
#   - lockfiles in several layouts give the expected TLS-08 results.
# A failure message never repeats text that the scanner printed from a file.
set -u

here="$(cd "$(dirname "$0")" && pwd)" || exit 1
fixture="$here/../Fixtures/LegacyApp"

tmp_dir="$(mktemp -d)" || exit 1
trap 'rm -rf "$tmp_dir"' EXIT

expected="$(grep -vE '^(#|$)' "$fixture/expected-findings.txt" | sort -u)" || exit 1

# Print "ID|class|location|match" for each finding line of a scan.
findings() {
    awk '
        /^[A-Z]+-[0-9]+ / {
            match_text = $0
            sub(/^[^ ]+ +[^ ]+ +[^ ]+  /, "", match_text)
            printf "%s|%s|%s|%s\n", $1, $2, $3, match_text
        }' | sort -u
}

status=0

# Scan from inside the fixture, so that locations are relative to it.
scan_output="$(cd "$fixture" && /bin/bash "$here/scan.sh" . 2>&1)"
scan_status=$?
actual="$(printf '%s\n' "$scan_output" | findings)"

if [ "$scan_status" -ne 0 ]; then
    printf 'scan.sh exited with status %d\n' "$scan_status"
    status=1
fi
missing="$(comm -23 <(printf '%s\n' "$expected") <(printf '%s\n' "$actual"))"
unexpected="$(comm -13 <(printf '%s\n' "$expected") <(printf '%s\n' "$actual"))"
# Report a mismatch as a count and the pattern IDs, never as scanner output.
ids() {
    cut -d'|' -f1 | grep -xE '(TLS|KEX|SIG|SYM|PLAT)-[0-9][0-9]' | sort -u | tr '\n' ' '
}
if [ -n "$missing" ]; then
    printf '%d expected findings are missing. Pattern IDs: %s\n' \
        "$(printf '%s\n' "$missing" | wc -l | tr -d ' ')" "$(printf '%s\n' "$missing" | ids)"
    status=1
fi
if [ -n "$unexpected" ]; then
    printf '%d findings are not in the expected list. Pattern IDs: %s\n' \
        "$(printf '%s\n' "$unexpected" | wc -l | tr -d ' ')" "$(printf '%s\n' "$unexpected" | ids)"
    status=1
fi

# The scanner must not print source text: no secret, and no host name.
# On a failure, print a count only, so that this test does not repeat the text.
leak_count="$(printf '%s\n' "$scan_output" | grep -cE 'canary|hunter2|example\.com|tenant-|user:')"
if [ "$leak_count" -ne 0 ]; then
    printf 'The scanner printed source text on %d lines of its output.\n' "$leak_count"
    status=1
fi

# A symbolic link as the scan root must give the same findings.
ln -s "$(cd "$fixture" && pwd -P)" "$tmp_dir/link" || exit 1
linked="$(cd "$tmp_dir" && /bin/bash "$here/scan.sh" link 2>&1 | sed 's#link/#./#' | findings)"
if [ "$linked" != "$actual" ]; then
    printf 'A scan through a symbolic link gave other findings (%d, not %d).\n' \
        "$(printf '%s\n' "$linked" | grep -c .)" "$(printf '%s\n' "$actual" | grep -c .)"
    status=1
fi

# The summary must count every finding line, including TLS-09.
finding_lines="$(printf '%s\n' "$scan_output" | grep -cE '^[A-Z]+-[0-9]+ ')"
if ! printf '%s\n' "$scan_output" | grep -qE "^$finding_lines hits in "; then
    printf 'The summary does not count the %d finding lines.\n' "$finding_lines"
    status=1
fi

# Error paths. Build a small project whose lockfile holds a byte sequence
# that is not valid UTF-8, followed by a marker that must never be printed.
project="$tmp_dir/project"
mkdir -p "$project/Sources" || exit 1
{
    printf '{\n  "pins" : [\n    {\n      "identity" : "swift-nio-ssl",\n'
    printf '      "note" : "\377 leak-canary",\n'
    printf '      "state" : {\n        "version" : "2.36.0"\n      }\n    }\n  ],\n  "version" : 3\n}\n'
} > "$project/Package.resolved"
printf 'let token = "leak-canary"\nlet key = P256.Signing.PrivateKey()\n' > "$project/Sources/Secret.swift"

# 1. Text that is not valid UTF-8 is not JSON. In a UTF-8 locale, the scanner
#    lists the lockfile as not read, still scans the code, and prints no marker.
utf8_output="$(cd "$tmp_dir" && LC_ALL=en_US.UTF-8 /bin/bash "$here/scan.sh" project 2>&1)"
utf8_status=$?
if [ "$utf8_status" -ne 1 ] ||
    ! printf '%s\n' "$utf8_output" | grep -qF 'project/Package.resolved: could not be read or parsed' ||
    ! printf '%s\n' "$utf8_output" | grep -q '^SIG-01 .*project/Sources/Secret.swift:2  P256.Signing$'; then
    printf 'A lockfile with invalid UTF-8 did not give an incomplete scan (status %d).\n' "$utf8_status"
    status=1
fi
# The later cases need a lockfile that is valid.
printf '%s\n' '{"pins":[{"identity":"swift-nio-ssl","note":"leak-canary","state":{"version":"2.36.0"}}],"version":3}' \
    > "$project/Package.resolved"

# 2. When a reader fails and quotes its input on standard error, the scanner
#    reports the path with a fixed message, exits with 1, and prints no marker.
#    The stand-in awk copies its input files to standard error and fails.
mkdir "$tmp_dir/bin" || exit 1
cat > "$tmp_dir/bin/awk" <<'STUB'
#!/bin/bash
for argument in "$@"; do
    if [ -f "$argument" ]; then cat "$argument" >&2; fi
done
echo "awk: stand-in failure near leak-canary" >&2
exit 2
STUB
chmod +x "$tmp_dir/bin/awk"
failed_output="$(cd "$tmp_dir" && PATH="$tmp_dir/bin:$PATH" /bin/bash "$here/scan.sh" project 2>&1 < /dev/null)"
failed_status=$?
if [ "$failed_status" -ne 1 ] ||
    ! printf '%s\n' "$failed_output" | grep -qF 'project/Sources/Secret.swift: could not be read or parsed'; then
    printf 'A failing reader did not give an incomplete scan (status %d).\n' "$failed_status"
    status=1
fi

# 3. A file that cannot be read is named, and the scan is incomplete.
if [ "$(id -u)" -ne 0 ]; then
    chmod 000 "$project/Sources/Secret.swift"
    unreadable_output="$(cd "$tmp_dir" && /bin/bash "$here/scan.sh" project 2>&1)"
    unreadable_status=$?
    chmod 600 "$project/Sources/Secret.swift"
    if [ "$unreadable_status" -ne 1 ] ||
        ! printf '%s\n' "$unreadable_output" | grep -qF 'project/Sources/Secret.swift: could not be read or parsed'; then
        printf 'An unreadable file did not give an incomplete scan (status %d).\n' "$unreadable_status"
        status=1
    fi
else
    unreadable_output=""
fi

leak_count="$(printf '%s\n%s\n%s\n' "$utf8_output" "$failed_output" "$unreadable_output" | grep -c 'leak-canary')"
if [ "$leak_count" -ne 0 ]; then
    printf 'The scanner printed file content on an error path, on %d lines.\n' "$leak_count"
    status=1
fi

# 4. A path with a newline in a name is not read, and no part of it is read
#    as another path. Without this rule, "project/new<newline>line/Hidden.swift"
#    becomes two lines, and the second names the decoy below.
newline_dir="$project/new
line"
mkdir -p "$newline_dir" "$tmp_dir/line" || exit 1
printf 'let key = P256.Signing.PrivateKey()\n' > "$newline_dir/Hidden.swift"
printf 'let secret = Curve25519.KeyAgreement.PrivateKey()\n' > "$tmp_dir/line/Hidden.swift"
newline_output="$(cd "$tmp_dir" && /bin/bash "$here/scan.sh" project 2>&1)"
newline_status=$?
if [ "$newline_status" -ne 1 ] ||
    ! printf '%s\n' "$newline_output" | grep -qF 'project/new?line: the name contains a newline; not scanned'; then
    printf 'A path with a newline did not give an incomplete scan (status %d).\n' "$newline_status"
    status=1
fi
if printf '%s\n' "$newline_output" | grep -qE '^KEX-01 |Hidden\.swift'; then
    printf 'The scanner read a file through a path with a newline.\n'
    status=1
fi

# 5. Lockfiles in several layouts. Each case is a directory with one
#    Package.resolved, and the TLS-08 text that the scan must print for it
#    ("none" for no finding).
locks="$tmp_dir/locks"
lock_case() {
    mkdir -p "$locks/$1" || exit 1
    printf '%s\n' "$3" > "$locks/$1/Package.resolved"
    printf '%s|%s\n' "$1" "$2" >> "$tmp_dir/lock_cases"
}
lock_case compact-new 'none' \
    '{"pins":[{"identity":"swift-nio-ssl","location":"https://github.com/apple/swift-nio-ssl.git","state":{"revision":"abc","version":"2.37.1"}}],"version":3}'
lock_case compact-old 'swift-nio-ssl 2.36.0 is before 2.37.1' \
    '{"pins":[{"identity":"swift-nio-ssl","state":{"revision":"abc","version":"2.36.0"}},{"identity":"swift-nio","state":{"version":"2.0.0"}}],"version":3}'
lock_case prerelease 'swift-nio-ssl prerelease of 2.37.1' \
    '{
  "pins" : [
    {
      "identity" : "swift-nio-ssl",
      "state" : {
        "version" : "2.37.1-beta.1"
      }
    }
  ],
  "version" : 3
}'
lock_case branch 'swift-nio-ssl without a version' \
    '{"pins":[{"identity":"swift-nio-ssl","state":{"branch":"main","revision":"abc","version":null}}],"version":3}'
lock_case unreadable-version 'swift-nio-ssl with a version that the scanner cannot read' \
    '{"pins":[{"identity":"swift-nio-ssl","state":{"version":"banana leak-canary"}}],"version":3}'
lock_case schema-1 'swift-nio-ssl 2.30.0 is before 2.37.1' \
    '{"object":{"pins":[{"package":"swift-nio-ssl","repositoryURL":"https:\/\/github.com\/apple\/swift-nio-ssl.git","state":{"branch":null,"revision":"abc","version":"2.30.0"}}]},"version":1}'
# The name of this directory holds a backslash and the letter n, not a newline.
lock_case 'back\nslash' 'swift-nio-ssl 2.36.0 is before 2.37.1' \
    '{"pins":[{"identity":"swift-nio-ssl","state":{"version":"2.36.0"}}],"version":3}'
# The same JSON as compact-old, with legal white space before and after each
# colon and comma, including newlines.
lock_case spaced 'swift-nio-ssl 2.36.0 is before 2.37.1' \
    '{ "pins"
 : [ { "identity"
 :
 "swift-nio-ssl" , "location"
 : "https://github.com/apple/swift-nio-ssl.git", "state" : { "revision" : "abc" , "version"
 :
 "2.36.0" } } ]
 , "version"
 : 3 }'
lock_case spaced-new 'none' \
    '{ "pins"
 : [ { "identity"
 : "swift-nio-ssl", "state" : { "version"
 : "2.38.0" } } ], "version" : 3 }'

# Files that are not a supported lockfile must make the scan incomplete.
bad_case() {
    mkdir -p "$tmp_dir/bad/$1" || exit 1
    printf '%s\n' "$2" > "$tmp_dir/bad/$1/Package.resolved"
}
bad_case truncated '{"pins":[{"identity":"swift-nio-ssl","state":{"version":"2.36.0'
bad_case text 'swift-nio-ssl 2.36.0 leak-canary'
bad_case trailing '{"pins":[],"version":3} leak-canary'
bad_case schema-9 '{"pins":[{"identity":"swift-nio-ssl","state":{"version":"2.36.0"}}],"version":9}'
bad_case no-pins '{"version":3}'
bad_case nan '{"pins":[],"version":3,"note":NaN}'

# Run the cases with each JSON decoder that this computer has.
decoders=""
if command -v osascript >/dev/null 2>&1; then decoders="osascript"; fi
# On macOS, /usr/bin/python3 can be a stand-in that asks to install tools.
if command -v python3 >/dev/null 2>&1 &&
    { [ "$(uname)" != "Darwin" ] || xcode-select -p >/dev/null 2>&1; }; then
    decoders="$decoders python3"
fi
if [ -z "$decoders" ]; then
    printf 'No JSON decoder (osascript or python3) is available for the lockfile cases.\n'
    status=1
fi
for decoder in $decoders; do
    lock_output="$(cd "$locks" && SCAN_JSON_DECODER="$decoder" /bin/bash "$here/scan.sh" --area tls . 2>&1)"
    lock_status=$?
    if [ "$lock_status" -ne 0 ]; then
        printf 'The lockfile cases gave status %d with %s.\n' "$lock_status" "$decoder"
        status=1
    fi
    while IFS='|' read -r name want; do
        got="$(printf '%s\n' "$lock_output" | grep -F -- "./$name/Package.resolved:" || true)"
        if [ "$want" = "none" ]; then
            [ -z "$got" ] && continue
        elif [ "$(printf '%s\n' "$got" | grep -cF -- "  $want")" -eq 1 ] && [ "$(printf '%s\n' "$got" | wc -l)" -eq 1 ]; then
            continue
        fi
        printf 'Lockfile case "%s" did not give the expected TLS-08 result with %s.\n' "$name" "$decoder"
        status=1
    done < "$tmp_dir/lock_cases"
    bad_output="$(cd "$tmp_dir/bad" && SCAN_JSON_DECODER="$decoder" /bin/bash "$here/scan.sh" --area tls . 2>&1)"
    bad_status=$?
    for name in truncated text trailing schema-9 no-pins nan; do
        if [ "$bad_status" -ne 1 ] ||
            ! printf '%s\n' "$bad_output" | grep -qF "./$name/Package.resolved: could not be read or parsed"; then
            printf 'Lockfile case "%s" was not listed as unreadable with %s (status %d).\n' "$name" "$decoder" "$bad_status"
            status=1
        fi
    done
    if printf '%s\n' "$bad_output" | grep -q '^TLS-08 '; then
        printf 'An unreadable lockfile gave a TLS-08 finding with %s.\n' "$decoder"
        status=1
    fi
    if printf '%s\n%s\n' "$lock_output" "$bad_output" | grep -q 'leak-canary\|banana'; then
        printf 'The scanner printed lockfile content with %s.\n' "$decoder"
        status=1
    fi
done

# With no decoder, each lockfile is listed as not read, with no finding.
none_output="$(cd "$locks" && SCAN_JSON_DECODER=none /bin/bash "$here/scan.sh" --area tls . 2>&1)"
none_status=$?
if [ "$none_status" -ne 1 ] || printf '%s\n' "$none_output" | grep -q '^TLS-08 ' ||
    ! printf '%s\n' "$none_output" | grep -qF './compact-old/Package.resolved: no JSON decoder'; then
    printf 'A scan with no JSON decoder did not give an incomplete scan (status %d).\n' "$none_status"
    status=1
fi

if [ "$status" -eq 0 ]; then
    printf 'All %d expected findings match in ID, class, location, and match; the output has no source text; a symlinked root gives the same findings; the summary counts every finding; reader failures, an unreadable file, and a path with a newline give an incomplete scan with no file content; lockfiles in legal and malformed layouts give the expected TLS-08 results with each JSON decoder.\n' \
        "$(printf '%s\n' "$expected" | wc -l | tr -d ' ')"
fi
exit "$status"
