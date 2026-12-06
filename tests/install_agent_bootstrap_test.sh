#!/usr/bin/env bash
# install_agent_bootstrap_test.sh — the self-sufficient path of
# install-agent.sh with no root and no network:
#   - release resolution (feed, then raw marker, then API; pre-releases
#     included; never a guess);
#   - the signed-bundle chain: bundle sha256, then the ed25519 signature of
#     SHA256SUMS against the key PINNED in the script, then the agent binary
#     against the bundle's own checksums.txt;
#   - the sudo re-run from a real copy of the script (never the pipe that
#     $0 is under `bash <(curl …)`).
# curl, wget and sudo are mocks on PATH. A fresh ed25519 key signs a fresh
# fixture bundle, and the copy of the script under test has that test key
# pinned. Everything else is the real script.
# Run: bash tests/install_agent_bootstrap_test.sh
set -euo pipefail
export LC_ALL=C

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/install-agent.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/install-agent-bootstrap-test.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT
MOCK="$WORK/mock"; ORIGIN="$WORK/origin"; LOG="$WORK/curl.log"
mkdir -p "$MOCK/bin" "$MOCK/nosudo" "$ORIGIN" "$WORK/tmp"
export TMPDIR="$WORK/tmp"
PATH="$MOCK/bin:/usr/bin:/bin"; export PATH
FAIL_URLS="" SUDO_LOG="$WORK/sudo.log" SUDO_COPY="$WORK/sudo-copy.sh" SUDO_RC=0
export ORIGIN LOG FAIL_URLS SUDO_LOG SUDO_COPY SUDO_RC

# --- assertions -------------------------------------------------------------
PASSED=0 FAILED=0 OUTPUT="" RC=0
ok()   { PASSED=$((PASSED + 1)); printf 'ok   %s\n' "$1"; }
fail() { FAILED=$((FAILED + 1)); printf 'FAIL %s\n      %s\n' "$1" "${2:-}"; }
assert_rc()    { if [[ $RC -eq "$1" ]]; then ok "$2"; else fail "$2" "expected exit $1, got $RC: $OUTPUT"; fi; }
assert_has()   { if [[ "$OUTPUT" == *"$2"* ]]; then ok "$1"; else fail "$1" "missing '$2' in: $OUTPUT"; fi; }
assert_lacks() { if [[ "$OUTPUT" != *"$2"* ]]; then ok "$1"; else fail "$1" "unexpected '$2' in: $OUTPUT"; fi; }
assert_same()  { if cmp -s "$2" "$3"; then ok "$1"; else fail "$1" "$2 differs from $3"; fi; }
assert_true()  { # name detail command… — exit 0 of the command means pass
    local name="$1" detail="$2"; shift 2
    if "$@"; then ok "$name"; else fail "$name" "$detail"; fi
}
dest_absent() { [[ ! -e "$dest" ]]; }

cat > "$MOCK/bin/curl" <<'MOCK'
#!/usr/bin/env bash
# mock curl: answers from $ORIGIN by the basename of the URL; a URL that
# contains a word of $FAIL_URLS fails like a filtered network.
url="" out=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o|--retry|--connect-timeout|--max-time) [[ "$1" == -o ]] && out="$2"; shift 2 ;;
        http*) url="$1"; shift ;;
        *) shift ;;
    esac
done
printf '%s\n' "$url" >> "$LOG"
for word in ${FAIL_URLS:-}; do
    if [[ "$url" == *"$word"* ]]; then exit 22; fi
done
f="$ORIGIN/$(basename "${url%%\?*}")"
[[ -f "$f" ]] || exit 22
if [[ -n "$out" ]]; then cp -- "$f" "$out"; else cat -- "$f"; fi
MOCK
cat > "$MOCK/bin/wget" <<'MOCK'
#!/usr/bin/env bash
# mock wget: curl is always available here; wget must never be chosen.
echo "wget $*" >> "$LOG"
exit 1
MOCK
cat > "$MOCK/bin/sudo" <<'MOCK'
#!/usr/bin/env bash
# mock sudo: records what it would have run and keeps a copy of the staged
# script. Nothing is ever run as root.
printf '%s\n' "$@" > "$SUDO_LOG"
if [[ "${2:-}" == bash && -f "${3:-}" ]]; then cp -- "$3" "$SUDO_COPY"; fi
exit "${SUDO_RC:-0}"
MOCK
chmod 700 "$MOCK/bin/"*

# --- fixture release --------------------------------------------------------
VER="v9.0.0-beta.2"
REL="$WORK/release" BUNDLE="quantum-bundle-$VER"
mkdir -p "$REL/tree/bin"
head -c 65536 /dev/urandom > "$REL/tree/bin/quantum-agent-linux-amd64"
head -c 4096 /dev/urandom > "$REL/tree/bin/quantum-agent-linux-arm64"
printf '#!/bin/sh\necho fixture installer\n' > "$REL/tree/install-agent.sh"
( cd "$REL/tree/bin" && sha256sum quantum-agent-linux-amd64 quantum-agent-linux-arm64 > checksums.txt )
build_zip() { # out [replacement-for-amd64] — the fixture bundle from $REL/tree
    python3 -I - "$REL/tree" "$1" "$BUNDLE" "${2:-}" <<'PY'
import os, sys, zipfile
tree, out, top, replaced = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as bundle:
    if replaced:
        bundle.writestr(top + "/bin/quantum-agent-linux-amd64", replaced.encode())
    for member in ("bin/quantum-agent-linux-amd64", "bin/quantum-agent-linux-arm64",
                   "bin/checksums.txt", "install-agent.sh"):
        if replaced and member == "bin/quantum-agent-linux-amd64":
            continue
        bundle.write(os.path.join(tree, member), top + "/" + member)
PY
}
build_zip "$REL/$BUNDLE.zip"
( cd "$REL" && sha256sum "$BUNDLE.zip" > SHA256SUMS )
openssl genpkey -algorithm ed25519 -out "$REL/key.pem" 2>/dev/null
openssl pkey -in "$REL/key.pem" -pubout -out "$REL/signing-public.pem"
openssl pkeyutl -sign -rawin -inkey "$REL/key.pem" -in "$REL/SHA256SUMS" -out "$REL/SHA256SUMS.sig"
cp "$REL/$BUNDLE.zip" "$REL/SHA256SUMS" "$REL/SHA256SUMS.sig" "$ORIGIN/"
cat > "$ORIGIN/releases.atom" <<FEED
<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom">
<entry><id>tag:github.com,2008:Repository/1/$VER</id>
<link rel="alternate" type="text/html" href="https://github.com/fixture/panel/releases/tag/$VER"/></entry>
<entry><id>tag:github.com,2008:Repository/1/v9.0.0-fixture</id>
<link rel="alternate" type="text/html" href="https://github.com/fixture/panel/releases/tag/v9.0.0-fixture"/></entry>
</feed>
FEED
printf 'v9.0.0-fixture\n' > "$ORIGIN/latest-release.txt"      # an OLDER stable tag
printf '[\n  {\n    "tag_name": "%s",\n    "prerelease": true\n  }\n]\n' "$VER" > "$ORIGIN/releases"

# A variant origin: the release files fresh from the fixture, ready for a
# test to alter them (and re-sign where the chain should still hold).
variant() { # name → prints the origin directory of the new variant
    local v="$WORK/variants/$1"
    mkdir -p "$v"
    cp "$REL/$BUNDLE.zip" "$REL/SHA256SUMS" "$REL/SHA256SUMS.sig" "$v/"
    cp "$ORIGIN"/releases.atom "$ORIGIN"/latest-release.txt "$ORIGIN"/releases "$v/"
    printf '%s' "$v"
}
relist() { # variant dir — a fresh SHA256SUMS for the variant's bundle, re-signed
    ( cd "$1" && sha256sum "$BUNDLE.zip" > SHA256SUMS )
    openssl pkeyutl -sign -rawin -inkey "$REL/key.pem" -in "$1/SHA256SUMS" -out "$1/SHA256SUMS.sig"
}

# --- the script under test: the test key pinned, EUID controllable ---------
TESTKEY_B64="$(awk 'NR == 2' "$REL/signing-public.pem")"
UNDER="$WORK/install-agent.sh"
sed -e "s|^MCowBQYDK2VwAyEA[A-Za-z0-9+/=]*\$|$TESTKEY_B64|" -e 's/\$EUID/$TEST_UID/g' \
    "$SCRIPT" > "$UNDER"
if ! grep -q "^$TESTKEY_B64\$" "$UNDER"; then echo "could not pin the test key"; exit 1; fi
cp "$UNDER" "$ORIGIN/install-agent.sh"

# The script's functions, verbatim, for the function-level cases.
LIB="$WORK/lib.sh"; : > "$LIB"
fn() { # name — one function of the script under test
    awk -v n="$1" '$0 ~ "^" n "\\(\\) *\\{" { p = 1 }
        p { print; if ($0 ~ /^}/ || $0 ~ /^[a-z_]+\(\) *\{.*\}[ \t]*$/) p = 0 }' "$UNDER"
}
for f in info warn die have trun download cleanup arch_tag release_newest bundle_workspace \
         bundle_unpacker bundle_member bundle_verify fetch_bundle_binary fetch_binary; do
    fn "$f" >> "$LIB"
done
PREAMBLE="$WORK/preamble.sh"
cat > "$PREAMBLE" <<PRE
set -euo pipefail
export LC_ALL=C
PANEL_REPO='fixture/panel'
LOG_TAG='quantum-install-agent'
SIGNING_KEY="\$(cat '$REL/signing-public.pem')"
VERSION='$VER' BINARY='' CHECKSUM='' FETCH_WORK='' VERIFY_TMP='' STAGED_COPY=''
trap cleanup EXIT
PRE
lib_run() { # [NAME=value…] -- operation — the real functions; sets OUTPUT and RC
    local -a envs=()
    while [[ "${1:-}" != -- && $# -gt 0 ]]; do envs+=("$1"); shift; done
    [[ "${1:-}" == -- ]] && shift
    set +e
    OUTPUT="$(env TEST_UID="${TEST_UID:-$EUID}" "${envs[@]}" \
               bash -c "$(cat "$PREAMBLE" "$LIB")"$'\n'"$1" 2>&1)"; RC=$?
    set -e
}
fetch_dirs() { # bundle work directories that exist right now
    local n=0 d
    for d in /var/tmp/quantum-agent-fetch.* "$TMPDIR"/quantum-agent-fetch.*; do
        [[ -d "$d" ]] && n=$((n + 1))
    done
    printf '%s' "$n"
}
BASE_FETCH_DIRS="$(fetch_dirs)"
assert_no_leftovers() {
    if [[ "$(fetch_dirs)" == "$BASE_FETCH_DIRS" ]] \
       && ! compgen -G "$TMPDIR/quantum-agent-install.*" >/dev/null \
       && ! compgen -G "$TMPDIR/quantum-verify.*" >/dev/null; then
        ok "$1"
    else
        fail "$1" "a staged copy, a verify file or a bundle work directory was left behind"
    fi
}

# ===========================================================================
echo "# release resolution"
lib_run -- 'release_newest'
assert_rc 0 "the feed answers → its newest tag"; assert_has "…a pre-release is not skipped" "$VER"
lib_run FAIL_URLS=releases.atom -- 'release_newest'
assert_rc 0 "a filtered feed → the raw marker"; assert_has "…which is used as it is" "v9.0.0-fixture"
lib_run "FAIL_URLS=releases.atom latest-release.txt" -- 'release_newest'
assert_has "feed and marker filtered → the API" "$VER"
lib_run "FAIL_URLS=releases.atom latest-release.txt api.github.com" -- 'release_newest'
assert_rc 1 "all three probes filtered → no version, no guess"

echo "# signed-bundle chain"
dest="$WORK/dest"; rm -f "$dest"
lib_run -- "arch_tag() { printf amd64; }; fetch_bundle_binary '$dest'"
assert_rc 0 "a valid signed bundle yields the agent binary"
assert_same "…the bundle's own amd64 agent, byte for byte" "$dest" "$REL/tree/bin/quantum-agent-linux-amd64"
assert_has "…and every link of the chain is reported" "ed25519 signature against the pinned release key"
assert_no_leftovers "no work directory stays behind after a good fetch"

v="$(variant bad-hash)"; sed -i 's/^[0-9a-f]/f/' "$v/SHA256SUMS"
rm -f "$dest"; lib_run "ORIGIN=$v" -- "arch_tag() { printf amd64; }; fetch_bundle_binary '$dest'"
assert_rc 1 "an altered SHA256SUMS (bundle hash mismatch) is fatal"; assert_has "…and says so" "bundle sha256 MISMATCH"
assert_true "…nothing is written" "" dest_absent
assert_no_leftovers "no work directory stays behind after a hash mismatch"

v="$(variant bad-signature)"; printf '\0' >> "$v/SHA256SUMS.sig"
rm -f "$dest"; lib_run "ORIGIN=$v" -- "arch_tag() { printf amd64; }; fetch_bundle_binary '$dest'"
assert_rc 1 "a corrupted signature is fatal"; assert_has "…and says so" "release signature FAILED"
assert_true "…nothing is written" "" dest_absent
assert_no_leftovers "no work directory stays behind after a bad signature"

v="$(variant other-key)"; openssl genpkey -algorithm ed25519 -out "$v/other.pem" 2>/dev/null
rm -f "$dest"; lib_run "ORIGIN=$v" -- \
    "SIGNING_KEY=\"\$(openssl pkey -in '$v/other.pem' -pubout)\"; arch_tag() { printf amd64; }; fetch_bundle_binary '$dest'"
assert_rc 1 "a signature by any other key is fatal"; assert_has "…and says so" "release signature FAILED"

v="$(variant missing-entry)"; sed -i '/quantum-agent-linux-amd64$/d' "$REL/tree/bin/checksums.txt"
build_zip "$v/$BUNDLE.zip"; relist "$v"
( cd "$REL/tree/bin" && sha256sum quantum-agent-linux-amd64 quantum-agent-linux-arm64 > checksums.txt )
rm -f "$dest"; lib_run "ORIGIN=$v" -- "arch_tag() { printf amd64; }; fetch_bundle_binary '$dest'"
assert_rc 1 "a bundle without a checksum line for this architecture is fatal"
assert_has "…and says so" "has no entry for quantum-agent-linux-amd64"

v="$(variant tampered-binary)"
build_zip "$v/$BUNDLE.zip" "$(printf 't%.0s' $(seq 65536))"; relist "$v"
rm -f "$dest"; lib_run "ORIGIN=$v" -- "arch_tag() { printf amd64; }; fetch_bundle_binary '$dest'"
assert_rc 1 "a swapped agent binary is fatal — even inside a correctly signed bundle"
assert_has "…and says so" "checksum mismatch for quantum-agent-linux-amd64"

for asset in "$BUNDLE.zip" SHA256SUMS SHA256SUMS.sig; do
    v="$(variant "net-${asset//[^A-Za-z0-9]/-}")"
    rm -f "$dest"
    lib_run "ORIGIN=$v" "FAIL_URLS=$asset" -- "arch_tag() { printf amd64; }; fetch_bundle_binary '$dest'"
    assert_rc 1 "a network failure on $asset is an error"
    assert_has "…and says so" "nothing was installed"
    assert_true "…nothing is written" "" dest_absent
done
assert_no_leftovers "no work directory stays behind after network failures"

rm -f "$dest"; lib_run -- "have() { [[ \$1 == unzip ]] && return 1; command -v \"\$1\" >/dev/null 2>&1; }
arch_tag() { printf amd64; }; fetch_bundle_binary '$dest'"
assert_rc 0 "python3 reads the bundle when unzip is missing"
assert_same "…and extracts the same binary" "$dest" "$REL/tree/bin/quantum-agent-linux-amd64"
rm -f "$dest"; lib_run -- "have() { [[ \$1 == unzip || \$1 == python3 ]] && return 1; command -v \"\$1\" >/dev/null 2>&1; }
arch_tag() { printf amd64; }; fetch_bundle_binary '$dest'"
assert_rc 1 "without unzip and python3 the bundle is not read"; assert_has "…and says so" "need unzip or python3"

echo "# fetch_binary: what install and --upgrade call"
rm -f "$dest"; lib_run -- "VERSION=latest; arch_tag() { printf amd64; }; fetch_binary '$dest'"
assert_rc 0 "VERSION=latest resolves the newest release and installs"
assert_same "…the bundle's agent binary" "$dest" "$REL/tree/bin/quantum-agent-linux-amd64"
lib_run -- "arch_tag() { printf amd64; }; VERSION=bogus; fetch_binary '$dest'"
assert_rc 1 "a malformed --version is refused"; assert_has "…and says so" "bad version: bogus"
localbin="$WORK/local-agent"; cp "$REL/tree/bin/quantum-agent-linux-arm64" "$localbin"
sum="$(sha256sum "$localbin" | awk '{print $1}')"
rm -f "$dest"; lib_run -- "BINARY='$localbin' CHECKSUM='$sum'; arch_tag() { printf amd64; }; fetch_binary '$dest'"
assert_rc 0 "--binary with its --checksum still installs (the offline path)"
assert_same "…unchanged" "$dest" "$localbin"
rm -f "$dest"; lib_run -- "BINARY='$localbin' CHECKSUM='0000000000000000000000000000000000000000000000000000000000000000'
fetch_binary '$dest'"
assert_rc 1 "a wrong --checksum is refused"; assert_has "…and says so" "checksum mismatch"

# ===========================================================================
help_ends_cleanly() { [[ "${OUTPUT##*$'\n'}" == "here." ]]; }
sudo_not_called() { [[ ! -e "$SUDO_LOG" ]]; }
no_new_request() { [[ "$(wc -l < "$LOG")" == "$log_before" ]]; }
pipe_of() { [[ -f "$1" ]] && tr '\n' '|' < "$1"; printf '\n'; }   # a log, for failure details
sudo_argv_intact() {
    [[ "$(sed -n '1,2p' "$SUDO_LOG" | tr '\n' ' ')" == "-- bash " ]] || return 1
    staged="$(sed -n '3p' "$SUDO_LOG")"
    [[ "$staged" == "$TMPDIR"/quantum-agent-install.*/install-agent.sh ]] || return 1
    [[ "$(sed -n '4,5p' "$SUDO_LOG" | tr '\n' ' ')" == "--staged-copy $(dirname "$staged") " ]] || return 1
    [[ "$(tr '\n' ' ' < "$SUDO_LOG" | sed "s|$staged|STAGED|g")" \
       == "-- bash STAGED --staged-copy $(dirname "$staged") --server https://panel.example.test/base --token tok-fixture " ]]
}
staged_copy_removed() { [[ -n "$staged" && ! -e "$(dirname "$staged")" ]]; }
env_token_handed_over() {
    [[ "$(tr '\n' '|' < "$SUDO_LOG")" == *'|--token|env-tok-fixture|' && "$OUTPUT" != *env-tok-fixture* ]]
}
explicit_token_wins() {
    [[ "$(grep -cx -- '--token' "$SUDO_LOG")" == 1 && "$OUTPUT" != *env-tok-fixture* ]] || return 1
    [[ "$(tr '\n' '|' < "$SUDO_LOG")" == *'--token|arg-tok-fixture|'* ]]
}
token_on_the_command_line_only() {
    [[ "$(cat "$SUDO_LOG" "$SUDO_COPY" "$LOG" 2>/dev/null | grep -c 'tok-fixture')" == 1 ]]
}
fetched_from_the_canonical_address() {
    [[ -f "$LOG" ]] && grep -q '^https://raw.githubusercontent.com/Dark-modem/quantum-agent/main/install-agent.sh$' "$LOG"
}
staged_dir_gone() { [[ ! -e "$d" ]]; }
foreign_file_stays() { [[ -f "$d/keep" && ! -e "$d/install-agent.sh" ]]; }
foreign_dir_untouched() { [[ -f "$foreign/keep" ]]; }

run() { # "VAR=value …" -- args… — runs the script under test; sets OUTPUT and RC
    local assigns="$1"; shift
    [[ "${1:-}" == -- ]] && shift
    rm -f "$SUDO_LOG" "$SUDO_COPY"
    set +e
    OUTPUT="$(env TEST_UID=1000 $assigns /bin/bash "$UNDER" "$@" 2>&1)"; RC=$?
    set -e
}
run_piped() { # "VAR=value …", args… — `bash <(curl …)` has $0 as a pipe: reproduced with <(cat)
    local assigns="$1"; shift
    rm -f "$SUDO_LOG" "$SUDO_COPY"
    set +e
    OUTPUT="$(env TEST_UID=1000 $assigns bash -c 'bash <(cat "$1") "${@:2}"' _ "$UNDER" "$@" 2>&1)"; RC=$?
    set -e
}
SERVER_ARGS=(--server https://panel.example.test/base)

OUTPUT="$(bash "$UNDER" --script-version 2>&1)"; RC=$?
assert_rc 0 "--script-version exits 0"
assert_has "…and names itself and its version" "install-agent.sh v1.3.0"
OUTPUT="$(bash "$UNDER" --help 2>&1)"; RC=$?
assert_rc 0 "--help exits 0"
assert_has "…shows the one-liner" \
    "bash <(curl -fsSL https://raw.githubusercontent.com/Dark-modem/quantum-agent/main/install-agent.sh)"
assert_true "…and ends with the last line of its header" "$OUTPUT" help_ends_cleanly

run "" -- --verify-only
assert_rc 0 "verify-only without --binary works for a normal user"
assert_has "…verifies the newest release's agent binary" "of $VER = "
assert_true "…and never asks for sudo" "$(pipe_of "$SUDO_LOG")" sudo_not_called
assert_no_leftovers "…and leaves nothing behind"
run "" -- --verify-only --version bogus
assert_rc 1 "verify-only with a malformed --version is refused"
assert_has "…and says so" "bad version: bogus"

offline="$WORK/offline"; head -c 2048 /dev/urandom > "$offline"
log_before="$(wc -l < "$LOG")"
run "" -- --verify-only --binary "$offline" --checksum "$(sha256sum "$offline" | awk '{print $1}')"
assert_rc 0 "verify-only --binary checks local bytes offline"
assert_true "…without any network request" "$(tail -n 3 "$LOG")" no_new_request

run "SUDO_RC=42" -- "${SERVER_ARGS[@]}" --token tok-fixture
assert_rc 42 "a normal user's install is re-run under sudo and returns its exit code"
assert_true "…from a private copy, with every argument handed over unchanged" \
            "$(pipe_of "$SUDO_LOG")" sudo_argv_intact
assert_same "…the copy is byte-identical to the script that was run" "$SUDO_COPY" "$UNDER"
assert_true "…and the copy is removed afterwards" "$staged" staged_copy_removed

run "QUANTUM_ENROLL_TOKEN=env-tok-fixture" -- "${SERVER_ARGS[@]}"
assert_true "a token given through the environment is handed to the re-run" \
            "$(pipe_of "$SUDO_LOG")" env_token_handed_over
assert_lacks "…and never printed" "env-tok-fixture"
run "QUANTUM_ENROLL_TOKEN=env-tok-fixture" -- "${SERVER_ARGS[@]}" --token arg-tok-fixture
assert_true "an explicit --token wins; the environment token is neither added nor printed" \
            "$(pipe_of "$SUDO_LOG") $OUTPUT" explicit_token_wins
assert_true "…and the command line is the only place the token appears" \
            "$(grep -c 'tok-fixture' "$SUDO_LOG" "$SUDO_COPY" "$LOG" 2>/dev/null | tr '\n' ' ')" \
            token_on_the_command_line_only

rm -f "$LOG"
run_piped "" "${SERVER_ARGS[@]}" --token tok-fixture
assert_rc 0 "the bash <(curl …) form reaches sudo too"
assert_same "…with a complete copy of the script (there \$0 is a pipe, so it is fetched again)" "$SUDO_COPY" "$UNDER"
assert_true "…from the canonical address" "$(pipe_of "$LOG")" fetched_from_the_canonical_address

run "PATH=$MOCK/nosudo" -- "${SERVER_ARGS[@]}" --token tok-fixture
assert_rc 1 "without sudo the script stops"
assert_has "…and says so" "not root and no sudo available"
assert_lacks "…without printing the token" "tok-fixture"

run "" -- --token tok-fixture
assert_rc 1 "a missing --server is refused before sudo is involved"
assert_has "…and says so" "--server is required"
assert_true "…sudo was not called" "$(pipe_of "$SUDO_LOG")" sudo_not_called

d="$(mktemp -d "$TMPDIR/quantum-agent-install.XXXXXX")"; cp "$UNDER" "$d/install-agent.sh"
run "TEST_UID=0" -- --staged-copy "$d" --verify-only
assert_rc 0 "as root, the re-run verifies the bundle"
assert_true "…and removes the copy it was re-run from" "$d" staged_dir_gone
d="$(mktemp -d "$TMPDIR/quantum-agent-install.XXXXXX")"
cp "$UNDER" "$d/install-agent.sh"; printf 'keep\n' > "$d/keep"
run "TEST_UID=0" -- --staged-copy "$d" --verify-only
assert_rc 0 "a staged directory that holds a foreign file is handled"
assert_true "…only the staged script goes; the foreign file stays" "$(ls "$d" 2>/dev/null)" foreign_file_stays
rm -rf -- "$d"
foreign="$WORK/foreign"; mkdir -p "$foreign"; printf 'keep\n' > "$foreign/keep"
run "TEST_UID=0" -- --staged-copy "$foreign" --verify-only
assert_rc 1 "--staged-copy refuses a directory this installer did not stage"
assert_has "…and says so" "refusing --staged-copy"
assert_true "…and leaves it untouched" "" foreign_dir_untouched
assert_no_leftovers "nothing stays behind after the whole run"

# ===========================================================================
echo "# the pin itself"
pinned="$(awk "/^SIGNING_KEY='/{p = 1; next} /^-----END PUBLIC KEY-----'/{p = 0} p" "$SCRIPT")"
# fp = sha256 of the key's DER encoding (no text parsing involved).
fp="$(printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$pinned" \
      | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print $1}')"
# The public release key as published with alpha.20 and alpha.29 (both
# releases ship the same signing-public.pem). Changing the pin in the
# script must be a conscious decision: update this value with it.
if [[ "$fp" == "66fec7fd4eeaaefd5881a6af8a23eece644cfe74d83093f975c37fa6a16ab40e" ]]; then
    ok "the pinned key is the published release signing key"
else
    fail "the pinned key is the published release signing key" "$fp"
fi

printf '\n%s passed, %s failed\n' "$PASSED" "$FAILED"
[[ $FAILED -eq 0 ]]
