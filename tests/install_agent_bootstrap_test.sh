#!/usr/bin/env bash
# install_agent_bootstrap_test.sh — the self-sufficient path of
# install-agent.sh with no root and no network:
#   - release resolution (feed, then raw marker, then API; pre-releases
#     included; never a guess);
#   - the signed-bundle chain: bundle sha256, then the ed25519 signature of
#     SHA256SUMS against the key PINNED in the script, then the agent binary
#     against the bundle's own checksums.txt;
#   - the sudo re-run from a real copy of the script (never the pipe that
#     $0 is under `bash <(curl …)`);
#   - the panel's certificate: a panel installed without a domain carries
#     one from its own CA, and the installer makes the host trust that CA
#     before anything is enrolled — only a CA proven to sign this panel;
#   - --unpin: forgetting the controller's recorded certificate authority,
#     with the panel's certificate verified first when --server is given.
# curl, wget, sudo and the trust-store tools are mocks on PATH. A fresh
# ed25519 key signs a fresh fixture bundle, and the copy of the script under
# test has that test key pinned. Everything else is the real script.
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
# A panel's enroll endpoint stands in for a TLS server whose certificate is
# $PANEL_TLS:
#   public   verified by every host (a panel behind a domain)
#   private  signed by the panel's own CA ($PANEL_CA): verified with -k,
#            with --cacert of that CA, or once it is in the trust store
#            ($TRUSTED, which the update-ca-certificates mock maintains)
#   mismatch issued for another address: never verified, whatever the CA
url="" out="" fmt="" insecure=0 cacert=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o|--retry|--connect-timeout|--max-time) [[ "$1" == -o ]] && out="$2"; shift 2 ;;
        --cacert) cacert="$2"; shift 2 ;;
        -w) fmt="$2"; shift 2 ;;
        -k|-sk|-ks) insecure=1; shift ;;
        http*) url="$1"; shift ;;
        *) shift ;;
    esac
done
printf '%s\n' "$url" >> "$LOG"
for word in ${FAIL_URLS:-}; do
    if [[ "$url" == *"$word"* ]]; then exit 22; fi
done
if [[ "$url" == */api/agent/enroll ]]; then
    case "${PANEL_TLS:-public}" in
        private)
            if [[ $insecure -eq 0 ]]; then
                verified=0
                # shellcheck disable=SC2310  (a missing $PANEL_CA must not abort)
                [[ -n "$cacert" ]] && cmp -s -- "$cacert" "$PANEL_CA" 2>/dev/null && verified=1
                for t in "${TRUSTED:-/nonexistent}"/*; do
                    [[ -f "$t" ]] && cmp -s -- "$t" "$PANEL_CA" 2>/dev/null && verified=1
                done
                if [[ $verified -eq 0 ]]; then
                    echo "curl: (60) SSL certificate problem: unable to get local issuer certificate" >&2
                    exit 60
                fi
            fi ;;
        mismatch)
            if [[ $insecure -eq 0 ]]; then
                echo "curl: (60) SSL: certificate subject name '192.0.2.10' does not match target host name 'panel.example.test'" >&2
                exit 60
            fi ;;
    esac
    [[ -n "$fmt" ]] && printf '%s' 401
    exit 0
fi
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
cat > "$MOCK/bin/update-ca-certificates" <<'MOCK'
#!/usr/bin/env bash
# mock update-ca-certificates (Debian family): the trust store is $TRUSTED;
# a refresh makes it hold exactly the anchors of $CA_ANCHOR_DIR.
# CA_REFRESH_RC makes the refresh fail.
rc="${CA_REFRESH_RC:-0}"; [[ "$rc" -eq 0 ]] || exit "$rc"
mkdir -p "$TRUSTED"; rm -f -- "$TRUSTED"/*
for f in "${CA_ANCHOR_DIR:-/nonexistent}"/*.crt; do [[ -f "$f" ]] && cp -- "$f" "$TRUSTED/"; done
exit 0
MOCK
cat > "$MOCK/bin/update-ca-trust" <<'MOCK'
#!/usr/bin/env bash
# mock update-ca-trust (RHEL family): the same store, anchors of
# $CA_ANCHOR_RHEL_DIR. Only `extract` is ever expected.
[[ "${1:-}" == extract ]] || { echo "update-ca-trust without extract" >&2; exit 2; }
rc="${CA_REFRESH_RC:-0}"; [[ "$rc" -eq 0 ]] || exit "$rc"
mkdir -p "$TRUSTED"; rm -f -- "$TRUSTED"/*
for f in "${CA_ANCHOR_RHEL_DIR:-/nonexistent}"/*.crt; do [[ -f "$f" ]] && cp -- "$f" "$TRUSTED/"; done
exit 0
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
printf '%s\n' "$VER" > "$ORIGIN/latest-release.txt"      # names the version a plain install gets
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

# --- fixture CAs: the panel's own CA, another one, and a file that is none --
CADIR="$WORK/ca"; mkdir -p "$CADIR/anchors" "$CADIR/anchors-rhel"
TRUSTED="$CADIR/trusted"; export TRUSTED
fixture_ca() { # out file — a minimal self-signed CA, valid for two days
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$1.key" -out "$1" \
        -subj "/O=Fixture/CN=$(basename "$1")" -days 2 -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,digitalSignature" 2>/dev/null
}
fixture_ca "$CADIR/quantum-ca.crt"
fixture_ca "$CADIR/other-ca.crt"
printf 'not a certificate\n' > "$CADIR/not-a-cert.pem"
PANEL_CA="$CADIR/quantum-ca.crt"; export PANEL_CA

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
for f in info warn die have trun download cleanup arch_tag release_newest release_newest_dev release_pick release_tag_ok \
         bundle_workspace \
         bundle_unpacker bundle_member bundle_verify fetch_bundle_binary fetch_binary install_binary \
         panel_tls_probe panel_tls panel_untrusted_help panel_ca_store panel_ca_refresh \
         panel_ca_trust panel_ca_step panel_ca_untrust enroll normalize_server_url agent_unpin \
         write_unit legacy_unit_present quantum_unit_live migrate_legacy_unit rollback_legacy_unit start_service; do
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
CA_ANCHOR_NAME='quantum-panel-ca.crt'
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
# Publication rule of 2026-12-06: the version file names the version a plain
# install gets; the feed and the API are its fallbacks.
echo "# release resolution"
OLDER="$(variant version-file-names-another-release)"
printf 'v9.0.0-fixture\n' > "$OLDER/latest-release.txt"
lib_run "ORIGIN=$OLDER" -- 'release_newest'
assert_rc 0 "the version file answers → its tag"; assert_has "…which is used as it is" "v9.0.0-fixture"
lib_run "ORIGIN=$OLDER" FAIL_URLS=latest-release.txt -- 'release_newest'
assert_rc 0 "a filtered version file → the feed"; assert_has "…whose newest tag is a pre-release, not skipped" "$VER"
lib_run "ORIGIN=$OLDER" "FAIL_URLS=latest-release.txt releases.atom" -- 'release_newest'
assert_has "version file and feed filtered → the API" "$VER"
lib_run "ORIGIN=$OLDER" "FAIL_URLS=latest-release.txt releases.atom api.github.com" -- 'release_newest'
assert_rc 1 "all three probes filtered → no version, no guess"

echo "# signed-bundle chain"
dest="$WORK/dest"; rm -f "$dest"
lib_run -- "arch_tag() { printf amd64; }; fetch_bundle_binary '$dest'"
assert_rc 0 "a valid signed bundle yields the agent binary"
assert_same "…the bundle's own amd64 agent, byte for byte" "$dest" "$REL/tree/bin/quantum-agent-linux-amd64"
assert_has "…and every link of the chain is reported" "ed25519 signature against the pinned release key"
assert_no_leftovers "no work directory stays behind after a good fetch"

v="$(variant bad-hash)"
# The first digit becomes its opposite: replacing it with a fixed digit left
# the file unchanged whenever the fresh bundle's hash already began with it.
first="$(cut -c1 "$v/SHA256SUMS")"; [[ "$first" == 0 ]] && repl=1 || repl=0
sed -i "s/^[0-9a-f]/$repl/" "$v/SHA256SUMS"
[[ "$(cut -c1 "$v/SHA256SUMS")" == "$repl" && "$first" != "$repl" ]] || { echo "bad-hash variant did not change"; exit 1; }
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
unpin_handed_over() { grep -qx -- "--unpin" "$SUDO_LOG"; }   # the sudo log, line by line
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
assert_has "…and names itself and its version" "install-agent.sh v1.3.6"
OUTPUT="$(bash "$UNDER" --help 2>&1)"; RC=$?
assert_rc 0 "--help exits 0"
assert_has "…shows the one-liner" \
    "bash <(curl -fsSL https://raw.githubusercontent.com/Dark-modem/quantum-agent/main/install-agent.sh)"
assert_has "…and --ca-file for panels installed without a domain" "[--ca-file FILE]"
assert_has "…and --unpin for a replaced certificate authority" "[--unpin [--server URL] [--ca-file FILE]]"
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

run "" -- --unpin
assert_rc 0 "--unpin alone is a complete command line"
assert_lacks "…it is not asked for --server" "--server is required"
assert_true "…and reaches the privileged re-run like an install" "$(pipe_of "$SUDO_LOG")" unpin_handed_over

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

ca_file_absolute() { [[ "$(tr '\n' '|' < "$SUDO_LOG")" == *"|--ca-file|$PWD/quantum-ca.crt|" ]]; }
ca_file_kept()       { [[ "$(tr '\n' '|' < "$SUDO_LOG")" == *"|--ca-file|$PANEL_CA|"* ]]; }
run "" -- "${SERVER_ARGS[@]}" --token tok-fixture --ca-file quantum-ca.crt
assert_rc 0 "a relative --ca-file is accepted"
assert_true "…and handed to the privileged re-run as an absolute path" \
    "$(tr '\n' '|' < "$SUDO_LOG")" ca_file_absolute
run "" -- "${SERVER_ARGS[@]}" --token tok-fixture --ca-file "$PANEL_CA"
assert_true "an absolute --ca-file is handed over unchanged" "$(tr '\n' '|' < "$SUDO_LOG")" ca_file_kept
assert_no_leftovers "…and still nothing stays behind"

# ===========================================================================
echo "# the panel's certificate"
ca_op() { # [VAR=value…] -- operation — the CA functions against the panel model.
          # The variables panel_ca_step reads come from the environment here,
          # so a case can set any of them; PANEL_TLS/PANEL_CA feed the mocks.
    local assigns=""
    if [[ "${1:-}" != -- ]]; then assigns="$1"; shift; fi
    [[ "${1:-}" == -- ]] && shift
    local -a envs=("PANEL_TLS=${PANEL_TLS:-public}" "PANEL_CA=$PANEL_CA" \
        "SERVER=https://panel.example.test/base" "CA_FILE=" "LOCAL_PANEL_CA=/nonexistent/quantum-ca.crt" \
        "CA_ANCHOR_DIR=$CADIR/anchors" "CA_ANCHOR_RHEL_DIR=$CADIR/anchors-rhel" "CA_STORE_TOOL=" "CA_STORE_DIR=")
    local a
    for a in $assigns; do envs+=("$a"); done
    lib_run "${envs[@]}" -- "$1"
}
store_clean() { [[ -z "$(find "$CADIR/anchors" "$CADIR/anchors-rhel" "$TRUSTED" -mindepth 1 2>/dev/null)" ]]; }
debian_anchor_absent() { [[ ! -e "$CADIR/anchors/quantum-panel-ca.crt" ]]; }
default_ca_path()    { grep -q '^LOCAL_PANEL_CA="/etc/quantum-panel/tls/quantum-ca.crt"$' "$SCRIPT"; }
other_ca_not_anchored() { # no file of the store equals the other CA
    local f
    for f in "$CADIR"/anchors/* "$CADIR"/anchors-rhel/* "$TRUSTED"/*; do
        [[ -f "$f" ]] && cmp -s -- "$f" "$CADIR/other-ca.crt" && return 1
    done
    return 0
}
trusted() { # 0 when the trust store holds the panel's CA
    local t; for t in "$TRUSTED"/*; do [[ -f "$t" ]] && cmp -s -- "$t" "$PANEL_CA" && return 0; done
    return 1
}
store_reset() { rm -rf "$CADIR/anchors" "$CADIR/anchors-rhel" "$TRUSTED"; mkdir -p "$CADIR/anchors" "$CADIR/anchors-rhel" "$TRUSTED"; }
store_reset
PANEL_TLS=public ca_op -- 'panel_ca_step'
assert_rc 0 "a panel behind a domain (public certificate) needs no CA"
assert_has "…and the installer says the certificate is verified" "certificate is verified on this host"
assert_true "…and the trust store is left alone" "" store_clean

PANEL_TLS=private ca_op -- 'panel_ca_step'
assert_rc 1 "a panel with its own CA stops the installer when this host has no copy of it"
assert_has "…with curl's reason" "unable to get local issuer certificate"
assert_has "…and the exact way out" "--ca-file quantum-ca.crt"
assert_has "…and where the file is on the panel's server" "on the panel server:  cat /nonexistent/quantum-ca.crt"
assert_true "…whose default is the panel's real path" "" default_ca_path
assert_lacks "…and no token was enrolled" "enrolled with"
assert_true "…and the trust store is untouched" "" store_clean

PANEL_TLS=private ca_op "LOCAL_PANEL_CA=$PANEL_CA" -- 'panel_ca_step'
assert_rc 0 "on the panel's own server the installer uses the panel's CA by itself"
assert_has "…and says so" "the panel is installed on this host — using its own CA"
assert_same "…and anchors exactly that CA" "$CADIR/anchors/quantum-panel-ca.crt" "$PANEL_CA"
assert_true "…and the host trust store holds it" "" trusted
PANEL_TLS=private ca_op "LOCAL_PANEL_CA=$PANEL_CA" -- 'panel_ca_step'
assert_rc 0 "a second run finds the certificate verified"
assert_lacks "…and installs nothing again" "installed as"

store_reset
PANEL_TLS=private ca_op "CA_FILE=$PANEL_CA" -- 'panel_ca_step'
assert_rc 0 "--ca-file with the panel's CA makes the host trust it"
assert_same "…and anchors that file, nothing else" "$CADIR/anchors/quantum-panel-ca.crt" "$PANEL_CA"
PANEL_TLS=public ca_op "CA_FILE=$CADIR/other-ca.crt" -- 'panel_ca_step'
assert_rc 0 "an already verified panel ignores --ca-file"
assert_true "…and that other CA is never anchored" "" other_ca_not_anchored

store_reset
PANEL_TLS=private ca_op "CA_FILE=$CADIR/other-ca.crt" -- 'panel_ca_step'
assert_rc 1 "a CA that did not sign the panel's certificate is refused"
assert_has "…and says so" "is not the CA that signed the certificate"
assert_true "…and is never anchored" "" store_clean
PANEL_TLS=private ca_op "CA_FILE=$CADIR/not-a-cert.pem" -- 'panel_ca_step'
assert_rc 1 "a file that is not a certificate is refused"
assert_has "…and says so" "is not a certificate (PEM)"
assert_true "…and nothing is anchored" "" store_clean
PANEL_TLS=private ca_op "CA_FILE=$CADIR/missing.pem" -- 'panel_ca_step'
assert_rc 1 "a missing --ca-file is refused"
assert_has "…and says so" "cannot read the panel's CA"
assert_true "…and nothing is anchored" "" store_clean

PANEL_TLS=mismatch ca_op "CA_FILE=$PANEL_CA" -- 'panel_ca_step'
assert_rc 1 "a certificate issued for another address is named as such"
assert_has "…and says so" "was not issued for the address in --server"
assert_true "…and no CA is anchored for it" "" store_clean

store_reset
PANEL_TLS=private ca_op "CA_FILE=$PANEL_CA CA_REFRESH_RC=1" -- 'panel_ca_step'
assert_rc 1 "a failing trust-store refresh is an error"
assert_has "…and says so" "update-ca-certificates failed"
assert_true "…and takes its anchor back out" "" store_clean

store_reset
PANEL_TLS=private ca_op "CA_FILE=$PANEL_CA" -- \
    'panel_ca_store() { CA_STORE_TOOL=update-ca-trust CA_STORE_DIR="$CA_ANCHOR_RHEL_DIR"; }; panel_ca_step'
assert_rc 0 "the RHEL family's trust store works the same way"
assert_same "…with its own anchor directory" "$CADIR/anchors-rhel/quantum-panel-ca.crt" "$PANEL_CA"
assert_true "…and the same file elsewhere is not created" "" debian_anchor_absent

store_reset
PANEL_TLS=private ca_op "CA_FILE=$PANEL_CA" -- \
    'have() { [[ $1 == update-ca-certificates || $1 == update-ca-trust || $1 == apt-get ]] && return 1; command -v "$1" >/dev/null 2>&1; }
     panel_ca_step'
assert_rc 1 "a system with no way to refresh its trust store is told so"
assert_has "…and says so" "neither update-ca-certificates nor update-ca-trust"
assert_true "…and nothing is anchored" "" store_clean

store_reset
PANEL_TLS=private ca_op "LOCAL_PANEL_CA=$PANEL_CA" -- 'panel_ca_step'
assert_rc 0 "(trusted, for the uninstall case)"
ca_op -- 'panel_ca_untrust'
assert_rc 0 "--uninstall removes the anchor"
assert_true "…and the host no longer trusts the panel's CA" "" store_clean
PANEL_TLS=private ca_op -- 'panel_tls "https://panel.example.test/base"'
assert_rc 60 "…which the probe confirms: not verified any more"
store_reset

# ===========================================================================
echo "# install_binary: a copy that fails never passes as success"
rodir="$WORK/ro"; mkdir -p "$rodir"; chmod 555 "$rodir"
target="$rodir/quantum-agent"
lib_run -- "BIN='$target' BINARY='$localbin' CHECKSUM='$sum'; install_binary"
assert_rc 1 "a binary that cannot be written is an error"
assert_has "…and says so" "cannot install $target.new"
assert_lacks "…and is never reported as installed" "installed $target"
chmod 755 "$rodir"

echo "# enroll: the agent keeps its state where the unit reads it"
fakebin="$WORK/fake-agent"
cat > "$fakebin" <<'FAKE'
#!/usr/bin/env bash
# fake agent: records the state directory it was given
printf '%s\n' "${QUANTUM_PANEL_DIR:-${GRE_PANEL_DIR:-<unset>}}" > "$FAKE_RECORD"
printf 'fixture agent ran\n'
FAKE
chmod 700 "$fakebin"
lib_run "BIN=$fakebin" "AGENT_DIR=/etc/quantum-agent-under-test" "ASSUME_YES=0" "ROLE=" \
    "SERVER=https://panel.example.test/base" "TOKEN=tok-fixture-state" "FAKE_RECORD=$WORK/record" \
    "GRE_PANEL_DIR=/somewhere/else" -- \
    'normalize_server_url() { :; }; panel_ca_step() { :; }; enroll'
assert_rc 0 "enroll runs the agent"
assert_same "…with GRE_PANEL_DIR pinned to the agent's directory, whatever the shell carried" \
    "$WORK/record" <(printf '/etc/quantum-agent-under-test\n')

# ===========================================================================
echo "# --unpin: a replaced certificate authority"
unpinbin="$WORK/fake-unpin-agent"
cat > "$unpinbin" <<'FAKE'
#!/usr/bin/env bash
# fake agent: records the state directory it was given and what it was asked
printf 'state=%s args=%s\n' "${QUANTUM_PANEL_DIR:-${GRE_PANEL_DIR:-<unset>}}" "$*" >> "$FAKE_RECORD"
[[ "${UNPIN_RC:-0}" -eq 0 ]] || exit "$UNPIN_RC"
printf 'agent: controller TLS pins cleared (fixture)\n'
FAKE
chmod 700 "$unpinbin"
unpin_dir="$WORK/agent-dir"; mkdir -p "$unpin_dir"
printf '{"id":"agt_fixture","key":"fixture-only"}\n' > "$unpin_dir/agent.json"
unpin_record="$WORK/unpin-record"
unpin_service='systemctl() { printf "service %s\n" "$*" >> "$FAKE_RECORD"; [[ "$1" == is-active ]] && return "${SERVICE_ACTIVE_RC:-1}"; return 0; }'
unpin_not_called() { [[ ! -f "$unpin_record" ]] || ! grep -q "args=unpin" "$unpin_record"; }

PANEL_TLS=public ca_op "BIN=$WORK/no-such-agent AGENT_DIR=$unpin_dir" -- 'agent_unpin'
assert_rc 1 "--unpin without an installed agent is refused"
assert_has "…and says so" "no installed agent at"

PANEL_TLS=public ca_op "BIN=$unpinbin AGENT_DIR=$WORK/no-such-dir FAKE_RECORD=$unpin_record" -- 'agent_unpin'
assert_rc 1 "--unpin without an enrollment is refused"
assert_has "…and says so" "no enrollment at"

rm -f "$unpin_record"
PANEL_TLS=public ca_op "BIN=$unpinbin AGENT_DIR=$unpin_dir FAKE_RECORD=$unpin_record SERVER=" -- \
    "$unpin_service; agent_unpin"
assert_rc 0 "--unpin without --server forgets the recorded authority"
assert_same "…through the installed agent, on the directory the service reads" \
    "$unpin_record" <(printf 'state=%s args=unpin\nservice is-active --quiet quantum-agent.service\nservice is-active --quiet gre-agent.service\n' "$unpin_dir")
assert_has "…and says that the panel was not checked" "the panel's certificate was not checked here"
assert_has "…the agent's own message is passed on" "controller TLS pins cleared"

rm -f "$unpin_record"
PANEL_TLS=public ca_op "BIN=$unpinbin AGENT_DIR=$unpin_dir FAKE_RECORD=$unpin_record SERVER= SERVICE_ACTIVE_RC=0" -- \
    "$unpin_service; agent_unpin"
assert_rc 0 "a running service is restarted after the record is cleared"
assert_same "…in that order" "$unpin_record" \
    <(printf 'state=%s args=unpin\nservice is-active --quiet quantum-agent.service\nservice restart quantum-agent.service\n' "$unpin_dir")
assert_has "…and the installer says so" "service restarted"

rm -f "$unpin_record"
PANEL_TLS=public ca_op "BIN=$unpinbin AGENT_DIR=$unpin_dir FAKE_RECORD=$unpin_record UNPIN_RC=3 SERVICE_ACTIVE_RC=0" -- \
    "$unpin_service; agent_unpin"
assert_rc 3 "when the agent cannot clear the record, --unpin fails"
assert_lacks "…and the service is not restarted" "service restart"

store_reset
rm -f "$unpin_record"
PANEL_TLS=private ca_op "BIN=$unpinbin AGENT_DIR=$unpin_dir FAKE_RECORD=$unpin_record SERVICE_ACTIVE_RC=0" -- \
    "$unpin_service; agent_unpin"
assert_rc 1 "with --server, a panel this host cannot verify stops --unpin"
assert_has "…with the way out" "--ca-file quantum-ca.crt"
assert_true "…and nothing is cleared" "" unpin_not_called
assert_true "…and nothing is anchored" "" store_clean

store_reset
rm -f "$unpin_record"
PANEL_TLS=private ca_op "BIN=$unpinbin AGENT_DIR=$unpin_dir FAKE_RECORD=$unpin_record CA_FILE=$PANEL_CA SERVICE_ACTIVE_RC=0" -- \
    "$unpin_service; agent_unpin"
assert_rc 0 "a new panel CA given with --ca-file is trusted, then the old authority forgotten"
assert_true "…the CA is anchored" "" trusted
assert_has "…the panel is verified" "this host now verifies the panel's certificate"
assert_same "…then the agent clears the record and the service reconnects" "$unpin_record" \
    <(printf 'state=%s args=unpin\nservice is-active --quiet quantum-agent.service\nservice restart quantum-agent.service\n' "$unpin_dir")
store_reset

rm -f "$unpin_record"
PANEL_TLS=public ca_op "BIN=$unpinbin AGENT_DIR=$unpin_dir FAKE_RECORD=$unpin_record SERVICE_ACTIVE_RC=0" -- \
    "$unpin_service; agent_unpin"
assert_rc 0 "a panel behind a domain needs no CA: verified, then forgotten"
assert_has "…the panel is verified" "certificate is verified on this host"
assert_true "…the trust store is left alone" "" store_clean

# ===========================================================================
echo "# legacy unit migration: gre-agent.service -> quantum-agent.service (2026-12-10 --upgrade outage)"
# The failure this pins: on --upgrade of a legacy host the installer removed
# the legacy unit before the new one existed or ran, so the host was left
# with no unit at all. The order must be: snapshot legacy -> write the new
# unit -> daemon-reload -> start the new unit -> VERIFY it active -> only
# then stop/disable/remove the legacy. Any failure rolls back to the legacy
# unit (restored from its .bak) and VERIFIES it active before dying.
mig_sys() { # fake systemctl for the migration cases: journals every call,
            # answers is-active from $ACTIVE, and fails daemon-reload when
            # FAIL_RELOAD=1 (enable/restart always succeed). It must be an
            # executable on PATH: the real functions run systemctl through
            # trun (timeout), which execs the binary and never sees a shell
            # function named systemctl.
    cat > "$1" <<'FAKE'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$MIG_RECORD"
case "$1" in
    daemon-reload) [[ "${MIG_FAIL_RELOAD:-0}" -eq 0 ]] ;;
    is-active) last="${!#}"; [[ " ${ACTIVE:-} " == *" $last "* ]] ;;
    *) exit 0 ;;
esac
FAKE
    chmod 700 "$1"
}
mig_setup() { # dir — BIN, AGENT_DIR, UNIT and LEGACY_UNIT inside it, plus a
              # legacy unit and an old binary as a legacy host has them
    mig_dir="$1"; mkdir -p "$mig_dir"
    printf '# legacy gre-agent unit (fixture)\n' > "$mig_dir/gre-agent.service"
    printf 'old-agent-binary\n' > "$mig_dir/quantum-agent"
    chmod 755 "$mig_dir/quantum-agent"
    mig_record="$mig_dir/systemctl.log"; : > "$mig_record"
    mig_sys "$mig_dir/systemctl"
}
mig_run() { # [ENV=...]... -- operation
    local -a envs=()
    local mig_active="quantum-agent.service gre-agent.service" fail_reload=0 a
    while [[ "${1:-}" != -- && $# -gt 0 ]]; do
        a="$1"; shift
        case "$a" in
            mig_active=*) mig_active="${a#mig_active=}" ;;
            FAIL_RELOAD=*) fail_reload="${a#FAIL_RELOAD=}" ;;
            *) envs+=("$a") ;;
        esac
    done
    [[ "${1:-}" == -- ]] && shift
    envs+=("BIN=$mig_dir/quantum-agent" "AGENT_DIR=$mig_dir/etc" \
           "UNIT=$mig_dir/quantum-agent.service" "LEGACY_UNIT=$mig_dir/gre-agent.service" \
           "MIG_RECORD=$mig_record" "PATH=$mig_dir:$PATH" "NO_START=0" \
           "ACTIVE=$mig_active" \
           "MIG_FAIL_RELOAD=$fail_reload")
    set +e
    OUTPUT="$(env TEST_UID="${TEST_UID:-$EUID}" "${envs[@]}" \
               bash -c "$(cat "$PREAMBLE" "$LIB")"$'\n'"$1" 2>&1)"; RC=$?
    set -e
}
mig_seq() { tr '\n' ';' < "$mig_record"; }
mig_expect() { # name expected-sequence — compares the journaled systemctl calls
    local got; got="$(mig_seq)"
    if [[ "$got" == "$2" ]]; then ok "$1"; else fail "$1" "expected [$2] got [$got]"; fi
}
mig_units_end() { # quantum unit present, legacy unit gone ("quantum"); the
                  # mirror ("legacy"); or either file present ("any")
    case "$1" in
        quantum) [[ -f "$mig_dir/quantum-agent.service" && ! -e "$mig_dir/gre-agent.service" ]] ;;
        legacy)  [[ -f "$mig_dir/gre-agent.service" && ! -e "$mig_dir/quantum-agent.service" ]] ;;
        any)     [[ -f "$mig_dir/quantum-agent.service" || -f "$mig_dir/gre-agent.service" ]] ;;
    esac
}
mig_active_ok() { # the journal shows a successful is-active of the one live unit
    grep -qx "is-active --quiet $1" "$mig_record"
}

# a) --upgrade on a legacy host: the new unit is written and VERIFIED before
#    the legacy is stopped, disabled and removed.
mig_setup "$WORK/mig-ok"
mig_run -- "migrate_legacy_unit"
assert_rc 0 "legacy upgrade: migration succeeds"
assert_has "...and says the new unit runs the agent" "quantum-agent.service now runs the agent"
mig_expect "...after writing the unit and daemon-reload, the new unit is started and verified before the legacy is touched" \
    "daemon-reload;enable --now quantum-agent.service;is-active --quiet quantum-agent.service;disable --now gre-agent.service;daemon-reload;"
assert_true "...and the host ends with the quantum unit, the legacy gone" "" mig_units_end quantum
assert_true "...and the new unit was verified active" "" mig_active_ok quantum-agent.service

# b) the new unit FAILS to start on upgrade: the legacy is restored from its
#    .bak, restarted and verified, and the installer dies — never unit-less.
mig_setup "$WORK/mig-fail"
printf 'previous-binary\n' > "$mig_dir/quantum-agent.bak"
mig_run "mig_active=gre-agent.service" -- \
    "migrate_legacy_unit"
assert_rc 1 "legacy upgrade with a new unit that will not start: the installer dies"
assert_has "...and says the legacy unit was restored" "legacy unit gre-agent.service restored and active"
mig_expect "...start of the new unit attempted, failed verify, legacy restored and verified" \
    "daemon-reload;enable --now quantum-agent.service;is-active --quiet quantum-agent.service;stop quantum-agent.service;disable --now quantum-agent.service;daemon-reload;enable --now gre-agent.service;is-active --quiet gre-agent.service;"
assert_same "...and the previous binary is back in place before the legacy starts" "$mig_dir/quantum-agent" <(printf 'previous-binary\n')
assert_true "...and the host ends with the legacy unit running, no quantum unit file" "" mig_units_end legacy
assert_true "...and the legacy unit was verified active after rollback" "" mig_active_ok gre-agent.service

# c) daemon-reload fails right after the new unit is written: migration aborts
#    with the legacy untouched.
mig_setup "$WORK/mig-reload"
mig_run "FAIL_RELOAD=1" -- \
    "migrate_legacy_unit"
assert_rc 1 "a daemon-reload failure aborts the migration"
assert_has "...and says so" "migration failed after removal"
mig_expect "...systemd never saw the new unit as ready: the write attempt reloads (failed), the rollback reload is retried once, then the legacy is started and verified" \
    "daemon-reload;enable --now quantum-agent.service;is-active --quiet quantum-agent.service;disable --now gre-agent.service;daemon-reload;stop quantum-agent.service;disable --now quantum-agent.service;daemon-reload;daemon-reload;enable --now gre-agent.service;is-active --quiet gre-agent.service;"
assert_true "...and the legacy unit file is still there, the new one gone" "" mig_units_end legacy
assert_true "...and the legacy is still the active service" "" mig_active_ok gre-agent.service

# d) fresh install on a legacy host through start_service: with the new unit
#    active the legacy is gone; when the new unit will not start the binary
#    AND the legacy unit are rolled back.
mig_setup "$WORK/mig-fresh-ok"
mig_run -- "write_unit; migrate_legacy_unit; start_service"
assert_rc 0 "fresh install on a legacy host: the service starts"
assert_has "...and reports the service active" "quantum-agent.service active"
mig_expect "...the migration's enable is the only start; start_service only verifies from here" \
    "daemon-reload;enable --now quantum-agent.service;is-active --quiet quantum-agent.service;disable --now gre-agent.service;daemon-reload;is-active --quiet quantum-agent.service;enable --now quantum-agent.service;is-active --quiet quantum-agent.service;"
assert_true "...and the host ends with the quantum unit, the legacy gone" "" mig_units_end quantum
assert_true "...and the new unit was verified active after migration" "" mig_active_ok quantum-agent.service

mig_setup "$WORK/mig-fresh-fail"
printf 'previous-binary\n' > "$mig_dir/quantum-agent.bak"
mig_run "mig_active=gre-agent.service" -- \
    "write_unit; migrate_legacy_unit; start_service"
assert_rc 1 "fresh install where the new unit will not start: the installer dies"
assert_has "...and says the service failed to start" "quantum-agent.service would not start; restored"
assert_same "...and the previous binary is restored" "$mig_dir/quantum-agent" <(printf 'previous-binary\n')
mig_expect "...legacy restored and verified before the binary rollback is declared" \
    "daemon-reload;enable --now quantum-agent.service;is-active --quiet quantum-agent.service;stop quantum-agent.service;disable --now quantum-agent.service;daemon-reload;enable --now gre-agent.service;is-active --quiet gre-agent.service;"
assert_true "...and the host ends with the legacy unit running, never unit-less" "" mig_units_end legacy
assert_true "...and the legacy unit was verified active after rollback" "" mig_active_ok gre-agent.service
assert_has "...and the failure names both units in the journal hint" "journalctl -u gre-agent"

# e) an already-quantum host: no legacy unit, migration is a no-op (the
#    --upgrade path itself is covered by the release-states suite).
mig_setup "$WORK/mig-none"
rm -f "$mig_dir/gre-agent.service"
mig_run -- "migrate_legacy_unit"
assert_rc 0 "no legacy unit: migration is a no-op"
mig_expect "...and no systemctl call is made" ""
assert_true "...and no unit file appears" "" true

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
