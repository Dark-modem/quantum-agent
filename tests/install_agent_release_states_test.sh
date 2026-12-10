#!/usr/bin/env bash
# install_agent_release_states_test.sh — what a plain install resolves and
# what --dev-build resolves, under the publication rule of 2026-12-06: the
# version file on raw names the version a plain install gets (the release
# marked Latest, or the newest pre-release until there is one); a Dev build
# (tag v0.0.0-dev.<date>.<sha>) is never it. The real functions of
# install-agent.sh and the real release_tag of the console, against a fake
# network; the command line itself for --dev-build and for --dev (the dev
# branch's own installer). No root, no network.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/../install-agent.sh"
CONSOLE="$HERE/../quantum"
WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
MOCK="$WORK/mock"; ORIGIN="$WORK/origin"; LOG="$WORK/urls.log"
mkdir -p "$MOCK/bin" "$ORIGIN" "$WORK/tmp"
export TMPDIR="$WORK/tmp"

PASSED=0 FAILED=0 OUTPUT="" RC=0
ok()   { PASSED=$((PASSED + 1)); printf 'ok   %s\n' "$1"; }
fail() { FAILED=$((FAILED + 1)); printf 'FAIL %s\n      %s\n' "$1" "${2:-}"; }
assert_rc()    { if [[ $RC -eq $1 ]]; then ok "$2"; else fail "$2" "expected exit $1, got $RC: $OUTPUT"; fi; }
assert_out()   { if [[ "$OUTPUT" == "$1" ]]; then ok "$2"; else fail "$2" "expected '$1', got '$OUTPUT'"; fi; }
assert_has()   { if [[ "$OUTPUT" == *"$2"* ]]; then ok "$1"; else fail "$1" "missing '$2' in: $OUTPUT"; fi; }
assert_lacks() { if [[ "$OUTPUT" != *"$2"* ]]; then ok "$1"; else fail "$1" "unexpected '$2' in: $OUTPUT"; fi; }
asked()        { if command grep -q -F -- "$2" "$LOG"; then ok "$1"; else fail "$1" "not asked for: $2 (asked: $(tr '\n' ' ' < "$LOG"))"; fi; }
not_asked()    { if command grep -q -F -- "$2" "$LOG"; then fail "$1" "asked for: $2"; else ok "$1"; fi; }

DEV="v0.0.0-dev.20261207.abc1234"
BETA="v2.1.0"          # a pre-release newer than the release marked Latest
LATEST="v2.0.0"        # the release marked Latest

# --- fixtures: what GitHub would answer ---------------------------------------
feed() { # tags… — an atom feed, newest first
    printf '<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom">\n'
    local t
    for t in "$@"; do
        printf '<entry><id>tag:github.com,2008:Repository/1/%s</id>\n' "$t"
        printf '<link rel="alternate" type="text/html" href="https://github.com/fixture/panel/releases/tag/%s"/></entry>\n' "$t"
    done
    printf '</feed>\n'
}
listing() { # tags… — what releases?per_page=N answers, newest first
    printf '['
    local t first=1
    for t in "$@"; do
        [[ $first -eq 1 ]] || printf ','
        first=0
        printf '\n  {"tag_name": "%s", "prerelease": true}' "$t"
    done
    printf '\n]\n'
}
fixtures() { # marker tags… — the version file and both listings
    printf '%s\n' "$1" > "$ORIGIN/latest-release.txt"
    shift
    feed "$@" > "$ORIGIN/releases.atom"
    listing "$@" > "$ORIGIN/releases"
}
# The same two listings with every entry on ONE line — a proxy may fold them.
feed_folded() { # tags…
    local t
    printf '<feed>'
    for t in "$@"; do
        printf '<entry><link href="https://github.com/fixture/panel/releases/tag/%s"/></entry>' "$t"
    done
    printf '</feed>'
}
listing_folded() { # tags…
    local t out=
    for t in "$@"; do
        out+="${out:+,}{\"tag_name\": \"$t\", \"prerelease\": true}"
    done
    printf '[%s]\n' "$out"
}
fixtures_folded() { # marker tags… — the version file, and both listings folded
    printf '%s\n' "$1" > "$ORIGIN/latest-release.txt"
    shift
    feed_folded "$@" > "$ORIGIN/releases.atom"
    listing_folded "$@" > "$ORIGIN/releases"
}

# --- the fake network ----------------------------------------------------------
cat > "$MOCK/bin/curl" <<'MOCK'
#!/usr/bin/env bash
# mock curl: answers from $ORIGIN by what the URL is. A URL containing a word
# of $FAIL_URLS fails like a filtered network (exit 22); so does a release
# download (this test has no bundle). Every URL asked for is appended to $LOG.
url=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o|--retry|--connect-timeout|--max-time) [[ "$1" == -o ]] && out="$2"; shift 2 ;;
        http*) url="$1"; shift ;;
        *) shift ;;
    esac
done
printf '%s\n' "$url" >> "$LOG"
for word in ${FAIL_URLS:-} releases/download; do
    if [[ -n "$word" && "$url" == *"$word"* ]]; then exit 22; fi
done
case "$url" in
    */releases.atom) cat "$ORIGIN/releases.atom" ;;
    */latest-release.txt) cat "$ORIGIN/latest-release.txt" ;;
    *api.github.com/repos/*) cat "$ORIGIN/releases" ;;
    *quantum-agent/dev/install-agent.sh)
        if [[ -n "${DEV_JUNK:-}" ]]; then printf '<html>404: Not Found</html>\n' > "$out"; exit 0; fi
        cp "$ORIGIN/dev-install-agent.sh" "$out" ;;
    *) exit 22 ;;
esac
MOCK
chmod +x "$MOCK/bin/curl"
cat > "$MOCK/bin/wget" <<'MOCK'
#!/usr/bin/env bash
# mock wget: the same answers as the curl mock next to it
url=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -O) shift 2 ;;
        -qO-) shift ;;
        http*) url="$1"; shift ;;
        *) shift ;;
    esac
done
exec "${0%/*}/curl" "$url"
MOCK
chmod +x "$MOCK/bin/wget"
export ORIGIN LOG FAIL_URLS=""

# --- the functions under test, verbatim ----------------------------------------
fn() { # name file — one function of the script, by its name
    awk -v n="$1" '$0 ~ "^" n "\\(\\) *\\{" { p = 1 }
        p { print; if ($0 ~ /^}/ || $0 ~ /^[a-z_]+\(\) *\{.*\}[ \t]*$/) p = 0 }' "$2"
}
LIB="$WORK/lib.sh"; : > "$LIB"
for f in have trun release_tag_ok release_pick release_newest release_newest_dev; do fn "$f" "$SCRIPT" >> "$LIB"; done
fn release_tag "$CONSOLE" >> "$LIB"
for f in release_tag_ok release_pick release_newest release_newest_dev; do
    command grep -q "^$f() {" "$LIB" || { echo "function $f not found in install-agent.sh" >&2; exit 1; }
done
[ "$(command grep -c '^release_tag() {' "$LIB")" -eq 1 ] || { echo "release_tag not found in the console" >&2; exit 1; }

PREAMBLE="$WORK/preamble.sh"
cat > "$PREAMBLE" <<'PRE'
set -euo pipefail
export LC_ALL=C
PANEL_REPO='fixture/panel' REPO='fixture/panel'
PRE
lib_run() { # [NAME=value…] -- code — the real functions under that environment; sets OUTPUT and RC
    local -a envs=()
    while [[ "${1:-}" != -- && $# -gt 0 ]]; do envs+=("$1"); shift; done
    [[ "${1:-}" == -- ]] && shift
    : > "$LOG"
    set +e
    OUTPUT="$(env PATH="$MOCK/bin:/usr/bin:/bin" "${envs[@]}" \
               bash -c "$(cat "$PREAMBLE" "$LIB")"$'\n'"$1" 2>&1)"; RC=$?
    set -e
}
run_cli() { # [NAME=value…] -- arguments… — the real script, unmodified, as a normal user
    local -a envs=()
    while [[ "${1:-}" != -- && $# -gt 0 ]]; do envs+=("$1"); shift; done
    [[ "${1:-}" == -- ]] && shift
    : > "$LOG"
    set +e
    OUTPUT="$(env PATH="$MOCK/bin:/usr/bin:/bin" "${envs[@]}" bash "$SCRIPT" "$@" 2>&1)"; RC=$?
    set -e
}

# =============================================================================
echo "# a plain install: the version file names the version"
fixtures "$LATEST" "$DEV" "$BETA" "$LATEST"
lib_run -- 'release_newest'
assert_rc 0 "everything reachable → a version"
assert_out "$LATEST" "…the one the version file names, although a newer pre-release and a Dev build exist"
[ "$(wc -l < "$LOG")" -eq 1 ] && ok "…after one probe" || fail "…after one probe" "asked: $(tr '\n' ' ' < "$LOG")"

lib_run FAIL_URLS=latest-release.txt -- 'release_newest'
assert_rc 0 "a filtered version file → a version"
assert_out "$BETA" "…the feed's first tag that is not a Dev build"
lib_run "FAIL_URLS=latest-release.txt releases.atom" -- 'release_newest'
assert_rc 0 "version file and feed filtered → a version"
assert_out "$BETA" "…the API's first tag that is not a Dev build"
lib_run "FAIL_URLS=latest-release.txt releases.atom api.github.com" -- 'release_newest'
assert_rc 1 "all three filtered → no version"
assert_out "" "…and no guess"

echo "# a plain install never takes a Dev build"
printf '%s\n' "$DEV" > "$ORIGIN/latest-release.txt"
lib_run -- 'release_newest'
assert_out "$BETA" "a version file that names a Dev build is not believed: the feed answers"
printf '  %s \r\n' "$LATEST" > "$ORIGIN/latest-release.txt"
lib_run -- 'release_newest'
assert_out "$LATEST" "the version file is used as it is (blanks and line endings removed)"
printf 'soon\n' > "$ORIGIN/latest-release.txt"
lib_run -- 'release_newest'
assert_out "$BETA" "a version file without a tag → the feed"
: > "$ORIGIN/latest-release.txt"
lib_run -- 'release_newest'
assert_out "$BETA" "an empty version file → the feed"

echo "# --dev-build: the newest Dev build"
fixtures "$LATEST" "$DEV" "$BETA" "$LATEST"
lib_run -- 'release_newest_dev'
assert_rc 0 "a Dev build exists → its tag"
assert_out "$DEV" "…the newest one, from the feed"
not_asked "…without consulting the version file" "latest-release.txt"
lib_run FAIL_URLS=releases.atom -- 'release_newest_dev'
assert_out "$DEV" "a filtered feed → the API"
lib_run "FAIL_URLS=releases.atom api.github.com" -- 'release_newest_dev'
assert_rc 1 "feed and API filtered → no Dev build"
assert_out "" "…and no guess"

fixtures "$LATEST" "$BETA" "$LATEST"
lib_run -- 'release_newest_dev'
assert_rc 1 "no Dev build published → nothing"
assert_out "" "…never a release"
lib_run -- 'release_newest'
assert_out "$LATEST" "…and a plain install is not affected"

echo "# only a well-formed tag is believed"
fixtures "" "v1.0" "release-9" "v2.2.0 beta" "2.3.0" "$BETA"
lib_run -- 'release_newest'
assert_out "$BETA" "short, prefixed, spaced and bare-number tags are skipped"

echo "# without curl: wget asks the same three"
fixtures "$LATEST" "$DEV" "$BETA" "$LATEST"
lib_run FAIL_URLS=latest-release.txt -- 'have() { [[ "$1" == wget ]]; }; release_newest'
assert_rc 0 "wget resolves"
assert_out "$BETA" "…to the feed's first tag that is not a Dev build"
lib_run 'FAIL_URLS=latest-release.txt releases.atom' -- 'have() { [[ "$1" == wget ]]; }; release_newest'
assert_out "$BETA" "…and falls back to the API"

echo "# the same listings folded onto one line: still the FIRST fitting tag, never the last"
fixtures_folded "$LATEST" "$DEV" "$BETA" "$LATEST"
lib_run FAIL_URLS=latest-release.txt -- 'release_newest'
assert_out "$BETA" "a folded feed → the feed's first tag that is not a Dev build (not the oldest one)"
lib_run "FAIL_URLS=latest-release.txt releases.atom" -- 'release_newest'
assert_out "$BETA" "a folded API listing → the API's first tag that is not a Dev build"
lib_run -- 'release_newest_dev'
assert_out "$DEV" "--dev-build → the newest Dev build of a folded feed"
lib_run FAIL_URLS=releases.atom -- 'release_newest_dev'
assert_out "$DEV" "…and of a folded API listing"
lib_run FAIL_URLS=latest-release.txt -- 'release_tag'
assert_out "$BETA" "the console → a folded feed's first tag that is not a Dev build"
lib_run "FAIL_URLS=latest-release.txt releases.atom" -- 'release_tag'
assert_out "$BETA" "…and a folded API listing's"

echo "# the console asks the same question"
fixtures "$LATEST" "$DEV" "$BETA" "$LATEST"
lib_run -- 'release_tag'
assert_rc 0 "everything reachable → a version"
assert_out "$LATEST" "…the one the version file names, although a newer pre-release and a Dev build exist"
lib_run FAIL_URLS=latest-release.txt -- 'release_tag'
assert_out "$BETA" "a filtered version file → the feed's first tag that is not a Dev build"
lib_run "FAIL_URLS=latest-release.txt releases.atom" -- 'release_tag'
assert_out "$BETA" "version file and feed filtered → the API's"
lib_run "FAIL_URLS=latest-release.txt releases.atom api.github.com" -- 'release_tag'
assert_rc 1 "all three filtered → no version"
lib_run FAIL_URLS=latest-release.txt -- 'have() { return 1; }; release_tag'
assert_rc 1 "neither curl nor wget → no version"

echo "# the command line"
run_cli -- --script-version
assert_rc 0 "--script-version"
assert_out "install-agent.sh v1.3.6" "…names the installer's own version"
run_cli -- --help
assert_rc 0 "--help"
assert_has "…shows --dev" "[--dev|--dev-build]"
assert_has "…and the three things --version takes" "--version latest|dev|vX.Y.Z"
assert_has "…and says a Dev build is never a plain install's version" "a Dev build is never that version"

fixtures "$LATEST" "$DEV" "$BETA" "$LATEST"
run_cli -- --verify-only
assert_rc 1 "a plain --verify-only stops at the download this test cannot serve"
assert_has "…after resolving the version file's tag" "release $LATEST: downloading"
asked "…and asked GitHub for the version file only" "latest-release.txt"
not_asked "…not for the feed" "releases.atom"
not_asked "…nor the API" "api.github.com"

run_cli -- --dev-build --verify-only
assert_rc 1 "--dev-build --verify-only stops at the same place"
assert_has "…after resolving the newest Dev build" "release $DEV: downloading"
asked "…found in the feed" "releases.atom"
not_asked "…without consulting the version file" "latest-release.txt"

run_cli -- --version dev --verify-only
assert_has "--version dev is the same request" "release $DEV: downloading"

run_cli "FAIL_URLS=releases.atom api.github.com" -- --dev-build --verify-only
assert_rc 1 "--dev-build with feed and API filtered → an error"
assert_has "…that says no Dev build could be resolved" "cannot resolve the newest Dev build"
not_asked "…and nothing was downloaded" "releases/download"

# --dev: the dev branch's OWN installer (owner's rule 2026-12-08 — a script
# change needs no rebuild). It is fetched once and continued with; the release
# a plain install gets is unchanged, and an answer that is not the installer
# is never run.
echo "# --dev: the dev branch's own installer"
cp "$SCRIPT" "$ORIGIN/dev-install-agent.sh"
dev_url="quantum-agent/dev/install-agent.sh"
run_cli -- --dev --verify-only
assert_rc 1 "--dev continues with the dev branch installer"
assert_has "…and says which one it switched to" "switching to the dev branch installer v1.3.6"
assert_has "…which then resolves the version file's tag" "release $LATEST: downloading"
asked "…after fetching the dev installer" "$dev_url"
[ "$(command grep -c -F -- "$dev_url" "$LOG")" -eq 1 ] && ok "…exactly once (never a loop)" \
    || fail "…exactly once (never a loop)" "asked: $(tr '\n' ' ' < "$LOG")"
run_cli -- --dev --version "$BETA" --verify-only
assert_has "--dev keeps an explicit version pin" "release $BETA: downloading"
run_cli QUANTUM_DEV_SCRIPT=1 -- --dev --verify-only
assert_rc 1 "an installer that is already the dev one does not fetch again"
assert_has "…and says so" "already the dev branch installer"
not_asked "…and made no dev request at all" "$dev_url"
run_cli "FAIL_URLS=$dev_url" -- --dev --verify-only
assert_rc 1 "--dev refuses when the dev branch installer cannot be fetched"
assert_has "…with a clear message" "cannot fetch the dev branch installer"
not_asked "…and downloads nothing" "releases/download"
run_cli DEV_JUNK=1 -- --dev --verify-only
assert_rc 1 "--dev refuses an answer that is not the installer"
assert_has "…and says so" "is not the installer"
not_asked "…and downloads nothing" "releases/download"

run_cli "FAIL_URLS=latest-release.txt releases.atom api.github.com" -- --verify-only
assert_rc 1 "a plain install with all three filtered → an error"
assert_has "…that says which version could not be resolved" "cannot resolve the version a plain install gets"

printf '== install-agent release states: %d passed, %d failed ==\n' "$PASSED" "$FAILED"
[ "$FAILED" -eq 0 ]
