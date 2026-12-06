#!/usr/bin/env bash
# Regressions for the container runner. Only the fake Docker below is on PATH.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB="$(mktemp -d)"
trap 'rm -rf -- "$LAB"' EXIT

mkdir -p "$LAB"/{tools,fake,fake-exe}
for tool in awk chmod cp cut dirname grep mkdir mktemp rm sha256sum tail wc; do
    printf '#!/bin/bash\nexec %q "$@"\n' "$(command -v "$tool")" > "$LAB/tools/$tool"
    chmod +x "$LAB/tools/$tool"
done
if command -v cygpath >/dev/null; then
    printf '#!/bin/bash\nexec %q "$@"\n' "$(command -v cygpath)" > "$LAB/tools/cygpath"
    chmod +x "$LAB/tools/cygpath"
fi

cat > "$LAB/fake/docker" <<'EOF'
#!/bin/bash
set -eu
cmd=$1; shift
printf '%s\n' "$cmd" >> "$LOG/commands"
case "$cmd" in
    info) [[ "$SCENARIO" != daemon ]];;
    create|run)
        slot=1; [[ ! -s "$LOG/created" ]] || slot=2
        name= cidfile=
        while (( $# )); do
            case "$1" in
                --name) name=$2; shift;;
                --cidfile) cidfile=$2; shift;;
                -v|--volume|--mount) printf '%s\n' "$2" >> "$LOG/mounts"; shift;;
            esac
            shift
        done
        printf '%s\n' "$name" >> "$LOG/names"
        if [[ "$SCENARIO" == "collision$slot" ]]; then
            printf 'Conflict: %s is in use by container %064x\n' "$name" 99 >&2
            exit 125
        fi
        printf -v id '%064x' "$((BASE_ID + slot))"
        printf '%s\n' "$id" >> "$LOG/created"
        [[ -z "$cidfile" ]] || printf '%s' "$id" > "$cidfile"
        [[ "$cmd:$SCENARIO" != run:start-fails ]] || exit 125
        printf '%s\n' "$id"
        ;;
    start) [[ "$SCENARIO" != start-fails ]];;
    exec)
        case "$*" in
            *'apt-get update'*nginx*) [[ "$SCENARIO" != apt2 ]];;
            *'apt-get update'*) [[ "$SCENARIO" != apt1 && "$SCENARIO" != rm-fails ]];;
            *'setup-fakes.sh dns-only'*) ;;  # the agent container's name fixture: no network, no package
            *) exit 1;;  # Never execute a command supplied by the runner.
        esac
        ;;
    rm)
        [[ "$1" == -f ]] && shift
        printf '%s\n' "$@" >> "$LOG/removed"
        [[ "$SCENARIO" != rm-fails ]];;
    ps) printf '%s\n' quantum-test-installers quantum-test-devinstall-panel quantum-demo;;
    *) printf 'Unexpected fake Docker command: %s\n' "$cmd" >&2; exit 1;;
esac
EOF
chmod +x "$LAB/fake/docker"
cp "$LAB/fake/docker" "$LAB/fake-exe/docker.exe"

fixture() {
    # Run even the unfixed script only in a disposable checkout copy.
    CASE="$LAB/$1"
    mkdir -p "$CASE/repo/tests/.installer-work" "$CASE/repo/tests/p59" "$CASE/tmp" || exit 1
    cp "$ROOT/tests/installers_container_test.sh" "$CASE/repo/tests/" || exit 1
    cp "$ROOT/tests/p59/fake-panel.sh" "$CASE/repo/tests/p59/" || exit 1
    printf 'foreign data\n' > "$CASE/repo/tests/.installer-work/marker"
    printf 'test binary contents\n' > "$CASE/agent"
}

run() (
    local log="$CASE/$1" code=0 tools="$LAB/fake:$LAB/tools" bin="$CASE/agent"
    case "$2" in
        no-docker) tools="$LAB/tools";;
        docker-exe) tools="$LAB/fake-exe:$LAB/tools";;
        no-go) bin=;;
    esac
    mkdir -p "$log" || exit 1
    touch "$log"/{commands,created,mounts,names,removed} || exit 1
    env -i SYSTEMROOT="${SYSTEMROOT:-}" PATH="$tools" HOME="$CASE" TMPDIR="$CASE/tmp" \
        AGENT_BIN="$bin" LOG="$log" SCENARIO="${2/docker-exe/apt1}" BASE_ID="${3:-0}" \
        "$BASH" --noprofile --norc "$CASE/repo/tests/installers_container_test.sh" > "$log/output" 2>&1 || code=$?
    printf '%s\n' "$code" > "$log/exit"
)

die() { printf '  %s\n' "$*" >&2; exit 1; }

skipped() {
    local log="$CASE/$1"
    [[ $(<"$log/exit") == 77 ]] || die "expected skip exit 77, got $(<"$log/exit")"
    grep -q '^SKIP:' "$log/output" || die 'missing SKIP diagnostic'
    ! grep -q 'PASSED' "$log/output" || die 'skip reported as a pass'
}

failed() {
    local code
    code=$(<"$CASE/$1/exit")
    [[ "$code" != 0 && "$code" != 77 ]] || die "expected a failure, got exit $code"
    ! grep -q 'PASSED' "$CASE/$1/output" || die 'failure reported as a pass'
}

only_owned_removed() {
    local log="$CASE/$1"
    diff -u <(sort "$log/created") <(sort "$log/removed") || die 'deletion must target exactly the IDs created by this run'
}

no_scratch_left() {
    [[ -z $(find "$CASE/tmp" -mindepth 1 -print -quit) ]] || die 'run scratch leaked'
}

prerequisite_skip() {
    fixture "$1"
    run run "$1" || exit 1
    skipped run
    [[ ! -s "$CASE/run/names" && ! -s "$CASE/run/removed" ]] || die 'missing prerequisite touched containers'
    no_scratch_left
}

collision() {
    fixture "$1"
    run run "$1" || exit 1
    grep -q '^Conflict:' "$CASE/run/output" || die 'fake daemon never reached the collision'
    failed run
    only_owned_removed run
    no_scratch_left
}

package_skip() {
    fixture "$1"
    run run "$1" || exit 1
    skipped run
    [[ $(wc -l < "$CASE/run/created") -eq $2 ]] || die 'skipped at the wrong container'
    only_owned_removed run
    no_scratch_left
}

legacy_scratch() {
    fixture legacy
    run run apt1 || exit 1
    [[ -f "$CASE/repo/tests/.installer-work/marker" ]] && \
        [[ $(<"$CASE/repo/tests/.installer-work/marker") == 'foreign data' ]] || die 'legacy scratch was overwritten or deleted'
}

unique_runs() {
    fixture unique
    run first apt2 10 & local first=$!
    run second apt2 20 & local second=$!
    wait "$first" && wait "$second" || exit 1
    local run other
    for run in first second; do
        [[ $(sort -u "$CASE/$run/names" | wc -l) -eq 2 ]] || die 'expected two distinct container names per run'
        skipped "$run"
        only_owned_removed "$run"
    done
    [[ $(sort -u "$CASE"/{first,second}/names | wc -l) -eq 4 ]] || die 'container names reused across runs'
    for run in first second; do
        grep -q ':/work:ro$' "$CASE/$run/mounts" || die 'checkout mount must be read-only'
        other=$(grep ':/installer-artifacts:ro$' "$CASE/$run/mounts" | sort -u) || die 'missing read-only scratch mount'
        [[ -n "$other" && "$other" != *$'\n'* ]] || die 'containers in a run need the same scratch mount'
    done
    [[ $(grep -h ':/installer-artifacts:ro$' "$CASE"/{first,second}/mounts | sort -u | wc -l) -eq 2 ]] || die 'scratch mount reused across runs'
    no_scratch_left
}

start_failure() {
    fixture start
    run run start-fails || exit 1
    failed run
    [[ $(wc -l < "$CASE/run/created") -eq 1 ]] || die 'expected one created container before start failure'
    only_owned_removed run
    no_scratch_left
}

cleanup_failure() {
    fixture rm
    run run rm-fails || exit 1
    failed run
    only_owned_removed run
    grep -q 'could not remove test container' "$CASE/run/output" || die 'cleanup failure went unreported'
    no_scratch_left
}

passed=0; failures=0
check() {
    local title=$1; shift
    if ( "$@" ); then
        printf 'PASS: %s\n' "$title"
        passed=$((passed+1))
    else
        printf 'FAIL: %s\n' "$title" >&2
        failures=$((failures+1))
    fi
}
check 'missing Docker CLI is an honest skip' prerequisite_skip no-docker
check 'unavailable daemon is an honest skip' prerequisite_skip daemon
check 'missing Go/prebuilt is an honest skip' prerequisite_skip no-go
check 'agent container collision never deletes a foreign container' collision collision1
check 'panel container collision cleans only the first ID' collision collision2
check 'agent package setup skip cleans its container' package_skip apt1 1
check 'panel package setup skip cleans both containers' package_skip apt2 2
check 'docker.exe fallback uses the same skip and cleanup' package_skip docker-exe 1
check 'legacy scratch is left untouched' legacy_scratch
check 'concurrent runs have distinct names and scratch mounts' unique_runs
check 'start failure still cleans the created ID' start_failure
check 'failed deletion is reported as a failure' cleanup_failure
printf '== safety: %d passed, %d failed ==\n' "$passed" "$failures"
[[ "$failures" -eq 0 ]]
