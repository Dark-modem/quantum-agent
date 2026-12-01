#!/usr/bin/env bash
# Test the console's update path without its dispatcher, root, or network.
set -euo pipefail
if (( EUID == 0 )); then
    printf 'Run this test as a regular user.\n' >&2
    exit 1
fi
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/bin" "$work/stage"

# Load do_update (root guard disabled in this copy only) plus its helpers.
defs="$(awk '
    /^do_update\(\)/ { update = 1 }
    update && /if \[\[ \$EUID -ne 0 \]\]; then/ { sub(/\[\[ .* \]\]/, "false"); guards++ }
    /^(have|trun|info|warn)\(\)/ { print }
    update { print }
    update && /^\)$/ { update = 0 }
    END { if (guards != 1) exit 1 }
' "$repo/quantum")"
# shellcheck source=/dev/null
source /dev/stdin <<< "$defs"

export TMPDIR="$work/stage"
export STORED_INSTALLER="$work/installer"
export MOCK_RAN="$work/ran" MOCK_EXIT=0 MOCK_DOMAIN=panel.example.test

# These are called indirectly by the sourced do_update function.
# shellcheck disable=SC2317
panel_domain() { printf '%s' "$MOCK_DOMAIN"; }

cat > "$STORED_INSTALLER" <<'INSTALLER'
#!/usr/bin/env bash
set -eu
printf 'argc=%s\n' "$#" > "$MOCK_RAN"
printf 'arg=%q\n' "$@" >> "$MOCK_RAN"
exit "${MOCK_EXIT:-0}"
INSTALLER
chmod +x "$STORED_INSTALLER"

failed=0
check_update() {
    local name="$1" want_rc="$2" want_log="$3" want_args="$4"
    local out rc=0 args=''
    rm -f -- "$MOCK_RAN"
    out="$(do_update 2>&1)" || rc=$?
    if [[ -e "$MOCK_RAN" ]]; then args="$(< "$MOCK_RAN")"; fi
    if [[ $rc != "$want_rc" || $out != *"$want_log"* || $args != "$want_args" ]] ||
       [[ $want_rc != 0 && $out == *'update finished'* ]] ||
       compgen -G "$TMPDIR/*" > /dev/null; then
        printf 'FAIL %s: rc=%s argv=%q\n%s\n' "$name" "$rc" "$args" "$out" >&2
        failed=1
    else
        printf 'PASS %s\n' "$name"
    fi
}

want_args=$'argc=3\narg=--domain\narg=panel.example.test\narg=--yes'

MOCK_DOMAIN='' check_update 'missing domain is refused before touching anything' 1 'no domain found' ''
rm -- "$STORED_INSTALLER"
MOCK_DOMAIN=panel.example.test check_update 'missing stored installer is refused' 1 'stored installer is missing' ''
cat > "$STORED_INSTALLER" <<'INSTALLER'
#!/usr/bin/env bash
set -eu
printf 'argc=%s\n' "$#" > "$MOCK_RAN"
printf 'arg=%q\n' "$@" >> "$MOCK_RAN"
exit "${MOCK_EXIT:-0}"
INSTALLER
chmod +x "$STORED_INSTALLER"

MOCK_EXIT=0 check_update 'stored installer runs the install action for the current domain' 0 'update finished' "$want_args"
MOCK_EXIT=7 check_update 'installer failure is reported without claiming success' 1 'update FAILED (exit 7)' "$want_args"
exit "$failed"
