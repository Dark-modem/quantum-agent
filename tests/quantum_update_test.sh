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
for tool in bash awk timeout mktemp rm; do
    ln -s "$(type -P "$tool")" "$work/bin/$tool"
done

# Load only these production functions; omit just the EUID check in this
# copy of do_update so the test can exercise the same body as a regular user.
defs="$(awk '
    /^do_update\(\)/ { update = 1 }
    /^do_uninstall\(\)/ { update = 0 }
    update && /^    if \[\[ \$EUID -ne 0 \]\]; then$/ { sub(/\[\[ .* \]\]/, "false"); guards++ }
    /^fetch\(\)/ { fetch = 1 }
    update || fetch || /^(have|trun|info|warn)\(\)/ { print }
    fetch && /^}$/ { fetch = 0 }
    END { if (guards != 1) exit 1 }
' "$repo/quantum")"
# shellcheck source=/dev/null
source /dev/stdin <<< "$defs"

export INSTALL_SH_URL='https://update.invalid/install.sh'
export MOCK_RAN="$work/ran" TMPDIR="$work/stage"
QUANTUM_VERSION=v1.0.0
latest_tag() { printf '%s\n' v1.0.1; }
panel_version() { printf 'quantum-panel %s\n' "$QUANTUM_VERSION"; }

# The only curl on PATH produces a harmless fixture, and accepts only the
# synthetic URL. No downloaded content or real installer is involved.
cat > "$work/bin/curl" <<'CURL'
#!/usr/bin/env bash
set -eu
[[ $1 == -fsSL && $2 == "$INSTALL_SH_URL" ]] || exit 99
case $# in
    2) dest=/dev/stdout ;; # original pipeline (for RED)
    4) [[ $3 == -o ]] || exit 99; dest=$4 ;;
    *) exit 99 ;;
esac
case $MOCK_FETCH in
    unavailable) exit 22 ;;
    empty) : > "$dest" ;;
    partial)
        printf '%s\n' 'printf ran > "$MOCK_RAN"' > "$dest"
        exit 18
        ;;
    complete)
        printf '%s\n' 'printf ran > "$MOCK_RAN"' 'exit "$MOCK_EXIT"' > "$dest"
        ;;
    *) exit 99 ;;
esac
CURL
chmod +x "$work/bin/curl"
ln -s "$(type -P env)" "$work/bin/env"
export PATH="$work/bin"

failed=0
check_update() {
    local name="$1" want_rc="$2" want_log="$3" want_ran="$4" out rc=0 ran=no
    export MOCK_FETCH="$5" MOCK_EXIT="${6:-0}"
    rm -f -- "$MOCK_RAN"
    out="$(do_update 2>&1)" || rc=$?
    if [[ -e "$MOCK_RAN" ]]; then ran=yes; fi
    if [[ $rc != "$want_rc" || $out != *"$want_log"* || $ran != "$want_ran" ]] ||
       [[ $want_rc != 0 && $out == *'update finished'* ]] ||
       compgen -G "$TMPDIR/*" > /dev/null; then
        printf 'FAIL %s: rc=%s ran=%s\n%s\n' "$name" "$rc" "$ran" "$out" >&2
        failed=1
    else
        printf 'PASS %s\n' "$name"
    fi
}

check_update 'unavailable download' 1 'update download FAILED' no unavailable
check_update 'partial download' 1 'update download FAILED' no partial
check_update 'empty download' 1 'update download FAILED' no empty
check_update 'complete download' 0 'update finished' yes complete
check_update 'installer failure' 1 'update FAILED (exit 7)' yes complete 7
exit "$failed"
