#!/usr/bin/env bash
# Exercise the real console dispatcher with no network, installer, or root.
set -euo pipefail
if (( EUID == 0 )); then
    printf 'Run this test as a regular user.\n' >&2
    exit 1
fi
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/bin" "$work/panel" "$work/stage"
cp -- "$repo/quantum" "$work/console"
for tool in bash env timeout mktemp rm cp readlink dirname date sed grep awk head sort; do
    ln -s "$(type -P "$tool")" "$work/bin/$tool"
done
setsid_bin="$(type -P setsid)"
pty_bin="$(type -P script)"

export QUANTUM_PANEL_DIR="$work/panel" QUANTUM_PANEL_BIN="$work/panel-bin"
export QUANTUM_STAMP="$work/stamp" QUANTUM_SELF_UPDATE_FORCE=1 QUANTUM_NO_SELF_UPDATE=1
export TMPDIR="$work/stage" MOCK_FETCH=unavailable MOCK_EXIT=0 FORCE_MENU=1
export MOCK_INSTALLER="$work/installer" MOCK_CALLS="$work/installer-calls" MOCK_FETCHES="$work/fetch-calls"
export TEST_BASH="$work/bin/bash" TEST_CONSOLE="$work/console"
unset QUANTUM_INSTALLER_SOURCE QUANTUM_SELF_UPDATED

cat > "$MOCK_INSTALLER" <<'INSTALLER'
#!/usr/bin/env bash
set -eu
{
    printf 'source=%s argc=%s\n' "${QUANTUM_INSTALLER_SOURCE:-}" "$#"
    printf 'arg=%q\n' "$@"
} >> "$MOCK_CALLS"
exit "$MOCK_EXIT"
INSTALLER
cat > "$work/bin/curl" <<'CURL'
#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >> "$MOCK_FETCHES"
[[ $# == 4 && $1 == -fsSL && $2 == */main/install.sh && $3 == -o ]] || exit 99
case "$MOCK_FETCH" in
    unavailable) exit 22 ;;
    empty) : > "$4" ;;
    partial) cp -- "$MOCK_INSTALLER" "$4"; exit 18 ;;
    complete) cp -- "$MOCK_INSTALLER" "$4" ;;
    *) exit 99 ;;
esac
CURL
cat > "$work/bin/systemctl" <<'SYSTEMCTL'
#!/usr/bin/env bash
[[ $# == 2 && $1 == is-active && $2 == quantum-panel.service ]] || exit 99
printf 'active\n'
SYSTEMCTL
cat > "$QUANTUM_PANEL_BIN" <<'PANEL'
#!/usr/bin/env bash
[[ $# == 1 && $1 == version ]] || exit 99
printf 'synthetic-panel v0.0.0\n'
PANEL
chmod +x "$work/bin/curl" "$work/bin/systemctl" "$QUANTUM_PANEL_BIN"

run_console() {
    local mode="$1" cmd
    shift
    if [[ $mode == detached ]]; then
        PATH="$work/bin" "$setsid_bin" -w "$TEST_BASH" "$TEST_CONSOLE" "$@" </dev/null
    else
        # Give the console a controlling tty, optionally without tty stdin.
        printf -v cmd 'exec %q %q menu' "$TEST_BASH" "$TEST_CONSOLE"
        if [[ $mode == dev-tty ]]; then cmd+=' </dev/null'; fi
        PATH="$work/bin" SHELL="$TEST_BASH" "$work/bin/timeout" 5 "$pty_bin" -qec "$cmd" /dev/null </dev/null
    fi
}

failed=0
check_console() {
    local name="$1" want_rc="$2" want_text="$3" want_calls="$4" want_fetches="$5"
    local out rc=0 calls='' fetches=0
    shift 5
    rm -f -- "$MOCK_CALLS" "$MOCK_FETCHES"
    out="$(run_console "$@" 2>&1)" || rc=$?
    if [[ -f "$MOCK_CALLS" ]]; then calls="$(< "$MOCK_CALLS")"; fi
    if [[ -f "$MOCK_FETCHES" ]]; then fetches="$(wc -l < "$MOCK_FETCHES")"; fi
    if [[ $rc != "$want_rc" || $out != *"$want_text"* || $calls != "$want_calls" || $fetches != "$want_fetches" ]] ||
       [[ $out == *'Re-run the installer menu'* ]] || compgen -G "$TMPDIR/*" > /dev/null; then
        printf 'FAIL %s: rc=%s calls=%q fetches=%s\n%s\n' "$name" "$rc" "$calls" "$fetches" "$out" >&2
        failed=1
    else
        printf 'PASS %s\n' "$name"
    fi
}

stored_call=$'source=stored argc=1\narg=--menu'
wrapper_call=$'source= argc=1\narg=--menu'
stored="$QUANTUM_PANEL_DIR/install-panel.sh"
cp -- "$MOCK_INSTALLER" "$stored"
check_console 'bare console delegates once to a readable stored installer' 0 '' "$stored_call" 0 detached
MOCK_EXIT=7 check_console 'explicit menu propagates stored installer exit, without fallback' 7 '' "$stored_call" 0 detached menu
cat > "$stored" <<'OLD'
#!/usr/bin/env bash
SCRIPT_VERSION="v1.6.2"
exit 0
OLD
chmod +x "$stored"
check_console 'old v1.6 stored menu is refused, never opened' 1 'old separate menu' '' 0 detached menu
cp -- "$MOCK_INSTALLER" "$stored"
chmod +x "$stored"
FORCE_MENU=0 QUANTUM_NO_SELF_UPDATE=0 check_console 'detached console with stored installer prints CLI help without fetching' 0 'no TTY' '' 0 detached
check_console 'explicit status with opt-out does not refresh the console or stored installer' 0 'Service: active' '' 0 detached status
check_console 'the removed upgrade command is an unknown command' 2 'unknown command' '' 0 detached upgrade
check_console 'CLI help lists update and login, not upgrade' 0 'update            Install the newest release in place (root)' '' 0 detached --help
check_console 'CLI help no longer advertises an upgrade alias' 0 'account-password  Replace the admin password' '' 0 detached --help
FORCE_MENU=0 check_console 'terminal stdin permits menu' 0 '' "$stored_call" 0 stdin-tty
FORCE_MENU=0 check_console 'openable controlling tty permits menu with detached stdin' 0 '' "$stored_call" 0 dev-tty

rm -- "$stored" "$QUANTUM_PANEL_BIN"
FORCE_MENU=0 QUANTUM_NO_SELF_UPDATE=0 check_console 'detached explicit menu on a fresh machine does not fetch' 0 'no TTY' '' 0 detached menu
FORCE_MENU=0 check_console 'detached bare console on a fresh machine does not fetch' 0 'no TTY' '' 0 detached
ln -s "$work/missing-installer" "$stored"
check_console 'unusable stored path is not treated as a missing installer' 1 'stored installer' '' 0 detached menu
rm -- "$stored"
check_console 'wrapper download failure' 1 'download FAILED' '' 1 detached menu
MOCK_FETCH=empty check_console 'empty wrapper is not executed' 1 'download FAILED' '' 1 detached
MOCK_FETCH=partial check_console 'failed partial wrapper is not executed' 1 'download FAILED' '' 1 detached menu
MOCK_FETCH=complete check_console 'missing stored installer runs staged wrapper once with explicit menu' 0 '' "$wrapper_call" 1 detached
MOCK_FETCH=complete MOCK_EXIT=7 check_console 'wrapper exit is distinct from a download failure' 7 'FAILED (exit 7)' "$wrapper_call" 1 detached menu
exit "$failed"
