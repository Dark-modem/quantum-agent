#!/usr/bin/env python3
"""Run the production menu and input gate with no access to host actions."""
import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import struct
import subprocess
import tempfile
import termios
import time
import unittest


INSTALLER = Path(__file__).resolve().parents[1] / "install-panel.sh"
BASH = "/bin/bash"


def section(text, start, end):
    lo = text.index(start)
    return text[lo:text.index(end, lo)]


class PanelMenuTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="quantum-panel-menu-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TERM": "xterm",
                    "FIXTURE_ROOT": tmp.name, "QUANTUM_INSTALLER_SOURCE": "bundle"}
        text = INSTALLER.read_text(encoding="utf-8")
        fixture = self.root / "menu.sh"
        fixture.write_text(r'''set -euo pipefail
BIN="$FIXTURE_ROOT/panel"
UNIT="$FIXTURE_ROOT/panel.service"
CONSOLE_BIN="$FIXTURE_ROOT/quantum"
PANEL_DIR="$FIXTURE_ROOT/panel-dir"
NGINX_ENABLED="$FIXTURE_ROOT/nginx-enabled"
SCRIPT_VERSION="v9.1.0-demo"
VERSION="${FIXTURE_TARGET:-v9.1.0-demo}"
BINARY="${FIXTURE_BINARY:-$FIXTURE_ROOT/verified-panel}"
DOMAIN=""
CHECKSUM=fixture-checksum
UNINSTALL=0 PURGE_SSL=0
CHECK_ONLY=0 VERIFY_ONLY=0 TLS_PORT=7443
ORIG_ARGC=${FIXTURE_ARGC:-1}
MENU_REQUESTED=${FIXTURE_MENU:-1}
info() { printf '%s\n' "$*"; }
warn() { printf '%s\n' "$*" >&2; }
die() { warn "$*"; exit 1; }
need_root() { :; }
have() { command -v "$1" >/dev/null 2>&1; }
trun() {
    case "$2" in
        tput) printf '%s\n' "${FIXTURE_COLS:-0}" ;;
        bash) [[ "$3" == "$CONSOLE_BIN" && "$4" == account ]] || die "unexpected fixture command"
              /bin/bash "$3" "$4" ;;
        *) printf 'FIXTURE_COMMAND %s\n' "$*" ;;
    esac
}
timeout() {
    [[ "$1" == --foreground && "$2" == --kill-after=5 && "$3" == 900 && "$4" == bash && "$5" == "$CONSOLE_BIN" ]] || die "unexpected fixture timeout command"
    /bin/bash "$5" "$6"
}
quantum_fx() { :; }
quantum_wipe() { :; }
print_panel_status() {
    if [[ -x "$BIN" ]]; then
        printf '  panel    installed · v9.0.0-demo · service active\n'
    else
        printf '  panel    not installed\n'
    fi
}
''' + section(text, "print_banner() {", "quantum_wipe() {")
          + section(text, "menu_read() {", "menu_domain_prompt() {")
          + section(text, "panel_config_value() {", "# Menu gate:")
          + r'''# Overrides for host-only actions (defined after the extracted code).
show_login_details() { printf 'FIXTURE_LOGIN user=demo\n'; menu_read '  [Enter] back: ' || true; }
menu_domain_prompt() { DOMAIN=panel.example.test; }
panel_owned_ssl_domain() { printf '%s' "${FIXTURE_SSL:-}"; }
on_exit() { :; }
on_interrupt() { exit 130; }
sleep() { printf 'FIXTURE_DELAY %s\n' "$1"; }
run_install() {
    printf 'FIXTURE_INSTALL domain=%s version=%s binary=%s checksum=%s\n' "$DOMAIN" "$VERSION" "$BINARY" "$CHECKSUM"
    if [[ ${FIXTURE_INSTALL_FAIL:-0} == 1 ]]; then false; fi
    touch "$BIN"
    chmod 700 "$BIN"
    printf 'FIXTURE_INSTALL_COMPLETE\n'
}
# Same gate as production: --menu always opens the menu; a flag-less run
# opens it only when the test drives it (QUANTUM_FORCE_MENU).
if [[ ${MENU_REQUESTED} -eq 1 ]]; then
    run_menu
elif [[ ${ORIG_ARGC} -eq 0 && ${QUANTUM_FORCE_MENU:-0} == 1 ]]; then
    run_menu
fi
printf 'INSTALL_ACTION uninstall=%s ssl=%s domain=%s\n' "$UNINSTALL" "$PURGE_SSL" "$DOMAIN"
''', encoding="utf-8")
        self.cmd = [BASH, str(fixture)]

    def installed(self):
        (self.root / "panel").touch(mode=0o700)
        console = self.root / "quantum"
        console.write_text('#!/bin/bash\nprintf "FIXTURE_CONSOLE %s refresh=%s\\n" "$*" "${QUANTUM_NO_SELF_UPDATE:-0}"\nexit "${FIXTURE_CONSOLE_RESULT:-0}"\n')
        console.chmod(0o700)

    def run_headless(self, keys="", **env):
        proc = subprocess.run(self.cmd, input=keys, text=True, capture_output=True,
                              env=self.env | env, start_new_session=True, timeout=6)
        return proc.returncode, proc.stdout + proc.stderr

    def run_tty(self, keys, cols=80, cmd=None):
        fd, slave = pty.openpty()
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, cols, 0, 0))
            proc = subprocess.Popen(cmd or self.cmd, env=self.env | {"FIXTURE_COLS": str(cols)},
                                    stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
            os.close(slave)
            slave = None
            os.write(fd, keys.encode())
            out = bytearray()
            until = time.monotonic() + 6
            try:
                while time.monotonic() < until:
                    if not select.select([fd], [], [], max(0, until - time.monotonic()))[0]:
                        continue
                    try:
                        out += os.read(fd, 8192)
                    except OSError as exc:
                        if exc.errno != errno.EIO:
                            raise
                        break
                proc.wait(timeout=1)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=1)
            clean = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", out.decode("utf-8"))
            return proc.returncode, clean.replace("\r", "")
        finally:
            os.close(fd)
            if slave is not None:
                os.close(slave)

    def test_tty_single_logo_and_versions(self):
        self.installed()
        for width in (80, 46):
            with self.subTest(width=width):
                rc, output = self.run_tty("0\n", cols=width)
                self.assertEqual(rc, 0, output)
                self.assertEqual(output.count("Quantum Tunnel System"), 1, output)
                if width >= 70:
                    self.assertIn("/ __ \\", output)
                else:
                    self.assertIn("Q U A N T U M", output)
                self.assertEqual(output.count("choose [default 3]"), 1, output)
                self.assertIn("v9.0.0-demo", output)
                self.assertRegex(output, r"installer +v9\.1\.0-demo")
                self.assertRegex(output, r"target +v9\.1\.0-demo")
                self.assertNotIn("INSTALL_ACTION", output)

    def test_script_version_is_one_line_even_in_a_terminal(self):
        rc, output = self.run_tty("", cmd=[BASH, str(INSTALLER), "--script-version"])
        self.assertEqual(rc, 0, output)
        self.assertRegex(output, r"\Ainstall-panel\.sh v[\w.-]+\n\Z")

    def test_saved_installer_resolves_prereleases(self):
        text = INSTALLER.read_text(encoding="utf-8")
        script = r'''set -euo pipefail
REPO=example/fixture
have() { [[ "$1" == curl ]]; }
trun() {
    shift
    case "$1" in
        curl) if [[ "$*" == *'/releases?'* ]]; then
                  printf '[{"tag_name":"v9.1.0-alpha.1"}]\n'
              else
                  printf 'https://example.test/releases/tag/v9.0.0\n'
              fi ;;
        grep) command "$@" ;;
        *) exit 88 ;;
    esac
}
''' + section(text, "release_latest() {", "# fetch_binary DEST") + "\nrelease_latest\n"
        result = subprocess.run([BASH, "-c", script], text=True, capture_output=True,
                                env=self.env, start_new_session=True, timeout=6)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "v9.1.0-alpha.1")

    def test_stored_unknown_target_is_not_claimed(self):
        rc, output = self.run_headless("0\n", QUANTUM_FORCE_MENU="1", QUANTUM_INSTALLER_SOURCE="stored",
                                       FIXTURE_TARGET="latest", FIXTURE_BINARY="")
        self.assertEqual(rc, 0, output)
        self.assertIn("stored copy", output)
        self.assertIn("[1] installs the newest release", output)
        self.assertNotRegex(output, r"target +latest")

    def test_explicit_menu_without_input_never_installs(self):
        for force in ("0", "1"):
            with self.subTest(force=force):
                rc, output = self.run_headless(QUANTUM_FORCE_MENU=force)
                self.assertNotEqual(rc, 0, output)
                self.assertNotIn("INSTALL_ACTION", output)

    def test_flagless_headless_retains_quick_install(self):
        rc, output = self.run_headless(FIXTURE_ARGC="0", FIXTURE_MENU="0")
        self.assertEqual(rc, 0, output)
        self.assertIn("INSTALL_ACTION uninstall=0 ssl=0 domain=", output)
        self.assertNotIn("choose [default", output)

    def test_menu_is_complete_and_upgrade_is_gone(self):
        self.installed()
        rc, output = self.run_headless("0\n", QUANTUM_FORCE_MENU="1")
        self.assertEqual(rc, 0, output)
        for label in ("[1] Install panel\n", "[2] Uninstall", "[3] Status",
                      "[4] Login details (username / password / URL)",
                      "[5] Admin account", "[6] Restart panel service",
                      "[7] Live logs (Ctrl+C to stop)", "[0] Exit"):
            self.assertIn(label, output)
        self.assertNotIn("Install panel (", output)
        self.assertNotIn("Upgrade", output)

    def test_existing_install_actions_and_ssl_default(self):
        self.installed()
        for keys, expected in (("2\n\n", "uninstall=1 ssl=0 domain="),
                               ("2\ny\n", "uninstall=1 ssl=1 domain=")):
            with self.subTest(action=expected):
                rc, output = self.run_headless(keys, QUANTUM_FORCE_MENU="1", FIXTURE_SSL="panel.example.test")
                self.assertEqual(rc, 0, output)
                self.assertIn("delete the SSL certificate", output)
                self.assertIn("INSTALL_ACTION " + expected, output)

    def test_uninstall_without_owned_certificate_does_not_prompt(self):
        self.installed()
        rc, output = self.run_headless("2\n", QUANTUM_FORCE_MENU="1")
        self.assertEqual(rc, 0, output)
        self.assertNotIn("delete the SSL certificate", output)
        self.assertIn("INSTALL_ACTION uninstall=1 ssl=0", output)

    def test_login_details_button(self):
        self.installed()
        # 4 = login details, Enter = back, 0 = exit
        rc, output = self.run_headless("4\n\n0\n", QUANTUM_FORCE_MENU="1")
        self.assertEqual(rc, 0, output)
        self.assertIn("FIXTURE_LOGIN user=demo", output)
        self.assertIn("[Enter] back:", output)

    def test_admin_submenu_dispatches_the_three_actions(self):
        self.installed()
        for key, action in (("1", "account-show"), ("2", "account-username"), ("3", "account-password")):
            with self.subTest(action=action):
                rc, output = self.run_headless(f"5\n{key}\n0\n0\n", QUANTUM_FORCE_MENU="1")
                self.assertEqual(rc, 0, output)
                self.assertIn("ADMIN ACCOUNT", output)
                self.assertEqual(output.count(f"FIXTURE_CONSOLE {action} refresh=1"), 1, output)
                self.assertNotIn("FIXTURE_CONSOLE account refresh=1", output)
                self.assertEqual(output.count("Quantum Tunnel System"), 2, output)
                self.assertNotIn("INSTALL_ACTION", output)

    def test_management_actions_do_not_open_another_menu(self):
        self.installed()
        rc, output = self.run_headless("6\n7\n0\n", QUANTUM_FORCE_MENU="1")
        self.assertEqual(rc, 0, output)
        self.assertIn("FIXTURE_COMMAND 30 systemctl restart quantum-panel", output)
        self.assertIn("FIXTURE_COMMAND 900 journalctl -u quantum-panel -f --no-pager", output)
        self.assertNotIn("INSTALL_ACTION", output)

    def test_console_failure_returns_to_same_menu_without_fallthrough(self):
        self.installed()
        for result, notice in (("2", "reinstall with [1]"), ("3", "action did not complete"), ("124", "timed out")):
            with self.subTest(result=result):
                rc, output = self.run_headless("5\n3\n0\n0\n", QUANTUM_FORCE_MENU="1", FIXTURE_CONSOLE_RESULT=result)
                self.assertEqual(rc, 0, output)
                self.assertIn(notice, output)
                self.assertIn("menu: exit", output)
                self.assertNotIn("FIXTURE_CONSOLE account refresh=1", output)
                self.assertNotIn("INSTALL_ACTION", output)

    def test_buttons_are_visible_but_cannot_run_without_an_installed_panel(self):
        rc, output = self.run_headless("2\n3\n4\n5\n6\n7\n0\n", QUANTUM_FORCE_MENU="1")
        self.assertEqual(rc, 0, output)
        for number in range(2, 8):
            self.assertRegex(output, rf"\[{number}\] [^\n]+\(unavailable\)")
        self.assertIn("[1] Install panel\n", output)
        self.assertIn("[0] Exit\n", output)
        for action in ("delete the SSL certificate", "FIXTURE_COMMAND", "FIXTURE_CONSOLE",
                       "FIXTURE_LOGIN", "INSTALL_ACTION", "FIXTURE_INSTALL"):
            self.assertNotIn(action, output)
        self.assertEqual(output.count("menu: panel is not installed"), 6, output)

    def test_menu_install_returns_after_delay_with_updated_status(self):
        rc, output = self.run_headless("1\n0\n", QUANTUM_FORCE_MENU="1")
        self.assertEqual(rc, 0, output)
        self.assertIn(f"FIXTURE_INSTALL domain=panel.example.test version=v9.1.0-demo "
                      f"binary={self.root / 'verified-panel'} checksum=fixture-checksum", output)
        self.assertLess(output.index("FIXTURE_INSTALL_COMPLETE"), output.index("FIXTURE_DELAY 3"))
        self.assertLess(output.index("FIXTURE_DELAY 3"), output.index("panel    installed"))
        self.assertIn("choose [default 3]", output)
        self.assertIn("menu: exit", output)
        self.assertNotIn("INSTALL_ACTION", output)

    def test_failed_install_stops_work_then_returns_to_menu(self):
        rc, output = self.run_headless("1\n0\n", QUANTUM_FORCE_MENU="1", FIXTURE_INSTALL_FAIL="1")
        self.assertEqual(rc, 0, output)
        self.assertIn("installation failed (exit 1)", output)
        self.assertIn("FIXTURE_DELAY 3", output)
        self.assertIn("menu: exit", output)
        self.assertNotIn("FIXTURE_INSTALL_COMPLETE", output)
        self.assertEqual(output.count("choose [default 1]"), 2, output)
        self.assertFalse((self.root / "panel").exists())

    def test_install_lock_does_not_hide_binary_errors(self):
        text = INSTALLER.read_text(encoding="utf-8")
        acquire_lock = section(text, "acquire_lock() {", "need_root()")
        acquire_lock = acquire_lock.replace("[[ $EUID -eq 0 ]]", "[[ 0 -eq 0 ]]")
        acquire_lock = acquire_lock.replace("/run/quantum-panel-install.lock",
                                            str(self.root / "install.lock"))
        script = r'''set -euo pipefail
have() { command -v "$1" >/dev/null 2>&1; }
die() { printf '[quantum] ERROR: %s\n' "$*" >&2; exit 1; }
''' + acquire_lock + r'''
acquire_lock
die "cannot read --binary: fixture-missing"
'''
        result = subprocess.run([BASH, "-c", script], text=True, capture_output=True,
                                env=self.env, start_new_session=True, timeout=6)
        self.assertEqual(result.returncode, 1, result)
        self.assertIn("ERROR: cannot read --binary: fixture-missing", result.stderr)

    # -- install lock -------------------------------------------------------
    #
    # 2026-12-02 field report: after a Ctrl+C during the certbot step the
    # retry died with "another Quantum installer is running" and no clue which
    # process kept the lock (a descendant such as apt or the log tee inherits
    # the lock fd). The lock now records its owner, reclaims a lock whose
    # owner is gone, and names the holding PID.
    def lock_script(self):
        text = INSTALLER.read_text(encoding="utf-8")
        body = section(text, "acquire_lock() {", "need_root()  {")
        body = body.replace("[[ $EUID -eq 0 ]]", "[[ 0 -eq 0 ]]")
        body = body.replace("/run/quantum-panel-install.lock", str(self.root / "install.lock"))
        body = body.replace("/run/quantum-panel-install.pid", str(self.root / "install.pid"))
        head = ('set -euo pipefail\n'
                'have() { command -v "$1" >/dev/null 2>&1; }\n'
                'die() { printf "ERROR: %s\\n" "$*" >&2; exit 1; }\n')
        script = self.root / "acquire.sh"
        script.write_text(head + body + "\nacquire_lock\nprintf 'ACQUIRED\\n'\n")
        return script

    def hold_lock(self):
        if not (Path("/usr/bin/flock").exists() or Path("/bin/flock").exists()):
            self.skipTest("flock is not installed")
        holder = subprocess.Popen(
            [BASH, "-c",
             'exec 9>"%s"; flock -n 9 || exit 9; printf "%%s" "$BASHPID" > "%s"; sleep 20'
             % (self.root / "install.lock", self.root / "holder.pid")])
        def reap_holder():
            if holder.poll() is None:
                holder.kill()
            holder.wait(timeout=5)

        self.addCleanup(reap_holder)
        for _ in range(200):
            if (self.root / "holder.pid").exists() and (self.root / "holder.pid").read_text():
                return (self.root / "holder.pid").read_text().strip()
            time.sleep(0.02)
        self.fail("the fixture lock holder never started")

    def test_install_lock_names_the_process_that_holds_it(self):
        script = self.lock_script()
        pid = self.hold_lock()
        (self.root / "install.pid").write_text(pid)
        result = subprocess.run([BASH, str(script)], text=True, capture_output=True,
                                env=self.env, timeout=10)
        self.assertEqual(result.returncode, 1, result)
        self.assertIn("another Quantum installer is running", result.stderr)
        self.assertIn(pid, result.stderr)
        self.assertNotIn("ACQUIRED", result.stdout)

    def test_stopped_package_manager_is_reported_without_signals(self):
        text = INSTALLER.read_text(encoding="utf-8")
        script = r'''set -euo pipefail
warn() { printf '%s\n' "$*" >&2; }
vlog() { :; }
info() { :; }
kill() { printf 'unexpected process signal\n'; }
trun() { printf 'unexpected package operation\n'; }
''' + section(text, "proc_state() {", "# /tmp is often") + section(
            text, "apt_install() {", "apply_sysctl_file() {") + r'''
procs_holding() { printf '314159\n'; }
proc_state() { printf 'T'; }
apt_install certbot
'''
        result = subprocess.run([BASH, "-c", script], text=True, capture_output=True,
                                env=self.env, timeout=6)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("suspended", result.stderr)
        self.assertIn("314159", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_live_installer_lock_cannot_be_replaced_by_stale_metadata(self):
        script = self.lock_script()
        self.hold_lock()
        lock = self.root / "install.lock"
        inode = lock.stat().st_ino
        dead = subprocess.Popen([BASH, "-c", "exit 0"])
        dead.wait()
        (self.root / "install.pid").write_text(str(dead.pid))
        result = subprocess.run([BASH, str(script)], text=True, capture_output=True,
                                env=self.env, timeout=10)
        self.assertEqual(result.returncode, 1, result)
        self.assertNotIn("ACQUIRED", result.stdout)
        self.assertIn("another Quantum installer is running", result.stderr)
        self.assertEqual(lock.stat().st_ino, inode)


if __name__ == "__main__":
    unittest.main(verbosity=2)
