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
SCRIPT_VERSION="v9.1.0-demo"
VERSION="${FIXTURE_TARGET:-v9.1.0-demo}"
BINARY="${FIXTURE_BINARY:-$FIXTURE_ROOT/verified-panel}"
DOMAIN=""
UNINSTALL=0 UPGRADE=0 PURGE_SSL=0
CHECK_ONLY=0 VERIFY_ONLY=0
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
menu_domain_prompt() { DOMAIN=panel.example.test; }
print_panel_status() {
    if [[ -x "$BIN" ]]; then
        printf '  panel    installed · v9.0.0-demo · service active\n'
    else
        printf '  panel    not installed\n'
    fi
}
''' + section(text, "print_banner() {", "quantum_fx() {")
          + section(text, "menu_read() {", "menu_domain_prompt() {")
          + section(text, "run_menu() {", "# Persistent install log")
          + r'''printf 'INSTALL_ACTION uninstall=%s ssl=%s upgrade=%s domain=%s\n' "$UNINSTALL" "$PURGE_SSL" "$UPGRADE" "$DOMAIN"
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
                self.assertIn("████" if width >= 70 else "[Q]  QUANTUM PANEL", output)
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
        self.assertIn("INSTALL_ACTION uninstall=0 ssl=0 upgrade=0", output)
        self.assertNotIn("choose [default", output)

    def test_existing_install_actions_and_ssl_default(self):
        self.installed()
        for keys, expected in (("3\n", "uninstall=0 ssl=0 upgrade=1"),
                               ("2\n\n", "uninstall=1 ssl=0 upgrade=0"),
                               ("2\ny\n", "uninstall=1 ssl=1 upgrade=0")):
            with self.subTest(action=expected):
                rc, output = self.run_headless(keys, QUANTUM_FORCE_MENU="1")
                self.assertEqual(rc, 0, output)
                self.assertIn("INSTALL_ACTION " + expected, output)

    def test_management_actions_do_not_open_another_menu(self):
        self.installed()
        rc, output = self.run_headless("5\n6\n7\n8\n9\n0\n", QUANTUM_FORCE_MENU="1")
        self.assertEqual(rc, 0, output)
        self.assertIn("FIXTURE_COMMAND 30 systemctl restart quantum-panel", output)
        self.assertIn("FIXTURE_COMMAND 900 journalctl -u quantum-panel -f --no-pager", output)
        for button, title, action in ((7, "Show admin username", "account-show"),
                                      (8, "Change admin username", "account-username"),
                                      (9, "Set new admin password", "account-password")):
            self.assertIn(f"[{button}] {title}", output)
            self.assertEqual(output.count(f"FIXTURE_CONSOLE {action} refresh=1"), 1, output)
        self.assertNotIn("FIXTURE_CONSOLE account refresh=1", output)
        self.assertEqual(output.count("Quantum Tunnel System"), 1, output)
        self.assertNotIn("INSTALL_ACTION", output)

    def test_console_failure_returns_to_same_menu_without_fallthrough(self):
        self.installed()
        for result, notice in (("2", "upgrade the panel"), ("3", "action did not complete"), ("124", "timed out")):
            with self.subTest(result=result):
                rc, output = self.run_headless("9\n0\n", QUANTUM_FORCE_MENU="1", FIXTURE_CONSOLE_RESULT=result)
                self.assertEqual(rc, 0, output)
                self.assertIn(notice, output)
                self.assertIn("menu: exit", output)
                self.assertNotIn("FIXTURE_CONSOLE account refresh=1", output)
                self.assertNotIn("INSTALL_ACTION", output)

    def test_account_buttons_hidden_without_an_installed_panel(self):
        rc, output = self.run_headless("7\n8\n9\n0\n", QUANTUM_FORCE_MENU="1")
        self.assertEqual(rc, 0, output)
        for label in ("[7] Show", "[8] Change", "[9] Set", "FIXTURE_CONSOLE", "INSTALL_ACTION"):
            self.assertNotIn(label, output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
