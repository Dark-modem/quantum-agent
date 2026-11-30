#!/usr/bin/env python3
"""Exercise the real console in WSL as a regular user, with an isolated PATH."""
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import select
import shutil
import subprocess
import tempfile
import termios
import time
import unittest


CONSOLE = Path(__file__).resolve().parents[1] / 'quantum'
BASH = shutil.which('bash')
MARKER = b'FixtureOnly9%word'
PASSWORD = b' \t' + MARKER + b'\\tail \t '
USERNAME_PROMPT = b'new username ('
PASSWORD_PROMPT = b'new password ('
CONFIRM_PROMPT = b'repeat the password:'
RESTARTED = ['restart', 'active']
SUPPORTED = {'name': 'quantum-panel', 'username_change': True, 'password_stdin': True}

# Each executable records only static event names. Do not persist its input,
# arguments, environment, or captured transcript, even when the console fails.
MOCK = r'''
import hashlib
import os
from pathlib import Path
import sys

args = sys.argv[1:]
env = os.environ
tool = Path(sys.argv[0]).name


def record(event):
    with open(env['MOCK_CALLS'], 'a', encoding='ascii') as log:
        print(event, file=log)


def require(ok, event):
    if not ok:
        record(event)
        sys.exit(99)


size = int(env['MOCK_MARKER_SIZE'])
for value in map(os.fsencode, args + list(env.values())):
    require(not any(hashlib.sha256(value[i:i+size]).hexdigest() == env['MOCK_MARKER_HASH']
                    for i in range(len(value) - size + 1)), 'secret in argv or environment')

if tool == 'timeout':
    require(len(args) >= 3 and args[0] == '--kill-after=5', 'incorrect timeout invocation')
    duration, target, *rest = args[1:]
    if target == env['QUANTUM_PANEL_BIN']:
        require(duration == ('10' if rest == ['version', '--json'] else '60'), 'incorrect panel timeout')
        if rest != ['version', '--json'] and env.get('MOCK_TIMEOUT_EXIT'):
            record('write timeout')
            sys.exit(int(env['MOCK_TIMEOUT_EXIT']))
    elif target == 'systemctl':
        require(duration == ('30' if rest[0] == 'restart' else '10'), 'incorrect systemctl timeout')
    os.execv(env['REAL_TIMEOUT'], ['timeout', *args])

if tool == 'panel':
    if args == ['version', '--json']:
        record('probe')
        require(not os.isatty(0) and sys.stdin.buffer.read(1) == b'', 'open probe stdin')
        print(env['MOCK_VERSION'])
        sys.exit(int(env.get('MOCK_PROBE_EXIT', '0')))
    require(env.get('GRE_PANEL_DIR') == env['QUANTUM_PANEL_DIR'], 'wrong panel directory')
    if args == ['set-username', 'new.operator']:
        record('username')
    elif args == ['password', '--stdin']:
        record('password')
        data = sys.stdin.buffer.read()
        require(hashlib.sha256(data).hexdigest() == env['MOCK_PASSWORD_HASH'], 'incorrect secret stdin')
        # If leaked by the backend, the console must discard both streams.
        sys.stdout.buffer.write(data)
        sys.stderr.buffer.write(data)
    else:
        require(False, 'unexpected panel invocation')
    sys.exit(int(env.get('MOCK_WRITE_EXIT', '0')))

if tool == 'systemctl':
    if args == ['restart', 'quantum-panel.service']:
        record('restart')
        sys.exit(int(env.get('MOCK_RESTART_EXIT', '0')))
    if args == ['is-active', '--quiet', 'quantum-panel.service']:
        record('active')
        sys.exit(int(env.get('MOCK_ACTIVE_EXIT', '0')))

record('unexpected ' + tool)
sys.exit(99)
'''


class ConsoleAccountTest(unittest.TestCase):
    def setUp(self):
        if os.geteuid() == 0:
            self.fail('run the account tests as a regular user')
        work = tempfile.TemporaryDirectory(prefix='quantum-account-test-')
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.panel = self.work / 'panel'
        self.panel.mkdir()
        tools = self.work / 'bin'
        tools.mkdir()
        self.calls = self.work / 'calls'
        self.env = {
            'PATH': str(tools),
            'QUANTUM_PANEL_DIR': str(self.panel),
            'QUANTUM_PANEL_BIN': str(tools / 'panel'),
            'QUANTUM_STAMP': str(self.work / 'stamp'),
            'QUANTUM_SELF_UPDATE_FORCE': '1',
            'MOCK_CALLS': str(self.calls),
            'MOCK_VERSION': json.dumps(SUPPORTED),
            'MOCK_MARKER_SIZE': str(len(MARKER)),
            'MOCK_MARKER_HASH': hashlib.sha256(MARKER).hexdigest(),
            'MOCK_PASSWORD_HASH': hashlib.sha256(PASSWORD + b'\n').hexdigest(),
            'REAL_TIMEOUT': shutil.which('timeout'),
        }
        for name in ('bash', 'python3', 'readlink', 'dirname'):
            (tools / name).symlink_to(shutil.which(name))
        mock = self.work / 'mock'
        mock.write_text(f'#!{shutil.which("python3")} -I\n' + MOCK, encoding='utf-8')
        mock.chmod(0o700)
        for name in ('timeout', 'panel', 'curl', 'wget', 'hostname', 'systemctl', 'head'):
            (tools / name).symlink_to(mock)
        installer = self.panel / 'install-panel.sh'
        installer.write_text('#!/bin/bash\nexit 99\n', encoding='utf-8')
        installer.chmod(0o700)
        self.config = self.panel / 'panel.json'
        self.config.write_text(json.dumps({'username': 'current-operator'}), encoding='utf-8')
        # This copy bypasses the EUID comparison only. The unmodified script
        # is also tested; there is no production root bypass or WSL elevation.
        self.root_console = self.work / 'mock-root-console'
        source = CONSOLE.read_text(encoding='utf-8')
        self.assertIn('$EUID', source, 'missing root guard in console')
        self.root_console.write_text(source.replace('$EUID', '0'), encoding='utf-8')

    def assert_result(self, result, *, rc, calls=(), includes=(), excludes=()):
        code, transcript = result
        self.assertNotLeaked(transcript)
        self.assertEqual(code, rc)
        events = self.calls.read_text(encoding='ascii').splitlines() if self.calls.exists() else []
        self.assertEqual(events, list(calls))
        for fragment in includes:
            self.assertTrue(fragment in transcript, 'expected console message is missing')
        for fragment in excludes:
            self.assertTrue(fragment not in transcript, 'unexpected console message was emitted')

    def assertNotLeaked(self, transcript):
        # Never display unredacted console output, including on failures.
        self.assertFalse(MARKER.lower() in transcript.lower(), 'synthetic secret leaked in transcript')

    def run_detached(self, command, data=b'', *, root=False):
        self.calls.unlink(missing_ok=True)
        path = self.root_console if root else CONSOLE
        result = subprocess.run(
            [BASH, str(path), command], input=data, capture_output=True,
            env=self.env, cwd=self.work, start_new_session=True, timeout=5,
        )
        return result.returncode, result.stdout + result.stderr

    def run_terminal(self, command, replies=(), *, root=True, tty_stdin=True, trace=False, **env):
        self.calls.unlink(missing_ok=True)
        args = [BASH] + (['-ax'] if trace else []) + [str(self.root_console if root else CONSOLE), command]
        master, slave = pty.openpty()

        def control_tty():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        try:
            with subprocess.Popen(args, env=self.env | env, cwd=self.work,
                                  stdin=slave if tty_stdin else subprocess.DEVNULL,
                                  stdout=slave, stderr=slave, preexec_fn=control_tty) as proc:
                os.close(slave)
                slave = None
                steps = iter(replies)
                reply = next(steps, None)
                transcript = bytearray()
                cursor = 0
                deadline = time.monotonic() + 6
                try:
                    while select.select([master], [], [], max(0, deadline - time.monotonic()))[0]:
                        try:
                            transcript.extend(os.read(master, 8192))
                        except OSError as exc:
                            if exc.errno != errno.EIO:
                                raise
                            break
                        if reply is not None and (offset := transcript.find(reply[0], cursor)) != -1:
                            prompt, data = reply
                            cursor = offset + len(prompt)
                            if prompt in (PASSWORD_PROMPT, CONFIRM_PROMPT):
                                self.assertFalse(termios.tcgetattr(master)[3] & termios.ECHO,
                                                 'password prompt appeared before echo was disabled')
                            os.write(master, data)
                            reply = next(steps, None)
                        if time.monotonic() >= deadline:
                            break
                    proc.wait(timeout=1)
                    self.assertNotLeaked(transcript)
                    self.assertTrue(reply is None, 'console exited before the expected prompt')
                    return proc.returncode, bytes(transcript)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=1)
        finally:
            os.close(master)
            if slave is not None:
                os.close(slave)

    def test_show_reads_only_configured_username_and_does_not_refresh(self):
        rc, transcript = self.run_detached('account-show')
        self.assert_result((rc, transcript), rc=0)
        lines = transcript.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0] == b'Username: current-operator', 'show must print the configured username')
        self.assertTrue(b'one-way hash' in lines[1], 'show must explain why the password is unavailable')

    def test_show_never_guesses_a_missing_or_unreadable_username(self):
        for config in ('{}', '{"username":123}', '{"username":"line\\nbreak"}', '{', None):
            with self.subTest(config=config):
                if config is None:
                    self.config.unlink()
                else:
                    self.config.write_text(config, encoding='utf-8')
                self.assert_result(self.run_detached('account-show'), rc=1,
                                   includes=(b'configured username',), excludes=(b'Username:',))

    def test_nonroot_writes_do_not_probe_or_prompt(self):
        for command in ('account-username', 'account-password'):
            with self.subTest(command=command):
                self.assert_result(self.run_terminal(command, root=False), rc=1,
                                   includes=(b'run as root',), excludes=(USERNAME_PROMPT, PASSWORD_PROMPT))

    def test_probe_requires_the_exact_bool_for_each_command_and_panel_identity(self):
        for command, capability in (('account-username', 'username_change'), ('account-password', 'password_stdin')):
            for value in (False, 1, 'true', None):
                with self.subTest(command=command, value=value):
                    self.assert_unsupported(command, MOCK_VERSION=json.dumps(SUPPORTED | {capability: value}))
        nested = {'name': 'quantum-panel', 'capabilities': {'password_stdin': True}}
        for bad_version in ('quantum-panel v0.0.0', '{}', '{', json.dumps(nested),
                            json.dumps(SUPPORTED | {'name': 'quantum-agent'})):
            with self.subTest(version=bad_version):
                self.assert_unsupported('account-password', MOCK_VERSION=bad_version)
        self.assert_unsupported('account-password', MOCK_PROBE_EXIT='1')

    def assert_unsupported(self, command, **env):
        self.assert_result(self.run_terminal(command, **env), rc=1, calls=['probe'],
                           includes=(b'does not support',), excludes=(USERNAME_PROMPT, PASSWORD_PROMPT))

    def test_username_validates_and_skips_equal_current_value(self):
        for username, rc, message in ((b'bad name', 1, b'invalid username'),
                                      (b'  current-operator  ', 0, b'already configured')):
            with self.subTest(rc=rc):
                self.assert_result(self.run_terminal('account-username', [(USERNAME_PROMPT, username + b'\n')]),
                                   rc=rc, calls=['probe'], includes=(message,))

    def test_username_success_uses_backend_and_verifies_restart(self):
        result = self.run_terminal('account-username', [(USERNAME_PROMPT, b'new.operator\n')])
        self.assert_result(result, rc=0, calls=['probe', 'username', *RESTARTED], includes=(b'username changed',))
        self.assertEqual(json.loads(self.config.read_text(encoding='utf-8')), {'username': 'current-operator'})

    def test_password_stdin_is_hidden_untrimmed_and_never_exported_or_traced(self):
        # Exercise both terminal paths, inherited tracing, allexport, and
        # a caller-provided exported reply variable.
        for tty_stdin in (True, False):
            with self.subTest(tty_stdin=tty_stdin):
                result = self.run_terminal('account-password', self.password_replies(), tty_stdin=tty_stdin,
                                           trace=True, SECRET_REPLY='pre-exported', first_password='pre-exported')
                self.assert_result(result, rc=0, calls=['probe', 'password', *RESTARTED],
                                   includes=(b'password changed',))

    @staticmethod
    def password_replies():
        return [(PASSWORD_PROMPT, PASSWORD + b'\n'), (CONFIRM_PROMPT, PASSWORD + b'\n')]

    def test_short_password_and_mismatch_never_reach_backend(self):
        short = b'fixture9'
        result = self.run_terminal('account-password', [(PASSWORD_PROMPT, short + b'\n')])
        self.assert_result(result, rc=1, calls=['probe'], includes=(b'too short',), excludes=(short, CONFIRM_PROMPT))
        replies = self.password_replies()[:1] + [(CONFIRM_PROMPT, PASSWORD + b'x\n')]
        self.assert_result(self.run_terminal('account-password', replies), rc=1, calls=['probe'], includes=(b'differ',))

    def test_confirmation_is_case_sensitive_even_with_nocasematch(self):
        replies = self.password_replies()[:1] + [(CONFIRM_PROMPT, PASSWORD.lower() + b'\n')]
        result = self.run_terminal('account-password', replies, BASHOPTS='nocasematch')
        self.assert_result(result, rc=1, calls=['probe'], includes=(b'differ',))

    def test_cancelled_or_detached_input_never_writes(self):
        result = self.run_terminal('account-password', [(PASSWORD_PROMPT, PASSWORD + b'\n'), (CONFIRM_PROMPT, b'\x04')])
        self.assert_result(result, rc=0, calls=['probe'], includes=(b'canceled',))
        result = self.run_detached('account-password', PASSWORD + b'\n' + PASSWORD + b'\n', root=True)
        self.assert_result(result, rc=0, calls=['probe'], includes=(b'canceled',), excludes=(PASSWORD_PROMPT,))
        result = self.run_terminal('account-username', [(USERNAME_PROMPT, b'\x04')])
        self.assert_result(result, rc=0, calls=['probe'], includes=(b'canceled',))

    def test_persisted_but_unconfirmed_revocation_is_not_full_success(self):
        result = self.run_terminal('account-password', self.password_replies(), MOCK_WRITE_EXIT='3')
        self.assert_result(result, rc=3, calls=['probe', 'password', *RESTARTED],
                           includes=(b'password saved', b'session revocation was not confirmed'),
                           excludes=(b'password changed',))

    def test_write_failure_and_timeout_do_not_restart(self):
        for env, event, message in (({'MOCK_WRITE_EXIT': '2'}, 'password', b'password change failed'),
                                    ({'MOCK_TIMEOUT_EXIT': '124'}, 'write timeout', b'outcome unknown'),
                                    ({'MOCK_TIMEOUT_EXIT': '137'}, 'write timeout', b'outcome unknown')):
            with self.subTest(env=env):
                result = self.run_terminal('account-password', self.password_replies(), **env)
                self.assert_result(result, rc=1, calls=['probe', event], includes=(message,),
                                   excludes=(b'password changed', b'password saved'))

    def test_persisted_but_restart_failed_or_inactive_is_not_full_success(self):
        for env, events, message in (({'MOCK_RESTART_EXIT': '1'}, ['restart'], b'restart failed'),
                                      ({'MOCK_ACTIVE_EXIT': '3'}, RESTARTED, b'not confirmed active')):
            with self.subTest(env=env):
                result = self.run_terminal('account-username', [(USERNAME_PROMPT, b'new.operator\n')], **env)
                self.assert_result(result, rc=1, calls=['probe', 'username', *events],
                                   includes=(b'username saved', message), excludes=(b'username changed',))

    def test_legacy_account_and_aliases_delegate_to_the_same_handlers(self):
        for command, action, replies in (('account', b'u', [(USERNAME_PROMPT, b'new.operator\n')]),
                                         ('user', b'u', [(USERNAME_PROMPT, b'new.operator\n')]),
                                         ('passwd', b'p', self.password_replies())):
            with self.subTest(command=command):
                kind = 'username' if action == b'u' else 'password'
                result = self.run_terminal(command, [(b'[Enter] back:', action + b'\n'), *replies],
                                           QUANTUM_NO_SELF_UPDATE='1')
                self.assert_result(result, rc=0, calls=['probe', kind, *RESTARTED],
                                   includes=(b'current-operator', b'one-way hash'), excludes=(b'Login:',))

    def test_legacy_enter_goes_back_without_probing(self):
        result = self.run_terminal('account', [(b'[Enter] back:', b'\n')])
        self.assert_result(result, rc=0, includes=(b'current-operator',))


if __name__ == '__main__':
    unittest.main()
