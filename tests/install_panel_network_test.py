#!/usr/bin/env python3
"""Exercise the installer's DNS, Certbot and HTTPS decisions without host operations."""
from pathlib import Path
import hashlib
import json
import os
import pty
import select
import stat
import subprocess
import tempfile
import termios
import time
import unittest


INSTALLER = Path(__file__).resolve().parents[1] / "install-panel.sh"
DOMAIN = "panel.example.test"
LOGIN_HTML = ('<!doctype html><html><body><form id="loginForm">'
              '<input type="password" autocomplete="current-password"></form></body>\n</html>')


def section(text, start, end):
    lo = text.index(start)
    return text[lo:text.index(end, lo)]


class InstallerNetworkTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="quantum-install-network-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.trust = self.root / "trusted.pem"
        self.renewal = self.root / "letsencrypt" / "renewal"
        self.renewal.mkdir(parents=True)
        self.env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "ROOT": temp.name,
                    "SSL_CERT_FILE": str(self.trust), "SSL_CERT_DIR": temp.name,
                    "QUANTUM_FORCE_MENU": "1", "FIXTURE_DNS": "192.0.2.10",
                    "FIXTURE_HOST": "192.0.2.10", "FIXTURE_HTTP": "200",
                    "FIXTURE_HTML": LOGIN_HTML, "TMPDIR": temp.name}
        text = INSTALLER.read_text(encoding="utf-8")
        self.script = r'''set -euo pipefail
DOMAIN=panel.example.test
PORT=7777
LE_DIR="$ROOT/letsencrypt"
ACME_WEBROOT=/var/www/acme
NGINX_SITE="$ROOT/nginx-site"
PANEL_DIR="$ROOT/panel-dir"
BIN="$ROOT/bin"
info() { printf '%s\n' "$*"; }
warn() { printf '%s\n' "$*" >&2; }
die() { warn "$*"; exit 1; }
vlog() { info "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }
installer_tmpdir() { printf '%s' "$ROOT"; }
fixture_curl() {
    local args="$*" request body=/dev/null
    if [[ "$args" == *'--config -'* ]]; then request=$(cat); else return 88; fi
    printf '%s\n' "$args" > "$ROOT/curl-args"
    case "$request" in
        'url = "https://panel.example.test/fixture-login/"') ;;
        'url = "https://192.0.2.10:7443/fixture-login/"') ;;
        *) return 88 ;;
    esac
    while [[ $# -gt 1 ]]; do
        if [[ "$1" == -o ]]; then body="$2"; break; fi
        shift
    done
    printf '%s' "$FIXTURE_HTML" > "$body"
    printf '%s' "$FIXTURE_HTTP"
    if [[ "$args" == *'%{content_type}'* ]]; then printf '\n%s' "${FIXTURE_TYPE-text/html; charset=utf-8}"; fi
    return "${FIXTURE_CURL_RC:-0}"
}
trun() {
    local seconds=$1
    shift
    case "$1" in
        hostname) printf '%s\n' "$FIXTURE_HOST" ;;
        systemctl|bash) return 0 ;;
        curl) shift; fixture_curl "$@" ;;
        python3|awk|openssl) timeout "$seconds" "$@" ;;
        *) return 88 ;;
    esac
}
read_panel_base() { PANEL_BASE=fixture-login; }
print_access_proof() { printf 'ACCESS_PROOF\n'; }
''' + section(text, "panel_login_complete() {", "check_external() (") + section(
    text, "panel_domain_normalize() {", "print_banner() {") + section(
    text, "menu_read() {", "menu_account_action() {") + section(
    text, "menu_domain_prompt() {", "cert_days_left() {") + section(
    text, "verify() {", "print_access_proof() {") + r'''
panel_dns_lookup() {
    printf '%s\n' "$FIXTURE_DNS"
    return "${FIXTURE_DNS_RC:-0}"
}
'''

    def run_script(self, operation, keys="", **env):
        return subprocess.run(["/bin/bash", "-c", self.script + "\n" + operation],
                              input=keys, text=True, capture_output=True, timeout=10,
                              env=self.env | env, start_new_session=True)

    def prompt(self, keys, **env):
        return self.run_script('DOMAIN=""; if menu_domain_prompt; then '
                               'printf "SELECTED=%s\\n" "$DOMAIN"; else printf "BACK\\n"; fi',
                               keys, **env)

    def certificate(self, domain=DOMAIN, *, san=None, webroot="/var/www/acme", days=90):
        live = self.root / "letsencrypt" / "live" / domain
        live.mkdir(parents=True)
        pem, key = live / "fullchain.pem", live / "privkey.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", str(days),
                        "-subj", f"/CN={san or domain}", "-addext", f"subjectAltName=DNS:{san or domain}",
                        "-keyout", str(key), "-out", str(pem)],
                       check=True, timeout=5, capture_output=True, env=self.env)
        (live / "chain.pem").write_bytes(pem.read_bytes())
        with self.trust.open("ab") as store:
            store.write(pem.read_bytes())
        (self.renewal / f"{domain}.conf").write_text(
            f"[renewalparams]\nauthenticator = webroot\nwebroot_path = {webroot},\n"
            f"[[webroot_map]]\n{domain} = {webroot}\n")
        return key

    def test_retained_certificate_is_suggested_and_enter_selects_it(self):
        self.certificate()
        result = self.prompt("\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("retained TLS certificate", result.stdout)
        self.assertIn(f"SELECTED={DOMAIN}", result.stdout)

    def test_back_remains_available_with_default(self):
        self.certificate()
        result = self.prompt("0\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("retained TLS certificate", result.stdout)
        self.assertIn("BACK", result.stdout)
        self.assertNotIn("SELECTED=", result.stdout)

    def test_wrong_name_or_private_key_is_not_suggested(self):
        self.certificate(san="wrong.example.test")
        key = self.certificate("another.example.test")
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                        "ec_paramgen_curve:prime256v1", "-out", str(key)],
                       check=True, timeout=5, capture_output=True, env=self.env)
        # A present but invalid lineage is still eligible to be deleted if owned.
        for option in (DOMAIN, "another.example.test"):
            with self.subTest(option=option):
                result = self.run_script(f'panel_ssl_usable "{option}"')
                self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("retained TLS certificate", self.prompt("\n").stdout)

    def test_non_panel_certificate_is_not_selected_for_removal(self):
        self.certificate(webroot="/var/www/acme-foreign")
        (self.root / "nginx-site").write_text(f"    server_name {DOMAIN};\n")
        result = self.run_script("panel_owned_ssl_domain")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_owned_lineage_can_be_found_after_uninstall_but_not_if_no_pem(self):
        self.certificate()
        result = self.run_script("panel_owned_ssl_domain")
        self.assertEqual(result.stdout, DOMAIN, result.stderr)
        (self.root / "letsencrypt" / "live" / DOMAIN / "fullchain.pem").unlink()
        result = self.run_script("panel_owned_ssl_domain")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_two_retained_certificates_are_not_guessed(self):
        self.certificate()
        self.certificate("another.example.test")
        result = self.prompt("\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("BACK", result.stdout)
        self.assertNotIn("SELECTED=", result.stdout)
        self.assertNotIn("retained TLS certificate", result.stdout)

    def test_dns_rejects_a_stale_aaaa_even_when_a_is_correct(self):
        result = self.prompt(f"{DOMAIN}\n0\n", FIXTURE_DNS="192.0.2.10\n2001:db8::beef")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("AAAA", result.stderr)
        self.assertIn("BACK", result.stdout)
        self.assertNotIn("SELECTED=", result.stdout)
        self.assertNotIn("2001:db8::beef", result.stderr)

    def test_dns_accepts_ipv6_only_and_compares_normalized_addresses(self):
        result = self.prompt(f"{DOMAIN}\n", FIXTURE_DNS="2001:DB8::10",
                             FIXTURE_HOST="2001:0db8:0000:0000:0000:0000:0000:0010")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"SELECTED={DOMAIN}", result.stdout)

    def test_dns_lookup_problems_never_select_domain(self):
        for records, rc, message in (("", "0", "no A or AAAA"),
                                     ("192.0.2.10", "1", "lookup failed")):
            with self.subTest(records=records, rc=rc):
                result = self.prompt(f"{DOMAIN}\n0\n", FIXTURE_DNS=records, FIXTURE_DNS_RC=rc)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertNotIn("SELECTED=", result.stdout)

    def test_verify_checks_tls_at_the_actual_login_path_not_root(self):
        result = self.run_script("verify")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("VERIFY: OK", result.stdout)
        self.assertIn("ACCESS_PROOF", result.stdout)
        args = (self.root / "curl-args").read_text()
        self.assertIn(f"--resolve {DOMAIN}:443:127.0.0.1", args)
        self.assertIn("--noproxy *", args)
        self.assertNotIn("--insecure", args)
        self.assertNotIn("/fixture-login/", args + result.stdout + result.stderr)

    def test_verify_rejects_empty_generic_and_truncated_http_200(self):
        for body in ("", "<html><body>Welcome to nginx</body></html>",
                     LOGIN_HTML.removesuffix("</html>")):
            with self.subTest(body=body):
                result = self.run_script("verify", FIXTURE_HTML=body)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("complete Quantum login HTML", result.stderr)
                self.assertNotIn("VERIFY: OK", result.stdout)
                self.assertNotIn("ACCESS_PROOF", result.stdout)
                self.assertNotIn("/fixture-login/", result.stdout + result.stderr)

    def test_verify_rejects_non_html_content_type(self):
        result = self.run_script("verify", FIXTURE_TYPE="text/plain")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotIn("ACCESS_PROOF", result.stdout)

    def test_verify_reports_tls_and_proxy_errors_even_when_sockets_are_listening(self):
        for status, rc, message in (("502", "0", "HTTP 502"), ("404", "0", "HTTP 404"),
                                    ("000", "60", "TLS/connection"), ("200", "28", "TLS/connection"),
                                    ("200", "18", "TLS/connection")):
            with self.subTest(status=status, rc=rc):
                result = self.run_script("verify", FIXTURE_HTTP=status, FIXTURE_CURL_RC=rc)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stderr)
                self.assertNotIn("VERIFY: OK", result.stdout)
                self.assertNotIn("ACCESS_PROOF", result.stdout)
                self.assertNotIn("/fixture-login/", result.stdout + result.stderr)

    def init_frontend(self, *, layout=None, foreign=None):
        self.front = self.root / "frontend"
        self.nginx = self.front / "nginx"
        available, enabled = (self.nginx / f"sites-{kind}" for kind in ("available", "enabled"))
        self.site, self.site_link = (d / "quantum-panel.conf" for d in (available, enabled))
        self.catch, self.catch_link = (d / "quantum-panel-catchall.conf" for d in (available, enabled))
        self.ngx_map = self.nginx / "conf.d" / "quantum-panel-map.conf"
        self.hook = self.front / "quantum-panel-reload.sh"
        self.dropin = self.front / "service.d" / "trusted-proxy.conf"
        for directory in (available, enabled, self.ngx_map.parent, self.dropin.parent):
            directory.mkdir(parents=True)
        layout = layout or f"http {{ include {self.nginx}/conf.d/*.conf; include sites-enabled/*; }}"
        foreign = foreign or "server { listen 80 default_server; server_name other.example.test; }"
        main = self.nginx / "nginx.conf"
        main.write_text(layout)
        (available / "default").write_text(foreign)
        default = enabled / "default"
        default.symlink_to("../sites-available/default")
        (self.root / "nginx-dump").write_text(
            f"# configuration file {main}:\n{layout}\n\n"
            f"# configuration file {default}:\n{foreign}\n")

    def frontend_state(self):
        return {str(p.relative_to(self.front)): (
                    p.readlink() if p.is_symlink() else p.read_bytes(),
                    stat.S_IMODE(p.lstat().st_mode), p.lstat().st_mtime_ns)
                for p in self.front.rglob("*") if p.is_file() or p.is_symlink()}

    def seed_managed_frontend(self, *, enabled=True):
        self.site.write_text(f"# {self.site} — written by install-panel.sh\n"
                             "# (phase59/installer-v2). Re-run to regenerate.\n"
                             "server { listen 80; server_name old.example.test; }\n")
        self.site.chmod(0o640)
        if enabled:
            self.site_link.symlink_to("../sites-available/quantum-panel.conf")
        self.catch.write_text(f"# {self.catch} — written by\n"
                              "# install-panel.sh. Deployed ONLY when no other config declares\n")
        self.ngx_map.write_text("# quantum-panel: Connection header for WebSocket/SSE proxying (http context)\n"
                                "map $http_upgrade $connection_upgrade { default upgrade; '' close; }\n")
        self.hook.write_text("#!/bin/sh\n# quantum-panel: reload (never restart) nginx after a certificate renewal\nexit 0\n")
        self.hook.chmod(0o750)
        self.dropin.write_text("[Service]\nEnvironment=TRUSTED_PROXY_IPS=127.0.0.1\n")

    def lifecycle(self, operation="run_install", **env):
        text = INSTALLER.read_text(encoding="utf-8")
        original = self.script
        self.script += r'''
SCRIPT_NAME=install-panel.sh SCRIPT_VERSION=fixture VERSION=fixture
CHECK_ONLY=0 NO_START="${FIXTURE_NO_START:-0}" EMAIL="" TLS_PORT=7443
WITH_HOST_TUNING="${FIXTURE_TUNING:-0}"
STEP_TOTAL=12 UNIT_CHANGED=0 DROPIN_CHANGED=0 BIND_CHANGED=0 RESTART_PANEL=0 REPLACED_BINARY=0
PANEL_USER=quantum-panel
STATE_DIR="$ROOT/panel-state" UNIT="$ROOT/panel.service"
NGINX_SITE="$ROOT/frontend/nginx/sites-available/quantum-panel.conf"
NGINX_ENABLED="$ROOT/frontend/nginx/sites-enabled/quantum-panel.conf"
NGINX_MAP="$ROOT/frontend/nginx/conf.d/quantum-panel-map.conf"
CATCHALL_SITE="$ROOT/frontend/nginx/sites-available/quantum-panel-catchall.conf"
CATCHALL_ENABLED="$ROOT/frontend/nginx/sites-enabled/quantum-panel-catchall.conf"
ACME_WEBROOT="$ROOT/acme"
RENEW_HOOK="$ROOT/frontend/quantum-panel-reload.sh"
TRUSTED_PROXY_DROPIN="$ROOT/frontend/service.d/trusted-proxy.conf"
'''
        self.script += (section(text, 'QUANTUM_TMPDIR=""', "acquire_lock() {")
                        + section(text, "q_backup_file() {", "apt_install() {")
                        + section(text, "write_unit() {", "bind_step() {")
                        + section(text, "nginx_test_config() {", "fw_allow_tag() {")
                        + section(text, "start_service() {", "verify() {")
                        + section(text, "check_install() {", "verify_binary_only() {")
                        + section(text, "panel_prereq_step() {", "panel_uninstall() {")
                        + section(text, "run_install() {", "menu_read() {"))
        # Redirect legacy hard-coded paths before the old installer can run.
        self.script = self.script.replace("/etc/nginx", str(self.nginx))
        self.script += r'''
event() { printf '%s\n' "$*" >> "$ROOT/events"; }
need_root() { :; }
need_systemd() { :; }
start_install_log() { :; }
acquire_lock() { :; }
step() { :; }
install_binary() { event binary; printf '#!/bin/sh\nexit 0\n' > "$BIN"; chmod 700 "$BIN"; }
management_cli_step() { event console; }
create_user() { event user; }
credential_step() { event credential; }
bind_step() { event bind; }
panel_json_port() { printf '%s' "$2"; }
hardening_step() { event HOST_TUNING; }
ip() { event unexpected-bare-ip; }
id() { return 1; } # Never look up or change ownership of a real user.
rm() {
    if [[ ${FIXTURE_SNAPSHOT_CLEANUP_FAIL:-0} == 1 && "$*" == "-rf -- $ROOT/quantum-nginx-snap."* ]]; then
        return 1
    fi
    command rm "$@"
}
print_final_notes() { printf 'INSTALL_COMPLETE\n'; }
fw_allow_tag() { event "firewall $1"; }
firewall_step() { event firewall; }
chown() { [[ "$*" == "www-data:www-data $ACME_WEBROOT" ]] || return 88; event webroot-chown; }
sleep() { :; }
panel_dns_lookup() {
    event dns
    printf '%s\n' "$FIXTURE_DNS"
    return "${FIXTURE_DNS_RC:-0}"
}
panel_ssl_usable() { [[ ${FIXTURE_CERT:-present} == present || -e "$ROOT/cert-issued" ]]; }
panel_owns_renewal() { [[ ${FIXTURE_RENEWAL_OWNED:-1} == 1 ]]; }
have() {
    case "$1" in
        nginx) [[ ${FIXTURE_NGINX_MISSING:-0} == 0 ]] ;;
        certbot) [[ ${FIXTURE_CERTBOT_MISSING:-0} == 0 || -e "$ROOT/certbot-installed" ]] ;;
        curl|openssl|update-ca-certificates|python3) return 0 ;;
        *) return 1 ;;
    esac
}
apt_install() {
    event "apt $*"
    [[ ${!#} == certbot ]] || return 1
    touch "$ROOT/certbot-installed"
}
systemctl() { trun 15 systemctl "$@"; }
trun() {
    local seconds=$1 phase=original
    shift
    case "$1" in
        hostname) printf '%s\n' "$FIXTURE_HOST" ;;
        bash) return 0 ;; # TCP probes never execute
        python3|awk|sed|grep|cat) timeout "$seconds" "$@" ;;
        curl) shift; fixture_curl "$@" ;;
        nginx|systemctl)
            if grep -Fqs "server_name $DOMAIN;" "$NGINX_SITE"; then
                phase=http
                if grep -qs 'listen 443' "$NGINX_SITE"; then phase=tls; fi
            fi
            event "$* ($phase)"
            case "$*" in
                'nginx -T') [[ ${FIXTURE_DUMP_FAIL:-0} == 0 ]] && cat "$ROOT/nginx-dump" ;;
                'nginx -t') [[ ${FIXTURE_TEST_FAIL:-none} != "$phase" ]] ;;
                'systemctl reload nginx') [[ ${FIXTURE_RELOAD_FAIL:-none} != "$phase" ]] ;;
                'systemctl is-active --quiet nginx') [[ ${FIXTURE_NGINX_INACTIVE:-0} == 0 || -e "$ROOT/nginx-started" ]] ;;
                'systemctl start nginx') touch "$ROOT/nginx-started" ;;
                'systemctl stop nginx') rm -f "$ROOT/nginx-started" ;;
                'systemctl restart quantum-panel.service') [[ ${FIXTURE_PANEL_START_FAIL:-none} != restart ]] ;;
                'systemctl enable --now quantum-panel.service') [[ ${FIXTURE_PANEL_START_FAIL:-none} != enable ]] ;;
                'systemctl '*) return 0 ;;
                *) return 88 ;;
            esac ;;
        certbot)
            event certbot
            case ${FIXTURE_ISSUE:-issued} in
                issued) touch "$ROOT/cert-issued" ;;
                invalid) return 0 ;;
                failed) return 1 ;;
            esac ;;
        *) return 88 ;;
    esac
}
'''
        try:
            return self.run_script(operation, **env)
        finally:
            self.script = original

    def events(self):
        path = self.root / "events"
        return path.read_text().splitlines() if path.exists() else []

    def assert_install_refused(self, result, diagnostic):
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 1, output)
        self.assertIn(diagnostic, output)
        self.assertNotIn("INSTALL_COMPLETE", output)
        self.assertNotIn("ACCESS_PROOF", output)
        self.assertNotIn("/fixture-login/", output)

    def test_dns_failure_precedes_nginx_package_and_panel_writes(self):
        self.init_frontend()
        result = self.lifecycle(FIXTURE_DNS="192.0.2.20", FIXTURE_NGINX_MISSING="1")
        self.assert_install_refused(result, "domain DNS verification failed")
        self.assertEqual(self.events(), ["dns"])
        self.assertFalse((self.root / "bin").exists())

    def test_loopback_dns_is_not_eligible_for_a_public_install(self):
        self.init_frontend()
        result = self.lifecycle(FIXTURE_DNS="127.0.0.1", FIXTURE_HOST="127.0.0.1")
        self.assert_install_refused(result, "domain DNS verification failed")
        self.assertEqual(self.events(), ["dns"])

    def test_missing_required_nginx_precedes_panel_writes(self):
        self.init_frontend()
        result = self.lifecycle(FIXTURE_NGINX_MISSING="1")
        self.assert_install_refused(result, "nginx is required")
        self.assertEqual(self.events(), ["dns", "apt --no-install-recommends nginx"])
        self.assertFalse((self.root / "bin").exists())

    def test_invalid_nginx_baseline_precedes_panel_writes(self):
        self.init_frontend()
        result = self.lifecycle(FIXTURE_DUMP_FAIL="1")
        self.assert_install_refused(result, "nginx -T")
        self.assertEqual(self.events(), ["dns", "nginx -T (original)"])
        self.assertFalse((self.root / "panel.service").exists())

    def test_commented_or_wrong_context_nginx_include_is_not_a_layout(self):
        self.init_frontend(layout="include sites-enabled/*;\nhttp {\n"
                          "# include sites-enabled/*;\ninclude conf.d/*.conf;\n}")
        before = self.frontend_state()
        result = self.lifecycle()
        self.assert_install_refused(result, "nginx layout")
        self.assertNotIn("binary", self.events())
        self.assertEqual(self.frontend_state(), before)

    def test_foreign_exact_server_name_precedes_panel_writes(self):
        self.init_frontend(foreign='server { listen 443 ssl; server_name other.example.test\n'
                                   '    "PANEL.EXAMPLE.TEST."; }')
        before = self.frontend_state()
        result = self.lifecycle()
        self.assert_install_refused(result, "foreign nginx")
        self.assertEqual(self.events(), ["dns", "nginx -T (original)"])
        self.assertEqual(self.frontend_state(), before)

    def test_unmarked_map_is_not_owned_just_because_of_its_fixed_name(self):
        self.init_frontend()
        self.ngx_map.write_text("# this map is not Quantum's\nmap $http_upgrade $connection_upgrade {}\n")
        before = self.frontend_state()
        result = self.lifecycle()
        self.assert_install_refused(result, "unowned")
        self.assertNotIn("binary", self.events())
        self.assertEqual(self.frontend_state(), before)

    def test_foreign_dangling_enabled_link_is_not_replaced(self):
        self.init_frontend()
        self.site_link.symlink_to("../sites-available/not-present.conf")
        before = self.frontend_state()
        result = self.lifecycle()
        self.assert_install_refused(result, "unowned")
        self.assertNotIn("binary", self.events())
        self.assertEqual(self.frontend_state(), before)

    def test_default_install_keeps_unit_sandbox_without_host_tuning(self):
        self.init_frontend(foreign=f'server {{ listen 80 default_server; server_name x.{DOMAIN} *.{DOMAIN};\n'
                                   f'    # server_name {DOMAIN};\n    return 404 "#{DOMAIN}"; }}')
        before = self.frontend_state()
        result = self.lifecycle(FIXTURE_CERT="missing", FIXTURE_CERTBOT_MISSING="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("INSTALL_COMPLETE", result.stdout)
        events = self.events()
        self.assertNotIn("HOST_TUNING", events)
        self.assertNotIn("unexpected-bare-ip", events)
        self.assertLess(events.index("dns"), events.index("nginx -T (original)"))
        self.assertLess(events.index("nginx -T (original)"), events.index("binary"))
        self.assertEqual([e for e in events if e.startswith("apt ")],
                         ["apt --no-install-recommends certbot"])
        unit = (self.root / "panel.service").read_text()
        self.assertNotIn("LimitNOFILE=2097152", unit)
        for setting in ("ProtectSystem=strict", "NoNewPrivileges=yes", "ProtectKernelTunables=yes"):
            self.assertIn(setting, unit)
        self.assertIn("$quantum_panel_connection_upgrade", self.ngx_map.read_text())
        self.assertIn("$quantum_panel_connection_upgrade", self.site.read_text())
        self.assertFalse(self.catch_link.exists())
        self.assertEqual({k: self.frontend_state()[k] for k in before}, before)

    def test_retained_trusted_certificate_needs_no_certbot_package(self):
        self.init_frontend()
        result = self.lifecycle(FIXTURE_CERTBOT_MISSING="1", FIXTURE_RENEWAL_OWNED="0")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(any(e.startswith("apt ") or e == "certbot" for e in self.events()))
        self.assertFalse(self.hook.exists())

    def test_no_start_cannot_claim_a_completed_install(self):
        self.init_frontend()
        result = self.lifecycle(FIXTURE_NO_START="1")
        self.assert_install_refused(result, "--no-start")
        self.assertEqual(self.events(), [])

    def check_rollback(self, diagnostic, *, enabled=True, **env):
        self.init_frontend(foreign="server { listen 8080; server_name other.example.test; }")
        self.seed_managed_frontend(enabled=enabled)
        before = self.frontend_state()
        result = self.lifecycle(FIXTURE_CERT="missing", **env)
        self.assert_install_refused(result, diagnostic)
        self.assertEqual(self.frontend_state(), before)

    def test_nginx_validation_restores_owned_files_and_a_disabled_vhost(self):
        self.check_rollback("nginx -t", enabled=False, FIXTURE_TEST_FAIL="http")
        self.assertNotIn("systemctl reload nginx (http)", self.events())

    def test_certbot_failure_restores_original_files(self):
        self.check_rollback("no certificate issued", FIXTURE_ISSUE="failed")
        self.assertIn("systemctl reload nginx (original)", self.events())

    def test_unusable_issued_certificate_restores_original_files(self):
        self.check_rollback("did not leave a valid matching certificate", FIXTURE_ISSUE="invalid")

    def test_tls_stage_validation_restores_original_files(self):
        self.check_rollback("nginx -t", FIXTURE_TEST_FAIL="tls")
        self.assertNotIn("systemctl reload nginx (tls)", self.events())
        self.assertIn("systemctl reload nginx (original)", self.events())

    def test_http_reload_failure_is_fatal_and_restores_original_files(self):
        self.check_rollback("reload nginx failed", FIXTURE_RELOAD_FAIL="http")
        self.assertNotIn("certbot", self.events())

    def test_tls_reload_failure_is_fatal_and_restores_original_files(self):
        self.check_rollback("reload nginx failed", FIXTURE_RELOAD_FAIL="tls")
        self.assertIn("systemctl reload nginx (original)", self.events())
        self.assertNotIn("systemctl enable --now quantum-panel.service (tls)", self.events())

    def test_failed_panel_restart_is_not_success_even_when_old_process_is_active(self):
        self.init_frontend()
        before = self.frontend_state()
        result = self.lifecycle(FIXTURE_PANEL_START_FAIL="restart")
        self.assert_install_refused(result, "quantum-panel.service failed to start or restart")
        self.assertEqual(self.frontend_state(), before)

    def test_snapshot_cleanup_failure_does_not_undo_already_verified_config(self):
        self.init_frontend()
        result = self.lifecycle(FIXTURE_SNAPSHOT_CLEANUP_FAIL="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("could not remove the nginx rollback snapshot", result.stderr)
        self.assertIn("INSTALL_COMPLETE", result.stdout)
        self.assertTrue(self.site_link.is_symlink())
        self.assertNotIn("systemctl reload nginx (original)", self.events())

    def test_untrusted_served_certificate_rolls_back_a_fresh_nginx_setup(self):
        self.init_frontend()
        before = self.frontend_state()
        result = self.lifecycle(FIXTURE_CURL_RC="60", FIXTURE_NGINX_INACTIVE="1")
        self.assert_install_refused(result, "TLS/connection check")
        self.assertEqual(self.frontend_state(), before)
        self.assertIn("systemctl stop nginx (original)", self.events())
        self.assertFalse((self.root / "nginx-started").exists())

    def test_opt_in_reaches_legacy_tuning_fixture(self):
        self.init_frontend()
        result = self.lifecycle(FIXTURE_TUNING="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("HOST_TUNING", self.events())

    def test_check_reports_verification_failure_as_nonzero(self):
        self.init_frontend()
        result = self.lifecycle("install_binary; CHECK_ONLY=1; run_install", FIXTURE_CURL_RC="60")
        self.assert_install_refused(result, "TLS/connection check")

    def test_unit_writer_does_not_leave_a_return_trap_armed(self):
        self.init_frontend()
        result = self.lifecycle("outer() { write_unit; }; outer")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("unexpected-bare-ip", self.events())

    def test_completion_notes_report_only_on_server_verification(self):
        text = INSTALLER.read_text(encoding="utf-8")
        notes = section(text, "print_final_notes() {", "# Persistent log")
        result = self.run_script('quantum_fx() { :; }; print_success() { :; };\n'
                                 + notes + '\nprint_final_notes')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("On-server HTTPS verified; public ingress not tested", result.stdout)
        self.assertIn("bash install-panel.sh --check-external", result.stdout)

    def test_completion_banner_reports_only_on_server_verification(self):
        text = INSTALLER.read_text(encoding="utf-8")
        banner = section(text, "print_success() {", "# The panel keeps")
        master, slave = pty.openpty()
        try:
            result = subprocess.run(["/bin/bash", "-c", banner + "\nprint_success"],
                                    stdout=slave, stderr=subprocess.PIPE, env=self.env, timeout=5)
            os.set_blocking(master, False)
            output = os.read(master, 4096).decode() if select.select([master], [], [], 0)[0] else ""
        finally:
            os.close(slave)
            os.close(master)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("On-server HTTPS verified", output)
        self.assertIn("Public ingress not tested", output)

    def test_verify_only_checks_local_bytes_without_install_requirements(self):
        binary = self.root / "candidate"
        binary.write_bytes(b"offline candidate, never executed")
        checksum = hashlib.sha256(binary.read_bytes()).hexdigest()
        result = subprocess.run(["/bin/bash", str(INSTALLER), "--verify-only", "--binary", str(binary),
                                 "--checksum", checksum], env=self.env, timeout=5, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("checksum verified", result.stdout)
        self.assertNotIn("VERIFY: OK", result.stdout)

    # --- IP mode (owner's order 2026-12-06): no domain, no nginx -------------

    def ip_lifecycle(self, operation="run_install", **env):
        """run_install in IP mode with the real bind, certificate, verify and firewall code."""
        text = INSTALLER.read_text(encoding="utf-8")
        original = self.script
        self.script = self.script.replace("DOMAIN=panel.example.test\n", 'DOMAIN=""\n', 1)
        self.script += r'''
SCRIPT_NAME=install-panel.sh SCRIPT_VERSION=fixture VERSION=fixture
CHECK_ONLY=0 NO_START="${FIXTURE_NO_START:-0}" EMAIL="" TLS_PORT=7443 PORT=7777 BASE_PATH=""
WITH_HOST_TUNING="${FIXTURE_TUNING:-0}"
STEP_TOTAL=11 UNIT_CHANGED=0 DROPIN_CHANGED=0 BIND_CHANGED=0 RESTART_PANEL=0 REPLACED_BINARY=0
PANEL_USER=quantum-panel
STATE_DIR="$ROOT/panel-state" UNIT="$ROOT/panel.service"
IP_MODE="${FIXTURE_IP_MODE:-1}" PANEL_IP="${FIXTURE_PANEL_IP-192.0.2.10}"
mkdir -p "$PANEL_DIR"
'''
        self.script += (section(text, 'QUANTUM_TMPDIR=""', "acquire_lock() {")
                        + section(text, "q_backup_file() {", "apt_install() {")
                        + section(text, "write_unit() {", "credential_step() {")
                        + section(text, "firewall_step() {", "start_service() {")
                        + section(text, "start_service() {", "check_install() {")
                        + section(text, "check_install() {", "verify_binary_only() {")
                        + section(text, "ip_runtime_step() {", "# phase 14 prereqs")
                        + section(text, "panel_prereq_step() {", "panel_uninstall() {")
                        + section(text, "run_install() {", "menu_read() {")
                        + section(text, "panel_json_port() {", "# Arguments")
                        + section(text, "panel_config_value() {", "show_login_details() {")
                        + section(text, "cert_days_left() {", "panel_config_value() {"))
        self.script += r'''
event() { printf '%s\n' "$*" >> "$ROOT/events"; }
need_root() { :; }
need_systemd() { :; }
start_install_log() { :; }
acquire_lock() { :; }
step() { :; }
install_binary() { event binary; printf '#!/bin/sh\nexit 0\n' > "$BIN"; chmod 700 "$BIN"; }
management_cli_step() { event console; }
create_user() { event user; }
credential_step() {
    event credential
    [[ -e "$PANEL_DIR/panel.json" ]] && return 0
    printf '{"port": 7777, "tls_port": 7443, "base_path": "fixture-login", "bind_host": "", "http_bind_host": "127.0.0.1"}\n' \
        > "$PANEL_DIR/panel.json"
}
hardening_step() { event HOST_TUNING; }
id() { return 1; } # Never look up or change ownership of a real user.
sleep() { :; }
print_final_notes() { printf 'INSTALL_COMPLETE\n'; }
fw_allow_tag() { event "firewall $1 tag=$2"; }
nginx_preflight() { event unexpected-nginx; }
domain_step() { event unexpected-nginx; }
panel_dns_lookup() { event unexpected-dns; return 1; }
apt_install() {
    event "apt $*"
    local pkg
    for pkg in "$@"; do [[ "$pkg" == --* ]] || touch "$ROOT/installed-$pkg"; done
    return "${FIXTURE_APT_RC:-0}"
}
have() {
    local tool
    [[ -e "$ROOT/installed-$1" ]] && return 0
    for tool in ${FIXTURE_MISSING:-}; do [[ "$1" == "$tool" ]] && return 1; done
    [[ "$1" == curl || "$1" == python3 ]]
}
trun() {
    local seconds=$1
    shift
    case "$1" in
        "$BIN") [[ "${2:-}" == tls && "${3:-}" == ip ]] || return 88
                event "bin ${*:2}"
                [[ ${FIXTURE_TLS_FAIL:-0} == 0 ]] || return 1
                mkdir -p "$PANEL_DIR/tls"
                printf 'fixture certificate\n' > "$PANEL_DIR/tls/server.crt"
                printf 'fixture key\n' > "$PANEL_DIR/tls/server.key"
                printf 'fixture ca\n' > "$PANEL_DIR/tls/quantum-ca.crt"
                [[ ${FIXTURE_TLS_INCOMPLETE:-0} == 0 ]] || rm -f "$PANEL_DIR/tls/server.key"
                printf '{"domain": "%s", "source": "ip"}\n' "$4" > "$PANEL_DIR/tls/meta.json" ;;
        ip) [[ -n "${FIXTURE_ROUTE_SRC:-}" ]] || return 1
            printf '1.1.1.1 via 203.0.113.1 dev eth0 src %s uid 0\n' "$FIXTURE_ROUTE_SRC" ;;
        hostname) printf '%s\n' "$FIXTURE_HOST" ;;
        bash) return 0 ;; # TCP probes never execute
        systemctl) event "$*"
                   case "$*" in
                       'systemctl enable --now quantum-panel.service') [[ ${FIXTURE_PANEL_START_FAIL:-none} != enable ]] ;;
                       'systemctl restart quantum-panel.service') [[ ${FIXTURE_PANEL_START_FAIL:-none} != restart ]] ;;
                       'systemctl is-active quantum-panel.service') printf 'active\n' ;;
                       'systemctl is-active --quiet chrony') return 0 ;;
                       'systemctl is-active --quiet chrony'*|'systemctl is-active --quiet systemd-timesyncd') return 1 ;;
                       *) return 0 ;;
                   esac ;;
        journalctl) return 1 ;; # the test host's journal is not the fixture's
        curl) shift; fixture_curl "$@" ;;
        *) timeout "$seconds" "$@" ;;
    esac
}
'''
        try:
            return self.run_script(operation, **env)
        finally:
            self.script = original

    def assert_ip_install(self, result, address="192.0.2.10"):
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        self.assertIn("INSTALL_COMPLETE", result.stdout)
        events = self.events()
        for foreign in ("dns", "nginx", "apt ", "certbot", "unexpected", "HOST_TUNING"):
            self.assertFalse([event for event in events if foreign in event], events)
        order = ["binary", "console", "user", "credential", f"bin tls ip {address}",
                 "systemctl enable --now quantum-panel.service",
                 f"firewall 7443/tcp tag=quantum:installer:panel"]
        positions = [events.index(event) for event in order]
        self.assertEqual(positions, sorted(positions), events)
        return events

    def panel_config(self):
        return json.loads((self.root / "panel-dir" / "panel.json").read_text())

    def long_lived_ip_certificate(self):
        tls = self.root / "panel-dir" / "tls"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "800", "-subj", "/CN=192.0.2.10",
                        "-addext", "subjectAltName=IP:192.0.2.10",
                        "-keyout", str(tls / "server.key"), "-out", str(tls / "server.crt")],
                       check=True, timeout=5, capture_output=True, env=self.env)

    def test_ip_install_serves_https_itself_without_nginx(self):
        result = self.ip_lifecycle()
        events = self.assert_ip_install(result)
        self.assertIn("VERIFY: OK (on-server HTTPS with the panel's own CA; public ingress not tested)", result.stdout)
        self.assertIn("login URL: https://192.0.2.10:7443/fixture-login/", result.stdout)
        self.assertIn("open inbound TCP 7443", result.stdout)
        self.assertEqual(events[-1], "firewall 7443/tcp tag=quantum:installer:panel")
        config = self.panel_config()
        self.assertEqual((config["bind_host"], config["http_bind_host"]), ("", "127.0.0.1"))
        self.assertFalse((self.root / "nginx-site").exists())
        for setting in ("ProtectSystem=strict", "NoNewPrivileges=yes", "ProtectKernelTunables=yes"):
            self.assertIn(setting, (self.root / "panel.service").read_text())
        self.assertEqual((self.root / "panel-dir" / "install-mode").read_text(), "ip\n")
        self.assertEqual((self.root / "panel-dir" / "initial-login-url").read_text(),
                         "https://192.0.2.10:7443/fixture-login/\n")
        self.assertEqual(stat.S_IMODE((self.root / "panel-dir" / "initial-login-url").stat().st_mode), 0o600)

    def test_ip_login_probe_trusts_only_the_panel_ca_and_loopback(self):
        self.assert_ip_install(self.ip_lifecycle())
        args = (self.root / "curl-args").read_text()
        self.assertIn(f"--cacert {self.root / 'panel-dir' / 'tls' / 'quantum-ca.crt'}", args)
        self.assertIn("--resolve 192.0.2.10:7443:127.0.0.1", args)
        self.assertIn("--noproxy *", args)
        self.assertIn("--proto =https", args)
        for unsafe in ("--insecure", " -k ", "fixture-login"):
            self.assertNotIn(unsafe, args)

    def test_ip_install_converges_a_domain_mode_bind(self):
        panel_dir = self.root / "panel-dir"
        panel_dir.mkdir()
        (panel_dir / "panel.json").write_text(
            '{"bind_host": "127.0.0.1", "port": 7777, "tls_port": 7443, "base_path": "fixture-login"}\n')
        events = self.assert_ip_install(self.ip_lifecycle())
        config = self.panel_config()
        self.assertEqual((config["bind_host"], config["http_bind_host"]), ("", "127.0.0.1"))
        # A changed bind restarts the service instead of leaving the old one up.
        self.assertIn("systemctl restart quantum-panel.service", events)

    def test_bind_step_follows_the_declared_mode_and_is_idempotent(self):
        panel_dir = self.root / "panel-dir"
        panel_dir.mkdir()
        (panel_dir / "panel.json").write_text('{"bind_host": "127.0.0.1", "http_bind_host": "10.9.8.7"}\n')
        result = self.ip_lifecycle('IP_MODE=1 bind_step; echo "changed=$BIND_CHANGED"; BIND_CHANGED=0; '
                                   'IP_MODE=1 bind_step; echo "again=$BIND_CHANGED"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("changed=1\n", result.stdout)
        self.assertIn("again=0\n", result.stdout)
        config = self.panel_config()
        self.assertEqual((config["bind_host"], config["http_bind_host"]), ("", "127.0.0.1"))
        result = self.ip_lifecycle('IP_MODE=0 bind_step; echo "changed=$BIND_CHANGED"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("changed=1\n", result.stdout)
        # Domain mode: loopback again; the cleartext bind is loopback and stays.
        config = self.panel_config()
        self.assertEqual((config["bind_host"], config["http_bind_host"]), ("127.0.0.1", "127.0.0.1"))

    def test_ip_install_refusals(self):
        cases = (({"FIXTURE_TLS_FAIL": "1"}, "could not issue its IP certificate"),
                 ({"FIXTURE_TLS_INCOMPLETE": "1"}, "is missing"),
                 ({"FIXTURE_CURL_RC": "60"}, "TLS/connection check"),
                 ({"FIXTURE_HTTP": "404"}, "HTTP 404"),
                 ({"FIXTURE_HTML": "<html><body>Welcome to nginx</body></html>"}, "complete Quantum login HTML"),
                 ({"FIXTURE_PANEL_START_FAIL": "enable"}, "failed to start or restart"))
        for setting, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic):
                result = self.ip_lifecycle(**setting)
                self.assert_install_refused(result, diagnostic)
                self.assertFalse([event for event in self.events() if event.startswith("firewall")], self.events())
                self.assertFalse((self.root / "panel-dir" / "install-mode").exists())

    def test_ip_mode_needs_an_address_it_can_prove(self):
        result = self.ip_lifecycle(FIXTURE_PANEL_IP="")
        self.assert_install_refused(result, "could not detect a public IPv4 address")
        self.assertEqual(self.events(), [])
        result = self.ip_lifecycle(FIXTURE_PANEL_IP="", FIXTURE_ROUTE_SRC="10.0.0.5")
        self.assert_install_refused(result, "could not detect a public IPv4 address")
        for source, detected in (("8.8.4.4", "8.8.4.4"), ("192.0.2.10", ""), ("", "")):
            with self.subTest(source=source):
                result = self.ip_lifecycle("panel_ip_detect", FIXTURE_ROUTE_SRC=source)
                self.assertEqual(result.stdout, detected, result.stderr)
                self.assertEqual(result.returncode, 0 if detected else 1)

    def test_ip_mode_makes_sure_of_its_tools_before_the_first_install_step(self):
        result = self.ip_lifecycle(FIXTURE_MISSING="curl")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        events = self.events()
        self.assertLess(events.index("apt --no-install-recommends curl"), events.index("binary"))
        before = len(events)
        # curl was installed a moment ago, so only python3 is missing now — and
        # a failed install stops the run before the first install step.
        result = self.ip_lifecycle(FIXTURE_MISSING="curl python3", FIXTURE_APT_RC="1")
        self.assert_install_refused(result, "IP mode prerequisite installation failed")
        events = self.events()[before:]
        self.assertEqual(events, ["systemctl is-active --quiet chrony", "apt --no-install-recommends python3"])

    def test_check_follows_the_installed_ip_mode_without_the_flag(self):
        self.assert_ip_install(self.ip_lifecycle())
        result = self.ip_lifecycle("install_binary; CHECK_ONLY=1; run_install", FIXTURE_IP_MODE="0")
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        self.assertIn("IP mode: the panel serves HTTPS itself on port 7443 for 192.0.2.10", result.stdout)
        self.assertIn("VERIFY: OK (on-server HTTPS with the panel's own CA; public ingress not tested)", result.stdout)
        self.assertNotIn("bin tls ip 192.0.2.10", self.events()[-3:])
        self.assertNotIn("login URL: https://panel.example.test", output)

    def test_ip_certificate_is_not_reissued_while_it_is_valid(self):
        self.assert_ip_install(self.ip_lifecycle())
        self.long_lived_ip_certificate()
        before = len(self.events())
        events = self.assert_ip_install(self.ip_lifecycle())[before:]
        self.assertNotIn("bin tls ip 192.0.2.10", events)
        self.assertNotIn("systemctl restart quantum-panel.service", events)

    def test_status_table_reports_the_ip_mode_install(self):
        self.assert_ip_install(self.ip_lifecycle())
        self.long_lived_ip_certificate()
        result = self.ip_lifecycle('menu_heading() { :; }; panel_ssl_domain() { :; }; print_panel_status')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r"login +https://192\.0\.2\.10:7443/fixture-login/")
        self.assertRegex(result.stdout, r"ssl +panel CA \(192\.0\.2\.10\) · \d+ days left")
        self.assertIn("not used — IP mode (the panel serves HTTPS itself)", result.stdout)
        self.assertNotIn("Let's Encrypt", result.stdout)

    def test_completion_notes_ip_mode_name_the_address_and_the_panel_ca(self):
        text = INSTALLER.read_text(encoding="utf-8")
        notes = section(text, "print_final_notes() {", "# Persistent log")
        result = self.run_script('quantum_fx() { :; }; print_success() { :; };\n'
                                 'IP_MODE=1 PANEL_IP=192.0.2.10 TLS_PORT=7443\n' + notes + '\nprint_final_notes')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("done — login: https://192.0.2.10:7443/fixture-login/", result.stdout)
        self.assertIn("/tls/quantum-ca.crt", result.stdout)
        self.assertIn(f"copy {self.root / 'panel-dir'}/tls/quantum-ca.crt there and pass --ca-file to the agent installer",
                      result.stdout)
        self.assertIn("open inbound TCP 7443", result.stdout)
        self.assertNotIn("--check-external", result.stdout)

    def test_uninstall_takes_the_panels_ca_out_of_the_host_trust_store(self):
        # install-agent.sh anchors the panel's CA (quantum-panel-ca.crt) so
        # agents can verify an IP-mode panel; the panel's own uninstall
        # removes it together with the pre-nginx self-signed anchor, and
        # refreshes either family's trust store.
        text = INSTALLER.read_text(encoding="utf-8")
        start = text.index("panel_uninstall() {")
        uninstall = text[start:text.index("\n}\n", start)]
        for name in ("/usr/local/share/ca-certificates/quantum-panel-selfsigned.crt",
                     "/usr/local/share/ca-certificates/quantum-panel-ca.crt",
                     "/etc/pki/ca-trust/source/anchors/quantum-panel-ca.crt",
                     "update-ca-certificates", "update-ca-trust extract"):
            with self.subTest(name=name):
                self.assertIn(name, uninstall)

    def test_ip_flag_is_exclusive_and_validated_before_any_download(self):
        binary = self.root / "candidate"
        binary.write_bytes(b"offline candidate, never executed")
        checksum = hashlib.sha256(binary.read_bytes()).hexdigest()
        tail = ["--verify-only", "--binary", str(binary), "--checksum", checksum]
        for flags in (["--ip", "192.0.2.10"], ["--ip"], ["--ip", "10.0.0.7"]):
            with self.subTest(flags=flags):
                result = subprocess.run(["/bin/bash", str(INSTALLER), *flags, *tail], env=self.env,
                                        timeout=5, text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("checksum verified", result.stdout)
        for flags, diagnostic in ((["--domain", DOMAIN, "--ip"], "choose one way to reach the panel"),
                                 (["--ip", "999.1.1.1"], "--ip wants a public IPv4 address"),
                                 (["--ip", "127.0.0.1"], "--ip wants a public IPv4 address"),
                                 (["--ip", "0.0.0.0"], "--ip wants a public IPv4 address"),
                                 (["--ip", "224.0.0.1"], "--ip wants a public IPv4 address")):
            with self.subTest(flags=flags):
                result = subprocess.run(["/bin/bash", str(INSTALLER), *flags, *tail], env=self.env,
                                        timeout=5, text=True, capture_output=True)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(diagnostic, result.stderr)
                self.assertNotIn("checksum verified", result.stdout)

    def test_help_prints_the_whole_header_and_nothing_else(self):
        result = subprocess.run(["/bin/bash", str(INSTALLER), "--help"], env=self.env, timeout=5,
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("sudo bash install-panel.sh --ip [IPv4] [the same options]", result.stdout)
        self.assertIn("--domain (nginx + Let's Encrypt) or --ip (no domain)", result.stdout)
        self.assertEqual(result.stdout.splitlines()[-1],
                         "  refuses before any step unless --domain or --ip is given.")
        # The closing rule of the header (and the code after it) stays out.
        self.assertFalse([line for line in result.stdout.splitlines() if line.startswith("######")],
                         result.stdout)

    def test_install_without_domain_or_ip_is_refused_before_any_step(self):
        self.init_frontend()
        result = self.lifecycle('DOMAIN=""; run_install')
        self.assert_install_refused(result, "needs a domain or an IP address")
        self.assertEqual(self.events(), [])

    def test_domain_run_over_an_ip_install_verifies_through_nginx(self):
        # The installed marker still says "ip": the run declares nginx, and
        # that is what must be verified — not the old IP listener.
        self.init_frontend()
        stale = self.root / "panel-dir" / "tls"
        stale.mkdir(parents=True)
        (stale / "meta.json").write_text('{"domain": "192.0.2.10", "source": "ip"}\n')
        (self.root / "panel-dir" / "install-mode").write_text("ip\n")
        result = self.lifecycle()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        args = (self.root / "curl-args").read_text()
        self.assertIn("--resolve panel.example.test:443:127.0.0.1", args)
        self.assertNotIn("--cacert", args)
        self.assertNotIn("192.0.2.10:7443", args + result.stdout)
        self.assertEqual((self.root / "panel-dir" / "install-mode").read_text(), "nginx\n")
        self.assertIn("VERIFY: OK (local HTTPS; public ingress not tested)", result.stdout)
        self.assertNotIn("own CA", result.stdout)


class ExternalLoginTest(unittest.TestCase):
    url = f"https://{DOMAIN}/fixture-login/"

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="quantum-external-login-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.calls = self.root / "curl-args"
        for tool in ("grep", "python3", "sed", "timeout"):
            (self.root / tool).symlink_to(Path("/usr/bin", tool))
        self.env = {"PATH": temp.name, "LC_ALL": "C", "ROOT": temp.name,
                    "FIXTURE_URL": self.url, "FIXTURE_HTML": LOGIN_HTML,
                    "https_proxy": "http://127.0.0.1:1", "HOME": temp.name}
        (self.root / ".curlrc").write_text("insecure\nlocation\n")
        curl = self.root / "curl"
        curl.write_text(r'''#!/usr/bin/python3 -I
import json
import os
import sys

with open(os.path.join(os.environ["ROOT"], "curl-args"), "a") as log:
    print(json.dumps(sys.argv[1:]), file=log)
url, body = os.environ["FIXTURE_URL"], os.environ["FIXTURE_HTML"]
if "--config" not in sys.argv or sys.stdin.buffer.read(4096) != f'url = "{url}"\n'.encode():
    sys.exit(88)
print(url + "\n" + body, file=sys.stderr)
if os.environ.get("FIXTURE_OVERSIZE"):
    for _ in range(128):
        sys.stdout.buffer.write(b" " * 65536)
    open(os.path.join(os.environ["ROOT"], "streamed-all"), "w").close()
kind = os.environ.get("FIXTURE_TYPE", "text/html; charset=utf-8")
code = os.environ.get("FIXTURE_HTTP", "200")
sys.stdout.buffer.write(f"{body}\n{kind}\n{code}".encode())
sys.exit(int(os.environ.get("FIXTURE_CURL_RC", "0")))
''')
        curl.chmod(0o700)

    def probe(self, *args, keys=None, trace=False, **env):
        cmd = ["/bin/bash", "-x"] if trace else ["/bin/bash"]
        return subprocess.run(cmd + [str(INSTALLER), *(args or ("--check-external",))],
                              input=f"{self.url}\n" if keys is None else keys,
                              text=True, capture_output=True, timeout=7, env=self.env | env,
                              start_new_session=True)

    def assert_private(self, output):
        for private in (DOMAIN, "/fixture-login/", 'id="loginForm"'):
            self.assertNotIn(private, output)

    def assert_failed_probe(self, **env):
        result = self.probe(**env)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("HTTPS login not verified from this client", result.stderr)
        self.assertNotIn("HTTPS login verified", result.stdout)
        self.assert_private(result.stdout + result.stderr)
        self.assertEqual(len(self.calls.read_text().splitlines()), 1)

    def test_external_accepts_complete_html_without_disclosing_input(self):
        result = self.probe(trace=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("HTTPS login verified from this client", result.stdout)
        self.assert_private(result.stdout + result.stderr + self.calls.read_text())
        argv = json.loads(self.calls.read_text())
        self.assertEqual(argv[0], "-q")
        for flag, value in (("--noproxy", "*"), ("--proto", "=https"), ("--config", "-"),
                            ("--connect-timeout", "5"), ("--max-time", "10")):
            self.assertIn(flag, argv)
            self.assertEqual(argv[argv.index(flag) + 1], value)
        self.assertFalse(set(argv) & {"-k", "--insecure", "-L", "--location", "--location-trusted",
                                     "--resolve", "--connect-to", "--proxy", "--doh-url"})

    def test_external_accepts_explicit_443_and_root_login(self):
        url = f"https://{DOMAIN}:443/"
        result = self.probe(keys=url, FIXTURE_URL=url)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("HTTPS login verified from this client", result.stdout)

    def test_external_hides_tty_input_and_restores_echo(self):
        master, slave = pty.openpty()
        try:
            with subprocess.Popen(["/bin/bash", str(INSTALLER), "--check-external"], stdin=slave,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                  env=self.env, start_new_session=True) as proc:
                try:
                    deadline = time.monotonic() + 3
                    while proc.poll() is None and time.monotonic() < deadline:
                        if not termios.tcgetattr(slave)[3] & termios.ECHO:
                            break
                        time.sleep(0.01)
                    hidden = not termios.tcgetattr(slave)[3] & termios.ECHO
                    if hidden:
                        os.write(master, (self.url + "\n").encode())
                    elif proc.poll() is None:
                        proc.kill()
                    stdout, stderr = proc.communicate(timeout=5)
                finally:
                    if proc.poll() is None:
                        proc.kill()
            self.assertTrue(hidden, stdout + stderr)
            self.assertEqual(proc.returncode, 0, stdout + stderr)
            self.assertTrue(termios.tcgetattr(slave)[3] & termios.ECHO)
            echoed = os.read(master, 4096).decode() if select.select([master], [], [], 0)[0] else ""
            self.assert_private(stdout + stderr + echoed)
        finally:
            os.close(slave)
            os.close(master)

    def test_external_rejects_http_200_without_complete_login_html(self):
        for body, kind in ((LOGIN_HTML.removesuffix("</html>"), "text/html"),
                           ("<html><body>generic</body></html>", "text/html"),
                           (LOGIN_HTML, "text/plain")):
            with self.subTest(body=body, kind=kind):
                self.calls.unlink(missing_ok=True)
                self.assert_failed_probe(FIXTURE_HTML=body, FIXTURE_TYPE=kind)

    def test_external_rejects_failed_transfers_even_with_http_200(self):
        for code in ("18", "28"):
            with self.subTest(curl_exit=code):
                self.calls.unlink(missing_ok=True)
                self.assert_failed_probe(FIXTURE_CURL_RC=code)

    def test_external_rejects_tls_failure(self):
        self.assert_failed_probe(FIXTURE_HTTP="000", FIXTURE_CURL_RC="60")

    def test_external_rejects_redirect(self):
        self.assert_failed_probe(FIXTURE_HTTP="302")

    def test_external_caps_the_stream_without_a_content_length(self):
        self.assert_failed_probe(FIXTURE_OVERSIZE="1")
        self.assertFalse((self.root / "streamed-all").exists())

    def test_external_rejects_unsuitable_input_before_curl(self):
        bad = {"empty": "", "HTTP": self.url.replace("https:", "http:"),
               "port": self.url.replace(DOMAIN, DOMAIN + ":444"), "query": self.url + "?a=1",
               "fragment": self.url + "#frag", "userinfo": self.url.replace(DOMAIN, "user@" + DOMAIN),
               "IP": "https://192.0.2.1/", "hex IP": "https://0x7f.0x1/",
               "injected option": self.url + '\nurl = "https://other.example.test/"',
               "quote": self.url + '"', "NUL": self.url + "\0", "oversize": self.url + "a" * 2048}
        for case, url in bad.items():
            with self.subTest(case=case):
                result = self.probe(keys=url + "\n")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("expected one HTTPS login URL", result.stderr)
                self.assert_private(result.stdout + result.stderr)
                self.assertFalse(self.calls.exists())

    def test_external_refuses_mixed_options_before_normal_parsing(self):
        for args in (("--check-external", "--verify-only"), ("--help", "--check-external"),
                     ("--script-version", "--check-external"), ("--port", "--check-external"),
                     ("--check-external", "--check-external"), ("--check-external=" + self.url,)):
            with self.subTest(flag=args[0].partition("=")[0]):
                result = self.probe(*args)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("--check-external must be used alone", result.stderr)
                self.assert_private(result.stdout + result.stderr)
                self.assertFalse(self.calls.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
