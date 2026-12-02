#!/usr/bin/env python3
"""Exercise the installer's DNS, Certbot and HTTPS decisions without a host install."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import unittest


INSTALLER = Path(__file__).resolve().parents[1] / "install-panel.sh"
DOMAIN = "panel.example.test"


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
                    "FIXTURE_HOST": "192.0.2.10", "FIXTURE_HTTP": "200"}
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
trun() {
    local seconds=$1
    shift
    case "$1" in
        hostname) printf '%s\n' "$FIXTURE_HOST" ;;
        getent) printf '192.0.2.10 STREAM panel.example.test\n' ;;
        systemctl|bash) return 0 ;;
        curl)
            if [[ -n ${FIXTURE_TLS_PORT:-} ]]; then
                timeout "$seconds" "$@" --connect-to "$DOMAIN:443:127.0.0.1:$FIXTURE_TLS_PORT" --cacert "$SSL_CERT_FILE"
                return $?
            fi
            local args="$*" request="$*"
            if [[ "$args" == *'--config -'* ]]; then request=$(cat); fi
            printf '%s\n' "$args" > "$ROOT/curl-args"
            if [[ "$request" == *'/fixture-login/'* ]]; then
                printf '%s' "$FIXTURE_HTTP"
                return "${FIXTURE_CURL_RC:-0}"
            fi
            printf '%s' "${FIXTURE_ROOT_HTTP:-404}"
            ;;
        *) timeout "$seconds" "$@" ;;
    esac
}
read_panel_base() { PANEL_BASE=fixture-login; }
print_access_proof() { printf 'ACCESS_PROOF\n'; }
''' + section(text, "panel_domain_normalize() {", "print_banner() {") + section(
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

    def test_real_tls_probe_requires_the_complete_login_response(self):
        key = self.certificate()
        requests = []
        payload = b"<html><title>Quantum fixture</title></html>"

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                requests.append((self.path, self.headers["Host"]))
                self.send_response(200 if self.path == "/fixture-login/" else 404)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(payload) + int(self.server.truncate)))
                self.end_headers()
                self.wfile.write(payload)

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(key.with_name("fullchain.pem"), key)
        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            server.socket = context.wrap_socket(server.socket, server_side=True)
            server.truncate = False
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                env = {"FIXTURE_TLS_PORT": str(server.server_port)}
                ok = self.run_script("verify", **env)
                self.assertEqual(ok.returncode, 0, ok.stderr)
                self.assertIn("VERIFY: OK", ok.stdout)
                server.truncate = True
                broken = self.run_script("verify", **env)
                self.assertEqual(broken.returncode, 1, broken.stdout + broken.stderr)
                self.assertIn("TLS/connection check (curl exit 18)", broken.stderr)
                self.assertNotIn("VERIFY: OK", broken.stdout)
            finally:
                server.shutdown()
                thread.join(timeout=5)
        self.assertEqual(requests, [("/fixture-login/", DOMAIN)] * 2)

    def test_verify_reports_tls_and_proxy_errors_even_when_sockets_are_listening(self):
        for status, rc, message in (("502", "0", "HTTP 502"), ("404", "0", "HTTP 404"),
                                    ("000", "60", "TLS/connection"), ("200", "28", "TLS/connection")):
            with self.subTest(status=status, rc=rc):
                result = self.run_script("verify", FIXTURE_HTTP=status, FIXTURE_CURL_RC=rc,
                                         FIXTURE_ROOT_HTTP=status)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stderr)
                self.assertNotIn("VERIFY: OK", result.stdout)
                self.assertNotIn("ACCESS_PROOF", result.stdout)
                self.assertNotIn("/fixture-login/", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
