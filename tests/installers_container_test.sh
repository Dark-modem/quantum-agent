#!/usr/bin/env bash
###############################################################################
# tests/installers_container_test.sh — RELEASE-REQUESTS verification in a
# clean ubuntu:24.04 container named quantum-test-* (removed afterwards,
# with docker ps -a proof):
#
#   1. shellcheck clean on install-agent.sh + install-panel.sh
#   2. --verify-only --binary --checksum  → OK, works non-root, no systemd
#   3. --verify-only with a WRONG checksum → exit 1 printing expected: + got:
#   4. full install, wrong checksum → fails at the CHECKSUM, before systemd
#   5. full install, valid checksum → passes verification, dies at systemd
#   6. --verify-only without --checksum → clear error
#   7. interactive menu front-end: TTY gate, FORCE_MENU driving, flag skip
#
# Requires: docker CLI (docker or docker.exe) + go (to build the agent
# binary; or pass AGENT_BIN=<prebuilt linux binary>).
# Run: bash tests/installers_container_test.sh
###############################################################################
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

PREFIX="quantum-test-installers"
PFX2="quantum-test-devinstall-panel"   # phase59 domain-mode tests (own container)
CT="$PREFIX"
CT2="$PFX2"
WORK="$(pwd)/tests/.installer-work"
rm -rf "$WORK"; mkdir -p "$WORK"

cleanup() {
    docker rm -f "$CT" >/dev/null 2>&1 || true
    docker rm -f "$CT2" >/dev/null 2>&1 || true
    rm -rf tests/.installer-work 2>/dev/null || true
    echo "== proof: no test resources remain =="
    # Scoped to THIS test's prefixes: other sessions may legitimately run
    # their own quantum-test-* containers (e.g. quantum-test-eng45).
    docker ps -a --format '{{.Names}}' | grep "^$PREFIX" && echo "LEFTOVER CONTAINERS!" || echo "containers: none ✓"
    docker ps -a --format '{{.Names}}' | grep "^$PFX2" && echo "LEFTOVER CONTAINERS (devinstall)!" || echo "devinstall containers: none ✓"
}
trap cleanup EXIT

DOCKER="docker"
command -v docker >/dev/null 2>&1 || { DOCKER="docker.exe"; docker() { "$DOCKER" "$@"; }; }

$DOCKER info >/dev/null 2>&1 || { echo "SKIP: docker daemon not reachable"; trap - EXIT; exit 0; }
WINMOUNT="$(cygpath -m "$(pwd)" 2>/dev/null || pwd)"

echo "== building a real quantum-agent binary (linux/amd64) =="
if [ -n "${AGENT_BIN:-}" ]; then
    cp "$AGENT_BIN" "$WORK/quantum-agent-linux-amd64"
elif command -v go >/dev/null 2>&1; then
    GOFLAGS=-mod=mod GOPROXY=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
        go build -trimpath -o "$WORK/quantum-agent-linux-amd64" ./cmd/quantum-agent
else
    wsl.exe -d Ubuntu-24.04 -- bash -lc \
        "export GOFLAGS=-mod=mod GOPROXY=file:///tmp/goproxy,https://proxy.golang.org GOSUMDB=off GOPRIVATE=github.com/Dark-modem/* GOPATH=\$HOME/go; cd /mnt/c/Users/-Mahdi/Downloads/Quantum/01-REPOSITORIES/wt-phase4-installers && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o '$(cygpath -m "$WORK" | sed 's|^C:|/mnt/c|')/quantum-agent-linux-amd64' ./cmd/quantum-agent"
fi
[ -f "$WORK/quantum-agent-linux-amd64" ] || { echo "FAIL: no test binary"; exit 1; }
REAL_SUM="$(sha256sum "$WORK/quantum-agent-linux-amd64" | cut -d' ' -f1)"
echo "binary sha256: $REAL_SUM"

echo "== container up =="
docker rm -f "$CT" >/dev/null 2>&1 || true
docker run -d --name "$CT" --hostname "$CT" -v "${WINMOUNT}:/work" ubuntu:24.04 sleep 1200 >/dev/null
docker exec "$CT" bash -c "apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq shellcheck openssl curl python3 >/dev/null 2>&1" \
    || { echo "SKIP: container apt failed (no network?)"; exit 0; }
MSYS_NO_PATHCONV=1 docker exec "$CT" bash /work/tests/p59/setup-fakes.sh dns-only >/dev/null
BIN_IN="/work/tests/.installer-work/quantum-agent-linux-amd64"

pass=0; fail=0
ok()  { echo "  PASS: $1"; pass=$((pass+1)); }
bad() { echo "  FAIL: $1"; fail=$((fail+1)); }

echo "== 1. shellcheck =="
if docker exec "$CT" bash -c "cd /work && shellcheck -S warning install-agent.sh install-panel.sh"; then
    ok "shellcheck clean (both installers)"
else
    bad "shellcheck reported problems"
fi

echo "== 2. --verify-only OK case (non-root, no systemd) =="
out="$(docker exec -u 1000:1000 "$CT" bash -c "cd /work && bash install-agent.sh --verify-only --binary $BIN_IN --checksum $REAL_SUM" 2>&1)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && echo "$out" | grep -q "checksum verified"; then
    ok "--verify-only OK (non-root, no systemd): checksum verified"
else
    bad "--verify-only OK case (rc=$rc): $out"
fi

echo "== 3. --verify-only WRONG checksum =="
out="$(docker exec "$CT" bash -c "cd /work && bash install-agent.sh --verify-only --binary $BIN_IN --checksum 0000000000000000000000000000000000000000000000000000000000000000" 2>&1)" && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q "checksum mismatch" \
   && echo "$out" | grep -q "expected: 0000000000000000000000000000000000000000000000000000000000000000" \
   && echo "$out" | grep -q "got:      $REAL_SUM"; then
    ok "mismatch exits 1 printing expected: 0000… and got: $REAL_SUM"
else
    bad "mismatch output (rc=$rc): $out"
fi

echo "== 4. full install, WRONG checksum → fails BEFORE systemd =="
out="$(docker exec "$CT" bash -c "cd /work && bash install-agent.sh --binary $BIN_IN --checksum 0000000000000000000000000000000000000000000000000000000000000000 --server https://panel.example:7443 --token-file /dev/null" 2>&1)" && rc=0 || rc=$?
if echo "$out" | grep -q "checksum mismatch" && ! echo "$out" | grep -q "systemd is required"; then
    ok "wrong checksum fails at the CHECKSUM (before the systemd gate)"
else
    bad "ordering broken (rc=$rc): $out"
fi

echo "== 5. full install, VALID checksum → passes, dies at systemd =="
out="$(docker exec "$CT" bash -c "cd /work && bash install-agent.sh --binary $BIN_IN --checksum $REAL_SUM --server https://panel.example:7443 --token-file /dev/null" 2>&1)" && rc=0 || rc=$?
if echo "$out" | grep -q "systemd is required" && ! echo "$out" | grep -q "checksum mismatch"; then
    ok "valid checksum passes verification; systemd gate is the next stop"
else
    bad "valid-checksum full install (rc=$rc): $out"
fi

echo "== 6. --verify-only without --checksum =="
out="$(docker exec "$CT" bash -c "cd /work && bash install-agent.sh --verify-only --binary $BIN_IN" 2>&1)" && rc=0 || rc=$?
if echo "$out" | grep -q "requires --checksum"; then
    ok "missing --checksum reported clearly"
else
    bad "missing --checksum case (rc=$rc): $out"
fi


# ---- Phase-7 fixes (RUNBOOK-FIXES items 7, 8, 9 + panel-side 2/3) ----
# The inner scripts ride /work as files (no nested quoting in the test).

echo "== 7. enroll URL keeps the base path (item 7) =="
# NB: no pkill here — `pkill -f xstub` would match this bash -c's own
# command line and kill the shell before the stub starts (fresh container
# each run, so nothing to clean).
docker exec "$CT" bash -c 'nohup python3 -c "
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        code = 400 if self.path == \"/mybase/api/agent/enroll\" else 404
        self.send_response(code); self.send_header(\"Content-Length\", \"0\"); self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer((\"127.0.0.1\", 18901), H).serve_forever()
" > /tmp/stub.log 2>&1 & sleep 1' || true
# MSYS_NO_PATHCONV=1 (per-call, NOT exported): Git Bash would otherwise
# translate the "/work/..." file argument into a Windows path before
# docker.exe sees it.
if MSYS_NO_PATHCONV=1 docker exec "$CT" bash /work/tests/p7/norm.sh | grep -q "NORMALIZED:http://127.0.0.1:18901/mybase"; then
    ok "normalize_server_url keeps the base path (item 7)"
else
    bad "base-path normalization (item 7)"
fi

echo "== 9. self-signed TLS is gone; the installer is nginx-only =="
if docker exec "$CT" bash -c 'cd /work && ! grep -q "tls_selfsigned_step" install-panel.sh && grep -q "nginx-only: a domain is required" install-panel.sh'; then
    ok "no self-signed step; a domain-less install is refused before any change"
else
    bad "self-signed step survived or the domain gate is missing"
fi

echo "== 10. panel.json chowned to the service user (item 3) =="
out="$( { MSYS_NO_PATHCONV=1 docker exec "$CT" bash /work/tests/p7/owner.sh 2>&1 || true; } | tail -1)"
if echo "$out" | grep -q "quantum-panel"; then
    ok "panel.json chowned to the service user (item 3)"
else
    bad "panel.json ownership (out=$out)"
fi


# ---- Phase-59 installer-v2: --domain nginx/ACME flow + host hardening ----
# A SECOND container (quantum-test-devinstall-panel) with the real nginx
# binary, a faked systemctl (panel unit "active", nginx ops REAL), a faked
# certbot per mode, a stand-in panel binary and a loopback HTTP upstream.
# The installer's additive-hardening files are asserted too.

echo "== 11. phase59 container up (nginx + procps + fakes) =="
docker rm -f "$CT2" >/dev/null 2>&1 || true
docker run -d --name "$CT2" --hostname "$CT2" -v "${WINMOUNT}:/work" ubuntu:24.04 sleep 1800 >/dev/null
if ! docker exec "$CT2" bash -c "apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx openssl python3 curl procps fail2ban irqbalance unattended-upgrades >/dev/null 2>&1"; then
    echo "  SKIP: phase59 container apt failed (no network?) — domain tests not run"
    bad "phase59 container setup"
else
ok "phase59 container up (nginx, fail2ban, irqbalance, unattended-upgrades preinstalled)"
cp tests/p59/fake-panel.sh "$WORK/fake-panel.sh"
FAKE_IN="/work/tests/.installer-work/fake-panel.sh"
FAKE_SUM="$(MSYS_NO_PATHCONV=1 docker exec "$CT2" sha256sum "$FAKE_IN" | awk '{print $1}')"

setup_phase59() {
    MSYS_NO_PATHCONV=1 docker exec "$CT2" bash /work/tests/p59/setup-fakes.sh "$@" >/dev/null
}

panel_exec() { # scope test CA trust and loopback proxy bypass to these commands
    MSYS_NO_PATHCONV=1 docker exec -w /work \
        -e SSL_CERT_FILE=/tmp/qtest-phase59/ca.pem -e CURL_CA_BUNDLE=/tmp/qtest-phase59/ca.pem \
        -e NO_PROXY=127.0.0.1,panel.test.example -e no_proxy=127.0.0.1,panel.test.example "$@"
}

run_panel() { # args... → installer output; caller captures rc
    panel_exec "$CT2" bash ./install-panel.sh --binary "$FAKE_IN" --checksum "$FAKE_SUM" "$@" 2>&1
}

echo "== 12. nginx-only: a domain-less install is refused before any change =="
setup_phase59 success
out="$(run_panel --password testpw1234)" && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q "nginx-only: a domain is required"; then
    ok "domain-less install refused with the nginx-only message"
else
    bad "domain-less install (rc=$rc): $(echo "$out" | tail -5)"
fi
if docker exec "$CT2" bash -c \
   '[ ! -e /etc/quantum-panel ] && [ ! -e /usr/local/bin/quantum-panel ] && [ ! -e /etc/systemd/system/quantum-panel.service ] && [ ! -e /etc/nginx/sites-available/quantum-panel.conf ]'; then
    ok "nothing created: refused before the binary, unit and nginx"
else
    bad "domain-less install changed the host"
fi

echo "== 13. phase59: --domain + certbot SUCCESS (stock default site present → catchall skipped) =="
setup_phase59 success
out="$(run_panel --password testpw1234 --domain panel.test.example)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && grep -qF 'VERIFY: OK' <<< "$out"; then
    ok "domain install exits 0 and passes local verification"
else
    bad "domain success install (rc=$rc): $(echo "$out" | tail -8)"
fi
if docker exec "$CT2" bash -c '
    V=/etc/nginx/sites-available/quantum-panel.conf
    grep -q "proxy_pass http://127.0.0.1:7777" "$V" &&
    grep -q "server_name panel.test.example" "$V" &&
    grep -q "/.well-known/acme-challenge/" "$V" &&
    grep -q "listen 443 ssl http2" "$V" &&
    grep -q "/etc/letsencrypt/live/panel.test.example/fullchain.pem" "$V" &&
    grep -q "client_max_body_size 50M" "$V" &&
    grep -q "proxy_read_timeout 3600s" "$V" &&
    grep -q "proxy_send_timeout 3600s" "$V" &&
    grep -q "X-Forwarded-Proto" "$V" &&
    grep -q "Upgrade \$http_upgrade" "$V" &&
    grep -q "Connection \$connection_upgrade" "$V" &&
    grep -q "TLSv1.2 TLSv1.3" "$V" &&
    grep -q "Strict-Transport-Security" "$V" &&
    grep -q "ssl_stapling on" "$V" &&
    grep -q "server_tokens off" "$V" &&
    grep -q "gzip_comp_level 5" "$V" &&
    grep -q "return 301 https://" "$V" &&
    [ -L /etc/nginx/sites-enabled/quantum-panel.conf ]' 2>/dev/null; then
    ok "vhost complete: proxy_pass, ACME location, 443+redirect, hardening directives, symlink"
else
    bad "vhost content/symlink wrong"
fi
if docker exec "$CT2" bash -c 'grep -q "map \$http_upgrade \$connection_upgrade" /etc/nginx/conf.d/quantum-panel-map.conf'; then
    ok "websocket map written to the http context (conf.d)"
else
    bad "connection_upgrade map missing"
fi
if docker exec "$CT2" bash -c \
   '[ -f /etc/sysctl.d/99-quantum-panel.conf ] && [ -f /etc/systemd/system/quantum-tuner.service ] && [ -f /usr/local/bin/quantum-panel-tuner.sh ] && grep -q "LimitNOFILE=2097152" /etc/systemd/system/quantum-panel.service && grep -q "TasksMax=infinity" /etc/systemd/system/quantum-panel.service'; then
    ok "additive hardening present (sysctl drop-in, tuner, unit fd limits)"
else
    bad "hardening artifacts missing"
fi
if docker exec "$CT2" bash -c '[ ! -e /etc/nginx/sites-enabled/quantum-panel-catchall.conf ]'; then
    ok "catchall SKIPPED (stock default site already declares default_server)"
else
    bad "catchall deployed despite an existing default_server"
fi
if docker exec "$CT2" python3 -c '
import json
cfg = json.load(open("/etc/quantum-panel/panel.json"))
assert cfg.get("bind_host") == "127.0.0.1", cfg' 2>/dev/null; then
    ok "panel.json bind_host=127.0.0.1 (loopback-only panel)"
else
    bad "bind_host not set on successful issuance"
fi
if docker exec "$CT2" bash -c \
   'grep -q "TRUSTED_PROXY_IPS=127.0.0.1" /etc/systemd/system/quantum-panel.service.d/trusted-proxy.conf && nginx -t >/dev/null 2>&1'; then
    ok "trusted-proxy drop-in written; real `nginx -t` passes"
else
    bad "trusted-proxy drop-in or nginx -t failed"
fi
code80="$(panel_exec "$CT2" curl -s -m 10 -o /dev/null -w '%{http_code}' -H 'Host: panel.test.example' http://127.0.0.1/anything || true)"
base_path="$(panel_exec "$CT2" python3 -I -c \
    'import json; print(json.load(open("/etc/quantum-panel/panel.json"))["base_path"].strip("/"))' 2>/dev/null || true)"
code443=""
if [ -n "$base_path" ]; then
    code443="$(panel_exec "$CT2" curl -sS -m 10 -o /dev/null -w '%{http_code}' \
        --resolve panel.test.example:443:127.0.0.1 "https://panel.test.example/$base_path/" || true)"
fi
if [ "$code80" = "301" ]; then
    ok "live nginx :80 → 301 https (Host-based)"
else
    bad "live :80 redirect got code=$code80"
fi
if [ "$code443" = "200" ]; then
    ok "live nginx :443 validates TLS and proxies the configured login path (HTTP 200)"
else
    bad "live :443 login path or TLS failed (HTTP ${code443:-none})"
fi

echo "== 14. --domain + certbot FAILURE → closed on loopback, phase-1 vhost kept =="
setup_phase59 fail
out="$(run_panel --password testpw1234 --domain panel.test.example)" && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q "Mock certbot: simulated ACME failure" \
   && echo "$out" | grep -q "no certificate issued"; then
    ok "failed issuance is fatal and prints the exact certbot error"
else
    bad "failed issuance (rc=$rc): $(echo "$out" | tail -5)"
fi
if docker exec "$CT2" python3 -c '
import json
cfg = json.load(open("/etc/quantum-panel/panel.json"))
assert cfg.get("bind_host") == "127.0.0.1", cfg' 2>/dev/null \
   && docker exec "$CT2" bash -c \
   'V=/etc/nginx/sites-available/quantum-panel.conf; grep -q "/.well-known/acme-challenge/" "$V" && ! grep -q "listen 443" "$V" && ! grep -q "return 301" "$V" && nginx -t >/dev/null 2>&1'; then
    ok "panel stays on loopback (not exposed); phase-1 vhost answers ACME; nginx -t passes"
else
    bad "closed-state wrong (bind_host missing / 443 leaked / nginx broken)"
fi

echo "== 15. --domain + certbot ABSENT (apt stub fails) → fatal, panel closed =="
setup_phase59 absent
out="$(run_panel --password testpw1234 --domain panel.test.example)" && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q "certbot is required"; then
    ok "absent certbot is fatal with a clear message"
else
    bad "absent-certbot path (rc=$rc): $(echo "$out" | tail -5)"
fi
if docker exec "$CT2" bash -c \
   'grep -q "\"bind_host\": \"127.0.0.1\"" /etc/quantum-panel/panel.json && V=/etc/nginx/sites-available/quantum-panel.conf; grep -q "/.well-known/acme-challenge/" "$V" && ! grep -q "listen 443" "$V"' 2>/dev/null; then
    ok "absent certbot: loopback bind kept, phase-1 vhost only"
else
    bad "absent-certbot state wrong"
fi

echo "== 16. phase59: no other default_server → catchall deployed; re-run idempotent =="
setup_phase59 success
MSYS_NO_PATHCONV=1 docker exec "$CT2" bash -c 'rm -f /etc/nginx/sites-enabled/default' >/dev/null 2>&1
run_panel --password testpw1234 --domain panel.test.example >/dev/null 2>&1 || true
if docker exec "$CT2" bash -c \
   'grep -q "ssl_reject_handshake on" /etc/nginx/sites-available/quantum-panel-catchall.conf && grep -q "return 444" /etc/nginx/sites-available/quantum-panel-catchall.conf && [ -L /etc/nginx/sites-enabled/quantum-panel-catchall.conf ]'; then
    ok "catchall deployed when free (444 + ssl_reject_handshake, symlinked)"
else
    bad "catchall not deployed on a clean nginx"
fi
SUM1="$(panel_exec "$CT2" sha256sum /etc/nginx/sites-available/quantum-panel.conf /etc/letsencrypt/live/panel.test.example/fullchain.pem 2>/dev/null)" || SUM1=""
out="$(run_panel --password testpw1234 --domain panel.test.example)" && rc=0 || rc=$?
SUM2="$(panel_exec "$CT2" sha256sum /etc/nginx/sites-available/quantum-panel.conf /etc/letsencrypt/live/panel.test.example/fullchain.pem 2>/dev/null)" || SUM2=""
if [ "$rc" -eq 0 ] && [ -n "$SUM1" ] && [ "$SUM1" = "$SUM2" ] \
   && [ "$(MSYS_NO_PATHCONV=1 docker exec "$CT2" ls /etc/systemd/system/quantum-panel.service.d/ | wc -l)" = "1" ]; then
    ok "domain re-run reuses certificate; vhost unchanged and exactly one drop-in"
else
    bad "domain re-run (rc=$rc, vhost and certificate stable: $([ "$SUM1" = "$SUM2" ] && echo yes || echo NO))"
fi

echo "== 17. phase59: --uninstall = FULL removal; Let's Encrypt SSL kept by default =="
out="$(panel_exec "$CT2" bash ./install-panel.sh --uninstall 2>&1)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ]; then
    ok "uninstall exits 0"
else
    bad "uninstall rc=$rc: $(echo "$out" | tail -5)"
fi
if docker exec "$CT2" bash -c '
    for f in /etc/nginx/sites-enabled/quantum-panel.conf \
             /etc/nginx/sites-available/quantum-panel.conf \
             /etc/nginx/sites-enabled/quantum-panel-catchall.conf \
             /etc/nginx/sites-available/quantum-panel-catchall.conf \
             /etc/systemd/system/quantum-panel.service.d/trusted-proxy.conf \
             /etc/sysctl.d/99-quantum-panel.conf \
             /etc/systemd/system/quantum-tuner.service \
             /usr/local/bin/quantum-panel-tuner.sh \
             /etc/fail2ban/jail.d/quantum-sshd.local \
             /etc/letsencrypt/renewal-hooks/deploy/quantum-panel-reload.sh \
             /etc/nginx/conf.d/quantum-panel-map.conf \
             /etc/systemd/system/quantum-panel.service \
             /usr/local/bin/quantum-panel \
             /usr/local/bin/quantum \
             /usr/local/share/ca-certificates/quantum-panel-selfsigned.crt; do
        [ ! -e "$f" ] || { echo "SURVIVED: $f"; exit 1; }
    done' 2>&1; then
    ok "all quantum-owned files removed (incl. console + trust-store anchor)"
else
    bad "uninstall left quantum files behind"
fi
if docker exec "$CT2" bash -c '
    grep -q keep-me /etc/quantum-test-foreign/marker &&
    [ ! -e /etc/quantum-panel ] && [ ! -e /var/lib/quantum-panel ] &&
    [ -s /etc/letsencrypt/live/panel.test.example/fullchain.pem ] &&
    [ -f /etc/letsencrypt/renewal/panel.test.example.conf ]'; then
    ok "foreign marker survived; data PURGED by default; Let's Encrypt SSL KEPT"
else
    bad "full-purge/SSL-keep contract broken (foreign touched, data kept, or SSL deleted)"
fi
if echo "$out" | grep -q "SSL KEPT"; then
    ok "uninstall announces SSL KEPT (rate-limited issuance)"
else
    bad "SSL-keep notice missing"
fi

echo "== 17b. phase59: --purge-ssl deletes the owned lineage through certbot =="
run_panel --password testpw1234 --domain panel.test.example >/dev/null 2>&1 || true
out="$(panel_exec "$CT2" bash ./install-panel.sh --uninstall --purge-ssl 2>&1)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && docker exec "$CT2" bash -c '
    [ ! -e /etc/letsencrypt/live/panel.test.example ] &&
    [ ! -e /etc/letsencrypt/archive/panel.test.example ] &&
    [ ! -f /etc/letsencrypt/renewal/panel.test.example.conf ] &&
    grep -qx panel.test.example /tmp/qtest-phase59/certbot-delete &&
    grep -q keep-me /etc/quantum-test-foreign/marker'; then
    ok "--purge-ssl called certbot delete; foreign marker still alive"
else
    bad "--purge-ssl path (rc=$rc): $(echo "$out" | tail -3)"
fi

echo "== 17c. phase59: reinstall; quantum console + stored installer =="
setup_phase59 success
run_panel --password testpw1234 --domain panel.test.example >/dev/null 2>&1 || true
out="$(docker exec "$CT2" bash -c '/usr/local/bin/quantum version 2>&1; test -x /etc/quantum-panel/install-panel.sh && echo STORED-OK' 2>&1)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && echo "$out" | grep -q "^quantum v" && echo "$out" | grep -q "STORED-OK"; then
    ok "quantum console installed (+ stored installer for offline uninstall/rerun)"
else
    bad "quantum console (rc=$rc): $(echo "$out" | tail -3)"
fi

run_uninstall_menu() {
    printf '2\n%s\n' "$1" | panel_exec -i -e QUANTUM_FORCE_MENU=1 "$CT2" bash ./install-panel.sh 2>&1
}

echo "== 17d. phase59 menu: choice 2 prompts for the owned cert; Enter keeps it =="
out="$(run_uninstall_menu '')" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && grep -qF 'delete the SSL certificate too' <<< "$out" \
   && grep -qF 'uninstall complete' <<< "$out" && docker exec "$CT2" bash -c '
    [ ! -e /usr/local/bin/quantum-panel ] &&
    [ -s /etc/letsencrypt/live/panel.test.example/fullchain.pem ] &&
    [ ! -e /tmp/qtest-phase59/certbot-delete ]'; then
    ok "menu choice 2 (default answer) uninstalls and keeps the owned lineage"
else
    bad "menu default-SSL uninstall (rc=$rc): $(echo "$out" | tail -3)"
fi

echo "== 17e. phase59 menu: choice 2 + y deletes the owned cert through certbot =="
run_panel --password testpw1234 --domain panel.test.example >/dev/null 2>&1 || true
out="$(run_uninstall_menu y)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && grep -qF 'delete the SSL certificate too' <<< "$out" \
   && grep -qF 'uninstall complete' <<< "$out" && docker exec "$CT2" bash -c '
    [ ! -e /usr/local/bin/quantum-panel ] &&
    [ ! -e /etc/letsencrypt/live/panel.test.example ] &&
    grep -qx panel.test.example /tmp/qtest-phase59/certbot-delete'; then
    ok "menu choice 2 (ssl=y) uninstalls and calls certbot delete"
else
    bad "menu-driven SSL purge (rc=$rc): $(echo "$out" | tail -3)"
fi
fi # end phase59 container branch

# ---- phase59b: interactive menu front-end (TTY-gated) ----
# No arguments or explicit --menu can open the menu; other flags skip it.
# QUANTUM_FORCE_MENU=1 lets tests use piped stdin instead of a terminal.
# A flag-less run without any TTY still defaults to the quick install.

run_unprivileged_menu() {
    MSYS_NO_PATHCONV=1 docker exec -i -u 1000:1000 -e QUANTUM_FORCE_MENU=1 -w /work \
        "$CT" bash ./install-panel.sh "$@" 2>&1
}

echo "== 18. menu: non-TTY flag-less → quick-install default (menu skipped) =="
out="$(docker exec -u 1000:1000 "$CT" bash -c 'cd /work && bash install-panel.sh' 2>&1)" && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q "no TTY — running quick install" \
   && echo "$out" | grep -q "run as root" && ! echo "$out" | grep -qF "Quantum Tunnel System"; then
    ok "flag-less non-TTY: menu skipped, quick install reaches the root gate"
else
    bad "non-TTY default (rc=$rc): $(echo "$out" | tail -3)"
fi

echo "== 19. menu: FORCE_MENU + piped answers → isolated install returns on failure =="
out="$(printf '1\npanel.test.example\n0\n' | run_unprivileged_menu)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && grep -qF 'Quantum Tunnel System' <<< "$out" \
   && grep -qF 'domain mode selected — panel.test.example' <<< "$out" \
   && grep -qF 'run as root' <<< "$out" \
   && grep -qF 'returning to the menu in 3 seconds' <<< "$out" \
   && grep -qF 'menu: exit' <<< "$out"; then
    ok "FORCE_MENU selects the local domain, reports the install failure and returns for [0]"
else
    bad "FORCE_MENU domain drive (rc=$rc): $(echo "$out" | tail -5)"
fi

echo "== 20. menu: invalid FQDN → re-prompt, then accepted =="
out="$(printf '1\nNOT_A_DOMAIN\npanel.test.example\n0\n' | run_unprivileged_menu)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && grep -qF 'valid FQDN' <<< "$out" \
   && grep -qF 'domain mode selected — panel.test.example' <<< "$out" \
   && grep -qF 'menu: exit' <<< "$out"; then
    ok "invalid domain re-prompted (same FQDN rule as --domain), valid one accepted"
else
    bad "invalid-FQDN re-prompt (rc=$rc): $(echo "$out" | tail -5)"
fi

echo "== 21. menu: any flag skips the menu =="
out="$(MSYS_NO_PATHCONV=1 docker exec -u 1000:1000 "$CT" bash -c 'cd /work && bash install-panel.sh --check' 2>&1)" && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q "run as root" \
   && ! echo "$out" | grep -qF "Quantum Tunnel System" \
   && ! echo "$out" | grep -q "no TTY — running quick install"; then
    ok "flags win: --check skips the menu and the no-TTY hint entirely"
else
    bad "flag skip (rc=$rc): $(echo "$out" | tail -3)"
fi

echo "== 22. menu: choices 2–7 shown but disabled without a panel binary =="
out="$(printf '%s\n' {2..7} 0 | run_unprivileged_menu)" && rc=0 || rc=$?
disabled="$(awk '$1 ~ /^\[[2-7]\]$/ && $NF == "(unavailable)" { print $1 }' <<< "$out" | sort -u | tr -d '\n')"
if [ "$rc" -eq 0 ] && [ "$disabled" = '[2][3][4][5][6][7]' ] \
   && [ "$(grep -cF 'this action is unavailable' <<< "$out")" -eq 6 ] \
   && grep -qF 'menu: exit' <<< "$out"; then
    ok "all six panel-only choices are listed and refused; [0] exits"
else
    bad "menu unavailable choices (rc=$rc, choices=$disabled)"
fi

echo "== 23. menu: --menu + wrapper plumbing flags (--binary/--checksum) opens the menu =="
out="$(printf '1\npanel.test.example\n0\n' | run_unprivileged_menu --binary /work/nope --checksum abcd --menu)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && grep -qF 'Quantum Tunnel System' <<< "$out" \
   && grep -qF 'domain mode selected — panel.test.example' <<< "$out" \
   && grep -qF 'run as root' <<< "$out" && grep -qF 'menu: exit' <<< "$out"; then
    ok "--menu overrides the plumbing flags: the one-liner path gets the menu"
else
    bad "--menu with plumbing flags (rc=$rc): $(echo "$out" | tail -5)"
fi

echo "== 24. menu: plumbing flags WITHOUT --menu still skip (CI determinism) =="
out="$(docker exec -u 1000:1000 "$CT" bash -c 'cd /work && bash install-panel.sh --binary /work/nope --checksum abcd' 2>&1)" && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q "run as root"    && ! echo "$out" | grep -qF "Quantum Tunnel System"    && ! echo "$out" | grep -q "no TTY — running quick install"; then
    ok "plumbing flags alone keep the deterministic skip (no menu, no hint)"
else
    bad "plumbing-flag skip (rc=$rc): $(echo "$out" | tail -3)"
fi

echo "== summary: $pass passed, $fail failed =="
[ "$fail" -eq 0 ] || exit 1
echo "installers container test PASSED"
