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
docker run -d --name "$CT" -v "${WINMOUNT}:/work" ubuntu:24.04 sleep 1200 >/dev/null
docker exec "$CT" bash -c "apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq shellcheck openssl curl python3 >/dev/null 2>&1" \
    || { echo "SKIP: container apt failed (no network?)"; exit 0; }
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

echo "== 9. panel TLS cert has IP SANs + key owned by the service user (items 2/8) =="
MSYS_NO_PATHCONV=1 docker exec "$CT" bash /work/tests/p7/tls.sh >/dev/null 2>&1 || true
if docker exec "$CT" bash -c 'openssl x509 -in /etc/quantum-panel/tls/server.crt -noout -text | grep -q "IP Address"'; then
    ok "panel TLS cert carries IP SANs (item 8)"
else
    bad "panel TLS cert missing IP SANs"
fi
if docker exec "$CT" bash -c '[ "$(stat -c %U /etc/quantum-panel/tls/server.key)" = "quantum-panel" ]'; then
    ok "TLS key owned by the service user (item 2)"
else
    bad "TLS key ownership wrong"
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
# certbot per mode, a stand-in panel binary and loopback listeners on the
# panel ports. The installer's additive-hardening files are asserted too.

echo "== 11. phase59 container up (nginx + procps + fakes) =="
docker rm -f "$CT2" >/dev/null 2>&1 || true
docker run -d --name "$CT2" -v "${WINMOUNT}:/work" ubuntu:24.04 sleep 1800 >/dev/null
if ! docker exec "$CT2" bash -c "apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx openssl python3 curl procps fail2ban irqbalance unattended-upgrades >/dev/null 2>&1"; then
    echo "  SKIP: phase59 container apt failed (no network?) — domain tests not run"
    bad "phase59 container setup"
else
ok "phase59 container up (nginx, fail2ban, irqbalance, unattended-upgrades preinstalled)"
cp tests/p59/fake-panel.sh "$WORK/fake-panel.sh"
FAKE_IN="/work/tests/.installer-work/fake-panel.sh"
FAKE_SUM="$(MSYS_NO_PATHCONV=1 docker exec "$CT2" sha256sum "$FAKE_IN" | awk '{print $1}')"

run_panel() { # args... → installer output; caller captures rc
    MSYS_NO_PATHCONV=1 docker exec "$CT2" bash -c \
        "cd /work && bash install-panel.sh --binary $FAKE_IN --checksum $FAKE_SUM $* 2>&1"
}

echo "== 12. phase59: NO --domain → classic behavior + additive hardening =="
MSYS_NO_PATHCONV=1 docker exec "$CT2" bash /work/tests/p59/setup-fakes.sh success >/dev/null 2>&1
out="$(run_panel --password testpw1234)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && echo "$out" | grep -q "VERIFY: OK"; then
    ok "no-domain install exits 0 (VERIFY OK)"
else
    bad "no-domain install (rc=$rc): $(echo "$out" | tail -5)"
fi
if docker exec "$CT2" python3 -c '
import json
cfg = json.load(open("/etc/quantum-panel/panel.json"))
assert "bind_host" not in cfg, "bind_host must NOT be set without --domain"
assert cfg.get("tls_port") == 7443' 2>/dev/null; then
    ok "panel.json untouched: no bind_host, tls_port 7443"
else
    bad "panel.json changed in no-domain mode"
fi
if docker exec "$CT2" bash -c \
   '[ ! -e /etc/nginx/sites-available/quantum-panel.conf ] && [ ! -e /etc/systemd/system/quantum-panel.service.d/trusted-proxy.conf ]'; then
    ok "no vhost, no trusted-proxy drop-in in no-domain mode"
else
    bad "domain artifacts leaked into no-domain mode"
fi
if docker exec "$CT2" bash -c \
   '[ -f /etc/sysctl.d/99-quantum-panel.conf ] && [ -f /etc/systemd/system/quantum-tuner.service ] && [ -f /usr/local/bin/quantum-panel-tuner.sh ] && grep -q "LimitNOFILE=2097152" /etc/systemd/system/quantum-panel.service && grep -q "TasksMax=infinity" /etc/systemd/system/quantum-panel.service'; then
    ok "additive hardening present (sysctl drop-in, tuner, unit fd limits)"
else
    bad "hardening artifacts missing"
fi
out="$(run_panel --password testpw1234)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ]; then
    ok "no-domain re-run idempotent"
else
    bad "no-domain re-run (rc=$rc): $(echo "$out" | tail -5)"
fi
if echo "$out" | grep -q "Manual hardening recommendations"; then
    ok "manual SSH-hardening block printed (nothing auto-changed in sshd)"
else
    bad "manual hardening block missing"
fi

echo "== 13. phase59: --domain + certbot SUCCESS (stock default site present → catchall skipped) =="
MSYS_NO_PATHCONV=1 docker exec "$CT2" bash /work/tests/p59/setup-fakes.sh success >/dev/null 2>&1
out="$(run_panel --password testpw1234 --domain panel.test.example)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && echo "$out" | grep -q "certificate issued for panel.test.example"; then
    ok "domain install exits 0, certificate issued"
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
    grep -q "ssl_protocols       TLSv1.2 TLSv1.3" "$V" &&
    grep -q "server_tokens off" "$V" &&
    grep -q "gzip_comp_level 5" "$V" &&
    grep -q "return 301 https://" "$V" &&
    [ -L /etc/nginx/sites-enabled/quantum-panel.conf ]' 2>/dev/null; then
    ok "vhost complete: proxy_pass, ACME location, 443+redirect, hardening directives, symlink"
else
    bad "vhost content/symlink wrong"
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
code80="$(MSYS_NO_PATHCONV=1 docker exec "$CT2" curl -s -m 10 -o /dev/null -w '%{http_code}' -H 'Host: panel.test.example' http://127.0.0.1/anything || true)"
code443="$(MSYS_NO_PATHCONV=1 docker exec "$CT2" curl -sk -m 10 -o /dev/null -w '%{http_code}' --resolve panel.test.example:443:127.0.0.1 https://panel.test.example/ || true)"
if [ "$code80" = "301" ]; then
    ok "live nginx :80 → 301 https (Host-based)"
else
    bad "live :80 redirect got code=$code80"
fi
if [ "$code443" = "502" ]; then
    ok "live nginx :443 serves the SNI vhost and proxies to 127.0.0.1:7777 (502: the stand-in listener closes — path proven)"
else
    bad "live :443 proxy got code=$code443"
fi

echo "== 14. phase59: --domain + certbot FAILURE → fail soft in IP mode =="
MSYS_NO_PATHCONV=1 docker exec "$CT2" bash /work/tests/p59/setup-fakes.sh fail >/dev/null 2>&1
out="$(run_panel --password testpw1234 --domain panel.test.example)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ]; then
    ok "failed issuance exits 0 (fail soft — nginx serves, panel in IP mode)"
else
    bad "failed issuance exited $rc (must stay soft)"
fi
if echo "$out" | grep -q "Mock certbot: simulated ACME failure" && echo "$out" | grep -q "IP mode"; then
    ok "exact certbot error printed + IP-mode hint"
else
    bad "exact error / IP-mode hint missing"
fi
if docker exec "$CT2" python3 -c '
import json
cfg = json.load(open("/etc/quantum-panel/panel.json"))
assert "bind_host" not in cfg, cfg
assert cfg.get("tls_port") == 7443' 2>/dev/null \
   && docker exec "$CT2" bash -c \
   'V=/etc/nginx/sites-available/quantum-panel.conf; grep -q "/.well-known/acme-challenge/" "$V" && ! grep -q "listen 443" "$V" && ! grep -q "return 301" "$V" && nginx -t >/dev/null 2>&1'; then
    ok "phase-1 vhost only (no dead 443 block, no redirect); bind_host NOT set; nginx -t passes"
else
    bad "fail-soft state wrong (443 block leaked / bind_host set / nginx broken)"
fi

echo "== 15. phase59: --domain + certbot ABSENT (apt stub fails) → fail soft =="
MSYS_NO_PATHCONV=1 docker exec "$CT2" bash /work/tests/p59/setup-fakes.sh absent >/dev/null 2>&1
MSYS_NO_PATHCONV=1 docker exec "$CT2" bash -c 'mkdir -p /tmp/apt-stub && printf "#!/bin/bash\nexit 100\n" > /tmp/apt-stub/apt-get && chmod 755 /tmp/apt-stub/apt-get' >/dev/null 2>&1
out="$(MSYS_NO_PATHCONV=1 docker exec "$CT2" bash -c \
    "cd /work && PATH=/tmp/apt-stub:\$PATH bash install-panel.sh --binary $FAKE_IN --checksum $FAKE_SUM --domain panel.test.example --password testpw1234 2>&1")" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && echo "$out" | grep -q "certbot unavailable"; then
    ok "absent certbot fails soft with a clear warning"
else
    bad "absent-certbot path (rc=$rc): $(echo "$out" | tail -5)"
fi
if docker exec "$CT2" bash -c \
   '! grep -q "bind_host" /etc/quantum-panel/panel.json && V=/etc/nginx/sites-available/quantum-panel.conf; grep -q "/.well-known/acme-challenge/" "$V" && ! grep -q "listen 443" "$V"' 2>/dev/null; then
    ok "absent certbot: IP mode kept, phase-1 vhost only"
else
    bad "absent-certbot state wrong"
fi

echo "== 16. phase59: no other default_server → catchall deployed; re-run idempotent =="
MSYS_NO_PATHCONV=1 docker exec "$CT2" bash /work/tests/p59/setup-fakes.sh success >/dev/null 2>&1
MSYS_NO_PATHCONV=1 docker exec "$CT2" bash -c 'rm -f /etc/nginx/sites-enabled/default' >/dev/null 2>&1
run_panel --password testpw1234 --domain panel.test.example >/dev/null 2>&1 || true
if docker exec "$CT2" bash -c \
   'grep -q "ssl_reject_handshake on" /etc/nginx/sites-available/quantum-panel-catchall.conf && grep -q "return 444" /etc/nginx/sites-available/quantum-panel-catchall.conf && [ -L /etc/nginx/sites-enabled/quantum-panel-catchall.conf ]'; then
    ok "catchall deployed when free (444 + ssl_reject_handshake, symlinked)"
else
    bad "catchall not deployed on a clean nginx"
fi
SUM1="$(MSYS_NO_PATHCONV=1 docker exec "$CT2" sha256sum /etc/nginx/sites-available/quantum-panel.conf 2>/dev/null | awk '{print $1}' || true)"
out="$(run_panel --password testpw1234 --domain panel.test.example)" && rc=0 || rc=$?
SUM2="$(MSYS_NO_PATHCONV=1 docker exec "$CT2" sha256sum /etc/nginx/sites-available/quantum-panel.conf 2>/dev/null | awk '{print $1}' || true)"
if [ "$rc" -eq 0 ] && [ "$SUM1" = "$SUM2" ] \
   && [ "$(MSYS_NO_PATHCONV=1 docker exec "$CT2" ls /etc/systemd/system/quantum-panel.service.d/ | wc -l)" = "1" ]; then
    ok "domain re-run idempotent: vhost byte-identical, exactly one drop-in"
else
    bad "domain re-run (rc=$rc, vhost stable: $([ "$SUM1" = "$SUM2" ] && echo yes || echo NO))"
fi

echo "== 17. phase59: --uninstall = FULL removal; Let's Encrypt SSL kept by default =="
out="$(MSYS_NO_PATHCONV=1 docker exec "$CT2" bash -c 'cd /work && bash install-panel.sh --uninstall 2>&1')" && rc=0 || rc=$?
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

echo "== 17b. phase59: --purge-ssl deletes the Let's Encrypt lineage too =="
run_panel --password testpw1234 --domain panel.test.example >/dev/null 2>&1 || true
out="$(MSYS_NO_PATHCONV=1 docker exec "$CT2" bash -c 'cd /work && bash install-panel.sh --uninstall --purge-ssl 2>&1')" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && docker exec "$CT2" bash -c '
    [ ! -e /etc/letsencrypt/live/panel.test.example ] &&
    [ ! -e /etc/letsencrypt/archive/panel.test.example ] &&
    [ ! -f /etc/letsencrypt/renewal/panel.test.example.conf ] &&
    grep -q keep-me /etc/quantum-test-foreign/marker'; then
    ok "--purge-ssl removed live/archive/renewal; foreign marker still alive"
else
    bad "--purge-ssl path (rc=$rc): $(echo "$out" | tail -3)"
fi
fi # end phase59 container branch

# ---- phase59b: interactive menu front-end (flag-less, TTY-gated) ----
# The menu opens ONLY when NO argument was passed. Input comes from stdin
# only when it is a TTY, from /dev/tty otherwise; QUANTUM_FORCE_MENU=1 lets
# tests drive it from piped stdin. A flag-less run without any TTY defaults
# to the quick install; ANY flag skips the menu entirely (flags win).

echo "== 18. menu: non-TTY flag-less → quick-install default (menu skipped) =="
out="$(docker exec -u 1000:1000 "$CT" bash -c 'cd /work && bash install-panel.sh' 2>&1)" && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q "no TTY — running quick install" \
   && echo "$out" | grep -q "run as root" && ! echo "$out" | grep -q "QUANTUM PANEL INSTALLER"; then
    ok "flag-less non-TTY: menu skipped, quick-install default, flow reaches need_root"
else
    bad "non-TTY default (rc=$rc): $(echo "$out" | tail -3)"
fi

echo "== 19. menu: FORCE_MENU + piped answers → domain mode driven =="
out="$(MSYS_NO_PATHCONV=1 docker exec -i -u 1000:1000 "$CT" bash -c "cd /work && printf '1\npanel.example.com\ny\n' | QUANTUM_FORCE_MENU=1 bash install-panel.sh 2>&1")" && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q "QUANTUM PANEL INSTALLER" \
   && echo "$out" | grep -q "domain mode selected — panel.example.com" \
   && echo "$out" | grep -q "run as root"; then
    ok "FORCE_MENU + piped '1 / domain / y' drives the menu into domain mode"
else
    bad "FORCE_MENU domain drive (rc=$rc): $(echo "$out" | tail -5)"
fi

echo "== 20. menu: invalid FQDN → re-prompt, then accepted =="
out="$(MSYS_NO_PATHCONV=1 docker exec -i -u 1000:1000 "$CT" bash -c "cd /work && printf '1\nNOT_A_DOMAIN\npanel.example.com\ny\n' | QUANTUM_FORCE_MENU=1 bash install-panel.sh 2>&1")" && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q "not a valid FQDN" \
   && echo "$out" | grep -q "domain mode selected — panel.example.com"; then
    ok "invalid domain re-prompted (same FQDN rule as --domain), valid one accepted"
else
    bad "invalid-FQDN re-prompt (rc=$rc): $(echo "$out" | tail -5)"
fi

echo "== 21. menu: any flag skips the menu =="
out="$(MSYS_NO_PATHCONV=1 docker exec -u 1000:1000 "$CT" bash -c 'cd /work && bash install-panel.sh --check' 2>&1)" && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q "run as root" \
   && ! echo "$out" | grep -q "QUANTUM PANEL INSTALLER" \
   && ! echo "$out" | grep -q "no TTY — running quick install"; then
    ok "flags win: --check skips the menu and the no-TTY hint entirely"
else
    bad "flag skip (rc=$rc): $(echo "$out" | tail -3)"
fi

echo "== 22. menu: choice 2 dispatches the real uninstall flow (root) =="
out="$(MSYS_NO_PATHCONV=1 docker exec -i "$CT" bash -c "cd /work && printf '2\ny\n' | QUANTUM_FORCE_MENU=1 bash install-panel.sh 2>&1")" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && echo "$out" | grep -q "QUANTUM PANEL INSTALLER" \
   && echo "$out" | grep -q "uninstall complete" && echo "$out" | grep -q "Let's Encrypt SSL: DELETE"; then
    ok "menu choice 2 (ssl=y) runs the real uninstall to completion"
else
    bad "menu-driven uninstall (rc=$rc): $(echo "$out" | tail -3)"
fi

echo "== 22b. menu: choice 2 with empty answer → SSL kept (default N) =="
out="$(MSYS_NO_PATHCONV=1 docker exec -i "$CT" bash -c "cd /work && printf '2\n\n' | QUANTUM_FORCE_MENU=1 bash install-panel.sh 2>&1")" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && echo "$out" | grep -q "uninstall complete" && echo "$out" | grep -q "SSL KEPT"; then
    ok "menu choice 2 (default answer) keeps SSL and completes the full removal"
else
    bad "menu default-SSL uninstall (rc=$rc): $(echo "$out" | tail -3)"
fi

echo "== 23. menu: --menu + wrapper plumbing flags (--binary/--checksum) opens the menu =="
out="$(MSYS_NO_PATHCONV=1 docker exec -i -u 1000:1000 "$CT" bash -c "cd /work && printf '1
panel.example.com
y
' | QUANTUM_FORCE_MENU=1 bash install-panel.sh --binary /work/nope --checksum abcd --menu 2>&1")" && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q "QUANTUM PANEL INSTALLER"    && echo "$out" | grep -q "domain mode selected — panel.example.com"    && echo "$out" | grep -q "run as root"; then
    ok "--menu overrides the plumbing flags: the one-liner path gets the menu"
else
    bad "--menu with plumbing flags (rc=$rc): $(echo "$out" | tail -5)"
fi

echo "== 24. menu: plumbing flags WITHOUT --menu still skip (CI determinism) =="
out="$(docker exec -u 1000:1000 "$CT" bash -c 'cd /work && bash install-panel.sh --binary /work/nope --checksum abcd' 2>&1)" && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q "run as root"    && ! echo "$out" | grep -q "QUANTUM PANEL INSTALLER"    && ! echo "$out" | grep -q "no TTY — running quick install"; then
    ok "plumbing flags alone keep the deterministic skip (no menu, no hint)"
else
    bad "plumbing-flag skip (rc=$rc): $(echo "$out" | tail -3)"
fi

echo "== 25. quantum console: installed + stored installer + version =="
# CT2 was fully uninstalled in 17/17b — reinstall so the console + the stored
# installer copy exist again (this is exactly the state a fresh install leaves)
run_panel --password testpw1234 >/dev/null 2>&1 || true
out="$(docker exec "$CT2" bash -c '/usr/local/bin/quantum version 2>&1; test -x /etc/quantum-panel/install-panel.sh && echo STORED-OK' 2>&1)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && echo "$out" | grep -q "^quantum v" && echo "$out" | grep -q "STORED-OK"; then
    ok "quantum console installed (+ stored installer for offline uninstall/rerun)"
else
    bad "quantum console (rc=?): $(echo "$out" | tail -3)"
fi

echo "== summary: $pass passed, $fail failed =="
[ "$fail" -eq 0 ] || exit 1
echo "installers container test PASSED"
