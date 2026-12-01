#!/usr/bin/env bash
# tests/p59/setup-fakes.sh <certbot-mode: success|fail|absent>
#
# Runs INSIDE the quantum-test-devinstall-panel container. Prepares the fake
# environment for install-panel.sh domain-mode tests:
#   - fake systemctl: the panel unit pretends active; nginx ops run the REAL
#     nginx binary (so nginx -t / serve / reload are exercised for real)
#   - fake certbot per mode: success (issues a self-signed stand-in into
#     /etc/letsencrypt + writes a webroot renewal conf), fail (exit 1 with a
#     recognisable stderr line), absent (no binary; the installer's apt
#     fallback is stubbed separately by the test via a failing apt-get on PATH)
#   - loopback listeners on 127.0.0.1:7777 + 7443 standing in for the panel
#     (the fake panel binary does not serve)
#   - state reset: stops nginx, wipes everything the installer creates, and
#     plants a FOREIGN marker that must survive --uninstall
set -u
MODE="${1:-success}"

pkill -f qtest-listen.py 2>/dev/null || true
if [ -x /usr/sbin/nginx ] && [ -e /run/nginx.pid ]; then
    nginx -s stop >/dev/null 2>&1 || true
fi
pkill -x nginx 2>/dev/null || true
sleep 0.3
# HARD kill: a graceful stop can block on stuck upstream tunnels (a hung
# proxy connection holds a worker for up to proxy_read_timeout) leaving the
# master alive with its listeners closed — the exact state a fresh test must
# never inherit. Also drop the (possibly stale/empty) pid file so later
# `nginx -s` signals don't misfire.
pkill -9 -x nginx 2>/dev/null || true
rm -f /run/nginx.pid

# reset state from previous tests (everything the installer may create)
rm -rf /etc/quantum-panel /var/lib/quantum-panel
rm -f /usr/local/bin/quantum-panel /usr/local/bin/quantum-panel.bak /usr/local/bin/quantum-panel.new
rm -f /usr/local/bin/quantum /usr/local/share/ca-certificates/quantum-panel-selfsigned.crt
rm -f /var/log/quantum-panel-install.log
rm -f /etc/nginx/sites-enabled/quantum-panel.conf \
      /etc/nginx/sites-enabled/quantum-panel-catchall.conf \
      /etc/nginx/sites-available/quantum-panel.conf \
      /etc/nginx/sites-available/quantum-panel-catchall.conf \
      /etc/nginx/conf.d/quantum-panel-map.conf
rm -rf /etc/systemd/system/quantum-panel.service.d
rm -f /etc/sysctl.d/99-quantum-panel.conf /etc/sysctl.d/99-quantum-panel-swap.conf
rm -f /etc/modules-load.d/quantum-panel.conf
rm -f /etc/systemd/system/quantum-tuner.service /usr/local/bin/quantum-panel-tuner.sh
rm -f /etc/fail2ban/jail.d/quantum-sshd.local
rm -rf /etc/letsencrypt
# foreign software that must survive an uninstall
rm -rf /etc/quantum-test-foreign
mkdir -p /etc/quantum-test-foreign && echo keep-me > /etc/quantum-test-foreign/marker

# --- fake systemctl (panel unit always "active"; nginx ops are REAL) ---
# nginx_alive(): zombie-aware liveness. SIGKILL'd nginx workers reparent to
# PID 1 (`sleep` here — never reaps) and stay as <defunct> "nginx" entries;
# plain `pgrep -x nginx` matches those and would report a dead daemon as
# active (found live: the installer then reloaded instead of starting).
cat > /usr/local/bin/systemctl <<'EOF'
#!/bin/bash
nginx_alive() { ps -eo stat,comm 2>/dev/null | awk '$2=="nginx" && $1 !~ /^Z/' | grep -q .; }
args="$*"
case "$args" in
  *"nginx"*)
      case "$1" in
        is-active) nginx_alive || exit 3;;
        start)     nginx_alive || /usr/sbin/nginx >/dev/null 2>&1 || exit 1;;
        enable)    case "$args" in *--now*) nginx_alive || /usr/sbin/nginx >/dev/null 2>&1 || exit 1;; esac;;
        reload)    /usr/sbin/nginx -s reload >/dev/null 2>&1 || true;;
      esac;;
  *"quantum-panel.service"*) case "$1" in is-active) exit 0;; esac;;
  *"quantum-tuner.service"*) : ;;
esac
exit 0
EOF
chmod 755 /usr/local/bin/systemctl

# --- fake certbot (NOT the real one: no network ACME in tests) ---
rm -f /usr/local/bin/certbot
if [ "$MODE" != "absent" ]; then
    cat > /usr/local/bin/certbot <<EOF
#!/bin/bash
# delete subcommand (uninstall --purge-ssl path): remove exactly the lineage
if [ "\$1" = "delete" ]; then
    CN=""
    prev=""
    for a in "\$@"; do
        if [ "\$prev" = "--cert-name" ]; then CN="\$a"; fi
        prev="\$a"
    done
    rm -rf "/etc/letsencrypt/live/\$CN" "/etc/letsencrypt/archive/\$CN"
    rm -f "/etc/letsencrypt/renewal/\$CN.conf"
    echo "Mock certbot: deleted \$CN"
    exit 0
fi
DOM=""
prev=""
for a in "\$@"; do
    if [ "\$prev" = "-d" ]; then DOM="\$a"; fi
    prev="\$a"
done
if [ "$MODE" = "fail" ]; then
    echo "Mock certbot: simulated ACME failure (exact-error assertion line)" >&2
    exit 1
fi
mkdir -p "/etc/letsencrypt/live/\$DOM" /etc/letsencrypt/renewal
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -keyout "/etc/letsencrypt/live/\$DOM/privkey.pem" \
    -out  "/etc/letsencrypt/live/\$DOM/fullchain.pem" \
    -subj "/CN=\$DOM" 2>/dev/null
# real certbot writes chain.pem; the hardened vhost pins it (ssl_trusted_certificate)
cp "/etc/letsencrypt/live/\$DOM/fullchain.pem" "/etc/letsencrypt/live/\$DOM/chain.pem"
printf 'renewalparams:\n  authenticator = webroot\n  webroot_path = /var/www/acme\n' \
    > "/etc/letsencrypt/renewal/\$DOM.conf"
echo "Mock certbot: certificate issued for \$DOM"
exit 0
EOF
    chmod 755 /usr/local/bin/certbot
fi

# --- loopback listeners standing in for the panel binary ---
# selectors-based: a sequential accept() loop would block one port forever
# behind the other (found live: the :443 proxy probe hung because the loop
# sat in 7443.accept() while 7777 connections piled up in the backlog).
cat > /usr/local/bin/qtest-listen.py <<'EOF'
import selectors, socket
sel = selectors.DefaultSelector()
for p in (7777, 7443):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", p))
    s.listen(64)
    s.setblocking(False)
    sel.register(s, selectors.EVENT_READ)
while True:
    for key, _ in sel.select(timeout=0.2):
        try:
            key.fileobj.accept()[0].close()
        except OSError:
            pass
EOF
nohup python3 /usr/local/bin/qtest-listen.py >/tmp/qtest-listen.log 2>&1 &
sleep 0.3
echo "fakes ready (certbot mode: $MODE)"
