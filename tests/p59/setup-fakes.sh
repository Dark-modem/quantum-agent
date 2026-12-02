#!/usr/bin/env bash
# tests/p59/setup-fakes.sh <success|fail|absent|dns-only>
#
# Runs only in the named installer test containers. Both get local name and
# host-address fixtures; the phase59 container also gets real nginx behind
# a fake systemctl, fake Certbot, and an HTTP panel stand-in.
set -eu
MODE="${1:-success}"
if [[ ! -f /.dockerenv ]]; then
    printf 'setup-fakes: requires an installer test container\n' >&2
    exit 1
fi
case "$(</etc/hostname):$MODE" in
    quantum-test-installers:dns-only|quantum-test-devinstall-panel:success|quantum-test-devinstall-panel:fail|quantum-test-devinstall-panel:absent) ;;
    *) printf 'setup-fakes: unexpected container or mode\n' >&2; exit 1 ;;
esac

# glibc looks up the trailing dot literally in /etc/hosts. Disable DNS for
# these containers after apt setup so even an unknown test name stays local.
for addr in 127.0.0.1 ::1; do
    entry="$addr panel.test.example panel.test.example."
    grep -Fxq "$entry" /etc/hosts || printf '%s\n' "$entry" >> /etc/hosts
done
sed -i 's/^hosts:.*/hosts: files/' /etc/nsswitch.conf
cat > /usr/local/bin/hostname <<'EOF'
#!/bin/sh
if [ "${1:-}" = -I ]; then
    printf '127.0.0.1 ::1\n'
else
    exec /bin/hostname "$@"
fi
EOF
chmod 755 /usr/local/bin/hostname
[[ "$MODE" != dns-only ]] || exit 0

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
rm -f /etc/systemd/system/quantum-panel.service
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

# --- fake certbot (never talks to an ACME server) ---
STATE=/tmp/qtest-phase59
rm -rf "$STATE"
install -d -m 0700 "$STATE"
rm -f /usr/local/bin/certbot /usr/local/bin/apt-get
if [[ "$MODE" == absent ]]; then
    # Fail the installer's apt fallback without ever reaching a mirror.
    printf '#!/bin/sh\nexit 100\n' > /usr/local/bin/apt-get
    chmod 755 /usr/local/bin/apt-get
else
    if [[ "$MODE" == success ]]; then
        # Only installer/test subprocesses trust this ephemeral CA.
        openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
            -keyout "$STATE/ca.key" -out "$STATE/ca.pem" -subj '/CN=Quantum Fixture CA' \
            -addext 'basicConstraints=critical,CA:TRUE' \
            -addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null
    fi
    {
        printf '#!/bin/bash\nset -eu\nMODE=%q\nSTATE=%q\n' "$MODE" "$STATE"
        cat <<'EOF'
subcommand="$1"
shift
name="" domain="" webroot=""
while (( $# )); do
    case "$1" in
        --cert-name) name="$2"; shift ;;
        -d) domain="$2"; shift ;;
        -w) webroot="$2"; shift ;;
    esac
    shift
done
[[ "$name" == panel.test.example ]] || { echo 'Mock certbot: expected the fixture --cert-name' >&2; exit 2; }
live="/etc/letsencrypt/live/$name"
archive="/etc/letsencrypt/archive/$name"
renewal="/etc/letsencrypt/renewal/$name.conf"
if [[ "$subcommand" == delete ]]; then
    [[ -f "$renewal" ]]
    rm -rf "$live" "$archive"
    rm -f "$renewal"
    printf '%s\n' "$name" > "$STATE/certbot-delete"
    exit 0
fi
[[ "$subcommand" == certonly && "$domain" == "$name" && "$webroot" == /var/www/acme ]]
if [[ "$MODE" == fail ]]; then
    echo 'Mock certbot: simulated ACME failure (exact-error assertion line)' >&2
    exit 1
fi
umask 077
mkdir -p "$live" "$archive" "$(dirname "$renewal")"
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$domain" \
    -keyout "$archive/privkey1.pem" -out "$STATE/leaf.csr" 2>/dev/null
openssl x509 -req -in "$STATE/leaf.csr" -CA "$STATE/ca.pem" -CAkey "$STATE/ca.key" \
    -CAcreateserial -days 7 -out "$archive/cert1.pem" \
    -extfile <(printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$domain") 2>/dev/null
cp "$STATE/ca.pem" "$archive/chain1.pem"
cat "$archive/cert1.pem" "$archive/chain1.pem" > "$archive/fullchain1.pem"
for kind in cert chain fullchain privkey; do
    ln -sfn "../../archive/$name/${kind}1.pem" "$live/$kind.pem"
done
cat > "$renewal" <<RENEW
archive_dir = $archive
cert = $live/cert.pem
privkey = $live/privkey.pem
chain = $live/chain.pem
fullchain = $live/fullchain.pem
[renewalparams]
authenticator = webroot
webroot_path = $webroot,
[[webroot_map]]
$domain = $webroot
RENEW
EOF
    } > /usr/local/bin/certbot
    chmod 755 /usr/local/bin/certbot
fi

# Nginx must get a real 200 at the installed base path, not just connect.
cat > /usr/local/bin/qtest-listen.py <<'EOF'
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Panel(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            with open("/etc/quantum-panel/panel.json", encoding="utf-8") as config:
                base = json.load(config)["base_path"].strip("/")
        except (OSError, ValueError, KeyError):
            base = ""
        self.send_response(200 if base and self.path == f"/{base}/" else 404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_args):
        pass


ThreadingHTTPServer(("127.0.0.1", 7777), Panel).serve_forever()
EOF
nohup python3 -I /usr/local/bin/qtest-listen.py </dev/null >/tmp/qtest-listen.log 2>&1 &
listener_pid=$!
sleep 0.3
kill -0 "$listener_pid"
echo "fakes ready (certbot mode: $MODE)"
