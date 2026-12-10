#!/usr/bin/env bash
###############################################################################
# install-panel.sh — Quantum panel (controller) installer
#
# Installs quantum-panel on the central management server:
#   1. downloads the release binary + checksums.txt and verifies SHA-256
#      (or installs --binary with an explicit --checksum)
#   2. writes a HARDENED systemd unit (quantum-panel.service)
#   3. sets the initial admin credential non-interactively:
#        --password-file FILE  (preferred) or --password '...' or an
#        auto-generated random password stored at
#        /etc/quantum-panel/initial-admin-password (0600; move it and delete)
#   4. opens the panel port in the firewall additively and tagged — ONLY the
#      declared port, never a policy change (safe-apply discipline: the
#      panel port is one allow, SSH stays untouched)
#   5. verifies: service active, HTTPS answers, login URL printed
#   6. leaves host tuning alone by default. --with-host-tuning explicitly
#      opts into the previous installer's host-wide changes for compatibility:
#      BBR/fq, conntrack, systemd defaults, low-RAM swap, an SSH fail2ban jail,
#      unattended-upgrades, irqbalance and the boot-time tuner.
#   7. needs exactly ONE of the two ways the panel is reached:
#      --domain FQDN  (A/AAAA checked before prerequisites): the panel sits
#      behind a hardened nginx reverse proxy with a real ACME certificate
#      (human order 2026-12-01):
#        - panel.json bind_host=127.0.0.1 → the panel binds loopback only
#        - /etc/nginx/sites-available/quantum-panel.conf (+ symlink):
#          80 → ACME challenge location + 301 https; 443 ssl http2 →
#          proxy_pass http://127.0.0.1:<panel-port> with Host/X-Real-IP/
#          X-Forwarded-For/X-Forwarded-Proto/X-Forwarded-Host + WebSocket
#          Upgrade headers, client_max_body_size 50M, proxy_read/send
#          timeout 3600s, TLSv1.2/1.3, server_tokens off, gzip level 5
#        - ACME webroot /var/www/acme (www-data); issuance with
#          `certbot certonly --webroot` — NEVER the certbot-nginx plugin
#          (it rewrites vhosts it does not own)
#        - a renewal deploy hook (reload-only) + renewal-conf webroot check
#        - an ssl_reject_handshake catch-all ONLY when no other config
#          declares default_server (checked first; additive only)
#        - TRUSTED_PROXY_IPS=127.0.0.1 via
#          /etc/systemd/system/quantum-panel.service.d/trusted-proxy.conf
#        - tagged 80/443 firewall allows (additive, ufw-active only)
#      nginx is MANDATORY in domain mode: the panel binds loopback only and
#      is never reachable without nginx. Failed issuance is FATAL —
#      the installer rolls its vhost back and leaves the panel closed instead
#      of exposing it on a self-signed port (self-signed TLS is GONE).
#      nginx -t gates EVERY change; on failure the installer restores its own
#      files and leaves the pre-existing nginx config intact.
#      --ip [IPv4]  (owner's order 2026-12-06): no domain, no nginx — the
#      panel serves HTTPS itself with a certificate from its own CA
#      (`quantum-panel tls ip`):
#        - the certificate carries the server's public IPv4 (taken from the
#          default route when not given); browsers warn about it once — the
#          CA file is /etc/quantum-panel/tls/quantum-ca.crt
#        - AGENTS need that CA as well (the agent verifies the panel before
#          it sends anything): install-agent.sh takes it by itself on this
#          server; on another server copy the file there and pass
#          --ca-file. --uninstall removes the panel's CA from the host trust
#          store.
#        - HTTPS listens on every interface on <tls-port> (7443); the
#          cleartext listener stays on 127.0.0.1 (panel.json http_bind_host)
#        - the login page is verified on the server against the panel's own
#          CA; a certificate or page failure is FATAL
#        - tagged <tls-port> firewall allow (additive, ufw-active only)
#      Re-running with the other mode converges the install to the mode that
#      run declares; the files of the other mode are left in place.
#
#   NOT done here (deliberate — SSH lockout prevention): this installer
#   never moves the SSH port, never disables password authentication and
#   never writes sshd configuration. A short manual-hardening block is
#   printed at the end instead.
#
# The panel is MANAGEMENT-ONLY: it never sits in the tunnel data path, and
# every tunnel keeps running when this process dies. It therefore gets the
# STRONGEST unit sandbox of the two services — but see the exceptions:
#
# Hardening of the unit (and why):
#   - runs as the dedicated non-login user `quantum-panel` (created here);
#     the panel needs no root privileges for its management role
#     (Exception: the panel binary also carries CLIs that manage tunnel
#     engines/netopt ON THIS HOST via systemctl — as non-root those CLIs
#     need polkit rules. This installer documents the limitation; in the
#     V2 topology engines live on agent servers, not here.)
#   - NoNewPrivileges=yes, PrivateTmp=yes, ProtectHome=yes (panel needs no
#     home directories at all — unlike the agent, no SSH key reading)
#   - ProtectSystem=strict + ReadWritePaths for exactly the state it owns
#     (/etc/quantum-panel, /var/lib/quantum-panel, /var/log/journal client
#     socket), ProtectKernelTunables=yes, ProtectKernelModules=yes,
#     ProtectControlGroups=yes, RestrictAddressFamilies AF_INET/AF_INET6/
#     AF_UNIX, LockPersonality=yes, RestrictSUIDSGID=yes
#   - AmbientCapabilities=CAP_NET_BIND_SERVICE ONLY when --port < 1024
#   - inherits the service manager's LimitNOFILE (no raised fs.nr_open needed);
#     LimitNPROC=1048576 and TasksMax=infinity remain service-local
#
# Secrets: the admin password is read from a file or generated; it is
# stored ONLY in the panel's own config (hashed) and, when generated, in
# the 0600 initial password file. It is never printed by this script
# (the binary's own output is captured and suppressed).
#
# Usage:
#   sudo bash install-panel.sh --domain panel.example.com [--port 7777]
#        [--base-path PATH] [--username admin]
#        (--password-file FILE | --password '...' | [--generate-password])
#        [--version latest|vX.Y.Z] [--email you@example.com]
#        [--binary FILE [--checksum SHA256]] [--check] [--yes]
#        [--with-host-tuning] [--uninstall [--purge-ssl]] [--verify-only] [--script-version]
#   sudo bash install-panel.sh --ip [IPv4] [the same options]   # no domain, no nginx
#   bash install-panel.sh --check-external    # run alone on a separate client; domain URL on stdin
#   An install needs exactly one of --domain (nginx + Let's Encrypt) or --ip (no domain).
#   --no-start cannot complete an install; use --verify-only to check bytes without installing.
#   The installer has its OWN version (SCRIPT_VERSION), independent of the panel.
#   --uninstall removes EVERYTHING Quantum owns (binary, unit, config, data,
#   nginx vhosts, hardening, swap, user, console). Let's Encrypt SSL certs are
#   KEPT by default (issuance is rate-limited) — --purge-ssl deletes them too.
#   --purge is a legacy alias of --uninstall.
#
#   NO arguments + a terminal (TTY) → the Quantum install and management menu
#   ([1] asks first: a domain, or an IP address). --menu explicitly opens it;
#   without a TTY it refuses to start an install. Other flags run their own
#   action; a flag-less run without a TTY takes the quick-install path, which
#   refuses before any step unless --domain or --ip is given.
###############################################################################
set -euo pipefail
export LC_ALL=C
export DEBIAN_FRONTEND=noninteractive

SCRIPT_NAME="install-panel.sh"
# The installer's OWN version — independent of the panel release it installs
# (human order 2026-11-30: the script evolves on its own line). Bump on every
# installer change; `--script-version` prints it.
SCRIPT_VERSION="v1.7.12"
REPO="Dark-modem/quantum-panel"
BIN="/usr/local/bin/quantum-panel"
# the management console the panel installs next to the binary (override only
# for tests: QUANTUM_CONSOLE_BIN)
CONSOLE_BIN="${QUANTUM_CONSOLE_BIN:-/usr/local/bin/quantum}"
UNIT="/etc/systemd/system/quantum-panel.service"
PANEL_USER="quantum-panel"
PANEL_DIR="/etc/quantum-panel"
STATE_DIR="/var/lib/quantum-panel"

# --- nginx front-end (an install always uses it) ---
NGINX_SITE="/etc/nginx/sites-available/quantum-panel.conf"
NGINX_ENABLED="/etc/nginx/sites-enabled/quantum-panel.conf"
NGINX_MAP="/etc/nginx/conf.d/quantum-panel-map.conf"
CATCHALL_SITE="/etc/nginx/sites-available/quantum-panel-catchall.conf"
CATCHALL_ENABLED="/etc/nginx/sites-enabled/quantum-panel-catchall.conf"
ACME_WEBROOT="/var/www/acme"
LE_DIR="/etc/letsencrypt"
TRUSTED_PROXY_DROPIN="/etc/systemd/system/quantum-panel.service.d/trusted-proxy.conf"
RENEW_HOOK="/etc/letsencrypt/renewal-hooks/deploy/quantum-panel-reload.sh"
# --- host hardening (additive files, all quantum-tagged names) ---
SYSCTL_CONF="/etc/sysctl.d/99-quantum-panel.conf"
SYSCTL_SWAP_CONF="/etc/sysctl.d/99-quantum-panel-swap.conf"
MODULES_CONF="/etc/modules-load.d/quantum-panel.conf"
TUNER_SCRIPT="/usr/local/bin/quantum-panel-tuner.sh"
TUNER_UNIT="/etc/systemd/system/quantum-tuner.service"
F2B_JAIL="/etc/fail2ban/jail.d/quantum-sshd.local"
SWAP_FILE="/swapfile-quantum-panel"

# Output contract (human order 2026-11-30 #3): the console shows ONE short
# line per finished step, each with the live percent —
#   [quantum] [3/11  27%] hardening
# while the technical detail keeps going to the install log. Set
# QUANTUM_VERBOSE=1 to see every detail line on the console again.
STEP_TOTAL=11
STEP_DONE=0
info()  { printf '[quantum] %s\n' "$*"; }
warn()  { printf '[quantum] WARN: %s\n' "$*" >&2; }
die()   { printf '[quantum] ERROR: %s\n' "$*" >&2; exit 1; }
vlog()  { if [[ ${QUANTUM_VERBOSE:-0} == 1 ]]; then info "$*"; fi; }
step()  { # step "<short label>" — one counted line with the percent
    STEP_DONE=$((STEP_DONE + 1))
    local pct=$(( STEP_DONE * 100 / STEP_TOTAL ))
    (( pct > 100 )) && pct=100
    printf '[quantum] [%d/%d %d%%] %s\n' "$STEP_DONE" "$STEP_TOTAL" "$pct" "$*"
}
have()  { command -v "$1" >/dev/null 2>&1; }
trun()  { timeout --kill-after=5 "$1" "${@:2}" 9>&-; }

panel_login_complete() { # timeout [--curl-status]; body on stdin
    local seconds="$1"; shift
    trun "$seconds" python3 -I -c '
import re
import sys

limit = 4194304
if sys.argv[1:] == ["--curl-status"]:
    # Bound the streamed body even when curl cannot rely on Content-Length.
    reply = sys.stdin.buffer.read(limit + 1024)
    fields = reply.rsplit(b"\n", 2)
    if (len(reply) == limit + 1024 or len(fields) != 3 or fields[2] != b"200"
            or fields[1].lower().split(b";", 1)[0] != b"text/html"):
        sys.exit(1)
    body = fields[0]
else:
    body = sys.stdin.buffer.read(limit + 1)
if len(body) > limit:
    sys.exit(1)
form = re.search(rb"<form\b[^>]*\bid=\"loginForm\"[^>]*>.*?</form>", body, re.S)
sys.exit(not (form and b"type=\"password\"" in form[0]
              and re.search(rb"</body>\s*</html>\s*\Z", body)))
' "$@" 2>/dev/null
}

check_external() (
    local +x login_url=""
    local rc=0 bad_input='expected one HTTPS login URL on stdin (domain and path on port 443)'
    local fqdn='([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
    if [[ -t 0 ]]; then
        IFS= read -r -s -n 2049 -t 60 -p 'HTTPS login URL (hidden): ' login_url || rc=$?
        printf '\n' >&2
        [[ $rc -eq 0 ]] || die "$bad_input"
    else
        # Require EOF after one URL, with an optional newline. Reject NUL or overflow.
        IFS= read -r -d '' -n 2050 -t 5 login_url || rc=$?
        [[ $rc -eq 1 ]] || die "$bad_input"
        login_url="${login_url%$'\n'}"
    fi
    [[ ${#login_url} -le 2048 && "$login_url" =~ ^https://($fqdn)(:443)?/[A-Za-z0-9._/-]*$ &&
        ${#BASH_REMATCH[1]} -le 253 ]] || die "$bad_input"
    have curl && have python3 || die 'curl and python3 are required for the external HTTPS check'

    # Do not persist TLS secrets or put the private URL in any command line.
    unset SSLKEYLOGFILE
    if ! printf 'url = "%s"\n' "$login_url" | \
        trun 15 curl -q --noproxy '*' --proto '=https' --globoff --path-as-is \
            --connect-timeout 5 --max-time 10 --max-filesize 4194304 --config - \
            -s -w '\n%{content_type}\n%{http_code}' 2>/dev/null | panel_login_complete 15 --curl-status; then
        die 'HTTPS login not verified from this client (TLS/transfer error or no complete HTTP 200 Quantum login HTML)'
    fi
    info 'HTTPS login verified from this client'
)

for installer_arg in "$@"; do
    case "$installer_arg" in
        --check-external|--check-external=*)
            set +x
            [[ $# -eq 1 && "$installer_arg" == --check-external ]] \
                || die '--check-external must be used alone, with the URL on stdin'
            check_external
            exit ;;
    esac
done

# A suspended package manager cannot progress. Report the blocker before
# starting another apt command, but never signal another user's process.
proc_state() { # pid → one-char state (R/S/D/T/Z/...) from /proc/<pid>/stat
    local s
    s="$(cat "/proc/$1/stat" 2>/dev/null)" || return 1
    s="${s##*) }"              # drop "pid (comm) "; comm may contain spaces
    printf '%s' "${s%% *}"
}
procs_holding() { # path... — pids that have one of these files open
    local f want p x
    for f in /proc/[0-9]*/fd/*; do
        want="$(readlink "$f" 2>/dev/null)" || continue
        [[ -n "$want" ]] || continue
        p=""
        for x in "$@"; do [[ "$want" == "$x" ]] && { p="${f#/proc/}"; break; }; done
        [[ -n "$p" ]] || continue
        printf '%s\n' "${p%%/*}"
    done 2>/dev/null | sort -u
}
dpkg_lock_preflight() {
    local p st holders
    holders="$(procs_holding /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock \
                             /var/cache/apt/archives/lock)"
    while IFS= read -r p; do
        [[ -n "$p" ]] || continue
        st="$(proc_state "$p" 2>/dev/null)" || continue
        case "$st" in
            T|t) warn "dpkg: suspended package manager (pid $p) has a lock file open — finish that operation before retrying"; return 1 ;;
        esac
    done <<< "$holders"
    return 0
}

# /tmp is often a small tmpfs that is already full on this host; the panel
# binary needs ~22 MB. Never let a full /tmp turn the binary step into a
# silent exit with curl (23).
if [[ -z "${TMPDIR:-}" || "${TMPDIR:-}" == /tmp ]]; then
    if [[ -d /var/tmp && -w /var/tmp ]]; then export TMPDIR=/var/tmp; fi
fi
installer_tmpdir() {
    local d="${TMPDIR:-/tmp}"
    [[ -d "$d" && -w "$d" ]] || d=/tmp
    printf '%s' "$d"
}

# ---------------------------------------------------------------------------
# Interruption discipline (human order 2026-12-01 #6): every step below is
# idempotent, every temp file is removed on ANY exit, and a second installer
# cannot run against the same host. Ctrl+C, a dropped SSH session or a killed
# apt therefore never leaves a half-written file: re-run the SAME command and
# it continues from the first unfinished step.
# ---------------------------------------------------------------------------
QUANTUM_TMPDIR=""
NGINX_SNAPSHOT="" NGINX_WAS_ACTIVE=0 NGINX_APPLIED=0 NGINX_NEW_WEBROOT=0
on_interrupt() {
    printf '\n[quantum] interrupted — no step is left half-written.\n' >&2
    printf '[quantum] re-run the SAME command to continue where this stopped.\n' >&2
    exit 130
}
on_exit() {
    local rc=$?
    if [[ -n "$NGINX_SNAPSHOT" ]]; then
        nginx_rollback
        (( rc != 0 )) || rc=1
    fi
    if [[ -n "$QUANTUM_TMPDIR" && -d "$QUANTUM_TMPDIR" ]]; then
        rm -rf "$QUANTUM_TMPDIR" 2>/dev/null || true
    fi
    exit "$rc"
}
trap on_interrupt INT TERM HUP
trap on_exit EXIT
acquire_lock() {
    # Keep one inode: deleting it while a process still holds the flock lets a
    # second installer run. trun closes fd 9 for long-lived child commands.
    [[ $EUID -eq 0 ]] || return 0
    have flock || return 0
    local lock_file="/run/quantum-panel-install.lock"
    local lock_pid_file="/run/quantum-panel-install.pid"
    local holder="" f p
    # Scope the open error redirection, never the rest of the installer.
    if ! { exec 9>"$lock_file"; } 2>/dev/null; then die 'cannot open the Quantum installer lock'; fi
    if flock -n 9; then
        printf '%s\n' "$BASHPID" > "$lock_pid_file" 2>/dev/null || true
        return 0
    fi
    exec 9>&-
    if [[ -r "$lock_pid_file" ]]; then
        holder="$(tr -dc '0-9' < "$lock_pid_file" 2>/dev/null || true)"
        if [[ -n "$holder" ]] && ! kill -0 "$holder" 2>/dev/null; then holder=""; fi
    fi
    if [[ -z "$holder" ]]; then
        holder="$(for f in /proc/[0-9]*/fd/*; do
                      [[ "$(readlink "$f" 2>/dev/null)" == "$lock_file" ]] || continue
                      p="${f#/proc/}"; printf '%s ' "${p%%/*}"
                  done 2>/dev/null || true)"
    fi
    die "another Quantum installer is running or still holds the lock${holder:+ (pid ${holder% })} — wait for it to finish; nothing was changed"
}

need_root()  { [[ $EUID -eq 0 ]] || die "run as root: sudo bash $SCRIPT_NAME ..."; }
need_systemd() { have systemctl || die "systemd is required"; }

# ---------------------------------------------------------------------------
# Safe-write helpers (quantum-linux-installer-safety: q_backup_file before
# every write, atomic publish via same-directory mv, no churn on re-runs)
# ---------------------------------------------------------------------------
q_backup_file() { # file — timestamped .quantum-bak beside the file; keep 5
    local f="$1" ts old oldf
    [[ -f "$f" ]] || return 0
    ts="$(date +%Y%m%d%H%M%S)"
    cp -a "$f" "${f}.quantum-bak-${ts}" 2>/dev/null || return 0
    vlog "backup: ${f}.quantum-bak-${ts}"
    old="$(ls -1t "${f}".quantum-bak-* 2>/dev/null | tail -n +6)" || old=""
    if [[ -n "$old" ]]; then
        while IFS= read -r oldf; do rm -f "$oldf" 2>/dev/null || true; done <<< "$old"
    fi
    return 0
}

q_write() { # dest mode [backup=1] — atomic publish from stdin; skipped when identical
    local dest="$1" mode="${2:-0644}" backup="${3:-1}" tmp
    mkdir -p "$(dirname "$dest")" || return 1
    tmp="$(mktemp "$(dirname "$dest")/.quantum-new.XXXXXX")" || return 1
    cat > "$tmp" || { rm -f "$tmp"; return 1; }
    if [[ -f "$dest" ]] && cmp -s "$tmp" "$dest"; then
        rm -f "$tmp"
        return 0
    fi
    chmod "$mode" "$tmp" || { rm -f "$tmp"; return 1; }
    if [[ "$backup" == 1 ]]; then q_backup_file "$dest"; fi
    mv -fT -- "$tmp" "$dest" || { rm -f "$tmp"; return 1; }
    return 0
}

apt_install() { # pkg... — bounded, best-effort; rc 0 = installed/present
    # 2026-11-30 field report #2: a domain-mode install sat at "nginx missing —
    # installing (apt-get)" for MINUTES with no output — apt was waiting on a
    # held dpkg lock (unattended-upgrades is enabled) and/or a filtered mirror,
    # and its output was captured silently. Now: every call announces itself,
    # the network phase is IPv4-only with SHORT timeouts (broken IPv6 and
    # dead mirrors fail fast in Iran), the lock wait is capped, and the last
    # real apt lines are printed on failure so the operator sees WHY.
    local -a opts=(-o DPkg::Lock::Timeout=120 -o Acquire::ForceIPv4=true
                   -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15
                   -o Acquire::Retries=1 -o Dpkg::Use-Pty=0
                   -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
    # certbot on a fresh Ubuntu can pull dh-python/python3 and then trip
    # needrestart, which blocks on a question even under `apt-get -y`. That
    # was the field hang right after "apt: certbot": no output, no error,
    # just a waiting apt. Force the noninteractive frontends and answers.
    local -a envs=(DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a APT_LISTCHANGES_FRONTEND=none)
    dpkg_lock_preflight || return 1
    vlog "apt: refreshing the package index"
    # Keep package scripts off the controlling terminal so they cannot stop
    # on SIGTTIN and leave the package manager locked.
    trun 180 env "${envs[@]}" apt-get "${opts[@]}" update -qq </dev/null >/dev/null 2>&1 \
        || warn "apt-get update failed or timed out — continuing with the existing index"
    info "apt: $* (noninteractive; this can take a few minutes on a slow mirror)"
    local out rc
    out="$(trun 300 env "${envs[@]}" apt-get "${opts[@]}" install -y "$@" </dev/null 2>&1)" && rc=0 || rc=$?
    if [[ $rc -ne 0 ]]; then
        while IFS= read -r l; do warn "apt: $l"; done <<< "$(printf '%s\n' "$out" | tail -n 8)"
        case $rc in
            124|137) warn "apt was killed by the 300s bound — mirror unreachable or a dpkg lock is held (check: sudo lsof /var/lib/dpkg/lock-frontend)" ;;
            100) warn "apt could not take the dpkg lock — another apt/dpkg is running; the holder is named above (stop it, then re-run)" ;;
        esac
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------
# [14.6]+[14.14] ported sysctl helper: apply ONE drop-in (`sysctl -p <file>`
# — this file only, NEVER `sysctl --system`) and READ EVERY KEY BACK.
# Integer values compare numerically; anything sysctl refuses to write is
# logged, nothing is silent. A rejected key or a mismatch comes back as a
# non-zero rc (callers decide warn vs fail).
# ---------------------------------------------------------------------------
apply_sysctl_file() { # file
    local file="$1" failed=0 line l key want got sysctl_err
    [[ -f "$file" ]] || { warn "sysctl drop-in missing: $file"; return 1; }
    sysctl_err="$(trun 30 sysctl -p "$file" 2>&1 >/dev/null)" || failed=1
    if [[ -n "$sysctl_err" ]]; then
        while IFS= read -r l; do warn "sysctl: $l"; done <<< "$sysctl_err"
        failed=1
    fi
    while IFS= read -r line; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ -z "${line//[[:space:]]/}" ]] && continue
        key="${line%%=*}"
        want="${line#*=}"
        key="$(printf '%s' "$key" | trun 5 xargs)"
        want="$(printf '%s' "$want" | trun 5 xargs)"
        [[ -n "$key" ]] || continue
        got="$(trun 10 sysctl -n "$key" 2>/dev/null | trun 5 xargs || true)"
        if [[ "$want" =~ ^-?[0-9]+$ && "$got" =~ ^-?[0-9]+$ ]]; then
            [[ "$want" -eq "$got" ]] && continue
        else
            [[ "$got" == "$want" ]] && continue
        fi
        warn "sysctl $key: wanted '${want}', kernel reports '${got:-<unset>}'"
        failed=1
    done < "$file"
    return "$failed"
}

detect_wan_iface() {
    local iface
    iface="$(trun 10 ip route show default 2>/dev/null | awk '/default/{print $5; exit}')" || iface=""
    if [[ -z "$iface" ]]; then
        iface="$(trun 10 ip -brief link show up 2>/dev/null | awk '/^(eth|en|ens|enp)/{print $1; exit}')" || iface=""
    fi
    if [[ -n "$iface" ]]; then printf '%s' "$iface"; fi
    return 0
}

# One FQDN shape for BOTH entry points (--domain flag + interactive menu):
# plain FQDN only (lowercase, no wildcard, no underscore labels, 63-char
# labels) — certbot webroot issuance needs a plain DNS A record anyway.
panel_domain_normalize() { # $1 → stdout (normalized); rc 1 = not a plain FQDN
    local d
    d="$(printf '%s' "$1" | tr 'A-Z' 'a-z' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    if [[ ! "$d" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]]; then
        return 1
    fi
    [[ ${#d} -le 253 && "${d##*.}" == *[a-z]* ]] || return 1
    printf '%s' "$d"
    return 0
}

# One IPv4 shape for BOTH entry points (--ip flag + interactive menu): a
# unicast address that is not loopback, unspecified, link-local, multicast or
# reserved. Private ranges stay allowed (lab and LAN installs).
panel_ipv4_normalize() { # $1 → stdout (normalized); rc 1 = not a usable IPv4
    local ip
    ip="$(printf '%s' "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    trun 5 python3 -I -c '
import ipaddress, sys
try:
    ip = ipaddress.IPv4Address(sys.argv[1])
except ValueError:
    sys.exit(1)
if (ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast
        or ip.is_reserved):
    sys.exit(1)
print(ip)
' "$ip" 2>/dev/null
}

# The server's public IPv4: the source address of the default route, when it
# is public. Behind NAT it is private, and the operator must pass --ip.
panel_ip_detect() {
    local src
    src="$(trun 10 ip -4 route get 1.1.1.1 2>/dev/null \
        | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}' || true)"
    [[ -n "$src" ]] || return 1
    trun 5 python3 -I -c '
import ipaddress, sys
sys.exit(0 if ipaddress.IPv4Address(sys.argv[1]).is_global else 1)
' "$src" 2>/dev/null || return 1
    printf '%s' "$src"
}

# How the INSTALLED panel is reached (for --check, the menu and re-runs):
# "ip" or "nginx", from the marker a finished install writes. Without the
# marker (an older install): "ip" when the panel's own CA issued the
# certificate, "nginx" when the managed site exists, "" when neither.
panel_install_mode() {
    local marked=""
    if [[ -r "${PANEL_DIR}/install-mode" ]]; then
        marked="$(trun 5 head -n 1 "${PANEL_DIR}/install-mode" 2>/dev/null | tr -d '[:space:]' || true)"
        case "$marked" in ip|nginx) printf '%s' "$marked"; return 0 ;; esac
    fi
    if [[ -f "${PANEL_DIR}/tls/meta.json" ]] && \
        trun 5 grep -Eq '"source"[[:space:]]*:[[:space:]]*"ip"' "${PANEL_DIR}/tls/meta.json" 2>/dev/null; then
        printf 'ip'
    elif [[ -e "$NGINX_SITE" ]]; then
        printf 'nginx'
    fi
    return 0
}

# The mode that decides what a run verifies and which URL it reports: the
# one THIS run declares (--ip / --domain, RUN_MODE), else the installed one.
# A domain run over an IP install must verify nginx, not the old IP listener.
install_mode() {
    if [[ ${RUN_MODE:-} == ip || ${RUN_MODE:-} == nginx ]]; then
        printf '%s' "$RUN_MODE"
    elif [[ ${IP_MODE:-0} -eq 1 ]]; then
        printf 'ip'
    else
        panel_install_mode
    fi
}

# Query both families explicitly. AI_ADDRCONFIG (used by getent ahosts) can
# hide a stale AAAA record on a server without a configured IPv6 address.
panel_dns_lookup() { # domain -> one address per line
    trun 10 python3 -I - "$1" 2>/dev/null <<'PY'
import socket
import sys

absent = (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", None))
for family in (socket.AF_INET, socket.AF_INET6):
    try:
        records = socket.getaddrinfo(sys.argv[1] + ".", None, family, socket.SOCK_STREAM)
    except socket.gaierror as err:
        if err.errno in absent:
            continue
        raise
    for address in sorted({record[4][0] for record in records}):
        print(address)
PY
}

panel_dns_check() { # domain -> success only if every A/AAAA points here
    local domain="$1" records host_ips mismatch
    if ! have python3; then
        warn 'DNS: python3 is required for A/AAAA verification — install it and retry'
        return 1
    fi
    if ! records="$(panel_dns_lookup "$domain")"; then
        warn "DNS: lookup failed for $domain — check the resolver and try again"
        return 1
    fi
    if [[ -z "$records" ]]; then
        warn "DNS: $domain has no A or AAAA records — point it to this server first"
        return 1
    fi
    if ! host_ips="$(trun 5 hostname -I 2>/dev/null)" || [[ -z "$host_ips" ]]; then
        warn 'DNS: could not determine the addresses of this server'
        return 1
    fi
    if ! mismatch="$(trun 5 python3 -I -c '
from ipaddress import ip_address
import sys

local = {ip_address(ip) for ip in sys.argv[1].split()}
records = [ip_address(ip) for ip in sys.argv[2].split()]
other = {ip.version for ip in records if ip not in local or ip.is_loopback
         or getattr(ip, "ipv4_mapped", None) and ip.ipv4_mapped.is_loopback}
print(" and ".join("A" if family == 4 else "AAAA" for family in sorted(other)))
' "$host_ips" "$records" 2>/dev/null)"; then
        warn "DNS: could not compare the A/AAAA records for $domain"
        return 1
    fi
    if [[ -n "$mismatch" ]]; then
        warn "DNS: $domain has $mismatch records that do not match this server’s addresses"
        warn 'DNS: fix stale records or use DNS-only mode; NAT or a proxy can prevent direct verification'
        return 1
    fi
    vlog "DNS: all A/AAAA records for $domain match this server (public ingress not tested)"
}

# ---------------------------------------------------------------------------
# Presentation: startup banner + the falling-glyph interstitial ("mid-logo").
# Both are TTY-only (piped/CI runs stay clean and greppable) and pure bash —
# no external deps. Ctrl+C during the animation SKIPS it, never the install.
# ---------------------------------------------------------------------------
print_banner() {
    local c1="" c2="" c0="" cols=""
    if [[ -t 1 ]]; then
        printf '\e[2J\e[3J\e[H'
        c1=$'\e[1;3;96m' c2=$'\e[2m' c0=$'\e[0m'
        cols="$(trun 2 tput cols 2>/dev/null || true)"
    fi
    if [[ "$cols" =~ ^[0-9]{1,4}$ ]] && (( 10#$cols >= 62 )); then
        printf '%s' "$c1"
        cat <<'BANNER'
   ____   _   _    _    _   _  _____  _   _   __  __
  / __ \ | | | |  /_\  | \ | ||_   _|| | | | |  \/  |
 | |  | || | | | / _ \ |  \| |  | |  | | | | | |\/| |
 | |__| || |_| |/ ___ \| |\  |  | |  | |_| | | |  | |
  \___\_\ \___/ \/   \/|_| \_|  |_|   \___/ |_|  |_|
BANNER
    else
        printf '%s  Q U A N T U M%s\n' "$c1" "$c0"
    fi
    printf '%s  Quantum Tunnel System - panel console%s\n\n' "$c2" "$c0"
}

menu_heading() { # $1 = section title; keeps the table apart from the facts
    local c="" off=""
    if [[ -t 1 ]]; then c=$'\e[2m'; off=$'\e[0m'; fi
    printf '  %s── %s ──────────────────────────────%s\n' "$c" "$1" "$off"
}

# Full-screen curtain of coloured squares that rises out of the way — the
# transition the operator sees between the main menu and a sub-menu (and
# back). TTY only, bounded, and skipped when QUANTUM_NO_FX=1. It never reads
# input, so Ctrl+C keeps its normal meaning (the global interrupt handler).
quantum_wipe() {
    [[ -t 1 ]] || return 0
    [[ ${QUANTUM_NO_FX:-0} == 1 ]] && return 0
    local cols="" rows="" r c line n i
    cols="$(trun 2 tput cols 2>/dev/null || true)"
    rows="$(trun 2 tput lines 2>/dev/null || true)"
    [[ "$cols" =~ ^[0-9]{1,4}$ ]] || cols=80
    [[ "$rows" =~ ^[0-9]{1,4}$ ]] || rows=24
    (( cols < 20 )) && cols=20
    (( cols > 120 )) && cols=120
    (( rows < 8 )) && rows=8
    (( rows > 40 )) && rows=40
    local -a palette=(24 25 26 31 32 33 38 39 45 51 63 69 75 81 87 93 99 105
                      111 117 123 129 135 141 147 153 159 165 171 177 183
                      189 195 201 207 213 219 225 231)
    printf '\e[?25l'
    for (( r=1; r<=rows; r++ )); do
        line=""
        for (( c=0; c<cols; c+=2 )); do
            n=${palette[RANDOM % ${#palette[@]}]}
            line+=$'\e[48;5;'"${n}"'m  '
        done
        printf '\e[%d;1H%b\e[0m' "$r" "$line"
    done
    sleep 0.07
    for (( i=0; i<rows/3+2; i++ )); do
        printf '\e[3S'
        sleep 0.02
    done
    printf '\e[0m\e[2J\e[H\e[?25h'
    return 0
}

quantum_fx() { # [seconds] — falling-glyph interstitial; integer seconds
    [[ -t 1 ]] || return 0
    local secs="${1:-2}" cols rows frames per_frame i r c ch glyphs
    cols="$(tput cols 2>/dev/null || echo 80)"; rows=14
    (( cols > 110 )) && cols=110
    glyphs="01アイウエオカキクケコサシスセソタチツテトABCDEFGHKLMNPQRSTUVXYZ#\$%&@="
    per_frame=$(( cols / 3 ))
    frames=$(( secs > 0 ? secs * 25 : 25 ))
    trap 'frames=0' INT
    printf '\e[?25l'
    local f
    for (( f=0; f<frames; f++ )); do
        local out=""
        for (( i=0; i<per_frame; i++ )); do
            r=$(( RANDOM % rows + 1 )); c=$(( RANDOM % cols + 1 ))
            ch="${glyphs:RANDOM%${#glyphs}:1}"
            out+="\e[${r};${c}H\e[1;32m${ch}\e[2;32m"
            if (( r > 1 )); then
                out+="\e[$(( r - 1 ));${c}H${glyphs:RANDOM%${#glyphs}:1}\e[0m"
            else
                out+="\e[0m"
            fi
        done
        printf '%b' "$out"
        sleep 0.04
    done
    printf '\e[0m\e[2J\e[H\e[?25h'
    trap - INT
    return 0
}

print_success() {
    [[ -t 1 ]] || return 0
    local g=$'\e[1;92m' c0=$'\e[0m'
    printf '%s  ┌──────────────────────────────────────────────┐%s\n' "$g" "$c0"
    printf '%s  │  %-43s │%s\n' "$g" 'On-server HTTPS verified' "$c0"
    printf '%s  │  %-43s │%s\n' "$g" 'Public ingress not tested' "$c0"
    printf '%s  └──────────────────────────────────────────────┘%s\n\n' "$g" "$c0"
}

# The panel keeps the UI under a base path of its own — randomBase(12) is
# assigned at FIRST config creation (main.go) as a per-install obscurity
# feature. The installer must REPORT it, never invent one: this reads the
# value the panel actually wrote, falling back to the --base-path flag.
panel_json_port() { # key default -> value from panel.json (or default)
    local key="$1" def="$2" v=""
    if [[ -f "${PANEL_DIR}/panel.json" ]] && have python3; then
        v="$(GRE_PANEL_DIR="$PANEL_DIR" PD_KEY="$key" trun 10 python3 -c 'import json,os; c=json.load(open(os.path.join(os.environ["GRE_PANEL_DIR"],"panel.json"))); print(c.get(os.environ["PD_KEY"]) or "")' 2>/dev/null || true)"
    fi
    printf '%s' "${v:-$def}"
}

read_panel_base() {
    PANEL_BASE=""
    if [[ -f "${PANEL_DIR}/panel.json" ]] && have python3; then
        PANEL_BASE="$(GRE_PANEL_DIR="$PANEL_DIR" trun 10 python3 -c 'import json,os; print(json.load(open(os.path.join(os.environ["GRE_PANEL_DIR"],"panel.json"))).get("base_path","") or "")' 2>/dev/null || true)"
        PANEL_BASE="${PANEL_BASE#/}"
    fi
    [[ -n "$PANEL_BASE" ]] || PANEL_BASE="${BASE_PATH#/}"
}

# ---------------------------------------------------------------------------
# Arguments
# ---------------------------------------------------------------------------
PORT="7777" BASE_PATH="" USERNAME="admin"
PASSWORD="" PASSWORD_FILE="" GENERATE=0
VERSION="latest" BINARY="" CHECKSUM="" REPLACED_BINARY=0
UNINSTALL=0 PURGE_SSL=0 NO_START=0 CHECK_ONLY=0 VERIFY_ONLY=0 TLS_PORT="7443"
DOMAIN="" EMAIL="" WITH_HOST_TUNING=0
UNIT_CHANGED=0 DROPIN_CHANGED=0 BIND_CHANGED=0 RESTART_PANEL=0
MENU_REQUESTED=0 MENU_SSL_DOMAIN=""
PANEL_BASE=""   # the UI base path the PANEL actually assigned (panel.json)
# --ip: the panel serves HTTPS itself on <tls-port> with a certificate from
# its own CA — no domain, no nginx (owner's order 2026-12-06).
IP_MODE=0 PANEL_IP=""
RUN_MODE=""     # ip | nginx — set by run_install and --check (see install_mode)

usage() { sed -n '3,119p' "$0" | grep -E '^#' | sed 's/^# \{0,1\}//'; }

ORIG_ARGC=$#   # the interactive menu opens ONLY for a flag-less invocation
while [[ $# -gt 0 ]]; do
    case "$1" in
        --port)           PORT="${2:-}"; shift 2;;
        --tls-port)       TLS_PORT="${2:-}"; shift 2;;
        --base-path)      BASE_PATH="${2:-}"; shift 2;;
        --username)       USERNAME="${2:-}"; shift 2;;
        --password)       PASSWORD="${2:-}"; shift 2;;
        --password-file)  PASSWORD_FILE="${2:-}"; shift 2;;
        --generate-password) GENERATE=1; shift;;
        --version)        VERSION="${2:-}"; shift 2;;
        --binary)         BINARY="${2:-}"; shift 2;;
        --checksum)       CHECKSUM="${2:-}"; shift 2;;
        --domain)         DOMAIN="${2:-}"; shift 2;;
        --ip)             IP_MODE=1
                          # An optional value: only a dotted quad is consumed,
                          # so `--ip --yes` keeps the switch form.
                          if [[ "${2:-}" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then PANEL_IP="$2"; shift 2; else shift; fi;;
        --email)          EMAIL="${2:-}"; shift 2;;
        --menu)           MENU_REQUESTED=1; shift;;
        --no-start)       NO_START=1; shift;;
        --with-host-tuning) WITH_HOST_TUNING=1; shift;;
        --check)          CHECK_ONLY=1; shift;;
        --verify-only)    VERIFY_ONLY=1; shift;;
        --script-version) printf '%s %s\n' "$SCRIPT_NAME" "$SCRIPT_VERSION"; exit 0;;
        --uninstall)      UNINSTALL=1; shift;;
        --purge)          UNINSTALL=1; shift;;   # legacy alias: uninstall is ALWAYS a full purge now
        --purge-ssl)      PURGE_SSL=1; UNINSTALL=1; shift;;
        --yes)            shift;;
        -h|--help)        usage; exit 0;;
        *) die "unknown argument: $1 (see --help)";;
    esac
done
[[ "$PORT" =~ ^[0-9]{1,5}$ ]] && (( PORT >= 1 && PORT <= 65535 )) || die "--port wants 1-65535"
[[ "$TLS_PORT" =~ ^[0-9]{1,5}$ ]] && (( TLS_PORT >= 1 && TLS_PORT <= 65535 )) || die "--tls-port wants 1-65535"
if [[ -n "$BINARY" && -z "$CHECKSUM" && -f "${BINARY}.sha256" ]]; then
    CHECKSUM="$(trun 10 awk '{print $1}' "${BINARY}.sha256" 2>/dev/null || true)"
fi
[[ -n "$BINARY" && -z "$CHECKSUM" ]] && die "--binary requires --checksum SHA256 (or a .sha256 sidecar)"
COUNT_SET=$(( ${PASSWORD:+1} + ${PASSWORD_FILE:+1} + GENERATE ))
[[ $COUNT_SET -le 1 ]] || die "use only one of --password / --password-file / --generate-password"
if [[ -n "$DOMAIN" ]]; then
    DOMAIN="$(panel_domain_normalize "$DOMAIN")" \
        || die "--domain wants a plain FQDN like panel.example.com (got: '$DOMAIN')"
fi
if [[ $IP_MODE -eq 1 ]]; then
    [[ -z "$DOMAIN" ]] || die 'choose one way to reach the panel: --domain <fqdn> (nginx + Let'"'"'s Encrypt) or --ip (no domain)'
    if [[ -n "$PANEL_IP" ]]; then
        PANEL_IP="$(panel_ipv4_normalize "$PANEL_IP")" \
            || die "--ip wants a public IPv4 address like 203.0.113.10 (got: '${PANEL_IP}')"
    fi
fi

# ---------------------------------------------------------------------------
# Binary acquisition (same discipline as install-agent.sh)
# ---------------------------------------------------------------------------
arch_tag() {
    case "$(uname -m)" in
        x86_64) printf 'amd64';;
        aarch64|arm64) printf 'arm64';;
        *) die "unsupported architecture: $(uname -m)";;
    esac
}

download() {
    # Iran field: mirrors may be FILTERED (packets dropped, not refused) —
    # short connect timeout + a single retry so a dead mirror fails fast and
    # the menu is never held hostage by the network.
    if have curl; then trun 300 curl -fsSL --retry 1 --connect-timeout 8 "$1" -o "$2"
    else trun 300 wget -qO "$2" "$1"; fi
}

release_latest() {
    # The panel's public download channel includes prereleases. Do not
    # substitute GitHub's stable-only /latest redirect if this check fails.
    local url="https://api.github.com/repos/${REPO}/releases?per_page=1" feed tag
    if have curl; then
        feed="$(trun 20 curl -fsSL --connect-timeout 8 "$url" 2>/dev/null)" || return 1
    elif have wget; then
        feed="$(trun 20 wget -qO- --timeout=8 --tries=1 "$url" 2>/dev/null)" || return 1
    else
        return 1
    fi
    tag="$(trun 5 grep -om1 -E '"tag_name"[[:space:]]*:[[:space:]]*"v[0-9][0-9A-Za-z.+_-]*"' <<< "$feed")" || return 1
    tag="${tag#*:}"
    tag="${tag#*\"}"
    tag="${tag%\"}"
    [[ "$tag" =~ ^v[0-9][0-9A-Za-z.+_-]*$ ]] || return 1
    printf '%s' "$tag"
}

# fetch_binary DEST: put the checksum-verified binary at DEST and die on any
# failure. The caller owns DEST. (It used to print a mktemp path guarded by a
# RETURN trap: the trap deleted the download before the caller installed it,
# so the release path never installed anything.)
fetch_binary() { # dest
    local dest="$1"
    local arch; arch="$(arch_tag)"
    if [[ -n "$BINARY" ]]; then
        [[ -r "$BINARY" ]] || die "cannot read --binary: $BINARY"
        cp -f "$BINARY" "$dest" || die "cannot copy --binary into $dest"
        local got; got="$(trun 60 sha256sum "$dest" | awk '{print $1}')"
        [[ "$got" == "$CHECKSUM" ]] || die "checksum mismatch for $BINARY (expected $CHECKSUM, got $got)"
        return 0
    fi
    # The release bundle already carries the signed binary next to this
    # script. Use it instead of downloading 22 MB again: on a host whose
    # /tmp was full that download died with curl (23) while the lock hid the
    # error, and the install stopped at "[1/12] binary".
    local here asset sums want got
    here="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
    asset="quantum-panel-linux-${arch}"
    if [[ -n "$here" && -r "${here}/bin/${asset}" && -r "${here}/bin/checksums.txt" ]]; then
        cp -f "${here}/bin/${asset}" "$dest" || die "cannot copy the bundled ${asset} into $dest (disk full?)"
        want="$(trun 10 awk -v a="$asset" '$2==a || $2=="*"a {print $1}' "${here}/bin/checksums.txt")"
        got="$(trun 60 sha256sum "$dest" | awk '{print $1}')"
        [[ -n "$want" && "$got" == "$want" ]] \
            || die "bundled ${asset} checksum mismatch (expected ${want:-missing}, got ${got:-unreadable})"
        vlog "using the verified binary from the release bundle"
        return 0
    fi
    have curl || have wget || die "need curl or wget"
    if [[ "$VERSION" == "latest" ]]; then
        VERSION="$(release_latest)" || die "cannot resolve the latest release tag"
    fi
    local base="https://github.com/${REPO}/releases/download/${VERSION}"
    sums="$(mktemp "$(installer_tmpdir)/quantum-sums.XXXXXX")" \
        || die "cannot create a temp file in $(installer_tmpdir) — is the disk full?"
    vlog "downloading ${asset} (${VERSION})"
    download "$base/$asset" "$dest" || { rm -f "$sums"; die "download failed: $asset"; }
    download "$base/checksums.txt" "$sums" || { rm -f "$sums"; die "download failed: checksums.txt (refusing an unverified binary)"; }
    want="$(trun 10 awk -v a="$asset" '$2==a || $2=="*"a {print $1}' "$sums")"
    rm -f "$sums"
    [[ -n "$want" ]] || die "checksums.txt has no entry for $asset"
    got="$(trun 60 sha256sum "$dest" | awk '{print $1}')"
    [[ "$got" == "$want" ]] || die "checksum mismatch for $asset (expected $want, got $got)"
    return 0
}

install_binary() {
    local space
    space="$(df -Pk "$(installer_tmpdir)" 2>/dev/null | awk 'NR==2{print $4}')"
    if [[ -n "$space" ]] && (( space < 65536 )); then
        die "only ${space} KB free in $(installer_tmpdir); the panel binary needs ~64 MB. Free space and re-run the same command."
    fi
    local tmp
    tmp="$(mktemp "$(installer_tmpdir)/quantum-panel-bin.XXXXXX")" \
        || die "cannot create a temp file in $(installer_tmpdir) — is the disk full?"
    fetch_binary "$tmp"
    local new; new="$(trun 60 sha256sum "$tmp" | awk '{print $1}')"
    [[ -n "$new" ]] || { rm -f "$tmp"; die "cannot hash the fetched binary"; }
    local cur=""; [[ -x "$BIN" ]] && cur="$(trun 30 sha256sum "$BIN" | awk '{print $1}')"
    # compare only when something IS installed: two empty hashes are not a match
    if [[ -n "$cur" && "$cur" == "$new" ]]; then
        rm -f "$tmp"; vlog "binary already current (sha256 ${new:0:12}…)"; return 0
    fi
    if [[ -x "$BIN" ]] && ! cp -a "$BIN" "${BIN}.bak"; then
        warn "could not back up $BIN — continuing with the new binary"
    fi
    if ! install -o root -g root -m 0755 "$tmp" "${BIN}.new"; then
        rm -f "$tmp"
        die "could not write ${BIN}.new (read-only /usr/local/bin or full disk?)"
    fi
    if ! mv -f "${BIN}.new" "$BIN"; then
        rm -f "$tmp"
        die "could not move the new binary into $BIN"
    fi
    rm -f "$tmp"
    REPLACED_BINARY=1
    vlog "installed $BIN (sha256 ${new:0:12}…)"
}

# ---------------------------------------------------------------------------
# Dedicated user + dirs
# ---------------------------------------------------------------------------
create_user() {
    if ! id "$PANEL_USER" >/dev/null 2>&1; then
        useradd --system --home-dir "$STATE_DIR" --shell /usr/sbin/nologin "$PANEL_USER"
        vlog "created system user $PANEL_USER"
    fi
    install -d -o "$PANEL_USER" -g "$PANEL_USER" -m 0750 "$PANEL_DIR" "$STATE_DIR"
}

# ---------------------------------------------------------------------------
# Hardened unit
# ---------------------------------------------------------------------------
write_unit() {
    local caps="CapabilityBoundingSet="
    (( PORT < 1024 )) && caps="AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE"
    local tmp; tmp="$(mktemp -t quantum-panel-unit.XXXXXX)" \
        || die "cannot create a temp file for the systemd unit (disk full?)"
    if ! cat > "$tmp" <<UNIT
# managed by install-panel.sh (phase59/installer-v2) — edits belong in the installer
[Unit]
Description=Quantum panel (management only — never in the data path)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${PANEL_USER}
Group=${PANEL_USER}
Environment=QUANTUM_PANEL_DIR=${PANEL_DIR}
Environment=GRE_PANEL_DIR=${PANEL_DIR}
ExecStart=${BIN}
Restart=on-failure
RestartSec=5
# Inherit LimitNOFILE rather than requiring a raised host fs.nr_open.
LimitNPROC=1048576
TasksMax=infinity

# --- hardening: the panel is management-only, so it gets the full sandbox ---
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=${PANEL_DIR} ${STATE_DIR}
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
# AF_NETLINK is REQUIRED: the panel shells out to ip, which opens a netlink
# socket. Without it every call dies with "Cannot open netlink socket: Address
# family not supported by protocol" (field report 2026-12-02 — the panel log
# was flooded with it and the network views were empty). Netlink here is
# read-only link/address information, not a way out of the sandbox.
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
ProtectProc=invisible
RestrictNamespaces=yes
${caps}

[Install]
WantedBy=multi-user.target
UNIT
    then
        rm -f "$tmp"
        die 'could not render the panel systemd unit'
    fi
    if [[ -f "$UNIT" ]] && cmp -s "$tmp" "$UNIT"; then
        vlog "systemd unit already up to date"
    else
        [[ -f "$UNIT" ]] && cp -a "$UNIT" "${UNIT}.bak"
        install -m 0644 "$tmp" "$UNIT" || { rm -f "$tmp"; die "could not write $UNIT"; }
        trun 15 systemctl daemon-reload \
            || warn "systemctl daemon-reload failed — the unit may not be picked up"
        UNIT_CHANGED=1
        vlog "wrote hardened unit $UNIT (sandbox: strict)"
    fi
    rm -f "$tmp"
}

# ---------------------------------------------------------------------------
# Initial admin credential (never printed by this script)
# ---------------------------------------------------------------------------
bind_step() {
    # Domain mode (human order 2026-12-01 #2): the panel MUST listen on
    # loopback and is reachable only through nginx. IP mode (owner's order
    # 2026-12-06): the panel serves HTTPS itself on every interface while the
    # cleartext listener stays on loopback. Re-asserted on every run, so the
    # install is converged to the mode this run declares.
    if [[ ! -f "${PANEL_DIR}/panel.json" ]]; then
        die "panel.json is missing — the admin credential step did not complete"
    fi
    have python3 || die "python3 is required to set the panel bind"
    local mode="${IP_MODE:-0}" want_host want_http cur cur_host cur_http
    if [[ $mode -eq 1 ]]; then want_host="" want_http="127.0.0.1"; else want_host="127.0.0.1" want_http=""; fi
    cur="$(GRE_PANEL_DIR="$PANEL_DIR" trun 10 python3 -c 'import json,os; c=json.load(open(os.path.join(os.environ["GRE_PANEL_DIR"],"panel.json"))); print((c.get("bind_host") or "") + " " + (c.get("http_bind_host") or ""))' 2>/dev/null || true)"
    cur_host="${cur% *}" cur_http="${cur#* }"
    if [[ "$cur_host" == "$want_host" && ( $mode -eq 0 || "$cur_http" == "$want_http" ) ]]; then
        vlog "panel.json already binds $([[ $mode -eq 1 ]] && printf 'every interface (HTTPS) and loopback (HTTP)' || printf 'loopback (127.0.0.1)')"
        return 0
    fi
    q_backup_file "${PANEL_DIR}/panel.json"
    if GRE_PANEL_DIR="$PANEL_DIR" PD_IP_MODE="$mode" trun 20 python3 - <<'PY' >/dev/null 2>&1; then
import json, os
p = os.path.join(os.environ["GRE_PANEL_DIR"], "panel.json")
cfg = json.load(open(p))
if os.environ["PD_IP_MODE"] == "1":
    # IP mode: HTTPS on every interface; cleartext on loopback only.
    cfg["bind_host"] = ""
    cfg["http_bind_host"] = "127.0.0.1"
else:
    # Domain mode: loopback only. An http_bind_host left behind by an
    # IP-mode install is loopback anyway and is left as it is.
    cfg["bind_host"] = "127.0.0.1"
json.dump(cfg, open(p, "w"), indent=2)
PY
        BIND_CHANGED=1
        if [[ $mode -eq 1 ]]; then
            vlog "panel.json: HTTPS on every interface, cleartext HTTP on 127.0.0.1"
        else
            vlog "panel.json bind_host=127.0.0.1 — reachable only through nginx"
        fi
    else
        die "could not set the panel bind in panel.json — refusing to leave an unexpected bind (fix panel.json and re-run)"
    fi
    return 0
}

# IP mode: the panel's own CA signs a certificate that carries the public
# IPv4 (`quantum-panel tls ip`). The CLI prints the login URL with the
# private base path — captured and suppressed, like the credential step.
# start_service hands the tls/ directory to the panel user afterwards.
ip_tls_step() {
    [[ -n "${PANEL_IP:-}" ]] || die 'IP mode needs the public IPv4 address of this server'
    [[ -f "${PANEL_DIR}/panel.json" ]] || die "panel.json is missing — the admin credential step did not complete"
    local days f rc
    if [[ "$(panel_tls_meta_value source)" == ip && "$(panel_tls_meta_value domain)" == "$PANEL_IP" && \
          -s "${PANEL_DIR}/tls/server.crt" && -s "${PANEL_DIR}/tls/server.key" && \
          -s "${PANEL_DIR}/tls/quantum-ca.crt" ]]; then
        days="$(cert_days_left "${PANEL_DIR}/tls/server.crt")"
        if [[ "$days" =~ ^[1-9][0-9]*$ ]] && (( days > 14 )); then
            vlog "IP certificate for ${PANEL_IP} already present (${days} days left)"
            return 0
        fi
    fi
    set +e
    QUANTUM_PANEL_DIR="$PANEL_DIR" GRE_PANEL_DIR="$PANEL_DIR" trun 30 "$BIN" tls ip "$PANEL_IP" >/dev/null 2>&1
    rc=$?
    set -e
    [[ $rc -eq 0 ]] || die "the panel could not issue its IP certificate for ${PANEL_IP} (exit $rc)"
    for f in server.crt server.key quantum-ca.crt; do
        [[ -s "${PANEL_DIR}/tls/$f" ]] || die "the panel reported success but ${PANEL_DIR}/tls/$f is missing"
    done
    RESTART_PANEL=1
    vlog "issued the IP certificate for ${PANEL_IP} with the panel's own CA"
}


credential_step() {
    local pwfile="${PANEL_DIR}/initial-admin-password"
    if [[ -f "${PANEL_DIR}/panel.json" ]] && grep -q '"pass_hash"' "${PANEL_DIR}/panel.json" 2>/dev/null; then
        if [[ -n "$PASSWORD" || -n "$PASSWORD_FILE" || $GENERATE -eq 1 ]]; then
            warn "an admin credential already exists — --password/--password-file/--generate-password is IGNORED on an existing install (change it with: quantum-panel password '<new>')"
        fi
        vlog "admin credential already configured — leaving it alone"
        return 0
    fi
    if [[ -z "$PASSWORD" && -z "$PASSWORD_FILE" && $GENERATE -eq 0 ]]; then
        GENERATE=1
        vlog "no credential option given — generating a random password"
    fi
    if [[ -n "$PASSWORD_FILE" ]]; then
        [[ -r "$PASSWORD_FILE" ]] || die "cannot read --password-file: $PASSWORD_FILE"
        # strip only the line ending: a password may legitimately hold spaces
        PASSWORD="$(trun 5 head -c 4096 "$PASSWORD_FILE" | tr -d '\r\n')"
    elif [[ $GENERATE -eq 1 ]]; then
        PASSWORD="$(trun 10 openssl rand -base64 18 2>/dev/null || tr -dc 'A-Za-z0-9' </dev/urandom | trun 5 head -c 20)"
    fi
    # The panel prints the password on stdout — captured and suppressed.
    set +e
    local out; out="$(QUANTUM_PANEL_DIR="$PANEL_DIR" GRE_PANEL_DIR="$PANEL_DIR" trun 30 "$BIN" password "$PASSWORD" 2>&1)"
    local rc=$?
    set -e
    if [[ $rc -ne 0 ]]; then
        # First run of the binary creates panel.json; retry once now that it exists.
        set +e
        QUANTUM_PANEL_DIR="$PANEL_DIR" QUANTUM_PANEL_DIR="$PANEL_DIR" GRE_PANEL_DIR="$PANEL_DIR" trun 30 "$BIN" password "$PASSWORD" >/dev/null 2>&1
        rc=$?
        set -e
        [[ $rc -eq 0 ]] || die "could not set the admin credential (exit $rc)"
    fi
    unset PASSWORD
    if [[ $GENERATE -eq 1 ]]; then
        # Regeneration is impossible without knowing the value; the binary
        # printed it into $out. Extract it into the 0600 file, never to the tty.
        local gen
        gen="$(printf '%s\n' "$out" | awk '/^Password:/{print $2}')"
        if [[ -n "$gen" ]]; then
            umask 077; printf '%s\n' "$gen" > "$pwfile"; umask 022
            info "admin password: $pwfile (read it, then delete the file)"
        fi
    else
        vlog "admin credential set from your input (not displayed here)"
    fi
    # Username/base-path/port are panel.json fields; write the declared ones
    # for a FIRST install (panel.json may not exist before the binary run).
    if [[ -f "${PANEL_DIR}/panel.json" ]] && have python3; then
        GRE_PANEL_DIR="$PANEL_DIR" trun 20 python3 - "$USERNAME" "$PORT" "$BASE_PATH" "$TLS_PORT" "${IP_MODE:-0}" <<'PY' >/dev/null 2>&1 || true
import json, os, sys
p = os.path.join(os.environ["GRE_PANEL_DIR"], "panel.json")
cfg = {}
if os.path.exists(p):
    cfg = json.load(open(p))
u, port, tls_port, base = sys.argv[1], int(sys.argv[2]), int(sys.argv[4]), sys.argv[3]
ip_mode = sys.argv[5] == "1"
# The binary's own `password` run already wrote port=7777 and a random
# base_path into panel.json; setdefault() therefore NEVER applied the
# declared values (--port / --base-path silently ignored, and --domain +
# --port proxied nginx to a port the panel never listened on). Declared
# values WIN here — this path only runs when no credential exists yet.
cfg["username"] = u
cfg["port"] = port
cfg["tls_port"] = tls_port
if ip_mode:
    # IP mode: the panel serves HTTPS itself on every interface; the
    # cleartext listener stays on loopback.
    cfg["bind_host"] = ""
    cfg["http_bind_host"] = "127.0.0.1"
else:
    # Domain mode: never listen on a public interface
    cfg["bind_host"] = "127.0.0.1"
if base:
    cfg["base_path"] = base.strip("/")
json.dump(cfg, open(p, "w"), indent=2)
PY
    fi
    vlog "panel credential configured (username: ${USERNAME})"
}

# ---------------------------------------------------------------------------
# Host hardening — ported from the reviewed node suite (setup.sh v14.2),
# adapted for a PANEL box. Everything is ADDITIVE: no firewall policy
# changes, no sshd edits, pre-existing directives are kept.
# ---------------------------------------------------------------------------
swap_step() {
    local mem_kb swap_kb
    mem_kb="$(trun 5 awk '/^MemTotal:/{print $2; exit}' /proc/meminfo 2>/dev/null)" || mem_kb=0
    swap_kb="$(trun 5 awk '/^SwapTotal:/{print $2; exit}' /proc/meminfo 2>/dev/null)" || swap_kb=0
    mem_kb="${mem_kb:-0}"; swap_kb="${swap_kb:-0}"
    if [[ "$swap_kb" -gt 0 ]]; then
        vlog "swap already present (${swap_kb} kB) — nothing to do"
        return 0
    fi
    if [[ -e "$SWAP_FILE" ]] || grep -qs "$SWAP_FILE" /etc/fstab 2>/dev/null; then
        vlog "quantum swapfile already provisioned — nothing to do"
        return 0
    fi
    if [[ "$mem_kb" -le 0 || "$mem_kb" -gt 2097151 ]]; then
        vlog "RAM ${mem_kb} kB > 2GB — no swapfile (a panel box keeps its RAM)"
        return 0
    fi
    vlog "low-RAM host (${mem_kb} kB, no swap) — creating a 2GB swapfile at $SWAP_FILE"
    if ! trun 120 fallocate -l 2G "$SWAP_FILE" 2>/dev/null; then
        trun 300 dd if=/dev/zero of="$SWAP_FILE" bs=1M count=2048 status=none 2>/dev/null \
            || { warn "swapfile creation failed — skipping swap"; rm -f "$SWAP_FILE" 2>/dev/null || true; return 0; }
    fi
    chmod 600 "$SWAP_FILE" 2>/dev/null || true
    trun 30 mkswap "$SWAP_FILE" >/dev/null 2>&1 \
        || { warn "mkswap failed — skipping swap"; rm -f "$SWAP_FILE"; return 0; }
    if trun 15 swapon "$SWAP_FILE" 2>/dev/null; then
        grep -q "$SWAP_FILE" /etc/fstab 2>/dev/null || printf '%s none swap sw 0 0\n' "$SWAP_FILE" >> /etc/fstab
        q_write "$SYSCTL_SWAP_CONF" 0644 <<'SWP'
# quantum-panel: low-RAM box swap behavior
vm.swappiness = 10
SWP
        apply_sysctl_file "$SYSCTL_SWAP_CONF" || warn "vm.swappiness did not stick — see warnings above"
        vlog "swap active: $SWAP_FILE (2GB, swappiness 10)"
    else
        warn "swapon refused (container/VM restriction?) — removing the unused swapfile"
        rm -f "$SWAP_FILE"
    fi
    return 0
}

fail2ban_step() {
    if ! have fail2ban-client; then
        vlog "fail2ban missing — installing (apt-get)"
        apt_install fail2ban || warn "fail2ban could not be installed — SSH brute-force protection NOT enabled"
    fi
    have fail2ban-client || return 0
    # sshd jail ONLY: systemd backend (reads the journal, no file juggling),
    # port = ssh (resolves the CURRENT ssh port from /etc/services — this
    # installer never moves SSH or hardcodes a port).
    q_write "$F2B_JAIL" 0644 <<'JAIL'
[sshd]
enabled = true
backend = systemd
port = ssh
maxretry = 5
bantime = 1h
findtime = 10m
JAIL
    # self-lockout guard (2026-11-30 field incident): whitelist the SSH
    # session that is INSTALLING (+ loopback), so mistyped passwords from
    # THIS session can never trigger a ban while the operator is still
    # setting the box up. SSH_CLIENT is dropped by sudo's env_reset, so the
    # fallback is `who am i` (Ubuntu appends the origin IP for ssh logins;
    # a provider-console run has neither — the guard just skips, and
    # nothing here is fatal). Other IPs keep the full brute-force jail.
    local myip=""
    if [[ -n "${SSH_CLIENT:-}" ]]; then
        myip="${SSH_CLIENT%% *}"
    else
        myip="$(who am i 2>/dev/null | sed -n 's/.*(\([^)]*\))$/\1/p' | awk 'NR==1{print $1}')"
    fi
    if [[ -n "$myip" && "$myip" != *"("* ]] \
        && ! grep -q "ignoreip = .*${myip}\$" "$F2B_JAIL" 2>/dev/null; then
        printf '\n# operator install session (additive; %s)\nignoreip = 127.0.0.1/8 %s\n' "$(date -u +%Y-%m-%d)" "$myip" >> "$F2B_JAIL"
        vlog "fail2ban: this session's IP whitelisted ($myip)"
    fi
    trun 15 systemctl enable --now fail2ban >/dev/null 2>&1 || warn "fail2ban enable failed — check: systemctl status fail2ban"
    trun 20 fail2ban-client reload >/dev/null 2>&1 || true
    vlog "fail2ban sshd jail active (systemd backend, port = ssh)"
    return 0
}

unattended_step() {
    if ! have unattended-upgrade; then
        vlog "unattended-upgrades missing — installing (apt-get)"
        apt_install unattended-upgrades || warn "unattended-upgrades unavailable — automatic security patches NOT enabled"
    fi
    have unattended-upgrade || return 0
    # enable automatic security updates — but an operator's explicit "0"
    # in an existing 20auto-upgrades is left untouched (additive-only)
    if [[ ! -f /etc/apt/apt.conf.d/20auto-upgrades ]]; then
        q_write /etc/apt/apt.conf.d/20auto-upgrades 0644 <<'APT'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT
        vlog "unattended-upgrades enabled (20auto-upgrades written)"
    elif grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null; then
        vlog "unattended-upgrades already enabled"
    else
        warn "20auto-upgrades exists with Unattended-Upgrade disabled — left untouched (additive-only)"
    fi
    trun 15 systemctl enable --now unattended-upgrades >/dev/null 2>&1 || warn "unattended-upgrades.service enable failed"
    return 0
}

irqbalance_step() {
    if ! have irqbalance; then
        vlog "irqbalance missing — installing (apt-get)"
        apt_install irqbalance || warn "irqbalance unavailable — skipped"
    fi
    have irqbalance || return 0
    trun 15 systemctl enable --now irqbalance >/dev/null 2>&1 || true
    vlog "irqbalance enabled"
    return 0
}

emit_tuner() {
    # @DEV@ is the WAN interface baked as a FALLBACK; the script re-detects
    # the default route at every boot (interface names change).
    sed "s|@DEV@|${WAN_IFACE:-}|g" <<'TUNER'
#!/usr/bin/env bash
# quantum-panel-tuner — boot-time runtime tuning (written by install-panel.sh).
# ADDITIVE-ONLY discipline: never deletes an existing root qdisc, never
# touches INPUT (xt_TCPMSS rejects the MSS clamp there anyway), never
# flushes anything.
DEV="$(ip route show default 2>/dev/null | awk '/default/{print $5; exit}')"
if [ -z "$DEV" ]; then DEV="@DEV@"; fi
[ -n "$DEV" ] || exit 0

# THP via sysfs (NOT sysctl): madvise avoids latency spikes on a service box
if [ -w /sys/kernel/mm/transparent_hugepage/enabled ]; then
    echo madvise > /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null || true
fi

# CAKE qdisc — applied ONLY when NO root qdisc exists on the WAN interface;
# an operator's own qdisc is never replaced (additive-only).
if command -v tc >/dev/null 2>&1 && ip link show dev "$DEV" >/dev/null 2>&1; then
    if tc qdisc show dev "$DEV" 2>/dev/null | grep -q '^qdisc '; then
        logger -t quantum-tuner "root qdisc already present on $DEV — CAKE skipped (additive-only)"
    else
        tc qdisc add dev "$DEV" root cake unlimited diffserv3 triple-isolate nat ack-filter rtt 100ms 2>/dev/null || true
        if tc qdisc show dev "$DEV" 2>/dev/null | grep -q 'qdisc cake'; then
            logger -t quantum-tuner "CAKE active on $DEV (unlimited)"
        else
            logger -t quantum-tuner "CAKE NOT active on $DEV — check: tc qdisc show dev $DEV"
        fi
    fi
fi

# MSS clamp on mangle OUTPUT, v4+v6, scoped to the WAN interface (-C then -A
# keeps it idempotent). NEVER INPUT (xt_TCPMSS: clamping is valid only on
# FORWARD/OUTPUT/POSTROUTING) and never FORWARD (a panel box forwards nothing).
for tool in iptables ip6tables; do
    command -v "$tool" >/dev/null 2>&1 || continue
    "$tool" -t mangle -C OUTPUT -o "$DEV" -p tcp --tcp-flags SYN,RST SYN -m comment --comment "quantum:installer:mss-clamp" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null \
      || "$tool" -t mangle -A OUTPUT -o "$DEV" -p tcp --tcp-flags SYN,RST SYN -m comment --comment "quantum:installer:mss-clamp" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
done

logger -t quantum-tuner "quantum-panel-tuner applied (dev=$DEV)"
TUNER
}

tuner_step() {
    emit_tuner | q_write "$TUNER_SCRIPT" 0755 || die "could not write $TUNER_SCRIPT"
    q_write "$TUNER_UNIT" 0644 <<'TUNIT'
[Unit]
Description=Quantum panel runtime tuner (THP madvise, CAKE-if-empty, MSS clamp OUTPUT)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/quantum-panel-tuner.sh
RemainAfterExit=yes
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
TUNIT
    trun 15 systemctl daemon-reload >/dev/null 2>&1 || true
    # enable --now runs the oneshot immediately: the clamp/THP apply live
    trun 15 systemctl enable --now quantum-tuner.service >/dev/null 2>&1 \
        || warn "quantum-tuner.service enable failed — the tuner will not run at boot"
    vlog "runtime tuner installed: quantum-tuner.service (THP madvise, CAKE only when no root qdisc, MSS clamp OUTPUT v4+v6)"
    return 0
}

limits_conf_edit() { # file — append DefaultLimit* ONLY when absent (additive-only)
    local f="$1" add=""
    [[ -r "$f" ]] || { warn "systemd config not readable: $f — fd limits skipped there"; return 0; }
    grep -q '^DefaultLimitNOFILE=' "$f" 2>/dev/null || add+="DefaultLimitNOFILE=2097152"$'\n'
    grep -q '^DefaultLimitNPROC=' "$f" 2>/dev/null || add+="DefaultLimitNPROC=1048576"$'\n'
    if [[ -z "$add" ]]; then
        vlog "systemd fd limits already set in $f (pre-existing values kept)"
        return 0
    fi
    local tmp; tmp="$(mktemp "$(dirname "$f")/.quantum-limits.XXXXXX")" || return 0
    { cat "$f"; printf '%s' "$add"; } > "$tmp" || { rm -f "$tmp"; return 0; }
    q_backup_file "$f"
    mv -f "$tmp" "$f" || { rm -f "$tmp"; return 0; }
    vlog "appended DefaultLimitNOFILE/NPROC to $f"
    return 0
}

hardening_step() {
    vlog "host hardening: BBR+fq sysctls (read-back verified), conntrack 524288/131072, fd limits, swap-if-low-RAM, fail2ban, unattended-upgrades, irqbalance, tuner"

    # conntrack + bbr must be loadable BEFORE the sysctl drop-in is applied,
    # else every net.netfilter key and the bbr cc read back as missing
    q_write "$MODULES_CONF" 0644 <<'MODS'
# quantum-panel: conntrack sizing + BBR congestion control need these loaded
nf_conntrack
tcp_bbr
MODS
    trun 15 modprobe nf_conntrack 2>/dev/null || true
    trun 15 modprobe tcp_bbr 2>/dev/null || true

    # ONE network drop-in, applied per-file with per-key read-back.
    # Never `sysctl --system`. Adapted from setup.sh v14.2 for a panel box:
    # no ip_forward (the panel never forwards), no accept_ra=0 (a panel box
    # may rely on SLAAC), IPv6 stays enabled.
    q_write "$SYSCTL_CONF" 0644 <<'SYS'
# /etc/sysctl.d/99-quantum-panel.conf — Quantum panel host tuning
# Ported from the reviewed node suite (setup.sh v14.2), adapted for a
# management-only host. One source of truth per key; applied with
# `sysctl -p <this file>` + read-back, never `sysctl --system`.

# --- SYN-flood guard ---
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 65536
net.ipv4.tcp_synack_retries = 2

# --- core socket buffers / backlog ---
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.core.rmem_default = 262144
net.core.wmem_default = 262144
net.core.netdev_max_backlog = 30000
net.core.somaxconn = 32768
net.core.netdev_budget = 600
net.core.netdev_budget_usecs = 6000
net.core.default_qdisc = fq
net.core.rps_sock_flow_entries = 32768

# --- congestion control: BBR (+ fq above) ---
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_ecn = 2
net.ipv4.tcp_ecn_fallback = 1

# --- TCP buffers & connection behavior ---
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.tcp_moderate_rcvbuf = 1
net.ipv4.tcp_notsent_lowat = 131072
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_fastopen_blackhole_timeout_sec = 60
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_keepalive_time = 600
net.ipv4.tcp_keepalive_intvl = 30
net.ipv4.tcp_keepalive_probes = 3
net.ipv4.tcp_window_scaling = 1
net.ipv4.tcp_timestamps = 1
net.ipv4.tcp_sack = 1
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_no_metrics_save = 1
net.ipv4.tcp_abort_on_overflow = 0
net.ipv4.tcp_retries2 = 8
net.ipv4.tcp_reordering = 3
net.ipv4.tcp_max_orphans = 65536
net.ipv4.tcp_orphan_retries = 3
net.ipv4.tcp_frto = 2
net.ipv4.tcp_thin_linear_timeouts = 1
net.ipv4.tcp_syn_retries = 2
net.ipv4.tcp_max_tw_buckets = 262144
net.ipv4.tcp_tw_reuse = 1

# --- PMTUD ---
net.ipv4.ip_no_pmtu_disc = 0

# --- security / ICMP ---
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# --- UDP ---
net.ipv4.udp_mem = 65536 131072 262144
net.ipv4.udp_rmem_min = 8192
net.ipv4.udp_wmem_min = 8192

# --- conntrack (nf_conntrack loaded via /etc/modules-load.d/quantum-panel.conf) ---
net.netfilter.nf_conntrack_max = 524288
net.netfilter.nf_conntrack_buckets = 131072
net.netfilter.nf_conntrack_tcp_timeout_established = 600
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 15
net.netfilter.nf_conntrack_tcp_timeout_close_wait = 15
net.netfilter.nf_conntrack_tcp_timeout_fin_wait = 20
net.netfilter.nf_conntrack_udp_timeout = 120
net.netfilter.nf_conntrack_udp_timeout_stream = 180
net.netfilter.nf_conntrack_icmp_timeout = 30
net.netfilter.nf_conntrack_tcp_be_liberal = 1
net.netfilter.nf_conntrack_tcp_loose = 1

# --- IPv6 stays ENABLED ---
net.ipv6.conf.all.disable_ipv6 = 0
net.ipv6.conf.default.disable_ipv6 = 0

# --- VM ---
vm.dirty_ratio = 10
vm.dirty_background_ratio = 5
vm.vfs_cache_pressure = 50
vm.overcommit_memory = 0
vm.max_map_count = 262144

# --- fs limits ---
fs.file-max = 2097152
fs.nr_open = 2097152
fs.aio-max-nr = 1048576
SYS
    if apply_sysctl_file "$SYSCTL_CONF"; then
        vlog "network sysctls applied and read back cleanly"
    else
        warn "one or more sysctl keys did not stick — see warnings above (the drop-in re-applies at boot)"
    fi

    limits_conf_edit /etc/systemd/system.conf
    limits_conf_edit /etc/systemd/user.conf
    # [14.6] re-exec systemd AFTER the sysctls so the raised fs.nr_open is
    # visible when DefaultLimitNOFILE is evaluated for service starts
    trun 20 systemctl daemon-reexec >/dev/null 2>&1 || true

    swap_step
    fail2ban_step
    unattended_step
    irqbalance_step
    tuner_step
    return 0
}

# ---------------------------------------------------------------------------
# Domain mode: nginx reverse proxy + ACME certificate (additive-only)
# ---------------------------------------------------------------------------
nginx_test_config() {
    local out
    out="$(trun 30 nginx -t 2>&1)" || return 1
    # nginx may exit 0 while ignoring a duplicate server_name.
    [[ "$out" != *"conflicting server name \"$DOMAIN\""* ]]
}

nginx_require_owned_file() { # path, marker, number of lines (or all)
    local path="$1" marker="$2" lines="${3:-1}" actual
    [[ -e "$path" || -L "$path" ]] || return 0
    [[ -f "$path" && ! -L "$path" ]] || die "refusing to replace unowned path: ${path##*/}"
    if [[ "$lines" == all ]]; then actual="$(cat -- "$path")"
    else actual="$(head -n "$lines" -- "$path")"; fi
    [[ "$actual" == "$marker" ]] || die "refusing to replace unowned file: ${path##*/}"
}

nginx_require_owned_link() { # link, intended target (accept existing relative links)
    local link="$1" target="$2" actual expected
    [[ -e "$link" || -L "$link" ]] || return 0
    if ! [[ -L "$link" ]] || ! actual="$(readlink -f -- "$link")" \
        || ! expected="$(readlink -f -- "$target")" || [[ "$actual" != "$expected" ]]; then
        die "refusing to replace unowned enabled path: ${link##*/}"
    fi
}

nginx_preflight() {
    if ! have nginx; then
        apt_install --no-install-recommends nginx || die 'nginx is required; could not install it'
    fi
    have nginx || die 'nginx is required; install it before retrying'
    local dir dump disposition
    for dir in "${NGINX_SITE%/*}" "${NGINX_ENABLED%/*}" "${NGINX_MAP%/*}"; do
        [[ -d "$dir" && ! -L "$dir" ]] || die 'unsupported nginx layout: expected Debian/Ubuntu site and map directories'
    done

    nginx_require_owned_file "$NGINX_SITE" "# $NGINX_SITE — written by install-panel.sh"
    nginx_require_owned_link "$NGINX_ENABLED" "$NGINX_SITE"
    nginx_require_owned_file "$CATCHALL_SITE" "# $CATCHALL_SITE — written by
# install-panel.sh. Deployed ONLY when no other config declares" 2
    nginx_require_owned_link "$CATCHALL_ENABLED" "$CATCHALL_SITE"
    nginx_require_owned_file "$NGINX_MAP" '# quantum-panel: Connection header for WebSocket/SSE proxying (http context)'
    nginx_require_owned_file "$RENEW_HOOK" '#!/bin/sh
# quantum-panel: reload (never restart) nginx after a certificate renewal' 2
    nginx_require_owned_file "$TRUSTED_PROXY_DROPIN" '[Service]
Environment=TRUSTED_PROXY_IPS=127.0.0.1' all
    for dir in "$ACME_WEBROOT" "${RENEW_HOOK%/*}" "${TRUSTED_PROXY_DROPIN%/*}"; do
        [[ ! -L "$dir" && ( ! -e "$dir" || -d "$dir" ) ]] || die 'refusing to use an unowned webroot or drop-in directory'
    done

    # Read the validated effective configuration, including foreign includes.
    # Never echo the dump: unrelated sites may contain private config values.
    dump="$(trun 30 nginx -T 2>/dev/null)" \
        || die 'nginx -T failed before panel installation; check the existing nginx configuration'
    disposition="$(trun 10 python3 -I /dev/fd/3 "$DOMAIN" "$NGINX_ENABLED" "$NGINX_MAP" "$CATCHALL_ENABLED" \
        3<<'PY' <<< "$dump"
import fnmatch
import os.path
import re
import sys

domain, site, mapping, catchall = sys.argv[1:]
files = re.split(r"^# configuration file (.+):[ \t]*$", sys.stdin.read(), flags=re.M)
if len(files) < 3:
    sys.exit(1)
main = os.path.normpath(files[1])
# Consume quoted/escaped arguments and comments before recognizing delimiters.
# ngx_conf has already validated the grammar; only these directives matter here.
token = re.compile(r"""#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[;{}]|(?:\\.|\$\{[^}\s]+\}|[^\s;{}\\])+""")
includes = []
foreign_default = False
for path, content in zip(files[1::2], files[2::2]):
    path = os.path.normpath(path)
    if path in (site, catchall):
        continue  # the two links and their source files passed the ownership checks
    scopes, words = [], []
    for part in token.findall(content):
        if part.startswith("#"):
            continue
        if part == ";":
            if words[:1] == ["server_name"]:
                if any(name.lower().rstrip(".") == domain for name in words[1:]):
                    print("conflict")
                    sys.exit(0)
            elif words[:1] == ["listen"] and {"default", "default_server"}.intersection(words[2:]):
                foreign_default = True
            elif path == main and scopes == ["http"] and words[:1] == ["include"] and len(words) == 2:
                includes.append(os.path.normpath(os.path.join(os.path.dirname(main), words[1])))
            words.clear()
        elif part == "{":
            scopes.append(words[0] if words else "")
            words.clear()
        elif part == "}":
            if scopes:
                scopes.pop()
            words.clear()
        else:
            words.append(part[1:-1] if part[0] in "\"'" else part)

def included(path):
    # Nginx uses glob(3): a wildcard matches within a path component only.
    return any(len(p.split("/")) == len(path.split("/")) and
               all(fnmatch.fnmatchcase(x, y) for x, y in zip(path.split("/"), p.split("/")))
               for p in includes)

if not included(site) or not included(mapping):
    print("layout")
else:
    print("catchall" if included(catchall) and not foreign_default else "normal")
PY
    )" || die 'could not inspect effective nginx configuration'
    case "$disposition" in
        conflict) die 'a foreign nginx server_name already claims this exact FQDN';;
        layout) die 'unsupported nginx layout: the main http block must include the panel site and map';;
        catchall) NGINX_ADD_CATCHALL=1;;
        normal) NGINX_ADD_CATCHALL=0;;
        *) die 'could not determine the nginx layout';;
    esac

    local -a missing=()
    have curl || missing+=(curl)
    have openssl || missing+=(openssl)
    have update-ca-certificates || missing+=(ca-certificates)
    if (( ${#missing[@]} )); then
        apt_install --no-install-recommends "${missing[@]}" || die 'TLS runtime prerequisite installation failed'
    fi
    have curl && have openssl || die 'curl and openssl are required for verified HTTPS'
    NGINX_HAVE_CERT=0
    if panel_ssl_usable "$DOMAIN"; then
        NGINX_HAVE_CERT=1
    else
        local certpath
        for certpath in "$LE_DIR/live/$DOMAIN" "$LE_DIR/renewal/$DOMAIN.conf"; do
            if [[ -e "$certpath" || -L "$certpath" ]] && ! panel_owns_renewal "$DOMAIN"; then
                die 'an existing, unusable certificate is not managed by Quantum — no certificate was overwritten'
            fi
        done
        if ! have certbot; then
            apt_install --no-install-recommends certbot || die 'certbot is required for certificate issuance'
        fi
        have certbot || die 'certbot is required for certificate issuance'
    fi
}

nginx_begin() {
    # Exact file/symlink snapshots (including absence). No persistent backup
    # files in nginx include directories; the transaction owns the backups.
    local snap i path
    NGINX_PATHS=("$NGINX_SITE" "$NGINX_ENABLED" "$NGINX_MAP" "$CATCHALL_SITE" "$CATCHALL_ENABLED"
                 "$RENEW_HOOK" "$TRUSTED_PROXY_DROPIN")
    snap="$(mktemp -d "$(installer_tmpdir)/quantum-nginx-snap.XXXXXX")" \
        || die 'cannot create the nginx rollback snapshot'
    for i in "${!NGINX_PATHS[@]}"; do
        path="${NGINX_PATHS[$i]}"
        if [[ -e "$path" || -L "$path" ]]; then
            cp -a -- "$path" "$snap/$i" || { rm -rf -- "$snap"; die 'cannot snapshot managed nginx paths'; }
        fi
    done
    NGINX_SNAPSHOT="$snap"
    if trun 15 systemctl is-active --quiet nginx; then NGINX_WAS_ACTIVE=1; fi
}

nginx_rollback() {
    local i path saved stage failed=0
    for i in "${!NGINX_PATHS[@]}"; do
        path="${NGINX_PATHS[$i]}" saved="$NGINX_SNAPSHOT/$i"
        if [[ -e "$saved" || -L "$saved" ]]; then
            if stage="$(mktemp -d "${path%/*}/.quantum-restore.XXXXXX")"; then
                { cp -aT -- "$saved" "$stage/original" && mv -fT -- "$stage/original" "$path"; } || failed=1
                rm -rf -- "$stage" || true
            else
                failed=1
            fi
        else
            rm -f -- "$path" || failed=1
        fi
    done
    if [[ $NGINX_NEW_WEBROOT -eq 1 ]]; then rmdir -- "$ACME_WEBROOT" 2>/dev/null || true; fi
    if [[ $DROPIN_CHANGED -eq 1 ]]; then
        trun 15 systemctl daemon-reload >/dev/null 2>&1 || warn 'systemd could not reread the restored proxy drop-in'
    fi
    if [[ $failed -eq 0 ]]; then
        warn 'restored the previous managed nginx files and links'
        rm -rf -- "$NGINX_SNAPSHOT" || true
    else
        warn "could not fully restore the managed paths; snapshot kept at $NGINX_SNAPSHOT"
    fi
    if [[ $NGINX_APPLIED -eq 1 ]]; then
        if [[ $NGINX_WAS_ACTIVE -eq 1 ]]; then
            if [[ $failed -eq 0 ]]; then
                nginx_test_config && trun 15 systemctl reload nginx >/dev/null 2>&1 \
                    || warn 'nginx could not reload the restored configuration; check it before retrying'
            fi
        else
            trun 30 systemctl stop nginx >/dev/null 2>&1 || warn 'could not stop nginx after the failed install'
        fi
    fi
    return 0
}

nginx_apply() {
    nginx_test_config || die 'nginx -t failed or reported an exact server name conflict; check the configuration'
    NGINX_APPLIED=1
    if trun 15 systemctl is-active --quiet nginx; then
        trun 15 systemctl reload nginx >/dev/null 2>&1 || die 'systemctl reload nginx failed'
    else
        trun 30 systemctl start nginx >/dev/null 2>&1 || die 'systemctl start nginx failed'
    fi
}

emit_vhost() { # $1 = phase: 1 = port-80 ONLY (no cert yet — no 443 block at
    # all, so nginx -t passes before issuance), 2 = full (80 redirect + 443)
    local phase="$1" redirect_block ipv6_80 ipv6_443
    ipv6_80="# (no IPv6 on this host)"
    ipv6_443="# (no IPv6 on this host)"
    if [[ -f /proc/net/if_inet6 ]]; then
        ipv6_80="listen [::]:80;"
        ipv6_443="listen [::]:443 ssl http2;"
    fi
    if [[ "$phase" == "2" ]]; then
        redirect_block="    location / { return 301 https://\$host\$request_uri; }"
    else
        # 443 is not serving yet (no certificate): keep port 80 neutral — a
        # redirect would send visitors to a dead port
        redirect_block="    location / { return 404; }"
    fi
    sed -e "s|@DOMAIN@|$DOMAIN|g" \
        -e "s|@PANEL_PORT@|$PORT|g" \
        -e "s|@IPV6_80@|$ipv6_80|" \
        -e "s|@REDIRECT@|$redirect_block|" <<'NGX80'
# /etc/nginx/sites-available/quantum-panel.conf — written by install-panel.sh
# (phase59/installer-v2). Re-run the installer with the same --domain to
# regenerate. This file owns ONLY the panel domain; other sites are never
# touched, and nginx.conf is never rewritten.
server {
    listen 80;
    @IPV6_80@
    server_name @DOMAIN@;

    # ACME HTTP-01 challenges (certbot --webroot /var/www/acme)
    location ^~ /.well-known/acme-challenge/ {
        root /var/www/acme;
        default_type "text/plain";
        try_files $uri =404;
    }

@REDIRECT@
}
NGX80
    if [[ "$phase" == "2" ]]; then
        sed -e "s|@DOMAIN@|$DOMAIN|g" \
            -e "s|@PANEL_PORT@|$PORT|g" \
            -e "s|@IPV6_443@|$ipv6_443|" <<'NGX443'

server {
    listen 443 ssl http2;
    @IPV6_443@
    server_name @DOMAIN@;

    # ACME certificate (webroot issuance; renewals reload nginx via the
    # deploy hook in /etc/letsencrypt/renewal-hooks/deploy/)
    ssl_certificate         /etc/letsencrypt/live/@DOMAIN@/fullchain.pem;
    ssl_certificate_key     /etc/letsencrypt/live/@DOMAIN@/privkey.pem;
    ssl_trusted_certificate /etc/letsencrypt/live/@DOMAIN@/chain.pem;
    ssl_protocols           TLSv1.2 TLSv1.3;
    ssl_ciphers             ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
    ssl_prefer_server_ciphers off;
    # a UNIQUE zone name: another site's `shared:SSL:<size>` must never conflict
    ssl_session_cache       shared:quantum_panel_ssl:20m;
    ssl_session_timeout     1d;
    ssl_session_tickets     off;
    ssl_stapling            on;
    ssl_stapling_verify     on;
    resolver                1.1.1.1 9.9.9.9 valid=300s;
    resolver_timeout        5s;

    server_tokens off;
    keepalive_timeout 75s;
    client_max_body_size 50M;
    client_body_timeout 60s;
    client_header_timeout 60s;
    send_timeout 60s;

    # TLS is the only way in. Comments above each header explain the intent.
    add_header Strict-Transport-Security "max-age=15552000" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;

    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_comp_level 5;
    gzip_min_length 1024;
    gzip_types text/plain text/css application/json application/javascript
               text/xml application/xml application/xml+rss text/javascript
               image/svg+xml;

    proxy_http_version 1.1;
    proxy_connect_timeout 10s;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    # WebSockets/SSE must not sit in nginx buffers
    proxy_buffering off;

    location / {
        proxy_pass http://127.0.0.1:@PANEL_PORT@;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        # WebSocket Upgrade for the terminal + realtime telemetry
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $quantum_panel_connection_upgrade;
    }
}
NGX443
    fi
}

emit_catchall() {
    local ipv6_80="# (no IPv6 on this host)" ipv6_443="# (no IPv6 on this host)"
    if [[ -f /proc/net/if_inet6 ]]; then
        ipv6_80="listen [::]:80 default_server;"
        ipv6_443="listen [::]:443 ssl default_server;"
    fi
    sed -e "s|@IPV6_80@|$ipv6_80|" -e "s|@IPV6_443@|$ipv6_443|" <<'CAT'
# /etc/nginx/sites-available/quantum-panel-catchall.conf — written by
# install-panel.sh. Deployed ONLY when no other config declares
# default_server (checked first; this file is never a source of conflict).
# Unknown Host on :80 → close without a response; unknown SNI on :443 →
# abort the handshake inside the SNI callback (no certificate involved).
server {
    listen 80 default_server;
    @IPV6_80@
    server_name _;
    return 444;
}

server {
    listen 443 ssl default_server;
    @IPV6_443@
    server_name _;
    ssl_reject_handshake on;
}
CAT
}

domain_step() {
    nginx_begin
    if [[ ! -d "$ACME_WEBROOT" ]]; then
        NGINX_NEW_WEBROOT=1
        install -d -m 0755 "$ACME_WEBROOT" || die 'could not create the ACME webroot'
    fi
    q_write "$NGINX_MAP" 0644 0 <<'NGXMAP'
# quantum-panel: Connection header for WebSocket/SSE proxying (http context)
map $http_upgrade $quantum_panel_connection_upgrade {
    default upgrade;
    ''      close;
}
NGXMAP

    if [[ ! -L "$NGINX_ENABLED" ]]; then ln -sT -- "$NGINX_SITE" "$NGINX_ENABLED"; fi
    if [[ $NGINX_ADD_CATCHALL -eq 1 ]]; then
        emit_catchall | q_write "$CATCHALL_SITE" 0644 0 || die 'could not write the managed nginx catch-all'
        if [[ ! -L "$CATCHALL_ENABLED" ]]; then ln -sT -- "$CATCHALL_SITE" "$CATCHALL_ENABLED"; fi
    fi

    if [[ $NGINX_HAVE_CERT -eq 0 ]]; then
        emit_vhost 1 | q_write "$NGINX_SITE" 0644 0 || die 'could not write the managed nginx ACME site'
        nginx_apply
        # With active ufw the ACME HTTP-01 challenge needs port 80.
        fw_allow_tag '80/tcp' 'quantum:installer:panel-http'
        info 'certbot: requesting the certificate (up to 5 min)'
        local -a cb_args=(certonly --webroot -w "$ACME_WEBROOT" -d "$DOMAIN" --cert-name "$DOMAIN"
                          --non-interactive --agree-tos --keep-until-expiring --no-eff-email --no-directory-hooks
                          -m "${EMAIL:-admin@$DOMAIN}")
        trun 300 certbot "${cb_args[@]}" >/dev/null 2>&1 \
            || die 'no certificate issued; check the Certbot log, DNS and public port 80 before retrying'
        panel_ssl_usable "$DOMAIN" || die 'certbot completed but did not leave a valid matching certificate'
    fi

    emit_vhost 2 | q_write "$NGINX_SITE" 0644 0 || die 'could not write the managed nginx TLS site'
    nginx_apply

    # An externally managed certificate may be reused but its renewal is not ours.
    if panel_owns_renewal "$DOMAIN"; then
        q_write "$RENEW_HOOK" 0755 0 <<HOOK
#!/bin/sh
# quantum-panel: reload (never restart) nginx after a certificate renewal
[ "\${RENEWED_LINEAGE:-}" = "$LE_DIR/live/$DOMAIN" ] || exit 0
timeout --kill-after=5 30 nginx -t && timeout --kill-after=5 15 systemctl reload nginx
HOOK
    fi
    if [[ ! -f "$TRUSTED_PROXY_DROPIN" ]]; then
        q_write "$TRUSTED_PROXY_DROPIN" 0644 0 <<'DROP'
[Service]
Environment=TRUSTED_PROXY_IPS=127.0.0.1
DROP
        DROPIN_CHANGED=1
    fi
    trun 15 systemctl daemon-reload >/dev/null 2>&1 || die 'systemd could not load the panel service configuration'
}

# ---------------------------------------------------------------------------
# Firewall: additive, tagged, declared port only (never a policy change)
# ---------------------------------------------------------------------------
fw_allow_tag() { # spec tag — ONE tagged allow; nothing else
    local spec="$1" tag="$2"
    if ! have ufw; then
        warn "ufw not present — open ${spec} in your firewall manually"
        return 0
    fi
    local status
    status="$(trun 15 ufw status 2>/dev/null || true)"
    if [[ "$status" == *"Status: inactive"* ]]; then
        warn "ufw is inactive — no rule added for ${spec}; check inbound access separately (host and provider firewalls)"
        return 0
    fi
    if trun 15 ufw status 2>/dev/null | grep -q "${spec}"; then
        vlog "ufw already allows ${spec}"
        return 0
    fi
    if trun 30 ufw allow "$spec" comment "$tag" >/dev/null 2>&1; then
        vlog "ufw allow ${spec} (tagged $tag)"
    else
        warn "ufw allow ${spec} failed — open it manually"
    fi
    return 0
}

# fw_revoke_ours: delete ONLY the firewall allows this installer tagged
# (comment quantum:installer:…). Untagged/foreign rules are never touched.
# The uninstall used to leave the panel port open with no service behind it.
fw_revoke_ours() {
    have ufw || return 0
    local out spec
    out="$(trun 15 ufw status 2>/dev/null || true)"
    [[ "$out" == *"quantum:installer:"* ]] || return 0
    while read -r spec; do
        [[ -n "$spec" ]] || continue
        trun 30 ufw delete allow "$spec" >/dev/null 2>&1 \
            && info "removed the ufw allow ${spec} (quantum-tagged)" \
            || warn "could not remove the ufw allow ${spec} — check: ufw status"
    done < <(printf '%s\n' "$out" | grep -F "quantum:installer:" | awk '{print $1}' | sort -u)
    return 0
}

firewall_step() {
    # IP mode: the panel serves HTTPS itself, so only its port is public.
    if [[ ${IP_MODE:-0} -eq 1 ]]; then
        fw_allow_tag "${TLS_PORT}/tcp" "quantum:installer:panel"
        return 0
    fi
    # Domain mode: the panel itself is loopback, so ONLY 80/443 are public.
    fw_allow_tag "80/tcp" "quantum:installer:panel-http"
    fw_allow_tag "443/tcp" "quantum:installer:panel-https"
    # an old IP-mode install may still have its self-signed port open; close
    # ONLY the rule this installer tagged, never a foreign one.
    if have ufw; then
        while read -r spec; do
            [[ -n "$spec" ]] || continue
            [[ "$spec" == "80/tcp" || "$spec" == "443/tcp" ]] && continue
            trun 30 ufw delete allow "$spec" >/dev/null 2>&1 \
                && info "closed the old panel port $spec (the panel is nginx-only now)" \
                || true
        done < <(trun 15 ufw status 2>/dev/null | awk '/# quantum:installer:panel$/ {print $1}' | sort -u)
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Start + verify
# ---------------------------------------------------------------------------
start_service() {
    local failed=0
    # Ownership: panel.json is written by the credential step as root; the
    # hardened unit runs the panel as $PANEL_USER — it must be able to read
    # its own credentials (RUNBOOK-FIXES item 3; RC2 silently ran with
    # in-memory random passwords).
    if id "$PANEL_USER" >/dev/null 2>&1; then
        chown "$PANEL_USER:$PANEL_USER" "${PANEL_DIR}/panel.json" 2>/dev/null || true
        chown -R "$PANEL_USER:$PANEL_USER" "${PANEL_DIR}/tls" 2>/dev/null || true
    fi
    # An already-running service is NOT restarted by enable --now: when the
    # binary changed this run, restart explicitly (RUNBOOK-FIXES item 4 —
    # RC2 left the OLD process alive after installing a new binary). The
    # domain step may also have changed the unit/drop-in/bind — restart for
    # those too so LimitNOFILE, TRUSTED_PROXY_IPS and bind_host take effect.
    if [[ $REPLACED_BINARY -eq 1 || $RESTART_PANEL -eq 1 ]] \
        && trun 15 systemctl is-active --quiet quantum-panel.service; then
        vlog "panel service config changed this run — restarting the already-active service"
        trun 30 systemctl restart quantum-panel.service || failed=1
    fi
    if [[ $failed -eq 0 ]]; then
        trun 30 systemctl enable --now quantum-panel.service >/dev/null 2>&1 || failed=1
    fi
    sleep 2
    if [[ $failed -eq 1 ]] || ! trun 15 systemctl is-active --quiet quantum-panel.service; then
        if [[ $REPLACED_BINARY -eq 1 && -f "${BIN}.bak" ]]; then
            cp -a "${BIN}.bak" "$BIN" && trun 15 systemctl restart quantum-panel.service \
                || warn 'could not restore the previous panel service'
        fi
        die 'quantum-panel.service failed to start or restart; journal: journalctl -u quantum-panel -n 50'
    fi
    vlog "quantum-panel.service active"
}

verify() {
    # The mode this run declares, or the one the installed panel uses.
    if [[ "$(install_mode)" == ip ]]; then
        verify_ip "$@"
        return $?
    fi
    local ok=1
    [[ -n "$DOMAIN" ]] || DOMAIN="$(panel_ssl_domain)"
    trun 15 systemctl is-active --quiet quantum-panel.service || { warn "service inactive"; ok=0; }
    trun 15 systemctl is-active --quiet nginx || { warn 'nginx service inactive'; ok=0; }
    # The loopback listener alone is never a successful install.
    local _attempt probe=0
    for _attempt in 1 2 3 4 5; do
        if trun 6 bash -c "exec 3<>/dev/tcp/127.0.0.1/${PORT}" 2>/dev/null; then probe=1; break; fi
        sleep 1
    done
    if [[ $probe -eq 0 ]]; then
        warn "panel port ${PORT} does not answer on loopback yet"
        ok=0
    fi
    verify_login || ok=0
    [[ $ok -eq 1 ]] || { warn 'VERIFY: problems above'; return 1; }
    if [[ ${1:-} != --quiet ]]; then report_verified; fi
}

verify_login() (
    # Use the domain for SNI and certificate checks, but only the local nginx
    # listener. The private login path travels on stdin, never in curl's argv.
    local path="/" body response code content_type
    read_panel_base || true  # an empty configured base path uses /
    if [[ -n "$PANEL_BASE" ]]; then path="/${PANEL_BASE%/}/"; fi
    if ! have curl; then
        warn 'curl is required to verify the local HTTPS endpoint'; return 1
    fi
    if [[ -z "$DOMAIN" || ! "$path" =~ ^[A-Za-z0-9._/-]+$ ]]; then
        warn 'local HTTPS probe: missing domain or invalid panel login path'; return 1
    fi
    body="$(mktemp "$(installer_tmpdir)/quantum-login.XXXXXX")" \
        || { warn 'could not stage the HTTPS verification response'; return 1; }
    trap 'rm -f -- "$body"' EXIT
    if response="$(printf 'url = "https://%s%s"\n' "$DOMAIN" "$path" | \
        trun 15 curl -q --noproxy '*' --proto '=https' --resolve "$DOMAIN:443:127.0.0.1" \
            --connect-timeout 5 --max-time 10 --max-filesize 4194304 --config - \
            -sS -o "$body" -w '%{http_code}\n%{content_type}' 2>/dev/null)"; then
        code="${response%%$'\n'*}" content_type="${response#*$'\n'}"
    else
        warn "local HTTPS login route failed the TLS/connection check (curl exit $?)"
        return 1
    fi
    if [[ "$code" != 200 ]]; then
        [[ "$code" =~ ^[0-9]{3}$ ]] || code=unknown
        warn "local HTTPS login route returned HTTP $code through nginx (expected 200)"
        return 1
    fi
    if ! [[ "${content_type,,}" == text/html || "${content_type,,}" == text/html\;* ]] || \
        ! panel_login_complete 5 < "$body"; then
        warn 'local HTTPS response did not contain complete Quantum login HTML'
        return 1
    fi
    vlog 'verified the complete Quantum login HTML through local HTTPS'
)

# verify_ip: IP mode — the panel serves TLS itself. Same bar as the domain
# path: an active service, a listener, and the COMPLETE login page.
verify_ip() {
    local ok=1 probe=0 _attempt
    [[ -n "${PANEL_IP:-}" ]] || PANEL_IP="$(panel_tls_meta_value domain)"
    if [[ -z "$PANEL_IP" ]]; then
        warn 'no IP certificate found — the panel is not reachable'
        return 1
    fi
    TLS_PORT="$(panel_json_port tls_port "$TLS_PORT")"
    trun 15 systemctl is-active --quiet quantum-panel.service || { warn "service inactive"; ok=0; }
    for _attempt in 1 2 3 4 5; do
        if trun 6 bash -c "exec 3<>/dev/tcp/127.0.0.1/${TLS_PORT}" 2>/dev/null; then probe=1; break; fi
        sleep 1
    done
    if [[ $probe -eq 0 ]]; then
        warn "panel HTTPS port ${TLS_PORT} does not answer on loopback yet"
        ok=0
    fi
    verify_login_ip || ok=0
    [[ $ok -eq 1 ]] || { warn 'VERIFY: problems above'; return 1; }
    if [[ ${1:-} != --quiet ]]; then report_verified; fi
}

verify_login_ip() (
    # Connect on loopback, but validate the certificate against the public IP
    # in the URL with the panel's own CA — never -k. The private login path
    # travels on stdin, never in curl's argv.
    local path="/" body response code content_type
    read_panel_base || true  # an empty configured base path uses /
    [[ -n "$PANEL_BASE" ]] && path="/${PANEL_BASE%/}/"
    if ! have curl; then
        warn 'curl is required to verify the panel HTTPS endpoint'; return 1
    fi
    if [[ -z "${PANEL_IP:-}" || ! "$path" =~ ^[A-Za-z0-9._/-]+$ ]] || \
        [[ ! -s "${PANEL_DIR}/tls/quantum-ca.crt" ]]; then
        warn 'HTTPS probe: missing IP address, panel CA or a valid panel login path'; return 1
    fi
    body="$(mktemp "$(installer_tmpdir)/quantum-login.XXXXXX")" \
        || { warn 'could not stage the HTTPS verification response'; return 1; }
    trap 'rm -f -- "$body"' EXIT
    if response="$(printf 'url = "https://%s:%s%s"\n' "$PANEL_IP" "$TLS_PORT" "$path" | \
        trun 15 curl -q --noproxy '*' --proto '=https' --cacert "${PANEL_DIR}/tls/quantum-ca.crt" \
            --resolve "${PANEL_IP}:${TLS_PORT}:127.0.0.1" \
            --connect-timeout 5 --max-time 10 --max-filesize 4194304 --config - \
            -sS -o "$body" -w '%{http_code}\n%{content_type}' 2>/dev/null)"; then
        code="${response%%$'\n'*}" content_type="${response#*$'\n'}"
    else
        warn "panel HTTPS login route failed the TLS/connection check (curl exit $?)"
        return 1
    fi
    if [[ "$code" != 200 ]]; then
        [[ "$code" =~ ^[0-9]{3}$ ]] || code=unknown
        warn "panel HTTPS login route returned HTTP $code (expected 200)"
        return 1
    fi
    if ! [[ "${content_type,,}" == text/html || "${content_type,,}" == text/html\;* ]] || \
        ! panel_login_complete 5 < "$body"; then
        warn 'panel HTTPS response did not contain complete Quantum login HTML'
        return 1
    fi
    vlog 'verified the complete Quantum login HTML through the panel HTTPS listener (own CA)'
)

report_verified() {
    if [[ "$(install_mode)" == ip ]]; then
        info "VERIFY: OK (on-server HTTPS with the panel's own CA; public ingress not tested)"
    else
        info 'VERIFY: OK (local HTTPS; public ingress not tested)'
    fi
    print_access_proof
}

# Reachability proof + exact URLs — additive OUTPUT only: never enables or
# changes anything, never fails (every probe is trun-bounded and tolerated
# absent), so it cannot alter verify()'s outcome.
print_access_proof() {
    # (a) the real listener lines — the honest proof of the bind
    if have ss; then
        local listeners=""
        listeners="$(trun 10 ss -tlnp 2>/dev/null | grep -E ":${PORT}|:443|:${TLS_PORT}" || true)"
        if [[ -n "$listeners" ]]; then
            vlog "listening now (the actual bind):"
            printf '%s\n' "$listeners" | sed 's/^/    /'
        else
            vlog "no listener on :${PORT}/:443/:${TLS_PORT} visible to ss yet"
        fi
    fi
    # (b) the exact login URL, for the mode this install uses.
    read_panel_base
    local bp="" final_url=""
    [[ -n "$PANEL_BASE" ]] && bp="/${PANEL_BASE#/}"
    if [[ "$(install_mode)" == ip ]]; then
        # IP mode: the panel serves HTTPS itself on its port.
        [[ -n "${PANEL_IP:-}" ]] || PANEL_IP="$(panel_tls_meta_value domain)"
        TLS_PORT="$(panel_json_port tls_port "${TLS_PORT:-7443}")"
        final_url="https://${PANEL_IP}:${TLS_PORT}${bp}/"
        info "login URL: ${final_url}"
        info "The certificate comes from the panel's own CA: browsers warn about it once. To trust it, install ${PANEL_DIR}/tls/quantum-ca.crt on your device."
        info "Agents need that CA as well: on this server the agent installer finds it by itself; on another server copy ${PANEL_DIR}/tls/quantum-ca.crt there and pass --ca-file."
        info "Public reachability was not tested. If the browser cannot connect, open inbound TCP ${TLS_PORT} (host/provider firewall)."
    else
        # Domain mode: the panel is loopback, so the domain is the ONE URL
        # that works.
        final_url="https://$DOMAIN${bp}/"
        info "login URL: ${final_url}"
        info 'Public reachability was not tested. If the browser cannot connect, check public A/AAAA, routing and inbound TCP 80/443 (host/provider firewall).'
    fi
    # The random UI base path is a panel security feature — surface it, and
    # park the final URL in a 0600 file next to the initial password so the
    # operator cannot lose it.
    if [[ -n "$PANEL_BASE" ]]; then
        info "the UI base path '/${PANEL_BASE}' is a panel security feature (random per install) — bookmark the login URL above"
    fi
    if [[ -n "$final_url" && "$final_url" != *"<host>"* ]]; then
        umask 077; printf '%s
' "$final_url" > "${PANEL_DIR}/initial-login-url" 2>/dev/null || true; umask 022
    fi
    return 0
}

check_install() {
    [[ -x "$BIN" ]] || die "not installed: $BIN"
    # --check may run without --domain/--ip: read the mode this install uses
    local mode
    mode="$(install_mode)"
    RUN_MODE="$mode"
    if [[ "$mode" == ip ]]; then
        PANEL_IP="$(panel_tls_meta_value domain)"
        info "IP mode: the panel serves HTTPS itself on port $(panel_json_port tls_port "$TLS_PORT") for ${PANEL_IP:-<unknown address>}"
    else
        [[ -n "$DOMAIN" ]] || DOMAIN="$(panel_ssl_domain)"
        if [[ -z "$DOMAIN" ]]; then
            warn "no domain found in the nginx vhost — the panel is not reachable"
        fi
    fi
    trun 10 "$BIN" version 2>/dev/null || true
    trun 15 systemctl is-active quantum-panel.service 2>/dev/null || true
    if [[ -f "$UNIT" ]] && grep -q "ProtectSystem=strict" "$UNIT"; then
        info "hardened unit present"
    else
        warn "unit missing or not hardened"
    fi
    if [[ "$mode" != ip && -e "$NGINX_ENABLED" ]]; then
        info "domain mode: nginx vhost present ($NGINX_ENABLED)"
    fi
    verify
}

# ---------------------------------------------------------------------------
# verify_binary_only: checksum verification WITHOUT root/systemd.
# ---------------------------------------------------------------------------
verify_binary_only() {
    local arch; arch="$(arch_tag)"
    local src want got
    if [[ -n "$BINARY" ]]; then
        src="$BINARY"
        [[ -r "$src" ]] || die "verify-only: cannot read --binary: $src"
        [[ -n "$CHECKSUM" ]] || die "verify-only: --binary requires --checksum (or a ${src}.sha256 sidecar)"
        got="$(trun 60 sha256sum "$src" | awk '{print $1}')"
        [[ "$got" == "$CHECKSUM" ]] \
            || die "checksum mismatch for $src
  expected: $CHECKSUM
  got:      $got"
        info "checksum verified: $src = $got"
        return 0
    fi
    have curl || have wget || die "verify-only: need curl/wget (or pass --binary)"
    if [[ "$VERSION" == "latest" ]]; then
        VERSION="$(release_latest)" || die "verify-only: cannot resolve the latest release tag"
    fi
    local base="https://github.com/${REPO}/releases/download/${VERSION}"
    local asset="quantum-panel-linux-${arch}"
    src="$(mktemp -t quantum-verify.XXXXXX)" \
        || die "verify-only: cannot create a temp file (disk full?)"
    download "$base/$asset" "$src" || die "verify-only: download failed: $asset"
    local sums; sums="$(mktemp -t quantum-sums.XXXXXX)"
    download "$base/checksums.txt" "$sums" || die "verify-only: download failed: checksums.txt"
    want="$(trun 10 awk -v a="$asset" '$2==a || $2=="*"a {print $1}' "$sums")"
    [[ -n "$want" ]] || die "verify-only: checksums.txt has no entry for $asset"
    got="$(trun 60 sha256sum "$src" | awk '{print $1}')"
    [[ "$got" == "$want" ]] \
        || die "checksum mismatch for $asset
  expected: $want
  got:      $got"
    info "checksum verified: $asset = $got"
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
if [[ $VERIFY_ONLY -eq 1 ]]; then verify_binary_only; exit 0; fi   # no root/systemd needed

# --uninstall: remove ONLY what this installer created. Never touches other
# software (a Pasarguard node on the same host, Docker, unrelated ufw rules,
# the operator's own nginx sites).
# IP mode has no nginx stage to bring the verification tools along: the
# bind step (python3) and the login verification (curl) need them, so they
# are made sure of before anything is configured — never found missing
# after the panel is already installed.
ip_runtime_step() {
    local -a missing=()
    have python3 || missing+=(python3)
    have curl || missing+=(curl)
    if (( ${#missing[@]} )); then
        apt_install --no-install-recommends "${missing[@]}" || die 'IP mode prerequisite installation failed'
    fi
    have python3 && have curl || die 'python3 and curl are required for an IP mode install'
}

# phase 14 prereqs for the panel host: time sync check
panel_prereq_step() {
    if trun 5 systemctl is-active --quiet chrony 2>/dev/null || trun 5 systemctl is-active --quiet chronyd 2>/dev/null; then
        info "time sync: chrony active"
    elif trun 5 systemctl is-active --quiet systemd-timesyncd 2>/dev/null; then
        info "time sync: systemd-timesyncd active"
    else
        warn "no active time sync — TLS and tokens need a sane clock"
    fi
}

panel_uninstall() {
    local le_domain
    le_domain="$(panel_owned_ssl_domain)"
    if [[ -n "$MENU_SSL_DOMAIN" && "$le_domain" != "$MENU_SSL_DOMAIN" ]]; then
        warn 'SSL lineage changed since the menu prompt — certificates will be left alone'
        le_domain=""
    fi
    if [[ -z "$le_domain" ]]; then
        info 'uninstalling quantum-panel — FULL removal (no owned TLS certificate found)'
    else
        info "uninstalling quantum-panel — FULL removal (Let's Encrypt SSL: $([[ $PURGE_SSL -eq 1 ]] && echo DELETE || echo KEEP))"
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now quantum-panel.service 2>/dev/null || true
        systemctl disable --now gre-panel.service 2>/dev/null || true
        systemctl disable --now quantum-tuner.service 2>/dev/null || true
    fi
    for f in "$UNIT" /etc/systemd/system/gre-panel.service "$BIN" "${BIN}.bak" "${BIN}.new"; do
        [[ -f "$f" ]] && { rm -f "$f" && vlog "removed $f"; }
    done
    # the firewall rules Quantum created: the panel unit-tagged nft set
    if command -v nft >/dev/null 2>&1; then
        nft list tables 2>/dev/null | grep -q "quantum-panel" && { nft delete table "quantum-panel" 2>/dev/null && vlog "removed the quantum-panel nft table"; } || true
    fi
    # and the ufw allows this installer tagged (panel / panel-http / panel-https)
    fw_revoke_ours
    # additive files this installer may have created (phase59): every name is
    # quantum-tagged; the operator's own nginx sites/sysctls are never touched
    local ours
    for ours in \
        "$NGINX_ENABLED" "$NGINX_SITE" \
        "$NGINX_MAP" \
        "$CATCHALL_ENABLED" "$CATCHALL_SITE" \
        "$TRUSTED_PROXY_DROPIN" \
        "$SYSCTL_CONF" "$SYSCTL_SWAP_CONF" \
        "$MODULES_CONF" \
        "$TUNER_UNIT" "$TUNER_SCRIPT" \
        "$F2B_JAIL" \
        "$RENEW_HOOK" \
        "$CONSOLE_BIN" \
        /usr/local/share/ca-certificates/quantum-panel-selfsigned.crt \
        /usr/local/share/ca-certificates/quantum-panel-ca.crt \
        /etc/pki/ca-trust/source/anchors/quantum-panel-ca.crt; do
        if [[ -e "$ours" ]]; then rm -f "$ours" && vlog "removed $ours"; fi
    done
    rmdir "$(dirname "$TRUSTED_PROXY_DROPIN")" 2>/dev/null || true
    # the panel's certificates were also published into the host trust store
    # (the old self-signed anchor; the panel's CA that install-agent.sh
    # anchored so agents could verify this panel — both gone with the panel)
    # — refresh it so no dangling anchor remains (bounded, fail-soft)
    if have update-ca-certificates; then trun 30 update-ca-certificates >/dev/null 2>&1 || true; fi
    if have update-ca-trust; then trun 30 update-ca-trust extract >/dev/null 2>&1 || true; fi
    if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload 2>/dev/null || true; fi
    # FULL purge (human order 2026-11-30): config, credentials, self-signed
    # TLS, database and the stored installer copy all go — no data kept.
    for d in "$PANEL_DIR" "$STATE_DIR"; do
        [[ -d "$d" ]] && { rm -rf "$d" && vlog "purged $d"; }
    done
    # the swapfile is ours by name: remove it + its fstab entry
    if [[ -e "$SWAP_FILE" ]] || grep -qs "$SWAP_FILE" /etc/fstab 2>/dev/null; then
        swapoff "$SWAP_FILE" 2>/dev/null || true
        rm -f "$SWAP_FILE"
        q_backup_file /etc/fstab
        sed -i '\|^'"$SWAP_FILE"'[[:space:]]|d' /etc/fstab 2>/dev/null || true
        vlog "removed $SWAP_FILE + its fstab entry"
    fi
    id "$PANEL_USER" >/dev/null 2>&1 && { userdel "$PANEL_USER" 2>/dev/null && info "removed the $PANEL_USER user"; } || true
    rmdir "$ACME_WEBROOT" 2>/dev/null || true   # only when empty — never force
    # SSL: Let's Encrypt issuance is RATE-LIMITED, so certificates are KEPT
    # unless the operator explicitly asked (--purge-ssl / menu answer y).
    # The account state under /etc/letsencrypt/accounts is never touched.
    if [[ $PURGE_SSL -eq 1 ]]; then
        if [[ -z "$le_domain" ]]; then
            warn 'SSL delete requested but no owned Quantum lineage found — certificates left alone'
        elif have certbot && trun 60 certbot delete --cert-name "$le_domain" --non-interactive >/dev/null 2>&1; then
            info "SSL deleted: certbot removed the certificate for $le_domain"
        else
            warn "SSL was not deleted: certbot could not remove $le_domain; check certbot certificates"
        fi
    elif [[ -n "$le_domain" ]]; then
        info "SSL KEPT: $le_domain (rate-limited issuance)"
    fi
    rm -f /var/log/quantum-panel-install.log 2>/dev/null || true
    info "uninstall complete — only Quantum's own files and rules were removed"
}

# console_install_from_release: the `quantum` console is also a release asset
# (listed in the signed checksums.txt as ../quantum). When the installer runs
# OUTSIDE the bundle (e.g. install-panel.sh downloaded alone from the release
# page) there is no local copy — fetch it, VERIFY it against checksums.txt and
# install it, so `quantum` exists on every install path. Fail-soft: the panel
# itself installs either way.
console_install_from_release() {
    local ver="$VERSION" base tmp sums want got
    if [[ "$ver" == "latest" ]]; then
        ver="$(release_latest)" || return 1
    fi
    [[ "$ver" =~ ^v[0-9] ]] || return 1
    have curl || have wget || return 1
    base="https://github.com/${REPO}/releases/download/${ver}"
    tmp="$(mktemp -t quantum-console.XXXXXX)" || return 1
    sums="$(mktemp -t quantum-sums.XXXXXX)" || { rm -f "$tmp"; return 1; }
    if ! download "$base/quantum" "$tmp" || ! download "$base/checksums.txt" "$sums"; then
        rm -f "$tmp" "$sums"; return 1
    fi
    want="$(trun 10 awk '$2 ~ /(^|\/)quantum$/ {print $1; exit}' "$sums")"
    got="$(trun 60 sha256sum "$tmp" | awk '{print $1}')"
    rm -f "$sums"
    if [[ -z "$want" || "$want" != "$got" ]]; then
        warn "console download did not match the signed checksums.txt (expected '${want:-none}', got '${got:-none}') — not installing it"
        rm -f "$tmp"; return 1
    fi
    if install -m 0755 "$tmp" "$CONSOLE_BIN" 2>/dev/null; then
        rm -f "$tmp"
        info "management console installed from the ${ver} release: $CONSOLE_BIN"
        return 0
    fi
    rm -f "$tmp"
    return 1
}

management_cli_step() {
    # the `quantum` management console (menu / status / self-update) plus a
    # stored copy of THIS installer so the console's uninstall / re-run
    # options work later WITHOUT any download. Fail-soft everywhere: under
    # `set -e` a standalone `A && B` whose A fails KILLS the script silently
    # (the 2026-11-30 suite catch: installs died right after the console
    # step), so every step here is if-guarded, and PANEL_DIR is created
    # before the stored copy (it does not exist yet at this point in the
    # install flow).
    local bdir; bdir="$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)"
    if [[ -n "$bdir" && -f "${bdir}/quantum" ]]; then
        if install -m 0755 "${bdir}/quantum" "$CONSOLE_BIN" 2>/dev/null; then
            info "management console installed: $CONSOLE_BIN (try: quantum)"
        else
            warn "could not install the quantum console at $CONSOLE_BIN (continuing)"
        fi
    elif console_install_from_release; then
        :   # installed + verified against the release checksums.txt
    else
        warn "the quantum console is neither in this directory nor fetchable from the release — the panel is installed, but 'quantum' will not exist until an update/reinstall runs from the bundle"
    fi
    mkdir -p "$PANEL_DIR" 2>/dev/null || true
    if install -m 0755 "$0" "${PANEL_DIR}/install-panel.sh" 2>/dev/null; then
        vlog "installer stored at ${PANEL_DIR}/install-panel.sh (the console's options 5/6 use it)"
    else
        warn "could not store the installer copy (continuing)"
    fi
}

print_final_notes() {
    read_panel_base
    local bp="" ip_mode=0
    [[ -n "$PANEL_BASE" ]] && bp="/${PANEL_BASE#/}"
    [[ ${IP_MODE:-0} -eq 1 ]] && ip_mode=1
    quantum_fx 1
    print_success
    if [[ $ip_mode -eq 1 ]]; then
        # --check-external requires a publicly trusted certificate; the
        # panel's own CA is not one.
        info "On-server HTTPS verified with the panel's own CA; public ingress not tested."
        info "done — login: https://${PANEL_IP}:${TLS_PORT}${bp}/"
        info "browsers warn about this certificate once — to trust it, install ${PANEL_DIR}/tls/quantum-ca.crt on your device"
        info "agents on other servers need that CA file too: copy ${PANEL_DIR}/tls/quantum-ca.crt there and pass --ca-file to the agent installer"
        info "if the browser cannot connect, open inbound TCP ${TLS_PORT} in the host/provider firewall"
    else
        info 'On-server HTTPS verified; public ingress not tested. To check from a separate client, run bash install-panel.sh --check-external.'
        info "done — login: https://$DOMAIN${bp}/"
    fi
    info "not applied (your call): SSH keys only, PermitRootLogin no, ufw after the SSH door is proven"
    return 0
}

# Persistent log is private: the operator receives the login URL locally.
start_install_log() {
    local log=/var/log/quantum-panel-install.log
    (umask 077; : > "$log") 2>/dev/null || return 0
    exec > >(tee -a "$log") 2>&1
    info "install log: $log"
}

run_install() {
    need_root
    if [[ $CHECK_ONLY -eq 1 ]]; then
        start_install_log
        acquire_lock
        need_systemd
        check_install
        return
    fi
    [[ $NO_START -eq 0 ]] || die '--no-start cannot complete a verified install; use --verify-only to check bytes without installing'
    local ip_mode=${IP_MODE:-0}
    if [[ $ip_mode -eq 1 ]]; then RUN_MODE=ip; else RUN_MODE=nginx; fi
    if [[ $ip_mode -eq 1 ]]; then
        # IP mode: no DNS and no nginx — but the certificate needs the
        # server's public IPv4. Refuse before any install step.
        if [[ -z "${PANEL_IP:-}" ]]; then
            PANEL_IP="$(panel_ip_detect)" \
                || die "could not detect a public IPv4 address for this server (NAT?) — run with: sudo bash $SCRIPT_NAME --ip <ADDRESS>"
        fi
    else
        # No domain and no IP mode means no public door. Refuse before any install step.
        if [[ -z "$DOMAIN" ]]; then
            die "this installer needs a domain or an IP address.
  Run: sudo bash $SCRIPT_NAME --domain panel.example.com   (nginx + Let's Encrypt)
   or: sudo bash $SCRIPT_NAME --ip                          (no domain: the panel serves HTTPS itself)"
        fi
        panel_dns_check "$DOMAIN" || die 'domain DNS verification failed — no install steps were started'
    fi
    start_install_log
    acquire_lock

    STEP_TOTAL=$((12 + WITH_HOST_TUNING))
    if [[ $ip_mode -eq 1 ]]; then
        info "quantum ${VERSION} · installer ${SCRIPT_VERSION} · IP ${PANEL_IP} (no domain, no nginx)"
    else
        info "quantum ${VERSION} · installer ${SCRIPT_VERSION} · domain ${DOMAIN}"
    fi
    need_systemd
    if [[ $ip_mode -eq 0 ]]; then
        # Check the existing nginx layout/conflicts before writing any panel files.
        step "nginx preflight";      nginx_preflight
    fi
    step "prerequisites";            panel_prereq_step
    if [[ $ip_mode -eq 1 ]]; then step "IP mode prerequisites"; ip_runtime_step; fi
    step "binary";                   install_binary
    step "console + installer copy"; management_cli_step
    step "service user";             create_user
    step "admin credential";         credential_step
    if [[ $ip_mode -eq 1 ]]; then step "public bind"; else step "loopback bind"; fi
    bind_step
    step "systemd unit";             write_unit
    if [[ $WITH_HOST_TUNING -eq 1 ]]; then
        step "legacy host tuning (explicit opt-in)"; hardening_step
    fi
    # Use the panel's configured port rather than assuming the default.
    PORT="$(panel_json_port port "$PORT")"
    TLS_PORT="$(panel_json_port tls_port "$TLS_PORT")"
    if [[ $ip_mode -eq 1 ]]; then
        step "IP certificate";       ip_tls_step
    else
        step "nginx + certificate";  domain_step
    fi
    if [[ $UNIT_CHANGED -eq 1 || $DROPIN_CHANGED -eq 1 || $BIND_CHANGED -eq 1 ]]; then
        RESTART_PANEL=1
    fi
    # Pre-rename hosts ran gre-panel.service with config in /etc/gre-panel.
    # The panel binary now defaults to /etc/quantum-panel but reads the
    # legacy dir in place when only it exists (no silent move of live
    # state). This step only retires the legacy UNIT once the new unit is
    # written: stop/disable/remove gre-panel.service so exactly one panel
    # daemon runs. Enrollment-equivalent state (panel.json, TLS, peers)
    # stays where the binary resolved it — never deleted here.
    if [[ -f /etc/systemd/system/gre-panel.service ]]; then
        info "retiring legacy gre-panel.service (quantum-panel.service is written; config dir is kept as resolved)"
        systemctl disable --now gre-panel.service >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/gre-panel.service
        trun 15 systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    step "service";                  start_service
    step "verify";                   verify --quiet
    if [[ $ip_mode -eq 0 ]]; then
        trun 15 systemctl enable nginx >/dev/null 2>&1 || die 'systemctl enable nginx failed'
        # Commit before cleanup: a partial removal must never be used as a snapshot.
        local snap="$NGINX_SNAPSHOT"
        NGINX_SNAPSHOT=""
        rm -rf -- "$snap" || warn 'could not remove the nginx rollback snapshot'
    fi
    step "firewall";                 firewall_step
    # Remember the mode for --check, the menu and later runs (fail-soft).
    if [[ $ip_mode -eq 1 ]]; then printf 'ip\n' > "${PANEL_DIR}/install-mode" 2>/dev/null || true
    else printf 'nginx\n' > "${PANEL_DIR}/install-mode" 2>/dev/null || true; fi
    report_verified
    print_final_notes
}

# ---------------------------------------------------------------------------
# Interactive menu front-end — the HUMAN-facing flow. ANY argument skips it
# (flags win: deterministic for automation); a flag-less run in a terminal
# gets the menu, a flag-less run WITHOUT a terminal defaults to the quick
# install (today's behavior).
# stdin discipline (`bash <(curl …)` vs `curl … | bash`): stdin is read ONLY
# when it is a real TTY (process substitution keeps the TTY on stdin) —
# under a `curl | bash` pipe stdin IS the script text and must never be
# eaten, so input comes from /dev/tty there, or the run degrades to the
# default quick install. QUANTUM_FORCE_MENU=1 (tests) deliberately reads
# piped stdin to drive the menu without a pty.
# ---------------------------------------------------------------------------
menu_read() { # prompt → MENU_REPLY (trimmed); rc 0 = a line was read
    local prompt="$1" line=""
    if [[ ${QUANTUM_FORCE_MENU:-0} == 1 || -t 0 ]]; then
        printf '%s' "$prompt"
        IFS= read -r line || return 1
    elif [[ -r /dev/tty && -w /dev/tty ]]; then
        printf '%s' "$prompt" >/dev/tty 2>/dev/null || return 1
        IFS= read -r line </dev/tty 2>/dev/null || return 1
    else
        return 1
    fi
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    MENU_REPLY="$line"
    return 0
}

menu_confirm() { # prompt → rc 0 = yes, rc 1 = no (default N); EOF = abort
    local prompt="$1"
    menu_read "$prompt" || die "menu: input ended (EOF) — aborting"
    case "${MENU_REPLY,,}" in
        y|yes) return 0 ;;
        *)     return 1 ;;
    esac
}

menu_account_action() { # installed command — run directly, then return to the menu
    local installed="$1" action="$2" rc
    if [[ $installed -ne 1 ]]; then
        warn "menu: the panel is not installed"
        return 0
    fi
    if [[ ! -x "$CONSOLE_BIN" ]]; then
        warn "menu: the management console is missing — upgrade the panel to use this action"
        return 0
    fi
    # Keep the controlling terminal for the username or silent password prompt.
    if QUANTUM_NO_SELF_UPDATE=1 timeout --foreground --kill-after=5 900 bash "$CONSOLE_BIN" "$action"; then
        return 0
    else
        rc=$?
    fi
    case "$rc" in
        2) warn "menu: this console does not support the action — reinstall with [1]" ;;
        124|137) warn "menu: account action timed out — check the current state before retrying" ;;
        *) warn "menu: account action did not complete" ;;
    esac
    return 0
}

menu_domain_prompt() { # rc 0 = DOMAIN set; rc 1 = back to the menu
    local d suggested prompt
    suggested="$(panel_ssl_domain)"
    if [[ -z "$suggested" ]] || ! panel_ssl_usable "$suggested"; then
        suggested="$(panel_find_owned_ssl panel_ssl_usable)"
    fi
    if [[ -n "$suggested" ]]; then
        info "retained TLS certificate: $suggested"
        prompt="  domain [$suggested] (Enter = use it, 0 = back): "
    else
        prompt='  domain (FQDN, e.g. panel.example.com; empty or 0 = back): '
    fi
    while :; do
        menu_read "$prompt" || die 'menu: input ended (EOF) — aborting'
        d="${MENU_REPLY:-$suggested}"
        if [[ -z "$d" || "$d" == 0 ]]; then
            info 'menu: back'
            return 1
        fi
        d="$(panel_domain_normalize "$d")" \
            || { warn 'menu: expected a valid FQDN like panel.example.com'; continue; }
        panel_dns_check "$d" || continue
        DOMAIN="$d"
        info "menu: domain mode selected — ${DOMAIN} (nginx + Let's Encrypt on 443)"
        return 0
    done
}

menu_install_prompt() { # rc 0 = a way to reach the panel is chosen; rc 1 = back
    local choice
    menu_read "  reach the panel through [1] a domain (nginx + Let's Encrypt)   [2] an IP address, no domain   (Enter = 1, 0 = back): " \
        || die 'menu: input ended (EOF) — aborting'
    choice="${MENU_REPLY:-1}"
    case "$choice" in
        1) IP_MODE=0 PANEL_IP=""; menu_domain_prompt ;;
        2) menu_ip_prompt ;;
        0) info 'menu: back'; return 1 ;;
        *) warn "menu: unknown choice '${choice}' — choose a listed mode"; return 1 ;;
    esac
}

menu_ip_prompt() { # rc 0 = IP_MODE + PANEL_IP set; rc 1 = back
    local cand="" ip prompt
    cand="$(panel_ip_detect)" || cand=""
    if [[ -n "$cand" ]]; then
        info "detected public IPv4: $cand"
        prompt="  server IP [$cand] (Enter = use it, 0 = back): "
    else
        prompt='  server IPv4 (the public address of this server; empty or 0 = back): '
    fi
    while :; do
        menu_read "$prompt" || die 'menu: input ended (EOF) — aborting'
        ip="${MENU_REPLY:-$cand}"
        if [[ -z "$ip" || "$ip" == 0 ]]; then
            info 'menu: back'
            return 1
        fi
        ip="$(panel_ipv4_normalize "$ip")" \
            || { warn 'menu: expected an IPv4 address like 203.0.113.10'; continue; }
        PANEL_IP="$ip" IP_MODE=1 DOMAIN=""
        info "menu: IP mode selected — https://${PANEL_IP}:${TLS_PORT} (no domain, no nginx; the panel serves HTTPS itself)"
        return 0
    done
}

# ---------------------------------------------------------------------------
# Status block printed UNDER the logo: is the panel installed (and running),
# where is the login, and how long the certificate has left. Every probe is
# bounded and fail-soft — the menu must never hang or die here.
# ---------------------------------------------------------------------------
panel_ssl_domain() { # the domain in the active Quantum site, not a retained cert
    local d
    [[ -f "$NGINX_SITE" ]] || return 0
    d="$(trun 5 awk '/^[[:space:]]*server_name[[:space:]]/{gsub(/;/,"",$2); print $2; exit}' "$NGINX_SITE")" || return 0
    panel_domain_normalize "$d" || true
}

panel_owns_renewal() { # a reused or shared certificate is not ours to delete
    local d="$1" conf="$LE_DIR/renewal/$1.conf"
    [[ -f "$conf" && ! -L "$conf" ]] || return 1
    trun 5 awk -v root="$ACME_WEBROOT" -v domain="$d" '
        function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
        { line = trim($0) }
        line ~ /^\[/ { in_map = (line == "[[webroot_map]]"); next }
        line ~ /^[^#;].*=/ {
            sep = index(line, "="); key = trim(substr(line, 1, sep-1)); val = trim(substr(line, sep+1))
            if (in_map) {
                if (key == domain && val == root) own_map = 1
                else foreign_map = 1
            } else if (key == "authenticator") webroot = (val == "webroot")
            else if (key == "webroot_path") {
                sub(/,[ \t]*$/, "", val); own_path = (trim(val) == root)
            }
        }
        END { exit !(webroot && !foreign_map && (own_map || own_path)) }
    ' "$conf" 2>/dev/null
}

panel_ssl_present() {
    [[ -s "$LE_DIR/live/$1/fullchain.pem" && -s "$LE_DIR/live/$1/privkey.pem" ]]
}

panel_ssl_usable() { # trusted chain, current validity, hostname and key pair
    local d="$1" pem="$LE_DIR/live/$1/fullchain.pem" chain="$LE_DIR/live/$1/chain.pem" pub key_pub
    panel_ssl_present "$d" && [[ -s "$chain" ]] || return 1
    trun 10 openssl verify -purpose sslserver -verify_hostname "$d" -untrusted "$chain" "$pem" >/dev/null 2>&1 || return 1
    pub="$(trun 10 openssl x509 -in "$pem" -noout -pubkey 2>/dev/null)" || return 1
    key_pub="$(trun 10 openssl pkey -in "$LE_DIR/live/$d/privkey.pem" -passin pass: -pubout 2>/dev/null)" || return 1
    [[ -n "$pub" && "$pub" == "$key_pub" ]]
}

panel_find_owned_ssl() { # predicate; return a name only when unambiguous
    local valid="$1" conf d name=""
    for conf in "$LE_DIR"/renewal/*.conf; do
        [[ -f "$conf" ]] || continue
        d="${conf##*/}"; d="${d%.conf}"
        [[ "$(panel_domain_normalize "$d")" == "$d" ]] || continue
        panel_owns_renewal "$d" && "$valid" "$d" || continue
        [[ -z "$name" ]] || return 0
        name="$d"
    done
    printf '%s' "$name"
}

panel_owned_ssl_domain() {
    local d
    d="$(panel_ssl_domain)"
    if [[ -n "$d" ]]; then
        if panel_ssl_present "$d" && panel_owns_renewal "$d"; then printf '%s' "$d"; fi
    else
        panel_find_owned_ssl panel_ssl_present
    fi
}

cert_days_left() { # pem -> whole days left (negative = expired); empty = unreadable
    local pem="$1" end end_ts
    [[ -s "$pem" ]] || return 0
    end="$(trun 10 openssl x509 -enddate -noout -in "$pem" 2>/dev/null | cut -d= -f2 || true)"
    [[ -n "$end" ]] || return 0
    end_ts="$(trun 5 date -d "$end" +%s 2>/dev/null || true)"
    [[ -n "$end_ts" ]] || return 0
    printf '%s' $(( (end_ts - $(date +%s)) / 86400 ))
}

print_panel_status() { # the panel table, in its own section
    local c_lbl="" c_ok="" c_warn="" c_bad="" c_off=""
    if [[ -t 1 ]]; then
        c_lbl=$'\e[2m' c_ok=$'\e[1;32m' c_warn=$'\e[1;33m' c_bad=$'\e[1;31m' c_off=$'\e[0m'
    fi
    local verdict detail="" line
    if [[ -x "$BIN" || -d "$PANEL_DIR" ]]; then
        local ver svc="" failed="" why=""
        ver="$(trun 10 "$BIN" version 2>/dev/null | head -1 || true)"
        [[ -n "$ver" ]] || ver="version unknown"
        if [[ ! -x "$BIN" ]]; then ver="binary missing"; fi
        svc="$(trun 10 systemctl is-active quantum-panel.service 2>/dev/null || true)"
        svc="${svc:-unknown}"
        # "failed" is NOT the same as "inactive", and a bare state is
        # useless to the operator: when the service is not active, show the
        # LAST journal line right here (2026-11-30 field report: the menu said
        # "service inactive" with no reason at all).
        if [[ "$svc" != "active" ]]; then
            failed="$(trun 10 systemctl is-failed quantum-panel.service 2>/dev/null || true)"
            if [[ "$failed" == "failed" ]]; then svc="failed"; fi
            # journalctl's LAST line is often systemd's "Consumed 34s CPU
            # time…" summary, not the reason (2026-11-30: that is exactly
            # what the menu printed). Prefer a real error/warning line, and
            # fall back to the unit's exit result.
            why="$(trun 10 journalctl -u quantum-panel.service -p warning..alert -n 1 --no-pager -o cat 2>/dev/null | tail -1 || true)"
            if [[ -z "$why" ]]; then
                why="$(trun 10 journalctl -u quantum-panel.service -n 25 --no-pager -o cat 2>/dev/null \
                    | grep -viE '^(-- |Consumed |CPU: |Memory: |.*wall clock)' | tail -1 || true)"
            fi
            if [[ -z "$why" ]]; then
                why="$(trun 10 systemctl show -p Result --value quantum-panel.service 2>/dev/null || true)"
                [[ "$why" == "success" ]] && why=""
            fi
            # never show systemd's resource summary as if it were a reason
            if [[ "$why" == Consumed* || "$why" == *"wall clock time"* ]]; then why=""; fi
            why="${why:0:80}"
        fi
        if [[ "$svc" == "active" ]]; then
            verdict="${c_ok}installed${c_off}"
        elif [[ "$svc" == "failed" ]]; then
            verdict="${c_bad}installed${c_off}"
        else
            verdict="${c_warn}installed${c_off}"
        fi
        detail="${ver} · service ${svc}"
        if [[ -n "$why" ]]; then detail="${detail} · ${why}"; fi
    else
        verdict="${c_warn}not installed${c_off}"
        detail="no Quantum panel on this host"
    fi
    menu_heading "PANEL"
    printf '  %s%-10s%s %s · %s\n' "$c_lbl" "panel" "$c_off" "$verdict" "$detail"
    # The login URL of the mode this install uses. The legacy
    # initial-login-url file is only a fallback.
    local dom="" lbase="" bp="" pip="" ipmode=0
    if [[ "$(panel_install_mode)" == ip ]]; then
        ipmode=1
        pip="$(panel_tls_meta_value domain)"
    fi
    dom="$(panel_ssl_domain)"
    if [[ -r "${PANEL_DIR}/panel.json" ]] && have python3; then
        lbase="$(panel_config_value base_path)"
    fi
    [[ -n "$lbase" ]] && bp="/${lbase#/}"
    if [[ $ipmode -eq 1 ]]; then
        printf '  %s%-10s%s https://%s:%s%s/\n' "$c_lbl" "login" "$c_off" "$pip" "$(panel_json_port tls_port 7443)" "$bp"
    elif [[ -n "$dom" ]]; then
        printf '  %s%-10s%s https://%s%s/\n' "$c_lbl" "login" "$c_off" "$dom" "$bp"
    elif [[ -r "${PANEL_DIR}/initial-login-url" ]]; then
        line="$(trun 5 head -1 "${PANEL_DIR}/initial-login-url" 2>/dev/null || true)"
        if [[ -n "$line" ]]; then printf '  %s%-10s%s %s\n' "$c_lbl" "login" "$c_off" "$line"; fi
    else
        printf '  %s%-10s%s not assigned yet — finish the install with [1]\n' "$c_lbl" "login" "$c_off"
    fi
    # The certificate of that mode: the panel's own CA in IP mode, a
    # Let's Encrypt certificate behind nginx.
    local pem="" days="" ssl_line=""
    if [[ $ipmode -eq 1 ]]; then
        if [[ -s "${PANEL_DIR}/tls/server.crt" ]]; then
            days="$(cert_days_left "${PANEL_DIR}/tls/server.crt")"
            if [[ -z "$days" ]]; then ssl_line="panel CA ($pip) · expiry unreadable"
            elif (( days < 0 )); then ssl_line="panel CA ($pip) · EXPIRED $(( -days )) days ago"
            else ssl_line="panel CA ($pip) · ${days} days left"
            fi
        else
            ssl_line="panel CA ($pip) · certificate file missing"
        fi
    elif [[ -n "$dom" && -s "/etc/letsencrypt/live/$dom/fullchain.pem" ]]; then
        pem="/etc/letsencrypt/live/$dom/fullchain.pem"
        days="$(cert_days_left "$pem")"
        if [[ -z "$days" ]]; then ssl_line="Let's Encrypt ($dom) · expiry unreadable"
        elif (( days < 0 )); then ssl_line="Let's Encrypt ($dom) · EXPIRED $(( -days )) days ago"
        elif (( days <= 14 )); then ssl_line="Let's Encrypt ($dom) · ${days} days left · renews soon"
        else ssl_line="Let's Encrypt ($dom) · ${days} days left"
        fi
    else
        ssl_line="not issued — the panel stays closed until nginx has a certificate"
    fi
    printf '  %s%-10s%s %s\n' "$c_lbl" "ssl" "$c_off" "$ssl_line"
    if [[ $ipmode -eq 1 ]]; then
        printf '  %s%-10s%s not used — IP mode (the panel serves HTTPS itself)\n' "$c_lbl" "nginx" "$c_off"
    elif [[ ! -e "$NGINX_ENABLED" ]]; then
        printf '  %s%-10s%s MISSING — the panel is unreachable by design; choose [1]\n' "$c_lbl" "nginx" "$c_off"
    elif [[ -n "$dom" ]]; then
        printf '  %s%-10s%s configured · %s\n' "$c_lbl" "nginx" "$c_off" "$dom"
    else
        printf '  %s%-10s%s configured (no domain in the vhost)\n' "$c_lbl" "nginx" "$c_off"
    fi
    printf '\n'
}

panel_config_value() { # key -> value from panel.json (empty when unreadable)
    [[ -f "${PANEL_DIR}/panel.json" ]] && have python3 || return 0
    GRE_PANEL_DIR="$PANEL_DIR" PD_KEY="$1" trun 10 python3 -c 'import json,os; c=json.load(open(os.path.join(os.environ["GRE_PANEL_DIR"],"panel.json"))); print(c.get(os.environ["PD_KEY"]) or "")' 2>/dev/null || true
}

panel_tls_meta_value() { # key -> value from tls/meta.json (empty when unreadable)
    [[ -f "${PANEL_DIR}/tls/meta.json" ]] && have python3 || return 0
    GRE_PANEL_DIR="$PANEL_DIR" TM_KEY="$1" trun 10 python3 -c 'import json,os; m=json.load(open(os.path.join(os.environ["GRE_PANEL_DIR"],"tls","meta.json"))); print(m.get(os.environ["TM_KEY"]) or "")' 2>/dev/null || true
}

show_login_details() {
    # The password is a one-way hash by design; the ONLY readable copy is the
    # 0600 initial-password file a generated install writes. Show it when it
    # exists, and never pretend a lost password can be recovered.
    if [[ ! -x "$BIN" && ! -d "$PANEL_DIR" ]]; then
        warn "menu: the panel is not installed"
        return 0
    fi
    local user="" url="" pw="" dom="" bp=""
    user="$(panel_config_value username)"
    [[ -n "$user" ]] || user="(unreadable — check ${PANEL_DIR}/panel.json)"
    read_panel_base
    [[ -n "$PANEL_BASE" ]] && bp="/${PANEL_BASE#/}"
    if [[ -s "${PANEL_DIR}/initial-login-url" ]]; then
        url="$(trun 5 head -1 "${PANEL_DIR}/initial-login-url" 2>/dev/null || true)"
    fi
    if [[ -z "$url" ]]; then
        dom="$(panel_ssl_domain)"
        [[ -n "$dom" ]] && url="https://${dom}${bp}/"
    fi
    [[ -n "$url" ]] || url="(not assigned yet — finish the install with [1])"
    if [[ -r "${PANEL_DIR}/initial-admin-password" ]]; then
        pw="$(trun 5 head -1 "${PANEL_DIR}/initial-admin-password" 2>/dev/null || true)"
    fi
    printf '\n'
    printf '  username  %s\n' "$user"
    if [[ -n "$pw" ]]; then
        printf '  password  %s\n' "$pw"
    else
        printf '  password  not stored in clear text (one-way hash) — set a new one in [5] -> [3]\n'
    fi
    printf '  login     %s\n\n' "$url"
    menu_read '  [Enter] back: ' || true
    return 0
}

run_admin_menu() {
    local choice=""
    quantum_wipe
    printf '  ADMIN ACCOUNT\n\n'
    while :; do
        printf '  [1] Show username\n'
        printf '  [2] Change username\n'
        printf '  [3] Change password\n'
        printf '  [0] Back\n'
        menu_read '  choose [default 0]: ' || return 0
        choice="$MENU_REPLY"
        [[ -z "$choice" ]] && choice=0
        case "$choice" in
            1) menu_account_action 1 account-show ;;
            2) menu_account_action 1 account-username ;;
            3) menu_account_action 1 account-password ;;
            0) return 0 ;;
            *) warn "menu: unknown choice '${choice}' — choose a listed action" ;;
        esac
    done
}

menu_draw_main() { # $1 = source label
    print_banner
    menu_heading "INSTALLER"
    printf '  %-10s %s (%s)\n' "installer" "$SCRIPT_VERSION" "$1"
    if [[ -n "$VERSION" && "$VERSION" != latest ]]; then
        local target_note=""
        [[ "$1" == "release bundle" ]] || target_note=" (requested)"
        printf '  %-10s %s%s\n' "target" "$VERSION" "$target_note"
    elif [[ "$1" == "stored copy" ]]; then
        printf '  %-10s not checked; [1] installs the newest release\n' "target"
    fi
    printf '\n'
    print_panel_status
    menu_heading "ACTIONS"
    printf '\n'
}

menu_panel_action() { # number label color installed
    local key="$1" label="$2" color="$3" installed="$4" reset="" dim=""
    if [[ -t 1 ]]; then reset=$'\e[0m'; dim=$'\e[2m'; fi
    if [[ $installed -eq 1 ]]; then
        printf '  %s[%s]%s %s\n' "$color" "$key" "$reset" "$label"
    else
        printf '  %s[%s] %s (unavailable)%s\n' "$dim" "$key" "$label" "$reset"
    fi
}

menu_run_install() {
    local rc
    # Catch the result outside the lifecycle. Putting the subshell in an `if`
    # or `||` list would disable errexit inside every install step.
    set +e
    (
        set -e
        trap on_exit EXIT
        trap on_interrupt INT TERM HUP
        run_install
    )
    rc=$?
    set -e
    if (( rc != 0 )); then warn "menu: installation failed (exit $rc) — see the errors above"; fi
    info 'returning to the menu in 3 seconds…'
    sleep 3
}

run_menu() { # only uninstall returns to the CLI dispatch below
    local c_off="" c_inst="" c_unin="" c_status="" c_restart="" c_logs="" c_login="" c_admin="" c_exit=""
    if [[ -t 1 ]]; then
        c_off=$'\e[0m' c_inst=$'\e[1;32m' c_unin=$'\e[1;31m'
        c_status=$'\e[1;36m' c_restart=$'\e[1;35m' c_logs=$'\e[1;34m'
        c_login=$'\e[1;33m' c_admin=$'\e[1;37m' c_exit=$'\e[2m'
    fi
    local installed default_choice choice source="standalone"
    case "${QUANTUM_INSTALLER_SOURCE:-}" in
        bundle) source="release bundle" ;;
        stored) source="stored copy" ;;
    esac

    menu_draw_main "$source"
    while :; do
        installed=0 default_choice=1
        if [[ -x "$BIN" ]]; then installed=1 default_choice=3; fi
        printf '  %s[1]%s Install panel\n' "$c_inst" "$c_off"
        menu_panel_action 2 'Uninstall' "$c_unin" "$installed"
        menu_panel_action 3 'Status' "$c_status" "$installed"
        menu_panel_action 4 'Login details (username / password / URL)' "$c_login" "$installed"
        menu_panel_action 5 'Admin account' "$c_admin" "$installed"
        menu_panel_action 6 'Restart panel service' "$c_restart" "$installed"
        menu_panel_action 7 'Live logs (Ctrl+C to stop)' "$c_logs" "$installed"
        printf '  %s[0]%s Exit\n' "$c_exit" "$c_off"
        menu_read "  choose [default ${default_choice}]: " || die "menu: input ended (EOF) — no action taken"
        choice="${MENU_REPLY:-$default_choice}"
        if [[ $installed -eq 0 && $choice =~ ^[2-7]$ ]]; then
            warn 'menu: panel is not installed — this action is unavailable'
            continue
        fi
        case "$choice" in
            1) if menu_install_prompt; then
                   quantum_wipe
                   menu_run_install
                   menu_draw_main "$source"
               fi ;;
            2) UNINSTALL=1
               MENU_SSL_DOMAIN="$(panel_owned_ssl_domain)"
               if [[ -n "$MENU_SSL_DOMAIN" ]] && menu_confirm "  delete the SSL certificate too (Let's Encrypt: $MENU_SSL_DOMAIN)? [y/N]: "; then
                   PURGE_SSL=1
               fi
               info 'menu: uninstall selected (full removal)'
               return 0 ;;
            3) print_panel_status; menu_heading "ACTIONS"; printf '\n' ;;
            4) show_login_details ;;
            5) run_admin_menu; quantum_wipe; menu_draw_main "$source" ;;
            6) if trun 30 systemctl restart quantum-panel; then info "panel restarted"
               else warn "restart failed — check: systemctl status quantum-panel"; fi ;;
            7) trun 900 journalctl -u quantum-panel -f --no-pager || true ;;
            0) info "menu: exit"; exit 0 ;;
            *) warn "menu: unknown choice '${choice}' — choose a listed action" ;;
        esac
    done
}

# Menu gate: a flag-less run or an explicit --menu may use a real terminal.
# Only a flag-less run with no terminal retains the headless quick install.
# The wrapper supplies --menu for interactive launches with a staged binary.
if [[ ${ORIG_ARGC} -eq 0 || $MENU_REQUESTED -eq 1 ]]; then
    if [[ ${QUANTUM_FORCE_MENU:-0} == 1 || -t 0 ]] || (exec 3<>/dev/tty) 2>/dev/null; then
        run_menu
    elif [[ $MENU_REQUESTED -eq 1 ]]; then
        die "--menu requires an interactive terminal — no action taken"
    else
        info "no TTY — running quick install; use --domain <fqdn> or --ip, or run in a terminal for the menu"
    fi
fi

if [[ $UNINSTALL -eq 1 ]]; then
    need_root
    start_install_log
    acquire_lock
    panel_uninstall
    exit 0
fi
run_install
