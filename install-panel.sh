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
#   6. applies ADDITIVE host hardening ported from the reviewed node suite
#      (setup.sh v14.2): BBR+fq sysctls with per-key read-back verification
#      (sysctl -p <file>, never `sysctl --system`), conntrack 524288/131072
#      (nf_conntrack + tcp_bbr loaded first), socket buffers, systemd fd
#      limits (DefaultLimitNOFILE/NPROC appended only when absent + unit
#      LimitNOFILE/LimitNPROC/TasksMax), a 2GB swapfile ONLY on <=2GB RAM
#      hosts with no swap, fail2ban sshd jail (systemd backend, port=ssh),
#      unattended-upgrades, irqbalance, and a oneshot quantum-tuner.service
#      (THP madvise; CAKE only when NO root qdisc exists — never replaces
#      one; MSS clamp on mangle OUTPUT v4+v6 scoped to the WAN interface —
#      never INPUT, the xt_TCPMSS hook check rejects it there).
#   7. (--domain FQDN) puts the panel behind a hardened nginx reverse proxy
#      with a real ACME certificate:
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
#      Failed issuance FAILS SOFT: the exact certbot error is printed, the
#      panel stays reachable in IP mode (https://<ip>:<tls-port>), and the
#      installer exits non-zero only when nginx itself cannot serve.
#      Without --domain everything behaves exactly as before (self-signed
#      TLS on the public bind). nginx -t gates EVERY change; on failure the
#      installer restores its own files and leaves the pre-existing nginx
#      config intact.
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
#   - LimitNOFILE=2097152, LimitNPROC=1048576, TasksMax=infinity (the
#     panel fronts every agent WSS + UI session)
#
# Secrets: the admin password is read from a file or generated; it is
# stored ONLY in the panel's own config (hashed) and, when generated, in
# the 0600 initial password file. It is never printed by this script
# (the binary's own output is captured and suppressed).
#
# Usage:
#   sudo bash install-panel.sh [--port 7777] [--tls-port 7443] [--base-path PATH]
#        [--username admin] (--password-file FILE | --password '...' |
#         [--generate-password]) [--version latest|vX.Y.Z]
#        [--binary FILE [--checksum SHA256]] [--no-start] [--check] [--yes]
#        [--domain panel.example.com]        # nginx + ACME reverse proxy
#        [--uninstall [--purge-ssl]] [--upgrade] [--verify-only] [--script-version]
#   The installer has its OWN version (SCRIPT_VERSION), independent of the panel.
#   --uninstall removes EVERYTHING Quantum owns (binary, unit, config, data,
#   nginx vhosts, hardening, swap, user, console). Let's Encrypt SSL certs are
#   KEPT by default (issuance is rate-limited) — --purge-ssl deletes them too.
#   --purge is a legacy alias of --uninstall.
#
#   NO arguments + a terminal (TTY) → interactive menu instead (domain /
#   uninstall / upgrade / exit; the domain is asked INSIDE the script).
#   ANY flag skips the menu; a flag-less run without a TTY defaults to
#   the quick install. QUANTUM_FORCE_MENU=1 drives the menu from piped
#   stdin (tests).
###############################################################################
set -euo pipefail
export LC_ALL=C
export DEBIAN_FRONTEND=noninteractive

SCRIPT_NAME="install-panel.sh"
# The installer's OWN version — independent of the panel release it installs
# (human order 2026-11-30: the script evolves on its own line). Bump on every
# installer change; `--script-version` prints it.
SCRIPT_VERSION="v1.1.0"
REPO="Dark-modem/quantum-panel"
BIN="/usr/local/bin/quantum-panel"
UNIT="/etc/systemd/system/quantum-panel.service"
PANEL_USER="quantum-panel"
PANEL_DIR="/etc/quantum-panel"
STATE_DIR="/var/lib/quantum-panel"
LOG_TAG="quantum-install-panel"

# --- domain mode (empty = classic IP mode; behavior unchanged) ---
NGINX_SITE="/etc/nginx/sites-available/quantum-panel.conf"
NGINX_ENABLED="/etc/nginx/sites-enabled/quantum-panel.conf"
CATCHALL_SITE="/etc/nginx/sites-available/quantum-panel-catchall.conf"
CATCHALL_ENABLED="/etc/nginx/sites-enabled/quantum-panel-catchall.conf"
ACME_WEBROOT="/var/www/acme"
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

info()  { printf '[ %s ] %s\n' "$LOG_TAG" "$*"; }
warn()  { printf '[ %s ] WARN: %s\n' "$LOG_TAG" "$*" >&2; }
die()   { printf '[ %s ] ERROR: %s\n' "$LOG_TAG" "$*" >&2; exit 1; }
have()  { command -v "$1" >/dev/null 2>&1; }
trun()  { timeout --kill-after=5 "$1" "${@:2}"; }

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
    info "backup: ${f}.quantum-bak-${ts}"
    old="$(ls -1t "${f}".quantum-bak-* 2>/dev/null | tail -n +6)" || old=""
    if [[ -n "$old" ]]; then
        while IFS= read -r oldf; do rm -f "$oldf" 2>/dev/null || true; done <<< "$old"
    fi
    return 0
}

q_write() { # dest mode — atomic publish from stdin; skipped when identical
    local dest="$1" mode="${2:-0644}" tmp
    mkdir -p "$(dirname "$dest")" 2>/dev/null || true
    tmp="$(mktemp "$(dirname "$dest")/.quantum-new.XXXXXX")" || return 1
    cat > "$tmp" || { rm -f "$tmp"; return 1; }
    if [[ -f "$dest" ]] && cmp -s "$tmp" "$dest"; then
        rm -f "$tmp"
        return 0
    fi
    chmod "$mode" "$tmp" 2>/dev/null || true
    q_backup_file "$dest"
    mv -f "$tmp" "$dest" || { rm -f "$tmp"; return 1; }
    return 0
}

apt_install() { # pkg... — bounded, best-effort; rc 0 = installed/present
    # DPkg::Lock::Timeout (Debian standard knob): WAIT for a held dpkg/apt
    # lock instead of failing instantly (the 2026-11-30 field run lost
    # irqbalance to exactly this race). Still bounded by trun overall.
    trun 180 apt-get -o DPkg::Lock::Timeout=120 update -qq >/dev/null 2>&1 || true
    local out rc
    out="$(trun 480 apt-get -o DPkg::Lock::Timeout=300 install -y "$@" 2>&1)" && rc=0 || rc=$?
    if [[ $rc -ne 0 ]]; then
        while IFS= read -r l; do warn "apt: $l"; done <<< "$(printf '%s\n' "$out" | tail -n 5)"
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
    [[ ${#d} -le 253 ]] || return 1
    printf '%s' "$d"
    return 0
}

# ---------------------------------------------------------------------------
# Presentation: startup banner + the falling-glyph interstitial ("mid-logo").
# Both are TTY-only (piped/CI runs stay clean and greppable) and pure bash —
# no external deps. Ctrl+C during the animation SKIPS it, never the install.
# ---------------------------------------------------------------------------
print_banner() {
    [[ -t 1 ]] || return 0
    printf '\e[2J\e[3J\e[H'   # clean slate: clear screen + scrollback, home cursor
    local c1=$'\e[1;96m' c2=$'\e[2m' c0=$'\e[0m'
    printf '%s' "$c1"
    cat <<'BANNER'
   ██████   ██    ██   █████   ███   ██  ████████  ██    ██  ████████
  ██    ██  ██    ██  ██   ██  ████  ██     ██     ██    ██  ██ ██ ██
  ██    ██  ██    ██  ███████  █████ ██     ██     ██    ██  ████████
  ██    ██  ██    ██  ██   ██  ████  ██     ██     ██    ██  ██    ██
   ██████   ██    ██  ██   ██  ███  ███     ██     ██    ██  ██    ██
       ██    ██████   ██   ██  ███   ██     ██      ██████   ██    ██
BANNER
    printf '%s  Quantum Tunnel System — panel installer (management plane only)%s\n\n' "$c2" "$c0"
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
    printf '%s  │   ✔  QUANTUM PANEL IS UP — welcome aboard    │%s\n' "$g" "$c0"
    printf '%s  └──────────────────────────────────────────────┘%s\n\n' "$g" "$c0"
}

print_banner

# The panel keeps the UI under a base path of its own — randomBase(12) is
# assigned at FIRST config creation (main.go) as a per-install obscurity
# feature. The installer must REPORT it, never invent one: this reads the
# value the panel actually wrote, falling back to the --base-path flag.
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
UNINSTALL=0 PURGE_SSL=0 UPGRADE=0 NO_START=0 CHECK_ONLY=0 VERIFY_ONLY=0 TLS_PORT="7443" SERVER_NAME=""
DOMAIN="" DOMAIN_OK=0
UNIT_CHANGED=0 DROPIN_CHANGED=0 BIND_CHANGED=0 RESTART_PANEL=0
MENU_REQUESTED=0
PANEL_BASE=""   # the UI base path the PANEL actually assigned (panel.json)

usage() { sed -n '2,103p' "$0" | grep -E '^#' | sed 's/^# \{0,1\}//'; }

ORIG_ARGC=$#   # the interactive menu opens ONLY for a flag-less invocation
while [[ $# -gt 0 ]]; do
    case "$1" in
        --port)           PORT="${2:-}"; shift 2;;
        --tls-port)       TLS_PORT="${2:-}"; shift 2;;
        --server-name)    SERVER_NAME="${2:-}"; shift 2;;
        --base-path)      BASE_PATH="${2:-}"; shift 2;;
        --username)       USERNAME="${2:-}"; shift 2;;
        --password)       PASSWORD="${2:-}"; shift 2;;
        --password-file)  PASSWORD_FILE="${2:-}"; shift 2;;
        --generate-password) GENERATE=1; shift;;
        --version)        VERSION="${2:-}"; shift 2;;
        --binary)         BINARY="${2:-}"; shift 2;;
        --checksum)       CHECKSUM="${2:-}"; shift 2;;
        --domain)         DOMAIN="${2:-}"; shift 2;;
        --menu)           MENU_REQUESTED=1; shift;;
        --no-start)       NO_START=1; shift;;
        --check)          CHECK_ONLY=1; shift;;
        --verify-only)    VERIFY_ONLY=1; shift;;
        --script-version) printf '%s %s\n' "$SCRIPT_NAME" "$SCRIPT_VERSION"; exit 0;;
        --uninstall)      UNINSTALL=1; shift;;
        --purge)          UNINSTALL=1; shift;;   # legacy alias: uninstall is ALWAYS a full purge now
        --purge-ssl)      PURGE_SSL=1; UNINSTALL=1; shift;;
        --upgrade)        UPGRADE=1; shift;;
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
    local out
    out="$(trun 20 curl -fsSL --connect-timeout 8 "https://github.com/${REPO}/releases/latest" -o /dev/null -w '%{url_effective}' 2>/dev/null || true)"
    out="${out##*/}"
    [[ "$out" =~ ^v[0-9] ]] || return 1
    printf '%s' "$out"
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
    have curl || have wget || die "need curl or wget"
    if [[ "$VERSION" == "latest" ]]; then
        VERSION="$(release_latest)" || die "cannot resolve the latest release tag"
    fi
    local base="https://github.com/${REPO}/releases/download/${VERSION}"
    local asset="quantum-panel-linux-${arch}"
    local sums; sums="$(mktemp -t quantum-sums.XXXXXX)"
    info "downloading ${asset} (${VERSION})"
    download "$base/$asset" "$dest" || { rm -f "$sums"; die "download failed: $asset"; }
    download "$base/checksums.txt" "$sums" || { rm -f "$sums"; die "download failed: checksums.txt (refusing an unverified binary)"; }
    local want; want="$(trun 10 awk -v a="$asset" '$2==a || $2=="*"a {print $1}' "$sums")"
    rm -f "$sums"
    [[ -n "$want" ]] || die "checksums.txt has no entry for $asset"
    local got; got="$(trun 60 sha256sum "$dest" | awk '{print $1}')"
    [[ "$got" == "$want" ]] || die "checksum mismatch for $asset (expected $want, got $got)"
    return 0
}

install_binary() {
    local tmp; tmp="$(mktemp -t quantum-panel-bin.XXXXXX)"
    fetch_binary "$tmp"
    local new; new="$(trun 60 sha256sum "$tmp" | awk '{print $1}')"
    [[ -n "$new" ]] || { rm -f "$tmp"; die "cannot hash the fetched binary"; }
    local cur=""; [[ -x "$BIN" ]] && cur="$(trun 30 sha256sum "$BIN" | awk '{print $1}')"
    # compare only when something IS installed: two empty hashes are not a match
    if [[ -n "$cur" && "$cur" == "$new" ]]; then
        rm -f "$tmp"; info "binary already current (sha256 ${new:0:12}…)"; return 0
    fi
    [[ -x "$BIN" ]] && cp -a "$BIN" "${BIN}.bak"
    install -o root -g root -m 0755 "$tmp" "${BIN}.new" && mv -f "${BIN}.new" "$BIN"
    rm -f "$tmp"
    REPLACED_BINARY=1
    info "installed $BIN (sha256 ${new:0:12}…)"
}

# ---------------------------------------------------------------------------
# Dedicated user + dirs
# ---------------------------------------------------------------------------
create_user() {
    if ! id "$PANEL_USER" >/dev/null 2>&1; then
        useradd --system --home-dir "$STATE_DIR" --shell /usr/sbin/nologin "$PANEL_USER"
        info "created system user $PANEL_USER"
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
    local tmp; tmp="$(mktemp -t quantum-panel-unit.XXXXXX)"
    trap 'rm -f "$tmp"' RETURN
    cat > "$tmp" <<UNIT
# managed by install-panel.sh (phase59/installer-v2) — edits belong in the installer
[Unit]
Description=Quantum panel (management only — never in the data path)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${PANEL_USER}
Group=${PANEL_USER}
Environment=GRE_PANEL_DIR=${PANEL_DIR}
ExecStart=${BIN}
Restart=on-failure
RestartSec=5
LimitNOFILE=2097152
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
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
ProtectProc=invisible
RestrictNamespaces=yes
${caps}

[Install]
WantedBy=multi-user.target
UNIT
    if [[ -f "$UNIT" ]] && cmp -s "$tmp" "$UNIT"; then
        info "systemd unit already up to date"
    else
        [[ -f "$UNIT" ]] && cp -a "$UNIT" "${UNIT}.bak"
        install -m 0644 "$tmp" "$UNIT"
        trun 15 systemctl daemon-reload
        UNIT_CHANGED=1
        info "wrote hardened unit $UNIT (sandbox: strict, LimitNOFILE=2097152)"
    fi
}

# ---------------------------------------------------------------------------
# Initial admin credential (never printed by this script)
# ---------------------------------------------------------------------------
tls_selfsigned_step() {
    # HTTPS from the FIRST start: the panel serves <configDir>/tls/server.crt
    # + server.key on TLSPort (default 7443) via startHTTPSListener. Without
    # a cert it would only bind localhost HTTP (upstream behavior).
    # In --domain mode this certificate stays as the fallback for IP access
    # (and is what keeps the panel reachable when ACME issuance fails).
    local td="${PANEL_DIR}/tls"
    if [[ -s "${td}/server.crt" && -s "${td}/server.key" ]]; then
        info "TLS certificate already present (${td})"
        return 0
    fi
    # Fail loudly instead of dying inside a redirected openssl call.
    have openssl || die "openssl is required to generate the panel TLS certificate (apt-get install -y openssl)"
    mkdir -p "$td"; chmod 700 "$td"
    local cn="quantum-panel"
    [[ -n "$SERVER_NAME" ]] && cn="$SERVER_NAME"
    [[ -n "$DOMAIN" ]] && cn="$DOMAIN"
    # IP SANs are mandatory (Go ≥1.15 ignores the CN): agents enrolling by
    # IP or from this very host must be able to verify the certificate
    # (RUNBOOK-FIXES item 8 — fresh HTTPS enroll failed with CN-only certs).
    local hostip; hostip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    [[ -n "$hostip" ]] || hostip="127.0.0.1"
    local hostn; hostn="$(hostname 2>/dev/null || echo localhost)"
    # -addext (openssl req) — note -extfile is an option of `openssl x509`,
    # NOT `req`; passing it to req fails the whole cert step silently
    # (found in the ubuntu:24.04 container test, OpenSSL 3.0.13).
    local san="IP:${hostip},DNS:${hostn}"
    [[ "$hostip" != "127.0.0.1" ]] && san="${san},IP:127.0.0.1"
    [[ -n "$DOMAIN" ]] && san="${san},DNS:${DOMAIN}"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
        -keyout "${td}/server.key" -out "${td}/server.crt" \
        -subj "/CN=${cn}" -addext "subjectAltName=${san}" >/dev/null 2>&1
    chmod 600 "${td}/server.key"; chmod 644 "${td}/server.crt"
    # The hardened unit runs the panel as $PANEL_USER: the key must be
    # readable by the SERVICE, not root (RUNBOOK-FIXES item 2 — RC2 shipped
    # root:root and the HTTPS listener never started).
    if id "$PANEL_USER" >/dev/null 2>&1; then
        chown -R "$PANEL_USER:$PANEL_USER" "$td"
    fi
    # Same-host agents verify this cert against the host trust store (item 8).
    if have update-ca-certificates; then
        cp "${td}/server.crt" /usr/local/share/ca-certificates/quantum-panel-selfsigned.crt
        update-ca-certificates >/dev/null 2>&1
        info "self-signed TLS certificate generated (${td}) + installed into the host trust store (SANs: IP ${hostip}, DNS ${hostn})"
    else
        info "self-signed TLS certificate generated (${td}) — SANs: IP ${hostip}, DNS ${hostn} (install into the host trust store manually: update-ca-certificates)"
    fi
}


credential_step() {
    local pwfile="${PANEL_DIR}/initial-admin-password"
    if [[ -f "${PANEL_DIR}/panel.json" ]] && grep -q '"pass_hash"' "${PANEL_DIR}/panel.json" 2>/dev/null; then
        info "admin credential already configured — leaving it alone"
        return 0
    fi
    if [[ -z "$PASSWORD" && -z "$PASSWORD_FILE" && $GENERATE -eq 0 ]]; then
        GENERATE=1
        info "no credential option given — generating a random password"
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
    local out; out="$(GRE_PANEL_DIR="$PANEL_DIR" trun 30 "$BIN" password "$PASSWORD" 2>&1)"
    local rc=$?
    set -e
    if [[ $rc -ne 0 ]]; then
        # First run of the binary creates panel.json; retry once now that it exists.
        set +e
        GRE_PANEL_DIR="$PANEL_DIR" trun 30 "$BIN" password "$PASSWORD" >/dev/null 2>&1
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
            info "generated admin password stored at $pwfile (mode 0600) — READ IT, then delete the file"
        fi
    else
        info "admin credential set from your input (not displayed here)"
    fi
    # Username/base-path/port are panel.json fields; write the declared ones
    # for a FIRST install (panel.json may not exist before the binary run).
    if [[ -f "${PANEL_DIR}/panel.json" ]] && have python3; then
        GRE_PANEL_DIR="$PANEL_DIR" trun 20 python3 - "$USERNAME" "$PORT" "$BASE_PATH" "$TLS_PORT" <<'PY' >/dev/null 2>&1 || true
import json, os, sys
p = os.path.join(os.environ["GRE_PANEL_DIR"], "panel.json")
cfg = {}
if os.path.exists(p):
    cfg = json.load(open(p))
u, port, tls_port, base = sys.argv[1], int(sys.argv[2]), int(sys.argv[4]), sys.argv[3]
cfg.setdefault("username", u)
cfg.setdefault("port", port)
cfg.setdefault("tls_port", tls_port)
if base:
    cfg.setdefault("base_path", base.strip("/"))
json.dump(cfg, open(p, "w"), indent=2)
PY
    fi
    info "panel credential configured (username: ${USERNAME})"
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
        info "swap already present (${swap_kb} kB) — nothing to do"
        return 0
    fi
    if [[ -e "$SWAP_FILE" ]] || grep -qs "$SWAP_FILE" /etc/fstab 2>/dev/null; then
        info "quantum swapfile already provisioned — nothing to do"
        return 0
    fi
    if [[ "$mem_kb" -le 0 || "$mem_kb" -gt 2097151 ]]; then
        info "RAM ${mem_kb} kB > 2GB — no swapfile (a panel box keeps its RAM)"
        return 0
    fi
    info "low-RAM host (${mem_kb} kB, no swap) — creating a 2GB swapfile at $SWAP_FILE"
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
        info "swap active: $SWAP_FILE (2GB, swappiness 10)"
    else
        warn "swapon refused (container/VM restriction?) — removing the unused swapfile"
        rm -f "$SWAP_FILE"
    fi
    return 0
}

fail2ban_step() {
    if ! have fail2ban-client; then
        info "fail2ban missing — installing (apt-get)"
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
        info "fail2ban: this session's IP whitelisted ($myip) — mistyped passwords from HERE cannot lock you out"
    fi
    trun 15 systemctl enable --now fail2ban >/dev/null 2>&1 || warn "fail2ban enable failed — check: systemctl status fail2ban"
    trun 20 fail2ban-client reload >/dev/null 2>&1 || true
    info "fail2ban sshd jail active (systemd backend, port = ssh)"
    return 0
}

unattended_step() {
    if ! have unattended-upgrade; then
        info "unattended-upgrades missing — installing (apt-get)"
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
        info "unattended-upgrades enabled (20auto-upgrades written)"
    elif grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null; then
        info "unattended-upgrades already enabled"
    else
        warn "20auto-upgrades exists with Unattended-Upgrade disabled — left untouched (additive-only)"
    fi
    trun 15 systemctl enable --now unattended-upgrades >/dev/null 2>&1 || warn "unattended-upgrades.service enable failed"
    return 0
}

irqbalance_step() {
    if ! have irqbalance; then
        info "irqbalance missing — installing (apt-get)"
        apt_install irqbalance || warn "irqbalance unavailable — skipped"
    fi
    have irqbalance || return 0
    trun 15 systemctl enable --now irqbalance >/dev/null 2>&1 || true
    info "irqbalance enabled"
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
    info "runtime tuner installed: quantum-tuner.service (THP madvise, CAKE only when no root qdisc, MSS clamp OUTPUT v4+v6)"
    return 0
}

limits_conf_edit() { # file — append DefaultLimit* ONLY when absent (additive-only)
    local f="$1" add=""
    [[ -r "$f" ]] || { warn "systemd config not readable: $f — fd limits skipped there"; return 0; }
    grep -q '^DefaultLimitNOFILE=' "$f" 2>/dev/null || add+="DefaultLimitNOFILE=2097152"$'\n'
    grep -q '^DefaultLimitNPROC=' "$f" 2>/dev/null || add+="DefaultLimitNPROC=1048576"$'\n'
    if [[ -z "$add" ]]; then
        info "systemd fd limits already set in $f (pre-existing values kept)"
        return 0
    fi
    local tmp; tmp="$(mktemp "$(dirname "$f")/.quantum-limits.XXXXXX")" || return 0
    { cat "$f"; printf '%s' "$add"; } > "$tmp" || { rm -f "$tmp"; return 0; }
    q_backup_file "$f"
    mv -f "$tmp" "$f" || { rm -f "$tmp"; return 0; }
    info "appended DefaultLimitNOFILE/NPROC to $f"
    return 0
}

hardening_step() {
    info "host hardening: BBR+fq sysctls (read-back verified), conntrack 524288/131072, fd limits, swap-if-low-RAM, fail2ban, unattended-upgrades, irqbalance, tuner"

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
        info "network sysctls applied and read back cleanly"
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
    have nginx || return 1
    local out rc
    out="$(trun 30 nginx -t 2>&1)" && rc=0 || rc=$?
    if [[ $rc -ne 0 ]]; then
        while IFS= read -r l; do warn "nginx -t: $l"; done <<< "$out"
        return 1
    fi
    return 0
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
    ssl_certificate     /etc/letsencrypt/live/@DOMAIN@/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/@DOMAIN@/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    # a UNIQUE zone name: another site's `shared:SSL:<size>` must never conflict
    ssl_session_cache   shared:quantum_panel_ssl:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;

    server_tokens off;
    keepalive_timeout 75s;

    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_comp_level 5;
    gzip_min_length 1024;
    gzip_types text/plain text/css application/json application/javascript
               text/xml application/xml application/xml+rss text/javascript
               image/svg+xml;

    client_max_body_size 50M;

    proxy_http_version 1.1;
    proxy_connect_timeout 10s;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;

    location / {
        proxy_pass http://127.0.0.1:@PANEL_PORT@;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        # WebSocket Upgrade for the terminal + realtime telemetry
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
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
    # ---------------- pre-flight: nothing has been changed yet ----------------
    if ! have nginx; then
        info "nginx missing — installing (apt-get)"
        apt_install nginx || true
    fi
    if ! have nginx; then
        die "domain mode: nginx could not be installed — cannot front the panel; NOTHING was changed"
    fi
    if ! grep -qs 'include /etc/nginx/sites-enabled' /etc/nginx/nginx.conf; then
        warn "this nginx.conf does not include /etc/nginx/sites-enabled — the vhost below may never load (non-Debian layout?)"
    fi

    local cert_dir="/etc/letsencrypt/live/$DOMAIN"
    local have_cert=0
    if [[ -s "$cert_dir/fullchain.pem" && -s "$cert_dir/privkey.pem" ]]; then have_cert=1; fi

    # snapshot OUR OWN nginx files (never anyone else's) for the rollback path
    local snap; snap="$(mktemp -d -t quantum-nginx-snap.XXXXXX)"
    local had_vhost=0 had_catch=0
    if [[ -e "$NGINX_SITE" ]]; then had_vhost=1; cp -a "$NGINX_SITE" "$snap/vhost"; fi
    if [[ -e "$CATCHALL_SITE" ]]; then had_catch=1; cp -a "$CATCHALL_SITE" "$snap/catchall"; fi

    # ---------------- webroot + vhost (phase 1 or full) + symlink ----------------
    mkdir -p "$ACME_WEBROOT" /etc/nginx/sites-available /etc/nginx/sites-enabled
    chown www-data:www-data "$ACME_WEBROOT" 2>/dev/null || true
    chmod 755 "$ACME_WEBROOT" 2>/dev/null || true

    if [[ $have_cert -eq 1 ]]; then
        emit_vhost 2 | q_write "$NGINX_SITE" 0644 || die "could not write $NGINX_SITE"
    else
        emit_vhost 1 | q_write "$NGINX_SITE" 0644 || die "could not write $NGINX_SITE"
    fi
    ln -sfn "$NGINX_SITE" "$NGINX_ENABLED"

    # catch-all: ONLY when no other config declares default_server (checked
    # first — the stock Debian site declares one, and duplicates are fatal).
    # NOTE the capital -R: sites-enabled/ entries are SYMLINKS and plain -r
    # would never see through them (found live in the container test: the
    # catchall collided with the stock default site and nginx -t caught it).
    if grep -Rls 'default_server' /etc/nginx/sites-enabled/ /etc/nginx/conf.d/ 2>/dev/null \
        | grep -v 'quantum-panel' >/dev/null 2>&1; then
        info "catch-all skipped: another config already declares default_server (additive-only)"
    else
        emit_catchall | q_write "$CATCHALL_SITE" 0644 || die "could not write $CATCHALL_SITE"
        ln -sfn "$CATCHALL_SITE" "$CATCHALL_ENABLED"
        info "catch-all deployed (unknown Host → 444, unknown SNI → ssl_reject_handshake)"
    fi

    # ---------------- nginx -t gate + rollback ----------------
    if ! nginx_test_config; then
        warn "nginx -t FAILED — restoring OUR files; your pre-existing nginx config is left intact"
        if [[ $had_vhost -eq 1 ]]; then
            cp -a "$snap/vhost" "$NGINX_SITE"
            ln -sfn "$NGINX_SITE" "$NGINX_ENABLED"
        else
            rm -f "$NGINX_SITE" "$NGINX_ENABLED"
        fi
        if [[ $had_catch -eq 1 ]]; then
            cp -a "$snap/catchall" "$CATCHALL_SITE"
            ln -sfn "$CATCHALL_SITE" "$CATCHALL_ENABLED"
        else
            rm -f "$CATCHALL_SITE" "$CATCHALL_ENABLED"
        fi
        nginx_test_config || warn "nginx -t STILL fails after rollback — the conflict is OUTSIDE this installer's files (check: nginx -t; ls -l /etc/nginx/sites-enabled/)"
        rm -rf "$snap"
        die "domain mode aborted: the nginx configuration does not validate; nothing is served from our side"
    fi

    # ---------------- start-or-reload (NEVER restart a running nginx) --------
    trun 15 systemctl enable nginx >/dev/null 2>&1 || true
    if trun 15 systemctl is-active --quiet nginx; then
        trun 15 systemctl reload nginx >/dev/null 2>&1 \
            || warn "systemctl reload nginx failed — check: systemctl status nginx; nginx -t"
    else
        if ! trun 30 systemctl start nginx; then
            warn "nginx could not be started — rolling back OUR files"
            if [[ $had_vhost -eq 1 ]]; then
                cp -a "$snap/vhost" "$NGINX_SITE"; ln -sfn "$NGINX_SITE" "$NGINX_ENABLED"
            else
                rm -f "$NGINX_SITE" "$NGINX_ENABLED"
            fi
            if [[ $had_catch -eq 1 ]]; then
                cp -a "$snap/catchall" "$CATCHALL_SITE"; ln -sfn "$CATCHALL_SITE" "$CATCHALL_ENABLED"
            else
                rm -f "$CATCHALL_SITE" "$CATCHALL_ENABLED"
            fi
            rm -rf "$snap"
            die "domain mode aborted: nginx would not start; the pre-existing configuration is restored"
        fi
        info "nginx started with our vhost"
    fi

    # ---------------- ACME issuance (fail soft on failure) ----------------
    if ! have certbot; then
        info "certbot missing — installing (apt-get; NOT the certbot-nginx plugin — it rewrites vhosts it does not own)"
        apt_install certbot || true
    fi
    if ! have certbot; then
        warn "certbot unavailable — NO certificate issued. The panel stays reachable in IP mode: https://<host-ip>:${TLS_PORT}"
        warn "install certbot (apt-get install -y certbot) and re-run the installer with --domain $DOMAIN"
        rm -rf "$snap"
        return 1
    fi
    if [[ $have_cert -eq 1 ]]; then
        info "certificate for $DOMAIN already present — skipping issuance"
    else
        info "issuing the ACME certificate for $DOMAIN (webroot $ACME_WEBROOT)"
        local cb_out cb_rc
        cb_out="$(trun 240 certbot certonly --webroot -w "$ACME_WEBROOT" -d "$DOMAIN" \
            --non-interactive --agree-tos -m "admin@$DOMAIN" --keep-until-expiring 2>&1)" && cb_rc=0 || cb_rc=$?
        if [[ $cb_rc -ne 0 ]]; then
            warn "certbot FAILED (exit $cb_rc) — exact output:"
            while IFS= read -r l; do warn "certbot: $l"; done <<< "$cb_out"
            warn "NO certificate issued. The panel stays reachable in IP mode: https://<host-ip>:${TLS_PORT}"
            warn "fix DNS (an A/AAAA record for $DOMAIN must reach this host on port 80) and re-run with --domain $DOMAIN"
            rm -rf "$snap"
            return 1
        fi
        info "certificate issued for $DOMAIN"
    fi

    # renewal conf must keep the webroot authenticator (certbot writes it)
    local renew_conf="/etc/letsencrypt/renewal/$DOMAIN.conf"
    if [[ -f "$renew_conf" ]] && grep -q 'authenticator = webroot' "$renew_conf"; then
        info "renewal config keeps the webroot authenticator ($renew_conf)"
    else
        warn "renewal config missing or not webroot-based ($renew_conf) — renewals may fail; check: certbot certificates"
    fi
    # deploy hook: certbot runs it after EVERY renewal (reload-only, never restart)
    q_write "$RENEW_HOOK" 0755 <<'HOOK'
#!/bin/sh
# quantum-panel: reload (never restart) nginx after a certificate renewal
systemctl reload nginx >/dev/null 2>&1 || nginx -s reload >/dev/null 2>&1 || true
HOOK
    info "renewal deploy hook installed: $RENEW_HOOK"

    # ---------------- TLS server block (cert now exists) ----------------
    emit_vhost 2 | q_write "$NGINX_SITE" 0644 || die "could not write $NGINX_SITE"
    if ! nginx_test_config; then
        warn "nginx -t FAILED after adding the TLS server block — restoring the port-80-only vhost"
        emit_vhost 1 | q_write "$NGINX_SITE" 0644 || true
        nginx_test_config || warn "nginx -t STILL fails after rollback — conflict outside our files"
        trun 15 systemctl reload nginx >/dev/null 2>&1 || true
        rm -rf "$snap"
        die "domain mode aborted: the TLS vhost does not validate; the port-80-only vhost is restored"
    fi
    trun 15 systemctl reload nginx >/dev/null 2>&1 \
        || warn "systemctl reload nginx failed — run manually: systemctl reload nginx"
    info "vhost live: http://$DOMAIN/ → https, https://$DOMAIN/ → 127.0.0.1:${PORT} (panel)"

    # ---------------- firewall: 80 + 443, additive + tagged ----------------
    fw_allow_tag "80/tcp" "quantum:installer:panel-http"
    fw_allow_tag "443/tcp" "quantum:installer:panel-https"

    # ---------------- bind the panel to loopback (nginx fronts it) --------
    if [[ -f "${PANEL_DIR}/panel.json" ]] && have python3; then
        local cur
        cur="$(GRE_PANEL_DIR="$PANEL_DIR" trun 10 python3 -c 'import json,os; print(json.load(open(os.path.join(os.environ["GRE_PANEL_DIR"],"panel.json"))).get("bind_host",""))' 2>/dev/null || true)"
        if [[ "$cur" == "127.0.0.1" ]]; then
            info "panel.json already binds 127.0.0.1"
        else
            q_backup_file "${PANEL_DIR}/panel.json"
            if GRE_PANEL_DIR="$PANEL_DIR" trun 20 python3 - <<'PY' >/dev/null 2>&1; then
import json, os
p = os.path.join(os.environ["GRE_PANEL_DIR"], "panel.json")
cfg = json.load(open(p))
cfg["bind_host"] = "127.0.0.1"
json.dump(cfg, open(p, "w"), indent=2)
PY
                BIND_CHANGED=1
                info "panel.json bind_host=127.0.0.1 — the panel now binds loopback only (nginx fronts it)"
            else
                warn "could not set panel.json bind_host — the panel keeps its public bind (defense-in-depth skipped; nginx still fronts the panel)"
            fi
        fi
    else
        warn "panel.json or python3 unavailable — bind_host not set (nginx still fronts the panel)"
    fi

    # ---------------- TRUSTED_PROXY_IPS via a systemd drop-in ----------------
    local dropdir; dropdir="$(dirname "$TRUSTED_PROXY_DROPIN")"
    mkdir -p "$dropdir"
    if [[ -f "$TRUSTED_PROXY_DROPIN" ]] \
        && [[ "$(cat "$TRUSTED_PROXY_DROPIN" 2>/dev/null)" == "[Service]
Environment=TRUSTED_PROXY_IPS=127.0.0.1" ]]; then
        info "trusted-proxy drop-in already current"
    else
        q_write "$TRUSTED_PROXY_DROPIN" 0644 <<'DROP'
[Service]
Environment=TRUSTED_PROXY_IPS=127.0.0.1
DROP
        DROPIN_CHANGED=1
        info "TRUSTED_PROXY_IPS=127.0.0.1 set via $TRUSTED_PROXY_DROPIN (the panel trusts only the local proxy for X-Forwarded-*)"
    fi
    trun 15 systemctl daemon-reload >/dev/null 2>&1 || true

    rm -rf "$snap"
    return 0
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
        warn "ufw installed but inactive — the OS firewall is not filtering the panel port; nothing was added (this installer never enables ufw). If the panel is unreachable from your BROWSER, the blocker is at the PROVIDER level (e.g. Hetzner Console → your server → Firewalls): allow TCP ${spec%%/*} (and 80+443 in --domain mode)"
        return 0
    fi
    if trun 15 ufw status 2>/dev/null | grep -q "${spec}"; then
        info "ufw already allows ${spec}"
        return 0
    fi
    if trun 30 ufw allow "$spec" comment "$tag" >/dev/null 2>&1; then
        info "ufw allow ${spec} (tagged $tag)"
    else
        warn "ufw allow ${spec} failed — open it manually"
    fi
    return 0
}

firewall_step() {
    if [[ $DOMAIN_OK -eq 1 ]]; then
        # the panel binds loopback; nginx fronts 80/443 publicly
        fw_allow_tag "80/tcp" "quantum:installer:panel-http"
        fw_allow_tag "443/tcp" "quantum:installer:panel-https"
        return 0
    fi
    fw_allow_tag "${TLS_PORT}/tcp" "quantum:installer:panel"
    return 0
}

# ---------------------------------------------------------------------------
# Start + verify
# ---------------------------------------------------------------------------
start_service() {
    [[ $NO_START -eq 1 ]] && { info "--no-start: not enabling (systemctl enable --now quantum-panel)"; return 0; }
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
        info "panel service config changed this run — restarting the already-active service"
        trun 30 systemctl restart quantum-panel.service
    fi
    trun 30 systemctl enable --now quantum-panel.service >/dev/null
    sleep 2
    if ! trun 15 systemctl is-active --quiet quantum-panel.service; then
        warn "service failed — rolling the binary back if we replaced it"
        [[ -f "${BIN}.bak" ]] && { cp -a "${BIN}.bak" "$BIN"; trun 15 systemctl restart quantum-panel.service || true; }
        die "quantum-panel.service failed to start; journal: journalctl -u quantum-panel -n 50"
    fi
    info "quantum-panel.service active"
}

verify() {
    local ok=1
    trun 15 systemctl is-active --quiet quantum-panel.service || { warn "service inactive"; ok=0; }
    # The TLS listener may take a moment; probe the declared port.
    # Domain mode (cert OK): the panel binds LOOPBACK and nginx fronts 443,
    # so the meaningful probes are the loopback HTTP port + nginx on 443.
    local probe=0 probe_port="$TLS_PORT"
    if [[ $DOMAIN_OK -eq 1 ]]; then probe_port="$PORT"; fi
    local _attempt
    for _attempt in 1 2 3 4 5; do
        if trun 6 bash -c "exec 3<>/dev/tcp/127.0.0.1/${probe_port}" 2>/dev/null; then probe=1; break; fi
        sleep 1
    done
    if [[ $probe -eq 1 ]]; then
        if [[ $DOMAIN_OK -eq 1 ]]; then
            info "panel HTTP port ${probe_port} answers locally (loopback bind, behind nginx)"
        else
            info "panel port ${probe_port} answers locally"
        fi
    else
        warn "panel port ${probe_port} does not answer yet"
        ok=0
    fi
    if [[ $DOMAIN_OK -eq 1 ]]; then
        local ngx=0
        for _attempt in 1 2 3; do
            if trun 6 bash -c "exec 3<>/dev/tcp/127.0.0.1/443" 2>/dev/null; then ngx=1; break; fi
            sleep 1
        done
        if [[ $ngx -eq 1 ]]; then
            info "nginx answers on 443 (https://$DOMAIN/)"
        else
            warn "nginx 443 does not answer yet — check: systemctl status nginx; nginx -t"
            ok=0
        fi
    fi
    [[ $ok -eq 1 ]] && info "VERIFY: OK" || { warn "VERIFY: problems above"; return 1; }

    # Field feedback (alpha.1 real server): VERIFY OK alone does not prove the
    # panel is reachable from OUTSIDE — prove the actual bind here and print
    # the EXACT login URL(s), so an unreachable browser reads as the PROVIDER
    # cloud firewall, not as "the installer is broken".
    print_access_proof
    return 0
}

# Reachability proof + exact URLs — additive OUTPUT only: never enables or
# changes anything, never fails (every probe is trun-bounded and tolerated
# absent), so it cannot alter verify()'s outcome.
print_access_proof() {
    # (a) the real listener lines — the honest proof of the public bind
    if have ss; then
        local listeners=""
        listeners="$(trun 10 ss -tlnp 2>/dev/null | grep -E ":${TLS_PORT}|:${PORT}" || true)"
        if [[ -n "$listeners" ]]; then
            info "listening now (the actual bind):"
            printf '%s\n' "$listeners" | sed 's/^/    /'
        else
            info "no listener on :${TLS_PORT}/:${PORT} visible to ss yet"
        fi
    fi
    # (b) the exact login URL: the primary IP of the WAN interface, falling
    # back to the literal <host> placeholder when detection fails (never an
    # invented address)
    local wan primary_ip="" bp=""
    wan="$(detect_wan_iface)"
    if [[ -n "$wan" ]]; then
        primary_ip="$(trun 10 ip -4 addr show "$wan" 2>/dev/null | awk '/inet /{print $2; exit}' || true)"
        primary_ip="${primary_ip%%/*}"
    fi
    [[ -n "$primary_ip" ]] || primary_ip="<host>"
    read_panel_base
    local bp="" final_url=""
    [[ -n "$PANEL_BASE" ]] && bp="/${PANEL_BASE#/}"
    if [[ $DOMAIN_OK -eq 1 ]]; then
        # the panel binds loopback only — the domain URL is the ONE that works
        final_url="https://$DOMAIN${bp}/"
        info "login URL: ${final_url}"
        info "unreachable from your BROWSER → the PROVIDER cloud firewall (Hetzner Console → your server → Firewalls) must allow TCP 80+443"
    else
        final_url="https://${primary_ip}:${TLS_PORT}${bp}/"
        info "login URL: ${final_url}"
        info "TLS certificate is SELF-SIGNED — accept the browser warning, or re-run with --domain <fqdn> for a real ACME certificate"
        info "unreachable from your BROWSER → the PROVIDER cloud firewall (Hetzner Console → your server → Firewalls) must allow TCP ${TLS_PORT}"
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
    "$BIN" version 2>/dev/null || true
    trun 15 systemctl is-active quantum-panel.service 2>/dev/null || true
    if [[ -f "$UNIT" ]] && grep -q "ProtectSystem=strict" "$UNIT"; then
        info "hardened unit present"
    else
        warn "unit missing or not hardened"
    fi
    if [[ -e "$NGINX_ENABLED" ]]; then
        info "domain mode: nginx vhost present ($NGINX_ENABLED)"
    fi
    verify || true
    exit 0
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
    src="$(mktemp -t quantum-verify.XXXXXX)"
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
# phase 14 prereqs for the panel host: time sync check
panel_prereq_step() {
    if systemctl is-active --quiet chrony 2>/dev/null || systemctl is-active --quiet chronyd 2>/dev/null; then
        info "time sync: chrony active"
    elif systemctl is-active --quiet systemd-timesyncd 2>/dev/null; then
        info "time sync: systemd-timesyncd active"
    else
        warn "no active time sync — TLS and tokens need a sane clock"
    fi
}

panel_uninstall() {
    info "uninstalling quantum-panel — FULL removal (Let's Encrypt SSL: $([[ $PURGE_SSL -eq 1 ]] && echo DELETE || echo KEEP))"
    # Which domain's Let's Encrypt certificate is ours? Read it from OUR
    # vhost BEFORE the files are removed (fallback: a renewal conf using our
    # ACME webroot). Never guess across foreign certificates.
    local le_domain="" rc
    if [[ -f "$NGINX_SITE" ]]; then
        le_domain="$(awk '/^[[:space:]]*server_name/{gsub(/;/,"",$2); print $2; exit}' "$NGINX_SITE" 2>/dev/null || true)"
    fi
    if [[ -z "$le_domain" ]]; then
        for rc in /etc/letsencrypt/renewal/*.conf; do
            [[ -f "$rc" ]] || continue
            if grep -q "webroot_path = ${ACME_WEBROOT}" "$rc" 2>/dev/null; then
                le_domain="$(basename "$rc" .conf)"; break
            fi
        done
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now quantum-panel.service 2>/dev/null || true
        systemctl disable --now quantum-tuner.service 2>/dev/null || true
    fi
    for f in "$UNIT" "$BIN" "${BIN}.bak" "${BIN}.new"; do
        [[ -f "$f" ]] && { rm -f "$f" && info "removed $f"; }
    done
    # the firewall rules Quantum created: the panel unit-tagged nft set
    if command -v nft >/dev/null 2>&1; then
        nft list tables 2>/dev/null | grep -q "quantum-panel" && { nft delete table "quantum-panel" 2>/dev/null && info "removed the quantum-panel nft table"; } || true
    fi
    # additive files this installer may have created (phase59): every name is
    # quantum-tagged; the operator's own nginx sites/sysctls are never touched
    local ours
    for ours in \
        "$NGINX_ENABLED" "$NGINX_SITE" \
        "$CATCHALL_ENABLED" "$CATCHALL_SITE" \
        "$TRUSTED_PROXY_DROPIN" \
        "$SYSCTL_CONF" "$SYSCTL_SWAP_CONF" \
        "$MODULES_CONF" \
        "$TUNER_UNIT" "$TUNER_SCRIPT" \
        "$F2B_JAIL" \
        "$RENEW_HOOK" \
        /usr/local/bin/quantum \
        /usr/local/share/ca-certificates/quantum-panel-selfsigned.crt; do
        if [[ -e "$ours" ]]; then rm -f "$ours" && info "removed $ours"; fi
    done
    rmdir "$(dirname "$TRUSTED_PROXY_DROPIN")" 2>/dev/null || true
    # the self-signed cert was also published into the host trust store —
    # refresh it so no dangling anchor remains (bounded, fail-soft)
    if have update-ca-certificates; then trun 30 update-ca-certificates >/dev/null 2>&1 || true; fi
    if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload 2>/dev/null || true; fi
    # FULL purge (human order 2026-11-30): config, credentials, self-signed
    # TLS, database and the stored installer copy all go — no data kept.
    for d in "$PANEL_DIR" "$STATE_DIR"; do
        [[ -d "$d" ]] && { rm -rf "$d" && info "purged $d"; }
    done
    # the swapfile is ours by name: remove it + its fstab entry
    if [[ -e "$SWAP_FILE" ]] || grep -qs "$SWAP_FILE" /etc/fstab 2>/dev/null; then
        swapoff "$SWAP_FILE" 2>/dev/null || true
        rm -f "$SWAP_FILE"
        q_backup_file /etc/fstab
        sed -i '\|^'"$SWAP_FILE"'[[:space:]]|d' /etc/fstab 2>/dev/null || true
        info "removed $SWAP_FILE + its fstab entry"
    fi
    id "$PANEL_USER" >/dev/null 2>&1 && { userdel "$PANEL_USER" 2>/dev/null && info "removed the $PANEL_USER user"; } || true
    rmdir "$ACME_WEBROOT" 2>/dev/null || true   # only when empty — never force
    # SSL: Let's Encrypt issuance is RATE-LIMITED, so certificates are KEPT
    # unless the operator explicitly asked (--purge-ssl / menu answer y).
    # The account state under /etc/letsencrypt/accounts is never touched.
    if [[ $PURGE_SSL -eq 1 ]]; then
        if [[ -n "$le_domain" ]]; then
            if have certbot && trun 60 certbot delete --cert-name "$le_domain" --non-interactive >/dev/null 2>&1; then
                info "SSL deleted: certbot removed the certificate for $le_domain"
            else
                rm -rf "/etc/letsencrypt/live/$le_domain" "/etc/letsencrypt/archive/$le_domain"
                rm -f "/etc/letsencrypt/renewal/$le_domain.conf"
                info "SSL deleted: live/archive/renewal for $le_domain removed (certbot path unavailable)"
            fi
        else
            warn "SSL delete requested but no Quantum domain found (vhost/renewal conf) — /etc/letsencrypt left alone"
        fi
    else
        info "SSL KEPT: Let's Encrypt certificates under /etc/letsencrypt remain (rate-limited issuance); delete later with: certbot delete --cert-name <domain>"
    fi
    rm -f /var/log/quantum-panel-install.log 2>/dev/null || true
    info "uninstall complete — panel fully removed; other software (incl. foreign nginx sites) was not touched"
}

# --upgrade: keep panel.json/data, replace the binary, rollback if the
# service fails to start within 8 seconds.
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
        if install -m 0755 "${bdir}/quantum" /usr/local/bin/quantum 2>/dev/null; then
            info "management console installed: /usr/local/bin/quantum (try: quantum)"
        else
            warn "could not install the quantum console (continuing)"
        fi
    else
        warn "bundle lacks the quantum console — skipping it (update the bundle)"
    fi
    mkdir -p "$PANEL_DIR" 2>/dev/null || true
    if install -m 0755 "$0" "${PANEL_DIR}/install-panel.sh" 2>/dev/null; then
        info "installer stored at ${PANEL_DIR}/install-panel.sh (the console's options 5/6 use it)"
    else
        warn "could not store the installer copy (continuing)"
    fi
}

panel_upgrade() {
    [[ -x "$BIN" ]] || die "--upgrade: no existing install at $BIN (run the plain installer first)"
    info "upgrading quantum-panel — panel.json, credentials and data are KEPT"
    # one fetch (the old code fetched twice and then hashed a file the shell
    # had already removed)
    local tmp; tmp="$(mktemp -t quantum-panel-up.XXXXXX)"
    fetch_binary "$tmp"
    local new; new="$(sha256sum "$tmp" | awk '{print $1}')"
    [[ -n "$new" ]] || { rm -f "$tmp"; die "cannot hash the fetched binary"; }
    cp -a "$BIN" "${BIN}.bak"
    install -m 0755 "$tmp" "${BIN}.new" && mv -f "${BIN}.new" "$BIN"
    rm -f "$tmp"
    # RUNBOOK-FIXES 31: hash-verify the INSTALLED binary against the source
    local li
    li="$(sha256sum "$BIN" 2>/dev/null | awk '{print $1}')"
    [[ "$li" == "$new" ]] || die "installed-binary hash mismatch (RUNBOOK-FIXES 31): $li != $new"
    info "installed-binary hash verified"
    management_cli_step
    if command -v systemctl >/dev/null 2>&1; then
        systemctl restart quantum-panel.service 2>/dev/null || true
        local waited=0
        while ! systemctl is-active --quiet quantum-panel.service 2>/dev/null; do
            waited=$((waited+1)); sleep 1
            [[ $waited -ge 8 ]] && { warn "service failed to start within 8s — rolling back"; cp -a /usr/local/bin/quantum-panel.bak /usr/local/bin/quantum-panel; systemctl restart quantum-panel.service 2>/dev/null || true; die "upgrade rolled back"; }
        done
        info "upgrade complete: service restarted and active"
    fi
    exit 0
}

print_final_notes() {
    read_panel_base
    local bp=""
    [[ -n "$PANEL_BASE" ]] && bp="/${PANEL_BASE#/}"
    if [[ $DOMAIN_OK -eq 1 ]]; then
        quantum_fx 1
        print_success
        info "done. Login over https://$DOMAIN${bp}/ — nginx fronts the panel (loopback-only bind);"
        info "agents enroll against https://$DOMAIN (port 443). The old https://<ip>:${TLS_PORT} URL is no longer reachable from outside."
    else
        quantum_fx 1
        print_success
        info "done. Login over https://<host>:${TLS_PORT}${bp}/ — the panel is management-only;"
        info "agents enroll with install-agent.sh against this URL."
    fi
    [[ -n "$PANEL_BASE" ]] && info "(the '/${PANEL_BASE}' base path is the panel's own random security path — it is normal; the full URL is saved at ${PANEL_DIR}/initial-login-url)"
    cat <<'NOTES'

Manual hardening recommendations (NOT applied by this installer — decide deliberately):
  * SSH keys: add your public key, PROVE the key login works from a second
    session, THEN set PasswordAuthentication no + KbdInteractiveAuthentication no
    in a /etc/ssh/sshd_config.d/ drop-in (validate with `sshd -t` before reloading).
  * PermitRootLogin no (or prohibit-password) — same drop-in, same care.
  * A dedicated SSH port: change it ONLY after the new door is PROVEN reachable;
    keep the old port listening until then, and update ufw + fail2ban to match.
  * Enable ufw deliberately (default deny incoming) AFTER the SSH door is verified.
  * fail2ban: this install added an sshd jail (systemd backend, port = ssh) —
    check with: fail2ban-client status sshd
NOTES
    return 0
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

menu_domain_prompt() { # rc 0 = DOMAIN set; rc 1 = back to the menu
    local d ip host_ips
    while :; do
        menu_read "  domain (FQDN, e.g. panel.example.com; empty = back): " \
            || die "menu: input ended (EOF) — aborting"
        d="$MENU_REPLY"
        if [[ -z "$d" ]]; then
            info "menu: back"
            return 1
        fi
        local nd
        nd="$(panel_domain_normalize "$d")" \
            || { warn "menu: '${d}' is not a valid FQDN — expected like panel.example.com"; continue; }
        d="$nd"
        # DNS pre-check: ACME issuance fails for a name that does not resolve
        # to THIS host — say so loudly BEFORE the install starts
        host_ips="$(trun 10 hostname -I 2>/dev/null || true)"
        if have getent; then
            ip="$(trun 10 getent hosts "$d" 2>/dev/null | awk '{print $1; exit}' || true)"
            if [[ -z "$ip" ]]; then
                warn "menu: DNS — '${d}' does not resolve yet; Let's Encrypt (ACME) WILL FAIL until its A/AAAA record points at this server"
                menu_confirm "  continue with '${d}' anyway? [y/N]: " || { info "menu: back to the domain prompt"; continue; }
            elif ! printf ' %s ' "${host_ips:-}" | grep -qF " ${ip} "; then
                warn "menu: DNS — '${d}' resolves to ${ip}, which is NOT one of this host's addresses (${host_ips:-unknown}); Let's Encrypt (ACME) WILL FAIL"
                menu_confirm "  continue with '${d}' anyway? [y/N]: " || { info "menu: back to the domain prompt"; continue; }
            fi
        else
            warn "menu: getent unavailable — DNS pre-check skipped (ACME may fail if DNS is wrong)"
        fi
        DOMAIN="$d"
        info "menu: domain mode selected — ${DOMAIN} (nginx + Let's Encrypt on 443)"
        return 0
    done
}

run_menu() { # sets UNINSTALL/PURGE_SSL/UPGRADE/DOMAIN; rc 1 = default quick install
    # colors only on a real terminal — FORCE_MENU test runs stay greppable.
    # Every button gets its OWN color (human order 2026-11-30: the menu must
    # not look lifeless): install=green, uninstall=red, upgrade=yellow, exit=dim.
    local c_box="" c_hi="" c_off="" c_inst="" c_unin="" c_upgr="" c_exit="" rb=""
    if [[ -t 1 ]]; then
        c_box=$'\e[1;36m' c_hi=$'\e[1;32m' c_off=$'\e[0m'
        c_inst=$'\e[1;32m' c_unin=$'\e[1;31m' c_upgr=$'\e[1;33m' c_exit=$'\e[2m'
    fi
    local installed=0 iver="" default_choice=1 choice=""
    if [[ -f "$UNIT" || -x "$BIN" ]]; then
        installed=1
        iver="$(trun 10 "$BIN" version 2>/dev/null | head -1 || true)"
        default_choice=3
    fi
    printf -v rb '─%.0s' {1..64}
    local hdr="  QUANTUM PANEL INSTALLER  ${SCRIPT_VERSION}"
    printf '%s┌%s┐%s\n' "$c_box" "$rb" "$c_off"
    printf '%s│%s%*s│%s\n' "$c_box" "$hdr" $(( 64 - ${#hdr} )) '' "$c_off"
    printf '%s└%s┘%s\n' "$c_box" "$rb" "$c_off"
    while :; do
        if [[ $installed -eq 1 ]]; then
            printf '%s  already installed: %s%s\n' "$c_hi" "${iver:-version unknown}" "$c_off"
        fi
        printf "  %s[1]%s %sInstall panel%s\n" "$c_inst" "$c_off" "$c_inst" "$c_off"
        printf "  %s[2]%s %sUninstall%s\n" "$c_unin" "$c_off" "$c_unin" "$c_off"
        printf "  %s[3]%s %sUpgrade (existing install)%s\n" "$c_upgr" "$c_off" "$c_upgr" "$c_off"
        printf "  %s[0]%s %sExit%s\n" "$c_exit" "$c_off" "$c_exit" "$c_off"
        if ! menu_read "  choose [default ${default_choice}]: "; then
            if [[ ${QUANTUM_FORCE_MENU:-0} == 1 ]]; then
                info "no TTY — running quick install; use --domain <fqdn> or run in a terminal for the menu"
                return 1
            fi
            die "menu: input ended (EOF) — aborting"
        fi
        choice="$MENU_REPLY"
        [[ -z "$choice" ]] && choice="$default_choice"
        case "$choice" in
            1) if menu_domain_prompt; then quantum_fx 2; return 0; fi ;;
            2) UNINSTALL=1
               # full removal is the ONLY uninstall behavior (human order
               # 2026-11-30); the single question is about the rate-limited
               # Let's Encrypt SSL — default N = keep the certificates
               if menu_confirm "  delete the SSL certificates too (Let's Encrypt)? [y/N]: "; then PURGE_SSL=1; fi
               info "menu: uninstall selected (full removal; SSL $([[ $PURGE_SSL -eq 1 ]] && echo DELETED || echo KEPT))"; return 0 ;;
            3) if [[ $installed -eq 1 ]]; then
                   info "menu: upgrade selected"; UPGRADE=1; quantum_fx 2; return 0
               else
                   warn "menu: no existing install — pick 1 (domain install)"
               fi ;;
            0) info "menu: exit"; exit 0 ;;
            *) warn "menu: unknown choice '${choice}' — pick 0-3" ;;
        esac
    done
}

# Menu gate: a flag-less run OR an explicit --menu opens the menu; a real TTY
# (stdin, or an OPENABLE /dev/tty — the -r test alone lies inside containers)
# or QUANTUM_FORCE_MENU=1 is required. Every other flag — CI, curl-pipes
# without a terminal — runs the deterministic non-interactive path as before.
# The menu opens for a flag-less run OR an explicit --menu — the GitHub
# one-liner wrapper ALWAYS passes --binary/--checksum (its own plumbing), so
# ORIG_ARGC alone can never open the menu on that path (alpha.2 field bug:
# the human got the silent quick install instead of the menu). The wrapper
# now appends --menu when it runs interactively with no operator flags.
if [[ ${ORIG_ARGC} -eq 0 || $MENU_REQUESTED -eq 1 ]]; then
    if [[ ${QUANTUM_FORCE_MENU:-0} == 1 || -t 0 ]] || (exec 3<>/dev/tty) 2>/dev/null; then
        run_menu || true   # rc 1 = no menu answer → default quick install
    else
        info "no TTY — running quick install; use --domain <fqdn> or run in a terminal for the menu"
    fi
fi

# Persistent install log (audit P2 #2): everything the installer says is
# also appended here, so a failed run survives the terminal scroll. 0600 —
# the output contains the UI base path (an obscurity secret) and URLs.
INSTALL_LOG="/var/log/quantum-panel-install.log"
if [[ $EUID -eq 0 ]]; then
    umask 077; : > "$INSTALL_LOG" 2>/dev/null || INSTALL_LOG=""; umask 022
    if [[ -n "$INSTALL_LOG" ]]; then
        exec > >(tee -a "$INSTALL_LOG") 2>&1
        info "install log: $INSTALL_LOG"
    fi
fi

if [[ $UNINSTALL -eq 1 ]]; then need_root; panel_uninstall; exit 0; fi
if [[ $UPGRADE -eq 1 ]]; then need_root; panel_upgrade; fi
need_root
if [[ $CHECK_ONLY -eq 1 ]]; then
    need_systemd
    check_install
fi
info "installing quantum-panel (arch $(arch_tag), version ${VERSION}; installer ${SCRIPT_VERSION})${DOMAIN:+ — domain mode: $DOMAIN}"
install_binary
management_cli_step
# Binary + checksum verified (fetch_binary dies on mismatch BEFORE this
# point): only NOW do we require systemd for the unit/service work.
need_systemd
panel_prereq_step
create_user
tls_selfsigned_step
credential_step
write_unit
hardening_step
if [[ -n "$DOMAIN" ]]; then
    # domain_step fails soft (rc 1) when issuance fails — the panel stays in
    # IP mode; it dies only when nginx itself cannot serve
    if domain_step; then
        DOMAIN_OK=1
    else
        DOMAIN_OK=0
        warn "continuing in IP mode (panel reachable on https://<host-ip>:${TLS_PORT})"
    fi
fi
if [[ $UNIT_CHANGED -eq 1 || $DROPIN_CHANGED -eq 1 || $BIND_CHANGED -eq 1 ]]; then
    RESTART_PANEL=1
fi
firewall_step
start_service
verify
print_final_notes
