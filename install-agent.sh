#!/usr/bin/env bash
###############################################################################
# install-agent.sh — Quantum agent installer (phase1/hardening rewrite)
#
# Installs quantum-agent on a tunnel server (Iran or Hetzner):
#   1. downloads the SIGNED release bundle and verifies it before anything
#      is installed (see "Release acquisition" below), or installs --binary
#      with an explicit --checksum
#   2. enrolls the endpoint with the panel (token never echoed or logged)
#   3. writes a HARDENED systemd unit (see HARDENING NOTES below)
#   4. applies the conservative initial security profile — the SAFE subset —
#      natively and idempotently:
#        - additive, ownership-tagged firewall allows for the SSH port and
#          every --open port (engine-first when the agent's firewall engine
#          answers; raw tagged ufw otherwise)
#        - the conservative sysctl drop-in (same owned file the hardening
#          module later manages) applied with per-key read-back
#        - persistent journald + active timesync (best effort)
#        - the full conservative Profile JSON written to
#          /etc/quantum-agent/desired/hardening-profile.json for the panel
#          to converge on; `quantum-agent hardening apply` is attempted and
#          its absence tolerated (the CLI lands with protocol v2 wiring)
#   5. verifies: service active, enrolled, SSH banner still answering
#
# SAFE-APPLY discipline (this installer never locks you out):
#   - the SSH door is opened and VERIFIED (real SSH banner on 127.0.0.1)
#     BEFORE any firewall policy change;
#   - firewall changes are additive and tagged; never reset/flush/disable;
#   - enabling ufw happens ONLY with the explicit --enable-firewall flag,
#     and only after the SSH allow + banner verification succeeded
#     (installer-safety rule: the enable decision belongs to the operator);
#   - SSH server config is NOT touched at all: key-only, root-login policy
#     and port moves are panel desired-state items applied by the
#     hardening module with its rollback timer — never by an installer.
#
# Usage — one command, no root shell and no prepared download:
#   bash <(curl -fsSL https://raw.githubusercontent.com/Dark-modem/quantum-agent/main/install-agent.sh) \
#        --server https://<panel-host>[:7443]/<base> --token TOKEN
#
# Run as a normal user: the script takes sudo itself. The panel's "Add
# agent" dialog prints this command with its own address and a fresh token.
# Downloaded-first form, and every option:
#   bash install-agent.sh --server https://<panel-host>[:7443]/<base> \
#        (--token-file FILE | --token TOKEN | QUANTUM_ENROLL_TOKEN env) \
#        [--name NAME] [--role iran|foreign] \
#        [--version latest|dev|vX.Y.Z] [--dev|--dev-build] [--binary FILE [--checksum SHA256]] \
#        [--ca-file FILE] \
#        [--ssh-port N] [--open PORT[/tcp|/udp]]... [--enable-firewall] \
#        [--with-fail2ban] [--no-start] [--check] [--yes]
#        [--upgrade] [--uninstall [--purge]] [--unpin [--server URL] [--ca-file FILE]] \
#        [--verify-only] [--script-version]
#
# Release acquisition (publication rule of 2026-12-06 — three states):
#   - a plain install takes the version meant to go out: the release marked
#     Latest, or — until there is one — the newest pre-release of
#     Dark-modem/quantum-panel. main's latest-release.txt names it and the
#     release workflow keeps it current; the public feed and then the API
#     answer when that file is filtered;
#   - a Dev build is never that version. Its tag is v0.0.0-dev.<date>.<sha>
#     and every plain probe skips it; --dev-build (or --version dev) asks for
#     the newest of them, and --version vX.Y.Z pins one release;
#     --dev instead fetches the dev branch's own installer and continues with
#     it (owner's rule 2026-12-08: a script change needs no rebuild);
#   - quantum-bundle-<version>.zip + SHA256SUMS + SHA256SUMS.sig;
#   - the bundle's sha256 against SHA256SUMS, and SHA256SUMS against the
#     ed25519 signature with the release key PINNED in this script (a key
#     downloaded next to the signature would prove nothing);
#   - the agent binary out of the bundle, checked against the bundle's own
#     bin/checksums.txt (covered by the signed bundle hash).
#   A network failure is an error; a bad hash or signature is FATAL. Nothing
#   unverified is ever installed. Offline: run a verified bundle's own
#   install-agent.sh, or pass --binary with --checksum.
#
# Idempotent: every step detects its own previous effect and skips. Re-runs
# upgrade the binary in place (previous binary kept as .bak, restored if
# the service fails to start) and converge the profile.
#
# Exceptions to unit hardening (documented, each is load-bearing):
#   - NoNewPrivileges=yes is set; the agent never needs setuid helpers.
#   - ProtectSystem is NOT used: the agent must write owned drop-ins under
#     /etc (sshd_config.d, sysctl.d, fail2ban jail.d, journald.conf.d) and
#     replace its own binary at /usr/local/bin on `agent.update`. A
#     ProtectSystem=strict + ReadWritePaths allowlist is possible in
#     principle but brittle across engine config dirs (/etc/frp,
#     /etc/backhaul, engine-specific paths); revisit when the engine set
#     is frozen.
#   - ProtectHome=read-only (not yes): SSH-forward carriers may read key
#     material under /root/.ssh.
#   - ProtectKernelTunables is NOT set: netopt/hardening legitimately write
#     /proc/sys.
#   - The service runs as root by design (ufw/sshd/sysctl/systemctl control
#     is the agent's job); a dedicated user would break those operations.
#
# Panel certificate (owner's order 2026-12-06, panels installed without a
# domain): the agent verifies the panel against the system trust store
# before it sends anything. A panel behind a domain carries a public
# certificate. A panel in IP mode carries one from its OWN CA, which this
# host has to trust first — the installer does that, before enrollment:
#   - on the panel's own server it uses /etc/quantum-panel/tls/quantum-ca.crt;
#   - on any other server pass --ca-file FILE (that file, copied from the
#     panel server or downloaded from the panel's TLS page);
#   - a CA is installed only after it is proven to sign THIS panel's
#     certificate, as the one product-owned anchor quantum-panel-ca.crt in
#     the host trust store (update-ca-certificates / update-ca-trust);
#     --uninstall removes it again.
# Without it the installer stops BEFORE the token is used and says so.
#
# Controller pins: at its first verified connection the agent records the
# CERTIFICATE AUTHORITY keys of the panel (root and intermediates — not the
# panel's certificate, which is renewed on a schedule) in
# /etc/quantum-agent/controller-pins.json, and from then on refuses a panel
# whose certificate does not chain through one of them. A renewed
# certificate keeps working. Only a replaced certificate authority is
# refused, and that needs an operator on this host:
#   bash install-agent.sh --unpin
# With --server the panel's certificate is verified first — and its new CA
# trusted with --ca-file — so the new authority is recorded from a connection
# this host has verified. The service is restarted to reconnect at once.
#
# Secrets: the enrollment token is read from --token-file/--token/env, handed
# to the privileged re-run on its command line when the script takes sudo
# itself, passed to the binary via argv once, and never printed, logged or
# stored by this script. No SSH keys are generated, installed or transported
# here.
###############################################################################
set -euo pipefail
export LC_ALL=C
export DEBIAN_FRONTEND=noninteractive

SCRIPT_NAME="install-agent.sh"
# The installer's OWN version — independent of the agent release it installs
# (same contract as install-panel.sh; `--script-version` prints it).
SCRIPT_VERSION="v1.3.6"
REPO="Dark-modem/quantum-agent"
PANEL_REPO="Dark-modem/quantum-panel"   # the release line that ships the signed bundle
SELF_URL="https://raw.githubusercontent.com/${REPO}/main/install-agent.sh"
# The release signing key, pinned. Rotating it needs a new installer version.
SIGNING_KEY='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAX0xZa291c69bx899sfLbQiLHtNoeznuMoDRsKkX/8x0=
-----END PUBLIC KEY-----'
BIN="/usr/local/bin/quantum-agent"
UNIT="/etc/systemd/system/quantum-agent.service"
LEGACY_UNIT="/etc/systemd/system/gre-agent.service"   # pre-rename unit: migrated
                                               # in place on upgrade (see
                                               # migrate_legacy_unit), kept
                                               # readable by the binary's
                                               # resolver until then
AGENT_DIR="/etc/quantum-agent"
STATE_DIR="${AGENT_DIR}/desired"
LOG_TAG="quantum-install-agent"
# The panel's own CA (a panel installed without a domain): where it lives on
# the panel's server, and the ONE anchor file this installer may own in the
# host trust store (Debian family / RHEL family).
LOCAL_PANEL_CA="/etc/quantum-panel/tls/quantum-ca.crt"
CA_ANCHOR_NAME="quantum-panel-ca.crt"
CA_ANCHOR_DIR="/usr/local/share/ca-certificates"
CA_ANCHOR_RHEL_DIR="/etc/pki/ca-trust/source/anchors"

# ---------------------------------------------------------------------------
# Output helpers (no secrets may ever pass through them)
# ---------------------------------------------------------------------------
info()  { printf '[ %s ] %s\n' "$LOG_TAG" "$*"; }
warn()  { printf '[ %s ] WARN: %s\n' "$LOG_TAG" "$*" >&2; }
die()   { printf '[ %s ] ERROR: %s\n' "$LOG_TAG" "$*" >&2; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

# trun bounds EVERY external command (a hung pre-engine binary must never
# wedge the installer; probes 15s, applies 90s, downloads 300s).
trun() { timeout --kill-after=5 "$1" "${@:2}"; }

need_root() { [[ $EUID -eq 0 ]] || die "run as root: sudo bash $SCRIPT_NAME ..."; }
need_systemd() { have systemctl || die "systemd is required (no systemctl)"; }

# download URL DEST — the only network primitive of this script.
# Iran field: mirrors may be FILTERED (packets dropped, not refused) — a
# short connect timeout and one retry so a dead mirror fails fast.
download() {
    if have curl; then trun 300 curl -fsSL --retry 1 --connect-timeout 10 "$1" -o "$2"
    else trun 300 wget -qO "$2" "$1"; fi
}

# ---------------------------------------------------------------------------
# Arguments
# ---------------------------------------------------------------------------
SERVER="" TOKEN="" TOKEN_FILE="" NAME="" ROLE=""
VERSION="latest" BINARY="" CHECKSUM="" CA_FILE=""
DEV_SCRIPT=0   # --dev: fetch the dev branch's own installer and continue with it
CA_STORE_TOOL="" CA_STORE_DIR="" PANEL_TLS_WHY=""
SSH_PORT="" ENABLE_FIREWALL=0 WITH_FAIL2BAN=0 NO_START=0 CHECK_ONLY=0 VERIFY_ONLY=0 ASSUME_YES=0
OPEN_RULES=()
UNINSTALL=0 PURGE=0 UPGRADE=0 UNPIN=0
STAGED_COPY=""   # internal: the private copy this script was re-run from
ORIG_ARGS=("$@")

usage() { sed -n '3,124p' "$0" | grep -E '^#' | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --server)        SERVER="${2:-}"; shift 2;;
        --token)         TOKEN="${2:-}"; shift 2;;
        --token-file)    TOKEN_FILE="${2:-}"; shift 2;;
        --name)          NAME="${2:-}"; shift 2;;
        --role)          ROLE="${2:-}"; shift 2;;
        --version)       VERSION="${2:-}"; shift 2;;
        --dev)           DEV_SCRIPT=1; shift;;   # the dev branch's own installer
        --dev-build)     VERSION="dev"; shift;;   # the newest Dev build (see "Release acquisition")
        --binary)        BINARY="${2:-}"; shift 2;;
        --checksum)      CHECKSUM="${2:-}"; shift 2;;
        --ca-file)       CA_FILE="${2:-}"; shift 2;;
        --ssh-port)      SSH_PORT="${2:-}"; shift 2;;
        --open)          OPEN_RULES+=("${2:-}"); shift 2;;
        --enable-firewall) ENABLE_FIREWALL=1; shift;;
        --with-fail2ban) WITH_FAIL2BAN=1; shift;;
        --no-start)      NO_START=1; shift;;
        --check)         CHECK_ONLY=1; shift;;
        --verify-only)   VERIFY_ONLY=1; shift;;
        --yes)           ASSUME_YES=1; shift;;
        --script-version) printf '%s %s\n' "$SCRIPT_NAME" "$SCRIPT_VERSION"; exit 0;;
        --uninstall)     UNINSTALL=1; shift;;
        --purge)         PURGE=1; UNINSTALL=1; shift;;
        --upgrade)       UPGRADE=1; shift;;
        --unpin)         UNPIN=1; shift;;
        --staged-copy)   STAGED_COPY="${2:-}"; shift 2;;   # internal (see reexec_with_sudo)
        -h|--help)       usage; exit 0;;
        *) die "unknown argument: $1 (see --help)";;
    esac
done

# ---------------------------------------------------------------------------
# --dev: the dev branch's OWN installer (owner's rule 2026-12-08 — a script
# change needs no rebuild, so the dev script is fetched and continued with;
# the release a plain install gets is unchanged). The fetched copy runs
# WITHOUT --dev and QUANTUM_DEV_SCRIPT=1 keeps a second fetch from ever
# starting: a dev installer that is already running simply installs.
# An answer that is not the installer is never run.
# ---------------------------------------------------------------------------
if (( DEV_SCRIPT )); then
    if [[ "${QUANTUM_DEV_SCRIPT:-}" == 1 ]]; then
        info "already the dev branch installer ($SCRIPT_VERSION) — continuing"
    else
        DEV_SH_URL="https://raw.githubusercontent.com/${REPO}/dev/install-agent.sh"
        have curl || have wget || die "cannot fetch the dev branch installer (no curl, no wget)"
        DEV_SELF="$(mktemp -t quantum-agent-dev-install.XXXXXX.sh)" \
            || die "cannot create a temp file for the dev branch installer"
        download "$DEV_SH_URL" "$DEV_SELF" || die "cannot fetch the dev branch installer ($DEV_SH_URL).
  Nothing was changed. Run the plain command for the current release, or --dev-build for a published Dev build."
        grep -Fq 'SCRIPT_NAME="install-agent.sh"' "$DEV_SELF" \
            || die "the answer from $DEV_SH_URL is not the installer (filtered, or the file moved) — nothing was changed"
        DEV_VER="$(sed -n 's/^SCRIPT_VERSION="\(.*\)"$/\1/p' "$DEV_SELF" | head -n1 || true)"
        info "switching to the dev branch installer ${DEV_VER:-(version unknown)}"
        DEV_ARGS=()
        for dev_arg in ${ORIG_ARGS[@]+"${ORIG_ARGS[@]}"}; do
            [[ "$dev_arg" == --dev ]] || DEV_ARGS+=("$dev_arg")
        done
        QUANTUM_DEV_SCRIPT=1 exec bash "$DEV_SELF" ${DEV_ARGS[@]+"${DEV_ARGS[@]}"}
    fi
fi

[[ -n "$SERVER" || $CHECK_ONLY -eq 1 || $VERIFY_ONLY -eq 1 || $UNINSTALL -eq 1 || $UPGRADE -eq 1 || $UNPIN -eq 1 ]] || die "--server is required (or use --check / --verify-only / --uninstall / --upgrade / --unpin)"
if [[ -n "$BINARY" && -z "$CHECKSUM" && -f "${BINARY}.sha256" ]]; then
    CHECKSUM="$(trun 10 awk '{print $1}' "${BINARY}.sha256" 2>/dev/null || true)"
fi
if [[ -n "$BINARY" && -z "$CHECKSUM" ]]; then
    die "--binary requires --checksum SHA256 (or a ${BINARY}.sha256 sidecar)"
fi
if [[ -z "$TOKEN" && -n "$TOKEN_FILE" ]]; then
    [[ -r "$TOKEN_FILE" ]] || die "cannot read --token-file: $TOKEN_FILE"
    TOKEN="$(trun 5 head -c 4096 "$TOKEN_FILE" | tr -d '[:space:]')"
fi
[[ -z "$TOKEN" ]] && TOKEN="${QUANTUM_ENROLL_TOKEN:-}"
for r in "${OPEN_RULES[@]:-}"; do
    [[ -z "$r" ]] && continue
    [[ "$r" =~ ^[0-9]{1,5}/(tcp|udp)$ ]] || die "--open wants PORT/tcp or PORT/udp, got: $r"
done
if [[ -n "$SSH_PORT" ]]; then
    [[ "$SSH_PORT" =~ ^[0-9]{1,5}$ ]] && (( SSH_PORT >= 1 && SSH_PORT <= 65535 )) \
        || die "--ssh-port wants 1-65535"
fi
# A relative --ca-file is resolved now: the privileged re-run is started by
# sudo and must not depend on which directory it inherits.
[[ -n "$CA_FILE" && "$CA_FILE" != /* ]] && CA_FILE="${PWD}/${CA_FILE}"

# ---------------------------------------------------------------------------
# Cleanup: the private copy this script was re-run from, and the bundle
# workspace. The EXIT trap covers every die() and a failed download.
# ---------------------------------------------------------------------------
FETCH_WORK="" VERIFY_TMP=""
cleanup() {
    if [[ -n "$STAGED_COPY" ]]; then
        # Only the private directory staged for this very re-run: one file,
        # then the directory — rmdir refuses anything else inside.
        if [[ "$STAGED_COPY" =~ ^/[^[:space:]]+/quantum-agent-install\.[A-Za-z0-9]+$ ]]; then
            rm -f -- "$STAGED_COPY/install-agent.sh"
            rmdir -- "$STAGED_COPY" 2>/dev/null || true
        fi
    fi
    if [[ -n "$FETCH_WORK" && -d "$FETCH_WORK" ]]; then rm -rf -- "$FETCH_WORK"; fi
    if [[ -n "$VERIFY_TMP" && -f "$VERIFY_TMP" ]]; then rm -f -- "$VERIFY_TMP"; fi
    return 0
}
trap cleanup EXIT
if [[ -n "$STAGED_COPY" && ! "$STAGED_COPY" =~ ^/[^[:space:]]+/quantum-agent-install\.[A-Za-z0-9]+$ ]]; then
    die "refusing --staged-copy: not a directory this installer staged"
fi

# ---------------------------------------------------------------------------
# Privilege: an install, upgrade, uninstall or --check needs root. Run as a
# normal user, the script re-runs itself under sudo — from a real copy,
# because under `bash <(curl …)` $0 is a pipe that cannot be read twice
# (and sudo's child could not read it at all).
# ---------------------------------------------------------------------------
reexec_with_sudo() {
    have sudo || die "not root and no sudo available — run as root: sudo bash $SCRIPT_NAME ..."
    local dir rc=0 a token_given=0
    dir="$(umask 077; mktemp -d "${TMPDIR:-/tmp}/quantum-agent-install.XXXXXX")" \
        || die "cannot stage a copy of the installer for sudo"
    if [[ -f "$0" && -r "$0" ]] && cp -f -- "$0" "$dir/install-agent.sh" 2>/dev/null; then
        :
    else
        have curl || have wget || { rmdir -- "$dir" 2>/dev/null || true
                                    die "cannot stage a copy of the installer for sudo (no curl/wget)"; }
        download "$SELF_URL" "$dir/install-agent.sh" \
            || { rm -f -- "$dir/install-agent.sh"; rmdir -- "$dir" 2>/dev/null || true
                 die "cannot fetch $SELF_URL to stage it for sudo"; }
    fi
    [[ -s "$dir/install-agent.sh" ]] || die "cannot stage a copy of the installer for sudo"
    local -a args=("${ORIG_ARGS[@]}")
    # …and the resolved path of a relative --ca-file.
    local i
    for i in "${!args[@]}"; do
        [[ "${args[$i]}" == --ca-file && $((i + 1)) -lt ${#args[@]} && -n "$CA_FILE" ]] \
            && args[$((i + 1))]="$CA_FILE"
    done
    for a in "${ORIG_ARGS[@]}"; do [[ "$a" == --token || "$a" == --token-file ]] && token_given=1; done
    # A token given through the environment does not survive sudo's
    # environment reset: hand it over explicitly.
    if [[ -n "$TOKEN" && $token_given -eq 0 ]]; then args+=(--token "$TOKEN"); fi
    info "not root — running the installer again with sudo"
    sudo -- bash "$dir/install-agent.sh" --staged-copy "$dir" "${args[@]}" || rc=$?
    rm -f -- "$dir/install-agent.sh"; rmdir -- "$dir" 2>/dev/null || true
    exit "$rc"
}
if [[ $EUID -ne 0 && $VERIFY_ONLY -eq 0 ]]; then reexec_with_sudo; fi

# ---------------------------------------------------------------------------
# SSH door verification: a REAL banner on 127.0.0.1:<port>, not "port open".
# Returns 0 only when something answered with an SSH-2 banner.
# ---------------------------------------------------------------------------
ssh_banner_ok() {
    local port="$1"
    [[ -n "$port" ]] || return 1
    trun 6 bash -c '
        exec 3<>/dev/tcp/127.0.0.1/'"$port"' || exit 1
        IFS= read -r -t 3 line <&3 || exit 1
        [[ "$line" == SSH-* ]]
    ' 2>/dev/null
}

# detect_ssh_port: the port sshd currently answers on (banner-verified).
# Falls back 22 -> --ssh-port -> any listening sshd port from ss.
detect_ssh_port() {
    local cand port
    for cand in 22 "$SSH_PORT"; do
        [[ -n "$cand" ]] || continue
        if ssh_banner_ok "$cand"; then printf '%s' "$cand"; return 0; fi
    done
    if have ss; then
        # `ss -tln` carries NO process names (names need -p, root-only and
        # shaped differently across iproute2/busybox) — the old
        # awk '/sshd|ssh/' filter therefore never matched a single port.
        # Banner-check the listening ports themselves, bounded.
        while read -r port; do
            [[ -n "$port" ]] || continue
            if ssh_banner_ok "$port"; then printf '%s' "$port"; return 0; fi
        done < <(trun 10 ss -tln 2>/dev/null | awk 'NR>1 {split($4,a,":"); print a[length(a)]}' | sort -un | head -20)
    fi
    return 1
}

# ---------------------------------------------------------------------------
# Step 1: binary acquisition with checksum verification
# ---------------------------------------------------------------------------
arch_tag() {
    case "$(uname -m)" in
        x86_64)  printf 'amd64';;
        aarch64|arm64) printf 'arm64';;
        *) die "unsupported architecture: $(uname -m)";;
    esac
}

# fetch_binary DEST: put the checksum-verified binary at DEST and die on
# any failure. The caller owns DEST. (It used to print a mktemp path guarded
# by a RETURN trap: the trap deleted the download before the caller could
# install it, so the release path never installed anything.)
fetch_binary() { # dest
    local dest="$1"
    local arch; arch="$(arch_tag)"
    if [[ -n "$BINARY" ]]; then
        [[ -r "$BINARY" ]] || die "cannot read --binary: $BINARY"
        cp -f "$BINARY" "$dest" || die "cannot copy --binary into $dest"
        local got
        got="$(trun 60 sha256sum "$dest" | awk '{print $1}')"
        [[ "$got" == "$CHECKSUM" ]] || die "checksum mismatch for $BINARY
  expected: $CHECKSUM
  got:      $got"
        return 0
    fi
    have curl || have wget || die "need curl or wget to download the release"
    if [[ "$VERSION" == "latest" ]]; then
        VERSION="$(release_newest)" \
            || die "cannot resolve the version a plain install gets (GitHub unreachable or filtered?) — pass --version vX.Y.Z, or use --binary with --checksum"
    elif [[ "$VERSION" == "dev" ]]; then
        VERSION="$(release_newest_dev)" \
            || die "cannot resolve the newest Dev build (none published yet, or GitHub unreachable or filtered?) — pass --dev for the dev branch's own installer, --version vX.Y.Z, or use --binary with --checksum"
    fi
    fetch_bundle_binary "$dest"
}

# release_pick KIND: ask GitHub which tag to install, print it, or return 1
# — never a guess. KIND "release" is the version a plain install gets; KIND
# "dev" is the newest Dev build. A Dev build is tagged v0.0.0-dev.<date>.<sha>
# (publication rule of 2026-12-06) and is never what a plain install takes.
# Three bounded probes; a filtered one is skipped:
#   release — the version file on raw (kept by the release workflow at the
#             version a plain install gets), the public feed, then the API;
#   dev     — the public feed, then the API.
# In a feed or an API listing "release" takes the first tag that is not a
# Dev build, "dev" the first tag that is one — over EVERY tag of the listing,
# in its order, whether GitHub spreads the entries over lines or a proxy
# folds them all onto one (a per-line match sees only the last one then).
release_pick() { # kind
    local kind="$1" out url probe tag
    local -a tags probes=(
        "marker|https://raw.githubusercontent.com/${PANEL_REPO}/main/latest-release.txt"
        "feed|https://github.com/${PANEL_REPO}/releases.atom"
        "api|https://api.github.com/repos/${PANEL_REPO}/releases?per_page=30"
    )
    [[ "$kind" == dev ]] && probes=("${probes[@]:1}")
    for probe in "${probes[@]}"; do
        url="${probe#*|}"
        if have curl; then
            out="$(trun 25 curl -fsSL --connect-timeout 8 --retry 0 "$url" 2>/dev/null || true)"
        else
            out="$(trun 25 wget -qO- --timeout=15 "$url" 2>/dev/null || true)"
        fi
        if [[ "${probe%%|*}" == marker ]]; then
            out="$(printf '%s' "$out" | head -n1 | tr -d ' \r')"
            if release_tag_ok "$out" && [[ "$out" != *-dev.* ]]; then printf '%s' "$out"; return 0; fi
            continue
        fi
        if [[ "${probe%%|*}" == feed ]]; then
            mapfile -t tags < <(printf '%s' "$out" | grep -o '/releases/tag/[^"<]*"' | sed 's|^/releases/tag/||; s|"$||')
        else
            mapfile -t tags < <(printf '%s' "$out" | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' \
                | sed 's/^"tag_name"[[:space:]]*:[[:space:]]*"\(.*\)"$/\1/')
        fi
        for tag in "${tags[@]:-}"; do
            [[ -n "$tag" ]] && release_tag_ok "$tag" || continue
            if [[ "$kind" == dev ]]; then
                [[ "$tag" == *-dev.* ]] || continue
            else
                [[ "$tag" != *-dev.* ]] || continue
            fi
            printf '%s' "$tag"; return 0
        done
    done
    return 1
}

# release_tag_ok TAG: the only shape of a release tag this installer takes
# from GitHub and puts into a download URL — vX.Y.Z, with or without a
# pre-release part (v1.0.0, v1.0.0-alpha.30, v0.0.0-dev.<date>.<sha>). An
# explicit --version is checked more loosely by fetch_bundle_binary.
release_tag_ok() { [[ "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; }

release_newest() { release_pick release; }
release_newest_dev() { release_pick dev; }

# bundle_workspace: a private directory with room for the ~24 MB bundle. /tmp
# is often a small tmpfs, so /var/tmp is preferred when it is writable.
bundle_workspace() {
    local root=/var/tmp dir avail
    [[ -d "$root" && -w "$root" ]] || root="${TMPDIR:-/tmp}"
    dir="$(umask 077; mktemp -d "$root/quantum-agent-fetch.XXXXXX")" || return 1
    avail="$(trun 5 df -Pk "$dir" 2>/dev/null | awk 'NR==2{print $4}')"
    if [[ -n "$avail" ]] && (( avail < 65536 )); then
        rm -rf -- "$dir"
        warn "only ${avail}K free on $root — the bundle needs about 64MB"
        return 1
    fi
    printf '%s' "$dir"
}

# One of the two unpackers; installed when both are missing (root only).
bundle_unpacker() {
    if ! have unzip && ! have python3; then
        [[ $EUID -eq 0 ]] && have apt-get || return 1
        info "unzip is missing — installing it"
        DEBIAN_FRONTEND=noninteractive trun 180 apt-get -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 \
            -o DPkg::Lock::Timeout=120 update -qq </dev/null >/dev/null 2>&1 || true
        DEBIAN_FRONTEND=noninteractive trun 300 apt-get -o DPkg::Lock::Timeout=120 \
            -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
            install -y unzip </dev/null >/dev/null 2>&1 || true
    fi
    have unzip || have python3
}

# bundle_member ZIP MEMBER DEST: ONE member out of the bundle, by its path
# below the bundle's top directory — the 61 MB tree is never unpacked.
bundle_member() {
    local rc=1
    if have unzip; then
        trun 60 unzip -q -p "$1" "*/$2" > "$3" 2>/dev/null && [[ -s "$3" ]] && rc=0
    elif have python3; then
        trun 120 python3 -I - "$1" "$2" "$3" <<'PY' && rc=0
import sys, zipfile
archive, suffix, dest = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(archive) as bundle:
    names = [n for n in bundle.namelist()
             if n.count("/") == suffix.count("/") + 1 and n.endswith("/" + suffix)]
    if len(names) != 1:
        sys.exit(1)
    with bundle.open(names[0]) as src, open(dest, "wb") as out:
        for chunk in iter(lambda: src.read(1 << 20), b""):
            out.write(chunk)
PY
    fi
    return $rc
}

# bundle_verify BASE ZIP DIR: the bundle and its signed checksums downloaded
# into DIR, then verified. rc 1 = could not download (network, filtered
# GitHub); a bad hash or signature is fatal — never "offline".
bundle_verify() { # base zip dir
    local base="$1" zip="$2" dir="$3" want got
    download "$base/$zip" "$dir/$zip" || return 1
    download "$base/SHA256SUMS" "$dir/SHA256SUMS" || return 1
    download "$base/SHA256SUMS.sig" "$dir/SHA256SUMS.sig" || return 1
    want="$(trun 10 awk -v a="$zip" '$2==a || $2=="*"a {print $1}' "$dir/SHA256SUMS")"
    [[ -n "$want" ]] || die "SHA256SUMS has no entry for $zip — nothing was installed"
    got="$(trun 60 sha256sum "$dir/$zip" | awk '{print $1}')"
    [[ "$got" == "$want" ]] \
        || die "bundle sha256 MISMATCH for $zip (expected $want, got $got) — nothing was installed"
    have openssl || die "openssl is required to verify the release signature — nothing was installed"
    printf '%s\n' "$SIGNING_KEY" > "$dir/signing-public.pem"
    trun 15 openssl pkeyutl -verify -rawin -pubin -inkey "$dir/signing-public.pem" \
        -in "$dir/SHA256SUMS" -sigfile "$dir/SHA256SUMS.sig" >/dev/null 2>&1 \
        || die "the release signature FAILED verification against the pinned release key — nothing was installed"
    info "verified ${zip}: sha256 and ed25519 signature against the pinned release key"
}

# fetch_bundle_binary DEST: the agent binary out of the verified bundle.
fetch_bundle_binary() { # dest
    local arch; arch="$(arch_tag)"
    [[ "$VERSION" =~ ^v[0-9][A-Za-z0-9.-]*$ ]] || die "bad version: $VERSION"
    have openssl || die "openssl is required to verify the release signature — nothing was installed"
    bundle_unpacker || die "need unzip or python3 to read the release bundle — nothing was installed"
    local base="https://github.com/${PANEL_REPO}/releases/download/${VERSION}"
    local zip="quantum-bundle-${VERSION}.zip" asset="quantum-agent-linux-${arch}"
    local want got
    info "release ${VERSION}: downloading ${zip} and its signed checksums"
    FETCH_WORK="$(bundle_workspace)" || { FETCH_WORK=""; die "cannot get room for the release bundle"; }
    if ! bundle_verify "$base" "$zip" "$FETCH_WORK"; then
        rm -rf -- "$FETCH_WORK"; FETCH_WORK=""
        die "cannot download ${zip} (network, disk space, or a filtered GitHub) — nothing was installed.
  Offline: copy ${zip} to this host and run its install-agent.sh"
    fi
    if ! bundle_member "$FETCH_WORK/$zip" "bin/checksums.txt" "$FETCH_WORK/checksums.txt"; then
        die "cannot read bin/checksums.txt from ${zip} — nothing was installed"
    fi
    want="$(trun 10 awk -v a="$asset" '$2==a || $2=="*"a {print $1}' "$FETCH_WORK/checksums.txt")"
    [[ -n "$want" ]] || die "the bundle's checksums.txt has no entry for ${asset} — nothing was installed"
    if ! bundle_member "$FETCH_WORK/$zip" "bin/$asset" "$1"; then
        die "cannot extract ${asset} from ${zip} — nothing was installed"
    fi
    rm -rf -- "$FETCH_WORK"; FETCH_WORK=""
    got="$(trun 60 sha256sum "$1" | awk '{print $1}')"
    [[ "$got" == "$want" ]] || die "checksum mismatch for $asset
  expected: $want
  got:      $got"
    info "verified ${asset} against the bundle's signed checksums (${got:0:12}…)"
}

install_binary() {
    local tmp; tmp="$(mktemp -t quantum-agent-bin.XXXXXX)"
    fetch_binary "$tmp"
    local new; new="$(trun 60 sha256sum "$tmp" | awk '{print $1}')"
    [[ -n "$new" ]] || { rm -f "$tmp"; die "cannot hash the fetched binary"; }
    local cur=""
    [[ -x "$BIN" ]] && cur="$(trun 30 sha256sum "$BIN" | awk '{print $1}')"
    # compare only when something IS installed: two empty hashes are not a match
    if [[ -n "$cur" && "$cur" == "$new" ]]; then
        rm -f "$tmp"
        info "binary already installed (sha256 ${new:0:12}…) — skipping"
        return 0
    fi
    if [[ -x "$BIN" ]]; then
        cp -a "$BIN" "${BIN}.bak"   # one-generation rollback copy
    fi
    # Two commands, each checked. As one `install … && mv …` list a failed
    # install (full disk, read-only /usr/local) did not stop the run: it
    # printed "installed", went on to enroll, and started whatever was
    # (or was not) at $BIN.
    if ! install -m 0755 "$tmp" "${BIN}.new"; then
        rm -f "$tmp" "${BIN}.new"
        die "cannot install ${BIN}.new (read-only filesystem, full disk or missing permission) — the binary at $BIN is unchanged"
    fi
    rm -f "$tmp"
    if ! mv -f "${BIN}.new" "$BIN"; then
        rm -f "${BIN}.new"
        die "cannot move ${BIN}.new to $BIN — the binary at $BIN is unchanged"
    fi
    info "installed $BIN (sha256 ${new:0:12}…)"
}

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Step 2: enrollment (token never echoed)
# ---------------------------------------------------------------------------
# normalize_server_url validates and normalizes the panel URL the operator
# gives: the panel serves EVERYTHING under a random base path
# (/<base>/api/agent/enroll), so a bare https://IP:7443 404s at enroll
# (RUNBOOK-FIXES item 7). Accepted forms, in order of preference:
#   https://IP:7443/<base>          (full URL incl. base path — RUNBOOK-FA 2)
#   https://IP:7443                 (no base path: discovered from the
#                                    initial-admin-password file, when present)
# The token never appears in any output.
normalize_server_url() {
    local url="${SERVER%%/}"
    if [[ "$url" == *"/api/agent/enroll" ]]; then
        url="${url%/api/agent/enroll}"   # tolerate a full endpoint paste
    fi
    # Discovery: the initial-admin-password file (RUNBOOK-FA 2.4) embeds the
    # full panel URL including the base path — use it when present.
    # "no base path given" means nothing AFTER the host part. Never test the
    # URL for */*/* — every https:// URL matches that pattern (the discovery
    # below was dead code until the 2026-11-30 review).
    local hostpart="${url#*://}"
    if [[ "$hostpart" != */* && -f "/etc/quantum-panel/initial-admin-password" ]]; then
        local discovered
        discovered="$(trun 5 grep -oE 'https://[^[:space:]]+' /etc/quantum-panel/initial-admin-password 2>/dev/null | head -1 || true)"
        if [[ -n "$discovered" ]]; then
            info "panel base path discovered from the initial-password file"
            url="${discovered%%/}"
        fi
    fi
    # Validate BEFORE enrolling (item 7: the enroll must not 404 silently).
    local code
    # -k: the endpoint EXISTS whatever certificate the panel carries — this
    # probe only finds it. Trust is the next step (panel_ca_step): the agent
    # itself verifies the panel before it sends the token.
    code="$(trun 15 curl -sk -o /dev/null -w '%{http_code}' --max-time 10 \
        "$url/api/agent/enroll" -X POST 2>/dev/null || echo 000)"
    case "$code" in
        400|401|405) ;;   # the endpoint EXISTS (bad/missing body or method) — good
        200)              ;;
        *) die "panel enroll endpoint unreachable at $url/api/agent/enroll (HTTP $code).
Provide the FULL panel URL including the random base path: --server https://IP:7443/<base>
(the base path was printed with the initial admin password at panel install)." ;;
    esac
    SERVER="$url"
}

# ---------------------------------------------------------------------------
# Step 2a: the panel's certificate. The agent verifies the panel against the
# system trust store before it sends anything. A panel behind a domain
# carries a public certificate. A panel installed without a domain (IP mode)
# carries one from its OWN CA, which this host has to trust first.
# ---------------------------------------------------------------------------
# panel_tls_probe URL [curl args…]: an empty POST to the enroll endpoint, no
# token involved. Exit 0 when this host verifies the panel's certificate;
# else curl's exit code, with curl's reason (its first line) in PANEL_TLS_WHY.
panel_tls_probe() {
    local rc=0
    PANEL_TLS_WHY="$(trun 15 curl -sS -o /dev/null --max-time 10 "${@:2}" \
        "$1/api/agent/enroll" -X POST 2>&1 >/dev/null)" || rc=$?
    PANEL_TLS_WHY="${PANEL_TLS_WHY#curl: (*) }"
    PANEL_TLS_WHY="${PANEL_TLS_WHY%%$'\n'*}"
    return "$rc"
}
panel_tls() { panel_tls_probe "$1"; }

panel_untrusted_help() {
    printf '%s\n' \
"the panel's certificate is not verified on this host: ${PANEL_TLS_WHY:-no reason from curl}" \
"The panel serves HTTPS with its own CA (installed without a domain) and this host does not know it. The agent will not send its token to a panel it cannot verify." \
"Bring the panel's CA to this host and pass it:" \
"  1. on the panel server:  cat $LOCAL_PANEL_CA" \
"     (or download it from the panel: TLS page, CA certificate)" \
"  2. save it here as quantum-ca.crt and re-run with:  --ca-file quantum-ca.crt" \
"nothing was enrolled"
}

# panel_ca_store: the tool that refreshes this host's trust store, and the
# directory it reads anchors from. Exit 1 when the system has neither.
panel_ca_store() {
    if have update-ca-certificates; then
        CA_STORE_TOOL=update-ca-certificates CA_STORE_DIR="$CA_ANCHOR_DIR"
    elif have update-ca-trust; then
        CA_STORE_TOOL=update-ca-trust CA_STORE_DIR="$CA_ANCHOR_RHEL_DIR"
    else
        return 1
    fi
}
panel_ca_refresh() {
    if [[ "$CA_STORE_TOOL" == update-ca-trust ]]; then
        trun 60 update-ca-trust extract >/dev/null 2>&1
    else
        trun 60 "$CA_STORE_TOOL" >/dev/null 2>&1
    fi
}

# panel_ca_trust FILE: make this host trust the panel's CA (PEM). The file is
# PROVEN first — it must be what signs THIS panel's certificate — because a
# host trust store is no place for an unverified file. One product-owned
# anchor; a run that cannot finish removes what it added.
panel_ca_trust() {
    local ca="$1" anchor added=0
    [[ -r "$ca" ]] || die "cannot read the panel's CA: $ca — nothing was enrolled"
    if have openssl && ! trun 10 openssl x509 -in "$ca" -noout >/dev/null 2>&1; then
        die "$ca is not a certificate (PEM) — the panel's CA is $LOCAL_PANEL_CA on the panel's server; nothing was enrolled"
    fi
    if ! panel_tls_probe "$SERVER" --cacert "$ca"; then
        die "$ca is not the CA that signed the certificate ${SERVER} presents (${PANEL_TLS_WHY:-}).
Another or an older CA — the file to bring is $LOCAL_PANEL_CA from THAT panel's server; nothing was enrolled"
    fi
    if ! panel_ca_store; then
        # (Debian family) a stripped system without ca-certificates.
        if [[ $EUID -eq 0 ]] && have apt-get; then
            info "ca-certificates is missing — installing it"
            DEBIAN_FRONTEND=noninteractive trun 180 apt-get -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 \
                -o DPkg::Lock::Timeout=120 update -qq </dev/null >/dev/null 2>&1 || true
            DEBIAN_FRONTEND=noninteractive trun 300 apt-get -o DPkg::Lock::Timeout=120 \
                -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
                install -y ca-certificates </dev/null >/dev/null 2>&1 || true
        fi
        panel_ca_store \
            || die "cannot trust the panel's CA on this system: neither update-ca-certificates nor update-ca-trust is available.
Install the ca-certificates package, then re-run — nothing was enrolled"
    fi
    anchor="${CA_STORE_DIR}/${CA_ANCHOR_NAME}"
    mkdir -p "$CA_STORE_DIR"
    if [[ ! -f "$anchor" ]] || ! cmp -s "$ca" "$anchor"; then
        install -m 0644 "$ca" "$anchor"
        added=1
        info "the panel's CA installed as $anchor"
    fi
    if ! panel_ca_refresh; then
        [[ $added -eq 1 ]] && rm -f "$anchor"
        die "$CA_STORE_TOOL failed — the panel's CA is not trusted here; nothing was enrolled"
    fi
    if ! panel_tls "$SERVER"; then
        if [[ $added -eq 1 ]]; then rm -f "$anchor"; panel_ca_refresh || true; fi
        die "the panel's certificate is still not verified after trusting $ca (${PANEL_TLS_WHY:-}):
the system trust store did not take the CA — nothing was enrolled"
    fi
    info "this host now verifies the panel's certificate (its CA is trusted system-wide; --uninstall removes it)"
}

# panel_ca_step: run before the agent enrolls, so the token is only ever
# sent to a panel this host verifies. Already verified: nothing to do.
panel_ca_step() {
    if panel_tls "$SERVER"; then
        info "the panel's certificate is verified on this host"
        return 0
    fi
    case "${PANEL_TLS_WHY:-}" in
        *"does not match"*|*"no alternative certificate"*)
            die "the panel's certificate was not issued for the address in --server:
  ${PANEL_TLS_WHY}
Enroll with the address the certificate carries (the one install-panel.sh --ip was given), or issue a certificate for this address on the panel (TLS page).
nothing was enrolled" ;;
    esac
    local ca="${CA_FILE:-}"
    if [[ -z "$ca" && -s "$LOCAL_PANEL_CA" ]]; then
        # The panel is installed on this host: its CA is right here.
        ca="$LOCAL_PANEL_CA"
        info "the panel is installed on this host — using its own CA"
    fi
    [[ -n "$ca" ]] || die "$(panel_untrusted_help)"
    panel_ca_trust "$ca"
}

# panel_ca_untrust: the anchor this installer added (the panel itself needs
# no trust from this host). Only called with something to remove.
panel_ca_untrust() {
    local anchor
    for anchor in "$CA_ANCHOR_DIR/$CA_ANCHOR_NAME" "$CA_ANCHOR_RHEL_DIR/$CA_ANCHOR_NAME"; do
        [[ -f "$anchor" ]] || continue
        rm -f "$anchor" && info "removed $anchor — the panel's CA is no longer trusted here"
    done
    have update-ca-certificates && trun 60 update-ca-certificates >/dev/null 2>&1 || true
    have update-ca-trust && trun 60 update-ca-trust extract >/dev/null 2>&1 || true
    return 0
}

enroll() {
    [[ -n "$TOKEN" ]] || { warn "no enrollment token given (--token/--token-file); skipping enrollment — the agent will stay unprovisioned"; return 0; }
    normalize_server_url
    local already
    already=0
    [[ -s "${AGENT_DIR}/agent.json" ]] && already=1
    if [[ $already -eq 1 && $ASSUME_YES -eq 0 && -z "${FORCE_ENROLL:-}" ]]; then
        info "agent.json already present — keeping existing enrollment (use FORCE_ENROLL=1 to re-enroll)"
        return 0
    fi
    panel_ca_step
    local out rc display_name
    display_name="${NAME:-$(hostname 2>/dev/null || printf agent)}"
    [[ -n "$ROLE" ]] && display_name="${display_name} (${ROLE})"
    set +e
    # QUANTUM_PANEL_DIR (legacy GRE_PANEL_DIR too) is pinned to the directory the unit reads (the agent
    # honours it from the environment): inherited from an operator's shell,
    # it made enroll write agent.json where the service never looks.
    out="$(QUANTUM_PANEL_DIR="$AGENT_DIR" GRE_PANEL_DIR="$AGENT_DIR" trun 90 "$BIN" enroll --server "$SERVER" --token "$TOKEN" --name "$display_name" 2>&1)"
    rc=$?
    set -e
    if [[ $rc -ne 0 ]]; then
        # Surface the EXACT panel error (RUNBOOK-FIXES item 9: a bare
        # "enrollment failed" leaves the operator guessing). The token is
        # never echoed: its occurrences are redacted before display.
        local msg
        msg="$(printf '%s\n' "$out" | sed -E "s/$TOKEN/[REDACTED]/g" | tail -5)"
        if [[ "$out" == *"tls:"* ]]; then
            die "enrollment failed (exit $rc):
$msg
the agent could not verify the panel's certificate. On a panel installed without a domain its CA has to be trusted on this host — the installer does that with --ca-file (or by itself on the panel's own server)."
        fi
        if [[ $rc -eq 126 || $rc -eq 127 ]]; then
            die "enrollment failed (exit $rc): the agent binary could not be run
$msg"
        fi
        die "enrollment failed (exit $rc):
$msg
check --server reachability and token validity"
    fi
    info "enrolled with ${SERVER}"
}

# --unpin: forget the controller's recorded certificate authority. The agent
# pins the CERTIFICATE AUTHORITY keys it saw at its first verified connection
# (not the panel's certificate, which is renewed on a schedule); a panel
# whose authority was replaced — a new CA in IP mode, another CA behind a
# domain — is refused until an operator on this host says otherwise. With
# --server the panel's certificate is verified first (and its CA trusted
# with --ca-file), so the new authority is recorded from a connection this
# host has verified.
agent_unpin() {
    [[ -x "$BIN" ]] || die "--unpin: no installed agent at $BIN"
    [[ -s "${AGENT_DIR}/agent.json" ]] || die "--unpin: no enrollment at ${AGENT_DIR}/agent.json"
    if [[ -n "$SERVER" ]]; then
        normalize_server_url
        panel_ca_step
    else
        info "no --server given: the panel's certificate was not checked here — the agent records whatever this host's trust store verifies next"
    fi
    # The config-dir env is pinned like enroll: the record the service reads.
    QUANTUM_PANEL_DIR="$AGENT_DIR" GRE_PANEL_DIR="$AGENT_DIR" "$BIN" unpin
    if systemctl is-active --quiet quantum-agent.service 2>/dev/null; then
        systemctl restart quantum-agent.service \
            && info "service restarted — it reconnects and records the certificate authority again"
    elif systemctl is-active --quiet gre-agent.service 2>/dev/null; then
        systemctl restart gre-agent.service \
            && info "service restarted — it reconnects and records the certificate authority again"
    fi
}


# ---------------------------------------------------------------------------
# Step 3: hardened systemd unit
# ---------------------------------------------------------------------------
write_unit() {
    local tmp; tmp="$(mktemp -t quantum-agent-unit.XXXXXX)"
    # ${tmp:-} — under `set -u` the RETURN trap fires again on every LATER
    # function return and `local` is already out of scope: plain "$tmp"
    # aborting the caller then read as a migration failure. Keep the trap
    # global (small leak per early return, removed on the next run) but
    # make it survive its own scope dying.
    trap 'rm -f "${tmp:-}"' RETURN
    cat > "$tmp" <<UNIT
# managed by install-agent.sh (phase1/hardening) — edits belong in the installer
[Unit]
Description=Quantum agent (tunnel server desired-state + engines)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=QUANTUM_PANEL_DIR=${AGENT_DIR}
Environment=GRE_PANEL_DIR=${AGENT_DIR}
ExecStart=${BIN} run
Restart=always
RestartSec=5

# --- hardening (see the header of install-agent.sh for the exceptions) ---
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=read-only
RestrictSUIDSGID=yes
LockPersonality=yes
# NOT set, deliberately (each would break a real agent duty):
#   ProtectSystem      -> agent writes /etc drop-ins + self-update of BIN
#   ProtectKernelTunables -> agent writes /proc/sys (netopt/hardening)

[Install]
WantedBy=multi-user.target
UNIT
    if [[ -f "$UNIT" ]] && cmp -s "$tmp" "$UNIT"; then
        info "systemd unit already up to date"
    else
        [[ -f "$UNIT" ]] && cp -a "$UNIT" "${UNIT}.bak"
        install -m 0644 "$tmp" "$UNIT"
        trun 15 systemctl daemon-reload
        info "wrote hardened unit $UNIT"
    fi
}

# ---------------------------------------------------------------------------
# Legacy unit migration (owner order 2026-12-11): gre-agent.service ->
# quantum-agent.service. The new unit is written and daemon-reloaded
# FIRST; only then is the legacy unit stopped/disabled/removed, so there
# is never a moment with no unit (the new binary is already in place and
# the enrollment in $AGENT_DIR is untouched). On any failure the legacy
# unit is restored from its .bak and the new unit removed, and the
# installer dies loudly with the legacy service restarted best-effort.
#
# 2026-12-10 outage (DE-Plus-01, Iran agent): --upgrade had no unit at the
# end. The new unit was never written on that path (write_unit ran only on
# a fresh install), the migration removed the legacy unit without ever
# starting the new one, and the rollback test then looked for the legacy
# FILE the migration had removed — so the rollback was skipped and both
# hosts were left unit-less. The invariants below stop that class:
#   1. the new unit is written HERE (idempotently), whatever the caller;
#   2. it is enabled, started and VERIFIED active before the legacy unit
#      is stopped or removed — the unit is Type=simple, Restart=always,
#      so a started service that dies again is failed, not activating;
#   3. any failure restores the legacy unit from its .bak snapshot and
#      verifies IT active before the installer dies;
#   4. "a legacy unit was or is here" is tested against the .bak snapshot
#      as well as the live file, because a finished migration removes the
#      live file (legacy_unit_present).
# ---------------------------------------------------------------------------
legacy_unit_present() {
    [[ -f "$LEGACY_UNIT" || -f "${LEGACY_UNIT}.bak" ]]
}

# quantum_unit_live — the caller has already ensured the unit file exists.
quantum_unit_live() {
    trun 30 systemctl enable --now quantum-agent.service >/dev/null 2>&1 || return 1
    sleep 2
    trun 15 systemctl is-active --quiet quantum-agent.service
}

rollback_legacy_unit() {
    # To make the rollback REAL, the previous binary must be back in place
    # BEFORE the legacy unit starts: a restored unit running the new (bad)
    # binary is just the failure under another name. On --upgrade the
    # ${BIN}.bak snapshot is the one-generation rollback copy install_binary
    # made; on a fresh install there may be none (restore is a no-op then).
    # A refused cp (the daemon holds the file busy) must not errexit
    # mid-rollback: the running daemon keeps the OLD binary from its inode,
    # so the start below still recovers the host.
    if [[ -f "${BIN}.bak" ]]; then
        if cp -a "${BIN}.bak" "$BIN" 2>/dev/null; then
            info "rolled back to the previous binary"
        else
            warn "rollback copy refused (binary busy) — the running daemon keeps the previous binary from its inode, restarting it instead"
        fi
    fi
    # Stop the new unit FIRST: if it (or a Restart=always respawn) is still
    # running, removing its unit file under it would race a live service.
    # Best-effort, but the intent is recorded before anything else happens.
    systemctl stop quantum-agent.service >/dev/null 2>&1 || true
    systemctl disable --now quantum-agent.service >/dev/null 2>&1 || true
    rm -f "$UNIT"
    if [[ -f "${LEGACY_UNIT}.bak" ]]; then
        cp -a "${LEGACY_UNIT}.bak" "$LEGACY_UNIT" 2>/dev/null || true
    fi
    # systemd must learn the (restored/removed) files before anything tries
    # to start from them: a swallowed failure here used to leave systemd
    # running a stale view with no unit file behind it. Retry once, warn
    # LOUDLY on failure, and still try to start the legacy — systemd often
    # picks the change up on the start itself — but never pretend success.
    if ! trun 15 systemctl daemon-reload >/dev/null 2>&1; then
        warn "daemon-reload failed while rolling back to the legacy unit — retrying once; check: systemctl daemon-reload"
        trun 15 systemctl daemon-reload >/dev/null 2>&1 \
            || warn "daemon-reload STILL failing during legacy rollback — systemd's view of the unit files may be stale"
    fi
    systemctl enable --now gre-agent.service >/dev/null 2>&1 || true
    sleep 2
    if trun 15 systemctl is-active --quiet gre-agent.service; then
        info "legacy unit gre-agent.service restored and active"
        return 0
    fi
    warn "the legacy unit gre-agent.service did not become active after rollback — recover by hand: systemctl daemon-reload && systemctl enable --now gre-agent.service && journalctl -u gre-agent -n 50"
    return 1
}

migrate_legacy_unit() {
    legacy_unit_present || return 0
    info "migrating legacy unit $LEGACY_UNIT -> $UNIT (enrollment and config in $AGENT_DIR are kept)"
    # Snapshot the legacy unit for rollback BEFORE touching anything. A
    # failed snapshot must not abort the migration under `set -e` while the
    # legacy is untouched — the `|| true` keeps that discipline, and the
    # .bak presence is what legacy_unit_present later relies on.
    cp -a "$LEGACY_UNIT" "${LEGACY_UNIT}.bak" 2>/dev/null || true
    # The new unit is written HERE, idempotently: the --upgrade path never
    # called write_unit, so on those hosts there was no quantum unit file
    # at all (2026-12-10 outage). write_unit daemon-reloads what it writes
    # and is a no-op ("already up to date") when the file is current. Its
    # reload is NOT left unguarded: a failure here used to abort this
    # function under `set -e` with the just-written quantum file left on
    # disk. Roll the legacy back AND remove that file, then die — the
    # legacy is untouched and still the only unit systemd sees.
    if ! write_unit; then
        warn "writing the new unit failed during legacy migration (its daemon-reload) — rolling back to the legacy unit"
        rollback_legacy_unit
        die "legacy unit migration failed at daemon-reload; restored $LEGACY_UNIT"
    fi
    if ! quantum_unit_live; then
        warn "the new quantum-agent.service did not start during legacy migration — rolling back to the legacy unit"
        rollback_legacy_unit
        die "legacy unit migration failed: quantum-agent.service would not start; restored $LEGACY_UNIT — journal: journalctl -u gre-agent -n 50 && journalctl -u quantum-agent -n 50"
    fi
    # The new unit is verified live; only now may the legacy go. Both
    # systemctl calls are best-effort (the legacy may already be stopped);
    # the reload after the removal is checked, and its failure rolls the
    # migration back rather than leaving systemd with a stale view.
    systemctl disable --now gre-agent.service >/dev/null 2>&1 || true
    rm -f "$LEGACY_UNIT"
    trun 15 systemctl daemon-reload || {
        warn "daemon-reload failed after removing the legacy unit — rolling back"
        rollback_legacy_unit
        die "legacy unit migration failed after removal; restored $LEGACY_UNIT"
    }
    info "legacy unit migrated: quantum-agent.service now runs the agent"
}

# ---------------------------------------------------------------------------
# Step 4a: firewall — additive, tagged, engine-first, SSH door first
# ---------------------------------------------------------------------------
fw_engine_available() {
    [[ -x "$BIN" ]] || return 1
    trun 60 "$BIN" firewall --help >/dev/null 2>&1   # exit 0 = engine present
}

# fw_open rules as engine ops; falls back to tagged raw ufw. Every rule is
# ONE allow with a quantum:installer:<role> comment. Nothing else is ever
# touched (no reset, no deny, no foreign ports).
fw_allow() { # owner_tag spec
    local owner="$1" spec="$2"
    if fw_engine_available; then
        trun 90 "$BIN" firewall apply --owner "$owner" --add "$spec" --yes >/dev/null 2>&1 && return 0
        warn "engine apply failed for $spec; falling back to raw ufw"
    fi
    if have ufw; then
        trun 30 ufw allow "$spec" comment "quantum:installer:${owner}" >/dev/null 2>&1 || true
        return 0
    fi
    warn "no firewall tool available; $spec left for the panel desired state"
    return 0
}

fw_enable_gated() {
    [[ $ENABLE_FIREWALL -eq 1 ]] || { info "ufw left as-is (pass --enable-firewall to opt in)"; return 0; }
    have ufw || { warn "--enable-firewall given but ufw is not installed"; return 0; }
    local status; status="$(trun 15 ufw status 2>/dev/null || true)"
    [[ "$status" == *"Status: active"* ]] && { info "ufw already active"; return 0; }

    # Gate: the SSH door must be an explicit allow AND banner-verified
    # BEFORE any default-deny policy exists.
    local ssh_port; ssh_port="$(detect_ssh_port)" || die "cannot verify the SSH port; refusing to touch firewall policies"
    fw_allow "ssh" "${ssh_port}/tcp"
    trun 15 ufw status 2>/dev/null | grep -q "${ssh_port}/tcp" || die "SSH allow rule is not present in ufw; refusing to enable"
    ssh_banner_ok "$ssh_port" || die "SSH banner check failed; refusing to enable ufw"
    trun 30 ufw default deny incoming >/dev/null
    trun 30 ufw default allow outgoing >/dev/null
    trun 30 ufw --force enable >/dev/null
    ssh_banner_ok "$ssh_port" || die "SSH stopped answering after ufw enable — run: ufw disable (rollback); rule: ufw allow ${ssh_port}/tcp"
    info "ufw enabled with default-deny incoming (SSH ${ssh_port}/tcp verified before and after)"
}

# fw_revoke_ours: delete ONLY the firewall allows this installer tagged
# (comment quantum:installer:…). Untagged/foreign rules are never touched.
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
    local ssh_port
    ssh_port="$(detect_ssh_port)" || { warn "cannot detect the SSH port; firewall door skipped (panel desired state can add it later)"; ssh_port=""; }
    if [[ -n "$ssh_port" ]]; then
        # Idempotent by engine/ufw dedupe; the limit form stays to the
        # hardening module (a limit can rate-limit the operator's own
        # bootstrap hammering).
        fw_allow "ssh" "${ssh_port}/tcp"
        info "SSH door open: ${ssh_port}/tcp (banner verified)"
    fi
    local r
    for r in "${OPEN_RULES[@]:-}"; do
        [[ -z "$r" ]] && continue
        fw_allow "declared" "$r"
        info "declared port open: $r"
    done
    fw_enable_gated
}

# ---------------------------------------------------------------------------
# Step 4b: conservative profile — sysctl / journald / timesync / fail2ban
# ---------------------------------------------------------------------------
SYSCTL_FILE="/etc/sysctl.d/99-quantum-hardening.conf"

sysctl_step() {
    local tmp; tmp="$(mktemp -t quantum-sysctl.XXXXXX)"
    trap 'rm -f "${tmp:-}"' RETURN   # ${tmp:-}: see write_unit
    cat > "$tmp" <<'SYSCTL'
# managed by quantum-agent hardening — do not edit; revert with hardening.rollback
# quantum-agent hardening sysctl — safe-hygiene keys; performance tuning
# (bbr, buffers, conntrack sizing) lives in the netopt engine's drop-in.
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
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
SYSCTL
    if [[ -f "$SYSCTL_FILE" ]] && ! grep -q "managed by quantum-agent hardening" "$SYSCTL_FILE"; then
        warn "$SYSCTL_FILE exists but is foreign — leaving it alone (the hardening module will report the conflict)"
        return 0
    fi
    if [[ -f "$SYSCTL_FILE" ]] && cmp -s "$tmp" "$SYSCTL_FILE"; then
        info "sysctl drop-in already in place"
    else
        cp -a "$tmp" "$SYSCTL_FILE"
        chmod 0644 "$SYSCTL_FILE"
    fi
    # Apply FIRST, then read EVERY key back: a pre-apply read only reports
    # the OLD kernel state and warned about keys that were about to stick.
    trun 15 sysctl -p "$SYSCTL_FILE" >/dev/null 2>&1 \
        || warn "sysctl -p $SYSCTL_FILE reported errors — each key is read back below"
    local key want got rc=0
    while IFS= read -r line; do
        [[ "$line" =~ ^#|^$ ]] && continue
        key="${line%% = *}"; want="${line#* = }"
        got="$(trun 5 cat "/proc/sys/${key//./\/}" 2>/dev/null | tr -d '[:space:]')"
        if [[ "$got" != "$want" ]]; then
            warn "sysctl ${key}: wanted ${want}, kernel reports '${got:-<unset>}'"
            rc=1
        fi
    done < "$SYSCTL_FILE"
    [[ $rc -eq 0 ]] && info "sysctl drop-in applied and read back cleanly" \
        || warn "some sysctl keys did not stick — see warnings above"
}

journald_step() {
    mkdir -p /var/log/journal
    local drop="/etc/systemd/journald.conf.d/99-quantum-persistent.conf"
    if [[ ! -f "$drop" ]]; then
        mkdir -p /etc/systemd/journald.conf.d
        printf '# managed by quantum-agent hardening — do not edit\n[Journal]\nStorage=persistent\n' > "$drop"
        chmod 0644 "$drop"
        trun 15 systemctl try-restart systemd-journald >/dev/null 2>&1 || true
        info "persistent journald enabled"
    fi
    trun 15 systemctl enable --now systemd-timesyncd >/dev/null 2>&1 \
        && info "timesync active" || warn "systemd-timesyncd could not be enabled (non-fatal)"
}

fail2ban_step() {
    [[ $WITH_FAIL2BAN -eq 1 ]] || return 0
    if ! have fail2ban-client; then
        if have apt-get; then
            trun 120 apt-get update -qq >/dev/null 2>&1 || true
            trun 300 apt-get install -y fail2ban >/dev/null 2>&1 || { warn "fail2ban could not be installed"; return 0; }
        else
            warn "fail2ban not installed and no apt-get; skipping"; return 0
        fi
    fi
    local port; port="$(detect_ssh_port || printf 22)"
    local jail="/etc/fail2ban/jail.d/quantum-hardening.local"
    if [[ ! -f "$jail" ]]; then
        mkdir -p /etc/fail2ban/jail.d
        cat > "$jail" <<JAIL
# managed by quantum-agent hardening — do not edit
[sshd]
enabled = true
port = ${port}
backend = systemd
maxretry = 5
findtime = 600
bantime = 3600
JAIL
        chmod 0644 "$jail"
    fi
    trun 30 systemctl enable --now fail2ban >/dev/null 2>&1 || warn "fail2ban did not start"
    trun 30 systemctl restart fail2ban >/dev/null 2>&1 || true
    info "fail2ban sshd jail active (port ${port})"
}

# ---------------------------------------------------------------------------
# Step 4c: the full conservative profile as desired state
# ---------------------------------------------------------------------------
profile_step() {
    mkdir -p "$STATE_DIR"
    local f="${STATE_DIR}/hardening-profile.json"
    local ssh_port; ssh_port="$(detect_ssh_port || printf 22)"
    local opens="" r
    for r in "${OPEN_RULES[@]:-}"; do
        [[ -z "$r" ]] && continue
        opens+=",{\"port\":${r%%/*},\"proto\":\"${r##*/}\",\"owner\":\"service:declared\"}"
    done
    cat > "$f" <<JSON
{"version":1,"name":"conservative","firewall":{"default_deny_incoming":true,"allow_outgoing":true,"allows":[$(printf '%s' "$opens" | sed 's/^,//')],"limits":[{"port":${ssh_port},"proto":"tcp","owner":"service:ssh","note":"SSH rate-limited"}]},"sysctl":[{"key":"net.ipv4.tcp_syncookies","value":"1"},{"key":"net.ipv4.tcp_max_syn_backlog","value":"4096"},{"key":"net.ipv4.conf.all.rp_filter","value":"1"},{"key":"net.ipv4.conf.default.rp_filter","value":"1"},{"key":"net.ipv4.conf.all.accept_source_route","value":"0"},{"key":"net.ipv4.conf.default.accept_source_route","value":"0"},{"key":"net.ipv4.conf.all.accept_redirects","value":"0"},{"key":"net.ipv4.conf.default.accept_redirects","value":"0"},{"key":"net.ipv4.conf.all.send_redirects","value":"0"},{"key":"net.ipv4.conf.default.send_redirects","value":"0"},{"key":"net.ipv4.icmp_echo_ignore_broadcasts","value":"1"},{"key":"net.ipv4.icmp_ignore_bogus_error_responses","value":"1"}],"timesync":{"ensure_active":true},"logging":{"persistent_journal":true}}
JSON
    chmod 0644 "$f"
    info "conservative profile written: $f"
    # Attempt the module CLI (lands with protocol v2 wiring); tolerate its
    # absence. Safe-apply is the DEFAULT of that path: the rollback timer
    # arms itself for anything risky.
    if [[ $NO_START -eq 0 ]] && [[ -x "$BIN" ]]; then
        set +e
        trun 120 "$BIN" hardening apply --profile "$f" >/dev/null 2>&1
        local rc=$?
        set -e
        case $rc in
            0) info "hardening module applied the conservative profile (safe-apply armed; confirm via the panel)";;
            *) info "hardening module CLI not wired yet (exit $rc) — the profile JSON waits for protocol v2";;
        esac
    fi
}

# ---------------------------------------------------------------------------
# Step 5: start + verify
# ---------------------------------------------------------------------------
start_service() {
    if [[ $NO_START -eq 1 ]]; then
        info "--no-start: not enabling the service (run: systemctl enable --now quantum-agent)"
        return 0
    fi
    # A legacy host was already migrated (and the new unit verified) by
    # migrate_legacy_unit; enabling again would be a second start for
    # nothing. A migrated-away legacy (.bak present) that is NOT live means
    # the migration was rolled back — say so and do not fight it.
    if legacy_unit_present && ! trun 15 systemctl is-active --quiet quantum-agent.service 2>/dev/null \
        && trun 15 systemctl is-active --quiet gre-agent.service 2>/dev/null; then
        warn "the legacy unit gre-agent.service is running (migration rolled back) — leaving it in charge"
        return 0
    fi
    if quantum_unit_live; then
        info "quantum-agent.service active"
        return 0
    fi
    warn "service not active — rolling the changes back"
    if legacy_unit_present; then
        # rollback_legacy_unit restores the previous binary (when a .bak
        # exists) before starting the legacy unit, and verifies it active.
        rollback_legacy_unit
        die "quantum-agent.service failed to start; the legacy unit was restored — journal: journalctl -u gre-agent -n 50 && journalctl -u quantum-agent -n 50"
    fi
    if [[ -f "${BIN}.bak" ]]; then
        cp -a "${BIN}.bak" "$BIN" || true
    fi
    trun 15 systemctl restart quantum-agent.service || true
    sleep 2
    if trun 15 systemctl is-active --quiet quantum-agent.service 2>/dev/null; then
        info "service recovered on the previous binary"
        return 0
    fi
    die "quantum-agent.service failed to start; journal: journalctl -u quantum-agent -n 50"
}

verify() {
    local ok=1
    if ! trun 15 systemctl is-active --quiet quantum-agent.service 2>/dev/null \
        && ! trun 15 systemctl is-active --quiet gre-agent.service 2>/dev/null; then
        warn "service inactive (neither quantum-agent.service nor legacy gre-agent.service)"; ok=0
    fi
    if [[ -s "${AGENT_DIR}/agent.json" ]]; then
        info "enrollment file present"
    else
        warn "not enrolled (no ${AGENT_DIR}/agent.json)"
    fi
    if [[ -n "$SERVER" ]]; then
        # With --server: can this host verify the panel? An agent on a host
        # that cannot reconnects forever.
        if panel_tls "$SERVER"; then
            info "the panel's certificate is verified on this host"
        else
            warn "the panel's certificate is NOT verified on this host (${PANEL_TLS_WHY:-}) — the agent cannot connect to it; re-run the installer with --ca-file"
            ok=0
        fi
    fi
    local ssh_port; ssh_port="$(detect_ssh_port || true)"
    if [[ -n "$ssh_port" ]] && ssh_banner_ok "$ssh_port"; then
        info "SSH path verified on port ${ssh_port}"
    else
        warn "could NOT verify the SSH banner — check sshd before disconnecting"
        ok=0
    fi
    [[ $ok -eq 1 ]] && info "VERIFY: OK" || { warn "VERIFY: problems above"; return 1; }
}

check_install() {
    [[ -x "$BIN" ]] || die "not installed: $BIN"
    "$BIN" version 2>/dev/null || true
    trun 15 systemctl is-active quantum-agent.service 2>/dev/null || trun 15 systemctl is-active gre-agent.service 2>/dev/null || true
    [[ -f "$UNIT" ]] && grep -q "NoNewPrivileges=yes" "$UNIT" && info "hardened unit present" || warn "unit missing or not hardened"
    verify || true
    exit 0
}

# ---------------------------------------------------------------------------
# verify_binary_only: verification WITHOUT root/systemd and without installing
# anything — `--verify-only` fetches the release bundle and verifies it,
# `--verify-only --binary ... --checksum ...` checks local bytes offline.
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
    # No --binary: the agent binary out of the verified release bundle
    # (network needed). Nothing is installed and nothing stays behind.
    have curl || have wget || die "verify-only: need curl/wget (or pass --binary)"
    if [[ "$VERSION" == "latest" ]]; then
        VERSION="$(release_newest)" \
            || die "verify-only: cannot resolve the version a plain install gets (GitHub unreachable or filtered?) — pass --version vX.Y.Z"
    elif [[ "$VERSION" == "dev" ]]; then
        VERSION="$(release_newest_dev)" \
            || die "verify-only: cannot resolve the newest Dev build (none published yet, or GitHub unreachable or filtered?) — pass --version vX.Y.Z"
    fi
    src="$(mktemp -t quantum-verify.XXXXXX)"
    VERIFY_TMP="$src"
    fetch_bundle_binary "$src"
    got="$(trun 60 sha256sum "$src" | awk '{print $1}')"
    rm -f -- "$src"; VERIFY_TMP=""
    info "checksum verified: quantum-agent-linux-${arch} of ${VERSION} = $got"
}

# ---------------------------------------------------------------------------
# phase 14 prerequisites: idempotent, reversible where the product owns the
# key. NOT set here: net.ipv4.route_localnet (the AGENT owns it at runtime
# via the netopt engine — an installer-set value would fight it).
# ---------------------------------------------------------------------------
prereq_step() {
    info "prerequisites (idempotent, product-owned keys only)"
    # ip_forward: forwarding engines (frp DNAT/SNAT, wireguard) need it.
    local fwd
    fwd="$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)"
    if [[ "$fwd" != "1" ]]; then
        sysctl -w net.ipv4.ip_forward=1 >/dev/null
        printf 'net.ipv4.ip_forward = 1\n' > /etc/sysctl.d/30-quantum-forward.conf
        info "ip_forward enabled (30-quantum-forward.conf — uninstall removes it)"
    fi
    # tincd: optional engine binary — presence CHECK only (never installed
    # silently: the operator chooses the engine set).
    if ! command -v tincd >/dev/null 2>&1; then
        warn "tincd not found — the tinc engine cannot run until it is installed (apt-get install tinc)"
    fi
    # nft: the firewall engine and the port engine prefer nftables.
    if ! command -v nft >/dev/null 2>&1; then
        warn "nft not found — install nftables (apt-get install nftables) for the firewall engine"
    fi
    # time sync: chrony or systemd-timesyncd must be active.
    if systemctl is-active --quiet chrony 2>/dev/null || systemctl is-active --quiet chronyd 2>/dev/null; then
        info "time sync: chrony active"
    elif systemctl is-active --quiet systemd-timesyncd 2>/dev/null; then
        info "time sync: systemd-timesyncd active"
    else
        warn "no active time sync (chrony or systemd-timesyncd) — TLS and tokens need a sane clock"
    fi
}

agent_doctor_step() {
    # quantum-agent doctor is session 1's preflight — call it when the
    # installed binary has it (report, NEVER fatal here). set +e around the
    # whole probe: the doctor binary may be the NEWLY INSTALLED upgrade
    # candidate, and a broken one (corrupt upload, wrong arch) fails to
    # exec (127 through this pipe under pipefail) — an unguarded failure
    # killed the installer mid-upgrade BEFORE the restart/rollback logic,
    # leaving the broken binary at $BIN while the old daemon kept running
    # from its inode (found by the AGENT-19 systemd installer e2e).
    set +e
    local out rc
    # The config-dir env pinned like enroll: the doctor reports on the directory
    # the service reads, whatever the shell carried.
    out="$(QUANTUM_PANEL_DIR="$AGENT_DIR" GRE_PANEL_DIR="$AGENT_DIR" "$BIN" doctor check 2>&1 | tail -3)"
    rc=$?
    set -e
    if [[ $rc -eq 0 ]]; then
        info "quantum-agent doctor check: OK"
    else
        warn "quantum-agent doctor check flagged findings (rc=$rc): ${out:-no output}"
    fi
}

# --uninstall: remove ONLY what this installer created. Never touches other
# software (a Pasarguard node, Docker, ufw rules not created by Quantum).
agent_uninstall() {
    need_root
    info "uninstalling quantum-agent (purge=$PURGE)"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now quantum-agent.service 2>/dev/null || true
        systemctl disable --now gre-agent.service 2>/dev/null || true
    fi
    rm -f "$UNIT" "${UNIT}.bak" "$LEGACY_UNIT" "${LEGACY_UNIT}.bak" 2>/dev/null && info "removed $UNIT (and any legacy gre-agent unit)"
    # Quantum-owned sysctl drop-ins (99- hardening + 30- forward, both
    # written by this installer). Third-party sysctl files stay untouched.
    for f in /etc/sysctl.d/99-quantum-hardening.conf /etc/sysctl.d/30-quantum-forward.conf; do
        if [[ -f "$f" ]]; then
            rm -f "$f" && info "removed $f"
            sysctl --system >/dev/null 2>&1 || true
        fi
    done
    # Quantum-owned iptables account chains (the frp byte counters)
    if command -v iptables >/dev/null 2>&1; then
        iptables -N FRPDRV_ACCT_IN 2>/dev/null && iptables -X FRPDRV_ACCT_IN 2>/dev/null || true
        iptables -N FRPDRV_ACCT_OUT 2>/dev/null && iptables -X FRPDRV_ACCT_OUT 2>/dev/null || true
    fi
    rm -f /etc/systemd/journald.conf.d/99-quantum-persistent.conf 2>/dev/null \
        && info "removed the journald drop-in"
    if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload 2>/dev/null || true; fi
    for f in "$BIN" "${BIN}.bak" "${BIN}.new"; do
        [[ -f "$f" ]] && { rm -f "$f" && info "removed $f"; }
    done
    # the fail2ban jail installed by --with-fail2ban (current name; the old
    # quantum-ssh.local is removed too, for boxes installed before the rename)
    for jail in /etc/fail2ban/jail.d/quantum-hardening.local /etc/fail2ban/jail.d/quantum-ssh.local; do
        if [[ -f "$jail" ]]; then
            rm -f "$jail" && info "removed $jail"
            systemctl reload fail2ban 2>/dev/null || true
        fi
    done
    # and the firewall allows this installer tagged (ssh + declared ports)
    fw_revoke_ours
    # the panel's CA this installer anchored so the agent could verify its
    # panel (a panel installed without a domain)
    if [[ -f "$CA_ANCHOR_DIR/$CA_ANCHOR_NAME" || -f "$CA_ANCHOR_RHEL_DIR/$CA_ANCHOR_NAME" ]]; then
        panel_ca_untrust
    fi
    if [[ $PURGE -eq 1 ]]; then
        for d in "$AGENT_DIR" /var/lib/quantum-agent; do
            [[ -d "$d" ]] && { rm -rf "$d" && info "purged $d"; }
        done
        info "config/state PURGED — certificates, identities and counters are gone"
    else
        info "config/state KEPT in $AGENT_DIR (use --purge to remove)"
    fi
    info "uninstall complete — other software was not touched"
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
if [[ $VERIFY_ONLY -eq 1 ]]; then verify_binary_only; exit 0; fi   # no root/systemd needed
if [[ $UNINSTALL -eq 1 ]]; then agent_uninstall; exit 0; fi
need_root
if [[ $UNPIN -eq 1 ]]; then agent_unpin; exit 0; fi
if [[ $CHECK_ONLY -eq 1 ]]; then
    need_systemd
    check_install
fi

if [[ $UPGRADE -eq 1 ]]; then
    info "upgrading quantum-agent (arch $(arch_tag), version ${VERSION}) — config, identities and the unit are KEPT"
    [[ -f "$BIN" ]] || die "--upgrade: no existing install at $BIN (run the plain installer first)"
    install_binary
    # hash-verify the INSTALLED binary against the fetched source checksum
    if [[ -n "$CHECKSUM" ]]; then
        li="$(sha256sum "$BIN" 2>/dev/null | awk '{print $1}')"
        [[ "$li" == "$CHECKSUM" ]] || die "installed-binary hash mismatch (RUNBOOK-FIXES 31): $li != $CHECKSUM"
        info "installed-binary hash verified against the announced checksum"
    fi
    prereq_step
    agent_doctor_step
    if command -v systemctl >/dev/null 2>&1; then
        migrate_legacy_unit
        systemctl restart quantum-agent.service 2>/dev/null || true
        sleep 2
        if ! trun 15 systemctl is-active --quiet quantum-agent.service; then
            warn "service failed to start — rolling back"
            # A rolled-back migration already restored the LEGACY unit and
            # the previous binary (rollback_legacy_unit does the copy
            # before starting it); restoring the binary again here would
            # only re-copy the same lines. On the plain quantum path this
            # copy is the rollback. A failed cp (binary still held by a
            # live daemon — ETXTBSY) must not errexit before the recovery
            # restart: if the copy is refused, the daemon is by definition
            # still running the OLD (good) binary from its inode, so the
            # restart alone recovers.
            if legacy_unit_present && ! trun 15 systemctl is-active --quiet quantum-agent.service 2>/dev/null \
                && trun 15 systemctl is-active --quiet gre-agent.service 2>/dev/null; then
                # The legacy unit is the live one (migration rolled back).
                # rollback_legacy_unit already restored the previous
                # binary and verified the legacy active; restarting gre
                # here only re-proves it.
                systemctl restart gre-agent.service 2>/dev/null || true
                sleep 2
                if trun 15 systemctl is-active --quiet gre-agent.service 2>/dev/null; then
                    info "the legacy service is active on the previous binary"
                    die "upgrade rolled back: the new binary failed to start; the legacy gre-agent.service runs the previous binary (journal: journalctl -u gre-agent -n 50 && journalctl -u quantum-agent -n 50)"
                fi
                die "upgrade rolled back, and the legacy service still fails to start — recover by hand: systemctl daemon-reload && systemctl enable --now gre-agent.service && journalctl -u gre-agent -n 50 (and journalctl -u quantum-agent -n 50)"
            fi
            if [[ -f "${BIN}.bak" ]]; then
                if cp -a "${BIN}.bak" "$BIN"; then
                    info "rolled back to the previous binary"
                else
                    warn "rollback copy refused (binary held by the old daemon) — restarting the old binary instead"
                fi
            fi
            systemctl restart quantum-agent.service 2>/dev/null || true
            sleep 2
            if trun 15 systemctl is-active --quiet quantum-agent.service 2>/dev/null; then
                info "the service is active on the previous binary"
            fi
            die "upgrade rolled back: the service could not be verified active after rollback (journal: journalctl -u quantum-agent -n 50)"
        fi
        info "upgrade complete: service restarted and active"
    fi
    exit 0
fi
info "installing quantum-agent (arch $(arch_tag), version ${VERSION}; installer ${SCRIPT_VERSION})"
install_binary
# Binary + checksum verified (fetch_binary dies on mismatch BEFORE this
# point): only NOW do we require systemd for the unit/service work.
need_systemd
prereq_step
mkdir -p "$AGENT_DIR"
enroll
write_unit
migrate_legacy_unit
trun 15 systemctl daemon-reload
start_service
firewall_step
sysctl_step
journald_step
fail2ban_step
profile_step
agent_doctor_step
verify
info "done. The panel can now push hardening/netopt desired state; safe-apply +
      its 120 s rollback timer protect every subsequent change."
