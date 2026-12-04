#!/usr/bin/env bash
# Standalone wrapper. Keep the embedded Catalog V1 reader identical in both repos;
# only the default role on the exec line differs.
set -euo pipefail
command -v python3 >/dev/null || { printf '[quantum] ERROR: Python 3 is required\n' >&2; exit 1; }
# Keep the operator's stdin available to the verified installer, not Python.
exec python3 -I -B - agent "$@" 3<&0 <<'PY'
import base64
import binascii
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_VERSION = "v1.3.0"
CATALOG_DIR = "/etc/quantum/channels"
TRUST_FILES = {"publisher.pem": 4096, "catalog.json": 1024**2, "catalog.json.sig": 64}
CATALOG_FIELDS = {"schema_version", "generation", "expires_at", "entries"}
ENTRY_FIELDS = set("component channel os arch version commit name url sha256 signature "
                   "test_receipt_sha256 release_set_sha256 approval_sha256".split())
MAX_ASSET = 512 * 1024**2
CHANNELS = {"stable", "beta", "dev"}
CHANNEL_FLAGS = {f"{prefix}{c}": c for c in ("beta", "dev") for prefix in ("-", "--")}
SCRIPTS = {"panel-installer", "agent-installer", "panel-console"}
COMPONENT = r"(?:panel|agent|panel-installer|agent-installer|panel-console|core/[a-z][a-z0-9_-]{0,31})"
VERSION = r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}"
AGENT_VERSION = r"(?:v[0-9][0-9A-Za-z._-]{0,63}|dev-r[0-9]{1,6})"
BASENAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,128}"
CDN_URL = r"https://(?:release-assets|objects|github-releases)\.githubusercontent\.com/[!-~]+"
SHA256 = r"[0-9a-fA-F]{64}"
UTC_TIMESTAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|\+00:00)"
# DER SubjectPublicKeyInfo prefix for Ed25519 (OID 1.3.101.112; no parameters).
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")
VALUES = {
    "panel": set("--port --tls-port --base-path --username --password --password-file --domain --email".split()),
    "agent": set("--server --token --token-file --name --role --ssh-port --open".split()),
}
SWITCHES = {
    "panel": {"--generate-password", "--menu", "--purge-ssl"},
    "agent": {"--enable-firewall", "--with-fail2ban", "--upgrade"},
}
COMMON = {"--no-start", "--check", "--uninstall", "--purge", "--yes"}


class Refusal(Exception):
    pass


def usage(role):
    print(f"""Usage: bash install.sh [-beta|--beta|-dev|--dev] [--version VERSION] [--verify-only]
                       [--agent] [installer options]
Default: {role}, stable; no release discovery or channel/architecture fallback.
Use --version to require the exact catalog version in that channel.
Provision catalog.json, catalog.json.sig (raw Ed25519), and a trusted publisher.pem
in the absolute QUANTUM_CHANNEL_CATALOG_DIR (default {CATALOG_DIR}). For privileged
runs, the trust files must be root-owned and not writable by group or others.
QUANTUM_CHANNEL_PAYLOAD_DIR selects offline files by basename, separate from trust.
--verify-only verifies the selected set without running anything from it.
Panel install: --domain FQDN or --menu. Agent install: --server URL --token-file FILE.
The wrapper never elevates privileges or runs a cached installer. For local maintenance
without a catalog, run your locally trusted installer explicitly with --check or --uninstall.
--script-version reports this wrapper's version.""")


def arguments(role, args):
    channel = version = None
    help_requested = show_version = proof = False
    forwarded = []
    for arg in args:
        if arg in CHANNEL_FLAGS:
            selected = CHANNEL_FLAGS[arg]
            if channel and channel != selected:
                raise Refusal("conflicting channel flags; choose --beta or --dev")
            channel = selected
        elif arg in ("-bete", "--bete"):
            raise Refusal("unknown channel flag; did you mean --beta?")
        elif arg == "--agent":
            role = "agent"
        elif arg == "--verify-only":
            proof = True
        elif arg in ("--help", "-h"):
            help_requested = True
        elif arg == "--script-version":
            show_version = True
        elif arg == "--version" or arg.startswith("--version="):
            value = arg.partition("=")[2] if "=" in arg else next(args, "")
            if not matches(VERSION, value) or value.lower() == "latest":
                raise Refusal("--version needs an exact version, not latest")
            if version is not None:
                raise Refusal("specify --version only once")
            version = value
        elif arg.split("=", 1)[0] in {"--binary", "--checksum"}:
            raise Refusal(f"{arg.split('=', 1)[0]} is not allowed; use catalog-verified payloads")
        elif arg in VALUES["panel"] or arg in VALUES["agent"]:
            value = next(args, "")
            if not value or value.startswith("-"):
                raise Refusal(f"{arg} needs a value")
            forwarded.append((arg, value))
        elif arg in COMMON or arg in SWITCHES["panel"] or arg in SWITCHES["agent"]:
            forwarded.append((arg,))
        else:
            raise Refusal("unrecognized wrapper or installer option; see --help")
    allowed = VALUES[role] | SWITCHES[role] | COMMON
    if any(option[0] not in allowed for option in forwarded):
        raise Refusal(f"installer option does not apply to the {role} role")
    return role, channel or "stable", version, proof, help_requested, show_version, [
        arg for option in forwarded for arg in option
    ]


def tool(args, timeout):
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=timeout)
    except FileNotFoundError:
        raise Refusal(f"{args[0]} is required") from None
    except subprocess.TimeoutExpired:
        raise Refusal(f"{args[0]} timed out") from None


def linux_arch():
    kernel = tool(["uname", "-s"], 5)
    machine = tool(["uname", "-m"], 5)
    if kernel.returncode or kernel.stdout.strip() != b"Linux":
        raise Refusal("only Linux is supported")
    arch = {b"x86_64": "amd64", b"aarch64": "arm64", b"arm64": "arm64"}.get(machine.stdout.strip())
    if machine.returncode or not arch:
        raise Refusal("unsupported Linux architecture")
    return arch


@contextmanager
def catalog_directory(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        parts = path.parts[1:]
        for index, part in enumerate(parts):
            try:
                next_fd = os.open(part, flags, dir_fd=fd)
            except OSError:
                raise Refusal(f"cannot open local channel trust; provision it in QUANTUM_CHANNEL_CATALOG_DIR ({CATALOG_DIR} by default), without symlinks") from None
            os.close(fd)
            fd = next_fd
            if os.geteuid() == 0:
                meta = os.fstat(fd)
                sticky_parent = index < len(parts) - 1 and meta.st_mode & stat.S_ISVTX
                if meta.st_uid != 0 or (meta.st_mode & 0o022 and not sticky_parent):
                    raise Refusal("local channel trust must be in a root-owned directory with no untrusted writable components")
        yield fd
    finally:
        os.close(fd)


def snapshot(src, dst, limit, *, catalog_fd=None):
    # Use private snapshots, not caller-owned paths, to verify and run artifacts.
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=catalog_fd)
        with os.fdopen(fd, "rb") as stream:
            meta = os.fstat(stream.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_size > limit:
                raise Refusal(f"{src.name} must be a regular file within the {limit}-byte size limit")
            if catalog_fd is not None and os.geteuid() == 0 and (meta.st_uid != 0 or meta.st_mode & 0o022):
                raise Refusal(f"{src.name} must be root-owned and not writable by group or others")
            with dst.open("xb") as copy:
                remaining = limit
                while block := stream.read(min(1024**2, remaining + 1)):
                    remaining -= len(block)
                    if remaining < 0:
                        raise Refusal(f"{src.name} exceeds its {limit}-byte size limit")
                    copy.write(block)
    except OSError:
        raise Refusal(f"cannot stage {src.name}; provide a readable regular file") from None


def verify(data, signature, key, what):
    if signature.stat().st_size != 64:
        raise Refusal(f"{what} must be a raw 64-byte Ed25519 signature")
    result = tool(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                   "-inkey", key, "-in", data, "-sigfile", signature], 60)
    if result.returncode:
        raise Refusal(f"{what} verification failed")


def unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def invalid_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def strict_base64(text):
    try:
        raw = base64.b64decode(text, validate=True)
        return raw if base64.b64encode(raw) == (text.encode("ascii") if isinstance(text, str) else text) else b""
    except (binascii.Error, TypeError, ValueError):
        return b""


def approved_url(entry, script):
    url = entry.get("url")
    if not isinstance(url, str) or not url.startswith("https://"):
        return False
    host, _, path = url[len("https://"):].partition("/")
    parts = path.split("/")
    if len(parts) < 4 or parts[-1] != entry["name"] or not all(matches(VERSION, p) for p in parts):
        return False
    if host == "github.com":
        return len(parts) == 6 and parts[2:4] == ["releases", "download"] and parts[4].lower() != "latest"
    return script and host == "raw.githubusercontent.com" and parts[2] == entry["commit"]


def validate_entry(entry, index):
    if not isinstance(entry, dict) or entry.keys() - ENTRY_FIELDS:
        raise Refusal(f"catalog entry {index} must be an object with only known V1 fields")

    def require(field, valid):
        if not valid:
            raise Refusal(f"catalog entry {index} has invalid {field}")

    component, channel, arch = (entry.get(k) for k in ("component", "channel", "arch"))
    require("component", matches(COMPONENT, component))
    require("channel", isinstance(channel, str) and channel in CHANNELS)
    require("os", entry.get("os") == "linux")
    script = component in SCRIPTS
    require("arch", arch in ("amd64", "arm64") or (arch == "any" and script))
    version = entry.get("version")
    require("version", matches(AGENT_VERSION if component == "agent" else VERSION, version) and version.lower() != "latest")
    require("commit", matches(r"[0-9a-f]{40}", entry.get("commit")))
    require("name", matches(BASENAME, entry.get("name")))
    require("url", approved_url(entry, script))
    for field in ("sha256", "test_receipt_sha256", "release_set_sha256"):
        require(field, matches(SHA256, entry.get(field)))
        entry[field] = entry[field].lower()
    require("approval_sha256", "approval_sha256" not in entry if channel == "dev"
            else matches(SHA256, entry.get("approval_sha256")))
    if not script or "signature" in entry:
        sig = strict_base64(entry.get("signature"))
        require("signature", len(sig) == 64)
        entry["signature"] = sig


def check_expiry(expiry):
    if expiry <= datetime.now(timezone.utc):
        raise Refusal("catalog is expired; provision a fresh signed catalog")


def load_catalog(trust_fd, work):
    for name, limit in TRUST_FILES.items():
        try:
            snapshot(Path(name), work / name, limit, catalog_fd=trust_fd)
        except Refusal as error:
            raise Refusal(f"local channel trust: {error}") from None
    pem = (work / "publisher.pem").read_bytes().strip().splitlines()
    der = b""
    if len(pem) >= 3 and pem[0] == b"-----BEGIN PUBLIC KEY-----" and pem[-1] == b"-----END PUBLIC KEY-----":
        der = strict_base64(b"".join(pem[1:-1]))
    if not der.startswith(ED25519_SPKI) or len(der) != len(ED25519_SPKI) + 32:
        raise Refusal("publisher.pem must contain one trusted Ed25519 public key")
    key = work / "publisher.der"
    key.write_bytes(der)
    catalog = work / "catalog.json"
    verify(catalog, work / "catalog.json.sig", key, "catalog signature")
    try:
        doc = json.loads(catalog.read_bytes().decode("utf-8"), object_pairs_hook=unique_keys,
                         parse_constant=invalid_constant)
    except (ValueError, RecursionError):
        raise Refusal("invalid catalog JSON") from None
    if not isinstance(doc, dict) or doc.keys() - CATALOG_FIELDS:
        raise Refusal("invalid catalog object or unknown catalog field")
    if type(doc.get("schema_version")) is not int or doc["schema_version"] != 1:
        raise Refusal("catalog schema_version must be 1")
    generation = doc.get("generation")
    if type(generation) is not int or not 0 < generation < 2**64:
        raise Refusal("catalog generation must be a positive uint64")
    when = doc.get("expires_at")
    try:
        if not matches(UTC_TIMESTAMP, when):
            raise ValueError
        expiry = datetime.fromisoformat(when.replace("Z", "+00:00"))
    except ValueError:
        raise Refusal("catalog expires_at must be UTC RFC3339") from None
    check_expiry(expiry)
    entries = doc.get("entries")
    if not isinstance(entries, list):
        raise Refusal("catalog entries must be a list")
    by_selector = {}
    for index, entry in enumerate(entries, 1):
        validate_entry(entry, index)
        selector = (entry["component"], entry["channel"], entry["arch"])
        if selector in by_selector:
            raise Refusal("duplicate catalog selector (component/channel/linux/arch)")
        by_selector[selector] = entry
    return key, generation, expiry, by_selector


def select(entries, component, channel, arch, *, version=None, release_set=None):
    # Only scripts can match an architecture-neutral scope, never binaries.
    for scope in (arch, "any") if component in SCRIPTS else (arch,):
        e = entries.get((component, channel, scope))
        if e and (version is None or e["version"] == version):
            if release_set is None or e["release_set_sha256"] == release_set:
                return e
    raise Refusal(f"no matching {component} entry for {channel} linux/{arch} in the selected release")


def download(entry, dest):
    url = entry["url"]
    for _ in range(3):
        dest.unlink(missing_ok=True)
        # Never follow an unvalidated redirect, including HTTPS redirects to other hosts.
        result = tool(["curl", "-q", "--globoff", "--fail", "--silent", "--proto", "=https",
                       "--connect-timeout", "8", "--max-time", "120", "--max-filesize", str(MAX_ASSET),
                       "--output", dest, "--write-out", "%{http_code}\n%{redirect_url}", "--", url], 125)
        if result.returncode:
            raise Refusal(f"download failed for {entry['name']}")
        status, _, location = result.stdout.decode("ascii", errors="replace").partition("\n")
        if status == "200":
            return
        if status not in ("301", "302", "303", "307", "308"):
            raise Refusal(f"unexpected HTTP response for {entry['name']}")
        if not matches(CDN_URL, location) or "\\" in location or "#" in location:
            raise Refusal(f"unapproved GitHub redirect for {entry['name']}")
        url = location
    raise Refusal(f"too many redirects for {entry['name']}")


def stage_asset(entry, dest, payload, key):
    if payload is None:
        download(entry, dest)
    else:
        snapshot(payload / entry["name"], dest, MAX_ASSET)
    if not 0 < dest.stat().st_size <= MAX_ASSET:
        raise Refusal(f"invalid asset size for {entry['name']}")
    with dest.open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024**2), b""):
            digest.update(block)
    if digest.hexdigest() != entry["sha256"]:
        raise Refusal(f"sha256 mismatch for {entry['name']}")
    if "signature" in entry:
        signature = dest.with_suffix(".sig")
        signature.write_bytes(entry["signature"])
        verify(dest, signature, key, f"asset signature for {entry['name']}")


def interactive():
    if os.isatty(3) or os.environ.get("QUANTUM_FORCE_MENU") == "1":
        return True
    try:
        with open("/dev/tty", "rb"):
            return True
    except OSError:
        return False


def main():
    role, channel, version, proof, show_help, show_version, forwarded = arguments(sys.argv[1], iter(sys.argv[2:]))
    if show_help:
        usage(role)
        return 0
    if show_version:
        print(f"install.sh {SCRIPT_VERSION}")
        return 0
    configured = os.environ.get("QUANTUM_CHANNEL_CATALOG_DIR", CATALOG_DIR)
    trust = Path(configured)
    if not trust.is_absolute() or len(trust.parts) < 2 or str(trust) != configured or ".." in trust.parts:
        raise Refusal("local channel trust requires an absolute, canonical QUANTUM_CHANNEL_CATALOG_DIR")
    payload_dir = os.environ.get("QUANTUM_CHANNEL_PAYLOAD_DIR")
    payload = Path(payload_dir) if payload_dir is not None else None
    if payload is not None and (not payload_dir or not payload.is_dir() or payload.resolve() == trust.resolve()):
        raise Refusal("QUANTUM_CHANNEL_PAYLOAD_DIR must be a separate offline payload directory")
    with catalog_directory(trust) as trust_fd, tempfile.TemporaryDirectory(prefix="quantum-channel-") as temp:
        work = Path(temp)
        if os.geteuid() == 0 and work.stat().st_mode & 0o077:
            raise Refusal("privileged staging requires a private temporary directory")
        key, generation, expiry, entries = load_catalog(trust_fd, work)
        arch = linux_arch()
        target = select(entries, role, channel, arch, version=version)
        release_set = target["release_set_sha256"]
        binary = work / f"quantum-{role}"
        installer = work / f"install-{role}.sh"
        plan = [(target, binary), (select(entries, f"{role}-installer", channel, arch,
                                         release_set=release_set), installer)]
        if role == "panel":
            # The Panel installer otherwise downloads the console on its own.
            plan.append((select(entries, "panel-console", channel, arch, release_set=release_set), work / "quantum"))
        for entry, dest in plan:
            stage_asset(entry, dest, payload, key)
        check_expiry(expiry)
        print(f"[quantum] verified {role} {channel} {target['version']} linux/{arch} "
              f"(catalog generation {generation}, release set {release_set})", flush=True)
        if proof:
            return 0
        if role == "panel" and not forwarded and interactive():
            forwarded.append("--menu")
        env = dict(os.environ, QUANTUM_INSTALLER_SOURCE="catalog", QUANTUM_NO_SELF_UPDATE="1")
        env.pop("BASH_ENV", None)
        result = subprocess.run(["bash", installer, "--binary", binary, "--checksum", target["sha256"],
                                 "--version", target["version"], *forwarded], stdin=3, env=env)
        return result.returncode if result.returncode >= 0 else 128 - result.returncode


try:
    sys.exit(main())
except Refusal as error:
    sys.exit(f"[quantum] ERROR: {error}")
except OSError as error:
    sys.exit(f"[quantum] ERROR: cannot access required local files or tools: {error.strerror}")
except KeyboardInterrupt:
    sys.exit(128 + signal.SIGINT)
PY
