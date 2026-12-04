#!/usr/bin/env bash
# Standalone Agent entrypoint smoke test; no real installers or network tools.
set -euo pipefail
test_root="$(mktemp -d /tmp/quantum-agent-wrapper-test.XXXXXX)"
trap 'rm -rf -- "$test_root"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
TMPDIR="$test_root" python3 -I -B - "$(dirname -- "${BASH_SOURCE[0]}")/../install.sh" <<'PY'
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

wrapper = Path(sys.argv[1]).resolve()
if not wrapper.is_file():
    sys.exit(f"Agent wrapper entrypoint is missing: {wrapper}")

with tempfile.TemporaryDirectory(prefix="case-") as tmp:
    work = Path(tmp)
    trust, payload, tools, scratch = (work / p for p in ("trust", "payload", "tools", "scratch"))
    for directory in (trust, payload, tools, scratch):
        directory.mkdir()
    for tool in ("bash", "python3", "openssl", "timeout"):
        (tools / tool).symlink_to(shutil.which(tool))
    for tool in ("curl", "wget", "sudo", "find"):
        mock = tools / tool
        mock.write_text('#!/bin/bash\nprintf unexpected > "$UNEXPECTED"\nexit 42\n')
        mock.chmod(0o755)
    uname = tools / "uname"
    uname.write_text('#!/bin/bash\ncase "$1" in -s) printf "Linux\\n";; -m) printf "aarch64\\n";; *) exit 42;; esac\n')
    uname.chmod(0o755)
    openssl = shutil.which("openssl")
    def crypto(*args):
        return subprocess.run([openssl, *args], check=True, capture_output=True).stdout

    key = work / "fixture-private.pem"
    crypto("genpkey", "-algorithm", "Ed25519", "-out", key)
    crypto("pkey", "-in", key, "-pubout", "-out", trust / "publisher.pem")
    def sign(path):
        return crypto("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", path)

    entries = []
    for name, component, arch, version in [("binary", "agent", "arm64", "v2.0.0"),
                                            ("installer.sh", "agent-installer", "any", "v3.0.0")]:
        path = payload / name
        path.write_bytes(b"fixture binary\n" if component == "agent" else b'#!/bin/bash\nprintf executed > "$UNEXPECTED"\n')
        entry = dict(component=component, arch=arch, version=version, channel="dev", os="linux",
                     commit="0" * 40, test_receipt_sha256="1" * 64, release_set_sha256="2" * 64,
                     name=name, sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                     url=f"https://github.com/Dark-modem/quantum-agent/releases/download/{version}/{name}")
        if component == "agent":
            entry["signature"] = base64.b64encode(sign(path)).decode()
        entries.append(entry)
    catalog = trust / "catalog.json"
    catalog.write_text(json.dumps(dict(schema_version=1, generation=1, expires_at="2100-01-01T00:00:00Z",
                                       entries=entries)))
    (trust / "catalog.json.sig").write_bytes(sign(catalog))
    unexpected = work / "unexpected"
    env = dict(PATH=str(tools), QUANTUM_CHANNEL_CATALOG_DIR=str(trust), QUANTUM_CHANNEL_PAYLOAD_DIR=str(payload),
               TMPDIR=str(scratch), UNEXPECTED=str(unexpected))
    def run(*args):
        proc = subprocess.run([shutil.which("bash"), str(wrapper), *args], env=env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
        assert not unexpected.exists() and not any(scratch.iterdir()), proc
        return proc

    proof = run("--dev", "--version", "v2.0.0", "--verify-only")
    assert proof.returncode == 0 and "verified agent dev v2.0.0 linux/arm64" in proof.stdout, proof
    missing = run("--version", "v2.0.0", "--verify-only")
    assert missing.returncode != 0 and "no matching agent" in missing.stderr, missing
    (payload / "binary").write_bytes(b"tampered payload\n")
    tampered = run("-dev", "--verify-only")
    assert tampered.returncode != 0 and "sha256 mismatch" in tampered.stderr, tampered
    print("Agent wrapper: proof, stable separation, digest rejection passed")
PY
