import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


SCRIPTS = ("install-panel.sh", "quantum")
MANIFEST = "manifest.json"
DEV_REF = "refs/heads/dev/panel-installer"


class PackError(Exception):
    pass


def tool(name):
    executable = shutil.which(name)
    if executable is None:
        raise PackError(f"{name} is required")
    return executable


def git(repo, *args, error="Git read failed"):
    env = os.environ.copy()
    for name in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY",
                 "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_SHALLOW_FILE"):
        env.pop(name, None)
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_GRAFT_FILE=os.devnull,
               GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="", GIT_OPTIONAL_LOCKS="0")
    result = subprocess.run([tool("git"), "-C", str(repo), *args], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if result.returncode:
        raise PackError(error)
    return result.stdout


def full_sha(value):
    return (isinstance(value, str) and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", value)
            and value.strip("0"))


def resolve(repo, ref):
    if not ref or ref.startswith("-"):
        raise PackError("invalid ref")
    git(repo, "check-ref-format", "--allow-onelevel", ref, error="invalid ref")
    commit = git(repo, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}",
                 error="unknown commit or ref").decode("ascii").strip()
    if not full_sha(commit):
        raise PackError("Git did not return a full commit SHA")
    return commit


def read_json(raw, error):
    try:
        result = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise PackError(error) from exc
    if not isinstance(result, dict):
        raise PackError(error)
    return result


def pushed_commits(repo, event_path):
    event = read_json(event_path.read_bytes(), "invalid push event JSON")
    if event.get("ref") != DEV_REF or any(type(event.get(key)) is not bool
                                          for key in ("created", "deleted", "forced")):
        raise PackError("invalid Dev branch push event")
    if event["deleted"] or event["forced"]:
        raise PackError("deleted push" if event["deleted"] else "forced push")
    before, after = event.get("before"), event.get("after")
    if not full_sha(after) or resolve(repo, after) != after:
        raise PackError("invalid after SHA")
    if resolve(repo, "HEAD") != after:
        raise PackError("checkout HEAD does not match the pushed after SHA")
    if event["created"]:
        if before != "0" * len(after):
            raise PackError("invalid before SHA for branch creation")
        return [after]
    if not full_sha(before) or len(before) != len(after) or resolve(repo, before) != before:
        raise PackError("invalid before SHA")
    if git(repo, "rev-parse", "--is-shallow-repository").strip() != b"false":
        raise PackError("complete Git history is required")
    git(repo, "merge-base", "--is-ancestor", "--", before, after,
        error="before SHA is not an ancestor of after SHA")
    commits = git(repo, "rev-list", "--reverse", "--topo-order", "--end-of-options",
                  f"{before}..{after}", "--").decode("ascii").splitlines()
    if not commits or commits[-1] != after or not all(full_sha(commit) for commit in commits):
        raise PackError("push has no verifiable new commits")
    return commits


def read_blobs(repo, commit):
    tree = git(repo, "ls-tree", "--full-tree", "-z", commit, "--", *SCRIPTS)
    entries = dict(record.split(b"\t", 1)[::-1] for record in tree.split(b"\0") if record)
    scripts = {}
    for name in SCRIPTS:
        entry = entries.get(name.encode("ascii"), b"").split()
        if (len(entry) != 3 or entry[0] not in (b"100644", b"100755") or entry[1] != b"blob"):
            raise PackError(f"expected regular Git blob: {name}")
        scripts[name] = git(repo, "cat-file", "blob", entry[2].decode("ascii"),
                            error=f"cannot read Git blob: {name}")
    return scripts


def manifest_bytes(commit, scripts):
    assignments = re.findall(rb"(?m)^SCRIPT_VERSION=.*$", scripts["install-panel.sh"])
    version = (re.fullmatch(rb'SCRIPT_VERSION="(v[0-9]+\.[0-9]+\.[0-9]+)"', assignments[0])
               if len(assignments) == 1 else None)
    if version is None:
        raise PackError("invalid SCRIPT_VERSION in install-panel.sh")
    manifest = {
        "schema": 1,
        "channel": "dev",
        "dev_id": f"dev-{commit}",
        "commit": commit,
        "base_script_version": version[1].decode("ascii"),
        "sha256": {name: hashlib.sha256(data).hexdigest() for name, data in scripts.items()},
    }
    return (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("ascii")


def check_syntax(scripts):
    # No BASH_ENV, exported functions, or startup files. Feed raw bytes only to the parser.
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR") if key in os.environ}
    bash = tool("bash")
    for name, data in scripts.items():
        if (data.split(b"\n", 1)[0] not in (b"#!/usr/bin/env bash", b"#!/bin/bash", b"#!/usr/bin/bash")
                or b"\0" in data):
            raise PackError(f"malformed Bash script: {name}")
        try:
            result = subprocess.run([bash, "--noprofile", "--norc", "-n"], input=data, env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        except subprocess.TimeoutExpired as exc:
            raise PackError(f"bash -n timed out: {name}") from exc
        if result.returncode:
            raise PackError(f"bash -n failed: {name}")


def prepare(repo, commit):
    try:
        files = read_blobs(repo, commit)
        manifest = manifest_bytes(commit, files)
        check_syntax(files)
    except PackError as exc:
        raise PackError(f"{commit}: {exc}") from exc
    return {**files, MANIFEST: manifest}


def write_artifacts(out, bundles, per_commit):
    try:
        out.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise PackError("output path already exists") from exc
    try:
        for commit, files in bundles.items():
            folder = out / f"dev-{commit}" if per_commit else out
            if per_commit:
                folder.mkdir(mode=0o700)
            for name, data in files.items():
                with (folder / name).open("xb") as artifact:
                    artifact.write(data)
    except OSError:
        shutil.rmtree(out, ignore_errors=True)
        raise


def verify(folder):
    names = (*SCRIPTS, MANIFEST)
    if folder.is_symlink() or not folder.is_dir() or {p.name for p in folder.iterdir()} != set(names):
        raise PackError("expected an artifact directory containing only the two scripts and manifest.json")
    files = {}
    for name in names:
        path = folder / name
        if path.is_symlink() or not path.is_file():
            raise PackError(f"expected regular file: {name}")
        files[name] = path.read_bytes()
    raw = files.pop(MANIFEST)
    commit = read_json(raw, "invalid artifact manifest JSON").get("commit")
    if not full_sha(commit) or raw != manifest_bytes(commit, files):
        raise PackError("manifest or SHA-256 mismatch")
    check_syntax(files)
    return commit


def parser():
    cli = argparse.ArgumentParser(description="Package commit-pinned Dev panel installer scripts.")
    commands = cli.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="package one local Git commit or ref")
    build.add_argument("--ref", required=True)
    push = commands.add_parser("build-push", help="package commits from a GitHub push event")
    push.add_argument("--event", required=True, type=Path)
    for command in (build, push):
        command.add_argument("--repo", default=Path("."), type=Path)
        command.add_argument("--out", required=True, type=Path)
    verify = commands.add_parser("verify", help="verify one artifact directory locally")
    verify.add_argument("--dir", required=True, type=Path)
    return cli


def main():
    args = parser().parse_args()
    try:
        if args.command == "verify":
            print(f"Verified local integrity: dev-{verify(args.dir)}")
        else:
            per_commit = args.command == "build-push"
            commits = (pushed_commits(args.repo, args.event) if per_commit
                       else [resolve(args.repo, args.ref)])
            # Validate every candidate before creating even the output directory.
            bundles = {commit: prepare(args.repo, commit) for commit in commits}
            write_artifacts(args.out, bundles, per_commit)
            for commit in commits:
                print(f"Built dev-{commit}")
    except PackError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: local I/O failed ({exc.strerror})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
