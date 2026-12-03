import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


CLI = Path(__file__).resolve().parents[1] / "tools" / "dev-panel-installer.py"
SHEBANG = b"#!/usr/bin/env bash\n"


class DevPanelInstallerTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="quantum dev ")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.out = self.root / "artifact"
        self.git_env = {
            **os.environ,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
        self.git("init", "-q", "--template=", "--initial-branch=dev/panel-installer", "--object-format=sha1")
        self.first_files = {
            "install-panel.sh": SHEBANG + b'SCRIPT_VERSION="v1.7.7"\nexit 71\n',
            "quantum": SHEBANG + b"exit 71\n",
        }
        self.second_files = {
            "install-panel.sh": SHEBANG + b'SCRIPT_VERSION="v1.7.8"\n# \xce\xb1  \nexit 72\n',
            "quantum": SHEBANG + b"exit 72\n",
        }
        self.first = self.commit("older", **self.first_files)
        self.second = self.commit("newer", **self.second_files)

    def git(self, *args):
        return subprocess.run(
            [shutil.which("git"), "-C", str(self.repo), "-c", "core.autocrlf=false",
             "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "commit.gpgsign=false", *args],
            check=True, capture_output=True, text=True, env=self.git_env,
        ).stdout.strip()

    def commit(self, message, **files):
        for name, content in files.items():
            (self.repo / name).write_bytes(content)
        self.git("add", "--", *files)
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-I", "-B", str(CLI), *map(str, args)],
            capture_output=True, text=True, env=self.git_env,
        )

    def build(self, ref):
        return self.cli("build", "--repo", self.repo, f"--ref={ref}", "--out", self.out)

    def push(self, before, after=None, **flags):
        event = self.root / "push.json"
        event.write_text(json.dumps({
            "ref": "refs/heads/dev/panel-installer",
            "before": before,
            "after": self.second if after is None else after,
            "created": False,
            "deleted": False,
            "forced": False,
            **flags,
        }), encoding="utf-8")
        return self.cli("build-push", "--repo", self.repo, "--event", event, "--out", self.out)

    def assert_success(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.out.is_dir(), "successful command did not produce an artifact")

    def assert_rejected(self, result, message):
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)
        self.assertFalse(self.out.exists(), "rejected command created output")

    def assert_artifact(self, path, commit, version, files):
        self.assertEqual({p.name for p in path.iterdir()}, {*files, "manifest.json"})
        for name, content in files.items():
            self.assertEqual((path / name).read_bytes(), content)
        self.assertEqual(json.loads((path / "manifest.json").read_bytes()), {
            "schema": 1,
            "channel": "dev",
            "dev_id": f"dev-{commit}",
            "commit": commit,
            "base_script_version": version,
            "sha256": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
        })

    def test_build_uses_pinned_blobs_not_head_or_dirty_checkout(self):
        (self.repo / "install-panel.sh").write_bytes(b"uncommitted installer")
        (self.repo / "quantum").write_bytes(b"staged console")
        self.git("add", "--", "quantum")
        self.assert_success(self.build(self.first))
        self.assert_artifact(self.out, self.first, "v1.7.7", self.first_files)

    def test_ref_resolves_to_full_commit_and_preserves_v178(self):
        self.assert_success(self.build("refs/heads/dev/panel-installer"))
        self.assert_artifact(self.out, self.second, "v1.7.8", self.second_files)
        verified = self.cli("verify", "--dir", self.out)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn(f"dev-{self.second}", verified.stdout)

    def test_verify_rejects_changed_script(self):
        self.assert_success(self.build(self.second))
        (self.out / "quantum").write_bytes(self.second_files["quantum"] + b"# changed\n")
        result = self.cli("verify", "--dir", self.out)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("manifest or SHA-256 mismatch", result.stderr)

    def test_verify_rejects_changed_dev_identity(self):
        self.assert_success(self.build(self.second))
        path = self.out / "manifest.json"
        manifest = json.loads(path.read_bytes())
        manifest["dev_id"] = f"dev-{self.first}"
        path.write_bytes((json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("ascii"))
        result = self.cli("verify", "--dir", self.out)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("manifest or SHA-256 mismatch", result.stderr)

    def test_invalid_refs_and_unavailable_commit_have_no_output(self):
        for ref, message in (("--help", "invalid ref"), ("HEAD:quantum", "invalid ref"),
                             ("HEAD~1", "invalid ref"), ("refs/heads/missing", "unknown commit")):
            with self.subTest(ref=ref):
                self.assert_rejected(self.build(ref), message)

    def test_missing_script_has_no_output(self):
        self.git("rm", "--", "quantum")
        self.git("commit", "-qm", "missing console")
        self.assert_rejected(self.build("HEAD"), "expected regular Git blob: quantum")

    def test_missing_version_has_no_output(self):
        bad = self.commit("missing version", **{"install-panel.sh": SHEBANG + b"exit 72\n"})
        self.assert_rejected(self.build(bad), "invalid SCRIPT_VERSION")

    def test_shell_syntax_failure_has_no_output(self):
        for name, data in self.second_files.items():
            with self.subTest(script=name):
                bad = self.commit("invalid Bash", **{**self.second_files, name: data + b"if true; then\n"})
                self.assert_rejected(self.build(bad), f"bash -n failed: {name}")

    def test_existing_artifact_is_not_replaced(self):
        self.assert_success(self.build(self.first))
        result = self.build(self.second)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("output path already exists", result.stderr)
        self.assert_artifact(self.out, self.first, "v1.7.7", self.first_files)

    def test_created_branch_packages_just_pushed_head(self):
        self.assert_success(self.push("0" * 40, created=True))
        self.assertEqual({p.name for p in self.out.iterdir()}, {f"dev-{self.second}"})
        self.assert_artifact(self.out / f"dev-{self.second}", self.second, "v1.7.8", self.second_files)

    def test_later_push_packages_every_newly_reachable_commit(self):
        tree = self.git("rev-parse", "HEAD^{tree}")
        side = self.git("commit-tree", tree, "-p", self.first, "-m", "side work")
        merged = self.git("commit-tree", tree, "-p", self.second, "-p", side, "-m", "merge work")
        self.git("checkout", "-q", "--detach", merged)
        self.assert_success(self.push(self.first, after=merged))
        commits = (self.second, side, merged)
        self.assertEqual({p.name for p in self.out.iterdir()}, {f"dev-{sha}" for sha in commits})
        for sha in commits:
            self.assert_artifact(self.out / f"dev-{sha}", sha, "v1.7.8", self.second_files)

    def test_bad_push_history_has_no_output(self):
        tree = self.git("rev-parse", "HEAD^{tree}")
        divergent = self.git("commit-tree", tree, "-p", self.first, "-m", "divergent")
        cases = (
            ("unknown", "f" * 40, {}, "unknown commit"),
            ("divergent", divergent, {}, "not an ancestor"),
            ("deleted", self.second, {"after": "0" * 40, "deleted": True}, "deleted push"),
            ("forced", self.first, {"forced": True}, "forced push"),
            ("wrong checkout", "0" * 40, {"after": self.first, "created": True}, "checkout HEAD"),
            ("not a creation", "0" * 40, {}, "before SHA"),
        )
        for name, before, flags, message in cases:
            with self.subTest(case=name):
                self.assert_rejected(self.push(before, **flags), message)

    def test_push_validates_all_candidates_before_writing(self):
        bad = self.commit("invalid middle commit", quantum=SHEBANG + b"if true; then\n")
        fixed = self.commit("valid head", quantum=self.second_files["quantum"])
        result = self.push(self.first, after=fixed)
        self.assert_rejected(result, f"{bad}: bash -n failed: quantum")


if __name__ == "__main__":
    unittest.main()
