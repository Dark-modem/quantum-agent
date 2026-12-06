# Dev panel installer artifacts

Dev packaging runs on GitHub **pushes to `dev/panel-installer`**, not on local commits alone. A branch-creation push packages only its HEAD. A later fast-forward push packages every commit newly reachable from the pushed HEAD, including commits brought in by merges. If history is unavailable or invalid, or any candidate fails validation, the run does not upload an artifact.

Find the download under **Actions → Dev panel installer → the relevant push run → Artifacts**. The ZIP is named `dev-panel-installer-<pushed-sha>-<run-id>-<attempt>` and contains one `dev-<full-commit-sha>/` directory per packaged commit. This is an Actions artifact, not a GitHub Release.

## Local fallback and verification

From a checkout containing the tool, use Python 3, Git and Bash (on Windows, use Git Bash and `python` if `python3` is unavailable). Pick the exact commit and a new output directory whose parent already exists:

```bash
commit=ef80d68cb829dc5ce07a658dd3bb857c331dc2d6
out="$HOME/dev-$commit"
python3 -I tools/dev-panel-installer.py build --repo . --ref "$commit" --out "$out"
python3 -I tools/dev-panel-installer.py verify --dir "$out"
```

For a download, extract into a fresh directory and run `verify --dir` on its `dev-<full-commit-sha>/` folder using the trusted local tool. `build` reads the committed `install-panel.sh` and `quantum` blobs, ignoring checkout edits. `manifest.json` records the full commit SHA, the separate Dev ID, the installer’s unchanged `SCRIPT_VERSION` (`v1.7.8` at the example commit), and both SHA-256 digests. Verification checks local integrity and `bash -n` syntax only. It does not authenticate the publisher, run either script, build Panel, or establish Ubuntu 26 compatibility.

Before using downloaded scripts, confirm their provenance and independently match their bytes to the expected trusted commit. Pin and verify a trusted, compatible Panel binary separately. Only run a real install on the nominated disposable Ubuntu host after the user confirms scope and DNS and a backup is ready. Never pipe `curl` directly into Bash.

Only Dev packaging is automatic. Each Pre-release or Stable promotion requires the owner's separate approval of the exact tested bytes.
