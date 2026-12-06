# Dev panel installer artifacts

Dev packaging runs on GitHub **pushes to `dev/panel-installer`**, not on local commits alone. A branch-creation push packages only its HEAD. A later fast-forward push packages every commit newly reachable from the pushed HEAD, including commits brought in by merges. If history is unavailable or invalid, or any candidate fails validation, the run does not upload an artifact.

Find the download under **Actions → Dev panel installer → the relevant push run → Artifacts**. The ZIP is named `dev-panel-installer-<pushed-sha>-<run-id>-<attempt>` and contains one `dev-<full-commit-sha>/` directory per packaged commit. This is an Actions artifact, not a GitHub Release.

## Ways to install

An install needs exactly one way to reach the panel:

- `--domain <fqdn>`: the panel binds loopback only; nginx with a Let's Encrypt certificate is the public door (ports 80/443).
- `--ip [IPv4]`: no domain and no nginx. The panel serves HTTPS itself on its TLS port (7443 by default) with a certificate from its own CA (`quantum-panel tls ip`), and the cleartext listener stays on `127.0.0.1`. The installer verifies the complete login page on the server against the panel's own CA and does not test public reachability. Browsers warn about the certificate once; the CA file is `/etc/quantum-panel/tls/quantum-ca.crt`. Without an address, the public IPv4 is taken from the default route; a host behind NAT needs `--ip <address>`.

Giving both is refused. In the menu, `[1]` asks which way first. A later run with the other mode converges the panel bind to that mode and leaves the other mode's files in place. `--check`, the menu status table and "Login details" read the installed mode from `/etc/quantum-panel/install-mode`, falling back to the TLS metadata or the nginx site. `--check-external` applies to the domain mode only, because it needs a publicly trusted certificate.

Agents of an IP-mode panel need its CA, because the agent verifies the panel against the system trust store before it sends anything. `install-agent.sh` takes `/etc/quantum-panel/tls/quantum-ca.crt` by itself on the panel's own server; on any other server the operator copies the file there and passes `--ca-file`. It anchors the CA as `quantum-panel-ca.crt` only after proving that it signs this panel's certificate, and its `--uninstall` removes it. The panel installer's `--uninstall` removes that anchor as well, together with the pre-nginx `quantum-panel-selfsigned.crt`.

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
