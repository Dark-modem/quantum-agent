# Quantum Agent

`quantum-agent` is the agent that runs on every tunnel server. It keeps one
outbound connection to the Panel, applies the desired state the Panel pushes,
and runs the tunnel engines. Tunnels stay up while the Panel is offline.

The Panel (the management server) is a separate repository:
[Dark-modem/quantum-panel](https://github.com/Dark-modem/quantum-panel).

## Install

The Panel's **Add agent** dialog prints this command with its own address and
a fresh token. Run it on the tunnel server as any user who may use sudo: the
script takes root itself. It needs systemd.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Dark-modem/quantum-agent/main/install-agent.sh) \
  --server https://<panel-host>/<base> --token <token>
```

To read the script before running it, download it first:

```bash
curl -fsSL https://raw.githubusercontent.com/Dark-modem/quantum-agent/main/install-agent.sh -o install-agent.sh
bash install-agent.sh --server https://<panel-host>/<base> --token <token>
```

- `--server` is the Panel's login address without the trailing slash. The
  base path is part of it; a bare host fails at enrollment. A Panel installed
  by IP address includes its port, for example `https://203.0.113.10:7443/<base>`.
- A Panel installed without a domain serves HTTPS with its **own CA**, and
  the agent verifies the Panel before it sends anything, so that CA has to be
  trusted on the agent's server. On the Panel's own server the installer
  finds it by itself. On any other server copy `/etc/quantum-panel/tls/quantum-ca.crt`
  there (or download it from the Panel's TLS page) and pass `--ca-file quantum-ca.crt`.
  The CA is installed into the host trust store as `quantum-panel-ca.crt`
  only after it is proven to sign this Panel's certificate, and
  `--uninstall` removes it. Without it the installer stops before the token
  is used and says so.
- The token can also be passed with `--token-file FILE` or
  `QUANTUM_ENROLL_TOKEN=...`. Enrollment tokens are single-use.
- Other options: `--name NAME`, `--role iran|foreign`, `--ssh-port N`,
  `--open PORT/tcp` (or `/udp`, may be repeated), `--enable-firewall`,
  `--with-fail2ban` and `--no-start`.
- `--version vX.Y.Z` installs one exact release instead of the newest.

The script needs nothing else. It resolves the newest release of the Panel
repository (pre-releases included) and verifies the signed bundle before
anything is installed: the bundle's sha256, the ed25519 signature of
`SHA256SUMS` against the release key pinned in the script, and the agent
binary against the bundle's own checksums. A bad hash or signature stops the
install. The installer then places `/usr/local/bin/quantum-agent`, enables
`gre-agent.service` and keeps the enrollment in `/etc/quantum-agent`. It also
enables IP forwarding, adds a sysctl drop-in, makes the journal persistent and
adds an allow rule for the SSH port. It never changes the firewall policy
unless `--enable-firewall` is given.

Offline: copy a verified release bundle to the server and run the
`install-agent.sh` it contains, or pass `--binary FILE --checksum SHA256`.

## Upgrade, check, uninstall

```bash
bash install-agent.sh --upgrade       # newest verified release; config and identity are kept
bash install-agent.sh --check         # service, enrollment and SSH path; with --server also the panel certificate
bash install-agent.sh --uninstall     # add --purge to delete /etc/quantum-agent as well
bash install-agent.sh --verify-only   # downloads and verifies only; installs nothing
```

## Build from source

```bash
go build -o quantum-agent ./cmd/quantum-agent
```
