# Quantum Agent

`quantum-agent` is the agent that runs on every tunnel server. It keeps one
outbound connection to the Panel, applies the desired state the Panel pushes,
and runs the tunnel engines. Tunnels stay up while the Panel is offline.

The Panel (the management server) is a separate repository:
[Dark-modem/quantum-panel](https://github.com/Dark-modem/quantum-panel).

## Install

The installer needs root and systemd. Create an enrollment token in the Panel,
save it to a file, then run this on the tunnel server:

```bash
sudo bash <(curl -fsSL https://raw.githubusercontent.com/Dark-modem/quantum-panel/main/install.sh) \
  --agent --server https://<panel-domain>/<base> --token-file ./enroll-token
```

- `--server` is the Panel's login address without the trailing slash. The
  base path is part of it; a bare host fails at enrollment.
- The token can also be passed with `QUANTUM_ENROLL_TOKEN=...` instead of
  `--token-file`.
- Other options go to the installer unchanged: `--name NAME`,
  `--role iran|foreign`, `--ssh-port N`, `--open PORT/tcp` (or `/udp`, may be
  repeated), `--enable-firewall`, `--with-fail2ban` and `--no-start`.
- `--version vX.Y.Z` installs one exact release instead of the newest.

The script downloads the release bundle from the Panel repository, verifies
its sha256 and, when openssl is present, its ed25519 signature, then runs the
`install-agent.sh` shipped inside it. That installer places
`/usr/local/bin/quantum-agent`, enables `gre-agent.service` and keeps the
enrollment in `/etc/quantum-agent`. It also enables IP forwarding, adds a
sysctl drop-in, makes the journal persistent and adds an allow rule for the
SSH port. It never changes the firewall policy unless `--enable-firewall` is
given.

## Uninstall

Run the same command with `--uninstall` in place of the install options. The
service, the binary and the drop-ins are removed; `/etc/quantum-agent` is
kept. Add `--purge` to delete that directory as well. `--server` must still
be present.

```bash
sudo bash <(curl -fsSL https://raw.githubusercontent.com/Dark-modem/quantum-panel/main/install.sh) \
  --agent --server https://<panel-domain>/<base> --uninstall
```

## Build from source

```bash
go build -o quantum-agent ./cmd/quantum-agent
```
