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
- `--version vX.Y.Z` installs one exact release. `--dev-build` (or
  `--version dev`) installs the newest Dev build — for a test server only.
  `--dev` fetches the `dev` branch's own installer and continues with it (a
  script change needs no rebuild); the release a plain install gets is
  unchanged.

The script needs nothing else. A plain install takes the version meant to go
out: the release marked **Latest**, or — until there is one — the newest
pre-release of the Panel repository. It never takes a Dev build. The version
file on the `main` branch names that version; the public feed and then the
API answer when that file is filtered. It verifies the signed bundle before
anything is installed: the bundle's sha256, the ed25519 signature of
`SHA256SUMS` against the release key pinned in the script, and the agent
binary against the bundle's own checksums. A bad hash or signature stops the
install. The installer then places `/usr/local/bin/quantum-agent`, enables
`quantum-agent.service` (hosts installed before the rename still run `gre-agent.service`; the installer migrates them in place) and keeps the enrollment in `/etc/quantum-agent`. It also
enables IP forwarding, adds a sysctl drop-in, makes the journal persistent and
adds an allow rule for the SSH port. It never changes the firewall policy
unless `--enable-firewall` is given.

Offline: copy a verified release bundle to the server and run the
`install-agent.sh` it contains, or pass `--binary FILE --checksum SHA256`.

## Upgrade, check, uninstall

```bash
bash install-agent.sh --upgrade       # the version a plain install gets; config and identity are kept
bash install-agent.sh --check         # service, enrollment and SSH path; with --server also the panel certificate
bash install-agent.sh --uninstall     # add --purge to delete /etc/quantum-agent as well
bash install-agent.sh --verify-only   # downloads and verifies only; installs nothing
bash install-agent.sh --unpin         # a replaced certificate authority — see below
```

## The Panel's certificate authority

At its first verified connection the agent records the **certificate authority**
keys of the Panel — root and intermediates, in `/etc/quantum-agent/controller-pins.json`
— and from then on refuses a Panel whose certificate does not chain through one of
them, before it sends its credentials. The Panel's own certificate is not pinned: it
is renewed on a schedule, and a renewed certificate keeps every agent connected.
Only a replaced certificate authority is refused: a new CA in IP mode, or another CA
behind a domain. The agent then logs `certificate authority changed` and waits for an
operator on that server, who has verified that the Panel really changed:

```bash
bash install-agent.sh --unpin                    # behind a domain
bash install-agent.sh --server https://<panel-host>:7443/<base> --ca-file quantum-ca.crt --unpin
                                                 # IP mode: the new CA is trusted in the same step
```

The agent records the new authority at its next verified connection.
`quantum-agent status` and `quantum-agent diag` show what is recorded.

## Build from source

```bash
go build -o quantum-agent ./cmd/quantum-agent
```
