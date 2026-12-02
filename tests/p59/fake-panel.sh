#!/usr/bin/env bash
# tests/p59/fake-panel.sh — stand-in "quantum-panel binary" for installer
# container tests. Passed to install-panel.sh via --binary/--checksum (the
# installer copies it to /usr/local/bin/quantum-panel and later execs it for
# the credential step, exactly like the real binary).
case "${1:-}" in
    password)
        d="${GRE_PANEL_DIR:-/etc/quantum-panel}"
        mkdir -p "$d"
        # Stable synthetic base path, like the real binary's first-run config.
        printf '{"pass_hash":"fake-hash","username":"admin","port":7777,"tls_port":7443,"base_path":"qtest-ui"}\n' > "$d/panel.json"
        echo 'Password: fake-test-credential'
        exit 0;;
    version)
        echo "quantum-panel fake v0 (test stand-in)"
        exit 0;;
    *)
        exit 0;;
esac
