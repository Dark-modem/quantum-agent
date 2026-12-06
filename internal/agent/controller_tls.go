package agent

// How the agent authenticates the controller (the panel) on every connection
// — the WebSocket of the run loop and the one HTTPS fetch of the selective
// FRP activation. Both checks run BEFORE the agent sends anything:
//
//  1. the system trust store verifies the certificate chain: a public CA
//     behind a domain, or the Panel's own CA, anchored by the installer, for
//     a panel installed without a domain;
//  2. the controller pins verify the CERTIFICATE AUTHORITY: the public keys
//     of every certificate that issued another one in the verified chain(s)
//     — root, intermediates, cross-signatures.
//
// The pins live in controller-pins.json. They are recorded at the first
// verified connection and kept across restarts; a later connection must
// chain through at least one of them. The Panel's own certificate is
// deliberately not pinned: it is renewed on a schedule (about every 60 days
// behind nginx with Let's Encrypt, every 825 days from the Panel's own CA)
// and a pin on it would cut every agent off at each renewal. A renewed
// certificate, or a new intermediate under the same root, keeps working.
// Only a replaced certificate authority is refused, and that needs an
// operator on this host: `agent unpin` (install-agent.sh --unpin), after
// verifying the panel.

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/Dark-modem/quantum-agent/internal/infra"
)

// agentTLSRoots is where certificate verification finds its trust anchors:
// nil means the system trust store. Tests inject their own roots.
var agentTLSRoots = func() *x509.CertPool { return nil }

// agentControllerPins is the record at <infra.ConfigDir>/controller-pins.json.
type agentControllerPins struct {
	Origin string   `json:"origin"`      // scheme://host[:port] the pins belong to
	SPKIs  []string `json:"spki_sha256"` // sorted; SHA-256 over the DER SubjectPublicKeyInfo
}

var agentControllerPinHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func agentControllerPinsPath() string { return filepath.Join(infra.ConfigDir, "controller-pins.json") }

// agentLoadControllerPins reads the record. No record is (zero, false, nil);
// a record that exists but cannot be read or understood is an error — the
// agent must not quietly start over from a damaged file.
func agentLoadControllerPins() (agentControllerPins, bool, error) {
	var p agentControllerPins
	b, err := os.ReadFile(agentControllerPinsPath())
	if errors.Is(err, os.ErrNotExist) {
		return p, false, nil
	}
	if err != nil {
		return p, true, err
	}
	if json.Unmarshal(b, &p) != nil || p.Origin == "" || len(p.SPKIs) == 0 {
		return agentControllerPins{}, true, errors.New("controller-pins.json is not a pin record")
	}
	for _, s := range p.SPKIs {
		if !agentControllerPinHex.MatchString(s) {
			return agentControllerPins{}, true, errors.New("controller-pins.json is not a pin record")
		}
	}
	return p, true, nil
}

func agentSaveControllerPins(p agentControllerPins) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return agentAtomicWrite(agentControllerPinsPath(), append(b, '\n'), 0600)
}

// agentClearControllerPins forgets the recorded certificate authority; the
// next verified connection records it again. It also removes a record that
// cannot be read — this is the way out of a damaged one.
func agentClearControllerPins() error {
	if err := os.Remove(agentControllerPinsPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// agentControllerOrigin reduces a controller address to what pins belong to:
// scheme://host[:port] in lower case, without the base path. The second
// result says whether the address uses TLS.
func agentControllerOrigin(server string) (string, bool) {
	s := strings.TrimRight(strings.TrimSpace(server), "/")
	if !strings.Contains(s, "://") {
		s = "http://" + s // agentWSURL dials a bare host without TLS
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return "", false
	}
	overTLS := false
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		overTLS = true
	case "http", "ws":
	default:
		return "", false
	}
	scheme, host, defaultPort := "http", strings.ToLower(u.Hostname()), "80"
	if overTLS {
		scheme, defaultPort = "https", "443"
	}
	// A default port is the same origin as none.
	if port := u.Port(); port != "" && port != defaultPort {
		host = net.JoinHostPort(host, port)
	}
	return scheme + "://" + host, overTLS
}

// agentSPKIPin is the pin of one certificate: SHA-256 over the DER
// SubjectPublicKeyInfo (same shape as the peer-link pin in peer.go).
func agentSPKIPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// agentControllerChainPins lists the certificate authorities of a verified
// connection: every certificate that issued another one in any of the
// verified chains (all but the first of each), plus the last certificate of
// a one-certificate chain — a self-signed certificate is its own authority.
func agentControllerChainPins(state tls.ConnectionState) []string {
	seen := map[string]bool{}
	var pins []string
	for _, chain := range state.VerifiedChains {
		for i, cert := range chain {
			if i == 0 && len(chain) > 1 {
				continue
			}
			if pin := agentSPKIPin(cert); !seen[pin] {
				seen[pin] = true
				pins = append(pins, pin)
			}
		}
	}
	sort.Strings(pins)
	return pins
}

func agentPinPrefixes(pins []string) string {
	out := make([]string, len(pins))
	for i, p := range pins {
		out[i] = p[:12]
	}
	return strings.Join(out, ",")
}

// agentVerifyControllerChain accepts a connection whose certificate
// authorities include a recorded key. Pins are hashes of public keys, not
// secrets: the error names both sides so an operator can see what changed.
func agentVerifyControllerChain(got, pinned []string) error {
	for _, g := range got {
		for _, p := range pinned {
			if g == p {
				return nil
			}
		}
	}
	return fmt.Errorf("controller TLS certificate authority changed: pinned %s, got %s — refusing to connect (possible MITM, or the panel's certificate authority was replaced; verify the panel, then run `agent unpin` on this host)", agentPinPrefixes(pinned), agentPinPrefixes(got))
}

// agentPinsMu serializes the first-use recording: the run loop dials one
// connection at a time, but two attempts must never both take themselves
// for the first.
var agentPinsMu sync.Mutex

func agentRecordControllerPins(origin string, got []string) error {
	agentPinsMu.Lock()
	defer agentPinsMu.Unlock()
	if cur, exists, err := agentLoadControllerPins(); err != nil {
		return err
	} else if exists && cur.Origin == origin {
		return agentVerifyControllerChain(got, cur.SPKIs) // recorded by an earlier attempt
	}
	if err := agentSaveControllerPins(agentControllerPins{Origin: origin, SPKIs: got}); err != nil {
		return fmt.Errorf("cannot record the controller's certificate authority: %w", err)
	}
	keys := "keys"
	if len(got) == 1 {
		keys = "key"
	}
	log.Printf("[agent] controller certificate authority recorded for %s (%d %s)", origin, len(got), keys)
	return nil
}

// agentControllerTLS is the TLS configuration of a controller connection.
// The record is read when the connection is set up — so an `agent unpin`
// needs no restart — and enforced inside the handshake: VerifyConnection
// runs after the normal verification and before any credential is sent.
// pinned says whether a record existed for this controller; without one the
// connection records what the trust store verified (first use). The
// configuration is nil for an address without TLS.
func agentControllerTLS(server string) (cfg *tls.Config, pinned bool, err error) {
	origin, overTLS := agentControllerOrigin(server)
	record, exists, err := agentLoadControllerPins()
	if err != nil {
		return nil, false, fmt.Errorf("cannot read the controller pins: %w", err)
	}
	if !overTLS {
		// Plain HTTP has nothing to verify. A controller whose authority was
		// recorded for TLS is not accepted without it.
		if exists && agentSameOrigin(record.Origin, "https://"+strings.TrimPrefix(origin, "http://")) {
			return nil, false, errors.New("pinned controller requires WSS")
		}
		return nil, false, nil
	}
	cfg = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: agentTLSRoots()}
	if !exists || record.Origin != origin {
		// First use — or a record for another controller, which says nothing
		// about this one.
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			got := agentControllerChainPins(state)
			if len(got) == 0 {
				return errors.New("controller TLS chain was not verified")
			}
			return agentRecordControllerPins(origin, got)
		}
		return cfg, false, nil
	}
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		got := agentControllerChainPins(state)
		if len(got) == 0 {
			return errors.New("controller TLS chain was not verified")
		}
		return agentVerifyControllerChain(got, record.SPKIs)
	}
	return cfg, true, nil
}

// agentControllerPinned reports whether the agent has recorded the
// certificate authority of this controller.
func agentControllerPinned(server string) bool {
	_, pinned, err := agentControllerTLS(server)
	return err == nil && pinned
}

// agentControllerPinsSummary describes the record for status and diag.
func agentControllerPinsSummary() map[string]any {
	p, exists, err := agentLoadControllerPins()
	switch {
	case err != nil:
		return map[string]any{"error": err.Error()}
	case !exists:
		return nil
	}
	return map[string]any{"origin": p.Origin, "certificate_authorities": len(p.SPKIs), "spki_sha256_prefix": agentPinPrefixes(p.SPKIs)}
}

// agentUnpinCmd implements `agent unpin`: forget the recorded controller
// certificate authority, for an operator who has verified that the panel's
// authority really changed. The next verified connection records the new
// one. The running agent re-reads the record at every connection attempt,
// so it needs no restart.
func agentUnpinCmd() int {
	p, exists, err := agentLoadControllerPins()
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent: the controller pin record cannot be read (%v) — removing it\n", err)
	} else if !exists {
		fmt.Printf("agent: no controller TLS pins recorded in %s — nothing to clear\n", agentControllerPinsPath())
		return 0
	}
	if err := agentClearControllerPins(); err != nil {
		fmt.Fprintf(os.Stderr, "agent: cannot remove the controller pin record: %v\n", err)
		return 1
	}
	fmt.Printf("agent: controller TLS pins cleared (they were recorded for %s: %s)\n", p.Origin, agentPinPrefixes(p.SPKIs))
	fmt.Println("the next VERIFIED connection records the certificate authority again. When the panel's CA changed, trust the new one first: install-agent.sh --server <url> --ca-file quantum-ca.crt --unpin")
	return 0
}
