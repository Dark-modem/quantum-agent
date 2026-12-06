package agent

// Tests for the controller certificate pins (controller_tls.go): what is
// pinned, what is refused, and that the agent's credentials never travel on
// a connection the pins did not accept.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dark-modem/quantum-agent/internal/infra"
	"github.com/gorilla/websocket"
)

// pinsCA is one certificate authority of the test hierarchy.
type pinsCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func pinsSerial(t *testing.T) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// newPinsCA makes an authority: self-signed when parent is nil, issued by
// it otherwise.
func newPinsCA(t *testing.T, parent *pinsCA, cn string) *pinsCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          pinsSerial(t),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		tmpl.MaxPathLen = 0
		signer, signerKey = parent.cert, parent.key
	} else {
		tmpl.MaxPathLen = 1
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &pinsCA{cert: cert, key: key}
}

// leaf issues a server certificate for the loopback address, as the panel's
// own certificate: it is what gets renewed.
func (ca *pinsCA) leaf(t *testing.T) (*x509.Certificate, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: pinsSerial(t),
		Subject:      pkix.Name{CommonName: "controller"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// withChain makes the server present its certificate together with the
// authorities up to (not including) the root, as nginx does behind a domain.
func withChain(cert tls.Certificate, issuers ...*pinsCA) tls.Certificate {
	for _, ca := range issuers {
		cert.Certificate = append(cert.Certificate, ca.cert.Raw)
	}
	return cert
}

// pinsState is what the TLS handshake reports for a verified connection:
// the leaf, then each authority up to the root.
func pinsState(leaf *x509.Certificate, issuers ...*pinsCA) tls.ConnectionState {
	chain := []*x509.Certificate{leaf}
	for _, ca := range issuers {
		chain = append(chain, ca.cert)
	}
	return tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{chain}}
}

// pinsServer is a controller double: TLS with a swappable certificate, a
// count of the requests that reached it, and of those that carried the
// agent's credentials.
type pinsServer struct {
	srv          *httptest.Server
	presented    atomic.Pointer[tls.Certificate]
	requests     atomic.Int32
	credentialed atomic.Int32
	body         string
}

func newPinsServer(t *testing.T) *pinsServer {
	t.Helper()
	ps := &pinsServer{body: "pack-bytes"}
	ps.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ps.requests.Add(1)
		if r.Header.Get(agentIDHeader) != "" || r.Header.Get(agentKeyHeader) != "" {
			ps.credentialed.Add(1)
		}
		if r.URL.Path == agentWSPath {
			if conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil); err == nil {
				_ = conn.Close()
			}
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/agent/core-staged/") {
			_, _ = w.Write([]byte(ps.body))
			return
		}
		http.NotFound(w, r)
	}))
	ps.srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return ps.presented.Load(), nil
	}}
	ps.srv.StartTLS()
	// httptest put its own certificate into Certificates. The agent dials an
	// IP address, so there is no SNI — and without SNI, Go serves Certificates
	// before it asks GetCertificate.
	ps.srv.TLS.Certificates = nil
	t.Cleanup(ps.srv.Close)
	return ps
}

func (ps *pinsServer) serve(cert tls.Certificate) { ps.presented.Store(&cert) }

// URL is the controller address the agent enrolls with: https://127.0.0.1:<port>.
func (ps *pinsServer) URL() string { return ps.srv.URL }

// pinsTrust makes the test's roots the system trust store of the agent.
func pinsTrust(t *testing.T, roots ...*pinsCA) {
	t.Helper()
	pool := x509.NewCertPool()
	for _, ca := range roots {
		pool.AddCert(ca.cert)
	}
	old := agentTLSRoots
	agentTLSRoots = func() *x509.CertPool { return pool }
	t.Cleanup(func() { agentTLSRoots = old })
}

func TestAgentControllerChainPins(t *testing.T) {
	rootA := newPinsCA(t, nil, "A")
	midA1 := newPinsCA(t, rootA, "A1")
	midA2 := newPinsCA(t, rootA, "A2")
	rootB := newPinsCA(t, nil, "B")
	leafCert, _ := midA1.leaf(t)
	want := []string{agentSPKIPin(rootA.cert), agentSPKIPin(midA1.cert)}
	sort.Strings(want)

	got := agentControllerChainPins(pinsState(leafCert, midA1, rootA))
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("a chain pins its authorities, sorted and without the leaf: got %v want %v", got, want)
	}
	for _, pin := range got {
		if len(pin) != 64 || pin == agentSPKIPin(leafCert) {
			t.Fatalf("the panel's own certificate must not be pinned: %v", got)
		}
	}
	state := pinsState(leafCert, midA1, rootA)
	otherLeaf, _ := midA2.leaf(t)
	state.VerifiedChains = append(state.VerifiedChains, pinsState(otherLeaf, midA2, rootA).VerifiedChains...)
	// Both verified chains contribute; each chain's own leaf stays out.
	if got := agentControllerChainPins(state); len(got) != 3 {
		t.Fatalf("every verified chain contributes its authorities: got %v", got)
	}
	if got := agentControllerChainPins(pinsState(rootB.cert)); len(got) != 1 || got[0] != agentSPKIPin(rootB.cert) {
		t.Fatalf("a self-signed certificate is its own authority: got %v", got)
	}
	if got := agentControllerChainPins(tls.ConnectionState{}); len(got) != 0 {
		t.Fatalf("an unverified connection has no authorities: got %v", got)
	}
}

func TestAgentControllerOrigin(t *testing.T) {
	cases := []struct {
		server, origin string
		overTLS        bool
	}{
		{"https://Panel.Example:7443/base/", "https://panel.example:7443", true},
		{"https://panel.example:443", "https://panel.example", true},
		{"https://panel.example", "https://panel.example", true},
		{"wss://panel.example:7443", "https://panel.example:7443", true},
		{"https://[::1]:7443", "https://[::1]:7443", true},
		{"http://panel.example:80/x", "http://panel.example", false},
		{"http://panel.example:7777", "http://panel.example:7777", false},
		{"panel.example:7443", "http://panel.example:7443", false}, // agentWSURL dials a bare host without TLS
		{"https://user@panel.example", "", false},
		{"ftp://panel.example", "", false},
	}
	for _, c := range cases {
		origin, overTLS := agentControllerOrigin(c.server)
		if origin != c.origin || overTLS != c.overTLS {
			t.Fatalf("%q: got (%q, %v), want (%q, %v)", c.server, origin, overTLS, c.origin, c.overTLS)
		}
	}
}

func TestAgentControllerTLSRules(t *testing.T) {
	withTempConfig(t)
	rootA := newPinsCA(t, nil, "A")
	midA1 := newPinsCA(t, rootA, "A1")
	midA2 := newPinsCA(t, rootA, "A2")
	rootB := newPinsCA(t, nil, "B")
	const server = "https://panel.example:7443/base"
	recorded := agentControllerPins{Origin: "https://panel.example:7443", SPKIs: []string{agentSPKIPin(rootA.cert), agentSPKIPin(midA1.cert)}}
	sort.Strings(recorded.SPKIs)

	// First use: nothing recorded, so the verified authorities are.
	cfg, pinned, err := agentControllerTLS(server)
	if err != nil || cfg == nil || pinned {
		t.Fatalf("first use: cfg=%v pinned=%v err=%v", cfg, pinned, err)
	}
	if err := cfg.VerifyConnection(pinsState(first(midA1.leaf(t)), midA1, rootA)); err != nil {
		t.Fatalf("first use must record: %v", err)
	}
	if p, exists, err := agentLoadControllerPins(); err != nil || !exists || !reflect.DeepEqual(p, recorded) {
		t.Fatalf("record after first use: %+v exists=%v err=%v", p, exists, err)
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Fatal("an unverified chain must be refused")
	}

	// Recorded: a renewed certificate and a new intermediate under the same
	// root keep working; the record does not grow.
	cfg, pinned, err = agentControllerTLS(server)
	if err != nil || !pinned {
		t.Fatalf("after recording: pinned=%v err=%v", pinned, err)
	}
	for _, state := range []tls.ConnectionState{pinsState(first(midA1.leaf(t)), midA1, rootA), pinsState(first(midA2.leaf(t)), midA2, rootA), pinsState(first(rootA.leaf(t)), rootA)} {
		if err := cfg.VerifyConnection(state); err != nil {
			t.Fatalf("a certificate under a recorded authority must pass: %v", err)
		}
	}
	err = cfg.VerifyConnection(pinsState(first(rootB.leaf(t)), rootB))
	if err == nil || !strings.Contains(err.Error(), "certificate authority changed") || !strings.Contains(err.Error(), "agent unpin") {
		t.Fatalf("another certificate authority must be refused with the way out, got %v", err)
	}
	if p, _, _ := agentLoadControllerPins(); !reflect.DeepEqual(p, recorded) {
		t.Fatalf("a refused connection must not change the record: %+v", p)
	}

	// A record for another controller says nothing about this one.
	if _, pinned, err := agentControllerTLS("https://other.example:7443"); err != nil || pinned {
		t.Fatalf("a record for another origin: pinned=%v err=%v", pinned, err)
	}

	// Without TLS nothing is verified, but a controller whose authority was
	// recorded for TLS is not accepted downgraded.
	if cfg, pinned, err := agentControllerTLS("http://panel.example:7443/base"); err == nil || cfg != nil || pinned {
		t.Fatalf("downgrade of a pinned controller: cfg=%v pinned=%v err=%v", cfg, pinned, err)
	}
	if cfg, _, err := agentControllerTLS("http://panel.example:7777"); err != nil || cfg != nil {
		t.Fatalf("plain HTTP elsewhere: cfg=%v err=%v", cfg, err)
	}

	// A damaged record is an error, never a fresh start.
	if err := os.WriteFile(agentControllerPinsPath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := agentControllerTLS(server); err == nil {
		t.Fatal("a damaged record must refuse the connection")
	}
	if err := os.WriteFile(agentControllerPinsPath(), []byte(`{"origin":"https://panel.example:7443","spki_sha256":["abc"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := agentControllerTLS(server); err == nil {
		t.Fatal("a record without valid pins must refuse the connection")
	}

	// A record that cannot be written refuses the connection too.
	withTempConfig(t)
	pinsUnwritable(t)
	cfg, pinned, err = agentControllerTLS(server)
	if err != nil || pinned {
		t.Fatalf("setup: pinned=%v err=%v", pinned, err)
	}
	if err := cfg.VerifyConnection(pinsState(first(midA1.leaf(t)), midA1, rootA)); err == nil {
		t.Fatal("an authority that cannot be recorded must refuse the connection")
	}
}

// pinsUnwritable points the state dir at a directory nothing can be written
// to. Permission-based, so it means nothing to root: those runs skip the
// tests that need it.
func pinsUnwritable(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("needs a non-root user: the unwritable state dir is permission-based")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	infra.ConfigDir = dir
}

func first(cert *x509.Certificate, _ tls.Certificate) *x509.Certificate { return cert }

func TestAgentDialSendsCredentialsOnlyToPinnedController(t *testing.T) {
	withTempConfig(t)
	rootA := newPinsCA(t, nil, "A")
	midA1 := newPinsCA(t, rootA, "A1")
	midA2 := newPinsCA(t, rootA, "A2")
	rootB := newPinsCA(t, nil, "B")
	pinsTrust(t, rootA, rootB) // the host trusts both authorities; the pins must still tell them apart
	ps := newPinsServer(t)
	ident := agentIdentity{ID: "agt_pins", Key: "fixture-only", Server: ps.URL()}
	rootARecorded := agentControllerPins{Origin: ps.URL(), SPKIs: []string{agentSPKIPin(rootA.cert)}}

	dial := func(wantErr string) {
		t.Helper()
		ws, err := dialAgentWS(ident)
		if ws != nil {
			_ = ws.Close()
		}
		switch {
		case wantErr == "" && err != nil:
			t.Fatalf("dial must succeed, got %v", err)
		case wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)):
			t.Fatalf("dial must fail with %q, got %v", wantErr, err)
		}
	}
	record := func() agentControllerPins {
		t.Helper()
		p, exists, err := agentLoadControllerPins()
		if err != nil || !exists {
			t.Fatalf("no record: exists=%v err=%v", exists, err)
		}
		return p
	}

	// A panel in IP mode: its certificate alone, the authority from the store.
	_, leaf1 := rootA.leaf(t)
	ps.serve(leaf1)
	dial("")
	if p := record(); !reflect.DeepEqual(p, rootARecorded) {
		t.Fatalf("the panel's authority must be recorded: %+v", p)
	}
	if ps.requests.Load() != 1 || ps.credentialed.Load() != 1 {
		t.Fatalf("one credentialed request expected: requests=%d credentialed=%d", ps.requests.Load(), ps.credentialed.Load())
	}
	_, leaf2 := rootA.leaf(t)
	ps.serve(leaf2)
	dial("") // the certificate was renewed
	if p := record(); !reflect.DeepEqual(p, rootARecorded) {
		t.Fatalf("a renewed certificate must not change the record: %+v", p)
	}

	// A panel behind a domain: intermediate authorities in the chain.
	_, leafA1 := midA1.leaf(t)
	ps.serve(withChain(leafA1, midA1))
	dial("") // a new intermediate under the same root
	_, leafA2 := midA2.leaf(t)
	ps.serve(withChain(leafA2, midA2))
	dial("") // and another one: the recorded root is what they share
	_, leafB := rootB.leaf(t)
	ps.serve(withChain(leafB))
	before := ps.requests.Load()
	dial("certificate authority changed")
	if got := ps.requests.Load(); got != before {
		t.Fatalf("the credentials must not reach a controller with another authority: %d new requests", got-before)
	}

	if code := agentCmd([]string{"unpin"}); code != 0 {
		t.Fatalf("unpin: code %d", code)
	}
	if _, exists, _ := agentLoadControllerPins(); exists {
		t.Fatal("unpin must remove the record")
	}
	dial("") // the operator has verified the panel: recorded again, from this connection
	if p := record(); !reflect.DeepEqual(p, agentControllerPins{Origin: ps.URL(), SPKIs: []string{agentSPKIPin(rootB.cert)}}) {
		t.Fatalf("the new authority must be recorded: %+v", p)
	}
	if code := agentCmd([]string{"unpin"}); code != 0 {
		t.Fatalf("unpin without a record: code %d", code)
	}

	// A plain address for a controller recorded with TLS is refused before
	// anything is sent.
	ps.serve(withChain(leafB))
	dial("")
	before = ps.requests.Load()
	plain := agentIdentity{ID: ident.ID, Key: ident.Key, Server: "http://" + strings.TrimPrefix(ps.URL(), "https://")}
	if ws, err := dialAgentWS(plain); err == nil || !strings.Contains(err.Error(), "requires WSS") {
		if ws != nil {
			_ = ws.Close()
		}
		t.Fatalf("downgrade must be refused, got %v", err)
	}
	if got := ps.requests.Load(); got != before {
		t.Fatalf("a downgraded dial must send nothing: %d new requests", got-before)
	}

	// Not recorded as long as the record cannot be written.
	if code := agentCmd([]string{"unpin"}); code != 0 {
		t.Fatalf("unpin: code %d", code)
	}
	pinsUnwritable(t)
	before = ps.requests.Load()
	dial("cannot record")
	if got := ps.requests.Load(); got != before {
		t.Fatalf("an authority that cannot be recorded must stop the connection before HTTP: %d new requests", got-before)
	}
}

func TestAgentUnpinRemovesDamagedRecord(t *testing.T) {
	withTempConfig(t)
	if err := os.WriteFile(agentControllerPinsPath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := agentControllerTLS("https://panel.example:7443"); err == nil {
		t.Fatal("a damaged record must refuse the connection")
	}
	if code := agentCmd([]string{"unpin"}); code != 0 {
		t.Fatalf("unpin must also remove a damaged record: code %d", code)
	}
	if _, err := os.Stat(agentControllerPinsPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the record must be gone: %v", err)
	}
	if _, pinned, err := agentControllerTLS("https://panel.example:7443"); err != nil || pinned {
		t.Fatalf("after unpin the next connection records again: pinned=%v err=%v", pinned, err)
	}
}

func TestAgentFRPFetchNeedsRecordedController(t *testing.T) {
	withTempConfig(t)
	rootA := newPinsCA(t, nil, "A")
	midA1 := newPinsCA(t, rootA, "A1")
	rootB := newPinsCA(t, nil, "B")
	pinsTrust(t, rootA, rootB)
	ps := newPinsServer(t)
	ident := agentIdentity{ID: "agt_012345abcdef", Key: "fixture-only", Server: ps.URL()}
	candidate, grant := strings.Repeat("c", 64), strings.Repeat("d", 64)
	fetch := func() ([]byte, error) {
		return frpFetchSelectivePack(context.Background(), ident, candidate, grant)
	}

	_, leafB := rootB.leaf(t)
	ps.serve(leafB)
	if _, err := fetch(); err == nil || err.Error() != "enrolled FRP artifact transport is unavailable" || ps.requests.Load() != 0 {
		t.Fatalf("no record, no request: err=%v requests=%d", err, ps.requests.Load())
	}
	// The run loop's first connection is what records the authority.
	if ws, err := dialAgentWS(ident); err != nil {
		t.Fatal(err)
	} else {
		_ = ws.Close()
	}
	before := ps.requests.Load()
	if body, err := fetch(); err != nil || string(body) != ps.body {
		t.Fatalf("fetch under the recorded authority: body=%q err=%v", body, err)
	}
	if got := ps.requests.Load(); got != before+1 || ps.credentialed.Load() != 2 {
		t.Fatalf("one credentialed fetch expected: requests=%d→%d credentialed=%d", before, got, ps.credentialed.Load())
	}
	_, leafA := midA1.leaf(t)
	ps.serve(withChain(leafA, midA1))
	if _, err := fetch(); err == nil || err.Error() != "enrolled FRP artifact fetch failed" {
		t.Fatalf("another authority must fail the fetch, got %v", err)
	}
	if got := ps.requests.Load(); got != before+1 {
		t.Fatalf("the fetch must send nothing to another authority: %d new requests", got-before-1)
	}
}

func TestAgentControllerPinsSummary(t *testing.T) {
	withTempConfig(t)
	if agentControllerPinsSummary() != nil {
		t.Fatalf("no record, no summary: %v", agentControllerPinsSummary())
	}
	if err := agentSaveControllerPins(agentControllerPins{Origin: "https://panel.example:7443", SPKIs: []string{strings.Repeat("ab", 32)}}); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"origin": "https://panel.example:7443", "certificate_authorities": 1, "spki_sha256_prefix": "abababababab"}
	if got := agentControllerPinsSummary(); !reflect.DeepEqual(got, want) {
		t.Fatalf("summary: got %v want %v", got, want)
	}
	if err := os.WriteFile(agentControllerPinsPath(), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := agentControllerPinsSummary(); got["error"] == nil {
		t.Fatalf("a damaged record is reported: %v", got)
	}
}
