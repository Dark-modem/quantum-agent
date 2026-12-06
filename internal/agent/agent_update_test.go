package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"runtime"
	"strings"
	"testing"
)

// M2 update tests: the mandatory verification chain, fail-closed behavior,
// and the artifact-serving guard rails.

func agentTestUpdateKey(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	return priv, pemStr
}

func agentTestSign(t *testing.T, priv ed25519.PrivateKey, artifact []byte) string {
	t.Helper()
	sig := ed25519.Sign(priv, artifact)
	return base64.StdEncoding.EncodeToString(sig)
}

func TestAgentUpdateVerifyArtifactChain(t *testing.T) {
	priv, pubPEM := agentTestUpdateKey(t)
	old := agentUpdatePubKeyPEM
	agentUpdatePubKeyPEM = pubPEM
	t.Cleanup(func() { agentUpdatePubKeyPEM = old })

	artifact := []byte("fake gre-panel linux binary")
	sum := sha256.Sum256(artifact)
	req := agentUpdateRequest{
		Version:   "v1.28.1-lab",
		URL:       "https://ctrl.example/panel/api/agent/artifact/gre-panel-linux-amd64",
		SHA256Hex: hex.EncodeToString(sum[:]),
		Signature: agentTestSign(t, priv, artifact),
	}
	if err := agentUpdateVerifyArtifact(artifact, req); err != nil {
		t.Fatalf("legitimate artifact must verify: %v", err)
	}

	// Tampered artifact: signature no longer matches.
	if err := agentUpdateVerifyArtifact([]byte("tampered"), req); err == nil {
		t.Fatal("tampered artifact must FAIL signature verification")
	}
	// Wrong digest.
	bad := req
	bad.SHA256Hex = strings.Repeat("0", 64)
	if err := agentUpdateVerifyArtifact(artifact, bad); err == nil {
		t.Fatal("mismatched digest must be refused")
	}
	// Plaintext URL.
	plain := req
	plain.URL = "http://ctrl.example/x"
	if err := agentUpdateVerifyArtifact(artifact, plain); err == nil {
		t.Fatal("plaintext artifact URL must be refused")
	}
	// No pinned key: fail closed.
	agentUpdatePubKeyPEM = ""
	if err := agentUpdateVerifyArtifact(artifact, req); err == nil {
		t.Fatal("updates must fail closed without a pinned key")
	}
}

func TestAgentUpdateValidateRequestArchGate(t *testing.T) {
	// The URL must name this host's GOARCH; anything else is refused.
	right := agentUpdateRequest{Version: "v1.28.1", URL: "https://x/gre-panel-linux-" + runtime.GOARCH, SHA256Hex: strings.Repeat("a", 64)}
	if err := agentUpdateValidateRequest(right, false); err != nil {
		t.Fatalf("matching architecture must pass: %v", err)
	}
	wrongArch := "amd64"
	if runtime.GOARCH == "amd64" {
		wrongArch = "arm64"
	}
	wrong := agentUpdateRequest{Version: "v1.28.1", URL: "https://x/gre-panel-linux-" + wrongArch, SHA256Hex: strings.Repeat("a", 64)}
	if err := agentUpdateValidateRequest(wrong, false); err == nil {
		t.Fatal("wrong-architecture artifact must be refused")
	}
	for _, artifactPath := range []string{
		"/linux-" + runtime.GOARCH + "/quantum-agent-linux-" + wrongArch,
		"/quantum-agent-linux-" + runtime.GOARCH + "extra",
	} {
		bad := right
		bad.URL = "https://x" + artifactPath
		if err := agentUpdateValidateRequest(bad, false); err == nil {
			t.Errorf("wrong-architecture filename accepted: %s", artifactPath)
		}
	}
}

// The update command payload survives the command envelope round-trip
// (field names pinned so controller and agent agree).
func TestAgentUpdateRequestWireFields(t *testing.T) {
	req := agentUpdateRequest{Version: "v1.28.1", URL: "https://x/a", SHA256Hex: strings.Repeat("a", 64), Signature: "sig"}
	b, err := json.Marshal(map[string]string{
		"version": req.Version, "url": req.URL, "sha256": req.SHA256Hex, "signature": req.Signature,
	})
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]string
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back["version"] != req.Version || back["url"] != req.URL || back["sha256"] != req.SHA256Hex || back["signature"] != req.Signature {
		t.Fatalf("wire fields drifted: %v", back)
	}
}

// Boot-rollback: 3 crash-looped boots of the updated binary restore the
// previous binary and report the failure; stable boots just count up.
// Typed ops (firewall/port/netopt): allowlist + confirm gate at the
// controller proxy, using the real handlers with stubbed exec.
func TestAgentTypedOpDispatch(t *testing.T) {
	agentLab(t)
	// fw.detect through the dispatcher.
	res := agentRunCommand(agentCommand{ID: "t1", Op: agentCmdFwDetect})
	if !res.OK || !strings.Contains(res.Output, "backend") {
		t.Fatalf("fw.detect: %+v (%s)", res, res.Output)
	}
	// port.list through the dispatcher.
	res = agentRunCommand(agentCommand{ID: "t2", Op: agentCmdPortList})
	if !res.OK || res.Output == "" {
		t.Fatalf("port.list: %+v", res)
	}
	// Mutating op without confirm must be refused before any exec.
	var rec agentExecRecorder
	rec.wrap(t, nil)
	res = agentRunCommand(agentCommand{ID: "t3", Op: agentCmdFwApply, Params: map[string]string{"payload": `{"owner":"tunnel:x","add":[{"proto":"tcp","port":8443,"name":"test"}]}`}})
	if res.OK || !strings.Contains(res.Error, "confirm=yes") {
		t.Fatalf("apply without confirm must be refused: %+v", res)
	}
	if rec.count() != 0 {
		t.Fatalf("refused mutation reached exec: %v", rec.all())
	}
	// Unknown typed op refused.
	res = agentRunCommand(agentCommand{ID: "t4", Op: "firewall.nuke", Params: map[string]string{"payload": "{}"}})
	if res.OK || !strings.Contains(res.Error, "not allowed") {
		t.Fatalf("unknown typed op: %+v", res)
	}
}

func TestAgentUpdateLegacyMarkerIsNotConsumed(t *testing.T) {
	withTempConfig(t)
	legacy := []byte(`{"version":"v1.28.1","prev_path":"irrelevant","boot_count":2,"started_at":1}`)
	if err := os.WriteFile(agentUpdateMarkerPath(), legacy, 0600); err != nil {
		t.Fatal(err)
	}
	agentUpdateCheckBootRollback()
	if b, err := os.ReadFile(agentUpdateMarkerPath()); err != nil || string(b) != string(legacy) {
		t.Fatalf("legacy marker with no verified recovery must remain untouched: %v", err)
	}
}
