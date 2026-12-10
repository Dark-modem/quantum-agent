package agent

// ctunnel_ensure_test.go — the enable-time install must put a real binary on
// the host. The driver used to return ("", nil) from EnsureBinary, so enabling
// the core reported «installed» while nothing was downloaded.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Dark-modem/quantum-agent/internal/infra"
)

// ctEnsureTestArtifact builds a signed ctunnel artifact (the pack shape: a
// ctunnel_2.0.0/ directory carrying ctunnel-engine).
func ctEnsureTestArtifact(t *testing.T) (body []byte, shaHex, sigB64, pubB64 string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "ctunnel_2.0.0/", Mode: int64(0o755), Typeflag: tar.TypeDir}); err != nil {
		t.Fatal(err)
	}
	bin := []byte("#!/bin/sh\nexit 0\n")
	if err := tw.WriteHeader(&tar.Header{Name: "ctunnel_2.0.0/ctunnel-engine", Mode: 0o755, Size: int64(len(bin))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(bin); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	body = buf.Bytes()
	sum := sha256.Sum256(body)
	return body,
		hex.EncodeToString(sum[:]),
		base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body)),
		base64.StdEncoding.EncodeToString(pubDER)
}

func TestCtunnelEnsureBinaryInstallsTheEngine(t *testing.T) {
	body, shaHex, sigB64, pubB64 := ctEnsureTestArtifact(t)

	origKey := engineArtifactPubKeyB64
	engineArtifactPubKeyB64 = pubB64
	origIdent := frpLoadIdentity
	frpLoadIdentity = func() (agentIdentity, bool) {
		return agentIdentity{Server: "http://panel.test", Name: "germany"}, true
	}
	origCfg := infra.ConfigDir
	infra.ConfigDir = t.TempDir()
	origFetch := frpFetchArtifact
	frpFetchArtifact = func(_ context.Context, url string) ([]byte, error) {
		switch {
		case strings.Contains(url, "/api/agent/engine-artifacts?engine=ctunnel"):
			entry := fmt.Sprintf(`{"engine":"ctunnel","version":%q,"goos":"linux","goarch":%q,"artifact":%q,"sha256":%q,"signature":%q}`,
				ctPinnedVersion, runtime.GOARCH,
				"ctunnel-2.0.0-linux-"+runtime.GOARCH+".tar.gz", shaHex, sigB64)
			return []byte(`{"artifacts":[` + entry + `]}`), nil
		case strings.Contains(url, "/api/agent/engine-artifacts/file/"):
			return body, nil
		}
		return nil, fmt.Errorf("unexpected artifact url %q", url)
	}
	t.Cleanup(func() {
		engineArtifactPubKeyB64 = origKey
		frpLoadIdentity = origIdent
		infra.ConfigDir = origCfg
		frpFetchArtifact = origFetch
	})

	dir, err := NewCtunnelDriver().EnsureBinary(context.Background())
	if err != nil {
		t.Fatalf("ensure binary: %v", err)
	}
	bin := filepath.Join(dir, "ctunnel-engine")
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("enabled core left no binary at %s: %v", bin, err)
	}
	if !strings.HasPrefix(dir, filepath.Join(infra.ConfigDir, "engines", ctunnelID)) {
		t.Fatalf("binary landed outside the engine dir: %s", dir)
	}
}

func TestCtunnelEnsureBinaryFailsWithoutASigningKey(t *testing.T) {
	origKey := engineArtifactPubKeyB64
	engineArtifactPubKeyB64 = ""
	origCfg := infra.ConfigDir
	infra.ConfigDir = t.TempDir()
	t.Cleanup(func() {
		engineArtifactPubKeyB64 = origKey
		infra.ConfigDir = origCfg
	})
	if _, err := NewCtunnelDriver().EnsureBinary(context.Background()); err == nil {
		t.Fatal("a build without a pinned key must refuse to install, not report success")
	}
}

// ctEnsureManifestTestEnv wires the seams for one idle-enable scenario:
// the panel manifest (or its failure) plus the artifact file body, with
// fetch URLs recorded. Returns the recorded URLs.
func ctEnsureManifestTestEnv(t *testing.T, pubB64 string, manifestBody []byte, manifestErr error, fileBody []byte) *[]string {
	t.Helper()
	urls := new([]string)
	origKey := engineArtifactPubKeyB64
	engineArtifactPubKeyB64 = pubB64
	origIdent := frpLoadIdentity
	frpLoadIdentity = func() (agentIdentity, bool) {
		return agentIdentity{Server: "http://panel.test", Name: "germany"}, true
	}
	origCfg := infra.ConfigDir
	infra.ConfigDir = t.TempDir()
	origFetch := frpFetchArtifact
	frpFetchArtifact = func(_ context.Context, url string) ([]byte, error) {
		*urls = append(*urls, url)
		switch {
		case strings.Contains(url, "/api/agent/engine-artifacts?engine=ctunnel"):
			if manifestErr != nil {
				return nil, manifestErr
			}
			return manifestBody, nil
		case strings.Contains(url, "/api/agent/engine-artifacts/file/"):
			return fileBody, nil
		case strings.Contains(url, "/api/agent/artifact/"):
			return fileBody, nil
		}
		return nil, fmt.Errorf("unexpected artifact url %q", url)
	}
	t.Cleanup(func() {
		engineArtifactPubKeyB64 = origKey
		frpLoadIdentity = origIdent
		infra.ConfigDir = origCfg
		frpFetchArtifact = origFetch
	})
	return urls
}

func ctManifestJSON(version, arch, artifact, sha, sig string) []byte {
	return []byte(fmt.Sprintf(`{"artifacts":[{"engine":"ctunnel","version":%q,"goos":"linux","goarch":%q,"artifact":%q,"sha256":%q,"signature":%q}]}`,
		version, arch, artifact, sha, sig))
}

// TestCtunnelEnsureBinaryInstallsFromManifestWithEmptyParams is the
// production bug: an idle enabled engine has NO tunnel params, so
// EnsureBinary must install from the panel manifest alone — and the
// manifest's Version keys the cache dir (a newer upload must not land
// in the pinned-version dir).
func TestCtunnelEnsureBinaryInstallsFromManifestWithEmptyParams(t *testing.T) {
	body, shaHex, sigB64, pubB64 := ctEnsureTestArtifact(t)
	arch := runtime.GOARCH
	version := "2.0.1" // newer than ctPinnedVersion on purpose
	ctEnsureManifestTestEnv(t, pubB64,
		ctManifestJSON(version, arch, "ctunnel-"+version+"-linux-"+arch+".tar.gz", shaHex, sigB64), nil, body)

	dir, err := NewCtunnelDriver().EnsureBinary(context.Background())
	if err != nil {
		t.Fatalf("manifest-only ensure (empty params): %v", err)
	}
	want := filepath.Join(infra.ConfigDir, "engines", ctunnelID, "bin", version)
	if dir != want {
		t.Fatalf("cache dir = %s, want manifest version dir %s (pinned dir would be %s)", dir, want, ctBinDir(ctPinnedVersion))
	}
	if _, err := os.Stat(filepath.Join(dir, "ctunnel-engine")); err != nil {
		t.Fatalf("no binary installed from the manifest: %v", err)
	}
	// Second call: verified cache hit, still the manifest version dir.
	dir2, err := NewCtunnelDriver().EnsureBinary(context.Background())
	if err != nil || dir2 != want {
		t.Fatalf("second ensure = %q, %v; want %q", dir2, err, want)
	}
}

// TestCtunnelEnsureBinaryPinnedFallbackPreserved: with an empty manifest
// the tunnel-driven pinned path (real params) still installs via the
// pinned artifact URL into the params-version dir.
func TestCtunnelEnsureBinaryPinnedFallbackPreserved(t *testing.T) {
	body, shaHex, sigB64, pubB64 := ctEnsureTestArtifact(t)
	urls := ctEnsureManifestTestEnv(t, pubB64, []byte(`{"artifacts":[]}`), nil, body)

	p := ctTestParams()
	p.SHA256Amd, p.SHA256Arm = shaHex, shaHex
	p.SigAmd, p.SigArm = sigB64, sigB64
	dir, err := ctEnsureBinary(context.Background(), p)
	if err != nil {
		t.Fatalf("pinned fallback ensure: %v", err)
	}
	if dir != ctBinDir(p.Version) {
		t.Fatalf("pinned install dir = %s, want params dir %s", dir, ctBinDir(p.Version))
	}
	if _, err := os.Stat(filepath.Join(dir, "ctunnel-engine")); err != nil {
		t.Fatalf("no binary installed from the pinned path: %v", err)
	}
	usedPinned := false
	for _, u := range *urls {
		if strings.Contains(u, "/api/agent/artifact/") {
			usedPinned = true
		}
	}
	if !usedPinned {
		t.Fatalf("pinned fallback did not use the pinned artifact URL: %v", *urls)
	}
}

// TestCtunnelEnsureBinaryClearErrorWhenNothingResolves: manifest
// unreachable (or empty) + no pins (the idle path) must FAIL with an
// error naming the real cause — never the misleading template error.
func TestCtunnelEnsureBinaryClearErrorWhenNothingResolves(t *testing.T) {
	_, _, _, pubB64 := ctEnsureTestArtifact(t)
	ctEnsureManifestTestEnv(t, pubB64, nil, fmt.Errorf("connection refused"), nil)

	_, err := NewCtunnelDriver().EnsureBinary(context.Background())
	if err == nil {
		t.Fatal("unreachable manifest + no pins must refuse, not report success")
	}
	// The message must LEAD with the real cause. The pinned template
	// reason may still appear as trailing parenthetical context — what
	// must never happen (the production bug) is the template error being
	// the whole message.
	if strings.HasPrefix(err.Error(), "engine: artifact template must contain {arch}") {
		t.Fatalf("misleading template error led the message for the idle path: %v", err)
	}
	if !strings.HasPrefix(err.Error(), "no signed artifact for ctunnel/"+runtime.GOARCH+" in panel manifest") {
		t.Fatalf("error does not lead with the manifest cause: %v", err)
	}
	if !strings.Contains(err.Error(), "and no pinned artifact in desired params") {
		t.Fatalf("error does not name the missing pins: %v", err)
	}
	if !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("error does not carry the manifest fetch failure: %v", err)
	}
}

// TestCtunnelEnsureBinaryEmptyManifestClearError: a reachable manifest
// with no ctunnel entry for this arch + no pins fails with the same
// clear wording (no fetch error to carry).
func TestCtunnelEnsureBinaryEmptyManifestClearError(t *testing.T) {
	_, _, _, pubB64 := ctEnsureTestArtifact(t)
	other := "amd64"
	if runtime.GOARCH == "amd64" {
		other = "arm64"
	}
	ctEnsureManifestTestEnv(t, pubB64,
		ctManifestJSON(ctPinnedVersion, other, "ctunnel-"+ctPinnedVersion+"-linux-"+other+".tar.gz",
			strings.Repeat("aa", 32), strings.Repeat("QQ==", 22)[:88]), nil, nil)

	_, err := NewCtunnelDriver().EnsureBinary(context.Background())
	if err == nil {
		t.Fatal("empty manifest + no pins must refuse")
	}
	if strings.HasPrefix(err.Error(), "engine: artifact template must contain {arch}") {
		t.Fatalf("misleading template error led the message for the idle path: %v", err)
	}
	if !strings.HasPrefix(err.Error(), "no signed artifact for ctunnel/"+runtime.GOARCH+" in panel manifest") {
		t.Fatalf("error does not lead with the manifest cause: %v", err)
	}
	if !strings.Contains(err.Error(), "and no pinned artifact in desired params") {
		t.Fatalf("error does not name the missing pins: %v", err)
	}
}

// TestCtunnelEnsureBinaryRefusesTamperedManifestBody: the manifest path
// is verified like any other — a tampered body is refused and nothing
// is installed (no silent fallback to pins after a resolved manifest).
func TestCtunnelEnsureBinaryRefusesTamperedManifestBody(t *testing.T) {
	body, shaHex, sigB64, pubB64 := ctEnsureTestArtifact(t)
	tampered := append([]byte(nil), body...)
	tampered[len(tampered)-1] ^= 0xFF
	arch := runtime.GOARCH
	ctEnsureManifestTestEnv(t, pubB64,
		ctManifestJSON(ctPinnedVersion, arch, "ctunnel-"+ctPinnedVersion+"-linux-"+arch+".tar.gz", shaHex, sigB64), nil, tampered)

	if _, err := NewCtunnelDriver().EnsureBinary(context.Background()); err == nil {
		t.Fatal("tampered manifest artifact accepted")
	}
	if _, err := os.Stat(filepath.Join(infra.ConfigDir, "engines", ctunnelID, "bin", ctPinnedVersion, "ctunnel-engine")); err == nil {
		t.Fatal("tampered artifact was installed")
	}
}
