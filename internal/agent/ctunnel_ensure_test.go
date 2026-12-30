package agent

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
	sig := ed25519.Sign(priv, body)
	return body,
		hex.EncodeToString(sum[:]),
		base64.StdEncoding.EncodeToString(sig),
		base64.StdEncoding.EncodeToString(pubDER)
}

func TestCtunnelEnsureBinaryInstallsTheEngine(t *testing.T) {
	body, shaHex, sigB64, pubB64 := ctEnsureTestArtifact(t)

	origKey := engineArtifactPubKeyB64
	engineArtifactPubKeyB64 = pubB64
	origCfg := infra.ConfigDir
	infra.ConfigDir = t.TempDir()
	sigRaw, _ := base64.StdEncoding.DecodeString(sigB64)
	origFetch := coresGitHubFetch
	coresGitHubFetch = func(_ context.Context, url string) ([]byte, error) {
		if strings.Contains(url, "quantum-cores/releases/download/") {
			if strings.HasSuffix(url, ".sig") {
				return sigRaw, nil
			}
			return body, nil
		}
		return nil, fmt.Errorf("unexpected artifact url %q", url)
	}
	t.Cleanup(func() {
		engineArtifactPubKeyB64 = origKey
		infra.ConfigDir = origCfg
		coresGitHubFetch = origFetch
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
	_ = shaHex
	_ = runtime.GOARCH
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
