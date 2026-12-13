package agent

// core_github.go — agent-side direct download of a core artifact from the
// public Dark-modem/quantum-cores GitHub releases, instead of the panel's
// artifact store. The panel only lists versions; the agent fetches the
// bytes and the detached .sig from GitHub and verifies them against the
// build-pinned ed25519 key. A compromised panel can never slip a bad
// binary through: the signature check fails closed.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const coresGitHubRepo = "Dark-modem/quantum-cores"

// coresGitHubFetch is the network seam (tests stub it). It must follow
// GitHub release redirects to release-assets.githubusercontent.com /
// objects.githubusercontent.com, the same allow-list the panel enforces.
var coresGitHubFetch = func(ctx context.Context, url string) ([]byte, error) {
	transport := http.DefaultTransport
	if base, ok := transport.(*http.Transport); ok {
		direct := base.Clone()
		direct.Proxy = nil
		direct.DisableCompression = true
		defer direct.CloseIdleConnections()
		transport = direct
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   120 * time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			u := r.URL
			if len(via) >= 8 || u.Scheme != "https" || u.User != nil || u.Opaque != "" ||
				(u.Host != "github.com" && u.Host != "release-assets.githubusercontent.com" &&
					u.Host != "objects.githubusercontent.com") {
				return fmt.Errorf("untrusted cores release redirect to %s", u.Host)
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "quantum-agent-cores/"+panelVersionPlaceholder())
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cores download %s: http %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20+1))
	if err != nil || len(body) == 0 || int64(len(body)) > 256<<20 {
		return nil, fmt.Errorf("cores download %s: empty or too large", url)
	}
	return body, nil
}

func panelVersionPlaceholder() string { return "1" }

// coreGitHubTag builds the release tag for one core+version.
func coreGitHubTag(core, version string) string {
	return core + "-v" + strings.TrimPrefix(strings.TrimSpace(version), "v")
}

// coreGitHubAssetName builds the asset file name for one core+arch.
func coreGitHubAssetName(core, goos, goarch string) string {
	return core + "-" + goos + "-" + goarch + ".tar.gz"
}

// parseCoreSigBytes turns the downloaded .sig companion into the 64-byte
// ed25519 signature (raw or base64, trimmed). Fail-closed on anything else.
func parseCoreSigBytes(data []byte) ([]byte, error) {
	if len(data) == 64 {
		return append([]byte(nil), data...), nil
	}
	line := strings.TrimSpace(string(data))
	if len(line) == 64 {
		return []byte(line), nil
	}
	sig, err := base64.StdEncoding.DecodeString(line)
	if err != nil || len(sig) != 64 {
		return nil, fmt.Errorf("signature file is neither raw 64-byte ed25519 nor base64 of it")
	}
	return sig, nil
}

// coreGitHubDownload fetches the asset + its .sig from the cores repo and
// returns (body, sha256hex, sigB64). It does NOT verify; callers verify
// against the pinned key. The sha256 is computed over the exact bytes so
// the cache key stays honest.
func coreGitHubDownload(ctx context.Context, core, version, goos, goarch string) ([]byte, string, string, error) {
	tag := coreGitHubTag(core, version)
	asset := coreGitHubAssetName(core, goos, goarch)
	base := "https://github.com/" + coresGitHubRepo + "/releases/download/" + tag + "/"
	body, err := coresGitHubFetch(ctx, base+asset)
	if err != nil {
		return nil, "", "", fmt.Errorf("cores asset download: %w", err)
	}
	sigBody, err := coresGitHubFetch(ctx, base+asset+".sig")
	if err != nil {
		return nil, "", "", fmt.Errorf("cores signature download: %w", err)
	}
	sig, err := parseCoreSigBytes(sigBody)
	if err != nil {
		return nil, "", "", err
	}
	sum := sha256.Sum256(body)
	return body, hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(sig), nil
}

// coreGitHubDownloadToFile is a small helper for tests/operators.
func coreGitHubDownloadToFile(ctx context.Context, core, version, goos, goarch, path string) error {
	body, _, _, err := coreGitHubDownload(ctx, core, version, goos, goarch)
	if err != nil {
		return err
	}
	return os.WriteFile(path, body, 0o600)
}


