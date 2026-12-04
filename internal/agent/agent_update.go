package agent

// Agent self-update keeps the controller's existing same-origin wire format.
// The agent independently verifies the target digest, release signature and
// version; only Linux with a proven service and recovery path may install it.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Dark-modem/quantum-agent/internal/infra"
)

// The enrollment record is loaded before the runtime opens its controller session.
var agentCurrentIdentity agentIdentity

// agentUpdatePubKeyPEM is pinned by the release build. Empty means refusal.
var agentUpdatePubKeyPEM string

var (
	agentUpdateVersionRe   = regexp.MustCompile(`^v[0-9][0-9A-Za-z._-]{0,63}$`)
	agentUpdateSHARe       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	agentUpdateArchRe      = regexp.MustCompile(`(?:^|[._-])linux-` + runtime.GOARCH + `(?:[._-]|$)`)
	agentSelfExe           = os.Executable
	agentUpdateNoteWelcome = func() {} // Linux attaches the transaction-scoped health hook.
)

// The pinned key is either PEM or single-line base64 DER for linker -X.
func agentUpdateVerifyKey(pubPEM string) (ed25519.PublicKey, error) {
	pubPEM = strings.TrimSpace(pubPEM)
	if pubPEM == "" {
		return nil, errors.New("no update public key pinned")
	}
	var der []byte
	if block, _ := pem.Decode([]byte(pubPEM)); block != nil && block.Type == "PUBLIC KEY" {
		der = block.Bytes
	} else if b, err := base64.StdEncoding.DecodeString(pubPEM); err == nil {
		der = b
	} else {
		return nil, errors.New("update public key is neither PEM nor base64 DER")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("update public key not parseable: %w", err)
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("update public key is not ed25519")
	}
	return key, nil
}

func agentUpdateVerifyArtifact(artifact []byte, req agentUpdateRequest) error {
	if !agentUpdateVersionRe.MatchString(req.Version) {
		return errors.New("invalid target version")
	}
	if !strings.HasPrefix(req.URL, "https://") {
		return errors.New("artifact URL must be https")
	}
	if !agentUpdateSHARe.MatchString(strings.ToLower(req.SHA256Hex)) {
		return errors.New("invalid sha256 digest")
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid signature encoding")
	}
	sum := sha256.Sum256(artifact)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), req.SHA256Hex) {
		return errors.New("artifact sha256 mismatch")
	}
	key, err := agentUpdateVerifyKey(agentUpdatePubKeyPEM)
	if err != nil {
		return fmt.Errorf("signature verification unavailable: %w", err)
	}
	if !ed25519.Verify(key, artifact, sig) {
		return errors.New("artifact signature verification FAILED")
	}
	return nil
}

func agentUpdateValidateRequest(req agentUpdateRequest, fromController bool) error {
	u, err := url.Parse(req.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errors.New("artifact URL must be https without user information or a fragment")
	}
	if !agentUpdateVersionRe.MatchString(req.Version) || !agentUpdateSHARe.MatchString(strings.ToLower(req.SHA256Hex)) {
		return errors.New("invalid version or sha256")
	}
	if !agentUpdateArchRe.MatchString(path.Base(u.Path)) {
		return fmt.Errorf("artifact is not for this architecture (%s)", runtime.GOARCH)
	}
	if fromController {
		_, err := agentUpdateVerifyKey(agentUpdatePubKeyPEM)
		return err
	}
	return nil
}

// Agent credentials never leave the persisted controller's own origin.
func agentSameOrigin(base, target string) bool {
	ob, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || ob.Hostname() == "" || ob.User != nil {
		return false
	}
	tb, err := url.Parse(target)
	if err != nil || tb.Hostname() == "" || tb.User != nil {
		return false
	}
	return strings.EqualFold(ob.Scheme, tb.Scheme) && strings.EqualFold(ob.Host, tb.Host)
}

func agentUpdateDownload(target string, ident agentIdentity) ([]byte, error) {
	if !agentSameOrigin(ident.Server, target) {
		return nil, errors.New("artifact URL is not on the controller origin")
	}
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, errors.New("invalid artifact request")
	}
	req.Header.Set(agentIDHeader, ident.ID)
	req.Header.Set(agentKeyHeader, ident.Key)
	client := &http.Client{
		Timeout: 120 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 4 {
				return errors.New("too many redirects")
			}
			if !agentSameOrigin(ident.Server, req.URL.String()) {
				return errors.New("artifact redirect changes controller origin")
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		// A url.Error includes the controller's private base path.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, fmt.Errorf("artifact request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("artifact download returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, agentUpdateMaxArtifact+1))
	if err != nil {
		return nil, err
	}
	if len(data) > agentUpdateMaxArtifact {
		return nil, errors.New("artifact exceeds the size cap")
	}
	return data, nil
}

const agentUpdateMaxArtifact = 96 << 20

var (
	agentUpdateProgressMu sync.Mutex
	agentUpdateProgressSt *agentUpdateProgress
)

func agentUpdateSetProgress(phase, version, errMsg string) {
	agentUpdateProgressMu.Lock()
	agentUpdateProgressSt = &agentUpdateProgress{Phase: phase, Version: version, Error: errMsg, At: time.Now().Unix()}
	agentUpdateProgressMu.Unlock()
}

func agentUpdateProgressSnapshot() *agentUpdateProgress {
	agentUpdateProgressMu.Lock()
	defer agentUpdateProgressMu.Unlock()
	if agentUpdateProgressSt == nil {
		return nil
	}
	cp := *agentUpdateProgressSt
	return &cp
}

// The journal precedes staging and the atomic swap. It is retained on any
// unproven rollback; no previous pathname or command is accepted from the wire.
type agentUpdateMarker struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	FromVersion string `json:"from_version"`
	FromSHA     string `json:"from_sha256"`
	ToSHA       string `json:"to_sha256"`
	Exe         string `json:"exe"`
	Unit        string `json:"unit"`
	Invocation  string `json:"old_invocation"`
	Phase       string `json:"phase"`
	Error       string `json:"error,omitempty"`
	StartedAt   int64  `json:"started_at"`
}

func agentUpdateMarkerPath() string { return filepath.Join(infra.ConfigDir, "agent-update.json") }

func agentUpdateSyncPath(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func agentUpdateSaveJSON(path string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".agent-update-tmp-*") // never recreates removed staging
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return agentUpdateSyncPath(dir)
}

func agentUpdateMarkerSave(m *agentUpdateMarker) error {
	return agentUpdateSaveJSON(agentUpdateMarkerPath(), m)
}

func agentUpdateMarkerLoad() (*agentUpdateMarker, bool) {
	b, err := os.ReadFile(agentUpdateMarkerPath())
	if err != nil {
		return nil, false
	}
	var m agentUpdateMarker
	if json.Unmarshal(b, &m) != nil {
		return nil, false
	}
	return &m, true
}

// The existing boot and uptime hooks only report the independent guard's
// durable outcome. Process uptime alone can neither commit nor roll back.
func agentUpdateCheckBootRollback()              { agentUpdateReportOutcome() }
func agentUpdateClearMarkerIfStable(_ time.Time) { agentUpdateReportOutcome() }

func agentUpdateReportOutcome() {
	m, ok := agentUpdateMarkerLoad()
	if !ok || m.ID == "" {
		return
	}
	phase := m.Phase
	if phase == "swapping" && m.Error != "" {
		phase = "failed" // journal remains unresolved; never discard recovery
	}
	if (phase != "completed" && phase != "failed") || (phase == "completed" && panelVersion != m.Version) {
		return
	}
	agentUpdateProgressMu.Lock()
	defer agentUpdateProgressMu.Unlock()
	if agentUpdateProgressSt == nil || agentUpdateProgressSt.At < m.StartedAt {
		agentUpdateProgressSt = &agentUpdateProgress{Phase: phase, Version: m.Version, Error: m.Error, At: time.Now().Unix()}
	}
}
