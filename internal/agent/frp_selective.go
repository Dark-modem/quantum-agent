package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Wire extensions use existing Command.Params and CommandResult.Data. There
// is intentionally no URL, filename, latest, engine or fleet argument.
const (
	frpSelectiveProbeOp = "core.frp.selective.probe.v1"
	frpSelectiveApplyOp = "core.frp.selective.apply.v1"
	frpSelectiveCap     = "frp-single-server-exec-v1"
	frpSelectiveHeader  = "X-Quantum-Core-Grant"
)

var (
	frpSelectiveSHA     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	frpSelectiveID      = regexp.MustCompile(`^agt_[0-9a-f]{12}$`)
	frpSelectiveBaseSeg = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	frpSelectiveFetch   = frpFetchSelectivePack
)

type frpSelectiveResult struct {
	Status     string `json:"status"`
	Capability string `json:"capability"`
	AgentID    string `json:"agent_id"`
	Arch       string `json:"arch"`
	InstanceID string `json:"instance_id,omitempty"`
	PID        int    `json:"pid,omitempty"`
	ExecSHA    string `json:"exec_sha256,omitempty"`
	Candidate  string `json:"candidate_id,omitempty"`
	ArchiveSHA string `json:"archive_sha256,omitempty"`
}

func frpSelectivePlatform() bool {
	return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
}

func frpSelectiveSignatureOK(s string) bool {
	if len(s) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == ed25519.SignatureSize
}

func frpSelectiveEndpoint(ident agentIdentity, candidate string) (string, error) {
	u, err := url.Parse(ident.Server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" ||
		!frpSelectiveSHA.MatchString(candidate) {
		return "", errors.New("enrolled HTTPS origin is unavailable")
	}
	base := strings.TrimSuffix(u.Path, "/")
	if base != "" {
		if path.Clean(base) != base {
			return "", errors.New("enrolled API path is invalid")
		}
		for _, seg := range strings.Split(strings.TrimPrefix(base, "/"), "/") {
			if !frpSelectiveBaseSeg.MatchString(seg) {
				return "", errors.New("enrolled API path is invalid")
			}
		}
	}
	if bp := strings.Trim(ident.BasePath, "/"); bp != "" {
		if !frpSelectiveBaseSeg.MatchString(bp) {
			return "", errors.New("enrolled API path is invalid")
		}
		if !strings.HasSuffix(base, "/"+bp) {
			base += "/" + bp
		}
	}
	u.Path = base + "/api/agent/core-staged/" + candidate
	return u.String(), nil
}

func frpFetchSelectivePack(ctx context.Context, ident agentIdentity, candidate, grant string) ([]byte, error) {
	u, err := frpSelectiveEndpoint(ident, candidate)
	if err != nil || !frpSelectiveSHA.MatchString(ident.TLSPin) || !frpSelectiveSHA.MatchString(grant) ||
		!frpSelectiveID.MatchString(ident.ID) || ident.Key == "" {
		return nil, errors.New("enrolled FRP artifact transport is unavailable")
	}
	// Verify the enrolled TLS SPKI *before* HTTP can send credentials. No
	// proxy, redirects, TOFU enrollment, or unpinned alternative origin.
	transport := &http.Transport{DisableCompression: true, TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 ||
				subtle.ConstantTimeCompare([]byte(agentSPKIPin(cs.PeerCertificates[0])), []byte(ident.TLSPin)) != 1 {
				return errors.New("controller TLS pin does not match enrollment")
			}
			return nil
		},
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, errors.New("invalid selective FRP download request")
	}
	req.Header.Set(agentIDHeader, ident.ID)
	req.Header.Set(agentKeyHeader, ident.Key)
	req.Header.Set(frpSelectiveHeader, grant)
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("enrolled FRP artifact fetch failed") // do not echo URL or enrollment
	}
	defer resp.Body.Close()
	enc := resp.Header.Get("Content-Encoding")
	if resp.StatusCode != http.StatusOK || resp.ContentLength == 0 || resp.ContentLength > frpSelectiveMaxPack || (enc != "" && enc != "identity") {
		return nil, errors.New("unexpected FRP artifact response")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, frpSelectiveMaxPack+1))
	if err != nil || len(body) == 0 || len(body) > frpSelectiveMaxPack {
		return nil, errors.New("invalid FRP artifact body")
	}
	return body, nil
}

func agentRunSelectiveFRP(cmd agentCommand, res agentCommandResult) agentCommandResult {
	p := cmd.Params
	apply := cmd.Op == frpSelectiveApplyOp
	out := frpSelectiveResult{Status: "staged", Capability: frpSelectiveCap, AgentID: p["agent_id"], Arch: p["arch"]}
	finish := func(why string) agentCommandResult {
		res.OK = out.Status == "active" || out.Status == "ready"
		res.Error = why
		res.Data, _ = json.Marshal(out)
		return res
	}
	invalid := func() agentCommandResult {
		res.Error = "invalid selective FRP command parameters"
		return res
	}
	if !frpSelectiveID.MatchString(out.AgentID) || (out.Arch != "amd64" && out.Arch != "arm64") {
		return invalid()
	}
	var priorPID int
	var expires time.Time
	if apply {
		var err error
		priorPID, err = strconv.Atoi(p["previous_pid"])
		seconds, timeErr := strconv.ParseInt(p["expires_at"], 10, 64)
		if len(p) != 10 || err != nil || priorPID <= 0 || strconv.Itoa(priorPID) != p["previous_pid"] ||
			timeErr != nil || strconv.FormatInt(seconds, 10) != p["expires_at"] ||
			!frpSelectiveSHA.MatchString(p["candidate_id"]) || !frpSelectiveSHA.MatchString(p["sha256"]) ||
			!frpSelectiveSHA.MatchString(p["grant"]) || !frpSelectiveSHA.MatchString(p["previous_exec_sha256"]) ||
			!frpSelectiveSignatureOK(p["signature"]) || !frpTunnelIDOK(p["instance_id"]) {
			return invalid()
		}
		expires = time.Unix(seconds, 0)
		out.Candidate, out.ArchiveSHA = p["candidate_id"], p["sha256"]
		if ttl := time.Until(expires); ttl <= 0 || ttl > 45*time.Second {
			return finish("selective FRP grant is expired or outside its permitted lifetime")
		}
	} else if len(p) != 2 {
		return invalid()
	}
	ident, ok := frpLoadIdentity()
	if !ok || !frpSelectivePlatform() || out.Arch != runtime.GOARCH || ident.ID != out.AgentID ||
		!frpSelectiveSHA.MatchString(ident.TLSPin) || ident.Key == "" {
		return finish("unsupported selective FRP target or enrolled TLS pin unavailable")
	}
	if _, err := frpSelectiveEndpoint(ident, strings.Repeat("0", 64)); err != nil {
		return finish("enrolled HTTPS origin is unavailable")
	}
	agentV2.mu.Lock()
	mgr := agentV2.manager
	agentV2.mu.Unlock()
	if mgr == nil {
		return finish("no managed v2 FRP runtime")
	}
	if !apply {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := frpProbeSelective(ctx, mgr, &out); err != nil {
			return finish("one healthy FRP server with a verified rollback pack is required")
		}
		return finish("")
	}

	ctx, cancel := context.WithDeadline(context.Background(), expires)
	defer cancel()
	// Probe again before any fetch, and make the actual transition only if
	// the same managed process and its independently verified pin still match.
	prior := frpSelectiveResult{}
	if err := frpProbeSelective(ctx, mgr, &prior); err != nil || prior.InstanceID != p["instance_id"] ||
		prior.PID != priorPID || prior.ExecSHA != p["previous_exec_sha256"] {
		return finish("selective FRP scope changed or the running process is unknown")
	}
	body, err := frpSelectiveFetch(ctx, ident, out.Candidate, p["grant"])
	if err != nil {
		return finish("selective FRP artifact could not be fetched from enrollment")
	}
	pack, err := frpSelectiveStage(ctx, body, out.ArchiveSHA, p["signature"])
	if err != nil {
		return finish("selective FRP digest, signature, architecture or local stage verification failed")
	}
	err = frpApplySelective(ctx, mgr, prior, pack, &out)
	if out.Status == "active" || out.Status == "rolled_back" {
		LogSecurityAudit("agent_frp_selective_"+out.Status, "agent", "local", "candidate="+out.Candidate+" instance="+out.InstanceID)
	}
	if err != nil {
		return finish("selective FRP activation was not proved")
	}
	return finish("")
}
