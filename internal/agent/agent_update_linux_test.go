//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Dark-modem/quantum-agent/internal/infra"
)

const (
	updateTestOld                = "v10.0.0"
	updateTestNew                = "v10.0.1-rc.1"
	updateTestUnit               = "gre-agent-local-lab.service"
	updateTestOldInvocation      = "11111111111111111111111111111111"
	updateTestNewInvocation      = "22222222222222222222222222222222"
	updateTestRecoveryInvocation = "33333333333333333333333333333333"
)

type updateTestTransport func(*http.Request) (*http.Response, error)

func (f updateTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func updateTestBinary(t *testing.T, version string, capability bool) []byte {
	t.Helper()
	dir := t.TempDir()
	src, bin := filepath.Join(dir, "main.go"), filepath.Join(dir, "fixture")
	if err := os.WriteFile(src, []byte(`package main
import ("fmt"; "os")
var version, capability string
func main() {
	if len(os.Args) != 2 || os.Args[1] != "version" { os.Exit(2) }
	if os.Getenv("QUANTUM_INTERNAL_UPDATE_ROLE") == "probe" && capability == "true" { fmt.Println("quantum-agent-update-health-v1") }
	fmt.Println(version)
}
`), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin", "go"), "build",
		fmt.Sprintf("-ldflags=-X main.version=%s -X main.capability=%t", version, capability), "-o", bin, src)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GO111MODULE=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build local version fixture: %v: %s", err, out)
	}
	return updateTestRead(t, bin)
}

func updateTestRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func updateTestSHA(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type updateTestLab struct {
	t                  *testing.T
	exe, oldLink       string
	old                []byte
	ident              agentIdentity
	req                agentUpdateRequest
	pid                int
	svc                agentUpdateService
	launches, restarts int
	badUnit            bool
	onDownload         func()
	onLaunch           func() error
	onRestart          func(n int) error
}

func newUpdateTestLab(t *testing.T, old, artifact []byte) *updateTestLab {
	t.Helper()
	withTempConfig(t)
	l := &updateTestLab{t: t, exe: filepath.Join(t.TempDir(), "quantum-agent"), old: old, pid: 301,
		svc:   agentUpdateService{PID: 301, Invocation: updateTestOldInvocation},
		ident: agentIdentity{ID: "synthetic-update", Key: "synthetic", Server: "https://controller.invalid"}}
	l.oldLink = filepath.Join(t.TempDir(), "old-image")
	if err := os.WriteFile(l.exe, old, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(l.exe, l.oldLink); err != nil {
		t.Fatal(err)
	}
	if err := agentSaveIdentity(l.ident); err != nil {
		t.Fatal(err)
	}
	if err := agentMutateState(func(st *agentPersistedState) { st.WS = &agentWSStatus{Connected: true} }); err != nil {
		t.Fatal(err)
	}
	priv, pub := agentTestUpdateKey(t)
	pin, transport, runner := agentUpdatePubKeyPEM, http.DefaultTransport, infra.Runner
	self, proc, pid, pv := agentSelfExe, agentUpdateProc, agentUpdatePID, panelVersion
	limit, tick, stable := agentUpdateWaitLimit, agentUpdateWaitTick, agentUpdateStableFor
	t.Cleanup(func() {
		agentUpdatePubKeyPEM, http.DefaultTransport, infra.Runner = pin, transport, runner
		agentSelfExe, agentUpdateProc, agentUpdatePID, panelVersion = self, proc, pid, pv
		agentUpdateWaitLimit, agentUpdateWaitTick, agentUpdateStableFor = limit, tick, stable
	})
	agentUpdatePubKeyPEM, infra.Runner = pub, l.run
	agentSelfExe = func() (string, error) { return l.exe, nil }
	agentUpdateProc = t.TempDir()
	agentUpdatePID = func() int { return l.pid }
	agentUpdateWaitLimit, agentUpdateWaitTick, agentUpdateStableFor = 500*time.Millisecond, 5*time.Millisecond, 10*time.Millisecond
	panelVersion = updateTestOld
	t.Setenv("INVOCATION_ID", l.svc.Invocation)
	l.cgroup(updateTestUnit)
	l.procImage(l.svc.PID, l.oldLink)

	l.req = agentUpdateRequest{Version: updateTestNew, URL: l.ident.Server + "/api/agent/artifact/quantum-agent-linux-" + runtime.GOARCH,
		SHA256Hex: updateTestSHA(artifact), Signature: agentTestSign(t, priv, artifact)}
	http.DefaultTransport = updateTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != l.req.URL || r.Header.Get(agentIDHeader) != l.ident.ID || r.Header.Get(agentKeyHeader) != l.ident.Key {
			t.Error("unexpected artifact request")
			return nil, errors.New("unexpected artifact request")
		}
		if l.onDownload != nil {
			l.onDownload()
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(artifact))}, nil
	})
	return l
}

func (l *updateTestLab) cgroup(unit string) {
	l.t.Helper()
	p := filepath.Join(agentUpdateProc, "self", "cgroup")
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("0::/system.slice/"+unit+"\n"), 0600); err != nil {
		l.t.Fatal(err)
	}
}

func (l *updateTestLab) procImage(pid int, path string) {
	l.t.Helper()
	p := agentUpdateProcExe(pid)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		l.t.Fatal(err)
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		l.t.Fatal(err)
	}
	if err := os.Symlink(path, p); err != nil {
		l.t.Fatal(err)
	}
}

func (l *updateTestLab) run(_ context.Context, name string, args ...string) ([]byte, error) {
	switch {
	case name == "systemctl" && slices.Equal(args, []string{"--system", "--no-pager", "show", "--property=Id,LoadState,ActiveState,SubState,MainPID,InvocationID,ExecStart", "--", updateTestUnit}):
		path := l.exe
		if l.badUnit {
			path += "-different"
		}
		return []byte(fmt.Sprintf("Id=%s\nLoadState=loaded\nActiveState=active\nSubState=running\nMainPID=%d\nInvocationID=%s\nExecStart={ path=%s ; argv[]=%s run ; ignore_errors=no ; }\n",
			updateTestUnit, l.svc.PID, l.svc.Invocation, path, path)), nil
	case name == "systemd-run":
		l.launches++
		m := l.marker("prepared")
		if !slices.Equal(args, []string{"--system", "--collect", "--service-type=exec", "--unit=" + m.guardUnit(), "--property=Restart=on-failure", "--property=RestartSec=3s",
			"--setenv=" + agentUpdateRole + "=guard", "--setenv=QUANTUM_PANEL_DIR=" + infra.ConfigDir, "--setenv=GRE_PANEL_DIR=" + infra.ConfigDir, "--", filepath.Join(m.stage(), "previous")}) {
			l.t.Fatalf("unsafe or wrong recovery handoff: %q", args)
		}
		l.requireVersion(l.exe, updateTestOld)
		l.requireVersion(filepath.Join(m.stage(), "previous"), updateTestOld)
		if m.FromSHA != updateTestSHA(l.old) || m.ToSHA != l.req.SHA256Hex {
			l.t.Fatal("marker did not bind both staged and previous executables")
		}
		if l.onLaunch != nil {
			return nil, l.onLaunch()
		}
		return nil, nil
	case name == "systemctl" && slices.Equal(args, []string{"--system", "restart", "--", updateTestUnit}):
		l.restarts++
		l.marker("swapping")
		if l.onRestart != nil {
			return nil, l.onRestart(l.restarts)
		}
		return nil, errors.New("no simulated service process")
	default:
		l.t.Errorf("unexpected service command: %s %q", name, args)
		return nil, errors.New("unexpected service command")
	}
}

func (l *updateTestLab) requireVersion(path, version string) {
	l.t.Helper()
	out, err := exec.Command(path, "version").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != version {
		l.t.Fatalf("observed executable version %q, want %s: %v", out, version, err)
	}
}

func (l *updateTestLab) marker(phase string) *agentUpdateMarker {
	l.t.Helper()
	m, ok := agentUpdateMarkerLoad()
	if !ok || m.Phase != phase {
		l.t.Fatalf("expected durable %s marker, got %+v", phase, m)
	}
	return m
}

func (l *updateTestLab) noInstallWrites(allowLaunch bool) {
	l.t.Helper()
	if !agentUpdateSameFile(l.exe, l.oldLink) || !bytes.Equal(updateTestRead(l.t, l.exe), l.old) {
		l.t.Fatal("installed binary changed despite failed preflight")
	}
	if entries, err := os.ReadDir(filepath.Dir(l.exe)); err != nil || len(entries) != 1 {
		l.t.Fatalf("unexpected installation directory entries: %v (%v)", entries, err)
	}
	if l.restarts != 0 || (!allowLaunch && l.launches != 0) {
		l.t.Fatalf("unexpected mutating service calls: %d launches, %d restarts", l.launches, l.restarts)
	}
	if p := agentUpdateProgressSnapshot(); p == nil || p.Phase != "failed" {
		l.t.Fatalf("missing fail-closed progress: %+v", p)
	}
}

func (l *updateTestLab) guard(m *agentUpdateMarker) error {
	l.t.Helper()
	l.cgroup(m.guardUnit())
	l.pid = 302
	l.procImage(l.pid, filepath.Join(m.stage(), "previous"))
	return agentUpdateGuard()
}

func (l *updateTestLab) boot(pid int, inv string) {
	l.svc = agentUpdateService{PID: pid, Invocation: inv}
	l.procImage(pid, l.exe)
}

func (l *updateTestLab) finish(m *agentUpdateMarker, phase, version string) {
	l.t.Helper()
	l.marker(phase)
	l.requireVersion(l.exe, version)
	l.requireVersion(agentUpdateProcExe(l.svc.PID), version)
	if _, err := os.Stat(m.stage()); !errors.Is(err, os.ErrNotExist) {
		l.t.Fatalf("recoverable staging not cleaned: %v", err)
	}
}

func TestAgentUpdateLinuxPreflightDoesNotWrite(t *testing.T) {
	old, candidate := updateTestBinary(t, updateTestOld, true), updateTestBinary(t, updateTestNew, true)
	for _, name := range []string{"no service", "wrong exec start", "stale enrollment", "unverified previous", "bad digest", "bad signature", "wrong reported version", "legacy without health proof", "marker write fails", "no guard"} {
		t.Run(name, func(t *testing.T) {
			artifact := candidate
			if name == "wrong reported version" {
				artifact = updateTestBinary(t, "v10.0.2", true)
			}
			if name == "legacy without health proof" {
				artifact = updateTestBinary(t, updateTestNew, false)
			}
			l := newUpdateTestLab(t, old, artifact)
			wanted := ""
			switch name {
			case "no service":
				l.cgroup("unproven.scope")
				wanted = "no proven systemd"
			case "wrong exec start":
				l.badUnit = true
				wanted = "cannot prove the agent's current"
			case "stale enrollment":
				l.ident.Server = "https://different.invalid"
				wanted = "persisted controller origin"
			case "unverified previous":
				l.procImage(l.svc.PID, filepath.Join(t.TempDir(), "unverified"))
				wanted = "cannot prove the agent's current"
			case "bad digest":
				l.req.SHA256Hex = strings.Repeat("f", 64)
				wanted = "sha256 mismatch"
			case "bad signature":
				l.req.Signature = strings.Repeat("A", 88)
				wanted = "signature"
			case "wrong reported version", "legacy without health proof":
				wanted = "did not self-report"
			case "marker write fails":
				l.onDownload = func() {
					if err := os.Mkdir(agentUpdateMarkerPath(), 0700); err != nil {
						t.Fatal(err)
					}
				}
				wanted = "cannot persist agent update recovery marker"
			case "no guard":
				l.onLaunch = func() error { return errors.New("independent guard unavailable") }
				wanted = "cannot start independent update guard"
			}
			enrollment := updateTestRead(t, agentIdentityPath())
			agentUpdateRun(l.req, l.ident)
			l.noInstallWrites(name == "no guard")
			if p := agentUpdateProgressSnapshot(); !strings.Contains(p.Error, wanted) {
				t.Fatalf("failure %q, expected %q", p.Error, wanted)
			}
			if name != "marker write fails" {
				if _, err := os.Stat(agentUpdateMarkerPath()); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("failed update left a marker: %v", err)
				}
			}
			if !bytes.Equal(enrollment, updateTestRead(t, agentIdentityPath())) {
				t.Fatal("enrollment was changed")
			}
		})
	}
}

func TestAgentUpdateLinuxGuardOutcome(t *testing.T) {
	old, candidate := updateTestBinary(t, updateTestOld, true), updateTestBinary(t, updateTestNew, true)
	for _, name := range []string{"authenticated boot", "unrelated guard", "no authenticated boot", "stale welcome", "restart fails", "previous restart fails", "unit changed", "corrupted recovery", "interrupted guard"} {
		t.Run(name, func(t *testing.T) { runUpdateTestGuard(t, old, candidate, name) })
	}
}

func runUpdateTestGuard(t *testing.T, old, candidate []byte, name string) {
	t.Helper()
	l := newUpdateTestLab(t, old, candidate)
	agentUpdateRun(l.req, l.ident)
	m := l.marker("prepared")
	l.requireVersion(l.exe, updateTestOld)
	if l.restarts != 0 {
		t.Fatal("queueing the independent worker was treated as activation")
	}
	if name == "unrelated guard" {
		if err := agentUpdateGuard(); err == nil {
			t.Fatal("guard swapped from inside the agent's service")
		}
		l.requireVersion(l.exe, updateTestOld)
		return
	}
	if name == "interrupted guard" {
		m.Phase = "swapping"
		if err := agentUpdateMarkerSave(m); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(m.stage(), "candidate"), l.exe); err != nil {
			t.Fatal(err)
		}
		l.requireVersion(l.exe, updateTestNew)
		l.onRestart = func(int) error {
			l.requireVersion(l.exe, updateTestOld)
			l.boot(304, updateTestRecoveryInvocation)
			return nil
		}
		if err := l.guard(m); err != nil || l.restarts != 1 {
			t.Fatalf("resumed guard failed to recover: %v, %d restarts", err, l.restarts)
		}
		l.finish(m, "failed", updateTestOld)
		return
	}
	l.onRestart = func(n int) error {
		if n > 1 {
			l.requireVersion(l.exe, updateTestOld)
			if name == "previous restart fails" {
				return errors.New("previous service restart failed")
			}
			l.boot(304, updateTestRecoveryInvocation)
			return nil
		}
		l.requireVersion(l.exe, updateTestNew)
		if name == "corrupted recovery" {
			p := filepath.Join(m.stage(), "previous")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("corrupted previous"), 0755); err != nil {
				t.Fatal(err)
			}
			return errors.New("candidate failed to start")
		}
		if name == "unit changed" {
			l.badUnit = true
			return errors.New("original unit changed after the swap")
		}
		if name == "restart fails" || name == "previous restart fails" {
			return errors.New("candidate failed to start")
		}
		l.boot(303, updateTestNewInvocation)
		if name == "stale welcome" {
			if err := agentUpdateSaveJSON(filepath.Join(m.stage(), "welcome"), agentUpdateWelcome{PID: l.svc.PID, Invocation: updateTestOldInvocation}); err != nil {
				t.Fatal(err)
			}
		}
		if name == "authenticated boot" {
			l.welcome(m)
		}
		return nil
	}
	err := l.guard(m)
	switch name {
	case "authenticated boot":
		if err != nil || l.restarts != 1 {
			t.Fatalf("authenticated candidate did not settle: %v, %d restarts", err, l.restarts)
		}
		l.finish(m, "completed", updateTestNew)
	case "corrupted recovery", "previous restart fails", "unit changed":
		if err == nil || !strings.Contains(l.marker("swapping").Error, "rollback unproven") {
			t.Fatalf("unproven rollback was hidden: %v", err)
		}
		if name == "corrupted recovery" {
			l.requireVersion(l.exe, updateTestNew)
			if l.restarts != 1 {
				t.Fatal("corrupt previous executable was attempted")
			}
		} else {
			l.requireVersion(l.exe, updateTestOld)
			l.requireVersion(filepath.Join(m.stage(), "previous"), updateTestOld)
			if name == "unit changed" && l.restarts != 1 {
				t.Fatal("rollback restarted a unit that no longer owns the agent executable")
			}
		}
	default:
		if err != nil || l.restarts != 2 || !strings.Contains(l.marker("failed").Error, "restored and observed running") {
			t.Fatalf("no observed rollback: %v, %d restarts", err, l.restarts)
		}
		l.finish(m, "failed", updateTestOld)
	}
}

type updateWelcomeWS struct {
	*fakeBlockingWS
	first  []byte
	cancel context.CancelFunc
}

func (s *updateWelcomeWS) ReadMessage() (int, []byte, error) {
	if s.first != nil {
		b := s.first
		s.first = nil
		return 1, b, nil
	}
	return s.fakeBlockingWS.ReadMessage()
}

func (s *updateWelcomeWS) WriteMessage(_ int, data []byte) error {
	var frame struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(data, &frame) == nil && frame.Type == agentMsgHeartbeat {
		s.cancel()
	}
	return nil
}

func (l *updateTestLab) welcome(m *agentUpdateMarker) {
	l.t.Helper()
	defer resetV2Runtime() // the synthetic v2 heartbeat initializes the shared registry
	l.cgroup(m.Unit)
	l.pid, panelVersion = l.svc.PID, m.Version
	l.t.Setenv("INVOCATION_ID", l.svc.Invocation)
	b, err := agentEncode(agentMsgWelcome, agentWelcome{OK: true, Version: agentProtoVersionV2})
	if err != nil {
		l.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws := &updateWelcomeWS{fakeBlockingWS: newFakeBlockingWS(), first: b, cancel: cancel}
	rt := &agentRuntime{ident: l.ident, start: time.Now()}
	err = newAgentSession(rt, ws).serve(ctx)
	AgentOpsWait()
	// Closing the fake WebSocket after the heartbeat may race cancellation.
	if ctx.Err() != context.Canceled || !agentUpdateHasWelcome(m, l.svc) {
		l.t.Fatalf("no health receipt after the protocol Welcome: %v (%v)", err, ctx.Err())
	}
	l.cgroup(m.guardUnit())
	l.pid, panelVersion = 302, m.FromVersion
}

func TestAgentUpdateLinuxUptimeWithoutReconnectIsNotCompletion(t *testing.T) {
	withTempConfig(t)
	if err := agentUpdateMarkerSave(&agentUpdateMarker{Version: updateTestNew, StartedAt: time.Now().Add(-time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	agentUpdateClearMarkerIfStable(time.Now().Add(-6 * time.Minute))
	if _, err := os.Stat(agentUpdateMarkerPath()); err != nil {
		t.Fatalf("uptime alone discarded recovery state: %v", err)
	}
}
