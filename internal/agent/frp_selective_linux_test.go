//go:build linux

package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Dark-modem/quantum-agent/internal/engine"
	"github.com/Dark-modem/quantum-agent/internal/infra"
)

const selectiveFixtureID = "agt_012345abcdef"

func selectiveFixtureIdentity() (agentIdentity, bool) {
	return agentIdentity{ID: selectiveFixtureID, Key: "synthetic-only", Server: "https://panel.test"}, true
}

// selectiveFixturePins records a controller certificate authority for the
// fixture identity, as the run loop does after its first verified connection
// (the selective FRP path needs one and never records it itself). It writes
// into the current state dir: call withTempConfig first.
func selectiveFixturePins(t *testing.T) {
	t.Helper()
	if err := agentSaveControllerPins(agentControllerPins{Origin: "https://panel.test", SPKIs: []string{strings.Repeat("a", 64)}}); err != nil {
		t.Fatal(err)
	}
}

// selectiveFixtureShell returns the bytes of a shell that keeps running after
// it is copied under another name, and fails the test when none is available.
func selectiveFixtureShell(t *testing.T, stdin *os.File) []byte {
	t.Helper()
	for _, name := range []string{"/bin/sh", "/bin/dash", "/bin/bash"} {
		base, err := os.ReadFile(name)
		if err != nil || len(base) < 64 {
			continue
		}
		candidate := filepath.Join(t.TempDir(), "renamed-fixture")
		if err := os.WriteFile(candidate, append(bytes.Clone(base), 'A'), 0o700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(candidate, "-c", "read fixture")
		cmd.Stdin = stdin
		if err := cmd.Start(); err != nil {
			continue
		}
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		select {
		case <-exited: // a multi-call program: unusable under another name
			continue
		case <-time.After(300 * time.Millisecond):
		}
		_ = cmd.Process.Kill()
		<-exited
		return base
	}
	t.Fatal("no shell that runs under another name is available for the executable fixture")
	return nil
}

func TestSelectiveFRPUnknownRuntimeIsStaged(t *testing.T) {
	withTempConfig(t)
	selectiveFixturePins(t)
	oldIdentity := frpLoadIdentity
	frpLoadIdentity = selectiveFixtureIdentity
	t.Cleanup(func() { frpLoadIdentity = oldIdentity })
	res := agentRunCommand(agentCommand{ID: "probe", Op: "core.frp.selective.probe.v1", Params: map[string]string{
		"agent_id": selectiveFixtureID, "arch": runtime.GOARCH,
	}})
	var body map[string]any
	if err := json.Unmarshal(res.Data, &body); err != nil || body["status"] != "staged" || res.OK {
		t.Fatalf("unknown runtime must be staged, not active or an unknown command: %+v", res)
	}
}

func TestSelectiveFRPStrictCommandNeverAcceptsURL(t *testing.T) {
	res := agentRunCommand(agentCommand{ID: "apply", Op: "core.frp.selective.apply.v1", Params: map[string]string{"url": "https://unused.test/payload"}})
	if res.OK || res.Error != "invalid selective FRP command parameters" || len(res.Data) != 0 {
		t.Fatalf("URL-bearing command did not fail strict decoding: %+v", res)
	}
}

func TestSelectiveFRPDashboardMustBelongToManagedChild(t *testing.T) {
	// A Linux procfs snapshot with a localhost TCP listener. The network
	// namespace table alone isn't evidence the managed PID owns that socket.
	dir := t.TempDir()
	for _, child := range []string{"net", "fd"} {
		if err := os.Mkdir(filepath.Join(dir, child), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	listing := "sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode\n" +
		"0: 0100007F:445C 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 4321 1\n"
	if err := os.WriteFile(filepath.Join(dir, "net", "tcp"), []byte(listing), 0o600); err != nil {
		t.Fatal(err)
	}
	fd := filepath.Join(dir, "fd", "7")
	if err := os.Symlink("socket:[2222]", fd); err != nil {
		t.Fatal(err)
	}
	if frpSelectiveOwnsDashboard(context.Background(), dir, 17500) {
		t.Fatal("accepted another process's dashboard")
	}
	if err := os.Remove(fd); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[4321]", fd); err != nil {
		t.Fatal(err)
	}
	if !frpSelectiveOwnsDashboard(context.Background(), dir, 17500) {
		t.Fatal("failed to find the child's exact localhost dashboard socket")
	}
}

func TestSelectiveFRPManagedChildActivationAndRollback(t *testing.T) {
	if !frpSelectivePlatform() {
		t.Skip("selective FRP requires Linux amd64 or arm64")
	}
	withTempConfig(t)
	selectiveFixturePins(t)
	ctx := context.Background()
	// These are synthetic executable bytes, not FRP. The launch, PIDs,
	// /proc/<pid>/exe, stop, and failed exec are real, without any network.
	// The base is a shell because a renamed copy of a shell still runs. Do not
	// use coreutils sleep: Ubuntu 26.04 ships it as a multi-call program that
	// exits at once under another name, so the managed child was already gone.
	stdin, stdinWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stdin.Close(); _ = stdinWrite.Close() })
	base := selectiveFixtureShell(t, stdin)
	a := append(bytes.Clone(base), 'A')
	b := append(bytes.Clone(base), 'B')
	badELF := append(bytes.Clone(base[:64]), 'C') // valid header, non-launchable
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, oldIdent, oldFetch, oldHealth, oldSpawn := engineArtifactPubKeyB64, frpLoadIdentity, frpSelectiveFetch, frpSelectiveHealth, frpSpawn
	engineArtifactPubKeyB64, frpLoadIdentity = base64.StdEncoding.EncodeToString(der), selectiveFixtureIdentity
	faultyHealthPack, lastLaunch := "", ""
	frpSelectiveHealth = func(context.Context, engine.Instance, frpParams, *frpExecProcess) bool {
		return faultyHealthPack == "" || !strings.Contains(lastLaunch, faultyHealthPack)
	}
	var children []*frpExecProcess
	failedStarts, fetchCalls := 0, 0
	frpSpawn = func(bin, _ string) (frpProcess, error) {
		lastLaunch = bin
		// Blocks on the held-open stdin until the test stops it; no child of its own.
		cmd := exec.Command(bin, "-c", "read fixture")
		cmd.Stdin = stdin
		if err := cmd.Start(); err != nil {
			failedStarts++
			return nil, err
		}
		p := &frpExecProcess{cmd: cmd, done: make(chan error, 1)}
		children = append(children, p)
		go func() { p.done <- cmd.Wait() }()
		return p, nil
	}
	t.Cleanup(func() {
		for _, p := range children {
			_ = p.Signal(os.Kill)
		}
		engineArtifactPubKeyB64, frpLoadIdentity, frpSelectiveFetch, frpSelectiveHealth, frpSpawn = oldKey, oldIdent, oldFetch, oldHealth, oldSpawn
	})
	type archive struct {
		body     []byte
		sha, sig string
	}
	pack := func(elf []byte) archive {
		body := selectiveTestArchive(t, elf)
		return archive{body, frpSelectiveDigest(body), base64.StdEncoding.EncodeToString(ed25519.Sign(signer, body))}
	}
	old, target, broken := pack(a), pack(b), pack(badELF)
	p := frpTestParams()
	p.ServerSide, p.Version = "fixture", "fixture-old"
	p.SHA256Amd, p.SHA256Arm, p.SigAmd, p.SigArm = old.sha, old.sha, old.sig, old.sig
	dir := frpBinDir(p.Version)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"frpc", "frps"} {
		if err := os.WriteFile(filepath.Join(dir, role), a, 0o500); err != nil {
			t.Fatal(err)
		}
	}
	if err := engineWriteCacheMarker(dir, old.sha); err != nil {
		t.Fatal(err)
	}
	peer, err := frpSpawn(filepath.Join(dir, "frps"), "unmanaged-fixture-peer")
	if err != nil {
		t.Fatal(err)
	}
	reg, d := engine.NewRegistry(), NewFRPDriver()
	if err := reg.Register(d); err != nil {
		t.Fatal(err)
	}
	mgr := engine.NewManager(reg)
	agentV2.mu.Lock()
	previousMgr := agentV2.manager
	agentV2.manager = mgr
	agentV2.mu.Unlock()
	const instanceID = "fixture-one"
	t.Cleanup(func() {
		agentV2.mu.Lock()
		agentV2.manager = previousMgr
		agentV2.mu.Unlock()
		_ = d.Stop(engine.Instance{TunnelID: instanceID})
	})
	engines := []engine.EngineSpec{{ID: frpID, Enabled: true}}
	spec := engine.TunnelSpec{ID: instanceID, Engine: frpID, Enabled: true, SelfName: "fixture",
		LocalServer: "fixture", RemoteServer: "fixture-peer", Params: infra.MustJSON(p)}
	if res := mgr.Reconcile(ctx, engines, []engine.TunnelSpec{spec}); len(res.Started) != 1 || len(res.Errors) != 0 {
		t.Fatalf("cannot start managed fixture: %v", res)
	}
	parse := func(res agentCommandResult) frpSelectiveResult {
		t.Helper()
		var proof frpSelectiveResult
		if err := json.Unmarshal(res.Data, &proof); err != nil {
			t.Fatalf("missing structured result: %v", err)
		}
		return proof
	}
	probe := func() frpSelectiveResult {
		return parse(agentRunCommand(agentCommand{ID: "probe", Op: frpSelectiveProbeOp, Params: map[string]string{
			"agent_id": selectiveFixtureID, "arch": runtime.GOARCH,
		}}))
	}
	if proof := probe(); proof.Status != "staged" {
		t.Fatal("trusted a legacy cache marker without signed rollback bytes")
	}
	frpRememberSelectivePack(ctx, p, old.body, old.sha)
	initial := probe()
	if initial.Status != "ready" || initial.ExecSHA != frpSelectiveDigest(a) {
		t.Fatalf("previous executable not proved: %+v", initial)
	}
	current := func(want []byte, lastPID int, proof frpSelectiveResult) {
		t.Helper()
		st := d.runs.peek(spec.ID)
		if st == nil || st.current().Pid() != proof.PID || proof.PID == lastPID || proof.ExecSHA != frpSelectiveDigest(want) {
			t.Fatalf("wrong managed replacement PID or proof: %+v", proof)
		}
		if sha, err := frpManagedExecutableSHA(ctx, st.current().(*frpExecProcess)); err != nil || sha != frpSelectiveDigest(want) {
			t.Fatalf("/proc executable does not match replacement: %v", err)
		}
	}
	apply := func(prev frpSelectiveResult, selected archive, served []byte, ttl time.Duration) agentCommandResult {
		candidate, grant := strings.Repeat("c", 64), strings.Repeat("d", 64)
		frpSelectiveFetch = func(_ context.Context, ident agentIdentity, gotID, gotGrant string) ([]byte, error) {
			fetchCalls++
			if ident.ID != selectiveFixtureID || gotID != candidate || gotGrant != grant {
				t.Fatal("fetch was not bound to enrollment/candidate/grant")
			}
			return served, nil
		}
		return agentRunCommand(agentCommand{ID: "apply", Op: frpSelectiveApplyOp, Params: map[string]string{
			"agent_id": selectiveFixtureID, "arch": runtime.GOARCH, "candidate_id": candidate, "sha256": selected.sha, "signature": selected.sig,
			"grant": grant, "instance_id": prev.InstanceID, "previous_pid": strconv.Itoa(prev.PID),
			"previous_exec_sha256": prev.ExecSHA, "expires_at": strconv.FormatInt(time.Now().Add(ttl).Unix(), 10),
		}})
	}
	stale := initial
	stale.PID += 100
	if res := apply(stale, target, target.body, 15*time.Second); parse(res).Status != "staged" || fetchCalls != 0 {
		t.Fatal("stale scope fetched or switched")
	}
	if res := apply(initial, target, old.body, 15*time.Second); res.OK || parse(res).Status != "staged" || d.runs.peek(spec.ID).current().Pid() != initial.PID {
		t.Fatal("mismatching archive changed the process")
	}
	unsigned := target
	unsigned.sig = old.sig
	if res := apply(initial, unsigned, target.body, 15*time.Second); res.OK || parse(res).Status != "staged" || d.runs.peek(spec.ID).current().Pid() != initial.PID {
		t.Fatal("wrong signature changed the process")
	}
	failed := apply(initial, broken, broken.body, 15*time.Second)
	restored := parse(failed)
	if failed.OK || failedStarts != 1 || restored.Status != "rolled_back" || filepath.Dir(d.runs.peek(spec.ID).binPath) != filepath.Join(frpSelectiveRoot(), old.sha) {
		t.Fatalf("failed start did not restore the exact previous pin: %+v", restored)
	}
	current(a, initial.PID, restored)
	faultyHealthPack = target.sha
	failed = apply(restored, target, target.body, 3*time.Second)
	faultyHealthPack = ""
	recovered := parse(failed)
	if failed.OK || recovered.Status != "rolled_back" {
		t.Fatalf("unhealthy process did not roll back: %+v", recovered)
	}
	current(a, restored.PID, recovered)
	activated := apply(recovered, target, target.body, 15*time.Second)
	newProof := parse(activated)
	if !activated.OK || newProof.Status != "active" || newProof.ArchiveSHA != target.sha || newProof.ExecSHA == target.sha {
		t.Fatalf("activation did not prove the signed executable: %+v", newProof)
	}
	current(b, recovered.PID, newProof)
	if res := mgr.Reconcile(ctx, engines, []engine.TunnelSpec{spec}); len(res.Errors) != 0 || d.runs.peek(spec.ID).current().Pid() != newProof.PID {
		t.Fatalf("identical desired reconcile changed the local pin: %v", res)
	}
	res := apply(newProof, old, old.body, 15*time.Second)
	if !res.OK || parse(res).Status != "active" {
		t.Fatal("A→B→A switch failed")
	}
	current(a, newProof.PID, parse(res))
	if data, err := os.ReadFile(filepath.Join(dir, "frps")); err != nil || !bytes.Equal(data, a) {
		t.Fatal("legacy cache changed")
	}
	if !frpCacheHit(dir, old.sha) || peer.Signal(syscall.Signal(0)) != nil {
		t.Fatal("legacy pin or off-target peer process was disturbed")
	}
	if _, err := os.Stat("/proc/" + strconv.Itoa(initial.PID) + "/exe"); !os.IsNotExist(err) {
		t.Fatal("superseded managed child is still alive")
	}
}

func selectiveTestArchive(t *testing.T, executable []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tr := tar.NewWriter(gz)
	for _, role := range []string{"frpc", "frps"} {
		if err := tr.WriteHeader(&tar.Header{Name: "fixture/" + role, Size: int64(len(executable)), Mode: 0o500}); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.Write(executable); err != nil {
			t.Fatal(err)
		}
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
