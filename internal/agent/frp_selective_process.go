package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Dark-modem/quantum-agent/internal/engine"
)

var frpSelectiveHealth = frpSelectiveDashboard

// The TCP table is shared by the entire network namespace. Require the
// single bounded loopback listener to also appear among this child's own FDs.
func frpSelectiveOwnsDashboard(ctx context.Context, procDir string, port int) bool {
	f, err := os.Open(filepath.Join(procDir, "net", "tcp"))
	if err != nil {
		return false
	}
	defer f.Close()
	tab := &io.LimitedReader{R: frpContextReader{ctx, f}, N: 1 << 20}
	scan := bufio.NewScanner(tab)
	addr := fmt.Sprintf("0100007F:%04X", port)
	var inode string
	for scan.Scan() {
		cols := strings.Fields(scan.Text())
		if len(cols) > 9 && cols[1] == addr && cols[3] == "0A" {
			if inode != "" {
				return false // no reuse-port or ambiguous listener
			}
			inode = cols[9]
		}
	}
	n, numErr := strconv.ParseUint(inode, 10, 64)
	if scan.Err() != nil || tab.N == 0 || numErr != nil || n == 0 {
		return false
	}
	dir := filepath.Join(procDir, "fd")
	fds, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer fds.Close()
	entries, err := fds.Readdirnames(4097)
	if err != nil || len(entries) > 4096 {
		return false
	}
	for _, fd := range entries {
		if ctx.Err() != nil {
			return false
		}
		if target, err := os.Readlink(filepath.Join(dir, fd)); err == nil && target == "socket:["+inode+"]" {
			return true
		}
	}
	return false
}

// A bounded, authenticated probe of the single server's fixed local API.
// Client and visitor modes cannot provide this particular health evidence.
func frpSelectiveDashboard(ctx context.Context, inst engine.Instance, p frpParams, proc *frpExecProcess) bool {
	procDir := filepath.Join("/proc", strconv.Itoa(proc.Pid()))
	if !frpSelectiveOwnsDashboard(ctx, procDir, p.DashPort) {
		return false
	}
	tr := &http.Transport{DisableCompression: true, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 750 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("http://127.0.0.1:%d/api/serverinfo", p.DashPort), nil)
	if err != nil {
		return false
	}
	req.SetBasicAuth("quantum", frpDashSecret(inst.TunnelID, p))
	res, err := client.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, (16<<10)+1))
	var info struct {
		Version string `json:"version"`
	}
	return err == nil && len(body) <= 16<<10 && json.Unmarshal(body, &info) == nil && info.Version != "" &&
		frpSelectiveOwnsDashboard(ctx, procDir, p.DashPort)
}

func frpSelectiveProve(ctx context.Context, inst engine.Instance, p frpParams, proc *frpExecProcess, want string) error {
	digest, err := frpManagedExecutableSHA(ctx, proc)
	if err != nil || digest != want {
		return errors.New("managed FRP executable does not match the signed pack")
	}
	// Require two successes on the same child, separated by an interval. A
	// process spawn, ack, signed archive or cache hit alone is never health.
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	ready := false
	for ctx.Err() == nil {
		if proc.Signal(syscall.Signal(0)) != nil {
			break
		}
		healthy := frpSelectiveHealth(ctx, inst, p, proc)
		if healthy && ready {
			if digest, err := frpManagedExecutableSHA(ctx, proc); err == nil && digest == want && ctx.Err() == nil {
				return nil
			}
			break
		}
		ready = healthy
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
	return errors.New("managed FRP process or dashboard did not become healthy")
}

func (d *FRPDriver) frpSelectiveCurrent(ctx context.Context, inst engine.Instance) (*frpInstState, *frpExecProcess, frpSelectivePack, error) {
	var empty frpSelectivePack
	st := d.runs.peek(inst.TunnelID)
	p, err := frpParseParams(inst.Params)
	if err != nil || frpValidateParams(p) != nil || st == nil || d.runs.len() != 1 || st.role != "server" || st.visitorState != nil ||
		!frpTunnelIDOK(inst.TunnelID) || !engineParamsEqual(st.params, p) || inst.SelfName == "" || inst.SelfName != p.ServerSide ||
		inst.LocalServer == "" || inst.RemoteServer == "" || inst.LocalServer == inst.RemoteServer ||
		(inst.SelfName != inst.LocalServer && inst.SelfName != inst.RemoteServer) ||
		(p.ProxyType != "" && p.ProxyType != "tcp") || (p.Transport != "" && p.Transport != "tcp") ||
		p.VhostHTTPPort != 0 || p.VhostHTTPSPort != 0 || p.TCPMuxPort != 0 || st.cfg != frpConfigPath(inst.TunnelID) {
		return nil, nil, empty, errors.New("unsupported managed FRP scope")
	}
	cfg, err := frpSelectiveFile(ctx, st.cfg, 32<<10, 0o600)
	if err != nil || !bytes.Equal(cfg, []byte(frpRenderConfig(inst.TunnelID, st.role, p))) {
		return nil, nil, empty, errors.New("managed FRP configuration does not match")
	}
	var old frpSelectivePack
	if st.binPath == filepath.Join(frpBinDir(p.Version), "frps") {
		// Do not believe the legacy cache marker. It does not attest the bytes
		// of frps, and a manifest might have overridden the desired pins.
		_, sha, sig, pinErr := p.frpArtifactPin()
		if pinErr != nil {
			return nil, nil, empty, pinErr
		}
		old, err = frpSelectiveReadPack(ctx, strings.ToLower(sha), sig)
	} else {
		dir := filepath.Dir(st.binPath)
		if filepath.Dir(dir) != frpSelectiveRoot() || filepath.Base(st.binPath) != "frps" {
			return nil, nil, empty, errors.New("unknown running FRP pin")
		}
		old, err = frpSelectiveReadPack(ctx, filepath.Base(dir), "")
	}
	if err != nil {
		return nil, nil, empty, err
	}
	proc, ok := st.current().(*frpExecProcess)
	if !ok {
		return nil, nil, empty, errors.New("running FRP process is not a managed executable")
	}
	if digest, err := frpManagedExecutableSHA(ctx, proc); err != nil || digest != old.executable || st.current() != proc {
		return nil, nil, empty, errors.New("running FRP executable does not match the rollback pin")
	}
	return st, proc, old, nil
}

func frpProbeSelective(ctx context.Context, mgr *engine.Manager, out *frpSelectiveResult) error {
	return mgr.WithSingleRunningEngine(frpID, func(inst engine.Instance, drv engine.Driver) (bool, error) {
		d, ok := drv.(*FRPDriver)
		if !ok {
			return true, errors.New("not a selective FRP driver")
		}
		st, proc, prior, err := d.frpSelectiveCurrent(ctx, inst)
		if err != nil {
			return true, err
		}
		if err := frpSelectiveProve(ctx, inst, st.params, proc, prior.executable); err != nil || st.current() != proc {
			return true, errors.New("running FRP process is not safely recoverable")
		}
		out.Status, out.InstanceID, out.PID, out.ExecSHA = "ready", inst.TunnelID, proc.Pid(), prior.executable
		return true, nil
	})
}

// A closed supervisor is never reused. Our child handle, not an untrusted
// PID, receives signals. Cmd.Wait releases this handle even if the old
// supervisor received the Done event first.
func frpSelectiveStop(proc *frpExecProcess) bool {
	wait := func(limit time.Duration) bool {
		deadline := time.Now().Add(limit)
		for {
			if errors.Is(proc.Signal(syscall.Signal(0)), os.ErrProcessDone) {
				return true
			}
			if !time.Now().Before(deadline) {
				return false
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	_ = proc.Signal(syscall.SIGINT)
	if wait(time.Second) {
		return true
	}
	_ = proc.Signal(os.Kill)
	return wait(time.Second)
}

func frpSelectiveSpawn(pack frpSelectivePack, cfg string) (*frpExecProcess, error) {
	proc, err := frpSpawn(filepath.Join(pack.dir, "frps"), cfg)
	if err != nil {
		return nil, err
	}
	if p, ok := proc.(*frpExecProcess); ok {
		return p, nil
	}
	frpProcStop(proc)
	return nil, errors.New("spawn did not return a managed child")
}

// Attach a clean supervisor with the actual local pin. This alters neither
// the desired-state journal nor the shared legacy manifest or config/rules.
func (d *FRPDriver) frpSelectiveAttach(inst engine.Instance, old *frpInstState, proc *frpExecProcess, selected frpSelectivePack) {
	st := &frpInstState{engineInst: engineInst{proc: proc, stop: make(chan struct{}), cfg: old.cfg,
		binPath: filepath.Join(selected.dir, "frps")}, params: old.params, role: old.role}
	d.runs.put(inst.TunnelID, st)
	go engineSupervise(st.stop, st, st.binPath, st.cfg, frpSpawn)
}

func frpApplySelective(ctx context.Context, mgr *engine.Manager, expected frpSelectiveResult, pack frpSelectivePack, out *frpSelectiveResult) error {
	return mgr.WithSingleRunningEngine(frpID, func(inst engine.Instance, drv engine.Driver) (bool, error) {
		d, ok := drv.(*FRPDriver)
		if !ok || inst.TunnelID != expected.InstanceID {
			return true, errors.New("managed FRP scope changed")
		}
		st, oldProc, previous, err := d.frpSelectiveCurrent(ctx, inst)
		if err != nil || oldProc.Pid() != expected.PID || previous.executable != expected.ExecSHA {
			return true, errors.New("managed FRP rollback pin changed")
		}
		if previous.archive == pack.archive {
			// The exact candidate is already the verified, running executable.
			if err := frpSelectiveProve(ctx, inst, st.params, oldProc, pack.executable); err != nil || st.current() != oldProc {
				return true, errors.New("running FRP process could not be proved")
			}
			out.Status, out.InstanceID, out.PID, out.ExecSHA = "active", inst.TunnelID, oldProc.Pid(), pack.executable
			return true, nil
		}
		st.mu.Lock()
		if ctx.Err() != nil || st.proc != oldProc || oldProc.Signal(syscall.Signal(0)) != nil {
			st.mu.Unlock()
			return true, errors.New("FRP scope changed before cutover")
		}
		// The live child has not delivered Done, so closing stop now prevents
		// the old supervisor from taking the unexpected-exit respawn path.
		close(st.stop)
		st.mu.Unlock()
		if !frpSelectiveStop(oldProc) {
			d.frpSelectiveAttach(inst, st, oldProc, previous)
			return true, errors.New("old FRP termination could not be proved; candidate was not started")
		}

		if ctx.Err() == nil {
			if candidate, err := frpSelectiveSpawn(pack, st.cfg); err == nil {
				check, cancel := context.WithTimeout(ctx, 4*time.Second)
				err := frpSelectiveProve(check, inst, st.params, candidate, pack.executable)
				cancel()
				if err == nil {
					d.frpSelectiveAttach(inst, st, candidate, pack)
					out.Status, out.InstanceID, out.PID, out.ExecSHA = "active", inst.TunnelID, candidate.Pid(), pack.executable
					return true, nil
				}
				if !frpSelectiveStop(candidate) {
					// Do not create a duplicate listener. If the outstanding kill
					// completes later, its supervisor restores only the old pin.
					d.frpSelectiveAttach(inst, st, candidate, previous)
					return true, errors.New("failed candidate still exiting; rollback is unproved")
				}
			}
		}

		// Recovery is independent of the request/grant deadline; it never
		// downloads or resolves the mutable legacy manifest or cache again.
		restored, err := frpSelectiveSpawn(previous, st.cfg)
		if err != nil {
			d.runs.take(inst.TunnelID)
			return false, errors.New("verified previous FRP executable could not restart")
		}
		check, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		err = frpSelectiveProve(check, inst, st.params, restored, previous.executable)
		cancel()
		d.frpSelectiveAttach(inst, st, restored, previous)
		if err == nil {
			out.Status, out.InstanceID, out.PID, out.ExecSHA = "rolled_back", inst.TunnelID, restored.Pid(), previous.executable
		}
		return true, errors.New("FRP candidate was not activated")
	})
}
