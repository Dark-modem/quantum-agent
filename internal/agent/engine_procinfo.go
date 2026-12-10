package agent

// engine_procinfo.go — the Phase-11 driver capabilities the v2 report
// needs, implemented once here for every driver instead of scattered
// through the driver files:
//
//   - ProcessInfoer (per-tunnel PIDs): every PROCESS driver answers from
//     its runs map; kernel-only engines (matrix) and kernel-mode
//     wireguard have no supervised process and don't implement it.
//   - BinaryInfoer (engine-level installed binary): derived from the
//     shared engine-dir layout (<engineDir>/[bin/]<version>/<binary>),
//     so drivers need no extra bookkeeping. matrix/wireguard report the
//     system tooling (tincd / wg) with no version string when unknown.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Dark-modem/quantum-agent/internal/engine"
	protocol "github.com/Dark-modem/quantum-protocol"
)

// engineProcPIDs extracts the supervised PID from any run state (nil =
// no process now — kernel fallback, restarting, gone).
func engineProcPIDs(st engineProcState) []int {
	if st == nil {
		return nil
	}
	p := st.current()
	if p == nil {
		return nil
	}
	if pid := p.Pid(); pid > 0 {
		return []int{pid}
	}
	return nil
}

// frpManagedExecutableSHA reads the kernel's executable for this exact
// managed child, not its launch pathname (which could have been replaced).
// The os.Process is checked on both sides so a reaped PID cannot prove a
// different process's executable.
func frpManagedExecutableSHA(ctx context.Context, p *frpExecProcess) (string, error) {
	if !frpSelectivePlatform() || p == nil || p.Pid() <= 0 || p.Signal(syscall.Signal(0)) != nil {
		return "", errors.New("managed FRP child is not running")
	}
	f, err := os.Open("/proc/" + strconv.Itoa(p.Pid()) + "/exe")
	if err != nil {
		return "", errors.New("managed FRP executable is unknown")
	}
	defer f.Close()
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(frpContextReader{ctx, f}, frpSelectiveMaxExec+1))
	if err != nil || n == 0 || n > frpSelectiveMaxExec || p.Signal(syscall.Signal(0)) != nil {
		return "", errors.New("managed FRP executable could not be proved")
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// ---- ProcessInfoer (one method per process driver) --------------------

func (d *FRPDriver) ProcessPIDs(inst engine.Instance) []int {
	return engineProcPIDs(d.runs.peek(inst.TunnelID))
}

func (d *BackhaulDriver) ProcessPIDs(inst engine.Instance) []int {
	return engineProcPIDs(d.runs.peek(inst.TunnelID))
}

func (d *ChiselDriver) ProcessPIDs(inst engine.Instance) []int {
	return engineProcPIDs(d.runs.peek(inst.TunnelID))
}

func (d *WstDriver) ProcessPIDs(inst engine.Instance) []int {
	return engineProcPIDs(d.runs.peek(inst.TunnelID))
}

func (d *GostDriver) ProcessPIDs(inst engine.Instance) []int {
	return engineProcPIDs(d.runs.peek(inst.TunnelID))
}

func (d *RatholeDriver) ProcessPIDs(inst engine.Instance) []int {
	return engineProcPIDs(d.runs.peek(inst.TunnelID))
}

func (d *XrayDriver) ProcessPIDs(inst engine.Instance) []int {
	return engineProcPIDs(d.runs.peek(inst.TunnelID))
}

// WgDriver: the wireguard-go FALLBACK is a process; kernel-mode has
// none and honestly reports no PIDs.
func (d *WgDriver) ProcessPIDs(inst engine.Instance) []int {
	d.mu.Lock()
	st := d.runs[inst.TunnelID]
	d.mu.Unlock()
	return engineProcPIDs(st)
}

// ---- BinaryInfoer -----------------------------------------------------

// engineBinaryInfoGeneric derives (path, version, bytes) from the shared
// engine-dir layout: the newest versioned directory holding an
// executable regular file wins. Layouts in the wild:
// <engineDir>/bin/<version>/<binary> (new engines) and
// <engineDir>/<version>/<binary> (frp/backhaul).
func engineBinaryInfoGeneric(engineID string) (string, string, int64, bool) {
	dir := engineEngineDir(engineID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", "", 0, false
	}
	// Candidate version dirs: <dir>/bin/* and <dir>/*.
	cands := []string{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if e.Name() == "bin" {
			bins, err := os.ReadDir(filepath.Join(dir, "bin"))
			if err != nil {
				continue
			}
			for _, b := range bins {
				if b.IsDir() {
					cands = append(cands, filepath.Join(dir, "bin", b.Name()))
				}
			}
			continue
		}
		cands = append(cands, filepath.Join(dir, e.Name()))
	}
	// Newest install wins (mtime), name as a stable tiebreaker.
	type cand struct {
		path    string
		version string
		mod     time.Time
	}
	var scored []cand
	for _, c := range cands {
		fi, err := os.Stat(c)
		if err != nil {
			continue
		}
		scored = append(scored, cand{path: c, version: filepath.Base(c), mod: fi.ModTime()})
	}
	sort.Slice(scored, func(i, j int) bool {
		if !scored[i].mod.Equal(scored[j].mod) {
			return scored[i].mod.After(scored[j].mod)
		}
		return scored[i].version > scored[j].version
	})
	for _, c := range scored {
		files, err := os.ReadDir(c.path)
		if err != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() {
				continue
			}
			full := filepath.Join(c.path, f.Name())
			fi, err := os.Stat(full)
			if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
				continue // only executables count as the engine binary
			}
			if strings.HasSuffix(f.Name(), ".sha256") || f.Name() == "artifact.sha256" {
				continue
			}
			return full, c.version, fi.Size(), true
		}
	}
	return "", "", 0, false
}

// agentEngineBinaryInfo dispatches per engine: kernel tooling for
// matrix/wireguard, the versioned engine dir for everything else.
func agentEngineBinaryInfo(engineID string) (path, version string, bytes int64, ok bool) {
	base := engine.BaseEngineID(engineID)
	switch base {
	case "matrix":
		if p, err := matrixTincPath(); err == nil {
			if fi, serr := os.Stat(p); serr == nil {
				return p, "", fi.Size(), true
			}
		}
		return "", "", 0, false
	case "wireguard":
		if p, err := exec.LookPath("wg"); err == nil {
			if fi, serr := os.Stat(p); serr == nil {
				return p, "", fi.Size(), true
			}
		}
		return "", "", 0, false
	}
	return engineBinaryInfoGeneric(base)
}

// engineBinaryInfoReport is the manager-facing shape for EnginesStatus
// consumers: (version, bytes, ok).
func engineBinaryInfoReport(engineID string) (string, int64, bool) {
	_, version, bytes, ok := agentEngineBinaryInfo(engineID)
	return version, bytes, ok
}

// compile-time anchors: every process driver satisfies ProcessInfoer.
var (
	_ engine.ProcessInfoer = (*FRPDriver)(nil)
	_ engine.ProcessInfoer = (*BackhaulDriver)(nil)
	_ engine.ProcessInfoer = (*ChiselDriver)(nil)
	_ engine.ProcessInfoer = (*WstDriver)(nil)
	_ engine.ProcessInfoer = (*GostDriver)(nil)
	_ engine.ProcessInfoer = (*RatholeDriver)(nil)
	_ engine.ProcessInfoer = (*XrayDriver)(nil)
	_ engine.ProcessInfoer = (*WgDriver)(nil)
)

var _ sync.Locker = (*sync.Mutex)(nil)

// agentEngineStatusReportV2 maps the manager's per-engine view into the
// protocol's engine_status report (Phase 11): installation state from
// the manager, version/bytes from the BinaryInfoer dispatch.
func agentEngineStatusReportV2(mgr *engine.Manager) []protocol.EngineStatusReport {
	out := make([]protocol.EngineStatusReport, 0, 8)
	seen := map[string]bool{}
	add := func(engineID string, installed bool, instances int, lastError string) {
		if engineID == "" || seen[engineID] {
			return
		}
		seen[engineID] = true
		r := protocol.EngineStatusReport{
			Engine:    engineID,
			Installed: installed,
			Instances: instances,
			LastError: truncateReportDetail(lastError),
		}
		r.Enabled = mgr.EngineDesired(engineID)
		if version, bytes, ok := engineBinaryInfoReport(engineID); ok {
			r.Version = version
			r.BytesOnDisk = bytes
		}
		out = append(out, r)
	}
	for _, es := range mgr.EnginesStatus() {
		add(es.Engine, es.Installed, es.Instances, es.LastError)
	}
	// An engine the desired document still names but the manager no longer
	// has (disabled and swept, or uninstalled) must arrive as installed=false.
	// The panel upserts these rows and never clears one from silence, so a
	// matrix the agent really removed kept its «installed» card forever.
	for _, id := range mgr.DesiredEngines() {
		if seen[id] || !mgr.EngineRegistered(id) {
			continue
		}
		add(id, mgr.EngineInstalled(id), 0, "")
	}
	return out
}

// truncateReportDetail keeps engine error text short (report bloat and
// log noise); the panel redacts before display anyway.
func truncateReportDetail(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
