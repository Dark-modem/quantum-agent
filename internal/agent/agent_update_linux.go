//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Dark-modem/quantum-agent/internal/infra"
)

const (
	agentUpdateRole  = "QUANTUM_INTERNAL_UPDATE_ROLE"
	agentUpdateProof = "quantum-agent-update-health-v1"
)

var (
	agentUpdateProc      = "/proc"
	agentUpdatePID       = os.Getpid
	agentUpdateUnitRE    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service$`)
	agentUpdateIDRE      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	agentUpdatePathRE    = regexp.MustCompile(`^/[a-zA-Z0-9/._-]+$`)
	agentUpdateWaitLimit = 90 * time.Second
	agentUpdateWaitTick  = time.Second
	agentUpdateStableFor = 10 * time.Second
)

func init() {
	agentUpdateNoteWelcome = agentUpdateRecordWelcome
	switch os.Getenv(agentUpdateRole) {
	case "probe":
		if len(os.Args) == 2 && os.Args[1] == "version" {
			fmt.Println(agentUpdateProof)
		}
	case "guard":
		// No CLI operands or controller data. The guard proves it is running
		// as the transaction's own system service from the verified old binary.
		if len(os.Args) != 1 {
			os.Exit(2)
		}
		if v := envConfigDir(); v != "" {
			infra.ConfigDir = v
		}
		if err := agentUpdateGuard(); err != nil {
			log.Printf("[agent update guard] %v", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}

func agentUpdateSupported() bool { return true }

func agentSelfUnit() string {
	b, err := os.ReadFile(filepath.Join(agentUpdateProc, "self", "cgroup"))
	if err != nil {
		return ""
	}
	var unit string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 || !((f[0] == "0" && f[1] == "") || f[1] == "name=systemd") {
			continue
		}
		leaf := filepath.Base(f[2])
		if !agentUpdateUnitRE.MatchString(leaf) || (unit != "" && unit != leaf) {
			return ""
		}
		unit = leaf
	}
	return unit
}

type agentUpdateService struct {
	PID        int
	Invocation string
}

func agentUpdateSystem(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return infra.Runner(ctx, name, args...)
}

func agentUpdateReadService(ctx context.Context, unit, exe string, running bool) (agentUpdateService, error) {
	out, err := agentUpdateSystem(ctx, "systemctl", "--system", "--no-pager", "show",
		"--property=Id,LoadState,ActiveState,SubState,MainPID,InvocationID,ExecStart", "--", unit)
	if err != nil {
		return agentUpdateService{}, fmt.Errorf("cannot inspect the agent unit: %w", err)
	}
	p := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			p[k] = v
		}
	}
	pid, _ := strconv.Atoi(p["MainPID"])
	start := "{ path=" + exe + " ; argv[]=" + exe + " run ; ignore_errors=no ;"
	if p["Id"] != unit || p["LoadState"] != "loaded" || !strings.HasPrefix(p["ExecStart"], start) ||
		strings.Count(p["ExecStart"], "{ path=") != 1 {
		return agentUpdateService{}, errors.New("cannot prove the agent unit's exact ExecStart")
	}
	if running && (p["ActiveState"] != "active" || p["SubState"] != "running" ||
		pid < 1 || !agentUpdateIDRE.MatchString(p["InvocationID"])) {
		return agentUpdateService{}, errors.New("cannot prove the agent unit is running")
	}
	return agentUpdateService{pid, p["InvocationID"]}, nil
}

func agentUpdateProcExe(pid int) string {
	return filepath.Join(agentUpdateProc, strconv.Itoa(pid), "exe")
}

func agentUpdateSameFile(a, b string) bool {
	x, err := os.Stat(a)
	y, err2 := os.Stat(b)
	return err == nil && err2 == nil && os.SameFile(x, y)
}

func agentUpdateTrusted(path string, dir bool) (os.FileMode, error) {
	if !agentUpdatePathRE.MatchString(path) || filepath.Clean(path) != path {
		return 0, errors.New("unsafe update path")
	}
	if resolved, err := filepath.EvalSymlinks(path); err != nil || resolved != path {
		return 0, errors.New("update path must exist without symlinks")
	}
	st, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	if st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Mode()&0022 != 0 ||
		(dir && !st.IsDir()) || (!dir && (!st.Mode().IsRegular() || st.Mode()&0100 == 0 || st.Mode() != st.Mode().Perm())) {
		return 0, errors.New("untrusted update path owner, type, or mode")
	}
	return st.Mode().Perm(), nil
}

func agentUpdateDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, agentUpdateMaxArtifact+1))
	if err != nil || n == 0 || n > agentUpdateMaxArtifact {
		return "", errors.New("cannot hash a complete executable within the artifact cap")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func agentUpdateMatches(path, sha string) bool {
	got, err := agentUpdateDigest(path)
	return err == nil && got == sha
}

func agentUpdateCheckELF(artifact []byte) error {
	e, err := elf.NewFile(bytes.NewReader(artifact))
	if err != nil {
		return errors.New("artifact is not a native Linux executable")
	}
	defer e.Close()
	arch := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}
	if machine, ok := arch[runtime.GOARCH]; !ok || e.Machine != machine || e.Class != elf.ELFCLASS64 ||
		e.Data != elf.ELFDATA2LSB || (e.Type != elf.ET_EXEC && e.Type != elf.ET_DYN) || (e.OSABI != elf.ELFOSABI_NONE && e.OSABI != elf.ELFOSABI_LINUX) {
		return errors.New("artifact executable platform does not match this Linux agent")
	}
	return nil
}

func agentUpdateVersion(path, expected string, probe bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	cmd.WaitDelay = time.Second
	role, want := "", expected
	if probe {
		role, want = "probe", agentUpdateProof+"\n"+expected
	}
	cmd.Env = append(os.Environ(), agentUpdateRole+"="+role)
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != want {
		return errors.New("executable did not self-report the exact version and required update capability")
	}
	return nil
}

func agentUpdateProbeArtifact(artifact []byte, version string) error {
	f, err := os.CreateTemp("", "quantum-agent-verify-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(artifact); err == nil {
		err = f.Chmod(0700)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return agentUpdateVersion(f.Name(), version, true)
}

// A lock on the existing state directory requires no lock-file creation. The
// old process holds it through handoff; the worker holds it through recovery.
func agentUpdateLock(block bool) (func(), error) {
	if _, err := agentUpdateTrusted(infra.ConfigDir, true); err != nil {
		return nil, err
	}
	f, err := os.Open(infra.ConfigDir)
	if err != nil {
		return nil, err
	}
	op := syscall.LOCK_EX
	if !block {
		op |= syscall.LOCK_NB
	}
	if err = syscall.Flock(int(f.Fd()), op); err != nil {
		f.Close()
		return nil, errors.New("agent update transaction is busy")
	}
	return func() { _ = f.Close() }, nil
}

func (m *agentUpdateMarker) stage() string {
	return filepath.Join(filepath.Dir(m.Exe), ".quantum-agent-update-"+m.ID)
}
func (m *agentUpdateMarker) guardUnit() string { return "quantum-agent-update-" + m.ID + ".service" }
func (m *agentUpdateMarker) valid() bool {
	return agentUpdateIDRE.MatchString(m.ID) && agentUpdateIDRE.MatchString(m.Invocation) &&
		agentUpdateUnitRE.MatchString(m.Unit) && m.Unit != m.guardUnit() &&
		agentUpdatePathRE.MatchString(m.Exe) && filepath.Clean(m.Exe) == m.Exe &&
		agentUpdateVersionRe.MatchString(m.Version) && agentUpdateVersionRe.MatchString(m.FromVersion) &&
		agentUpdateSHARe.MatchString(m.FromSHA) && agentUpdateSHARe.MatchString(m.ToSHA) && m.FromSHA != m.ToSHA
}

func agentUpdateRun(req agentUpdateRequest, ident agentIdentity) {
	if err := agentUpdatePrepare(req, ident); err != nil {
		agentUpdateSetProgress("failed", req.Version, err.Error())
	}
}

func agentUpdatePrepare(req agentUpdateRequest, ident agentIdentity) error {
	if err := agentUpdateValidateRequest(req, false); err != nil {
		return err
	}
	persisted, ok := agentLoadIdentity()
	if !ok || persisted.ID != ident.ID || persisted.Key != ident.Key || !agentSameOrigin(persisted.Server, ident.Server) || !agentSameOrigin(persisted.Server, req.URL) {
		return errors.New("update requires the persisted controller origin and enrollment")
	}
	if _, err := agentUpdateVerifyKey(agentUpdatePubKeyPEM); err != nil {
		return err
	}
	unlock, err := agentUpdateLock(false)
	if err != nil {
		return err
	}
	defer unlock()
	ctx := context.Background()
	unit := agentSelfUnit()
	exe, err := agentSelfExe()
	if unit == "" || err != nil {
		return errors.New("no proven systemd agent service")
	}
	mode, err := agentUpdateTrusted(exe, false)
	if err != nil {
		return err
	}
	if _, err := agentUpdateTrusted(filepath.Dir(exe), true); err != nil {
		return err
	}
	svc, err := agentUpdateReadService(ctx, unit, exe, true)
	if err != nil || svc.PID != agentUpdatePID() || svc.Invocation != os.Getenv("INVOCATION_ID") || !agentUpdateSameFile(exe, agentUpdateProcExe(svc.PID)) {
		return errors.New("cannot prove the agent's current systemd service and executable")
	}
	if ws := agentLoadState().WS; ws == nil || !ws.Connected {
		return errors.New("cannot prove controller health reporting for the current agent")
	}
	fromSHA, err := agentUpdateDigest(agentUpdateProcExe(svc.PID))
	if err != nil || !agentUpdateVersionRe.MatchString(panelVersion) || agentUpdateVersion(agentUpdateProcExe(svc.PID), panelVersion, false) != nil {
		return errors.New("cannot verify the installed recovery executable")
	}
	toSHA := strings.ToLower(req.SHA256Hex)
	if toSHA == fromSHA {
		return errors.New("requested executable is already installed")
	}
	if _, err := os.Lstat(agentUpdateMarkerPath()); err == nil {
		prior, ok := agentUpdateMarkerLoad()
		if !ok || !prior.valid() || prior.Exe != exe || prior.Unit != unit || (prior.Phase != "completed" && prior.Phase != "failed") {
			return errors.New("unresolved agent update recovery marker")
		}
		if _, err := os.Lstat(prior.stage()); !errors.Is(err, os.ErrNotExist) {
			return errors.New("previous agent update staging has not been cleaned")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot check agent update recovery marker: %w", err)
	}

	agentUpdateSetProgress("downloading", req.Version, "")
	artifact, err := agentUpdateDownload(req.URL, persisted)
	if err != nil {
		return err
	}
	agentUpdateSetProgress("verifying", req.Version, "")
	if err := agentUpdateVerifyArtifact(artifact, req); err != nil {
		return err
	}
	if err := agentUpdateCheckELF(artifact); err != nil {
		return err
	}
	if err := agentUpdateProbeArtifact(artifact, req.Version); err != nil {
		return err
	}

	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	m := &agentUpdateMarker{ID: hex.EncodeToString(id), Version: req.Version, FromVersion: panelVersion,
		FromSHA: fromSHA, ToSHA: toSHA, Exe: exe, Unit: unit, Invocation: svc.Invocation, Phase: "prepared", StartedAt: time.Now().Unix()}
	if err := agentUpdateMarkerSave(m); err != nil {
		return fmt.Errorf("cannot persist agent update recovery marker: %w", err)
	}
	stageMade := false
	if err := os.Mkdir(m.stage(), 0700); err != nil {
		return errors.Join(err, agentUpdateDropPrepared(m, stageMade))
	}
	stageMade = true
	prev := filepath.Join(m.stage(), "previous")
	stageErr := os.Link(exe, prev)
	if stageErr == nil && (!agentUpdateSameFile(prev, agentUpdateProcExe(svc.PID)) || !agentUpdateMatches(prev, fromSHA)) {
		stageErr = errors.New("staged recovery executable does not match the running agent")
	}
	if stageErr == nil {
		stageErr = agentAtomicWrite(filepath.Join(m.stage(), "candidate"), artifact, mode)
	}
	if stageErr == nil {
		stageErr = errors.Join(agentUpdateSyncPath(prev), agentUpdateSyncPath(m.stage()), agentUpdateSyncPath(filepath.Dir(exe)))
	}
	if stageErr != nil {
		return errors.Join(stageErr, agentUpdateDropPrepared(m, stageMade))
	}
	// Type=exec reports start only after execve; never detach inside the
	// agent cgroup. The guard still independently checks its own cgroup.
	if _, err := agentUpdateSystem(ctx, "systemd-run", "--system", "--collect", "--service-type=exec",
		"--unit="+m.guardUnit(), "--property=Restart=on-failure", "--property=RestartSec=3s",
		"--setenv="+agentUpdateRole+"=guard", "--setenv=QUANTUM_PANEL_DIR="+infra.ConfigDir, "--setenv=GRE_PANEL_DIR="+infra.ConfigDir, "--", prev); err != nil {
		// A late worker cannot swap: we still hold the lock until cleanup.
		return errors.Join(fmt.Errorf("cannot start independent update guard: %w", err), agentUpdateDropPrepared(m, stageMade))
	}
	agentUpdateSetProgress("restarting", req.Version, "")
	return nil
}

func agentUpdateDropPrepared(m *agentUpdateMarker, stageMade bool) error {
	if stageMade {
		if err := agentUpdateCleanStage(m); err != nil {
			return err
		}
	}
	if err := os.Remove(agentUpdateMarkerPath()); err != nil {
		return err
	}
	return agentUpdateSyncPath(infra.ConfigDir)
}

func agentUpdateCleanStage(m *agentUpdateMarker) error {
	if err := os.RemoveAll(m.stage()); err != nil {
		return err
	}
	return agentUpdateSyncPath(filepath.Dir(m.Exe))
}

type agentUpdateWelcome struct {
	PID        int    `json:"pid"`
	Invocation string `json:"invocation"`
}

// Called only after the enrolled controller sends an accepted Welcome. A
// different invocation or a different executable cannot acknowledge this swap.
func agentUpdateRecordWelcome() {
	m, ok := agentUpdateMarkerLoad()
	inv := os.Getenv("INVOCATION_ID")
	if !ok || !m.valid() || m.Phase != "swapping" || panelVersion != m.Version ||
		!agentUpdateIDRE.MatchString(inv) || inv == m.Invocation || agentSelfUnit() != m.Unit ||
		!agentUpdateSameFile(m.Exe, agentUpdateProcExe(agentUpdatePID())) || !agentUpdateMatches(m.Exe, m.ToSHA) {
		return
	}
	if _, err := agentUpdateTrusted(m.stage(), true); err == nil {
		if err := agentUpdateSaveJSON(filepath.Join(m.stage(), "welcome"), agentUpdateWelcome{agentUpdatePID(), inv}); err != nil {
			log.Printf("[agent] could not persist update health proof: %v", err)
		}
	}
}

func agentUpdateGuard() error {
	unlock, err := agentUpdateLock(true)
	if err != nil {
		return err
	}
	defer unlock()
	m, ok := agentUpdateMarkerLoad()
	if !ok || !m.valid() || agentSelfUnit() != m.guardUnit() {
		return errors.New("no update transaction for this independent guard")
	}
	if m.Phase == "completed" || m.Phase == "failed" {
		return agentUpdateCleanStage(m)
	}
	prev, candidate := filepath.Join(m.stage(), "previous"), filepath.Join(m.stage(), "candidate")
	if _, err := agentUpdateTrusted(prev, false); err != nil || !agentUpdateSameFile(prev, agentUpdateProcExe(agentUpdatePID())) ||
		!agentUpdateMatches(prev, m.FromSHA) || panelVersion != m.FromVersion {
		return errors.New("guard is not the verified recovery executable")
	}
	if m.Phase == "swapping" { // worker restarted with an unfinished journal
		return agentUpdateRestore(m, "update was interrupted")
	}
	ctx := context.Background()
	svc, err := agentUpdateReadService(ctx, m.Unit, m.Exe, true)
	_, stageErr := agentUpdateTrusted(candidate, false)
	if m.Phase != "prepared" || err != nil || stageErr != nil || svc.Invocation != m.Invocation ||
		!agentUpdateSameFile(m.Exe, prev) || !agentUpdateSameFile(prev, agentUpdateProcExe(svc.PID)) || !agentUpdateMatches(candidate, m.ToSHA) {
		return agentUpdateFinish(m, "failed", "unit or staged executable changed before swap")
	}
	m.Phase = "swapping"
	if err := agentUpdateMarkerSave(m); err != nil {
		return fmt.Errorf("cannot persist swap recovery state: %w", err)
	}
	if err := os.Rename(candidate, m.Exe); err != nil {
		return agentUpdateRestore(m, "candidate swap failed")
	}
	if err := errors.Join(agentUpdateSyncPath(m.stage()), agentUpdateSyncPath(filepath.Dir(m.Exe))); err != nil {
		return agentUpdateRestore(m, "could not persist executable swap")
	}
	if err := agentUpdateRestart(m); err != nil {
		return agentUpdateRestore(m, "candidate restart failed")
	}
	if err := agentUpdateWait(m, m.Version, m.ToSHA, true); err != nil {
		return agentUpdateRestore(m, "candidate did not prove an authenticated, stable boot")
	}
	return agentUpdateFinish(m, "completed", "")
}

func agentUpdateRestart(m *agentUpdateMarker) error {
	ctx := context.Background()
	if _, err := agentUpdateReadService(ctx, m.Unit, m.Exe, false); err != nil {
		return err
	}
	_, err := agentUpdateSystem(ctx, "systemctl", "--system", "restart", "--", m.Unit)
	return err
}

func agentUpdateRestore(m *agentUpdateMarker, why string) error {
	fail := func(err error) error {
		m.Error = why + "; rollback unproven: " + err.Error()
		return errors.Join(errors.New(m.Error), agentUpdateMarkerSave(m))
	}
	prev := filepath.Join(m.stage(), "previous")
	if _, err := agentUpdateTrusted(prev, false); err != nil || !agentUpdateMatches(prev, m.FromSHA) {
		return fail(errors.New("previous executable is missing or unverified"))
	}
	if _, err := agentUpdateTrusted(m.Exe, false); err != nil {
		return fail(errors.New("installed executable is not trusted"))
	}
	if !agentUpdateSameFile(m.Exe, prev) {
		if !agentUpdateMatches(m.Exe, m.ToSHA) {
			return fail(errors.New("installed executable changed outside the transaction"))
		}
		restore := filepath.Join(m.stage(), "restore")
		if err := os.Remove(restore); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fail(err)
		}
		if err := os.Link(prev, restore); err != nil {
			return fail(err)
		}
		if err := os.Rename(restore, m.Exe); err != nil {
			return fail(err)
		}
	}
	if err := errors.Join(agentUpdateSyncPath(m.stage()), agentUpdateSyncPath(filepath.Dir(m.Exe))); err != nil {
		return fail(err)
	}
	if err := agentUpdateRestart(m); err != nil {
		return fail(errors.New("previous executable was restored but restart failed"))
	}
	if err := agentUpdateWait(m, m.FromVersion, m.FromSHA, false); err != nil {
		return fail(errors.New("restored executable was not observed running in the agent unit"))
	}
	return agentUpdateFinish(m, "failed", why+"; previous version restored and observed running")
}

func agentUpdateFinish(m *agentUpdateMarker, phase, message string) error {
	m.Phase, m.Error = phase, message
	if err := agentUpdateMarkerSave(m); err != nil {
		return err // keep the recovery copy until the outcome is durable
	}
	return agentUpdateCleanStage(m)
}

func agentUpdateWait(m *agentUpdateMarker, version, sha string, welcome bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), agentUpdateWaitLimit)
	defer cancel()
	ticker := time.NewTicker(agentUpdateWaitTick)
	defer ticker.Stop()
	var last agentUpdateService
	var since time.Time
	for {
		svc, err := agentUpdateReadService(ctx, m.Unit, m.Exe, true)
		if err != nil || svc != last {
			last, since = svc, time.Now()
		}
		if err == nil && (!welcome || (svc.Invocation != m.Invocation && agentUpdateHasWelcome(m, svc))) &&
			time.Since(since) >= agentUpdateStableFor {
			proc := agentUpdateProcExe(svc.PID)
			if agentUpdateSameFile(m.Exe, proc) && agentUpdateMatches(proc, sha) && agentUpdateVersion(proc, version, false) == nil {
				if current, err := agentUpdateReadService(ctx, m.Unit, m.Exe, true); err == nil && current == svc {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func agentUpdateHasWelcome(m *agentUpdateMarker, svc agentUpdateService) bool {
	var w agentUpdateWelcome
	b, err := os.ReadFile(filepath.Join(m.stage(), "welcome"))
	return err == nil && json.Unmarshal(b, &w) == nil && w.PID == svc.PID && w.Invocation == svc.Invocation
}
