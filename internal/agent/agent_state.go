package agent

// Agent-local persistence: the enrollment identity (agent.json), the
// desired-state journal (agent-state.json) and the controller's certificate
// authority pins (controller-pins.json, see controller_tls.go). All live in
// infra.ConfigDir, carry 0600 permissions and are written atomically (temp
// file + rename), so the agent is self-healing after a crash or reboot: the
// last received desired state, its progress and the last
// controller-connection status all survive.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Dark-modem/quantum-agent/internal/infra"
)

// agentIdentity is the enrollment record persisted at <infra.ConfigDir>/agent.json.
// The key never leaves this file (and is never logged).
type agentIdentity struct {
	ID         string `json:"id"`
	Key        string `json:"key"`
	Server     string `json:"server"`
	BasePath   string `json:"base_path,omitempty"`
	Name       string `json:"name,omitempty"`
	EnrolledAt string `json:"enrolled_at,omitempty"`
}

func agentIdentityPath() string { return filepath.Join(infra.ConfigDir, "agent.json") }

// agentLoadIdentity reads and validates the enrollment record.
func agentLoadIdentity() (agentIdentity, bool) {
	var id agentIdentity
	b, err := os.ReadFile(agentIdentityPath())
	if err != nil || json.Unmarshal(b, &id) != nil || id.ID == "" || id.Key == "" {
		return agentIdentity{}, false
	}
	return id, true
}

func agentSaveIdentity(id agentIdentity) error {
	b, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	return agentAtomicWrite(agentIdentityPath(), append(b, '\n'), 0600)
}

// agentWSStatus mirrors the last controller connection the run loop saw, so
// `gre-panel agent status` (a separate process) can report it.
type agentWSStatus struct {
	Connected bool   `json:"connected"`
	LastError string `json:"last_error,omitempty"`
	TS        int64  `json:"ts,omitempty"`
	StartedAt int64  `json:"started_at,omitempty"` // when `agent run` started
}

// agentPersistedState is the journal at <infra.ConfigDir>/agent-state.json.
// DesiredStatus is "pending" (admitted, apply in flight or deferred),
// "applied" (apply succeeded) or "failed" (apply failure acknowledged).
type agentPersistedState struct {
	Desired       *agentDesired `json:"desired"`
	DesiredStatus string        `json:"desired_status,omitempty"`
	// DesiredV2Raw is the last v2 desired document, journaled for boot
	// replay without the panel (same contract as Desired above).
	DesiredV2Raw    json.RawMessage `json:"desired_v2,omitempty"`
	AppliedRevision string          `json:"applied_revision,omitempty"`
	LastAck         *agentAck       `json:"last_ack,omitempty"`
	WS              *agentWSStatus  `json:"ws,omitempty"`
	UpdatedAt       int64           `json:"updated_at,omitempty"`
}

func agentStatePath() string { return filepath.Join(infra.ConfigDir, "agent-state.json") }

// agentStateMu serializes load-modify-save cycles on agent-state.json.
var agentStateMu sync.Mutex

func agentLoadState() agentPersistedState {
	agentStateMu.Lock()
	defer agentStateMu.Unlock()
	return agentLoadStateLocked()
}

func agentLoadStateLocked() agentPersistedState {
	var st agentPersistedState
	b, err := os.ReadFile(agentStatePath())
	if err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

// agentMutateState runs fn against the current persisted state and saves it
// atomically. Every state writer must go through it, so concurrent writers
// (run loop status, desired application) never clobber each other.
func agentMutateState(fn func(*agentPersistedState)) error {
	agentStateMu.Lock()
	defer agentStateMu.Unlock()
	st := agentLoadStateLocked()
	fn(&st)
	st.UpdatedAt = time.Now().Unix()
	// AGENT-24: the state file must round-trip the journaled DesiredV2Raw
	// BYTE-IDENTICAL. MarshalIndent re-indents nested RawMessage content
	// (Go re-indents embedded JSON) and HTML-escapes it, so the journal
	// used to hold byte-different engine_params than the wire — the boot
	// replay then compared different bytes against the running instances
	// and restarted EVERY tunnel on EVERY reconnect (AGENT-24 report). A
	// compact, non-HTML-escaping encoder writes the RawMessage verbatim.
	// Readers are format-agnostic (json.Unmarshal); legacy pretty files
	// load fine.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(st); err != nil {
		return err
	}
	return agentAtomicWrite(agentStatePath(), buf.Bytes(), 0600)
}

// agentRecordV2Ack updates the outcome only for the current v2 journal. The
// WebSocket write runs outside agentMu; another delivery or replay can have
// superseded this attempt while it was in flight.
func agentRecordV2Ack(ack agentAck) {
	_ = agentMutateState(func(st *agentPersistedState) {
		var journal struct {
			Revision string `json:"revision"`
		}
		if json.Unmarshal(st.DesiredV2Raw, &journal) != nil || journal.Revision != ack.Revision ||
			agentRevisionNewer(st.AppliedRevision, ack.Revision) || (!ack.OK && st.AppliedRevision == ack.Revision) {
			return
		}
		st.LastAck = &ack
		if ack.OK {
			st.AppliedRevision = ack.Revision
			st.DesiredStatus = "applied"
		} else {
			st.DesiredStatus = "failed"
		}
	})
}

// agentAtomicWrite writes data to path via a temp file + rename, so a crash
// never leaves a truncated file behind.
func agentAtomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".agent-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
