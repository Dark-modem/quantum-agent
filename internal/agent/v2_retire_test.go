package agent

// v2_retire_test.go — the Panel delivers an EMPTY desired document when an
// operator switches off or deletes the last tunnel of a server, or
// disables its topology. For the agent it is an authoritative document
// like any other: what is gone from it stops, and the journal keeps the
// empty document for the next boot.

import (
	"encoding/json"
	"testing"
	"time"

	protocol "github.com/Dark-modem/quantum-protocol"
)

// TestAgentV2EmptyDocumentRetiresRunningWork: a newer revision with no
// tunnel and no forward stops the running tunnel and drops its forward
// rule, keeps the engine the document still desires, and leaves the empty
// document as the one a restart replays.
func TestAgentV2EmptyDocumentRetiresRunningWork(t *testing.T) {
	withTempConfig(t)
	pfPortSeams(t, "", 61000, 65535) // every listen port reads as free
	registerV2TestDriver(t)
	ws := newFakeBlockingWS()
	s := newAgentSession(&agentRuntime{start: time.Now()}, ws)
	s.version = agentProtoVersionV2

	active := protocol.DesiredV2{
		Revision: "1796470000000000100",
		Self:     &protocol.SelfInfo{Name: "ir", Role: "iran"},
		Engines:  []protocol.EngineSpec{{ID: "fake", Enabled: true}},
		Tunnels: []protocol.TunnelSpec{{
			ID: "t1", TopologyID: "topo-pf", LocalServer: "ir", RemoteServer: "hz",
			Engine: "fake", EngineParams: json.RawMessage(`{"listen_port":22}`), Enabled: true,
		}},
		Forwards: []protocol.ForwardRule{{
			ID: "fw-1", ListenPort: 18080, Proto: "tcp", Target: "10.189.0.9", TargetPort: 22, Enabled: &protocolTrue,
		}},
	}
	s.handleDesiredV2(mustJSONRaw(&active))
	checkV2DesiredReply(t, ws, 0, active.Revision, active.Revision, true)
	mgr, bal, err := agentV2RuntimeRef()
	if err != nil {
		t.Fatal(err)
	}
	if mgr.RunningCount() != 1 {
		t.Fatalf("setup: running = %d, want 1", mgr.RunningCount())
	}
	if snap := bal.ForwardRuntimeSnapshot(); len(snap) != 1 || snap[0].ID != "fw-1" {
		t.Fatalf("setup: enforced forwards = %+v, want fw-1", snap)
	}

	// What the Panel compiles for the same server once its last tunnel is
	// switched off: a newer revision, the same self, the engine settings,
	// its default policy, and no tunnel and no forward.
	retired := protocol.DesiredV2{
		Revision: "1796470000000000200",
		Self:     active.Self,
		Engines:  active.Engines,
		Balancing: &protocol.BalancingPolicy{
			HealthCheck: protocol.HealthCheckParams{IntervalS: 10, TimeoutMS: 2000, Probe: "engine", ConsecutiveDown: 3, ConsecutiveUp: 2},
			Failover:    protocol.FailoverRules{SwitchBackS: 300, MaxLossPct: 20},
		},
	}
	s.handleDesiredV2(mustJSONRaw(&retired))
	if ack := checkV2DesiredReply(t, ws, 2, retired.Revision, retired.Revision, true); len(ack.Detail) != 0 {
		t.Fatalf("the empty document must apply cleanly: %+v", ack.Detail)
	}
	if mgr.RunningCount() != 0 {
		t.Fatalf("the tunnel must stop: running = %d", mgr.RunningCount())
	}
	if snap := bal.ForwardRuntimeSnapshot(); len(snap) != 0 {
		t.Fatalf("the forward rule must go: enforced forwards = %+v", snap)
	}
	if !mgr.EngineInstalled("fake") {
		t.Fatal("an engine the document still desires stays installed while idle")
	}

	// The journal now holds the empty document, and a restart replays it.
	st := agentLoadState()
	var journaled protocol.DesiredV2
	if st.DesiredStatus != "applied" || st.AppliedRevision != retired.Revision ||
		json.Unmarshal(st.DesiredV2Raw, &journaled) != nil || journaled.Revision != retired.Revision ||
		len(journaled.Tunnels) != 0 || len(journaled.Forwards) != 0 {
		t.Fatalf("journal = %s/%s %s, want the applied empty document %s",
			st.DesiredStatus, st.AppliedRevision, st.DesiredV2Raw, retired.Revision)
	}
	resetV2Runtime() // simulate a restart with just the on-disk state
	registerV2TestDriver(t)
	agentReconcilePending(nil)
	mgr, bal, err = agentV2RuntimeRef()
	if err != nil {
		t.Fatal(err)
	}
	if mgr.RunningCount() != 0 || len(bal.ForwardRuntimeSnapshot()) != 0 {
		t.Fatalf("boot replay brought retired work back: running = %d, forwards = %+v",
			mgr.RunningCount(), bal.ForwardRuntimeSnapshot())
	}
	if st := agentLoadState(); st.DesiredStatus != "applied" || st.AppliedRevision != retired.Revision {
		t.Fatalf("boot replay changed the applied state: %s/%s", st.DesiredStatus, st.AppliedRevision)
	}
}
