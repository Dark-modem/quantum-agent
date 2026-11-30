package agent

// Phase 2A tests: v2 session adoption (negotiation, desired application,
// boot replay) and the local forward balancer's failure semantics. All
// hermetic — the nft apply and the clock are seams.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dark-modem/quantum-agent/internal/balancer"
	"github.com/Dark-modem/quantum-agent/internal/engine"
	"github.com/Dark-modem/quantum-agent/internal/engine/faketest"
	protocol "github.com/Dark-modem/quantum-protocol"
)

func testCtx() context.Context { return context.Background() }

var protocolTrue = true

func toEngineSpecs(engines []protocol.EngineSpec, tunnels []protocol.TunnelSpec) ([]engine.EngineSpec, []engine.TunnelSpec) {
	engs := make([]engine.EngineSpec, 0, len(engines))
	for _, e := range engines {
		engs = append(engs, engine.EngineSpec{ID: e.ID, Enabled: e.Enabled})
	}
	tuns := make([]engine.TunnelSpec, 0, len(tunnels))
	for _, t := range tunnels {
		tuns = append(tuns, engine.TunnelSpec{
			ID: t.ID, TopologyID: t.TopologyID, LocalServer: t.LocalServer,
			RemoteServer: t.RemoteServer, Engine: t.Engine, Params: t.EngineParams, Enabled: t.Enabled,
		})
	}
	return engs, tuns
}

// ---- negotiation ----

func TestAgentNegotiateOrV1(t *testing.T) {
	if got := agentNegotiateOrV1(0); got != 1 {
		t.Fatalf("v1 controller (absent version) -> %d, want 1", got)
	}
	if got := agentNegotiateOrV1(1); got != 1 {
		t.Fatalf("v1 -> %d", got)
	}
	if got := agentNegotiateOrV1(2); got != 2 {
		t.Fatalf("v2 -> %d", got)
	}
	if got := agentNegotiateOrV1(99); got != 2 {
		t.Fatalf("future controller clamps down -> %d, want 2", got)
	}
}

func TestEngineCatalogIncludesMatrix(t *testing.T) {
	cat := agentEngineCatalog()
	found := false
	for _, id := range cat {
		if id == "matrix" {
			found = true
		}
	}
	if !found {
		t.Fatalf("catalog %v lacks matrix", cat)
	}
}

func TestAgentCapsIncludeHardening(t *testing.T) {
	found := false
	for _, c := range agentCaps() {
		if c == agentCapHardening {
			found = true
		}
	}
	if !found {
		t.Fatal("CapHardening missing from hello caps")
	}
}

// ---- desired v2 application through the manager ----

func TestApplyDesiredV2StartsTunnelsAndAcks(t *testing.T) {
	withTempConfig(t)
	registerV2TestDriver(t)
	d := testDesiredV2()
	ack := agentApplyDesiredV2(&d)
	if !ack.OK || ack.Kind != "desired-v2" || ack.Revision != d.Revision {
		t.Fatalf("ack = %+v", ack)
	}
	mgr, _, err := agentV2RuntimeRef()
	if err != nil {
		t.Fatal(err)
	}
	if mgr.RunningCount() != 1 {
		t.Fatalf("running = %d, want 1 (t1 enabled; the unknown-engine tunnel must not start)", mgr.RunningCount())
	}
}

func TestApplyDesiredV2RevisionFencing(t *testing.T) {
	withTempConfig(t)
	registerV2TestDriver(t)
	d := testDesiredV2()
	if ack := agentApplyDesiredV2(&d); !ack.OK {
		t.Fatalf("first apply: %+v", ack)
	}
	// A stale revision (older than applied) is refused.
	old := d
	old.Revision = "1"
	if ack := agentApplyDesiredV2(&old); ack.OK {
		t.Fatal("stale revision accepted")
	}
}

func TestAgentV2RejectedRevisionKeepsBootJournal(t *testing.T) {
	for _, tc := range []struct {
		name, revision string
	}{{"stale", "1"}, {"duplicate", testDesiredV2().Revision}} {
		t.Run(tc.name, func(t *testing.T) {
			agentLab(t)
			registerV2TestDriver(t)
			ws := newFakeBlockingWS()
			s := newAgentSession(&agentRuntime{start: time.Now()}, ws)
			s.version = agentProtoVersionV2

			d := testDesiredV2()
			d.Tunnels = d.Tunnels[:1] // only the in-process fake engine
			want := mustJSONRaw(d)
			s.handleDesiredV2(want)
			if st := agentLoadState(); st.DesiredStatus != "applied" || st.AppliedRevision != d.Revision {
				t.Fatalf("initial state = %s/%s, want applied/%s", st.DesiredStatus, st.AppliedRevision, d.Revision)
			}

			next := d
			next.Revision = tc.revision
			s.handleDesiredV2(mustJSONRaw(next))
			ack := checkV2DesiredReply(t, ws, 2, next.Revision, d.Revision, false)
			if !strings.Contains(ack.Error, "stale or duplicate revision") {
				t.Fatalf("rejected ack: %+v", ack)
			}
			st := agentLoadState()
			if string(st.DesiredV2Raw) != string(want) || st.DesiredStatus != "applied" || st.AppliedRevision != d.Revision ||
				st.LastAck == nil || !st.LastAck.OK || st.LastAck.Revision != d.Revision {
				t.Errorf("rejected delivery changed boot journal: same document=%t status=%q applied=%q last ack=%+v",
					string(st.DesiredV2Raw) == string(want), st.DesiredStatus, st.AppliedRevision, st.LastAck)
			}

			resetV2Runtime() // simulate a restart with just the on-disk state
			registerV2TestDriver(t)
			agentReconcilePending(nil)
			mgr, _, err := agentV2RuntimeRef()
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := mgr.Instance(d.Tunnels[0].ID); !ok {
				t.Error("boot replay did not restore the accepted tunnel")
			}
		})
	}
}

// delayingV2AckWS lets a second session finish its delivery before the first
// session returns from writing its ack, without real sockets or sleeps.
type delayingV2AckWS struct {
	*fakeBlockingWS
	beforeAck func()
}

func (ws *delayingV2AckWS) WriteMessage(typ int, data []byte) error {
	if beforeAck := ws.beforeAck; beforeAck != nil {
		ws.beforeAck = nil
		beforeAck()
	}
	return ws.fakeBlockingWS.WriteMessage(typ, data)
}

func TestAgentV2LateAckKeepsLatestJournal(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   bool
	}{{"success", true}, {"failure", false}} {
		t.Run(tc.name, func(t *testing.T) {
			agentLab(t)
			registerV2TestDriver(t)
			rt := &agentRuntime{start: time.Now()}
			ws1 := &delayingV2AckWS{fakeBlockingWS: newFakeBlockingWS()}
			ws2 := newFakeBlockingWS()
			s1, s2 := newAgentSession(rt, ws1), newAgentSession(rt, ws2)
			s1.version, s2.version = agentProtoVersionV2, agentProtoVersionV2

			first, second := testDesiredV2(), testDesiredV2()
			first.Tunnels, second.Tunnels = first.Tunnels[:1], second.Tunnels[:1]
			second.Revision = "1796470000000000200"
			if !tc.ok {
				first.Tunnels[0].ID = "" // reject during apply, not at the revision fence
			}
			want := mustJSONRaw(second)
			ws1.beforeAck = func() {
				if st := agentLoadState(); !tc.ok && st.DesiredStatus != "pending" {
					t.Errorf("before sending a failed apply ack, status = %q, want pending", st.DesiredStatus)
				}
				s2.handleDesiredV2(want)
			}
			s1.handleDesiredV2(mustJSONRaw(first))
			checkV2DesiredReply(t, ws2, 0, second.Revision, second.Revision, true)
			checkV2DesiredReply(t, ws1.fakeBlockingWS, 0, first.Revision, second.Revision, tc.ok)
			st := agentLoadState()
			if string(st.DesiredV2Raw) != string(want) || st.DesiredStatus != "applied" || st.AppliedRevision != second.Revision ||
				st.LastAck == nil || !st.LastAck.OK || st.LastAck.Revision != second.Revision {
				t.Errorf("late ack changed newer journal: same document=%t status=%q applied=%q last ack=%+v",
					string(st.DesiredV2Raw) == string(want), st.DesiredStatus, st.AppliedRevision, st.LastAck)
			}
		})
	}
}

func checkV2DesiredReply(t *testing.T, ws *fakeBlockingWS, offset int, revision, applied string, ok bool) agentAck {
	t.Helper()
	if len(ws.writes) != offset+2 {
		t.Fatalf("writes = %d, want %d (including ack and heartbeat)", len(ws.writes), offset+2)
	}
	v, typ, raw, err := protocol.DecodeAny(ws.writes[offset])
	var ack agentAck
	if err != nil || v != agentProtoVersionV2 || typ != agentMsgAck || json.Unmarshal(raw, &ack) != nil ||
		ack.OK != ok || ack.Revision != revision {
		t.Fatalf("expected v2 ack for %s (ok=%t), got %+v (decode error: %v)", revision, ok, ack, err)
	}
	v, typ, raw, err = protocol.DecodeAny(ws.writes[offset+1])
	var hb agentHeartbeatV2
	if err != nil || v != agentProtoVersionV2 || typ != agentMsgHeartbeat || json.Unmarshal(raw, &hb) != nil || hb.State == nil {
		t.Fatalf("expected v2 heartbeat (decode error: %v)", err)
	}
	if hb.State.AppliedRevision != applied {
		t.Errorf("heartbeat for ack %s reported applied revision %q, want %q", revision, hb.State.AppliedRevision, applied)
	}
	return ack
}

func testDesiredV2() protocol.DesiredV2 {
	return protocol.DesiredV2{
		Revision: "1796470000000000100",
		Engines: []protocol.EngineSpec{
			{ID: "matrix", Enabled: true},
			{ID: "fake", Enabled: true},
		},
		Tunnels: []protocol.TunnelSpec{
			{ID: "t1", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-1", Engine: "fake", Enabled: true},
			{ID: "t2", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-1", Engine: "ghost", Enabled: true},
		},
	}
}

// resetV2Runtime tears the package-level v2 runtime down between tests.
func resetV2Runtime() {
	agentV2.mu.Lock()
	if agentV2.balancer != nil {
		agentV2.balancer.Stop()
	}
	agentV2.manager = nil
	agentV2.balancer = nil
	agentV2AppliedRevision = ""
	agentV2.mu.Unlock()
	agentV2TestDriver = nil
	// The builtin registry is built once per process; tests that swap
	// the test driver in must be able to rebuild it.
	matrixDriverRegOnce = sync.Once{}
}

func registerV2TestDriver(t *testing.T) *faketest.FakeEngine {
	agentV2.mu.Lock()
	agentV2AppliedRevision = ""
	agentV2.mu.Unlock()
	t.Helper()
	fake := faketest.NewFakeEngine("fake")
	agentV2TestDriver = fake
	// Force the next AgentEngines() to rebuild with the test driver even
	// if an earlier test already consumed the sync.Once.
	matrixDriverRegOnce = sync.Once{}
	t.Cleanup(resetV2Runtime)
	return fake
}

// ---- hardening dispatch (STEP 5) ----

func TestHardeningOpRouting(t *testing.T) {
	// detect is read-only and hermetic: the dispatcher answers with a
	// structured Result in Data.
	res := agentRunCommand(agentCommand{ID: "c1", Op: agentCmdHardeningDetect})
	if !res.OK {
		t.Fatalf("hardening.detect: %s", res.Error)
	}
	if len(res.Data) == 0 || !strings.Contains(string(res.Data), "state") {
		t.Fatalf("structured result missing: %s", res.Data)
	}
	// apply without confirm is refused by the v1 mutating gate.
	res = agentRunCommand(agentCommand{ID: "c2", Op: agentCmdHardeningApply, Params: map[string]string{"profile": "{}"}})
	if res.OK || !strings.Contains(res.Error, "confirm=yes") {
		t.Fatalf("apply without confirm must be refused: %+v", res)
	}
}

// ---- balancer (STEP 4) ----

type balHarness struct {
	fake *faketest.FakeEngine
	bal  *balancer.ForwardBalancer
	mgr  *engine.Manager
	reg  *engine.Registry

	mu       sync.Mutex
	scripts  []string
	failNft  int
	now      time.Time
	healthOK map[string]bool
}

func newBalHarness(t *testing.T) *balHarness {
	t.Helper()
	fake := faketest.NewFakeEngine("fake")
	h := &balHarness{reg: engine.NewRegistry()}
	if err := h.reg.Register(fake); err != nil {
		t.Fatal(err)
	}
	h.fake = fake
	mgr := engine.NewManager(h.reg)
	h.mgr = mgr
	h.now = time.Unix(1796470000, 0)
	h.healthOK = map[string]bool{"t1": true, "t2": true}
	h.bal = balancer.New(mgr, h.reg)
	h.bal.NowFn = func() time.Time { h.mu.Lock(); defer h.mu.Unlock(); return h.now }
	realApply := balancer.ApplyNFTScript
	balancer.ApplyNFTScript = func(script string) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.failNft > 0 {
			h.failNft--
			return errors.New("nft failed (scripted)")
		}
		h.scripts = append(h.scripts, script)
		return nil
	}
	t.Cleanup(func() {
		balancer.ApplyNFTScript = realApply
		h.bal.Stop()
		// The harness never touches agentV2 — the defensive reset went with it.
	})
	return h
}

func regWith(t *testing.T, d engine.Driver) *engine.Registry {
	t.Helper()
	r := engine.NewRegistry()
	if err := r.Register(d); err != nil {
		t.Fatal(err)
	}
	return r
}

func (h *balHarness) advance(d time.Duration) {
	h.mu.Lock()
	h.now = h.now.Add(d)
	h.mu.Unlock()
}

func (h *balHarness) scriptCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.scripts)
}

func (h *balHarness) lastScript() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.scripts) == 0 {
		return ""
	}
	return h.scripts[len(h.scripts)-1]
}

func testForwardDesired(t *testing.T) protocol.DesiredV2 {
	t.Helper()
	d := testDesiredV2()
	d.Tunnels = []protocol.TunnelSpec{
		{ID: "t1", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-1", Engine: "fake", Enabled: true},
		{ID: "t2", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-2", Engine: "fake", Enabled: true},
	}
	d.Balancing = &protocol.BalancingPolicy{
		Weights: []protocol.WeightRule{
			{TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-1", Weight: 70},
			{TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-2", Weight: 30},
		},
		HealthCheck: protocol.HealthCheckParams{IntervalS: 1, TimeoutMS: 200, Probe: "engine", ConsecutiveDown: 2, ConsecutiveUp: 1},
		Failover:    protocol.FailoverRules{PreferOrder: []string{"hz-fra-1", "hz-fra-2"}, SwitchBackS: 0},
	}
	d.TargetGroups = []protocol.TargetGroup{{ID: "grp-pool", TopologyID: "topo-drak-hetzner"}}
	d.Forwards = []protocol.ForwardRule{{ID: "fw-web", ListenPort: 8443, Proto: "both", TargetGroup: "grp-pool", TargetPort: 8443}}
	return d
}

func TestBalDebug(t *testing.T) {
	h := newBalHarness(t)
	d := testForwardDesired(t)
	d.Tunnels = []protocol.TunnelSpec{
		{ID: "t1", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-1", Engine: "fake", Enabled: true},
		{ID: "t2", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-2", Engine: "fake", Enabled: true},
	}
	engs, tuns := toEngineSpecs(d.Engines, d.Tunnels)
	if res := h.mgr.Reconcile(testCtx(), engs, tuns); len(res.Errors) != 0 {
		t.Fatalf("mgr: %v", res.Errors)
	}
	h.fake.SetForwardAddress("t1", "10.189.0.2", 8443)
	h.fake.SetForwardAddress("t2", "10.189.0.3", 8443)
	rep := h.bal.Tick()
	t.Logf("rep: %+v", rep)
	t.Logf("lastScript: %q", h.lastScript())
	t.Logf("running: %d", h.mgr.RunningCount())
}

func TestBalancerFailoverAndFailback(t *testing.T) {
	h := newBalHarness(t)
	d := testForwardDesired(t)
	// Give both tunnels forward addresses + healthy engine views.
	d.Tunnels = []protocol.TunnelSpec{
		{ID: "t1", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-1", Engine: "fake", EngineParams: json.RawMessage(`{"fw_addr":"10.189.0.2"}`), Enabled: true},
		{ID: "t2", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-2", Engine: "fake", EngineParams: json.RawMessage(`{"fw_addr":"10.189.0.3"}`), Enabled: true},
	}
	// The manager reconciles the tunnels so the balancer sees them running.
	engs, tuns := toEngineSpecs(d.Engines, d.Tunnels)
	if res := h.mgr.Reconcile(testCtx(), engs, tuns); len(res.Errors) != 0 {
		t.Fatalf("manager reconcile: %v", res.Errors)
	}
	h.fake.SetForwardAddress("t1", "10.189.0.2", 8443)
	h.fake.SetForwardAddress("t2", "10.189.0.3", 8443)

	// Start the balancer with a 1s interval (test cadence).
	go func() { h.bal.Reconcile(&d) }()
	time.Sleep(50 * time.Millisecond)

	// The first apply must carry both tunnels, weights 70/30.
	script := h.lastScript()
	if !strings.Contains(script, "0-69 : 10.189.0.2") || !strings.Contains(script, "70-99 : 10.189.0.3") {
		t.Fatalf("initial map wrong:\n%s", script)
	}
	if !strings.Contains(script, ": 8443") {
		t.Fatalf("target port missing:\n%s", script)
	}

	// Scripted failure: t1 goes down. Detection = 2 consecutive misses at
	// a 1s interval. Measure the wall time from the failure to the map
	// update (the brief requires reporting the measured time).
	failureAt := time.Now()
	h.fake.SetHealth("t1", engine.Health{OK: false})
	deadline := failureAt.Add(3500 * time.Millisecond)
	for {
		script = h.lastScript()
		if !strings.Contains(script, "10.189.0.2") && strings.Contains(script, "10.189.0.3") {
			detected := time.Since(failureAt)
			t.Logf("measured failover detection time: %v (interval 1s x 2 misses)", detected.Round(time.Millisecond))
			if detected > 3500*time.Millisecond {
				t.Fatalf("detection took %v, want <= 3.5s", detected)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("t1 never left the rotation; last script:\n%s", script)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Failback: t1 healthy again -> re-added (switch_back 0).
	h.fake.SetHealth("t1", engine.Health{OK: true})
	deadline = time.Now().Add(3500 * time.Millisecond)
	for {
		script = h.lastScript()
		if strings.Contains(script, "10.189.0.2") && strings.Contains(script, "10.189.0.3") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("t1 never returned; last script:\n%s", script)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestBalancerWholeServerDownAndWeightChange(t *testing.T) {
	h := newBalHarness(t)
	d := testForwardDesired(t)
	d.Tunnels = []protocol.TunnelSpec{
		{ID: "t1", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-1", Engine: "fake", Enabled: true},
		{ID: "t2", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-2", Engine: "fake", Enabled: true},
	}
	engs, tuns := toEngineSpecs(d.Engines, d.Tunnels)
	_ = h.mgr.Reconcile(testCtx(), engs, tuns)
	h.fake.SetForwardAddress("t1", "10.189.0.2", 8443)
	h.fake.SetForwardAddress("t2", "10.189.0.3", 8443)
	go func() { h.bal.Reconcile(&d) }()
	time.Sleep(50 * time.Millisecond)

	// Whole foreign server down: t2 dies (hz-fra-2). t1 (hz-fra-1) takes
	// ALL the traffic: t2 leaves the rotation and t1's weight covers the
	// shrunken modulus (functionally 100% of new connections).
	h.fake.SetHealth("t2", engine.Health{OK: false})
	deadline := time.Now().Add(6 * time.Second)
	for {
		script := h.lastScript()
		if script != "" && !strings.Contains(script, "10.189.0.3") && strings.Contains(script, "10.189.0.2") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server failover did not consolidate traffic:\n%s", script)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Weight change: the panel rebalances 50/50 -> the map re-renders.
	d.Balancing.Weights = []protocol.WeightRule{
		{TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-1", Weight: 50},
		{TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-2", Weight: 50},
	}
	h.bal.Reconcile(&d)
	script := h.lastScript()
	if !strings.Contains(script, "0-49 : 10.189.0.2") {
		t.Fatalf("weight change not applied:\n%s", script)
	}
}

func TestBalancerAllDownAndFlapping(t *testing.T) {
	h := newBalHarness(t)
	d := testForwardDesired(t)
	d.Tunnels = []protocol.TunnelSpec{
		{ID: "t1", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-1", Engine: "fake", Enabled: true},
		{ID: "t2", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-2", Engine: "fake", Enabled: true},
	}
	engs, tuns := toEngineSpecs(d.Engines, d.Tunnels)
	_ = h.mgr.Reconcile(testCtx(), engs, tuns)
	h.fake.SetForwardAddress("t1", "10.189.0.2", 8443)
	h.fake.SetForwardAddress("t2", "10.189.0.3", 8443)
	go func() { h.bal.Reconcile(&d) }()
	time.Sleep(50 * time.Millisecond)

	// All down: the chain renders with NO dnat (fail fast, no blackhole).
	h.fake.SetHealth("t1", engine.Health{OK: false})
	h.fake.SetHealth("t2", engine.Health{OK: false})
	deadline := time.Now().Add(6 * time.Second)
	for {
		script := h.lastScript()
		if strings.Contains(script, "counter return") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("all-down must render a pass-through chain:\n%s", script)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Flapping: t1 flaps fast; each flip is honored (detection windows
	// apply, no crash, the rotation always reflects the last state).
	for i := 0; i < 3; i++ {
		h.fake.SetHealth("t1", engine.Health{OK: true})
		time.Sleep(1200 * time.Millisecond)
		h.fake.SetHealth("t1", engine.Health{OK: false})
		time.Sleep(1200 * time.Millisecond)
	}
	if n := h.scriptCount(); n < 3 {
		t.Fatalf("flapping produced %d applies, want >= 3", n)
	}
}

func TestRenderForwardNFTValidationShape(t *testing.T) {
	script := balancer.RenderForwardNFT([]balancer.ForwardRender{
		{ID: "fw-web", ListenPort: 8443, TargetPort: 8443, Proto: "both", Targets: []balancer.BalTarget{
			{TunnelID: "a", IP: "10.189.0.2", Weight: 70},
			{TunnelID: "b", IP: "10.189.0.3", Weight: 30},
		}},
	})
	for _, want := range []string{
		"table ip quantum-fwd",
		"delete table ip quantum-fwd",
		"tcp dport 8443 dnat to numgen inc mod 100 map { 0-69 : 10.189.0.2, 70-99 : 10.189.0.3 } : 8443",
		"udp dport 8443 dnat to jhash ip saddr mod 100 map { 0-69 : 10.189.0.2, 70-99 : 10.189.0.3 } : 8443",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q:\n%s", want, script)
		}
	}
}

// ---- R1/R3 consumption ----

// TestBalancerDisabledAndStaticForwards covers the panel's ForwardSpec
// delivery form: disabled rules are not rendered; explicit-target rules
// (no group) render as static single-target forwards.
func TestBalancerDisabledAndStaticForwards(t *testing.T) {
	h := newBalHarness(t)
	enabled := false
	d := protocol.DesiredV2{
		Revision: "1796470000000000200",
		Forwards: []protocol.ForwardRule{
			{ID: "fw-off", ListenPort: 9999, Proto: "tcp", Target: "10.189.0.9", TargetPort: 22, Enabled: &enabled},
			{ID: "fw-static", ListenPort: 2201, Proto: "tcp", Target: "10.189.0.2", TargetPort: 22, Enabled: &protocolTrue},
		},
	}
	h.bal.Reconcile(&d)
	time.Sleep(50 * time.Millisecond)
	script := h.lastScript()
	if strings.Contains(script, "9999") {
		t.Fatalf("disabled rule rendered:\n%s", script)
	}
	if !strings.Contains(script, "tcp dport 2201 dnat to numgen inc mod 1 map { 0-0 : 10.189.0.2 } : 22") {
		t.Fatalf("static rule not rendered as validated:\n%s", script)
	}
}

// TestHelloCarriesRichCatalog pins R3: hello.Engines carries the matrix
// entry with a params_schema hint, and the v1-shaped decode drops it.
func TestHelloCarriesRichCatalog(t *testing.T) {
	hello := agentHello{
		ID: "agt_x", Version: panelVersion, Caps: agentCaps(),
		MaxVersion:    agentMaxProtoVersion,
		EngineCatalog: agentEngineCatalog(), Engines: agentEngineInfos(),
	}
	raw, err := agentEncodeV2(agentMsgHello, hello)
	if err != nil {
		t.Fatal(err)
	}
	_, _, data, err := protocol.DecodeAny(raw)
	if err != nil {
		t.Fatal(err)
	}
	var got protocol.Hello
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range got.Engines {
		if e.ID == "matrix" && e.ParamsSchema != nil {
			found = true
		}
	}
	if !found {
		t.Fatalf("hello.Engines lacks the matrix schema: %+v", got.Engines)
	}
}

// TestStateReportV2DirectionalCounters pins the Phase-4 directional
// accounting contract: the report carries the engine's independent Known
// flags, per-direction overhead ratios from real pairs only, and the
// engine sample accumulates both directions.
func TestStateReportV2DirectionalCounters(t *testing.T) {
	withTempConfig(t)
	fake := registerV2TestDriver(t)
	d := testDesiredV2()
	if ack := agentApplyDesiredV2(&d); !ack.OK {
		t.Fatalf("apply: %+v", ack)
	}
	fake.SetCounters("t1", engine.Counters{
		WireRx: 1050, WireTx: 210, WireKnown: true,
		PayloadRx: 1000, PayloadTx: 100, PayloadKnown: true,
	})
	rep := agentBuildStateReportV2()
	tr := findTunnelRuntime(t, rep, "t1")
	if !tr.WireKnown || !tr.PayloadKnown || !tr.CountersKnown {
		t.Fatalf("known flags: %+v", tr)
	}
	if tr.OverheadRatio != 1.05 || tr.OverheadRatioTx != 2.1 {
		t.Fatalf("ratios rx=%v tx=%v, want 1.05/2.1", tr.OverheadRatio, tr.OverheadRatioTx)
	}
	es := findEngineSample(t, rep, "fake")
	if es.WireRx != 1050 || es.PayloadRx != 1000 || es.WireTx != 210 || es.PayloadTx != 100 {
		t.Fatalf("engine sample: %+v", es)
	}
	if es.Ratio != 1.05 || es.RatioTx != 2.1 {
		t.Fatalf("engine ratios: %+v", es)
	}

	// Payload-unknown engine (the UDP case): the flags are honest, no
	// overhead ratio is invented, wire bytes still accumulate.
	fake.SetCounters("t1", engine.Counters{WireRx: 50, WireTx: 5, WireKnown: true})
	rep = agentBuildStateReportV2()
	tr = findTunnelRuntime(t, rep, "t1")
	if !tr.WireKnown || tr.PayloadKnown || tr.OverheadRatio != 0 || tr.OverheadRatioTx != 0 {
		t.Fatalf("payload-unknown tunnel: %+v", tr)
	}
}

// TestBalancerPortlessTargetMirror pins the RUNBOOK ITEM 36 mirror: the
// balancer reports the rotation AS RENDERED — a port-less target that the
// nft renderer excludes from a ported map leaves the runtime targets and
// the nft ranges too, and the diag carries the "portless-target" reason.
func TestBalancerPortlessTargetMirror(t *testing.T) {
	h := newBalHarness(t)
	d := testForwardDesired(t)
	d.Tunnels = []protocol.TunnelSpec{
		{ID: "t1", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-1", Engine: "fake", Enabled: true},
		{ID: "t2", TopologyID: "topo-drak-hetzner", LocalServer: "ir-drak-1", RemoteServer: "hz-fra-2", Engine: "fake", Enabled: true},
	}
	// TargetPort 0 + a port-less forward address on t1 (the matrix shape)
	// next to a ported one on t2: the ported map cannot carry t1.
	d.Forwards = []protocol.ForwardRule{{ID: "fw-web", ListenPort: 8443, Proto: "tcp", TargetGroup: "grp-pool", TargetPort: 0}}
	engs, tuns := toEngineSpecs(d.Engines, d.Tunnels)
	if res := h.mgr.Reconcile(testCtx(), engs, tuns); len(res.Errors) != 0 {
		t.Fatalf("manager reconcile: %v", res.Errors)
	}
	h.fake.SetForwardAddress("t1", "10.189.0.2", 0)
	h.fake.SetForwardAddress("t2", "10.189.0.3", 5201)

	// tick() enforces the BALANCER's stored desired state, so seed it
	// directly (Reconcile would also start the loop goroutine; the direct
	// tick keeps the assertions synchronous).
	h.bal.SetDesired(&d)
	rep := h.bal.Tick()
	script := h.lastScript()
	if !strings.Contains(script, "numgen inc mod 30 map { 0-29 : 10.189.0.3 . 5201 }") {
		t.Fatalf("port-less target must be excluded from the ported map:\n%s", script)
	}
	if strings.Contains(script, "10.189.0.2") {
		t.Fatalf("port-less target rendered into the ported map:\n%s", script)
	}
	foundPortless := false
	for _, tg := range rep.Targets {
		if tg.Tunnel == "t1" && tg.Reason == "portless-target" {
			foundPortless = true
		}
		if tg.Tunnel == "t2" && tg.Reason == "selected" && tg.NftRange != "0-29" {
			t.Fatalf("kept target's nft range must cover the whole modulus: %+v", tg)
		}
	}
	if !foundPortless {
		t.Fatalf("diag lacks the portless-target entry: %+v", rep.Targets)
	}
	snap := h.bal.ForwardRuntimeSnapshot()
	if len(snap) != 1 || len(snap[0].Targets) != 1 || snap[0].Targets[0] != "t2" {
		t.Fatalf("runtime snapshot must list only the rendered target: %+v", snap)
	}
}

func findTunnelRuntime(t *testing.T, rep *protocol.StateReportV2, id string) *protocol.TunnelRuntime {
	t.Helper()
	for i := range rep.Tunnels {
		if rep.Tunnels[i].TunnelID == id {
			return &rep.Tunnels[i]
		}
	}
	t.Fatalf("tunnel %s missing from the report", id)
	return nil
}

func findEngineSample(t *testing.T, rep *protocol.StateReportV2, eng string) *protocol.EngineOverheadSample {
	t.Helper()
	for i := range rep.Engines {
		if rep.Engines[i].Engine == eng {
			return &rep.Engines[i]
		}
	}
	t.Fatalf("engine sample %s missing from the report", eng)
	return nil
}
