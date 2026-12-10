package agent

// engine_status_report_test.go — the v2 engine report must keep a row for an
// engine the desired document still names. The panel upserts these rows and
// never clears one from silence, so a Matrix the agent removed stayed
// «installed» on the agent page for good.

import (
	"context"
	"testing"

	"github.com/Dark-modem/quantum-agent/internal/engine"
	"github.com/Dark-modem/quantum-agent/internal/engine/faketest"
)

func TestEngineStatusReportNamesADisabledEngineAsNotInstalled(t *testing.T) {
	reg := engine.NewRegistry()
	if err := reg.Register(faketest.NewFakeEngine("fake")); err != nil {
		t.Fatal(err)
	}
	mgr := engine.NewManager(reg)
	// The desired document names the engine disabled, plus an id the agent
	// has no driver for: that one must not be invented as a row.
	mgr.Reconcile(context.Background(),
		[]engine.EngineSpec{{ID: "fake", Enabled: false}, {ID: "not-a-driver", Enabled: false}}, nil)

	rows := agentEngineStatusReportV2(mgr)
	if len(rows) != 1 {
		t.Fatalf("want exactly the known engine row, got %+v", rows)
	}
	if rows[0].Engine != "fake" || rows[0].Installed || rows[0].Enabled {
		t.Fatalf("a disabled engine must report installed=false, got %+v", rows[0])
	}

	mgr.Reconcile(context.Background(), []engine.EngineSpec{{ID: "fake", Enabled: true}}, nil)
	rows = agentEngineStatusReportV2(mgr)
	if len(rows) != 1 || rows[0].Engine != "fake" || !rows[0].Installed || !rows[0].Enabled {
		t.Fatalf("an enabled engine must report installed=true, got %+v", rows)
	}
}
