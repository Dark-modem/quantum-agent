package engine_test

import (
	"context"
	"testing"

	"github.com/Dark-modem/quantum-agent/internal/engine"
	"github.com/Dark-modem/quantum-agent/internal/engine/faketest"
)

// A desired-disabled engine must not stay on the host when this process never
// installed it: an engine left by an earlier run looked «installed» forever and
// the Uninstall button only flipped a flag. The pass sweeps it once.
func TestReconcileSweepsDisabledLeftoverOnce(t *testing.T) {
	reg := engine.NewRegistry()
	fake := faketest.NewFakeEngine("fake")
	if err := reg.Register(fake); err != nil {
		t.Fatal(err)
	}
	m := engine.NewManager(reg)
	ctx := context.Background()
	off := []engine.EngineSpec{{ID: "fake", Enabled: false}}

	res := m.Reconcile(ctx, off, nil)
	if _, uninstall, _, _, _ := fake.Calls(); uninstall != 1 {
		t.Fatalf("leftover uninstall calls = %d (result %+v)", uninstall, res)
	}
	if len(res.Uninstalled) != 1 || res.Uninstalled[0] != "fake" {
		t.Fatalf("uninstalled = %v (want [fake])", res.Uninstalled)
	}

	m.Reconcile(ctx, off, nil)
	if _, uninstall, _, _, _ := fake.Calls(); uninstall != 1 {
		t.Fatalf("second pass uninstalled again: %d calls", uninstall)
	}
}

// An enabled engine is not swept, and a disabled engine with an enabled tunnel
// is kept until that tunnel stops.
func TestReconcileSweepLeavesEnginesInUse(t *testing.T) {
	reg := engine.NewRegistry()
	fake := faketest.NewFakeEngine("fake")
	if err := reg.Register(fake); err != nil {
		t.Fatal(err)
	}

	on := engine.NewManager(reg)
	on.Reconcile(context.Background(), []engine.EngineSpec{{ID: "fake", Enabled: true}}, nil)
	if _, uninstall, _, _, _ := fake.Calls(); uninstall != 0 {
		t.Fatalf("an enabled engine was uninstalled: %d calls", uninstall)
	}

	busy := engine.NewManager(reg)
	busy.Reconcile(context.Background(), []engine.EngineSpec{{ID: "fake", Enabled: false}},
		[]engine.TunnelSpec{{ID: "t1", Engine: "fake", Enabled: true}})
	if _, uninstall, _, _, _ := fake.Calls(); uninstall != 0 {
		t.Fatalf("an engine with an enabled tunnel was uninstalled: %d calls", uninstall)
	}
}
