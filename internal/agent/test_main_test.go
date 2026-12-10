package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Dark-modem/quantum-agent/internal/infra"
)

// TestMain points infra.ConfigDir, frpDir and backhaulDir at throwaway directories
// for the whole run so no test can read or write the real /etc/quantum-panel (and its legacy /etc/gre-panel)
// (error journal, audit log, peers, sessions, ...), /etc/frp or /etc/backhaul,
// and stubs runSystemctl.
// withTempConfig points infra.ConfigDir at a fresh temp dir for one test, so files
// the test writes never reach another test or the host.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "quantum-panel-test-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot create test infra.ConfigDir:", err)
		os.Exit(1)
	}
	infra.ConfigDir = dir
	frpDir = filepath.Join(dir, "frp")
	backhaulDir = filepath.Join(dir, "backhaul")
	revpathSysctlConf = filepath.Join(dir, "sysctl.d", "99-quantum-revpath.conf")
	runSystemctl = func(args ...string) error { return nil }
	// Host commands that go through the infra.Runner fail by default; tests that
	// need output install their own stub. Nothing here ever reaches the host.
	infra.Runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return nil, errors.New("test infra.Runner: no host commands")
	}
	dialFn = func(network, addr string, timeout time.Duration) (net.Conn, error) {
		return nil, errors.New("test dialer: no network")
	}
	// The spoke half of the reverse-path matrix dials a spoke panel over
	// HTTP; tests must opt in explicitly. Nothing here ever reaches the net.
	spokeFetcher = func(p peerRecord) *SpokeProbeReport { return nil }
	// The post-switch health run sleeps then probes; tests opt in explicitly.
	tunnelHealthAutoRun = false
	// detectPublicIP's "what is my IP" fallback must not reach the internet.
	externalIPLookup = func() string { return "" }
	externalIP6Lookup = func() string { return "" }
	// Engine switches: units "run" once restarted, and no post-start wait.
	engineServiceActive = func(string) bool { return true }
	engineVerifyDelay = 0
	// Backhaul/Bagher port counters run iptables; tests opt in.
	carrierCounters = func() (uint64, uint64, bool) { return 0, 0, false }
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// withTmpConfig points infra.ConfigDir at a temp dir for the test and returns
// it (helper carried over from the monolith's update_channel_test.go).
func withTmpConfig(t *testing.T) string {
	t.Helper()
	old := infra.ConfigDir
	infra.ConfigDir = t.TempDir()
	t.Cleanup(func() { infra.ConfigDir = old })
	return infra.ConfigDir
}

// TestMain points infra.ConfigDir, frpDir and backhaulDir at throwaway directories
// for the whole run so no test can read or write the real /etc/quantum-panel (and its legacy /etc/gre-panel)
// (error journal, audit log, peers, sessions, ...), /etc/frp or /etc/backhaul,
// and stubs runSystemctl.
// withTempConfig points infra.ConfigDir at a fresh temp dir for one test, so files
// the test writes never reach another test or the host.
func withTempConfig(t *testing.T) {
	t.Helper()
	// Agent adaptation of the monolith helper: there are no controller hub
	// sessions to drain, so this only rotates the infra.ConfigDir seam.
	old := infra.ConfigDir
	infra.ConfigDir = t.TempDir()
	t.Cleanup(func() { infra.ConfigDir = old })
}
