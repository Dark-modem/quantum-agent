//go:build linux && integration

package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Build the real agent CLI twice. The service manager and controller frames
// are synthetic; probe and installed version observations execute the actual
// binaries. No systemd jobs or real controller connections occur in this lab.
func TestAgentUpdateE2E(t *testing.T) {
	if os.Getenv("AGENT_UPDATE_E2E") != "1" {
		t.Skip("AGENT_UPDATE_E2E=1 enables local real-binary builds")
	}
	build := func(version string) []byte {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		path := filepath.Join(t.TempDir(), "quantum-agent")
		cmd := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-buildvcs=false", "-trimpath",
			"-ldflags=-X github.com/Dark-modem/quantum-agent/internal/agent.panelVersion="+version, "-o", path, "./cmd/quantum-agent")
		cmd.Dir = "../.."
		cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build local agent: %v: %s", err, b)
		}
		return updateTestRead(t, path)
	}
	old, candidate := build(updateTestOld), build(updateTestNew)
	t.Run("authenticated boot", func(t *testing.T) { runUpdateTestGuard(t, old, candidate, "authenticated boot") })
	t.Run("restart fails", func(t *testing.T) { runUpdateTestGuard(t, old, candidate, "restart fails") })
}
