package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// TestResolveServiceUnitPrefersQuantum pins the migration order: the new
// quantum-agent unit wins, the legacy gre-agent unit is the fallback, and
// a host with neither resolves to the canonical (fresh-install) name.
func TestResolveServiceUnitPrefersQuantum(t *testing.T) {
	dir := t.TempDir()
	oldDir := agentUnitDir
	agentUnitDir = dir
	t.Cleanup(func() { agentUnitDir = oldDir })

	if got := resolveServiceUnit(); got != canonicalUnitName {
		t.Fatalf("no units: got %q, want %q", got, canonicalUnitName)
	}
	if err := os.WriteFile(filepath.Join(dir, legacyServiceUnit), []byte("[Unit]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := resolveServiceUnit(); got != legacyUnitName {
		t.Fatalf("legacy only: got %q, want %q", got, legacyUnitName)
	}
	if err := os.WriteFile(filepath.Join(dir, agentServiceUnit), []byte("[Unit]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := resolveServiceUnit(); got != canonicalUnitName {
		t.Fatalf("both: got %q, want %q (quantum must win)", got, canonicalUnitName)
	}
}

// TestEnvConfigDirCanonicalWins pins QUANTUM_PANEL_DIR > GRE_PANEL_DIR.
func TestEnvConfigDirCanonicalWins(t *testing.T) {
	t.Setenv("QUANTUM_PANEL_DIR", "/etc/quantum-agent")
	t.Setenv("GRE_PANEL_DIR", "/legacy")
	if got := envConfigDir(); got != "/etc/quantum-agent" {
		t.Fatalf("envConfigDir = %q, want canonical QUANTUM_PANEL_DIR", got)
	}
	t.Setenv("QUANTUM_PANEL_DIR", "")
	if got := envConfigDir(); got != "/legacy" {
		t.Fatalf("envConfigDir legacy fallback = %q, want /legacy", got)
	}
}

// TestAgentConsumerEnvSetsBothNames: child processes see both env names
// so an old binary downstream still finds its dir.
func TestAgentConsumerEnvSetsBothNames(t *testing.T) {
	env := agentConsumerEnv()
	joined := ""
	for _, e := range env {
		joined += e + "\n"
	}
	if len(env) != 2 {
		t.Fatalf("agentConsumerEnv = %v, want 2 entries", env)
	}
	for _, want := range []string{"QUANTUM_PANEL_DIR=", "GRE_PANEL_DIR="} {
		found := false
		for _, e := range env {
			if len(e) >= len(want) && e[:len(want)] == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("agentConsumerEnv missing %q in %q", want, joined)
		}
	}
}

// TestAgentUninstallRemovesLegacyUnit: uninstall takes down both unit
// names so a migrated host is fully removed, and never errors when only
// one exists.
func TestAgentUninstallRemovesLegacyUnit(t *testing.T) {
	unitDir := t.TempDir()
	oldUnitDir, oldSystemctl := agentUnitDir, agentSystemctl
	agentUnitDir = unitDir
	var sysCalls [][]string
	agentSystemctl = func(args ...string) error {
		sysCalls = append(sysCalls, args)
		return nil
	}
	t.Cleanup(func() { agentUnitDir, agentSystemctl = oldUnitDir, oldSystemctl })

	for _, u := range []string{agentServiceUnit, legacyServiceUnit} {
		if err := os.WriteFile(filepath.Join(unitDir, u), []byte("[Unit]\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if code := agentUninstall(); code != 0 {
		t.Fatalf("uninstall exit %d", code)
	}
	for _, u := range []string{agentServiceUnit, legacyServiceUnit} {
		if _, err := os.Stat(filepath.Join(unitDir, u)); !os.IsNotExist(err) {
			t.Fatalf("uninstall left %s", u)
		}
	}
	joined := ""
	for _, args := range sysCalls {
		line := ""
		for i, a := range args {
			if i > 0 {
				line += " "
			}
			line += a
		}
		joined += line + "\n"
	}
	for _, want := range []string{"disable --now quantum-agent", "disable --now gre-agent"} {
		if !containsLine(joined, want) {
			t.Fatalf("uninstall missing %q in:\n%s", want, joined)
		}
	}
}

func containsLine(s, sub string) bool {
	for _, line := range splitLines(s) {
		if line == sub {
			return true
		}
	}
	return false
}

func splitLines(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == '\n' {
			out = append(out, cur)
			cur = ""
		} else {
			cur += string(r)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}
