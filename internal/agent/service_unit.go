package agent

// service_unit.go — the agent service identity (owner order 2026-12-11):
// the product/service name is quantum-agent; "gre" is a tunnel technology,
// never the product name. Units written by this build are
// quantum-agent(.service). Hosts a previous build installed still run
// gre-agent.service — resolveServiceUnit() prefers the new name and falls
// back to the legacy one so old installs keep working (logs, status) until
// the installer migrates them in place. Both names stay in this file so the
// fallback can never drift.

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/Dark-modem/quantum-agent/internal/infra"
)

// canonicalUnitName is the service name every new unit uses, without the
// .service suffix (systemctl accepts both forms).
const canonicalUnitName = "quantum-agent"

// legacyUnitName is the pre-rename service name a not-yet-migrated host
// still runs. Only read as a fallback in resolveServiceUnit and removed by
// agentUninstall / the installer migration — never written anymore.
const legacyUnitName = "gre-agent"

// agentUnitName keeps its historic identifier for callers/tests; it is the
// canonical (new) unit name now.
const agentUnitName = canonicalUnitName

// agentServiceUnit is the canonical unit file name.
const agentServiceUnit = canonicalUnitName + ".service"

// legacyServiceUnit is the pre-rename unit file name (fallback/removal only).
const legacyServiceUnit = legacyUnitName + ".service"

// resolveUnitFile seam (tests): does a unit file exist by name?
var resolveUnitFileExists = func(name string) bool {
	_, err := os.Stat(filepath.Join(agentUnitDir, name))
	return err == nil
}

// resolveServiceUnit returns the unit name (without suffix) this host's
// agent actually runs under: quantum-agent first, then the legacy
// gre-agent, else the canonical name (a fresh install's unit). journalctl
// and friends use it so a not-yet-migrated host keeps working.
func resolveServiceUnit() string {
	if resolveUnitFileExists(agentServiceUnit) {
		return canonicalUnitName
	}
	if resolveUnitFileExists(legacyServiceUnit) {
		return legacyUnitName
	}
	return canonicalUnitName
}

// envConfigDir returns the config dir from the environment: the canonical
// QUANTUM_PANEL_DIR wins, the legacy GRE_PANEL_DIR is still honored (units
// and operator scripts written before the rename export only the old name).
func envConfigDir() string {
	if v := strings.TrimSpace(os.Getenv("QUANTUM_PANEL_DIR")); v != "" {
		return v
	}
	return os.Getenv("GRE_PANEL_DIR")
}

// applyEnvConfigDir scopes infra.ConfigDir from the environment (canonical
// first, legacy fallback) — the one place every agent subcommand funnels
// through, so an old unit's Environment=GRE_PANEL_DIR keeps working and a
// new unit's QUANTUM_PANEL_DIR wins when both are present.
func applyEnvConfigDir() {
	if v := envConfigDir(); v != "" {
		infra.ConfigDir = v
	}
}

// agentConsumerEnv is the environment handed to child installer processes:
// both names are set (canonical first semantics: readers prefer QUANTUM_*),
// so an old binary downstream still finds its dir and a new one prefers the
// canonical name. GRE_SKIP_PANEL stays (installer scripts read it).
func agentConsumerEnv() []string {
	return []string{
		"QUANTUM_PANEL_DIR=" + infra.ConfigDir,
		"GRE_PANEL_DIR=" + infra.ConfigDir,
	}
}
