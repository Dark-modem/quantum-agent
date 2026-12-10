package agent

// Main is the quantum-agent binary entry point. With no arguments (or
// "run" via agentCmd) it runs the agent daemon: one outbound connection
// to the controller, tunnels under their own systemd units, and the
// command/allowlist loop. The other subcommands are one-shot CLI.

import "fmt"

func Main(args []string) int {
	if len(args) == 0 {
		return agentRun()
	}
	// Legacy hidden alias: pre-rename operators ran `gre-panel agent ...`
	// (two words). The canonical form is the bare subcommand (`quantum-agent
	// enroll ...`); accepting the old first word keeps those scripts working.
	if args[0] == "agent" && len(args) > 1 {
		return agentCmd(args[1:])
	}
	switch args[0] {
	case "doctor":
		return cliDoctor(args[1:])
	case "netopt":
		// Network Optimization CLI: measure, plan, apply/rollback owned
		// tuning. Never touches SSH, firewall or ports.
		return cliNetOpt(args[1:])
	case "firewall", "ports":
		// Firewall & port engine CLI (Session 1): plan is dry-run,
		// apply/teardown are --yes-gated; all output is JSON.
		return firewallCLI(args[0], args[1:])
	case "balancer":
		// Phase-9 diagnostic: the last balancer pass per target (tunnel,
		// resolved weight, health, exclusion reason, nft range).
		return cliBalancer(args[1:])
	case "diag":
		// Phase-10 support bundle (redacted) for the operator.
		return cliDiag(args[1:])
	case "logs":
		// The agent's own service journal, read-only (see cli_logs.go).
		return cliAgentLogs(args[1:])
	case "--version", "-v", "version":
		// version prints the flat string; version --json prints the full
		// provenance stamp (phase 14 release integrity).
		if len(args) > 1 && args[1] == "--json" {
			fmt.Println(versionJSONString())
		} else {
			fmt.Println(panelVersion)
		}
		return 0
	default:
		return agentCmd(args)
	}
}
