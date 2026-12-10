package agent

// cli_logs.go — `quantum-agent logs [lines] [-f]`: print this host's agent
// service journal. Read-only: it starts nothing, stops nothing and writes
// nothing. New installs run quantum-agent.service; a not-yet-migrated host
// still runs gre-agent.service — resolveServiceUnit() picks the one that
// exists (see service_unit.go).

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"time"
)

// agentLogUnit is no longer a constant: the unit is resolved per call so
// a legacy install's journal stays readable. Kept as a var seam for tests
// that pin the resolved name.
var agentLogUnit = canonicalUnitName

func cliAgentLogs(args []string) int {
	lines := 200
	follow := false
	for _, a := range args {
		switch a {
		case "-f", "--follow":
			follow = true
		default:
			n, err := strconv.Atoi(a)
			if err != nil || n <= 0 || n > 100000 {
				fmt.Fprintf(os.Stderr, "agent: logs: unknown argument %q\nusage: quantum-agent logs [lines] [-f]\n", a)
				return 2
			}
			lines = n
		}
	}
	if _, err := exec.LookPath("journalctl"); err != nil {
		fmt.Fprintln(os.Stderr, "agent: logs: journalctl not found on this host")
		return 1
	}
	unit := resolveServiceUnit()
	jargs := []string{"-u", unit, "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso"}
	if follow {
		jargs = append(jargs, "-f")
		cmd := exec.Command("journalctl", jargs...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
				return 0 // no entries yet, or the reader quit with Ctrl-C
			}
			fmt.Fprintln(os.Stderr, "agent: logs:", err)
			return 1
		}
		return 0
	}
	// a bounded read: a stuck journalctl must not hang the CLI
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", jargs...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			fmt.Fprintf(os.Stderr, "agent: no journal entries for %s yet\n", unit)
			return 0
		}
		fmt.Fprintln(os.Stderr, "agent: logs:", err)
		return 1
	}
	return 0
}
