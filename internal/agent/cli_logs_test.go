package agent

// cli_logs_test.go — the log command is read-only and never guesses: a bad
// argument is refused before anything runs.

import "testing"

func TestAgentLogsRejectsBadArgument(t *testing.T) {
	for _, arg := range []string{"abc", "-1", "0", "999999999"} {
		if code := cliAgentLogs([]string{arg}); code != 2 {
			t.Fatalf("cliAgentLogs(%q) = %d, want 2 (refused)", arg, code)
		}
	}
}
