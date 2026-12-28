//go:build linux

package agent

import "testing"

// /proc/net/tcp fixture: header + rows. State 01 = ESTABLISHED,
// 0A = LISTEN. Local ports are hex (8443 = 20FB, 22 = 0016).
const procNetTCPFixture = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:20FB 0101A8C0:C350 01 00000000:00000000 00:00000000 00000000  1000        0 12345
   1: 00000000:20FB 0201A8C0:C351 01 00000000:00000000 00:00000000 00000000  1000        0 12346
   2: 00000000:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12347
   3: 00000000:0016 0301A8C0:C352 01 00000000:00000000 00:00000000 00000000  1000        0 12348
`

func TestAgentEstablishedTCPParseAndZero(t *testing.T) {
	listening := []agentListenPort{
		{Proto: "tcp", Port: 8443, Addr: "0.0.0.0", Proc: "xray"},
		{Proto: "tcp", Port: 9443, Addr: "0.0.0.0", Proc: "frps"},
		{Proto: "tcp", Port: 22, Addr: "0.0.0.0", Proc: "sshd"},
		{Proto: "udp", Port: 2020, Addr: "0.0.0.0", Proc: "tincd"},
	}
	rep := agentEstablishedTCPFrom(listening, []byte(procNetTCPFixture), []byte("header\n"), 1700000000)
	if rep == nil {
		t.Fatal("report must not be nil")
	}
	if rep.Side != "" || rep.SampledAt != 1700000000 {
		t.Fatalf("side must stay empty for the panel to fill: %+v", rep)
	}
	if len(rep.Ports) != 2 {
		t.Fatalf("only managed TCP listen ports count, got %+v", rep.Ports)
	}
	if rep.Ports[0].Port != 8443 || rep.Ports[0].Count != 2 {
		t.Fatalf("8443 established = %+v, want count 2", rep.Ports[0])
	}
	if rep.Ports[1].Port != 9443 || rep.Ports[1].Count != 0 {
		t.Fatalf("9443 must be a real measured zero, got %+v", rep.Ports[1])
	}
}

func TestAgentEstablishedTCPUnprovableIsNil(t *testing.T) {
	// ss failed: nil inventory.
	if rep := agentEstablishedTCPFrom(nil, []byte(procNetTCPFixture), nil, 1); rep != nil {
		t.Fatalf("nil inventory must give nil report, got %+v", rep)
	}
	// A TCP listener without a process hint: ownership unprovable.
	listening := []agentListenPort{{Proto: "tcp", Port: 8443, Addr: "0.0.0.0", Proc: ""}}
	if rep := agentEstablishedTCPFrom(listening, []byte(procNetTCPFixture), nil, 1); rep != nil {
		t.Fatalf("unproven ownership must give nil report, got %+v", rep)
	}
	// Malformed /proc row on an established connection: error -> nil.
	bad := "header\n   0: 00000000:ZZZZ 0101A8C0:C350 01 00000000:00000000\n"
	listening = []agentListenPort{{Proto: "tcp", Port: 8443, Addr: "0.0.0.0", Proc: "xray"}}
	if rep := agentEstablishedTCPFrom(listening, []byte(bad), nil, 1); rep != nil {
		t.Fatalf("parse error must give nil report, got %+v", rep)
	}
}
