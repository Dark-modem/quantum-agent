//go:build linux

package agent

// Established-TCP sampling for tunnel service ports (Q2): count TCP
// connections in ESTABLISHED state whose local port is a listening
// TCP port owned by a managed tunnel/core process. Ownership comes
// from the ss process hint in the listening inventory; when it
// cannot be proven (ss failed, a TCP listener has no process hint,
// or /proc/net/tcp{,6} is unreadable) the report is nil — unknown,
// never a fabricated zero. Side is left empty: the panel fills it
// authoritatively from the agent's server link.

import (
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// agentManagedTunnelProcs are the process names of tunnel/core
// engines this agent manages. A listening TCP port is a tunnel
// service port only when ss attributes it to one of these.
var agentManagedTunnelProcs = map[string]bool{
	"xray": true, "sing-box": true, "frps": true, "frpc": true,
	"chisel": true, "gost": true, "hysteria": true, "rathole": true,
	"wstunnel": true, "easytier-core": true, "backhaul": true,
	"ctunnel": true, "naive": true, "waterwall": true, "tincd": true,
	"quantum-agent": true,
}

// agentEstablishedTCP samples /proc/net/tcp and tcp6 for the given
// listening inventory. Nil means absent/errored/unprovable.
func agentEstablishedTCP(listening []agentListenPort) *agentEstablishedTCPReport {
	tcp, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return nil
	}
	tcp6, err := os.ReadFile("/proc/net/tcp6")
	if err != nil {
		return nil
	}
	return agentEstablishedTCPFrom(listening, tcp, tcp6, time.Now().Unix())
}

func agentEstablishedTCPFrom(listening []agentListenPort, tcp, tcp6 []byte, sampledAt int64) *agentEstablishedTCPReport {
	if listening == nil {
		return nil // ss failed: ownership unprovable
	}
	ports := map[int]bool{}
	for _, lp := range listening {
		if lp.Proto != "tcp" {
			continue
		}
		if strings.TrimSpace(lp.Proc) == "" {
			return nil // a TCP listener without ownership proof
		}
		for _, name := range strings.Split(lp.Proc, ",") {
			if agentManagedTunnelProcs[strings.TrimSpace(name)] {
				ports[lp.Port] = true
			}
		}
	}
	counts := map[int]int{}
	for _, data := range [][]byte{tcp, tcp6} {
		if err := agentCountEstablished(data, ports, counts); err != nil {
			return nil
		}
	}
	out := &agentEstablishedTCPReport{Side: "", SampledAt: sampledAt, Ports: []agentEstablishedTCPPort{}}
	sorted := make([]int, 0, len(ports))
	for p := range ports {
		sorted = append(sorted, p)
	}
	sort.Ints(sorted)
	for _, p := range sorted {
		out.Ports = append(out.Ports, agentEstablishedTCPPort{Port: p, Count: counts[p]})
	}
	return out
}

// agentCountEstablished parses one /proc/net/tcp{,6} table: field 2
// is local_address (hexIP:hexPort), field 4 is state (01 =
// ESTABLISHED). Only included local ports are counted.
func agentCountEstablished(data []byte, ports map[int]bool, counts map[int]int) error {
	lines := strings.Split(string(data), "\n")
	for _, line := range lines[1:] { // header
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		if f[3] != "01" {
			continue
		}
		i := strings.LastIndex(f[1], ":")
		if i < 0 {
			return strconv.ErrSyntax
		}
		port, err := strconv.ParseInt(f[1][i+1:], 16, 32)
		if err != nil {
			return err
		}
		if ports[int(port)] {
			counts[int(port)]++
		}
	}
	return nil
}
