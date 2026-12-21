package local

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"netguard/internal/rules"
)

// ProcSocketEntry is a raw parsed line from /proc/net/{tcp,tcp6,udp,udp6}.
type ProcSocketEntry struct {
	Protocol   string
	LocalIP    string
	LocalPort  int
	RemoteIP   string
	RemotePort int
	State      string
	Inode      string
}

var linuxTCPStates = map[string]string{
	"01": "ESTABLISHED",
	"02": "SYN_SENT",
	"03": "SYN_RECV",
	"04": "FIN_WAIT1",
	"05": "FIN_WAIT2",
	"06": "TIME_WAIT",
	"07": "CLOSE",
	"08": "CLOSE_WAIT",
	"09": "LAST_ACK",
	"0A": "LISTEN",
	"0B": "CLOSING",
}

// ParseProcNet parses /proc/net/tcp, tcp6, udp, or udp6 content into ProcSocketEntry items.
func ParseProcNet(r io.Reader, protocol string) []ProcSocketEntry {
	var out []ProcSocketEntry
	isV6 := strings.HasSuffix(protocol, "6")
	isUDP := strings.HasPrefix(protocol, "udp")

	scanner := bufio.NewScanner(r)
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if first {
			first = false
			if strings.HasPrefix(line, "sl") {
				continue
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		lip, lport, err := parseProcAddr(fields[1], isV6)
		if err != nil {
			continue
		}
		rip, rport, err := parseProcAddr(fields[2], isV6)
		if err != nil {
			continue
		}
		stateHex := strings.ToUpper(fields[3])
		state := linuxTCPStates[stateHex]
		if state == "" {
			state = stateHex
		}
		if isUDP {
			if rport == 0 && (rip == "0.0.0.0" || rip == "::") {
				state = "LISTEN"
				rip = ""
			} else {
				state = "ESTABLISHED"
			}
		}
		inode := fields[9]
		out = append(out, ProcSocketEntry{
			Protocol:   protocol,
			LocalIP:    lip,
			LocalPort:  lport,
			RemoteIP:   rip,
			RemotePort: rport,
			State:      state,
			Inode:      inode,
		})
	}
	return out
}

func parseProcAddr(hexAddrPort string, isV6 bool) (string, int, error) {
	parts := strings.Split(hexAddrPort, ":")
	if len(parts) != 2 {
		return "", 0, fmt.Errorf("invalid addr:port %q", hexAddrPort)
	}
	port64, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return "", 0, err
	}
	raw, err := hex.DecodeString(parts[0])
	if err != nil {
		return "", 0, err
	}
	if !isV6 {
		if len(raw) != 4 {
			return "", 0, fmt.Errorf("expected 4 bytes for IPv4, got %d", len(raw))
		}
		// /proc/net/tcp stores IPv4 in host (little-endian on x86_64) 32-bit word order.
		var b [4]byte
		b[0], b[1], b[2], b[3] = raw[3], raw[2], raw[1], raw[0]
		addr := netip.AddrFrom4(b)
		return addr.String(), int(port64), nil
	}
	if len(raw) != 16 {
		return "", 0, fmt.Errorf("expected 16 bytes for IPv6, got %d", len(raw))
	}
	// /proc/net/tcp6 stores four 32-bit little-endian words.
	var b [16]byte
	for w := 0; w < 4; w++ {
		off := w * 4
		b[off+0] = raw[off+3]
		b[off+1] = raw[off+2]
		b[off+2] = raw[off+1]
		b[off+3] = raw[off+0]
	}
	addr := netip.AddrFrom16(b).Unmap()
	return addr.String(), int(port64), nil
}

// MapInodesToSockets converts parsed /proc/net entries into rules.Socket using an inode->PID map.
func MapInodesToSockets(entries []ProcSocketEntry, inodeToPID map[string]int, pidToName map[int]string) []rules.Socket {
	out := make([]rules.Socket, 0, len(entries))
	for _, e := range entries {
		pid := inodeToPID[e.Inode]
		out = append(out, rules.Socket{
			Protocol:    e.Protocol,
			LocalIP:     e.LocalIP,
			LocalPort:   e.LocalPort,
			RemoteIP:    e.RemoteIP,
			RemotePort:  e.RemotePort,
			State:       e.State,
			PID:         pid,
			ProcessName: pidToName[pid],
		})
	}
	return out
}
