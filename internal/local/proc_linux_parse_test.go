package local

import (
	"strings"
	"testing"
)

func TestParseProcNetTCPAndTCP6(t *testing.T) {
	// 0100007F:0016 -> 127.0.0.1:22 (LISTEN = 0A), inode 12345
	// 3201A8C0:C350 -> 192.168.1.50:50000 to 636433C6:01BB -> 198.51.100.99:443 (ESTABLISHED = 01), inode 67890
	tcpSample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 3201A8C0:C350 636433C6:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 67890 1 0000000000000000 20 4 30 10 -1
`
	entries := ParseProcNet(strings.NewReader(tcpSample), "tcp")
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if entries[0].LocalIP != "127.0.0.1" || entries[0].LocalPort != 22 || entries[0].State != "LISTEN" || entries[0].Inode != "12345" {
		t.Fatalf("unexpected entry 0: %+v", entries[0])
	}
	if entries[1].LocalIP != "192.168.1.50" || entries[1].LocalPort != 50000 || entries[1].RemoteIP != "198.51.100.99" || entries[1].RemotePort != 443 || entries[1].State != "ESTABLISHED" {
		t.Fatalf("unexpected entry 1: %+v", entries[1])
	}

	sockets := MapInodesToSockets(entries, map[string]int{"12345": 42, "67890": 99}, map[int]string{42: "sshd", 99: "curl"})
	if sockets[0].PID != 42 || sockets[0].ProcessName != "sshd" || sockets[1].PID != 99 || sockets[1].ProcessName != "curl" {
		t.Fatalf("inode mapping failed: %+v", sockets)
	}

	// IPv6 loopback ::1 on port 8080 (1F90)
	tcp6Sample := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 55555 1 0
`
	v6 := ParseProcNet(strings.NewReader(tcp6Sample), "tcp6")
	if len(v6) != 1 || v6[0].LocalIP != "::1" || v6[0].LocalPort != 8080 || v6[0].State != "LISTEN" {
		t.Fatalf("unexpected tcp6 entry: %+v", v6)
	}
}
