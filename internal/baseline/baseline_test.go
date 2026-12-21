package baseline

import (
	"testing"
)

func TestDiffLocalAndNetwork(t *testing.T) {
	baseLocal := LocalSnapshot{
		Processes: []ProcessSnap{
			{Name: "sshd", ExePath: "/usr/sbin/sshd", SHA256: "1111"},
		},
		Listeners: []ListenerSnap{
			{Protocol: "tcp", LocalIP: "0.0.0.0", LocalPort: 22, ProcessName: "sshd"},
		},
		Persistence: []PersistenceSnap{
			{Kind: "cron", Name: "backup", Source: "/etc/cron.d/backup", Command: "/usr/local/bin/backup.sh"},
		},
	}
	currLocal := LocalSnapshot{
		Processes: []ProcessSnap{
			{Name: "sshd", ExePath: "/usr/sbin/sshd", SHA256: "2222"}, // changed hash!
			{Name: "miner", ExePath: "/tmp/miner", SHA256: "3333"},    // new process!
		},
		Listeners: []ListenerSnap{
			{Protocol: "tcp", LocalIP: "0.0.0.0", LocalPort: 22, ProcessName: "sshd"},
			{Protocol: "tcp", LocalIP: "0.0.0.0", LocalPort: 4444, ProcessName: "miner"}, // new port!
		},
		Persistence: []PersistenceSnap{
			{Kind: "cron", Name: "backup", Source: "/etc/cron.d/backup", Command: "/usr/local/bin/backup.sh"},
			{Kind: "cron", Name: "persist", Source: "/etc/cron.d/persist", Command: "/tmp/miner"}, // new persistence!
		},
	}

	localDiff := DiffLocal(baseLocal, currLocal)
	if len(localDiff) != 4 {
		t.Fatalf("expected 4 local diff findings, got %d: %+v", len(localDiff), localDiff)
	}

	baseNet := NetworkSnapshot{
		CIDR: "192.168.1.0/24",
		Hosts: []HostSnap{
			{IP: "192.168.1.1", Hostname: "router", Ports: []int{53, 80}},
		},
	}
	currNet := NetworkSnapshot{
		CIDR: "192.168.1.0/24",
		Hosts: []HostSnap{
			{IP: "192.168.1.1", Hostname: "router", Ports: []int{53, 80, 23}}, // new port 23
			{IP: "192.168.1.99", Hostname: "unknown", Ports: []int{22, 3389}}, // new host
		},
		UPnP: []UPnPSnap{
			{Gateway: "192.168.1.1", Protocol: "TCP", ExternalPort: 3389, InternalClient: "192.168.1.99", InternalPort: 3389},
		},
	}

	netDiff := DiffNetwork(baseNet, currNet)
	if len(netDiff) != 3 {
		t.Fatalf("expected 3 network diff findings, got %d: %+v", len(netDiff), netDiff)
	}
}
