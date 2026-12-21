package oscontrols

import (
	"os"
	"strings"
	"testing"
)

func TestParseWinStatusJSONAndBuild(t *testing.T) {
	// Multi-item array with UTF-8 BOM
	rawJSON := "\xef\xbb\xbf" + `[
		{"id":"rdp","installed":true,"enabled":true,"service_status":"Running","start_mode":"Manual","firewall_on":3,"reg_deny":0,"detail":""},
		{"id":"smb","installed":true,"enabled":false,"service_status":"Running","start_mode":"Auto","firewall_on":0,"reg_deny":-1,"detail":""},
		{"id":"ssh","installed":false,"enabled":false,"service_status":"","start_mode":"","firewall_on":0,"reg_deny":-1,"detail":""}
	]`
	rows, err := ParseWinStatusJSON([]byte(rawJSON))
	if err != nil {
		t.Fatalf("ParseWinStatusJSON array: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("want 3 rows, got %d", len(rows))
	}
	ctrls := BuildWindowsControls(rows)
	if len(ctrls) != 5 {
		t.Fatalf("want 5 catalog controls, got %d", len(ctrls))
	}
	byID := map[string]Control{}
	for _, c := range ctrls {
		byID[c.ID] = c
	}
	if byID["rdp"].Status != StatusEnabled || !strings.Contains(byID["rdp"].Detail, "Firewall rules: 3 enabled") || byID["rdp"].SettingsURI != "ms-settings:remotedesktop" {
		t.Errorf("bad rdp: %+v", byID["rdp"])
	}
	if byID["smb"].Status != StatusDisabled {
		t.Errorf("bad smb: %+v", byID["smb"])
	}
	if byID["ssh"].Status != StatusNotInstalled {
		t.Errorf("bad ssh: %+v", byID["ssh"])
	}
	if byID["winrm"].Status != StatusUnknown {
		t.Errorf("missing row should be unknown, got %+v", byID["winrm"])
	}

	// Single unwrapped PowerShell object
	one, err := ParseWinStatusJSON([]byte(`{"id":"rdp","installed":true,"enabled":false,"firewall_on":0,"reg_deny":1}`))
	if err != nil || len(one) != 1 || one[0].ID != "rdp" {
		t.Fatalf("single object parse failed: %v %+v", err, one)
	}
}

func TestAllowedSettingsURIWhitelist(t *testing.T) {
	want := map[string]string{
		"rdp":          "ms-settings:remotedesktop",
		"smb":          "ms-settings:network-advancedsettings",
		"winrm":        "ms-settings:developers",
		"netdiscovery": "ms-settings:network-advancedsettings",
		"ssh":          "ms-settings:optionalfeatures",
	}
	for id, u := range want {
		got, err := AllowedSettingsURI(id)
		if err != nil || got != u {
			t.Errorf("AllowedSettingsURI(%q) = (%q, %v), want %q", id, got, err, u)
		}
	}
	for _, bad := range []string{"", "calc.exe", "rdp; calc.exe", "ms-settings:remotedesktop", "../rdp"} {
		if _, err := AllowedSettingsURI(bad); err == nil {
			t.Errorf("AllowedSettingsURI(%q) should have been rejected", bad)
		}
	}
}

func TestHistoryPersistenceAndRevertMarking(t *testing.T) {
	dir := t.TempDir()
	r1, err := AppendChange(dir, ChangeRecord{
		Kind:          KindOSControl,
		TargetID:      "rdp",
		Label:         "Disabled Remote Desktop (RDP)",
		PreviousState: StatusEnabled,
		NewState:      StatusDisabled,
	})
	if err != nil || r1.ID == "" {
		t.Fatalf("AppendChange: %v %+v", err, r1)
	}
	r2, err := RecordFirewallBlock(dir, 3389, "tcp", "Remove-NetFirewallRule -DisplayName 'netvigil-block-port-3389-tcp'")
	if err != nil || r2.TargetID != "tcp:3389" {
		t.Fatalf("RecordFirewallBlock: %v %+v", err, r2)
	}

	hist, err := LoadHistory(dir)
	if err != nil || len(hist) != 2 {
		t.Fatalf("LoadHistory: %v len=%d", err, len(hist))
	}
	// Newest first
	if hist[0].ID != r2.ID || hist[1].ID != r1.ID {
		t.Fatalf("expected newest-first order: %+v", hist)
	}

	updated, err := MarkReverted(dir, r1.ID, ChangeRecord{
		Kind:          KindOSControl,
		TargetID:      "rdp",
		Label:         "Reverted RDP",
		PreviousState: StatusDisabled,
		NewState:      StatusEnabled,
	})
	if err != nil || len(updated) != 3 {
		t.Fatalf("MarkReverted: %v len=%d", err, len(updated))
	}
	// Reload from disk to verify persistence
	reloaded, err := LoadHistory(dir)
	if err != nil || len(reloaded) != 3 {
		t.Fatalf("reload failed: %v len=%d", err, len(reloaded))
	}
	var orig ChangeRecord
	for _, x := range reloaded {
		if x.ID == r1.ID {
			orig = x
		}
	}
	if !orig.Reverted || orig.RevertedAt == "" {
		t.Fatalf("original record not marked reverted: %+v", orig)
	}
	if _, err := os.Stat(ChangesPath(dir)); err != nil {
		t.Fatalf("changes.jsonl missing: %v", err)
	}
}

func TestControlForFindingOS(t *testing.T) {
	cases := []struct {
		goos, svc, title string
		port             int
		want             string
	}{
		{"windows", "TermService", "Exposed RDP port 3389/tcp", 3389, "rdp"},
		{"windows", "LanmanServer", "Exposed SMB port 445/tcp", 445, "smb"},
		{"windows", "WinRM", "Exposed WinRM", 5985, "winrm"},
		{"windows", "", "WinRM HTTPS", 5986, "winrm"},
		{"windows", "", "SSDP", 1900, "netdiscovery"},
		{"windows", "", "WSD", 3702, "netdiscovery"},
		{"windows", "", "WSDAPI", 5357, "netdiscovery"},
		{"windows", "sshd", "OpenSSH", 22, "ssh"},
		{"linux", "sshd", "OpenSSH", 22, "ssh"},
		{"linux", "avahi-daemon", "mDNS", 5353, "avahi"},
		{"linux", "cups", "CUPS", 631, "cups"},
		{"linux", "smbd", "Samba", 445, "samba"},
		{"windows", "", "Custom app", 8080, ""},
	}
	for _, c := range cases {
		if got := ControlForFindingOS(c.goos, c.port, "tcp", c.svc, c.title); got != c.want {
			t.Errorf("ControlForFindingOS(%q,%d,%q,%q)=%q want %q", c.goos, c.port, c.svc, c.title, got, c.want)
		}
	}
}

func TestParseFirewallTarget(t *testing.T) {
	p, port, err := ParseFirewallTarget("tcp:3389")
	if err != nil || p != "tcp" || port != 3389 {
		t.Fatalf("tcp:3389 -> %q %d %v", p, port, err)
	}
	p, port, err = ParseFirewallTarget("udp6:5353")
	if err != nil || p != "udp" || port != 5353 {
		t.Fatalf("udp6:5353 -> %q %d %v", p, port, err)
	}
	for _, bad := range []string{"", "icmp:80", "tcp:0", "tcp:99999", "tcp:abc", "3389"} {
		if _, _, err := ParseFirewallTarget(bad); err == nil {
			t.Errorf("ParseFirewallTarget(%q) should fail", bad)
		}
	}
}
