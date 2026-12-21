package network

import "testing"

func TestValidateCIDRAndPortsSpec(t *testing.T) {
	if _, err := ValidateCIDR("10.0.0.0/16", false); err == nil {
		t.Fatal("expected /16 to be refused without --force")
	}
	if _, err := ValidateCIDR("10.0.0.0/16", true); err != nil {
		t.Fatalf("expected /16 with --force to succeed, got %v", err)
	}
	pref, err := ValidateCIDR("192.168.1.50/24", false)
	if err != nil || pref.String() != "192.168.1.0/24" {
		t.Fatalf("expected normalized 192.168.1.0/24, got %s err=%v", pref, err)
	}
	hosts := ExpandIPv4Hosts(pref)
	if len(hosts) != 254 {
		t.Fatalf("expected 254 usable hosts in /24, got %d", len(hosts))
	}

	ports, err := ParsePortsSpec("22,80,8000-8002")
	if err != nil || len(ports) != 5 {
		t.Fatalf("expected 5 ports, got %v err=%v", ports, err)
	}
}
