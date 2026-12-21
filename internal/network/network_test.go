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

func TestLookupOUIVendor(t *testing.T) {
	if v := LookupOUIVendor("b8:27:eb:11:22:33"); v != "Raspberry Pi" {
		t.Fatalf("expected Raspberry Pi, got %q", v)
	}
	if v := LookupOUIVendor("00-11-32-AA-BB-CC"); v != "Synology" {
		t.Fatalf("expected Synology, got %q", v)
	}
	if v := LookupOUIVendor("52:54:00:12:34:56"); v != "QEMU / KVM / Proxmox" {
		t.Fatalf("expected QEMU / KVM / Proxmox, got %q", v)
	}
	if v := LookupOUIVendor("02:aa:bb:cc:dd:ee"); v != "Locally Administered / Private MAC" {
		t.Fatalf("expected Locally Administered / Private MAC, got %q", v)
	}
}
