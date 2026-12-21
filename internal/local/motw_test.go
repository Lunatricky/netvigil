package local

import "testing"

func TestParseZoneIdentifier(t *testing.T) {
	sample := "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://github.com/friend/app/releases\r\nHostUrl=https://objects.githubusercontent.com/app.exe\r\n"
	info := ParseZoneIdentifier(sample)
	if info == nil {
		t.Fatal("expected non-nil MOTWInfo")
	}
	if info.ZoneID != 3 || info.ZoneName != "Internet" {
		t.Fatalf("unexpected zone: %+v", info)
	}
	if info.ReferrerURL != "https://github.com/friend/app/releases" {
		t.Fatalf("unexpected referrer: %q", info.ReferrerURL)
	}
	if info.HostURL != "https://objects.githubusercontent.com/app.exe" {
		t.Fatalf("unexpected host url: %q", info.HostURL)
	}
	if ParseZoneIdentifier("") != nil || ParseZoneIdentifier("[ZoneTransfer]\n") != nil {
		t.Fatal("expected nil for empty/header-only stream")
	}
}
