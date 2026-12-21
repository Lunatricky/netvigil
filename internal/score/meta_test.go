package score

import (
	"strings"
	"testing"
	"time"
)

func TestFormatAge(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	cases := map[time.Duration]string{
		10 * time.Second:         "just now",
		time.Minute:              "1 minute ago",
		5 * time.Minute:          "5 minutes ago",
		3 * time.Hour:            "3 hours ago",
		3 * 24 * time.Hour:       "3 days ago",
		8 * 30 * 24 * time.Hour:  "8 months ago",
		2 * 365 * 24 * time.Hour: "2 years ago",
		-time.Hour:               "in the future",
	}
	for d, want := range cases {
		if got := FormatAge(now.Add(-d), now); got != want {
			t.Errorf("FormatAge(-%v)=%q want %q", d, got, want)
		}
	}
	if FormatAge(time.Time{}, now) != "" {
		t.Error("zero time should be empty")
	}
}

func TestKnownOSFallback(t *testing.T) {
	var m BinaryMeta
	ApplyKnownOSFallback(4, "System", "", &m)
	if !strings.Contains(m.FileDescription, "Windows NT Kernel") || !strings.Contains(m.FileDescription, "SMB") || m.OriginNote == "" {
		t.Fatalf("PID 4: %+v", m)
	}
	var s BinaryMeta
	ApplyKnownOSFallback(1234, "svchost.exe", "", &s)
	if s.FileDescription != "Windows Service Host (runs one or more Windows services)" || !strings.Contains(s.OriginNote, "Administrator") {
		t.Fatalf("svchost: %+v", s)
	}
	var u BinaryMeta
	ApplyKnownOSFallback(99, "myapp.exe", "C:\\apps\\myapp.exe", &u)
	if u.FileDescription != "" || u.OriginNote != "" {
		t.Fatalf("unknown readable process should stay empty: %+v", u)
	}
}
