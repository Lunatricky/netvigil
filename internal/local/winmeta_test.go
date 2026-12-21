package local

import (
	"strings"
	"testing"
	"time"

	"netvigil/internal/rules"
)

func TestParseAndApplyWinMetaBatch(t *testing.T) {
	js := `{"Files":[{"Path":"C:\\Windows\\System32\\svchost.exe","Status":"Valid","Subject":"CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US","Issuer":"CN=Microsoft Windows Production PCA 2011","SignedAt":"2024-05-01T10:00:00.0000000Z","CompanyName":"Microsoft Corporation","ProductName":"Microsoft® Windows® Operating System","FileDescription":"Host Process for Windows Services","FileVersion":"10.0.19041.1","Created":"2026-12-18T12:00:00.0000000Z","Modified":"2026-04-21T12:00:00.0000000Z"},{"Path":"C:\\tools\\x.exe","Status":"NotSigned"}],"Services":{"Name":"TermService","DisplayName":"Remote Desktop Services","Description":"Allows users to connect interactively to a remote computer.","StartMode":"Manual","PathName":"C:\\Windows\\System32\\svchost.exe -k NetworkService","ProcessId":1234}}`
	b, err := ParseWinMetaBatch([]byte("\xef\xbb\xbf" + js))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Files) != 2 || len(b.Services) != 1 {
		t.Fatalf("parsed %d files %d services", len(b.Files), len(b.Services))
	}
	procs := []rules.Process{{PID: 1234, Name: "svchost.exe", ExePath: `C:\windows\system32\svchost.exe`}, {PID: 7, Name: "x.exe", ExePath: `C:\tools\x.exe`}}
	ApplyWinMeta(procs, b, time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC))
	m := procs[0].Meta
	if m.Publisher != "Microsoft Windows" || m.SignatureStatus != "Valid" || !procs[0].Signed {
		t.Errorf("signature: %+v", m)
	}
	if m.Vendor != "Microsoft Corporation" || m.FileDescription != "Host Process for Windows Services" || m.FileVersion != "10.0.19041.1" || !strings.Contains(m.ProductName, "Windows") {
		t.Errorf("version info: %+v", m)
	}
	if m.FileCreatedAge != "3 days ago" || m.FileModifiedAge != "8 months ago" || m.SignedAt != "2024-05-01T10:00:00Z" {
		t.Errorf("times: %+v", m)
	}
	if m.ServiceDisplayName != "Remote Desktop Services" || !strings.HasPrefix(m.ServiceDescription, "Allows users to connect") || procs[0].ServiceName != "TermService" {
		t.Errorf("service: %+v svc=%q", m, procs[0].ServiceName)
	}
	if procs[1].Meta.SignatureStatus != "NotSigned" || procs[1].Signed {
		t.Errorf("unsigned: %+v", procs[1].Meta)
	}
}

func TestSubjectCN(t *testing.T) {
	cases := map[string]string{
		"CN=Google LLC, O=Google LLC, L=Mountain View, S=California, C=US": "Google LLC",
		"O=\"Acme, Inc.\", CN=\"Acme, Inc.\"":                              "Acme, Inc.",
		"":                                                                 "",
	}
	for in, want := range cases {
		if got := SubjectCN(in); got != want {
			t.Errorf("SubjectCN(%q)=%q want %q", in, got, want)
		}
	}
}
