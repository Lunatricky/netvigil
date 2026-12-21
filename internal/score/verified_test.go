package score

import "testing"

func TestIsVerifiedOS(t *testing.T) {
	cases := []struct {
		name string
		in   VerifiedInput
		want bool
	}{
		{"PID 4 System", VerifiedInput{GOOS: "windows", PID: 4, Name: "System"}, true},
		{"PID 0 idle", VerifiedInput{GOOS: "windows", PID: 0, Name: "System Idle Process"}, true},
		{"System32 svchost valid MS", VerifiedInput{GOOS: "windows", PID: 900, Name: "svchost.exe", ExePath: `C:\Windows\System32\svchost.exe`, SignatureStatus: "Valid", Publisher: "Microsoft Windows Publisher"}, true},
		{"SysWOW64 vendor MS", VerifiedInput{GOOS: "windows", PID: 901, Name: "x.exe", ExePath: `c:\windows\syswow64\x.exe`, SignatureStatus: "Valid", Vendor: "Microsoft Corporation"}, true},
		{"System32 unsigned", VerifiedInput{GOOS: "windows", PID: 902, Name: "svchost.exe", ExePath: `C:\Windows\System32\svchost.exe`, SignatureStatus: "NotSigned"}, false},
		{"System32 valid non-MS", VerifiedInput{GOOS: "windows", PID: 903, Name: "evil.exe", ExePath: `C:\Windows\System32\evil.exe`, SignatureStatus: "Valid", Publisher: "Evil Corp"}, false},
		{"fake temp svchost", VerifiedInput{GOOS: "windows", PID: 904, Name: "svchost.exe", ExePath: `C:\Users\[UserName]\AppData\Local\Temp\svchost.exe`, SignatureStatus: "Valid", Publisher: "Microsoft Windows", Service: "TermService", LaunchContext: "service"}, false},
		{"unsigned app on 445", VerifiedInput{GOOS: "windows", PID: 905, Name: "smbtool.exe", ExePath: `C:\Tools\smbtool.exe`, SignatureStatus: "NotSigned"}, false},
		{"fake PID 4 name", VerifiedInput{GOOS: "windows", PID: 4, Name: "malware.exe"}, false},
		{"unelevated svchost TermService", VerifiedInput{GOOS: "windows", PID: 1234, Name: "svchost.exe", Service: "TermService", LaunchContext: "service"}, true},
		{"unelevated svchost no service", VerifiedInput{GOOS: "windows", PID: 1235, Name: "svchost.exe"}, false},
		{"unelevated unknown empty path", VerifiedInput{GOOS: "windows", PID: 1236, Name: "mystery.exe", Service: "X", LaunchContext: "service"}, false},
		{"linux sshd systemd", VerifiedInput{GOOS: "linux", PID: 700, Name: "sshd", ExePath: "/usr/sbin/sshd", Service: "ssh.service", LaunchContext: "service"}, true},
		{"linux sshd from tmp", VerifiedInput{GOOS: "linux", PID: 701, Name: "sshd", ExePath: "/tmp/sshd", LaunchContext: "service"}, false},
		{"linux sbin not service", VerifiedInput{GOOS: "linux", PID: 702, Name: "sshd", ExePath: "/usr/sbin/sshd"}, false},
	}
	for _, c := range cases {
		if got := IsVerifiedOS(c.in); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	if Category(true, "", "", "") != "os" || Category(false, "Valid", "", "") != "app" || Category(false, "NotSigned", "", "") != "unknown" || Category(false, "", "openssh-server", "") != "app" {
		t.Error("Category buckets wrong")
	}
}
