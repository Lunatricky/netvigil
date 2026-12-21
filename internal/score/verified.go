package score

import (
	"strings"
)

// VerifiedInput is everything IsVerifiedOS needs about one process.
type VerifiedInput struct {
	GOOS            string
	PID             int
	Name            string
	ExePath         string
	SignatureStatus string
	Publisher       string
	Vendor          string
	Service         string
	LaunchContext   string
}

var winProtectedOS = map[string]bool{
	"svchost.exe": true, "lsass.exe": true, "services.exe": true,
	"wininit.exe": true, "spoolsv.exe": true, "system": true,
}

var winKernelNames = map[string]bool{
	"system idle process": true, "system": true, "registry": true, "memory compression": true,
}

// IsVerifiedOS is deliberately strict: it returns true only for genuinely
// verified built-in OS components. It NEVER classifies by port number, and a
// binary named like an OS process outside System32/SysWOW64 is never verified.
func IsVerifiedOS(in VerifiedInput) bool {
	name := strings.ToLower(strings.TrimSpace(in.Name))
	path := strings.TrimSpace(in.ExePath)
	switch in.GOOS {
	case "windows":
		// Kernel / pseudo processes have no file on disk.
		if (in.PID == 0 || in.PID == 4) && winKernelNames[name] {
			return true
		}
		if path == "" && (name == "registry" || name == "memory compression") {
			return true
		}
		if path != "" {
			lp := strings.ToLower(strings.ReplaceAll(path, "/", "\\"))
			inSys := strings.HasPrefix(lp, `c:\windows\system32\`) || strings.HasPrefix(lp, `c:\windows\syswow64\`)
			if !inSys || strings.Contains(lp, "..") {
				return false
			}
			if !strings.EqualFold(in.SignatureStatus, "Valid") {
				return false
			}
			pub := strings.ToLower(in.Publisher + " " + in.Vendor)
			return strings.Contains(pub, "microsoft")
		}
		// Unelevated: path hidden by Windows. Only known protected OS processes
		// that are demonstrably running as services.
		if !winProtectedOS[name] {
			return false
		}
		return in.LaunchContext == "service" || strings.TrimSpace(in.Service) != ""
	case "linux":
		if path == "" {
			return false
		}
		ok := false
		for _, pre := range []string{"/usr/sbin/", "/sbin/", "/usr/libexec/", "/lib/systemd/", "/usr/lib/systemd/"} {
			if strings.HasPrefix(path, pre) {
				ok = true
				break
			}
		}
		if !ok || strings.Contains(path, "..") {
			return false
		}
		return in.LaunchContext == "service" || strings.TrimSpace(in.Service) != ""
	}
	return false
}

// Category buckets an item for UI filters: "os" (verified OS), "app" (signed /
// packaged / known vendor), or "unknown" (unsigned or unidentifiable).
func Category(verified bool, sigStatus, packageOwner, publisher string) string {
	if verified {
		return "os"
	}
	if strings.EqualFold(sigStatus, "Valid") || strings.TrimSpace(packageOwner) != "" || strings.TrimSpace(publisher) != "" {
		return "app"
	}
	return "unknown"
}
