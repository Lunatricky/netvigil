package ui

import (
	"net/http"
	"os"
	"path/filepath"
	"runtime"
)

// exePath returns the absolute path of the running netvigil binary.
func exePath() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return p
}

// AdminCommand returns a copy-paste command that relaunches the UI elevated.
func AdminCommand(goos, exe string) string {
	if goos == "windows" {
		return "Start-Process powershell -Verb RunAs -ArgumentList '-NoExit','-Command','& \"" + exe + "\" ui'"
	}
	return "sudo '" + exe + "' ui"
}

func systemInfo() map[string]any {
	exe := exePath()
	return map[string]any{"is_admin": IsAdmin(), "exe_path": exe, "os": runtime.GOOS, "admin_command": AdminCommand(runtime.GOOS, exe)}
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	info := systemInfo()
	info["version"] = s.opts.Version
	info["suspended_pids"] = s.suspendedPIDList()
	writeJSON(w, http.StatusOK, info)
}
