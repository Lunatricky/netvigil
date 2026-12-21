package rules

import (
	"fmt"
	"path"
	"strings"

	"netvigil/internal/score"
)

var gameLibraryMarkers = []string{
	"/steamapps/common/",
	"/epic games/",
	"/gog galaxy/games/",
	"/xboxgames/",
	"/riot games/",
	"/ubisoft game launcher/games/",
	"/ea games/",
	"/origin games/",
	"/battle.net/",
	"/itch/apps/",
}

var gameLaunchers = map[string]bool{
	"steam.exe":              true,
	"steam":                  true,
	"epicgameslauncher.exe":  true,
	"galaxyclient.exe":       true,
	"ubisoftconnect.exe":     true,
	"upc.exe":                true,
	"eadesktop.exe":          true,
	"origin.exe":             true,
	"battle.net.exe":         true,
	"riotclientservices.exe": true,
	"riotclientux.exe":       true,
	"itch.exe":               true,
}

var browserNames = map[string]bool{
	"chrome.exe":  true,
	"msedge.exe":  true,
	"firefox.exe": true,
	"brave.exe":   true,
	"opera.exe":   true,
	"vivaldi.exe": true,
	"arc.exe":     true,
	"chrome":      true,
	"chromium":    true,
	"firefox":     true,
	"brave":       true,
}

var mediaDocChatNames = map[string]bool{
	"discord.exe":        true,
	"vlc.exe":            true,
	"winword.exe":        true,
	"excel.exe":          true,
	"powerpnt.exe":       true,
	"outlook.exe":        true,
	"acrobat.exe":        true,
	"acrord32.exe":       true,
	"foxitpdfreader.exe": true,
	"obs64.exe":          true,
	"spotify.exe":        true,
}

var shellLOLBinNames = map[string]bool{
	"powershell.exe": true,
	"pwsh.exe":       true,
	"cmd.exe":        true,
	"wscript.exe":    true,
	"cscript.exe":    true,
	"mshta.exe":      true,
	"certutil.exe":   true,
	"bitsadmin.exe":  true,
	"rundll32.exe":   true,
	"regsvr32.exe":   true,
	"curl.exe":       true,
	"wget.exe":       true,
	"sh":             true,
	"bash":           true,
	"zsh":            true,
}

var suspiciousShellFlags = []string{
	"-enc",
	"-encodedcommand",
	"-w hidden",
	"-windowstyle hidden",
	"downloadstring",
	"invoke-expression",
	"frombase64string",
}

var tempDownloadMarkers = []string{
	"/appdata/local/temp/",
	"/windows/temp/",
	"/downloads/",
	"/users/public/",
	"/tmp/",
}

var benignGameHelperExact = map[string]bool{
	"conhost.exe":          true,
	"werfault.exe":         true,
	"crashpad_handler.exe": true,
	"steamwebhelper.exe":   true,
	"gameoverlayui.exe":    true,
	"openconsole.exe":      true,
}

var benignGameHelperPrefixes = []string{
	"easyanticheat",
	"beservice",
	"vcredist",
	"dxsetup",
	"dotnet",
}

func normSlash(p string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
}

func isInGameLibrary(exePath string) bool {
	np := normSlash(exePath)
	for _, m := range gameLibraryMarkers {
		if strings.Contains(np, m) {
			return true
		}
	}
	return false
}

// installRoot returns the normalized directory that represents the app/game's own install folder.
func installRoot(exePath string) string {
	np := normSlash(exePath)
	if np == "" {
		return ""
	}
	for _, m := range gameLibraryMarkers {
		if idx := strings.Index(np, m); idx >= 0 {
			rest := np[idx+len(m):]
			if slash := strings.Index(rest, "/"); slash > 0 {
				return np[:idx+len(m)+slash+1]
			}
			return np[:idx+len(m)]
		}
	}
	d := path.Dir(np)
	if d == "." || d == "/" {
		return ""
	}
	if !strings.HasSuffix(d, "/") {
		d += "/"
	}
	return d
}

func isInTempOrDownloads(exePath string) bool {
	np := normSlash(exePath)
	if np == "" {
		return false
	}
	if strings.HasPrefix(np, "/tmp/") {
		return true
	}
	for _, m := range tempDownloadMarkers {
		if strings.Contains(np, m) {
			return true
		}
	}
	return false
}

func isBenignGameHelper(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if benignGameHelperExact[n] {
		return true
	}
	for _, pre := range benignGameHelperPrefixes {
		if strings.HasPrefix(n, pre) {
			return true
		}
	}
	return false
}

func hasSuspiciousShellFlags(cmdline string) bool {
	cl := strings.ToLower(cmdline)
	for _, flag := range suspiciousShellFlags {
		if strings.Contains(cl, flag) {
			return true
		}
	}
	// Word-boundary check for "iex" so we don't match words like "firefox" or "prefix".
	for _, tok := range strings.FieldsFunc(cl, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_'
	}) {
		if tok == "iex" {
			return true
		}
	}
	return false
}

// classifyWatchedParent identifies whether parent is a watched Game, Browser, or Media/Doc/Chat app.
func classifyWatchedParent(parent Process, anc []score.Ancestor) (kind, label string) {
	pName := strings.ToLower(strings.TrimSpace(parent.Name))
	if isInGameLibrary(parent.ExePath) {
		return "game", "Game"
	}
	if browserNames[pName] {
		return "browser", "Browser"
	}
	if mediaDocChatNames[pName] {
		return "app", "Media/Doc/Chat app"
	}
	// If parent itself is NOT a launcher (and not a benign helper), check if an ancestor is a game launcher.
	if !gameLaunchers[pName] && !isBenignGameHelper(pName) {
		for i := 0; i < len(anc)-1; i++ {
			if gameLaunchers[strings.ToLower(strings.TrimSpace(anc[i].Name))] {
				return "game", "Game"
			}
		}
	}
	return "", ""
}

// evaluateSuspiciousSpawn checks whether child p was spawned suspiciously by its parent.
// Returns nil if not suspicious. Works even when p has zero open network sockets.
func evaluateSuspiciousSpawn(p, parent Process, anc []score.Ancestor) (sigs []score.Signal, title, summary string) {
	parentName := strings.ToLower(strings.TrimSpace(parent.Name))
	childName := strings.ToLower(strings.TrimSpace(p.Name))
	if childName == "" {
		return nil, "", ""
	}
	// Never flag a game launcher starting a game inside a game library folder (e.g. steam.exe -> SpaceEngineers.exe).
	if gameLaunchers[parentName] && isInGameLibrary(p.ExePath) {
		return nil, "", ""
	}

	kind, label := classifyWatchedParent(parent, anc)
	if kind == "" {
		return nil, "", ""
	}

	childPath := normSlash(p.ExePath)
	parentRoot := installRoot(parent.ExePath)
	outsideParent := childPath != "" && (parentRoot == "" || !strings.HasPrefix(childPath, parentRoot))

	// Tier 1a: Watched parent spawning a shell, script host, or LOLBin.
	if shellLOLBinNames[childName] {
		sigs = append(sigs, score.Signal{
			Code:   "suspicious_spawn_shell",
			Weight: 75,
			Reason: fmt.Sprintf("%s %q (PID %d) spawned shell/LOLBin %q (PID %d)", label, parent.Name, parent.PID, p.Name, p.PID),
		})
		if hasSuspiciousShellFlags(p.CmdLine) {
			sigs = append(sigs, score.Signal{
				Code:   "suspicious_spawn_shell_flags",
				Weight: 15,
				Reason: "Child command line contains obfuscated or remote-execution flags",
			})
		}
		title = fmt.Sprintf("%s spawned shell: %s -> %s", label, parent.Name, p.Name)
		summary = fmt.Sprintf("%s (PID %d) launched %s (PID %d)", parent.Name, parent.PID, p.Name, p.PID)
		if strings.TrimSpace(p.CmdLine) != "" {
			summary += " · CmdLine: " + truncate(p.CmdLine, 220)
		}
		return sigs, title, summary
	}

	// Tier 1b: Watched parent spawning an unsigned / non-valid-signature binary in Temp/Downloads/Public outside parent dir.
	isValidSig := p.Signed || strings.EqualFold(p.Meta.SignatureStatus, "Valid")
	if !isValidSig && outsideParent && isInTempOrDownloads(p.ExePath) {
		sigs = append(sigs, score.Signal{
			Code:   "suspicious_spawn_temp_unsigned",
			Weight: 75,
			Reason: fmt.Sprintf("%s %q (PID %d) spawned unsigned executable %q from temporary/public folder (%s)", label, parent.Name, parent.PID, p.Name, p.ExePath),
		})
		title = fmt.Sprintf("%s spawned unsigned temp binary: %s -> %s", label, parent.Name, p.Name)
		summary = fmt.Sprintf("%s (PID %d) launched unsigned %s (PID %d) at %s", parent.Name, parent.PID, p.Name, p.PID, p.ExePath)
		return sigs, title, summary
	}

	// Tier 2 (Game-specific):
	if kind == "game" {
		// Tier 2a: Game spawning a browser (surface exact CmdLine so opened URL is immediately visible).
		if browserNames[childName] {
			sigs = append(sigs, score.Signal{
				Code:   "game_spawned_browser",
				Weight: 45,
				Reason: fmt.Sprintf("Game %q (PID %d) opened browser %q (PID %d) — check command line for opened URL", parent.Name, parent.PID, p.Name, p.PID),
			})
			title = fmt.Sprintf("Game opened browser: %s -> %s", parent.Name, p.Name)
			summary = fmt.Sprintf("%s (PID %d) launched %s (PID %d)", parent.Name, parent.PID, p.Name, p.PID)
			if strings.TrimSpace(p.CmdLine) != "" {
				summary += " · CmdLine: " + truncate(p.CmdLine, 240)
			}
			return sigs, title, summary
		}

		// Tier 2b: Game spawning another unrelated external executable outside the game's install folder.
		if outsideParent && !isBenignGameHelper(childName) && !gameLaunchers[childName] {
			sigs = append(sigs, score.Signal{
				Code:   "game_spawned_external_app",
				Weight: 40,
				Reason: fmt.Sprintf("Game %q (PID %d) spawned external executable %q (PID %d) outside its install folder (%s)", parent.Name, parent.PID, p.Name, p.PID, p.ExePath),
			})
			title = fmt.Sprintf("Game spawned external app: %s -> %s", parent.Name, p.Name)
			summary = fmt.Sprintf("%s (PID %d) launched %s (PID %d) at %s", parent.Name, parent.PID, p.Name, p.PID, p.ExePath)
			if strings.TrimSpace(p.CmdLine) != "" {
				summary += " · CmdLine: " + truncate(p.CmdLine, 220)
			}
			return sigs, title, summary
		}
	}

	return nil, "", ""
}
