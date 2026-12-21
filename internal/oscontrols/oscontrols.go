package oscontrols

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
)

const (
	StatusEnabled      = "enabled"
	StatusDisabled     = "disabled"
	StatusNotInstalled = "not_installed"
	StatusUnknown      = "unknown"
)

// Control describes an OS-native network feature that can be inspected and toggled.
type Control struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Ports       string `json:"ports"`
	Status      string `json:"status"` // enabled | disabled | not_installed | unknown
	Summary     string `json:"summary"`
	Impact      string `json:"impact"`
	Detail      string `json:"detail,omitempty"`
	SettingsURI string `json:"settings_uri,omitempty"`
	DisableCmd  string `json:"disable_cmd,omitempty"`
	EnableCmd   string `json:"enable_cmd,omitempty"`
	Platform    string `json:"platform"`
}

// WinControlRaw is the raw JSON row returned by the batched Windows status script.
type WinControlRaw struct {
	ID            string `json:"id"`
	Installed     bool   `json:"installed"`
	Enabled       bool   `json:"enabled"`
	ServiceStatus string `json:"service_status"`
	StartMode     string `json:"start_mode"`
	FirewallOn    int    `json:"firewall_on"`
	RegDeny       int    `json:"reg_deny"`
	Detail        string `json:"detail"`
}

type controlSpec struct {
	ID          string
	Title       string
	Ports       string
	Summary     string
	Impact      string
	SettingsURI string
	DisableCmd  string
	EnableCmd   string
	Platform    string
}

var windowsSpecs = []controlSpec{
	{
		ID:          "rdp",
		Title:       "Remote Desktop (RDP)",
		Ports:       "3389/tcp, 3389/udp",
		Summary:     "Allows remote Windows desktop sessions into this PC over the network.",
		Impact:      "Disabling blocks remote desktop sign-ins and closes port 3389 via Windows Settings, TermService, and the Remote Desktop firewall group.",
		SettingsURI: "ms-settings:remotedesktop",
		DisableCmd:  `Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 1; Disable-NetFirewallRule -DisplayGroup 'Remote Desktop'; Stop-Service TermService -Force -ErrorAction SilentlyContinue; Set-Service TermService -StartupType Manual`,
		EnableCmd:   `Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0; Enable-NetFirewallRule -DisplayGroup 'Remote Desktop'; Set-Service TermService -StartupType Manual; Start-Service TermService -ErrorAction SilentlyContinue`,
		Platform:    "windows",
	},
	{
		ID:          "smb",
		Title:       "File & Printer Sharing (SMB)",
		Ports:       "445/tcp",
		Summary:     "Shares local folders and printers with other devices on your LAN.",
		Impact:      "Disabling turns off the File and Printer Sharing Windows Firewall group so other devices cannot reach port 445 while keeping local Windows components working.",
		SettingsURI: "ms-settings:network-advancedsettings",
		DisableCmd:  `Disable-NetFirewallRule -DisplayGroup 'File and Printer Sharing'`,
		EnableCmd:   `Enable-NetFirewallRule -DisplayGroup 'File and Printer Sharing'`,
		Platform:    "windows",
	},
	{
		ID:          "winrm",
		Title:       "Windows Remote Management (WinRM)",
		Ports:       "5985/tcp, 5986/tcp",
		Summary:     "Allows remote PowerShell and WS-Management administration commands.",
		Impact:      "Disabling stops and disables the WinRM service and turns off its Windows Firewall rules.",
		SettingsURI: "ms-settings:developers",
		DisableCmd:  `Stop-Service WinRM -Force -ErrorAction SilentlyContinue; Set-Service WinRM -StartupType Disabled; Disable-NetFirewallRule -DisplayGroup 'Windows Remote Management'`,
		EnableCmd:   `Set-Service WinRM -StartupType Automatic; Start-Service WinRM; Enable-NetFirewallRule -DisplayGroup 'Windows Remote Management'`,
		Platform:    "windows",
	},
	{
		ID:          "netdiscovery",
		Title:       "Network Discovery (SSDP/WSD)",
		Ports:       "1900/udp, 3702/udp, 5357/tcp",
		Summary:     "Makes this PC discoverable to other LAN devices and discovers local printers/media devices.",
		Impact:      "Disabling turns off the Network Discovery Windows Firewall group so this PC stops answering SSDP/WSD discovery probes.",
		SettingsURI: "ms-settings:network-advancedsettings",
		DisableCmd:  `Disable-NetFirewallRule -DisplayGroup 'Network Discovery'`,
		EnableCmd:   `Enable-NetFirewallRule -DisplayGroup 'Network Discovery'`,
		Platform:    "windows",
	},
	{
		ID:          "ssh",
		Title:       "OpenSSH Server (SSH)",
		Ports:       "22/tcp",
		Summary:     "Provides remote SSH shell and SFTP file transfer access to this PC.",
		Impact:      "Disabling stops and disables the sshd service and turns off the OpenSSH-Server-In-TCP firewall rule.",
		SettingsURI: "ms-settings:optionalfeatures",
		DisableCmd:  `Stop-Service sshd -Force -ErrorAction SilentlyContinue; Set-Service sshd -StartupType Disabled; Disable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue`,
		EnableCmd:   `Set-Service sshd -StartupType Automatic; Start-Service sshd; Enable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue`,
		Platform:    "windows",
	},
}

var linuxSpecs = []controlSpec{
	{
		ID:         "ssh",
		Title:      "OpenSSH Server (SSH)",
		Ports:      "22/tcp",
		Summary:    "Provides remote SSH shell and SFTP access to this machine.",
		Impact:     "Disabling stops and disables the ssh/sshd systemd service.",
		DisableCmd: "sudo systemctl disable --now ssh || sudo systemctl disable --now sshd",
		EnableCmd:  "sudo systemctl enable --now ssh || sudo systemctl enable --now sshd",
		Platform:   "linux",
	},
	{
		ID:         "avahi",
		Title:      "Avahi mDNS Discovery",
		Ports:      "5353/udp",
		Summary:    "Broadcasts and discovers local .local hostnames and printers on the LAN.",
		Impact:     "Disabling stops and disables avahi-daemon so this host stops advertising via mDNS.",
		DisableCmd: "sudo systemctl disable --now avahi-daemon",
		EnableCmd:  "sudo systemctl enable --now avahi-daemon",
		Platform:   "linux",
	},
	{
		ID:         "cups",
		Title:      "CUPS Print Sharing",
		Ports:      "631/tcp",
		Summary:    "Manages local and network printers via the CUPS web/IPP service.",
		Impact:     "Disabling stops and disables cups, closing port 631.",
		DisableCmd: "sudo systemctl disable --now cups",
		EnableCmd:  "sudo systemctl enable --now cups",
		Platform:   "linux",
	},
	{
		ID:         "samba",
		Title:      "Samba File Sharing (SMB)",
		Ports:      "445/tcp",
		Summary:    "Shares Linux folders with Windows and LAN devices over SMB.",
		Impact:     "Disabling stops and disables smbd, closing port 445.",
		DisableCmd: "sudo systemctl disable --now smbd",
		EnableCmd:  "sudo systemctl enable --now smbd",
		Platform:   "linux",
	},
}

// AllowedSettingsURI returns the hardcoded OS settings URI for a known control ID.
// It strictly rejects unknown IDs so user input is never passed to a shell.
func AllowedSettingsURI(id string) (string, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, sp := range windowsSpecs {
		if sp.ID == id {
			if sp.SettingsURI == "" {
				return "", fmt.Errorf("control %q has no OS Settings URI", id)
			}
			return sp.SettingsURI, nil
		}
	}
	return "", fmt.Errorf("unknown OS control %q", id)
}

// ParseWinStatusJSON parses the batched Windows PowerShell status output,
// tolerating UTF-8 BOMs and PowerShell's single-object array unwrapping.
func ParseWinStatusJSON(b []byte) ([]WinControlRaw, error) {
	b = bytes.TrimPrefix(bytes.TrimSpace(b), []byte("\xef\xbb\xbf"))
	if len(b) == 0 {
		return nil, errors.New("empty Windows status output")
	}
	if b[0] == '[' {
		var rows []WinControlRaw
		if err := json.Unmarshal(b, &rows); err != nil {
			return nil, err
		}
		return rows, nil
	}
	var one WinControlRaw
	if err := json.Unmarshal(b, &one); err != nil {
		return nil, err
	}
	return []WinControlRaw{one}, nil
}

// BuildWindowsControls merges raw PowerShell status rows with the static Windows control catalog.
func BuildWindowsControls(raw []WinControlRaw) []Control {
	byID := make(map[string]WinControlRaw, len(raw))
	for _, r := range raw {
		byID[strings.ToLower(strings.TrimSpace(r.ID))] = r
	}
	out := make([]Control, 0, len(windowsSpecs))
	for _, sp := range windowsSpecs {
		c := Control{
			ID:          sp.ID,
			Title:       sp.Title,
			Ports:       sp.Ports,
			Status:      StatusUnknown,
			Summary:     sp.Summary,
			Impact:      sp.Impact,
			SettingsURI: sp.SettingsURI,
			DisableCmd:  sp.DisableCmd,
			EnableCmd:   sp.EnableCmd,
			Platform:    "windows",
		}
		if r, ok := byID[sp.ID]; ok {
			switch {
			case !r.Installed:
				c.Status = StatusNotInstalled
			case r.Enabled:
				c.Status = StatusEnabled
			default:
				c.Status = StatusDisabled
			}
			c.Detail = strings.TrimSpace(r.Detail)
			if c.Detail == "" {
				var parts []string
				if r.ServiceStatus != "" {
					s := "Service: " + r.ServiceStatus
					if r.StartMode != "" {
						s += " (" + r.StartMode + ")"
					}
					parts = append(parts, s)
				}
				if sp.ID == "rdp" {
					if r.RegDeny == 0 {
						parts = append(parts, "RDP registry: Allowed")
					} else if r.RegDeny == 1 {
						parts = append(parts, "RDP registry: Denied")
					}
				}
				if r.FirewallOn >= 0 && (sp.ID != "ssh" || r.Installed) {
					parts = append(parts, fmt.Sprintf("Firewall rules: %d enabled", r.FirewallOn))
				}
				c.Detail = strings.Join(parts, " · ")
			}
		}
		out = append(out, c)
	}
	return out
}

// ControlForFinding maps a finding's port/service/title to a matching OS control ID for the current OS.
func ControlForFinding(port int, proto, service, title string) string {
	return ControlForFindingOS(runtime.GOOS, port, proto, service, title)
}

// ControlForFindingOS maps a finding to an OS control ID for the given GOOS.
func ControlForFindingOS(goos string, port int, proto, service, title string) string {
	svc := strings.ToLower(strings.TrimSpace(service))
	ttl := strings.ToLower(strings.TrimSpace(title))
	switch port {
	case 3389:
		if goos == "windows" {
			return "rdp"
		}
	case 445:
		if goos == "windows" {
			return "smb"
		}
		if goos == "linux" {
			return "samba"
		}
	case 5985, 5986:
		if goos == "windows" {
			return "winrm"
		}
	case 1900, 3702, 5357:
		if goos == "windows" {
			return "netdiscovery"
		}
	case 22:
		if goos == "windows" || goos == "linux" {
			return "ssh"
		}
	case 5353:
		if goos == "linux" {
			return "avahi"
		}
	case 631:
		if goos == "linux" {
			return "cups"
		}
	}
	if goos == "windows" {
		switch {
		case strings.Contains(svc, "termservice") || strings.Contains(ttl, "rdp") || strings.Contains(ttl, "remote desktop"):
			return "rdp"
		case strings.Contains(svc, "lanmanserver") || strings.Contains(ttl, "smb"):
			return "smb"
		case strings.Contains(svc, "winrm"):
			return "winrm"
		case strings.Contains(ttl, "ssdp") || strings.Contains(ttl, "wsd") || strings.Contains(ttl, "network discovery"):
			return "netdiscovery"
		case strings.Contains(svc, "sshd") || strings.Contains(ttl, "openssh"):
			return "ssh"
		}
	}
	if goos == "linux" {
		switch {
		case strings.Contains(svc, "ssh") || strings.Contains(ttl, "openssh"):
			return "ssh"
		case strings.Contains(svc, "avahi") || strings.Contains(ttl, "mdns"):
			return "avahi"
		case strings.Contains(svc, "cups"):
			return "cups"
		case strings.Contains(svc, "smbd") || strings.Contains(ttl, "samba"):
			return "samba"
		}
	}
	return ""
}

// OpenSettings launches the whitelisted OS settings page for a known control ID.
func OpenSettings(id string) error {
	uri, err := AllowedSettingsURI(id)
	if err != nil {
		return err
	}
	return openSettingsPlatform(uri)
}

// Toggle changes an OS control on/off, records the action in changes.jsonl, and returns the refreshed control.
func Toggle(ctx context.Context, dataDir, id string, enable bool) (Control, ChangeRecord, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	beforeList, _ := ListControls(ctx)
	var before Control
	found := false
	for _, c := range beforeList {
		if c.ID == id {
			before = c
			found = true
			break
		}
	}
	if !found {
		return Control{}, ChangeRecord{}, fmt.Errorf("unknown OS control %q for %s", id, runtime.GOOS)
	}
	if before.Status == StatusNotInstalled {
		return before, ChangeRecord{}, fmt.Errorf("%s is not installed on this machine", before.Title)
	}

	if err := togglePlatform(ctx, id, enable); err != nil {
		return before, ChangeRecord{}, err
	}

	newState := StatusDisabled
	actionVerb := "Disabled"
	revertHint := before.EnableCmd
	if enable {
		newState = StatusEnabled
		actionVerb = "Enabled"
		revertHint = before.DisableCmd
	}
	prevState := before.Status
	if prevState == "" || prevState == StatusUnknown {
		if enable {
			prevState = StatusDisabled
		} else {
			prevState = StatusEnabled
		}
	}

	rec, _ := AppendChange(dataDir, ChangeRecord{
		Kind:          KindOSControl,
		TargetID:      id,
		Label:         fmt.Sprintf("%s %s", actionVerb, before.Title),
		PreviousState: prevState,
		NewState:      newState,
		RevertHint:    revertHint,
	})

	afterList, err := ListControls(ctx)
	if err == nil {
		for _, c := range afterList {
			if c.ID == id {
				return c, rec, nil
			}
		}
	}
	before.Status = newState
	return before, rec, nil
}

// Revert undoes a previously recorded OS control toggle or NetVigil firewall port block.
func Revert(ctx context.Context, dataDir, changeID string) ([]Control, []ChangeRecord, error) {
	changeID = strings.TrimSpace(changeID)
	if changeID == "" {
		return nil, nil, errors.New("change_id is required")
	}
	hist, err := LoadHistory(dataDir)
	if err != nil {
		return nil, nil, err
	}
	var target *ChangeRecord
	for i := range hist {
		if hist[i].ID == changeID {
			target = &hist[i]
			break
		}
	}
	if target == nil {
		return nil, nil, fmt.Errorf("change %q not found", changeID)
	}
	if target.Reverted {
		ctrls, _ := ListControls(ctx)
		return ctrls, hist, fmt.Errorf("change %q was already reverted", changeID)
	}

	var revertRec ChangeRecord
	switch target.Kind {
	case KindOSControl:
		wantEnable := strings.EqualFold(target.PreviousState, StatusEnabled)
		if err := togglePlatform(ctx, target.TargetID, wantEnable); err != nil {
			return nil, nil, err
		}
		revertRec = ChangeRecord{
			Kind:          KindOSControl,
			TargetID:      target.TargetID,
			Label:         fmt.Sprintf("Reverted: %s (back to %s)", target.Label, target.PreviousState),
			PreviousState: target.NewState,
			NewState:      target.PreviousState,
		}
	case KindProcessSuspend:
		pid, err := strconv.Atoi(strings.TrimSpace(target.TargetID))
		if err != nil || pid <= 0 {
			return nil, nil, fmt.Errorf("invalid suspended PID %q", target.TargetID)
		}
		if err := ResumeProcess(pid); err != nil {
			return nil, nil, err
		}
		revertRec = ChangeRecord{
			Kind:          KindProcessSuspend,
			TargetID:      target.TargetID,
			Label:         fmt.Sprintf("Resumed: %s", target.Label),
			PreviousState: "suspended",
			NewState:      "running",
		}
	case KindFirewallBlock:
		if err := revertFirewallBlockPlatform(ctx, target.TargetID); err != nil {
			return nil, nil, err
		}
		revertRec = ChangeRecord{
			Kind:          KindFirewallBlock,
			TargetID:      target.TargetID,
			Label:         fmt.Sprintf("Reverted (Unblocked): %s", target.Label),
			PreviousState: target.NewState,
			NewState:      "unblocked",
		}
	default:
		return nil, nil, fmt.Errorf("unsupported change kind %q", target.Kind)
	}

	updatedHist, err := MarkReverted(dataDir, target.ID, revertRec)
	if err != nil {
		return nil, nil, err
	}
	ctrls, _ := ListControls(ctx)
	return ctrls, updatedHist, nil
}

// ParseFirewallTarget parses "tcp:3389" or "udp:5353".
func ParseFirewallTarget(targetID string) (proto string, port int, err error) {
	parts := strings.Split(strings.TrimSpace(strings.ToLower(targetID)), ":")
	if len(parts) != 2 {
		return "", 0, fmt.Errorf("invalid firewall target %q", targetID)
	}
	proto = strings.TrimSuffix(parts[0], "6")
	if proto != "tcp" && proto != "udp" {
		return "", 0, fmt.Errorf("invalid protocol %q", parts[0])
	}
	port, err = strconv.Atoi(parts[1])
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", parts[1])
	}
	return proto, port, nil
}
