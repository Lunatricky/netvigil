package ui

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"netvigil/internal/allowlist"
)

// ActionResult is returned by live kill/firewall remediation actions.
type ActionResult struct {
	OK             bool   `json:"ok"`
	Message        string `json:"message"`
	Command        string `json:"command"`
	NeedsElevation bool   `json:"needs_elevation,omitempty"`
	Output         string `json:"output,omitempty"`
}

// KillProcessCommand returns the OS-specific elevated kill command for display/copying.
func KillProcessCommand(pid int) string {
	if runtime.GOOS == "windows" {
		return fmt.Sprintf("Stop-Process -Id %d -Force", pid)
	}
	return fmt.Sprintf("sudo kill -9 %d", pid)
}

// BlockIPCommand returns the OS-specific firewall command to block an IP.
func BlockIPCommand(ip string) (string, []string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return "", nil, fmt.Errorf("invalid IP address %q", ip)
	}
	cleanIP := addr.Unmap().String()
	if runtime.GOOS == "windows" {
		ruleName := "netvigil-block-" + strings.ReplaceAll(cleanIP, ":", "-")
		args := []string{"advfirewall", "firewall", "add", "rule", "name=" + ruleName, "dir=out", "action=block", "remoteip=" + cleanIP}
		return "netsh " + strings.Join(args, " "), append([]string{"netsh"}, args...), nil
	}
	if _, err := exec.LookPath("ufw"); err == nil {
		args := []string{"deny", "out", "to", cleanIP}
		return "sudo ufw " + strings.Join(args, " "), append([]string{"ufw"}, args...), nil
	}
	args := []string{"-A", "OUTPUT", "-d", cleanIP, "-j", "DROP"}
	return "sudo iptables " + strings.Join(args, " "), append([]string{"iptables"}, args...), nil
}

// BlockPortCommand returns the OS-specific firewall command to block an inbound port.
func BlockPortCommand(port int, proto string) (string, []string, error) {
	if port < 1 || port > 65535 {
		return "", nil, fmt.Errorf("invalid port %d", port)
	}
	p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(proto), "6"))
	if p != "tcp" && p != "udp" {
		p = "tcp"
	}
	if runtime.GOOS == "windows" {
		ruleName := fmt.Sprintf("netvigil-block-port-%d-%s", port, p)
		args := []string{"advfirewall", "firewall", "add", "rule", "name=" + ruleName, "dir=in", "action=block", "protocol=" + strings.ToUpper(p), "localport=" + strconv.Itoa(port)}
		return "netsh " + strings.Join(args, " "), append([]string{"netsh"}, args...), nil
	}
	if _, err := exec.LookPath("ufw"); err == nil {
		spec := fmt.Sprintf("%d/%s", port, p)
		args := []string{"deny", spec}
		return "sudo ufw " + strings.Join(args, " "), append([]string{"ufw"}, args...), nil
	}
	args := []string{"-A", "INPUT", "-p", p, "--dport", strconv.Itoa(port), "-j", "DROP"}
	return "sudo iptables " + strings.Join(args, " "), append([]string{"iptables"}, args...), nil
}

// KillVerifiedProcess verifies that pid still matches expectedPath (if provided) before terminating.
func KillVerifiedProcess(ctx context.Context, pid int, expectedPath string) ActionResult {
	cmdText := KillProcessCommand(pid)
	if pid <= 1 || pid == os.Getpid() {
		return ActionResult{OK: false, Message: "Refusing to terminate system PID or netvigil itself", Command: cmdText}
	}
	if strings.TrimSpace(expectedPath) != "" {
		curPath, err := currentExePathForPID(ctx, pid)
		if err != nil {
			return ActionResult{
				OK:             false,
				Message:        fmt.Sprintf("Could not verify PID %d executable path (%v); run manually with elevation", pid, err),
				Command:        cmdText,
				NeedsElevation: true,
			}
		}
		if allowlist.NormalizePath(curPath) != allowlist.NormalizePath(expectedPath) {
			return ActionResult{
				OK:      false,
				Message: fmt.Sprintf("PID %d executable changed (%q != %q); aborting kill for safety", pid, curPath, expectedPath),
				Command: cmdText,
			}
		}
	}

	proc, err := os.FindProcess(pid)
	if err != nil {
		return ActionResult{OK: false, Message: err.Error(), Command: cmdText}
	}
	if err := proc.Kill(); err != nil {
		return ActionResult{
			OK:             false,
			Message:        fmt.Sprintf("Failed to terminate PID %d: %v (elevation may be required)", pid, err),
			Command:        cmdText,
			NeedsElevation: true,
		}
	}
	return ActionResult{
		OK:      true,
		Message: fmt.Sprintf("Terminated PID %d", pid),
		Command: cmdText,
	}
}

func currentExePathForPID(ctx context.Context, pid int) (string, error) {
	if runtime.GOOS == "linux" {
		p, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil {
			return "", err
		}
		return strings.TrimSuffix(p, " (deleted)"), nil
	}
	if runtime.GOOS == "windows" {
		tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		script := fmt.Sprintf("(Get-CimInstance Win32_Process -Filter 'ProcessId=%d').ExecutablePath", pid)
		out, err := exec.CommandContext(tctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).Output()
		if err != nil {
			return "", err
		}
		p := strings.TrimSpace(string(out))
		if p == "" {
			return "", errors.New("executable path unavailable")
		}
		return p, nil
	}
	return "", errors.New("unsupported OS")
}

// ExecuteFirewallCommand executes a validated firewall command, or returns needs_elevation + copyable command.
func ExecuteFirewallCommand(ctx context.Context, displayCmd string, argv []string) ActionResult {
	if len(argv) == 0 {
		return ActionResult{OK: false, Message: "empty command"}
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		return ActionResult{
			OK:             false,
			Message:        "Root privileges are required to modify firewall rules. Copy and run the elevated command below.",
			Command:        displayCmd,
			NeedsElevation: true,
		}
	}
	tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, argv[0], argv[1:]...).CombinedOutput()
	if err != nil {
		return ActionResult{
			OK:             false,
			Message:        fmt.Sprintf("Firewall command failed: %v (Administrator/root privileges may be required)", err),
			Command:        displayCmd,
			NeedsElevation: true,
			Output:         strings.TrimSpace(string(out)),
		}
	}
	return ActionResult{
		OK:      true,
		Message: "Firewall rule added successfully",
		Command: displayCmd,
		Output:  strings.TrimSpace(string(out)),
	}
}

// OpenBrowser opens url in the user's default browser (best-effort).
func OpenBrowser(url string) {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		_ = exec.Command("open", url).Start()
	default:
		if p, err := exec.LookPath("xdg-open"); err == nil {
			_ = exec.Command(p, url).Start()
		}
	}
}
