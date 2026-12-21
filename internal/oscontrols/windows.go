//go:build windows

package oscontrols

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const winStatusScript = `$ErrorActionPreference = 'SilentlyContinue'
function Count-FwGroup($g) {
  $rules = @(Get-NetFirewallRule -DisplayGroup $g -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -or $_.Enabled -eq $true })
  return $rules.Count
}
function Get-SvcInfo($name) {
  $s = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction SilentlyContinue
  if (-not $s) { return @{ exists = $false; state = ''; mode = '' } }
  return @{ exists = $true; state = [string]$s.State; mode = [string]$s.StartMode }
}

$out = @()

# 1. RDP
$regDeny = -1
try { $regDeny = [int](Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction Stop).fDenyTSConnections } catch {}
$rdpSvc = Get-SvcInfo 'TermService'
$rdpFw = Count-FwGroup 'Remote Desktop'
$rdpOn = ($regDeny -eq 0) -or ($rdpSvc.state -eq 'Running' -and $rdpFw -gt 0)
$out += [PSCustomObject]@{ id = 'rdp'; installed = $true; enabled = [bool]$rdpOn; service_status = $rdpSvc.state; start_mode = $rdpSvc.mode; firewall_on = $rdpFw; reg_deny = $regDeny; detail = '' }

# 2. SMB
$smbSvc = Get-SvcInfo 'LanmanServer'
$smbFw = Count-FwGroup 'File and Printer Sharing'
$out += [PSCustomObject]@{ id = 'smb'; installed = $true; enabled = [bool]($smbFw -gt 0); service_status = $smbSvc.state; start_mode = $smbSvc.mode; firewall_on = $smbFw; reg_deny = -1; detail = '' }

# 3. WinRM
$wrmSvc = Get-SvcInfo 'WinRM'
$wrmFw = Count-FwGroup 'Windows Remote Management'
$wrmOn = ($wrmSvc.state -eq 'Running') -or ($wrmFw -gt 0)
$out += [PSCustomObject]@{ id = 'winrm'; installed = [bool]$wrmSvc.exists; enabled = [bool]$wrmOn; service_status = $wrmSvc.state; start_mode = $wrmSvc.mode; firewall_on = $wrmFw; reg_deny = -1; detail = '' }

# 4. Network Discovery
$ndFw = Count-FwGroup 'Network Discovery'
$out += [PSCustomObject]@{ id = 'netdiscovery'; installed = $true; enabled = [bool]($ndFw -gt 0); service_status = ''; start_mode = ''; firewall_on = $ndFw; reg_deny = -1; detail = '' }

# 5. OpenSSH Server
$sshSvc = Get-SvcInfo 'sshd'
$sshFw = @(Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -or $_.Enabled -eq $true }).Count
$out += [PSCustomObject]@{ id = 'ssh'; installed = [bool]$sshSvc.exists; enabled = [bool]($sshSvc.exists -and ($sshSvc.state -eq 'Running' -or $sshFw -gt 0)); service_status = $sshSvc.state; start_mode = $sshSvc.mode; firewall_on = $sshFw; reg_deny = -1; detail = '' }

ConvertTo-Json -Depth 4 -Compress -InputObject $out`

// ListControls inspects all Windows OS network controls in ONE batched PowerShell invocation.
func ListControls(ctx context.Context) ([]Control, error) {
	tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", winStatusScript)
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		// Graceful fallback: still return the catalog with unknown status.
		return BuildWindowsControls(nil), fmt.Errorf("failed to inspect Windows controls: %w", err)
	}
	raw, perr := ParseWinStatusJSON(out)
	if perr != nil {
		return BuildWindowsControls(nil), perr
	}
	return BuildWindowsControls(raw), nil
}

func togglePlatform(ctx context.Context, id string, enable bool) error {
	var script string
	for _, sp := range windowsSpecs {
		if sp.ID == id {
			if enable {
				script = sp.EnableCmd
			} else {
				script = sp.DisableCmd
			}
			break
		}
	}
	if script == "" {
		return fmt.Errorf("unknown Windows control %q", id)
	}
	tctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "$ErrorActionPreference='Stop'; "+script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("Windows toggle failed (Administrator required): %s", msg)
		}
		return fmt.Errorf("Windows toggle failed (Administrator required): %w", err)
	}
	return nil
}

func openSettingsPlatform(uri string) error {
	// explorer.exe opens ms-settings:* URIs cleanly even without Administrator privileges.
	cmd := exec.Command("explorer.exe", uri)
	return cmd.Start()
}

func revertFirewallBlockPlatform(ctx context.Context, targetID string) error {
	proto, port, err := ParseFirewallTarget(targetID)
	if err != nil {
		return err
	}
	rule1 := fmt.Sprintf("netvigil-block-port-%d-%s", port, proto)
	rule2 := fmt.Sprintf("netvigil_block_port_%d_%s", port, proto)
	script := fmt.Sprintf(
		"$r1 = Get-NetFirewallRule -DisplayName '%s' -ErrorAction SilentlyContinue; if ($r1) { $r1 | Remove-NetFirewallRule -ErrorAction Stop }; "+
			"$r2 = Get-NetFirewallRule -DisplayName '%s' -ErrorAction SilentlyContinue; if ($r2) { $r2 | Remove-NetFirewallRule -ErrorAction Stop }; "+
			"netsh advfirewall firewall delete rule name='%s' protocol=%s localport=%s | Out-Null",
		rule1, rule2, rule1, strings.ToUpper(proto), strconv.Itoa(port),
	)
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to remove firewall rule (Administrator required): %s", strings.TrimSpace(string(out)))
	}
	return nil
}
