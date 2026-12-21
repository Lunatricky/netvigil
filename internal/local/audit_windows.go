//go:build windows

package local

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"netvigil/internal/rules"
	"netvigil/internal/score"
)

func collectPlatform(ctx context.Context, hasher *HashCache, skipHash bool, report func(int, string)) ([]rules.Process, []rules.Socket, []rules.Persistence, []string, error) {
	var warnings []string
	procs, w1 := readWindowsProcesses(ctx, hasher, skipHash)
	warnings = append(warnings, w1...)

	report(45, "Hashing binaries, checking signatures & Mark-of-the-Web")
	enrichWindowsSignatures(ctx, procs)

	pidToName := make(map[int]string, len(procs))
	for _, p := range procs {
		pidToName[p.PID] = p.Name
	}

	report(60, "Mapping TCP/UDP sockets to processes")
	sockets, w2 := readWindowsSockets(ctx, pidToName)
	warnings = append(warnings, w2...)

	report(75, "Checking persistence & threat feeds")
	persistence, w3 := readWindowsPersistence(ctx, hasher, skipHash)
	warnings = append(warnings, w3...)

	return procs, sockets, persistence, warnings, nil
}

func runPowerShell(ctx context.Context, timeout time.Duration, script string) ([]byte, error) {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	return cmd.Output()
}

func readWindowsProcesses(ctx context.Context, hasher *HashCache, skipHash bool) ([]rules.Process, []string) {
	var warnings []string
	// Batched PowerShell: processes + owner via owner map (Get-Process -IncludeUserName / tasklist /v) + Win32_Service PID map in one invocation.
	script := `$svcMap = @{}
Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -gt 0 } | ForEach-Object {
  $pidKey = [int]$_.ProcessId
  if ($svcMap.ContainsKey($pidKey)) { $svcMap[$pidKey] = $svcMap[$pidKey] + ',' + $_.Name } else { $svcMap[$pidKey] = $_.Name }
}
$ownMap = @{}
try {
  Get-Process -IncludeUserName -ErrorAction Stop | ForEach-Object { if ($_.UserName) { $ownMap[[int]$_.Id] = $_.UserName } }
} catch {
  try {
    tasklist /v /fo csv /nh | ConvertFrom-Csv -Header a,b,c,d,e,f,g,h,i | ForEach-Object { if ($_.g -and $_.g -ne 'N/A') { $ownMap[[int]$_.b] = $_.g } }
  } catch {}
}
@(Get-CimInstance Win32_Process | ForEach-Object {
  $owner = if ($ownMap.ContainsKey([int]$_.ProcessId)) { $ownMap[[int]$_.ProcessId] } else { '' }
  $created = if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') } else { '' }
  [PSCustomObject]@{
    ProcessId = $_.ProcessId
    ParentProcessId = $_.ParentProcessId
    Name = $_.Name
    ExecutablePath = $_.ExecutablePath
    CommandLine = $_.CommandLine
    User = $owner
    ServiceName = if ($svcMap.ContainsKey([int]$_.ProcessId)) { $svcMap[[int]$_.ProcessId] } else { '' }
    CreationDate = $created
  }
}) | ConvertTo-Json -Compress`

	out, err := runPowerShell(ctx, 60*time.Second, script)
	if err != nil {
		warnings = append(warnings, "PowerShell process enumeration failed; falling back to tasklist: "+err.Error())
		return readWindowsProcessesFallback(ctx), warnings
	}

	type psProc struct {
		ProcessId       int    `json:"ProcessId"`
		ParentProcessId int    `json:"ParentProcessId"`
		Name            string `json:"Name"`
		ExecutablePath  string `json:"ExecutablePath"`
		CommandLine     string `json:"CommandLine"`
		User            string `json:"User"`
		ServiceName     string `json:"ServiceName"`
		CreationDate    string `json:"CreationDate"`
	}
	var rawProcs []psProc
	if err := unmarshalPSArray(out, &rawProcs); err != nil {
		warnings = append(warnings, "Failed to parse PowerShell process JSON: "+err.Error())
		return readWindowsProcessesFallback(ctx), warnings
	}

	now := time.Now().UTC()
	motwCache := make(map[string]*score.MOTWInfo)
	procs := make([]rules.Process, 0, len(rawProcs))
	for _, rp := range rawProcs {
		sha := ""
		var fileSize int64
		fileMTime := ""
		var motw *score.MOTWInfo

		if rp.ExecutablePath != "" {
			if !skipHash {
				sha = hasher.SHA256(rp.ExecutablePath)
			}
			if fi, err := os.Stat(rp.ExecutablePath); err == nil && !fi.IsDir() {
				fileSize = fi.Size()
				fileMTime = fi.ModTime().UTC().Format(time.RFC3339)
			}
			if cached, ok := motwCache[rp.ExecutablePath]; ok {
				motw = cached
			} else {
				motw = ReadMOTW(rp.ExecutablePath)
				motwCache[rp.ExecutablePath] = motw
			}
		}

		uptimeStr := ""
		if rp.CreationDate != "" {
			if st, err := time.Parse(time.RFC3339Nano, rp.CreationDate); err == nil {
				if d := now.Sub(st); d >= 0 {
					uptimeStr = formatShortDurationWin(d)
				}
			}
		}

		procs = append(procs, rules.Process{
			PID:            rp.ProcessId,
			PPID:           rp.ParentProcessId,
			Name:           rp.Name,
			ExePath:        rp.ExecutablePath,
			CmdLine:        rp.CommandLine,
			User:           rp.User,
			ServiceName:    rp.ServiceName,
			StartTime:      rp.CreationDate,
			Uptime:         uptimeStr,
			FileMTime:      fileMTime,
			FileSize:       fileSize,
			SHA256:         sha,
			InStandardPath: score.IsStandardSystemPath(rp.ExecutablePath),
			MOTW:           motw,
		})
	}
	return procs, warnings
}

func formatShortDurationWin(d time.Duration) string {
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	if h >= 24 {
		return fmt.Sprintf("%dd%dh", h/24, h%24)
	}
	return fmt.Sprintf("%dh%dm", h, m)
}

func readWindowsProcessesFallback(ctx context.Context) []rules.Process {
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, "tasklist", "/FO", "CSV", "/NH").Output()
	if err != nil {
		return nil
	}
	var procs []rules.Process
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		parts := strings.Split(line, `","`)
		if len(parts) < 2 {
			continue
		}
		name := strings.Trim(parts[0], `"`)
		pid, err := strconv.Atoi(strings.Trim(parts[1], `"`))
		if err != nil {
			continue
		}
		procs = append(procs, rules.Process{PID: pid, Name: name})
	}
	return procs
}

func enrichWindowsSignatures(ctx context.Context, procs []rules.Process) {
	seen := make(map[string]bool)
	unique := make([]string, 0)
	for _, p := range procs {
		if p.ExePath == "" || seen[p.ExePath] {
			continue
		}
		seen[p.ExePath] = true
		unique = append(unique, p.ExePath)
	}
	if len(unique) == 0 {
		return
	}

	pathsJSON, err := json.Marshal(unique)
	if err != nil {
		return
	}
	tctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	script := `$paths = [Console]::In.ReadToEnd() | ConvertFrom-Json; @(foreach ($p in $paths) { try { $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop; [PSCustomObject]@{ Path = $p; Status = [string]$s.Status; Signer = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '' }; Issuer = if ($s.SignerCertificate) { $s.SignerCertificate.Issuer } else { '' } } } catch { [PSCustomObject]@{ Path = $p; Status = 'Error'; Signer = ''; Issuer = '' } } }) | ConvertTo-Json -Compress`
	cmd := exec.CommandContext(tctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Stdin = strings.NewReader(string(pathsJSON))
	out, err := cmd.Output()
	if err != nil {
		return
	}

	type sigRow struct {
		Path   string `json:"Path"`
		Status string `json:"Status"`
		Signer string `json:"Signer"`
		Issuer string `json:"Issuer"`
	}
	var rows []sigRow
	if err := unmarshalPSArray(out, &rows); err != nil {
		return
	}
	byPath := make(map[string]sigRow, len(rows))
	for _, r := range rows {
		byPath[strings.ToLower(r.Path)] = r
	}
	for i := range procs {
		if r, ok := byPath[strings.ToLower(procs[i].ExePath)]; ok {
			procs[i].Signed = strings.EqualFold(r.Status, "Valid")
			procs[i].Signer = r.Signer
			procs[i].Issuer = r.Issuer
		}
	}
}

func readWindowsSockets(ctx context.Context, pidToName map[int]string) ([]rules.Socket, []string) {
	var warnings []string
	script := `$tcp = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object @{n='Proto';e={'tcp'}},LocalAddress,LocalPort,RemoteAddress,RemotePort,@{n='State';e={[string]$_.State}},OwningProcess); $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object @{n='Proto';e={'udp'}},LocalAddress,LocalPort,@{n='RemoteAddress';e={''}},@{n='RemotePort';e={0}},@{n='State';e={'LISTEN'}},OwningProcess); @($tcp + $udp) | ConvertTo-Json -Compress`
	out, err := runPowerShell(ctx, 20*time.Second, script)
	if err != nil {
		warnings = append(warnings, "PowerShell socket query failed; falling back to netstat -ano")
		return readWindowsSocketsNetstat(ctx, pidToName), warnings
	}

	type psSock struct {
		Proto         string `json:"Proto"`
		LocalAddress  string `json:"LocalAddress"`
		LocalPort     int    `json:"LocalPort"`
		RemoteAddress string `json:"RemoteAddress"`
		RemotePort    int    `json:"RemotePort"`
		State         string `json:"State"`
		OwningProcess int    `json:"OwningProcess"`
	}
	var rows []psSock
	if err := unmarshalPSArray(out, &rows); err != nil {
		return readWindowsSocketsNetstat(ctx, pidToName), warnings
	}

	sockets := make([]rules.Socket, 0, len(rows))
	for _, r := range rows {
		state := strings.ToUpper(r.State)
		if state == "LISTENING" {
			state = "LISTEN"
		}
		sockets = append(sockets, rules.Socket{
			Protocol:    r.Proto,
			LocalIP:     r.LocalAddress,
			LocalPort:   r.LocalPort,
			RemoteIP:    r.RemoteAddress,
			RemotePort:  r.RemotePort,
			State:       state,
			PID:         r.OwningProcess,
			ProcessName: pidToName[r.OwningProcess],
		})
	}
	return sockets, warnings
}

func readWindowsSocketsNetstat(ctx context.Context, pidToName map[int]string) []rules.Socket {
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, "netstat", "-ano").Output()
	if err != nil {
		return nil
	}
	var sockets []rules.Socket
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		lip, lport := splitHostPortLoose(fields[1])
		rip, rport := splitHostPortLoose(fields[2])
		state := "LISTEN"
		pidStr := fields[len(fields)-1]
		if proto == "tcp" && len(fields) >= 5 {
			state = strings.ToUpper(fields[3])
			if state == "LISTENING" {
				state = "LISTEN"
			}
		} else if proto == "udp" {
			rip = ""
			rport = 0
		}
		pid, _ := strconv.Atoi(pidStr)
		sockets = append(sockets, rules.Socket{
			Protocol:    proto,
			LocalIP:     lip,
			LocalPort:   lport,
			RemoteIP:    rip,
			RemotePort:  rport,
			State:       state,
			PID:         pid,
			ProcessName: pidToName[pid],
		})
	}
	return sockets
}

func splitHostPortLoose(s string) (string, int) {
	idx := strings.LastIndex(s, ":")
	if idx < 0 {
		return s, 0
	}
	host := strings.Trim(s[:idx], "[]")
	port, _ := strconv.Atoi(s[idx+1:])
	return host, port
}

func readWindowsPersistence(ctx context.Context, hasher *HashCache, skipHash bool) ([]rules.Persistence, []string) {
	var warnings []string
	script := `$items = New-Object System.Collections.Generic.List[object]
$regPaths = @(
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
)
foreach ($rp in $regPaths) {
  if (Test-Path $rp) {
    $props = (Get-ItemProperty $rp -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }
    foreach ($pr in $props) {
      $items.Add([PSCustomObject]@{ Kind='registry-run'; Name=$pr.Name; Source=$rp; Command=[string]$pr.Value })
    }
  }
}
$startupDirs = @(
  [Environment]::GetFolderPath('Startup'),
  [Environment]::GetFolderPath('CommonStartup')
)
foreach ($sd in $startupDirs) {
  if ($sd -and (Test-Path $sd)) {
    Get-ChildItem -LiteralPath $sd -File -ErrorAction SilentlyContinue | ForEach-Object {
      $items.Add([PSCustomObject]@{ Kind='startup-folder'; Name=$_.Name; Source=$_.FullName; Command=$_.FullName })
    }
  }
}
Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } | ForEach-Object {
  $act = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join '; '
  $auth = if ($_.Author) { " (author: $($_.Author))" } else { '' }
  $items.Add([PSCustomObject]@{ Kind='scheduled-task'; Name=$_.TaskName + $auth; Source=$_.TaskPath; Command=$act })
}
Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.StartMode -eq 'Auto' -and $_.PathName -and $_.PathName -notlike '*\Windows\System32\*' } | ForEach-Object {
  $items.Add([PSCustomObject]@{ Kind='service'; Name=$_.Name; Source='Win32_Service'; Command=$_.PathName })
}
@($items) | ConvertTo-Json -Compress`

	out, err := runPowerShell(ctx, 25*time.Second, script)
	if err != nil {
		warnings = append(warnings, "Windows persistence check failed: "+err.Error())
		return nil, warnings
	}
	type psPers struct {
		Kind    string `json:"Kind"`
		Name    string `json:"Name"`
		Source  string `json:"Source"`
		Command string `json:"Command"`
	}
	var rows []psPers
	if err := unmarshalPSArray(out, &rows); err != nil {
		return nil, warnings
	}
	items := make([]rules.Persistence, 0, len(rows))
	for _, r := range rows {
		exe := extractWinExe(r.Command)
		sha := ""
		if !skipHash && exe != "" {
			sha = hasher.SHA256(exe)
		}
		items = append(items, rules.Persistence{
			Kind:    r.Kind,
			Name:    r.Name,
			Source:  r.Source,
			Command: r.Command,
			ExePath: exe,
			SHA256:  sha,
		})
	}
	return items, warnings
}

func extractWinExe(cmd string) string {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		if end := strings.Index(s[1:], `"`); end > 0 {
			return filepath.Clean(s[1 : end+1])
		}
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func unmarshalPSArray[T any](data []byte, dst *[]T) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		return json.Unmarshal([]byte(trimmed), dst)
	}
	var single T
	if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
		return err
	}
	*dst = []T{single}
	return nil
}
