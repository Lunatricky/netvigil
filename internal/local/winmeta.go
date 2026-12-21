package local

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"netvigil/internal/rules"
)

// WinFileMeta is one row of the batched Windows metadata collector (per unique exe path).
type WinFileMeta struct {
	Path            string `json:"Path"`
	Status          string `json:"Status"`
	Subject         string `json:"Subject"`
	Issuer          string `json:"Issuer"`
	SignedAt        string `json:"SignedAt"`
	CompanyName     string `json:"CompanyName"`
	ProductName     string `json:"ProductName"`
	FileDescription string `json:"FileDescription"`
	FileVersion     string `json:"FileVersion"`
	Created         string `json:"Created"`
	Modified        string `json:"Modified"`
}

// WinServiceMeta is one Win32_Service row.
type WinServiceMeta struct {
	Name        string `json:"Name"`
	DisplayName string `json:"DisplayName"`
	Description string `json:"Description"`
	StartMode   string `json:"StartMode"`
	PathName    string `json:"PathName"`
	ProcessID   int    `json:"ProcessId"`
}

// WinMetaBatch is the whole JSON document emitted by the batched PowerShell script.
type WinMetaBatch struct {
	Files    []WinFileMeta
	Services []WinServiceMeta
}

// flexList decodes either a JSON array or a single object (PowerShell unwraps 1-element arrays).
func flexList[T any](raw json.RawMessage) ([]T, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if raw[0] == '[' {
		var out []T
		err := json.Unmarshal(raw, &out)
		return out, err
	}
	var one T
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, err
	}
	return []T{one}, nil
}

// ParseWinMetaBatch parses {"Files":[...],"Services":[...]} tolerant of PowerShell quirks.
func ParseWinMetaBatch(b []byte) (WinMetaBatch, error) {
	b = bytes.TrimPrefix(bytes.TrimSpace(b), []byte("\xef\xbb\xbf"))
	var doc struct {
		Files    json.RawMessage `json:"Files"`
		Services json.RawMessage `json:"Services"`
	}
	var out WinMetaBatch
	if err := json.Unmarshal(b, &doc); err != nil {
		return out, err
	}
	var err error
	if out.Files, err = flexList[WinFileMeta](doc.Files); err != nil {
		return out, err
	}
	out.Services, err = flexList[WinServiceMeta](doc.Services)
	return out, err
}

// SubjectCN extracts the clean CN from an X.500 subject, e.g.
// "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond" -> "Microsoft Windows".
func SubjectCN(subject string) string {
	for _, part := range splitDN(subject) {
		part = strings.TrimSpace(part)
		if len(part) > 3 && strings.EqualFold(part[:3], "CN=") {
			return strings.Trim(strings.TrimSpace(part[3:]), "\"")
		}
	}
	return ""
}

// splitDN splits on commas that are not inside double quotes.
func splitDN(s string) []string {
	var parts []string
	var cur strings.Builder
	inQ := false
	for _, r := range s {
		switch {
		case r == '"':
			inQ = !inQ
			cur.WriteRune(r)
		case r == ',' && !inQ:
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(parts, cur.String())
}

func parsePSTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.0000000", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// ApplyWinMeta copies batched file + service metadata onto processes.
func ApplyWinMeta(procs []rules.Process, batch WinMetaBatch, now time.Time) {
	files := make(map[string]WinFileMeta, len(batch.Files))
	for _, f := range batch.Files {
		files[strings.ToLower(f.Path)] = f
	}
	svcByPID := map[int][]WinServiceMeta{}
	for _, s := range batch.Services {
		if s.ProcessID > 0 {
			svcByPID[s.ProcessID] = append(svcByPID[s.ProcessID], s)
		}
	}
	for i := range procs {
		p := &procs[i]
		if f, ok := files[strings.ToLower(p.ExePath)]; ok && p.ExePath != "" {
			m := &p.Meta
			m.SignatureStatus = f.Status
			m.Publisher = SubjectCN(f.Subject)
			if t := parsePSTime(f.SignedAt); !t.IsZero() {
				m.SignedAt = t.UTC().Format(time.RFC3339)
			}
			m.Vendor = strings.TrimSpace(f.CompanyName)
			m.ProductName = strings.TrimSpace(f.ProductName)
			m.FileDescription = strings.TrimSpace(f.FileDescription)
			m.FileVersion = strings.TrimSpace(f.FileVersion)
			m.SetFileTimes(parsePSTime(f.Created), parsePSTime(f.Modified), now)
			p.Signed = strings.EqualFold(f.Status, "Valid")
			if f.Subject != "" {
				p.Signer = f.Subject
			}
			if f.Issuer != "" {
				p.Issuer = f.Issuer
			}
		}
		if svcs := svcByPID[p.PID]; len(svcs) > 0 {
			sort.Slice(svcs, func(a, b int) bool { return svcs[a].Name < svcs[b].Name })
			var names, short []string
			for _, s := range svcs {
				n := s.DisplayName
				if strings.TrimSpace(n) == "" {
					n = s.Name
				}
				names = append(names, n)
				short = append(short, s.Name)
			}
			p.Meta.ServiceDisplayName = strings.Join(names, "; ")
			p.Meta.ServiceDescription = svcs[0].Description
			p.Meta.ServiceStartMode = svcs[0].StartMode
			p.Meta.ServicePathName = svcs[0].PathName
			if p.ServiceName == "" {
				p.ServiceName = strings.Join(short, ",")
			}
		}
	}
}

// winMetaScript collects Authenticode, FileVersionInfo, file times (per unique
// path, read from stdin as JSON) and all Win32_Service rows in ONE invocation.
const winMetaScript = `$ErrorActionPreference = 'SilentlyContinue'
$raw = [Console]::In.ReadToEnd()
$paths = @()
if ($raw) { $paths = @($raw | ConvertFrom-Json) }
$files = @(foreach ($p in $paths) {
  $o = [ordered]@{ Path = [string]$p; Status = ''; Subject = ''; Issuer = ''; SignedAt = ''; CompanyName = ''; ProductName = ''; FileDescription = ''; FileVersion = ''; Created = ''; Modified = '' }
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
    $o.Status = [string]$s.Status
    if ($s.SignerCertificate) { $o.Subject = [string]$s.SignerCertificate.Subject; $o.Issuer = [string]$s.SignerCertificate.Issuer }
    if ($s.TimeStamperCertificate) { $o.SignedAt = $s.TimeStamperCertificate.NotBefore.ToUniversalTime().ToString('o') }
  } catch { $o.Status = 'AccessDenied' }
  try {
    $v = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($p)
    $o.CompanyName = [string]$v.CompanyName; $o.ProductName = [string]$v.ProductName
    $o.FileDescription = [string]$v.FileDescription; $o.FileVersion = [string]$v.FileVersion
  } catch {}
  try {
    $i = Get-Item -LiteralPath $p -Force -ErrorAction Stop
    $o.Created = $i.CreationTimeUtc.ToString('o'); $o.Modified = $i.LastWriteTimeUtc.ToString('o')
  } catch {}
  [PSCustomObject]$o
})
$svcs = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -gt 0 } | ForEach-Object {
  [PSCustomObject]@{ Name = [string]$_.Name; DisplayName = [string]$_.DisplayName; Description = [string]$_.Description; StartMode = [string]$_.StartMode; PathName = [string]$_.PathName; ProcessId = [int]$_.ProcessId }
})
ConvertTo-Json -Depth 4 -Compress -InputObject ([PSCustomObject]@{ Files = $files; Services = $svcs })`
