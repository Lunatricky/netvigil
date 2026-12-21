# netguard

`netguard` is a standalone, zero-external-dependency Go CLI tool for auditing **individual machines** (Windows & Linux) and **local NAT/LAN networks** for potential infections, suspicious processes, exposed services, and unauthorized gateway port forwards.

## Features

- **Per-machine audit (`netguard local`):**
  - Enumerates running processes (PID, PPID, name, executable path, command line) with cached SHA-256 hashing.
  - Checks trust: Authenticode signatures on Windows (batched PowerShell `Get-AuthenticodeSignature`); standard system paths + `dpkg`/`rpm` package ownership on Linux.
  - Maps listening and established TCP/UDP sockets to owning PIDs (Linux `/proc/net/*` + `/proc/<pid>/fd`; Windows `Get-NetTCPConnection` / `Get-NetUDPEndpoint` with `netstat -ano` fallback).
  - Audits common persistence mechanisms (Windows Run/RunOnce keys, Startup folders, Scheduled Tasks, non-Microsoft Services; Linux `/etc/crontab`, `/etc/cron.d`, systemd units, XDG autostart).
  - Multi-signal risk scoring (Critical / High / Medium / Low / Info) with transparent reasons and trusted-vendor/path downgrading to minimize false positives.
  - Optional hash-only VirusTotal v3 lookup (`--vt-key` or `NETGUARD_VT_API_KEY`) for unknown Medium/High-risk hashes (never uploads files).
- **LAN / NAT network scan (`netguard net`):**
  - Auto-detects local private IPv4 subnets or scans a specified `--cidr` (refuses CIDRs wider than `/20` unless `--force` is passed).
  - Discovers active hosts via ARP table + fast concurrent TCP probes and reverse DNS lookup.
  - Concurrent TCP port scanner with lightweight banner grabbing (HTTP `Server` header, SSH, FTP, SMTP, Redis, etc.).
  - Flags risky exposed LAN services (Telnet, SMB, RDP, WinRM, unauthenticated Redis/MongoDB/Elasticsearch/Docker API).
  - Checks UPnP IGD gateways (SSDP `M-SEARCH` to `239.255.255.250:1900`) for WAN port forwards, failing gracefully if no UPnP gateway responds.
- **Threat intelligence updater (`netguard update`):**
  - Downloads and atomically caches free, maintained threat feeds into `~/.netguard/intel/`:
    - [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/) (known C2 IPs)
    - [Spamhaus DROP](https://www.spamhaus.org/drop/) (hijacked/malicious CIDR blocks)
    - [abuse.ch MalwareBazaar](https://bazaar.abuse.ch/) (recent malicious SHA-256 hashes)
- **Baseline & diffing (`--save-baseline`, `--diff-baseline`, `netguard baseline show`):**
  - Save a known-good snapshot of a machine or LAN and diff future scans to highlight new hosts, newly opened ports, new/changed process hashes, and new persistence items.
- **Safe allowlisting (`netguard allow`):**
  - Strictly pins allowlist entries to **SHA-256 + full path** (and optional signer) — never filename-only.
  - Suppressed findings remain counted and visible in JSON/HTML reports so nothing is silently hidden.
- **Reports:** Clean severity-grouped terminal output, structured `--json <path>`, and self-contained interactive `--html <path>`.

## Quick Start

### 1. Update threat-intelligence feeds

Linux:
```bash
./bin/netguard update
```

Windows (PowerShell):
```powershell
.\bin\netguard.exe update
```

### 2. Run a per-machine audit

Linux (run with `sudo` for full process-to-socket visibility):
```bash
sudo ./bin/netguard local --json local-report.json --html local-report.html --save-baseline machine-base.json
```

Windows (run from an elevated PowerShell prompt for full visibility):
```powershell
.\bin\netguard.exe local --json local-report.json --html local-report.html --save-baseline machine-base.json
```

Diff against a saved baseline later:
```bash
./bin/netguard local --diff-baseline machine-base.json
./bin/netguard baseline show machine-base.json
```

Optional hash-only VirusTotal lookup for unknown Medium/High findings:
```bash
NETGUARD_VT_API_KEY="your-key" ./bin/netguard local
```

### 3. Run a LAN/NAT scan

```bash
./bin/netguard net --ports top --json lan-report.json --html lan-report.html --save-baseline lan-base.json
# Or target a specific subnet:
./bin/netguard net --cidr 192.168.1.0/24 --ports common --diff-baseline lan-base.json
```

### 4. Manage the allowlist

```bash
# Both --sha256 (64 hex chars) and full --path are strictly required:
./bin/netguard allow add   --sha256 <64-char-sha256>   --path /usr/local/bin/my-game-server   --note "Trusted local game server"

./bin/netguard allow list
./bin/netguard allow remove <id>
```

## Building from Source

Requires Go 1.22+ and zero external dependencies:

```bash
# Linux amd64
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/netguard ./cmd/netguard

# Windows amd64
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/netguard.exe ./cmd/netguard
```

## Honest Limitations

- **Network scan visibility:** A LAN scan from one machine can only see reachable hosts, open TCP ports, banners, and UPnP gateway forwards. Inspecting running processes, hashes, and persistence still requires running `netguard local` on each machine.
- **Privileges:** Without root (Linux) or Administrator (Windows), the OS restricts reading some system process executables and socket-to-PID mappings. `netguard` warns when running unprivileged.
- **Not a replacement for EDR/AV:** `netguard` is a point-in-time auditing and anomaly-spotting tool. It does not perform kernel-level real-time blocking, memory forensics, or rootkit detection.
- **Firewalled hosts & UPnP:** Hosts that silently drop all probed TCP ports and have no ARP entry may not appear in `netguard net`. Many modern routers disable UPnP IGD by default; when no UPnP gateway responds, `netguard` completes cleanly without error.
