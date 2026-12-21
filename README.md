# netvigil (v1.1.1)

`netvigil` is a standalone, zero-external-dependency Go CLI and local web dashboard for auditing **individual machines** (Windows & Linux), **local NAT/LAN networks**, and running a **periodic watchdog** for strange new ports, processes, LAN devices, and threat-intel matches.

## What's New in v1.1.1

- **Live feedback in `netvigil ui`:** a sticky activity banner with a real progress bar, current stage and elapsed time for Local Scan, LAN Scan, Update Threat Feeds and Watchdog checks; spinners on every clicked button; a toast stack (green/amber/red, 5 s auto-dismiss, ×) for every action; and a "Recent activity" footer with the last 10 actions.
- New `GET /api/activity` (also in `/api/status` as `active_task` / `recent_activity`); status never blocks while a scan runs, and a second long task gets a clear "already running" message.
- Same-origin check accepts `localhost`, `127.0.0.1` and `[::1]` interchangeably on the same port; every rejected request and JS error is shown in the UI.
- Fixed broken "Copy Commands" and "Remove" (trusted folder) buttons; faster Windows process owner lookup.

## What's New in v1.1.0

- **Deeper Provenance & Attribution ("Who Opened It" & "Where It Came From"):**
  - Process owner/username, systemd unit / Windows service name, start time & uptime, binary mtime/ctime/size, Linux `cwd`, and explicit bind scope (`loopback` vs `lan-exposed`).
  - Full **process ancestry / lineage chain** (root -> parent -> child, with cycle protection) and **launch context** (`interactive`, `persistence`, `suspicious-launcher`, `service`).
  - **Windows Mark of the Web (MOTW):** Reads NTFS `:Zone.Identifier` streams (`ZoneId`, `HostUrl`, `ReferrerUrl`) to show where downloaded executables came from.
  - **Persistence trigger attribution:** Cross-links running processes to Registry Run keys, Scheduled Tasks, Startup folders, Services, systemd units, cron, and XDG autostart.
  - **Network provenance:** Cached reverse DNS, built-in ~185-prefix **OUI hardware vendor table** (Apple, Intel, Realtek, Dell, HP, Lenovo, Raspberry Pi, Espressif, Synology, QNAP, Ubiquiti, TP-Link, Netgear, VMware, QEMU/Proxmox, etc.), service banners, and active remote peers.
- **Local Web Dashboard (`netvigil ui`):**
  - Loopback-only (`127.0.0.1` / `::1` / `localhost`) with per-run 32-byte CSRF token (`X-Netvigil-Token`) and same-origin enforcement.
  - All HTML/CSS/JS embedded inside the single binary via `//go:embed` (zero external CDNs).
  - Live Local/LAN scans, threat-feed updates, baseline save/diff, Kill Process (verifying PID + executable path), OS firewall Block IP / Block Port (with confirmation modal & copyable elevated commands), SHA-256 allowlisting, Trusted Dev Folders, Watchdog controls, and HTML/JSON report export.
- **Built-in Watchdog (`netvigil watch` & UI Watchdog tab):**
  - Periodic or `--once` monitoring of local and/or LAN state against saved baselines.
  - Auto-saves an initial baseline on first run, deduplicates repeated alerts across ticks, and writes structured alerts to `~/.netvigil/alerts.jsonl` (rolling 500-entry cap).
  - Optional desktop notifications (`--notify`) and JSON webhook POSTs (`--webhook`).
- **Trusted Dev Folders (`netvigil trust-dir`) & Context-Aware Scoring:**
  - Trust your own source/build directories (e.g. `C:\Users\[UserName]\source\repos`) so unsigned rebuilds stay quiet — while threat-intel hits, persistence, and risky LAN-exposed listeners **still alert**.
  - Interactively launched unsigned apps (e.g. a friend's tool) surface cleanly as Low/Medium with full MOTW/ancestry provenance and a one-click **Trust (Pin SHA-256)** button in the UI.

## Quick Start

### 1. Update threat-intelligence feeds

```bash
./bin/netvigil update
```

### 2. Launch the Local Web Dashboard

```bash
./bin/netvigil ui
# Custom loopback port or headless:
./bin/netvigil ui --addr 127.0.0.1:7420 --no-open
```

### 3. Run CLI Audits & Reports

```bash
# Per-machine audit (run with sudo on Linux or elevated PowerShell on Windows for full visibility)
./bin/netvigil local --json local.json --html local.html --save-baseline machine-base.json
./bin/netvigil local --diff-baseline machine-base.json

# LAN / NAT network scan
./bin/netvigil net --ports top --json lan.json --html lan.html --save-baseline lan-base.json
./bin/netvigil net --cidr 192.168.1.0/24 --ports common --diff-baseline lan-base.json
```

### 4. Run the Watchdog

```bash
# Single check (great for cron or Windows Task Scheduler):
./bin/netvigil watch --once --mode both

# Continuous background monitoring every 15 minutes with desktop alerts:
./bin/netvigil watch --interval 15m --mode both --notify
```

### 5. Allowlist & Trusted Dev Folders

```bash
# Pin an exact binary (both 64-char SHA-256 and full path are required):
./bin/netvigil allow add --sha256 <64-char-sha256> --path /usr/local/bin/my-app --note "Trusted app"
./bin/netvigil allow list
./bin/netvigil allow remove <id>

# Trust a development directory (path-boundary safe):
./bin/netvigil trust-dir add --reason "Local Go repos" /home/user/source/repos
./bin/netvigil trust-dir list
./bin/netvigil trust-dir remove /home/user/source/repos
```

## Building from Source

Requires Go 1.22+ and zero external dependencies:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/netvigil ./cmd/netvigil
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/netvigil.exe ./cmd/netvigil
```

## Honest Limitations

- **LAN scan scope:** Scanning from one PC only sees reachable hosts, open TCP ports, banners, MAC/OUI, and UPnP forwards. Inspecting running processes requires running `netvigil local` on each machine.
- **Privileges:** Without root (Linux) or Administrator (Windows), OS restrictions limit reading some system process paths, socket-to-PID mappings, and executing firewall rules (the UI displays the exact copyable elevated command whenever elevation is needed).
- **Threat feeds:** Abuse.ch Feodo Tracker and Spamhaus DROP download without an API key; as of October 21, 2026, abuse.ch MalwareBazaar file exports require a free Auth-Key from `auth.abuse.ch` (partial feed failures are handled gracefully).
