package network

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"netvigil/internal/baseline"
	"netvigil/internal/rules"
	"netvigil/internal/score"
)

// Options configures a LAN/NAT network scan.
type Options struct {
	CIDR        string
	Force       bool
	PortsSpec   string // "top", "common", or comma/range list e.g. "22,80,443,8000-8010"
	Concurrency int
	Timeout     time.Duration
	SkipUPnP    bool
	// Progress, if set, receives coarse percent/stage updates during the scan.
	Progress func(percent int, stage string)
}

// PortResult describes an open TCP port and its optional banner.
type PortResult struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Banner  string `json:"banner,omitempty"`
}

// HostResult describes a discovered active LAN host.
type HostResult struct {
	IP       string       `json:"ip"`
	Hostname string       `json:"hostname,omitempty"`
	MAC      string       `json:"mac,omitempty"`
	Vendor   string       `json:"vendor,omitempty"`
	Ports    []PortResult `json:"ports"`
}

// UPnPMapping describes an exposed port forward reported by a UPnP IGD gateway.
type UPnPMapping struct {
	Gateway        string `json:"gateway"`
	Protocol       string `json:"protocol"`
	ExternalPort   int    `json:"external_port"`
	InternalClient string `json:"internal_client"`
	InternalPort   int    `json:"internal_port"`
	Description    string `json:"description,omitempty"`
	Enabled        bool   `json:"enabled"`
}

// Result holds the full LAN/NAT scan results and findings.
type Result struct {
	CIDR      string          `json:"cidr"`
	ScannedAt time.Time       `json:"scanned_at"`
	Hosts     []HostResult    `json:"hosts"`
	UPnP      []UPnPMapping   `json:"upnp,omitempty"`
	Findings  []score.Finding `json:"findings"`
	Warnings  []string        `json:"warnings,omitempty"`
}

var topPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
	548, 554, 1433, 1883, 2375, 3000, 3306, 3389, 5000, 5432,
	5900, 5985, 6379, 8000, 8080, 8443, 9000, 9200, 11211, 27017,
}

var commonPorts = []int{
	21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 2375,
	3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 9200, 27017,
}

var discoveryProbePorts = []int{80, 443, 22, 445, 135, 3389, 53, 8080}

var wellKnownServices = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
	80: "HTTP", 110: "POP3", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
	443: "HTTPS", 445: "SMB", 548: "AFP", 554: "RTSP", 1433: "MSSQL",
	1883: "MQTT", 2375: "Docker-Unauth", 3000: "HTTP-Alt", 3306: "MySQL",
	3389: "RDP", 5000: "HTTP-Alt", 5432: "PostgreSQL", 5900: "VNC",
	5985: "WinRM-HTTP", 5986: "WinRM-HTTPS", 6379: "Redis", 8000: "HTTP-Alt",
	8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 9000: "HTTP-Alt", 9200: "Elasticsearch",
	11211: "Memcached", 27017: "MongoDB",
}

// ParsePortsSpec parses "top", "common", or a comma/range list (e.g. "22,80,8000-8010").
func ParsePortsSpec(spec string) ([]int, error) {
	s := strings.ToLower(strings.TrimSpace(spec))
	if s == "" || s == "top" {
		return append([]int(nil), topPorts...), nil
	}
	if s == "common" {
		return append([]int(nil), commonPorts...), nil
	}
	seen := make(map[int]bool)
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			for p := lo; p <= hi; p++ {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", part)
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no valid ports specified")
	}
	sort.Ints(out)
	return out, nil
}

// DetectLocalSubnets returns private IPv4 subnets on active non-loopback interfaces.
func DetectLocalSubnets() ([]netip.Prefix, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var prefixes []netip.Prefix
	seen := make(map[string]bool)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip4)
			if !ok || !addr.IsPrivate() {
				continue
			}
			ones, _ := ipNet.Mask.Size()
			if ones < 24 {
				ones = 24
			}
			pref := netip.PrefixFrom(addr, ones).Masked()
			if !seen[pref.String()] {
				seen[pref.String()] = true
				prefixes = append(prefixes, pref)
			}
		}
	}
	if len(prefixes) == 0 {
		return nil, errors.New("no active private IPv4 subnets detected; specify --cidr explicitly")
	}
	return prefixes, nil
}

// ValidateCIDR parses an IPv4 CIDR and refuses subnets larger than /20 unless force is true.
func ValidateCIDR(cidrStr string, force bool) (netip.Prefix, error) {
	pref, err := netip.ParsePrefix(strings.TrimSpace(cidrStr))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", cidrStr, err)
	}
	if !pref.Addr().Is4() {
		return netip.Prefix{}, errors.New("only IPv4 CIDRs are supported for LAN discovery")
	}
	pref = pref.Masked()
	if pref.Bits() < 20 && !force {
		return netip.Prefix{}, fmt.Errorf("refusing to scan CIDR %s (larger than /20); narrow the range or pass --force", pref.String())
	}
	return pref, nil
}

// ExpandIPv4Hosts returns usable host IPv4 addresses in pref.
func ExpandIPv4Hosts(pref netip.Prefix) []netip.Addr {
	pref = pref.Masked()
	var hosts []netip.Addr
	for addr := pref.Addr(); pref.Contains(addr); addr = addr.Next() {
		hosts = append(hosts, addr)
	}
	if len(hosts) >= 4 {
		hosts = hosts[1 : len(hosts)-1]
	}
	return hosts
}

// Run executes host discovery, port scanning, banner grabbing, OUI lookup, and UPnP IGD checks.
func Run(ctx context.Context, opts Options) (*Result, error) {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 64
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 700 * time.Millisecond
	}
	ports, err := ParsePortsSpec(opts.PortsSpec)
	if err != nil {
		return nil, err
	}

	report := func(p int, st string) {
		if opts.Progress != nil {
			opts.Progress(p, st)
		}
	}
	report(15, "Detecting local subnet & ARP table")
	var pref netip.Prefix
	if strings.TrimSpace(opts.CIDR) != "" {
		pref, err = ValidateCIDR(opts.CIDR, opts.Force)
		if err != nil {
			return nil, err
		}
	} else {
		subs, err := DetectLocalSubnets()
		if err != nil {
			return nil, err
		}
		pref = subs[0]
	}

	var warnings []string
	arpTable := readARPTable(ctx)
	candidates := ExpandIPv4Hosts(pref)
	report(45, fmt.Sprintf("Discovering active LAN devices in %s", pref))

	activeSet := make(map[string]string)
	for ip, mac := range arpTable {
		if addr, err := netip.ParseAddr(ip); err == nil && pref.Contains(addr) {
			activeSet[ip] = mac
		}
	}

	var mu sync.Mutex
	sem := make(chan struct{}, opts.Concurrency)
	var wg sync.WaitGroup
	for _, addr := range candidates {
		ip := addr.String()
		mu.Lock()
		_, already := activeSet[ip]
		mu.Unlock()
		if already {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(targetIP string) {
			defer wg.Done()
			defer func() { <-sem }()
			if probeHost(ctx, targetIP, opts.Timeout) {
				mu.Lock()
				activeSet[targetIP] = arpTable[targetIP]
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()

	for ip, mac := range readARPTable(ctx) {
		if _, ok := activeSet[ip]; ok && activeSet[ip] == "" {
			activeSet[ip] = mac
		}
	}

	activeIPs := make([]string, 0, len(activeSet))
	for ip := range activeSet {
		activeIPs = append(activeIPs, ip)
	}
	sort.Slice(activeIPs, func(i, j int) bool {
		a, _ := netip.ParseAddr(activeIPs[i])
		b, _ := netip.ParseAddr(activeIPs[j])
		return a.Less(b)
	})

	hosts := make([]HostResult, 0, len(activeIPs))
	var findings []score.Finding

	for i, ip := range activeIPs {
		report(75+(i*14)/max(len(activeIPs), 1), fmt.Sprintf("Scanning ports, banners & OUI vendors (%d/%d devices)", i+1, len(activeIPs)))
		hostname := reverseDNS(ctx, ip, 600*time.Millisecond)
		mac := activeSet[ip]
		vendor := LookupOUIVendor(mac)
		openPorts := scanHostPorts(ctx, ip, ports, opts.Concurrency, opts.Timeout)
		hr := HostResult{
			IP:       ip,
			Hostname: hostname,
			MAC:      mac,
			Vendor:   vendor,
			Ports:    openPorts,
		}
		hosts = append(hosts, hr)
		for _, pr := range openPorts {
			if f := rules.EvaluateLANPort(hostname, ip, mac, vendor, pr.Port, pr.Service, pr.Banner); f != nil {
				findings = append(findings, *f)
			}
		}
	}

	var upnpMappings []UPnPMapping
	report(90, "Checking router UPnP & scoring")
	if !opts.SkipUPnP {
		mappings, upnpWarn := DiscoverUPnPMappings(ctx, 2*time.Second)
		if upnpWarn != "" {
			warnings = append(warnings, upnpWarn)
		}
		upnpMappings = mappings
		for _, m := range mappings {
			findings = append(findings, rules.EvaluateUPnPMapping(
				m.Gateway, m.Protocol, m.ExternalPort, m.InternalClient, m.InternalPort, m.Description,
			))
		}
	}

	score.SortFindings(findings)

	return &Result{
		CIDR:      pref.String(),
		ScannedAt: time.Now().UTC(),
		Hosts:     hosts,
		UPnP:      upnpMappings,
		Findings:  findings,
		Warnings:  warnings,
	}, nil
}

func probeHost(ctx context.Context, ip string, timeout time.Duration) bool {
	probeTimeout := timeout
	if probeTimeout > 400*time.Millisecond {
		probeTimeout = 400 * time.Millisecond
	}
	dialer := net.Dialer{Timeout: probeTimeout}
	for _, p := range discoveryProbePorts {
		if ctx.Err() != nil {
			return false
		}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(p)))
		if err == nil {
			conn.Close()
			return true
		}
		if strings.Contains(strings.ToLower(err.Error()), "refused") {
			return true
		}
	}
	return false
}

func scanHostPorts(ctx context.Context, ip string, ports []int, concurrency int, timeout time.Duration) []PortResult {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		open []PortResult
	)
	sem := make(chan struct{}, concurrency)
	for _, port := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			dialer := net.Dialer{Timeout: timeout}
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(p)))
			if err != nil {
				return
			}
			banner := grabBanner(conn, p, timeout)
			conn.Close()

			svc := wellKnownServices[p]
			if svc == "" {
				svc = fmt.Sprintf("tcp/%d", p)
			}
			mu.Lock()
			open = append(open, PortResult{
				Port:    p,
				Service: svc,
				Banner:  banner,
			})
			mu.Unlock()
		}(port)
	}
	wg.Wait()
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })
	return open
}

func grabBanner(conn net.Conn, port int, timeout time.Duration) string {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	switch port {
	case 80, 3000, 5000, 8000, 8080, 9000, 9200:
		_, _ = io.WriteString(conn, "HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
		reader := bufio.NewReader(io.LimitReader(conn, 2048))
		var statusLine, serverHeader string
		for i := 0; i < 16; i++ {
			line, err := reader.ReadString('\n')
			if err != nil && line == "" {
				break
			}
			line = strings.TrimSpace(line)
			if i == 0 && strings.HasPrefix(line, "HTTP/") {
				statusLine = line
			}
			if strings.HasPrefix(strings.ToLower(line), "server:") {
				serverHeader = line
				break
			}
			if line == "" {
				break
			}
		}
		if serverHeader != "" {
			return serverHeader
		}
		return statusLine
	case 6379:
		_, _ = io.WriteString(conn, "PING\r\n")
	}
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return ""
	}
	cleaned := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return ' '
		}
		if r < 32 || r > 126 {
			return -1
		}
		return r
	}, string(buf[:n]))
	return strings.TrimSpace(cleaned)
}

func reverseDNS(ctx context.Context, ip string, timeout time.Duration) string {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(tctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

func readARPTable(ctx context.Context) map[string]string {
	out := make(map[string]string)
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/proc/net/arp"); err == nil {
			scanner := bufio.NewScanner(strings.NewReader(string(data)))
			first := true
			for scanner.Scan() {
				if first {
					first = false
					continue
				}
				fields := strings.Fields(scanner.Text())
				if len(fields) >= 4 && fields[3] != "00:00:00:00:00:00" {
					out[fields[0]] = strings.ToLower(fields[3])
				}
			}
			return out
		}
	}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rawOut, err := exec.CommandContext(tctx, "arp", "-a").Output()
	if err != nil {
		return out
	}
	scanner := bufio.NewScanner(strings.NewReader(string(rawOut)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		var ip, mac string
		for _, f := range fields {
			trimmed := strings.Trim(f, "()")
			if addr, err := netip.ParseAddr(trimmed); err == nil && addr.Is4() {
				ip = addr.String()
			}
			if (strings.Count(f, ":") == 5 || strings.Count(f, "-") == 5) && len(f) == 17 {
				mac = strings.ToLower(strings.ReplaceAll(f, "-", ":"))
			}
		}
		if ip != "" && mac != "" && mac != "ff:ff:ff:ff:ff:ff" && mac != "00:00:00:00:00:00" {
			out[ip] = mac
		}
	}
	return out
}

// ToBaselineSnapshot converts a network Result into a serializable Baseline.
func (r *Result) ToBaselineSnapshot() baseline.Baseline {
	hostname, _ := os.Hostname()
	snap := &baseline.NetworkSnapshot{
		CIDR:  r.CIDR,
		Hosts: make([]baseline.HostSnap, 0, len(r.Hosts)),
		UPnP:  make([]baseline.UPnPSnap, 0, len(r.UPnP)),
	}
	for _, h := range r.Hosts {
		ports := make([]int, 0, len(h.Ports))
		for _, p := range h.Ports {
			ports = append(ports, p.Port)
		}
		snap.Hosts = append(snap.Hosts, baseline.HostSnap{
			IP:       h.IP,
			Hostname: h.Hostname,
			MAC:      h.MAC,
			Vendor:   h.Vendor,
			Ports:    ports,
		})
	}
	for _, u := range r.UPnP {
		snap.UPnP = append(snap.UPnP, baseline.UPnPSnap{
			Gateway:        u.Gateway,
			Protocol:       u.Protocol,
			ExternalPort:   u.ExternalPort,
			InternalClient: u.InternalClient,
			InternalPort:   u.InternalPort,
			Description:    u.Description,
		})
	}
	return baseline.Baseline{
		Version:   "1",
		Mode:      "net",
		Hostname:  hostname,
		CreatedAt: r.ScannedAt,
		Network:   snap,
	}
}
