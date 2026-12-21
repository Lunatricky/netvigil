package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"netvigil/internal/allowlist"
	"netvigil/internal/baseline"
	"netvigil/internal/intel"
	"netvigil/internal/local"
	"netvigil/internal/network"
	"netvigil/internal/report"
	"netvigil/internal/score"
	"netvigil/internal/ui"
	"netvigil/internal/watchdog"
)

const version = "1.4.0"

func defaultDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".netvigil"
	}
	return filepath.Join(home, ".netvigil")
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	sub := strings.ToLower(os.Args[1])
	args := os.Args[2:]

	var err error
	switch sub {
	case "local":
		err = runLocal(args)
	case "net":
		err = runNet(args)
	case "ui":
		err = runUI(args)
	case "watch":
		err = runWatch(args)
	case "update":
		err = runUpdate(args)
	case "baseline":
		err = runBaseline(args)
	case "allow":
		err = runAllow(args)
	case "trust-dir":
		err = runTrustDir(args)
	case "version", "-v", "--version":
		runVersion(args)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand: %q\n\n", sub)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Printf(`netvigil v%s — Cross-platform local & LAN/NAT security auditor + watchdog

Usage:
  netvigil local     [flags]   Per-machine process, socket, persistence & provenance audit
  netvigil net       [flags]   LAN/NAT host discovery, port scan, OUI vendor, banners & UPnP check
  netvigil ui        [flags]   Launch local loopback web dashboard (http://127.0.0.1:7420)
  netvigil watch     [flags]   Run periodic or one-shot watchdog monitoring with alerts.jsonl
  netvigil update    [flags]   Download and cache free threat-intelligence feeds
  netvigil baseline  show <path>
  netvigil allow     <add|list|remove> [flags]   Pin exact SHA-256 + path allowlist entries
  netvigil trust-dir <add|list|remove> [flags]   Manage trusted dev folders
  netvigil version   [flags]   Show version, build target, and data directory

Run "netvigil <subcommand> --help" for detailed flags.
`, version)
}

func runVersion(args []string) {
	fs := flag.NewFlagSet("version", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "Directory for cached intel and allowlist")
	_ = fs.Parse(args)
	fmt.Printf("netvigil %s (%s/%s, %s)\n", version, runtime.GOOS, runtime.GOARCH, runtime.Version())
	fmt.Printf("data-dir: %s\n", *dataDir)
}

func runUI(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:7420", "Loopback listen address (127.0.0.1, ::1, or localhost only)")
	noOpen := fs.Bool("no-open", false, "Do not automatically open the browser")
	cidr := fs.String("cidr", "", "Optional default LAN CIDR for network scans")
	dataDir := fs.String("data-dir", defaultDataDir(), "Directory for cached intel, allowlist, and alerts")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv, err := ui.NewServer(ctx, ui.Options{
		Addr:    *addr,
		DataDir: *dataDir,
		CIDR:    *cidr,
		Version: version,
	})
	if err != nil {
		return err
	}

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	url := "http://" + *addr + "/"
	fmt.Printf("netvigil UI v%s listening on %s (loopback-only, CSRF-protected)\n", version, url)
	fmt.Println("Press Ctrl+C to stop.")
	if !*noOpen {
		go func() {
			time.Sleep(250 * time.Millisecond)
			ui.OpenBrowser(url)
		}()
	}

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		srv.StopWatchdog()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutCtx)
	case err := <-errCh:
		srv.StopWatchdog()
		return err
	}
}

func runWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "Directory for baselines, intel, allowlist, and alerts.jsonl")
	interval := fs.Duration("interval", 15*time.Minute, "Check interval (minimum 1m)")
	mode := fs.String("mode", "both", "Scan mode: both, local, or net")
	cidr := fs.String("cidr", "", "Optional LAN CIDR for network checks")
	once := fs.Bool("once", false, "Run one check and exit")
	notify := fs.Bool("notify", false, "Send best-effort desktop notifications on new alerts")
	webhook := fs.String("webhook", "", "Optional webhook URL for JSON POST on new alerts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *interval < time.Minute {
		return errors.New("--interval must be at least 1m")
	}
	m := strings.ToLower(strings.TrimSpace(*mode))
	if m != "both" && m != "local" && m != "net" {
		return fmt.Errorf("invalid --mode %q (expected both, local, or net)", *mode)
	}

	eng := watchdog.NewEngine(watchdog.Config{
		DataDir:    *dataDir,
		Interval:   *interval,
		Mode:       m,
		CIDR:       *cidr,
		Notify:     *notify,
		WebhookURL: *webhook,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	printTick := func(tr watchdog.TickResult) {
		fmt.Printf("[%s] Watchdog tick: new_alerts=%d suppressed=%d max_risk=%d initialized=%v\n",
			tr.RanAt.Format(time.RFC3339), len(tr.NewAlerts), tr.Suppressed, tr.RiskScore, tr.Initialized)
		for _, a := range tr.NewAlerts {
			fmt.Printf("  [%s] (%s) %s — %s\n", a.Severity, a.Category, a.Title, a.Summary)
		}
		for _, w := range tr.Warnings {
			fmt.Printf("  ! %s\n", w)
		}
	}

	if *once {
		tr, err := eng.RunOnce(ctx)
		if err != nil {
			return err
		}
		printTick(tr)
		return nil
	}

	fmt.Printf("netvigil watch v%s started (mode=%s, interval=%s, alerts=%s)\n",
		version, m, *interval, watchdog.AlertsPath(*dataDir))
	fmt.Println("Press Ctrl+C to stop.")

	tr, err := eng.RunOnce(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Watchdog tick error: %v\n", err)
	} else {
		printTick(tr)
	}

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			fmt.Println("Watchdog stopped.")
			return nil
		case <-ticker.C:
			tr, err := eng.RunOnce(ctx)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Watchdog tick error: %v\n", err)
			} else {
				printTick(tr)
			}
		}
	}
}

func runUpdate(args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "Directory for cached threat intel")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	fmt.Printf("Updating threat-intel feeds in %s ...\n", intel.IntelDir(*dataDir))
	meta, err := intel.Update(ctx, *dataDir, nil, nil)
	for _, f := range meta.Feeds {
		if f.Error != "" {
			fmt.Printf("  [FAIL] %-32s (%s) — %s\n", f.Name, f.Kind, f.Error)
		} else {
			fmt.Printf("  [OK]   %-32s (%s) — %d entries\n", f.Name, f.Kind, f.Entries)
		}
	}
	if err != nil {
		return err
	}
	fmt.Printf("Metadata written: %s\n", filepath.Join(intel.IntelDir(*dataDir), "metadata.json"))
	return nil
}

func runLocal(args []string) error {
	fs := flag.NewFlagSet("local", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "Directory for cached intel and allowlist")
	vtKey := fs.String("vt-key", os.Getenv("NETVIGIL_VT_API_KEY"), "Optional VirusTotal v3 API key (hash-only lookup)")
	vtLimit := fs.Int("vt-limit", 4, "Maximum unknown Medium/High hashes to query on VirusTotal")
	skipHash := fs.Bool("skip-hash", false, "Skip SHA-256 hashing of executables (faster, less thorough)")
	saveBase := fs.String("save-baseline", "", "Save a baseline snapshot to this path")
	diffBase := fs.String("diff-baseline", "", "Compare current state against a saved baseline file")
	jsonOut := fs.String("json", "", "Write JSON report to this path")
	htmlOut := fs.String("html", "", "Write self-contained HTML report to this path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	db, err := intel.Load(*dataDir)
	if err != nil {
		return fmt.Errorf("load threat intel: %w", err)
	}
	al, err := allowlist.Load(*dataDir)
	if err != nil {
		return fmt.Errorf("load allowlist: %w", err)
	}
	trustedDirs := al.TrustedDirPaths()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	res, err := local.Run(ctx, local.Options{
		VTAPIKey:    *vtKey,
		VTLimit:     *vtLimit,
		SkipHash:    *skipHash,
		TrustedDirs: trustedDirs,
		ResolveDNS:  true,
	}, db)
	if err != nil {
		return err
	}

	ips, cidrs, hashes := db.TotalIndicators()
	if ips+cidrs+hashes == 0 {
		res.Warnings = append(res.Warnings, "No threat-intel cache loaded. Run \"netvigil update\" to download IP/CIDR/hash feeds.")
	}

	findings := append([]score.Finding(nil), res.Findings...)
	currBase := res.ToBaselineSnapshot()

	if *diffBase != "" {
		prev, err := baseline.Load(*diffBase)
		if err != nil {
			return fmt.Errorf("load baseline %s: %w", *diffBase, err)
		}
		if prev.Local == nil {
			return fmt.Errorf("baseline %s does not contain a local snapshot (mode=%s)", *diffBase, prev.Mode)
		}
		diffFindings := baseline.DiffLocalWithTrustedDirs(*prev.Local, *currBase.Local, trustedDirs)
		findings = append(findings, diffFindings...)
	}

	if *saveBase != "" {
		if err := baseline.Save(*saveBase, currBase); err != nil {
			return fmt.Errorf("save baseline: %w", err)
		}
		fmt.Printf("Saved local baseline to %s\n", *saveBase)
	}

	al.Apply(findings)

	stats := map[string]int{
		"processes":    len(res.Processes),
		"sockets":      len(res.Sockets),
		"persistence":  len(res.Persistence),
		"intel_ips":    ips,
		"intel_cidrs":  cidrs,
		"intel_hashes": hashes,
	}
	rpt := report.Build(version, "local", res.Hostname, res.Hostname, findings, res.Warnings, stats)
	report.WriteTerminal(os.Stdout, rpt)

	if *jsonOut != "" {
		if err := report.WriteJSON(*jsonOut, rpt); err != nil {
			return fmt.Errorf("write JSON report: %w", err)
		}
		fmt.Printf("JSON report written to %s\n", *jsonOut)
	}
	if *htmlOut != "" {
		if err := report.WriteHTML(*htmlOut, rpt); err != nil {
			return fmt.Errorf("write HTML report: %w", err)
		}
		fmt.Printf("HTML report written to %s\n", *htmlOut)
	}
	return nil
}

func runNet(args []string) error {
	fs := flag.NewFlagSet("net", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "Directory for allowlist")
	cidr := fs.String("cidr", "", "Target IPv4 CIDR (auto-detects local private subnet if empty)")
	force := fs.Bool("force", false, "Allow scanning CIDRs larger than /20")
	ports := fs.String("ports", "top", "Ports to scan: top, common, or list/ranges (e.g. 22,80,8000-8010)")
	concurrency := fs.Int("concurrency", 64, "Max concurrent network probes")
	timeout := fs.Duration("timeout", 700*time.Millisecond, "Per-probe TCP timeout")
	skipUPnP := fs.Bool("skip-upnp", false, "Skip UPnP IGD gateway port-forward check")
	saveBase := fs.String("save-baseline", "", "Save a network baseline snapshot to this path")
	diffBase := fs.String("diff-baseline", "", "Compare current LAN state against a saved baseline file")
	jsonOut := fs.String("json", "", "Write JSON report to this path")
	htmlOut := fs.String("html", "", "Write self-contained HTML report to this path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	al, err := allowlist.Load(*dataDir)
	if err != nil {
		return fmt.Errorf("load allowlist: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	res, err := network.Run(ctx, network.Options{
		CIDR:        *cidr,
		Force:       *force,
		PortsSpec:   *ports,
		Concurrency: *concurrency,
		Timeout:     *timeout,
		SkipUPnP:    *skipUPnP,
	})
	if err != nil {
		return err
	}

	findings := append([]score.Finding(nil), res.Findings...)
	currBase := res.ToBaselineSnapshot()

	if *diffBase != "" {
		prev, err := baseline.Load(*diffBase)
		if err != nil {
			return fmt.Errorf("load baseline %s: %w", *diffBase, err)
		}
		if prev.Network == nil {
			return fmt.Errorf("baseline %s does not contain a network snapshot (mode=%s)", *diffBase, prev.Mode)
		}
		diffFindings := baseline.DiffNetwork(*prev.Network, *currBase.Network)
		findings = append(findings, diffFindings...)
	}

	if *saveBase != "" {
		if err := baseline.Save(*saveBase, currBase); err != nil {
			return fmt.Errorf("save baseline: %w", err)
		}
		fmt.Printf("Saved network baseline to %s\n", *saveBase)
	}

	al.Apply(findings)

	openPortCount := 0
	for _, h := range res.Hosts {
		openPortCount += len(h.Ports)
	}
	hostname, _ := os.Hostname()
	stats := map[string]int{
		"hosts":      len(res.Hosts),
		"open_ports": openPortCount,
		"upnp_rules": len(res.UPnP),
	}
	rpt := report.Build(version, "net", res.CIDR, hostname, findings, res.Warnings, stats)
	report.WriteTerminal(os.Stdout, rpt)

	if len(res.Hosts) > 0 {
		fmt.Println("\nDiscovered Hosts:")
		for _, h := range res.Hosts {
			name := h.Hostname
			if name == "" {
				name = "-"
			}
			mac := h.MAC
			if mac == "" {
				mac = "-"
			}
			vendor := h.Vendor
			if vendor == "" {
				vendor = "-"
			}
			var portStrs []string
			for _, p := range h.Ports {
				if p.Banner != "" {
					portStrs = append(portStrs, fmt.Sprintf("%d/%s (%s)", p.Port, p.Service, p.Banner))
				} else {
					portStrs = append(portStrs, fmt.Sprintf("%d/%s", p.Port, p.Service))
				}
			}
			fmt.Printf("  %-15s  %-22s  %-17s  %-18s  ports: %s\n", h.IP, name, mac, vendor, strings.Join(portStrs, ", "))
		}
	}

	if *jsonOut != "" {
		if err := report.WriteJSON(*jsonOut, rpt); err != nil {
			return fmt.Errorf("write JSON report: %w", err)
		}
		fmt.Printf("JSON report written to %s\n", *jsonOut)
	}
	if *htmlOut != "" {
		if err := report.WriteHTML(*htmlOut, rpt); err != nil {
			return fmt.Errorf("write HTML report: %w", err)
		}
		fmt.Printf("HTML report written to %s\n", *htmlOut)
	}
	return nil
}

func runBaseline(args []string) error {
	if len(args) < 2 || strings.ToLower(args[0]) != "show" {
		return errors.New("usage: netvigil baseline show <path>")
	}
	b, err := baseline.Load(args[1])
	if err != nil {
		return err
	}
	fmt.Print(baseline.FormatSummary(b))
	return nil
}

func runAllow(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: netvigil allow <add|list|remove> [flags]")
	}
	action := strings.ToLower(args[0])
	rest := args[1:]

	switch action {
	case "add":
		fs := flag.NewFlagSet("allow add", flag.ContinueOnError)
		dataDir := fs.String("data-dir", defaultDataDir(), "Directory for allowlist")
		sha := fs.String("sha256", "", "Required 64-char SHA-256 hex digest")
		execPath := fs.String("path", "", "Required full executable path (filename-only is rejected)")
		signer := fs.String("signer", "", "Optional expected code-signing publisher")
		note := fs.String("note", "", "Optional reason for allowlisting")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		store, err := allowlist.Load(*dataDir)
		if err != nil {
			return err
		}
		entry, err := store.Add(*sha, *execPath, *signer, *note)
		if err != nil {
			return err
		}
		if err := store.Save(*dataDir); err != nil {
			return err
		}
		fmt.Printf("Added allowlist entry %s\n  sha256: %s\n  path:   %s\n", entry.ID, entry.SHA256, entry.Path)
		return nil

	case "list":
		fs := flag.NewFlagSet("allow list", flag.ContinueOnError)
		dataDir := fs.String("data-dir", defaultDataDir(), "Directory for allowlist")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		store, err := allowlist.Load(*dataDir)
		if err != nil {
			return err
		}
		if len(store.Entries) == 0 {
			fmt.Println("Allowlist is empty.")
			return nil
		}
		for _, e := range store.Entries {
			fmt.Printf("%s  path=%s  sha256=%s", e.ID, e.Path, e.SHA256[:16]+"...")
			if e.Signer != "" {
				fmt.Printf("  signer=%q", e.Signer)
			}
			if e.Note != "" {
				fmt.Printf("  note=%q", e.Note)
			}
			fmt.Println()
		}
		return nil

	case "remove":
		fs := flag.NewFlagSet("allow remove", flag.ContinueOnError)
		dataDir := fs.String("data-dir", defaultDataDir(), "Directory for allowlist")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: netvigil allow remove [--data-dir <dir>] <id>")
		}
		id := fs.Arg(0)
		store, err := allowlist.Load(*dataDir)
		if err != nil {
			return err
		}
		if !store.Remove(id) {
			return fmt.Errorf("allowlist entry %q not found", id)
		}
		if err := store.Save(*dataDir); err != nil {
			return err
		}
		fmt.Printf("Removed allowlist entry %s\n", id)
		return nil

	default:
		return fmt.Errorf("unknown allow subcommand %q (expected add, list, or remove)", action)
	}
}

func runTrustDir(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: netvigil trust-dir <add|list|remove> [flags]")
	}
	action := strings.ToLower(args[0])
	rest := args[1:]

	switch action {
	case "add":
		fs := flag.NewFlagSet("trust-dir add", flag.ContinueOnError)
		dataDir := fs.String("data-dir", defaultDataDir(), "Directory for allowlist")
		reason := fs.String("reason", "", "Optional reason for trusting this dev directory")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: netvigil trust-dir add [--reason \"...\"] <path>")
		}
		dirPath := fs.Arg(0)
		store, err := allowlist.Load(*dataDir)
		if err != nil {
			return err
		}
		td, err := store.AddTrustedDir(dirPath, *reason)
		if err != nil {
			return err
		}
		if err := store.Save(*dataDir); err != nil {
			return err
		}
		fmt.Printf("Added trusted dev directory: %s\n", td.Path)
		return nil

	case "list":
		fs := flag.NewFlagSet("trust-dir list", flag.ContinueOnError)
		dataDir := fs.String("data-dir", defaultDataDir(), "Directory for allowlist")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		store, err := allowlist.Load(*dataDir)
		if err != nil {
			return err
		}
		if len(store.TrustedDirs) == 0 {
			fmt.Println("No trusted dev directories configured.")
			return nil
		}
		for _, td := range store.TrustedDirs {
			fmt.Printf("%s", td.Path)
			if td.Reason != "" {
				fmt.Printf("  (%s)", td.Reason)
			}
			fmt.Println()
		}
		return nil

	case "remove":
		fs := flag.NewFlagSet("trust-dir remove", flag.ContinueOnError)
		dataDir := fs.String("data-dir", defaultDataDir(), "Directory for allowlist")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: netvigil trust-dir remove <path>")
		}
		store, err := allowlist.Load(*dataDir)
		if err != nil {
			return err
		}
		if !store.RemoveTrustedDir(fs.Arg(0)) {
			return fmt.Errorf("trusted dev directory %q not found", fs.Arg(0))
		}
		if err := store.Save(*dataDir); err != nil {
			return err
		}
		fmt.Printf("Removed trusted dev directory: %s\n", fs.Arg(0))
		return nil

	default:
		return fmt.Errorf("unknown trust-dir subcommand %q (expected add, list, or remove)", action)
	}
}
