//go:build linux

package oscontrols

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

var linuxUnits = map[string][]string{
	"ssh":   {"ssh", "sshd"},
	"avahi": {"avahi-daemon"},
	"cups":  {"cups"},
	"samba": {"smbd"},
}

func inspectSystemdUnit(ctx context.Context, units []string) (unit, status, detail string) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return units[0], StatusUnknown, "systemctl not available on this host"
	}
	for _, u := range units {
		tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		out, _ := exec.CommandContext(tctx, "systemctl", "show", "-p", "LoadState,ActiveState,UnitFileState", u).Output()
		cancel()
		kv := map[string]string{}
		for _, line := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				kv[k] = v
			}
		}
		load := kv["LoadState"]
		active := kv["ActiveState"]
		uf := kv["UnitFileState"]
		if load == "loaded" {
			st := StatusDisabled
			if active == "active" || active == "activating" || uf == "enabled" {
				st = StatusEnabled
			}
			return u, st, fmt.Sprintf("systemd %s: %s (%s)", u, active, uf)
		}
	}
	return units[0], StatusNotInstalled, "service not installed"
}

// ListControls inspects common Linux network services via systemctl.
func ListControls(ctx context.Context) ([]Control, error) {
	out := make([]Control, 0, len(linuxSpecs))
	for _, sp := range linuxSpecs {
		_, st, detail := inspectSystemdUnit(ctx, linuxUnits[sp.ID])
		out = append(out, Control{
			ID:         sp.ID,
			Title:      sp.Title,
			Ports:      sp.Ports,
			Status:     st,
			Summary:    sp.Summary,
			Impact:     sp.Impact,
			Detail:     detail,
			DisableCmd: sp.DisableCmd,
			EnableCmd:  sp.EnableCmd,
			Platform:   "linux",
		})
	}
	return out, nil
}

func togglePlatform(ctx context.Context, id string, enable bool) error {
	units, ok := linuxUnits[id]
	if !ok {
		return fmt.Errorf("unknown Linux control %q", id)
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemctl not available on this Linux host")
	}
	unit, st, _ := inspectSystemdUnit(ctx, units)
	if st == StatusNotInstalled {
		return fmt.Errorf("service %q is not installed", unit)
	}
	action := "disable"
	if enable {
		action = "enable"
	}
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, "systemctl", action, "--now", unit).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s --now %s failed (root required): %s", action, unit, strings.TrimSpace(string(out)))
	}
	return nil
}

func openSettingsPlatform(uri string) error {
	return errors.New("Open OS Settings is only supported on Windows desktop")
}

func revertFirewallBlockPlatform(ctx context.Context, targetID string) error {
	proto, port, err := ParseFirewallTarget(targetID)
	if err != nil {
		return err
	}
	tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := exec.LookPath("ufw"); err == nil {
		spec := fmt.Sprintf("%d/%s", port, proto)
		out, err := exec.CommandContext(tctx, "ufw", "delete", "deny", spec).CombinedOutput()
		if err != nil {
			return fmt.Errorf("ufw delete deny %s failed (root required): %s", spec, strings.TrimSpace(string(out)))
		}
		return nil
	}
	out, err := exec.CommandContext(tctx, "iptables", "-D", "INPUT", "-p", proto, "--dport", strconv.Itoa(port), "-j", "DROP").CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables delete failed (root required): %s", strings.TrimSpace(string(out)))
	}
	return nil
}
