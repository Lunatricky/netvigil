//go:build linux

package local

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"netguard/internal/rules"
	"netguard/internal/score"
)

func collectPlatform(ctx context.Context, hasher *HashCache, skipHash bool) ([]rules.Process, []rules.Socket, []rules.Persistence, []string, error) {
	var warnings []string
	procs, inodeToPID, pidToName := readLinuxProcesses(hasher, skipHash)
	enrichLinuxPackages(ctx, procs)
	sockets := readLinuxSockets(inodeToPID, pidToName)
	persistence := readLinuxPersistence(hasher, skipHash)
	if os.Geteuid() != 0 {
		warnings = append(warnings, "Running without root privileges: some process executables and socket-to-PID mappings may be unreadable.")
	}
	return procs, sockets, persistence, warnings, nil
}

func readLinuxProcesses(hasher *HashCache, skipHash bool) ([]rules.Process, map[string]int, map[int]string) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, nil, nil
	}
	inodeToPID := make(map[string]int)
	pidToName := make(map[int]string)
	var procs []rules.Process

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		pdir := filepath.Join("/proc", e.Name())
		name, ppid := readProcStat(filepath.Join(pdir, "stat"))
		cmdline := readProcCmdline(filepath.Join(pdir, "cmdline"))
		exePath, _ := os.Readlink(filepath.Join(pdir, "exe"))
		exePath = strings.TrimSuffix(exePath, " (deleted)")
		if name == "" && exePath != "" {
			name = filepath.Base(exePath)
		}
		pidToName[pid] = name

		// Collect socket inodes owned by this PID.
		if fds, err := os.ReadDir(filepath.Join(pdir, "fd")); err == nil {
			for _, fd := range fds {
				target, err := os.Readlink(filepath.Join(pdir, "fd", fd.Name()))
				if err != nil {
					continue
				}
				if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
					inode := target[len("socket:[") : len(target)-1]
					inodeToPID[inode] = pid
				}
			}
		}

		sha := ""
		if !skipHash && exePath != "" {
			sha = hasher.SHA256(exePath)
		}

		procs = append(procs, rules.Process{
			PID:            pid,
			PPID:           ppid,
			Name:           name,
			ExePath:        exePath,
			CmdLine:        cmdline,
			SHA256:         sha,
			InStandardPath: score.IsStandardSystemPath(exePath),
		})
	}
	return procs, inodeToPID, pidToName
}

func readProcStat(path string) (string, int) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", 0
	}
	s := string(data)
	start := strings.IndexByte(s, '(')
	end := strings.LastIndexByte(s, ')')
	if start < 0 || end <= start || end+2 >= len(s) {
		return "", 0
	}
	name := s[start+1 : end]
	rest := strings.Fields(s[end+2:])
	ppid := 0
	if len(rest) >= 2 {
		ppid, _ = strconv.Atoi(rest[1])
	}
	return name, ppid
}

func readProcCmdline(path string) string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return ""
	}
	parts := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
	return strings.Join(parts, " ")
}

func enrichLinuxPackages(ctx context.Context, procs []rules.Process) {
	// Collect unique executable paths to query in one batched dpkg/rpm invocation.
	unique := make([]string, 0)
	seen := make(map[string]bool)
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

	pkgByPath := make(map[string]string)
	tctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	if dpkgPath, err := exec.LookPath("dpkg"); err == nil {
		args := append([]string{"-S"}, unique...)
		cmd := exec.CommandContext(tctx, dpkgPath, args...)
		out, _ := cmd.Output()
		scanner := bufio.NewScanner(strings.NewReader(string(out)))
		for scanner.Scan() {
			line := scanner.Text()
			idx := strings.Index(line, ": ")
			if idx > 0 {
				pkg := strings.TrimSpace(line[:idx])
				p := strings.TrimSpace(line[idx+2:])
				pkgByPath[p] = pkg
			}
		}
	} else if rpmPath, err := exec.LookPath("rpm"); err == nil {
		args := append([]string{"-qf", "--qf", "%{NAME}\n"}, unique...)
		cmd := exec.CommandContext(tctx, rpmPath, args...)
		out, _ := cmd.Output()
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		for i := 0; i < len(lines) && i < len(unique); i++ {
			if !strings.Contains(lines[i], "not owned") {
				pkgByPath[unique[i]] = strings.TrimSpace(lines[i])
			}
		}
	}

	for i := range procs {
		if pkg, ok := pkgByPath[procs[i].ExePath]; ok {
			procs[i].PackageOwner = pkg
		}
	}
}

func readLinuxSockets(inodeToPID map[string]int, pidToName map[int]string) []rules.Socket {
	files := []struct {
		path  string
		proto string
	}{
		{"/proc/net/tcp", "tcp"},
		{"/proc/net/tcp6", "tcp6"},
		{"/proc/net/udp", "udp"},
		{"/proc/net/udp6", "udp6"},
	}
	var all []rules.Socket
	for _, f := range files {
		file, err := os.Open(f.path)
		if err != nil {
			continue
		}
		entries := ParseProcNet(file, f.proto)
		file.Close()
		all = append(all, MapInodesToSockets(entries, inodeToPID, pidToName)...)
	}
	return all
}

func readLinuxPersistence(hasher *HashCache, skipHash bool) []rules.Persistence {
	var items []rules.Persistence

	// 1. /etc/crontab and /etc/cron.d/*
	items = append(items, parseCronFile("/etc/crontab")...)
	if cronEntries, err := os.ReadDir("/etc/cron.d"); err == nil {
		for _, e := range cronEntries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			items = append(items, parseCronFile(filepath.Join("/etc/cron.d", e.Name()))...)
		}
	}

	// 2. /etc/systemd/system/*.service
	items = append(items, parseSystemdDir("/etc/systemd/system", "systemd-system", hasher, skipHash)...)

	// 3. User systemd and XDG autostart
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		items = append(items, parseSystemdDir(filepath.Join(home, ".config", "systemd", "user"), "systemd-user", hasher, skipHash)...)
		items = append(items, parseAutostartDir(filepath.Join(home, ".config", "autostart"), hasher, skipHash)...)
	}

	return items
}

func parseCronFile(path string) []rules.Persistence {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var items []rules.Persistence
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Skip environment variable assignments like PATH=...
		if !strings.HasPrefix(line, "@") && strings.Contains(strings.Fields(line)[0], "=") {
			continue
		}
		fields := strings.Fields(line)
		cmd := line
		if strings.HasPrefix(line, "@") && len(fields) >= 3 {
			cmd = strings.Join(fields[2:], " ")
		} else if len(fields) >= 7 {
			cmd = strings.Join(fields[6:], " ")
		}
		items = append(items, rules.Persistence{
			Kind:    "cron",
			Name:    filepath.Base(path),
			Source:  path,
			Command: cmd,
		})
	}
	return items
}

func parseSystemdDir(dir, kind string, hasher *HashCache, skipHash bool) []rules.Persistence {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var items []rules.Persistence
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".service") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if strings.HasPrefix(line, "ExecStart=") {
				cmd := strings.TrimSpace(strings.TrimPrefix(line, "ExecStart="))
				exe := extractFirstExe(cmd)
				sha := ""
				if !skipHash && exe != "" {
					sha = hasher.SHA256(exe)
				}
				items = append(items, rules.Persistence{
					Kind:    kind,
					Name:    e.Name(),
					Source:  p,
					Command: cmd,
					ExePath: exe,
					SHA256:  sha,
				})
			}
		}
		f.Close()
	}
	return items
}

func parseAutostartDir(dir string, hasher *HashCache, skipHash bool) []rules.Persistence {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var items []rules.Persistence
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".desktop") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if strings.HasPrefix(line, "Exec=") {
				cmd := strings.TrimSpace(strings.TrimPrefix(line, "Exec="))
				exe := extractFirstExe(cmd)
				sha := ""
				if !skipHash && exe != "" {
					sha = hasher.SHA256(exe)
				}
				items = append(items, rules.Persistence{
					Kind:    "autostart",
					Name:    e.Name(),
					Source:  p,
					Command: cmd,
					ExePath: exe,
					SHA256:  sha,
				})
			}
		}
		f.Close()
	}
	return items
}

func extractFirstExe(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	cmd = strings.TrimLeft(cmd, "-+@!")
	if cmd == "" {
		return ""
	}
	if strings.HasPrefix(cmd, `"`) {
		if end := strings.Index(cmd[1:], `"`); end > 0 {
			return cmd[1 : end+1]
		}
	}
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}
