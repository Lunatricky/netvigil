//go:build linux

package local

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"netvigil/internal/rules"
	"netvigil/internal/score"
)

func collectPlatform(ctx context.Context, hasher *HashCache, skipHash bool, report func(int, string)) ([]rules.Process, []rules.Socket, []rules.Persistence, []string, error) {
	var warnings []string
	procs, inodeToPID, pidToName := readLinuxProcesses(hasher, skipHash)
	report(45, "Hashing binaries & checking package ownership")
	enrichLinuxPackages(ctx, procs)
	sockets := readLinuxSockets(inodeToPID, pidToName)
	report(75, "Checking persistence & threat feeds")
	persistence := readLinuxPersistence(hasher, skipHash)
	if os.Geteuid() != 0 {
		warnings = append(warnings, "Running without root privileges: some process executables and socket-to-PID mappings may be unreadable.")
	}
	return procs, sockets, persistence, warnings, nil
}

func readLinuxBootTime() int64 {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "btime ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, _ := strconv.ParseInt(fields[1], 10, 64)
				return v
			}
		}
	}
	return 0
}

func readLinuxProcesses(hasher *HashCache, skipHash bool) ([]rules.Process, map[string]int, map[int]string) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, nil, nil
	}
	bootTime := readLinuxBootTime()
	now := time.Now().UTC()
	uidCache := make(map[string]string)
	lookupUID := func(uid string) string {
		if uid == "" {
			return ""
		}
		if name, ok := uidCache[uid]; ok {
			return name
		}
		u, err := user.LookupId(uid)
		name := uid
		if err == nil && u.Username != "" {
			name = u.Username
		}
		uidCache[uid] = name
		return name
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
		name, ppid, startTicks := readProcStat(filepath.Join(pdir, "stat"))
		cmdline := readProcCmdline(filepath.Join(pdir, "cmdline"))
		exePath, _ := os.Readlink(filepath.Join(pdir, "exe"))
		exePath = strings.TrimSuffix(exePath, " (deleted)")
		cwd, _ := os.Readlink(filepath.Join(pdir, "cwd"))
		if name == "" && exePath != "" {
			name = filepath.Base(exePath)
		}
		pidToName[pid] = name

		uid := readProcUID(filepath.Join(pdir, "status"))
		username := lookupUID(uid)
		serviceName := readProcSystemdService(filepath.Join(pdir, "cgroup"))

		startTimeStr := ""
		uptimeStr := ""
		if bootTime > 0 && startTicks > 0 {
			// Linux USER_HZ is 100 on x86_64/arm64.
			startSec := bootTime + int64(startTicks/100)
			st := time.Unix(startSec, 0).UTC()
			startTimeStr = st.Format(time.RFC3339)
			if d := now.Sub(st); d >= 0 {
				uptimeStr = formatShortDuration(d)
			}
		}

		var fileSize int64
		fileMTime, fileCTime := "", ""
		if exePath != "" {
			if fi, err := os.Stat(exePath); err == nil && !fi.IsDir() {
				fileSize = fi.Size()
				fileMTime = fi.ModTime().UTC().Format(time.RFC3339)
				if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
					fileCTime = time.Unix(int64(sys.Ctim.Sec), int64(sys.Ctim.Nsec)).UTC().Format(time.RFC3339)
				}
			}
		}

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
			User:           username,
			ServiceName:    serviceName,
			StartTime:      startTimeStr,
			Uptime:         uptimeStr,
			FileMTime:      fileMTime,
			FileCTime:      fileCTime,
			FileSize:       fileSize,
			CWD:            cwd,
			SHA256:         sha,
			InStandardPath: score.IsStandardSystemPath(exePath),
		})
	}
	return procs, inodeToPID, pidToName
}

func formatShortDuration(d time.Duration) string {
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

func readProcStat(path string) (string, int, uint64) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", 0, 0
	}
	s := string(data)
	start := strings.IndexByte(s, '(')
	end := strings.LastIndexByte(s, ')')
	if start < 0 || end <= start || end+2 >= len(s) {
		return "", 0, 0
	}
	name := s[start+1 : end]
	rest := strings.Fields(s[end+2:])
	ppid := 0
	var startTicks uint64
	if len(rest) >= 2 {
		ppid, _ = strconv.Atoi(rest[1])
	}
	// Field 22 in /proc/pid/stat is index 19 in rest (since field 3 state is rest[0]).
	if len(rest) >= 20 {
		startTicks, _ = strconv.ParseUint(rest[19], 10, 64)
	}
	return name, ppid, startTicks
}

func readProcUID(statusPath string) string {
	f, err := os.Open(statusPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return fields[1]
			}
		}
	}
	return ""
}

func readProcSystemdService(cgroupPath string) string {
	data, err := os.ReadFile(cgroupPath)
	if err != nil {
		return ""
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := scanner.Text()
		for _, seg := range strings.Split(line, "/") {
			if strings.HasSuffix(seg, ".service") {
				return seg
			}
		}
	}
	return ""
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

	items = append(items, parseCronFile("/etc/crontab")...)
	if cronEntries, err := os.ReadDir("/etc/cron.d"); err == nil {
		for _, e := range cronEntries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			items = append(items, parseCronFile(filepath.Join("/etc/cron.d", e.Name()))...)
		}
	}

	items = append(items, parseSystemdDir("/etc/systemd/system", "systemd-system", hasher, skipHash)...)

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
