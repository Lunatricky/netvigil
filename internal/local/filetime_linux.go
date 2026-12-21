//go:build linux

package local

import (
	"os"
	"syscall"
	"time"
)

// fileCreated returns the best available "created" time (inode change time on Linux).
func fileCreated(fi os.FileInfo) time.Time {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
	}
	return fi.ModTime()
}
