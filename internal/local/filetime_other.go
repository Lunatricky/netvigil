//go:build !linux && !windows

package local

import (
	"os"
	"time"
)

func fileCreated(fi os.FileInfo) time.Time { return fi.ModTime() }
