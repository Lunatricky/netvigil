//go:build !windows

package local

import "netvigil/internal/score"

// ReadMOTW is a no-op on non-Windows platforms.
func ReadMOTW(exePath string) *score.MOTWInfo {
	return nil
}
