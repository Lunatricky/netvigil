//go:build windows

package ui

import "os"

// IsAdmin reports whether the process runs elevated: opening the raw physical
// drive only succeeds with an Administrator token.
func IsAdmin() bool {
	f, err := os.Open(`\\.\PHYSICALDRIVE0`)
	if err != nil {
		return false
	}
	f.Close()
	return true
}
