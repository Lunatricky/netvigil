//go:build windows

package local

import (
	"os"

	"netvigil/internal/score"
)

// ReadMOTW reads the NTFS Alternate Data Stream "<exePath>:Zone.Identifier" on Windows.
func ReadMOTW(exePath string) *score.MOTWInfo {
	if exePath == "" {
		return nil
	}
	data, err := os.ReadFile(exePath + ":Zone.Identifier")
	if err != nil || len(data) == 0 {
		return nil
	}
	return ParseZoneIdentifier(string(data))
}
