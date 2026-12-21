package local

import (
	"bufio"
	"strconv"
	"strings"

	"netvigil/internal/score"
)

var zoneNames = map[int]string{
	0: "Local Machine",
	1: "Local Intranet",
	2: "Trusted Sites",
	3: "Internet",
	4: "Restricted Sites",
}

// ParseZoneIdentifier parses the contents of a Windows NTFS :Zone.Identifier ADS stream.
func ParseZoneIdentifier(content string) *score.MOTWInfo {
	if strings.TrimSpace(content) == "" {
		return nil
	}
	info := &score.MOTWInfo{ZoneID: -1}
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "[") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])
		switch key {
		case "zoneid":
			if id, err := strconv.Atoi(val); err == nil {
				info.ZoneID = id
				if name, ok := zoneNames[id]; ok {
					info.ZoneName = name
				} else {
					info.ZoneName = "Zone " + val
				}
			}
		case "referrerurl":
			info.ReferrerURL = val
		case "hosturl":
			info.HostURL = val
		}
	}
	if info.ZoneID < 0 && info.ReferrerURL == "" && info.HostURL == "" {
		return nil
	}
	return info
}
