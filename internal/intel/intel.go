package intel

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FeedSpec defines a remote threat-intelligence feed.
type FeedSpec struct {
	Name     string
	Kind     string // "ip", "cidr", "sha256"
	URL      string
	FileName string
}

// DefaultFeeds lists the free, maintained threat-intel feeds used by netvigil update.
func DefaultFeeds() []FeedSpec {
	return []FeedSpec{
		{
			Name:     "abuse.ch Feodo Tracker",
			Kind:     "ip",
			URL:      "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
			FileName: "feodo_ips.txt",
		},
		{
			Name:     "Spamhaus DROP",
			Kind:     "cidr",
			URL:      "https://www.spamhaus.org/drop/drop.txt",
			FileName: "spamhaus_drop.txt",
		},
		{
			Name:     "abuse.ch MalwareBazaar SHA-256",
			Kind:     "sha256",
			URL:      "https://bazaar.abuse.ch/export/txt/sha256/recent/",
			FileName: "malwarebazaar_sha256.txt",
		},
	}
}

// FeedStatus records update status for one feed.
type FeedStatus struct {
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	URL       string    `json:"url"`
	FileName  string    `json:"file_name"`
	Entries   int       `json:"entries"`
	UpdatedAt time.Time `json:"updated_at"`
	Error     string    `json:"error,omitempty"`
}

// Metadata describes the cached threat-intel directory state.
type Metadata struct {
	LastUpdate time.Time    `json:"last_update"`
	Feeds      []FeedStatus `json:"feeds"`
}

type cidrEntry struct {
	prefix netip.Prefix
	feed   string
	raw    string
}

// Database holds loaded threat-intel indicators in memory for fast lookups.
type Database struct {
	IPs      map[netip.Addr]string // ip -> feed name
	CIDRs    []cidrEntry
	Hashes   map[string]string // lowercase sha256 -> feed name
	Metadata Metadata
}

// NewDatabase returns an empty threat-intel Database.
func NewDatabase() *Database {
	return &Database{
		IPs:    make(map[netip.Addr]string),
		Hashes: make(map[string]string),
	}
}

// IntelDir returns the intel subdirectory inside dataDir.
func IntelDir(dataDir string) string {
	return filepath.Join(dataDir, "intel")
}

// Update downloads all feeds into dataDir/intel/ atomically, tolerating partial failures.
func Update(ctx context.Context, dataDir string, feeds []FeedSpec, client *http.Client) (Metadata, error) {
	return UpdateWithProgress(ctx, dataDir, feeds, client, nil)
}

// UpdateWithProgress is Update with an optional per-feed progress callback.
func UpdateWithProgress(ctx context.Context, dataDir string, feeds []FeedSpec, client *http.Client, progress func(percent int, stage string)) (Metadata, error) {
	if len(feeds) == 0 {
		feeds = DefaultFeeds()
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	dir := IntelDir(dataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Metadata{}, fmt.Errorf("create intel dir: %w", err)
	}

	// Load existing metadata so failed feeds can preserve prior timestamps/counts.
	prevByFile := make(map[string]FeedStatus)
	if existing, err := LoadMetadata(dataDir); err == nil {
		for _, f := range existing.Feeds {
			prevByFile[f.FileName] = f
		}
	}

	meta := Metadata{
		LastUpdate: time.Now().UTC(),
		Feeds:      make([]FeedStatus, 0, len(feeds)),
	}
	succeeded := 0

	for i, spec := range feeds {
		if progress != nil {
			progress(5+(i*90)/len(feeds), fmt.Sprintf("Fetching %s (%d/%d)", spec.Name, i+1, len(feeds)))
		}
		st := FeedStatus{
			Name:     spec.Name,
			Kind:     spec.Kind,
			URL:      spec.URL,
			FileName: spec.FileName,
		}
		body, err := fetchFeed(ctx, client, spec.URL)
		if err != nil {
			if prev, ok := prevByFile[spec.FileName]; ok {
				st.Entries = prev.Entries
				st.UpdatedAt = prev.UpdatedAt
			}
			st.Error = err.Error()
			meta.Feeds = append(meta.Feeds, st)
			continue
		}

		count := countFeedEntries(spec.Kind, body)
		dest := filepath.Join(dir, spec.FileName)
		if err := atomicWriteFile(dest, body, 0o600); err != nil {
			st.Error = fmt.Sprintf("write cache: %v", err)
			meta.Feeds = append(meta.Feeds, st)
			continue
		}
		st.Entries = count
		st.UpdatedAt = time.Now().UTC()
		meta.Feeds = append(meta.Feeds, st)
		succeeded++
	}

	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return meta, err
	}
	if err := atomicWriteFile(filepath.Join(dir, "metadata.json"), metaBytes, 0o600); err != nil {
		return meta, fmt.Errorf("write metadata.json: %w", err)
	}
	if succeeded == 0 {
		return meta, errors.New("all threat-intel feeds failed to update")
	}
	return meta, nil
}

func fetchFeed(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "netvigil/1.0 (+https://github.com/Lunatricky/netvigil)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// Cap feed size at 32 MiB to prevent runaway memory use.
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, err
	}
	return data, nil
}

func atomicWriteFile(dest string, data []byte, perm os.FileMode) error {
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}

// LoadMetadata reads metadata.json from dataDir/intel/.
func LoadMetadata(dataDir string) (Metadata, error) {
	p := filepath.Join(IntelDir(dataDir), "metadata.json")
	data, err := os.ReadFile(p)
	if err != nil {
		return Metadata{}, err
	}
	var m Metadata
	if err := json.Unmarshal(data, &m); err != nil {
		return Metadata{}, err
	}
	return m, nil
}

// Load reads cached threat-intel files from dataDir/intel/ into memory.
// If no cache exists yet, it returns an empty Database with no error.
func Load(dataDir string) (*Database, error) {
	db := NewDatabase()
	dir := IntelDir(dataDir)
	if meta, err := LoadMetadata(dataDir); err == nil {
		db.Metadata = meta
	}

	feeds := DefaultFeeds()
	for _, spec := range feeds {
		p := filepath.Join(dir, spec.FileName)
		data, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return db, err
		}
		db.ParseFeed(spec.Kind, spec.Name, data)
	}
	return db, nil
}

// ParseFeed parses raw feed bytes into the Database.
func (db *Database) ParseFeed(kind, feedName string, data []byte) int {
	added := 0
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// Strip trailing comments (Spamhaus DROP uses "; SBL..." after CIDR).
		if idx := strings.IndexAny(line, ";#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		switch kind {
		case "ip":
			// Support bare IP or CSV first column.
			token := strings.TrimSpace(strings.Split(line, ",")[0])
			if addr, err := netip.ParseAddr(token); err == nil {
				db.IPs[addr.Unmap()] = feedName
				added++
			}
		case "cidr":
			token := strings.Fields(line)[0]
			if pref, err := netip.ParsePrefix(token); err == nil {
				db.CIDRs = append(db.CIDRs, cidrEntry{
					prefix: pref.Masked(),
					feed:   feedName,
					raw:    pref.Masked().String(),
				})
				added++
			} else if addr, err := netip.ParseAddr(token); err == nil {
				db.IPs[addr.Unmap()] = feedName
				added++
			}
		case "sha256":
			token := strings.ToLower(strings.Fields(line)[0])
			if isValidSHA256(token) {
				db.Hashes[token] = feedName
				added++
			}
		}
	}
	return added
}

func countFeedEntries(kind string, data []byte) int {
	tmp := NewDatabase()
	return tmp.ParseFeed(kind, "count", data)
}

func isValidSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// MatchIP checks whether ipStr matches a known-bad IP or CIDR in the Database.
func (db *Database) MatchIP(ipStr string) (bool, string, string) {
	if db == nil {
		return false, "", ""
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false, "", ""
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
		return false, "", ""
	}
	if feed, ok := db.IPs[addr]; ok {
		return true, feed, addr.String()
	}
	for _, c := range db.CIDRs {
		if c.prefix.Contains(addr) {
			return true, c.feed, c.raw
		}
	}
	return false, "", ""
}

// MatchHash checks whether a SHA-256 hex digest is in the known-bad hash set.
func (db *Database) MatchHash(sha256Hex string) (bool, string) {
	if db == nil {
		return false, ""
	}
	h := strings.ToLower(strings.TrimSpace(sha256Hex))
	if h == "" {
		return false, ""
	}
	feed, ok := db.Hashes[h]
	return ok, feed
}

// TotalIndicators returns counts of IPs, CIDRs, and hashes loaded.
func (db *Database) TotalIndicators() (ips, cidrs, hashes int) {
	if db == nil {
		return 0, 0, 0
	}
	return len(db.IPs), len(db.CIDRs), len(db.Hashes)
}

// VTResult summarizes a VirusTotal v3 hash-only lookup.
type VTResult struct {
	SHA256     string
	Found      bool
	Malicious  int
	Suspicious int
	Harmless   int
	Undetected int
}

// LookupVirusTotal performs a hash-only VirusTotal v3 lookup (never uploads files).
func LookupVirusTotal(ctx context.Context, client *http.Client, apiKey, sha256Hex string) (VTResult, error) {
	res := VTResult{SHA256: strings.ToLower(strings.TrimSpace(sha256Hex))}
	if apiKey == "" || !isValidSHA256(res.SHA256) {
		return res, errors.New("invalid VirusTotal API key or sha256")
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	url := "https://www.virustotal.com/api/v3/files/" + res.SHA256
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return res, err
	}
	req.Header.Set("x-apikey", apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return res, nil
	}
	if resp.StatusCode != http.StatusOK {
		return res, fmt.Errorf("VirusTotal HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
					Harmless   int `json:"harmless"`
					Undetected int `json:"undetected"`
				} `json:"last_analysis_stats"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&payload); err != nil {
		return res, err
	}
	stats := payload.Data.Attributes.LastAnalysisStats
	res.Found = true
	res.Malicious = stats.Malicious
	res.Suspicious = stats.Suspicious
	res.Harmless = stats.Harmless
	res.Undetected = stats.Undetected
	return res, nil
}
