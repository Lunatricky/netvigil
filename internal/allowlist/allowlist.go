package allowlist

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netvigil/internal/score"
)

// Entry represents a pinned allowlist rule. Both SHA256 and Path are mandatory.
type Entry struct {
	ID        string    `json:"id"`
	SHA256    string    `json:"sha256"`
	Path      string    `json:"path"`
	Signer    string    `json:"signer,omitempty"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// TrustedDir represents a user-trusted development directory whose unsigned/rebuilt
// binaries are not flagged solely for being unsigned or changing SHA-256 on rebuild.
type TrustedDir struct {
	Path      string    `json:"path"`
	Reason    string    `json:"reason,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Store holds persisted allowlist entries and trusted dev folders.
type Store struct {
	Entries     []Entry      `json:"entries"`
	TrustedDirs []TrustedDir `json:"trusted_dirs,omitempty"`
}

// FilePath returns the allowlist JSON file path inside dataDir.
func FilePath(dataDir string) string {
	return filepath.Join(dataDir, "allowlist.json")
}

// Load reads the allowlist store from dataDir. Returns an empty store if not found.
func Load(dataDir string) (*Store, error) {
	p := FilePath(dataDir)
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &Store{Entries: []Entry{}, TrustedDirs: []TrustedDir{}}, nil
		}
		return nil, err
	}
	var s Store
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse allowlist: %w", err)
	}
	if s.Entries == nil {
		s.Entries = []Entry{}
	}
	if s.TrustedDirs == nil {
		s.TrustedDirs = []TrustedDir{}
	}
	return &s, nil
}

// Save atomically persists the allowlist store to dataDir.
func (s *Store) Save(dataDir string) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	p := FilePath(dataDir)
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// ValidateEntry enforces strict SHA-256 + full path pinning (never filename-only).
func ValidateEntry(sha256Hex, execPath string) (string, string, error) {
	h := strings.ToLower(strings.TrimSpace(sha256Hex))
	if len(h) != 64 {
		return "", "", errors.New("sha256 must be a 64-character hex digest")
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", "", errors.New("sha256 must be valid hexadecimal")
	}
	rawPath := strings.TrimSpace(execPath)
	if rawPath == "" {
		return "", "", errors.New("path is required; filename-only allowlisting is prohibited")
	}
	if !strings.Contains(rawPath, "/") && !strings.Contains(rawPath, "\\") {
		return "", "", errors.New("path must be a full path, not a bare filename")
	}
	normPath := NormalizePath(rawPath)
	return h, normPath, nil
}

// NormalizePath standardizes path separators, removes redundant slashes and trailing slash,
// and lowercases Windows drive-letter paths for case-insensitive matching.
func NormalizePath(p string) string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	for strings.Contains(cleaned, "//") {
		cleaned = strings.ReplaceAll(cleaned, "//", "/")
	}
	// Trim trailing slash except root "/" or drive root "c:/".
	if len(cleaned) > 1 && strings.HasSuffix(cleaned, "/") && !(len(cleaned) == 3 && cleaned[1] == ':') {
		cleaned = strings.TrimRight(cleaned, "/")
	}
	if len(cleaned) >= 2 && cleaned[1] == ':' {
		cleaned = strings.ToLower(cleaned)
	}
	return cleaned
}

// PathInDir performs a path-boundary-safe check whether execPath is inside dirPath.
// For example, "/repos" matches "/repos/app/bin" but NOT "/repos-evil/app".
func PathInDir(execPath, dirPath string) bool {
	if strings.TrimSpace(execPath) == "" || strings.TrimSpace(dirPath) == "" {
		return false
	}
	ne := NormalizePath(execPath)
	nd := NormalizePath(dirPath)
	if nd == "" {
		return false
	}
	if ne == nd {
		return true
	}
	if strings.HasSuffix(nd, "/") {
		return strings.HasPrefix(ne, nd)
	}
	return strings.HasPrefix(ne, nd+"/")
}

func newID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("al-%d", time.Now().UnixNano())
	}
	return "al-" + hex.EncodeToString(b[:])
}

// Add validates and appends a new allowlist entry.
func (s *Store) Add(sha256Hex, execPath, signer, note string) (Entry, error) {
	h, normPath, err := ValidateEntry(sha256Hex, execPath)
	if err != nil {
		return Entry{}, err
	}
	signer = strings.TrimSpace(signer)
	for _, existing := range s.Entries {
		if existing.SHA256 == h && existing.Path == normPath && strings.EqualFold(existing.Signer, signer) {
			return existing, fmt.Errorf("duplicate allowlist entry already exists (id %s)", existing.ID)
		}
	}
	e := Entry{
		ID:        newID(),
		SHA256:    h,
		Path:      normPath,
		Signer:    signer,
		Note:      strings.TrimSpace(note),
		CreatedAt: time.Now().UTC(),
	}
	s.Entries = append(s.Entries, e)
	return e, nil
}

// Remove deletes an entry by ID. Returns true if removed.
func (s *Store) Remove(id string) bool {
	id = strings.TrimSpace(id)
	for i, e := range s.Entries {
		if e.ID == id {
			s.Entries = append(s.Entries[:i], s.Entries[i+1:]...)
			return true
		}
	}
	return false
}

// AddTrustedDir validates and adds a trusted development directory.
func (s *Store) AddTrustedDir(dirPath, reason string) (TrustedDir, error) {
	rawPath := strings.TrimSpace(dirPath)
	if rawPath == "" {
		return TrustedDir{}, errors.New("directory path is required")
	}
	if !strings.Contains(rawPath, "/") && !strings.Contains(rawPath, "\\") {
		return TrustedDir{}, errors.New("trusted directory must be a full absolute path")
	}
	norm := NormalizePath(rawPath)
	if norm == "/" || (len(norm) == 3 && norm[1] == ':' && norm[2] == '/') {
		return TrustedDir{}, errors.New("refusing to trust filesystem root directory")
	}
	for _, existing := range s.TrustedDirs {
		if existing.Path == norm {
			return existing, fmt.Errorf("trusted directory %q already exists", norm)
		}
	}
	td := TrustedDir{
		Path:      norm,
		Reason:    strings.TrimSpace(reason),
		CreatedAt: time.Now().UTC(),
	}
	s.TrustedDirs = append(s.TrustedDirs, td)
	return td, nil
}

// RemoveTrustedDir deletes a trusted directory by path. Returns true if removed.
func (s *Store) RemoveTrustedDir(dirPath string) bool {
	norm := NormalizePath(dirPath)
	for i, td := range s.TrustedDirs {
		if td.Path == norm {
			s.TrustedDirs = append(s.TrustedDirs[:i], s.TrustedDirs[i+1:]...)
			return true
		}
	}
	return false
}

// IsInTrustedDir returns the matching TrustedDir if execPath resides inside any trusted folder.
func (s *Store) IsInTrustedDir(execPath string) (TrustedDir, bool) {
	if s == nil || len(s.TrustedDirs) == 0 {
		return TrustedDir{}, false
	}
	for _, td := range s.TrustedDirs {
		if PathInDir(execPath, td.Path) {
			return td, true
		}
	}
	return TrustedDir{}, false
}

// TrustedDirPaths returns the list of normalized trusted directory paths.
func (s *Store) TrustedDirPaths() []string {
	if s == nil || len(s.TrustedDirs) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.TrustedDirs))
	for _, td := range s.TrustedDirs {
		out = append(out, td.Path)
	}
	return out
}

// Match checks whether a finding matches an allowlist entry by SHA-256 + path (+ optional signer).
func (s *Store) Match(f score.Finding) (Entry, bool) {
	if s == nil || len(s.Entries) == 0 {
		return Entry{}, false
	}
	h := strings.ToLower(strings.TrimSpace(f.Target.SHA256))
	p := NormalizePath(f.Target.Path)
	if h == "" || p == "" {
		return Entry{}, false
	}
	for _, e := range s.Entries {
		if e.SHA256 != h || e.Path != p {
			continue
		}
		if e.Signer != "" && !strings.EqualFold(strings.TrimSpace(f.Target.Signer), e.Signer) {
			continue
		}
		return e, true
	}
	return Entry{}, false
}

// Apply marks matching findings as allowlisted without deleting them and returns the count.
func (s *Store) Apply(findings []score.Finding) int {
	count := 0
	for i := range findings {
		if e, ok := s.Match(findings[i]); ok {
			findings[i].Allowlisted = true
			findings[i].AllowlistID = e.ID
			findings[i].AllowlistNote = e.Note
			count++
		}
	}
	return count
}
