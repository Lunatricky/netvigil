package oscontrols

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	KindOSControl     = "os_control"
	KindFirewallBlock = "firewall_block"
)

// ChangeRecord is one persistent entry in <dataDir>/changes.jsonl.
type ChangeRecord struct {
	ID            string `json:"id"`
	Timestamp     string `json:"timestamp"`
	Kind          string `json:"kind"` // os_control | firewall_block
	TargetID      string `json:"target_id"`
	Label         string `json:"label"`
	PreviousState string `json:"previous_state"`
	NewState      string `json:"new_state"`
	RevertHint    string `json:"revert_hint,omitempty"`
	Reverted      bool   `json:"reverted"`
	RevertedAt    string `json:"reverted_at,omitempty"`
}

var historyMu sync.Mutex

// ChangesPath returns <dataDir>/changes.jsonl.
func ChangesPath(dataDir string) string {
	return filepath.Join(dataDir, "changes.jsonl")
}

func newChangeID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "chg-" + hex.EncodeToString(b[:])
}

func loadChronologicalLocked(dataDir string) ([]ChangeRecord, error) {
	p := ChangesPath(dataDir)
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return []ChangeRecord{}, nil
		}
		return nil, err
	}
	defer f.Close()

	var out []ChangeRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec ChangeRecord
		if err := json.Unmarshal([]byte(line), &rec); err == nil {
			out = append(out, rec)
		}
	}
	return out, sc.Err()
}

func writeChronologicalLocked(dataDir string, recs []ChangeRecord) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	p := ChangesPath(dataDir)
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	for _, r := range recs {
		if err := enc.Encode(r); err != nil {
			f.Close()
			os.Remove(tmp)
			return err
		}
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

func reverseCopy(recs []ChangeRecord) []ChangeRecord {
	out := make([]ChangeRecord, len(recs))
	for i := range recs {
		out[i] = recs[len(recs)-1-i]
	}
	return out
}

// LoadHistory returns all recorded changes newest-first.
func LoadHistory(dataDir string) ([]ChangeRecord, error) {
	historyMu.Lock()
	defer historyMu.Unlock()
	recs, err := loadChronologicalLocked(dataDir)
	if err != nil {
		return nil, err
	}
	return reverseCopy(recs), nil
}

// AppendChange appends a new ChangeRecord to changes.jsonl.
func AppendChange(dataDir string, rec ChangeRecord) (ChangeRecord, error) {
	historyMu.Lock()
	defer historyMu.Unlock()
	if rec.ID == "" {
		rec.ID = newChangeID()
	}
	if rec.Timestamp == "" {
		rec.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return rec, err
	}
	f, err := os.OpenFile(ChangesPath(dataDir), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return rec, err
	}
	defer f.Close()
	if err := json.NewEncoder(f).Encode(rec); err != nil {
		return rec, err
	}
	return rec, nil
}

// MarkReverted marks changeID as reverted, appends revertRec, and returns the updated history (newest-first).
func MarkReverted(dataDir, changeID string, revertRec ChangeRecord) ([]ChangeRecord, error) {
	historyMu.Lock()
	defer historyMu.Unlock()
	recs, err := loadChronologicalLocked(dataDir)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	found := false
	for i := range recs {
		if recs[i].ID == changeID {
			recs[i].Reverted = true
			recs[i].RevertedAt = now
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("change %q not found", changeID)
	}
	if revertRec.ID == "" {
		revertRec.ID = newChangeID()
	}
	if revertRec.Timestamp == "" {
		revertRec.Timestamp = now
	}
	// A revert entry itself is already terminal and shouldn't show another Revert button.
	revertRec.Reverted = true
	revertRec.RevertedAt = now
	recs = append(recs, revertRec)
	if err := writeChronologicalLocked(dataDir, recs); err != nil {
		return nil, err
	}
	return reverseCopy(recs), nil
}

// RecordFirewallBlock records a port block rule created by NetVigil.
func RecordFirewallBlock(dataDir string, port int, proto, revertHint string) (ChangeRecord, error) {
	p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(proto), "6"))
	if p != "tcp" && p != "udp" {
		p = "tcp"
	}
	return AppendChange(dataDir, ChangeRecord{
		Kind:          KindFirewallBlock,
		TargetID:      fmt.Sprintf("%s:%d", p, port),
		Label:         fmt.Sprintf("Blocked port %d/%s via OS firewall", port, p),
		PreviousState: "open",
		NewState:      "blocked",
		RevertHint:    revertHint,
	})
}
