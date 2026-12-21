package local

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"sync"
)

type cacheKey struct {
	path  string
	size  int64
	mtime int64
}

// HashCache caches SHA-256 file digests keyed by (path, size, mtime).
type HashCache struct {
	mu    sync.RWMutex
	items map[cacheKey]string
}

// NewHashCache creates a new HashCache.
func NewHashCache() *HashCache {
	return &HashCache{items: make(map[cacheKey]string)}
}

// SHA256 computes or returns the cached SHA-256 hex digest of a file.
// Returns "" if the file cannot be read or exceeds 256 MiB.
func (c *HashCache) SHA256(path string) string {
	if path == "" {
		return ""
	}
	st, err := os.Stat(path)
	if err != nil || st.IsDir() || st.Size() > 256*1024*1024 {
		return ""
	}
	key := cacheKey{path: path, size: st.Size(), mtime: st.ModTime().UnixNano()}
	c.mu.RLock()
	if h, ok := c.items[key]; ok {
		c.mu.RUnlock()
		return h
	}
	c.mu.RUnlock()

	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return ""
	}
	digest := hex.EncodeToString(hasher.Sum(nil))

	c.mu.Lock()
	c.items[key] = digest
	c.mu.Unlock()
	return digest
}
