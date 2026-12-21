package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseAndMatchIPCIDRHash(t *testing.T) {
	db := NewDatabase()
	db.ParseFeed("ip", "Feodo", []byte("# comment\n198.51.100.77\n203.0.113.5,extra\n"))
	db.ParseFeed("cidr", "Spamhaus DROP", []byte("; header\n192.0.2.0/24 ; SBL123456\n"))
	badHash := strings.Repeat("f", 64)
	db.ParseFeed("sha256", "MalwareBazaar", []byte("# sha256\n"+badHash+"\n"))

	if ok, feed, _ := db.MatchIP("198.51.100.77"); !ok || feed != "Feodo" {
		t.Fatalf("expected Feodo IP match, got ok=%v feed=%q", ok, feed)
	}
	if ok, feed, ind := db.MatchIP("192.0.2.42"); !ok || feed != "Spamhaus DROP" || ind != "192.0.2.0/24" {
		t.Fatalf("expected DROP CIDR match, got ok=%v feed=%q ind=%q", ok, feed, ind)
	}
	// Private and loopback IPs must never trigger
	if ok, _, _ := db.MatchIP("192.168.1.1"); ok {
		t.Fatal("private IP should not match")
	}
	if ok, _, _ := db.MatchIP("127.0.0.1"); ok {
		t.Fatal("loopback IP should not match")
	}
	if ok, feed := db.MatchHash(strings.ToUpper(badHash)); !ok || feed != "MalwareBazaar" {
		t.Fatalf("expected case-insensitive hash match, got ok=%v feed=%q", ok, feed)
	}
}

func TestUpdatePartialFeedFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte("198.51.100.10\n"))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	feeds := []FeedSpec{
		{Name: "GoodFeed", Kind: "ip", URL: srv.URL + "/ok", FileName: "good.txt"},
		{Name: "BadFeed", Kind: "ip", URL: srv.URL + "/fail", FileName: "bad.txt"},
	}
	meta, err := Update(context.Background(), dir, feeds, srv.Client())
	if err != nil {
		t.Fatalf("expected partial update to succeed, got err: %v", err)
	}
	if len(meta.Feeds) != 2 || meta.Feeds[0].Entries != 1 || meta.Feeds[1].Error == "" {
		t.Fatalf("unexpected feed metadata: %+v", meta.Feeds)
	}
}
