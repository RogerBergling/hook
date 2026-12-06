package exclusions

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/RogerBergling/hook/internal/store"
)

func TestManagerEnvAndDatabase(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "hook.db"), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.AddExcludedIP(ctx, "192.0.2.20/32", "monitor", "admin"); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	m, err := New(ctx, st, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Excluded("10.1.2.3") || !m.Excluded("192.0.2.20") {
		t.Fatalf("expected both env and DB entries to match")
	}
	if m.Excluded("198.51.100.1") {
		t.Fatalf("unexpected exclusion")
	}
	if err := st.AddExcludedIP(ctx, "203.0.113.0/24", "", "admin"); err != nil {
		t.Fatal(err)
	}
	if m.Excluded("203.0.113.9") {
		t.Fatalf("manager picked up DB changes without reload")
	}
	if err := m.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if !m.Excluded("203.0.113.9") {
		t.Fatalf("manager did not reload DB changes")
	}
}
