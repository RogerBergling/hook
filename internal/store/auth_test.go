package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/RogerBergling/hook/internal/model"
)

func TestAdminSessions(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	now := time.Now()
	session := model.AdminSession{
		TokenHash:    "hash-1",
		CSRF:         "csrf-1",
		Username:     "admin",
		CreatedUnix:  now.UnixMilli(),
		ExpiresUnix:  now.Add(time.Hour).UnixMilli(),
		LastSeenUnix: now.UnixMilli(),
		IP:           "127.0.0.1",
		UserAgent:    "test",
	}
	if err := st.CreateAdminSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetAdminSession(ctx, "hash-1")
	if err != nil || got.CSRF != "csrf-1" || got.Username != "admin" {
		t.Fatalf("get session: %+v err=%v", got, err)
	}
	if err := st.DeleteAdminSession(ctx, "hash-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetAdminSession(ctx, "hash-1"); err != ErrNotFound {
		t.Fatalf("expected not found, got %v", err)
	}

	expired := session
	expired.TokenHash = "expired"
	expired.ExpiresUnix = now.Add(-time.Minute).UnixMilli()
	if err := st.CreateAdminSession(ctx, expired); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetAdminSession(ctx, "expired"); err != ErrNotFound {
		t.Fatalf("expired session should be rejected, got %v", err)
	}
}

func TestPasskeys(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	if err := st.AddPasskey(ctx, []byte{1, 2, 3}, "test key", `{"id":"AQID"}`, 0); err != nil {
		t.Fatal(err)
	}
	count, err := st.CountPasskeys(ctx)
	if err != nil || count != 1 {
		t.Fatalf("count=%d err=%v", count, err)
	}
	keys, err := st.ListPasskeys(ctx)
	if err != nil || len(keys) != 1 || keys[0].Name != "test key" {
		t.Fatalf("list: %+v err=%v", keys, err)
	}
	if err := st.UpdatePasskeyUsage(ctx, []byte{1, 2, 3}, 7); err != nil {
		t.Fatal(err)
	}
	keys, _ = st.ListPasskeys(ctx)
	if keys[0].SignCount != 7 || keys[0].LastUsedUnix == 0 {
		t.Fatalf("usage not updated: %+v", keys[0])
	}
	if err := st.DeletePasskey(ctx, keys[0].ID); err != nil {
		t.Fatal(err)
	}
	if count, _ := st.CountPasskeys(ctx); count != 0 {
		t.Fatalf("passkey not deleted: %d", count)
	}
	if err := st.DeletePasskey(ctx, 9999); err != ErrNotFound {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestMigrateV1ToV3(t *testing.T) {
	path := t.TempDir() + "/hook.db"
	st, err := Open(path, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`DROP TABLE admin_sessions`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`DROP TABLE passkeys`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`DROP TABLE excluded_ips`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(path, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	var version int
	if err := st2.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 3 {
		t.Fatalf("expected schema version 3, got %d", version)
	}
	if err := st2.CreateAdminSession(context.Background(), model.AdminSession{
		TokenHash: "h", CSRF: "c", Username: "admin",
		CreatedUnix: time.Now().UnixMilli(), ExpiresUnix: time.Now().Add(time.Hour).UnixMilli(),
	}); err != nil {
		t.Fatalf("admin_sessions not migrated: %v", err)
	}
}

func TestExcludedIPs(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	if err := st.AddExcludedIP(ctx, "192.0.2.10/32", "monitoring", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := st.AddExcludedIP(ctx, "192.0.2.10/32", "", "admin"); !errors.Is(err, ErrExclusionExists) {
		t.Fatalf("expected duplicate error, got %v", err)
	}
	entries, err := st.ListExcludedIPs(ctx)
	if err != nil || len(entries) != 1 || entries[0].Note != "monitoring" {
		t.Fatalf("list exclusions: %+v err=%v", entries, err)
	}
	if err := st.DeleteExcludedIP(ctx, entries[0].ID); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountExcludedIPs(ctx); n != 0 {
		t.Fatalf("exclusion not deleted: %d", n)
	}
	if err := st.DeleteExcludedIP(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
}
