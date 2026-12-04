package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/RogerBergling/hook/internal/id"
	"github.com/RogerBergling/hook/internal/model"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "hook.db"), 30*time.Minute)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func testRequest(t *testing.T, at time.Time, ip, ua, body string) *model.Request {
	t.Helper()
	headers := []model.Header{{Name: "Host", Value: "hook.test"}, {Name: "Content-Type", Value: "application/json"}}
	hj, _ := json.Marshal(headers)
	parsed := model.Parsed{JSON: true}
	pj, _ := json.Marshal(parsed)
	return &model.Request{
		UID:           id.New(12),
		ReceivedAt:    at,
		ReceivedUnix:  at.UnixMilli(),
		RemoteAddr:    ip,
		ClientIP:      ip,
		Method:        "POST",
		Scheme:        "https",
		Host:          "hook.test",
		Path:          "/login",
		RawQuery:      "a=1",
		HTTPVersion:   "HTTP/1.1",
		HeadersJSON:   string(hj),
		Headers:       headers,
		ContentType:   "application/json",
		ContentLength: int64(len(body)),
		Body:          []byte(body),
		BodySize:      int64(len(body)),
		BodySHA256:    "hash",
		BodyText:      body,
		ParsedJSON:    string(pj),
		Parsed:        parsed,
		UserAgent:     ua,
		Status:        200,
		SessionID:     "",
		SearchText:    "POST /login " + body,
	}
}

func TestSessionGrouping(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Add(-2 * time.Hour)
	r1 := testRequest(t, base, "192.0.2.10", "agent-a", `{"a":1}`)
	if err := st.InsertRequest(ctx, r1, nil); err != nil {
		t.Fatal(err)
	}
	r2 := testRequest(t, base.Add(10*time.Minute), "192.0.2.10", "agent-a", `{"a":2}`)
	if err := st.InsertRequest(ctx, r2, nil); err != nil {
		t.Fatal(err)
	}
	if r1.SessionID != r2.SessionID {
		t.Fatalf("expected same session, got %q and %q", r1.SessionID, r2.SessionID)
	}
	r3 := testRequest(t, base.Add(45*time.Minute), "192.0.2.10", "agent-a", `{"a":3}`)
	if err := st.InsertRequest(ctx, r3, nil); err != nil {
		t.Fatal(err)
	}
	if r3.SessionID == r1.SessionID {
		t.Fatalf("gap should have created a new session")
	}
	r4 := testRequest(t, base.Add(46*time.Minute), "192.0.2.10", "agent-b", `{"a":4}`)
	if err := st.InsertRequest(ctx, r4, nil); err != nil {
		t.Fatal(err)
	}
	if r4.SessionID == r3.SessionID {
		t.Fatalf("different user agent should create a new session")
	}
	sessions, total, err := st.ListSessions(ctx, model.SessionFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(sessions) != 3 {
		t.Fatalf("expected 3 sessions, got total=%d rows=%d", total, len(sessions))
	}
}

func TestSearchAndMetadata(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	r := testRequest(t, now, "198.51.100.7", "agent", `{"token":"very-secret-value","user":"ada"}`)
	if err := st.InsertRequest(ctx, r, []model.FormField{{Source: "json", Name: "user", Value: "ada"}}); err != nil {
		t.Fatal(err)
	}
	rows, total, err := st.ListRequests(ctx, model.Filter{Query: "very-secret-value", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 || rows[0].ID != r.ID {
		t.Fatalf("FTS search failed: total=%d rows=%v", total, rows)
	}
	_, total, err = st.ListRequests(ctx, model.Filter{Query: "ad", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 {
		t.Fatalf("short LIKE search failed: total=%d", total)
	}
	if err := st.SetRequestStar(ctx, r.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := st.SetRequestMeta(ctx, r.ID, "follow up", "saml, onegate, saml"); err != nil {
		t.Fatal(err)
	}
	got, fields, err := st.GetRequest(ctx, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Starred || got.Note != "follow up" || got.Tags != "saml, onegate" {
		t.Fatalf("metadata not saved: %+v", got)
	}
	if len(fields) != 1 || fields[0].Name != "user" {
		t.Fatalf("form fields not saved: %+v", fields)
	}
}

func TestDeleteAndPurgeUpdateFTS(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	r := testRequest(t, now, "203.0.113.5", "agent", `{"needle":"delete-me-token"}`)
	if err := st.InsertRequest(ctx, r, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteRequest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if _, total, err := st.ListRequests(ctx, model.Filter{Query: "delete-me-token"}); err != nil || total != 0 {
		t.Fatalf("FTS row survived delete: total=%d err=%v", total, err)
	}
	if _, err := st.GetSession(ctx, r.SessionID); err != ErrNotFound {
		t.Fatalf("empty session should be removed, got %v", err)
	}

	r2 := testRequest(t, now, "203.0.113.6", "agent", `{"needle":"purge-me-token"}`)
	if err := st.InsertRequest(ctx, r2, nil); err != nil {
		t.Fatal(err)
	}
	deleted, err := st.Purge(ctx, model.PurgeOptions{Mode: "ip", IP: "203.0.113.6"})
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 1 {
		t.Fatalf("expected 1 deleted, got %d", deleted)
	}
	if _, total, _ := st.ListRequests(ctx, model.Filter{Query: "purge-me-token"}); total != 0 {
		t.Fatalf("FTS row survived purge: total=%d", total)
	}

	r3 := testRequest(t, now, "203.0.113.7", "agent", `{"needle":"session-delete-token"}`)
	if err := st.InsertRequest(ctx, r3, []model.FormField{{Source: "json", Name: "needle", Value: "session-delete-token"}}); err != nil {
		t.Fatal(err)
	}
	count, err := st.DeleteSession(ctx, r3.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected 1 request from session delete, got %d", count)
	}
	if _, total, _ := st.ListRequests(ctx, model.Filter{Query: "session-delete-token"}); total != 0 {
		t.Fatalf("FTS row survived session delete: total=%d", total)
	}
}

func TestRetentionByAge(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	old := testRequest(t, time.Now().UTC().AddDate(0, 0, -40), "203.0.113.8", "agent", `{"old":true}`)
	fresh := testRequest(t, time.Now().UTC(), "203.0.113.9", "agent", `{"old":false}`)
	if err := st.InsertRequest(ctx, old, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertRequest(ctx, fresh, nil); err != nil {
		t.Fatal(err)
	}
	res, err := st.EnforceRetention(ctx, 30, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.DeletedByAge != 1 {
		t.Fatalf("expected 1 deleted by age, got %d", res.DeletedByAge)
	}
	rows, total, err := st.ListRequests(ctx, model.Filter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 || rows[0].ID != fresh.ID {
		t.Fatalf("unexpected remaining rows: total=%d %+v", total, rows)
	}
}

func TestAudit(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	if err := st.AddAudit(ctx, "admin", "test.action", "details"); err != nil {
		t.Fatal(err)
	}
	entries, err := st.ListAudit(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Action != "test.action" {
		t.Fatalf("unexpected audit entries: %+v", entries)
	}
}
