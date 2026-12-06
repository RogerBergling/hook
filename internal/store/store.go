// Package store provides the SQLite persistence layer.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/RogerBergling/hook/internal/id"
	"github.com/RogerBergling/hook/internal/model"
	_ "modernc.org/sqlite"
)

// Store wraps the SQLite database.
type Store struct {
	db         *sql.DB
	path       string
	sessionGap time.Duration
}

// Open creates the database directory and file, applies pragmas, and migrates
// the schema.
func Open(path string, sessionGap time.Duration) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve DB_PATH: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	// Create the file with restrictive permissions before SQLite touches it.
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open database file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("close database file: %w", err)
	}
	_ = os.Chmod(abs, 0o600)

	u := url.URL{Scheme: "file", Path: abs}
	u.RawQuery = strings.Join([]string{
		"_pragma=busy_timeout(5000)",
		"_pragma=journal_mode(WAL)",
		"_pragma=synchronous(NORMAL)",
		"_pragma=foreign_keys(1)",
		"_pragma=temp_store(MEMORY)",
		"_pragma=auto_vacuum(INCREMENTAL)",
		"_pragma=cache_size(-20000)",
		"_txlock=immediate",
	}, "&")

	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	db.SetConnMaxIdleTime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	s := &Store{db: db, path: abs, sessionGap: sessionGap}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate(ctx context.Context) error {
	var version int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if version > 3 {
		return fmt.Errorf("database schema version %d is newer than this build supports", version)
	}
	if version < 1 {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration: %w", err)
		}
		defer tx.Rollback()
		stmts := []string{
			`CREATE TABLE requests (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			uid TEXT NOT NULL UNIQUE,
			received_at TEXT NOT NULL,
			received_unix INTEGER NOT NULL,
			remote_addr TEXT NOT NULL DEFAULT '',
			client_ip TEXT NOT NULL DEFAULT '',
			remote_port TEXT NOT NULL DEFAULT '',
			method TEXT NOT NULL DEFAULT '',
			scheme TEXT NOT NULL DEFAULT '',
			host TEXT NOT NULL DEFAULT '',
			path TEXT NOT NULL DEFAULT '',
			raw_query TEXT NOT NULL DEFAULT '',
			http_version TEXT NOT NULL DEFAULT '',
			headers_json TEXT NOT NULL DEFAULT '[]',
			content_type TEXT NOT NULL DEFAULT '',
			content_length INTEGER NOT NULL DEFAULT 0,
			transfer_encoding TEXT NOT NULL DEFAULT '',
			body BLOB,
			body_size INTEGER NOT NULL DEFAULT 0,
			body_truncated INTEGER NOT NULL DEFAULT 0,
			body_sha256 TEXT NOT NULL DEFAULT '',
			body_text TEXT NOT NULL DEFAULT '',
			body_encoding TEXT NOT NULL DEFAULT '',
			parsed_json TEXT NOT NULL DEFAULT '{}',
			user_agent TEXT NOT NULL DEFAULT '',
			referer TEXT NOT NULL DEFAULT '',
			tls_json TEXT NOT NULL DEFAULT '{}',
			status INTEGER NOT NULL DEFAULT 0,
			duration_ms INTEGER NOT NULL DEFAULT 0,
			session_id TEXT NOT NULL DEFAULT '',
			starred INTEGER NOT NULL DEFAULT 0,
			note TEXT NOT NULL DEFAULT '',
			tags TEXT NOT NULL DEFAULT '',
			search_text TEXT NOT NULL DEFAULT '',
			error TEXT NOT NULL DEFAULT ''
		)`,
			`CREATE TABLE sessions (
			id TEXT PRIMARY KEY,
			client_ip TEXT NOT NULL DEFAULT '',
			user_agent TEXT NOT NULL DEFAULT '',
			first_seen INTEGER NOT NULL,
			last_seen INTEGER NOT NULL,
			request_count INTEGER NOT NULL DEFAULT 0,
			starred INTEGER NOT NULL DEFAULT 0,
			label TEXT NOT NULL DEFAULT '',
			note TEXT NOT NULL DEFAULT ''
		)`,
			`CREATE TABLE form_fields (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			request_id INTEGER NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
			source TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL DEFAULT '',
			value TEXT NOT NULL DEFAULT ''
		)`,
			`CREATE TABLE audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			at TEXT NOT NULL,
			at_unix INTEGER NOT NULL,
			actor TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL DEFAULT '',
			details TEXT NOT NULL DEFAULT ''
		)`,
			`CREATE INDEX idx_requests_received ON requests(received_unix DESC)`,
			`CREATE INDEX idx_requests_ip ON requests(client_ip, received_unix DESC)`,
			`CREATE INDEX idx_requests_session ON requests(session_id, received_unix DESC)`,
			`CREATE INDEX idx_requests_starred ON requests(starred, received_unix DESC)`,
			`CREATE INDEX idx_requests_method ON requests(method, received_unix DESC)`,
			`CREATE INDEX idx_requests_uid ON requests(uid)`,
			`CREATE INDEX idx_sessions_last ON sessions(last_seen DESC)`,
			`CREATE INDEX idx_sessions_ip ON sessions(client_ip)`,
			`CREATE INDEX idx_form_fields_request ON form_fields(request_id)`,
			`CREATE INDEX idx_form_fields_name ON form_fields(name)`,
			`CREATE INDEX idx_audit_at ON audit(at_unix DESC)`,
			`CREATE VIRTUAL TABLE requests_fts USING fts5(search_text, content='requests', content_rowid='id', tokenize='trigram')`,
			`CREATE TRIGGER requests_fts_ai AFTER INSERT ON requests BEGIN
			INSERT INTO requests_fts(rowid, search_text) VALUES (new.id, new.search_text);
		END`,
			`CREATE TRIGGER requests_fts_ad AFTER DELETE ON requests BEGIN
			INSERT INTO requests_fts(requests_fts, rowid, search_text) VALUES('delete', old.id, old.search_text);
		END`,
			`CREATE TRIGGER requests_fts_au AFTER UPDATE OF search_text ON requests BEGIN
			INSERT INTO requests_fts(requests_fts, rowid, search_text) VALUES('delete', old.id, old.search_text);
			INSERT INTO requests_fts(rowid, search_text) VALUES (new.id, new.search_text);
		END`,
			`INSERT INTO requests_fts(requests_fts) VALUES('rebuild')`,
			`PRAGMA user_version = 1`,
		}
		for _, stmt := range stmts {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("apply schema: %w", err)
			}
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit schema: %w", err)
		}
		version = 1
	}
	if version < 2 {
		if err := s.migrateV2(ctx); err != nil {
			return err
		}
		version = 2
	}
	if version < 3 {
		return s.migrateV3(ctx)
	}
	return nil
}

func (s *Store) migrateV2(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin auth migration: %w", err)
	}
	defer tx.Rollback()
	stmts := []string{
		`CREATE TABLE admin_sessions (
			token_hash TEXT PRIMARY KEY,
			csrf TEXT NOT NULL,
			username TEXT NOT NULL,
			created_unix INTEGER NOT NULL,
			expires_unix INTEGER NOT NULL,
			last_seen_unix INTEGER NOT NULL,
			ip TEXT NOT NULL DEFAULT '',
			user_agent TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX idx_admin_sessions_expires ON admin_sessions(expires_unix)`,
		`CREATE TABLE passkeys (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			credential_id BLOB NOT NULL UNIQUE,
			name TEXT NOT NULL DEFAULT '',
			credential_json TEXT NOT NULL,
			created_unix INTEGER NOT NULL,
			last_used_unix INTEGER NOT NULL DEFAULT 0,
			sign_count INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX idx_passkeys_created ON passkeys(created_unix DESC)`,
		`PRAGMA user_version = 2`,
	}
	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("apply auth schema: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit auth schema: %w", err)
	}
	return nil
}

func (s *Store) migrateV3(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin exclusion migration: %w", err)
	}
	defer tx.Rollback()
	stmts := []string{
		`CREATE TABLE excluded_ips (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			cidr TEXT NOT NULL UNIQUE,
			note TEXT NOT NULL DEFAULT '',
			created_unix INTEGER NOT NULL,
			created_by TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX idx_excluded_ips_created ON excluded_ips(created_unix DESC)`,
		`PRAGMA user_version = 3`,
	}
	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("apply exclusion schema: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit exclusion schema: %w", err)
	}
	return nil
}

// Close checkpoints the WAL and closes the database.
func (s *Store) Close() error {
	_, _ = s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return s.db.Close()
}

// Ping verifies the database is reachable.
func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// Path returns the absolute database path.
func (s *Store) Path() string { return s.path }

// InsertRequest persists one request and assigns it to a session. The session
// model groups consecutive requests with the same client IP and user agent.
func (s *Store) InsertRequest(ctx context.Context, r *model.Request, fields []model.FormField) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin insert: %w", err)
	}
	defer tx.Rollback()

	var sessionID string
	cutoff := r.ReceivedUnix - s.sessionGap.Milliseconds()
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM sessions
		 WHERE client_ip = ? AND user_agent = ? AND last_seen >= ?
		 ORDER BY last_seen DESC LIMIT 1`,
		r.ClientIP, r.UserAgent, cutoff).Scan(&sessionID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		sessionID = id.New(12)
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO sessions (id, client_ip, user_agent, first_seen, last_seen, request_count)
			 VALUES (?, ?, ?, ?, ?, 1)`,
			sessionID, r.ClientIP, r.UserAgent, r.ReceivedUnix, r.ReceivedUnix); err != nil {
			return fmt.Errorf("create session: %w", err)
		}
	case err != nil:
		return fmt.Errorf("find session: %w", err)
	default:
		if _, err := tx.ExecContext(ctx,
			`UPDATE sessions SET last_seen = ?, request_count = request_count + 1 WHERE id = ?`,
			r.ReceivedUnix, sessionID); err != nil {
			return fmt.Errorf("update session: %w", err)
		}
	}
	r.SessionID = sessionID

	starred := 0
	if r.Starred {
		starred = 1
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO requests (
		uid, received_at, received_unix, remote_addr, client_ip, remote_port,
		method, scheme, host, path, raw_query, http_version, headers_json,
		content_type, content_length, transfer_encoding, body, body_size,
		body_truncated, body_sha256, body_text, body_encoding, parsed_json,
		user_agent, referer, tls_json, status, duration_ms, session_id,
		starred, note, tags, search_text, error
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.UID, r.ReceivedAt.UTC().Format(time.RFC3339Nano), r.ReceivedUnix,
		r.RemoteAddr, r.ClientIP, r.RemotePort, r.Method, r.Scheme, r.Host,
		r.Path, r.RawQuery, r.HTTPVersion, r.HeadersJSON, r.ContentType,
		r.ContentLength, r.TransferEncoding, r.Body, r.BodySize, boolInt(r.BodyTruncated),
		r.BodySHA256, r.BodyText, r.BodyEncoding, r.ParsedJSON, r.UserAgent,
		r.Referer, r.TLSJSON, r.Status, r.DurationMS, r.SessionID, starred,
		r.Note, r.Tags, r.SearchText, r.Error)
	if err != nil {
		return fmt.Errorf("insert request: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("request id: %w", err)
	}
	r.ID = id

	if len(fields) > 0 {
		stmt, err := tx.PrepareContext(ctx,
			`INSERT INTO form_fields (request_id, source, name, value) VALUES (?, ?, ?, ?)`)
		if err != nil {
			return fmt.Errorf("prepare form fields: %w", err)
		}
		defer stmt.Close()
		for _, f := range fields {
			if _, err := stmt.ExecContext(ctx, id, f.Source, f.Name, f.Value); err != nil {
				return fmt.Errorf("insert form field: %w", err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit request: %w", err)
	}
	return nil
}

// GetRequest loads one request and its form fields.
func (s *Store) GetRequest(ctx context.Context, id int64) (*model.Request, []model.FormFieldRow, error) {
	row := s.db.QueryRowContext(ctx, `SELECT
		id, uid, received_at, received_unix, remote_addr, client_ip, remote_port,
		method, scheme, host, path, raw_query, http_version, headers_json,
		content_type, content_length, transfer_encoding, body, body_size,
		body_truncated, body_sha256, body_text, body_encoding, parsed_json,
		user_agent, referer, tls_json, status, duration_ms, session_id,
		starred, note, tags, search_text, error
		FROM requests WHERE id = ?`, id)
	r := &model.Request{}
	var receivedAt string
	var bodyTruncated, starred int
	var body []byte
	err := row.Scan(
		&r.ID, &r.UID, &receivedAt, &r.ReceivedUnix, &r.RemoteAddr, &r.ClientIP,
		&r.RemotePort, &r.Method, &r.Scheme, &r.Host, &r.Path, &r.RawQuery,
		&r.HTTPVersion, &r.HeadersJSON, &r.ContentType, &r.ContentLength,
		&r.TransferEncoding, &body, &r.BodySize, &bodyTruncated, &r.BodySHA256,
		&r.BodyText, &r.BodyEncoding, &r.ParsedJSON, &r.UserAgent, &r.Referer,
		&r.TLSJSON, &r.Status, &r.DurationMS, &r.SessionID, &starred, &r.Note,
		&r.Tags, &r.SearchText, &r.Error)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, fmt.Errorf("get request: %w", err)
	}
	r.ReceivedAt, _ = time.Parse(time.RFC3339Nano, receivedAt)
	r.Body = body
	r.BodyTruncated = bodyTruncated != 0
	r.Starred = starred != 0
	_ = json.Unmarshal([]byte(r.HeadersJSON), &r.Headers)
	_ = json.Unmarshal([]byte(r.ParsedJSON), &r.Parsed)
	_ = json.Unmarshal([]byte(r.TLSJSON), &r.TLS)
	if r.Headers == nil {
		r.Headers = []model.Header{}
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT id, request_id, source, name, value FROM form_fields WHERE request_id = ? ORDER BY id`, id)
	if err != nil {
		return nil, nil, fmt.Errorf("get form fields: %w", err)
	}
	defer rows.Close()
	var fields []model.FormFieldRow
	for rows.Next() {
		var f model.FormFieldRow
		if err := rows.Scan(&f.ID, &f.RequestID, &f.Source, &f.Name, &f.Value); err != nil {
			return nil, nil, fmt.Errorf("scan form field: %w", err)
		}
		fields = append(fields, f)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return r, fields, nil
}

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("not found")

// ListRequests returns one page of requests plus the total matching count.
func (s *Store) ListRequests(ctx context.Context, f model.Filter) ([]model.Summary, int64, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	if f.Limit > 200 {
		f.Limit = 200
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	where, args := requestWhere(f)
	countArgs := append([]any(nil), args...)
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM requests r `+where, countArgs...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count requests: %w", err)
	}
	order := requestOrder(f.Sort)
	query := `SELECT r.id, r.uid, r.received_at, r.received_unix, r.client_ip,
		r.method, r.host, r.path, r.raw_query, r.content_type, r.body_size,
		r.status, r.duration_ms, r.session_id, r.starred, r.note, r.tags, r.user_agent
		FROM requests r ` + where + ` ORDER BY ` + order + ` LIMIT ? OFFSET ?`
	args = append(args, f.Limit, f.Offset)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list requests: %w", err)
	}
	defer rows.Close()
	out := make([]model.Summary, 0, f.Limit)
	for rows.Next() {
		var r model.Summary
		var at string
		var starred int
		if err := rows.Scan(&r.ID, &r.UID, &at, &r.ReceivedUnix, &r.ClientIP,
			&r.Method, &r.Host, &r.Path, &r.RawQuery, &r.ContentType,
			&r.BodySize, &r.Status, &r.DurationMS, &r.SessionID, &starred,
			&r.Note, &r.Tags, &r.UserAgent); err != nil {
			return nil, 0, fmt.Errorf("scan request: %w", err)
		}
		r.ReceivedAt, _ = time.Parse(time.RFC3339Nano, at)
		r.Starred = starred != 0
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func requestWhere(f model.Filter) (string, []any) {
	var clauses []string
	var args []any
	if q := strings.TrimSpace(f.Query); q != "" {
		if len([]rune(q)) >= 3 {
			clause := `(r.id IN (SELECT rowid FROM requests_fts WHERE requests_fts MATCH ?) OR r.note LIKE ? ESCAPE '\' OR r.tags LIKE ? ESCAPE '\')`
			pattern := "%" + escapeLike(q) + "%"
			clauses = append(clauses, clause)
			args = append(args, ftsPhrase(q), pattern, pattern)
		} else {
			pattern := "%" + escapeLike(q) + "%"
			clauses = append(clauses, `(r.search_text LIKE ? ESCAPE '\' OR r.note LIKE ? ESCAPE '\' OR r.tags LIKE ? ESCAPE '\')`)
			args = append(args, pattern, pattern, pattern)
		}
	}
	if f.IP != "" {
		clauses = append(clauses, `r.client_ip = ?`)
		args = append(args, f.IP)
	}
	if f.Method != "" {
		clauses = append(clauses, `r.method = ?`)
		args = append(args, strings.ToUpper(f.Method))
	}
	if f.Path != "" {
		clauses = append(clauses, `r.path LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(f.Path)+"%")
	}
	if f.Status != 0 {
		clauses = append(clauses, `r.status = ?`)
		args = append(args, f.Status)
	}
	if f.SessionID != "" {
		clauses = append(clauses, `r.session_id = ?`)
		args = append(args, f.SessionID)
	}
	if f.Tag != "" {
		clauses = append(clauses, `r.tags LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(f.Tag)+"%")
	}
	if f.Starred != nil {
		clauses = append(clauses, `r.starred = ?`)
		args = append(args, boolInt(*f.Starred))
	}
	if f.HasBody != nil {
		if *f.HasBody {
			clauses = append(clauses, `r.body_size > 0`)
		} else {
			clauses = append(clauses, `r.body_size = 0`)
		}
	}
	if f.Since != nil {
		clauses = append(clauses, `r.received_unix >= ?`)
		args = append(args, f.Since.UnixMilli())
	}
	if f.Until != nil {
		clauses = append(clauses, `r.received_unix <= ?`)
		args = append(args, f.Until.UnixMilli())
	}
	if len(clauses) == 0 {
		return "", nil
	}
	return "WHERE " + strings.Join(clauses, " AND "), args
}

func requestOrder(sort string) string {
	switch sort {
	case "time_asc":
		return "r.received_unix ASC, r.id ASC"
	case "ip_asc":
		return "r.client_ip ASC, r.received_unix DESC"
	case "ip_desc":
		return "r.client_ip DESC, r.received_unix DESC"
	case "size_desc":
		return "r.body_size DESC, r.received_unix DESC"
	case "duration_desc":
		return "r.duration_ms DESC, r.received_unix DESC"
	case "method_asc":
		return "r.method ASC, r.received_unix DESC"
	default:
		return "r.received_unix DESC, r.id DESC"
	}
}

func ftsPhrase(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

// DeleteRequest removes one request and updates or removes its session.
func (s *Store) DeleteRequest(ctx context.Context, id int64) error {
	var sessionID string
	err := s.db.QueryRowContext(ctx, `SELECT session_id FROM requests WHERE id = ?`, id).Scan(&sessionID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM requests WHERE id = ?`, id); err != nil {
		return err
	}
	return s.refreshSession(ctx, sessionID)
}

func (s *Store) refreshSession(ctx context.Context, id string) error {
	if id == "" {
		return nil
	}
	var count int64
	var first, last sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), MIN(received_unix), MAX(received_unix) FROM requests WHERE session_id = ?`, id).
		Scan(&count, &first, &last)
	if err != nil {
		return err
	}
	if count == 0 {
		_, err = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE sessions SET request_count = ?, first_seen = ?, last_seen = ? WHERE id = ?`,
		count, first.Int64, last.Int64, id)
	return err
}

// DeleteRequests removes multiple request IDs.
func (s *Store) DeleteRequests(ctx context.Context, ids []int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var deleted int64
	for _, id := range ids {
		res, err := tx.ExecContext(ctx, `DELETE FROM requests WHERE id = ?`, id)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		deleted += n
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return deleted, s.cleanupSessions(ctx)
}

func (s *Store) cleanupSessions(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id NOT IN (SELECT DISTINCT session_id FROM requests)`); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET
		request_count = (SELECT COUNT(*) FROM requests r WHERE r.session_id = sessions.id),
		first_seen = (SELECT MIN(received_unix) FROM requests r WHERE r.session_id = sessions.id),
		last_seen = (SELECT MAX(received_unix) FROM requests r WHERE r.session_id = sessions.id)
		WHERE EXISTS (SELECT 1 FROM requests r WHERE r.session_id = sessions.id)`)
	return err
}

// SetRequestStar toggles the star flag.
func (s *Store) SetRequestStar(ctx context.Context, id int64, starred bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE requests SET starred = ? WHERE id = ?`, boolInt(starred), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetRequestMeta updates the note and tags.
func (s *Store) SetRequestMeta(ctx context.Context, id int64, note, tags string) error {
	note = strings.TrimSpace(note)
	tags = normalizeTags(tags)
	res, err := s.db.ExecContext(ctx, `UPDATE requests SET note = ?, tags = ? WHERE id = ?`, note, tags, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListSessions returns a page of sessions.
func (s *Store) ListSessions(ctx context.Context, f model.SessionFilter) ([]model.Session, int64, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	if f.Limit > 200 {
		f.Limit = 200
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	var clauses []string
	var args []any
	if q := strings.TrimSpace(f.Query); q != "" {
		pattern := "%" + escapeLike(q) + "%"
		clauses = append(clauses, `(s.client_ip LIKE ? ESCAPE '\' OR s.label LIKE ? ESCAPE '\' OR s.user_agent LIKE ? ESCAPE '\' OR s.note LIKE ? ESCAPE '\')`)
		args = append(args, pattern, pattern, pattern, pattern)
	}
	if f.Starred != nil {
		clauses = append(clauses, `s.starred = ?`)
		args = append(args, boolInt(*f.Starred))
	}
	where := ""
	if len(clauses) > 0 {
		where = "WHERE " + strings.Join(clauses, " AND ")
	}
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions s `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	order := "s.last_seen DESC"
	switch f.Sort {
	case "last_asc":
		order = "s.last_seen ASC"
	case "first_desc":
		order = "s.first_seen DESC"
	case "ip_asc":
		order = "s.client_ip ASC, s.last_seen DESC"
	case "ip_desc":
		order = "s.client_ip DESC, s.last_seen DESC"
	case "count_desc":
		order = "s.request_count DESC, s.last_seen DESC"
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := s.db.QueryContext(ctx, `SELECT s.id, s.client_ip, s.user_agent,
		s.first_seen, s.last_seen, s.request_count, s.starred, s.label, s.note
		FROM sessions s `+where+` ORDER BY `+order+` LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]model.Session, 0, f.Limit)
	for rows.Next() {
		var x model.Session
		var starred int
		if err := rows.Scan(&x.ID, &x.ClientIP, &x.UserAgent, &x.FirstSeenUnix,
			&x.LastSeenUnix, &x.RequestCount, &starred, &x.Label, &x.Note); err != nil {
			return nil, 0, err
		}
		x.FirstSeen = time.UnixMilli(x.FirstSeenUnix).UTC()
		x.LastSeen = time.UnixMilli(x.LastSeenUnix).UTC()
		x.Starred = starred != 0
		out = append(out, x)
	}
	return out, total, rows.Err()
}

// GetSession loads one session.
func (s *Store) GetSession(ctx context.Context, id string) (*model.Session, error) {
	var x model.Session
	var starred int
	err := s.db.QueryRowContext(ctx, `SELECT id, client_ip, user_agent, first_seen,
		last_seen, request_count, starred, label, note FROM sessions WHERE id = ?`, id).
		Scan(&x.ID, &x.ClientIP, &x.UserAgent, &x.FirstSeenUnix, &x.LastSeenUnix,
			&x.RequestCount, &starred, &x.Label, &x.Note)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	x.FirstSeen = time.UnixMilli(x.FirstSeenUnix).UTC()
	x.LastSeen = time.UnixMilli(x.LastSeenUnix).UTC()
	x.Starred = starred != 0
	return &x, nil
}

// SetSessionStar toggles a session star.
func (s *Store) SetSessionStar(ctx context.Context, id string, starred bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE sessions SET starred = ? WHERE id = ?`, boolInt(starred), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetSessionMeta updates a session label and note.
func (s *Store) SetSessionMeta(ctx context.Context, id, label, note string) error {
	label = strings.TrimSpace(label)
	note = strings.TrimSpace(note)
	res, err := s.db.ExecContext(ctx, `UPDATE sessions SET label = ?, note = ? WHERE id = ?`, label, note, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteSession removes a session and all its requests.
func (s *Store) DeleteSession(ctx context.Context, id string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var count int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM requests WHERE session_id = ?`, id).Scan(&count); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM requests WHERE session_id = ?`, id); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}

// Purge permanently deletes captured data according to opts.
func (s *Store) Purge(ctx context.Context, opts model.PurgeOptions) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var deleted int64
	switch opts.Mode {
	case "all":
		res, err := tx.ExecContext(ctx, `DELETE FROM requests`)
		if err != nil {
			return 0, err
		}
		deleted, _ = res.RowsAffected()
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
			return 0, err
		}
	case "older_than":
		if opts.OlderThan.IsZero() {
			return 0, fmt.Errorf("older_than purge requires a timestamp")
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM requests WHERE received_unix < ?`, opts.OlderThan.UnixMilli())
		if err != nil {
			return 0, err
		}
		deleted, _ = res.RowsAffected()
	case "ip":
		if strings.TrimSpace(opts.IP) == "" {
			return 0, fmt.Errorf("ip purge requires an address")
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM requests WHERE client_ip = ?`, strings.TrimSpace(opts.IP))
		if err != nil {
			return 0, err
		}
		deleted, _ = res.RowsAffected()
	default:
		return 0, fmt.Errorf("unknown purge mode %q", opts.Mode)
	}
	if opts.Mode != "all" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id NOT IN (SELECT DISTINCT session_id FROM requests)`); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET
			request_count = (SELECT COUNT(*) FROM requests r WHERE r.session_id = sessions.id),
			first_seen = (SELECT MIN(received_unix) FROM requests r WHERE r.session_id = sessions.id),
			last_seen = (SELECT MAX(received_unix) FROM requests r WHERE r.session_id = sessions.id)`); err != nil {
			return 0, err
		}
	}
	if opts.ClearAudit {
		if _, err := tx.ExecContext(ctx, `DELETE FROM audit`); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	_ = s.Maintain(ctx)
	return deleted, nil
}

// AddAudit records an admin action.
func (s *Store) AddAudit(ctx context.Context, actor, action, details string) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit (at, at_unix, actor, action, details) VALUES (?, ?, ?, ?, ?)`,
		now.Format(time.RFC3339Nano), now.UnixMilli(), actor, action, details)
	return err
}

// ListAudit returns the newest audit entries.
func (s *Store) ListAudit(ctx context.Context, limit int) ([]model.AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, at, at_unix, actor, action, details
		FROM audit ORDER BY at_unix DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AuditEntry
	for rows.Next() {
		var a model.AuditEntry
		var at string
		if err := rows.Scan(&a.ID, &at, &a.AtUnix, &a.Actor, &a.Action, &a.Details); err != nil {
			return nil, err
		}
		a.At, _ = time.Parse(time.RFC3339Nano, at)
		out = append(out, a)
	}
	return out, rows.Err()
}

// Stats returns the dashboard aggregation.
func (s *Store) Stats(ctx context.Context) (model.Stats, error) {
	var st model.Stats
	now := time.Now().UTC()
	last24 := now.Add(-24 * time.Hour).UnixMilli()
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN received_unix >= ? THEN 1 ELSE 0 END), 0),
		COUNT(DISTINCT client_ip), COALESCE(SUM(starred), 0),
		COALESCE(MIN(received_unix), 0), COALESCE(MAX(received_unix), 0)
		FROM requests`, last24).Scan(&st.TotalRequests, &st.Last24h, &st.UniqueIPs, &st.Starred, &st.OldestUnix, &st.NewestUnix)
	if err != nil {
		return st, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&st.UniqueSessions); err != nil {
		return st, err
	}
	st.DBFileBytes, st.DBLiveBytes = s.Size(ctx)

	methods, err := s.nameCounts(ctx, `SELECT method, COUNT(*) FROM requests GROUP BY method ORDER BY COUNT(*) DESC LIMIT 8`)
	if err != nil {
		return st, err
	}
	st.Methods = methods
	ips, err := s.nameCounts(ctx, `SELECT client_ip, COUNT(*) FROM requests WHERE received_unix >= ? GROUP BY client_ip ORDER BY COUNT(*) DESC LIMIT 10`, last24)
	if err != nil {
		return st, err
	}
	st.TopIPs = ips
	paths, err := s.nameCounts(ctx, `SELECT path, COUNT(*) FROM requests WHERE received_unix >= ? GROUP BY path ORDER BY COUNT(*) DESC LIMIT 10`, last24)
	if err != nil {
		return st, err
	}
	st.TopPaths = paths

	start := now.Truncate(time.Hour).Add(-23 * time.Hour)
	rows, err := s.db.QueryContext(ctx, `SELECT (received_unix / 3600000) * 3600000 AS h, COUNT(*)
		FROM requests WHERE received_unix >= ? GROUP BY h ORDER BY h`, start.UnixMilli())
	if err != nil {
		return st, err
	}
	defer rows.Close()
	counts := map[int64]int64{}
	for rows.Next() {
		var h, n int64
		if err := rows.Scan(&h, &n); err != nil {
			return st, err
		}
		counts[h] = n
	}
	if err := rows.Err(); err != nil {
		return st, err
	}
	for i := 0; i < 24; i++ {
		t := start.Add(time.Duration(i) * time.Hour)
		st.Hourly = append(st.Hourly, model.HourCount{Start: t, Count: counts[t.UnixMilli()]})
	}

	recent, _, err := s.ListRequests(ctx, model.Filter{Limit: 10, Sort: "time_desc"})
	if err != nil {
		return st, err
	}
	st.Recent = recent
	return st, nil
}

func (s *Store) nameCounts(ctx context.Context, query string, args ...any) ([]model.NameCount, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.NameCount
	for rows.Next() {
		var n model.NameCount
		if err := rows.Scan(&n.Name, &n.Count); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// Size reports the database file size and the live (non-free) page bytes.
func (s *Store) Size(ctx context.Context) (fileBytes, liveBytes int64) {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if info, err := os.Stat(s.path + suffix); err == nil {
			fileBytes += info.Size()
		}
	}
	var pageCount, freePages, pageSize int64
	_ = s.db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pageCount)
	_ = s.db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&freePages)
	_ = s.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&pageSize)
	if pageSize > 0 {
		liveBytes = (pageCount - freePages) * pageSize
	}
	return fileBytes, liveBytes
}

// Maintain releases free pages and checkpoints the WAL after deletes.
func (s *Store) Maintain(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `PRAGMA incremental_vacuum`); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `PRAGMA optimize`)
	return err
}

// RetentionResult describes one cleanup pass.
type RetentionResult struct {
	DeletedByAge  int64
	DeletedBySize int64
	LiveBytes     int64
	FileBytes     int64
}

// EnforceRetention deletes data older than retentionDays and then, if the
// database is over maxBytes, deletes the oldest requests until it is under 90%
// of the cap. A zero value disables the corresponding rule.
func (s *Store) EnforceRetention(ctx context.Context, retentionDays int, maxBytes int64) (RetentionResult, error) {
	var out RetentionResult
	if retentionDays > 0 {
		cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays).UnixMilli()
		res, err := s.db.ExecContext(ctx, `DELETE FROM requests WHERE received_unix < ?`, cutoff)
		if err != nil {
			return out, err
		}
		out.DeletedByAge, _ = res.RowsAffected()
		if out.DeletedByAge > 0 {
			if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id NOT IN (SELECT DISTINCT session_id FROM requests)`); err != nil {
				return out, err
			}
			if _, err := s.db.ExecContext(ctx, `UPDATE sessions SET
				request_count = (SELECT COUNT(*) FROM requests r WHERE r.session_id = sessions.id),
				first_seen = (SELECT MIN(received_unix) FROM requests r WHERE r.session_id = sessions.id),
				last_seen = (SELECT MAX(received_unix) FROM requests r WHERE r.session_id = sessions.id)`); err != nil {
				return out, err
			}
		}
		// Audit entries follow the same retention window.
		_, _ = s.db.ExecContext(ctx, `DELETE FROM audit WHERE at_unix < ?`, cutoff)
	}
	if maxBytes > 0 {
		target := maxBytes * 9 / 10
		for i := 0; i < 1000; i++ {
			_, live := s.Size(ctx)
			if live <= target {
				break
			}
			res, err := s.db.ExecContext(ctx, `DELETE FROM requests WHERE id IN (
				SELECT id FROM requests ORDER BY received_unix ASC LIMIT 2000)`)
			if err != nil {
				return out, err
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				break
			}
			out.DeletedBySize += n
		}
		if out.DeletedBySize > 0 {
			if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id NOT IN (SELECT DISTINCT session_id FROM requests)`); err != nil {
				return out, err
			}
			if _, err := s.db.ExecContext(ctx, `UPDATE sessions SET
				request_count = (SELECT COUNT(*) FROM requests r WHERE r.session_id = sessions.id),
				first_seen = (SELECT MIN(received_unix) FROM requests r WHERE r.session_id = sessions.id),
				last_seen = (SELECT MAX(received_unix) FROM requests r WHERE r.session_id = sessions.id)`); err != nil {
				return out, err
			}
		}
	}
	if out.DeletedByAge > 0 || out.DeletedBySize > 0 {
		if err := s.Maintain(ctx); err != nil {
			return out, err
		}
	}
	out.FileBytes, out.LiveBytes = s.Size(ctx)
	return out, nil
}

// Counts returns request and session totals for purge screens.
func (s *Store) Counts(ctx context.Context) (requests, sessions int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM requests), (SELECT COUNT(*) FROM sessions)`).Scan(&requests, &sessions)
	return
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func normalizeTags(tags string) string {
	parts := strings.Split(tags, ",")
	seen := make(map[string]bool, len(parts))
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || seen[strings.ToLower(p)] {
			continue
		}
		seen[strings.ToLower(p)] = true
		out = append(out, p)
	}
	return strings.Join(out, ", ")
}
