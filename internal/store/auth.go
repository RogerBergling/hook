package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/RogerBergling/hook/internal/model"
)

// CreateAdminSession stores a hashed admin session token.
func (s *Store) CreateAdminSession(ctx context.Context, session model.AdminSession) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO admin_sessions
		(token_hash, csrf, username, created_unix, expires_unix, last_seen_unix, ip, user_agent)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		session.TokenHash, session.CSRF, session.Username, session.CreatedUnix,
		session.ExpiresUnix, session.LastSeenUnix, session.IP, session.UserAgent)
	if err != nil {
		return fmt.Errorf("create admin session: %w", err)
	}
	return nil
}

// GetAdminSession loads a live session by token hash. Expired rows are deleted
// and reported as not found.
func (s *Store) GetAdminSession(ctx context.Context, tokenHash string) (*model.AdminSession, error) {
	var session model.AdminSession
	err := s.db.QueryRowContext(ctx, `SELECT token_hash, csrf, username, created_unix,
		expires_unix, last_seen_unix, ip, user_agent FROM admin_sessions WHERE token_hash = ?`,
		tokenHash).Scan(&session.TokenHash, &session.CSRF, &session.Username,
		&session.CreatedUnix, &session.ExpiresUnix, &session.LastSeenUnix,
		&session.IP, &session.UserAgent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get admin session: %w", err)
	}
	now := time.Now().UnixMilli()
	if session.ExpiresUnix <= now {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash = ?`, tokenHash)
		return nil, ErrNotFound
	}
	if now-session.LastSeenUnix > 5*60*1000 {
		_, _ = s.db.ExecContext(ctx, `UPDATE admin_sessions SET last_seen_unix = ? WHERE token_hash = ?`, now, tokenHash)
		session.LastSeenUnix = now
	}
	return &session, nil
}

// DeleteAdminSession removes one session.
func (s *Store) DeleteAdminSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash = ?`, tokenHash)
	return err
}

// DeleteExpiredAdminSessions prunes expired sessions.
func (s *Store) DeleteExpiredAdminSessions(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE expires_unix <= ?`, time.Now().UnixMilli())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// CountPasskeys returns the number of registered WebAuthn credentials.
func (s *Store) CountPasskeys(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys`).Scan(&n)
	return n, err
}

// AddPasskey stores a WebAuthn credential.
func (s *Store) AddPasskey(ctx context.Context, credentialID []byte, name, credentialJSON string, signCount int64) error {
	now := time.Now().UnixMilli()
	_, err := s.db.ExecContext(ctx, `INSERT INTO passkeys
		(credential_id, name, credential_json, created_unix, last_used_unix, sign_count)
		VALUES (?, ?, ?, ?, 0, ?)`,
		credentialID, name, credentialJSON, now, signCount)
	if err != nil {
		return fmt.Errorf("add passkey: %w", err)
	}
	return nil
}

// ListPasskeys returns all registered credentials, newest first.
func (s *Store) ListPasskeys(ctx context.Context) ([]model.Passkey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, credential_id, name, credential_json,
		created_unix, last_used_unix, sign_count FROM passkeys ORDER BY created_unix DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Passkey
	for rows.Next() {
		var p model.Passkey
		if err := rows.Scan(&p.ID, &p.CredentialID, &p.Name, &p.CredentialJSON,
			&p.CreatedUnix, &p.LastUsedUnix, &p.SignCount); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeletePasskey removes one credential by row ID.
func (s *Store) DeletePasskey(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM passkeys WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdatePasskeyUsage records the credential counter and last-used time after a
// successful assertion.
func (s *Store) UpdatePasskeyUsage(ctx context.Context, credentialID []byte, signCount int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE passkeys SET sign_count = ?, last_used_unix = ?
		WHERE credential_id = ?`, signCount, time.Now().UnixMilli(), credentialID)
	return err
}
