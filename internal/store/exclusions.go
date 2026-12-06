package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/RogerBergling/hook/internal/model"
)

// ListExcludedIPs returns admin-managed capture exclusions, newest first.
func (s *Store) ListExcludedIPs(ctx context.Context) ([]model.ExcludedIP, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, cidr, note, created_unix, created_by
		FROM excluded_ips ORDER BY created_unix DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ExcludedIP
	for rows.Next() {
		var x model.ExcludedIP
		if err := rows.Scan(&x.ID, &x.CIDR, &x.Note, &x.CreatedUnix, &x.CreatedBy); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// AddExcludedIP inserts one admin-managed exclusion.
func (s *Store) AddExcludedIP(ctx context.Context, cidr, note, actor string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO excluded_ips (cidr, note, created_unix, created_by)
		VALUES (?, ?, ?, ?)`, cidr, note, time.Now().UnixMilli(), actor)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrExclusionExists
		}
		return fmt.Errorf("add excluded IP: %w", err)
	}
	return nil
}

// DeleteExcludedIP removes one admin-managed exclusion.
func (s *Store) DeleteExcludedIP(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM excluded_ips WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// CountExcludedIPs returns the number of admin-managed exclusions.
func (s *Store) CountExcludedIPs(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM excluded_ips`).Scan(&n)
	return n, err
}

// ErrExclusionExists is returned for a duplicate CIDR.
var ErrExclusionExists = errors.New("exclusion already exists")
