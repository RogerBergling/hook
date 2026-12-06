// Package exclusions maintains the effective capture IP exclusion list.
// Environment entries are combined with admin-managed SQLite entries and
// published as an immutable snapshot for fast request-path checks.
package exclusions

import (
	"context"
	"log/slog"
	"net/netip"
	"sync/atomic"

	"github.com/RogerBergling/hook/internal/store"
)

// Manager owns the effective exclusion snapshot.
type Manager struct {
	store   *store.Store
	env     []netip.Prefix
	log     *slog.Logger
	current atomic.Pointer[[]netip.Prefix]
}

// New builds a manager from the environment baseline and current database rows.
func New(ctx context.Context, st *store.Store, env []netip.Prefix, log *slog.Logger) (*Manager, error) {
	m := &Manager{
		store: st,
		env:   append([]netip.Prefix(nil), env...),
		log:   log,
	}
	if err := m.Reload(ctx); err != nil {
		return nil, err
	}
	return m, nil
}

// Reload rebuilds the effective list from SQLite plus the environment baseline.
func (m *Manager) Reload(ctx context.Context) error {
	rows, err := m.store.ListExcludedIPs(ctx)
	if err != nil {
		return err
	}
	list := make([]netip.Prefix, 0, len(m.env)+len(rows))
	list = append(list, m.env...)
	for _, row := range rows {
		prefix, err := netip.ParsePrefix(row.CIDR)
		if err != nil {
			m.log.Warn("ignoring invalid stored exclusion", "id", row.ID, "cidr", row.CIDR, "err", err)
			continue
		}
		list = append(list, prefix.Masked())
	}
	m.current.Store(&list)
	return nil
}

// Excluded reports whether a resolved client IP matches the effective list.
func (m *Manager) Excluded(ip string) bool {
	ptr := m.current.Load()
	if ptr == nil || len(*ptr) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range *ptr {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// Env returns the environment baseline.
func (m *Manager) Env() []netip.Prefix {
	return append([]netip.Prefix(nil), m.env...)
}
