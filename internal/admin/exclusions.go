package admin

import (
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/RogerBergling/hook/internal/model"
	"github.com/RogerBergling/hook/internal/store"
)

type exclusionsPageData struct {
	Base
	Entries []model.ExcludedIP
	Env     string
}

func (s *Server) exclusionsPage(w http.ResponseWriter, r *http.Request) {
	entries, err := s.store.ListExcludedIPs(r.Context())
	if err != nil {
		s.log.Error("list exclusions", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not load exclusions.")
		return
	}
	data := exclusionsPageData{
		Base:    s.base(r, "Exclusions", "exclusions"),
		Entries: entries,
		Env:     excludeList(s.cfg.ExcludeCIDRs),
	}
	s.render(w, r, "exclusions", data)
}

func (s *Server) addExclusion(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimSpace(r.FormValue("cidr"))
	note := limitRunes(strings.TrimSpace(r.FormValue("note")), 200)
	prefix, err := parseExclusion(raw)
	if err != nil {
		redirectBack(w, r, "/exclusions", "Enter a valid IP address or CIDR.")
		return
	}
	canonical := prefix.String()
	for _, envPrefix := range s.cfg.ExcludeCIDRs {
		if envPrefix.Masked() == prefix {
			redirectBack(w, r, "/exclusions", "That address is already excluded by EXCLUDE_IPS.")
			return
		}
	}
	actor := s.cfg.AdminUser
	if session := sessionFrom(r); session != nil {
		actor = session.Username
	}
	if err := s.store.AddExcludedIP(r.Context(), canonical, note, actor); err != nil {
		if errors.Is(err, store.ErrExclusionExists) {
			redirectBack(w, r, "/exclusions", "That address is already in the exclusion list.")
			return
		}
		s.log.Error("add exclusion", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not add exclusion.")
		return
	}
	if err := s.exclusions.Reload(r.Context()); err != nil {
		s.log.Error("reload exclusions", "err", err)
	}
	s.audit(r.Context(), r, "exclusion.add", "cidr="+canonical+" note="+note)
	redirectBack(w, r, "/exclusions", "Exclusion added.")
}

func (s *Server) deleteExclusion(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid exclusion ID.")
		return
	}
	if err := s.store.DeleteExcludedIP(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "Exclusion not found.")
			return
		}
		s.log.Error("delete exclusion", "id", id, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not delete exclusion.")
		return
	}
	if err := s.exclusions.Reload(r.Context()); err != nil {
		s.log.Error("reload exclusions", "err", err)
	}
	s.audit(r.Context(), r, "exclusion.delete", "id="+strconv.FormatInt(id, 10))
	redirectBack(w, r, "/exclusions", "Exclusion removed.")
}

func parseExclusion(raw string) (netip.Prefix, error) {
	if strings.Contains(raw, "/") {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, err
		}
		return prefix.Masked(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
