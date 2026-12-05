package admin

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/RogerBergling/hook/internal/model"
	"github.com/RogerBergling/hook/internal/store"
)

type securityPageData struct {
	Base
	Session         *model.AdminSession
	Passkeys        []model.Passkey
	WebAuthnEnabled bool
	PasskeyOriginOK bool
	CurrentOrigin   string
	RPID            string
	Origins         string
}

func (s *Server) securityPage(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	if session == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	passkeys, err := s.store.ListPasskeys(r.Context())
	if err != nil {
		s.log.Error("list passkeys", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not load passkeys.")
		return
	}
	data := securityPageData{
		Base:            s.base(r, "Security", "security"),
		Session:         session,
		Passkeys:        passkeys,
		WebAuthnEnabled: s.webauthn != nil,
		PasskeyOriginOK: s.webAuthnOriginOK(r),
		CurrentOrigin:   s.requestOrigin(r),
		RPID:            s.cfg.WebAuthnRPID,
		Origins:         strings.Join(s.cfg.WebAuthnOrigins, ", "),
	}
	s.render(w, r, "security", data)
}

func (s *Server) deletePasskey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid passkey ID.")
		return
	}
	if err := s.store.DeletePasskey(r.Context(), id); err != nil {
		if err == store.ErrNotFound {
			s.renderError(w, r, http.StatusNotFound, "Passkey not found.")
			return
		}
		s.log.Error("delete passkey", "id", id, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not delete passkey.")
		return
	}
	s.audit(r.Context(), r, "passkey.delete", "id="+strconv.FormatInt(id, 10))
	redirectBack(w, r, "/security", "Passkey removed.")
}
