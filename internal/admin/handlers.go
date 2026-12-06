package admin

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/RogerBergling/hook/internal/model"
	"github.com/RogerBergling/hook/internal/store"
)

type chartBar struct {
	X     int
	Y     int
	W     int
	H     int
	Label string
	Title string
	Zero  bool
}

type dashboardData struct {
	Base
	Stats         model.Stats
	Chart         []chartBar
	RetentionDays int
	MaxDBBytes    int64
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.Stats(r.Context())
	if err != nil {
		s.log.Error("dashboard stats", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not load dashboard statistics.")
		return
	}
	chart := buildChart(stats.Hourly)
	data := dashboardData{
		Base:          s.base(r, "Dashboard", "dashboard"),
		Stats:         stats,
		Chart:         chart,
		RetentionDays: s.cfg.RetentionDays,
		MaxDBBytes:    s.cfg.MaxDBBytes,
	}
	s.render(w, r, "dashboard", data)
}

func buildChart(hours []model.HourCount) []chartBar {
	var max int64 = 1
	for _, h := range hours {
		if h.Count > max {
			max = h.Count
		}
	}
	bars := make([]chartBar, 0, len(hours))
	for i, h := range hours {
		height := int(h.Count * 88 / max)
		if h.Count > 0 && height < 3 {
			height = 3
		}
		if h.Count == 0 {
			height = 2
		}
		bars = append(bars, chartBar{
			X:     i*30 + 2,
			Y:     102 - height,
			W:     24,
			H:     height,
			Label: h.Start.Format("15:04"),
			Title: fmt.Sprintf("%s UTC — %d requests", h.Start.Format("15:04"), h.Count),
			Zero:  h.Count == 0,
		})
	}
	return bars
}

type filtersView struct {
	Query   string
	IP      string
	Method  string
	Path    string
	Status  string
	Session string
	Tag     string
	Starred string
	Body    string
	Since   string
	From    string
	To      string
	Sort    string
	Per     int
}

type requestsData struct {
	Base
	Requests   []model.Summary
	Pagination Pagination
	Filters    filtersView
	Filtered   int64
	HasFilter  bool
	ExportJSON string
	ExportCSV  string
	ReturnTo   string
}

func (s *Server) requestsPage(w http.ResponseWriter, r *http.Request) {
	filter, view, page, per := parseRequestFilters(r)
	filter.Limit = per
	filter.Offset = (page - 1) * per
	rows, total, err := s.store.ListRequests(r.Context(), filter)
	if err != nil {
		s.log.Error("list requests", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not load requests.")
		return
	}
	exportQ := cloneValues(r.URL.Query())
	exportQ.Set("format", "json")
	exportJSON := "/export?" + exportQ.Encode()
	exportQ.Set("format", "csv")
	exportCSV := "/export?" + exportQ.Encode()
	data := requestsData{
		Base:       s.base(r, "Requests", "requests"),
		Requests:   rows,
		Pagination: newPagination(r, total, page, per),
		Filters:    view,
		Filtered:   total,
		HasFilter:  hasRequestFilter(view),
		ExportJSON: exportJSON,
		ExportCSV:  exportCSV,
		ReturnTo:   r.URL.RequestURI(),
	}
	s.render(w, r, "requests", data)
}

func parseRequestFilters(r *http.Request) (model.Filter, filtersView, int, int) {
	q := r.URL.Query()
	view := filtersView{
		Query:   strings.TrimSpace(q.Get("q")),
		IP:      strings.TrimSpace(q.Get("ip")),
		Method:  strings.TrimSpace(q.Get("method")),
		Path:    strings.TrimSpace(q.Get("path")),
		Status:  strings.TrimSpace(q.Get("status")),
		Session: strings.TrimSpace(q.Get("session")),
		Tag:     strings.TrimSpace(q.Get("tag")),
		Starred: q.Get("starred"),
		Body:    q.Get("body"),
		Since:   q.Get("since"),
		From:    strings.TrimSpace(q.Get("from")),
		To:      strings.TrimSpace(q.Get("to")),
		Sort:    q.Get("sort"),
		Per:     atoiDefault(q.Get("per"), 50),
	}
	if view.Sort == "" {
		view.Sort = "time_desc"
	}
	if view.Per != 25 && view.Per != 50 && view.Per != 100 && view.Per != 200 {
		view.Per = 50
	}
	page := atoiDefault(q.Get("page"), 1)
	if page < 1 {
		page = 1
	}
	filter := model.Filter{
		Query:     view.Query,
		IP:        view.IP,
		Method:    view.Method,
		Path:      view.Path,
		SessionID: view.Session,
		Tag:       view.Tag,
		Sort:      view.Sort,
	}
	if view.Status != "" {
		if n, err := strconv.Atoi(view.Status); err == nil && n >= 100 && n <= 599 {
			filter.Status = n
		}
	}
	switch view.Starred {
	case "1":
		v := true
		filter.Starred = &v
	case "0":
		v := false
		filter.Starred = &v
	}
	switch view.Body {
	case "1":
		v := true
		filter.HasBody = &v
	case "0":
		v := false
		filter.HasBody = &v
	}
	if view.From != "" || view.To != "" {
		if t, ok := parseTimeValue(view.From, false); ok {
			filter.Since = &t
		}
		if t, ok := parseTimeValue(view.To, true); ok {
			filter.Until = &t
		}
	} else {
		now := time.Now().UTC()
		switch view.Since {
		case "15m":
			t := now.Add(-15 * time.Minute)
			filter.Since = &t
		case "1h":
			t := now.Add(-time.Hour)
			filter.Since = &t
		case "6h":
			t := now.Add(-6 * time.Hour)
			filter.Since = &t
		case "24h":
			t := now.Add(-24 * time.Hour)
			filter.Since = &t
		case "7d":
			t := now.Add(-7 * 24 * time.Hour)
			filter.Since = &t
		case "30d":
			t := now.Add(-30 * 24 * time.Hour)
			filter.Since = &t
		}
	}
	return filter, view, page, view.Per
}

func hasRequestFilter(v filtersView) bool {
	return v.Query != "" || v.IP != "" || v.Method != "" || v.Path != "" || v.Status != "" ||
		v.Session != "" || v.Tag != "" || v.Starred != "" || v.Body != "" || v.Since != "" ||
		v.From != "" || v.To != ""
}

func atoiDefault(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

type sessionsData struct {
	Base
	Sessions   []model.Session
	Pagination Pagination
	Query      string
	Starred    string
	Sort       string
	Per        int
	HasFilter  bool
}

func (s *Server) sessionsPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	per := atoiDefault(q.Get("per"), 50)
	if per != 25 && per != 50 && per != 100 && per != 200 {
		per = 50
	}
	sf := model.SessionFilter{
		Query:   strings.TrimSpace(q.Get("q")),
		Starred: boolFilter(q.Get("starred")),
		Sort:    q.Get("sort"),
	}
	if sf.Sort == "" {
		sf.Sort = "last_desc"
	}
	page := atoiDefault(q.Get("page"), 1)
	if page < 1 {
		page = 1
	}
	sf.Limit = per
	sf.Offset = (page - 1) * per
	rows, total, err := s.store.ListSessions(r.Context(), sf)
	if err != nil {
		s.log.Error("list sessions", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not load sessions.")
		return
	}
	data := sessionsData{
		Base:       s.base(r, "Sessions", "sessions"),
		Sessions:   rows,
		Pagination: newPagination(r, total, page, per),
		Query:      sf.Query,
		Starred:    q.Get("starred"),
		Sort:       sf.Sort,
		Per:        per,
		HasFilter:  sf.Query != "" || q.Get("starred") != "",
	}
	s.render(w, r, "sessions", data)
}

func boolFilter(v string) *bool {
	switch v {
	case "1":
		b := true
		return &b
	case "0":
		b := false
		return &b
	default:
		return nil
	}
}

type sessionDetailData struct {
	Base
	Session    *model.Session
	Requests   []model.Summary
	Pagination Pagination
}

func (s *Server) sessionDetail(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("id")
	session, err := s.store.GetSession(r.Context(), sessionID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "Session not found.")
			return
		}
		s.log.Error("get session", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not load session.")
		return
	}
	page := atoiDefault(r.URL.Query().Get("page"), 1)
	if page < 1 {
		page = 1
	}
	const per = 100
	rows, total, err := s.store.ListRequests(r.Context(), model.Filter{
		SessionID: sessionID, Limit: per, Offset: (page - 1) * per, Sort: "time_asc",
	})
	if err != nil {
		s.log.Error("session requests", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not load session requests.")
		return
	}
	data := sessionDetailData{
		Base:       s.base(r, "Session", "sessions"),
		Session:    session,
		Requests:   rows,
		Pagination: newPagination(r, total, page, per),
	}
	s.render(w, r, "session_detail", data)
}

func (s *Server) starRequest(w http.ResponseWriter, r *http.Request) {
	id, err := requestID(r)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid request ID.")
		return
	}
	starred := r.FormValue("starred") == "1"
	if err := s.store.SetRequestStar(r.Context(), id, starred); err != nil {
		s.renderError(w, r, http.StatusNotFound, "Request not found.")
		return
	}
	s.audit(r.Context(), r, "request.star", fmt.Sprintf("id=%d starred=%t", id, starred))
	redirectBack(w, r, fmt.Sprintf("/requests/%d", id), "Request updated.")
}

func (s *Server) metaRequest(w http.ResponseWriter, r *http.Request) {
	id, err := requestID(r)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid request ID.")
		return
	}
	note := limitRunes(r.FormValue("note"), 20000)
	tags := limitRunes(r.FormValue("tags"), 2000)
	if err := s.store.SetRequestMeta(r.Context(), id, note, tags); err != nil {
		s.renderError(w, r, http.StatusNotFound, "Request not found.")
		return
	}
	s.audit(r.Context(), r, "request.meta", fmt.Sprintf("id=%d tags=%q", id, tags))
	redirectBack(w, r, fmt.Sprintf("/requests/%d", id), "Note and tags saved.")
}

func (s *Server) deleteRequest(w http.ResponseWriter, r *http.Request) {
	id, err := requestID(r)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid request ID.")
		return
	}
	req, _, err := s.store.GetRequest(r.Context(), id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Request not found.")
		return
	}
	if err := s.store.DeleteRequest(r.Context(), id); err != nil {
		s.log.Error("delete request", "id", id, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not delete request.")
		return
	}
	s.audit(r.Context(), r, "request.delete", fmt.Sprintf("id=%d uid=%s ip=%s method=%s path=%s", id, req.UID, req.ClientIP, req.Method, req.Path))
	redirectBack(w, r, "/requests", "Request deleted.")
}

func (s *Server) bulkRequests(w http.ResponseWriter, r *http.Request) {
	action := r.FormValue("action")
	rawIDs := r.Form["ids"]
	if len(rawIDs) > 1000 {
		rawIDs = rawIDs[:1000]
	}
	ids := make([]int64, 0, len(rawIDs))
	for _, raw := range rawIDs {
		if id, err := strconv.ParseInt(raw, 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		redirectBack(w, r, "/requests", "No requests selected.")
		return
	}
	switch action {
	case "star", "unstar":
		starred := action == "star"
		var n int
		for _, id := range ids {
			if err := s.store.SetRequestStar(r.Context(), id, starred); err == nil {
				n++
			}
		}
		s.audit(r.Context(), r, "request.bulk."+action, fmt.Sprintf("count=%d", n))
		redirectBack(w, r, "/requests", fmt.Sprintf("%d request(s) updated.", n))
	case "delete":
		n, err := s.store.DeleteRequests(r.Context(), ids)
		if err != nil {
			s.log.Error("bulk delete", "err", err)
			s.renderError(w, r, http.StatusInternalServerError, "Could not delete selected requests.")
			return
		}
		s.audit(r.Context(), r, "request.bulk.delete", fmt.Sprintf("count=%d", n))
		redirectBack(w, r, "/requests", fmt.Sprintf("%d request(s) deleted.", n))
	default:
		s.renderError(w, r, http.StatusBadRequest, "Unknown bulk action.")
	}
}

func (s *Server) starSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	starred := r.FormValue("starred") == "1"
	if err := s.store.SetSessionStar(r.Context(), id, starred); err != nil {
		s.renderError(w, r, http.StatusNotFound, "Session not found.")
		return
	}
	s.audit(r.Context(), r, "session.star", fmt.Sprintf("id=%s starred=%t", id, starred))
	redirectBack(w, r, "/sessions/"+url.PathEscape(id), "Session updated.")
}

func (s *Server) metaSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	label := limitRunes(r.FormValue("label"), 200)
	note := limitRunes(r.FormValue("note"), 20000)
	if err := s.store.SetSessionMeta(r.Context(), id, label, note); err != nil {
		s.renderError(w, r, http.StatusNotFound, "Session not found.")
		return
	}
	s.audit(r.Context(), r, "session.meta", fmt.Sprintf("id=%s label=%q", id, label))
	redirectBack(w, r, "/sessions/"+url.PathEscape(id), "Session saved.")
}

func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	count, err := s.store.DeleteSession(r.Context(), id)
	if err != nil {
		s.log.Error("delete session", "id", id, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not delete session.")
		return
	}
	s.audit(r.Context(), r, "session.delete", fmt.Sprintf("id=%s requests=%d", id, count))
	redirectBack(w, r, "/sessions", fmt.Sprintf("Session and %d request(s) deleted.", count))
}

type purgePageData struct {
	Base
	Requests      int64
	Sessions      int64
	FileBytes     int64
	LiveBytes     int64
	RetentionDays int
	MaxDBBytes    int64
}

func (s *Server) purgePage(w http.ResponseWriter, r *http.Request) {
	requests, sessions, err := s.store.Counts(r.Context())
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not load purge counts.")
		return
	}
	fileBytes, liveBytes := s.store.Size(r.Context())
	data := purgePageData{
		Base:          s.base(r, "Purge", "purge"),
		Requests:      requests,
		Sessions:      sessions,
		FileBytes:     fileBytes,
		LiveBytes:     liveBytes,
		RetentionDays: s.cfg.RetentionDays,
		MaxDBBytes:    s.cfg.MaxDBBytes,
	}
	s.render(w, r, "purge", data)
}

func (s *Server) purge(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("confirm") != "PURGE" {
		redirectBack(w, r, "/purge", "Type PURGE exactly to confirm.")
		return
	}
	mode := r.FormValue("mode")
	opts := model.PurgeOptions{Mode: mode, ClearAudit: r.FormValue("clear_audit") == "1"}
	switch mode {
	case "all":
	case "older_than":
		days := atoiDefault(r.FormValue("days"), 0)
		if days < 1 || days > 36500 {
			redirectBack(w, r, "/purge", "Enter a number of days between 1 and 36500.")
			return
		}
		opts.OlderThan = time.Now().UTC().AddDate(0, 0, -days)
	case "ip":
		raw := strings.TrimSpace(r.FormValue("ip"))
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			redirectBack(w, r, "/purge", "Enter a valid IP address.")
			return
		}
		opts.IP = addr.Unmap().String()
	default:
		redirectBack(w, r, "/purge", "Choose a purge mode.")
		return
	}
	deleted, err := s.store.Purge(r.Context(), opts)
	if err != nil {
		s.log.Error("purge", "mode", mode, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Purge failed.")
		return
	}
	if !opts.ClearAudit {
		details := fmt.Sprintf("mode=%s deleted=%d", mode, deleted)
		if mode == "ip" {
			details += " ip=" + opts.IP
		}
		if mode == "older_than" {
			details += " older_than=" + opts.OlderThan.Format(time.RFC3339)
		}
		s.audit(r.Context(), r, "data.purge", details)
	} else {
		s.log.Warn("data purged including audit log", "mode", mode, "deleted", deleted)
	}
	redirectBack(w, r, "/", fmt.Sprintf("Purged %d request(s).", deleted))
}

type auditData struct {
	Base
	Entries []model.AuditEntry
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	entries, err := s.store.ListAudit(r.Context(), 500)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not load audit log.")
		return
	}
	data := auditData{Base: s.base(r, "Audit", "audit"), Entries: entries}
	s.render(w, r, "audit", data)
}

type helpData struct {
	Base
	CaptureAddr     string
	AdminAddr       string
	MaxBodyBytes    int64
	RetentionDays   int
	MaxDBBytes      int64
	AllowedCIDRs    string
	ExcludeIPs      string
	TrustProxy      bool
	Version         string
	SessionTTL      string
	WebAuthnRPID    string
	WebAuthnEnabled bool
	SMTPEnabled     bool
	SMTPHost        string
}

func (s *Server) helpPage(w http.ResponseWriter, r *http.Request) {
	data := helpData{
		Base:            s.base(r, "Help", "help"),
		CaptureAddr:     s.cfg.CaptureAddr,
		AdminAddr:       s.cfg.AdminAddr,
		MaxBodyBytes:    s.cfg.MaxBodyBytes,
		RetentionDays:   s.cfg.RetentionDays,
		MaxDBBytes:      s.cfg.MaxDBBytes,
		AllowedCIDRs:    prefixList(s.cfg.AdminAllowedCIDRs),
		ExcludeIPs:      excludeList(s.cfg.ExcludeCIDRs),
		TrustProxy:      s.cfg.TrustProxy,
		Version:         s.version,
		SessionTTL:      s.cfg.AdminSessionTTL.String(),
		WebAuthnRPID:    s.cfg.WebAuthnRPID,
		WebAuthnEnabled: s.webauthn != nil,
		SMTPEnabled:     s.cfg.SMTPEnabled,
		SMTPHost:        s.cfg.SMTPHost,
	}
	s.render(w, r, "help", data)
}

func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	filter, view, _, _ := parseRequestFilters(r)
	filter.Limit = 200
	filter.Offset = 0
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "json"
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	switch format {
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="hook-requests-`+stamp+`.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"id", "uid", "received_at", "client_ip", "method", "host", "path", "query", "content_type", "body_size", "status", "duration_ms", "session_id", "starred", "note", "tags"})
		for {
			rows, total, err := s.store.ListRequests(r.Context(), filter)
			if err != nil {
				s.log.Error("export csv", "err", err)
				return
			}
			for _, row := range rows {
				_ = cw.Write([]string{
					strconv.FormatInt(row.ID, 10), csvSafe(row.UID), csvSafe(row.ReceivedAt.UTC().Format(time.RFC3339Nano)),
					csvSafe(row.ClientIP), csvSafe(row.Method), csvSafe(row.Host), csvSafe(row.Path), csvSafe(row.RawQuery), csvSafe(row.ContentType),
					strconv.FormatInt(row.BodySize, 10), strconv.Itoa(row.Status),
					strconv.FormatInt(row.DurationMS, 10), csvSafe(row.SessionID),
					strconv.FormatBool(row.Starred), csvSafe(row.Note), csvSafe(row.Tags),
				})
			}
			cw.Flush()
			filter.Offset += len(rows)
			if int64(filter.Offset) >= total || len(rows) == 0 {
				break
			}
		}
		cw.Flush()
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="hook-requests-`+stamp+`.json"`)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_, _ = w.Write([]byte(`{"exported_at":`))
		_ = enc.Encode(time.Now().UTC())
		_, _ = w.Write([]byte(`,"filter":`))
		_ = enc.Encode(view)
		_, _ = w.Write([]byte(`,"requests":[`))
		first := true
		for {
			rows, total, err := s.store.ListRequests(r.Context(), filter)
			if err != nil {
				s.log.Error("export json", "err", err)
				return
			}
			for _, row := range rows {
				if !first {
					_, _ = w.Write([]byte(","))
				}
				first = false
				if err := enc.Encode(row); err != nil {
					return
				}
			}
			filter.Offset += len(rows)
			if int64(filter.Offset) >= total || len(rows) == 0 {
				break
			}
		}
		_, _ = w.Write([]byte(`]}`))
	default:
		s.renderError(w, r, http.StatusBadRequest, "Unknown export format.")
	}
}

// csvSafe prevents spreadsheet formula injection from captured values.
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	default:
		return s
	}
}

func excludeList(prefixes []netip.Prefix) string {
	if len(prefixes) == 0 {
		return "(none)"
	}
	parts := make([]string, len(prefixes))
	for i, p := range prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, ", ")
}

func prefixList(prefixes []netip.Prefix) string {
	if len(prefixes) == 0 {
		return "(allow all)"
	}
	parts := make([]string, len(prefixes))
	for i, p := range prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, ", ")
}
