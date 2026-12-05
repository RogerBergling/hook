package admin

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/RogerBergling/hook/internal/model"
	"github.com/RogerBergling/hook/internal/store"
)

type requestDetailData struct {
	Base
	Request      *model.Request
	Session      *model.Session
	Params       []paramGroup
	Body         bodyView
	Tokens       []tokenView
	Curl         string
	RawPreview   string
	HTTPStatus   string
	ContentType  string
	CookieHeader string
	FieldCount   int
}

type paramGroup struct {
	Name   string
	Fields []model.FormFieldRow
}

type bodyView struct {
	Kind      string
	Text      string
	Pretty    string
	Hex       string
	Note      string
	Shown     int64
	Total     int64
	Truncated bool
}

type tokenView struct {
	Kind    string
	Label   string
	Value   string
	Decoded string
	Warning string
}

var jwtPattern = regexp.MustCompile(`[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)

func (s *Server) requestDetail(w http.ResponseWriter, r *http.Request) {
	id, err := requestID(r)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid request ID.")
		return
	}
	req, fields, err := s.store.GetRequest(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "Request not found.")
			return
		}
		s.log.Error("get request", "id", id, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not load request.")
		return
	}
	var session *model.Session
	if req.SessionID != "" {
		session, _ = s.store.GetSession(r.Context(), req.SessionID)
	}
	groups := groupFields(fields)
	data := requestDetailData{
		Base:         s.base(r, fmt.Sprintf("Request #%d", req.ID), "requests"),
		Request:      req,
		Session:      session,
		Params:       groups,
		Body:         s.buildBodyView(req),
		Tokens:       extractTokens(req, fields),
		Curl:         buildCurl(req),
		RawPreview:   rawPreview(req, s.cfg.PreviewBytes),
		HTTPStatus:   fmt.Sprintf("%d %s", req.Status, http.StatusText(req.Status)),
		ContentType:  req.ContentType,
		CookieHeader: headerValue(req.Headers, "Cookie"),
		FieldCount:   len(fields),
	}
	s.render(w, r, "request_detail", data)
}

func headerValue(headers []model.Header, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

func groupFields(fields []model.FormFieldRow) []paramGroup {
	order := []string{"query", "form", "multipart", "json", "cookie"}
	names := map[string]string{
		"query": "Query parameters", "form": "Form fields", "multipart": "Multipart fields",
		"json": "JSON fields", "cookie": "Cookies",
	}
	var out []paramGroup
	seen := map[string]bool{}
	for _, source := range order {
		var group []model.FormFieldRow
		for _, f := range fields {
			if f.Source == source {
				group = append(group, f)
			}
		}
		if len(group) > 0 {
			out = append(out, paramGroup{Name: names[source], Fields: group})
			seen[source] = true
		}
	}
	for _, f := range fields {
		if !seen[f.Source] {
			var group []model.FormFieldRow
			for _, g := range fields {
				if g.Source == f.Source {
					group = append(group, g)
				}
			}
			out = append(out, paramGroup{Name: f.Source, Fields: group})
			seen[f.Source] = true
		}
	}
	return out
}

func (s *Server) buildBodyView(req *model.Request) bodyView {
	total := int64(len(req.Body))
	limit := s.cfg.PreviewBytes
	if limit <= 0 || limit > total {
		limit = total
	}
	raw := req.Body
	if int64(len(raw)) > limit {
		raw = raw[:limit]
	}
	view := bodyView{Shown: int64(len(raw)), Total: total, Truncated: int64(len(raw)) < total}
	ct := strings.ToLower(req.ContentType)
	switch {
	case strings.HasPrefix(ct, "multipart/form-data"):
		view.Kind = "multipart"
		view.Note = "Multipart payload. Parsed fields and uploaded file metadata are shown below; download the raw body for exact bytes."
		return view
	case req.Parsed.JSON || strings.Contains(ct, "json"):
		view.Kind = "json"
		if req.BodyText != "" {
			view.Text = truncateText(req.BodyText, int(limit))
			if int64(len(req.BodyText)) <= limit {
				var buf bytes.Buffer
				if err := json.Indent(&buf, []byte(req.BodyText), "", "  "); err == nil {
					view.Pretty = truncateText(buf.String(), int(limit)*2)
				}
			}
		}
	case req.Parsed.XML || strings.Contains(ct, "xml") || (!view.Truncated && bytes.HasPrefix(bytes.TrimSpace(req.Body), []byte("<"))):
		view.Kind = "xml"
		if req.BodyText != "" {
			view.Text = truncateText(req.BodyText, int(limit))
			if int64(len(req.BodyText)) <= limit {
				view.Pretty = truncateText(prettyXML([]byte(req.BodyText)), int(limit)*2)
			}
		}
	case strings.Contains(ct, "x-www-form-urlencoded"):
		view.Kind = "form"
		if req.BodyText != "" {
			view.Text = truncateText(req.BodyText, int(limit))
		}
	case req.BodyText != "":
		view.Kind = "text"
		view.Text = truncateText(req.BodyText, int(limit))
	}
	if view.Kind != "multipart" && view.Text == "" && view.Pretty == "" && view.Hex == "" && total > 0 {
		view.Kind = "binary"
		hexLimit := raw
		if len(hexLimit) > 4096 {
			hexLimit = hexLimit[:4096]
		}
		view.Hex = hex.Dump(hexLimit)
		view.Note = "Binary or non-UTF-8 body. Showing a hex preview; download the raw body for exact bytes."
	}
	if view.Text == "" && view.Pretty == "" && view.Hex == "" && view.Kind != "multipart" {
		view.Text = "(empty body)"
	}
	if view.Truncated {
		if view.Note != "" {
			view.Note += " "
		}
		view.Note += fmt.Sprintf("Showing the first %s of %s. Download the raw request for the full body.", humanBytes(view.Shown), humanBytes(view.Total))
	}
	if req.BodyTruncated {
		view.Note += " Capture stopped at MAX_BODY_BYTES; the sender's original body was larger."
	}
	return view
}

func truncateText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && (s[n]&0xC0) == 0x80 {
		n--
	}
	return s[:n]
}

func prettyXML(raw []byte) string {
	if len(bytes.TrimSpace(raw)) == 0 {
		return ""
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ""
		}
		if err := enc.EncodeToken(tok); err != nil {
			return ""
		}
	}
	if err := enc.Flush(); err != nil {
		return ""
	}
	return buf.String()
}

func buildCurl(req *model.Request) string {
	target := req.Scheme + "://" + req.Host + req.Path
	if req.RawQuery != "" {
		target += "?" + req.RawQuery
	}
	if req.Host == "" {
		target = req.Path
	}
	var b strings.Builder
	fmt.Fprintf(&b, "curl -X %s %s", req.Method, shellQuote(target))
	bodyHeaders := map[string]bool{"host": true, "content-length": true, "transfer-encoding": true, "connection": true}
	if req.BodyEncoding != "" && req.BodyEncoding != "identity" {
		bodyHeaders["content-encoding"] = true
	}
	for _, h := range req.Headers {
		if bodyHeaders[strings.ToLower(h.Name)] {
			continue
		}
		fmt.Fprintf(&b, " \\\n  -H %s", shellQuote(h.Name+": "+h.Value))
	}
	if len(req.Body) > 0 && req.Method != http.MethodGet && req.Method != http.MethodHead {
		if req.BodyText != "" && len(req.BodyText) <= 64<<10 && !req.BodyTruncated && (req.BodyEncoding == "" || req.BodyEncoding == "identity") {
			fmt.Fprintf(&b, " \\\n  --data-binary %s", shellQuote(req.BodyText))
		} else {
			fmt.Fprintf(&b, "\n# Body (%s) omitted from this command. Use the raw download for exact bytes.", humanBytes(int64(len(req.Body))))
		}
	}
	return b.String()
}

func rawPreview(req *model.Request, limit int64) string {
	var b strings.Builder
	path := req.Path
	if req.RawQuery != "" {
		path += "?" + req.RawQuery
	}
	fmt.Fprintf(&b, "%s %s %s\r\n", req.Method, path, req.HTTPVersion)
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "host") {
			continue
		}
		fmt.Fprintf(&b, "%s: %s\r\n", h.Name, h.Value)
	}
	b.WriteString("\r\n")
	if int64(len(req.Body)) > limit {
		b.Write(req.Body[:limit])
		b.WriteString("\r\n\r\n[... body truncated in preview ...]")
	} else {
		b.Write(req.Body)
	}
	return b.String()
}

func extractTokens(req *model.Request, fields []model.FormFieldRow) []tokenView {
	var out []tokenView
	seen := map[string]bool{}
	add := func(t tokenView) {
		key := t.Kind + "|" + t.Value
		if t.Value == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, t)
	}
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "Authorization") {
			if strings.HasPrefix(h.Value, "Bearer ") {
				token := strings.TrimSpace(strings.TrimPrefix(h.Value, "Bearer "))
				if decoded, ok := decodeJWT(token); ok {
					add(tokenView{Kind: "JWT", Label: "Authorization: Bearer", Value: token, Decoded: decoded, Warning: "Decoded only — signature and claims were not verified."})
				}
			}
			if strings.HasPrefix(h.Value, "Basic ") {
				decoded, ok := decodeBasic(h.Value)
				if ok {
					add(tokenView{Kind: "Basic", Label: "Authorization: Basic", Value: h.Value, Decoded: decoded, Warning: "Decoded credentials. Treat as sensitive."})
				}
			}
		}
	}
	for _, f := range fields {
		name := strings.ToLower(f.Name)
		value := strings.TrimSpace(f.Value)
		if value == "" {
			continue
		}
		if strings.Contains(name, "saml") {
			if decoded, ok := decodeSAML(value); ok {
				add(tokenView{Kind: "SAML", Label: f.Source + " " + f.Name, Value: value, Decoded: decoded, Warning: "Decoded XML — signature was not verified."})
				continue
			}
		}
		if strings.Contains(name, "token") || strings.Contains(name, "assertion") || strings.HasSuffix(name, "jwt") {
			if decoded, ok := decodeJWT(value); ok {
				add(tokenView{Kind: "JWT", Label: f.Source + " " + f.Name, Value: value, Decoded: decoded, Warning: "Decoded only — signature and claims were not verified."})
			}
		}
	}
	if len(req.BodyText) > 0 {
		scanText := req.BodyText
		if len(scanText) > 1<<20 {
			scanText = scanText[:1<<20]
		}
		matches := jwtPattern.FindAllString(scanText, 20)
		for _, token := range matches {
			if decoded, ok := decodeJWT(token); ok {
				add(tokenView{Kind: "JWT", Label: "body", Value: token, Decoded: decoded, Warning: "Decoded only — signature and claims were not verified."})
			}
		}
	}
	return out
}

func decodeJWT(token string) (string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", false
	}
	decode := func(part string) ([]byte, error) {
		if b, err := base64.RawURLEncoding.DecodeString(part); err == nil {
			return b, nil
		}
		return base64.URLEncoding.DecodeString(part)
	}
	header, err := decode(parts[0])
	if err != nil {
		return "", false
	}
	payload, err := decode(parts[1])
	if err != nil {
		return "", false
	}
	var out bytes.Buffer
	var h any
	if err := json.Unmarshal(header, &h); err == nil {
		pretty, _ := json.MarshalIndent(h, "", "  ")
		out.WriteString("HEADER\n")
		out.Write(pretty)
	} else {
		out.WriteString("HEADER (raw)\n")
		out.Write(header)
	}
	out.WriteString("\n\nPAYLOAD\n")
	var p any
	if err := json.Unmarshal(payload, &p); err == nil {
		pretty, _ := json.MarshalIndent(p, "", "  ")
		out.Write(pretty)
	} else {
		out.Write(payload)
	}
	out.WriteString("\n\nSIGNATURE\n")
	out.WriteString(parts[2])
	out.WriteString("\n(not verified)")
	return truncateText(out.String(), 512<<10), true
}

func decodeBasic(value string) (string, bool) {
	raw := strings.TrimSpace(strings.TrimPrefix(value, "Basic "))
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return "", false
	}
	return string(decoded), true
}

func decodeSAML(value string) (string, bool) {
	value = strings.TrimSpace(value)
	value = strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\n', '\r', '\t':
			return -1
		default:
			return r
		}
	}, value)
	if decoded, err := base64.StdEncoding.DecodeString(value); err == nil {
		if out, ok := samlBytes(decoded); ok {
			return out, true
		}
	}
	if decoded, err := base64.RawURLEncoding.DecodeString(value); err == nil {
		if out, ok := samlBytes(decoded); ok {
			return out, true
		}
	}
	if decoded, err := url.QueryUnescape(value); err == nil {
		if out, ok := samlBytes([]byte(decoded)); ok {
			return out, true
		}
	}
	return "", false
}

func samlBytes(b []byte) (string, bool) {
	if len(b) > 4<<20 {
		return "", false
	}
	if len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err == nil {
			defer zr.Close()
			if out, err := io.ReadAll(io.LimitReader(zr, 4<<20)); err == nil {
				b = out
			}
		}
	} else if len(b) >= 2 && b[0] == 0x78 {
		zr, err := zlib.NewReader(bytes.NewReader(b))
		if err == nil {
			defer zr.Close()
			if out, err := io.ReadAll(io.LimitReader(zr, 4<<20)); err == nil {
				b = out
			}
		}
	}
	text := strings.TrimSpace(string(b))
	if !strings.HasPrefix(text, "<") {
		return "", false
	}
	pretty := prettyXML([]byte(text))
	if pretty == "" {
		return text, true
	}
	return pretty, true
}

func (s *Server) downloadRaw(w http.ResponseWriter, r *http.Request) {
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
	setDownloadHeaders(w, fmt.Sprintf("hook-request-%d.http", id), "application/octet-stream")
	w.Header().Set("X-Hook-Body-Truncated", fmt.Sprint(req.BodyTruncated))
	path := req.Path
	if req.RawQuery != "" {
		path += "?" + req.RawQuery
	}
	fmt.Fprintf(w, "%s %s %s\r\n", req.Method, path, req.HTTPVersion)
	hostWritten := false
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "host") {
			if !hostWritten {
				fmt.Fprintf(w, "Host: %s\r\n", req.Host)
				hostWritten = true
			}
			continue
		}
		fmt.Fprintf(w, "%s: %s\r\n", h.Name, h.Value)
	}
	if !hostWritten && req.Host != "" {
		fmt.Fprintf(w, "Host: %s\r\n", req.Host)
	}
	fmt.Fprint(w, "\r\n")
	_, _ = w.Write(req.Body)
}

func (s *Server) downloadBody(w http.ResponseWriter, r *http.Request) {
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
	name := fmt.Sprintf("hook-request-%d.body", id)
	ct := req.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	setDownloadHeaders(w, name, ct)
	w.Header().Set("X-Hook-Body-Truncated", fmt.Sprint(req.BodyTruncated))
	_, _ = w.Write(req.Body)
}

func setDownloadHeaders(w http.ResponseWriter, filename, contentType string) {
	if strings.ContainsAny(contentType, "\r\n") {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
}
