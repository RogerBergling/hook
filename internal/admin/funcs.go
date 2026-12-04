package admin

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func templateFuncs() template.FuncMap {
	return template.FuncMap{
		"timefmt":   func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000") },
		"timeshort": func(t time.Time) string { return t.UTC().Format("15:04:05") },
		"datefmt":   func(t time.Time) string { return t.UTC().Format("2006-01-02") },
		"rfc3339":   func(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) },
		"unixms":    func(ms int64) time.Time { return time.UnixMilli(ms).UTC() },
		"bytes":     humanBytes,
		"count":     humanCount,
		"statuscls": statusClass,
		"methodcls": methodClass,
		"short":     shortText,
		"pathq":     pathQuery,
		"taglist":   splitTags,
		"add":       func(a, b int) int { return a + b },
		"sub":       func(a, b int) int { return a - b },
		"mul":       func(a, b int) int { return a * b },
		"pct": func(part, total int64) int {
			if total == 0 {
				return 0
			}
			return int(part * 100 / total)
		},
		"urlquery":   url.QueryEscape,
		"shellquote": shellQuote,
		"default": func(v, fallback string) string {
			if v == "" {
				return fallback
			}
			return v
		},
		"contains":  strings.Contains,
		"hasprefix": strings.HasPrefix,
		"lower":     strings.ToLower,
		"join":      strings.Join,
		"yesno": func(b bool) string {
			if b {
				return "yes"
			}
			return "no"
		},
		"duration": func(ms int64) string { return fmt.Sprintf("%d ms", ms) },
		"unicode":  func(s string) int { return utf8.RuneCountInString(s) },
		"rotate": func(s string) string {
			if s == "asc" {
				return "desc"
			}
			return "asc"
		},
		"star": func(b bool) string {
			if b {
				return "★"
			}
			return "☆"
		},
		"sortlabel": sortLabel,
		"pageparam": pageParam,
		"itoa":      strconv.Itoa,
	}
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 4; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func humanCount(n int64) string {
	if n < 1000 {
		return strconv.FormatInt(n, 10)
	}
	if n < 1_000_000 {
		return fmt.Sprintf("%.1fk", float64(n)/1000)
	}
	return fmt.Sprintf("%.1fM", float64(n)/1_000_000)
}

func statusClass(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "ok"
	case status >= 300 && status < 400:
		return "redirect"
	case status >= 400 && status < 500:
		return "warn"
	case status >= 500:
		return "err"
	default:
		return "muted"
	}
}

func methodClass(method string) string {
	switch strings.ToUpper(method) {
	case "GET":
		return "get"
	case "POST":
		return "post"
	case "PUT", "PATCH":
		return "put"
	case "DELETE":
		return "delete"
	case "OPTIONS", "HEAD":
		return "options"
	default:
		return "other"
	}
}

func shortText(s string, n int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

func limitRunes(s string, n int) string {
	if n < 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

func pathQuery(path, query string) string {
	if query == "" {
		return path
	}
	return path + "?" + query
}

func splitTags(tags string) []string {
	if strings.TrimSpace(tags) == "" {
		return nil
	}
	parts := strings.Split(tags, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sortLabel(sort string) string {
	switch sort {
	case "time_asc":
		return "oldest first"
	case "ip_asc":
		return "IP A→Z"
	case "ip_desc":
		return "IP Z→A"
	case "size_desc":
		return "largest body"
	case "duration_desc":
		return "slowest"
	case "method_asc":
		return "method"
	default:
		return "newest first"
	}
}

func pageParam(page, per int) string {
	return "page=" + strconv.Itoa(page) + "&per=" + strconv.Itoa(per)
}

func pageURL(values url.Values, page int) string {
	v := cloneValues(values)
	v.Set("page", strconv.Itoa(page))
	return "?" + v.Encode()
}

func cloneValues(v url.Values) url.Values {
	out := make(url.Values, len(v))
	for k, vals := range v {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

// PageItem is one pagination link or an ellipsis.
type PageItem struct {
	Page    int
	URL     string
	Current bool
	Gap     bool
}

// Pagination is rendered by the shared partial.
type Pagination struct {
	Page       int
	Per        int
	Total      int64
	TotalPages int
	From       int64
	To         int64
	PrevURL    string
	NextURL    string
	Items      []PageItem
}

func newPagination(r *http.Request, total int64, page, per int) Pagination {
	if per <= 0 {
		per = 50
	}
	pages := int((total + int64(per) - 1) / int64(per))
	if pages < 1 {
		pages = 1
	}
	if page < 1 {
		page = 1
	}
	if page > pages {
		page = pages
	}
	p := Pagination{
		Page:       page,
		Per:        per,
		Total:      total,
		TotalPages: pages,
		From:       int64((page-1)*per) + 1,
		To:         int64(page * per),
	}
	if p.To > total {
		p.To = total
	}
	if total == 0 {
		p.From = 0
	}
	q := r.URL.Query()
	if page > 1 {
		p.PrevURL = pageURL(q, page-1)
	}
	if page < pages {
		p.NextURL = pageURL(q, page+1)
	}
	start, end := page-2, page+2
	if start < 1 {
		start = 1
	}
	if end > pages {
		end = pages
	}
	if start > 1 {
		p.Items = append(p.Items, PageItem{Page: 1, URL: pageURL(q, 1)})
		if start > 2 {
			p.Items = append(p.Items, PageItem{Gap: true})
		}
	}
	for i := start; i <= end; i++ {
		p.Items = append(p.Items, PageItem{Page: i, URL: pageURL(q, i), Current: i == page})
	}
	if end < pages {
		if end < pages-1 {
			p.Items = append(p.Items, PageItem{Gap: true})
		}
		p.Items = append(p.Items, PageItem{Page: pages, URL: pageURL(q, pages)})
	}
	return p
}
