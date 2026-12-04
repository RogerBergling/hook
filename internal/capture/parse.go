package capture

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/RogerBergling/hook/internal/model"
)

const maxFieldValue = 1 << 20

// ReadBody reads at most max bytes plus one so truncation can be detected.
func ReadBody(r *http.Request, max int64) (body []byte, truncated bool, err error) {
	body, err = io.ReadAll(io.LimitReader(r.Body, max+1))
	if int64(len(body)) > max {
		body = body[:max]
		truncated = true
	}
	return body, truncated, err
}

// DecodeBody decompresses gzip or deflate request bodies. Unknown encodings are
// stored raw so nothing is lost. The decoded body is capped to avoid bombs.
func DecodeBody(raw []byte, encoding string, max int64) (decoded []byte, decodedTruncated bool, errText string) {
	encoding = strings.ToLower(strings.TrimSpace(encoding))
	if encoding == "" || encoding == "identity" {
		return raw, false, ""
	}
	var reader io.ReadCloser
	var err error
	switch encoding {
	case "gzip", "x-gzip":
		reader, err = gzip.NewReader(bytes.NewReader(raw))
	case "deflate":
		reader, err = zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			// Some clients send raw DEFLATE without the zlib wrapper.
			reader = io.NopCloser(bytes.NewReader(raw))
			err = nil
		}
	default:
		return raw, false, "unsupported content-encoding: " + encoding
	}
	if err != nil {
		return raw, false, "decode " + encoding + ": " + err.Error()
	}
	defer reader.Close()
	out, err := io.ReadAll(io.LimitReader(reader, max+1))
	if err != nil {
		return raw, false, "decode " + encoding + ": " + err.Error()
	}
	if int64(len(out)) > max {
		out = out[:max]
		decodedTruncated = true
	}
	return out, decodedTruncated, ""
}

// TextBody returns a UTF-8 representation suitable for display and search, or
// an empty string for binary and multipart payloads.
func TextBody(body []byte, contentType string, multipartBody bool) string {
	if multipartBody || len(body) == 0 {
		return ""
	}
	if !utf8.Valid(body) {
		return ""
	}
	if bytes.IndexByte(body, 0) >= 0 {
		return ""
	}
	return string(body)
}

// BuildHeaders preserves duplicate values and adds virtual Host,
// Content-Length, and Transfer-Encoding entries when Go removed them from the
// header map.
func BuildHeaders(r *http.Request) ([]model.Header, string) {
	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]model.Header, 0, len(names)+3)
	out = append(out, model.Header{Name: "Host", Value: r.Host})
	if r.ContentLength >= 0 && !headerPresent(r, "Content-Length") {
		out = append(out, model.Header{Name: "Content-Length", Value: strconv.FormatInt(r.ContentLength, 10)})
	}
	if len(r.TransferEncoding) > 0 && !headerPresent(r, "Transfer-Encoding") {
		out = append(out, model.Header{Name: "Transfer-Encoding", Value: strings.Join(r.TransferEncoding, ", ")})
	}
	for _, name := range names {
		for _, value := range r.Header.Values(name) {
			out = append(out, model.Header{Name: name, Value: value})
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return out, "[]"
	}
	return out, string(b)
}

func headerPresent(r *http.Request, name string) bool {
	_, ok := r.Header[http.CanonicalHeaderKey(name)]
	return ok
}

// ParseBody extracts query parameters, form fields, cookies, JSON fields, XML
// flags, and uploaded file metadata. It never errors: partial results are
// better than losing a captured request.
func ParseBody(r *http.Request, body []byte) (model.Parsed, []model.FormField) {
	parsed := model.Parsed{}
	var fields []model.FormField

	query := parseURLEncoded(r.URL.RawQuery)
	parsed.Query = query
	addFields(&fields, "query", query)

	cookies := r.Cookies()
	for _, c := range cookies {
		parsed.Cookies = append(parsed.Cookies, model.FormField{Source: "cookie", Name: c.Name, Value: c.Value})
	}
	addFields(&fields, "cookie", parsed.Cookies)

	ct, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	ct = strings.ToLower(ct)
	if ct == "multipart/form-data" && params["boundary"] != "" {
		parsed.Multipart = true
		form, files, err := parseMultipart(body, params["boundary"], &parsed)
		parsed.Form = form
		parsed.Files = files
		if err != "" {
			parsed.ParseError = err
		}
		addFields(&fields, "multipart", form)
	} else if ct == "application/x-www-form-urlencoded" {
		form := parseURLEncoded(string(body))
		parsed.Form = form
		addFields(&fields, "form", form)
	}

	trimmed := bytes.TrimSpace(body)
	if ct == "application/json" || strings.HasSuffix(ct, "+json") ||
		(len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid(trimmed)) {
		if json.Valid(trimmed) {
			parsed.JSON = true
			jsonFields := flattenJSON(trimmed, 500)
			addFields(&fields, "json", jsonFields)
			if len(parsed.Form) == 0 {
				parsed.Form = jsonFields
			}
		}
	}
	if ct == "application/xml" || ct == "text/xml" || strings.HasSuffix(ct, "+xml") ||
		(len(trimmed) > 0 && trimmed[0] == '<') {
		parsed.XML = true
	}

	const maxFields = 2000
	if len(fields) > maxFields {
		fields = fields[:maxFields]
		parsed.FieldsCapped = true
	}
	return parsed, fields
}

func addFields(dst *[]model.FormField, source string, fields []model.FormField) {
	for _, f := range fields {
		f.Source = source
		*dst = append(*dst, f)
	}
}

func parseURLEncoded(raw string) []model.FormField {
	if raw == "" {
		return nil
	}
	var out []model.FormField
	for _, pair := range strings.Split(raw, "&") {
		if pair == "" {
			continue
		}
		key, value, _ := strings.Cut(pair, "=")
		if k, err := url.QueryUnescape(key); err == nil {
			key = k
		}
		if v, err := url.QueryUnescape(value); err == nil {
			value = v
		}
		out = append(out, model.FormField{Name: key, Value: value})
	}
	return out
}

func parseMultipart(body []byte, boundary string, parsed *model.Parsed) ([]model.FormField, []model.FileInfo, string) {
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	var fields []model.FormField
	var files []model.FileInfo
	for i := 0; i < 2000; i++ {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fields, files, "multipart: " + err.Error()
		}
		name := part.FormName()
		filename := part.FileName()
		if filename != "" {
			n, _ := io.Copy(io.Discard, io.LimitReader(part, 1<<30))
			ct := part.Header.Get("Content-Type")
			files = append(files, model.FileInfo{Field: name, Name: filename, ContentType: ct, Size: n})
			part.Close()
			continue
		}
		value, err := io.ReadAll(io.LimitReader(part, maxFieldValue+1))
		part.Close()
		if err != nil {
			return fields, files, "multipart field: " + err.Error()
		}
		if len(value) > maxFieldValue {
			value = value[:maxFieldValue]
			parsed.ParseError = "multipart field truncated at 1 MiB"
		}
		fields = append(fields, model.FormField{Name: name, Value: string(value)})
	}
	return fields, files, ""
}

func flattenJSON(body []byte, limit int) []model.FormField {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return nil
	}
	var out []model.FormField
	var walk func(prefix string, value any)
	walk = func(prefix string, value any) {
		if len(out) >= limit {
			return
		}
		switch x := value.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				name := k
				if prefix != "" {
					name = prefix + "." + k
				}
				walk(name, x[k])
			}
		case []any:
			for i, item := range x {
				name := prefix + "[" + strconv.Itoa(i) + "]"
				walk(name, item)
			}
		default:
			name := prefix
			if name == "" {
				name = "value"
			}
			out = append(out, model.FormField{Name: name, Value: jsonValueString(x)})
		}
	}
	walk("", v)
	return out
}

func jsonValueString(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return fmt.Sprint(x)
		}
		return string(b)
	}
}

// BuildSearchText creates the bounded text indexed by FTS5 and used by the
// admin search. Notes and tags are searched separately.
func BuildSearchText(r *http.Request, clientIP, remoteAddr, scheme, host string, headers []model.Header, fields []model.FormField, bodyText string, limit int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %s://%s%s?%s\n", r.Method, r.Proto, scheme, host, r.URL.Path, r.URL.RawQuery)
	fmt.Fprintf(&b, "client_ip=%s remote=%s ua=%s\n", clientIP, remoteAddr, r.UserAgent())
	for _, h := range headers {
		b.WriteString(h.Name)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteByte('\n')
		if b.Len() >= limit {
			break
		}
	}
	for _, f := range fields {
		fmt.Fprintf(&b, "%s %s=%s\n", f.Source, f.Name, f.Value)
		if b.Len() >= limit {
			break
		}
	}
	if b.Len() < limit {
		remaining := limit - b.Len()
		if len(bodyText) > remaining {
			bodyText = bodyText[:remaining]
		}
		b.WriteString(bodyText)
	}
	return truncateUTF8(b.String(), limit)
}

func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// HashBody returns the SHA-256 of the raw captured bytes.
func HashBody(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// ResolveClient determines the effective client IP, honoring forwarding
// headers only when the immediate peer is an explicitly trusted proxy.
func ResolveClient(r *http.Request, trustProxy bool, trusted []netip.Prefix) (clientIP, remoteIP, remotePort, scheme, host string) {
	remoteIP, remotePort = splitAddr(r.RemoteAddr)
	clientIP = remoteIP
	scheme = "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host = r.Host
	if !trustProxy {
		return
	}
	peer, err := netip.ParseAddr(remoteIP)
	if err != nil || !inPrefixes(peer, trusted) {
		return
	}
	if proto := firstHeaderValue(r, "X-Forwarded-Proto"); proto == "http" || proto == "https" {
		scheme = proto
	}
	if forwardedHost := firstHeaderValue(r, "X-Forwarded-Host"); forwardedHost != "" {
		host = forwardedHost
	}
	if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		var candidates []netip.Addr
		for _, part := range strings.Split(strings.Join(xff, ","), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			addr, err := netip.ParseAddr(part)
			if err != nil {
				if h, _, splitErr := net.SplitHostPort(part); splitErr == nil {
					addr, err = netip.ParseAddr(h)
				}
			}
			if err == nil {
				candidates = append(candidates, addr.Unmap())
			}
		}
		for i := len(candidates) - 1; i >= 0; i-- {
			if !inPrefixes(candidates[i], trusted) {
				clientIP = candidates[i].String()
				return
			}
		}
		if len(candidates) > 0 {
			clientIP = candidates[0].String()
			return
		}
	}
	for _, name := range []string{"X-Real-IP", "CF-Connecting-IP"} {
		if value := firstHeaderValue(r, name); value != "" {
			if addr, err := netip.ParseAddr(value); err == nil {
				clientIP = addr.Unmap().String()
				return
			}
		}
	}
	return
}

func splitAddr(remote string) (ip, port string) {
	host, p, err := net.SplitHostPort(remote)
	if err != nil {
		return remote, ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	}
	return host, p
}

func inPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func firstHeaderValue(r *http.Request, name string) string {
	v := r.Header.Get(name)
	if i := strings.IndexByte(v, ','); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// TLSDetails extracts transport and client-certificate metadata.
func TLSDetails(r *http.Request) (model.TLSInfo, string) {
	var info model.TLSInfo
	if r.TLS != nil {
		info.Version = tlsVersionName(r.TLS.Version)
		info.CipherSuite = tls.CipherSuiteName(r.TLS.CipherSuite)
		info.ServerName = r.TLS.ServerName
		info.NegotiatedProtocol = r.TLS.NegotiatedProtocol
		for _, cert := range r.TLS.PeerCertificates {
			info.PeerCertificates = append(info.PeerCertificates, model.CertInfo{
				Subject:   cert.Subject.String(),
				Issuer:    cert.Issuer.String(),
				Serial:    cert.SerialNumber.String(),
				NotBefore: cert.NotBefore,
				NotAfter:  cert.NotAfter,
				DNSNames:  cert.DNSNames,
			})
		}
	}
	b, err := json.Marshal(info)
	if err != nil {
		return info, "{}"
	}
	return info, string(b)
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
