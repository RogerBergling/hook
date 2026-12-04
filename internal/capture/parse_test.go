package capture

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/netip"
	"testing"
)

func TestResolveClientTrustedProxy(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8")}
	r, _ := http.NewRequest("GET", "http://hook.test/x", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Set("X-Forwarded-For", "198.51.100.10, 10.0.0.5")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "public.example.test")

	client, remote, port, scheme, host := ResolveClient(r, true, trusted)
	if client != "198.51.100.10" || remote != "127.0.0.1" || port != "5555" {
		t.Fatalf("unexpected client resolution: client=%q remote=%q port=%q", client, remote, port)
	}
	if scheme != "https" || host != "public.example.test" {
		t.Fatalf("unexpected scheme/host: %q %q", scheme, host)
	}

	// Untrusted peers cannot spoof forwarding headers.
	r.RemoteAddr = "198.51.100.20:5555"
	client, _, _, scheme, _ = ResolveClient(r, true, trusted)
	if client != "198.51.100.20" || scheme != "http" {
		t.Fatalf("untrusted peer headers honored: %q %q", client, scheme)
	}

	// Trust disabled.
	client, _, _, _, _ = ResolveClient(r, false, trusted)
	if client != "198.51.100.20" {
		t.Fatalf("trust=false used forwarding headers: %q", client)
	}
}

func TestDecodeGzip(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(`{"hello":"world"}`))
	_ = zw.Close()
	out, truncated, errText := DecodeBody(buf.Bytes(), "gzip", 1024)
	if errText != "" || truncated || string(out) != `{"hello":"world"}` {
		t.Fatalf("decode failed: out=%q truncated=%t err=%q", out, truncated, errText)
	}
	out, truncated, _ = DecodeBody(buf.Bytes(), "gzip", 5)
	if !truncated || len(out) != 5 {
		t.Fatalf("gzip limit failed: len=%d truncated=%t", len(out), truncated)
	}
}

func TestParseBodyPreservesDuplicates(t *testing.T) {
	r, _ := http.NewRequest("POST", "http://hook.test/x?a=1&a=2&empty=", bytes.NewBufferString("b=3&b=4"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	parsed, fields := ParseBody(r, []byte("b=3&b=4"))
	if len(parsed.Query) != 3 || parsed.Query[1].Value != "2" || parsed.Query[2].Value != "" {
		t.Fatalf("query parse: %+v", parsed.Query)
	}
	if len(parsed.Form) != 2 || parsed.Form[1].Value != "4" {
		t.Fatalf("form parse: %+v", parsed.Form)
	}
	if len(fields) != 5 {
		t.Fatalf("expected 5 aggregate fields, got %d", len(fields))
	}
}

func TestFlattenJSON(t *testing.T) {
	fields := flattenJSON([]byte(`{"user":"ada","nested":{"token":"abc"},"arr":[1,true]}`), 100)
	if len(fields) != 4 {
		t.Fatalf("unexpected flatten count: %+v", fields)
	}
	seen := map[string]string{}
	for _, f := range fields {
		seen[f.Name] = f.Value
	}
	if seen["user"] != "ada" || seen["nested.token"] != "abc" || seen["arr[0]"] != "1" || seen["arr[1]"] != "true" {
		t.Fatalf("unexpected flatten values: %+v", seen)
	}
}
