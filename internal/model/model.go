// Package model contains the data types shared by capture, storage, and admin.
package model

import "time"

// Header is one HTTP header as received. Order is preserved from the request's
// header map; duplicate values are kept as separate entries.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// FormField is a query parameter, URL-encoded form field, multipart field, or
// cookie. Source identifies where it came from.
type FormField struct {
	Source string `json:"source"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

// FileInfo describes one uploaded multipart file. The bytes remain in the raw
// request body so they are never stored twice.
type FileInfo struct {
	Field       string `json:"field"`
	Name        string `json:"name"`
	ContentType string `json:"content_type"`
	Size        int64  `json:"size"`
}

// Parsed is a denormalized, display-friendly view of a request body.
type Parsed struct {
	Query        []FormField `json:"query,omitempty"`
	Form         []FormField `json:"form,omitempty"`
	Files        []FileInfo  `json:"files,omitempty"`
	Cookies      []FormField `json:"cookies,omitempty"`
	JSON         bool        `json:"json,omitempty"`
	XML          bool        `json:"xml,omitempty"`
	Multipart    bool        `json:"multipart,omitempty"`
	BodyDecoded  bool        `json:"body_decoded,omitempty"`
	DecodeError  string      `json:"decode_error,omitempty"`
	ParseError   string      `json:"parse_error,omitempty"`
	FieldsCapped bool        `json:"fields_capped,omitempty"`
}

// TLSInfo captures the transport details a reverse-proxy deployment normally
// never sees. They are filled in only when hook terminates TLS itself.
type TLSInfo struct {
	Version            string     `json:"version,omitempty"`
	CipherSuite        string     `json:"cipher_suite,omitempty"`
	ServerName         string     `json:"server_name,omitempty"`
	NegotiatedProtocol string     `json:"negotiated_protocol,omitempty"`
	PeerCertificates   []CertInfo `json:"peer_certificates,omitempty"`
}

// CertInfo is a summary of one X.509 certificate presented by the client.
type CertInfo struct {
	Subject   string    `json:"subject,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	Serial    string    `json:"serial,omitempty"`
	NotBefore time.Time `json:"not_before,omitempty"`
	NotAfter  time.Time `json:"not_after,omitempty"`
	DNSNames  []string  `json:"dns_names,omitempty"`
}

// Request is one captured HTTP request with all stored detail.
type Request struct {
	ID               int64
	UID              string
	ReceivedAt       time.Time
	ReceivedUnix     int64
	RemoteAddr       string
	ClientIP         string
	RemotePort       string
	Method           string
	Scheme           string
	Host             string
	Path             string
	RawQuery         string
	HTTPVersion      string
	HeadersJSON      string
	Headers          []Header
	ContentType      string
	ContentLength    int64
	TransferEncoding string
	Body             []byte
	BodySize         int64
	BodyTruncated    bool
	BodySHA256       string
	BodyText         string
	BodyEncoding     string
	ParsedJSON       string
	Parsed           Parsed
	UserAgent        string
	Referer          string
	TLSJSON          string
	TLS              TLSInfo
	Status           int
	DurationMS       int64
	SessionID        string
	Starred          bool
	Note             string
	Tags             string
	SearchText       string
	Error            string
}

// Summary is the subset shown in lists.
type Summary struct {
	ID           int64     `json:"id"`
	UID          string    `json:"uid"`
	ReceivedAt   time.Time `json:"received_at"`
	ReceivedUnix int64     `json:"received_unix"`
	ClientIP     string    `json:"client_ip"`
	Method       string    `json:"method"`
	Host         string    `json:"host"`
	Path         string    `json:"path"`
	RawQuery     string    `json:"query"`
	ContentType  string    `json:"content_type"`
	BodySize     int64     `json:"body_size"`
	Status       int       `json:"status"`
	DurationMS   int64     `json:"duration_ms"`
	SessionID    string    `json:"session_id"`
	Starred      bool      `json:"starred"`
	Note         string    `json:"note"`
	Tags         string    `json:"tags"`
	UserAgent    string    `json:"user_agent"`
}

// Session groups requests by client IP and user agent with an inactivity gap.
type Session struct {
	ID            string
	ClientIP      string
	UserAgent     string
	FirstSeen     time.Time
	FirstSeenUnix int64
	LastSeen      time.Time
	LastSeenUnix  int64
	RequestCount  int64
	Starred       bool
	Label         string
	Note          string
}

// FormFieldRow is a stored searchable form field.
type FormFieldRow struct {
	ID        int64
	RequestID int64
	Source    string
	Name      string
	Value     string
}

// AdminSession is a server-side authenticated admin session. The raw cookie
// token is never stored; TokenHash is its SHA-256 hex digest.
type AdminSession struct {
	TokenHash    string
	CSRF         string
	Username     string
	CreatedUnix  int64
	ExpiresUnix  int64
	LastSeenUnix int64
	IP           string
	UserAgent    string
}

// ExcludedIP is an admin-managed capture exclusion.
type ExcludedIP struct {
	ID          int64
	CIDR        string
	Note        string
	CreatedUnix int64
	CreatedBy   string
}

// Passkey is one stored WebAuthn credential.
type Passkey struct {
	ID             int64
	CredentialID   []byte
	Name           string
	CredentialJSON string
	CreatedUnix    int64
	LastUsedUnix   int64
	SignCount      int64
}

// AuditEntry records an administrative mutation.
type AuditEntry struct {
	ID      int64
	At      time.Time
	AtUnix  int64
	Actor   string
	Action  string
	Details string
}

// NameCount is a simple aggregation row.
type NameCount struct {
	Name  string
	Count int64
}

// HourCount is one bucket in the dashboard activity chart.
type HourCount struct {
	Start time.Time
	Count int64
}

// Stats is the dashboard snapshot.
type Stats struct {
	TotalRequests  int64
	Last24h        int64
	UniqueIPs      int64
	UniqueSessions int64
	Starred        int64
	DBFileBytes    int64
	DBLiveBytes    int64
	OldestUnix     int64
	NewestUnix     int64
	Methods        []NameCount
	TopIPs         []NameCount
	TopPaths       []NameCount
	Hourly         []HourCount
	Recent         []Summary
}

// Filter controls request list queries.
type Filter struct {
	Query     string
	IP        string
	Method    string
	Path      string
	Status    int
	SessionID string
	Tag       string
	Starred   *bool
	HasBody   *bool
	Since     *time.Time
	Until     *time.Time
	Sort      string
	Limit     int
	Offset    int
}

// SessionFilter controls session list queries.
type SessionFilter struct {
	Query   string
	Starred *bool
	Sort    string
	Limit   int
	Offset  int
}

// PurgeOptions selects a destructive data removal.
type PurgeOptions struct {
	Mode       string // all, older_than, ip
	OlderThan  time.Time
	IP         string
	ClearAudit bool
}
