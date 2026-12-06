// Package notify sends best-effort email notifications for stored captures.
package notify

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RogerBergling/hook/internal/config"
	"github.com/RogerBergling/hook/internal/model"
)

// Notifier is the capture path's non-blocking notification interface.
type Notifier interface {
	Notify(*model.Request)
	Close(context.Context) error
}

// SMTPNotifier queues stored requests and delivers them over SMTP.
type SMTPNotifier struct {
	cfg   config.Config
	log   *slog.Logger
	queue chan *model.Request
	done  chan struct{}
	once  sync.Once
}

// New creates an SMTP notifier, or returns nil when SMTP_ENABLED=false.
func New(cfg config.Config, log *slog.Logger) (Notifier, error) {
	if !cfg.SMTPEnabled {
		return nil, nil
	}
	queueSize := cfg.SMTPQueueSize
	if queueSize <= 0 {
		queueSize = 100
	}
	n := &SMTPNotifier{
		cfg:   cfg,
		log:   log,
		queue: make(chan *model.Request, queueSize),
		done:  make(chan struct{}),
	}
	go n.run()
	log.Info("SMTP notifications enabled", "host", cfg.SMTPHost, "port", cfg.SMTPPort,
		"tls", cfg.SMTPTLS, "include_headers", cfg.SMTPIncludeHeaders, "include_body", cfg.SMTPIncludeBody)
	return n, nil
}

// Notify queues a request without blocking the capture handler.
func (n *SMTPNotifier) Notify(r *model.Request) {
	if n == nil {
		return
	}
	select {
	case n.queue <- r:
	default:
		n.log.Warn("SMTP notification queue full; dropping email", "request_id", r.UID)
	}
}

// Close stops accepting notifications and waits for the queue to drain.
func (n *SMTPNotifier) Close(ctx context.Context) error {
	if n == nil {
		return nil
	}
	n.once.Do(func() { close(n.queue) })
	select {
	case <-n.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (n *SMTPNotifier) run() {
	defer close(n.done)
	for request := range n.queue {
		if err := n.send(request); err != nil {
			n.log.Error("SMTP notification failed", "request_id", request.UID, "err", err)
		}
	}
}

func (n *SMTPNotifier) send(request *model.Request) error {
	from, err := mail.ParseAddress(n.cfg.SMTPFrom)
	if err != nil {
		return fmt.Errorf("parse SMTP_FROM: %w", err)
	}
	recipients := make([]string, 0, len(n.cfg.SMTPTo))
	for _, raw := range n.cfg.SMTPTo {
		address, err := mail.ParseAddress(raw)
		if err != nil {
			return fmt.Errorf("parse SMTP_TO: %w", err)
		}
		recipients = append(recipients, address.Address)
	}
	if len(recipients) == 0 {
		return fmt.Errorf("no SMTP recipients")
	}

	message := n.message(request, from.Address, recipients)
	address := net.JoinHostPort(n.cfg.SMTPHost, strconv.Itoa(n.cfg.SMTPPort))
	conn, err := net.DialTimeout("tcp", address, n.cfg.SMTPTimeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(n.cfg.SMTPTimeout))

	client, err := smtp.NewClient(conn, n.cfg.SMTPHost)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.Hello(n.cfg.SMTPHelo); err != nil {
		return fmt.Errorf("SMTP HELO: %w", err)
	}

	if n.cfg.SMTPTLS != "none" {
		hasStartTLS, _ := client.Extension("STARTTLS")
		if hasStartTLS {
			tlsConfig := &tls.Config{ServerName: n.cfg.SMTPHost, InsecureSkipVerify: n.cfg.SMTPTLSInsecure} //nolint:gosec
			if err := client.StartTLS(tlsConfig); err != nil {
				return fmt.Errorf("SMTP STARTTLS: %w", err)
			}
		} else if n.cfg.SMTPTLS == "starttls" {
			return fmt.Errorf("SMTP server does not advertise STARTTLS")
		}
	}

	if n.cfg.SMTPUsername != "" {
		auth := smtp.PlainAuth("", n.cfg.SMTPUsername, n.cfg.SMTPPassword, n.cfg.SMTPHost)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP auth: %w", err)
		}
	}
	if err := client.Mail(from.Address); err != nil {
		return err
	}
	for _, recipient := range recipients {
		if err := client.Rcpt(recipient); err != nil {
			return err
		}
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write(message); err != nil {
		_ = writer.Close()
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return client.Quit()
}

func (n *SMTPNotifier) message(request *model.Request, from string, recipients []string) []byte {
	subject := fmt.Sprintf("%s %s %s from %s", n.cfg.SMTPSubjectPrefix, request.Method, request.Path, request.ClientIP)
	subject = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, subject)
	if len([]rune(subject)) > 180 {
		subject = string([]rune(subject)[:180])
	}

	var body strings.Builder
	body.WriteString("hook captured a request\r\n\r\n")
	fmt.Fprintf(&body, "Time:       %s\r\n", request.ReceivedAt.UTC().Format(time.RFC3339Nano))
	fmt.Fprintf(&body, "Request:    %s %s://%s%s\r\n", request.Method, request.Scheme, request.Host, request.Path)
	if request.RawQuery != "" {
		fmt.Fprintf(&body, "Query:      %s\r\n", request.RawQuery)
	}
	fmt.Fprintf(&body, "Client IP:  %s (peer %s:%s)\r\n", request.ClientIP, request.RemoteAddr, request.RemotePort)
	fmt.Fprintf(&body, "Status:     %d\r\n", request.Status)
	fmt.Fprintf(&body, "Duration:   %d ms\r\n", request.DurationMS)
	fmt.Fprintf(&body, "Body:       %d bytes", request.BodySize)
	if request.BodyTruncated {
		body.WriteString(" (truncated)")
	}
	body.WriteString("\r\n")
	fmt.Fprintf(&body, "User agent: %s\r\n", request.UserAgent)
	if request.Referer != "" {
		fmt.Fprintf(&body, "Referer:    %s\r\n", request.Referer)
	}
	if request.SessionID != "" {
		fmt.Fprintf(&body, "Session:    %s\r\n", request.SessionID)
	}
	if request.UID != "" {
		fmt.Fprintf(&body, "Request ID: %s\r\n", request.UID)
	}
	if request.Tags != "" {
		fmt.Fprintf(&body, "Tags:       %s\r\n", request.Tags)
	}
	if request.Note != "" {
		fmt.Fprintf(&body, "Note:       %s\r\n", request.Note)
	}
	if n.cfg.SMTPAdminURL != "" {
		fmt.Fprintf(&body, "Admin:      %s/requests/%d\r\n", strings.TrimRight(n.cfg.SMTPAdminURL, "/"), request.ID)
	}
	if n.cfg.SMTPIncludeHeaders {
		body.WriteString("\r\nHeaders:\r\n")
		for _, header := range request.Headers {
			fmt.Fprintf(&body, "%s: %s\r\n", header.Name, header.Value)
		}
	}
	if n.cfg.SMTPIncludeBody {
		body.WriteString("\r\nBody:\r\n")
		if request.BodyText == "" {
			body.WriteString("(binary or empty body; download the raw request from the admin)\r\n")
		} else {
			text := request.BodyText
			if len(text) > 64<<10 {
				text = text[:64<<10] + "\r\n[… body truncated in email …]"
			}
			text = strings.ReplaceAll(text, "\r\n", "\n")
			text = strings.ReplaceAll(text, "\n", "\r\n")
			body.WriteString(text)
			if !strings.HasSuffix(text, "\r\n") {
				body.WriteString("\r\n")
			}
		}
	}
	body.WriteString("\r\nThis notification was generated by hook.\r\n")

	var message strings.Builder
	fmt.Fprintf(&message, "From: %s\r\n", from)
	fmt.Fprintf(&message, "To: %s\r\n", strings.Join(recipients, ", "))
	fmt.Fprintf(&message, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&message, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	message.WriteString("MIME-Version: 1.0\r\n")
	message.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	message.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	message.WriteString("\r\n")
	message.WriteString(body.String())
	return []byte(message.String())
}
