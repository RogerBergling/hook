package notify

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/RogerBergling/hook/internal/config"
	"github.com/RogerBergling/hook/internal/model"
)

func testRequest() *model.Request {
	return &model.Request{
		ID:         42,
		UID:        "req-uid",
		ReceivedAt: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
		ClientIP:   "203.0.113.10",
		RemoteAddr: "203.0.113.10",
		RemotePort: "54321",
		Method:     "POST",
		Scheme:     "https",
		Host:       "hook.example.test",
		Path:       "/onegate/acs",
		RawQuery:   "a=1",
		Status:     200,
		DurationMS: 12,
		BodySize:   25,
		BodyText:   `{"user":"demo"}`,
		UserAgent:  "test-agent",
		Referer:    "https://app.example.test/",
		SessionID:  "session-1",
		Headers:    []model.Header{{Name: "Content-Type", Value: "application/json"}, {Name: "Cookie", Value: "session=abc"}},
	}
}

func TestMessageDefaultsToMetadataOnly(t *testing.T) {
	cfg := config.Config{SMTPFrom: "hook@example.test", SMTPTo: []string{"ops@example.test"}, SMTPSubjectPrefix: "[hook]", SMTPAdminURL: "https://admin.example.test"}
	n := &SMTPNotifier{cfg: cfg}
	msg := string(n.message(testRequest(), "hook@example.test", []string{"ops@example.test"}))
	if !strings.Contains(msg, "Subject:") || !strings.Contains(msg, "POST /onegate/acs") {
		t.Fatalf("message missing subject: %s", msg)
	}
	if strings.Contains(msg, "session=abc") || strings.Contains(msg, `{"user":"demo"}`) {
		t.Fatalf("message leaked sensitive data by default: %s", msg)
	}
	if !strings.Contains(msg, "https://admin.example.test/requests/42") {
		t.Fatalf("admin link missing")
	}
}

func TestMessageIncludesOptInData(t *testing.T) {
	cfg := config.Config{SMTPFrom: "hook@example.test", SMTPTo: []string{"ops@example.test"}, SMTPSubjectPrefix: "[hook]", SMTPIncludeHeaders: true, SMTPIncludeBody: true}
	n := &SMTPNotifier{cfg: cfg}
	msg := string(n.message(testRequest(), "hook@example.test", []string{"ops@example.test"}))
	if !strings.Contains(msg, "Cookie: session=abc") || !strings.Contains(msg, `{"user":"demo"}`) {
		t.Fatalf("opt-in headers/body missing")
	}
}

func TestSMTPDelivery(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	messages := make(chan string, 1)

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		writer := bufio.NewWriter(conn)
		fmt.Fprint(writer, "220 localhost ESMTP\r\n")
		writer.Flush()
		var data strings.Builder
		inData := false
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					messages <- data.String()
					fmt.Fprint(writer, "250 OK\r\n")
					writer.Flush()
					continue
				}
				data.WriteString(line)
				continue
			}
			upper := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				fmt.Fprint(writer, "250-localhost\r\n250 OK\r\n")
			case strings.HasPrefix(upper, "MAIL FROM"), strings.HasPrefix(upper, "RCPT TO"):
				fmt.Fprint(writer, "250 OK\r\n")
			case upper == "DATA":
				inData = true
				fmt.Fprint(writer, "354 End data with <CR><LF>.<CR><LF>\r\n")
			case upper == "QUIT":
				fmt.Fprint(writer, "221 Bye\r\n")
				writer.Flush()
				return
			default:
				fmt.Fprint(writer, "250 OK\r\n")
			}
			writer.Flush()
		}
	}()

	cfg := config.Config{
		SMTPEnabled:       true,
		SMTPHost:          "127.0.0.1",
		SMTPPort:          port,
		SMTPFrom:          "hook@example.test",
		SMTPTo:            []string{"ops@example.test"},
		SMTPHelo:          "localhost",
		SMTPTLS:           "none",
		SMTPTimeout:       2 * time.Second,
		SMTPSubjectPrefix: "[hook]",
		SMTPQueueSize:     1,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	n, err := New(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	n.Notify(testRequest())
	if err := n.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-messages:
		if !strings.Contains(msg, "Subject:") || !strings.Contains(msg, "POST /onegate/acs") {
			t.Fatalf("unexpected delivered message: %s", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SMTP message was not delivered")
	}
}
