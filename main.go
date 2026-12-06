package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/RogerBergling/hook/internal/admin"
	"github.com/RogerBergling/hook/internal/capture"
	"github.com/RogerBergling/hook/internal/config"
	"github.com/RogerBergling/hook/internal/events"
	"github.com/RogerBergling/hook/internal/exclusions"
	"github.com/RogerBergling/hook/internal/notify"
	"github.com/RogerBergling/hook/internal/store"
)

var (
	version   = "dev"
	commit    = "unknown"
	buildDate = "unknown"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "hook:", err)
		os.Exit(1)
	}
}

func run() error {
	// Ensure SQLite, WAL, and SHM files are created private even if the
	// container/host umask is permissive.
	syscall.Umask(0o077)

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	slog.SetDefault(logger)

	st, err := store.Open(cfg.DBPath, cfg.SessionGap)
	if err != nil {
		return err
	}
	defer st.Close()

	hub := events.NewHub()
	exclusionManager, err := exclusions.New(context.Background(), st, cfg.ExcludeCIDRs, logger)
	if err != nil {
		return err
	}
	notifier, err := notify.New(cfg, logger)
	if err != nil {
		return err
	}
	captureServer, err := capture.New(cfg, st, logger, hub, exclusionManager, notifier, version)
	if err != nil {
		return err
	}
	adminServer, err := admin.New(cfg, st, logger, hub, exclusionManager, version)
	if err != nil {
		return err
	}

	captureHTTP := &http.Server{
		Addr:              cfg.CaptureAddr,
		Handler:           captureServer,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	adminHTTP := &http.Server{
		Addr:              cfg.AdminAddr,
		Handler:           adminServer.Handler(),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		// SSE streams must not be cut off by a write deadline. Individual
		// admin handlers are small and bounded by the request body limit.
		WriteTimeout:   0,
		IdleTimeout:    cfg.IdleTimeout,
		MaxHeaderBytes: cfg.MaxHeaderBytes,
		ErrorLog:       slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	logger.Info("hook starting",
		append([]any{
			"version", version, "commit", commit, "build_date", buildDate,
			"session_gap", cfg.SessionGap.String(),
		}, cfg.LogSummary()...)...)
	if len(cfg.AdminAllowedCIDRs) == 0 {
		logger.Warn("ADMIN_ALLOWED_CIDRS is empty: the admin listener will accept any socket peer")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go retentionLoop(ctx, logger, st, cfg)

	errCh := make(chan error, 2)
	go func() {
		logger.Info("capture listener", "addr", cfg.CaptureAddr)
		if err := captureHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("capture server: %w", err)
		}
	}()
	go func() {
		logger.Info("admin listener", "addr", cfg.AdminAddr)
		if err := adminHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown requested")
	case err := <-errCh:
		logger.Error("listener failed", "err", err)
		stop()
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	var shutdownErr error
	if err := captureHTTP.Shutdown(shutdownCtx); err != nil {
		shutdownErr = errors.Join(shutdownErr, err)
	}
	if err := adminHTTP.Shutdown(shutdownCtx); err != nil {
		shutdownErr = errors.Join(shutdownErr, err)
	}
	if notifier != nil {
		if err := notifier.Close(shutdownCtx); err != nil {
			shutdownErr = errors.Join(shutdownErr, err)
		}
	}
	logger.Info("hook stopped")
	return shutdownErr
}

func retentionLoop(ctx context.Context, logger *slog.Logger, st *store.Store, cfg config.Config) {
	if cfg.RetentionDays == 0 && cfg.MaxDBBytes == 0 {
		logger.Info("request retention disabled; auth session cleanup remains active")
	}
	run := func() {
		runCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		if n, err := st.DeleteExpiredAdminSessions(runCtx); err != nil {
			logger.Error("expired admin session cleanup failed", "err", err)
		} else if n > 0 {
			logger.Info("expired admin sessions removed", "count", n)
		}
		if cfg.RetentionDays == 0 && cfg.MaxDBBytes == 0 {
			return
		}
		res, err := st.EnforceRetention(runCtx, cfg.RetentionDays, cfg.MaxDBBytes)
		if err != nil {
			logger.Error("retention pass failed", "err", err)
			return
		}
		if res.DeletedByAge > 0 || res.DeletedBySize > 0 {
			logger.Info("retention pass",
				"deleted_by_age", res.DeletedByAge,
				"deleted_by_size", res.DeletedBySize,
				"live_bytes", res.LiveBytes,
				"file_bytes", res.FileBytes)
		}
	}
	// Run shortly after startup, then on the configured interval.
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	run()
	ticker := time.NewTicker(cfg.RetentionInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}
