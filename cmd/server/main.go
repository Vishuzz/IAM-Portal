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

	"github.com/Swatantra-66/aegis/internal/config"
	"github.com/Swatantra-66/aegis/internal/db"
	"github.com/Swatantra-66/aegis/internal/redisx"
	"github.com/Swatantra-66/aegis/internal/server"
)

func main() {
	cfg := config.MustLoad()

	slog.Info("Starting Aegis IAM Go Server",
		"env", cfg.Env,
		"port", cfg.Port,
		"app_name", cfg.App.Name,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Connect PostgreSQL
	pool, err := db.Connect(ctx, cfg.DSN())
	if err != nil {
		slog.Error("Database connection failed", "error", err)
		os.Exit(1)
	}
	defer pool.Close()
	slog.Info("Connected to PostgreSQL database pool")

	// Run Database Schema Migration
	if err := db.Migrate(ctx, pool); err != nil {
		slog.Error("Database migration failed", "error", err)
		os.Exit(1)
	}
	slog.Info("Database schema migration up-to-date")

	// Run Database Initial Seeds
	if err := db.Seed(ctx, pool); err != nil {
		slog.Error("Database seeding failed", "error", err)
		os.Exit(1)
	}
	slog.Info("Database default roles and permissions seeded")

	// Connect Redis
	redisClient, err := redisx.Connect(cfg.Redis.URL)
	if err != nil {
		slog.Warn("Redis connection failed, rate-limiting & instant blacklist degraded", "error", err)
	} else {
		slog.Info("Connected to Redis cache")
	}

	// Build Chi HTTP Router
	handler := server.NewRouter(cfg, pool, redisClient)

	httpServer := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.Port),
		Handler:      handler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Server startup goroutine
	go func() {
		slog.Info("HTTP server running", "addr", httpServer.Addr)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("HTTP server failed", "error", err)
			os.Exit(1)
		}
	}()

	// Graceful Shutdown Signal Handler
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	slog.Info("Shutting down HTTP server gracefully...")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		slog.Error("Server forced to shutdown", "error", err)
	}

	slog.Info("Aegis IAM server stopped cleanly")
}
