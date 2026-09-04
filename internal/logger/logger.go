// Package logger provides the application's structured logger. It keeps the
// seven winston level names the Node service used (so LOG_LEVEL values carry
// over untouched) on top of the standard library's log/slog.
package logger

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// Winston ranks levels error < warn < info < http < verbose < debug < silly by
// verbosity; slog only names four. The extra three are placed on slog's numeric
// scale so relative ordering is preserved exactly.
const (
	LevelError   = slog.LevelError // 8
	LevelWarn    = slog.LevelWarn  // 4
	LevelInfo    = slog.LevelInfo  // 0
	LevelHTTP    = slog.Level(-1)
	LevelVerbose = slog.Level(-2)
	LevelDebug   = slog.LevelDebug // -4
	LevelSilly   = slog.Level(-8)
)

// levelName renders a level using the winston name, lowercased.
func levelName(l slog.Level) string {
	switch {
	case l >= LevelError:
		return "error"
	case l >= LevelWarn:
		return "warn"
	case l >= LevelInfo:
		return "info"
	case l >= LevelHTTP:
		return "http"
	case l >= LevelVerbose:
		return "verbose"
	case l >= LevelDebug:
		return "debug"
	default:
		return "silly"
	}
}

// levelFor resolves a winston level name to its slog level, defaulting to
// debug for anything unrecognised (config validation rejects bad names first).
func levelFor(name string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "error":
		return LevelError
	case "warn":
		return LevelWarn
	case "info":
		return LevelInfo
	case "http":
		return LevelHTTP
	case "verbose":
		return LevelVerbose
	case "silly":
		return LevelSilly
	default:
		return LevelDebug
	}
}

// Options configures the process logger.
type Options struct {
	// Level is a winston level name: error, warn, info, http, verbose, debug
	// or silly.
	Level string
	// Production switches the console to structured JSON and enables the
	// rotating file transports.
	Production bool
	// Service is attached to every production record as "service".
	Service string
	// Color enables ANSI colours in the development console format.
	Color bool
	// LogDir is where error.log and combined.log are written in production.
	LogDir string
}

// maxLogSize and the retention counts mirror the winston File transports.
const (
	maxLogSize        = 10 * 1024 * 1024
	maxErrorLogFiles  = 5
	maxCombinedFiles  = 10
	defaultLogDirName = "logs"
)

// New builds the logger and a closer that flushes the file transports. In
// development it writes the colourized single-line format to stdout; in
// production it writes JSON to stdout plus logs/error.log and
// logs/combined.log with size-based rotation.
func New(opts Options) (*slog.Logger, io.Closer) {
	level := levelFor(opts.Level)

	if !opts.Production {
		h := newDevHandler(os.Stdout, level, opts.Color)
		return slog.New(h), noopCloser{}
	}

	dir := opts.LogDir
	if dir == "" {
		dir = defaultLogDirName
	}
	errFile := newRotatingWriter(filepath.Join(dir, "error.log"), maxLogSize, maxErrorLogFiles)
	allFile := newRotatingWriter(filepath.Join(dir, "combined.log"), maxLogSize, maxCombinedFiles)

	handlers := []slog.Handler{
		slog.NewJSONHandler(os.Stdout, jsonOptions(level)),
		slog.NewJSONHandler(errFile, jsonOptions(LevelError)),
		slog.NewJSONHandler(allFile, jsonOptions(level)),
	}

	log := slog.New(multiHandler(handlers))
	if opts.Service != "" {
		log = log.With(slog.String("service", opts.Service))
	}
	return log, closers{errFile, allFile}
}

// jsonOptions renames slog's built-in keys to the winston field names so log
// pipelines that already parse this service's output keep working.
func jsonOptions(level slog.Level) *slog.HandlerOptions {
	return &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) > 0 {
				return a
			}
			switch a.Key {
			case slog.TimeKey:
				return slog.Attr{Key: "timestamp", Value: a.Value}
			case slog.MessageKey:
				return slog.Attr{Key: "message", Value: a.Value}
			case slog.LevelKey:
				lvl, _ := a.Value.Any().(slog.Level)
				return slog.String("level", levelName(lvl))
			}
			return a
		},
	}
}

// multiHandler fans every record out to a set of handlers, letting each apply
// its own level filter. It replaces winston's multi-transport behaviour.
type multiHandler []slog.Handler

func (m multiHandler) Enabled(ctx context.Context, l slog.Level) bool {
	for _, h := range m {
		if h.Enabled(ctx, l) {
			return true
		}
	}
	return false
}

func (m multiHandler) Handle(ctx context.Context, r slog.Record) error {
	var firstErr error
	for _, h := range m {
		if !h.Enabled(ctx, r.Level) {
			continue
		}
		if err := h.Handle(ctx, r.Clone()); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m multiHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make(multiHandler, len(m))
	for i, h := range m {
		out[i] = h.WithAttrs(attrs)
	}
	return out
}

func (m multiHandler) WithGroup(name string) slog.Handler {
	out := make(multiHandler, len(m))
	for i, h := range m {
		out[i] = h.WithGroup(name)
	}
	return out
}

type noopCloser struct{}

func (noopCloser) Close() error { return nil }

// closers closes several writers, returning the first failure.
type closers []io.Closer

func (c closers) Close() error {
	var firstErr error
	for _, closer := range c {
		if err := closer.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// HTTP logs at the winston "http" level, which slog has no shorthand for.
func HTTP(log *slog.Logger, msg string, args ...any) {
	log.Log(context.Background(), LevelHTTP, msg, args...)
}
