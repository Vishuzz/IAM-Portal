package logger

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
)

// devHandler renders the human-readable development format the winston setup
// used: "15:04:05 level: message {indented meta}", with the level colorized.
type devHandler struct {
	mu     *sync.Mutex
	w      io.Writer
	level  slog.Leveler
	attrs  map[string]any
	groups []string
	color  bool
}

func newDevHandler(w io.Writer, level slog.Leveler, color bool) *devHandler {
	return &devHandler{
		mu:    &sync.Mutex{},
		w:     w,
		level: level,
		attrs: map[string]any{},
		color: color,
	}
}

func (h *devHandler) Enabled(_ context.Context, l slog.Level) bool {
	return l >= h.level.Level()
}

func (h *devHandler) clone() *devHandler {
	c := *h
	c.attrs = cloneMeta(h.attrs)
	c.groups = append([]string(nil), h.groups...)
	return &c
}

// cloneMeta deep-copies a metadata tree so handlers derived with WithAttrs
// never mutate their parent's state.
func cloneMeta(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, val := range src {
		if nested, ok := val.(map[string]any); ok {
			dst[k] = cloneMeta(nested)
			continue
		}
		dst[k] = val
	}
	return dst
}

func (h *devHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	c := h.clone()
	for _, a := range attrs {
		putAttr(c.attrs, c.groups, a)
	}
	return c
}

func (h *devHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := h.clone()
	c.groups = append(c.groups, name)
	return c
}

// putAttr writes one attribute into the metadata tree, creating a nested map
// for every open group along the way.
func putAttr(dst map[string]any, groups []string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	for _, g := range groups {
		next, ok := dst[g].(map[string]any)
		if !ok {
			next = map[string]any{}
			dst[g] = next
		}
		dst = next
	}
	if a.Value.Kind() == slog.KindGroup {
		// An inline group (empty key) merges straight into the current level.
		target := dst
		if a.Key != "" {
			nested, ok := dst[a.Key].(map[string]any)
			if !ok {
				nested = map[string]any{}
				dst[a.Key] = nested
			}
			target = nested
		}
		for _, sub := range a.Value.Group() {
			putAttr(target, nil, sub)
		}
		return
	}
	dst[a.Key] = a.Value.Any()
}

func (h *devHandler) Handle(_ context.Context, r slog.Record) error {
	meta := cloneMeta(h.attrs)
	r.Attrs(func(a slog.Attr) bool {
		putAttr(meta, h.groups, a)
		return true
	})

	var b strings.Builder
	b.WriteString(r.Time.Format("15:04:05"))
	b.WriteByte(' ')
	b.WriteString(h.colorize(levelName(r.Level)))
	b.WriteString(": ")
	b.WriteString(r.Message)
	b.WriteByte(' ')

	if len(meta) > 0 {
		encoded, err := json.MarshalIndent(meta, "", "  ")
		if err != nil {
			fmt.Fprintf(&b, "%v", meta)
		} else {
			b.Write(encoded)
		}
	}
	b.WriteByte('\n')

	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.w, b.String())
	return err
}

// ANSI colours matching winston's default level palette.
var levelColors = map[slog.Level]string{
	LevelError:   "\x1b[31m", // red
	LevelWarn:    "\x1b[33m", // yellow
	LevelInfo:    "\x1b[32m", // green
	LevelHTTP:    "\x1b[32m", // green
	LevelVerbose: "\x1b[36m", // cyan
	LevelDebug:   "\x1b[34m", // blue
	LevelSilly:   "\x1b[35m", // magenta
}

func (h *devHandler) colorize(name string) string {
	if !h.color {
		return name
	}
	color, ok := levelColors[levelFor(name)]
	if !ok {
		return name
	}
	return color + name + "\x1b[39m"
}
