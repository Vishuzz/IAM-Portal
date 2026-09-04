package logger

import (
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// rotatingWriter is a minimal size-based log rotator. When the active file
// would exceed maxSize it is renamed to "<path>.1", existing generations shift
// up, and anything past maxFiles is discarded. This reproduces the winston
// File transport's maxsize/maxFiles behaviour without adding a dependency.
type rotatingWriter struct {
	mu       sync.Mutex
	path     string
	maxSize  int64
	maxFiles int
	file     *os.File
	size     int64
}

func newRotatingWriter(path string, maxSize int64, maxFiles int) *rotatingWriter {
	return &rotatingWriter{path: path, maxSize: maxSize, maxFiles: maxFiles}
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.file == nil {
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	if w.size > 0 && w.size+int64(len(p)) > w.maxSize {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}

	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

// Close releases the active file handle.
func (w *rotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

// open creates the log directory if needed and appends to the active file.
func (w *rotatingWriter) open() error {
	if err := os.MkdirAll(filepath.Dir(w.path), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	w.file = f
	w.size = 0
	if info, err := f.Stat(); err == nil {
		w.size = info.Size()
	}
	return nil
}

// rotate shifts every generation up by one and starts a fresh active file.
func (w *rotatingWriter) rotate() error {
	if err := w.file.Close(); err != nil {
		return err
	}
	w.file = nil

	// Drop the oldest generation, then shift the rest towards it.
	_ = os.Remove(generation(w.path, w.maxFiles))
	for i := w.maxFiles - 1; i >= 1; i-- {
		from, to := generation(w.path, i), generation(w.path, i+1)
		if _, err := os.Stat(from); err == nil {
			_ = os.Rename(from, to)
		}
	}
	if w.maxFiles >= 1 {
		_ = os.Rename(w.path, generation(w.path, 1))
	} else {
		_ = os.Remove(w.path)
	}

	return w.open()
}

// generation renders the on-disk name of the nth archived log file.
func generation(path string, n int) string {
	return path + "." + strconv.Itoa(n)
}
