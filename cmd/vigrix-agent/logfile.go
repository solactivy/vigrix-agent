package main

import (
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/solactivy/vigrix-agent/internal/config"
)

// The service's own log (Windows and macOS: a service has no console),
// root / SYSTEM and Administrators only, kept under 2 × 5 MB.

// rotating: a log file that starts over at maxLog, keeping one old copy (.1).
type rotating struct {
	mu   sync.Mutex
	path string
	f    *os.File
	size int64
}

const maxLog = 5 << 20

func openLog(path string) (io.Writer, error) {
	if err := config.PrepareDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	r := &rotating{path: path}
	return r, r.open()
}

func (r *rotating) open() error {
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	r.f, r.size = f, fi.Size()
	return nil
}

func (r *rotating) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f != nil && r.size+int64(len(p)) > maxLog {
		r.f.Close()
		r.f = nil
		os.Remove(r.path + ".1")
		os.Rename(r.path, r.path+".1")
	}
	if r.f == nil {
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}
