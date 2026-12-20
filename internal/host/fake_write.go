package host

import (
	"context"
	"io/fs"
	"strings"
	"time"
)

// FakeWriter changes a Fake, for the fix actions' tests: files written and
// removed land in the Fake's Files, and every command is recorded in Ran. A
// command's Effect then changes what the Fake answers afterwards (ufw says
// "active" once "ufw --force enable" ran).
type FakeWriter struct {
	F *Fake
	// Ran: every change, in order — commands as "name arg1 arg2", files as "write <path>" / "remove <path>".
	Ran []string
	// Effects: after a command ran (key as in Ran), these command answers and files replace the Fake's.
	Effects map[string]Effect
	// FailWrite: writing these paths fails.
	FailWrite map[string]bool
	// ReadOnly: CanWrite says no for these paths (a read-only sandbox).
	ReadOnly map[string]bool
}

func (w *FakeWriter) CanWrite(path string) bool { return !w.ReadOnly[path] }

type Effect struct {
	Commands map[string]string
	// Unfail: commands that succeed from now on.
	Unfail []string
	// Fail: commands that fail from now on, with this exit code.
	Fail  map[string]int
	Files map[string]string
}

func (w *FakeWriter) WriteFile(path string, data []byte, _ fs.FileMode) error {
	w.Ran = append(w.Ran, "write "+path)
	if w.FailWrite[path] {
		return &fs.PathError{Op: "write", Path: path, Err: fs.ErrPermission}
	}
	if w.F.Files == nil {
		w.F.Files = map[string]string{}
	}
	w.F.Files[path] = string(data)
	return nil
}

func (w *FakeWriter) Remove(path string) error {
	w.Ran = append(w.Ran, "remove "+path)
	delete(w.F.Files, path)
	return nil
}

func (w *FakeWriter) Change(ctx context.Context, _ time.Duration, name string, args ...string) ([]byte, error) {
	key := strings.Join(append([]string{name}, args...), " ")
	w.Ran = append(w.Ran, key)
	out, err := w.F.Run(ctx, name, args...)
	if e, ok := w.Effects[key]; ok && err == nil {
		if w.F.Commands == nil {
			w.F.Commands = map[string]string{}
		}
		for k, v := range e.Commands {
			w.F.Commands[k] = v
		}
		for _, k := range e.Unfail {
			delete(w.F.Fail, k)
		}
		for k, code := range e.Fail {
			if w.F.Fail == nil {
				w.F.Fail = map[string]int{}
			}
			w.F.Fail[k] = code
		}
		for k, v := range e.Files {
			if w.F.Files == nil {
				w.F.Files = map[string]string{}
			}
			w.F.Files[k] = v
		}
	}
	return out, err
}
