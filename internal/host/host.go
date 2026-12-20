// Package host is how the agent looks at the machine: files and the few
// commands it runs. Every check goes through a Host, so checks are tested
// against fixtures (Fake) and the Docker image reads the host's file system
// mounted at /host.
//
// The agent only READS: there is no write, no delete, no command that
// changes anything. Commands run with a timeout and a small, fixed
// environment.
package host

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ErrNoTool: the command is not installed, or not available here (in the
// container, host commands can't run). Checks then fall back or skip.
var ErrNoTool = errors.New("tool not available")

type Host interface {
	ReadFile(path string) ([]byte, error)
	ReadDir(path string) ([]fs.DirEntry, error)
	Readlink(path string) (string, error)
	Stat(path string) (fs.FileInfo, error)
	Glob(pattern string) ([]string, error)
	// ReadFrom reads at most max bytes of a file from offset off: a log is
	// followed from where the agent stopped, never read whole.
	ReadFrom(path string, off int64, max int) ([]byte, error)
	// Run a command and return its standard output. A non-zero exit is an
	// error that still carries the output (some tools exit 1 to say "found").
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	// Statfs: size and free space of the file system holding path (statfs(2)).
	// ErrNoTool where the OS has none (Windows: the checks ask PowerShell).
	Statfs(path string) (Space, error)
	// Docker: one GET on the Docker Engine API over its unix socket — the
	// only method there is, so the agent can read Docker but never control it.
	// ErrNoTool when there is no Docker here (and always in the container).
	Docker(ctx context.Context, path string) ([]byte, error)
}

// Space of one file system, in bytes and inodes. Avail is what programs that
// aren't root may still use (df's "Avail"); Free includes root's reserve.
// Files is 0 where the file system has no fixed inode count (btrfs, APFS).
type Space struct {
	Total, Free, Avail uint64
	Files, FilesFree   uint64
}

// Real is this machine. Root "" is the machine itself; "/host" reads a host
// file system mounted into a container, where commands are not available.
// /proc is always read as is: with --pid host it is the host's.
type Real struct {
	Root    string
	Timeout time.Duration
}

func (h Real) path(p string) string {
	if h.Root == "" || p == "/proc" || strings.HasPrefix(p, "/proc/") {
		return p
	}
	return filepath.Join(h.Root, p)
}

func (h Real) ReadFile(p string) ([]byte, error)       { return os.ReadFile(h.path(p)) }
func (h Real) ReadDir(p string) ([]fs.DirEntry, error) { return os.ReadDir(h.path(p)) }
func (h Real) Readlink(p string) (string, error)       { return os.Readlink(h.path(p)) }
func (h Real) Stat(p string) (fs.FileInfo, error)      { return os.Stat(h.path(p)) }

func (h Real) Statfs(p string) (Space, error) { return statfs(h.path(p)) }

func (h Real) ReadFrom(p string, off int64, max int) ([]byte, error) {
	f, err := os.Open(h.path(p))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(f, int64(max)))
}

func (h Real) Glob(pattern string) ([]string, error) {
	m, err := filepath.Glob(h.path(pattern))
	if err != nil || h.Root == "" || strings.HasPrefix(pattern, "/proc") {
		return m, err
	}
	for i := range m {
		m[i] = strings.TrimPrefix(m[i], h.Root)
	}
	return m, nil
}

func (h Real) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if h.Root != "" {
		return nil, ErrNoTool
	}
	// Only system directories, never $PATH from the environment: a planted
	// binary earlier in PATH must not run as root / SYSTEM (run_*.go).
	bin := lookPath(name)
	if bin == "" {
		return nil, ErrNoTool
	}
	t := h.Timeout
	if t == 0 {
		t = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = commandEnv()
	prepare(cmd)
	var out, errb bytes.Buffer
	cmd.Stdout = &limited{w: &out, n: 8 << 20}
	cmd.Stderr = &limited{w: &errb, n: 64 << 10}
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return out.Bytes(), &ExitError{Code: ee.ExitCode(), Stderr: strings.TrimSpace(errb.String())}
		}
		return out.Bytes(), err
	}
	return out.Bytes(), nil
}

// ExitError: the command ran and exited non-zero.
type ExitError struct {
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	if e.Stderr != "" {
		return "exit " + strconv.Itoa(e.Code) + ": " + firstLine(e.Stderr)
	}
	return "exit " + strconv.Itoa(e.Code)
}

// limited keeps at most n bytes and drops the rest: a chatty tool can't eat memory.
type limited struct {
	w interface{ Write([]byte) (int, error) }
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if l.n > 0 {
		k := len(p)
		if k > l.n {
			k = l.n
		}
		l.w.Write(p[:k])
		l.n -= k
	}
	return len(p), nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
