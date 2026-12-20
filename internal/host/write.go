package host

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Writer is how the agent CHANGES the machine. Only the fix actions
// (internal/fixes) get one, and only when fixes are allowed both in Vigrix
// and on the device itself (docs/fix-pickup-plan.md in vigrix-backend).
// Checks, events and the inventory see a Host, which can only read — and
// guard_test.go fails if any other package names Writer.
type Writer interface {
	// WriteFile replaces path atomically (a temporary file in the same
	// directory, then a rename) with mode perm.
	WriteFile(path string, data []byte, perm fs.FileMode) error
	// Remove deletes a file; a file that is not there is not an error.
	Remove(path string) error
	// Change runs a command that changes the machine, like Host.Run (system
	// directories only, fixed environment, output capped) but with its own
	// time limit: installing updates takes longer than reading a setting.
	Change(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error)
	// CanWrite: whether path may be changed here at all. No under the systemd
	// unit's read-only sandbox (ProtectSystem=strict) — fixes then can't work.
	CanWrite(path string) bool
}

// NewWriter: a Writer for this machine. Never in the container: the Docker
// agent reads the host at /host and changes nothing.
func NewWriter(h Real) (Writer, error) {
	if h.Root != "" {
		return nil, errors.New("the agent in the container never changes the host")
	}
	return realWriter{}, nil
}

type realWriter struct{}

func (realWriter) WriteFile(path string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".vigrix-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (realWriter) CanWrite(path string) bool { return writable(path) }

func (realWriter) Remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (realWriter) Change(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	bin := lookPath(name)
	if bin == "" {
		return nil, ErrNoTool
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	// Package managers must never wait for a question nobody will answer.
	cmd.Env = append(commandEnv(), "DEBIAN_FRONTEND=noninteractive")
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
