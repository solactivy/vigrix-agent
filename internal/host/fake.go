package host

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"sort"
	"strings"
	"testing/fstest"
	"time"
)

// Fake is a machine made of fixtures, for tests: files by absolute path,
// symlinks, and canned command answers keyed by "name arg1 arg2" (exactly).
type Fake struct {
	Files map[string]string
	Links map[string]string
	// Commands: output, or Fail for a command that exits non-zero with that output.
	Commands map[string]string
	Fail     map[string]int
	ModTimes map[string]time.Time
	// Disks: statfs answers by path (exactly); any other path has none.
	Disks map[string]Space
	// DockerAPI: Docker API answers by path ("/containers/json"); nil: no Docker here.
	DockerAPI map[string]string
}

func (f *Fake) fs() fstest.MapFS {
	m := fstest.MapFS{}
	for p, c := range f.Files {
		m[strings.TrimPrefix(p, "/")] = &fstest.MapFile{Data: []byte(c), ModTime: f.ModTimes[p]}
	}
	for p := range f.Links {
		m[strings.TrimPrefix(p, "/")] = &fstest.MapFile{Mode: fs.ModeSymlink}
	}
	return m
}

func rel(p string) string {
	p = strings.TrimPrefix(path.Clean(p), "/")
	if p == "" {
		return "."
	}
	return p
}

func (f *Fake) ReadFile(p string) ([]byte, error) {
	if c, ok := f.Files[p]; ok {
		return []byte(c), nil
	}
	return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
}

func (f *Fake) ReadFrom(p string, off int64, max int) ([]byte, error) {
	c, ok := f.Files[p]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
	}
	if off > int64(len(c)) {
		off = int64(len(c))
	}
	end := min(int64(len(c)), off+int64(max))
	return []byte(c[off:end]), nil
}

func (f *Fake) ReadDir(p string) ([]fs.DirEntry, error) { return fs.ReadDir(f.fs(), rel(p)) }
func (f *Fake) Stat(p string) (fs.FileInfo, error)      { return fs.Stat(f.fs(), rel(p)) }

func (f *Fake) Readlink(p string) (string, error) {
	if t, ok := f.Links[p]; ok {
		return t, nil
	}
	return "", &fs.PathError{Op: "readlink", Path: p, Err: fs.ErrNotExist}
}

func (f *Fake) Glob(pattern string) ([]string, error) {
	m, err := fs.Glob(f.fs(), rel(pattern))
	for i := range m {
		m[i] = "/" + m[i]
	}
	sort.Strings(m)
	return m, err
}

func (f *Fake) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := strings.Join(append([]string{name}, args...), " ")
	out, ok := f.Commands[key]
	if !ok {
		return nil, ErrNoTool
	}
	if code, bad := f.Fail[key]; bad {
		return []byte(out), &ExitError{Code: code}
	}
	return []byte(out), nil
}

func (f *Fake) Statfs(p string) (Space, error) {
	if d, ok := f.Disks[p]; ok {
		return d, nil
	}
	return Space{}, &fs.PathError{Op: "statfs", Path: p, Err: fs.ErrNotExist}
}

func (f *Fake) Docker(_ context.Context, p string) ([]byte, error) {
	if f.DockerAPI == nil {
		return nil, ErrNoTool
	}
	if b, ok := f.DockerAPI[p]; ok {
		return []byte(b), nil
	}
	return nil, errors.New("docker API " + p + ": HTTP 404")
}
