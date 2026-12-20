package host

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Only the fix actions and Vigrix Access change the machine. Any other
// package that names the Writer — or makes one — fails here, so a check can't
// write even by mistake. cmd/vigrix-agent may make Writers and hand them to
// internal/fixes and internal/access.
func TestOnlyFixesAndAccessWrite(t *testing.T) {
	allowed := map[string]bool{"internal/host": true, "internal/fixes": true, "internal/access": true, "cmd/vigrix-agent": true}
	uses := regexp.MustCompile(`\bhost\.(Writer|NewWriter|FakeWriter)\b`)
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "dist" || d.Name() == ".git") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, filepath.Dir(p))
		if allowed[filepath.ToSlash(rel)] {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if m := uses.Find(b); m != nil {
			t.Errorf("%s uses %s: only internal/fixes and internal/access may change the machine", p, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
