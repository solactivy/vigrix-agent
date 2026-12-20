package host

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Only the fix actions change the machine. Any other package that names the
// Writer — or makes one — fails here, so a check can't write even by mistake.
// cmd/vigrix-agent may make the one Writer and hand it to internal/fixes.
func TestOnlyFixesWrite(t *testing.T) {
	allowed := map[string]bool{"internal/host": true, "internal/fixes": true, "cmd/vigrix-agent": true}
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
			t.Errorf("%s uses %s: only internal/fixes may change the machine", p, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
