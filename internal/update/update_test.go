package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// testKey: a key these tests sign with, trusted for the test's length.
func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old := releaseKeys
	releaseKeys = append([]string{base64.StdEncoding.EncodeToString(pub)}, old...)
	t.Cleanup(func() { releaseKeys = old })
	return priv
}

func sums(files map[string][]byte) []byte {
	var b bytes.Buffer
	for name, data := range files {
		h := sha256.Sum256(data)
		b.WriteString(hex.EncodeToString(h[:]) + "  " + name + "\n")
	}
	return b.Bytes()
}

var me = BinaryName(runtime.GOOS, runtime.GOARCH)

// release: a signed release for this machine.
func release(t *testing.T, key ed25519.PrivateKey, version string, bin []byte) *Release {
	m := ManifestText(version, sums(map[string][]byte{me: bin, "vigrix-agent-plan9-386": []byte("other")}))
	return &Release{Version: version, Name: me, Binary: bin, Manifest: m, Sig: Sign(key, m)}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.3.0", "0.2.0", true}, {"0.10.0", "0.9.9", true}, {"1.0.0", "0.99.99", true}, {"0.2.0", "0.2.0", false}, {"0.2.0", "0.3.0", false},
		{"0.3.0", "0.0.0", true}, {"0.3", "0.2.0", false}, {"0.3.0; rm -rf /", "0.2.0", false}} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.a, c.b, got)
		}
	}
	if BinaryName("windows", "arm64") != "vigrix-agent-windows-arm64.exe" || BinaryName("darwin", "arm64") != "vigrix-agent-darwin-arm64" {
		t.Error("binary names differ from make dist's")
	}
}

func TestCheck(t *testing.T) {
	key := testKey(t)
	bin := []byte("the new agent")
	if err := release(t, key, "0.4.0", bin).Check("0.3.0"); err != nil {
		t.Fatalf("a good release: %v", err)
	}
	if !strings.Contains(release(t, key, "0.3.0", bin).Check("0.3.0").Error(), "never goes back") {
		t.Error("the same version must be refused")
	}
	if !strings.Contains(release(t, key, "0.2.0", bin).Check("0.3.0").Error(), "never goes back") {
		t.Error("an older version must be refused")
	}

	r := release(t, key, "0.4.0", bin)
	r.Binary = []byte("the new agent, with something added")
	if err := r.Check("0.3.0"); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Errorf("a changed binary: %v", err)
	}

	r = release(t, key, "0.4.0", bin)
	r.Manifest = bytes.Replace(r.Manifest, []byte("version 0.4.0"), []byte("version 0.5.0"), 1)
	if err := r.Check("0.3.0"); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Errorf("a changed manifest: %v", err)
	}

	// A genuine, signed 0.4.0 served as "0.9.0": refused (the version is part of what is signed).
	r = release(t, key, "0.4.0", bin)
	r.Version = "0.9.0"
	if err := r.Check("0.3.0"); err == nil || !strings.Contains(err.Error(), "is for 0.4.0") {
		t.Errorf("a release under another version: %v", err)
	}

	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	if err := release(t, stranger, "0.4.0", bin).Check("0.3.0"); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Errorf("signed by another key: %v", err)
	}

	r = release(t, key, "0.4.0", bin)
	r.Name = "vigrix-agent-plan9-amd64"
	if err := r.Check("0.3.0"); err == nil || !strings.Contains(err.Error(), "has no") {
		t.Errorf("no binary for this machine: %v", err)
	}
}

func TestProductionKeyIsSet(t *testing.T) {
	if len(releaseKeys) == 0 {
		t.Fatal("no release key: no agent could ever update")
	}
	for _, k := range releaseKeys {
		if b, err := base64.StdEncoding.DecodeString(k); err != nil || len(b) != ed25519.PublicKeySize {
			t.Errorf("release key %q is not a base64 Ed25519 public key", k)
		}
	}
}

// serve: a GitHub-like release server over TLS, with this machine's binary for 0.4.0.
func serve(t *testing.T, files map[string][]byte) *httptest.Server {
	t.Helper()
	var hits []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.Path)
		if to, ok := files["redirect:"+r.URL.Path]; ok {
			http.Redirect(w, r, string(to), http.StatusFound)
			return
		}
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	oldBase, oldTrusted, oldClient := releaseBase, trusted, httpClient
	releaseBase = srv.URL + "/" + Repo + "/releases/download"
	trusted = func(h string) bool { return h == u.Hostname() }
	httpClient = newClient()
	httpClient.Transport = srv.Client().Transport
	t.Cleanup(func() { releaseBase, trusted, httpClient = oldBase, oldTrusted, oldClient })
	return srv
}

func TestFetch(t *testing.T) {
	key := testKey(t)
	bin := []byte("agent 0.4.0 for " + me)
	r := release(t, key, "0.4.0", bin)
	dir := "/" + Repo + "/releases/download/v0.4.0/"
	files := map[string][]byte{dir + ManifestName: r.Manifest, dir + SigName: r.Sig, dir + me: bin}
	serve(t, files)
	ctx := context.Background()

	got, err := Fetch(ctx, "0.4.0", "0.3.0")
	if err != nil || !bytes.Equal(got.Binary, bin) {
		t.Fatalf("fetch: %v", err)
	}
	if _, err := Fetch(ctx, "0.3.0", "0.3.0"); err == nil {
		t.Error("the running version must not be fetched")
	}
	if _, err := Fetch(ctx, "../../evil", "0.3.0"); err == nil {
		t.Error("a version that is a path must be refused")
	}

	files[dir+me] = []byte("agent 0.4.0, but changed on the way")
	if _, err := Fetch(ctx, "0.4.0", "0.3.0"); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Errorf("tampered binary: %v", err)
	}

	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	files[dir+SigName] = Sign(stranger, r.Manifest)
	files[dir+me] = bin
	if _, err := Fetch(ctx, "0.4.0", "0.3.0"); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Errorf("foreign signature: %v", err)
	}

	// A redirect away from GitHub's hosts is not followed.
	files[dir+SigName] = r.Sig
	delete(files, dir+me)
	files["redirect:"+dir+me] = []byte("https://evil.example/agent")
	if _, err := Fetch(ctx, "0.4.0", "0.3.0"); err == nil || !strings.Contains(err.Error(), "not GitHub's") {
		t.Errorf("redirect elsewhere: %v", err)
	}
}

func TestInstall(t *testing.T) {
	key := testKey(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, "vigrix-agent")
	os.WriteFile(exe, []byte("old"), 0o755)

	bad := release(t, key, "0.4.0", []byte("new"))
	bad.Binary = []byte("not what was signed")
	if err := Install(bad, exe, "0.3.0"); err == nil {
		t.Fatal("installed an unchecked release")
	}
	if b, _ := os.ReadFile(exe); string(b) != "old" {
		t.Fatal("a refused release touched the agent")
	}

	if err := Install(release(t, key, "0.4.0", []byte("new")), exe, "0.3.0"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(exe)
	fi, _ := os.Stat(exe)
	if string(b) != "new" || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o755) {
		t.Fatalf("installed %q %v", b, fi.Mode())
	}
	if _, err := os.Stat(filepath.Join(dir, ".vigrix-agent.new")); !os.IsNotExist(err) {
		t.Error("the temporary file was left behind")
	}
}

func TestStageAndApply(t *testing.T) {
	key := testKey(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, "vigrix-agent")
	stage := filepath.Join(dir, "update")
	result := filepath.Join(dir, "update-result.json")
	os.WriteFile(exe, []byte("old"), 0o755)

	if v, err := Apply(stage, exe, "0.3.0", result); v != "" || err != nil {
		t.Fatalf("nothing staged: %q %v", v, err)
	}
	if TakeResult(result) != nil {
		t.Fatal("a result without an update")
	}

	if err := Stage(release(t, key, "0.4.0", []byte("new")), stage, "0.3.0"); err != nil {
		t.Fatal(err)
	}
	// Staging is Linux's (Windows has no such mode bits).
	if fi, _ := os.Stat(stage); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		t.Errorf("stage dir %v", fi.Mode())
	}
	if v, err := Apply(stage, exe, "0.3.0", result); v != "0.4.0" || err != nil {
		t.Fatalf("apply: %q %v", v, err)
	}
	if b, _ := os.ReadFile(exe); string(b) != "new" {
		t.Fatalf("not installed: %q", b)
	}
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Error("the stage was left behind")
	}
	if r := TakeResult(result); r == nil || r.Version != "0.4.0" || r.Error != "" {
		t.Fatalf("result %+v", r)
	}

	// Changed after staging (the sandboxed agent is not trusted): refused, reported, the agent untouched.
	if err := Stage(release(t, key, "0.5.0", []byte("newer")), stage, "0.4.0"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(stage, stagedBinary), []byte("swapped"), 0o600)
	if _, err := Apply(stage, exe, "0.4.0", result); err == nil {
		t.Fatal("applied a swapped binary")
	}
	if b, _ := os.ReadFile(exe); string(b) != "new" {
		t.Fatalf("a refused update touched the agent: %q", b)
	}
	if r := TakeResult(result); r == nil || r.Version != "0.5.0" || !strings.Contains(r.Error, "SHA-256") {
		t.Fatalf("result %+v", r)
	}
	// Staged for a version the installed binary already is (or is past): refused.
	if err := Stage(release(t, key, "0.5.0", []byte("newer")), stage, "0.4.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(stage, exe, "0.5.0", result); err == nil {
		t.Fatal("applied a release that is not newer")
	}
}
