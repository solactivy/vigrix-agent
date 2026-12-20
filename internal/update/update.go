// Package update: the agent updating itself, when Vigrix offers a newer
// release and the device's owner turned automatic updates on.
//
// What Vigrix may say is only a version number ("0.4.0"). Everything else is
// fixed in this binary:
//
//   - where releases come from: this repository's GitHub releases, over HTTPS
//     (redirects only to GitHub's own download hosts)
//   - who signs them: release-manifest.txt (the version and every binary's
//     SHA-256) carries an Ed25519 signature by the release key (keys.go),
//     made by the Release workflow. A manifest that isn't signed by it, names
//     another version, or a binary whose SHA-256 differs is refused
//   - which way: only to a NEWER version, never back
//
// So a compromised Vigrix server — or a compromised GitHub account without
// the signing key — cannot make an agent run anything but a genuine, newer
// release.
package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/solactivy/vigrix-agent/internal/config"
)

// Repo: where releases come from.
const Repo = "solactivy/vigrix-agent"

const (
	ManifestName = "release-manifest.txt"
	SigName      = ManifestName + ".sig"
	maxManifest  = 64 << 10
	maxSig       = 1 << 10
	maxBinary    = 64 << 20
)

var (
	// releaseBase: tests point it at their own server.
	releaseBase = "https://github.com/" + Repo + "/releases/download"
	// trusted: the hosts a download may be redirected to (GitHub's release storage).
	trusted = func(host string) bool {
		return host == "github.com" || host == "objects.githubusercontent.com" || host == "release-assets.githubusercontent.com"
	}
	httpClient = newClient()
)

var versionRE = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,6}$`)

// ValidVersion: x.y.z, as the backend sends it.
func ValidVersion(v string) bool { return versionRE.MatchString(v) }

// Newer: a > b, both x.y.z (a development build, 0.0.0, is older than any release).
func Newer(a, b string) bool {
	if !ValidVersion(a) || !ValidVersion(b) {
		return false
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3; i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			return x > y
		}
	}
	return false
}

// BinaryName: the release asset for an OS and CPU (as `make dist` names them).
func BinaryName(goos, goarch string) string {
	if goos == "windows" {
		return "vigrix-agent-windows-" + goarch + ".exe"
	}
	return "vigrix-agent-" + goos + "-" + goarch
}

// ManifestText: what the release key signs — the version, then SHA256SUMS as `make dist` writes it.
func ManifestText(version string, sums []byte) []byte {
	return append([]byte("vigrix-agent release\nversion "+version+"\n\n"), sums...)
}

// Manifest: a release's version and its binaries' SHA-256 (hex), by file name.
type Manifest struct {
	Version string
	Sums    map[string]string
}

func ParseManifest(b []byte) (Manifest, error) {
	head, sums, ok := bytes.Cut(b, []byte("\n\n"))
	lines := strings.Split(string(head), "\n")
	if !ok || len(lines) != 2 || lines[0] != "vigrix-agent release" || !strings.HasPrefix(lines[1], "version ") {
		return Manifest{}, errors.New("the release manifest is not in the expected form")
	}
	m := Manifest{Version: strings.TrimPrefix(lines[1], "version "), Sums: map[string]string{}}
	if !ValidVersion(m.Version) {
		return Manifest{}, fmt.Errorf("the release manifest names no valid version (%q)", m.Version)
	}
	for _, l := range strings.Split(string(sums), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && len(f[0]) == 64 {
			if _, err := hex.DecodeString(f[0]); err == nil {
				m.Sums[strings.TrimPrefix(f[1], "*")] = strings.ToLower(f[0])
			}
		}
	}
	return m, nil
}

// Sign: the base64 signature of a manifest (the Release workflow, cmd/sign-release).
func Sign(key ed25519.PrivateKey, manifest []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, manifest)) + "\n")
}

// Verify: the manifest is signed by one of the release keys built into this agent.
func Verify(manifest, sig []byte) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return errors.New("the release signature is malformed")
	}
	for _, k := range trustedKeys() {
		pub, err := base64.StdEncoding.DecodeString(k)
		if err == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(pub), manifest, raw) {
			return nil
		}
	}
	return errors.New("the release is not signed by the Vigrix release key")
}

// Release is a downloaded release for this machine, not yet trusted until Check.
type Release struct {
	Version  string
	Binary   []byte
	Manifest []byte
	Sig      []byte
	// Name: the binary's asset name (BinaryName of this machine).
	Name string
}

// Check: signed by the release key, for the version it claims, newer than
// current, and the binary is the one the manifest names for this machine.
func (r *Release) Check(current string) error {
	if err := Verify(r.Manifest, r.Sig); err != nil {
		return err
	}
	m, err := ParseManifest(r.Manifest)
	if err != nil {
		return err
	}
	if m.Version != r.Version {
		return fmt.Errorf("the release manifest is for %s, not %s", m.Version, r.Version)
	}
	if !Newer(m.Version, current) {
		return fmt.Errorf("%s is not newer than the running %s: the agent never goes back", m.Version, current)
	}
	want, ok := m.Sums[r.Name]
	if !ok {
		return fmt.Errorf("release %s has no %s", m.Version, r.Name)
	}
	got := sha256.Sum256(r.Binary)
	if hex.EncodeToString(got[:]) != want {
		return fmt.Errorf("%s does not match the SHA-256 the signed manifest names", r.Name)
	}
	return nil
}

// Fetch downloads release `version` for this machine and checks it (Check).
func Fetch(ctx context.Context, version, current string) (*Release, error) {
	if !ValidVersion(version) {
		return nil, fmt.Errorf("%q is not a version", version)
	}
	if !Newer(version, current) {
		return nil, fmt.Errorf("%s is not newer than the running %s", version, current)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	base := releaseBase + "/v" + version + "/"
	r := &Release{Version: version, Name: BinaryName(runtime.GOOS, runtime.GOARCH)}
	var err error
	if r.Manifest, err = get(ctx, base+ManifestName, maxManifest); err != nil {
		return nil, err
	}
	if r.Sig, err = get(ctx, base+SigName, maxSig); err != nil {
		return nil, err
	}
	// Signature first: nothing big is downloaded for a release that isn't ours.
	if err := Verify(r.Manifest, r.Sig); err != nil {
		return nil, err
	}
	if r.Binary, err = get(ctx, base+r.Name, maxBinary); err != nil {
		return nil, err
	}
	if err := r.Check(current); err != nil {
		return nil, err
	}
	return r, nil
}

func newClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &http.Client{
		Timeout:   5 * time.Minute,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" || !trusted(req.URL.Hostname()) {
				return fmt.Errorf("redirected to %s, which is not GitHub's", req.URL.Host)
			}
			return nil
		},
	}
}

func get(ctx context.Context, url string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vigrix-agent-update")
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not download %s: %w", filepath.Base(url), err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("could not download %s: HTTP %d", filepath.Base(url), res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("could not download %s: %w", filepath.Base(url), err)
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is larger than any agent release", filepath.Base(url))
	}
	return b, nil
}

// ── installing ──────────────────────────────────────────────────────────────

// Install puts a checked release in place of exe: written next to it, then
// renamed over it (atomic). The running process keeps its old image; the
// service manager starts the new one after the agent exits. On Windows a
// running .exe can't be replaced but can be renamed: it moves aside to
// .old first (removed at the next start, CleanOld).
func Install(r *Release, exe, current string) error {
	if err := r.Check(current); err != nil {
		return err
	}
	dir := filepath.Dir(exe)
	tmp := filepath.Join(dir, ".vigrix-agent.new")
	if runtime.GOOS == "windows" {
		tmp += ".exe"
	}
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return fmt.Errorf("could not write the new version next to %s: %w", exe, err)
	}
	_, err = f.Write(r.Binary)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("could not write the new version: %w", err)
	}
	if runtime.GOOS == "windows" {
		old := exe + ".old"
		_ = os.Remove(old)
		if err := os.Rename(exe, old); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("could not move the running agent aside: %w", err)
		}
		if err := os.Rename(tmp, exe); err != nil {
			_ = os.Rename(old, exe)
			os.Remove(tmp)
			return fmt.Errorf("could not put the new version in place: %w", err)
		}
		return nil
	}
	if err := os.Rename(tmp, exe); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("could not put the new version in place: %w", err)
	}
	return nil
}

// CleanOld removes what a Windows update moved aside.
func CleanOld(exe string) { _ = os.Remove(exe + ".old") }

// ── Linux: staged by the sandboxed agent, applied at the next start ─────────
//
// systemd lets the running agent write only to its own directories, so it
// cannot replace /usr/local/bin/vigrix-agent itself. It downloads and checks
// the release into StageDir and exits; the unit's
// `ExecStartPre=-+/usr/local/bin/vigrix-agent apply-update` (the "+": outside
// the sandbox) runs the INSTALLED binary, which checks the staged release
// again with its own key and version, and puts it in place.

// Staged files in the stage directory.
const (
	stagedBinary = "vigrix-agent"
	resultName   = "update-result.json"
)

// Stage writes a checked release to dir (0700) for apply-update.
func Stage(r *Release, dir, current string) error {
	if err := r.Check(current); err != nil {
		return err
	}
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for name, b := range map[string][]byte{stagedBinary: r.Binary, ManifestName: r.Manifest, SigName: r.Sig, "version": []byte(r.Version)} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return fmt.Errorf("could not stage the update: %w", err)
		}
	}
	return nil
}

// Result: what apply-update did, left for the agent to report (resultPath).
type Result struct {
	Version string    `json:"version"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at"`
}

// Apply installs what Stage left in dir in place of exe — after checking it
// again here, with this binary's key and version. Nothing staged: ok, false.
// The stage directory is removed either way; the result is written to resultPath.
func Apply(dir, exe, current, resultPath string) (applied string, err error) {
	ver, rerr := os.ReadFile(filepath.Join(dir, "version"))
	if errors.Is(rerr, os.ErrNotExist) {
		return "", nil
	}
	defer os.RemoveAll(dir)
	r := &Release{Version: strings.TrimSpace(string(ver)), Name: BinaryName(runtime.GOOS, runtime.GOARCH)}
	defer func() {
		res := Result{Version: r.Version, At: time.Now().UTC()}
		if err != nil {
			res.Error = err.Error()
		}
		if b, merr := json.Marshal(res); merr == nil {
			_ = config.WriteFileAtomic(resultPath, b)
		}
	}()
	if rerr != nil {
		return "", rerr
	}
	for name, dst := range map[string]*[]byte{stagedBinary: &r.Binary, ManifestName: &r.Manifest, SigName: &r.Sig} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return "", fmt.Errorf("the staged update is incomplete: %w", err)
		}
		*dst = b
	}
	if err := Install(r, exe, current); err != nil {
		return "", err
	}
	return r.Version, nil
}

// TakeResult reads and removes what apply-update left (nil: nothing).
func TakeResult(path string) *Result {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	_ = os.Remove(path)
	var r Result
	if json.Unmarshal(b, &r) != nil {
		return nil
	}
	return &r
}

// ResultPath: where apply-update leaves its result, in the state directory.
func ResultPath(stateDir string) string { return filepath.Join(stateDir, resultName) }
