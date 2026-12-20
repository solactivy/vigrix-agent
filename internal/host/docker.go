package host

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"
)

// DockerSocket is the host's Docker API socket. The agent runs as root, so it
// can read it; it only ever sends GET.
const DockerSocket = "/var/run/docker.sock"

// maxDockerBody caps one API answer read into memory.
const maxDockerBody = 8 << 20

// Docker: GET path on the Docker Engine API. No Docker (no socket, or nobody
// listening) is ErrNoTool; in the container the host's socket isn't ours to use.
func (h Real) Docker(ctx context.Context, path string) ([]byte, error) {
	if h.Root != "" {
		return nil, ErrNoTool
	}
	if !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("docker API path must start with /: %q", path)
	}
	cl := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", DockerSocket)
			},
			DisableKeepAlives: true,
		},
		// The Docker API doesn't redirect; nothing else is followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer cl.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return nil, err
	}
	res, err := cl.Do(req)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
			return nil, ErrNoTool
		}
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxDockerBody))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker API %s: HTTP %d", path, res.StatusCode)
	}
	return body, nil
}
