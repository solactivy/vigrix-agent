package events

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// TestMacLoginsReal reads the real unified log on a Mac where a refused SSH
// sign-in was just made (CI's macos job: Remote Login on, then
// `ssh vigrix-probe@127.0.0.1`), and expects the agent to find it.
func TestMacLoginsReal(t *testing.T) {
	if runtime.GOOS != "darwin" || os.Getenv("VIGRIX_SSH_PROBE") != "1" {
		t.Skip("needs a Mac with a refused SSH sign-in just made (VIGRIX_SSH_PROBE=1)")
	}
	now := time.Now()
	st := &State{Since: now.Add(-5 * time.Minute).Unix()}
	ev := macLogins(context.Background(), Env{Host: host.Real{Timeout: 2 * time.Minute}, Family: "macos", Now: now}, st)
	for _, e := range ev {
		t.Logf("  %+v", e)
		if e.Type == protocol.LoginFailed && e.Source == "127.0.0.1" && strings.Contains(strings.Join(e.Users, ","), "vigrix-probe") {
			return
		}
	}
	t.Fatalf("the refused sign-in as vigrix-probe from 127.0.0.1 was not found in %d events", len(ev))
}
