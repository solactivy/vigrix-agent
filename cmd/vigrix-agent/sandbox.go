package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
)

// The systemd unit runs the agent in a read-only sandbox (ProtectSystem=strict:
// it may write /etc/vigrix and /var/lib/vigrix only). Approved fixes change
// /etc, install packages and setuid files, so while this device's
// administrator allows fixes, this drop-in lifts the sandbox; `fixes off`
// removes it. Vigrix Access needs no drop-in: the kernel's network settings
// are not files.
const fixesDropIn = "/etc/systemd/system/vigrix-agent.service.d/50-fixes.conf"

const dropInText = `# Written by "vigrix-agent fixes on", removed by "vigrix-agent fixes off".
# Fixes a person approved in Vigrix change what the read-only sandbox in
# vigrix-agent.service protects (/etc, packages, setuid files): with fixes
# allowed on this device, the agent runs without it.
[Service]
ProtectSystem=no
ProtectHome=no
ReadWritePaths=
NoNewPrivileges=no
RestrictSUIDSGID=no
MemoryDenyWriteExecute=no
ProtectKernelModules=no
RestrictNamespaces=no
MemoryMax=infinity
CPUQuota=
`

// syncSandbox: the drop-in there exactly when fixes are allowed. Only on a
// systemd machine. changed: systemd must reload to see it.
func syncSandbox(fixes bool) (changed bool, err error) {
	if runtime.GOOS != "linux" {
		return false, nil
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return false, nil
	}
	have, err := os.ReadFile(fixesDropIn)
	switch {
	case fixes && err == nil && bytes.Equal(have, []byte(dropInText)):
		return false, nil
	case fixes:
		if err := os.MkdirAll(filepath.Dir(fixesDropIn), 0o755); err != nil {
			return false, err
		}
		return true, os.WriteFile(fixesDropIn, []byte(dropInText), 0o644)
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return true, os.Remove(fixesDropIn)
	}
}

// reloadUnit: systemd reads the drop-in; with restart, a running agent starts again under it.
func reloadUnit(ctx context.Context, restart bool) error {
	w, err := host.NewWriter(host.Real{})
	if err != nil {
		return err
	}
	if _, err := w.Change(ctx, 30*time.Second, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if restart {
		_, err = w.Change(ctx, time.Minute, "systemctl", "try-restart", "vigrix-agent")
	}
	return err
}

// sandboxForFixes: after `fixes on|off`, the sandbox follows, and the agent restarts under it.
func sandboxForFixes(ctx context.Context, fixes bool) {
	changed, err := syncSandbox(fixes)
	if err != nil {
		slog.Warn("could not change the service's sandbox for fixes", "err", err)
		return
	}
	if changed {
		if err := reloadUnit(ctx, true); err != nil {
			slog.Warn("could not restart the agent: run sudo systemctl restart vigrix-agent", "err", err)
		}
	}
}
