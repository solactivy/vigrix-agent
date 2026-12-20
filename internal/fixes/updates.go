package fixes

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// securityUpdates (check "upd"): install the pending security updates, the
// way the system does by itself with automatic updates on. Never restarts
// the device; can't be undone (shown in red before approval).
type securityUpdates struct{}

const (
	minFree    = 1 << 30 // 1 GB
	listsTime  = 10 * time.Minute
	installCap = 60 * time.Minute
)

func (securityUpdates) ID() string    { return "upd-security" }
func (securityUpdates) Check() string { return "upd" }

func (securityUpdates) Precheck(ctx context.Context, e *Env) error {
	switch manager(e) {
	case "apt":
		if _, err := e.Host.Stat("/usr/bin/unattended-upgrade"); err != nil {
			return errors.New("unattended-upgrades is not installed — the agent installs only security updates through it, and installs no other software")
		}
	case "dnf":
	default:
		return fmt.Errorf("no supported package manager for %q (apt with unattended-upgrades, or dnf)", e.OS.ID)
	}
	for _, p := range []string{"/var", "/"} {
		if s, err := e.Host.Statfs(p); err == nil {
			if s.Avail < minFree {
				return fmt.Errorf("less than 1 GB free on %s", p)
			}
			break
		}
	}
	return nil
}

func (securityUpdates) Apply(ctx context.Context, e *Env, _ *Backup, _ func()) error {
	switch manager(e) {
	case "apt":
		if _, err := change(ctx, e, listsTime, "apt-get", "update", "-q"); err != nil {
			return err
		}
		_, err := change(ctx, e, installCap, "unattended-upgrade")
		return err
	case "dnf":
		_, err := change(ctx, e, installCap, "dnf", "-y", "upgrade", "--security")
		return err
	}
	return errors.New("no supported package manager")
}

func (securityUpdates) Undo(context.Context, *Env, *Backup) error { return ErrNoUndo }

// manager: apt on the Debian family, dnf on the Red Hat family.
func manager(e *Env) string {
	ids := strings.Fields(strings.ToLower(e.OS.ID + " " + e.OS.IDLike))
	for _, id := range ids {
		switch id {
		case "debian", "ubuntu":
			return "apt"
		case "rhel", "fedora", "centos", "rocky", "almalinux":
			return "dnf"
		}
	}
	return ""
}

func rebootRequired(h interface{ ReadFile(string) ([]byte, error) }) bool {
	for _, p := range []string{"/run/reboot-required", "/var/run/reboot-required"} {
		if _, err := h.ReadFile(p); err == nil {
			return true
		}
	}
	return false
}
