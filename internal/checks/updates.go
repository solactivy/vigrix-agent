package checks

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// Package lists older than this mean nothing refreshes them, so "no updates"
// is not to be trusted.
const listsStale = 14 * 24 * time.Hour

// SecurityUpdates: security updates the package manager would install. Read
// only — the agent simulates (apt-get -s) or reads the cache (dnf -C); it
// never refreshes package lists or installs anything.
func SecurityUpdates(ctx context.Context, e *Env) protocol.CheckResult {
	if e.Container {
		return result(protocol.Skipped, "Pending updates can't be read from inside the container yet.")
	}
	if out, err := e.Host.Run(ctx, "apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"); err == nil {
		return aptResult(e, aptSecurity(string(out)))
	} else if !noTool(err) {
		return result(protocol.Skipped, "apt-get could not simulate an upgrade: %v", err)
	}
	for _, mgr := range []string{"dnf", "yum"} {
		out, err := e.Host.Run(ctx, mgr, "-q", "-C", "updateinfo", "list", "--security")
		if noTool(err) {
			continue
		}
		if err != nil {
			return result(protocol.Skipped, "%s has no usable metadata cache to read (%v).", mgr, err)
		}
		pkgs := dnfSecurity(string(out))
		if len(pkgs) > 0 {
			return result(protocol.Fail, "%d security update(s) waiting: %s.", len(pkgs), list(pkgs, 6))
		}
		return result(protocol.Pass, "No security updates waiting.")
	}
	return result(protocol.Skipped, "No supported package manager found (apt, dnf, yum).")
}

func aptResult(e *Env, pkgs []string) protocol.CheckResult {
	if len(pkgs) > 0 {
		return result(protocol.Fail, "%d security update(s) waiting: %s.", len(pkgs), list(pkgs, 6))
	}
	if refreshed := aptRefreshed(e); !refreshed.IsZero() {
		if age := e.Now.Sub(refreshed); age > listsStale {
			return result(protocol.Warn, "No security updates found — but the package lists are %d days old, so nothing has looked for new ones (apt update).", int(age.Hours()/24))
		}
	}
	for _, p := range []string{"/run/reboot-required", "/var/run/reboot-required"} {
		if _, err := e.Host.Stat(p); err == nil {
			return result(protocol.Warn, "Updates are installed but wait for a restart to take effect.")
		}
	}
	return result(protocol.Pass, "No security updates waiting.")
}

// aptSecurity: packages in an "apt-get -s" run whose new version comes from a
// security archive. Line: Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])
func aptSecurity(out string) []string {
	seen := map[string]bool{}
	var pkgs []string
	for _, l := range strings.Split(out, "\n") {
		if !strings.HasPrefix(l, "Inst ") {
			continue
		}
		open := strings.Index(l, "(")
		if open < 0 {
			continue
		}
		origin := strings.ToLower(l[open:])
		if !strings.Contains(origin, "-security") && !strings.Contains(origin, "debian-security") {
			continue
		}
		name := strings.Fields(l)[1]
		if !seen[name] {
			seen[name] = true
			pkgs = append(pkgs, name)
		}
	}
	sort.Strings(pkgs)
	return pkgs
}

// dnfSecurity: the packages of "dnf updateinfo list --security".
// Line: RHSA-2024:1234 Important/Sec. openssl-1:3.0.7-27.el9.x86_64
func dnfSecurity(out string) []string {
	seen := map[string]bool{}
	var pkgs []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || !strings.Contains(f[1], "/Sec") {
			continue
		}
		if !seen[f[2]] {
			seen[f[2]] = true
			pkgs = append(pkgs, f[2])
		}
	}
	sort.Strings(pkgs)
	return pkgs
}

// aptRefreshed: when apt last refreshed its package lists — the daily job's
// stamp, or the package cache apt rebuilds on every update. Zero: unknown.
func aptRefreshed(e *Env) time.Time {
	var newest time.Time
	for _, p := range []string{"/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/periodic/update-stamp", "/var/cache/apt/pkgcache.bin"} {
		if fi, err := e.Host.Stat(p); err == nil && fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	return newest
}
