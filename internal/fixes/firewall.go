package fixes

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// firewallOn (check "fw"): ufw on, deny incoming by default — after allowing
// every port the device serves publicly right now (SSH always), so nothing
// that works today is blocked. Ports opened later stay closed until someone
// allows them.
type firewallOn struct{}

const (
	ufwDefaults = "/etc/default/ufw"
	maxRules    = 100
)

func (firewallOn) ID() string    { return "fw-on" }
func (firewallOn) Check() string { return "fw" }

// Precheck: ufw installed and off, and no other firewall in charge.
func (firewallOn) Precheck(ctx context.Context, e *Env) error {
	out, err := e.Host.Run(ctx, "ufw", "status")
	if err != nil {
		return errors.New("ufw is not installed — the agent installs no software, it only turns on what is there")
	}
	if !strings.Contains(string(out), "Status: inactive") {
		return errors.New("ufw is not off (ufw status doesn't say inactive)")
	}
	if out, _ := e.Host.Run(ctx, "firewall-cmd", "--state"); strings.TrimSpace(string(out)) == "running" {
		return errors.New("firewalld is running — two firewalls fight each other")
	}
	if out, err := e.Host.Run(ctx, "nft", "list", "ruleset"); err == nil && nftInputDrop(string(out)) {
		return errors.New("nftables already filters incoming connections — another firewall is in charge")
	}
	ports, err := toAllow(ctx, e)
	if err != nil {
		return err
	}
	e.Log.Add("will allow what the device serves now: %s", strings.Join(ports, ", "))
	return nil
}

func (firewallOn) Apply(ctx context.Context, e *Env, b *Backup, persist func()) error {
	ports, err := toAllow(ctx, e)
	if err != nil {
		return err
	}
	if err := b.Save(e.Host, ufwDefaults); err != nil {
		return err
	}
	persist()
	for _, p := range ports {
		// Recorded BEFORE it is added: undo deletes it, and deleting one that isn't there does no harm.
		b.Added = append(b.Added, p)
		persist()
		out, err := change(ctx, e, shortCmd, "ufw", "allow", p)
		if err != nil {
			return err
		}
		if strings.Contains(out, "Skipping") {
			// It was there before (ufw keeps rules while off): not ours to delete.
			b.Added = b.Added[:len(b.Added)-1]
			persist()
		}
	}
	if !dropsByDefault(e) {
		b.did("default-deny")
		persist()
		if _, err := change(ctx, e, shortCmd, "ufw", "default", "deny", "incoming"); err != nil {
			return err
		}
	}
	b.did("enabled")
	persist()
	_, err = change(ctx, e, shortCmd, "ufw", "--force", "enable")
	return err
}

func (firewallOn) Undo(ctx context.Context, e *Env, b *Backup) error {
	var errs []string
	if b.Done["enabled"] {
		if _, err := change(ctx, e, shortCmd, "ufw", "--force", "disable"); err != nil {
			errs = append(errs, err.Error())
		}
	}
	for i := len(b.Added) - 1; i >= 0; i-- {
		if _, err := change(ctx, e, shortCmd, "ufw", "delete", "allow", b.Added[i]); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if err := b.Restore(e); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// toAllow: "port/proto" for every public listening port, and every port
// sshd listens on, sorted and once each.
func toAllow(ctx context.Context, e *Env) ([]string, error) {
	set := map[string]bool{}
	for _, l := range e.Listening {
		if l.Public && l.Port > 0 && (l.Proto == "tcp" || l.Proto == "udp") {
			set[strconv.Itoa(l.Port)+"/"+l.Proto] = true
		}
	}
	sshPorts := []string{"22"}
	if out, err := e.Host.Run(ctx, "sshd", "-T"); err == nil {
		var ps []string
		for _, l := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok && strings.EqualFold(k, "port") {
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 && n < 65536 {
					ps = append(ps, strconv.Itoa(n))
				}
			}
		}
		if len(ps) > 0 {
			sshPorts = ps
		}
	}
	for _, p := range sshPorts {
		set[p+"/tcp"] = true
	}
	if len(set) > maxRules {
		return nil, fmt.Errorf("the device serves %d ports — too many to allow one by one; set up the firewall by hand", len(set))
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return portLess(out[i], out[j]) })
	return out, nil
}

func portLess(a, b string) bool {
	pa, _ := strconv.Atoi(strings.Split(a, "/")[0])
	pb, _ := strconv.Atoi(strings.Split(b, "/")[0])
	if pa != pb {
		return pa < pb
	}
	return a < b
}

// dropsByDefault: /etc/default/ufw already drops incoming (Ubuntu's default).
func dropsByDefault(e *Env) bool {
	b, err := e.Host.ReadFile(ufwDefaults)
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && k == "DEFAULT_INPUT_POLICY" {
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			return v == "DROP" || v == "REJECT"
		}
	}
	return false
}

// nftInputDrop: a base chain on the input hook with policy drop.
func nftInputDrop(ruleset string) bool {
	for _, l := range strings.Split(ruleset, "\n") {
		if strings.Contains(l, "hook input") && strings.Contains(l, "policy drop") {
			return true
		}
	}
	return false
}
