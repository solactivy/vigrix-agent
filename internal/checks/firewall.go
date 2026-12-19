package checks

import (
	"context"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/protocol"
)

const cloudFirewallNote = " If a cloud firewall (Hetzner, AWS …) protects this server, Vigrix's external scan shows what still answers from the internet."

// Firewall: does something block incoming connections by default?
// ufw or firewalld switched on, or an nftables / iptables input policy of drop.
func Firewall(ctx context.Context, e *Env) protocol.CheckResult {
	if e.Container {
		return result(protocol.Skipped, "Firewall rules can't be read from inside the container yet."+cloudFirewallNote)
	}
	read := false
	if out, err := e.Host.Run(ctx, "ufw", "status"); err == nil {
		read = true
		if strings.Contains(string(out), "Status: active") {
			return result(protocol.Pass, "ufw is active.")
		}
	}
	if out, err := e.Host.Run(ctx, "firewall-cmd", "--state"); err == nil || !noTool(err) {
		read = true
		if strings.TrimSpace(string(out)) == "running" {
			return result(protocol.Pass, "firewalld is running.")
		}
	}
	if out, err := e.Host.Run(ctx, "nft", "list", "ruleset"); err == nil {
		read = true
		if nftDropsInput(string(out)) {
			return result(protocol.Pass, "nftables drops incoming connections by default (input policy drop).")
		}
	}
	if out, err := e.Host.Run(ctx, "iptables", "-S", "INPUT"); err == nil {
		read = true
		if how := iptablesDropsInput(string(out)); how != "" {
			return result(protocol.Pass, "iptables %s.", how)
		}
	}
	if !read {
		return result(protocol.Skipped, "No firewall tool could be read here (ufw, firewalld, nft, iptables).")
	}
	return result(protocol.Fail, "Nothing blocks incoming connections: no active ufw or firewalld, and the input policy is accept."+cloudFirewallNote)
}

// nftDropsInput: a base chain on the input hook with policy drop.
func nftDropsInput(ruleset string) bool {
	for _, l := range strings.Split(ruleset, "\n") {
		l = strings.TrimSpace(l)
		if strings.Contains(l, "hook input") && strings.Contains(l, "policy drop") {
			return true
		}
	}
	return false
}

// iptablesDropsInput: "-P INPUT DROP", or a final catch-all DROP / REJECT rule.
func iptablesDropsInput(rules string) string {
	var last string
	for _, l := range strings.Split(rules, "\n") {
		l = strings.TrimSpace(l)
		if l == "-P INPUT DROP" {
			return "drops incoming connections by default (INPUT policy DROP)"
		}
		if strings.HasPrefix(l, "-A INPUT") {
			last = l
		}
	}
	if last == "-A INPUT -j DROP" || last == "-A INPUT -j REJECT" || strings.HasPrefix(last, "-A INPUT -j REJECT --reject-with") {
		return "ends the INPUT chain with a catch-all " + strings.Fields(last)[3]
	}
	return ""
}
