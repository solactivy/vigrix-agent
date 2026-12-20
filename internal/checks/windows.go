package checks

import (
	"context"
	"errors"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// Windows: the checks on Windows. Each reads the machine through one small
// PowerShell script (Windows PowerShell 5.1, read-only cmdlets and registry
// reads), so the checks are tested on any OS with host.Fake.
func Windows() []Check {
	return []Check{
		{"fw", WinFirewall},
		{"edr", WinMalwareProtection},
		{"upd", WinSecurityUpdates},
		{"os", WinOSSupported},
		{"rdp", WinRemoteDesktop},
		{"smb1", WinSMB1},
		{"ssh", SSH},
		{"ports", Ports},
		{"admins", WinAdmins},
		{"disk", WinDiskEncryption},
		{"diskspace", WinDiskSpace},
		{"boot", WinSecureBoot},
		{"lock", WinScreenLock},
	}
}

// WindowsScripts: every PowerShell script the Windows checks run, by check —
// for tests that parse them, and for anyone who wants to read them.
func WindowsScripts() map[string]string {
	return map[string]string{
		"fw": winFirewallScript, "edr": winDefenderScript, "upd": winUpdateScript, "os-esu": winESUScript,
		"rdp": winRDPScript, "smb1": winSMB1Script, "admins": WinAdminsScript, "disk": winDiskScript, "diskspace": winSpaceScript,
		"boot": winBootScript, "lock": winLockScript,
	}
}

// ps runs a check's script into v. When it can't, the check is skipped with
// the reason (r) and ok is false.
func ps(ctx context.Context, e *Env, script string, v any) (r protocol.CheckResult, ok bool) {
	err := host.PowerShell(ctx, e.Host, script, v)
	if err == nil {
		return r, true
	}
	return result(protocol.Skipped, "%s", whyNot(err)), false
}

func whyNot(err error) string {
	var pe *host.PSError
	switch {
	case noTool(err):
		return "Windows PowerShell is not available, so this could not be checked."
	case errors.Is(err, context.DeadlineExceeded):
		return "Windows took too long to answer this check."
	case errors.As(err, &pe):
		return "Windows did not answer this check: " + clip(pe.Message, 300)
	}
	return "This could not be checked: " + clip(err.Error(), 300)
}

// The firewall profiles as Windows applies them (ActiveStore: local settings
// merged with Group Policy), and third-party firewalls registered with
// Windows Security Center (workstations only; servers have no Security Center).
const winProfilesPart = `
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { [ordered]@{ name = [string]$_.Name; enabled = [string]$_.Enabled; inbound = [string]$_.DefaultInboundAction } })
$fwProducts = @()
try { $fwProducts = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct | ForEach-Object { [ordered]@{ name = [string]$_.displayName; state = [int64]$_.productState } }) } catch { }
`

type winProfile struct {
	Name    string `json:"name"`
	Enabled string `json:"enabled"`
	Inbound string `json:"inbound"`
}

// winProduct: a product registered with Windows Security Center. productState
// packs its state: 0x1000 = on, 0x10 = signatures out of date.
type winProduct struct {
	Name  string `json:"name"`
	State int64  `json:"state"`
}

func (p winProduct) on() bool       { return p.State&0x1000 != 0 }
func (p winProduct) outdated() bool { return p.State&0x10 != 0 }

// openProfiles: profiles whose firewall is off, and profiles that let every
// incoming connection in by default.
func openProfiles(ps []winProfile) (off, allow []string) {
	for _, p := range ps {
		switch {
		case !strings.EqualFold(p.Enabled, "True"):
			off = append(off, p.Name)
		case strings.EqualFold(p.Inbound, "Allow"):
			allow = append(allow, p.Name)
		}
	}
	return off, allow
}

func productsOn(ps []winProduct) []string {
	var on []string
	for _, p := range ps {
		if p.on() && p.Name != "" {
			on = append(on, p.Name)
		}
	}
	return on
}

const winFirewallScript = winProfilesPart + `
[ordered]@{ profiles = $profiles; products = $fwProducts }
`

// WinFirewall: Windows Firewall on for every network profile (Domain,
// Private, Public), blocking incoming connections by default — or a
// third-party firewall registered as on.
func WinFirewall(ctx context.Context, e *Env) protocol.CheckResult {
	var j struct {
		Profiles host.List[winProfile] `json:"profiles"`
		Products host.List[winProduct] `json:"products"`
	}
	if r, ok := ps(ctx, e, winFirewallScript, &j); !ok {
		return r
	}
	if len(j.Profiles) == 0 {
		return result(protocol.Skipped, "Windows reported no firewall profiles.")
	}
	off, allow := openProfiles(j.Profiles)
	if len(off) == 0 && len(allow) == 0 {
		return result(protocol.Pass, "Windows Firewall is on and blocks incoming connections by default on every network type.")
	}
	var bad []string
	if len(off) > 0 {
		bad = append(bad, "off for "+strings.Join(off, ", ")+" networks")
	}
	if len(allow) > 0 {
		bad = append(bad, "set to let every incoming connection in on "+strings.Join(allow, ", ")+" networks")
	}
	if on := productsOn(j.Products); len(on) > 0 {
		return result(protocol.Pass, "%s is on (Windows Firewall is %s).", strings.Join(on, ", "), strings.Join(bad, " and "))
	}
	return result(protocol.Fail, "Windows Firewall is %s.", strings.Join(bad, " and "))
}
