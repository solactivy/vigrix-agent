package checks

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/inventory"
	"github.com/solactivy/vigrix-agent/internal/plist"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// MacOS: the checks on a Mac. Each reads macOS's own tools (fdesetup,
// socketfilterfw, csrutil, spctl, dscl, launchctl print-disabled) or its
// settings files: read-only, as everywhere. None needs Full Disk Access, and
// none reads a user's home folder.
func MacOS() []Check {
	return []Check{
		{"fw", MacFirewall},
		{"edr", MacMalwareProtection},
		{"upd", MacUpdates},
		{"os", MacOSSupported},
		{"ssh", MacSSH},
		{"ports", Ports},
		{"admins", MacAdmins},
		{"disk", MacFileVault},
		{"diskspace", MacDiskSpace},
		{"sip", MacSIP},
		{"gatekeeper", MacGatekeeper},
		{"screenshare", MacScreenSharing},
	}
}

// ownChecks: checks that are not (yet) in the backend's catalogue carry their
// own group and title; the backend shows them but opens no finding.
var ownChecks = map[string][2]string{
	// In the catalogue too; its own title keeps a backend from before it from refusing the report.
	"diskspace":   {"Data", "Enough free disk space"},
	"sip":         {"Hardening", "System Integrity Protection on"},
	"gatekeeper":  {"Hardening", "Gatekeeper on"},
	"screenshare": {"Network", "Screen Sharing not exposed"},
}

// macRun: a tool's output. Some exit non-zero to say "off" and still print
// the answer: that output counts.
func macRun(ctx context.Context, e *Env, name string, args ...string) (string, error) {
	out, err := e.Host.Run(ctx, name, args...)
	var ee *host.ExitError
	if err != nil && !(errors.As(err, &ee) && len(strings.TrimSpace(string(out))) > 0) {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func macWhyNot(tool string, err error) protocol.CheckResult {
	switch {
	case noTool(err):
		return result(protocol.Skipped, "%s is not on this Mac, so this could not be checked.", tool)
	case errors.Is(err, context.DeadlineExceeded):
		return result(protocol.Skipped, "%s took too long to answer.", tool)
	}
	return result(protocol.Skipped, "%s did not answer: %s", tool, clip(err.Error(), 300))
}

func unexpected(tool, out string) protocol.CheckResult {
	return result(protocol.Skipped, "%s printed something the agent doesn't know: %q", tool, clip(out, 200))
}

// ── firewall ────────────────────────────────────────────────────────────────

// Firewalls of other makers, by process name (lower case, prefixes).
var macFirewalls = []struct{ prefix, product string }{
	{"little snitch", "Little Snitch"},
	{"at.obdev.littlesnitch", "Little Snitch"},
	{"lulu", "LuLu"},
	{"com.objective-see.lulu", "LuLu"},
}

var reFWState = regexp.MustCompile(`\(State = (\d)\)`)

// MacFirewall: is macOS's firewall on? It decides per program, not per port:
// with it on, programs nobody allowed can't be reached from the network.
func MacFirewall(ctx context.Context, e *Env) protocol.CheckResult {
	out, err := macRun(ctx, e, "socketfilterfw", "--getglobalstate")
	if err != nil {
		return macWhyNot("The firewall tool (socketfilterfw)", err)
	}
	on := false
	switch m := reFWState.FindStringSubmatch(out); {
	case m != nil:
		on = m[1] != "0"
	case strings.Contains(out, "enabled"):
		on = true
	case strings.Contains(out, "disabled"):
	default:
		return unexpected("socketfilterfw", out)
	}
	if !on {
		if other := found(e, macFirewalls); len(other) > 0 {
			return result(protocol.Warn, "The macOS firewall is off. %s is running; the agent can't read its rules.", strings.Join(other, ", "))
		}
		return result(protocol.Fail, "The macOS firewall is off: any program that listens can be reached from the network.")
	}
	var extra []string
	if s, err := macRun(ctx, e, "socketfilterfw", "--getblockall"); err == nil && strings.Contains(s, "enabled") {
		extra = append(extra, "all incoming connections blocked")
	}
	if s, err := macRun(ctx, e, "socketfilterfw", "--getstealthmode"); err == nil {
		if strings.Contains(s, "is on") || strings.Contains(s, "enabled") {
			extra = append(extra, "stealth mode on")
		} else {
			extra = append(extra, "stealth mode off")
		}
	}
	if len(extra) == 0 {
		return result(protocol.Pass, "The macOS firewall is on.")
	}
	return result(protocol.Pass, "The macOS firewall is on (%s).", strings.Join(extra, ", "))
}

// found: the products among the running programs.
func found(e *Env, list []struct{ prefix, product string }) []string {
	set := map[string]bool{}
	for p := range e.Processes {
		for _, k := range list {
			if strings.HasPrefix(p, k.prefix) {
				set[k.product] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ── malware protection ──────────────────────────────────────────────────────

// Endpoint protection on a Mac, by process name (lower case, prefixes).
var macProtectors = []struct{ prefix, product string }{
	{"falcond", "CrowdStrike Falcon"},
	{"com.crowdstrike.falcon", "CrowdStrike Falcon"},
	{"sentineld", "SentinelOne"},
	{"sentinelagent", "SentinelOne"},
	{"wdavdaemon", "Microsoft Defender for Endpoint"},
	{"sophos", "Sophos"},
	{"esets", "ESET"},
	{"eset_", "ESET"},
	{"jamfprotect", "Jamf Protect"},
	{"com.jamf.protect", "Jamf Protect"},
	{"rtprotectiondaemon", "Malwarebytes"},
	{"bdldaemon", "Bitdefender"},
	{"elastic-endpoint", "Elastic Defend"},
	{"wazuh-agentd", "Wazuh"},
	{"clamd", "ClamAV"},
}

const (
	xprotectBundle = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
	// XProtect's definitions older than this: macOS isn't fetching them.
	xprotectMaxAge = 30 * 24 * time.Hour
)

var reXProtect = regexp.MustCompile(`Version:\s*(\S+)\s+Installed:\s*(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4})`)

// MacMalwareProtection: a company's endpoint protection when one runs; else
// XProtect, the protection built into every Mac, as long as its definitions
// are kept current.
func MacMalwareProtection(ctx context.Context, e *Env) protocol.CheckResult {
	if names := found(e, macProtectors); len(names) > 0 {
		return result(protocol.Pass, "%s running.", strings.Join(names, ", "))
	}
	version, installed := "", time.Time{}
	if out, err := macRun(ctx, e, "xprotect", "version"); err == nil { // macOS 15 and later
		if m := reXProtect.FindStringSubmatch(out); m != nil {
			version = m[1]
			installed, _ = time.Parse("2006-01-02 15:04:05 -0700", m[2])
		}
	}
	if version == "" {
		if d, err := plist.Read(ctx, e.Host, xprotectBundle); err == nil {
			version = d.String("CFBundleShortVersionString")
			if fi, err := e.Host.Stat(xprotectBundle); err == nil {
				installed = fi.ModTime()
			}
		}
	}
	if version == "" {
		return result(protocol.Skipped, "No endpoint protection is running, and XProtect's version could not be read.")
	}
	if installed.IsZero() {
		return result(protocol.Pass, "XProtect, macOS's built-in malware protection, is installed (version %s).", version)
	}
	age := e.Now.Sub(installed)
	if age > xprotectMaxAge {
		return result(protocol.Warn, "XProtect's malware definitions (version %s) were last updated %d days ago: macOS is not fetching them. Turn on \"Install Security Responses and system files\" in Software Update.", version, int(age.Hours()/24))
	}
	return result(protocol.Pass, "XProtect, macOS's built-in malware protection, is current (version %s, %s).", version, ago(age))
}

func ago(d time.Duration) string {
	switch days := int(d.Hours() / 24); {
	case d < 24*time.Hour:
		return "updated today"
	case days == 1:
		return "updated yesterday"
	default:
		return fmt.Sprintf("updated %d days ago", days)
	}
}

// ── updates ─────────────────────────────────────────────────────────────────

const (
	softwareUpdatePlist = "/Library/Preferences/com.apple.SoftwareUpdate.plist"
	// What an MDM sets wins over the Mac's own settings.
	managedUpdatePlist = "/Library/Managed Preferences/com.apple.SoftwareUpdate.plist"
	// A macOS update pending this long (since the agent first saw it) fails.
	updateGrace = 14 * 24 * time.Hour
	// macOS looks every day; no successful look for this long is a warning.
	updateCheckMaxAge = 14 * 24 * time.Hour
)

// MacUpdates: macOS and security updates macOS's own daily check found and
// that are not installed yet. Read from the file that check writes: the agent
// never runs softwareupdate --list, which would ask Apple's servers.
func MacUpdates(ctx context.Context, e *Env) protocol.CheckResult {
	d, err := plist.Read(ctx, e.Host, softwareUpdatePlist)
	if err != nil {
		return result(protocol.Skipped, "macOS has not recorded an update check here yet (%s could not be read).", softwareUpdatePlist)
	}
	settings := plist.Dict{}
	for k, v := range d {
		settings[k] = v
	}
	if m, err := plist.Read(ctx, e.Host, managedUpdatePlist); err == nil {
		for k, v := range m {
			settings[k] = v
		}
	}

	offered, _ := d["FirstOfferDateDictionary"].(plist.Dict)
	var osWaiting, otherWaiting []string
	var oldest time.Duration
	for _, u := range d.Dicts("RecommendedUpdates") {
		name := strings.TrimSpace(u.String("Display Name"))
		if v := u.String("Display Version"); v != "" && !strings.Contains(name, v) {
			name += " " + v
		}
		if name == "" {
			continue
		}
		id := u.String("Identifier")
		if strings.HasSuffix(id, "_major") {
			// The next macOS: an upgrade, optional while this one is patched (os check).
			otherWaiting = append(otherWaiting, name+" (upgrade)")
			continue
		}
		if !macOSUpdate(name) {
			otherWaiting = append(otherWaiting, name)
			continue
		}
		osWaiting = append(osWaiting, name)
		// Since when: macOS's own record of when it first offered an update
		// newer than this Mac's version; else when the agent first saw this one.
		first := behindSince(offered, e.Mac.Version)
		if first.IsZero() {
			first = offered.Time(id)
		}
		if first.IsZero() {
			key := u.String("Product Key")
			if key == "" {
				key = id + " " + name
			}
			first = e.firstSeen("upd:" + key)
		}
		if age := e.Now.Sub(first); age > oldest {
			oldest = age
		}
	}

	var warns []string
	if last := d.Time("LastSuccessfulDate"); last.IsZero() {
		warns = append(warns, "macOS has not recorded a successful update check")
	} else if age := e.Now.Sub(last); age > updateCheckMaxAge {
		warns = append(warns, fmt.Sprintf("macOS last looked for updates %d days ago", int(age.Hours()/24)))
	}
	if on, set := settings.Bool("AutomaticCheckEnabled"); set && !on {
		warns = append(warns, "automatic update checks are off")
	}
	if on, set := settings.Bool("CriticalUpdateInstall"); set && !on {
		warns = append(warns, "security responses and system files are not installed automatically")
	}

	switch {
	case len(osWaiting) > 0 && oldest >= updateGrace:
		return result(protocol.Fail, "This Mac has been missing macOS updates for %d days (since %s): install %s.%s", int(oldest.Hours()/24), e.Now.Add(-oldest).Format("2 January 2006"), list(osWaiting, 3), also(warns))
	case len(osWaiting) > 0:
		return result(protocol.Warn, "A macOS update is waiting: %s. Install it soon: macOS updates carry the security fixes.%s", list(osWaiting, 3), also(warns))
	case len(warns) > 0:
		return result(protocol.Warn, "No macOS update is waiting, but %s.", strings.Join(warns, "; "))
	case len(otherWaiting) > 0:
		return result(protocol.Pass, "macOS is up to date. Other updates waiting: %s.", list(otherWaiting, 3))
	}
	return result(protocol.Pass, "macOS is up to date.")
}

var reOffer = regexp.MustCompile(`_patch_(\d+(?:\.\d+)*)_minor$`)

// behindSince: the first time macOS offered an update of this macOS newer
// than the installed version (FirstOfferDateDictionary keys look like
// "MSU_UPDATE_25G72_patch_26.6_minor"). Zero when it recorded none.
func behindSince(offered plist.Dict, installed string) time.Time {
	var first time.Time
	if installed == "" {
		return first
	}
	for k := range offered {
		m := reOffer.FindStringSubmatch(k)
		if m == nil || major(m[1]) != major(installed) || !newer(m[1], installed) {
			continue
		}
		if t := offered.Time(k); !t.IsZero() && (first.IsZero() || t.Before(first)) {
			first = t
		}
	}
	return first
}

func major(v string) string { return inventory.MacInfo{Version: v}.Major() }

// newer: version a after b ("26.10" after "26.9").
func newer(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// macOSUpdate: an update of macOS itself or one of its security updates, not
// of an app or developer tools.
func macOSUpdate(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "macos") || strings.Contains(n, "security")
}

func also(warns []string) string {
	if len(warns) == 0 {
		return ""
	}
	return " Also: " + strings.Join(warns, "; ") + "."
}

// firstSeen: when the agent first saw key; now without a memory (check command).
func (e *Env) firstSeen(key string) time.Time {
	if e.FirstSeen == nil {
		return e.Now
	}
	return e.FirstSeen(key)
}

// ── remote access ───────────────────────────────────────────────────────────

// launchdEnabled: services switched on or off in launchd's overrides (the
// switches in System Settings → General → Sharing), as "name" → on.
func launchdEnabled(ctx context.Context, e *Env) (map[string]bool, error) {
	out, err := macRun(ctx, e, "launchctl", "print-disabled", "system")
	if err != nil {
		return nil, err
	}
	on := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=>")
		if !ok {
			continue
		}
		k, v = strings.Trim(strings.TrimSpace(k), `"`), strings.TrimSpace(v)
		// macOS 11+ says enabled/disabled; older ones say whether it is disabled.
		on[k] = v == "enabled" || v == "false"
	}
	return on, nil
}

func listensPublic(e *Env, port int) bool {
	for _, p := range e.Listening {
		if p.Proto == "tcp" && p.Port == port && p.Public {
			return true
		}
	}
	return false
}

// MacSSH: Remote Login off passes; on, the SSH settings are checked as on Linux.
func MacSSH(ctx context.Context, e *Env) protocol.CheckResult {
	sw, err := launchdEnabled(ctx, e)
	if err != nil && !listensPublic(e, 22) {
		return macWhyNot("launchctl", err)
	}
	if !sw["com.openssh.sshd"] && !listensPublic(e, 22) {
		return result(protocol.Pass, "Remote Login (SSH) is off.")
	}
	r := SSH(ctx, e)
	if r.Status == protocol.Skipped {
		return r
	}
	r.Detail = "Remote Login is on. " + r.Detail
	return r
}

// MacScreenSharing: Screen Sharing or Remote Management lets anyone who
// reaches port 5900 try a password. On a server that fails; on a workstation
// (usually behind a router) it is a warning.
func MacScreenSharing(ctx context.Context, e *Env) protocol.CheckResult {
	sw, err := launchdEnabled(ctx, e)
	vnc := listensPublic(e, 5900)
	if err != nil && !vnc {
		return macWhyNot("launchctl", err)
	}
	var on []string
	if sw["com.apple.screensharing"] || (vnc && !e.Processes["ardagent"]) {
		on = append(on, "Screen Sharing")
	}
	if e.Processes["ardagent"] {
		on = append(on, "Remote Management")
	}
	if len(on) == 0 {
		return result(protocol.Pass, "Screen Sharing and Remote Management are off.")
	}
	what := strings.Join(on, " and ")
	if e.Kind == "server" {
		return result(protocol.Fail, "%s is on: anyone who can reach this Mac on port 5900 can try passwords. Turn it off, or allow it only through a VPN.", what)
	}
	return result(protocol.Warn, "%s is on: anyone on the same network can try passwords on port 5900. Turn it off when nobody needs it.", what)
}

// ── accounts and system protection ──────────────────────────────────────────

// MacAdmins: members of the admin group (root is always one and not counted);
// a second account with user id 0 fails.
func MacAdmins(ctx context.Context, e *Env) protocol.CheckResult {
	admins, uid0, err := inventory.MacAdmins(ctx, e.Host)
	if err != nil {
		return macWhyNot("dscl", err)
	}
	if len(uid0) > 0 {
		return result(protocol.Fail, "Besides root, these accounts ARE root (user id 0): %s.", strings.Join(uid0, ", "))
	}
	switch {
	case len(admins) == 0:
		return result(protocol.Pass, "No account is an administrator.")
	case len(admins) > maxAdmins:
		return result(protocol.Warn, "%d accounts are administrators: %s.", len(admins), list(admins, 8))
	}
	return result(protocol.Pass, "Administrators: %s.", strings.Join(admins, ", "))
}

// MacFileVault: is the startup disk encrypted? Off fails on a workstation; on
// a server it is a warning (an encrypted Mac waits for a sign-in after every
// restart, which a Mac mini in a rack may not get).
func MacFileVault(ctx context.Context, e *Env) protocol.CheckResult {
	out, err := macRun(ctx, e, "fdesetup", "status")
	if err != nil {
		return macWhyNot("fdesetup", err)
	}
	switch {
	case strings.Contains(out, "Encryption in progress"):
		return result(protocol.Warn, "FileVault is encrypting the disk right now (%s).", progress(out))
	case strings.Contains(out, "Decryption in progress"):
		return result(protocol.Fail, "FileVault is being turned off: the disk is being decrypted (%s).", progress(out))
	case strings.Contains(out, "FileVault is On"):
		return result(protocol.Pass, "FileVault is on: the disk is encrypted.")
	case strings.Contains(out, "will be enabled after the next restart"):
		return result(protocol.Warn, "FileVault turns on at the next restart: restart the Mac to start encrypting.")
	case strings.Contains(out, "FileVault is Off"):
		if e.Kind == "server" {
			return result(protocol.Warn, "FileVault is off: the disk is not encrypted. On a server that is common (an encrypted Mac waits for a sign-in after a restart), but a stolen disk is readable.")
		}
		return result(protocol.Fail, "FileVault is off: whoever takes this Mac can read its disk.")
	}
	return unexpected("fdesetup", out)
}

var rePercent = regexp.MustCompile(`Percent completed = ([\d.]+)`)

func progress(out string) string {
	if m := rePercent.FindStringSubmatch(out); m != nil {
		return m[1] + " % done"
	}
	return "in progress"
}

// MacSIP: System Integrity Protection keeps even root from changing macOS
// itself. Off is a failure; partly off (a custom configuration) a warning.
func MacSIP(ctx context.Context, e *Env) protocol.CheckResult {
	out, err := macRun(ctx, e, "csrutil", "status")
	if err != nil {
		return macWhyNot("csrutil", err)
	}
	switch {
	case strings.Contains(out, "Custom Configuration"):
		return result(protocol.Warn, "System Integrity Protection is partly off (a custom configuration): parts of macOS can be changed by any program running as root.")
	case strings.Contains(out, "status: enabled"):
		return result(protocol.Pass, "System Integrity Protection is on.")
	case strings.Contains(out, "status: disabled"):
		return result(protocol.Fail, "System Integrity Protection is off: any program running as root can change macOS itself, and XProtect with it.")
	}
	return unexpected("csrutil", out)
}

// MacGatekeeper: does macOS check that apps come from identified developers
// before they first open?
func MacGatekeeper(ctx context.Context, e *Env) protocol.CheckResult {
	out, err := macRun(ctx, e, "spctl", "--status")
	if err != nil {
		return macWhyNot("spctl", err)
	}
	switch {
	case strings.Contains(out, "assessments enabled"):
		return result(protocol.Pass, "Gatekeeper is on: apps must be signed and checked by Apple before they open.")
	case strings.Contains(out, "assessments disabled"):
		return result(protocol.Fail, "Gatekeeper is off: any downloaded app opens without a check.")
	}
	return unexpected("spctl", out)
}
