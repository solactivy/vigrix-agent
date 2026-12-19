package checks

import (
	"context"
	"strings"
	"time"

	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// End of security support, by distribution and version (the last day). Keep
// it current with each agent release; an unknown version is "skipped", never
// guessed. Debian includes its LTS years; Ubuntu is standard support, with
// Ubuntu Pro (ESM) separately below.
var endOfSupport = map[string]map[string]string{
	"ubuntu": {
		"16.04": "2021-04-30", "18.04": "2023-05-31", "20.04": "2025-05-29", "22.04": "2027-06-01",
		"24.04": "2029-05-31", "24.10": "2025-07-10", "25.04": "2026-01-15", "25.10": "2026-07-09", "26.04": "2031-05-31",
	},
	"debian": {"9": "2022-06-30", "10": "2024-06-30", "11": "2026-08-31", "12": "2028-06-30", "13": "2030-06-30"},
	// RHEL and its rebuilds, by major version.
	"rhel":          {"7": "2024-06-30", "8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
	"centos":        {"7": "2024-06-30", "8": "2021-12-31"},
	"centos-stream": {"8": "2024-05-31", "9": "2027-05-31", "10": "2030-01-01"},
}

// Ubuntu LTS with Ubuntu Pro (ESM) enabled: security fixes for 10 years.
var ubuntuESM = map[string]string{
	"16.04": "2026-04-30", "18.04": "2028-05-31", "20.04": "2030-05-31", "22.04": "2032-06-01", "24.04": "2034-05-31",
}

const supportEndingSoon = 90 * 24 * time.Hour

// OSSupported: does the vendor still publish security updates for this OS version?
func OSSupported(_ context.Context, e *Env) protocol.CheckResult {
	name := e.OS.PrettyName
	if name == "" {
		name = e.OS.ID + " " + e.OS.VersionID
	}
	family, version := supportKey(e.OS.ID, e.OS.IDLike, e.OS.VersionID, e.OS.PrettyName)
	end, ok := endOfSupport[family][version]
	if !ok {
		return result(protocol.Skipped, "%s is not in the agent's support calendar yet.", strings.TrimSpace(name))
	}
	endsAt, _ := time.Parse("2006-01-02", end)
	if family == "ubuntu" && e.Now.After(endsAt) {
		if esm, ok := ubuntuESM[version]; ok && esmEnabled(e) {
			esmEnds, _ := time.Parse("2006-01-02", esm)
			if e.Now.Before(esmEnds) {
				return result(protocol.Pass, "%s: standard support ended %s; Ubuntu Pro (ESM) covers it until %s.", name, end, esm)
			}
		}
		if _, ok := ubuntuESM[version]; ok {
			return result(protocol.Fail, "%s: standard support ended %s. Without Ubuntu Pro (ESM), no more security updates.", name, end)
		}
	}
	switch {
	case e.Now.After(endsAt):
		return result(protocol.Fail, "%s: security support ended %s.", name, end)
	case endsAt.Sub(e.Now) < supportEndingSoon:
		return result(protocol.Warn, "%s: security support ends %s — plan the upgrade now.", name, end)
	}
	return result(protocol.Pass, "%s: supported until %s.", name, end)
}

// supportKey: the calendar entry for an os-release.
func supportKey(id, idLike, versionID, pretty string) (string, string) {
	major, _, _ := strings.Cut(versionID, ".")
	switch {
	case id == "ubuntu":
		return "ubuntu", versionID
	case id == "debian":
		return "debian", major
	case id == "centos" && strings.Contains(strings.ToLower(pretty), "stream"):
		return "centos-stream", major
	case id == "centos":
		return "centos", major
	case id == "rhel" || id == "rocky" || id == "almalinux" || id == "ol":
		return "rhel", major
	case strings.Contains(idLike, "rhel") && id != "fedora" && id != "amzn":
		return "rhel", major
	}
	return id, versionID
}

func esmEnabled(e *Env) bool {
	m, _ := e.Host.Glob("/etc/apt/sources.list.d/ubuntu-esm-infra*")
	return len(m) > 0
}
