package checks

import (
	"context"
	"sort"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/protocol"
)

var adminGroups = []string{"sudo", "wheel", "admin"}

// More accounts with admin rights than this is a warning.
const maxAdmins = 4

// Admins: who can become root. A second UID 0 account fails; many sudo/wheel
// members are a warning.
func Admins(_ context.Context, e *Env) protocol.CheckResult {
	passwd, err := e.Host.ReadFile("/etc/passwd")
	if err != nil {
		return result(protocol.Skipped, "/etc/passwd could not be read.")
	}
	var uid0 []string
	for _, l := range strings.Split(string(passwd), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 3 && f[2] == "0" && f[0] != "root" {
			uid0 = append(uid0, f[0])
		}
	}
	if len(uid0) > 0 {
		return result(protocol.Fail, "Besides root, these accounts ARE root (user id 0): %s.", strings.Join(uid0, ", "))
	}
	group, _ := e.Host.ReadFile("/etc/group")
	admins := map[string]bool{}
	for _, l := range strings.Split(string(group), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 4 || !contains(adminGroups, f[0]) {
			continue
		}
		for _, u := range strings.Split(f[3], ",") {
			if u = strings.TrimSpace(u); u != "" {
				admins[u] = true
			}
		}
	}
	names := make([]string, 0, len(admins))
	for u := range admins {
		names = append(names, u)
	}
	sort.Strings(names)
	switch {
	case len(names) == 0:
		return result(protocol.Pass, "Only root has admin rights.")
	case len(names) > maxAdmins:
		return result(protocol.Warn, "%d accounts can become root (sudo, wheel, admin): %s.", len(names), list(names, 8))
	}
	return result(protocol.Pass, "Admin rights (sudo, wheel, admin): %s.", strings.Join(names, ", "))
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
