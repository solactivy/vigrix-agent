package checks

import (
	"context"
	"time"

	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// macSupport: when Apple's security updates for each macOS stop. Apple
// publishes no dates; in practice it patches the current macOS and the two
// before it, and drops the oldest when a new one ships each autumn. Ended
// versions carry the end date endoflife.date/macos gives; current ones the
// autumn they are expected to drop out (estimate). Look at it with every agent
// release (checked 2026-12-19: 27, 26 and 15 supported).
var macSupport = map[string]struct {
	end      string
	estimate bool
}{
	"10.15": {"2026-02-02", false},
	"11":    {"2026-02-02", false},
	"12":    {"2024-09-16", false},
	"13":    {"2025-09-15", false},
	"14":    {"2026-09-14", false},
	"15":    {"2027-09-15", true},
	"26":    {"2028-09-15", true},
	"27":    {"2029-09-15", true},
}

// MacOSSupported: does Apple still publish security updates for this macOS?
func MacOSSupported(_ context.Context, e *Env) protocol.CheckResult {
	name := e.Mac.PrettyName()
	s, ok := macSupport[e.Mac.Major()]
	if !ok || e.Mac.Version == "" {
		return result(protocol.Skipped, "%s is not in the agent's support calendar yet.", name)
	}
	end, _ := time.Parse("2006-01-02", s.end)
	when := end.Format("January 2006")
	switch {
	case !s.estimate && e.Now.After(end):
		return result(protocol.Fail, "%s no longer gets security updates: they ended around %s. Upgrade to a current macOS.", name, when)
	case !s.estimate:
		return result(protocol.Pass, "%s still gets security updates.", name)
	case e.Now.After(end):
		return result(protocol.Skipped, "The agent's calendar for %s is out of date: update the agent.", name)
	case end.Sub(e.Now) < supportEndingSoon:
		return result(protocol.Warn, "%s will probably stop getting security updates around %s, when the next macOS comes out (Apple publishes no dates). Plan the upgrade.", name, when)
	}
	return result(protocol.Pass, "%s still gets security updates (Apple patches the current macOS and the two before it).", name)
}
