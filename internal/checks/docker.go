package checks

import (
	"context"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// Docker flags containers that hold host-level power — run with --privileged,
// the Docker socket mounted, or the host network. Any of these turns a
// container compromise into a host compromise. The inventory is gathered once
// (agent.Collect → inventory.DockerContainers); this check only judges it, so
// when it could not be read the reason is already in e.DockerSkip.
//
// In the backend catalogue as "docker" (title, severity and advice live there).
func Docker(_ context.Context, e *Env) protocol.CheckResult {
	if e.DockerSkip != "" {
		return result(protocol.Skipped, "%s", e.DockerSkip)
	}
	var bad []string
	for _, c := range e.Containers {
		if c.Dangerous() {
			bad = append(bad, c.Name+" ("+strings.Join(c.Reasons, ", ")+")")
		}
	}
	switch {
	case len(bad) > 0:
		return result(protocol.Fail, "%d of %d container(s) hold host-level power: %s. A break-out from one of these is a break-out onto the host.", len(bad), len(e.Containers), list(bad, 5))
	case len(e.Containers) == 0:
		return result(protocol.Pass, "No containers are running.")
	default:
		return result(protocol.Pass, "%d container(s) running, none with host-level power.", len(e.Containers))
	}
}
