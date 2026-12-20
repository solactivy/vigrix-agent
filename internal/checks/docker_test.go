package checks

import (
	"testing"

	"github.com/solactivy/vigrix-agent/internal/protocol"
)

func TestDocker(t *testing.T) {
	// Could not look → skipped, with the reason.
	e := env(nil)
	e.DockerSkip = "No Docker on this host"
	expect(t, "skip", Docker(ctx, e), protocol.Skipped, "No Docker")

	// Nothing running.
	expect(t, "none", Docker(ctx, env(nil)), protocol.Pass, "No containers are running")

	// Only benign containers → pass.
	benign := env(nil)
	benign.Containers = []protocol.Container{{Name: "web", Image: "nginx"}, {Name: "db", Image: "postgres"}}
	expect(t, "benign", Docker(ctx, benign), protocol.Pass, "none with host-level power")

	// A privileged one → fail, naming it and why.
	bad := env(nil)
	bad.Containers = []protocol.Container{
		{Name: "web", Image: "nginx"},
		{Name: "ci", Image: "runner", SocketMount: true, Reasons: []string{"has the Docker socket mounted"}},
	}
	r := Docker(ctx, bad)
	expect(t, "bad", r, protocol.Fail, "host-level power")
	expect(t, "bad names it", r, protocol.Fail, "ci")
	expect(t, "bad counts", r, protocol.Fail, "1 of 2")
}
