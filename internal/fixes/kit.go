package fixes

import (
	"context"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/inventory"
)

// Kit is what the agent holds to apply fixes: the machine to look at and the
// Writer to change it. The agent never sees the Writer. No Kit (nil) means
// this installation never changes anything (the Docker image).
type Kit struct {
	h      host.Host
	w      host.Writer
	family string
}

// NewKit: for this machine (cmd/vigrix-agent). Refused in the container.
func NewKit(h host.Real, family string) (*Kit, error) {
	w, err := host.NewWriter(h)
	if err != nil {
		return nil, err
	}
	return &Kit{h: h, w: w, family: family}, nil
}

// NewKitFor: a Kit over any Host and Writer — tests, with host.Fake and host.FakeWriter.
func NewKitFor(h host.Host, w host.Writer, family string) *Kit {
	return &Kit{h: h, w: w, family: family}
}

// IDs: the actions this installation can apply. Never nil.
func (k *Kit) IDs() []string {
	if k == nil {
		return []string{}
	}
	return IDs(k.family)
}

// Knows: whether this installation can apply the action.
func (k *Kit) Knows(id string) bool {
	for _, a := range k.IDs() {
		if a == id {
			return true
		}
	}
	return false
}

func (k *Kit) env(log *Log) *Env {
	return &Env{Host: k.h, W: k.w, OS: inventory.ReadOSRelease(k.h), Listening: inventory.Listening(k.h), Now: time.Now(), Log: log}
}

// Run applies the action (Run above). persist is called before every change.
func (k *Kit) Run(ctx context.Context, id string, b *Backup, persist func(), log *Log) Outcome {
	return Run(ctx, Get(id), k.env(log), b, persist)
}

// Undo puts back what b recorded.
func (k *Kit) Undo(ctx context.Context, id string, b *Backup, log *Log) error {
	return Undo(ctx, Get(id), k.env(log), b)
}

// Ready: whether fixes can change this machine at all. No while the systemd
// unit's read-only sandbox still holds /etc — `vigrix-agent fixes on` lifts it
// (a drop-in), and the agent's next start picks that up.
func (k *Kit) Ready() bool {
	return k != nil && (k.family != "linux" || k.w.CanWrite("/etc"))
}
