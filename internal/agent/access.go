package agent

import (
	"context"
	"log/slog"

	"github.com/solactivy/vigrix-agent/internal/access"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// accessStatus: what the heartbeat tells Vigrix about Access. nil where this
// installation can't have a tunnel (not Linux, or the Docker image) — Vigrix
// then offers none.
func (a *Agent) accessStatus(ctx context.Context) *protocol.AccessStatus {
	if a.Access == nil {
		return nil
	}
	s := &protocol.AccessStatus{Enabled: a.Config.Access, Ports: []int{}, Handshakes: []protocol.AccessHandshake{}}
	if !s.Enabled {
		return s
	}
	s.Ports = append(s.Ports, a.Config.AccessPorts...)
	key, err := a.Access.PublicKey()
	if err != nil {
		s.Error = clipText(err.Error(), 300)
		return s
	}
	s.PublicKey = key
	s.Error = clipText(a.Access.Err(), 300)
	s.Handshakes = a.Access.Handshakes(ctx)
	return s
}

// accessTurn: after a heartbeat, the tunnel Vigrix answered — only when this
// server's administrator allowed Access, and only with the ports allowed
// here. No answer, or Access off here: no tunnel.
func (a *Agent) accessTurn(ctx context.Context, offer *protocol.AccessOffer) {
	if a.Access == nil {
		return
	}
	var want *access.Want
	if a.Config.Access && offer != nil {
		want = &access.Want{Address: offer.Address, Ports: a.Config.AccessPorts, Peers: offer.Peers}
		if want.Ports == nil {
			want.Ports = []int{}
		}
		if want.Peers == nil {
			want.Peers = []protocol.AccessPeer{}
		}
	}
	if err := a.Access.Apply(ctx, want); err != nil {
		slog.Warn("Vigrix Access: the tunnel could not be set up", "err", err)
	}
}
