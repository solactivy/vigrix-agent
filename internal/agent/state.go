package agent

import (
	"encoding/json"
	"os"
	"time"

	"github.com/solactivy/vigrix-agent/internal/checks"
	"github.com/solactivy/vigrix-agent/internal/config"
	"github.com/solactivy/vigrix-agent/internal/events"
	"github.com/solactivy/vigrix-agent/internal/fixes"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// A public port is "expected" once it has been open this long (or was open
// when the agent first looked). Until then the ports check warns about it.
const (
	learnAfter  = 24 * time.Hour
	forgetAfter = 30 * 24 * time.Hour
)

// State is what the agent remembers between runs, in the state directory:
// when each public port was first and last seen, when each pending update
// was first seen, where each event source stopped, and events not yet
// delivered.
type State struct {
	Ports map[string]PortSeen `json:"ports"`
	// Seen: when something a check asked about (a pending macOS update) was
	// first seen. A key no check asks about any more is forgotten.
	Seen   map[string]time.Time `json:"seen,omitempty"`
	Events events.State         `json:"events"`
	// Pending: events the backend has not accepted yet (it was unreachable).
	Pending []protocol.Event `json:"pending,omitempty"`
	// Update: the last self-update tried, until the agent runs that version.
	Update *UpdateTry `json:"update,omitempty"`
	// Fix: the fix being applied (fix.go), from before its first change until
	// Vigrix has its result. Written before every step: a crash halfway is
	// undone at the next start, never run twice.
	Fix *FixRun `json:"fix,omitempty"`
	// FixesDone: fixes finished here (newest last, at most 100) — never applied again.
	FixesDone []string `json:"fixesDone,omitempty"`
}

// UpdateTry: a version the agent tried to update to, and why it didn't work (if it didn't).
type UpdateTry struct {
	Version string    `json:"version"`
	At      time.Time `json:"at"`
	Error   string    `json:"error,omitempty"`
}

// queue adds a look's events to the undelivered ones, keeping the batch
// under the backend's limit.
func (s *State) queue(ev []protocol.Event) {
	s.Pending = events.Cap(append(s.Pending, ev...))
}

type PortSeen struct {
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

func loadState(path string) *State {
	s := &State{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, s) // a damaged file only costs the baseline: start over
	}
	return s
}

func (s *State) save(path string) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(path, b)
}

// observe records the public ports of this run and answers the ports that
// count as expected. The very first run takes everything open as expected:
// the agent learns the machine as it found it (risky services still fail).
func (s *State) observe(listening []protocol.ListeningPort, now time.Time) map[string]bool {
	first := s.Ports == nil
	if first {
		s.Ports = map[string]PortSeen{}
	}
	for _, p := range listening {
		if !p.Public {
			continue
		}
		k := checks.PortKey(p)
		seen, ok := s.Ports[k]
		if !ok {
			seen.First = now
			if first {
				seen.First = time.Time{} // expected from the start
			}
		}
		seen.Last = now
		s.Ports[k] = seen
	}
	expected := map[string]bool{}
	for k, seen := range s.Ports {
		if now.Sub(seen.Last) > forgetAfter {
			delete(s.Ports, k)
			continue
		}
		if now.Sub(seen.First) >= learnAfter {
			expected[k] = true
		}
	}
	return expected
}

// firstSeen: for one report, when each key was first seen (now for a new
// one), and done, which forgets the keys this report didn't ask about.
func (s *State) firstSeen(now time.Time) (func(string) time.Time, func()) {
	asked := map[string]bool{}
	get := func(k string) time.Time {
		asked[k] = true
		if s.Seen == nil {
			s.Seen = map[string]time.Time{}
		}
		t, ok := s.Seen[k]
		if !ok {
			t = now
			s.Seen[k] = t
		}
		return t
	}
	done := func() {
		for k := range s.Seen {
			if !asked[k] {
				delete(s.Seen, k)
			}
		}
	}
	return get, done
}

// FixRun: one fix, from its start to Vigrix having its result.
type FixRun struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	// Phase: starting (nothing changed yet) · applying (may have changed
	// things: undo at the next start) · confirming (changed; Vigrix must be
	// reached by Deadline, else undo) · reporting (Result waits to be sent).
	Phase    string                     `json:"phase"`
	Deadline time.Time                  `json:"deadline,omitempty"`
	Backup   fixes.Backup               `json:"backup"`
	Log      []string                   `json:"log,omitempty"`
	Result   *protocol.FixResultRequest `json:"result,omitempty"`
}

const maxFixesDone = 100

func (s *State) fixDone(id string) bool {
	for _, d := range s.FixesDone {
		if d == id {
			return true
		}
	}
	return false
}

func (s *State) markFixDone(id string) {
	if s.fixDone(id) {
		return
	}
	s.FixesDone = append(s.FixesDone, id)
	if len(s.FixesDone) > maxFixesDone {
		s.FixesDone = s.FixesDone[len(s.FixesDone)-maxFixesDone:]
	}
}

// FixInProgress: the fix this device is working on, in words ("" when none) — for `vigrix-agent fixes status`.
func FixInProgress(statePath string) string {
	st := loadState(statePath)
	if st.Fix == nil {
		return ""
	}
	return st.Fix.Action + " (" + st.Fix.ID + "): " + st.Fix.Phase
}
