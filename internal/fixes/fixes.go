// Package fixes is the only part of the agent that changes the machine: a
// fixed list of fix actions, compiled in, that apply a fix a person approved
// in Vigrix. Plan: vigrix-backend docs/fix-pickup-plan.md.
//
// The rules:
//   - Actions, not commands. Vigrix sends an action ID; what the action does
//     is here. An ID this build doesn't know does nothing.
//   - Every action can say no. Precheck refuses whatever it can't tell is
//     safe on this machine, before anything changes.
//   - Backup, verify, undo. What an action will touch is saved first (into
//     the agent's state, written before the change); after the change the
//     action's check must pass, else the change is undone.
//   - The backend's mirror is FIX_ACTIONS (vigrix-backend
//     src/services/fixActions.ts): its steps are what a person approves, so
//     they must say exactly what these actions do. Change both together.
package fixes

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/solactivy/vigrix-agent/internal/checks"
	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/inventory"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// Env is what an action may look at and change.
type Env struct {
	Host host.Host
	W    host.Writer
	OS   inventory.OSRelease
	// Listening: what listens now (the firewall action allows it before switching on).
	Listening []protocol.ListeningPort
	Now       time.Time
	Log       *Log
}

// Action is one fix.
type Action interface {
	ID() string
	// Check: the catalogue check this fixes. It must pass afterwards.
	Check() string
	// Precheck: nil when it's safe to apply here; else a sentence why not. Changes nothing.
	Precheck(ctx context.Context, e *Env) error
	// Apply makes the change. Before touching anything it records it in b and calls persist.
	Apply(ctx context.Context, e *Env, b *Backup, persist func()) error
	// Undo puts back what b recorded. ErrNoUndo when that is impossible (installed updates).
	Undo(ctx context.Context, e *Env, b *Backup) error
}

// ErrNoUndo: the action can't be undone (shown before approval in Vigrix).
var ErrNoUndo = errors.New("this fix can't be undone")

// all: every action this build knows. The ids are pinned by a test here and
// in the backend.
var all = []Action{sshKeysOnly{}, firewallOn{}, securityUpdates{}}

// Get: the action with this id, or nil.
func Get(id string) Action {
	for _, a := range all {
		if a.ID() == id {
			return a
		}
	}
	return nil
}

// IDs: the actions this build can apply on an OS family. Never nil.
func IDs(family string) []string {
	out := []string{}
	if family != "linux" {
		return out // Windows and macOS actions come later (plan, phase 5).
	}
	for _, a := range all {
		out = append(out, a.ID())
	}
	return out
}

// CanUndo: whether the action has an undo.
func CanUndo(id string) bool {
	_, no := Get(id).(securityUpdates)
	return !no
}

// ── what an action touched ──────────────────────────────────────────────────

// Backup: everything an action changed, so that Undo can put it back. It
// lives in the agent's state file, written BEFORE each change (persist): a
// crash halfway still knows what to undo.
type Backup struct {
	// Files: each file's content before the first change; Absent: it didn't exist.
	Files map[string]SavedFile `json:"files,omitempty"`
	// Added: things the action added (firewall rules), in order.
	Added []string `json:"added,omitempty"`
	// Done: steps that happened ("ufw-enabled").
	Done map[string]bool `json:"done,omitempty"`
}

type SavedFile struct {
	Absent bool   `json:"absent,omitempty"`
	Data   []byte `json:"data,omitempty"`
}

// Save records path as it is now — once; a second Save keeps the first copy.
func (b *Backup) Save(h host.Host, path string) error {
	if b.Files == nil {
		b.Files = map[string]SavedFile{}
	}
	if _, ok := b.Files[path]; ok {
		return nil
	}
	data, err := h.ReadFile(path)
	switch {
	case err == nil:
		b.Files[path] = SavedFile{Data: data}
	case errors.Is(err, fs.ErrNotExist):
		b.Files[path] = SavedFile{Absent: true}
	default:
		return fmt.Errorf("could not read %s before changing it: %w", path, err)
	}
	return nil
}

// Restore puts every saved file back as it was.
func (b *Backup) Restore(e *Env) error {
	var errs []string
	for path, f := range b.Files {
		var err error
		if f.Absent {
			err = e.W.Remove(path)
			e.Log.Add("removed %s", path)
		} else {
			err = e.W.WriteFile(path, f.Data, 0o644)
			e.Log.Add("restored %s", path)
		}
		if err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (b *Backup) did(step string) {
	if b.Done == nil {
		b.Done = map[string]bool{}
	}
	b.Done[step] = true
}

// ── the log ─────────────────────────────────────────────────────────────────

// Log: what the agent did, step by step, for the fix's page in Vigrix
// (≤ 50 lines of ≤ 300 characters, as the backend takes them).
type Log struct{ Lines []string }

const (
	maxLines = 50
	maxLine  = 300
)

func (l *Log) Add(format string, a ...any) {
	if l == nil {
		return
	}
	s := strings.Join(strings.Fields(fmt.Sprintf(format, a...)), " ")
	if len(s) > maxLine {
		s = s[:maxLine-1]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
		s += "…"
	}
	if len(l.Lines) == maxLines-1 {
		s = "… (more steps not shown)"
	}
	if len(l.Lines) < maxLines {
		l.Lines = append(l.Lines, s)
	}
}

// change runs a command that changes the machine, and logs it.
func change(ctx context.Context, e *Env, timeout time.Duration, name string, args ...string) (string, error) {
	cmd := strings.Join(append([]string{name}, args...), " ")
	out, err := e.W.Change(ctx, timeout, name, args...)
	if err != nil {
		e.Log.Add("%s: %v", cmd, err)
		return string(out), fmt.Errorf("%s: %w", cmd, err)
	}
	e.Log.Add("%s: ok", cmd)
	return string(out), nil
}

// ── running one ─────────────────────────────────────────────────────────────

// Outcome: what to tell Vigrix. Changed: the machine is changed now (so the
// agent must still prove it can reach Vigrix, or undo).
type Outcome struct {
	Status  string
	Detail  string
	Changed bool
}

// Run applies an action: precheck, apply, check, and undo if the check
// fails. It does not talk to Vigrix: the agent does (internal/agent).
func Run(ctx context.Context, a Action, e *Env, b *Backup, persist func()) Outcome {
	if err := a.Precheck(ctx, e); err != nil {
		e.Log.Add("not applied: %v", err)
		return Outcome{Status: protocol.FixFailed, Detail: "Nothing was changed: " + sentence(err)}
	}
	e.Log.Add("pre-check passed")
	if err := a.Apply(ctx, e, b, persist); err != nil {
		return undoAfter(ctx, a, e, b, "Applying it failed: "+sentence(err))
	}
	r := Verify(ctx, a, e)
	e.Log.Add("check %q after the change: %s — %s", a.Check(), r.Status, r.Detail)
	if !passed(a, e, r) {
		return undoAfter(ctx, a, e, b, "The check did not pass afterwards ("+r.Detail+")")
	}
	return Outcome{Status: protocol.FixApplied, Detail: appliedDetail(a, e), Changed: true}
}

// undoAfter: something went wrong after the action may have changed things.
func undoAfter(ctx context.Context, a Action, e *Env, b *Backup, why string) Outcome {
	err := a.Undo(ctx, e, b)
	switch {
	case errors.Is(err, ErrNoUndo):
		// Installed updates stay. Not done as asked — but say that part of it may be.
		if r := Verify(ctx, a, e); passed(a, e, r) {
			return Outcome{Status: protocol.FixApplied, Detail: why + " But the check passes now.", Changed: true}
		}
		return Outcome{Status: protocol.FixFailed, Detail: why + " Some of it may have been done, and it can't be undone.", Changed: true}
	case err != nil:
		e.Log.Add("undo failed: %v", err)
		return Outcome{Status: protocol.FixRolledBack, Detail: why + " The agent tried to undo it, but not everything could be put back: " + sentence(err), Changed: true}
	}
	e.Log.Add("undone")
	return Outcome{Status: protocol.FixRolledBack, Detail: why + " The change was undone."}
}

// Undo puts back an action's change (the agent: lost touch with Vigrix, or stopped halfway).
func Undo(ctx context.Context, a Action, e *Env, b *Backup) error {
	err := a.Undo(ctx, e, b)
	if err == nil {
		e.Log.Add("undone")
	}
	return err
}

// Verify runs the action's catalogue check, as the next report will.
func Verify(ctx context.Context, a Action, e *Env) protocol.CheckResult {
	env := &checks.Env{Host: e.Host, Family: "linux", OS: e.OS, Listening: e.Listening, Processes: inventory.Processes(e.Host), Now: e.Now}
	for _, c := range checks.Linux() {
		if c.ID == a.Check() {
			return c.Run(ctx, env)
		}
	}
	return protocol.CheckResult{ID: a.Check(), Status: protocol.Skipped, Detail: "no such check"}
}

// passed: the check says the fix worked. After security updates, "installed,
// waiting for a restart" counts: the agent never restarts the device.
func passed(a Action, e *Env, r protocol.CheckResult) bool {
	if r.Status == protocol.Pass {
		return true
	}
	_, upd := a.(securityUpdates)
	return upd && r.Status == protocol.Warn && rebootRequired(e.Host)
}

func appliedDetail(a Action, e *Env) string {
	d := "Applied, and the check passes on the device."
	if _, upd := a.(securityUpdates); upd && rebootRequired(e.Host) {
		d += " A restart is needed to finish — the agent never restarts the device."
	}
	return d
}

func sentence(err error) string {
	s := strings.TrimSpace(err.Error())
	if s != "" && !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}
