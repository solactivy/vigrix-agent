package agent

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/solactivy/vigrix-agent/internal/client"
	"github.com/solactivy/vigrix-agent/internal/config"
	"github.com/solactivy/vigrix-agent/internal/fixes"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// Fix pickup (vigrix-backend docs/fix-pickup-plan.md): the heartbeat may
// offer one approved fix. The agent applies it only when its own
// administrator allowed it (config.FixAllowed), this build knows the action
// and it never ran here before. Then:
//
//	starting   → POST /fixes/:id/start (Vigrix: still allowed?)
//	applying   → fixes.Run: pre-check, backup, change, the check must pass
//	confirming → Vigrix must answer a heartbeat within confirmWithin, else undo:
//	             a change that cut the device off is taken back by itself
//	reporting  → POST /fixes/:id/result, until Vigrix has it
//
// Every phase is in the state file before it starts.

const (
	phaseStarting   = "starting"
	phaseApplying   = "applying"
	phaseConfirming = "confirming"
	phaseReporting  = "reporting"
)

var (
	confirmWithin = 2 * time.Minute
	confirmEvery  = 10 * time.Second
)

// fixesStatus: what the heartbeat says about fixes.
func (a *Agent) fixesStatus() *protocol.FixesStatus {
	s := &protocol.FixesStatus{Actions: []string{}}
	if a.Fixes == nil {
		return s
	}
	s.Enabled = a.Config.Fixes
	if s.Enabled && !a.Fixes.Ready() {
		// Allowed here, but the service can't write /etc yet: say no, so Vigrix offers nothing that must fail.
		s.Enabled = false
		if !a.sandboxSaid {
			slog.Warn("fixes are allowed on this device, but the service still runs in its read-only sandbox: " +
				"run `sudo vigrix-agent fixes on` once more (it restarts the agent without it)")
			a.sandboxSaid = true
		}
	}
	for _, id := range a.Fixes.IDs() {
		if len(a.Config.FixesOnly) == 0 || a.Config.FixAllowed(id) {
			s.Actions = append(s.Actions, id)
		}
	}
	return s
}

// refreshConsent: `vigrix-agent fixes on|off` and `access on|off` write the
// config file; the running agent reads the consent from it before every heartbeat.
func (a *Agent) refreshConsent() {
	if c, err := config.Load(a.ConfigPath); err == nil {
		a.Config.Fixes, a.Config.FixesOnly = c.Fixes, c.FixesOnly
		a.Config.Access, a.Config.AccessPorts = c.Access, c.AccessPorts
	}
}

// fixTurn: after a heartbeat — carry on with the fix in progress, or take up the offer.
// Only "Vigrix no longer knows this device" comes back as an error.
func (a *Agent) fixTurn(ctx context.Context, cl *client.Client, st *State, offers []protocol.FixOffer) error {
	if st.Fix != nil {
		return a.resumeFix(ctx, cl, st)
	}
	if a.Fixes == nil || len(offers) == 0 {
		return nil
	}
	o := offers[0]
	switch {
	case st.fixDone(o.ID):
		return nil
	case !a.Config.FixAllowed(o.Action):
		slog.Info("Vigrix offered a fix this device doesn't allow (vigrix-agent fixes status)", "fix", o.ID, "action", o.Action)
		return nil
	case !a.Fixes.Knows(o.Action):
		slog.Info("Vigrix offered a fix this agent doesn't know — nothing done", "fix", o.ID, "action", o.Action)
		return nil
	}
	return a.applyFix(ctx, cl, st, o)
}

func (a *Agent) saveState(st *State) {
	if err := st.save(a.StatePath); err != nil {
		slog.Warn("could not store the agent's state", "err", err)
	}
}

func (a *Agent) applyFix(ctx context.Context, cl *client.Client, st *State, o protocol.FixOffer) error {
	run := &FixRun{ID: o.ID, Action: o.Action, Phase: phaseStarting}
	st.Fix = run
	a.saveState(st)
	if err := cl.StartFix(ctx, o.ID); err != nil {
		st.Fix = nil
		if errors.Is(err, client.ErrUnknownDevice) {
			a.saveState(st)
			return err
		}
		if refused(err) {
			st.markFixDone(o.ID) // Vigrix said no (no longer allowed, already started): not again
		}
		a.saveState(st)
		slog.Warn("Vigrix did not let the fix start", "fix", o.ID, "err", err)
		return nil
	}
	slog.Info("applying an approved fix", "fix", o.ID, "action", o.Action)
	run.Phase = phaseApplying
	a.saveState(st)

	log := &fixes.Log{}
	persist := func() { run.Log = log.Lines; a.saveState(st) }
	out := a.Fixes.Run(ctx, o.Action, &run.Backup, persist, log)
	run.Log = log.Lines
	run.Result = &protocol.FixResultRequest{Status: out.Status, Detail: out.Detail}
	if out.Status == protocol.FixApplied && out.Changed && fixes.CanUndo(o.Action) {
		run.Phase = phaseConfirming
		run.Deadline = time.Now().Add(confirmWithin)
		a.saveState(st)
		return a.confirmFix(ctx, cl, st)
	}
	run.Phase = phaseReporting
	a.saveState(st)
	return a.reportFix(ctx, cl, st)
}

// confirmFix: after a change that can be undone, Vigrix must still be
// reachable. A heartbeat that gets through proves it; none by the deadline,
// and the change is undone.
func (a *Agent) confirmFix(ctx context.Context, cl *client.Client, st *State) error {
	run := st.Fix
	log := &fixes.Log{Lines: run.Log}
	for {
		_, err := cl.Heartbeat(ctx, a.heartbeatRequest(ctx, st))
		if err == nil {
			log.Add("Vigrix still reachable after the change")
			run.Log, run.Phase = log.Lines, phaseReporting
			a.saveState(st)
			return a.reportFix(ctx, cl, st)
		}
		if errors.Is(err, client.ErrUnknownDevice) || !time.Now().Before(run.Deadline) {
			a.undoFix(ctx, st, log, "The agent could not reach Vigrix within "+confirmWithin.String()+" after the change, so it undid it — the device stays as reachable as it was.")
			if errors.Is(err, client.ErrUnknownDevice) {
				return err
			}
			return a.reportFix(ctx, cl, st)
		}
		if !sleep(ctx, confirmEvery) {
			return nil // stopping: the next start carries on (and undoes after the deadline)
		}
	}
}

// undoFix: take the change back and make "rolled back" the result.
func (a *Agent) undoFix(ctx context.Context, st *State, log *fixes.Log, why string) {
	run := st.Fix
	status, detail := protocol.FixRolledBack, why
	if !fixes.CanUndo(run.Action) {
		status, detail = protocol.FixFailed, why+" This fix can't be undone; some of it may be done."
	} else if a.Fixes == nil {
		detail = why + " This installation can't change the device, so it could not undo anything."
	} else if err := a.Fixes.Undo(ctx, run.Action, &run.Backup, log); err != nil {
		detail = why + " Not everything could be put back: " + err.Error()
	}
	run.Log = log.Lines
	run.Result = &protocol.FixResultRequest{Status: status, Detail: detail}
	run.Phase = phaseReporting
	a.saveState(st)
}

// reportFix: send the result. Kept until Vigrix has it (or refuses it for good).
func (a *Agent) reportFix(ctx context.Context, cl *client.Client, st *State) error {
	run := st.Fix
	res := *run.Result
	res.Detail = clipText(res.Detail, protocol.MaxDetail)
	res.Log = run.Log
	if res.Log == nil {
		res.Log = []string{}
	}
	err := cl.FixResult(ctx, run.ID, res)
	switch {
	case errors.Is(err, client.ErrUnknownDevice):
		return err
	case err != nil && !refused(err):
		slog.Warn("fix result not delivered, kept for the next try", "fix", run.ID, "err", err)
		return nil
	case err != nil:
		slog.Warn("Vigrix refused the fix result, dropping it", "fix", run.ID, "err", err)
	default:
		slog.Info("fix reported", "fix", run.ID, "action", run.Action, "result", res.Status)
	}
	st.markFixDone(run.ID)
	st.Fix = nil
	a.saveState(st)
	return nil
}

// resumeFix: a fix the agent was working on when it stopped (or whose result is still unsent).
func (a *Agent) resumeFix(ctx context.Context, cl *client.Client, st *State) error {
	run := st.Fix
	log := &fixes.Log{Lines: run.Log}
	switch run.Phase {
	case phaseStarting:
		// Stopped before the first change: nothing to undo.
		log.Add("the agent stopped before it changed anything")
		run.Log, run.Phase = log.Lines, phaseReporting
		run.Result = &protocol.FixResultRequest{Status: protocol.FixFailed, Detail: "The agent stopped before it changed anything."}
		a.saveState(st)
	case phaseApplying:
		log.Add("the agent stopped while applying the fix")
		a.undoFix(ctx, st, log, "The agent stopped while applying the fix, so it undid what it had changed.")
	case phaseConfirming:
		if !time.Now().Before(run.Deadline) {
			a.undoFix(ctx, st, log, "The agent could not confirm that Vigrix was still reachable after the change, so it undid it.")
		} else {
			return a.confirmFix(ctx, cl, st)
		}
	}
	if run.Result == nil { // a damaged state file: say so rather than guess
		run.Result = &protocol.FixResultRequest{Status: protocol.FixFailed, Detail: "The agent lost track of this fix."}
	}
	return a.reportFix(ctx, cl, st)
}
