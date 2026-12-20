package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/agent"
	"github.com/solactivy/vigrix-agent/internal/config"
	"github.com/solactivy/vigrix-agent/internal/fixes"
	"github.com/solactivy/vigrix-agent/internal/host"
)

// fixKit: how this installation applies approved fixes; nil in the
// container, which never changes the host.
func fixKit(m agent.Machine) *fixes.Kit {
	r, ok := m.Host.(host.Real)
	if !ok || m.Container {
		return nil
	}
	k, err := fixes.NewKit(r, m.Family())
	if err != nil {
		return nil
	}
	return k
}

// cmdFixes: the device's own administrator allows fixes, or not. Vigrix can
// never change this: a fix runs only when it is on here AND active response
// is on for the device in Vigrix AND a person approved that fix.
func cmdFixes(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("say on, off or status: vigrix-agent fixes on|off|status")
	}
	fs := flag.NewFlagSet("fixes", flag.ContinueOnError)
	only := fs.String("only", "", "with on: allow only these fix actions (comma-separated)")
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	if err := fs.Parse(args[1:]); err != nil {
		return errUsage
	}
	if err := needAdmin(false); err != nil {
		return err
	}
	family := machine(false).Family()
	available := fixes.IDs(family)
	switch args[0] {
	case "on":
		var list []string
		for _, id := range strings.Split(*only, ",") {
			if id = strings.TrimSpace(id); id == "" {
				continue
			}
			if fixes.Get(id) == nil {
				return fmt.Errorf("no fix action %q (known: %s)", id, strings.Join(fixes.IDs("linux"), ", "))
			}
			list = append(list, id)
		}
		if _, err := config.Update(*cfgPath, func(c *config.Config) { c.Fixes, c.FixesOnly = true, list }); err != nil {
			return err
		}
		sandboxForFixes(ctx, true)
		fmt.Println("Fixes are allowed on this device.")
		fmt.Println("The agent applies a fix only when a person approved it in Vigrix and active response is on")
		fmt.Println("for this device there. It checks first, keeps a backup, and undoes a change that fails its check")
		fmt.Println("or cuts the device off from Vigrix. To apply fixes, the agent runs without its read-only sandbox.")
		fmt.Println("Turn it off any time: sudo vigrix-agent fixes off")
	case "off":
		if *only != "" {
			return errors.New("--only goes with on")
		}
		if _, err := config.Update(*cfgPath, func(c *config.Config) { c.Fixes, c.FixesOnly = false, nil }); err != nil {
			return err
		}
		sandboxForFixes(ctx, false)
		fmt.Println("Fixes are off on this device: the agent changes nothing (from its next heartbeat, within a minute).")
	case "status":
	default:
		return fmt.Errorf("say on, off or status, not %q", args[0])
	}
	c, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	state := "off"
	if c.Fixes {
		state = "on"
		if len(c.FixesOnly) > 0 {
			state += " — only " + strings.Join(c.FixesOnly, ", ")
		}
	}
	fmt.Printf("\nFixes on this device: %s\n", state)
	if len(available) == 0 {
		fmt.Printf("Fix actions for %s: none yet — nothing will be applied here.\n", family)
	} else {
		fmt.Printf("Fix actions this agent knows: %s\n", strings.Join(available, ", "))
	}
	if now := agent.FixInProgress(agent.StatePathFor(*cfgPath)); now != "" {
		fmt.Printf("Working on: %s\n", now)
	}
	return nil
}
