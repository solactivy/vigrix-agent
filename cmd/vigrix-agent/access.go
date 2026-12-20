package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/solactivy/vigrix-agent/internal/access"
	"github.com/solactivy/vigrix-agent/internal/agent"
	"github.com/solactivy/vigrix-agent/internal/config"
	"github.com/solactivy/vigrix-agent/internal/host"
)

// accessTunnel: this installation's Vigrix Access tunnel; nil where there is
// none — not Linux, or the container, which never changes the host.
func accessTunnel(m agent.Machine, cfgPath string) *access.Tunnel {
	r, ok := m.Host.(host.Real)
	if !ok || m.Container || m.Family() != "linux" {
		return nil
	}
	w, err := host.NewWriter(r)
	if err != nil {
		return nil
	}
	return access.New(r, w, filepath.Dir(agent.StatePathFor(cfgPath)))
}

// cmdAccess: this server's administrator allows Vigrix Access, for chosen TCP
// ports, or not. Vigrix can never change this: a person reaches the server
// only when it is on here AND a workspace admin gave them access in Vigrix.
func cmdAccess(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("say on, off or status: vigrix-agent access on [--ports 22,443] | off | status")
	}
	fs := flag.NewFlagSet("access", flag.ContinueOnError)
	portsFlag := fs.String("ports", "", "with on: the TCP ports people may reach through the tunnel (default 22)")
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	if err := fs.Parse(args[1:]); err != nil {
		return errUsage
	}
	if err := needAdmin(false); err != nil {
		return err
	}
	m := machine(false)
	t := accessTunnel(m, *cfgPath)
	if t == nil {
		return errors.New("Vigrix Access runs on Linux servers only, for now")
	}
	switch args[0] {
	case "on":
		ports, err := parsePorts(*portsFlag)
		if err != nil {
			return err
		}
		if miss := access.Missing(ctx, m.Host); len(miss) > 0 {
			return errors.New(access.Needs(miss))
		}
		if err := kernelWireGuard(ctx); err != nil {
			return err
		}
		if _, err := t.PublicKey(); err != nil {
			return err
		}
		if _, err := config.Update(*cfgPath, func(c *config.Config) { c.Access, c.AccessPorts = true, ports }); err != nil {
			return err
		}
		fmt.Printf("Vigrix Access is allowed on this server, for TCP %s.\n", joinPorts(ports))
		fmt.Println("People reach it only when a workspace admin gives them access in Vigrix; they reach nothing else")
		fmt.Println("of this server or its network. The tunnel comes up within a minute. Turn it off any time:")
		fmt.Println("sudo vigrix-agent access off")
	case "off":
		if *portsFlag != "" {
			return errors.New("--ports goes with on")
		}
		if _, err := config.Update(*cfgPath, func(c *config.Config) { c.Access, c.AccessPorts = false, nil }); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		if err := t.Apply(ctx, nil); err != nil {
			return fmt.Errorf("Access is off, but the tunnel could not be taken down: %w", err)
		}
		fmt.Println("Vigrix Access is off on this server: the tunnel is gone.")
	case "status":
	default:
		return fmt.Errorf("say on, off or status, not %q", args[0])
	}
	return accessStatus(ctx, m, t, *cfgPath)
}

func accessStatus(ctx context.Context, m agent.Machine, t *access.Tunnel, cfgPath string) error {
	c, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if !c.Access {
		fmt.Println("\nVigrix Access on this server: off")
		return nil
	}
	fmt.Printf("\nVigrix Access on this server: on, for TCP %s\n", joinPorts(c.AccessPorts))
	if key, err := t.PublicKey(); err == nil {
		fmt.Printf("This server's WireGuard key: %s\n", key)
	}
	var w access.Want
	if b, err := os.ReadFile(access.WantPath(filepath.Dir(agent.StatePathFor(cfgPath)))); err != nil {
		fmt.Println("The tunnel isn't up yet: the agent sets it up after its next heartbeat (within a minute).")
	} else if json.Unmarshal(b, &w) == nil {
		fmt.Printf("Tunnel address: %s (interface %s)\n", w.Address, access.Interface)
		if len(w.Peers) == 0 {
			fmt.Println("Nobody may connect yet: a workspace admin gives people access in Vigrix (Access).")
		} else {
			fmt.Printf("Who may connect (%d device%s, as Vigrix asked):\n", len(w.Peers), plural(len(w.Peers)))
			for _, p := range w.Peers {
				name := strings.Map(func(r rune) rune {
					if r < 0x20 || r == 0x7f {
						return -1
					}
					return r
				}, p.Name)
				if name == "" {
					name = "(unnamed)"
				}
				fmt.Printf("  %-40s %s  %s\n", name, p.Address, p.PublicKey)
			}
		}
	}
	if blocking := otherFirewall(ctx, m.Host); blocking != "" {
		fmt.Println()
		fmt.Println(blocking)
	}
	return nil
}

// otherFirewall: a host firewall that may still drop what comes through the
// tunnel, and the one rule that lets it in (this agent's own table still
// limits it to the chosen ports).
func otherFirewall(ctx context.Context, h host.Host) string {
	if b, err := h.ReadFile("/etc/ufw/ufw.conf"); err == nil && strings.Contains(string(b), "ENABLED=yes") {
		return "ufw is on and may drop the tunnel's traffic. Let it in (Vigrix still allows only the ports above):\n  sudo ufw allow in on " + access.Interface
	}
	if out, err := h.Run(ctx, "firewall-cmd", "--state"); err == nil && strings.TrimSpace(string(out)) == "running" {
		return "firewalld is running and may drop the tunnel's traffic. Let it in (Vigrix still allows only the ports above):\n" +
			"  sudo firewall-cmd --permanent --zone=trusted --add-interface=" + access.Interface + " && sudo firewall-cmd --reload"
	}
	return ""
}

func parsePorts(s string) ([]int, error) {
	if strings.TrimSpace(s) == "" {
		return slices.Clone(access.DefaultPorts), nil
	}
	var ports []int
	for _, f := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("%q is not a TCP port", strings.TrimSpace(f))
		}
		if !slices.Contains(ports, n) {
			ports = append(ports, n)
		}
	}
	if len(ports) > 20 {
		return nil, errors.New("at most 20 ports")
	}
	slices.Sort(ports)
	return ports, nil
}

func joinPorts(p []int) string {
	if len(p) == 0 {
		return "no ports"
	}
	s := make([]string, len(p))
	for i, n := range p {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ", ")
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// kernelWireGuard: the kernel's WireGuard is there (built in, or the module
// loads). Said now, not a minute later in the agent's log.
func kernelWireGuard(ctx context.Context) error {
	if _, err := os.Stat("/sys/module/wireguard"); err == nil {
		return nil
	}
	if w, err := host.NewWriter(host.Real{}); err == nil {
		_, _ = w.Change(ctx, 30*time.Second, "modprobe", "wireguard") // expected: the answer is whether the module is there now
	}
	if _, err := os.Stat("/sys/module/wireguard"); err != nil {
		return errors.New("this kernel has no WireGuard: Vigrix Access needs Linux 5.6 or later (or the wireguard-dkms package)")
	}
	return nil
}
