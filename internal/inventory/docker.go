// Docker inventory: the running containers and how they run, read from the
// Docker API (host.Docker: its unix socket, GET only — never a write). It tells the
// `docker` check which containers hold host-level power (--privileged, the
// Docker socket mounted, or the host network). Standard library only.
package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// maxPorts: ports kept per container.
const maxPorts = 50

// dockerSummary is one entry of GET /containers/json (running containers).
type dockerSummary struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	Labels map[string]string `json:"Labels"`
	Ports  []struct {
		IP          string `json:"IP"`
		PrivatePort int    `json:"PrivatePort"`
		PublicPort  int    `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
}

// dockerInspect holds the GET /containers/{id}/json fields the check judges.
type dockerInspect struct {
	Name   string `json:"Name"`
	Config struct {
		Image string `json:"Image"`
	} `json:"Config"`
	HostConfig struct {
		Privileged  bool     `json:"Privileged"`
		NetworkMode string   `json:"NetworkMode"`
		Binds       []string `json:"Binds"`
	} `json:"HostConfig"`
	Mounts []struct {
		Source string `json:"Source"`
	} `json:"Mounts"`
}

// DockerContainers reads the running containers, read-only. The second value
// is why it could NOT look (empty when it did): the `docker` check reports that
// as "skipped" with the reason, never a guessed pass. insideContainer short-
// circuits it — the agent can't see the host's other containers from inside one.
func DockerContainers(ctx context.Context, h host.Host, insideContainer bool) ([]protocol.Container, string) {
	if insideContainer {
		return nil, "The agent runs in a container and cannot see the host's other containers — install it on the Docker host to check them."
	}
	var summaries []dockerSummary
	if err := dockerGet(ctx, h, "/containers/json", &summaries); err != nil {
		return nil, dockerWhyNot(err)
	}
	out := make([]protocol.Container, 0, len(summaries))
	for _, s := range summaries {
		if len(out) >= protocol.MaxContainers {
			break
		}
		var ins dockerInspect
		if err := dockerGet(ctx, h, "/containers/"+s.ID+"/json", &ins); err != nil {
			ins = dockerInspect{} // one container we can't inspect must not drop the rest
		}
		out = append(out, containerFrom(s, ins))
	}
	return out, ""
}

func dockerGet(ctx context.Context, h host.Host, path string, v any) error {
	b, err := h.Docker(ctx, path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// containerFrom builds the reported container, flagging each way it holds
// host-level power. Pure: unit-tested against canned inspect data.
func containerFrom(s dockerSummary, ins dockerInspect) protocol.Container {
	c := protocol.Container{
		ID:      shortID(s.ID),
		Name:    containerName(s.Names, ins.Name),
		Image:   firstNonEmpty(s.Image, ins.Config.Image),
		Project: s.Labels["com.docker.compose.project"],
		Ports:   containerPorts(s),
	}
	if ins.HostConfig.Privileged {
		c.Privileged = true
		c.Reasons = append(c.Reasons, "runs with --privileged")
	}
	if strings.EqualFold(ins.HostConfig.NetworkMode, "host") {
		c.HostNetwork = true
		c.Reasons = append(c.Reasons, "uses the host network")
	}
	if dockerSocketMounted(ins) {
		c.SocketMount = true
		c.Reasons = append(c.Reasons, "has the Docker socket mounted")
	}
	return c
}

// dockerSocketMounted: the container can reach the Docker daemon, which is root
// on the host. Checked in both the modern Mounts list and the older Binds.
func dockerSocketMounted(ins dockerInspect) bool {
	for _, m := range ins.Mounts {
		if strings.Contains(m.Source, "docker.sock") {
			return true
		}
	}
	for _, b := range ins.HostConfig.Binds {
		if strings.Contains(b, "docker.sock") { // "source:dest[:opts]"
			return true
		}
	}
	return false
}

// dockerWhyNot turns a failure into a reason a person understands.
func dockerWhyNot(err error) string {
	switch {
	case errors.Is(err, host.ErrNoTool):
		return "No Docker on this host — nothing to check."
	case strings.Contains(err.Error(), "permission denied"):
		return "The agent cannot read " + host.DockerSocket + " (permission denied) — it must run as root."
	}
	return "Could not read Docker's API (" + err.Error() + ")."
}

// containerPorts: each port once (Docker lists IPv4 and IPv6 bindings
// apart), published ones first, then by number.
func containerPorts(s dockerSummary) []protocol.ContainerPort {
	seen := map[protocol.ContainerPort]bool{}
	var out []protocol.ContainerPort
	for _, p := range s.Ports {
		if p.PrivatePort <= 0 || p.PrivatePort > 65535 {
			continue
		}
		proto := strings.ToLower(p.Type)
		if proto != "udp" && proto != "sctp" {
			proto = "tcp"
		}
		key := protocol.ContainerPort{Port: p.PrivatePort, Published: p.PublicPort, Proto: proto}
		if seen[key] {
			continue
		}
		seen[key] = true
		if p.PublicPort > 0 {
			key.Address = p.IP
		}
		out = append(out, key)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Published > 0) != (out[j].Published > 0) {
			return out[i].Published > 0
		}
		return out[i].Port < out[j].Port
	})
	if len(out) > maxPorts {
		out = out[:maxPorts]
	}
	return out
}

func containerName(names []string, inspectName string) string {
	n := inspectName
	if len(names) > 0 && names[0] != "" {
		n = names[0]
	}
	return strings.TrimPrefix(n, "/")
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
