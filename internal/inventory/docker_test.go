package inventory

import (
	"context"
	"reflect"
	"testing"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

func TestContainerFrom(t *testing.T) {
	sum := dockerSummary{ID: "abcdef1234567890", Names: []string{"/web"}, Image: "nginx:1.27"}

	// Benign: nothing dangerous.
	c := containerFrom(sum, dockerInspect{})
	if c.ID != "abcdef123456" || c.Name != "web" || c.Image != "nginx:1.27" {
		t.Fatalf("summary not mapped: %+v", c)
	}
	if c.Dangerous() || len(c.Reasons) != 0 {
		t.Errorf("benign container flagged: %+v", c)
	}

	// --privileged
	priv := dockerInspect{}
	priv.HostConfig.Privileged = true
	if c := containerFrom(sum, priv); !c.Privileged || !c.Dangerous() {
		t.Errorf("privileged not flagged: %+v", c)
	}

	// host network
	hn := dockerInspect{}
	hn.HostConfig.NetworkMode = "host"
	if c := containerFrom(sum, hn); !c.HostNetwork || !c.Dangerous() {
		t.Errorf("host network not flagged: %+v", c)
	}

	// docker socket via Mounts, and via Binds
	for _, ins := range []dockerInspect{
		{Mounts: []struct {
			Source string `json:"Source"`
		}{{Source: "/var/run/docker.sock"}}},
		func() dockerInspect {
			d := dockerInspect{}
			d.HostConfig.Binds = []string{"/var/run/docker.sock:/var/run/docker.sock:ro"}
			return d
		}(),
	} {
		c := containerFrom(sum, ins)
		if !c.SocketMount || !c.Dangerous() {
			t.Errorf("docker socket mount not flagged: %+v", c)
		}
	}

	// Image falls back to the inspect Config when the summary has none; name from inspect.
	ins := dockerInspect{Name: "/solo"}
	ins.Config.Image = "alpine"
	c = containerFrom(dockerSummary{ID: "x"}, ins)
	if c.Name != "solo" || c.Image != "alpine" {
		t.Errorf("fallbacks wrong: %+v", c)
	}
}

func TestDockerContainersInsideContainer(t *testing.T) {
	got, why := DockerContainers(context.Background(), &host.Fake{DockerAPI: map[string]string{"/containers/json": "[]"}}, true)
	if got != nil || why == "" {
		t.Errorf("inside a container it should skip with a reason, got %v / %q", got, why)
	}
}

// Through the host: what the Docker API says, read-only, with ports once each.
func TestDockerContainers(t *testing.T) {
	ctx := context.Background()
	if got, why := DockerContainers(ctx, &host.Fake{}, false); got != nil || why != "No Docker on this host — nothing to check." {
		t.Fatalf("no Docker: %v / %q", got, why)
	}
	f := &host.Fake{DockerAPI: map[string]string{
		"/containers/json": `[
			{"Id":"aaaaaaaaaaaa1111","Names":["/portal-web"],"Image":"ghcr.io/x/portal:2.1","Labels":{"com.docker.compose.project":"portal"},
			 "Ports":[{"IP":"0.0.0.0","PrivatePort":3000,"PublicPort":8080,"Type":"tcp"},{"IP":"::","PrivatePort":3000,"PublicPort":8080,"Type":"tcp"},{"PrivatePort":9229,"Type":"tcp"}]},
			{"Id":"bbbbbbbbbbbb2222","Names":["/runner"],"Image":"runner:latest","Ports":[]}
		]`,
		"/containers/aaaaaaaaaaaa1111/json": `{"Name":"/portal-web","HostConfig":{"NetworkMode":"bridge"}}`,
		// runner: inspect fails — still listed, without flags.
	}}
	got, why := DockerContainers(ctx, f, false)
	if why != "" || len(got) != 2 {
		t.Fatalf("got %+v / %q", got, why)
	}
	web := got[0]
	want := []protocol.ContainerPort{{Port: 3000, Published: 8080, Proto: "tcp", Address: "0.0.0.0"}, {Port: 9229, Proto: "tcp"}}
	if web.Name != "portal-web" || web.Project != "portal" || web.ID != "aaaaaaaaaaaa" || !reflect.DeepEqual(web.Ports, want) {
		t.Fatalf("portal-web: %+v", web)
	}
	if got[1].Name != "runner" || got[1].Dangerous() {
		t.Fatalf("runner: %+v", got[1])
	}
	// Docker runs nothing: an empty list, not "couldn't look".
	f.DockerAPI = map[string]string{"/containers/json": "[]"}
	if got, why := DockerContainers(ctx, f, false); got == nil || len(got) != 0 || why != "" {
		t.Fatalf("nothing running: %v / %q", got, why)
	}
}
