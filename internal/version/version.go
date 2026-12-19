// Package version holds the agent's version, set at build time:
//
//	go build -ldflags "-X github.com/solactivy/vigrix-agent/internal/version.Version=1.2.3"
package version

// Version is x.y.z — the backend refuses anything else. Development builds say 0.0.0.
var Version = "0.0.0"
