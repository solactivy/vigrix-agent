// sign-release signs an agent release: the Release workflow runs it after
// `make dist`, with the release key's seed in $AGENT_SIGNING_KEY (base64, a
// repository secret). It writes dist/release-manifest.txt and its .sig, which
// installed agents check before they update themselves (internal/update).
//
//	go run ./cmd/sign-release -version 1.2.3 -dist dist
//	go run ./cmd/sign-release -genkey <file>    a new key: the seed to <file> (0600), the public key to stdout
//	go run ./cmd/sign-release -version 1.2.3 -stage <dir> -binary <file> -name vigrix-agent-linux-amd64
//	    CI only: a signed release of one binary, staged as the Linux agent leaves it for apply-update
//
// Not part of the agent: never shipped to devices.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/update"
)

func main() {
	version := flag.String("version", "", "the release's version, x.y.z")
	dist := flag.String("dist", "dist", "the directory `make dist` wrote (SHA256SUMS)")
	genkey := flag.String("genkey", "", "make a new release key: write its seed to this file and print the public key")
	stage := flag.String("stage", "", "CI: write a signed release of -binary into this stage directory")
	binary := flag.String("binary", "", "CI, with -stage: the binary")
	name := flag.String("name", "", "CI, with -stage: its release asset name")
	flag.Parse()
	var err error
	if *stage != "" {
		err = stageOne(*version, *stage, *binary, *name)
	} else {
		err = run(*version, *dist, *genkey)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sign-release:", err)
		os.Exit(1)
	}
}

func run(version, dist, genkey string) error {
	if genkey != "" {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(genkey, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"); err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
		return nil
	}
	if !update.ValidVersion(version) {
		return fmt.Errorf("-version %q is not x.y.z", version)
	}
	key, err := signingKey()
	if err != nil {
		return err
	}
	sums, err := os.ReadFile(filepath.Join(dist, "SHA256SUMS"))
	if err != nil {
		return err
	}
	manifest := update.ManifestText(version, sums)
	sig := update.Sign(key, manifest)
	// The key must be one this agent trusts: a release signed by another would never be taken.
	if err := update.Verify(manifest, sig); err != nil {
		return fmt.Errorf("the key in AGENT_SIGNING_KEY is not a release key the agent trusts (internal/update/keys.go): %w", err)
	}
	if err := os.WriteFile(filepath.Join(dist, update.ManifestName), manifest, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dist, update.SigName), sig, 0o644)
}

// stageOne: what the Linux agent stages for apply-update, signed with
// AGENT_SIGNING_KEY — without checking that this tool trusts the key (CI signs
// with a throwaway key only its test build trusts).
func stageOne(version, dir, binary, name string) error {
	key, err := signingKey()
	if err != nil {
		return err
	}
	bin, err := os.ReadFile(binary)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(bin)
	manifest := update.ManifestText(version, []byte(hex.EncodeToString(sum[:])+"  "+name+"\n"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for f, b := range map[string][]byte{"vigrix-agent": bin, update.ManifestName: manifest, update.SigName: update.Sign(key, manifest), "version": []byte(version)} {
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func signingKey() (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("AGENT_SIGNING_KEY")))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("AGENT_SIGNING_KEY is missing or not a base64 Ed25519 seed: an unsigned release would never update an agent")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}
