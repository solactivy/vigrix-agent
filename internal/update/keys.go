package update

// releaseKeys: the Ed25519 public keys (base64) whose signature on a
// release's manifest this agent accepts. The private half is the repository
// secret AGENT_SIGNING_KEY, used only by the Release workflow
// (cmd/sign-release); its backup is kept offline by the maintainers.
//
// Rotating: add the new key here, release, and only once every agent runs
// that release, sign with the new key and remove the old one.
var releaseKeys = []string{
	"ShFrrj64fpiOHNfPzNqM0uhuEX+sX/SdAFOniBlKnWA=", // the first release key, December 2026
}

// extraKey: one more key, set only with -ldflags by CI's self-update tests
// (a throwaway key made for the run). The Release workflow refuses binaries
// built with it.
var extraKey string

func trustedKeys() []string {
	if extraKey != "" {
		return append([]string{extraKey}, releaseKeys...)
	}
	return releaseKeys
}
