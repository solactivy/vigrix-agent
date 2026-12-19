# make test · make dist VERSION=1.2.3 [SERVER=https://…] · make docker VERSION=1.2.3
VERSION ?= 0.0.0
SERVER  ?= https://vigrix.kern.awagenta.ai
LDFLAGS := -s -w -X github.com/solactivy/vigrix-agent/internal/version.Version=$(VERSION)

.PHONY: test vet dist docker clean

test: vet
	go test ./...

vet:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "gofmt: files above need formatting" && exit 1)
	go vet ./...
	GOOS=linux go vet ./...
	GOOS=windows go vet ./...
	GOOS=darwin go vet ./...
	plutil -lint packaging/vigrix-agent.plist >/dev/null 2>&1 || ! command -v plutil >/dev/null || (echo "packaging/vigrix-agent.plist is not a valid plist" && exit 1)
	@# Windows PowerShell 5.1 reads a script in the console's code page: ASCII only.
	@perl -ne 'if (/[^\x00-\x7f]/) { print "packaging/install.ps1.in:$$.: not ASCII\n"; $$bad = 1 } END { exit($$bad ? 1 : 0) }' packaging/install.ps1.in

# Writes dist/: the binaries for Linux, Windows and macOS (amd64, arm64),
# SHA256SUMS, and the two installers, each with its OSes' sums written in
# (install.sh serves Linux and macOS).
dist: test
	mkdir -p dist
	for arch in amd64 arm64; do \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/vigrix-agent-linux-$$arch ./cmd/vigrix-agent || exit 1; \
	  CGO_ENABLED=0 GOOS=windows GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/vigrix-agent-windows-$$arch.exe ./cmd/vigrix-agent || exit 1; \
	  CGO_ENABLED=0 GOOS=darwin GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/vigrix-agent-darwin-$$arch ./cmd/vigrix-agent || exit 1; \
	done
	cd dist && shasum -a 256 vigrix-agent-linux-amd64 vigrix-agent-linux-arm64 vigrix-agent-windows-amd64.exe vigrix-agent-windows-arm64.exe \
	  vigrix-agent-darwin-amd64 vigrix-agent-darwin-arm64 > SHA256SUMS
	scripts/render-install.sh packaging/install.sh.in $(VERSION) $(SERVER) \
	  $$(awk '/ vigrix-agent-linux-amd64$$/{print $$1}' dist/SHA256SUMS) $$(awk '/ vigrix-agent-linux-arm64$$/{print $$1}' dist/SHA256SUMS) \
	  $$(awk '/ vigrix-agent-darwin-amd64$$/{print $$1}' dist/SHA256SUMS) $$(awk '/ vigrix-agent-darwin-arm64$$/{print $$1}' dist/SHA256SUMS) > dist/install.sh
	scripts/render-install.sh packaging/install.ps1.in $(VERSION) $(SERVER) \
	  $$(awk '/ vigrix-agent-windows-amd64.exe$$/{print $$1}' dist/SHA256SUMS) $$(awk '/ vigrix-agent-windows-arm64.exe$$/{print $$1}' dist/SHA256SUMS) > dist/install.ps1
	sh -n dist/install.sh
	@# The Linux and macOS binaries are the standard library only: golang.org/x/sys is in the Windows one alone.
	@for b in dist/vigrix-agent-linux-amd64 dist/vigrix-agent-darwin-arm64; do \
	  ! go version -m $$b | grep -q 'dep' || { echo "$$b must have no dependencies"; exit 1; }; \
	done

docker:
	docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=$(VERSION) -t ghcr.io/solactivy/vigrix-agent:$(VERSION) .

clean:
	rm -r dist
