export GOTOOLCHAIN := local
export CGO_ENABLED := 0
VERSION ?= 0.0.0
OVERLAY := -overlay=build/overlay.json
LDFLAGS := -s -w -buildid= -X main.version=$(VERSION)

.PHONY: generate test build build-linux tidy
# Use OCB's pinned registry, but deliberately not its general-purpose CLI,
# config providers or separate module resolution. The root go.sum is authoritative.
# OCB creates a temporary default distribution even with output_path set.
# Confine it to this invocation without cleaning shared caches or outputs.
generate:
	mkdir -p build
	set -e; scratch=$$(mktemp -d "$$PWD/build/.ocb.XXXXXXXX"); \
		trap 'rm -rf "$$scratch"' EXIT; \
		TMPDIR="$$scratch" go tool builder --config=builder-config.yaml --skip-get-modules --skip-compilation
	printf '%s\n' '{"Replace":{"cmd/infra-agent/components.go":"build/ocb/components.go"}}' > build/overlay.json

test: generate
	go test -mod=readonly $(OVERLAY) -tags ocb ./...

build: generate
	go build -mod=readonly $(OVERLAY) -trimpath -buildvcs=false -ldflags '$(LDFLAGS)' -o build/infra-agent ./cmd/infra-agent

build-linux: generate
	set -e; for arch in amd64 arm64; do \
		GOOS=linux GOARCH=$$arch go build -mod=readonly $(OVERLAY) -trimpath -buildvcs=false -ldflags '$(LDFLAGS)' -o build/infra-agent-linux-$$arch ./cmd/infra-agent; \
	done

# Include the generated registry imports in root module dependency resolution.
tidy: generate
	set -e; d=$$(mktemp -d build/registry.XXXXXX); trap 'rm -rf "$$d"' EXIT; cp build/ocb/components.go "$$d/"; go mod tidy
