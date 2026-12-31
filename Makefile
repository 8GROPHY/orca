VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null | sed 's/^v//')
LDFLAGS := -s -w -X github.com/8GROPHY/orca/internal/cli.Version=$(or $(VERSION),dev)

.PHONY: build test race lint e2e tools licenses snapshot

build: ## build ./orca for this machine
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o orca$(shell go env GOEXE) ./cmd/orca

test:
	go test ./...

race:
	go test -race ./...

lint:
	go vet ./...
	@gofmt -l . && test -z "$$(gofmt -l .)"

e2e: ## real crawlers against a local site; needs ports 80 and 443 on 127.77.0.1
	ORCA_E2E=1 go test -v ./internal/e2e

tools: ## install the crawler versions ORCA is verified with; Katana needs a C compiler
	CGO_ENABLED=1 go install github.com/projectdiscovery/katana/cmd/katana@v1.9.0
	go install github.com/jaeles-project/gospider@v1.1.6
	go install github.com/projectdiscovery/urlfinder/cmd/urlfinder@v0.0.3

licenses: ## regenerate THIRD_PARTY_LICENSES.txt
	./scripts/licenses.sh

snapshot: ## build all release archives into dist/; needs goreleaser
	goreleaser release --snapshot --clean
