appName := dv-signer

BIN_DIR  := bin
CONFIG   ?= config.yaml

# Works outside a git repo too (falls back to defaults).
VERSION     ?= $(strip $(shell git describe --tags --always --dirty 2>/dev/null || echo local))
COMMIT_HASH ?= $(strip $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown))
BUILD_DATE  ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

BUILD_PKG := github.com/dv-net/dv-signer/internal/build
# RELEASE=true for builds that go into packages: they refuse to start when the
# binary, config or TLS files are writable by the signer user.
RELEASE   ?= false

LDFLAGS := -s -w \
	-X $(BUILD_PKG).Version=$(VERSION) \
	-X $(BUILD_PKG).CommitHash=$(COMMIT_HASH) \
	-X $(BUILD_PKG).BuildDate=$(BUILD_DATE) \
	-X $(BUILD_PKG).Release=$(RELEASE) \
	$(GO_LDFLAGS)

# -trimpath: no local paths in the binary; CGO off: static binary, smaller attack surface.
GO_BUILD := CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)"

.DEFAULT_GOAL := help

###################
###    DEV      ###
###################

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z0-9_-]+:.*##/ {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: start
start: ## Run the signer (CONFIG=path to override config file)
	go run ./cmd/app start -c $(CONFIG) $(filter-out $@,$(MAKECMDGOALS))

.PHONY: build
build: ## Build binary into bin/
	$(GO_BUILD) -o $(BIN_DIR)/$(appName) ./cmd/app

.PHONY: build-linux
build-linux: ## Build linux/amd64 binary (packages: make build-linux RELEASE=true)
	GOOS=linux GOARCH=amd64 $(GO_BUILD) -o $(BIN_DIR)/$(appName)-linux-amd64 ./cmd/app

.PHONY: genenvs
genenvs: ## Generate config.template.yaml and ENVS.md from config struct
	go run ./cmd/app config genenvs

.PHONY: genproto
genproto: ## Lint proto schema and regenerate api/
	@buf lint
	@find ./api -name "*.pb.go" -type f -delete 2>/dev/null || true
	@find ./api -name "*.connect.go" -type f -delete 2>/dev/null || true
	@buf generate

.PHONY: version
version: ## Print version info that will be embedded
	@echo "version=$(VERSION) commit=$(COMMIT_HASH) date=$(BUILD_DATE)"

###################
###   QUALITY   ###
###################

.PHONY: test
test: ## Run tests with race detector
	go test -race -count=1 ./...

.PHONY: cover
cover: ## Run tests with coverage report
	@mkdir -p $(BIN_DIR)
	go test -race -count=1 -coverprofile=$(BIN_DIR)/coverage.out ./...
	go tool cover -func=$(BIN_DIR)/coverage.out | tail -n 1

.PHONY: fmt
fmt: ## Format code
	@gofumpt -l -w .

.PHONY: lint
lint: ## Run linters
	@golangci-lint run --show-stats

.PHONY: vet
vet: ## Run go vet
	go vet ./...

.PHONY: vuln
vuln: ## Check dependencies for known vulnerabilities
	@govulncheck ./...

.PHONY: tidy
tidy: ## Tidy go.mod / go.sum
	go mod tidy

.PHONY: check
check: tidy fmt vet lint test vuln ## Everything before a commit

.PHONY: clean
clean: ## Remove build artifacts
	rm -rf $(BIN_DIR)

###################
###   TOOLS     ###
###################

.PHONY: install-dev-tools
install-dev-tools: ## Install dev tools
	go install mvdan.cc/gofumpt@latest && gofumpt -version
	go install golang.org/x/vuln/cmd/govulncheck@latest && govulncheck -version
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest && golangci-lint version
	go install google.golang.org/protobuf/cmd/protoc-gen-go@latest && protoc-gen-go --version
	go install connectrpc.com/connect/cmd/protoc-gen-connect-go@latest && protoc-gen-connect-go --version

# Empty goals trap (lets `make start foo bar` pass args through)
%:
	@:
