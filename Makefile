GO ?= go
GOFMT ?= gofmt
# Clang's BPF target doesn't search the host multiarch UAPI include dir.
export BPF2GO_CFLAGS ?= -idirafter /usr/include/$(shell $(CC) -dumpmachine)
GO_SOURCES = $(filter-out monitoring_bpf.go,$(wildcard *.go))

.DEFAULT_GOAL := help

##@ General

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS = ":.*##"; printf "Usage: make \033[36m<target>\033[0m\n"} \
		/^[a-zA-Z0-9_-]+:.*##/ { printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2 } \
		/^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)

##@ Development

.PHONY: generate
generate: ## Compile the CO-RE probe and generate Go bindings
	$(GO) generate

.PHONY: build
build: generate ## Build the monitor binary
	$(GO) build -trimpath -o monitor .

.PHONY: build-arm64
build-arm64: generate ## Cross-compile the monitor for Linux arm64
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build -trimpath -o monitor-arm64 .

.PHONY: run
run: build ## Build and run the monitor with root privileges
	sudo ./monitor

##@ Quality

.PHONY: format
format: ## Format the hand-written Go source
	$(GOFMT) -w $(GO_SOURCES)

.PHONY: format-check
format-check: ## Check formatting of the hand-written Go source
	@files="$$($(GOFMT) -l $(GO_SOURCES))" && { test -z "$$files" || { echo "Run make format: $$files"; exit 1; }; }

.PHONY: vet
vet: generate ## Run Go static analysis
	$(GO) vet ./...

.PHONY: test
test: generate ## Run Go tests
	$(GO) test ./...

.PHONY: check
check: format-check vet test ## Check formatting, vet the code, and run tests

##@ Cleanup

.PHONY: clean
clean: ## Remove generated build and eBPF output
	rm -f monitor monitor-arm64 monitoring_bpf.go monitoring_bpf.o ebpf/vmlinux.h
