GO ?= go
GOFMT ?= gofmt
BPFTOOL ?= bpftool
BTF ?= /sys/kernel/btf/vmlinux

.DEFAULT_GOAL := help

##@ General

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS = ":.*##"; printf "Usage: make \033[36m<target>\033[0m\n"} \
		/^[a-zA-Z0-9_-]+:.*##/ { printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2 } \
		/^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)

##@ Development

.PHONY: generate
generate: ## Regenerate the kernel header and eBPF bindings
	rm -f monitoring_bpf.go monitoring_bpf.o
	$(BPFTOOL) btf dump file "$(BTF)" format c > ebpf/vmlinux.h
	$(GO) generate

.PHONY: build
build: generate ## Build the monitor binary
	rm -f monitor
	$(GO) build -o monitor ./monitor_objects.go ./monitoring_bpf.go

.PHONY: run
run: build ## Build and run the monitor with root privileges
	sudo ./monitor

##@ Quality

.PHONY: format
format: ## Format the hand-written Go source
	$(GOFMT) -w monitor_objects.go

.PHONY: format-check
format-check: ## Check formatting of the hand-written Go source
	files="$$($(GOFMT) -l monitor_objects.go)" && test -z "$$files"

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
	rm -f monitor monitoring_bpf.go monitoring_bpf.o ebpf/vmlinux.h
