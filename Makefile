GO ?= go
BINARY ?= phantm
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS ?= -s -w -X main.version=$(VERSION)

.PHONY: build test race vet fmt check demo clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/phantm

test:
	$(GO) test ./... -count=1

race:
	$(GO) test -race ./... -count=1

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w .

check:
	test -z "$$(gofmt -l .)"
	$(GO) vet ./...
	$(GO) test ./... -count=1

demo:
	$(GO) run ./examples/demo

clean:
	rm -rf $(BINARY) dist
