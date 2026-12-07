BIN      ?= keymaker
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GOFLAGS  ?=
GOLANGCI_LINT ?= golangci-lint

.PHONY: build test race vet fmt lint cross clean

build:
	go build -trimpath -ldflags "-s -w -X github.com/spf13/keymaker/cmd.version=$(VERSION)" -o $(BIN) .

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -l .

# GOLANGCI_LINT may point at a binary outside PATH. --timeout stops a hung
# lint (v2 has no default) without GNU timeout, which stock macOS lacks;
# golangci-lint serializes machine-wide, hence --allow-parallel-runners.
lint:
	$(GOLANGCI_LINT) run --allow-parallel-runners --timeout 15m ./...

cross:
	@for goos in linux darwin windows; do \
		for goarch in amd64 arm64; do \
			echo "==> $${goos}/$${goarch}"; \
			GOOS=$$goos GOARCH=$$goarch CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /dev/null ./... || exit 1; \
		done; \
	done

clean:
	rm -f $(BIN)
