BIN      ?= keymaker
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GOFLAGS  ?=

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

# LINT may point at a golangci-lint outside PATH. The timeout stops a hung
# lint: golangci-lint v2 has no default timeout and serializes machine-wide.
lint:
	timeout 900 $(if $(LINT),$(LINT),golangci-lint) run --allow-parallel-runners ./...

cross:
	@for goos in linux darwin windows; do \
		for goarch in amd64 arm64; do \
			echo "==> $${goos}/$${goarch}"; \
			GOOS=$$goos GOARCH=$$goarch CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /dev/null ./... || exit 1; \
		done; \
	done

clean:
	rm -f $(BIN)
