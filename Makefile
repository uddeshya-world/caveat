# Caveat. Plain targets; nothing here needs network after `go mod download`.
BIN := caveat
VERSION ?= dev
LDFLAGS := -s -w -X github.com/uddeshya-world/caveat/internal/buildinfo.Version=$(VERSION)

.PHONY: build test vet fmt demo bench golden fuzz ci clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/caveat

test:
	go test ./...

vet:
	go vet ./...

fmt:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)

demo: build
	./scripts/demo.sh

bench: build
	./$(BIN) bench --strict bench/lapse.json

golden:
	go test ./internal/cli -run TestGolden -update

fuzz:
	go test -fuzz=FuzzParse -fuzztime=30s ./internal/register

ci: fmt vet test demo bench

clean:
	rm -rf $(BIN) demo-out dist
