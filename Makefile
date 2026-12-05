# lockswap - Kaevex Edition. Copyright (c) 2026 Kaevex (https://github.com/kaevexsec)
VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)
BIN     := lockswap
PKG     := ./cmd/lockswap

.PHONY: build test race vet fmt selftest cross clean install
build:
	go build -trimpath -ldflags "-s -w" -o $(BIN) $(PKG)
test:
	go test ./...
race:
	go test -race ./...
vet:
	go vet ./...
fmt:
	gofmt -l -w .
selftest: build
	./$(BIN) selftest
cross:
	@for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64; do \
	  os=$${t%/*}; arch=$${t#*/}; ext=; [ $$os = windows ] && ext=.exe; \
	  GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "-s -w" -o dist/$(BIN)_$${os}_$${arch}$$ext $(PKG) || exit 1; \
	done
install:
	go install -trimpath $(PKG)
clean:
	rm -rf $(BIN) dist
