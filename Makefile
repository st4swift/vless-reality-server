BINARY := vless-server
LDFLAGS := -s -w

.PHONY: deps build-linux-amd64 build-local clean

# Resolve dependencies from Go imports and update go.mod / go.sum
deps:
	go mod tidy

# Cross-compile zero-dependency static binary for Debian 13 x86_64
build-linux-amd64: deps
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 .

# Build for current host (macOS or native Debian 13)
build-local: deps
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY) .

clean:
	rm -rf dist
