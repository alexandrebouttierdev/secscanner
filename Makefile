.PHONY: test build build-all install vet vuln

test:
	go test ./...

vet:
	go vet ./...
	GOOS=windows go vet ./...
	GOOS=darwin go vet ./...

vuln:
	go install golang.org/x/vuln/cmd/govulncheck@v1.10.0
	govulncheck ./...

install:
	./install.sh

build:
	CGO_ENABLED=0 go build -o bin/secscanner ./cmd/secscanner

build-all:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/secscanner-linux-amd64 ./cmd/secscanner
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o dist/secscanner-linux-arm64 ./cmd/secscanner
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o dist/secscanner-windows-amd64.exe ./cmd/secscanner
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -o dist/secscanner-windows-arm64.exe ./cmd/secscanner
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -o dist/secscanner-darwin-amd64 ./cmd/secscanner
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o dist/secscanner-darwin-arm64 ./cmd/secscanner
