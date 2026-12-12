.PHONY: build test e2e fuzz lint clean
build:
	go build -o bin/vpsctld ./cmd/vpsctld
	go build -o bin/vpsctl ./cmd/vpsctl
test:
	go test -race ./...
lint:
	golangci-lint run
e2e: build
	go test -race ./e2e/...
fuzz:
	go test -run=NONE -fuzz=FuzzReadFrame ./internal/protocol/
clean:
	rm -f bin/vpsctl bin/vpsctld
