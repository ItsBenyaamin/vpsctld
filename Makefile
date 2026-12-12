.PHONY: build build-aesgcm test e2e fuzz lint clean clean-enroll
build:
	go build -o bin/vpsctld ./cmd/vpsctld
	go build -o bin/vpsctl ./cmd/vpsctl
# AES-256-GCM hardened codec (see README "Hardened framing"). Both ends
# must agree on the codec; the tag only registers the AES primitive, it
# does not change the default wire codec (still ChaCha20-Poly1305).
build-aesgcm:
	go build -tags aesgcm -o bin/vpsctld ./cmd/vpsctld
	go build -tags aesgcm -o bin/vpsctl ./cmd/vpsctl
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
# Deliberately NOT part of clean: deleting enrollment credentials by
# surprise is worse than leaving the files behind. Run explicitly.
clean-enroll:
	rm -f bin/client.enroll bin/remote.client.enroll
