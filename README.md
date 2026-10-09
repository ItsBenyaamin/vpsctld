# vpscontroller

Emergency access for a VPS when SSH is broken, blocked, or censored.

## Build

```sh
make build
```

## Test

```sh
make test
```

## Codegen

The gRPC tunnel service is generated from `internal/server/tunnel.proto`:

```sh
go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
protoc --go_out=. --go_opt=module=vpscontroller \
       --go-grpc_out=. --go-grpc_opt=module=vpscontroller internal/server/tunnel.proto
```

Generated code is committed.

## Quickstart

*(filled in Task 21)*
