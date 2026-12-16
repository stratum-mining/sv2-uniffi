# sv2go

Go bindings for the [Stratum V2 Reference Implementation](https://github.com/stratum-mining/stratum).

The bindings are generated with [`uniffi-bindgen-go`](https://github.com/NordSecurity/uniffi-bindgen-go). Go 1.24+ and `cgo` are required.

## Install generator

```shell
cargo install --locked uniffi-bindgen-go --git https://github.com/NordSecurity/uniffi-bindgen-go --tag v0.5.0+v0.29.5
```

## Build locally

```shell
# Generate the bindings
bash ./scripts/generate-linux.sh
## OR
bash ./scripts/generate-macos.sh
```

Generated files are written into `sv2/` and are intentionally ignored by git:

- `sv2.go`
- `sv2.h`
- `libsv2.a`

The package links `libsv2.a` statically, so a Go program that imports it has no runtime dependency on `libsv2.so` or `libsv2.dylib`.

## Use from another module

Generate the bindings in a checkout of this repository, then point your module at it:

```shell
go mod edit -require=github.com/stratum-mining/sv2-uniffi/go@v0.0.0
go mod edit -replace=github.com/stratum-mining/sv2-uniffi/go=/path/to/sv2-uniffi/go
```

```go
import "github.com/stratum-mining/sv2-uniffi/go/sv2"
```

To link a `libsv2.a` kept in another directory, set `CGO_LDFLAGS=-L/path/to/dir`.

## Run tests

```shell
go test -race -v ./...
```

## Run examples

`examples/server` and `examples/client` are a pair: the server answers the client's `SetupConnection` over a Noise-encrypted TCP connection.

```shell
go run ./examples/server
```

Then, in another terminal:

```shell
go run ./examples/client
```

Both take `-addr host:port` and default to `127.0.0.1:34254`.

## Resource cleanup

Every object of the bindings (`Sv2CodecState`, `Sv2Encoder`, `Sv2Decoder`, `Sv2ExtranonceAllocator`, `Sv2ExtranoncePrefix`, `Sv2ExtendedChannelServer`, `Sv2StandardChannelServer`, `Sv2GroupChannelServer`, `ShareAccounting`, `Sv2ExtendedJob`, `Sv2StandardJob`) owns memory on the Rust side. Each has a `Destroy()` method that releases it and can be called more than once, and a finalizer that releases it when the Go garbage collector gets to the object.

In a long-running server, call `Destroy()` rather than waiting for the garbage collector:

- **Short-lived objects** (extranonce prefixes, jobs, share accounting snapshots, codec objects): `defer obj.Destroy()` right after creating them. Destroying an `Sv2ExtranoncePrefix` after a channel constructor has consumed it is safe.
- **Closed server channels:** destroying a channel returns its extranonce prefix to the `Sv2ExtranonceAllocator` at once, while the hashes of accepted shares are kept per channel. Keep a closed channel until the next chain tip before destroying it, so that a new channel cannot get the same prefix under the same tip. This goes away with `channels_sv2` 10 ([stratum#2515](https://github.com/stratum-mining/stratum/issues/2515)).
