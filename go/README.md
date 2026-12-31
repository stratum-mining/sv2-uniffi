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

`examples/server` is a mining server that miners and proxies can connect to: it opens channels, gives out work and checks shares, on block templates it makes up. The public key of its authority is `9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72`.

```shell
go run ./examples/server
```

`examples/client` sets up a connection to it. In another terminal:

```shell
go run ./examples/client
```

Both take `-addr host:port` and default to `127.0.0.1:34254`.

`examples/client_channel` is self-contained: a client channel receives a job and validates its shares against a server channel in the same process.

```shell
go run ./examples/client_channel
```

## Resource cleanup

Every object of the bindings (`Sv2CodecState`, `Sv2Encoder`, `Sv2Decoder`, `Sv2PlainEncoder`, `Sv2PlainDecoder`, `Sv2ExtranonceAllocator`, `Sv2ExtranoncePrefix`, `Sv2ExtendedChannelServer`, `Sv2StandardChannelServer`, `Sv2GroupChannelServer`, `Sv2ExtendedChannelClient`, `Sv2StandardChannelClient`, `Sv2GroupChannelClient`, `ShareAccounting`, `Sv2ClientShareAccounting`, `Sv2ExtendedJob`, `Sv2StandardJob`, `Sv2JobFactory`, `Sv2VardiffState`, `Sv2UserIdentity`) owns memory on the Rust side. Each has a `Destroy()` method that releases it and can be called more than once, and a finalizer that releases it when the Go garbage collector gets to the object.

In a long-running server, call `Destroy()` rather than waiting for the garbage collector:

- **Short-lived objects** (extranonce prefixes, jobs, share accounting snapshots, codec objects): `defer obj.Destroy()` right after creating them. Destroying an `Sv2ExtranoncePrefix` after a channel constructor has consumed it is safe.
- **Closed server channels:** destroying a channel drops its extranonce prefix, which the `Sv2ExtranonceAllocator` keeps reserved until it has been told enough new `prev_hash`es through `SetPrevHash`. Call `SetPrevHash` with every `prev_hash` the channels are put on, or the allocator runs out of prefixes.
