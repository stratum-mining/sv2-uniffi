# Stratum V2 UniFFI

<p>
    <center><a href="https://github.com/stratum-mining/sv2-uniffi/blob/master/LICENSE"><img alt="MIT or Apache-2.0 Licensed" src="https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg"/></a></center>
</p>

Language bindings to [Stratum V2 Reference Implementation (SRI)](https://github.com/stratum-mining/stratum) via [UniFFI](https://mozilla.github.io/uniffi-rs/latest/).

The Rust crate on the root of this repository creates the `libsv2` multi-language library. It wraps around a few crates from the SRI ecosystem to expose its APIs in a uniform way using the UniFFI bindings generator for each supported target language.

Each supported language has its own directory.

## Supported target languages

- Python
- C++
- Go

## Building an application

Read [BUILDING_APPS.md](BUILDING_APPS.md) first. It says which of the [SRI applications](https://github.com/stratum-mining/sv2-apps) to start from, and how to check the result with [`interoperability-tests-sv2`](https://github.com/stratum-mining/interoperability-tests-sv2).

A coding agent works in the repository of your application and does not see this page. Put this in the `AGENTS.md` there, with the version you use:

```markdown
This application speaks Stratum V2 through [`sv2-uniffi`](https://github.com/stratum-mining/sv2-uniffi) <version>.
Before writing code that sends, receives or answers a message, read
[`BUILDING_APPS.md`](https://github.com/stratum-mining/sv2-uniffi/blob/main/BUILDING_APPS.md) and follow it:
the specification decides, `sv2-apps` shows how, and the scenarios of `interoperability-tests-sv2` check the
result, in CI too. Write nothing about the protocol from memory.
```

## Minimum Supported Rust Version (MSRV)

This library should compile with any combination of features with Rust 1.85.

## Releases

Each release follows a release of [`stratum`](https://github.com/stratum-mining/stratum): the `stratum` crates it depends on come from crates.io, at the versions of that release. The release of [`sv2-apps`](https://github.com/stratum-mining/sv2-apps) in the same row is built on the same versions: it is the one to read next to these bindings.

| `sv2-uniffi` | `stratum` | `sv2-apps` |
|---|---|---|
| [v0.2.0](https://github.com/stratum-mining/sv2-uniffi/releases/tag/v0.2.0) | [v1.14.0](https://github.com/stratum-mining/stratum/releases/tag/v1.14.0) | [v0.10.0](https://github.com/stratum-mining/sv2-apps/releases/tag/v0.10.0) |
| [v0.1.0](https://github.com/stratum-mining/sv2-uniffi/releases/tag/v0.1.0) | [v1.9.0](https://github.com/stratum-mining/stratum/releases/tag/v1.9.0) | [v0.4.0](https://github.com/stratum-mining/sv2-apps/releases/tag/v0.4.0) |

## Roadmap

- [x] Sv2 Codec, with Noise Encryption and without
- [x] Interfaces for all Sv2 messages, with the constants and helpers of their crates
- [x] Interfaces for Sv2 Channels (Extended, Standard and Group), on the server and on the client side
- [x] The extranonce allocator, the job factory, vardiff and the utilities of `channels_sv2`

[`api-coverage.txt`](api-coverage.txt) says what the bindings do with each public item of `codec_sv2`, `channels_sv2`, the four subprotocol message crates and `extensions_sv2`.
