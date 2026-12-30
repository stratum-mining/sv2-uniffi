# Building an application

For whoever writes a Stratum V2 application on these bindings, in Python, C++ or Go, by hand or with a coding agent.

The bindings give a program the messages, the encrypted session and the channels. When to send a message, what to answer and when to hang up is left to the application, and two programs that disagree about those do not work together, even if every message they send is valid. [`sv2-apps`](https://github.com/stratum-mining/sv2-apps), which holds the applications of the Stratum V2 Reference Implementation (SRI), is built on the same crates as these bindings and has worked through those questions already. Start from it.

## What decides

1. The [specification](https://github.com/stratum-mining/sv2-spec). When anything else disagrees with it, the specification is right.
2. [`interoperability-tests-sv2`](https://github.com/stratum-mining/interoperability-tests-sv2) checks implementations against it. Its [`COVERAGE.md`](https://github.com/stratum-mining/interoperability-tests-sv2/blob/main/COVERAGE.md) lists the ways a server can fail, each with the part of the specification it rests on.
3. `sv2-apps` shows how a working application does it. It is one implementation, not the rule: it can have bugs, and it makes choices the specification leaves open.

Read them while you work. Do not write a flag, an error code or the order of messages from memory: the specification keeps changing, and what a coding agent remembers of it can be out of date.

## What to read

Clone the release of `sv2-apps` that the [table of releases](README.md#releases) pairs with your version of `sv2-uniffi`. Its `main` is built on `stratum` crates that are not released yet.

| Your application | Start from |
|---|---|
| a pool, or another server of mining channels | `pool-apps/pool` |
| a proxy, or another client of extended channels | `miner-apps/translator`, in `src/lib/sv2`; `src/lib/sv1` is about Stratum V1 miners |
| a miner, or another client of standard channels | `integration-tests/lib/mining_device`, a miner made for tests |
| a Job Declarator Client | `miner-apps/jd-client` |
| a Job Declarator Server | `pool-apps/jd-server` |
| a client of a Template Provider | `pool-apps/pool`: `src/lib/template_receiver` for the connection, `src/lib/channel_manager` for the messages, the first of them `CoinbaseOutputConstraints` |

The READMEs of the translator, `jd-client` and `jd-server` explain choices their code makes. Read them before the code.

`sv2-apps` calls the crates directly. [`api-coverage.txt`](api-coverage.txt) has the name each of their functions has here, on lines like `channels_sv2::server::extended::ExtendedChannel::validate_share = Sv2ExtendedChannelServer::validate_share`. A type whose name ends in `Owned` in `sv2-apps` is listed without it.

What `stratum-apps` and `handlers_sv2` do (networking, keys, configuration, calling a method for each message) is up to your application. What `parsers_sv2` and the crates under `codec_sv2` do happens inside `Sv2Encoder` and `Sv2Decoder`.

The examples here (`python/examples`, `cpp/examples`, `go/examples`) show the calls in your language. None is a whole application: the server never opens a channel, the client leaves after `SetupConnection`, and the examples that do use channels have no connection.

## Check what you built

If your application is a server of mining channels, run the scenarios of `interoperability-tests-sv2` against it. Clone the [latest release](https://github.com/stratum-mining/interoperability-tests-sv2/releases/latest): its README has the command. Building it needs the Cap'n Proto compiler and its schemas, `capnproto` and `libcapnp-dev` on Debian and Ubuntu.

A scenario ends as passed, failed or *not exercised*. The last one has not passed: your server never got to what it checks, so find out why. The command does not fail over it, so when the CI of your application runs the scenarios, let it look for the ones that have to pass by name, as [`scripts/interoperability-tests.sh`](scripts/interoperability-tests.sh) does for the examples.

A server can pass every scenario and still ignore `UpdateChannel` or hang up on `CloseChannel`, because most of the catalog is not automated yet. The last table of `COVERAGE.md` marks those rows with ❌: check the ones about what your server does by hand.

There are no scenarios yet for clients, for Job Declaration or for Template Distribution. Run your application against the other side of the connection from `sv2-apps`: a client against its pool, a pool against its translator. Its `integration-tests` also have a miner that runs on a CPU, a sniffer that records the messages between two applications, and mocks for either side.

## When something is wrong

- What a crate decides, such as whether a share is valid, a handshake succeeds or a message can be decoded, is an issue of [`stratum`](https://github.com/stratum-mining/stratum).
- A function of a crate that is missing here, or behaves differently, is an issue of this repository.
- What `sv2-apps` decides, such as which connection or channel it refuses and with which error code, is an issue of `sv2-apps`. If the specification does not allow it, do not copy it.
- If the specification is silent or ambiguous, ask in `sv2-spec` before you pick a reading. The program on the other end may have picked another one.

A coding agent brings these to its human, and does not open issues on its own.
