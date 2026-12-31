# AGENTS.md

This file provides guidance for agents working on this repository. It is committed to the repository, which means agents from all contributors follow the same conventions.

Contributors are free to add their own custom guidance for their agents via `AGENTS_CUSTOM.md`, which is NOT committed to the repository.

Aside from guidelines on these files, also always take into consideration `CONTRIBUTING.md` and `README.md`.

Pay special attention to `CONTRIBUTING.md` when crafting git commits.

## What this repository is

Language bindings to the Stratum V2 Reference Implementation, generated with [UniFFI](https://mozilla.github.io/uniffi-rs/latest/): a Rust crate on the root of the repository wraps the crates published from [`stratum`](https://github.com/stratum-mining/stratum) and builds the `libsv2` library, and each supported language has its own directory (`python/`, `cpp/`, `go/`) with generation scripts, tests and examples. C bindings live in [`sv2-ffi`](https://github.com/stratum-mining/sv2-ffi).

## Bindings, not an implementation

Every protocol decision is made by a `stratum` crate: the Noise handshake and the encrypted transport by `noise_sv2` and `codec_sv2`, message dispatch and encoding by `parsers_sv2` and the subprotocol message crates, channel state and share validation by `channels_sv2`. Code in this repository converts between UniFFI types and the crates' types, maps errors to UniFFI error enums and owns nothing else. Whenever a change would reimplement something a crate already does, or would make a protocol decision the crate does not, stop and say so: the fix belongs in `stratum`, and this repository follows it with the next release.

The same goes for the language directories: behaviour that every language needs is exposed once from the Rust crate, not written again in Python, C++ and Go.

### Which crates the exported API exposes

The exported API exposes three things, each in the shape its crate gives it:

- a session, from `codec_sv2`: the handshake, and messages encoded to and decoded from a byte stream, encrypted or plain;
- the messages, from the four subprotocol crates (`common_messages_sv2`, `mining_sv2`, `template_distribution_sv2`, `job_declaration_sv2`) and `extensions_sv2`: one record a message, and what those crates have next to their messages (constants, flag helpers, the value of a TLV field);
- channels, from `channels_sv2`: the allocator and its prefixes, the server and client channels, their jobs, the job factory, vardiff and the utilities.

Every other crate is plumbing and stays hidden behind the session: `noise_sv2`, `framing_sv2`, `binary_sv2` and `buffer_sv2`, which `codec_sv2` is built on, and `parsers_sv2`, which the wrappers use to tell what a frame holds. `handlers_sv2` is not a dependency. A caller never sees a frame, a cipher, a parser or a serializer. Do not bind their public API, and do not add a function because one of them has it. What reaches a caller from them is only what a caller of the session cannot do without, and each such piece is named here:

- from `noise_sv2`: the authority's keys and the certificate a responder presents (`sv2_certificate_sign` and the functions next to it), since an authority issues certificates outside any session;
- from `parsers_sv2`: nothing of its own; it decides what a frame holds, inside the session's decode.

Whenever a change would add to that list, stop and ask. [`sv2-ffi`](https://github.com/stratum-mining/sv2-ffi) draws the same line for C.

## Cross-repo development

This repository depends on the `stratum` crates as released on crates.io, never on a git revision. A change this repository needs in a crate goes to `stratum` first, as its own issue and PR there, and reaches here with the next release. Whenever a bump of the `stratum` crates changes a message struct or a channel API, the Rust wrappers and the tests and examples of every language change in the same PR as the bump.

### The whole public API of the exposed crates

For the crates the exported API exposes (`channels_sv2`, `codec_sv2`, the four subprotocol message crates and `extensions_sv2`), it covers their whole public API, not the part someone needed first: a program in Python, C++ or Go gets what a Rust program gets from those crates. This does not extend to the crates under `codec_sv2`: their public API is not a list of things to bind.

[`api-coverage.txt`](api-coverage.txt) has a line for every public item of the exposed crates: the exported names it is reached through, or the reason it is left out. `scripts/api-coverage.sh` checks that file against the crates and the sources under `src/`, and CI runs it, so an item without a line fails the build. Only a line that leaves items out may match more than one, and it states how many: a new item of a crate is never taken in by a pattern written before it existed. A line says what is true of the crate and of `src/`: an item is "reached through" an exported name when a caller of that name gets what the item gives, and where it gets less, a comment on the line says what is missing.

The check does not see enum variants, struct fields or trait implementations: their type stands for them. For the variants of the errors a channel, the allocator, a job and the job factory return, the `From` implementation that maps the crate's error matches without a wildcard arm, so a new variant does not compile until it is named. Whenever adding an error enum, write it the same way.

A reason to leave an item out is one of: it is one of Rust's own means with nothing in it for another language (a lifetime conversion, a conversion between two Rust types), it is a part a channel or a session is built from and drives itself (among them what `codec_sv2` re-exports of the crates under it), UniFFI cannot express it (say what and why), or the human decided it, with the date. "Nobody asked for it yet" is not a reason, and neither is "it is a lot of work". Whenever the list of items left out would grow, stop and ask.

### Following a `stratum` release

This repository is the layer programs in other languages bind against to reach `stratum`, so when `stratum` changes, the exported API changes with it, in full. Fixing what no longer compiles is where a bump starts, not what it is. Whenever bumping the `stratum` crates, read every commit between the two releases that touches a crate this repository wraps, breaking or not, and work out what each one means for a Python, C++ or Go caller:

- a new public item of an exposed crate gets its binding in the same PR, with its tests in every language, and its line in `api-coverage.txt`: the check fails until it has one. A new public item of a crate under `codec_sv2` gets none, unless the session cannot be used without it;
- a behaviour change that compiles unchanged (a value a crate starts to refuse, a check it starts to make, an obligation it puts on the application) gets a test and a line in the documentation of the functions it reaches;
- a change with no effect on a caller is still listed, with the reason.

The PR description carries that list, one entry per change, so the human can see nothing was skipped.

Following a release in full does not make this repository more than bindings. Whenever a release leaves the application with something to get right (an order of calls, a check to make before a call, a value to keep in step with the crate), document it on the functions involved, as the crate documents it. Do not add code that makes the check on the application's behalf, and do not fill in what the crate lacks: an application written in Python, C++ or Go is trusted with what one written in Rust is trusted with, and what is missing from a crate is a `stratum` issue.

## The exported API

The items under `src/` that carry a `uniffi` derive or `#[uniffi::export]` are the API of every supported language at once. A renamed record field, enum variant, method or error is a breaking change for Python, C++ and Go programs, even when the wire format is untouched.

Whenever changing an exported item, update the tests and examples in `python/`, `cpp/` and `go/`. `cargo test` does not exercise the bindings: generate them and run the tests of each language, as described in `python/README.md`, `cpp/README.md` and `go/README.md`. A new Python test also has to be added to `python/tests/test_all.py`, which is what CI runs.

A message is exposed through a record, a variant of `Sv2Message`, and both conversions, `sv2_message_to_inner` and `inner_to_sv2_message`. Whenever adding or changing a message, keep the four in step.

## Examples

Applications get written by copying the examples, by coding agents above all, so a mistake in an example reaches the network many times over. In the part of the protocol it shows, an example does what the [specification](https://github.com/stratum-mining/sv2-spec) requires, and it says where it stops. Whenever writing or changing one, read the spec text it rests on, and use the function or the constant the bindings have for it instead of writing it out.

The example server is one program written in three languages. As far as each language allows, its names, their order and the comments are the same. Whenever changing it in one, change it in all three.

CI runs the scenarios of [`interoperability-tests-sv2`](https://github.com/stratum-mining/interoperability-tests-sv2) against the example server of every language, and then the example clients. Whenever changing one of them, run `scripts/interoperability-tests.sh` with its language: `cpp`, `go` or `python`. A scenario that is *not exercised* has not passed, and a rule without a scenario has not been checked: say so in the PR description. Nothing checks the rest, which is for the reviewer: above all what the server does after the first job of a channel (starting that job, new work, shares, `UpdateChannel`, `CloseChannel`), but also its answers to `RequestExtensions`, `SetCustomMiningJob` and messages it has no use for, the flags of a refusal, its time limits, what a template distribution example does once it is accepted, whether an example says where it stops, and values written out by hand. The script pins a release of the scenarios, and nothing announces a new one: move to it in the PR that fixes what its scenarios find.

## Generated files

The bindings and the native libraries copied next to them are generated and ignored by git. Never edit them by hand nor commit them: change the Rust sources and generate them again.

The generated code has to match the `uniffi` version the library was built with. `uniffi` is pinned to an exact version in `Cargo.toml`, the C++ generator is pinned to a tag made for that version in `cpp/README.md` and `.github/workflows/cpp-bindings.yml`, and the Go generator to one in `go/README.md` and `.github/workflows/go-bindings.yml`. Whenever bumping one, bump all of them together.

## Errors and shared state at the boundary

Input coming from another language is untrusted: check lengths and ranges, and return a variant of the matching error enum instead of panicking. Do not add `unwrap` or `expect` on values the caller controls.

Exported objects can be shared between threads of the calling program, so the crate state they wrap sits behind a `Mutex`. Whenever touching code that reads, advances and writes back that state, consider what a concurrent call on the same object would observe, the Noise transport state above all.

## Code comments and attributes

A comment block above an item describes the item that follows it, so inserting a new item directly below one steals it: the new item inherits a description written for something else, and the item it was written for is left with nothing. Attributes bind the same way: an item placed between an attribute and its item takes the attribute over. Whenever adding an item to an existing file, look at what sits immediately above the insertion point, comments and attribute lines both, and whenever lifting a helper into a file from somewhere else, look again once it has landed. Nothing fails to compile and no lint catches it; one unbroken run of comment lines carrying two separate summaries is the sign that it happened.

## Bug patching

Whenever patching bugs, always keep me informed about potential side-effect implications on non-trivial aspects of the project functionality (e.g.: concurrent use of exported objects, behaviour of Python, C++ and Go programs already written against the API, new bugs or vulnerabilities).

Whenever writing documentation around bug fixes, always write the comment assuming the reader is simply trying to understand the code as is, not the past history of bugs that existed on that code.

## PR reviews

Whenever helping me review PRs, don't restrict the output to an analysis of the PR. Also help me understand the PR progressively across two axis:

- conceptual (taking issues and other related PRs into consideration)
- commit history

While listing findings, for each finding, give me a draft comment and the file/line where it would be appropriate to drop it. Also mention the finding severity, and whether you believe it's a blocker or not. This is deliberately designed to keep human reviewers on the loop, as opposed to blindly copypasting a huge "clanker review" body of text without ever looking into what each finding means.

Judge a PR against the problem and the expected outcome of the issues it closes. Everything else an issue lists is context: a PR that reaches the outcome another way is not a finding, as long as its description explains why. Flag a divergence only when part of the expected outcome is left unsolved, and say which part.

## Drafting issues

SRI repositories try to leverage github subissue clustering. When helping humans draft new github issues, always find for issues that might be either adjacent, correlated, duplicate. Also take into consideration umbrella issues that have already been closed.

You always draft github issues under human supervision. Your role here is to help human SRI contributors reason about the issues being reported, not create github noise.

Describe the problem and the outcome a fix must guarantee, observable from outside the code. Leave out how to fix it, non-binding ideas included: the solution is up to whoever picks up the issue.

A defect in what a crate decides (a share verdict, a handshake failure, a message the crate refuses) is a `stratum` issue, even when it was found through these bindings. File it there and link it from here.

## Ponytail

If the plugin is not already installed into the coding agent harness, make sure to follow [Ponytail](https://ponytail.dev/) rules. But avoid installing it as a plugin, unless explicitly instructed to do so. This is only a repository-wide convention. Also avoid writing comments that reference "ponytail" in a compressed and implicit way, prefer explaining the actual rationale instead.
