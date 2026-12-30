<!-- omit in toc -->
# Contributing to Stratum V2 UniFFI

First off, thanks for taking the time to contribute! ❤️

All types of contributions are encouraged and valued. See the [Table of Contents](#table-of-contents) for different ways to help and details about how this project handles them. Please make sure to read the relevant section before making your contribution. It will make it a lot easier for us maintainers and smooth out the experience for all involved. The community looks forward to your contributions. 🎉

> And if you like the project, but just don't have time to contribute, that's fine. There are other easy ways to support the project and show your appreciation, which we would also be very happy about:
> - Star the project
> - Tweet about it
> - Refer this project in your project's readme
> - Mention the project at local meetups and tell your friends/colleagues

<!-- omit in toc -->
## Table of Contents

- [I Have a Question](#i-have-a-question)
- [What Should I Know Before I Get Started](#what-should-i-know-before-i-get-started)
  - [Important Resources About SRI](#important-resources-about-sri)
  - [Project Communications](#project-communications)
- [I Want To Contribute](#i-want-to-contribute)
  - [Project Structure](#project-structure)
  - [Contribution workflow](#contribution-workflow)
  - [Dependencies on the `stratum` crates](#dependencies-on-the-stratum-crates)
  - [Your First Code Contribution](#your-first-code-contribution)


## I Have a Question

> If you want to ask a question, we assume that you have read the documentation available at [stratumprotocol.org/docs](https://stratumprotocol.org).

Best way to ask a question is to hop onto our community [Discord](https://discord.com/invite/fsEW23wFYs). Two most suitable places to post a question are:
- #newbies-qs and
- #dev, for technical questions, suitable for developers building on top of SRI, or contributing to it.

If you then still feel the need to ask a question and need clarification, we recommend the following:

- Open an [Issue](https://github.com/stratum-mining/sv2-uniffi/issues/new).
- Provide as much context as you can about what you're running into.

We will then take care of the issue as soon as possible.

## What Should I Know Before I Get Started

### Important Resources About SRI

In order to have a better overview about what SRI covers, have a look at the following resources before getting started with contributions.

  - Stratum V2 Protocol [Specifications](https://github.com/stratum-mining/sv2-spec).
    - Studying SV2 specs can take some time and requires effort, but it's the best way to properly understand what SV2 is about and how it's composed.
  - SRI [Getting-started](https://stratumprotocol.org/getting-started/) guide.
    - This can be explored in the meantime of SV2 protocol study, so that it can help getting a general overview about SV2. Moreover, it's the best way to really understand how the broader SRI project is built on.
  - Main [SRI Repository](https://github.com/stratum-mining/stratum).
    - This is the core Stratum V2 Reference Implementation containing the protocol libraries these bindings wrap.
  - Stratum V2 [Master Degree Thesis](https://github.com/GitGab19/Stratum-V2-Master-Degree-Thesis) (by [@gitgab19](https://github.com/GitGab19/)).
    - This resource can be useful to get some knowledge about Bitcoin mining, pooled mining protocols history, and Stratum V2.
  - Stratum V2 Explained - [Videos Playlist](https://www.youtube.com/playlist?list=PLZXAi8dsUIn0GmElOcmqUtgA5psfFIZoO) (by [@plebhash](https://github.com/plebhash)).
    - This is a series of videos explaining Stratum V2 in depth, which cover the aforementioned topics.

### Project Communications

Most project communications happen in our [Discord](https://discord.gg/fsEW23wFYs) server. Communications related to general development typically happen under [dev](https://discord.com/channels/950687892169195530/958814900770205739) channel.

Discussion about specific codebase work happens in GitHub [issues](https://github.com/stratum-mining/sv2-uniffi/issues/) and on [pull requests](https://github.com/stratum-mining/sv2-uniffi/pulls/). For protocol-level discussions, see the main [SRI repository](https://github.com/stratum-mining/stratum).

Our dev calls are scheduled every Tuesday at 16:00 UTC. You can see them in the sidebar under Events on Discord and subscribe to them to be notified.

## I Want To Contribute
> When contributing to this project, you must agree that you have authored 100% of the content, that you have the necessary rights to the content and that the content you contribute may be provided under the project license.

### Project Structure
This repository is part of the broader SRI ecosystem. You can contribute to different aspects of Stratum V2:
  - [Stratum V2 UniFFI](https://github.com/stratum-mining/sv2-uniffi) (this repository)
    - Bindings to the SRI crates for the languages UniFFI supports: Python, C++ and Go.
  - [Stratum V2 FFI](https://github.com/stratum-mining/sv2-ffi)
    - C bindings to the SRI crates: a hand-written C API with its header generated by cbindgen.
  - [Stratum V2 Reference Implementation](https://github.com/stratum-mining/stratum)
    - This repo contains the core SV2 protocol implementation, libraries, and primitives written in Rust. Everything these bindings expose is implemented there.
  - [Stratum V2 Applications](https://github.com/stratum-mining/sv2-apps)
    - The pool, the translator proxy and the Job Declaration applications, built on the same crates as these bindings.
  - [Stratum V2 Interoperability Tests](https://github.com/stratum-mining/interoperability-tests-sv2)
    - Checks a running Stratum V2 server against the specification.
  - [Stratum V2 Specifications](https://github.com/stratum-mining/sv2-spec)
    - This repo contains the entire SV2 protocol specifications.
  - [SRI website - stratumprotocol.org](https://github.com/stratum-mining/stratumprotocol.org)
    - This repo manages our website, containing docs, specs, and getting-started guides.

### Contribution workflow

The SRI project follows an open contributor model, where anyone is welcome to contribute through reviews, documentation, testing, and patches. Follow these steps to contribute:

1. **Fork the Repository**

2. **Create a Branch**

3. **Make Your Changes**

    These guidelines should be kept in mind:
    - The bindings forward to the `stratum` crates. A change that would reimplement what a crate does, or decide something about the protocol the crate does not, belongs in `stratum`; open the issue there and let this repository follow the next release.
    - When touching Rust code, make sure the changes have corresponding Rustdocs. Be concise and avoid unnecessary verbosity. The documentation of an exported item is for the programmer calling it from another language, so write it for them.
    - When a change touches an exported type or function, update the tests and examples of every supported language with it. The generated bindings are ignored by git and must not be committed.
    - When adding or modifying features, check whether some corresponding documentation on .md files needs to be updated accordingly.
    - Make sure to run `cargo test`, `cargo clippy`, and `cargo fmt` on your changes, as CI does, and to generate the bindings and run the tests of each language, following [python/README.md](python/README.md), [cpp/README.md](cpp/README.md) and [go/README.md](go/README.md).
    - API coverage: run `scripts/api-coverage.sh`, as CI does (it needs a nightly toolchain, for rustdoc's JSON). The bindings cover the whole public API of the crates they expose, and [api-coverage.txt](api-coverage.txt) has a line for every public item of those crates: a new public item needs its line there, with the exported names it is reached through or the reason it is left out, or the check fails.

4. **Commit Your Changes**

    These guidelines should be kept in mind:
    - Progressive commit history, with clear separation of concerns.
    - Avoid individual commits that address specific review findings, which breaks commit history cohesion. Always fold review findings into the original commit.
    - Commit messages should provide a clear and concise explanation of the solution's rationale.
    - If the specific commit closes some specific github issue, include the issue URL in the commit message.
    - If possible, sign your commits with your GPG key.
    - Writing style: [chris.beams.io/posts/git-commit](https://chris.beams.io/posts/git-commit/)
    - Structure: [conventionalcommits.org](https://www.conventionalcommits.org/)

5. **Submit a Pull Request**

    Once you're satisfied with your changes, submit a pull request to this repository. Provide a clear and concise description of the changes you've made. If your pull request addresses an existing issue, reference the issue number in the description. Every PR must be opened against the `main` branch.

6. **Review and Iterate**

7. **Merge and Close**

    Once your pull request has been approved and all discussions have been resolved, a project maintainer will merge your changes into the `main` branch. Your contribution will then be officially part of the project. The pull request will be closed, marking the completion of your contribution.

### Dependencies on the `stratum` crates

This repository depends on the `stratum` crates as published on crates.io, never on a git revision: what a Python, C++ or Go program gets is what SRI released. Bumping them is its own PR, with the wrappers, tests and examples updated in the same PR, since a new major version of a message or channel crate usually changes the types or functions the bindings expose.

The types and functions exported through UniFFI are the public API of this repository. A renamed field, a removed enum variant or a changed function signature is a breaking change for every program written against the bindings, even when nothing changes on the wire, and the version of the library must say so. The PR that changes the version adds a row for it to the [table of releases](README.md#releases), with the `stratum` release its crates come from and, once there is one, the `sv2-apps` release built on the same crates. The folders [BUILDING_APPS.md](BUILDING_APPS.md) names have to exist in that release.

### Your First Code Contribution
>In order to contribute, a basic learning about git and github is needed. If you're not familiar with them, have a look at https://docs.github.com/en/get-started/start-your-journey/git-and-github-learning-resources to dig into and learn how to use them.

Unsure where to begin contributing? You can start by looking through `good first issue` and `help wanted` issues:

* [Good first issue](https://github.com/stratum-mining/sv2-uniffi/issues?q=is%3Aopen+is%3Aissue+label%3A%22good+first+issue%22) are issues which should only require a few lines of code, and a test or two.
* [Help wanted](https://github.com/stratum-mining/sv2-uniffi/issues?q=is%3Aopen+is%3Aissue+label%3A%22help+wanted%22) - issues which should be a bit more involved than `good first issue` issues.

For protocol-level contributions, also check the main SRI repository:
* [SRI Good first issue](https://github.com/stratum-mining/stratum/issues?q=is%3Aopen+is%3Aissue+label%3A%22good+first+issue%22)
* [SRI Help wanted](https://github.com/stratum-mining/stratum/issues?q=is%3Aopen+is%3Aissue+label%3A%22help+wanted%22)

Another way to better understand where to focus your contribution is by looking at our roadmap: https://github.com/orgs/stratum-mining/projects/5
