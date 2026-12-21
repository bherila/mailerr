# Development

## Building

Needs a current stable Rust toolchain and a C compiler.

```sh
cargo build --release
```

## Tests

```sh
cargo test                            # messages, queue, configuration, signatures
cargo build && python3 tests/e2e.py   # the real binary with a scripted relay
```

The end-to-end tests need Python 3.11 or later and `openssl`. They cover greylisting, temporary and
final refusals, relay outages, TLS, received mail with real signatures and a scripted DNS server,
bounces, misuse by strangers, and killing the server at each step. Name a scenario to run it
alone: `python3 tests/e2e.py killed_at_random`.

Killing the process does not test a power cut: what the process wrote stays in the operating
system's cache. For that, mailerr relies on SQLite's `synchronous = FULL` and on a disk that does
what it says.

## Continuous integration

`.github/workflows/ci.yml` runs on every pull request and on `main`: formatting, lints with
warnings as errors, unit tests, and the end-to-end tests on static x86-64 and ARM64 binaries. It
also installs the service as [Operations](operations.md) says and starts it under systemd
(`tests/service.sh`, which changes the machine it runs on).

## Releases

Set `version` in `Cargo.toml`, then push a matching tag such as `v0.1.0`.
`.github/workflows/release.yml` builds and tests the static binaries, and publishes them with
SHA-256 checksums.
