# SHA-256 Candidate Verification in C

**C11 systems engineering · OpenSSL · bounded streaming input · automated reliability checks**

A compact native C program that verifies locally supplied synthetic or authorized candidate strings against a SHA-256 digest. The original UC San Diego CSE 29 assignment (Fall 2024) was refined in 2026 to demonstrate explicit input contracts, deterministic behavior, defensive error handling, and reproducible verification.

[![C build and tests](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/workflows/ci.yml/badge.svg)](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/workflows/ci.yml)
[![Toolchain review](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/workflows/toolchain-review.yml/badge.svg)](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/workflows/toolchain-review.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Explore the verification lab

![SHA-256 Verification Lab showing uppercase ASCII bytes, a 256-bit reference digest, and 126 differing bit positions relative to abc](docs/screenshots/digest-explorer.png)

[Complete desktop exhibit](docs/screenshots/desktop.png) · [Mobile exhibit](docs/screenshots/mobile.png) · [Architecture](docs/ARCHITECTURE.md) · [Maintenance](docs/MAINTENANCE.md)

The dependency-free exhibit uses five fixed educational messages to visualize UTF-8 bytes, hexadecimal digest groups, and bit differences. It is an educational companion, not a browser port of the C program: reference digests are precomputed, the browser calculates bit differences, and no arbitrary targets or candidate searches are available.

To open it locally, serve the repository over loopback using the Python standard library:

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

Visit `http://127.0.0.1:8000/lab/`. No build step, external assets, or application service is required. The exhibit is also suitable for offline use in a browser permitting local resources.

## Engineering at a glance

| 256-bit digest | 1,023-byte input bound | 86 original Python tests | C11 + OpenSSL |
| :--- | :--- | :--- | :--- |
| 32 bytes / 64 hexadecimal digits | Bounded memory per input line | 258 passing executions in historical CI | Explicit native input and failure handling |

- **Defensive input processing:** reject oversized lines, embedded NUL, malformed digests, and I/O failures; preserve empty and unterminated final candidates.
- **Byte-level correctness:** exact byte hashing, ASCII-only case handling, and terminal-safe escaped output.
- **Reliability:** injected cryptographic failure tests, sanitizer builds, Clang static analysis, serialized Make invocations, and atomic executable replacement.
- **Traceable toolchains:** pinned top-level Ubuntu packages, signed archive validation, runtime library ownership checks, and recorded package fingerprints.

![Architecture: bounded input, validation, native verification, OpenSSL SHA-256 comparison, and explicit outcome reporting](docs/architecture.svg)

## Build and run the native program

Supported environment: Linux, GNU Make, util-linux `flock`, GCC or Clang, OpenSSL development headers and libcrypto, and Python 3 for tests. Fault injection uses the GNU/ELF linker `--wrap` option. Hosted CI targets Ubuntu 24.04.

```sh
make
```

The native input contract requires exactly one 64-character ASCII hexadecimal digest argument and one candidate per standard-input line. For a fixed educational example, the digest of the message `abc` is:

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

The program accepts valid input, distinguishes a match from normal EOF without a match, and returns exit status 2 for malformed input or operational failures. See [architecture and input semantics](docs/ARCHITECTURE.md) for the complete contract. The browser exhibit's trailing-LF message illustrates raw SHA-256 message hashing; the native CLI treats LF as its line separator.

## Verify

```sh
make test
make analyze
make CC=clang SANITIZE=1 test
```

The original 86 Python tests and native unit/fault-injection suites remain intact. The exhibit adds independent fixed-vector and structural checks to the existing Python discovery path. Optional browser QA uses test-only Playwright and Chromium; see [maintenance](docs/MAINTENANCE.md).

**Historical native certification:** [run 43725455407](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/runs/43725455407) at [commit ee10cc9](https://github.com/ryanrowe2/pa2-hashing-and-passwords/commit/ee10cc9aae5ec5d628bec412c98d185ab12b8923) recorded 86/86 Python tests passing under GCC, Clang, and Clang with ASan/UBSan (258 executions), with C tests and the applicable analysis and provenance checks passing. [Toolchain review run 43725455453](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/runs/43725455453) also passed. These are baseline results; consult current Actions runs for later revisions.

## Computational model

For a candidate of length `n` bytes containing `a` ASCII alphabetic bytes, the original restricted model requires at most `1 + a` digest evaluations. Each evaluation processes the candidate bytes; worst-case hashing work is therefore O(n²). The fixed 1,023-byte input bound keeps working storage independent of stream length. The optional synthetic benchmark includes process startup and I/O and is not a portable performance claim.

## Repository map

| Path | Purpose |
| :--- | :--- |
| [`src/`](src/) and [`include/`](include/) | Native C implementation and public interface |
| [`lab/`](lab/) | Offline educational exhibit |
| [`tests/`](tests/) | Native regression suites and exhibit QA |
| [`ci/`](ci/) | Toolchain locks, provenance checks, and update policy |
| [`docs/`](docs/) | Architecture, maintenance, and authentic visual exhibits |
| [`SHA256SUMS`](SHA256SUMS) | Release content integrity manifest (excluding itself) |

## Provenance and responsible use

Original implementation: Ryan Rowe, UC San Diego CSE 29 PA2 (October 2024). The 2026 engineering refinement and educational presentation were AI-assisted under the repository owner's direction. The original academic history and [design responses](DESIGN.md) are retained; see [credits](CREDITS.md) for complete attribution. The [MIT License](LICENSE) applies to author-owned code and documentation, not third-party course material or OpenSSL.

This repository is an educational exercise for synthetic or authorized local input, not a production password-security system. The exhibit does not implement or expand candidate searching. Plain SHA-256 is not suitable for secure password storage; use a dedicated password-hashing algorithm such as Argon2id for real applications.
