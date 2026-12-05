# SHA-256 Candidate Verification in C

A C program that compares candidate strings against a SHA-256 digest using OpenSSL. I originally developed it for UC San Diego's CSE 29 course in 2024 and revisited it in 2026 to improve input handling, build reliability and testing.

[![C build and tests](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/workflows/ci.yml/badge.svg)](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## SHA-256 digest explorer

SHA-256 maps a sequence of bytes to a 256-bit digest, usually written as 64 hexadecimal digits. A small change in the input can change many bits of the output.

![SHA-256 digest explorer comparing abc and ABC](docs/screenshots/digest-explorer.png)

The browser lab lets you compare five sample messages, see their UTF-8 bytes and count how many digest bits differ from `abc`. In the example above, changing `abc` to `ABC` changes 126 of the 256 bits.

[Desktop view](docs/screenshots/desktop.png) · [Mobile view](docs/screenshots/mobile.png)

Open the lab by running this command from the repository root:

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

Visit `http://127.0.0.1:8000/lab/`. The lab uses precomputed digests for its five examples and runs entirely in the browser.

## How the C program works

The program receives a target digest and reads candidate strings from standard input, one line at a time. It hashes each candidate with OpenSSL and compares the resulting 32 bytes with the target. It follows the original assignment's single-letter ASCII case-change rule.

![Native C verification architecture](docs/architecture.svg)

For example, the message `abc` consists of the bytes `61 62 63` in hexadecimal. SHA-256 produces this digest:

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

If those 32 digest bytes equal the supplied reference, the program reports a match.

The program stops at the first match. If it reaches the end of the input, it reports that no candidate matched.

## Build and run

Requirements: Linux, GNU Make, util-linux, a C11 compiler and OpenSSL development libraries.

```sh
make
```

The executable is `build/pwcrack`. It takes one 64-character hexadecimal digest argument and reads newline-separated candidate strings.

| Input | Handling |
| --- | --- |
| Up to 1,023 bytes | Process the line |
| 1,024 bytes or more | Report an error |
| Embedded NUL | Report an error |
| Empty or unterminated final line | Process the line |

Exit status 0 indicates a completed match or no-match result. Exit status 2 indicates an input or operational error.

[Architecture and input behavior](docs/ARCHITECTURE.md)

## Engineering design

- **Streaming input:** The program reads one line at a time, so memory use stays bounded as the input stream grows.
- **Byte handling:** The digest is parsed into 32 bytes. Hashing uses the original bytes, and displayed control characters are escaped.
- **Error handling:** Invalid input, failed SHA-256 calls and read/write errors produce diagnostics.
- **Build system:** Make tracks compiler and flag changes, serializes concurrent builds and replaces executables atomically.

For a line of length `n`, with `a` ASCII letters, the original assignment rule uses at most `1 + a` hash evaluations. Each evaluation takes O(n) work, giving O(n²) worst-case hashing work. The fixed line limit bounds working storage independently of the number of input lines.

## Testing

```sh
make test
make analyze
make CC=clang SANITIZE=1 test
```

The original 86 Python tests cover native behavior and tooling. Additional C unit tests, fault-injection tests and browser-lab checks cover the implementation and its presentation.

[Current CI](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions) · [Maintenance and test records](docs/MAINTENANCE.md) · [Toolchain](ci/TOOLCHAIN.md)

## Source files

| Path | Purpose |
| --- | --- |
| [src/](src/) | C implementation |
| [include/](include/) | C interface |
| [lab/](lab/) | Browser digest explorer |
| [tests/](tests/) | Regression tests |
| [ci/](ci/) | Build environment and toolchain checks |

## Project history

Original student implementation: Ryan Rowe, UC San Diego CSE 29, October 2024. The 2026 engineering and presentation revisions were AI-assisted under my direction.

This is a coursework-based exercise using local, authorized input. For password storage in real applications, use a dedicated password-hashing algorithm such as Argon2id.

[Original design responses](DESIGN.md) · [Credits](CREDITS.md) · [MIT license](LICENSE) · [Release checksums](SHA256SUMS)
