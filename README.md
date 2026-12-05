# SHA-256 Candidate Verification in C

Explore how SHA-256 turns bytes into a 256-bit digital fingerprint, then examine a native C program that uses OpenSSL to compare a message with a reference digest.

[![C build and tests](https://github.com/ryanrowe2/sha256-candidate-verification/actions/workflows/ci.yml/badge.svg)](https://github.com/ryanrowe2/sha256-candidate-verification/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## 1. Digest explorer

![SHA-256 digest explorer showing two digests and their differing bits](docs/screenshots/digest-explorer.png)

The browser lab compares six fixed messages with the reference message `abc`. The byte display, side-by-side digests and 256-bit grid reveal how small changes alter the result.

[Full desktop view](docs/screenshots/desktop.png) · [Mobile view](docs/screenshots/mobile.png)

From the repository root:

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

Open `http://127.0.0.1:8000/lab/`. The browser uses stored SHA-256 example values; the native executable uses OpenSSL to compute hashes.

## 2. Understanding SHA-256

A digest is a fixed-length representation of a message. The same bytes produce the same digest; changing the bytes can alter many output bits.

| Quantity | SHA-256 |
| --- | --- |
| Digest | 256 bits = 32 bytes = 64 hexadecimal digits |
| Compression block | 512 bits |
| Working state | Eight 32-bit words |
| Compression rounds | 64 per block |

For `abc`, SHA-256 appends a 1 bit, zeros and a 64-bit representation of the original bit length (24). The padded message occupies one block. The compression function expands that block into 64 words and mixes them with the working state using rotations, Boolean functions and addition modulo 2³². The final state forms the digest. OpenSSL supplies the cryptographic implementation.

## 3. Worked example: one bit changes

| Message | UTF-8 bytes | SHA-256 digest |
| --- | --- | --- |
| `abc` | `61 62 63` | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| `abb` | `61 62 62` | `715edf8ba8729420cd4d1ce85ed61954a9f531f8c548df728c407effe839296d` |

The final input byte changes from binary `01100011` to `01100010`: just one bit. The digests differ at 124 of 256 positions (48.4%). The lab counts these positions by XORing the two digests and counting the 1 bits. This illustrates the avalanche effect.

The C program performs a byte-for-byte equality comparison against a reference digest. An identical digest matches; a differing digest does not.

## 4. Native C implementation

The executable accepts a 64-character hexadecimal reference digest and reads newline-separated input from standard input. It parses the reference once, hashes each valid line with OpenSSL and compares the resulting 32 bytes using `CRYPTO_memcmp`. Its existing comparison rule checks the original input and single ASCII case changes. Processing stops at a match or at end of input.

## 5. Architecture

![Native C digest comparison and program responsibilities](docs/architecture.svg)

[Architecture and input behavior](docs/ARCHITECTURE.md)

## 6. Engineering decisions

| Decision | Reason |
| --- | --- |
| Bounded line buffer | Storage does not grow with the number of input lines. |
| Explicit byte length | The bytes being hashed are the bytes read. |
| Hexadecimal parsing | Reject malformed reference digests before processing input. |
| Escaped output | Terminal control bytes are displayed as text. |
| Explicit error paths | Read, write and cryptographic failures are reported. |
| Configuration-aware builds | Compiler and flag changes trigger rebuilds; successful builds replace executables atomically. |

## 7. Computational complexity

For an input of n bytes containing a ASCII letters, the existing comparison rule performs at most 1 + a digest evaluations. Each evaluation processes n bytes in O(n) time; since a ≤ n, worst-case hashing work per line is O(n²). The fixed line limit bounds storage.

## 8. Build and run

Requirements: Linux, GNU Make, util-linux, a C11 compiler and OpenSSL development libraries.

```sh
make
```

The executable is `build/pwcrack`. It takes a 64-character hexadecimal digest argument and reads lines from standard input. Lines of up to 1,023 bytes are accepted. LF separates lines, embedded NUL and oversized lines are errors, and a final line without LF is valid. Exit status 0 means a completed match/no-match result; status 2 indicates an error.

## 9. Testing

```sh
make test
make analyze
make CC=clang SANITIZE=1 test
```

The tests cover digest parsing, input boundaries, native results, cryptographic failure handling, build configuration and the browser's educational examples.

[Current CI](https://github.com/ryanrowe2/sha256-candidate-verification/actions) · [Maintenance](docs/MAINTENANCE.md) · [Toolchain](ci/TOOLCHAIN.md)

## 10. Source and documentation

| Path | Purpose |
| --- | --- |
| [src/](src/) | Native C implementation |
| [include/](include/) | C interface |
| [lab/](lab/) | Browser digest explorer |
| [tests/](tests/) | Regression and browser tests |
| [ci/](ci/) | Build environment and toolchain |

[Credits](CREDITS.md) · [MIT license](LICENSE) · [Release checksums](SHA256SUMS)
