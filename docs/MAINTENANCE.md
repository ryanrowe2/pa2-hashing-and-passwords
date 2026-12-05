# Build and maintenance

## Native build

Use Linux with GNU Make, util-linux `flock`, a C11 compiler (GCC/Clang), OpenSSL headers and libcrypto, and Python 3. For the supported Ubuntu 24.04 hosted toolchain, see [`ci/TOOLCHAIN.md`](../ci/TOOLCHAIN.md) and [`ci/toolchain.lock`](../ci/toolchain.lock).

```sh
make clean && make test
make analyze
make CC=clang SANITIZE=1 test
make CC=gcc test
make bench
```

The optional benchmark measures sample inputs, including process startup and I/O.

Make tracks the selected compiler, preprocessor/compiler/linker flags, linked libraries, fault-injection `WRAP_SHA256` flag, and the Makefile. Executables are compiled to unique temporary files and atomically renamed only after a successful compile; failures clean temporary outputs and preserve previously valid executables. `.DELETE_ON_ERROR` guards failed targets. Independent Make processes are serialized using the persistent root-level `.pa2-build.lock` and `flock`, including tests and cleanup. The lock deliberately remains outside `build/`, and shared outputs represent the last completed configuration. The GNU/ELF `--wrap` fault-injection tests are Linux-specific.

`make -n` / `--just-print` and `make -q` / `--question` inspect without taking the lock or changing generated files. For a concrete up-to-date target, question mode returns 0; missing, stale, or differently configured outputs return 1. `make -t` / `--touch` is deliberately rejected because it could create invalid build artifacts. Read-only configuration comparison avoids forced-stamp false positives.

## CI and toolchain provenance

The required GCC and Clang quality jobs run on pull requests and main pushes; Clang additionally checks static analysis, configuration-aware recompilation, and ASan/UBSan. The checkout action is pinned to an immutable commit and workflow permissions are restricted. GCC also runs the toolchain update audit, and the standalone review runs on every PR, every main push, every Monday, and manual dispatch. Dependabot reviews GitHub Actions dependencies weekly.

CI verifies that all seven locked top-level Ubuntu packages are present in isolated signed Canonical archive indexes, then reinstalls exact versions even if already installed. Historical snapshot replay (`PA2_USE_SNAPSHOT=1`) has narrowly scoped availability fallback to signed current archives for qualifying HTTP 502/503/504 or bounded refresh timeout; signing, metadata, and installation failures fail closed. Advance lock versions and snapshot timestamp together through reviewed changes. The toolchain review detects newer packages; it is not itself a vulnerability scanner.

Both compiler jobs verify executable ownership and version, the actual resolved `libcrypto.so.3` path and runtime package, and record executable SHA-256 values and the sorted installed Debian package inventory with its fingerprint. These records identify the installed build environment. See [the full policy](../ci/TOOLCHAIN.md).

The original native baseline passed [native CI](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/runs/43725455407) and [toolchain review](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/runs/43725455453). For later revisions, see the [current Actions runs](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions). Ubuntu-specific tests require the Ubuntu archive keyring; on another Linux distribution, missing-keyring failures are environmental and must not be suppressed or reported as passed.

## Browser lab

Run the exhibit's four Python regression tests:

```sh
python3 -m unittest discover -s tests -p 'test_exhibit.py' -v
```

For browser testing, use Playwright with Chromium installed:

```sh
CHROMIUM=/usr/bin/chromium python3 tests/exhibit_browser.py
```

The harness checks all five messages at five viewport widths. It compares bytes and digests with Python's `hashlib`, checks bit counts, keyboard operation and horizontal overflow, and reports browser errors or external requests. Add `--screenshots docs/screenshots` to regenerate the images. The `--in-memory` option is available for environments that block loopback navigation.

### Screenshot record

Captured in Chromium 156.0.8078.4 from [source commit](https://github.com/ryanrowe2/pa2-hashing-and-passwords/commit/96c929da6e6b31a489996e6149488865706d84ba) ([capture run](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/runs/47492934268)). The browser harness rendered the local assets using its in-memory mode. All 25 message/viewport checks passed with no browser errors or external requests. The architecture SVG also rendered successfully.

| Screenshot | Dimensions | SHA-256 |
| --- | --- | --- |
| [desktop.png](screenshots/desktop.png) | 1440 × 1993 | `38c807e9c71b057f6cd56adeaeb011b475a20838ffee3328dbba48127e9088da` |
| [digest-explorer.png](screenshots/digest-explorer.png) | 1236 × 446 | `3919ea2e2de5cd31225b6b4f87847407043bd9a2d55cbbdae02bd4251fe5290b` |
| [mobile.png](screenshots/mobile.png) | 390 × 3407 | `841ca59878830a5fe10090d8cd97acab32db2983090282a1fc28a53ab9f98cc4` |

Browser evidence JSON SHA-256: `d3a8af7dc384bbd120893449085eed865eb2f548f192797b5b37b58669403670`.

The previous capture records, including dimensions, hashes and browser evidence, are retained in the [December 4 baseline](https://github.com/ryanrowe2/pa2-hashing-and-passwords/blob/77eb02abc56d302d506569d386c3b395a314e036/docs/MAINTENANCE.md#exhibit-verification).

## Release checks

`SHA256SUMS` lists every tracked candidate file except itself. Run `sha256sum -c SHA256SUMS` from the repository root to verify contents. The full Git tree (including the manifest) provides a separate identity.

The existing active [Protect main ruleset](https://github.com/ryanrowe2/pa2-hashing-and-passwords/rules/27086339) requires pull requests, strict up-to-date `quality (gcc)` and `quality (clang)` checks, and blocks force pushes and deletion. No bypass actors were present at the November/December 2026 baseline review. Preserve these controls, and recheck actual settings before publication. 

For the complete preceding README, see the [immutable baseline version](https://github.com/ryanrowe2/pa2-hashing-and-passwords/blob/ee10cc9aae5ec5d628bec412c98d185ab12b8923/README.md). Original history, [`DESIGN.md`](../DESIGN.md), [`CREDITS.md`](../CREDITS.md), and [`LICENSE`](../LICENSE) are retained.
