# Build, maintenance and evidence policy

## Native build

Use Linux with GNU Make, util-linux `flock`, a C11 compiler (GCC/Clang), OpenSSL headers and libcrypto, and Python 3. For the supported Ubuntu 24.04 hosted toolchain, see [`ci/TOOLCHAIN.md`](../ci/TOOLCHAIN.md) and [`ci/toolchain.lock`](../ci/toolchain.lock).

```sh
make clean && make test
make analyze
make CC=clang SANITIZE=1 test
make CC=gcc test
make bench
```

The optional benchmark uses synthetic data and includes process startup and I/O. It is not a portable throughput claim.

Make tracks the selected compiler, preprocessor/compiler/linker flags, linked libraries, fault-injection `WRAP_SHA256` flag, and the Makefile. Executables are compiled to unique temporary files and atomically renamed only after a successful compile; failures clean temporary outputs and preserve previously valid executables. `.DELETE_ON_ERROR` guards failed targets. Independent Make processes are serialized using the persistent root-level `.pa2-build.lock` and `flock`, including tests and cleanup. The lock deliberately remains outside `build/`, and shared outputs represent the last completed configuration. The GNU/ELF `--wrap` fault-injection tests are Linux-specific.

`make -n` / `--just-print` and `make -q` / `--question` inspect without taking the lock or changing generated files. For a concrete up-to-date target, question mode returns 0; missing, stale, or differently configured outputs return 1. `make -t` / `--touch` is deliberately rejected because it could create invalid build artifacts. Read-only configuration comparison avoids forced-stamp false positives.

## CI and toolchain provenance

The required GCC and Clang quality jobs run on pull requests and main pushes; Clang additionally checks static analysis, configuration-aware recompilation, and ASan/UBSan. The checkout action is pinned to an immutable commit and workflow permissions are restricted. GCC also runs the toolchain update audit, and the standalone review runs on every PR, every main push, every Monday, and manual dispatch. Dependabot reviews GitHub Actions dependencies weekly.

CI verifies that all seven locked top-level Ubuntu packages are present in isolated signed Canonical archive indexes, then reinstalls exact versions even if already installed. Historical snapshot replay (`PA2_USE_SNAPSHOT=1`) has narrowly scoped availability fallback to signed current archives for qualifying HTTP 502/503/504 or bounded refresh timeout; signing, metadata, and installation failures fail closed. Advance lock versions and snapshot timestamp together through reviewed changes. The toolchain review detects newer packages; it is not itself a vulnerability scanner.

Both compiler jobs verify executable ownership and version, the actual resolved `libcrypto.so.3` path and runtime package, and record executable SHA-256 values and the sorted installed Debian package inventory with its fingerprint. This is traceable environment provenance, not a guarantee of hermetic reproduction. See [the full policy](../ci/TOOLCHAIN.md).

The historical baseline has successful [native CI](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/runs/43725455407) and [toolchain review](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/runs/43725455453). For changes, inspect the actual new required checks and do not assume a historical green run certifies the new revision. Ubuntu-specific tests require the Ubuntu archive keyring; on another Linux distribution, missing-keyring failures are environmental and must not be suppressed or reported as passed.

## Exhibit verification

The standard Python tests discover `tests/test_exhibit.py` along with the 86 original tests. Run just the exhibit's offline checks with:

```sh
python3 -m unittest discover -s tests -p 'test_exhibit.py' -v
```

For optional browser QA, use an existing Playwright installation and Chromium executable; these are test-only dependencies, not required to open the lab:

```sh
CHROMIUM=/usr/bin/chromium python3 tests/exhibit_browser.py
```

The browser harness starts a loopback server, checks all five fixed messages at five viewport widths, verifies byte strings and digests against Python `hashlib`, tests bit-difference values, checks keyboard selection and horizontal overflow, and rejects browser errors or external requests. Pass `--screenshots docs/screenshots` to regenerate the three screenshot exhibits. Where managed browser policy disallows local URL navigation, `--in-memory` renders the same source assets with hash-allowlisted inline resources. The original screenshots were obtained using in-memory mode. The December 4, 2026 presentation revision was captured over loopback HTTP in Chromium 156.0.8078.4 from source commit `b5b5bfa275eae04c55c04b24669e1d09e43f355c` ([capture run 47465383435](https://github.com/ryanrowe2/pa2-hashing-and-passwords/actions/runs/47465383435)). The temporary test server returned HTTP 204 for Chromium's automatically requested, absent favicon; the browser harness and all other HTTP responses and assertions were unchanged. All 25 message/viewport checks passed, with no browser errors or external requests.

| Screenshot | Dimensions | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| [Desktop](screenshots/desktop.png) | 1440 × 2109 | 557,719 | `e0114d18482f4bc1aba9569a0e0086eecf84cfe1278bd858f090a8565d3f7c82` |
| [Digest explorer](screenshots/digest-explorer.png) | 1236 × 508 | 99,809 | `e3c237c94cd1cdffa8b7f49cae830e9ceed23ffcf25f708f64faed73e971af47` |
| [Mobile](screenshots/mobile.png) | 390 × 3800 | 375,973 | `fffbdd0d9226566804d21ea3ea5c8ea75b42f6d73b03b094f040542047c06867` |

The capture archive (artifact 15908846517) has SHA-256 `44d446d249ce868196de5563c8feb85697adf8b633254a83557a7ed271b40a91`. Its browser evidence JSON has SHA-256 `b40ccb288f93ae775ce63076422e913eaea8fc97fcff917fa5a198b0efc126ad`. All three PNGs were visually reviewed and independently matched to their recorded SHA-256 and Git blob identities. The original capture record is retained in the preceding Git revision.

## Release integrity and repository settings

`SHA256SUMS` lists every tracked candidate file except itself. Run `sha256sum -c SHA256SUMS` from the repository root to verify contents. The full Git tree (including the manifest) provides a separate identity.

The existing active [Protect main ruleset](https://github.com/ryanrowe2/pa2-hashing-and-passwords/rules/27086339) requires pull requests, strict up-to-date `quality (gcc)` and `quality (clang)` checks, and blocks force pushes and deletion. No bypass actors were present at the November/December 2026 baseline review. Preserve these controls, and recheck actual settings before publication. The description/topics remain unchanged. A second non-author approval can be considered only if an independent maintainer is available and the owner approves any settings change.

For the complete preceding README, see the [immutable baseline version](https://github.com/ryanrowe2/pa2-hashing-and-passwords/blob/ee10cc9aae5ec5d628bec412c98d185ab12b8923/README.md). Original history, [`DESIGN.md`](../DESIGN.md), [`CREDITS.md`](../CREDITS.md), and [`LICENSE`](../LICENSE) are retained.
