# Architecture and computational contract

![Native verification pipeline: bounded line reader, input validation, restricted verification core, OpenSSL digest comparison, and outcome handling](architecture.svg)

## Native C implementation

| Layer | Source | Responsibility |
| --- | --- | --- |
| Input boundary | `src/main.c` | Validate arguments; stream bounded input lines; reject malformed input and report failures. |
| Core interface | `include/pwcrack.h` | Declare the maximum candidate length and explicit verification contract. |
| Verification | `src/pwcrack.c` | Parse the digest, compare using OpenSSL, apply the original restricted candidate rule, and restore the candidate on failure. |
| Cryptography | OpenSSL `libcrypto` | SHA-256 computation and `CRYPTO_memcmp`. |
| Reporting | `src/main.c` | Distinguish normal match/no-match output from operational errors; escape unsafe terminal bytes. |

### Input and output contract

The CLI accepts exactly one argument containing 64 ASCII hexadecimal characters (upper- or lowercase), and reads one candidate per standard-input line. Only LF is removed as the line separator; CR in CRLF remains an input byte. Empty candidates and an unterminated final line are valid. Candidate length is limited to **1,023 bytes**, not Unicode characters. The CLI rejects an embedded NUL immediately or an oversized line at byte 1,024, rather than verifying a truncated fragment. The public C verification interface also enforces the size bound.

The original candidate rule checks the exact candidate and at most one ASCII letter case change per candidate; it neither combines multiple changes nor alters non-ASCII bytes. Match and ordinary EOF without a match both return exit status 0, with different output messages. Invalid arguments, input or output I/O failure, or SHA-256 failure return 2 and a diagnostic. Output escapes backslash as `\\` and control or non-ASCII bytes as uppercase `\xHH`; the original bytes, not their escaped display, are hashed. Broken output pipes on POSIX are handled as errors.

### Computational reasoning

With `n` input bytes and `a` ASCII alphabetic bytes, the original model requires at most `1 + a` digest evaluations. The time to hash a candidate is linear in its byte length, giving worst-case O(n²) hashing work. The implementation retains only a bounded candidate buffer, digest storage, and constant-size state; memory is independent of the number of lines in the stream. This statement uses the fixed application input bound, not a claim that SHA-256 hashes messages of arbitrary length in constant space or time.

## Educational browser exhibit

The separate `lab/` directory contains semantic HTML, responsive CSS, a fixed dataset, and a small JavaScript presentation layer. The data comprises SHA-256 reference digests of five public noncredential messages, checked independently by Python `hashlib`. The browser displays the UTF-8 byte sequence and eight groups of eight hexadecimal digits. Bit difference from `abc` is the population count of the XOR of the two 256-bit digest values. These observations illustrate digest representation; five examples are not statistical evidence of cryptographic security.

**The lab does not run C, WebAssembly, OpenSSL, candidate search, or arbitrary digest matching.** For the trailing-LF example, all four bytes are part of the raw message; in the native CLI, LF is a line separator and is not part of a candidate. Input-contract cards and historical test results describe the native implementation, not browser execution.

The lab uses no network APIs, telemetry, external fonts, application framework, or runtime package dependency. The native select control, visible focus indicators, status announcements, text labels, and responsive layout support keyboard and assistive-technology use. The SVG has a text alternative and description; this document also presents the same pipeline in text.

## Evidence and provenance

The original native implementation and its 86 Python tests are unchanged from the protected baseline at `ee10cc9aae5ec5d628bec412c98d185ab12b8923`. The visual exhibits are real Chromium renderings of the local HTML/CSS/JavaScript assets. The fixed-vector and responsive browser evidence is not a claim of native execution in the browser. The historical coursework and credits remain in their original files and Git history. The 2026 exhibit and accompanying documentation were AI-assisted under the repository owner's direction and are provided under the existing MIT license for author-owned material.
