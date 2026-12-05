# Architecture

![C program flow](architecture.svg)

## Native implementation

| File | Responsibility |
| --- | --- |
| [main.c](../src/main.c) | Read the target digest and input lines. Report matches and errors. |
| [pwcrack.c](../src/pwcrack.c) | Parse hexadecimal digests and compare candidate hashes using OpenSSL. |
| [pwcrack.h](../include/pwcrack.h) | Define the C interface and maximum input length. |

The target is supplied as 64 hexadecimal characters. Parsing converts each pair of digits into one byte, producing a 32-byte reference digest. OpenSSL computes a SHA-256 digest from the candidate's original bytes. The comparison uses `CRYPTO_memcmp`.

The original coursework's rule compares the supplied string and allows one ASCII letter case change. If no match is found, the program continues reading lines. A match ends the program.

## Input and output

- Each line may contain up to 1,023 bytes. The line buffer holds those bytes plus a terminating NUL.
- LF separates lines. CR remains part of the input, including on a CRLF line.
- Empty lines and a final line without LF are valid.
- An embedded NUL or oversized line produces an error before the partial input is processed.
- Output escapes backslashes as `\\` and control or non-ASCII bytes as `\xHH`. Hashing uses the bytes themselves.

A match and ordinary end of input both return exit status 0, with different output messages. Invalid arguments, input/output errors and cryptographic failures return 2. The program handles broken output pipes as errors.

## Cost of the algorithm

For a line containing `n` bytes and `a` ASCII letters, the coursework rule requires at most `1 + a` digest evaluations. A hash evaluation processes the line in O(n) time. Since `a ≤ n`, the worst-case hashing work is O(n²).

The program reuses its fixed-size line buffer and digest storage. Memory use stays bounded even when the input contains many lines.

## Browser digest explorer

The lab displays five sample messages and their reference SHA-256 digests. Python's `hashlib` independently checks the stored values during testing.

The input panel shows the UTF-8 bytes. For instance, `é` occupies two bytes, C3 A9. The output panel groups the 64 hexadecimal digits into eight blocks. To compare two digests, the JavaScript counts the set bits in their XOR. Selecting `ABC` gives 126 differing bits relative to `abc`.

The newline example includes LF in the hashed message. The native C program instead uses LF as the line separator.

The lab uses precomputed digests rather than running the native executable. HTML, CSS and JavaScript are served locally. The selector works with a keyboard, and the page announces changes for screen readers.

[Build instructions and validation](MAINTENANCE.md) · [Credits and academic history](../CREDITS.md)
