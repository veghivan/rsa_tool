# RSA Tool (`rsa_tool`)

An asymmetric, RSA-based file encryption and key generation utility written in C.

The application supports block-based encryption and decryption of arbitrary files (text or binary) of any size. It provides both an interactive terminal menu (TTY) and a scriptable command-line interface (CLI) with optional `stdout` piping.

## Features

* **RSA Keypair Generation:** Supports even key sizes between 16 and 1024 bits using the Miller–Rabin primality test and the Extended Euclidean Algorithm.
* **Arbitrary File Encryption & Decryption:** Binary file I/O (`"rb"` / `"wb"`) with dynamic singly linked-list block management (`encrypted_block`), preserving `0x00` bytes and partial trailing blocks bit-for-bit.
* **Dual Operation Modes:**
  * Interactive TTY menu when launched without arguments.
  * Scriptable CLI mode (`-g`, `-e`, `-d` flags with `stdout` support).
* **Memory Safety & Code Quality:** Integrated with `debugmalloc` (0-byte memory leaks), clean compilation under `-Wall -Wextra -Werror`, and verified with `cppcheck` and SonarCloud.

## Requirements

* C compiler (`gcc` or `clang`)
* **Meson** and **Ninja** (recommended build system)
* Optional (for testing and static analysis): `bash`, `cppcheck`

## Building

### 1. Meson + Ninja (Recommended)

Due to software-based big-integer arithmetic, using the `debugoptimized` (`-O2 -g`) or `release` build type is strongly recommended:

```bash
git clone https://github.com/veghivan/rsa_tool.git
cd rsa_tool

meson setup build --buildtype=debugoptimized
meson compile -C build
```

The compiled binary will be located at `./build/rsa_tool`.

### 2. Direct Compilation with `gcc` (Without Meson)

```bash
gcc -Wall -Wextra -Werror -O2 -I include src/*.c -o rsa_tool
```

## Usage

### Interactive Mode (TTY Menu)

Launch the program without arguments to open the interactive menu:

```bash
./build/rsa_tool
```

Available menu options:

1. Generate new keypair (defaults: `1024` bits, `rsa.pub`, `rsa.priv`)
2. Encrypt file
3. Decrypt file
4. Exit

*(During interactive prompts, pressing `Enter` without typing accepts the default value shown in square brackets.)*

### Command-Line Interface (CLI) Mode

On error, the program writes a descriptive message to `stderr` and exits with a non-zero status code (`EXIT_FAILURE`).

#### Key Generation (`-g`)

```bash
# Default: 1024-bit keypair -> rsa.pub and rsa.priv
./build/rsa_tool -g

# Custom key filenames (1024-bit)
./build/rsa_tool -g my_key.pub my_key.priv

# Custom key filenames and bit length (e.g., 128-bit for quick testing)
./build/rsa_tool -g rsa.pub rsa.priv 128
```

> **Performance Note:** This tool uses the software-based `tiny-bignum-c` library (extended to 2048-bit internal arrays to prevent overflow during modular exponentiation). Consequently, generating a full **1024-bit** keypair (finding two 512-bit primes) can take several minutes. Since key generation is a one-time operation, this is expected behavior; for rapid testing and demonstrations, 64–256-bit keys are recommended.

#### Encryption (`-e`)

```bash
# Output to file
./build/rsa_tool -e rsa.pub input.txt secret.enc

# Output to stdout (pipeable)
./build/rsa_tool -e rsa.pub input.txt > secret.enc
```

#### Decryption (`-d`)

```bash
# Output to file
./build/rsa_tool -d rsa.priv secret.enc decrypted.txt

# Output to stdout
./build/rsa_tool -d rsa.priv secret.enc
```

## File Formats

### Key Files (`.pub`, `.priv`)

Plain-text, two-line files storing big integers in hexadecimal format:

* **Public Key (`.pub`):** Line 1 is the modulus ($n$), Line 2 is the public exponent ($e$).
* **Private Key (`.priv`):** Line 1 is the modulus ($n$), Line 2 is the private exponent ($d$).

### Encrypted File (`.enc`)

A custom line-delimited hexadecimal format:

* **Line 1:** Exact byte size of the original input file (ensuring accurate reconstruction of partial final blocks and leading `0x00` bytes).
* **Lines 2..N:** Encrypted data blocks ($c \equiv m^e \pmod n$) serialized as hexadecimal `bignum` strings.

Hexadecimal serialization ensures platform and endianness independence while allowing encrypted output to be safely written to `stdout` without corrupting terminal sessions.

## Testing & Static Analysis

### Automated End-to-End Test Suite

The `tests/test.sh` script verifies 6 scenarios (128-bit key generation, text files, binary files with `0x00` bytes, 0-byte empty files, `stdout` piping, and error handling) using `diff` and `debugmalloc`:

```bash
chmod +x tests/test.sh
./tests/test.sh
```

### Static Analysis (`cppcheck`)

Run strict static analysis on the project sources (excluding third-party `bn.c` and BME's `debugmalloc.h`):

```bash
cppcheck --enable=all --error-exitcode=1 \
  --suppress=missingIncludeSystem \
  --suppress=unmatchedSuppression \
  --suppress=normalCheckLevelMaxBranches \
  "--suppress=*:include/debugmalloc.h" \
  -I include -i src/bn.c src/
```

## Project Structure

```text
rsa_tool/
├── include/
│   ├── bn.h            # tiny-bignum-c header (BN_ARRAY_SIZE extended to 2048-bit)
│   ├── debugmalloc.h   # BME InfoC memory leak detector
│   ├── file_io.h       # Key I/O and linked-list file encryption/decryption
│   ├── menu.h          # Interactive TTY menu interface
│   └── rsa.h           # RSA data structures and cryptographic primitives
├── src/
│   ├── bn.c            # tiny-bignum-c implementation
│   ├── file_io.c       # File handling, .enc serialization, and linked-list logic
│   ├── main.c          # Entry point and CLI argument parser (-g, -e, -d)
│   ├── menu.c          # Interactive menu implementation
│   └── rsa.c           # Prime generation, Miller–Rabin, modular inverse, rsa_pow_mod
├── tests/
│   └── test.sh         # Automated end-to-end test script
├── meson.build         # Meson build configuration
└── sonar-project.properties
```

## Author & License

* **Author:** veghivan
* **Third-Party Components:** `tiny-bignum-c`, BME InfoC `debugmalloc.h`
* **License:** See the `LICENSE` file for details.