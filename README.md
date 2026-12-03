# c-xwing

Freestanding C11 implementation of the **X-Wing** hybrid post-quantum
Key Encapsulation Mechanism (`ML-KEM-768 + X25519`), together with standalone
NIST **FIPS 203 ML-KEM-768**, **RFC 7748 X25519**, and **FIPS 202 SHA-3 / SHAKE**.

Zero external dependencies, zero dynamic memory allocation (`malloc`/`free`),
and constant-time secret paths.

## Overview

X-Wing (`draft-connolly-cfrg-xwing-kem`) combines lattice-based **ML-KEM-768**
with elliptic-curve **X25519** through a SHA3-256 combiner:

```text
ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || "\./" || "/^\")
```

If either component remains secure, the derived 32-byte shared secret remains
indistinguishable from random. A uniform `xw_kem_vtable_t` interface is also
provided so callers can swap between `X-Wing`, standalone `ML-KEM-768`, and
`X25519-SHA3` without changing handshake logic or buffer layouts.

## Build & Verify

With GNU `make` (Linux / macOS):

```sh
make              # builds build/libxwing.a, tests, benchmark, and demo
make test         # NIST FIPS 202, RFC 7748, NIST ACVP FIPS 203, IETF X-Wing KATs
make ct-check     # Welch's t-test (dudect) constant-time timing check
make symbol-check # verifies zero heap or OS symbols in build/libxwing.a
make bench        # cycle and latency benchmark
make demo         # crypto-agile key establishment example
```

Or on any platform (including Windows with `zig cc`, `clang`, or `gcc`):

```sh
python build.py
python build.py bench
```

## Usage

```c
#include "xwing/xwing.h"

uint8_t seed[XW_SEED_BYTES];   /* 32 B CSPRNG seed from caller */
uint8_t eseed[XW_ESEED_BYTES]; /* 64 B ephemeral randomness from caller */

uint8_t pk[XW_PK_BYTES];       /* 1216 B */
uint8_t sk[XW_SK_BYTES];       /*   32 B compact seed */
uint8_t ct[XW_CT_BYTES];       /* 1120 B */
uint8_t ss_enc[XW_SS_BYTES];   /*   32 B */
uint8_t ss_dec[XW_SS_BYTES];   /*   32 B */

xw_keygen_derand(pk, sk, seed);

if (xw_encaps_derand(ct, ss_enc, pk, eseed) != 0) {
    /* invalid ML-KEM encapsulation key (FIPS 203 Sec 7.2) */
}

/* Repeated decapsulation can pre-expand sk once into xw_expanded_sk_t (2464 B) */
xw_expanded_sk_t esk;
xw_expand_sk(&esk, NULL, sk);
xw_decaps_expanded(ss_dec, ct, &esk);
```

## Verification

Tested against official standard vectors and timing checks:

- **FIPS 202:** NIST SHA3-256 / SHAKE256 vectors + multi-block streaming XOF parity.
- **RFC 7748:** Section 5.2 scalar multiplication + Section 6.1 1,000-iteration ladder.
- **NIST ACVP FIPS 203 (`ML-KEM-768`):** official `keyGen`, `encapsulation`,
  `decapsulation` (both valid ciphertexts and modified-ciphertext implicit
  rejection `J(z || c)`), `encapsulationKeyCheck` (coefficients `>= 3329`), and
  `decapsulationKeyCheck` (corrupted `H(ek)`).
- **IETF CFRG X-Wing:** all 3 vectors from `draft-connolly-cfrg-xwing-kem`
  plus independent `ct_M` / `ct_X` tamper tests.
- **Constant-time (`dudect`):** cropped Welch's two-sample *t*-test over 40,000
  hardware `RDTSC` trials (`|t| <= 4.5` threshold) comparing valid vs rejected
  ciphertexts in `xw_decaps_expanded` (`|t| = 0.25`) and fixed vs random scalars
  in `xw_x25519` (`|t| = 0.95`).
- **Freestanding portability:** library sources compile cleanly with
  `-ffreestanding -std=c11 -Wall -Wextra -Werror -Wpedantic` across
  `x86_64-linux-gnu`, `x86_64-windows-gnu`, and 32-bit `ARM Cortex-M4`.

## Benchmark

x86_64, Clang `-O3`, portable C11 (no AVX2/NEON intrinsics). Median of 2,000 runs:

```text
Scheme / Operation          |  pk (B) |  ct (B) |  sk (B) |  Cycles  |  us/op
----------------------------+---------+---------+---------+----------+------
X25519         KeyGen       |      32 |      32 |      32 |    84628 |  34.9
X25519         Encaps       |      32 |      32 |      32 |   170950 |  71.8
ML-KEM-768     KeyGen       |    1184 |    1088 |    2400 |   114977 |  47.9
ML-KEM-768     Encaps       |    1184 |    1088 |    2400 |   132866 |  55.1
ML-KEM-768     Decaps       |    1184 |    1088 |    2400 |   171625 |  73.3
X-Wing         KeyGen       |    1216 |    1120 |      32 |   201750 |  84.2
X-Wing         Encaps       |    1216 |    1120 |      32 |   305008 | 126.0
X-Wing (esk)   Decaps       |    1216 |    1120 |    2464 |   258186 | 109.4
```

## Design notes

- **Sans-RNG / Sans-IO:** the library never touches OS entropy (`/dev/urandom`,
  `BCryptGenRandom`), clocks, or heap allocators. Callers pass explicit seeds
  (`seed`, `eseed`), making every operation deterministic and testable.
- **Division-free ring arithmetic:** reductions modulo `q = 3329` and polynomial
  compression (`d = 1, 4, 10`) use 40-bit Barrett multiplication and compiler
  barrier masks (`xw_ct_barrier_u32`), avoiding variable-latency integer
  division instructions (`div`/`idiv`).
- **5-limb radix-2^51 Curve25519:** field multiplication uses 128-bit products on
  64-bit targets with an automatic pure-C11 32x32->64 fallback on 32-bit MCUs,
  plus a 254-squaring / 11-multiplication addition chain for inversion.
- **Compact vs cached secret key:** X-Wing stores a 32-byte seed `sk`. Callers
  doing single-shot decapsulation can pass `sk` directly (`xw_decaps`); servers
  handling many handshakes can expand once into `xw_expanded_sk_t` (2,464 B) and
  call `xw_decaps_expanded`.

## Limitations

- Portable C11 only: no AVX2 4-way Keccak or SIMD NTT kernels yet. Hardware-tuned
  assembly (e.g. `libcrux` / `pqclean` AVX2) is ~4-6x faster on modern x86_64.
- Implements `ML-KEM-768` (NIST security category 3, the parameter set mandated
  by X-Wing). `ML-KEM-512` and `ML-KEM-1024` are not included.
- Callers are responsible for supplying cryptographically strong random seeds
  from the platform CSPRNG or hardware TRNG.

## Layout

- `include/xwing/` — public C11 headers (`xwing.h`, `mlkem768.h`, `x25519.h`, `fips202.h`, `ct.h`)
- `src/` — freestanding implementations (~930 LOC total)
- `tests/` — NIST/IETF KAT suite (`test_kat.c`), `dudect` harness (`test_ct_dudect.c`), benchmark (`bench.c`)
- `examples/` — crypto-agile session key derivation (`hybrid_handshake.c`)

## License

MIT.
