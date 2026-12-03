#ifndef XWING_MLKEM768_H
#define XWING_MLKEM768_H

#include <stdint.h>

#define XW_MLKEM768_EK_BYTES   1184
#define XW_MLKEM768_DK_BYTES   2400
#define XW_MLKEM768_CT_BYTES   1088
#define XW_MLKEM768_SS_BYTES   32
#define XW_MLKEM768_SEED_BYTES 32

/*
 * NIST FIPS 203 §7.2 encapsulation key modulus check.
 * Returns 0 if every encoded coefficient is strictly < 3329, else -1.
 */
int xw_mlkem768_check_ek(const uint8_t ek[XW_MLKEM768_EK_BYTES]);

/*
 * NIST FIPS 203 §7.3 decapsulation key hash check: H(ek) == dk[2336..2368].
 * Returns 0 if valid, else -1.
 */
int xw_mlkem768_check_dk(const uint8_t dk[XW_MLKEM768_DK_BYTES]);

/* FIPS 203 Algorithm 16: ML-KEM.KeyGen_internal(d, z). */
void xw_mlkem768_keygen_internal(
    uint8_t ek[XW_MLKEM768_EK_BYTES],
    uint8_t dk[XW_MLKEM768_DK_BYTES],
    const uint8_t d[32],
    const uint8_t z[32]
);

/*
 * FIPS 203 Algorithm 17 + §7.2 check: ML-KEM.Encaps_internal(ek, m).
 * Returns 0 on valid ek, -1 if ek fails the FIPS 203 modulus check.
 */
int xw_mlkem768_encaps_internal(
    uint8_t ct[XW_MLKEM768_CT_BYTES],
    uint8_t ss[XW_MLKEM768_SS_BYTES],
    const uint8_t ek[XW_MLKEM768_EK_BYTES],
    const uint8_t m[32]
);

/*
 * FIPS 203 Algorithm 18 + §7.3 check: ML-KEM.Decaps_internal(dk, c).
 * Performs constant-time re-encryption and implicit rejection J(z || c)
 * on modified ciphertexts. Returns 0 on valid dk, -1 if dk fails check_dk.
 */
int xw_mlkem768_decaps_internal(
    uint8_t ss[XW_MLKEM768_SS_BYTES],
    const uint8_t ct[XW_MLKEM768_CT_BYTES],
    const uint8_t dk[XW_MLKEM768_DK_BYTES]
);

#endif /* XWING_MLKEM768_H */
