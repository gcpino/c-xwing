#include <stdio.h>
#include <string.h>

#include "xwing/ct.h"
#include "xwing/fips202.h"
#include "xwing/mlkem768.h"
#include "xwing/x25519.h"
#include "xwing/xwing.h"
#include "kat_vectors.h"

static int test_fips202(void) {
    /* NIST FIPS 202 SHA3-256("abc") */
    static const uint8_t EXP_SHA3_ABC[32] = {
        0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2,
        0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd,
        0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b,
        0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32
    };
    /* NIST FIPS 202 SHAKE256("", 32) */
    static const uint8_t EXP_SHAKE256_EMPTY[32] = {
        0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13,
        0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e, 0xeb, 0x24,
        0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82,
        0xb5, 0x0c, 0x27, 0x64, 0x6e, 0xd5, 0x76, 0x2f
    };

    uint8_t out[32];
    xw_sha3_256(out, (const uint8_t *)"abc", 3);
    if (memcmp(out, EXP_SHA3_ABC, 32) != 0) return -1;

    xw_shake256(out, 32, (const uint8_t *)"", 0);
    if (memcmp(out, EXP_SHAKE256_EMPTY, 32) != 0) return -2;

    /* Multi-block streaming absorb/squeeze parity check (500 bytes > rate) */
    uint8_t msg[500];
    for (int i = 0; i < 500; i++) msg[i] = (uint8_t)(i * 37 + 11);

    uint8_t oneshot[300], streamed[300];
    xw_shake128(oneshot, sizeof(oneshot), msg, sizeof(msg));

    xw_keccak_ctx_t ctx;
    xw_keccak_init(&ctx, XW_SHAKE128_RATE);
    xw_keccak_absorb(&ctx, msg, 173);
    xw_keccak_absorb(&ctx, msg + 173, 327);
    xw_keccak_finalize(&ctx, 0x1F);
    xw_keccak_squeeze(&ctx, streamed, 111);
    xw_keccak_squeeze(&ctx, streamed + 111, 189);
    if (memcmp(oneshot, streamed, sizeof(oneshot)) != 0) return -3;

    printf("[PASS] test_fips202: NIST SHA3-256, SHAKE256, and streaming XOF verified\n");
    return 0;
}

static int test_x25519(void) {
    /* RFC 7748 Section 5.2 test vector 1 */
    static const uint8_t SCALAR1[32] = {
        0xa5, 0x46, 0xe3, 0x6b, 0xf0, 0x52, 0x7c, 0x9d,
        0x3b, 0x16, 0x15, 0x4b, 0x82, 0x46, 0x5e, 0xdd,
        0x62, 0x14, 0x4c, 0x0a, 0xc1, 0xfc, 0x5a, 0x18,
        0x50, 0x6a, 0x22, 0x44, 0xba, 0x44, 0x9a, 0xc4
    };
    static const uint8_t U1[32] = {
        0xe6, 0xdb, 0x68, 0x67, 0x58, 0x30, 0x30, 0xdb,
        0x35, 0x94, 0xc1, 0xa4, 0x24, 0xb1, 0x5f, 0x7c,
        0x72, 0x66, 0x24, 0xec, 0x26, 0xb3, 0x35, 0x3b,
        0x10, 0xa9, 0x03, 0xa6, 0xd0, 0xab, 0x1c, 0x4c
    };
    static const uint8_t EXP1[32] = {
        0xc3, 0xda, 0x55, 0x37, 0x9d, 0xe9, 0xc6, 0x90,
        0x8e, 0x94, 0xea, 0x4d, 0xf2, 0x8d, 0x08, 0x4f,
        0x32, 0xec, 0xcf, 0x03, 0x49, 0x1c, 0x71, 0xf7,
        0x54, 0xb4, 0x07, 0x55, 0x77, 0xa2, 0x85, 0x52
    };
    /* RFC 7748 Section 6.1 1000-iteration Monte Carlo vector */
    static const uint8_t EXP_1000[32] = {
        0x68, 0x4c, 0xf5, 0x9b, 0xa8, 0x33, 0x09, 0x55,
        0x28, 0x00, 0xef, 0x56, 0x6f, 0x2f, 0x4d, 0x3c,
        0x1c, 0x38, 0x87, 0xc4, 0x93, 0x60, 0xe3, 0x87,
        0x5f, 0x2e, 0xb9, 0x4d, 0x99, 0x53, 0x2c, 0x51
    };

    uint8_t out[32];
    xw_x25519(out, SCALAR1, U1);
    if (memcmp(out, EXP1, 32) != 0) return -1;

    uint8_t k[32] = {9}, u[32] = {9}, tmp[32];
    for (int iter = 0; iter < 1000; iter++) {
        xw_x25519(tmp, k, u);
        memcpy(u, k, 32);
        memcpy(k, tmp, 32);
    }
    if (memcmp(k, EXP_1000, 32) != 0) return -2;

    printf("[PASS] test_x25519:  RFC 7748 Sec 5.2 & 1,000-iter Monte Carlo verified\n");
    return 0;
}

static int test_mlkem768_acvp(void) {
    uint8_t ek[XW_MLKEM768_EK_BYTES];
    uint8_t dk[XW_MLKEM768_DK_BYTES];
    uint8_t ct[XW_MLKEM768_CT_BYTES];
    uint8_t ss[XW_MLKEM768_SS_BYTES];

    /* 1. NIST ACVP KeyGen */
    for (size_t i = 0; i < 2; i++) {
        xw_mlkem768_keygen_internal(ek, dk, KAT_MLKEM_KEYGEN[i].d, KAT_MLKEM_KEYGEN[i].z);
        if (memcmp(ek, KAT_MLKEM_KEYGEN[i].ek, sizeof(ek)) != 0) return -1;
        if (memcmp(dk, KAT_MLKEM_KEYGEN[i].dk, sizeof(dk)) != 0) return -2;
    }

    /* 2. NIST ACVP Encaps */
    for (size_t i = 0; i < 2; i++) {
        if (xw_mlkem768_encaps_internal(ct, ss, KAT_MLKEM_ENCAPS[i].ek, KAT_MLKEM_ENCAPS[i].m) != 0)
            return -3;
        if (memcmp(ct, KAT_MLKEM_ENCAPS[i].ct, sizeof(ct)) != 0) return -4;
        if (memcmp(ss, KAT_MLKEM_ENCAPS[i].ss, sizeof(ss)) != 0) return -5;
    }

    /* 3. NIST ACVP Decaps (valid + modified-ciphertext implicit rejection) */
    for (size_t i = 0; i < 4; i++) {
        if (xw_mlkem768_decaps_internal(ss, KAT_MLKEM_DECAPS[i].ct, KAT_MLKEM_DECAPS[i].dk) != 0)
            return -6;
        if (memcmp(ss, KAT_MLKEM_DECAPS[i].ss, sizeof(ss)) != 0) return -7;
    }

    /* 4. NIST ACVP FIPS 203 Sec 7.2 & 7.3 input validation checks */
    for (size_t i = 0; i < 3; i++) {
        int rc = xw_mlkem768_check_ek(KAT_MLKEM_EK_CHECK[i].ek);
        int ok = (rc == 0) ? 1 : 0;
        if (ok != KAT_MLKEM_EK_CHECK[i].expected_ok) return -8;
    }
    for (size_t i = 0; i < 3; i++) {
        int rc = xw_mlkem768_check_dk(KAT_MLKEM_DK_CHECK[i].dk);
        int ok = (rc == 0) ? 1 : 0;
        if (ok != KAT_MLKEM_DK_CHECK[i].expected_ok) return -9;
    }

    printf("[PASS] test_mlkem:   NIST ACVP FIPS 203 KeyGen, Encaps, Decaps, Implicit-Reject & KeyCheck\n");
    return 0;
}

static int test_xwing_ietf(void) {
    uint8_t pk[XW_PK_BYTES];
    uint8_t sk[XW_SK_BYTES];
    uint8_t ct[XW_CT_BYTES];
    uint8_t ss_enc[XW_SS_BYTES];
    uint8_t ss_dec[XW_SS_BYTES];
    uint8_t ss_exp[XW_SS_BYTES];
    xw_expanded_sk_t esk;

    for (size_t i = 0; i < 3; i++) {
        xw_keygen_derand(pk, sk, KAT_XWING[i].seed);
        if (memcmp(pk, KAT_XWING[i].pk, XW_PK_BYTES) != 0) return -1;

        if (xw_encaps_derand(ct, ss_enc, pk, KAT_XWING[i].eseed) != 0) return -2;
        if (memcmp(ct, KAT_XWING[i].ct, XW_CT_BYTES) != 0) return -3;
        if (memcmp(ss_enc, KAT_XWING[i].ss, XW_SS_BYTES) != 0) return -4;

        if (xw_decaps(ss_dec, ct, sk) != 0) return -5;
        if (memcmp(ss_dec, KAT_XWING[i].ss, XW_SS_BYTES) != 0) return -6;

        xw_expand_sk(&esk, NULL, sk);
        if (xw_decaps_expanded(ss_exp, ct, &esk) != 0) return -7;
        if (memcmp(ss_exp, KAT_XWING[i].ss, XW_SS_BYTES) != 0) return -8;

        /* Hybrid defense-in-depth: corrupting either component must randomize ss */
        uint8_t bad_ct[XW_CT_BYTES];
        uint8_t ss_bad_pq[32], ss_bad_cl[32];

        memcpy(bad_ct, ct, XW_CT_BYTES);
        bad_ct[0] ^= 0x01; /* flip bit in ML-KEM-768 ct_M */
        if (xw_decaps(ss_bad_pq, bad_ct, sk) != 0) return -9;
        if (memcmp(ss_bad_pq, ss_enc, 32) == 0) return -10;

        memcpy(bad_ct, ct, XW_CT_BYTES);
        bad_ct[XW_MLKEM768_CT_BYTES + 3] ^= 0x01; /* flip bit in X25519 ct_X */
        if (xw_decaps(ss_bad_cl, bad_ct, sk) != 0) return -11;
        if (memcmp(ss_bad_cl, ss_enc, 32) == 0) return -12;
    }

    printf("[PASS] test_xwing:   IETF CFRG X-Wing (3/3 KATs) + hybrid tamper independence\n");
    return 0;
}

static int test_agility_vtables(void) {
    const xw_kem_vtable_t *kems[3] = {
        xw_kem_xwing(),
        xw_kem_mlkem768(),
        xw_kem_x25519()
    };

    uint8_t seed[XW_KEM_MAX_SEED_BYTES];
    uint8_t eseed[XW_KEM_MAX_ESEED_BYTES];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(0x42u + i);
    for (size_t i = 0; i < sizeof(eseed); i++) eseed[i] = (uint8_t)(0x99u + 3u * i);

    uint8_t pk[XW_KEM_MAX_PK_BYTES];
    uint8_t sk[XW_KEM_MAX_SK_BYTES];
    uint8_t ct[XW_KEM_MAX_CT_BYTES];
    uint8_t ss_a[32], ss_b[32];

    for (size_t k = 0; k < 3; k++) {
        const xw_kem_vtable_t *vt = kems[k];
        vt->keygen_derand(pk, sk, seed);
        if (vt->encaps_derand(ct, ss_a, pk, eseed) != 0) return -1;
        if (vt->decaps(ss_b, ct, sk) != 0) return -2;
        if (memcmp(ss_a, ss_b, 32) != 0) return -3;
    }

    printf("[PASS] test_vtable:  Crypto-agile dispatch verified across X-Wing, ML-KEM-768, X25519\n");
    return 0;
}

int main(void) {
    int rc;
    if ((rc = test_fips202()) != 0)         { fprintf(stderr, "FAIL test_fips202 (%d)\n", rc); return 1; }
    if ((rc = test_x25519()) != 0)          { fprintf(stderr, "FAIL test_x25519 (%d)\n", rc); return 1; }
    if ((rc = test_mlkem768_acvp()) != 0)   { fprintf(stderr, "FAIL test_mlkem768 (%d)\n", rc); return 1; }
    if ((rc = test_xwing_ietf()) != 0)      { fprintf(stderr, "FAIL test_xwing (%d)\n", rc); return 1; }
    if ((rc = test_agility_vtables()) != 0) { fprintf(stderr, "FAIL test_vtable (%d)\n", rc); return 1; }

    printf("ALL KAT & PROTOCOL GATES PASSED\n");
    return 0;
}
