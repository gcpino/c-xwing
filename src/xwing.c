#include "xwing/xwing.h"
#include "xwing/ct.h"
#include "xwing/fips202.h"

/* ASCII "\./" + "/^\" -> 0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c */
static const uint8_t XWING_LABEL[6] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

static void xwing_combiner(
    uint8_t ss[32],
    const uint8_t ss_m[32],
    const uint8_t ss_x[32],
    const uint8_t ct_x[32],
    const uint8_t pk_x[32]
) {
    xw_keccak_ctx_t ctx;
    xw_keccak_init(&ctx, XW_SHA3_256_RATE);
    xw_keccak_absorb(&ctx, ss_m, 32);
    xw_keccak_absorb(&ctx, ss_x, 32);
    xw_keccak_absorb(&ctx, ct_x, 32);
    xw_keccak_absorb(&ctx, pk_x, 32);
    xw_keccak_absorb(&ctx, XWING_LABEL, sizeof(XWING_LABEL));
    xw_keccak_finalize(&ctx, 0x06);
    xw_keccak_squeeze(&ctx, ss, 32);
    xw_secure_zero(&ctx, sizeof(ctx));
}

void xw_expand_sk(xw_expanded_sk_t *esk, uint8_t pk_out[XW_PK_BYTES], const uint8_t sk[XW_SK_BYTES]) {
    uint8_t expanded[96];
    uint8_t pk_m_local[XW_MLKEM768_EK_BYTES];
    uint8_t *pk_m = pk_out ? pk_out : pk_m_local;

    xw_shake256(expanded, sizeof(expanded), sk, XW_SK_BYTES);
    xw_mlkem768_keygen_internal(pk_m, esk->sk_m, expanded, expanded + 32);
    for (int i = 0; i < 32; i++) {
        esk->sk_x[i] = expanded[64 + i];
    }
    xw_x25519_base(esk->pk_x, esk->sk_x);

    if (pk_out) {
        for (int i = 0; i < 32; i++) {
            pk_out[XW_MLKEM768_EK_BYTES + i] = esk->pk_x[i];
        }
    }

    xw_secure_zero(expanded, sizeof(expanded));
    xw_secure_zero(pk_m_local, sizeof(pk_m_local));
}

void xw_keygen_derand(uint8_t pk[XW_PK_BYTES], uint8_t sk[XW_SK_BYTES], const uint8_t seed[XW_SEED_BYTES]) {
    xw_expanded_sk_t esk;
    for (int i = 0; i < XW_SK_BYTES; i++) {
        sk[i] = seed[i];
    }
    xw_expand_sk(&esk, pk, seed);
    xw_secure_zero(&esk, sizeof(esk));
}

int xw_encaps_derand(
    uint8_t ct[XW_CT_BYTES],
    uint8_t ss[XW_SS_BYTES],
    const uint8_t pk[XW_PK_BYTES],
    const uint8_t eseed[XW_ESEED_BYTES]
) {
    const uint8_t *pk_m = pk;
    const uint8_t *pk_x = pk + XW_MLKEM768_EK_BYTES;
    const uint8_t *m_m  = eseed;
    const uint8_t *ek_x = eseed + 32;

    uint8_t ss_m[32];
    uint8_t ss_x[32];
    uint8_t *ct_m = ct;
    uint8_t *ct_x = ct + XW_MLKEM768_CT_BYTES;

    if (xw_mlkem768_encaps_internal(ct_m, ss_m, pk_m, m_m) != 0) {
        xw_secure_zero(ss_m, sizeof(ss_m));
        return -1;
    }

    xw_x25519_base(ct_x, ek_x);
    xw_x25519(ss_x, ek_x, pk_x);
    xwing_combiner(ss, ss_m, ss_x, ct_x, pk_x);

    xw_secure_zero(ss_m, sizeof(ss_m));
    xw_secure_zero(ss_x, sizeof(ss_x));
    return 0;
}

int xw_decaps_expanded(uint8_t ss[XW_SS_BYTES], const uint8_t ct[XW_CT_BYTES], const xw_expanded_sk_t *esk) {
    const uint8_t *ct_m = ct;
    const uint8_t *ct_x = ct + XW_MLKEM768_CT_BYTES;
    uint8_t ss_m[32];
    uint8_t ss_x[32];

    if (xw_mlkem768_decaps_internal(ss_m, ct_m, esk->sk_m) != 0) {
        xw_secure_zero(ss_m, sizeof(ss_m));
        return -1;
    }
    xw_x25519(ss_x, esk->sk_x, ct_x);
    xwing_combiner(ss, ss_m, ss_x, ct_x, esk->pk_x);

    xw_secure_zero(ss_m, sizeof(ss_m));
    xw_secure_zero(ss_x, sizeof(ss_x));
    return 0;
}

int xw_decaps(uint8_t ss[XW_SS_BYTES], const uint8_t ct[XW_CT_BYTES], const uint8_t sk[XW_SK_BYTES]) {
    xw_expanded_sk_t esk;
    xw_expand_sk(&esk, NULL, sk);
    int rc = xw_decaps_expanded(ss, ct, &esk);
    xw_secure_zero(&esk, sizeof(esk));
    return rc;
}

/* --- Crypto-Agility Vtables --- */

static void vt_mlkem_keygen(uint8_t *pk, uint8_t *sk, const uint8_t *seed64) {
    xw_mlkem768_keygen_internal(pk, sk, seed64, seed64 + 32);
}

static void vt_x25519_keygen(uint8_t *pk, uint8_t *sk, const uint8_t *seed32) {
    for (int i = 0; i < 32; i++) {
        sk[i] = seed32[i];
    }
    xw_x25519_base(pk, sk);
}

static int vt_x25519_encaps(uint8_t *ct, uint8_t ss[32], const uint8_t *pk, const uint8_t *eseed32) {
    uint8_t dh[32];
    xw_x25519_base(ct, eseed32);
    xw_x25519(dh, eseed32, pk);

    xw_keccak_ctx_t ctx;
    xw_keccak_init(&ctx, XW_SHA3_256_RATE);
    xw_keccak_absorb(&ctx, dh, 32);
    xw_keccak_absorb(&ctx, ct, 32);
    xw_keccak_absorb(&ctx, pk, 32);
    xw_keccak_finalize(&ctx, 0x06);
    xw_keccak_squeeze(&ctx, ss, 32);

    xw_secure_zero(dh, sizeof(dh));
    xw_secure_zero(&ctx, sizeof(ctx));
    return 0;
}

static int vt_x25519_decaps(uint8_t ss[32], const uint8_t *ct, const uint8_t *sk) {
    uint8_t pk[32];
    uint8_t dh[32];
    xw_x25519_base(pk, sk);
    xw_x25519(dh, sk, ct);

    xw_keccak_ctx_t ctx;
    xw_keccak_init(&ctx, XW_SHA3_256_RATE);
    xw_keccak_absorb(&ctx, dh, 32);
    xw_keccak_absorb(&ctx, ct, 32);
    xw_keccak_absorb(&ctx, pk, 32);
    xw_keccak_finalize(&ctx, 0x06);
    xw_keccak_squeeze(&ctx, ss, 32);

    xw_secure_zero(dh, sizeof(dh));
    xw_secure_zero(&ctx, sizeof(ctx));
    return 0;
}

const xw_kem_vtable_t *xw_kem_xwing(void) {
    static const xw_kem_vtable_t VT = {
        .name              = "X-Wing (ML-KEM-768 + X25519)",
        .pk_bytes          = XW_PK_BYTES,
        .sk_bytes          = XW_SK_BYTES,
        .ct_bytes          = XW_CT_BYTES,
        .keygen_seed_bytes = XW_SEED_BYTES,
        .encaps_seed_bytes = XW_ESEED_BYTES,
        .keygen_derand     = xw_keygen_derand,
        .encaps_derand     = xw_encaps_derand,
        .decaps            = xw_decaps
    };
    return &VT;
}

const xw_kem_vtable_t *xw_kem_mlkem768(void) {
    static const xw_kem_vtable_t VT = {
        .name              = "ML-KEM-768 (FIPS 203)",
        .pk_bytes          = XW_MLKEM768_EK_BYTES,
        .sk_bytes          = XW_MLKEM768_DK_BYTES,
        .ct_bytes          = XW_MLKEM768_CT_BYTES,
        .keygen_seed_bytes = 64,
        .encaps_seed_bytes = 32,
        .keygen_derand     = vt_mlkem_keygen,
        .encaps_derand     = xw_mlkem768_encaps_internal,
        .decaps            = xw_mlkem768_decaps_internal
    };
    return &VT;
}

const xw_kem_vtable_t *xw_kem_x25519(void) {
    static const xw_kem_vtable_t VT = {
        .name              = "X25519-SHA3 (Classical)",
        .pk_bytes          = 32,
        .sk_bytes          = 32,
        .ct_bytes          = 32,
        .keygen_seed_bytes = 32,
        .encaps_seed_bytes = 32,
        .keygen_derand     = vt_x25519_keygen,
        .encaps_derand     = vt_x25519_encaps,
        .decaps            = vt_x25519_decaps
    };
    return &VT;
}
