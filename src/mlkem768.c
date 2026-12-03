#include "xwing/mlkem768.h"
#include "xwing/ct.h"
#include "xwing/fips202.h"

#define MLKEM_K   3
#define MLKEM_N   256
#define MLKEM_Q   3329u
#define BARRETT_M 330282856ULL /* floor(2^40 / 3329) */

typedef struct {
    uint16_t c[MLKEM_N];
} poly_t;

/* FIPS 203 Appendix A: ZETAS[i] = 17^BitRev7(i) mod 3329 */
static const uint16_t ZETAS[128] = {
       1, 1729, 2580, 3289, 2642,  630, 1897,  848,
    1062, 1919,  193,  797, 2786, 3260,  569, 1746,
     296, 2447, 1339, 1476, 3046,   56, 2240, 1333,
    1426, 2094,  535, 2882, 2393, 2879, 1974,  821,
     289,  331, 3253, 1756, 1197, 2304, 2277, 2055,
     650, 1977, 2513,  632, 2865,   33, 1320, 1915,
    2319, 1435,  807,  452, 1438, 2868, 1534, 2402,
    2647, 2617, 1481,  648, 2474, 3110, 1227,  910,
      17, 2761,  583, 2649, 1637,  723, 2288, 1100,
    1409, 2662, 3281,  233,  756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847,  952, 1461, 2687,
     939, 2308, 2437, 2388,  733, 2337,  268,  641,
    1584, 2298, 2037, 3220,  375, 2549, 2090, 1645,
    1063,  319, 2773,  757, 2099,  561, 2466, 2594,
    2804, 1092,  403, 1026, 1143, 2150, 2775,  886,
    1722, 1212, 1874, 1029, 2110, 2935,  885, 2154
};

static inline uint16_t reduce_u32(uint32_t x) {
    uint32_t q = (uint32_t)(((uint64_t)x * BARRETT_M) >> 40);
    uint32_t r = x - q * MLKEM_Q;
    r -= xw_ct_ge_u32(r, MLKEM_Q) & MLKEM_Q;
    return (uint16_t)r;
}

static inline uint16_t add_q(uint16_t a, uint16_t b) {
    uint32_t s = (uint32_t)a + (uint32_t)b;
    s -= xw_ct_ge_u32(s, MLKEM_Q) & MLKEM_Q;
    return (uint16_t)s;
}

static inline uint16_t sub_q(uint16_t a, uint16_t b) {
    uint32_t d = (uint32_t)a + MLKEM_Q - (uint32_t)b;
    d -= xw_ct_ge_u32(d, MLKEM_Q) & MLKEM_Q;
    return (uint16_t)d;
}

static inline uint16_t mul_q(uint16_t a, uint16_t b) {
    return reduce_u32((uint32_t)a * (uint32_t)b);
}

static inline uint16_t compress_coeff(uint16_t x, unsigned int d) {
    uint32_t num = ((uint32_t)x << d) + 1664u;
    uint32_t q = (uint32_t)(((uint64_t)num * BARRETT_M) >> 40);
    uint32_t r = num - q * MLKEM_Q;
    q += xw_ct_ge_u32(r, MLKEM_Q) & 1u;
    return (uint16_t)(q & ((1u << d) - 1u));
}

static inline uint16_t decompress_coeff(uint16_t y, unsigned int d) {
    return (uint16_t)(((uint32_t)y * MLKEM_Q + (1u << (d - 1u))) >> d);
}

/* FIPS 203 Algorithm 9: NTT */
static void poly_ntt(poly_t *f) {
    unsigned int idx = 1;
    for (unsigned int len = 128; len >= 2; len >>= 1) {
        for (unsigned int start = 0; start < 256; start += 2 * len) {
            uint16_t zeta = ZETAS[idx++];
            for (unsigned int j = start; j < start + len; j++) {
                uint16_t t = mul_q(zeta, f->c[j + len]);
                f->c[j + len] = sub_q(f->c[j], t);
                f->c[j]       = add_q(f->c[j], t);
            }
        }
    }
}

/* FIPS 203 Algorithm 10: NTT^-1 */
static void poly_invntt(poly_t *f) {
    unsigned int idx = 127;
    for (unsigned int len = 2; len <= 128; len <<= 1) {
        for (unsigned int start = 0; start < 256; start += 2 * len) {
            uint16_t zeta = ZETAS[idx--];
            for (unsigned int j = start; j < start + len; j++) {
                uint16_t t = f->c[j];
                f->c[j]       = add_q(t, f->c[j + len]);
                f->c[j + len] = mul_q(zeta, sub_q(f->c[j + len], t));
            }
        }
    }
    for (unsigned int j = 0; j < 256; j++) {
        f->c[j] = mul_q(f->c[j], 3303u); /* 128^-1 mod 3329 */
    }
}

/* FIPS 203 Algorithm 11 & 12: MultiplyNTTs + accumulate into acc */
static void poly_basemul_acc(poly_t *acc, const poly_t *a, const poly_t *b) {
    for (unsigned int i = 0; i < 128; i++) {
        uint16_t z = ZETAS[64u + (i >> 1)];
        uint16_t gamma = (i & 1u) ? (uint16_t)(MLKEM_Q - z) : z;
        uint16_t a0 = a->c[2u * i];
        uint16_t a1 = a->c[2u * i + 1u];
        uint16_t b0 = b->c[2u * i];
        uint16_t b1 = b->c[2u * i + 1u];

        uint16_t c0 = reduce_u32((uint32_t)a0 * b0 + (uint32_t)mul_q(a1, b1) * gamma);
        uint16_t c1 = reduce_u32((uint32_t)a0 * b1 + (uint32_t)a1 * b0);
        acc->c[2u * i]      = add_q(acc->c[2u * i], c0);
        acc->c[2u * i + 1u] = add_q(acc->c[2u * i + 1u], c1);
    }
}

/* FIPS 203 Algorithm 7: SampleNTT over public seed rho || j || i */
static void sample_ntt(poly_t *a, const uint8_t rho[32], uint8_t j, uint8_t i) {
    uint8_t ext[34];
    for (int k = 0; k < 32; k++) {
        ext[k] = rho[k];
    }
    ext[32] = j;
    ext[33] = i;

    xw_keccak_ctx_t xof;
    xw_keccak_init(&xof, XW_SHAKE128_RATE);
    xw_keccak_absorb(&xof, ext, 34);
    xw_keccak_finalize(&xof, 0x1F);

    unsigned int count = 0;
    uint8_t buf[3];
    while (count < 256) {
        xw_keccak_squeeze(&xof, buf, 3);
        uint16_t d1 = (uint16_t)buf[0] | (((uint16_t)buf[1] & 0x0fu) << 8);
        uint16_t d2 = ((uint16_t)buf[1] >> 4) | ((uint16_t)buf[2] << 4);
        if (d1 < MLKEM_Q) {
            a->c[count++] = d1;
        }
        if (d2 < MLKEM_Q && count < 256) {
            a->c[count++] = d2;
        }
    }
}

/* FIPS 203 Algorithm 8: constant-time SamplePolyCBD_2 viaPRF(sigma, nonce) */
static void sample_cbd2(poly_t *f, const uint8_t sigma[32], uint8_t nonce) {
    uint8_t ext[33];
    uint8_t buf[128];
    for (int i = 0; i < 32; i++) {
        ext[i] = sigma[i];
    }
    ext[32] = nonce;
    xw_shake256(buf, sizeof(buf), ext, sizeof(ext));

    for (unsigned int w = 0; w < 32; w++) {
        uint32_t t = (uint32_t)buf[4u * w]
                   | ((uint32_t)buf[4u * w + 1u] << 8)
                   | ((uint32_t)buf[4u * w + 2u] << 16)
                   | ((uint32_t)buf[4u * w + 3u] << 24);
        uint32_t d = (t & 0x55555555u) + ((t >> 1) & 0x55555555u);
        for (unsigned int k = 0; k < 8; k++) {
            uint16_t x = (uint16_t)((d >> (4u * k)) & 0x3u);
            uint16_t y = (uint16_t)((d >> (4u * k + 2u)) & 0x3u);
            f->c[8u * w + k] = sub_q(x, y);
        }
    }

    xw_secure_zero(ext, sizeof(ext));
    xw_secure_zero(buf, sizeof(buf));
}

/* Serialization: ByteEncode / ByteDecode for d in {1, 4, 10, 12} */
static void encode_12(uint8_t out[384], const poly_t *f) {
    for (unsigned int i = 0; i < 128; i++) {
        uint16_t a = f->c[2u * i];
        uint16_t b = f->c[2u * i + 1u];
        out[3u * i]      = (uint8_t)(a & 0xffu);
        out[3u * i + 1u] = (uint8_t)((a >> 8) | ((b & 0x0fu) << 4));
        out[3u * i + 2u] = (uint8_t)(b >> 4);
    }
}

static void decode_12(poly_t *f, const uint8_t in[384]) {
    for (unsigned int i = 0; i < 128; i++) {
        uint16_t d0 = (uint16_t)in[3u * i] | (((uint16_t)in[3u * i + 1u] & 0x0fu) << 8);
        uint16_t d1 = ((uint16_t)in[3u * i + 1u] >> 4) | ((uint16_t)in[3u * i + 2u] << 4);
        f->c[2u * i]      = reduce_u32(d0);
        f->c[2u * i + 1u] = reduce_u32(d1);
    }
}

static void compress_encode_10(uint8_t out[320], const poly_t *f) {
    for (unsigned int i = 0; i < 64; i++) {
        uint16_t t0 = compress_coeff(f->c[4u * i + 0u], 10);
        uint16_t t1 = compress_coeff(f->c[4u * i + 1u], 10);
        uint16_t t2 = compress_coeff(f->c[4u * i + 2u], 10);
        uint16_t t3 = compress_coeff(f->c[4u * i + 3u], 10);
        out[5u * i + 0u] = (uint8_t)(t0 & 0xffu);
        out[5u * i + 1u] = (uint8_t)((t0 >> 8) | ((t1 & 0x3fu) << 2));
        out[5u * i + 2u] = (uint8_t)((t1 >> 6) | ((t2 & 0x0fu) << 4));
        out[5u * i + 3u] = (uint8_t)((t2 >> 4) | ((t3 & 0x03u) << 6));
        out[5u * i + 4u] = (uint8_t)(t3 >> 2);
    }
}

static void decode_decompress_10(poly_t *f, const uint8_t in[320]) {
    for (unsigned int i = 0; i < 64; i++) {
        uint16_t t0 = (uint16_t)in[5u * i + 0u] | (((uint16_t)in[5u * i + 1u] & 0x03u) << 8);
        uint16_t t1 = ((uint16_t)in[5u * i + 1u] >> 2) | (((uint16_t)in[5u * i + 2u] & 0x0fu) << 6);
        uint16_t t2 = ((uint16_t)in[5u * i + 2u] >> 4) | (((uint16_t)in[5u * i + 3u] & 0x3fu) << 4);
        uint16_t t3 = ((uint16_t)in[5u * i + 3u] >> 6) | ((uint16_t)in[5u * i + 4u] << 2);
        f->c[4u * i + 0u] = decompress_coeff(t0, 10);
        f->c[4u * i + 1u] = decompress_coeff(t1, 10);
        f->c[4u * i + 2u] = decompress_coeff(t2, 10);
        f->c[4u * i + 3u] = decompress_coeff(t3, 10);
    }
}

static void compress_encode_4(uint8_t out[128], const poly_t *f) {
    for (unsigned int i = 0; i < 128; i++) {
        uint16_t t0 = compress_coeff(f->c[2u * i], 4);
        uint16_t t1 = compress_coeff(f->c[2u * i + 1u], 4);
        out[i] = (uint8_t)(t0 | (t1 << 4));
    }
}

static void decode_decompress_4(poly_t *f, const uint8_t in[128]) {
    for (unsigned int i = 0; i < 128; i++) {
        f->c[2u * i]      = decompress_coeff((uint16_t)(in[i] & 0x0fu), 4);
        f->c[2u * i + 1u] = decompress_coeff((uint16_t)(in[i] >> 4), 4);
    }
}

static void compress_encode_1(uint8_t out[32], const poly_t *f) {
    for (unsigned int i = 0; i < 32; i++) {
        uint8_t byte = 0;
        for (unsigned int j = 0; j < 8; j++) {
            byte |= (uint8_t)(compress_coeff(f->c[8u * i + j], 1) << j);
        }
        out[i] = byte;
    }
}

static void decode_decompress_1(poly_t *f, const uint8_t in[32]) {
    for (unsigned int i = 0; i < 32; i++) {
        for (unsigned int j = 0; j < 8; j++) {
            uint16_t bit = (uint16_t)((in[i] >> j) & 1u);
            f->c[8u * i + j] = decompress_coeff(bit, 1);
        }
    }
}

static void poly_zero(poly_t *p) {
    for (unsigned int i = 0; i < 256; i++) {
        p->c[i] = 0;
    }
}

/* K-PKE.KeyGen (FIPS 203 Algorithm 13) */
static void kpke_keygen(uint8_t ek[1184], uint8_t dk_pke[1152], const uint8_t d[32]) {
    uint8_t in[33];
    uint8_t g[64];
    for (int i = 0; i < 32; i++) {
        in[i] = d[i];
    }
    in[32] = MLKEM_K;
    xw_sha3_512(g, in, 33);

    const uint8_t *rho   = g;
    const uint8_t *sigma = g + 32;

    poly_t s[MLKEM_K], e[MLKEM_K], a_ij, t_i;
    for (uint8_t i = 0; i < MLKEM_K; i++) {
        sample_cbd2(&s[i], sigma, i);
        poly_ntt(&s[i]);
        sample_cbd2(&e[i], sigma, (uint8_t)(i + MLKEM_K));
        poly_ntt(&e[i]);
        encode_12(dk_pke + 384u * i, &s[i]);
    }

    for (uint8_t i = 0; i < MLKEM_K; i++) {
        t_i = e[i];
        for (uint8_t j = 0; j < MLKEM_K; j++) {
            sample_ntt(&a_ij, rho, j, i);
            poly_basemul_acc(&t_i, &a_ij, &s[j]);
        }
        encode_12(ek + 384u * i, &t_i);
    }

    for (int i = 0; i < 32; i++) {
        ek[1152 + i] = rho[i];
    }

    xw_secure_zero(in, sizeof(in));
    xw_secure_zero(g, sizeof(g));
    xw_secure_zero(s, sizeof(s));
    xw_secure_zero(e, sizeof(e));
}

/* K-PKE.Encrypt (FIPS 203 Algorithm 14) */
static void kpke_encrypt(
    uint8_t ct[1088],
    const uint8_t ek[1184],
    const uint8_t m[32],
    const uint8_t r[32]
) {
    poly_t t[MLKEM_K], y[MLKEM_K], e1, e2, a_ji, acc, mu;
    const uint8_t *rho = ek + 1152;

    for (uint8_t i = 0; i < MLKEM_K; i++) {
        decode_12(&t[i], ek + 384u * i);
        sample_cbd2(&y[i], r, i);
        poly_ntt(&y[i]);
    }

    for (uint8_t i = 0; i < MLKEM_K; i++) {
        poly_zero(&acc);
        for (uint8_t j = 0; j < MLKEM_K; j++) {
            sample_ntt(&a_ji, rho, i, j); /* A^T[i][j] = A[j][i] -> rho || i || j */
            poly_basemul_acc(&acc, &a_ji, &y[j]);
        }
        poly_invntt(&acc);
        sample_cbd2(&e1, r, (uint8_t)(i + MLKEM_K));
        for (unsigned int k = 0; k < 256; k++) {
            acc.c[k] = add_q(acc.c[k], e1.c[k]);
        }
        compress_encode_10(ct + 320u * i, &acc);
    }

    poly_zero(&acc);
    for (uint8_t j = 0; j < MLKEM_K; j++) {
        poly_basemul_acc(&acc, &t[j], &y[j]);
    }
    poly_invntt(&acc);
    sample_cbd2(&e2, r, 2u * MLKEM_K);
    decode_decompress_1(&mu, m);

    for (unsigned int k = 0; k < 256; k++) {
        acc.c[k] = add_q(add_q(acc.c[k], e2.c[k]), mu.c[k]);
    }
    compress_encode_4(ct + 960, &acc);

    xw_secure_zero(y, sizeof(y));
    xw_secure_zero(&e1, sizeof(e1));
    xw_secure_zero(&e2, sizeof(e2));
    xw_secure_zero(&mu, sizeof(mu));
    xw_secure_zero(&acc, sizeof(acc));
}

/* K-PKE.Decrypt (FIPS 203 Algorithm 15) */
static void kpke_decrypt(uint8_t m[32], const uint8_t dk_pke[1152], const uint8_t ct[1088]) {
    poly_t u, v, s_j, acc;
    poly_zero(&acc);

    for (uint8_t j = 0; j < MLKEM_K; j++) {
        decode_decompress_10(&u, ct + 320u * j);
        poly_ntt(&u);
        decode_12(&s_j, dk_pke + 384u * j);
        poly_basemul_acc(&acc, &s_j, &u);
    }
    poly_invntt(&acc);
    decode_decompress_4(&v, ct + 960);

    for (unsigned int k = 0; k < 256; k++) {
        v.c[k] = sub_q(v.c[k], acc.c[k]);
    }
    compress_encode_1(m, &v);

    xw_secure_zero(&s_j, sizeof(s_j));
    xw_secure_zero(&acc, sizeof(acc));
    xw_secure_zero(&v, sizeof(v));
}

int xw_mlkem768_check_ek(const uint8_t ek[XW_MLKEM768_EK_BYTES]) {
    uint32_t bad = 0;
    for (unsigned int i = 0; i < 384; i++) {
        uint16_t d0 = (uint16_t)ek[3u * i] | (((uint16_t)ek[3u * i + 1u] & 0x0fu) << 8);
        uint16_t d1 = ((uint16_t)ek[3u * i + 1u] >> 4) | ((uint16_t)ek[3u * i + 2u] << 4);
        bad |= xw_ct_ge_u32(d0, MLKEM_Q) | xw_ct_ge_u32(d1, MLKEM_Q);
    }
    return bad ? -1 : 0;
}

int xw_mlkem768_check_dk(const uint8_t dk[XW_MLKEM768_DK_BYTES]) {
    uint8_t h[32];
    xw_sha3_256(h, dk + 1152, XW_MLKEM768_EK_BYTES);
    uint32_t ok = xw_ct_memeq(h, dk + 2336, 32);
    xw_secure_zero(h, sizeof(h));
    return ok ? 0 : -1;
}

void xw_mlkem768_keygen_internal(
    uint8_t ek[XW_MLKEM768_EK_BYTES],
    uint8_t dk[XW_MLKEM768_DK_BYTES],
    const uint8_t d[32],
    const uint8_t z[32]
) {
    kpke_keygen(ek, dk, d);
    for (unsigned int i = 0; i < XW_MLKEM768_EK_BYTES; i++) {
        dk[1152u + i] = ek[i];
    }
    xw_sha3_256(dk + 2336, ek, XW_MLKEM768_EK_BYTES);
    for (unsigned int i = 0; i < 32; i++) {
        dk[2368u + i] = z[i];
    }
}

int xw_mlkem768_encaps_internal(
    uint8_t ct[XW_MLKEM768_CT_BYTES],
    uint8_t ss[XW_MLKEM768_SS_BYTES],
    const uint8_t ek[XW_MLKEM768_EK_BYTES],
    const uint8_t m[32]
) {
    if (xw_mlkem768_check_ek(ek) != 0) {
        return -1;
    }

    uint8_t mh[64];
    uint8_t kr[64];
    for (int i = 0; i < 32; i++) {
        mh[i] = m[i];
    }
    xw_sha3_256(mh + 32, ek, XW_MLKEM768_EK_BYTES);
    xw_sha3_512(kr, mh, 64);

    kpke_encrypt(ct, ek, m, kr + 32);
    for (int i = 0; i < 32; i++) {
        ss[i] = kr[i];
    }

    xw_secure_zero(mh, sizeof(mh));
    xw_secure_zero(kr, sizeof(kr));
    return 0;
}

int xw_mlkem768_decaps_internal(
    uint8_t ss[XW_MLKEM768_SS_BYTES],
    const uint8_t ct[XW_MLKEM768_CT_BYTES],
    const uint8_t dk[XW_MLKEM768_DK_BYTES]
) {
    if (xw_mlkem768_check_dk(dk) != 0) {
        return -1;
    }

    const uint8_t *dk_pke = dk;
    const uint8_t *ek_pke = dk + 1152;
    const uint8_t *h      = dk + 2336;
    const uint8_t *z      = dk + 2368;

    uint8_t mh[64];
    uint8_t kr[64];
    uint8_t k_bar[32];
    uint8_t ct_cmp[XW_MLKEM768_CT_BYTES];

    kpke_decrypt(mh, dk_pke, ct);
    for (int i = 0; i < 32; i++) {
        mh[32 + i] = h[i];
    }
    xw_sha3_512(kr, mh, 64);

    /* J(z || ct) = SHAKE256(z || ct, 32) via incremental absorb (zero large buffer) */
    xw_keccak_ctx_t jctx;
    xw_keccak_init(&jctx, XW_SHAKE256_RATE);
    xw_keccak_absorb(&jctx, z, 32);
    xw_keccak_absorb(&jctx, ct, XW_MLKEM768_CT_BYTES);
    xw_keccak_finalize(&jctx, 0x1F);
    xw_keccak_squeeze(&jctx, k_bar, 32);

    kpke_encrypt(ct_cmp, ek_pke, mh, kr + 32);

    uint32_t valid = xw_ct_memeq(ct, ct_cmp, XW_MLKEM768_CT_BYTES);
    for (int i = 0; i < 32; i++) {
        ss[i] = k_bar[i];
    }
    xw_ct_cmov(ss, kr, 32, valid);

    xw_secure_zero(&jctx, sizeof(jctx));
    xw_secure_zero(mh, sizeof(mh));
    xw_secure_zero(kr, sizeof(kr));
    xw_secure_zero(k_bar, sizeof(k_bar));
    xw_secure_zero(ct_cmp, sizeof(ct_cmp));
    return 0;
}
