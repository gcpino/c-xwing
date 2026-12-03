#include "xwing/x25519.h"
#include "xwing/ct.h"

/*
 * Constant-time Curve25519 (RFC 7748) using 5-limb radix-2^51 representation.
 * Uses 128-bit products on 64-bit targets with a pure ISO C11 64-bit fallback.
 */
#define MASK51 ((1ULL << 51) - 1ULL)

typedef uint64_t fe51[5];

#if defined(__SIZEOF_INT128__)
__extension__ typedef unsigned __int128 u128_t;
static inline u128_t mul64(uint64_t a, uint64_t b) { return (u128_t)a * b; }
static inline u128_t add128(u128_t a, u128_t b)    { return a + b; }
static inline uint64_t lo51(u128_t x)              { return (uint64_t)x & MASK51; }
static inline uint64_t shr51(u128_t x)             { return (uint64_t)(x >> 51); }
#else
typedef struct { uint64_t lo, hi; } u128_t;
static inline u128_t mul64(uint64_t a, uint64_t b) {
    uint64_t a_lo = a & 0xffffffffULL, a_hi = a >> 32;
    uint64_t b_lo = b & 0xffffffffULL, b_hi = b >> 32;
    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;
    uint64_t mid = (p0 >> 32) + (p1 & 0xffffffffULL) + (p2 & 0xffffffffULL);
    u128_t r;
    r.lo = (p0 & 0xffffffffULL) | (mid << 32);
    r.hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    return r;
}
static inline u128_t add128(u128_t a, u128_t b) {
    u128_t r;
    r.lo = a.lo + b.lo;
    r.hi = a.hi + b.hi + (r.lo < a.lo);
    return r;
}
static inline uint64_t lo51(u128_t x)  { return x.lo & MASK51; }
static inline uint64_t shr51(u128_t x) { return (x.lo >> 51) | (x.hi << 13); }
#endif

static inline uint64_t load64_le(const uint8_t *p) {
    return (uint64_t)p[0]
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48)
         | ((uint64_t)p[7] << 56);
}

static inline void store64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)(v >> (8 * i));
    }
}

static inline void fe_copy(fe51 o, const fe51 a) {
    for (int i = 0; i < 5; i++) o[i] = a[i];
}

static inline void fe_cswap(fe51 p, fe51 q, uint32_t b) {
    uint64_t mask = 0ULL - (uint64_t)xw_ct_barrier_u32(b & 1u);
    for (int i = 0; i < 5; i++) {
        uint64_t t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static inline void fe_add(fe51 o, const fe51 a, const fe51 b) {
    for (int i = 0; i < 5; i++) o[i] = a[i] + b[i];
}

/* Add 2p before subtracting b so limbs stay positive without branches. */
static inline void fe_sub(fe51 o, const fe51 a, const fe51 b) {
    o[0] = (a[0] + 0xfffffffffffdaULL) - b[0];
    o[1] = (a[1] + 0xffffffffffffeULL) - b[1];
    o[2] = (a[2] + 0xffffffffffffeULL) - b[2];
    o[3] = (a[3] + 0xffffffffffffeULL) - b[3];
    o[4] = (a[4] + 0xffffffffffffeULL) - b[4];
}

static void fe_mul(fe51 o, const fe51 a, const fe51 b) {
    uint64_t b1_19 = b[1] * 19ULL;
    uint64_t b2_19 = b[2] * 19ULL;
    uint64_t b3_19 = b[3] * 19ULL;
    uint64_t b4_19 = b[4] * 19ULL;

    u128_t t0 = add128(mul64(a[0], b[0]), add128(mul64(a[1], b4_19), add128(mul64(a[2], b3_19), add128(mul64(a[3], b2_19), mul64(a[4], b1_19)))));
    u128_t t1 = add128(mul64(a[0], b[1]), add128(mul64(a[1], b[0]),  add128(mul64(a[2], b4_19), add128(mul64(a[3], b3_19), mul64(a[4], b2_19)))));
    u128_t t2 = add128(mul64(a[0], b[2]), add128(mul64(a[1], b[1]),  add128(mul64(a[2], b[0]),  add128(mul64(a[3], b4_19), mul64(a[4], b3_19)))));
    u128_t t3 = add128(mul64(a[0], b[3]), add128(mul64(a[1], b[2]),  add128(mul64(a[2], b[1]),  add128(mul64(a[3], b[0]),  mul64(a[4], b4_19)))));
    u128_t t4 = add128(mul64(a[0], b[4]), add128(mul64(a[1], b[3]),  add128(mul64(a[2], b[2]),  add128(mul64(a[3], b[1]),  mul64(a[4], b[0])))));

    uint64_t r0 = lo51(t0); t1 = add128(t1, mul64(shr51(t0), 1ULL));
    uint64_t r1 = lo51(t1); t2 = add128(t2, mul64(shr51(t1), 1ULL));
    uint64_t r2 = lo51(t2); t3 = add128(t3, mul64(shr51(t2), 1ULL));
    uint64_t r3 = lo51(t3); t4 = add128(t4, mul64(shr51(t3), 1ULL));
    uint64_t r4 = lo51(t4); r0 += shr51(t4) * 19ULL;

    r1 += r0 >> 51; r0 &= MASK51;
    o[0] = r0; o[1] = r1; o[2] = r2; o[3] = r3; o[4] = r4;
}

static inline void fe_sq(fe51 o, const fe51 a) {
    fe_mul(o, a, a);
}

static inline void fe_mul_a24(fe51 o, const fe51 a) {
    u128_t t0 = mul64(a[0], 121665ULL);
    u128_t t1 = mul64(a[1], 121665ULL);
    u128_t t2 = mul64(a[2], 121665ULL);
    u128_t t3 = mul64(a[3], 121665ULL);
    u128_t t4 = mul64(a[4], 121665ULL);

    uint64_t r0 = lo51(t0); t1 = add128(t1, mul64(shr51(t0), 1ULL));
    uint64_t r1 = lo51(t1); t2 = add128(t2, mul64(shr51(t1), 1ULL));
    uint64_t r2 = lo51(t2); t3 = add128(t3, mul64(shr51(t2), 1ULL));
    uint64_t r3 = lo51(t3); t4 = add128(t4, mul64(shr51(t3), 1ULL));
    uint64_t r4 = lo51(t4); r0 += shr51(t4) * 19ULL;

    r1 += r0 >> 51; r0 &= MASK51;
    o[0] = r0; o[1] = r1; o[2] = r2; o[3] = r3; o[4] = r4;
}

static void fe_sq_n(fe51 o, const fe51 a, int n) {
    fe_sq(o, a);
    for (int i = 1; i < n; i++) {
        fe_sq(o, o);
    }
}

/* Addition chain for z^(2^255 - 21): 254 squarings + 11 multiplications. */
static void fe_inv(fe51 out, const fe51 z) {
    fe51 z2, z9, z11, t0, t1, t2, t3, t4, t5;
    fe_sq(z2, z);
    fe_sq_n(t0, z2, 2);
    fe_mul(z9, t0, z);
    fe_mul(z11, z9, z2);
    fe_sq(t0, z11);
    fe_mul(t0, t0, z9);       /* 2^5 - 1 */

    fe_sq_n(t1, t0, 5);
    fe_mul(t1, t1, t0);       /* 2^10 - 1 */

    fe_sq_n(t2, t1, 10);
    fe_mul(t2, t2, t1);       /* 2^20 - 1 */

    fe_sq_n(t3, t2, 20);
    fe_mul(t3, t3, t2);       /* 2^40 - 1 */

    fe_sq_n(t3, t3, 10);
    fe_mul(t3, t3, t1);       /* 2^50 - 1 */

    fe_sq_n(t4, t3, 50);
    fe_mul(t4, t4, t3);       /* 2^100 - 1 */

    fe_sq_n(t5, t4, 100);
    fe_mul(t5, t5, t4);       /* 2^200 - 1 */

    fe_sq_n(t5, t5, 50);
    fe_mul(t5, t5, t3);       /* 2^250 - 1 */

    fe_sq_n(t5, t5, 5);
    fe_mul(out, t5, z11);     /* 2^255 - 21 */
}

static void fe_unpack(fe51 o, const uint8_t u[32]) {
    o[0] =  load64_le(u +  0)        & MASK51;
    o[1] = (load64_le(u +  6) >>  3) & MASK51;
    o[2] = (load64_le(u + 12) >>  6) & MASK51;
    o[3] = (load64_le(u + 19) >>  1) & MASK51;
    o[4] = (load64_le(u + 24) >> 12) & MASK51; /* clears bit 255 per RFC 7748 */
}

static void fe_pack(uint8_t out[32], const fe51 a) {
    uint64_t t0 = a[0], t1 = a[1], t2 = a[2], t3 = a[3], t4 = a[4];

    t1 += t0 >> 51; t0 &= MASK51;
    t2 += t1 >> 51; t1 &= MASK51;
    t3 += t2 >> 51; t2 &= MASK51;
    t4 += t3 >> 51; t3 &= MASK51;
    t0 += (t4 >> 51) * 19ULL; t4 &= MASK51;

    t1 += t0 >> 51; t0 &= MASK51;
    t2 += t1 >> 51; t1 &= MASK51;
    t3 += t2 >> 51; t2 &= MASK51;
    t4 += t3 >> 51; t3 &= MASK51;
    t0 += (t4 >> 51) * 19ULL; t4 &= MASK51;

    /* Constant-time canonical reduction mod p = 2^255 - 19 */
    uint64_t m0 = t0 + 19ULL;
    uint64_t m1 = t1 + (m0 >> 51); m0 &= MASK51;
    uint64_t m2 = t2 + (m1 >> 51); m1 &= MASK51;
    uint64_t m3 = t3 + (m2 >> 51); m2 &= MASK51;
    uint64_t m4 = t4 + (m3 >> 51); m3 &= MASK51;

    uint64_t mask = 0ULL - xw_ct_barrier_u64(m4 >> 51);
    m4 &= MASK51;

    t0 = (t0 & ~mask) | (m0 & mask);
    t1 = (t1 & ~mask) | (m1 & mask);
    t2 = (t2 & ~mask) | (m2 & mask);
    t3 = (t3 & ~mask) | (m3 & mask);
    t4 = (t4 & ~mask) | (m4 & mask);

    store64_le(out +  0,  t0 | (t1 << 51));
    store64_le(out +  8, (t1 >> 13) | (t2 << 38));
    store64_le(out + 16, (t2 >> 26) | (t3 << 25));
    store64_le(out + 24, (t3 >> 39) | (t4 << 12));
}

void xw_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]) {
    uint8_t k[32];
    for (int i = 0; i < 32; i++) k[i] = scalar[i];
    k[0]  &= 248;
    k[31] &= 127;
    k[31] |= 64;

    fe51 x1, x2 = {1, 0, 0, 0, 0}, z2 = {0}, x3, z3 = {1, 0, 0, 0, 0};
    fe51 a, b, c, d, aa, bb, e, da, cb, t0;
    fe_unpack(x1, u);
    fe_copy(x3, x1);

    uint32_t swap = 0;
    for (int pos = 254; pos >= 0; pos--) {
        uint32_t bit = (uint32_t)((k[pos >> 3] >> (pos & 7)) & 1u);
        swap ^= bit;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = bit;

        fe_add(a, x2, z2);
        fe_sq(aa, a);
        fe_sub(b, x2, z2);
        fe_sq(bb, b);
        fe_sub(e, aa, bb);
        fe_add(c, x3, z3);
        fe_sub(d, x3, z3);
        fe_mul(da, d, a);
        fe_mul(cb, c, b);

        fe_add(t0, da, cb);
        fe_sq(x3, t0);
        fe_sub(t0, da, cb);
        fe_sq(t0, t0);
        fe_mul(z3, x1, t0);
        fe_mul(x2, aa, bb);
        fe_mul_a24(t0, e);
        fe_add(t0, aa, t0);
        fe_mul(z2, e, t0);
    }
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);

    fe_inv(z2, z2);
    fe_mul(x2, x2, z2);
    fe_pack(out, x2);

    xw_secure_zero(k, sizeof(k));
    xw_secure_zero(x2, sizeof(x2));
    xw_secure_zero(z2, sizeof(z2));
}

void xw_x25519_base(uint8_t pk[32], const uint8_t sk[32]) {
    static const uint8_t BASE[32] = {9};
    xw_x25519(pk, sk, BASE);
}
