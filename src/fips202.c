#include "xwing/fips202.h"
#include "xwing/ct.h"

static const uint64_t KECCAKF_RNDC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static const uint8_t KECCAKF_ROTC[24] = {
     1,  3,  6, 10, 15, 21, 28, 36, 45, 55,  2, 14,
    27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44
};

static const uint8_t KECCAKF_PILN[24] = {
    10,  7, 11, 17, 18,  3,  5, 16,  8, 21, 24,  4,
    15, 23, 19, 13, 12,  2, 20, 14, 22,  9,  6,  1
};

static inline uint64_t rotl64(uint64_t x, unsigned int n) {
    return (x << n) | (x >> (64u - n));
}

static void keccak_f1600(uint64_t st[25]) {
    uint64_t bc[5];
    for (int round = 0; round < 24; round++) {
        /* Theta */
        for (int i = 0; i < 5; i++) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
        }

        /* Rho & Pi */
        uint64_t t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = KECCAKF_PILN[i];
            uint64_t tmp = st[j];
            st[j] = rotl64(t, KECCAKF_ROTC[i]);
            t = tmp;
        }

        /* Chi */
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) {
                bc[i] = st[j + i];
            }
            for (int i = 0; i < 5; i++) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }

        /* Iota */
        st[0] ^= KECCAKF_RNDC[round];
    }
}

void xw_keccak_init(xw_keccak_ctx_t *ctx, uint32_t rate) {
    for (int i = 0; i < 25; i++) {
        ctx->s[i] = 0;
    }
    ctx->pos = 0;
    ctx->rate = rate;
}

void xw_keccak_absorb(xw_keccak_ctx_t *ctx, const uint8_t *in, size_t inlen) {
    uint32_t pos = ctx->pos;
    uint32_t rate = ctx->rate;
    for (size_t i = 0; i < inlen; i++) {
        ctx->s[pos >> 3] ^= (uint64_t)in[i] << (8u * (pos & 7u));
        pos++;
        if (pos == rate) {
            keccak_f1600(ctx->s);
            pos = 0;
        }
    }
    ctx->pos = pos;
}

void xw_keccak_finalize(xw_keccak_ctx_t *ctx, uint8_t pad) {
    uint32_t pos = ctx->pos;
    uint32_t rate = ctx->rate;
    ctx->s[pos >> 3] ^= (uint64_t)pad << (8u * (pos & 7u));
    ctx->s[(rate - 1u) >> 3] ^= 0x80ULL << (8u * ((rate - 1u) & 7u));
    keccak_f1600(ctx->s);
    ctx->pos = 0;
}

void xw_keccak_squeeze(xw_keccak_ctx_t *ctx, uint8_t *out, size_t outlen) {
    uint32_t pos = ctx->pos;
    uint32_t rate = ctx->rate;
    for (size_t i = 0; i < outlen; i++) {
        if (pos == rate) {
            keccak_f1600(ctx->s);
            pos = 0;
        }
        out[i] = (uint8_t)(ctx->s[pos >> 3] >> (8u * (pos & 7u)));
        pos++;
    }
    ctx->pos = pos;
}

void xw_sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen) {
    xw_keccak_ctx_t ctx;
    xw_keccak_init(&ctx, XW_SHA3_256_RATE);
    xw_keccak_absorb(&ctx, in, inlen);
    xw_keccak_finalize(&ctx, 0x06);
    xw_keccak_squeeze(&ctx, out, 32);
    xw_secure_zero(&ctx, sizeof(ctx));
}

void xw_sha3_512(uint8_t out[64], const uint8_t *in, size_t inlen) {
    xw_keccak_ctx_t ctx;
    xw_keccak_init(&ctx, XW_SHA3_512_RATE);
    xw_keccak_absorb(&ctx, in, inlen);
    xw_keccak_finalize(&ctx, 0x06);
    xw_keccak_squeeze(&ctx, out, 64);
    xw_secure_zero(&ctx, sizeof(ctx));
}

void xw_shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    xw_keccak_ctx_t ctx;
    xw_keccak_init(&ctx, XW_SHAKE128_RATE);
    xw_keccak_absorb(&ctx, in, inlen);
    xw_keccak_finalize(&ctx, 0x1F);
    xw_keccak_squeeze(&ctx, out, outlen);
    xw_secure_zero(&ctx, sizeof(ctx));
}

void xw_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    xw_keccak_ctx_t ctx;
    xw_keccak_init(&ctx, XW_SHAKE256_RATE);
    xw_keccak_absorb(&ctx, in, inlen);
    xw_keccak_finalize(&ctx, 0x1F);
    xw_keccak_squeeze(&ctx, out, outlen);
    xw_secure_zero(&ctx, sizeof(ctx));
}
