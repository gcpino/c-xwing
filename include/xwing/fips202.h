#ifndef XWING_FIPS202_H
#define XWING_FIPS202_H

#include <stddef.h>
#include <stdint.h>

#define XW_SHAKE128_RATE 168
#define XW_SHAKE256_RATE 136
#define XW_SHA3_256_RATE 136
#define XW_SHA3_512_RATE 72

typedef struct {
    uint64_t s[25];
    uint32_t pos;
    uint32_t rate;
} xw_keccak_ctx_t;

void xw_keccak_init(xw_keccak_ctx_t *ctx, uint32_t rate);
void xw_keccak_absorb(xw_keccak_ctx_t *ctx, const uint8_t *in, size_t inlen);
void xw_keccak_finalize(xw_keccak_ctx_t *ctx, uint8_t pad);
void xw_keccak_squeeze(xw_keccak_ctx_t *ctx, uint8_t *out, size_t outlen);

void xw_sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen);
void xw_sha3_512(uint8_t out[64], const uint8_t *in, size_t inlen);
void xw_shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);
void xw_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

#endif /* XWING_FIPS202_H */
