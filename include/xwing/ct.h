#ifndef XWING_CT_H
#define XWING_CT_H

#include <stddef.h>
#include <stdint.h>

/*
 * Prevent the compiler from reasoning through a 32-bit mask value and
 * turning constant-time bitwise selection back into a conditional branch.
 */
static inline uint32_t xw_ct_barrier_u32(uint32_t x) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(x) : :);
#endif
    return x;
}

static inline uint64_t xw_ct_barrier_u64(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(x) : :);
#endif
    return x;
}

/* Returns 0xFFFFFFFFu if a >= b, else 0u (for a, b < 2^31). */
static inline uint32_t xw_ct_ge_u32(uint32_t a, uint32_t b) {
    uint32_t diff = a - b;
    return xw_ct_barrier_u32(~(diff >> 31) & 1u) * 0xFFFFFFFFu;
}

/* Constant-time conditional copy: if cond != 0, dst[0..len) = src[0..len). */
static inline void xw_ct_cmov(uint8_t *dst, const uint8_t *src, size_t len, uint32_t cond) {
    uint32_t nz = (cond | (0u - cond)) >> 31;
    uint8_t mask = (uint8_t)(0u - xw_ct_barrier_u32(nz));
    for (size_t i = 0; i < len; i++) {
        dst[i] ^= mask & (dst[i] ^ src[i]);
    }
}

/* Constant-time equality: returns 1u if a[0..len) == b[0..len), else 0u. */
static inline uint32_t xw_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint32_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= (uint32_t)(a[i] ^ b[i]);
    }
    acc = xw_ct_barrier_u32(acc);
    return 1u ^ ((acc | (0u - acc)) >> 31);
}

/* Dead-store-elimination-resistant memory wipe. */
static inline void xw_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : : "r"(ptr) : "memory");
#endif
}

#endif /* XWING_CT_H */
