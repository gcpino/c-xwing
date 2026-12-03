/*
 * Dudect-style constant-time statistical timing harness (Welch's two-sample t-test
 * with 95th-percentile tail cropping to filter OS scheduler preemptions).
 * Reference: Reparaz, Balasch, Verbauwhede (DATE 2017) "Dude, is my code constant time?"
 */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xwing/ct.h"
#include "xwing/fips202.h"
#include "xwing/mlkem768.h"
#include "xwing/x25519.h"
#include "xwing/xwing.h"

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
#include <x86intrin.h>
static inline uint64_t read_cycles(void) {
    _mm_lfence();
    uint64_t c = __rdtsc();
    _mm_lfence();
    return c;
}
#elif defined(__aarch64__)
static inline uint64_t read_cycles(void) {
    uint64_t c;
    __asm__ volatile("isb; mrs %0, cntvct_el0; isb" : "=r"(c));
    return c;
}
#else
#include <time.h>
static inline uint64_t read_cycles(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

#define N_TRIALS  40000
#define T_THRESH  4.5

static uint64_t prng_state = 0x9e3779b97f4a7c15ULL;

static uint64_t xorshift64(void) {
    uint64_t x = prng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    prng_state = x;
    return x;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t ua = *(const uint64_t *)a;
    uint64_t ub = *(const uint64_t *)b;
    return (ua > ub) - (ua < ub);
}

/* Compute cropped Welch's |t| statistic over interleaved class 0 / class 1 timings. */
static double welch_t_cropped(const uint64_t *ticks, const uint8_t *classes, size_t n) {
    uint64_t *sorted = (uint64_t *)malloc(n * sizeof(uint64_t));
    if (!sorted) return 999.0;
    memcpy(sorted, ticks, n * sizeof(uint64_t));
    qsort(sorted, n, sizeof(uint64_t), cmp_u64);
    uint64_t cutoff = sorted[(n * 95) / 100];
    free(sorted);

    double mean[2] = {0.0, 0.0};
    double m2[2]   = {0.0, 0.0};
    size_t cnt[2]  = {0, 0};

    for (size_t i = 0; i < n; i++) {
        if (ticks[i] > cutoff) continue;
        int c = classes[i] & 1;
        cnt[c]++;
        double x = (double)ticks[i];
        double delta = x - mean[c];
        mean[c] += delta / (double)cnt[c];
        double delta2 = x - mean[c];
        m2[c] += delta * delta2;
    }

    if (cnt[0] < 100 || cnt[1] < 100) return 999.0;
    double var0 = m2[0] / (double)(cnt[0] - 1);
    double var1 = m2[1] / (double)(cnt[1] - 1);
    double denom = sqrt(var0 / (double)cnt[0] + var1 / (double)cnt[1]);
    if (denom == 0.0) return 0.0;
    return fabs(mean[0] - mean[1]) / denom;
}

int main(void) {
    uint64_t *ticks  = (uint64_t *)malloc(N_TRIALS * sizeof(uint64_t));
    uint8_t *classes = (uint8_t *)malloc(N_TRIALS * sizeof(uint8_t));
    if (!ticks || !classes) return 1;

    uint8_t seed[32], eseed[64];
    for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 64; i++) eseed[i] = (uint8_t)(100 + i);

    uint8_t pk[XW_PK_BYTES];
    xw_expanded_sk_t esk;
    uint8_t valid_ct[XW_CT_BYTES];
    uint8_t bad_ct[XW_CT_BYTES];
    uint8_t ss[32];
    volatile uint8_t sink = 0;

    xw_expand_sk(&esk, pk, seed);
    xw_encaps_derand(valid_ct, ss, pk, eseed);
    memcpy(bad_ct, valid_ct, XW_CT_BYTES);
    bad_ct[17] ^= 0x5au; /* triggers FO implicit rejection inside ML-KEM-768 */

    /* Warmup */
    for (int i = 0; i < 500; i++) {
        xw_decaps_expanded(ss, valid_ct, &esk);
        sink ^= ss[0];
    }

    /* Gate 1: X-Wing Decaps (valid ct vs modified ct implicit rejection) */
    uint8_t ct_in[XW_CT_BYTES];
    for (size_t i = 0; i < N_TRIALS; i++) {
        uint8_t cls = (uint8_t)(xorshift64() & 1u);
        classes[i] = cls;
        memcpy(ct_in, valid_ct, XW_CT_BYTES);
        xw_ct_cmov(ct_in, bad_ct, XW_CT_BYTES, cls);

        uint64_t t0 = read_cycles();
        xw_decaps_expanded(ss, ct_in, &esk);
        uint64_t t1 = read_cycles();
        ticks[i] = t1 - t0;
        sink ^= ss[0];
    }
    double t_decaps = welch_t_cropped(ticks, classes, N_TRIALS);
    printf("[DUDECT] X-Wing Decaps (valid vs reject) : |t| = %4.2f (threshold <= %.1f, N = %d)\n",
           t_decaps, T_THRESH, N_TRIALS);

    /* Gate 2: X25519 scalar multiplication (fixed scalar vs random scalar) */
    uint8_t fixed_k[32] = {0};
    uint8_t rand_k[32], k_in[32], u_pt[32] = {9}, out_pt[32];
    for (size_t i = 0; i < N_TRIALS; i++) {
        uint8_t cls = (uint8_t)(xorshift64() & 1u);
        classes[i] = cls;
        for (int b = 0; b < 4; b++) {
            uint64_t r = xorshift64();
            memcpy(rand_k + 8 * b, &r, 8);
        }
        memcpy(k_in, fixed_k, 32);
        xw_ct_cmov(k_in, rand_k, 32, cls);

        uint64_t t0 = read_cycles();
        xw_x25519(out_pt, k_in, u_pt);
        uint64_t t1 = read_cycles();
        ticks[i] = t1 - t0;
        sink ^= out_pt[0];
    }
    double t_x25519 = welch_t_cropped(ticks, classes, N_TRIALS);
    printf("[DUDECT] X25519 Montgomery ladder        : |t| = %4.2f (threshold <= %.1f, N = %d)\n",
           t_x25519, T_THRESH, N_TRIALS);

    free(ticks);
    free(classes);
    (void)sink;

    if (t_decaps > T_THRESH || t_x25519 > T_THRESH) {
        fprintf(stderr, "[FAIL] timing leakage exceeded threshold %.1f\n", T_THRESH);
        return 1;
    }

    printf("[PASS] Constant-time statistical bounds verified (|t| <= %.1f)\n", T_THRESH);
    return 0;
}
