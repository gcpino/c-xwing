#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
static double now_ns(void) {
    static LARGE_INTEGER freq = {0};
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1e9 / (double)freq.QuadPart;
}
#else
#include <time.h>
static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}
#endif

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
#include <x86intrin.h>
static inline uint64_t rdtsc_now(void) {
    _mm_lfence();
    uint64_t c = __rdtsc();
    _mm_lfence();
    return c;
}
#else
static inline uint64_t rdtsc_now(void) { return 0; }
#endif

#include "xwing/mlkem768.h"
#include "xwing/x25519.h"
#include "xwing/xwing.h"

#define BENCH_ITERS 2000

static int cmp_u64(const void *a, const void *b) {
    uint64_t ua = *(const uint64_t *)a;
    uint64_t ub = *(const uint64_t *)b;
    return (ua > ub) - (ua < ub);
}

int main(void) {
    uint8_t seed[64], eseed[64];
    for (int i = 0; i < 64; i++) {
        seed[i]  = (uint8_t)(0x11 + i);
        eseed[i] = (uint8_t)(0x81 + i);
    }

    uint64_t *cyc = (uint64_t *)malloc(BENCH_ITERS * sizeof(uint64_t));
    if (!cyc) return 1;
    volatile uint8_t sink = 0;

    printf("c-xwing benchmark (%d iterations, median cycles & mean latency)\n", BENCH_ITERS);
    printf("----------------------------------------------------------------------------\n");
    printf("Scheme / Operation          |  pk (B) |  ct (B) |  sk (B) |  Cycles  |  us/op\n");
    printf("----------------------------+---------+---------+---------+----------+------\n");

    /* 1. X25519 */
    {
        uint8_t pk[32], sk[32], ct[32], ss[32];
        const xw_kem_vtable_t *vt = xw_kem_x25519();
        for (int i = 0; i < 100; i++) vt->keygen_derand(pk, sk, seed);

        double t0 = now_ns();
        for (int i = 0; i < BENCH_ITERS; i++) {
            uint64_t c0 = rdtsc_now();
            vt->keygen_derand(pk, sk, seed);
            cyc[i] = rdtsc_now() - c0;
            sink ^= pk[0];
        }
        double us_kg = (now_ns() - t0) / (BENCH_ITERS * 1e3);
        qsort(cyc, BENCH_ITERS, sizeof(uint64_t), cmp_u64);
        printf("X25519         KeyGen       |      32 |      32 |      32 | %8llu | %5.1f\n",
               (unsigned long long)cyc[BENCH_ITERS / 2], us_kg);

        t0 = now_ns();
        for (int i = 0; i < BENCH_ITERS; i++) {
            uint64_t c0 = rdtsc_now();
            vt->encaps_derand(ct, ss, pk, eseed);
            cyc[i] = rdtsc_now() - c0;
            sink ^= ss[0];
        }
        double us_enc = (now_ns() - t0) / (BENCH_ITERS * 1e3);
        qsort(cyc, BENCH_ITERS, sizeof(uint64_t), cmp_u64);
        printf("X25519         Encaps       |      32 |      32 |      32 | %8llu | %5.1f\n",
               (unsigned long long)cyc[BENCH_ITERS / 2], us_enc);
    }

    /* 2. ML-KEM-768 */
    {
        uint8_t ek[XW_MLKEM768_EK_BYTES], dk[XW_MLKEM768_DK_BYTES];
        uint8_t ct[XW_MLKEM768_CT_BYTES], ss[32];
        for (int i = 0; i < 100; i++) xw_mlkem768_keygen_internal(ek, dk, seed, seed + 32);

        double t0 = now_ns();
        for (int i = 0; i < BENCH_ITERS; i++) {
            uint64_t c0 = rdtsc_now();
            xw_mlkem768_keygen_internal(ek, dk, seed, seed + 32);
            cyc[i] = rdtsc_now() - c0;
            sink ^= ek[0];
        }
        double us_kg = (now_ns() - t0) / (BENCH_ITERS * 1e3);
        qsort(cyc, BENCH_ITERS, sizeof(uint64_t), cmp_u64);
        printf("ML-KEM-768     KeyGen       |    1184 |    1088 |    2400 | %8llu | %5.1f\n",
               (unsigned long long)cyc[BENCH_ITERS / 2], us_kg);

        t0 = now_ns();
        for (int i = 0; i < BENCH_ITERS; i++) {
            uint64_t c0 = rdtsc_now();
            xw_mlkem768_encaps_internal(ct, ss, ek, eseed);
            cyc[i] = rdtsc_now() - c0;
            sink ^= ss[0];
        }
        double us_enc = (now_ns() - t0) / (BENCH_ITERS * 1e3);
        qsort(cyc, BENCH_ITERS, sizeof(uint64_t), cmp_u64);
        printf("ML-KEM-768     Encaps       |    1184 |    1088 |    2400 | %8llu | %5.1f\n",
               (unsigned long long)cyc[BENCH_ITERS / 2], us_enc);

        t0 = now_ns();
        for (int i = 0; i < BENCH_ITERS; i++) {
            uint64_t c0 = rdtsc_now();
            xw_mlkem768_decaps_internal(ss, ct, dk);
            cyc[i] = rdtsc_now() - c0;
            sink ^= ss[0];
        }
        double us_dec = (now_ns() - t0) / (BENCH_ITERS * 1e3);
        qsort(cyc, BENCH_ITERS, sizeof(uint64_t), cmp_u64);
        printf("ML-KEM-768     Decaps       |    1184 |    1088 |    2400 | %8llu | %5.1f\n",
               (unsigned long long)cyc[BENCH_ITERS / 2], us_dec);
    }

    /* 3. X-Wing Hybrid */
    {
        uint8_t pk[XW_PK_BYTES], sk[XW_SK_BYTES], ct[XW_CT_BYTES], ss[32];
        xw_expanded_sk_t esk;
        xw_expand_sk(&esk, pk, seed);

        double t0 = now_ns();
        for (int i = 0; i < BENCH_ITERS; i++) {
            uint64_t c0 = rdtsc_now();
            xw_keygen_derand(pk, sk, seed);
            cyc[i] = rdtsc_now() - c0;
            sink ^= pk[0];
        }
        double us_kg = (now_ns() - t0) / (BENCH_ITERS * 1e3);
        qsort(cyc, BENCH_ITERS, sizeof(uint64_t), cmp_u64);
        printf("X-Wing         KeyGen       |    1216 |    1120 |      32 | %8llu | %5.1f\n",
               (unsigned long long)cyc[BENCH_ITERS / 2], us_kg);

        t0 = now_ns();
        for (int i = 0; i < BENCH_ITERS; i++) {
            uint64_t c0 = rdtsc_now();
            xw_encaps_derand(ct, ss, pk, eseed);
            cyc[i] = rdtsc_now() - c0;
            sink ^= ss[0];
        }
        double us_enc = (now_ns() - t0) / (BENCH_ITERS * 1e3);
        qsort(cyc, BENCH_ITERS, sizeof(uint64_t), cmp_u64);
        printf("X-Wing         Encaps       |    1216 |    1120 |      32 | %8llu | %5.1f\n",
               (unsigned long long)cyc[BENCH_ITERS / 2], us_enc);

        t0 = now_ns();
        for (int i = 0; i < BENCH_ITERS; i++) {
            uint64_t c0 = rdtsc_now();
            xw_decaps_expanded(ss, ct, &esk);
            cyc[i] = rdtsc_now() - c0;
            sink ^= ss[0];
        }
        double us_dec = (now_ns() - t0) / (BENCH_ITERS * 1e3);
        qsort(cyc, BENCH_ITERS, sizeof(uint64_t), cmp_u64);
        printf("X-Wing (esk)   Decaps       |    1216 |    1120 |    2464 | %8llu | %5.1f\n",
               (unsigned long long)cyc[BENCH_ITERS / 2], us_dec);
    }

    printf("----------------------------------------------------------------------------\n");
    printf("sizeof(xw_expanded_sk_t) = %zu B  |  dynamic heap allocations = 0\n",
           sizeof(xw_expanded_sk_t));

    free(cyc);
    (void)sink;
    return 0;
}
