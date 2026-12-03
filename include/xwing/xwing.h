#ifndef XWING_H
#define XWING_H

#include <stddef.h>
#include <stdint.h>

#include "xwing/mlkem768.h"
#include "xwing/x25519.h"

/* IETF CFRG draft-connolly-cfrg-xwing-kem sizes (bytes) */
#define XW_SEED_BYTES  32
#define XW_SK_BYTES    32
#define XW_PK_BYTES    1216
#define XW_CT_BYTES    1120
#define XW_SS_BYTES    32
#define XW_ESEED_BYTES 64

/* Pre-expanded decapsulation key (avoids repeating KeyGen on every Decaps). */
typedef struct {
    uint8_t sk_m[XW_MLKEM768_DK_BYTES];
    uint8_t sk_x[XW_X25519_BYTES];
    uint8_t pk_x[XW_X25519_BYTES];
} xw_expanded_sk_t;

/* Expand 32-byte X-Wing secret seed into ML-KEM-768 and X25519 key material. */
void xw_expand_sk(xw_expanded_sk_t *esk, uint8_t pk_out[XW_PK_BYTES], const uint8_t sk[XW_SK_BYTES]);

/* GenerateKeyPairDerand(seed) -> (pk, sk). */
void xw_keygen_derand(uint8_t pk[XW_PK_BYTES], uint8_t sk[XW_SK_BYTES], const uint8_t seed[XW_SEED_BYTES]);

/*
 * EncapsulateDerand(pk, eseed) -> (ct, ss).
 * Returns 0 on success, -1 if the embedded ML-KEM-768 public key fails §7.2 check.
 */
int xw_encaps_derand(
    uint8_t ct[XW_CT_BYTES],
    uint8_t ss[XW_SS_BYTES],
    const uint8_t pk[XW_PK_BYTES],
    const uint8_t eseed[XW_ESEED_BYTES]
);

/* Decapsulate(ct, sk) -> ss from compact 32-byte seed sk. */
int xw_decaps(uint8_t ss[XW_SS_BYTES], const uint8_t ct[XW_CT_BYTES], const uint8_t sk[XW_SK_BYTES]);

/* Decapsulate using a pre-expanded key (skips ML-KEM KeyGen re-derivation). */
int xw_decaps_expanded(uint8_t ss[XW_SS_BYTES], const uint8_t ct[XW_CT_BYTES], const xw_expanded_sk_t *esk);

/*
 * Crypto-agility KEM interface: uniform zero-allocation dispatch across
 * X-Wing (hybrid), standalone ML-KEM-768 (PQ), and X25519-SHA3 (classical).
 */
#define XW_KEM_MAX_PK_BYTES    1216
#define XW_KEM_MAX_SK_BYTES    2400
#define XW_KEM_MAX_CT_BYTES    1120
#define XW_KEM_MAX_SEED_BYTES  64
#define XW_KEM_MAX_ESEED_BYTES 64

typedef struct {
    const char *name;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t ct_bytes;
    size_t keygen_seed_bytes;
    size_t encaps_seed_bytes;
    void (*keygen_derand)(uint8_t *pk, uint8_t *sk, const uint8_t *seed);
    int  (*encaps_derand)(uint8_t *ct, uint8_t ss[32], const uint8_t *pk, const uint8_t *eseed);
    int  (*decaps)(uint8_t ss[32], const uint8_t *ct, const uint8_t *sk);
} xw_kem_vtable_t;

const xw_kem_vtable_t *xw_kem_xwing(void);
const xw_kem_vtable_t *xw_kem_mlkem768(void);
const xw_kem_vtable_t *xw_kem_x25519(void);

#endif /* XWING_H */
