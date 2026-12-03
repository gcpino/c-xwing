/*
 * Minimal crypto-agile key establishment demo using xw_kem_vtable_t.
 * Derives directional 256-bit TX/RX session keys (e.g. for an IPsec ESP SA)
 * from any registered KEM (X-Wing hybrid, ML-KEM-768, or X25519) with zero heap.
 */
#include <stdio.h>
#include <string.h>

#include "xwing/ct.h"
#include "xwing/fips202.h"
#include "xwing/xwing.h"

static void derive_esp_keys(
    uint8_t tx_key[32],
    uint8_t rx_key[32],
    const uint8_t shared_secret[32],
    const char *context_label
) {
    uint8_t okm[64];
    xw_keccak_ctx_t kdf;
    xw_keccak_init(&kdf, XW_SHAKE256_RATE);
    xw_keccak_absorb(&kdf, shared_secret, 32);
    xw_keccak_absorb(&kdf, (const uint8_t *)context_label, strlen(context_label));
    xw_keccak_finalize(&kdf, 0x1F);
    xw_keccak_squeeze(&kdf, okm, sizeof(okm));

    memcpy(tx_key, okm, 32);
    memcpy(rx_key, okm + 32, 32);
    xw_secure_zero(okm, sizeof(okm));
    xw_secure_zero(&kdf, sizeof(kdf));
}

int main(void) {
    const xw_kem_vtable_t *suites[3] = {
        xw_kem_xwing(),
        xw_kem_mlkem768(),
        xw_kem_x25519()
    };

    uint8_t resp_seed[XW_KEM_MAX_SEED_BYTES];
    uint8_t init_eseed[XW_KEM_MAX_ESEED_BYTES];
    for (size_t i = 0; i < sizeof(resp_seed); i++)  resp_seed[i]  = (uint8_t)(0x21 + i);
    for (size_t i = 0; i < sizeof(init_eseed); i++) init_eseed[i] = (uint8_t)(0xa0 + i);

    uint8_t pk[XW_KEM_MAX_PK_BYTES];
    uint8_t sk[XW_KEM_MAX_SK_BYTES];
    uint8_t ct[XW_KEM_MAX_CT_BYTES];
    uint8_t ss_init[32], ss_resp[32];
    uint8_t init_tx[32], init_rx[32], resp_tx[32], resp_rx[32];

    for (size_t i = 0; i < 3; i++) {
        const xw_kem_vtable_t *kem = suites[i];
        kem->keygen_derand(pk, sk, resp_seed);
        if (kem->encaps_derand(ct, ss_init, pk, init_eseed) != 0) return 1;
        if (kem->decaps(ss_resp, ct, sk) != 0) return 1;

        derive_esp_keys(init_tx, init_rx, ss_init, "c-esp-v1-sa-keys");
        derive_esp_keys(resp_rx, resp_tx, ss_resp, "c-esp-v1-sa-keys");

        printf("%-28s  pk=%4zu B  ct=%4zu B  keys_match=%s\n",
               kem->name,
               kem->pk_bytes,
               kem->ct_bytes,
               (memcmp(init_tx, resp_rx, 32) == 0 && memcmp(init_rx, resp_tx, 32) == 0) ? "YES" : "NO");
    }

    xw_secure_zero(sk, sizeof(sk));
    xw_secure_zero(ss_init, sizeof(ss_init));
    xw_secure_zero(ss_resp, sizeof(ss_resp));
    return 0;
}
