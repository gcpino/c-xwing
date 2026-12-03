#ifndef XWING_X25519_H
#define XWING_X25519_H

#include <stdint.h>

#define XW_X25519_BYTES 32

/* RFC 7748 scalar multiplication on Curve25519: out = X25519(scalar, u). */
void xw_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]);

/* Public key derivation from basepoint u = 9: pk = X25519(sk, 9). */
void xw_x25519_base(uint8_t pk[32], const uint8_t sk[32]);

#endif /* XWING_X25519_H */
