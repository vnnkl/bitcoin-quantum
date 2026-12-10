/*
 * Self-contained variable-time P-384 (secp384r1) Schnorr-core verifier.
 *
 * SECURITY WARNING: Verification-only and intentionally variable-time (branches
 * and table lookups depend on scalars and point coordinates). Do NOT use these
 * routines with secret keys, secret nonces, or any confidential input.
 *
 * No heap allocation is performed on the verification or parsing hot paths.
 * Canonical field elements satisfy 0 <= x < p = 2^384 - 2^128 - 2^96 + 2^32 - 1;
 * canonical scalars satisfy 0 <= s, e < n (the prime order of secp384r1).
 */
#ifndef P384_FAST_H
#define P384_FAST_H

#include <stdint.h>

#define P384_FIELD_BYTES 48
#define P384_COMPRESSED_BYTES 49

/*
 * Element of F_p (p = 2^384 - 2^128 - 2^96 + 2^32 - 1) in 6 little-endian
 * 64-bit limbs representing sum_{i=0}^{5} v[i] * 2^(64*i) in [0, 2^384 - 1].
 * Internal values may be weakly reduced in [p, 2^384 - 1]; all public field
 * functions accept arbitrary uint64_t limbs in [0, 2^384 - 1].
 */
typedef struct {
    uint64_t v[6];
} p384_fe;

/* Non-infinity affine point on secp384r1 (y^2 = x^3 - 3x + b mod p). */
typedef struct {
    p384_fe x;
    p384_fe y;
} p384_ge;

/* Initialize static precomputed generator tables (idempotent; also called lazily). */
void p384_fast_init(void);

/* Human-readable implementation tag reported by the bench binary. */
const char *p384_fast_version(void);

/* Field arithmetic mod p = 2^384 - 2^128 - 2^96 + 2^32 - 1. */
int p384_fe_from_bytes(p384_fe *r, const unsigned char in[P384_FIELD_BYTES]);
void p384_fe_to_bytes(unsigned char out[P384_FIELD_BYTES], const p384_fe *a);
void p384_fe_normalize(p384_fe *r);
int p384_fe_is_zero(const p384_fe *a);
int p384_fe_is_odd(const p384_fe *a);
int p384_fe_equal(const p384_fe *a, const p384_fe *b);
void p384_fe_add(p384_fe *r, const p384_fe *a, const p384_fe *b);
void p384_fe_sub(p384_fe *r, const p384_fe *a, const p384_fe *b);
void p384_fe_neg(p384_fe *r, const p384_fe *a);
void p384_fe_mul(p384_fe *r, const p384_fe *a, const p384_fe *b);
void p384_fe_sqr(p384_fe *r, const p384_fe *a);
void p384_fe_inv(p384_fe *r, const p384_fe *a);
int p384_fe_sqrt(p384_fe *r, const p384_fe *a);

/*
 * Antipa et al. (2005) half-size scalar decomposition mod n.
 * Given canonical 48-byte big-endian e with 1 <= e < n, writes little-endian
 * 192-bit limbs v1[3], v2[3] and sign bit *v2_neg in {0, 1} satisfying
 * 1 <= v1 < 2^192, 1 <= v2 < 2^192, and v1 * e == (*v2_neg ? -v2 : v2) (mod n).
 * Returns 1 on valid e in [1, n - 1], 0 if e == 0 or e >= n.
 */
int p384_scalar_decompose(uint64_t v1[3], uint64_t v2[3], int *v2_neg,
                          const unsigned char e[P384_FIELD_BYTES]);

/* Decode a 49-byte SEC1 compressed point (0x02/0x03 || x). Returns 1 if valid, 0 otherwise. */
int p384_parse_compressed(p384_ge *out, const unsigned char in[P384_COMPRESSED_BYTES]);

/*
 * Check that Q = s*G - e*pub is not infinity, Q.x == rx, and Q.y is even.
 * Rejects rx >= p, s >= n, e >= n, or non-canonical / off-curve pub.
 * Returns 1 if valid, 0 otherwise.
 */
int p384_schnorr_core_verify(const p384_ge *pub,
                             const unsigned char rx[P384_FIELD_BYTES],
                             const unsigned char s[P384_FIELD_BYTES],
                             const unsigned char e[P384_FIELD_BYTES]);

/* Parse a compressed 49-byte public key and run p384_schnorr_core_verify. */
int p384_schnorr_verify_compressed(const unsigned char pub[P384_COMPRESSED_BYTES],
                                   const unsigned char rx[P384_FIELD_BYTES],
                                   const unsigned char s[P384_FIELD_BYTES],
                                   const unsigned char e[P384_FIELD_BYTES]);

#endif /* P384_FAST_H */
