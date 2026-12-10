/*
 * Self-contained variable-time P-521 (secp521r1) Schnorr-core verifier.
 *
 * SECURITY WARNING: Verification-only and intentionally variable-time (branches
 * and table lookups depend on scalars and point coordinates). Do NOT use these
 * routines with secret keys, secret nonces, or any confidential input.
 *
 * No heap allocation is performed on the verification or parsing hot paths.
 * Canonical field elements satisfy 0 <= x < p = 2^521 - 1; canonical scalars
 * satisfy 0 <= s, e < n (the prime order of secp521r1).
 */
#ifndef P521_FAST_H
#define P521_FAST_H

#include <stdint.h>

#define P521_FIELD_BYTES 66
#define P521_COMPRESSED_BYTES 67

/* Element of F_p (p = 2^521 - 1) in radix-2^58: v[0..7] hold 58 bits, v[8] holds 57 bits. */
typedef struct {
    uint64_t v[9];
} p521_fe;

/* Non-infinity affine point on secp521r1 (y^2 = x^3 - 3x + b mod p). */
typedef struct {
    p521_fe x;
    p521_fe y;
} p521_ge;

/* Initialize static precomputed generator tables (idempotent; also called lazily). */
void p521_fast_init(void);

/* Human-readable implementation tag reported by the bench binary. */
const char *p521_fast_version(void);

/* Field arithmetic mod p = 2^521 - 1 (public entry points accept arbitrary uint64_t limbs). */
int p521_fe_from_bytes(p521_fe *r, const unsigned char in[P521_FIELD_BYTES]);
void p521_fe_to_bytes(unsigned char out[P521_FIELD_BYTES], const p521_fe *a);
void p521_fe_reduce(p521_fe *r);
void p521_fe_normalize(p521_fe *r);
int p521_fe_is_zero(const p521_fe *a);
int p521_fe_is_odd(const p521_fe *a);
int p521_fe_equal(const p521_fe *a, const p521_fe *b);
void p521_fe_add(p521_fe *r, const p521_fe *a, const p521_fe *b);
void p521_fe_sub(p521_fe *r, const p521_fe *a, const p521_fe *b);
void p521_fe_neg(p521_fe *r, const p521_fe *a);
void p521_fe_mul(p521_fe *r, const p521_fe *a, const p521_fe *b);
void p521_fe_sqr(p521_fe *r, const p521_fe *a);
void p521_fe_inv(p521_fe *r, const p521_fe *a);
int p521_fe_sqrt(p521_fe *r, const p521_fe *a);

/* Decode a 67-byte SEC1 compressed point (0x02/0x03 || x). Returns 1 if valid, 0 otherwise. */
int p521_parse_compressed(p521_ge *out, const unsigned char in[P521_COMPRESSED_BYTES]);

/*
 * Check that R = s*G - e*pub is not infinity, R.x == rx, and R.y is even.
 * Rejects rx >= p, s >= n, or e >= n. Returns 1 if valid, 0 otherwise.
 */
int p521_schnorr_core_verify(const p521_ge *pub,
                             const unsigned char rx[P521_FIELD_BYTES],
                             const unsigned char s[P521_FIELD_BYTES],
                             const unsigned char e[P521_FIELD_BYTES]);

/* Parse a compressed 67-byte public key and run p521_schnorr_core_verify. */
int p521_schnorr_verify_compressed(const unsigned char pub[P521_COMPRESSED_BYTES],
                                   const unsigned char rx[P521_FIELD_BYTES],
                                   const unsigned char s[P521_FIELD_BYTES],
                                   const unsigned char e[P521_FIELD_BYTES]);

#endif /* P521_FAST_H */
